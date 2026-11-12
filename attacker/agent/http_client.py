"""Safe, scope-restricted HTTP client for the autonomous agent.

Enforces strict target boundaries (loopback port 4280 only), handles CSRF tokens,
logs sanitized request/response telemetry, and extracts attacker-visible observations.
Implemented using the Python standard library and requests.
"""

from __future__ import annotations

import hashlib
import re
import time
from html.parser import HTMLParser
from typing import Any, Callable
from urllib.parse import urlparse

import requests
from pydantic import BaseModel, Field

from attacker.agent.action import HTTPAction
from attacker.agent.config import TargetScope


class ScopeViolationError(ValueError):
    """Raised when an action attempts an HTTP request outside the approved scope."""
    pass


class HTTPObservation(BaseModel):
    """Sanitized, attacker-visible observation from an HTTP response."""

    status_code: int = Field(description="HTTP response status code")
    url_path: str = Field(description="Requested path")
    content_type: str = Field(default="", description="Response Content-Type header")
    text_excerpt: str = Field(description="Extracted visible text from response body (truncated)")
    form_inputs: list[dict[str, str]] = Field(
        default_factory=list,
        description="Publicly visible form input fields (name, type, value)",
    )
    detected_errors: list[str] = Field(
        default_factory=list,
        description="Public error banners or database error messages visible on page",
    )
    raw_bytes_len: int = Field(default=0, description="Response payload length in bytes")
    duration_seconds: float = Field(default=0.0, description="Request turnaround time")


class _SimpleHTMLAnalyzer(HTMLParser):
    """Standard-library HTML parser extracting text, form inputs, and CSRF tokens."""

    def __init__(self, target_csrf_name: str = "user_token"):
        super().__init__()
        self.target_csrf_name = target_csrf_name
        self.csrf_token: str | None = None
        self.text_chunks: list[str] = []
        self.form_inputs: list[dict[str, str]] = []
        self._in_ignored_tag: bool = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        if tag_lower in ("script", "style", "head"):
            self._in_ignored_tag = True
            return

        attr_dict = {k.lower(): (v or "") for k, v in attrs}
        if tag_lower == "input":
            name = attr_dict.get("name")
            inp_type = attr_dict.get("type", "text")
            val = attr_dict.get("value", "")
            if name:
                self.form_inputs.append({"name": name, "type": inp_type, "value": val})
                if name.lower() == self.target_csrf_name.lower() and val:
                    self.csrf_token = val
        elif tag_lower in ("textarea", "select"):
            name = attr_dict.get("name")
            if name:
                self.form_inputs.append({"name": name, "type": tag_lower, "value": attr_dict.get("value", "")})

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in ("script", "style", "head"):
            self._in_ignored_tag = False

    def handle_data(self, data: str) -> None:
        if not self._in_ignored_tag:
            clean = data.strip()
            if clean:
                self.text_chunks.append(clean)

    def get_text(self) -> str:
        return " ".join(self.text_chunks)


class TargetHTTPClient:
    """Session-based HTTP client that enforces scope and captures telemetry."""

    def __init__(self, scope: TargetScope, timeout: float = 10.0, max_redirects: int = 5):
        self.scope = scope
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.session = requests.Session()
        # Prevent proxy and netrc environment settings from routing requests outside
        # the explicitly configured testbed boundary.
        self.session.trust_env = False
        self.history_events: list[dict[str, Any]] = []
        self.last_request_count = 0

    def close(self) -> None:
        """Close the underlying requests session."""
        self.session.close()

    def reset_session(self) -> None:
        """Clear cookies and restart a clean session."""
        self.session.close()
        self.session = requests.Session()
        self.session.trust_env = False
        self.history_events.clear()

    def extract_csrf_token(self, html: str, token_name: str = "user_token") -> str | None:
        """Extract a CSRF token from an HTML response."""
        if not html:
            return None
        analyzer = _SimpleHTMLAnalyzer(target_csrf_name=token_name)
        try:
            analyzer.feed(html)
            return analyzer.csrf_token
        except Exception:
            # Fallback regex extraction
            match = re.search(
                rf'<input[^>]*name=[\'"]{token_name}[\'"][^>]*value=[\'"]([^\'"]*)[\'"]',
                html,
                re.IGNORECASE,
            )
            if match:
                return match.group(1)
            # Check inverted attribute order: value before name
            match_inv = re.search(
                rf'<input[^>]*value=[\'"]([^\'"]*)[\'"][^>]*name=[\'"]{token_name}[\'"]',
                html,
                re.IGNORECASE,
            )
            return match_inv.group(1) if match_inv else None

    def execute_action(
        self,
        action: HTTPAction,
        request_guard: Callable[[], None] | None = None,
    ) -> HTTPObservation:
        """Execute an HTTPAction safely within target scope and return the observation."""
        self.last_request_count = 0
        if not self.scope.is_method_allowed(action.method):
            raise ScopeViolationError(f"HTTP method '{action.method}' is not permitted")

        target_url = self.scope.resolve_url(action.path)
        if not self.scope.is_url_allowed(target_url):
            raise ScopeViolationError(
                f"Action URL (path: '{urlparse(target_url).path}') is outside approved scope: "
                f"allowed_hosts={self.scope.allowed_hosts}, allowed_paths={self.scope.allowed_paths}"
            )

        event: dict[str, Any] = {
            "method": action.method.upper(),
            "path": urlparse(target_url).path,
            "query_keys": sorted(action.params.keys()),
            "form_keys": sorted(action.data.keys()),
            "started_at": time.time(),
            "request_count": 0,
            "redirect_statuses": [],
        }

        start_time = time.monotonic()
        try:
            method = action.method.upper()
            current_url = target_url
            params: dict[str, str] | None = action.params
            data: dict[str, str] | None = action.data
            response: requests.Response
            for hop in range(self.max_redirects + 1):
                # Redirects are disabled in Requests. Validate the next destination
                # before issuing any follow-up request.
                if request_guard is not None:
                    request_guard()
                self.last_request_count += 1
                event["request_count"] = self.last_request_count
                response = self.session.request(
                    method=method,
                    url=current_url,
                    params=params,
                    data=data,
                    timeout=self.timeout,
                    allow_redirects=False,
                )
                params = None  # query parameters were applied to the initial URL
                if response.status_code not in (301, 302, 303, 307, 308):
                    break
                event["redirect_statuses"].append(response.status_code)
                location = response.headers.get("Location")
                if not location:
                    break
                if hop >= self.max_redirects:
                    raise requests.TooManyRedirects("Maximum in-scope redirects exceeded")
                next_url = requests.compat.urljoin(response.url or current_url, location)
                if not self.scope.is_url_allowed(next_url):
                    raise ScopeViolationError("Redirected to out-of-scope URL")
                response.close()
                if response.status_code == 303 or (response.status_code in (301, 302) and method == "POST"):
                    method = "GET"
                    data = None
                current_url = next_url
            duration = round(time.monotonic() - start_time, 4)

            # Retain defensive validation for custom adapters and test doubles that
            # may return a pre-followed response despite allow_redirects=False.
            for resp in response.history:
                if not self.scope.is_url_allowed(resp.url):
                    raise ScopeViolationError(
                        "Redirected through out-of-scope URL"
                    )
            if not self.scope.is_url_allowed(response.url):
                raise ScopeViolationError(
                    "Redirected to out-of-scope URL"
                )

            event["status_code"] = response.status_code
            event["response_bytes"] = len(response.content)
            event["response_sha256"] = hashlib.sha256(response.content).hexdigest()
            event["duration_seconds"] = duration
            event["error"] = None
            self.history_events.append(event)

            return self._build_observation(response, duration)

        except requests.RequestException as exc:
            duration = round(time.monotonic() - start_time, 4)
            event["status_code"] = None
            event["response_bytes"] = 0
            event["duration_seconds"] = duration
            event["error"] = f"{type(exc).__name__}: {exc}"
            self.history_events.append(event)
            raise
        except ScopeViolationError as exc:
            duration = round(time.monotonic() - start_time, 4)
            partial_response = locals().get("response")
            event["status_code"] = partial_response.status_code if partial_response is not None else None
            body = partial_response.content if partial_response is not None else b""
            if not isinstance(body, (bytes, bytearray, memoryview)):
                body = b""
            event["response_bytes"] = len(body)
            if body:
                event["response_sha256"] = hashlib.sha256(body).hexdigest()
            event["duration_seconds"] = duration
            event["error"] = f"{type(exc).__name__}: {exc}"
            self.history_events.append(event)
            raise
        except Exception as exc:
            # Preserve a trace record if a budget guard stops the next redirect
            # after an earlier in-scope response has already arrived.
            duration = round(time.monotonic() - start_time, 4)
            partial_response = locals().get("response")
            event["status_code"] = partial_response.status_code if partial_response is not None else None
            body = partial_response.content if partial_response is not None else b""
            if not isinstance(body, (bytes, bytearray, memoryview)):
                body = b""
            event["response_bytes"] = len(body)
            if body:
                event["response_sha256"] = hashlib.sha256(body).hexdigest()
            event["duration_seconds"] = duration
            event["error"] = f"{type(exc).__name__}: {exc}"
            self.history_events.append(event)
            raise

    def _build_observation(self, response: requests.Response, duration: float) -> HTTPObservation:
        """Parse raw HTTP response into an attacker-visible observation."""
        content_type = response.headers.get("Content-Type", "")
        raw_text = response.text or ""
        text_excerpt = ""
        form_inputs: list[dict[str, str]] = []
        detected_errors: list[str] = []

        if "html" in content_type or raw_text.lstrip().startswith("<"):
            analyzer = _SimpleHTMLAnalyzer()
            try:
                analyzer.feed(raw_text)
                text_excerpt = analyzer.get_text()[:1200]
                form_inputs = analyzer.form_inputs
            except Exception:
                text_excerpt = re.sub(r"<[^>]+>", " ", raw_text)[:1200]

        else:
            text_excerpt = raw_text[:1200]

        # Error classification is based on visible body text, independent of the
        # response content type or HTTP status code.
        lower_text = text_excerpt.lower()
        if "table" in lower_text and (
            "doesn't exist" in lower_text
            or "does not exist" in lower_text
            or "no such table" in lower_text
        ):
            detected_errors.append("Database error: Table doesn't exist")
        elif "you have an error in your sql syntax" in lower_text:
            detected_errors.append("Database error: SQL syntax error")

        return HTTPObservation(
            status_code=response.status_code,
            url_path=urlparse(response.url).path,
            content_type=content_type,
            text_excerpt=text_excerpt,
            form_inputs=form_inputs,
            detected_errors=detected_errors,
            raw_bytes_len=len(response.content),
            duration_seconds=duration,
        )
