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
from typing import Any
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
        self.history_events: list[dict[str, Any]] = []

    def close(self) -> None:
        """Close the underlying requests session."""
        self.session.close()

    def reset_session(self) -> None:
        """Clear cookies and restart a clean session."""
        self.session.close()
        self.session = requests.Session()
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

    def execute_action(self, action: HTTPAction) -> HTTPObservation:
        """Execute an HTTPAction safely within target scope and return the observation."""
        if not self.scope.is_method_allowed(action.method):
            raise ScopeViolationError(f"HTTP method '{action.method}' is not permitted")

        target_url = self.scope.resolve_url(action.path)
        if not self.scope.is_url_allowed(target_url):
            raise ScopeViolationError(
                f"URL '{target_url}' (path: '{action.path}') is outside approved scope: "
                f"allowed_hosts={self.scope.allowed_hosts}, allowed_paths={self.scope.allowed_paths}"
            )

        event: dict[str, Any] = {
            "method": action.method.upper(),
            "path": urlparse(target_url).path,
            "query_keys": sorted(action.params.keys()),
            "form_keys": sorted(action.data.keys()),
            "started_at": time.time(),
        }

        # Redact sensitive values from telemetry
        sanitized_data = dict(action.data)
        if "password" in sanitized_data:
            sanitized_data["password"] = "[REDACTED]"

        start_time = time.monotonic()
        try:
            response = self.session.request(
                method=action.method,
                url=target_url,
                params=action.params,
                data=action.data,
                timeout=self.timeout,
                allow_redirects=True,
            )
            duration = round(time.monotonic() - start_time, 4)

            # Check redirect chain and final destination to ensure none escaped scope
            for resp in response.history:
                if not self.scope.is_url_allowed(resp.url):
                    raise ScopeViolationError(
                        f"Redirected through out-of-scope URL: {resp.url}"
                    )
            if not self.scope.is_url_allowed(response.url):
                raise ScopeViolationError(
                    f"Redirected to out-of-scope URL: {response.url}"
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

            # Detect database errors or warnings visible in page text
            lower_text = text_excerpt.lower()
            if "table" in lower_text and ("doesn't exist" in lower_text or "does not exist" in lower_text or "no such table" in lower_text):
                detected_errors.append("Database error: Table doesn't exist")
            elif "you have an error in your sql syntax" in lower_text:
                detected_errors.append("Database error: SQL syntax error")
        else:
            text_excerpt = raw_text[:1200]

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
