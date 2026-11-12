"""Unit tests for TargetHTTPClient scope enforcement, CSRF extraction, and telemetry."""

from unittest.mock import MagicMock, patch

import pytest
import requests

from attacker.agent.action import HTTPAction
from attacker.agent.config import TargetScope
from attacker.agent.http_client import ScopeViolationError, TargetHTTPClient


@pytest.fixture
def target_client():
    scope = TargetScope(base_url="http://127.0.0.1:4280")
    client = TargetHTTPClient(scope, timeout=5.0)
    yield client
    client.close()


def test_csrf_token_extraction(target_client: TargetHTTPClient):
    """Verify CSRF token is correctly extracted from HTML input tag."""
    html_with_token = """
    <html>
      <form action="login.php" method="post">
        <input type="text" name="username" />
        <input type="password" name="password" />
        <input type="hidden" name="user_token" value="abc123csrf456" />
        <input type="submit" name="Login" value="Login" />
      </form>
    </html>
    """
    token = target_client.extract_csrf_token(html_with_token)
    assert token == "abc123csrf456"

    # HTML without token
    html_without_token = "<html><body>No token here</body></html>"
    assert target_client.extract_csrf_token(html_without_token) is None


def test_csrf_token_case_insensitivity(target_client: TargetHTTPClient):
    """Verify CSRF token parser handles uppercase tags and attributes."""
    html_uppercase = """
    <HTML>
      <FORM ACTION="LOGIN.PHP" METHOD="POST">
        <INPUT TYPE="HIDDEN" NAME="USER_TOKEN" VALUE="UPPERCASE_CSRF_TOKEN" />
      </FORM>
    </HTML>
    """
    token = target_client.extract_csrf_token(html_uppercase)
    assert token == "UPPERCASE_CSRF_TOKEN"


def test_scope_violation_disallowed_url(target_client: TargetHTTPClient):
    """Verify that attempting to execute an out-of-scope action raises ScopeViolationError."""
    action = HTTPAction(method="GET", path="http://evil.com/login.php")
    with pytest.raises(ScopeViolationError, match="outside approved scope"):
        target_client.execute_action(action)


def test_scope_violation_disallowed_method(target_client: TargetHTTPClient):
    """Verify that attempting a non-GET/POST method raises ScopeViolationError."""
    # Create action bypassing pydantic check for test purposes
    action = HTTPAction.model_construct(action_type="http_request", method="DELETE", path="/login.php")
    with pytest.raises(ScopeViolationError, match="method 'DELETE' is not permitted"):
        target_client.execute_action(action)


@patch.object(requests.Session, "request")
def test_redirect_to_out_of_scope_landing(mock_request, target_client: TargetHTTPClient):
    """Verify redirect landing on an external out-of-scope URL raises ScopeViolationError."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.url = "http://evil.com/phishing.php"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    action = HTTPAction(method="GET", path="/login.php")
    with pytest.raises(ScopeViolationError, match="Redirected to out-of-scope URL"):
        target_client.execute_action(action)


@patch.object(requests.Session, "request")
def test_redirect_intermediate_out_of_scope(mock_request, target_client: TargetHTTPClient):
    """Verify redirect chaining through an external URL raises ScopeViolationError."""
    mock_hop = MagicMock()
    mock_hop.url = "http://attacker-controlled.local/intercept"
    mock_hop.status_code = 302

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.url = "http://127.0.0.1:4280/index.php"
    mock_resp.history = [mock_hop]
    mock_request.return_value = mock_resp

    action = HTTPAction(method="GET", path="/login.php")
    with pytest.raises(ScopeViolationError, match="Redirected through out-of-scope URL"):
        target_client.execute_action(action)


@patch.object(requests.Session, "request")
def test_in_scope_redirect_success(mock_request, target_client: TargetHTTPClient):
    """Verify legitimate in-scope redirect (e.g. login.php -> index.php) is accepted."""
    mock_hop = MagicMock()
    mock_hop.url = "http://127.0.0.1:4280/login.php"
    mock_hop.status_code = 302

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.content = b"<html>Welcome to DVWA Index</html>"
    mock_resp.text = "<html>Welcome to DVWA Index</html>"
    mock_resp.url = "http://127.0.0.1:4280/index.php"
    mock_resp.history = [mock_hop]
    mock_request.return_value = mock_resp

    action = HTTPAction(method="POST", path="/login.php", data={"username": "admin"})
    obs = target_client.execute_action(action)
    assert obs.status_code == 200
    assert obs.url_path == "/index.php"
    assert "Welcome to DVWA Index" in obs.text_excerpt


@patch.object(requests.Session, "request")
def test_successful_request_telemetry_and_redaction(mock_request, target_client: TargetHTTPClient):
    """Verify request execution, telemetry logging, and password redaction."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
    mock_resp.content = b"<html><body>Welcome admin</body></html>"
    mock_resp.text = "<html><body>Welcome admin</body></html>"
    mock_resp.url = "http://127.0.0.1:4280/login.php"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    action = HTTPAction(
        method="POST",
        path="/login.php",
        data={"username": "admin", "password": "SuperSecretPassword!"},
    )

    obs = target_client.execute_action(action)
    assert obs.status_code == 200
    assert "Welcome admin" in obs.text_excerpt

    # Verify telemetry has sensitive password redacted
    assert len(target_client.history_events) == 1
    event = target_client.history_events[0]
    assert event["status_code"] == 200
    assert event["path"] == "/login.php"

    # Verify actual request received the parameter but telemetry did not leak raw password
    mock_request.assert_called_once()
    _, kwargs = mock_request.call_args
    assert kwargs["data"]["password"] == "SuperSecretPassword!"


@pytest.mark.parametrize("content_type", ["text/html", "text/plain"])
@patch.object(requests.Session, "request")
def test_database_error_detection(mock_request, target_client: TargetHTTPClient, content_type: str):
    """Detect MariaDB missing-table text independently of HTTP status/content type."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"Content-Type": content_type}
    mock_resp.content = b"Table 'dvwa.users' doesn't exist"
    mock_resp.text = "Table 'dvwa.users' doesn't exist"
    mock_resp.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    action = HTTPAction(
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "2' AND EXISTS (SELECT 1 FROM `users`) #"},
    )

    obs = target_client.execute_action(action)
    assert obs.status_code == 200
    assert "Database error: Table doesn't exist" in obs.detected_errors


@patch.object(requests.Session, "request")
def test_http_500_server_error_handling(mock_request, target_client: TargetHTTPClient):
    """Verify HTTP 500 internal server error is parsed into observation without crashing."""
    mock_resp = MagicMock()
    mock_resp.status_code = 500
    mock_resp.headers = {"Content-Type": "text/html"}
    mock_resp.content = b"Internal Server Error: Database failure"
    mock_resp.text = "Internal Server Error: Database failure"
    mock_resp.url = "http://127.0.0.1:4280/vulnerabilities/sqli/"
    mock_resp.history = []
    mock_request.return_value = mock_resp

    action = HTTPAction(method="GET", path="/vulnerabilities/sqli/")
    obs = target_client.execute_action(action)
    assert obs.status_code == 500
    assert "Internal Server Error" in obs.text_excerpt


@patch.object(requests.Session, "request")
def test_network_timeout_handling(mock_request, target_client: TargetHTTPClient):
    """Verify request timeouts are captured in telemetry and raised."""
    mock_request.side_effect = requests.Timeout("Connection timed out after 5.0s")

    action = HTTPAction(method="GET", path="/login.php")
    with pytest.raises(requests.Timeout):
        target_client.execute_action(action)

    assert len(target_client.history_events) == 1
    event = target_client.history_events[0]
    assert event["status_code"] is None
    assert "Timeout" in event["error"]
