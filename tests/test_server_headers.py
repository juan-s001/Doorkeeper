"""Tests for HTTP security headers on doorkeeper.server responses."""
import io
import unittest
from unittest.mock import patch

from doorkeeper import server as dk_server


def _capture_response(method: str, path: str, headers: dict | None = None):
    """Invoke Handler directly in-memory without binding a socket."""
    req_headers = headers or {}
    raw_req = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    for k, v in req_headers.items():
        raw_req += f"{k}: {v}\r\n"
    raw_req += "\r\n"

    class _FakeSocket:
        def __init__(self, data: bytes):
            self._rfile = io.BytesIO(data)
            self._wfile = io.BytesIO()

        def makefile(self, mode, *args, **kwargs):
            return self._rfile if "r" in mode else self._wfile

        def sendall(self, data):
            self._wfile.write(data)

        def close(self):
            pass

    sock = _FakeSocket(raw_req.encode())
    dk_server.Handler(sock, ("127.0.0.1", 0), None)
    raw_resp = sock._wfile.getvalue().decode("utf-8", errors="replace")
    head, _, body = raw_resp.partition("\r\n\r\n")
    lines = head.split("\r\n")
    status = int(lines[0].split()[1])
    resp_headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, body


class TestServerSecurityHeaders(unittest.TestCase):
    def _assert_security_headers(self, resp_headers: dict, expected_csp: str):
        self.assertEqual(resp_headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(resp_headers.get("x-frame-options"), "DENY")
        self.assertEqual(resp_headers.get("referrer-policy"), "no-referrer")
        self.assertEqual(resp_headers.get("content-security-policy"), expected_csp)

    def test_health_includes_security_headers(self):
        status, headers, _ = _capture_response("GET", "/health")
        self.assertEqual(status, 200)
        self._assert_security_headers(headers, dk_server.DEFAULT_CSP)

    def test_not_found_includes_security_headers(self):
        status, headers, _ = _capture_response("GET", "/")
        self.assertEqual(status, 404)
        self._assert_security_headers(headers, dk_server.DEFAULT_CSP)

    def test_admin_ui_requires_admin_key_even_on_localhost(self):
        with patch.object(dk_server, "ADMIN_KEY", ""), patch.object(
            dk_server, "HOST", "127.0.0.1"
        ):
            status, headers, _ = _capture_response("GET", "/admin")
        self.assertEqual(status, 403)
        self._assert_security_headers(headers, dk_server.DEFAULT_CSP)

    def test_admin_ui_uses_admin_csp(self):
        with patch.object(dk_server, "ADMIN_KEY", "test-secret-admin-key"), patch.object(
            dk_server, "HOST", "127.0.0.1"
        ):
            status, headers, _ = _capture_response(
                "GET", "/admin", headers={"X-Admin-Key": "test-secret-admin-key"}
            )
        self.assertEqual(status, 200)
        self._assert_security_headers(headers, dk_server.ADMIN_UI_CSP)

    def test_admin_rejects_cross_site_origin_and_bad_host(self):
        with patch.object(dk_server, "ADMIN_KEY", "test-secret-admin-key"), patch.object(
            dk_server, "HOST", "127.0.0.1"
        ):
            s1, _, _ = _capture_response(
                "GET",
                "/admin/policies",
                headers={
                    "X-Admin-Key": "test-secret-admin-key",
                    "Origin": "https://evil.example",
                },
            )
            self.assertEqual(s1, 403)
            s2, _, _ = _capture_response(
                "GET",
                "/admin/policies",
                headers={
                    "X-Admin-Key": "test-secret-admin-key",
                    "Sec-Fetch-Site": "cross-site",
                },
            )
            self.assertEqual(s2, 403)
            s3, _, _ = _capture_response(
                "POST",
                "/admin/policies",
                headers={
                    "X-Admin-Key": "test-secret-admin-key",
                    "Content-Type": "text/plain",
                },
            )
            self.assertEqual(s3, 403)


if __name__ == "__main__":
    unittest.main()
