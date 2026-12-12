import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from doorkeeper.guard import Guard
from doorkeeper.policy import Policy
from doorkeeper.real_tools import _check_public_host, execute as real_execute


class ListSink:
    def __init__(self):
        self.records = []

    def append(self, record):
        self.records.append(record)


def _policy_for(host):
    return Policy("api-agent", "key-api", {"call_api"}, 30,
                  allowed_hosts={host})


class TestSsrfBlocking(unittest.TestCase):
    def test_private_loopback_and_metadata_are_blocked(self):
        for host in ("127.0.0.1", "10.0.0.5", "192.168.1.1",
                     "169.254.169.254", "localhost", "::1"):
            with self.subTest(host=host):
                g = Guard(policies={"key-api": _policy_for(host)},
                          audit_sink=ListSink(), executor=real_execute)
                d = g.handle("key-api", "call_api",
                             {"host": host, "endpoint": "status"})
                self.assertEqual(d.decision, "BLOCK")

    def test_public_host_check_rejects_private_ip(self):
        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo",
                        return_value=[(None, None, None, None, ("10.0.0.5", 443))]):
            with self.assertRaises(ValueError):
                _check_public_host("example.com")

    def test_public_host_check_accepts_public_ip(self):
        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo",
                        return_value=[(None, None, None, None, ("93.184.216.34", 443))]):
            _check_public_host("example.com")  # must not raise

    def test_ipv4_mapped_ipv6_private_address_is_blocked(self):
        for mapped in ("::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:10.0.0.1"):
            with self.subTest(mapped=mapped):
                with mock.patch("doorkeeper.real_tools.socket.getaddrinfo",
                                return_value=[(None, None, None, None, (mapped, 443))]):
                    with self.assertRaises(ValueError):
                        _check_public_host("example.com")

    def test_dns_rebinding_uses_pinned_ip_with_original_sni(self):
        """Even if a second DNS lookup would return 127.0.0.1, connect() dials the
        pinned public IP directly and passes the original hostname as TLS SNI."""
        from doorkeeper.real_tools import _PinnedHTTPSConnection

        getaddr_calls = []

        def fake_getaddrinfo(host, port, *args, **kwargs):
            getaddr_calls.append((host, port))
            if len(getaddr_calls) == 1:
                return [(None, None, None, None, ("93.184.216.34", port))]
            return [(None, None, None, None, ("127.0.0.1", port))]

        fake_raw_sock = mock.MagicMock()
        fake_tls_sock = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls_sock

        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            with mock.patch("doorkeeper.real_tools.socket.create_connection", return_value=fake_raw_sock) as mock_dial:
                from doorkeeper.real_tools import _resolve_and_check_public_host
                pinned = _resolve_and_check_public_host("example.com", 443)
                self.assertEqual(pinned, "93.184.216.34")
                conn = _PinnedHTTPSConnection("example.com", pinned_ip=pinned, port=443, context=fake_ctx)
                conn.connect()
                # DNS resolved once; TCP dialed directly to pinned IP; TLS SNI bound to original hostname
                self.assertEqual(len(getaddr_calls), 1)
                mock_dial.assert_called_once_with(("93.184.216.34", 443), conn.timeout)
                fake_ctx.wrap_socket.assert_called_once_with(fake_raw_sock, server_hostname="example.com")

    def test_redirect_to_private_host_is_blocked(self):
        # Fake pinned connection: first fetch returns 302 to a private host.
        # The loop must refuse the second hop before opening a second connection.
        class FakeResp:
            status = 302

            def getheader(self, name, default=None):
                return "https://127.0.0.1/status" if name.lower() == "location" else default

            def read(self, n=-1):
                return b""

        calls = []

        class FakeConn:
            def __init__(self, host, pinned_ip, port=443, timeout=5, context=None):
                calls.append((host, pinned_ip, port))

            def request(self, method, path, headers=None):
                pass

            def getresponse(self):
                return FakeResp()

            def close(self):
                pass

        with mock.patch("doorkeeper.real_tools.socket.getaddrinfo",
                        return_value=[(None, None, None, None, ("93.184.216.34", 443))]):
            with mock.patch("doorkeeper.real_tools._PinnedHTTPSConnection", FakeConn):
                g = Guard(policies={"key-api": _policy_for("example.com")},
                          audit_sink=ListSink(), executor=real_execute)
                d = g.handle("key-api", "call_api",
                             {"host": "example.com", "endpoint": "status"})
                self.assertEqual(d.decision, "BLOCK")
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0], ("example.com", "93.184.216.34", 443))


if __name__ == "__main__":
    unittest.main()
