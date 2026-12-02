"""TEMPORARY: tests for api/diag.py. Remove with it."""

from django.test import SimpleTestCase, override_settings

TOKEN = "k" * 43
URL = "/diag/client-ip/"
AUTH = {"HTTP_AUTHORIZATION": f"Bearer {TOKEN}"}


@override_settings(CLIENT_IP_DIAG_TOKEN=TOKEN, TRUSTED_PROXY_IPS=["10.0.0.0/8"], CLIENT_IP_HEADER="")
class TestClientIpDiag(SimpleTestCase):
    def assert_not_found(self, response):
        self.assertEqual(response.status_code, 404)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertNotIn(b"peer", response.content)

    @override_settings(CLIENT_IP_DIAG_TOKEN="")
    def test_disabled_without_a_token(self):
        self.assert_not_found(self.client.get(URL, **{"HTTP_AUTHORIZATION": "Bearer "}))

    @override_settings(CLIENT_IP_DIAG_TOKEN="short")
    def test_disabled_with_a_short_token(self):
        self.assert_not_found(self.client.get(URL, HTTP_AUTHORIZATION="Bearer short"))

    def test_refuses_a_missing_or_wrong_token(self):
        self.assert_not_found(self.client.get(URL))
        self.assert_not_found(self.client.get(URL, HTTP_AUTHORIZATION=f"Bearer {TOKEN}x"))
        self.assert_not_found(self.client.get(URL, HTTP_AUTHORIZATION=TOKEN))
        self.assert_not_found(self.client.get(f"{URL}?token={TOKEN}"))

    def test_only_get(self):
        self.assert_not_found(self.client.post(URL, **AUTH))

    def test_echoes_this_request_raw(self):
        response = self.client.get(
            URL,
            REMOTE_ADDR="10.1.2.3",
            HTTP_DO_CONNECTING_IP="203.0.113.7,2001:db8::7",
            HTTP_X_FORWARDED_FOR="203.0.113.7, 198.51.100.9",
            HTTP_X_REAL_IP="not-an-ip",
            **AUTH,
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertEqual(
            response.json(),
            {
                "peer": "10.1.2.3",
                "do-connecting-ip": "203.0.113.7,2001:db8::7",
                "x-forwarded-for": "203.0.113.7, 198.51.100.9",
                "cf-connecting-ip": None,
                "cf-connecting-ipv6": None,
                "x-real-ip": "not-an-ip",
                # What the deployed code resolves: the rightmost untrusted hop.
                "resolved": "198.51.100.9",
            },
        )

    @override_settings(CLIENT_IP_HEADER="do-connecting-ip")
    def test_resolved_follows_the_configured_header(self):
        response = self.client.get(URL, REMOTE_ADDR="10.1.2.3", HTTP_DO_CONNECTING_IP="203.0.113.7", **AUTH)
        self.assertEqual(response.json()["resolved"], "203.0.113.7")

    def test_logs_nothing(self):
        with self.assertNoLogs("api"), self.assertNoLogs("django"):
            response = self.client.get(URL, REMOTE_ADDR="10.1.2.3", HTTP_DO_CONNECTING_IP="203.0.113.7", **AUTH)
        self.assertEqual(response.status_code, 200)
