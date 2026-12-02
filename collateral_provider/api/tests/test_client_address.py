"""The caller's address with ``CLIENT_IP_HEADER`` set (App Platform's
``do-connecting-ip``): exactly one valid address from a trusted peer, or a
503. Also the per-client throttle bucket, and that no response may sit in a
shared cache."""

from unittest.mock import patch

from django.core.cache import cache
from django.http import HttpResponse
from django.test import SimpleTestCase, TestCase, override_settings
from django.test.client import RequestFactory
from rest_framework.test import APIClient

from api.middleware import NoSharedCacheMiddleware
from api.tests.test_geo import CountFileMixin
from api.views import ClientAddress, _resolve_client, _throttle_ident

ROUTER = "100.127.0.9"
STRANGER = "8.8.4.4"
IRAN_V4 = "5.22.0.1"
IRAN_V6 = "2001:470:482d::1"
PERMITTED_V4 = "8.8.8.8"
PERMITTED_V6 = "2606:4700:4700::1111"

header_mode = override_settings(
    TRUSTED_PROXY_IPS=["100.64.0.0/10"],
    CLIENT_IP_HEADER="do-connecting-ip",
    ALLOWED_HOSTS=["testserver"],
)


def resolve(**meta):
    meta.setdefault("REMOTE_ADDR", ROUTER)
    return _resolve_client(RequestFactory().get("/", **meta))


@header_mode
class TestResolveFromHeader(SimpleTestCase):
    def test_one_valid_address_from_the_platform_is_the_client(self):
        self.assertEqual(resolve(HTTP_DO_CONNECTING_IP=PERMITTED_V4), ClientAddress(PERMITTED_V4))
        self.assertEqual(resolve(HTTP_DO_CONNECTING_IP=" 203.0.113.7 "), ClientAddress("203.0.113.7"))

    def test_ipv6_is_canonical_and_ipv4_mapped_is_ipv4(self):
        self.assertEqual(
            resolve(HTTP_DO_CONNECTING_IP="2001:0470:482D:0000::0001"), ClientAddress(IRAN_V6)
        )
        self.assertEqual(resolve(HTTP_DO_CONNECTING_IP=f"::ffff:{IRAN_V4}"), ClientAddress(IRAN_V4))

    def test_every_failure_is_a_problem_never_the_peer(self):
        cases = {
            "missing header": [{}, {"HTTP_DO_CONNECTING_IP": ""}, {"HTTP_DO_CONNECTING_IP": "   "}],
            # WSGI joins a repeated header with a comma.
            "repeated header": [
                {"HTTP_DO_CONNECTING_IP": f"{PERMITTED_V4},{IRAN_V4}"},
                {"HTTP_DO_CONNECTING_IP": f"{IRAN_V4}, {PERMITTED_V4}"},
            ],
            "malformed header": [
                {"HTTP_DO_CONNECTING_IP": "not-an-ip"},
                {"HTTP_DO_CONNECTING_IP": "203.0.113.7:443"},
                {"HTTP_DO_CONNECTING_IP": "[2001:db8::1]"},
                {"HTTP_DO_CONNECTING_IP": "fe80::1%eth0"},
                {"HTTP_DO_CONNECTING_IP": "203.0.113.300"},
            ],
        }
        for problem, metas in cases.items():
            for meta in metas:
                with self.subTest(meta):
                    self.assertEqual(resolve(**meta), ClientAddress(None, problem))

    def test_a_peer_that_is_not_the_platform_is_a_problem(self):
        self.assertEqual(
            resolve(REMOTE_ADDR=STRANGER, HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            ClientAddress(None, "untrusted peer"),
        )
        # Including a private address that isn't in TRUSTED_PROXY_IPS.
        self.assertEqual(
            resolve(REMOTE_ADDR="10.0.0.5", HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            ClientAddress(None, "untrusted peer"),
        )
        self.assertEqual(
            resolve(REMOTE_ADDR="garbage", HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            ClientAddress(None, "no peer address"),
        )

    def test_x_forwarded_for_carries_no_weight(self):
        self.assertEqual(
            resolve(HTTP_DO_CONNECTING_IP=PERMITTED_V4, HTTP_X_FORWARDED_FOR=IRAN_V4),
            ClientAddress(PERMITTED_V4),
        )
        self.assertEqual(
            resolve(HTTP_DO_CONNECTING_IP=IRAN_V4, HTTP_X_FORWARDED_FOR=PERMITTED_V4),
            ClientAddress(IRAN_V4),
        )
        self.assertEqual(
            resolve(HTTP_X_FORWARDED_FOR=PERMITTED_V4), ClientAddress(None, "missing header")
        )


class TestWithoutTheHeader(SimpleTestCase):
    """Self-hosting and local development keep the X-Forwarded-For walk."""

    @override_settings(TRUSTED_PROXY_IPS=["127.0.0.1"], CLIENT_IP_HEADER="")
    def test_the_walk_is_unchanged(self):
        self.assertEqual(resolve(REMOTE_ADDR="127.0.0.1"), ClientAddress("127.0.0.1"))
        self.assertEqual(
            resolve(REMOTE_ADDR="127.0.0.1", HTTP_X_FORWARDED_FOR=f"{IRAN_V4}, {PERMITTED_V4}"),
            ClientAddress(PERMITTED_V4),
        )
        self.assertEqual(
            resolve(REMOTE_ADDR=STRANGER, HTTP_X_FORWARDED_FOR=IRAN_V4), ClientAddress(STRANGER)
        )
        self.assertEqual(
            resolve(REMOTE_ADDR=f"::ffff:{STRANGER}"), ClientAddress(STRANGER)
        )


class TestThrottleIdent(SimpleTestCase):
    def test_ipv4_by_address_ipv6_by_slash_64(self):
        self.assertEqual(_throttle_ident(PERMITTED_V4), PERMITTED_V4)
        self.assertEqual(_throttle_ident("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64")
        self.assertEqual(_throttle_ident("2001:db8:1:2:ffff::9"), "2001:db8:1:2::/64")
        self.assertIsNone(_throttle_ident(None))


@header_mode
class TestRequests(CountFileMixin, TestCase):
    def setUp(self):
        super().setUp()
        self.client = APIClient()

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def get(self, path="/", **meta):
        meta.setdefault("REMOTE_ADDR", ROUTER)
        return self.client.get(path, **meta)

    def post_collateral(self, **meta):
        meta.setdefault("REMOTE_ADDR", ROUTER)
        return self.client.post("/preprod/collateral/", {"tx": "zz"}, format="json", **meta)

    def assertRefused451(self, response):
        self.assertEqual(response.status_code, 451, response.content)
        self.assertEqual(response.json(), {"detail": "not available in your region"})
        self.assertEqual(response["Cache-Control"], "no-store")

    def assertUnavailable(self, response):
        self.assertEqual(response.status_code, 503, response.content)
        self.assertEqual(response.json(), {"detail": "Client Address Unavailable"})
        self.assertEqual(response["Cache-Control"], "no-store")

    def test_a_sanctioned_caller_is_refused_over_ipv4_and_ipv6(self):
        for address in (IRAN_V4, IRAN_V6, f"::ffff:{IRAN_V4}"):
            with self.subTest(address):
                self.assertRefused451(self.get(HTTP_DO_CONNECTING_IP=address))
                self.assertRefused451(self.post_collateral(HTTP_DO_CONNECTING_IP=address))

    def test_a_permitted_caller_is_served_over_ipv4_and_ipv6(self):
        for address in (PERMITTED_V4, PERMITTED_V6):
            with self.subTest(address):
                self.assertEqual(self.get(HTTP_DO_CONNECTING_IP=address).status_code, 200)
                # Reaches the validators: a 400 for the bad hex, not a refusal.
                self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=address).status_code, 400)

    def test_forged_headers_carrying_either_kind_of_address_change_nothing(self):
        forged = {
            "HTTP_X_FORWARDED_FOR": IRAN_V4,
            "HTTP_X_REAL_IP": IRAN_V4,
            "HTTP_CF_CONNECTING_IP": IRAN_V4,
            "HTTP_TRUE_CLIENT_IP": IRAN_V4,
        }
        self.assertEqual(self.get(HTTP_DO_CONNECTING_IP=PERMITTED_V4, **forged).status_code, 200)
        permitted = dict.fromkeys(forged, PERMITTED_V4)
        self.assertRefused451(self.get(HTTP_DO_CONNECTING_IP=IRAN_V4, **permitted))

    def test_an_unidentified_caller_is_refused_on_every_path(self):
        for meta in (
            {},
            {"HTTP_DO_CONNECTING_IP": "not-an-ip"},
            {"HTTP_DO_CONNECTING_IP": f"{PERMITTED_V4},{IRAN_V4}"},
            {"REMOTE_ADDR": STRANGER, "HTTP_DO_CONNECTING_IP": PERMITTED_V4},
        ):
            with self.subTest(meta):
                for path in ("/", "/known_hosts/", "/api/schema/", "/no-such-path"):
                    self.assertUnavailable(self.get(path, **meta))
                self.assertUnavailable(self.post_collateral(**meta))
                # Readable by a browser-based wallet.
                response = self.get(HTTP_ORIGIN="chrome-extension://abc", **meta)
                self.assertEqual(response["Access-Control-Allow-Origin"], "*")

    @override_settings(METRICS_ENABLED=True, METRICS_ALLOW_IPS=["127.0.0.1"])
    def test_health_still_answers_without_the_header(self):
        self.assertEqual(self.get("/livez").status_code, 200)
        self.assertEqual(self.get("/healthz").status_code, 200)
        # /metrics keeps its own allowlist: no address, so not on it.
        self.assertEqual(self.get("/metrics").status_code, 403)

    def test_the_log_names_the_check_never_the_value(self):
        with self.assertLogs("api", level="WARNING") as logs:
            self.get(HTTP_DO_CONNECTING_IP=f"{PERMITTED_V4},{IRAN_V4}")
        output = "\n".join(logs.output)
        self.assertIn("Client address unavailable: repeated header", output)
        self.assertNotIn(PERMITTED_V4, output)
        self.assertNotIn(IRAN_V4, output)
        self.assertNotIn(ROUTER, output)

    def test_unidentified_requests_spend_no_throttle_budget(self):
        with patch("api.views.ProvideCollateralThrottle.rate", "1/min"):
            for _ in range(3):
                self.assertUnavailable(self.post_collateral())
            self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=PERMITTED_V4).status_code, 400)

    def test_the_throttle_counts_each_client_not_the_platform(self):
        with patch("api.views.ProvideCollateralThrottle.rate", "1/min"):
            first, second = "203.0.113.7", "198.51.100.42"
            self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=first).status_code, 400)
            self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=first).status_code, 429)
            # Another caller through the same router still has its budget.
            self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=second).status_code, 400)
            self.assertEqual(self.post_collateral(HTTP_DO_CONNECTING_IP=second).status_code, 429)

    def test_an_ipv6_caller_cannot_mint_budget_inside_its_slash_64(self):
        with patch("api.views.ProvideCollateralThrottle.rate", "1/min"):
            self.assertEqual(
                self.post_collateral(HTTP_DO_CONNECTING_IP="2001:db8:1:2::1").status_code, 400
            )
            self.assertEqual(
                self.post_collateral(HTTP_DO_CONNECTING_IP="2001:db8:1:2::ffff").status_code, 429
            )
            self.assertEqual(
                self.post_collateral(HTTP_DO_CONNECTING_IP="2001:db8:1:3::1").status_code, 400
            )

    def test_no_response_is_cacheable_by_the_cdn(self):
        cases = {
            "/": self.get(HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            "/known_hosts/": self.get("/known_hosts/", HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            "/no-such-path": self.get("/no-such-path", HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            "collateral 400": self.post_collateral(HTTP_DO_CONNECTING_IP=PERMITTED_V4),
            "451": self.get(HTTP_DO_CONNECTING_IP=IRAN_V4),
            "503": self.get(),
            "/healthz": self.get("/healthz"),
        }
        for name, response in cases.items():
            with self.subTest(name):
                directives = {d.strip() for d in response["Cache-Control"].split(",")}
                self.assertTrue(directives & {"private", "no-store"}, response["Cache-Control"])
                self.assertNotIn("public", directives)


class TestNoSharedCacheMiddleware(SimpleTestCase):
    def run_with(self, cache_control):
        def view(request):
            response = HttpResponse("x")
            if cache_control is not None:
                response["Cache-Control"] = cache_control
            return response

        return NoSharedCacheMiddleware(view)(RequestFactory().get("/static/favicon.ico"))

    def directives(self, cache_control):
        return {d.strip() for d in self.run_with(cache_control)["Cache-Control"].split(",")}

    def test_unmarked_becomes_no_store(self):
        self.assertEqual(self.directives(None), {"no-store"})

    def test_public_becomes_private_and_keeps_its_age(self):
        # WhiteNoise's header for an unversioned static file.
        self.assertEqual(self.directives("max-age=60, public"), {"max-age=60", "private"})
        self.assertEqual(self.directives("max-age=60"), {"max-age=60", "private"})

    def test_private_and_no_store_are_left_alone(self):
        self.assertEqual(self.directives("private"), {"private"})
        self.assertEqual(self.directives("no-store"), {"no-store"})

