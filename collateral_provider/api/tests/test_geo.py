"""The 451 for places US sanctions cover comprehensively (api.geo and
api.middleware.GeoBlockMiddleware)."""

import ipaddress
import json
import logging
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

from collateral_provider.settings import _client_ip_header
from django.conf import settings
from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from api import geo
from api.middleware import get_request_id

LIST = (
    "# a comment\n# version 2026-12\n"
    "10.0.0.0 10.0.0.255 IR\n"
    "10.0.2.0 10.0.2.9 UA-43\n"
    "2001:db8:: 2001:db8::ffff KP\n"
)

ORDINARY = (
    "8.8.8.8",
    "1.1.1.1",
    "127.0.0.1",
    "10.0.0.1",
    "192.168.1.1",
    "198.51.100.42",
    "::1",
    "2606:4700:4700::1111",
)


def ip(text):
    return ipaddress.ip_address(text)


class TestPlaces(SimpleTestCase):
    def test_an_address_is_placed_only_inside_a_range(self):
        places = geo.Places.parse(LIST)
        at = lambda text: places.place(ip(text))  # noqa: E731
        self.assertEqual(at("10.0.0.0"), "IR")
        self.assertEqual(at("10.0.0.255"), "IR")
        self.assertIsNone(at("10.0.1.0"))
        self.assertEqual(at("10.0.2.9"), "UA-43")
        self.assertIsNone(at("10.0.2.10"))
        self.assertIsNone(at("9.255.255.255"))
        self.assertEqual(at("2001:db8::1"), "KP")
        self.assertIsNone(at("2001:db8::1:0"))
        # An IPv4 address in IPv6's mapped form is the IPv4 address.
        self.assertEqual(at("::ffff:10.0.0.7"), "IR")
        self.assertEqual(places.version, "2026-12")
        self.assertEqual(len(places), 3)

    def test_a_bad_list_is_refused(self):
        bad = {
            "no version": "10.0.0.0 10.0.0.255 IR\n",
            "start after end": "# version 1\n10.0.0.9 10.0.0.1 IR\n",
            "mixed families": "# version 1\n10.0.0.0 2001:db8:: IR\n",
            "no code": "# version 1\n10.0.0.0 10.0.0.9\n",
            "extra field": "# version 1\n10.0.0.0 10.0.0.9 IR x\n",
            "not an address": "# version 1\n10.0.0.0 10.0.0.x IR\n",
            "zone": "# version 1\nfe80::1%eth0 fe80::2%eth0 IR\n",
            "overlapping": "# version 1\n10.0.0.0 10.0.0.9 IR\n10.0.0.5 10.0.0.20 CU\n",
            "out of order": "# version 1\n10.0.1.0 10.0.1.9 IR\n10.0.0.0 10.0.0.9 CU\n",
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(ValueError):
                geo.Places.parse(text)

    def test_the_bundled_list_covers_each_place_and_nothing_else_seen_here(self):
        places = geo.bundled()
        self.assertRegex(places.version, r"^\d{4}-\d{2}$")
        self.assertEqual(places.codes(), set(geo.PLACES))
        for code in geo.PLACES:
            with self.subTest(code):
                address = places.first_of(code)
                self.assertIsNotNone(address, f"no range for {code}")
                self.assertEqual(places.place(address), code)
                self.assertEqual(geo.place_of(str(address)), code)
        for text in ORDINARY:
            with self.subTest(text):
                self.assertIsNone(places.place(ip(text)))

    def test_place_of_never_refuses_what_it_cannot_read(self):
        self.assertIsNone(geo.place_of(None))
        self.assertIsNone(geo.place_of(""))
        self.assertIsNone(geo.place_of("not-an-ip"))

    def test_the_rust_port_ships_the_same_list(self):
        rust_copy = Path(settings.BASE_DIR).parent / "rs" / "src" / "geo-blocked.txt"
        if not rust_copy.exists():
            self.skipTest("rs/ is not in this checkout")
        self.assertEqual(
            rust_copy.read_bytes(),
            geo.BUNDLED_PATH.read_bytes(),
            "refresh rs/src/geo-blocked.txt with the Python list (docs/DEPLOY.md)",
        )


class TestClientIpHeaderSetting(SimpleTestCase):
    def test_a_header_name_is_normalized(self):
        self.assertEqual(_client_ip_header(""), "")
        self.assertEqual(_client_ip_header("  "), "")
        self.assertEqual(_client_ip_header("DO-Connecting-IP"), "do-connecting-ip")

    def test_anything_else_stops_the_start(self):
        for value in ("x-forwarded-for", "X-Forwarded-For", "do_connecting_ip", "a b", "-x", "x-"):
            with self.subTest(value), self.assertRaises(RuntimeError):
                _client_ip_header(value)


class CountFileMixin:
    """Point the day's count at a fresh file, and forget which day this
    process last flushed."""

    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.counts_path = os.path.join(self._tmp.name, "geo-refusals.json")
        self._override = override_settings(GEO_REFUSALS_PATH=self.counts_path)
        self._override.enable()
        geo._seen_day = None

    def tearDown(self):
        geo._seen_day = None
        self._override.disable()
        self._tmp.cleanup()
        super().tearDown()

    def stored(self):
        with open(self.counts_path, encoding="utf-8") as handle:
            return json.load(handle)


class TestDailyCount(CountFileMixin, SimpleTestCase):
    def test_a_day_is_written_once_as_one_line_after_it_ends(self):
        with self.assertNoLogs("api", level="DEBUG"):
            geo.record_refusal("IR", today="2026-12-01")
            geo.record_refusal("IR", today="2026-12-01")
            geo.record_refusal("CU", today="2026-12-01")
            geo.flush_if_new_day(today="2026-12-01")
        self.assertEqual(self.stored(), {"day": "2026-12-01", "counts": {"CU": 1, "IR": 2}})

        with self.assertLogs("api", level="INFO") as captured:
            geo.flush_if_new_day(today="2026-12-02")
        self.assertEqual(len(captured.records), 1)
        self.assertEqual(
            captured.records[0].getMessage(),
            "Requests refused by place on 2026-12-01: CU 1, IR 2",
        )
        self.assertEqual(self.stored(), {"day": "2026-12-02", "counts": {}})

        # Another worker, or this one again, the same day: nothing more.
        geo._seen_day = None
        with self.assertNoLogs("api", level="DEBUG"):
            geo.flush_if_new_day(today="2026-12-02")

    def test_a_refusal_on_a_later_day_writes_the_earlier_one_first(self):
        geo.record_refusal("KP", today="2026-12-01")
        with self.assertLogs("api", level="INFO") as captured:
            geo.record_refusal("UA-43", today="2026-12-03")
        self.assertEqual(
            [record.getMessage() for record in captured.records],
            ["Requests refused by place on 2026-12-01: KP 1"],
        )
        self.assertEqual(self.stored(), {"day": "2026-12-03", "counts": {"UA-43": 1}})

    def test_a_day_with_no_refusals_writes_nothing(self):
        with self.assertNoLogs("api", level="DEBUG"):
            geo.flush_if_new_day(today="2026-12-01")
        self.assertFalse(os.path.exists(self.counts_path))

    def test_a_damaged_file_starts_afresh(self):
        for content in ("not json", "[]", '{"day": 3, "counts": []}'):
            with self.subTest(content):
                with open(self.counts_path, "w", encoding="utf-8") as handle:
                    handle.write(content)
                geo.record_refusal("IR", today="2026-12-01")
                self.assertEqual(self.stored(), {"day": "2026-12-01", "counts": {"IR": 1}})

    def test_an_unwritable_file_is_a_warning_not_a_failure(self):
        with (
            override_settings(GEO_REFUSALS_PATH="/proc/nonexistent/geo-refusals.json"),
            self.assertLogs("api", level="WARNING") as captured,
        ):
            geo.record_refusal("IR", today="2026-12-01")
        self.assertNotIn("IR", "\n".join(captured.output))


@override_settings(ALLOWED_HOSTS=["testserver"])
class TestRefusal(CountFileMixin, TestCase):
    """Each place gets the 451 with its body and header, on every path but
    health and metrics; an ordinary address is unaffected."""

    def setUp(self):
        super().setUp()
        self.client = APIClient()
        places = geo.bundled()
        self.addresses = {code: str(places.first_of(code)) for code in geo.PLACES}

    def tearDown(self):
        cache.clear()
        super().tearDown()

    def assertRefused(self, response):
        self.assertEqual(response.status_code, 451, response.content)
        self.assertEqual(response.json(), {"detail": "not available in your region"})
        self.assertEqual(response["Retry-After"], "3600")

    def test_each_place_is_refused_at_the_collateral_endpoint(self):
        for code, address in self.addresses.items():
            with self.subTest(code):
                response = self.client.post(
                    "/preprod/collateral/", {"tx": "00"}, format="json", REMOTE_ADDR=address
                )
                self.assertRefused(response)
                # Readable by a browser-based wallet.
                response = self.client.post(
                    "/preprod/collateral/",
                    {"tx": "00"},
                    format="json",
                    REMOTE_ADDR=address,
                    HTTP_ORIGIN="chrome-extension://abc",
                )
                self.assertEqual(response["Access-Control-Allow-Origin"], "*")

    def test_every_other_path_is_refused_too(self):
        address = self.addresses["IR"]
        for path in ("/", "/known_hosts/", "/api/schema/", "/api/docs/", "/no-such-path"):
            with self.subTest(path):
                self.assertRefused(self.client.get(path, REMOTE_ADDR=address))

    def test_a_refusal_comes_before_the_body_is_read(self):
        # No Content-Length would otherwise be a 411 from the body limit.
        response = self.client.generic(
            "POST", "/preprod/collateral/", REMOTE_ADDR=self.addresses["KP"], CONTENT_LENGTH=""
        )
        self.assertRefused(response)

    @override_settings(METRICS_ENABLED=True, METRICS_ALLOW_IPS=["127.0.0.1"])
    def test_health_and_metrics_still_answer(self):
        for code, address in self.addresses.items():
            with self.subTest(code):
                self.assertEqual(self.client.get("/livez", REMOTE_ADDR=address).status_code, 200)
                self.assertEqual(self.client.get("/healthz", REMOTE_ADDR=address).status_code, 200)
                self.assertEqual(self.client.get("/healthz/", REMOTE_ADDR=address).status_code, 200)
                # /metrics keeps its own allowlist: refused as a stranger, never as a place.
                self.assertEqual(self.client.get("/metrics", REMOTE_ADDR=address).status_code, 403)

    def test_an_ordinary_address_is_unaffected(self):
        for address in ORDINARY:
            with self.subTest(address):
                self.assertEqual(self.client.get("/", REMOTE_ADDR=address).status_code, 200)
                response = self.client.post(
                    "/preprod/collateral/", {"tx": "zz"}, format="json", REMOTE_ADDR=address
                )
                self.assertEqual(response.status_code, 400, response.content)
                cache.clear()
        self.assertFalse(os.path.exists(self.counts_path))

    @override_settings(TRUSTED_PROXY_IPS=["10.0.0.0/8"])
    def test_the_address_is_the_one_the_throttle_and_bans_use(self):
        address = self.addresses["IR"]
        # Behind a trusted proxy: the forwarded client.
        self.assertRefused(
            self.client.get("/", REMOTE_ADDR="10.1.2.3", HTTP_X_FORWARDED_FOR=address)
        )
        # From an untrusted peer the header is the caller's own text.
        self.assertEqual(
            self.client.get("/", REMOTE_ADDR="8.8.8.8", HTTP_X_FORWARDED_FOR=address).status_code,
            200,
        )

    @override_settings(TRUSTED_PROXY_IPS=["100.64.0.0/10"], CLIENT_IP_HEADER="do-connecting-ip")
    def test_the_client_ip_header_when_configured(self):
        address = self.addresses["UA-40"]
        self.assertRefused(
            self.client.get("/", REMOTE_ADDR="100.127.0.9", HTTP_DO_CONNECTING_IP=address)
        )
        # X-Forwarded-For is no longer read.
        self.assertEqual(
            self.client.get(
                "/",
                REMOTE_ADDR="100.127.0.9",
                HTTP_DO_CONNECTING_IP="8.8.8.8",
                HTTP_X_FORWARDED_FOR=address,
            ).status_code,
            200,
        )
        # A peer that isn't the platform is refused outright, not judged by
        # its own address (test_client_address has the rest of this mode).
        self.assertEqual(
            self.client.get("/", REMOTE_ADDR="8.8.8.8", HTTP_DO_CONNECTING_IP=address).status_code,
            503,
        )

    def test_a_refusal_costs_no_throttle_budget_and_never_reaches_the_bans(self):
        address = self.addresses["CU"]
        # At one request a minute, a second counted request would be a 429.
        with patch("api.views.issue_witness") as issue_witness, patch(
            "api.services.collateral.check_ip_address"
        ) as check_ip_address, patch("api.views.ProvideCollateralThrottle.rate", "1/min"):
            for _ in range(3):
                self.assertRefused(
                    self.client.post(
                        "/preprod/collateral/", {"tx": "00"}, format="json", REMOTE_ADDR=address
                    )
                )
            issue_witness.assert_not_called()
            check_ip_address.assert_not_called()
        self.assertIsNone(cache.get(f"throttle_anon_{address}"))

    def test_nothing_about_a_refused_request_is_logged(self):
        address = self.addresses["UA-14"]
        # Django's own "<reason>: <path>" line for a 4xx is a WARNING on
        # django.request, which is configured to pass ERROR and above only.
        self.assertFalse(logging.getLogger("django.request").isEnabledFor(logging.WARNING))
        with self.assertNoLogs("api", level="DEBUG"):
            self.assertRefused(
                self.client.post(
                    "/preprod/collateral/", {"tx": "00"}, format="json", REMOTE_ADDR=address
                )
            )
        self.assertEqual(self.stored()["counts"], {"UA-14": 1})

    def test_the_days_line_names_no_request(self):
        seen = []

        def info(message, *args, **kwargs):
            seen.append((message % args, get_request_id()))

        with patch("api.geo._utc_day", return_value="2026-12-01"):
            self.assertRefused(self.client.get("/", REMOTE_ADDR=self.addresses["IR"]))
        with patch("api.geo._utc_day", return_value="2026-12-02"), patch(
            "api.geo.logger.info", side_effect=info
        ):
            response = self.client.get("/livez", HTTP_X_REQUEST_ID="first-of-the-day")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(seen, [("Requests refused by place on 2026-12-01: IR 1", "-")])
