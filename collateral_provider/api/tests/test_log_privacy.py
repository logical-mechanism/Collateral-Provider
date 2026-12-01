"""No client address or request path reaches the logs."""

import io
import json
import logging
from pathlib import Path
from unittest.mock import patch

from django.conf import settings
from django.test import RequestFactory, SimpleTestCase, TestCase, override_settings
from rest_framework.test import APIClient

from api.log_format import JsonFormatter, RequestDetailsFilter, build_logging_config
from api.views import custom_server_error

REPO_ROOT = Path(settings.BASE_DIR).parent


def _record(name: str, msg: str, args: tuple, **extra) -> logging.LogRecord:
    record = logging.LogRecord(name, logging.ERROR, __file__, 1, msg, args, None)
    for key, value in extra.items():
        setattr(record, key, value)
    return record


class TestRequestDetailsFilter(SimpleTestCase):
    def setUp(self):
        self.request = RequestFactory().post("/preprod/collateral/?marker=1")

    def test_djangos_request_line_keeps_only_the_reason(self):
        record = _record(
            "django.request",
            "%s: %s",
            ("Service Unavailable", "/preprod/collateral/"),
            request=self.request,
            status_code=503,
        )
        self.assertTrue(RequestDetailsFilter().filter(record))
        self.assertEqual(record.getMessage(), "Service Unavailable")
        self.assertFalse(hasattr(record, "request"))
        out = JsonFormatter().format(record)
        self.assertNotIn("collateral", out)
        self.assertNotIn("marker", out)
        self.assertEqual(json.loads(out)["status_code"], 503)

    def test_a_security_record_loses_its_request_object_only(self):
        record = _record(
            "django.security.DisallowedHost",
            "Invalid HTTP_HOST header: %r.",
            ("evil.example",),
            request=self.request,
        )
        RequestDetailsFilter().filter(record)
        self.assertEqual(record.getMessage(), "Invalid HTTP_HOST header: 'evil.example'.")
        self.assertNotIn("marker", JsonFormatter().format(record))

    def test_other_records_are_untouched(self):
        record = _record("api", "%s: %s", ("a", "b"))
        RequestDetailsFilter().filter(record)
        self.assertEqual(record.getMessage(), "a: b")

    def test_every_handler_carries_the_filter(self):
        for to_console in (True, False):
            config = build_logging_config(
                log_level="INFO",
                log_file="/tmp/unused.log",
                log_format="json",
                log_to_console=to_console,
            )
            for handler in config["handlers"].values():
                self.assertIn("request_details", handler["filters"])
            self.assertEqual(
                config["filters"]["request_details"]["()"],
                "api.log_format.RequestDetailsFilter",
            )


@override_settings(ALLOWED_HOSTS=["testserver"])
class TestNoPathInRealErrors(TestCase):
    def test_an_unhandled_error_logs_no_path_or_query(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(RequestDetailsFilter())
        handler.setFormatter(JsonFormatter())
        django_request = logging.getLogger("django.request")
        api = logging.getLogger("api")
        django_request.addHandler(handler)
        api.addHandler(handler)
        client = APIClient()
        client.raise_request_exception = False
        try:
            with patch("api.views.issue_witness", side_effect=RuntimeError("boom")):
                response = client.post(
                    "/preprod/collateral/?marker=1",
                    {"tx": "00"},
                    format="json",
                    REMOTE_ADDR="198.51.100.77",
                )
        finally:
            django_request.removeHandler(handler)
            api.removeHandler(handler)
        self.assertEqual(response.status_code, 500)
        out = stream.getvalue()
        self.assertIn("Internal Server Error", out)
        self.assertIn("Unhandled server error", out)
        # The traceback names this repository's files, so look for the
        # request's own path rather than the word "collateral".
        for leaked in ("/preprod/", "marker", "198.51.100.77", "WSGIRequest"):
            self.assertNotIn(leaked, out)

    def test_the_server_error_handler_logs_no_path(self):
        request = RequestFactory().get("/a-path-the-caller-chose")
        with self.assertLogs("api", level="ERROR") as captured:
            custom_server_error(request)
        self.assertEqual(
            [record.getMessage() for record in captured.records], ["Unhandled server error"]
        )

    def test_an_unknown_environment_is_not_repeated(self):
        with self.assertLogs("api", level="DEBUG") as captured:
            response = APIClient().post(
                "/a-segment-the-caller-chose/collateral/", {"tx": "00"}, format="json"
            )
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("a-segment-the-caller-chose", "\n".join(captured.output))


class TestNoAccessLog(SimpleTestCase):
    """gunicorn's access log writes each request's remote host and request
    line. Neither the image nor the self-hosted unit may turn it on."""

    def test_neither_gunicorn_command_writes_an_access_log(self):
        for name in ("Dockerfile", "deploy/collateral-provider.service"):
            path = REPO_ROOT / name
            if not path.exists():
                self.skipTest(f"{name} is not in this checkout")
            with self.subTest(name):
                text = path.read_text(encoding="utf-8")
                self.assertIn("--error-logfile", text)
                commands = [
                    line for line in text.splitlines() if not line.lstrip().startswith("#")
                ]
                self.assertNotIn("access-log", "\n".join(commands))
