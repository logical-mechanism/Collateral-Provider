import logging
import re
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from io import BytesIO

from django.conf import settings
from django.http import JsonResponse
from django.utils.cache import patch_cache_control

from api import geo
from api.metrics import http_request_duration_seconds, http_requests_total

logger = logging.getLogger("api")

# Default "-" is what shows up in logs emitted outside any request (startup,
# management commands, ad-hoc shell). Real request IDs are 12 hex chars.
_request_id: ContextVar[str] = ContextVar("request_id", default="-")

# Request IDs are reflected in a response header and appear in every log
# record. Restrict client-supplied values to a conservative ASCII alphabet so
# they cannot inject control characters or structured-log delimiters. This
# still accepts UUIDs, W3C traceparent values, and the common ``service:id`` /
# ``service.id`` forms.
_SAFE_REQUEST_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]*", re.ASCII)


def get_request_id() -> str:
    """Return the current request's ID, or "-" if called outside a request."""
    return _request_id.get()


@contextmanager
def outside_request():
    """Log as if outside any request, with "-" for the request ID.

    For lines that describe no single request, such as the day's count of
    refusals: stamped with the request that happened to trigger them, they
    would tie that request to the line."""
    token = _request_id.set("-")
    try:
        yield
    finally:
        _request_id.reset(token)


class RequestIDMiddleware:
    """Tag every request with an X-Request-ID for log correlation.

    If the client supplies a safe X-Request-ID we honor it (so they can grep
    the same id across our logs and theirs). Otherwise we mint one. The id is
    stored in a contextvar so the logging filter can pick it up from any code
    path the request touches.
    """

    HEADER = "HTTP_X_REQUEST_ID"
    RESPONSE_HEADER = "X-Request-ID"
    MAX_INCOMING_LEN = 64

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        incoming = request.META.get(self.HEADER, "").strip()
        # Never truncate an invalid/overlong value into something that might
        # collide with a legitimate caller's ID. Mint a fresh local ID.
        incoming_is_safe = (
            len(incoming) <= self.MAX_INCOMING_LEN
            and _SAFE_REQUEST_ID_RE.fullmatch(incoming) is not None
        )
        rid = incoming if incoming_is_safe else uuid.uuid4().hex[:12]
        token = _request_id.set(rid)
        try:
            response = self.get_response(request)
            response[self.RESPONSE_HEADER] = rid
            return response
        finally:
            _request_id.reset(token)


class RequestIDLogFilter(logging.Filter):
    """Inject the current request id onto every log record so the configured
    formatter can include it."""

    def filter(self, record):
        record.request_id = get_request_id()
        return True


# Pattern for the only path we care to measure. Other paths (/, /healthz,
# /known_hosts/, /api/docs/) are either trivial or scraped infrequently.
COLLATERAL_PATH_RE = re.compile(r"^/(?P<env>[^/]+)/collateral/?$")

# The paths answered wherever the caller is: the platform's probes and the
# operator's scraper must keep working.
GEO_EXEMPT_PATH_RE = re.compile(r"^/(?:healthz|livez|metrics)/?$")

# The 503 for a request whose caller could not be identified (see
# ``api.views._resolve_client``).
CLIENT_ADDRESS_DETAIL = "Client Address Unavailable"


class GeoBlockMiddleware:
    """Answer 451 to the places this service isn't offered in (``api.geo``).

    Sits before ``RequestBodyLimitMiddleware`` and the view, so a refused
    request's body is never read, DRF's throttle never counts it, and the ban
    list never sees it. Every path is refused except ``GEO_EXEMPT_PATH_RE``.
    CORS headers are still added (``CorsMiddleware`` is outermost), so a
    browser-based wallet can read why it was refused.

    Nothing about a refused request is logged: not its address, not its
    place. ``api.geo`` keeps only the day's count per place and writes it as
    one line after the day ends.

    A request whose caller could not be identified gets a 503 instead, on the
    same paths: with ``CLIENT_IP_HEADER`` set, letting it through would judge
    the platform's router rather than the caller. Its log line names only
    which check failed. Both refusals are ``Cache-Control: no-store``.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        with outside_request():
            geo.flush_if_new_day()
        if GEO_EXEMPT_PATH_RE.match(request.path):
            return self.get_response(request)

        # Imported here because views imports this module (for
        # COLLATERAL_PATH_RE). The same identity the throttle, bans and the
        # /metrics allowlist use.
        from api.views import _resolve_client

        client = _resolve_client(request)
        if client.problem is not None:
            logger.warning("Client address unavailable: %s", client.problem)
            response = JsonResponse({"detail": CLIENT_ADDRESS_DETAIL}, status=503)
            response["Cache-Control"] = "no-store"
            return response
        place = geo.place_of(client.ip)
        if place is None:
            return self.get_response(request)
        with outside_request():
            geo.record_refusal(place)
        response = JsonResponse({"detail": geo.REFUSAL_DETAIL}, status=451)
        response["Retry-After"] = str(geo.RETRY_AFTER_SECONDS)
        response["Cache-Control"] = "no-store"
        return response


class NoSharedCacheMiddleware:
    """Keep every response out of shared caches.

    App Platform's edge is a Cloudflare CDN, which serves a cached response
    without asking this service, so the 451 would never see the caller. Every
    answer here depends on who is asking, so none may be stored there: a
    response with no ``Cache-Control`` becomes ``no-store``, and one marked
    ``public`` (WhiteNoise's static files) becomes ``private``, which a
    browser may still cache. Outermost, so it sees every response, CORS
    preflights included.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        directives = {
            part.split("=", 1)[0].strip().lower()
            for part in response.get("Cache-Control", "").split(",")
            if part.strip()
        }
        if not directives:
            response["Cache-Control"] = "no-store"
        elif not directives & {"private", "no-store"}:
            patch_cache_control(response, private=True)
        return response


class RequestBodyLimitMiddleware:
    """Enforce the collateral request cap before DRF parses JSON.

    Django's ``DATA_UPLOAD_MAX_MEMORY_SIZE`` does not reliably stop streaming
    parsers before the view, and a missing transfer ``Content-Length`` must not
    turn that setting into a bypass. Read at most ``limit + 1`` bytes, reject
    overflow, then replay the bounded bytes to DRF.

    A request with no ``Content-Length`` is answered with 411 rather than
    being processed. Django bounds ``request`` by that header — with no header
    the stream yields nothing — so a chunked body would otherwise reach the
    serializer empty and the caller would be told "Missing required field:
    'tx'" for a request they sent correctly. Naming the real problem is worth
    more to an integrator than a misleading 400. The shipped nginx sets
    ``proxy_request_buffering on``, so it buffers a chunked client request and
    forwards it with a length; only direct-to-gunicorn callers see this.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method != "POST" or not COLLATERAL_PATH_RE.match(request.path):
            return self.get_response(request)

        limit = settings.DATA_UPLOAD_MAX_MEMORY_SIZE
        raw_length = request.META.get("CONTENT_LENGTH")
        if not raw_length:
            return JsonResponse(
                {"detail": "Content-Length Header Is Required"},
                status=411,
            )
        try:
            content_length = int(raw_length)
        except (TypeError, ValueError):
            return JsonResponse({"detail": "Invalid Content-Length"}, status=400)
        if content_length < 0:
            return JsonResponse({"detail": "Invalid Content-Length"}, status=400)
        if content_length > limit:
            return JsonResponse({"detail": "Request Body Too Large"}, status=413)

        body = request.read(limit + 1)
        if len(body) > limit:
            return JsonResponse({"detail": "Request Body Too Large"}, status=413)

        # ``request.read`` marks the original stream consumed. Preserve the
        # bounded body and replace the stream so DRF sees the request normally.
        request._body = body
        request._stream = BytesIO(body)
        return self.get_response(request)


class MetricsMiddleware:
    """Count and time requests to the /<env>/collateral/ endpoint.

    Deliberately scoped: we don't want a label per URL path or per IP
    (cardinality + privacy). Other endpoints rely on Koios-specific metrics
    in api/metrics.py or aren't worth observing.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        match = COLLATERAL_PATH_RE.match(request.path)
        if not match:
            return self.get_response(request)

        requested_env = match.group("env")
        # Route values are attacker-controlled. Label only configured
        # environments and coalesce every invalid value into one bounded
        # series, otherwise /foo/collateral, /bar/collateral, ... grows the
        # Prometheus registry without limit.
        env = requested_env if requested_env in settings.ENVIRONMENTS else "unknown"
        started = time.monotonic()
        response = self.get_response(request)
        http_request_duration_seconds.labels(environment=env).observe(
            time.monotonic() - started
        )
        http_requests_total.labels(
            environment=env,
            status=str(response.status_code),
        ).inc()
        return response
