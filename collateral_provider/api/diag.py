"""TEMPORARY: a token-gated echo of the addresses this request arrived with.

It exists only to measure what App Platform's ingress delivers to the
container (docs/DEPLOY.md, "Which address the service sees"). Remove this
module, its route, its setting, its tests and the CLIENT_IP_DIAG_TOKEN
variable once the measurement is done.

Every response is a 404 unless CLIENT_IP_DIAG_TOKEN holds at least 32
characters and the request is a GET carrying ``Authorization: Bearer
<token>``. It reports the caller's own request and nothing else, stores
nothing, logs nothing, and is ``no-store``. Values are returned raw, exactly as
WSGI holds them: gunicorn joins a repeated header with ``,``, which is how a
duplicate shows up here.
"""

import hmac

from django.conf import settings
from django.http import JsonResponse

from .views import _client_ip

MIN_TOKEN_LENGTH = 32
HEADERS = (
    "do-connecting-ip",
    "x-forwarded-for",
    "cf-connecting-ip",
    "cf-connecting-ipv6",
    "x-real-ip",
)


def _authorized(request) -> bool:
    token = settings.CLIENT_IP_DIAG_TOKEN
    if len(token) < MIN_TOKEN_LENGTH or request.method != "GET":
        return False
    supplied = request.META.get("HTTP_AUTHORIZATION", "")
    return hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode())


def client_ip_diag_view(request):
    if not _authorized(request):
        response = JsonResponse({"detail": "Not Found"}, status=404)
    else:
        meta = request.META
        response = JsonResponse(
            {
                "peer": meta.get("REMOTE_ADDR"),
                **{name: meta.get("HTTP_" + name.upper().replace("-", "_")) for name in HEADERS},
                "resolved": _client_ip(request),
            }
        )
    response["Cache-Control"] = "no-store"
    return response
