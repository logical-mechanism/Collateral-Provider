"""The places this service isn't offered in: the countries and regions US
sanctions cover comprehensively (Cuba, Iran, North Korea, and Ukraine's
Crimea, Sevastopol, Donetsk and Luhansk).

A request from an address in one of them is answered 451 by
``api.middleware.GeoBlockMiddleware`` before the body is read, the throttle
counts it, or the ban list sees it. ``/healthz``, ``/livez`` and ``/metrics``
still answer.

The ranges are built in (``api/data/geo-blocked.txt``, made from DB-IP's free
databases by ``scripts/geo-blocked.py`` and refreshed monthly), so a lookup is
a binary search in memory: no request leaves the server, and nothing about the
address is kept. The list is the Seedelf data layer's, so the two services
refuse exactly the same ranges, and ``rs/src/geo-blocked.txt`` is the same
file for the Rust port.

Only a count of refusals per place, for the UTC day, is kept, and it is
written to the log once, as one line, after the day ends. gunicorn runs
several worker processes, so the count lives in one small JSON file
(``GEO_REFUSALS_PATH``) under an exclusive lock rather than in each process's
memory; that way the day's line is written once, with every worker's
refusals in it. A VPN or Tor exit is placed where it is, not where its user is.
"""

import bisect
import fcntl
import ipaddress
import itertools
import json
import logging
import os
import threading
from datetime import UTC, datetime
from functools import cache
from pathlib import Path

from django.conf import settings

logger = logging.getLogger("api")

BUNDLED_PATH = Path(__file__).resolve().parent / "data" / "geo-blocked.txt"

# The data layer's exact wording and wait, so the Seedelf Wallet reads both
# services' refusals the same way. Lowercase, unlike the Title Case error
# strings elsewhere, because it is that shared string.
REFUSAL_DETAIL = "not available in your region"
RETRY_AFTER_SECONDS = 3600

# Every place the list must cover. The tests check each has a range.
PLACES = ("CU", "IR", "KP", "UA-43", "UA-40", "UA-14", "UA-09")

_VERSION_PREFIX = "# version "


class Places:
    """A parsed list: sorted, non-overlapping ``(start, end, code)`` ranges
    per address family, as integers, and the month the list was made from."""

    def __init__(self, v4: list, v6: list, version: str):
        self._ranges = {4: v4, 6: v6}
        self._starts = {4: [start for start, _, _ in v4], 6: [start for start, _, _ in v6]}
        self.version = version

    @classmethod
    def parse(cls, text: str) -> "Places":
        """A list in ``geo-blocked.txt``'s form: ``# version YYYY-MM``, then one
        ``<start> <end> <code>`` a line, sorted, IPv4 then IPv6, no two
        overlapping. Other ``#`` lines are comments. Raises ``ValueError``."""
        ranges = {4: [], 6: []}
        version = ""
        for number, raw in enumerate(text.splitlines(), start=1):
            line = raw.strip()
            if line.startswith(_VERSION_PREFIX):
                version = line[len(_VERSION_PREFIX):].strip()
                continue
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            # ``ipaddress`` accepts an IPv6 zone (``fe80::1%eth0``); a range
            # boundary never has one, and the Rust parser refuses it too.
            if len(fields) != 3 or "%" in line:
                raise ValueError(f"line {number}: {line!r}")
            try:
                start = ipaddress.ip_address(fields[0])
                end = ipaddress.ip_address(fields[1])
            except ValueError:
                raise ValueError(f"line {number}: {line!r}") from None
            if start.version != end.version or start > end:
                raise ValueError(f"line {number}: {line!r}")
            ranges[start.version].append((int(start), int(end), fields[2]))
        if not version:
            raise ValueError("no `# version` line")
        for family in ranges.values():
            for before, after in itertools.pairwise(family):
                if after[0] <= before[1]:
                    raise ValueError("ranges out of order or overlapping")
        return cls(ranges[4], ranges[6], version)

    def place(self, ip) -> str | None:
        """The code of the place ``ip`` is in (``IR``, ``UA-43``, ...), if it's
        one this service isn't offered in. An IPv4 address written as IPv6
        (``::ffff:a.b.c.d``) is read as IPv4."""
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        value = int(ip)
        # The last range starting at or before ``ip`` is the only one that can
        # hold it.
        index = bisect.bisect_right(self._starts[ip.version], value) - 1
        if index < 0:
            return None
        _, end, code = self._ranges[ip.version][index]
        return code if value <= end else None

    def first_of(self, code: str):
        """An address in the first range of ``code``: for tests."""
        for version in (4, 6):
            for start, _, found in self._ranges[version]:
                if found == code:
                    return ipaddress.ip_address(start) if version == 4 else ipaddress.IPv6Address(start)
        return None

    def codes(self) -> set[str]:
        return {code for family in self._ranges.values() for _, _, code in family}

    def __len__(self) -> int:
        return len(self._ranges[4]) + len(self._ranges[6])


@cache
def bundled() -> Places:
    """The list this service ships with, parsed once per process.
    ``ApiConfig.ready`` calls it at start, so a bad list stops the process
    from booting rather than failing on the first request."""
    return Places.parse(BUNDLED_PATH.read_text(encoding="utf-8"))


def place_of(client_ip: str | None) -> str | None:
    """The refused place ``client_ip`` (as ``views._client_ip`` returns it)
    is in, or ``None``. An address that doesn't parse is never refused."""
    if not client_ip:
        return None
    try:
        ip = ipaddress.ip_address(client_ip)
    except ValueError:
        return None
    return bundled().place(ip)


# --- the day's count ---------------------------------------------------------

# The UTC day this process last made sure the stored count belongs to. Checked
# on every request so the file is opened once per process per day, not per
# request.
_seen_day: str | None = None
_seen_lock = threading.Lock()


def _utc_day() -> str:
    return datetime.now(UTC).date().isoformat()


def _counts_path() -> str:
    return settings.GEO_REFUSALS_PATH


def _roll(state: dict, today: str) -> dict:
    """Return ``state`` for ``today``. If it holds an earlier day's counts,
    write them as the one line for that day first, then start afresh."""
    day = state.get("day")
    counts = state.get("counts")
    if not isinstance(day, str) or not isinstance(counts, dict):
        return {"day": today, "counts": {}}
    if day == today:
        return state
    tally = ", ".join(
        f"{place} {count}"
        for place, count in sorted(counts.items())
        if isinstance(count, int) and count > 0
    )
    if tally:
        logger.info("Requests refused by place on %s: %s", day, tally)
    return {"day": today, "counts": {}}


def _update(path: str, change, *, create: bool) -> None:
    """Read, change and write the count file under an exclusive lock, which
    every worker process and thread takes in turn."""
    flags = os.O_RDWR | (os.O_CREAT if create else 0)
    if create:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "r+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        try:
            state = json.loads(handle.read() or "{}")
        except ValueError:
            state = {}
        if not isinstance(state, dict):
            state = {}
        state = change(state)
        handle.seek(0)
        handle.truncate()
        handle.write(json.dumps(state, sort_keys=True))


def flush_if_new_day(today: str | None = None) -> None:
    """Once per process per UTC day: if the stored count is an earlier day's,
    write its line and start today's. Called on every request, refused or
    not, so the line goes out with the first request after midnight (a health
    probe, in production) rather than giving away when a refusal arrived."""
    global _seen_day
    today = today or _utc_day()
    if _seen_day == today:
        return
    with _seen_lock:
        if _seen_day == today:
            return
        try:
            _update(_counts_path(), lambda state: _roll(state, today), create=False)
        except FileNotFoundError:
            pass  # Nothing refused since the file was last cleared.
        except OSError as exc:
            logger.warning("Refusal count unavailable: %s", exc.strerror)
        _seen_day = today


def record_refusal(place: str, today: str | None = None) -> None:
    """Add one to today's count for ``place``. Never raises: the request is
    refused whether or not the count could be kept."""
    today = today or _utc_day()

    def add(state: dict) -> dict:
        state = _roll(state, today)
        counts = state["counts"]
        previous = counts.get(place)
        counts[place] = (previous if isinstance(previous, int) else 0) + 1
        return state

    try:
        _update(_counts_path(), add, create=True)
    except OSError as exc:
        logger.warning("Refusal count unavailable: %s", exc.strerror)
