"""Shared, stateless sign-in browser responses and terminal formatting helpers."""

from __future__ import annotations

from datetime import datetime
import re
import time

SIGNIN_TIMEOUT_SECONDS = 600
COPY_LINK_HINT = "Copy this link into the browser you want to use. A click opens your default browser."
OPENER_FALLBACK_LINE = "Could not open a browser. Copy the link above into the browser you want to use."
ATTEMPT_CANCELLED_LINE = (
    "A browser sign-in attempt was cancelled. Open the link in another browser to continue, or press Ctrl-C to stop."
)
PAGE_RECEIVED = "Authorization received. Return to the oc-sandbox terminal to confirm sign-in.\n"
PAGE_CANCELLED = (
    "Sign-in was cancelled in this tab. Return to the oc-sandbox terminal or finish in another browser.\n"
)
PAGE_EXPIRED = (
    "This sign-in link is no longer in use. The oc-sandbox terminal shows whether you are signed in. "
    "To start again, run the sign-in command again in the terminal.\n"
)

_ASCII_TZ = re.compile(r"[A-Za-z0-9:+-]{1,12}")
_CLEAN_LOCATION = re.compile(r"/[A-Za-z0-9/_.-]{1,128}")
_PREFETCH_SPLIT = re.compile(r"[,;\s]+")
_SECURITY_HEADERS = (
    "Cache-Control: no-store\r\n"
    "Referrer-Policy: no-referrer\r\n"
    "Content-Security-Policy: default-src 'none'\r\n"
    "X-Content-Type-Options: nosniff\r\n"
)


def _ascii_local_tz(moment: datetime) -> str:
    name = moment.tzname() or ""
    if name.isascii() and _ASCII_TZ.fullmatch(name) is not None:
        return name
    offset = moment.strftime("%z")
    if len(offset) == 5 and offset[0] in "+-" and offset[1:].isdigit():
        return f"UTC{offset[:3]}:{offset[3:]}"
    return "UTC"


def format_signin_window(seconds: int, *, now: float | None = None) -> str:
    """Return a 7-bit ASCII local-time expiry hint for a sign-in link."""
    base = time.time() if now is None else float(now)
    end = datetime.fromtimestamp(base + max(1, int(seconds))).astimezone()
    minutes = max(1, (int(seconds) + 59) // 60)
    unit = "minute" if minutes == 1 else "minutes"
    return f"Valid for {minutes} {unit} (until {end.strftime('%H:%M')} {_ascii_local_tz(end)})."


def format_link_opened(*, now: float | None = None) -> str:
    """Return a 7-bit ASCII local-time open notice using strictly host clock data."""
    current = datetime.fromtimestamp(time.time() if now is None else float(now)).astimezone()
    return f"Link opened at {current.strftime('%H:%M:%S')} {_ascii_local_tz(current)}. Finish the sign-in in that browser."


def plain_page_response(status: str, body: str) -> bytes:
    """Build a static plain-text HTTP/1.1 browser page with strict no-cache security headers."""
    if not status.isascii() or "\r" in status or "\n" in status:
        raise ValueError("invalid HTTP status")
    payload = body.encode("utf-8")
    header = (
        f"HTTP/1.1 {status}\r\n"
        f"{_SECURITY_HEADERS}"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "Connection: close\r\n"
        f"Content-Length: {len(payload)}\r\n\r\n"
    ).encode("ascii")
    return header + payload


def clean_redirect_response(location: str) -> bytes:
    """Build a query-free relative 303 See Other response that strips callback parameters."""
    if (
        type(location) is not str
        or not location.isascii()
        or _CLEAN_LOCATION.fullmatch(location) is None
        or ".." in location
        or "//" in location
    ):
        raise ValueError("invalid redirect location")
    return (
        "HTTP/1.1 303 See Other\r\n"
        f"Location: {location}\r\n"
        f"{_SECURITY_HEADERS}"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")


def is_prefetch_request(headers) -> bool:
    """Return True iff any Sec-Purpose, Purpose, or X-Moz header marks a prefetch/prerender."""
    if headers is None:
        return False
    get_all = getattr(headers, "get_all", None)
    if not callable(get_all):
        return False
    for name in ("Sec-Purpose", "Purpose", "X-Moz"):
        values = get_all(name) or ()
        for raw in values:
            if not isinstance(raw, str):
                continue
            tokens = {tok for tok in _PREFETCH_SPLIT.split(raw.lower()) if tok}
            if "prefetch" in tokens or "prerender" in tokens:
                return True
    return False
