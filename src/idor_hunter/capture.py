"""Inspect metadata in a local HTTP capture without exposing its contents."""

import re

from idor_hunter.files import InputError

_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"}
_VERSIONS = {"HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/2.0", "HTTP/3", "HTTP/3.0"}
_STATUS = re.compile(r"[2-5][0-9]{2}")


def inspect_http(text: str, response: bool) -> dict:
    # Normalize only line boundaries. Report no copied headers, targets or bodies.
    head, _, body = text.replace("\r\n", "\n").partition("\n\n")
    lines = head.split("\n")
    start = lines[0].split(maxsplit=2)
    if response:
        if len(start) < 2 or start[0] not in _VERSIONS or _STATUS.fullmatch(start[1]) is None:
            raise InputError("expected a final HTTP response start line")
        metadata = {"version": start[0], "status": int(start[1])}
    else:
        if len(start) != 3 or start[0] not in _METHODS or start[2] not in _VERSIONS:
            raise InputError("expected an HTTP request start line")
        metadata = {"version": start[2], "method": start[0]}
    media = []
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator and name.lower() == "content-type":
            media.append(value.split(";", 1)[0].strip().lower())
    if len(media) > 1:
        raise InputError("capture contains duplicate Content-Type headers")
    content_type = next(iter(media), "")
    body_type = "empty"
    if body:
        body_type = (
            "json"
            if content_type == "application/json"
            or (content_type.startswith("application/") and content_type.endswith("+json"))
            else "other"
        )
    return {**metadata, "body_type": body_type}
