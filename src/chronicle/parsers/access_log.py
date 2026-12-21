"""Apache / nginx combined log format parser."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable, Iterator

from chronicle.timeline import TimelineEvent

COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)


# A normal request line. Anything else (binary junk, "-", odd methods) is kept as raw text.
REQUEST = re.compile(r"^(?P<method>[A-Za-z][\w-]*) (?P<path>\S+)(?: .*)?$")


def parse_access_log(lines: Iterable[str], host: str = "web", artifact: str = "access.log") -> Iterator[TimelineEvent]:
    for line in lines:
        match = COMBINED.match(line.strip())
        if not match:
            continue
        try:
            timestamp = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue  # a damaged timestamp must not abort the whole parse
        status = int(match["status"])
        request = match["request"]
        parts = REQUEST.match(request)
        method = parts["method"] if parts else ""
        path = parts["path"] if parts else request
        summary = f"{method} {path}" if parts else request
        yield TimelineEvent(
            timestamp=timestamp,
            source="web",
            host=host,
            action="http_error" if status >= 400 else "http_request",
            description=f"{summary} -> {status}",
            actor="" if match["user"] == "-" else match["user"],
            src_ip=match["ip"],
            artifact=artifact,
            extra={
                "method": method,
                "path": path,
                "status": status,
                "user_agent": match["agent"] or "",
            },
        )
