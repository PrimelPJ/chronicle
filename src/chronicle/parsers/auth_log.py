"""Linux auth.log / secure parser (sshd, sudo, useradd, usermod).

Traditional syslog lines carry no year, so the caller passes the year of the first line.
If the month drops back by more than half a year (Dec to Jan) the log has crossed
a new year, and later lines are placed in the following year.

Newer rsyslog setups (Debian 12, Ubuntu 24.04) write an ISO 8601 timestamp instead,
for example ``2026-03-01T12:00:00.123456+00:00``. Those carry their own year and time
zone, so the year argument and the year roll-over logic do not apply to them.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Iterable, Iterator

from chronicle.timeline import TimelineEvent

SYSLOG = re.compile(
    r"^(?:(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
    r"|(?P<ts>\w{3}\s+\d{1,2} \d{2}:\d{2}:\d{2})) (?P<host>\S+) (?P<proc>[\w\-/.]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$"
)

# sshd logs usernames as typed, so they can hold spaces. The user group is greedy and the
# address must be followed by "port N", so the last "from <ip> port N" (the real one) wins.
# Each rule only applies to lines written by the programs that really log that message.
# Without this, text a user controls (a sudo command, a logger call) could pose as an ssh event.
SSHD = frozenset({"sshd", "sshd-session"})
ACCOUNT_TOOLS = frozenset({"useradd", "adduser", "usermod", "gpasswd", "groupmod"})

RULES = [
    ("ssh_login_failed", SSHD, re.compile(r"Failed (?P<method>[\w\-/]+) for (?:invalid user )?(?P<user>.+) from (?P<ip>[\d.:a-fA-F]+) port \d+")),
    ("ssh_invalid_user", SSHD, re.compile(r"Invalid user (?P<user>.+) from (?P<ip>[\d.:a-fA-F]+) port \d+")),
    ("ssh_login_success", SSHD, re.compile(r"Accepted (?P<method>[\w\-/]+) for (?P<user>.+) from (?P<ip>[\d.:a-fA-F]+) port \d+")),
    ("sudo_command", frozenset({"sudo"}), re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")),
    ("account_created", ACCOUNT_TOOLS, re.compile(r"new user: name=(?P<user>[^,\s]+)")),
    ("group_membership_added", ACCOUNT_TOOLS, re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")),
]


MONTHS = {name: number for number, name in enumerate(
    ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
)}


def _parse_iso(value: str) -> datetime:
    """Parse an rsyslog ISO 8601 timestamp, including a "Z" suffix and any fraction length."""
    match = ISO_PARTS.match(value)
    fraction = match["fraction"] or ""
    zone = match["zone"] or ""
    if zone == "Z":
        zone = "+00:00"
    elif zone and ":" not in zone:
        zone = f"{zone[:3]}:{zone[3:]}"
    micro = f".{fraction[:6].ljust(6, '0')}" if fraction else ""
    return datetime.fromisoformat(f"{match['base']}{micro}{zone}")


ISO_PARTS = re.compile(r"^(?P<base>[^.,Z+]+?)(?:[.,](?P<fraction>\d+))?(?P<zone>Z|[+-]\d{2}:?\d{2})?$")


def parse_auth_log(lines: Iterable[str], year: int, artifact: str = "auth.log") -> Iterator[TimelineEvent]:
    previous_month = 0
    for line in lines:
        match = SYSLOG.match(line.rstrip("\n"))
        if not match:
            continue
        iso_time = None
        if match["iso"]:
            try:
                iso_time = _parse_iso(match["iso"])
            except ValueError:
                continue  # impossible date or time: skip the line
        else:
            month = MONTHS.get(match["ts"][:3], 0)
            if not month:
                continue  # not a real month name, so the line cannot be placed or used to track the year
            if previous_month - month > 6:
                year += 1  # December followed by January: the log crossed a new year
            previous_month = month
        msg = match["msg"]
        for action, programs, pattern in RULES:
            if match["proc"] not in programs:
                continue
            found = pattern.search(msg)
            if not found:
                continue
            groups = found.groupdict()
            ts = iso_time
            if ts is None:
                try:
                    ts = datetime.strptime(f"{year} {' '.join(match['ts'].split())}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    break  # impossible date such as Feb 30: skip the line
            yield TimelineEvent(
                timestamp=ts,
                source="auth",
                host=match["host"],
                action=action,
                description=msg.strip(),
                actor=groups.get("user", ""),
                src_ip=groups.get("ip", ""),
                artifact=artifact,
                extra={**{k: v for k, v in groups.items() if k not in ("user", "ip")}, "pid": match["pid"] or ""},
            )
            break
