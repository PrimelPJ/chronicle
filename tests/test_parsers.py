from datetime import datetime, timezone

from chronicle.parsers import (
    parse_access_log,
    parse_auth_log,
    parse_bash_history,
    parse_bodyfile,
    parse_windows_events,
)
from conftest import read_lines


def test_auth_log(samples):
    events = list(parse_auth_log(read_lines(samples / "auth.log"), year=2026))
    actions = [e.action for e in events]
    assert actions.count("ssh_login_failed") == 7
    assert actions.count("ssh_login_success") == 2
    assert "account_created" in actions
    assert actions.count("group_membership_added") == 1

    success = next(e for e in events if e.action == "ssh_login_success")
    assert success.actor == "deploy"
    assert success.src_ip == "203.0.113.45"
    assert success.host == "web01"
    assert success.timestamp == datetime(2026, 10, 14, 3, 19, 47)

    sudo = next(e for e in events if e.action == "sudo_command")
    assert sudo.extra["cmd"] == "/usr/sbin/useradd -m backup2"


def test_auth_log_single_digit_day():
    [event] = parse_auth_log(["Mar  3 10:00:00 db01 sshd[9]: Accepted password for root from 10.0.0.5 port 2 ssh2"], 2026)
    assert event.timestamp == datetime(2026, 3, 3, 10, 0, 0)


def test_auth_log_ignores_noise():
    lines = ["garbage", "Oct 14 03:19:47 web01 CRON[1]: pam_unix(cron:session): session closed for user root"]
    assert list(parse_auth_log(lines, 2026)) == []


def test_access_log(samples):
    events = list(parse_access_log(read_lines(samples / "access.log"), host="web01"))
    assert len(events) == 5
    assert sum(e.action == "http_error" for e in events) == 3
    authed = events[-1]
    assert authed.actor == "ops"
    assert authed.extra["user_agent"] == "curl/8.4.0"
    assert authed.timestamp.tzinfo is not None


def test_bash_history(samples):
    events = list(parse_bash_history(read_lines(samples / "bash_history_deploy"), host="web01", user="deploy"))
    assert [e.description for e in events][:2] == ["id", "uname -a"]
    assert events[0].timestamp == datetime(2026, 10, 14, 3, 20, 5, tzinfo=timezone.utc)


def test_bash_history_skips_untimestamped_commands():
    assert list(parse_bash_history(["ls", "pwd"], host="h", user="u")) == []


def test_bodyfile(samples):
    events = list(parse_bodyfile(read_lines(samples / "bodyfile.txt"), host="web01"))
    script = [e for e in events if e.extra["path"] == "/tmp/.x/update.sh"]
    assert {e.action for e in script} == {"file_accessed", "file_modified", "file_metadata_changed", "file_created"}
    crontab = [e for e in events if e.extra["path"].endswith("crontabs/deploy")]
    assert "file_accessed" not in {e.action for e in crontab}  # atime 0 is skipped


def test_windows_events(samples):
    events = list(parse_windows_events(read_lines(samples / "security_events.jsonl")))
    assert len(events) == 10  # 4634 logoff is not tracked
    first = events[0]
    assert first.action == "logon_failed"
    assert first.timestamp == datetime(2026, 10, 14, 3, 40, 2, 123456, tzinfo=timezone.utc)
    group_add = next(e for e in events if e.action == "group_membership_added")
    assert group_add.actor == "svc_backup"
    assert "Group=Administrators" in group_add.description
    cleared = next(e for e in events if e.action == "audit_log_cleared")
    assert cleared.actor == "jsmith"


def test_windows_events_skip_bad_lines():
    assert list(parse_windows_events(["not json", '{"EventID": "abc"}', ""])) == []


def test_auth_log_keyboard_interactive_pam():
    lines = [
        "Mar  3 10:00:00 h sshd[1]: Failed keyboard-interactive/pam for root from 1.2.3.4 port 22 ssh2",
        "Mar  3 10:00:01 h sshd[2]: Accepted keyboard-interactive/pam for root from 1.2.3.4 port 22 ssh2",
    ]
    failed, accepted = parse_auth_log(lines, 2026)
    assert (failed.action, failed.actor, failed.src_ip) == ("ssh_login_failed", "root", "1.2.3.4")
    assert (accepted.action, accepted.actor, accepted.src_ip) == ("ssh_login_success", "root", "1.2.3.4")
    assert accepted.extra["method"] == "keyboard-interactive/pam"


def test_auth_log_unrelated_accepted_lines_ignored():
    lines = [
        "Mar  3 10:00:00 h sshd[1]: Accepted connection from 1.2.3.4 port 22",
        "Mar  3 10:00:01 h sshd[2]: Failed to read the key file for root",
    ]
    assert list(parse_auth_log(lines, 2026)) == []


def test_auth_log_spanning_new_year_rolls_the_year_forward():
    lines = [
        "Dec 31 23:59:58 web01 sshd[10]: Failed password for root from 198.51.100.7 port 1 ssh2",
        "Jan  1 00:00:02 web01 sshd[11]: Failed password for root from 198.51.100.7 port 2 ssh2",
        "Jan  1 00:05:00 web01 sshd[12]: Accepted password for root from 198.51.100.7 port 3 ssh2",
    ]
    events = list(parse_auth_log(lines, 2026))
    assert [e.timestamp for e in events] == [
        datetime(2026, 12, 31, 23, 59, 58),
        datetime(2027, 1, 1, 0, 0, 2),
        datetime(2027, 1, 1, 0, 5, 0),
    ]


def test_auth_log_within_one_year_keeps_the_given_year():
    lines = [
        "Mar 10 10:00:05 web01 sshd[11]: Failed password for root from 198.51.100.7 port 2 ssh2",
        "Mar 10 10:00:04 web01 sshd[10]: Failed password for root from 198.51.100.7 port 1 ssh2",
        "Nov  2 08:00:00 web01 sshd[12]: Accepted password for root from 198.51.100.7 port 3 ssh2",
    ]
    # A line a second out of order, or a normal forward jump, is not a new year.
    assert {e.timestamp.year for e in parse_auth_log(lines, 2026)} == {2026}


def test_auth_log_text_inside_a_sudo_command_is_not_an_ssh_event():
    lines = [
        "Dec  1 10:00:00 web sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; "
        "COMMAND=/bin/echo Accepted password for root from 8.8.8.8",
    ]
    [event] = parse_auth_log(lines, 2026)
    assert event.action == "sudo_command"
    assert event.src_ip == ""


def test_auth_log_ssh_text_from_other_programs_is_ignored():
    lines = ["Dec  1 10:00:00 web logger: Failed password for root from 8.8.8.8 port 22 ssh2"]
    assert list(parse_auth_log(lines, 2026)) == []


def test_auth_log_username_with_spaces_is_parsed():
    lines = [
        "Dec 10 10:00:00 h sshd[1]: Failed password for invalid user foo bar from 203.0.113.9 port 4000 ssh2",
        "Dec 10 10:00:01 h sshd[2]: Invalid user foo bar from 203.0.113.9 port 4000",
        "Dec 10 10:00:02 h sshd[3]: Accepted password for jo smith from 203.0.113.9 port 4001 ssh2",
    ]
    failed, invalid, accepted = parse_auth_log(lines, 2026)
    assert (failed.action, failed.actor, failed.src_ip) == ("ssh_login_failed", "foo bar", "203.0.113.9")
    assert (invalid.action, invalid.actor, invalid.src_ip) == ("ssh_invalid_user", "foo bar", "203.0.113.9")
    assert (accepted.action, accepted.actor) == ("ssh_login_success", "jo smith")


def test_auth_log_username_cannot_fake_the_source_address():
    line = "Dec 10 10:00:00 h sshd[1]: Failed password for invalid user x from 10.0.0.1 port 1 y from 203.0.113.9 port 4000 ssh2"
    [event] = parse_auth_log([line], 2026)
    assert event.src_ip == "203.0.113.9"


def test_bodyfile_name_with_pipe_is_kept():
    line = "0|/tmp/a|b|1|r/rrw-r--r--|0|0|5|100|200|300|400"
    events = list(parse_bodyfile([line], host="web01"))
    assert {e.description for e in events} == {"[a] /tmp/a|b", "[m] /tmp/a|b", "[c] /tmp/a|b", "[b] /tmp/a|b"}
    assert all(e.extra["path"] == "/tmp/a|b" and e.extra["size"] == 5 for e in events)


def test_bodyfile_short_line_is_still_skipped():
    assert list(parse_bodyfile(["0|/tmp/a|1|r/r|0|0|5|100|200|300"], host="web01")) == []


def test_auth_log_line_with_an_unknown_month_does_not_shift_the_year():
    lines = [
        "Jul  4 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Xyz  4 10:00:01 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Jul  4 10:00:02 h sshd[2]: Failed password for root from 1.2.3.4 port 22 ssh2",
    ]
    events = list(parse_auth_log(lines, 2026))
    # The damaged line cannot be placed and is skipped. The others keep their year.
    assert [e.timestamp for e in events] == [datetime(2026, 7, 4, 10, 0, 0), datetime(2026, 7, 4, 10, 0, 2)]


def test_auth_log_iso_timestamps():
    lines = [
        "2026-03-01T12:00:00.123456+00:00 web01 sshd[10]: Failed password for root from 203.0.113.9 port 4000 ssh2",
        "2026-03-01T14:30:05+02:00 web01 sshd[11]: Accepted publickey for deploy from 203.0.113.9 port 4001 ssh2",
        "2026-03-01T12:00:09.5Z web01 CRON[1]: pam_unix(cron:session): session closed for user root",
    ]
    failed, accepted = parse_auth_log(lines, 1999)  # the year argument is ignored for ISO lines
    assert failed.action == "ssh_login_failed"
    assert failed.actor == "root"
    assert failed.src_ip == "203.0.113.9"
    assert failed.host == "web01"
    assert failed.timestamp == datetime(2026, 3, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)
    assert accepted.action == "ssh_login_success"
    assert accepted.timestamp.utcoffset().total_seconds() == 7200
