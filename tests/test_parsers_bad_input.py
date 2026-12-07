"""One damaged line must be skipped, not abort the whole parse."""

from chronicle.parsers import (
    parse_access_log,
    parse_auth_log,
    parse_bash_history,
    parse_bodyfile,
    parse_windows_events,
)


def test_windows_bad_timestamp_and_non_object_are_skipped():
    lines = [
        '{"EventID":1102,"TimeCreated":"not-a-date","Computer":"A"}',
        '[1, 2]',
        '{"EventID":1102,"Computer":"A"}',
        '{"EventID":1102,"TimeCreated":"2026-01-01T00:00:00Z","Computer":"A"}',
    ]
    events = list(parse_windows_events(lines))
    assert [e.action for e in events] == ["audit_log_cleared"]


def test_access_log_bad_timestamp_is_skipped():
    lines = [
        '1.1.1.1 - - [99/Foo/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5',
        '2.2.2.2 - - [01/Jan/2026:00:00:00 +0000] "GET /ok HTTP/1.1" 200 5',
    ]
    events = list(parse_access_log(lines))
    assert [e.src_ip for e in events] == ["2.2.2.2"]


def test_auth_log_impossible_date_is_skipped():
    lines = [
        "Feb 30 10:00:00 h sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
        "Feb 28 10:00:00 h sshd[2]: Failed password for root from 5.6.7.8 port 22 ssh2",
    ]
    events = list(parse_auth_log(lines, 2026))
    assert [e.src_ip for e in events] == ["5.6.7.8"]


def test_bodyfile_huge_epoch_is_skipped_but_valid_times_kept():
    lines = ["0|/x|1|m|0|0|1|99999999999999999|1700000000|0|0"]
    events = list(parse_bodyfile(lines, "h"))
    assert [e.action for e in events] == ["file_modified"]


def test_bash_history_huge_epoch_is_skipped():
    lines = ["#99999999999999999", "ls", "#1700000000", "whoami"]
    events = list(parse_bash_history(lines, "h", "u"))
    assert [e.description for e in events] == ["whoami"]
