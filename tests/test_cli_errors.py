"""The command line should give a short message and exit code 1 for bad input, not a traceback."""

import pytest

from chronicle.cli import main


@pytest.fixture
def case_path(tmp_path):
    path = str(tmp_path / "case.json")
    assert main(["init", path, "--case-id", "IR-9"]) == 0
    return path


def test_unknown_evidence_id(case_path, capsys):
    assert main(["custody", case_path, "EV-999", "transfer", "--handler", "me"]) == 1
    err = capsys.readouterr().err
    assert err.startswith("chronicle: ")
    assert "EV-999" in err


def test_acquire_missing_file(case_path, tmp_path, capsys):
    missing = str(tmp_path / "nope.log")
    assert main(["acquire", case_path, missing, "--handler", "me"]) == 1
    assert "nope.log" in capsys.readouterr().err


def test_acquire_missing_file_does_not_change_the_case(case_path, tmp_path):
    before = open(case_path).read()
    main(["acquire", case_path, str(tmp_path / "nope.log"), "--handler", "me"])
    assert open(case_path).read() == before


def test_timeline_missing_log(tmp_path, capsys):
    assert main(["timeline", "--auth", str(tmp_path / "nope.log")]) == 1
    assert "nope.log" in capsys.readouterr().err


def test_bash_value_without_path(capsys):
    assert main(["timeline", "--bash", "alice"]) == 1
    assert "USER=PATH" in capsys.readouterr().err


def test_case_file_is_not_json(tmp_path, capsys):
    bad = tmp_path / "case.json"
    bad.write_text("not json")
    assert main(["verify", str(bad)]) == 1
    assert "case.json" in capsys.readouterr().err


def test_case_file_missing_fields(tmp_path, capsys):
    bad = tmp_path / "case.json"
    bad.write_text("{}")
    assert main(["verify", str(bad)]) == 1
    assert "case.json" in capsys.readouterr().err


def test_good_input_still_works(case_path, tmp_path, capsys):
    artifact = tmp_path / "a.log"
    artifact.write_text("x")
    assert main(["acquire", case_path, str(artifact), "--handler", "me"]) == 0
    assert main(["custody", case_path, "EV-001", "analyze", "--handler", "me"]) == 0
    assert main(["verify", case_path]) == 0
