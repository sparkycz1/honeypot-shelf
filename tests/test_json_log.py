"""`app.ssh.json_log`: the real shell command run on real files, the way a
honeypot would run it."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from app.ssh import json_log
from app.ssh.json_log import JsonLogPoll, build_read_command, parse_read_output

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="needs a GNU userland")


def _poll(path: Path, offset: int = 0, inode: str | None = None) -> JsonLogPoll:
    command = build_read_command(path=str(path), offset=offset, inode=inode)
    done = subprocess.run(["sh", "-c", command], capture_output=True, check=True)  # noqa: S603, S607
    return parse_read_output(done.stdout)


def _numbers(poll: JsonLogPoll) -> list[int]:
    return [event["n"] for event in poll.events]


def _lines(*numbers: int) -> str:
    return "".join(json.dumps({"n": n, "text": "é\n"}, ensure_ascii=False) + "\n" for n in numbers)


def test_only_what_is_new_is_read_and_an_unfinished_line_waits(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text(_lines(1, 2) + '{"n": 3', encoding="utf-8")
    first = _poll(log)
    assert _numbers(first) == [1, 2] and not first.more and first.readable
    with log.open("a", encoding="utf-8") as file:
        file.write(', "text": ""}\nnot json\n[1]\n' + _lines(4))
    second = _poll(log, first.offset or 0, first.inode)
    assert _numbers(second) == [3, 4]
    third = _poll(log, second.offset or 0, second.inode)
    assert (third.events, third.offset, third.more) == ([], second.offset, False)


def test_the_rest_of_a_rotated_log_comes_before_the_new_one(tmp_path: Path) -> None:
    log = tmp_path / "it's cowrie.json"
    log.write_text(_lines(1), encoding="utf-8")
    first = _poll(log)
    with log.open("a", encoding="utf-8") as file:
        file.write(_lines(2))
    log.rename(tmp_path / "cowrie.json.2026-12-30")
    log.write_text(_lines(3), encoding="utf-8")

    rest = _poll(log, first.offset or 0, first.inode)
    assert _numbers(rest) == [2] and rest.offset == 0 and rest.more
    assert _numbers(_poll(log, 0, rest.inode)) == [3]


def test_whole_days_between_two_polls_are_read_in_order(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text(_lines(1), encoding="utf-8")
    first = _poll(log)
    for number, day in ((2, "2026-12-29"), (3, "2026-12-30")):
        rotated = tmp_path / f"cowrie.json.{day}"
        log.rename(rotated)
        os.utime(rotated, (number * 1000, number * 1000))
        log.write_text(_lines(number), encoding="utf-8")
    (tmp_path / "cowrie.json.2026-12-28.gz").write_bytes(b"packed")
    (tmp_path / "cowrie.log").write_text("another log", encoding="utf-8")
    seen: list[int] = []
    part = _poll(log, first.offset or 0, first.inode)
    for _round in range(5):
        seen += _numbers(part)
        if not part.more:
            break
        part = _poll(log, part.offset or 0, part.inode)
    assert seen == [2, 3] and not part.more


def test_a_rotated_log_read_to_its_end_or_gone_is_skipped(tmp_path: Path) -> None:
    log = tmp_path / "cowrie.json"
    log.write_text(_lines(1, 2), encoding="utf-8")
    first = _poll(log)
    log.rename(tmp_path / "old")
    log.write_text(_lines(3), encoding="utf-8")
    done = _poll(log, first.offset or 0, first.inode)
    assert not done.events and done.more
    assert _numbers(_poll(log, done.offset or 0, done.inode)) == [3]
    (tmp_path / "old").unlink()
    assert _numbers(_poll(log, first.offset or 0, first.inode)) == [3]


def test_a_truncated_log_is_read_from_its_beginning(tmp_path: Path) -> None:
    log = tmp_path / "dionaea.json"
    log.write_text(_lines(1, 2, 3), encoding="utf-8")
    first = _poll(log)
    with log.open("w", encoding="utf-8") as file:
        file.write(_lines(9))
    assert _numbers(_poll(log, first.offset or 0, first.inode)) == [9]


def test_a_large_log_comes_in_parts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(json_log, "MAX_BYTES", 100)
    log = tmp_path / "cowrie.json"
    # The seventh is longer than a part: skipped, the ones after it are not.
    log.write_text(
        _lines(*range(6)) + json.dumps({"n": 6, "x": "y" * 350}) + "\n" + _lines(7, 8),
        encoding="utf-8",
    )
    seen: list[int] = []
    part = _poll(log)
    rounds = 1
    while part.more:
        seen += _numbers(part)
        part = _poll(log, part.offset or 0, part.inode)
        rounds += 1
        assert rounds < 30
    assert seen + _numbers(part) == [0, 1, 2, 3, 4, 5, 7, 8]


@pytest.mark.parametrize("make", ["nothing", "directory", "forbidden"])
def test_a_log_that_cannot_be_read_says_so(tmp_path: Path, make: str) -> None:
    log = tmp_path / "cowrie.json"
    if make == "directory":
        log.mkdir()
    elif make == "forbidden":
        if os.geteuid() == 0:
            pytest.skip("root reads everything")
        log.write_text(_lines(1), encoding="utf-8")
        log.chmod(0)
    poll = _poll(log)
    assert not poll.readable and poll.offset is None and not poll.events


def test_a_read_cut_off_half_way_is_repeated() -> None:
    poll = parse_read_output(b'{"n": 1}\n{"n": 2}\n')
    assert poll.offset is None and poll.readable and not poll.events


def test_numbers_postgresql_cannot_store_become_nothing() -> None:
    line = b'{"a": NaN, "b": 1e999, "c": -Infinity, "d": 1.5}\n'
    poll = parse_read_output(line + b"\n===READ=== 0 49 1 1\n")
    assert poll.events == [{"a": None, "b": None, "c": None, "d": 1.5}]


def test_half_of_a_surrogate_pair_does_not_break_the_page_that_shows_it() -> None:
    line = b'{"input": "\\ud83d\\ude00 \\uD800x"}\n'
    poll = parse_read_output(line + b"\n===READ=== 0 32 1 1\n")
    assert poll.events == [{"input": "\U0001f600 ?x"}]


def test_the_path_and_a_strange_inode_never_reach_the_shell() -> None:
    command = build_read_command(path="/x'; reboot; '", offset=0, inode="1; reboot")
    assert "1; reboot" not in command
    assert """'/x'"'"'; reboot; '"'"''""" in command
