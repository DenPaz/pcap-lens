from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from pcap_backend import sandbox
from pcap_backend import tshark as ts
from pcap_backend.cancellation import CancelledError, CancelToken
from pcap_backend.tshark import (
    ConfigError,
    DissectionOptions,
    StreamResult,
    ToolError,
    ToolNotFoundError,
    Tshark,
    clean_stderr,
    find_tool,
)


def test_dissection_options_args() -> None:
    opts = DissectionOptions.from_params(
        lua=["/x/my dissector.lua"],
        decode_as=["tcp.port==8080,http", "udp.port:9999,dns"],
        prefs={"tcp.desegment_tcp_streams": False, "http.tcp.port": 8080},
    )
    assert opts.args() == [
        "-X", "lua_script:/x/my dissector.lua",
        "-d", "tcp.port==8080,http",
        "-d", "udp.port:9999,dns",
        "-o", "http.tcp.port:8080",
        "-o", "tcp.desegment_tcp_streams:FALSE",
    ]  # fmt: skip


@pytest.mark.parametrize(
    "rule", ["tcp.port==8080", "-X,foo", "tcp.port==80,http;rm", "tcp.port==80, http", ""]
)
def test_decode_as_rejects_malformed(rule: str) -> None:
    with pytest.raises(ConfigError):
        DissectionOptions.from_params(decode_as=[rule])


@pytest.mark.parametrize("key", ["-X", "a b", "x=y", ""])
def test_prefs_reject_bad_keys(key: str) -> None:
    with pytest.raises(ConfigError):
        DissectionOptions.from_params(prefs={key: "1"})


def test_prefs_reject_multiline_values() -> None:
    with pytest.raises(ConfigError):
        DissectionOptions.from_params(prefs={"a.b": "1\n-o x"})


def test_missing_lua_script_warns(tmp_path: Path) -> None:
    opts = DissectionOptions.from_params(lua=[str(tmp_path / "missing.lua")])
    assert any("not found" in w for w in opts.check_scripts())


def test_argv_is_a_list_with_options_first() -> None:
    exe = Path("/opt/tshark")  # str() is platform-specific (backslashes on Windows)
    t = Tshark(exe, DissectionOptions.from_params(decode_as=["udp.port==1,dns"]))
    assert t.argv("-T", "pdml", capture="C:\\My Captures\\a b.pcap") == [
        str(exe), "-d", "udp.port==1,dns", "-r", "C:\\My Captures\\a b.pcap", "-T", "pdml",
    ]  # fmt: skip
    assert t.argv("-G", "fields", dissect=False) == [str(exe), "-G", "fields"]


@pytest.mark.parametrize(
    ("code", "what"),
    [
        (-11, "a segmentation fault"),
        (-6, "a failed internal check"),
        (0xC0000005, "an access violation"),
        (-9, None),  # killed (by us, or out of memory)
        (-15, None),
        (1, None),
        (2, None),
        (None, None),
    ],
)
def test_crash(code: int | None, what: str | None) -> None:
    assert ts.crash(code) == what


def test_a_crash_breaks_a_pass_even_after_output() -> None:
    assert ts.broke(-11, "", wrote=True)  # (the rest of its output is missing)
    assert ts.broke(1, "tshark: Some fields aren't valid", wrote=False)
    assert not ts.broke(1, "tshark: Some fields aren't valid", wrote=True)
    # (Killed by someone else: the backend's own kills are cancellations.)
    assert ts.broke(-9, "", wrote=True) and ts.broke(-15, "", wrote=False)
    assert not ts.broke(2, "cut short in the middle of a packet", wrote=False)
    assert not ts.broke(0, "", wrote=False)


def test_error_explains_a_crash() -> None:
    err = Tshark(Path("tshark")).error("", -11, "tshark -z io,phs failed")
    assert str(err).startswith("tshark crashed (a segmentation fault) while reading")
    assert ts.CRASH_HINT in str(err)
    abort = Tshark(Path("tshark")).error("ERROR:packet-x.c:12: assertion failed", -6, "x")
    assert str(abort).endswith("\n\nERROR:packet-x.c:12: assertion failed")
    killed = Tshark(Path("tshark")).error(" ** Dissector bug, …", -9, "tshark -z conv,ip failed")
    assert str(killed).startswith("tshark was killed (signal 9) while reading this capture.")
    assert ts.KILLED_HINT in str(killed) and str(killed).endswith("** Dissector bug, …")


def test_an_index_pass_killed_from_outside_says_so() -> None:
    from pcap_backend.service.indexing import _finish_index_pass  # noqa: PLC0415
    from pcap_backend.service.state import CaptureInfo  # noqa: PLC0415

    def finish(code: int) -> str:
        with pytest.raises(ts.ToolError) as raised:
            _finish_index_pass(
                CaptureInfo(path="x"), ts.StreamResult(returncode=code), 0, 284, None
            )
        return str(raised.value)

    assert "tshark crashed (a segmentation fault) after 284 packets" in finish(-11)
    # SIGKILL from the system, most often for lack of memory (fuzzed captures, 10+ GB).
    assert finish(-9) == f"tshark was stopped (signal 9) after 284 packets. {ts.KILLED_HINT}"
    assert finish(-15) == "tshark was stopped (signal 15) after 284 packets"


@pytest.mark.parametrize(
    ("code", "stderr", "result"),
    [
        (0, "", False),
        (None, "", False),
        (
            2,
            'tshark: The file "x" appears to have been cut short in the middle of a packet.',
            False,
        ),
        (
            2,
            'tshark: The file "x" appears to be damaged or corrupt.\n(pcap: bad record)',
            False,
        ),
        (2, "", True),
        (1, 'tshark: "ip.bogus" isn\'t a valid field.', True),
        (2, 'Running as user "root" and group "root". This could be dangerous.', True),
        (
            2,
            "tshark: Some fields aren't valid: x\ntshark: cut short in the middle of a packet.",
            True,
        ),
        (-11, "", True),
    ],
)
def test_failed(code: int | None, stderr: str, result: bool) -> None:
    assert ts.failed(code, stderr) is result


def test_clean_stderr_drops_root_warning() -> None:
    text = 'Running as user "root" and group "root". This could be dangerous.\n\ntshark: boom\n'
    assert clean_stderr(text) == "tshark: boom"


def test_clean_stderr_logs_wiresharks_table_diagnostics(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    # tshark 4.6.8 printed this while reading a 5G capture: Wireshark's own
    # table check, nothing a user can act on, so it's logged, not a warning.
    diag = (
        "** (tshark:52132) 22:30:01.123456 [WSUtil WARNING] ./wsutil/value_string.c:476 -- "
        "_try_val_to_str_ext_init(): Extended value string 'mcc_mnc_codes' forced to fall "
        "back to linear search:\n  entry 1771, value 405034 [0x62e2a] < previous entry, "
        "value 405035 [0x62e2b]"
    )
    older = (
        "** (tshark:7) 10:00:00.000001 [Epan WARNING] epan/value_string.c:470 -- "
        "_try_val_to_str_ext_init(): Extended value string 'x' forced to fall back"
    )
    lua = "** (tshark:9) 10:00:00.000001 [Lua WARNING] -- not a table diagnostic"
    # tshark 5.0 from Homebrew, on every run: wslog's informational levels go too.
    json = (
        "** (tshark:2228) 12:01:13.043191 [(none) MESSAGE] -- JSON Dictionary: No "
        "config.txt or jsonmain.xml in /opt/homebrew/share/wireshark/json (using generic mode)"
    )
    info = "** (tshark:5) 10:00:00.000001 [Capture INFO] -- something to know"
    bug = (
        "** (tshark:6) 10:00:00.000001 [Epan WARNING] -- Dissector bug, protocol RDT, in "
        "packet 43: Adding rdt.packet would put more than 1000000 items in the tree"
    )
    monkeypatch.setattr(ts, "_logged_diagnostics", set())
    with caplog.at_level(logging.INFO, logger="pcap_backend.tshark"):
        text = clean_stderr(
            f"{json}\n{diag}\ntshark: boom\n{older}\n{diag}\n{lua}\n{info}\n{bug}\n"
        )
    assert text.split("\n") == ["tshark: boom", lua, bug]
    assert any("JSON Dictionary: No config.txt" in r.getMessage() for r in caplog.records)
    logged = [r.getMessage() for r in caplog.records]
    assert sum("'mcc_mnc_codes'" in m and "entry 1771" in m for m in logged) == 1, "logged once"
    assert sum("Extended value string 'x'" in m for m in logged) == 1


def test_find_tool_configured_path(tmp_path: Path) -> None:
    exe = tmp_path / "tshark"
    exe.write_text("")
    assert find_tool("tshark", str(exe)) == exe
    with pytest.raises(ToolNotFoundError) as info:
        find_tool("tshark", str(tmp_path / "nope"))
    assert str(tmp_path / "nope") in info.value.searched


def test_find_tool_prefers_sibling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    name = "capinfos.exe" if ts.IS_WINDOWS else "capinfos"
    (tmp_path / name).write_text("")
    monkeypatch.setattr(ts.shutil, "which", lambda _exe: None)
    assert find_tool("capinfos", sibling_of=tmp_path / "tshark") == tmp_path / name


def test_find_tool_not_found(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ts.shutil, "which", lambda _exe: None)
    monkeypatch.setattr(ts, "_default_locations", lambda _exe: [Path("/definitely/not/here")])
    with pytest.raises(ToolNotFoundError, match="Install Wireshark"):
        find_tool("tshark")


def test_stream_lines_and_cancellation() -> None:
    py = sys.executable
    result = StreamResult()
    lines = list(ts.stream_lines([py, "-c", "print('a'); print('b')"], result))
    assert lines == [b"a", b"b"]
    assert result.returncode == 0

    token = CancelToken()
    result = StreamResult()
    script = "import time\nfor i in range(1000):\n    print(i, flush=True); time.sleep(0.01)"
    gen = ts.stream_lines([py, "-c", script], result, token)
    assert next(gen) == b"0"
    token.cancel()
    with pytest.raises(CancelledError):
        list(gen)
    assert len(ts.PROCESSES) == 0


def test_cancel_closes_the_pipes_of_a_child_reaped_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Any poll() can reap a child before its runner looks (the kill of an
    already-cancelled token, kill_all, len(PROCESSES)): the runner must still
    close its pipes (a leak showed up as an unraisable ResourceWarning)."""
    started: list[subprocess.Popen[bytes]] = []
    real_popen = ts._popen

    def popen(argv: Any, env: Any = None, stdin: Any = None) -> subprocess.Popen[bytes]:
        proc = real_popen(argv, env, stdin)
        proc.wait()  # it exits and is reaped before the token is looked at
        started.append(proc)
        return proc

    monkeypatch.setattr(ts, "_popen", popen)
    token = CancelToken()
    token.cancel()
    argv = [sys.executable, "-c", "print('x')"]
    with pytest.raises(CancelledError):
        ts.run(argv, token)
    with pytest.raises(CancelledError):
        list(ts.stream_lines(argv, StreamResult(), token))
    assert len(started) == 2
    for proc in started:
        assert proc.stdout is not None and proc.stdout.closed
        assert proc.stderr is not None and proc.stderr.closed
    assert len(ts.PROCESSES) == 0


def test_stream_lines_keeps_the_exit_code() -> None:
    # A child that ends its output, then takes a moment to exit: not killed.
    script = "import os, time\nprint('a', flush=True); os.close(1); time.sleep(0.3); os._exit(3)"
    for _ in range(3):
        result = StreamResult()
        assert list(ts.stream_lines([sys.executable, "-c", script], result)) == [b"a"]
        assert result.returncode == 3 and result.lines == 1
    # Partial last line, CRLF, empty lines and a chunk boundary inside a line.
    script = "import sys; sys.stdout.write('x' * 70000 + '\\r\\n\\nlast')"
    lines = list(ts.stream_lines([sys.executable, "-c", script], StreamResult()))
    assert lines == [b"x" * 70000, b"", b"last"]


def test_a_long_line_costs_its_length_not_its_square(monkeypatch: pytest.MonkeyPatch) -> None:
    """tshark 4.6 writes a 32 MiB decoded HTTP body as one 168 MB PDML line
    (http_xpress_blocks): adding each chunk to the line so far copied it
    again every time, and the detail never came (the backend at 96% CPU)."""
    import time  # noqa: PLC0415

    chunks = [b"x" * 1000] * 40_000 + [b"\n", b"short\n"]
    monkeypatch.setattr(ts, "_chunks", lambda _proc, _token: iter(chunks))
    start = time.monotonic()
    lines = list(ts._lines(None, CancelToken()))  # type: ignore[arg-type]
    assert time.monotonic() - start < 5
    assert [len(line) for line in lines] == [40_000_000, 5]


def test_a_line_past_max_line_keeps_its_start_and_end(monkeypatch: pytest.MonkeyPatch) -> None:
    chunks = [b'<field show="', b"ab:" * 100, b'cd"/>\r\n', b"\nnext\n", b"tail"]
    monkeypatch.setattr(ts, "_chunks", lambda _proc, _token: iter(chunks))
    monkeypatch.setattr(ts, "_exited_cleanly", lambda _proc, _token: True)
    lines = list(ts._lines(None, CancelToken(), max_line=40))  # type: ignore[arg-type]
    long, *rest = lines
    assert isinstance(long, ts.LongLine) and long == (b'<field show="' + b"ab:" * 100)[:40]
    assert long.length == 13 + 300 + 6 and long.tail.endswith(b'ab:cd"/>')
    assert rest == [b"", b"next", b"tail"] and not any(isinstance(r, ts.LongLine) for r in rest)


def test_stream_lines_drops_the_cut_line_of_a_crashed_child() -> None:
    # tshark crashing mid-line (Wireshark's pfcp_coverage under 4.6) left "48" of
    # "488\t...": the cut line isn't a row, and the failure is the exit code.
    script = "import os, sys\nsys.stdout.write('487\\tok\\n48'); sys.stdout.flush(); os._exit(5)"
    result = StreamResult()
    assert list(ts.stream_lines([sys.executable, "-c", script], result)) == [b"487\tok"]
    assert result.returncode == 5


def test_run_stops_a_child_whose_output_passes_the_limit() -> None:
    # tshark 4.6's expert report of Wireshark's openflow_v6_coverage took the
    # backend to 2 GB: its output is kept up to a limit, then tshark is stopped.
    script = "import sys\nwhile True: sys.stdout.write('x' * 65536)"
    with pytest.raises(ToolError, match="wrote more than 1 MB"):
        ts.run([sys.executable, "-c", script], max_bytes=1 << 20)
    assert len(ts.PROCESSES) == 0
    # Within the limit: all of it, the exit code and stderr.
    script = "import sys\nsys.stdout.write('y' * 200000); sys.stderr.write('oops'); sys.exit(2)"
    res = ts.run([sys.executable, "-c", script], max_bytes=1 << 20)
    assert (res.stdout, res.returncode, res.stderr) == (b"y" * 200000, 2, "oops")


def test_run_captures_stderr() -> None:
    res = ts.run([sys.executable, "-c", "import sys; sys.stderr.write('tshark: bad'); sys.exit(3)"])
    assert res.returncode == 3
    assert res.stderr == "tshark: bad"


@pytest.mark.tshark
def test_validate_filter_real_tshark() -> None:
    t = Tshark.locate()
    assert t.validate_filter("ip.src == 10.0.0.1 && tcp.port == 80") is None
    assert t.validate_filter("") is None
    err = t.validate_filter("ip.src ==")
    assert err
    assert "tshark:" not in err


@pytest.mark.tshark
def test_version_real_tshark() -> None:
    assert "TShark" in Tshark.locate().version()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions")
def test_find_tool_skips_directories(tmp_path: Path) -> None:
    (tmp_path / "tshark").mkdir()
    with pytest.raises(ToolNotFoundError):
        find_tool("tshark", str(tmp_path / "tshark"))


DENIED = 'tshark: You don\'t have permission to read the file "/home/u/x.pcap".'


def test_apparmor_confines_tshark(tmp_path: Path) -> None:
    profiles = tmp_path / "profiles"
    profiles.write_text("tshark//dumpcap (enforce)\ntshark (enforce)\nman (complain)\n")
    assert sandbox.apparmor_confines_tshark(profiles, tmp_path / "none")
    profiles.write_text("tshark (complain)\ntcpdump (enforce)\n")
    assert not sandbox.apparmor_confines_tshark(profiles, tmp_path / "none")
    # securityfs unreadable: fall back to whether the profile file exists.
    profile_file = tmp_path / "tshark"
    assert not sandbox.apparmor_confines_tshark(tmp_path / "missing", profile_file)
    profile_file.write_text("profile tshark /usr/bin/tshark {}")
    assert sandbox.apparmor_confines_tshark(tmp_path / "missing", profile_file)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="AppArmor/Snap are Linux-only")
def test_permission_hint(tmp_path: Path) -> None:
    enforce = tmp_path / "profiles"
    enforce.write_text("tshark (enforce)\n")
    other = tmp_path / "tshark"
    other.write_bytes(b"")
    assert sandbox.permission_hint(other, "tshark: some other failure", enforce) is None
    assert sandbox.permission_hint(Path("/snap/bin/tshark"), DENIED, enforce) == sandbox.SNAP_HINT
    assert sandbox.permission_hint(other, DENIED, enforce) == sandbox.GENERIC_HINT
    if Path("/usr/bin/tshark").resolve() == Path("/usr/bin/tshark"):
        hint = sandbox.permission_hint(Path("/usr/bin/tshark"), DENIED, enforce)
        assert hint == sandbox.APPARMOR_HINT
        assert "/etc/apparmor.d/local/tshark" in hint and "apparmor_parser -r" in hint
        # The same hint explains a refused kill of a cancelled tshark.
        assert sandbox.kill_denied_hint(Path("/usr/bin/tshark"), enforce) == hint
    assert sandbox.kill_denied_hint(other, enforce) == sandbox.GENERIC_KILL_HINT


def test_apparmor_hint_rules() -> None:
    hint = sandbox.APPARMOR_HINT
    for rule in (
        "owner @{HOME}/** rw,",
        "signal (receive) peer=unconfined,",
        "signal (receive) peer=vscode,",
        "/usr/bin/mmdbresolve mrix,",
    ):
        assert f"'{rule}'" in hint
    assert "printf '%s\\n' 'owner @{HOME}/** rw,' " in hint
    reload = "  sudo apparmor_parser -r /etc/apparmor.d/tshark"
    assert f"| sudo tee -a /etc/apparmor.d/local/tshark\n{reload}" in hint


def test_tshark_error_appends_hint(tmp_path: Path) -> None:
    t = Tshark(tmp_path / "tshark")
    err = t.error(DENIED, 2, "fallback")
    assert str(err).startswith(DENIED) and "sandboxed" in str(err)
    assert err.stderr == DENIED and err.returncode == 2
    assert str(t.error("", 1, "tshark exited with code 1")) == "tshark exited with code 1"
