"""The real-capture harness (test/realworld/run.py): its memory watch, which
kills only Wireshark tools it started that grew past the cap, and the checks
that need no capture."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the watch needs ps and SIGKILL")

RUN_PY = Path(__file__).resolve().parents[1] / "realworld" / "run.py"


@pytest.fixture(scope="module")
def harness() -> ModuleType:
    spec = importlib.util.spec_from_file_location("realworld_run", RUN_PY)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # (its dataclasses look their module up)
    spec.loader.exec_module(module)
    return module


def _sleeper() -> subprocess.Popen[bytes]:
    return subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])


def test_kills_a_tool_over_the_cap_at_any_depth(harness: ModuleType) -> None:
    child = _sleeper()
    try:
        watch = harness.MemoryWatch(100)
        # The harness (1) started a backend (2), which started the "tshark" (child).
        watch.check(
            [
                harness.Proc(2, 1, 50_000, 1.0, "S", "python3"),
                harness.Proc(child.pid, 2, 200 << 10, 99.0, "R", "tshark"),
            ],
            root=1,
        )
        assert child.wait(timeout=10) < 0  # (killed by a signal)
        assert watch.killed == [f"tshark (pid {child.pid}) at 200 MB"]
    finally:
        child.kill()
        child.wait()


def test_leaves_backends_small_tools_and_other_processes_alone(harness: ModuleType) -> None:
    children = [_sleeper() for _ in range(3)]
    try:
        backend, small, foreign = (c.pid for c in children)
        watch = harness.MemoryWatch(100)
        watch.check(
            [
                harness.Proc(
                    backend, 1, 900 << 10, 1.0, "S", "python3"
                ),  # ours, not a Wireshark tool
                harness.Proc(small, backend, 50 << 10, 1.0, "S", "tshark"),  # under the cap
                harness.Proc(foreign, 999, 900 << 10, 1.0, "S", "tshark"),  # not the harness's
            ],
            root=1,
        )
        assert watch.killed == []
        assert all(c.poll() is None for c in children)
    finally:
        for c in children:
            c.kill()
            c.wait()


def test_ps_lists_this_process(harness: ModuleType) -> None:
    rows = harness.processes()
    assert any(p.pid == os.getpid() and p.rss_kb > 0 and p.program for p in rows)


def test_ps_is_read_in_the_c_locale_and_with_a_decimal_comma(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    # macOS's ps writes "0,0" in pt_BR: every row was dropped there.
    seen: dict[str, str] = {}

    def fake_ps(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        env = kwargs["env"]
        assert isinstance(env, dict)
        seen.update(env)
        out = "  10     1  2048   0,5 Ss   /usr/bin/python3\n  11    10  4096  97,3 R+   tshark\n"
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr(harness.subprocess, "run", fake_ps)
    assert harness.processes() == [
        harness.Proc(10, 1, 2048, 0.5, "Ss", "python3"),
        harness.Proc(11, 10, 4096, 97.3, "R+", "tshark"),
    ]
    assert seen["LC_ALL"] == "C"


def test_a_busy_tshark_under_the_backend_is_named(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    # (A request waiting on it is tshark's slowness: a note, not a problem.)
    procs = [
        harness.Proc(10, 1, 100_000, 2.0, "S", "python3"),  # the backend
        harness.Proc(11, 10, 150_000, 99.0, "R", "tshark"),  # looping
        harness.Proc(12, 10, 150_000, 3.0, "S+", "tshark"),  # waiting on its reader
        harness.Proc(14, 10, 150_000, 40.0, "R+", "tshark"),  # sharing a CPU
        harness.Proc(13, 99, 150_000, 99.0, "R", "tshark"),  # someone else's
    ]
    monkeypatch.setattr(harness, "processes", lambda: procs)
    monkeypatch.setattr(harness, "core_dumping", lambda pid: pid == 12)
    assert harness.busy_tools(10) == [
        "tshark at 99% CPU",
        "tshark crashed, its core still being dumped",
        "tshark at 40% CPU",
    ]
    assert harness.busy_tools(12) == []


def test_core_dumping_reads_the_process_status(harness: ModuleType) -> None:
    # (This process isn't being dumped; a pid that's gone isn't either.)
    if not Path("/proc/self/status").exists():
        pytest.skip("no /proc")
    assert harness.core_dumping(os.getpid()) is False
    assert harness.core_dumping(2**22 + 12345) is False


def test_a_count_tshark_could_not_finish_is_unknown(
    harness: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A tshark killed mid-count (MemoryWatch) printed nothing: not "0 packets".
    killed = subprocess.CompletedProcess(["tshark"], -9, b"", b"")
    monkeypatch.setattr(harness.subprocess, "run", lambda *_a, **_k: killed)
    assert harness.record_count(tmp_path / "x.pcap") is None
    done = subprocess.CompletedProcess(["tshark"], 0, b"1\n2\n3\n", b"")
    monkeypatch.setattr(harness.subprocess, "run", lambda *_a, **_k: done)
    assert harness.record_count(tmp_path / "x.pcap") == 3


def test_steps_waiting_on_a_busy_tshark_are_counted(harness: ModuleType) -> None:
    # (Notes, not problems; the count shows a slowdown of ours as a jump.)
    def report(capture: str, *steps: tuple[str, str]) -> object:
        r = harness.Report(capture)
        r.steps = [harness.Step("x", status, 1.0, detail) for status, detail in steps]
        return r

    busy = "(tshark's own dissection: tshark at 99% CPU)"
    reports = [
        report("a.pcap", ("note", f"slow {busy}"), ("note", f"[0] no answer in 120 s {busy}")),
        report("b.pcap", ("note", f"slow {busy}"), ("problem", "slow"), ("ok", "")),
        report("c.pcap", ("note", "tshark crashed (a segmentation fault)")),
    ]
    assert harness.busy_summary(reports) == (
        "2 steps slow and 1 timed out while tshark was busy (notes, in 2 captures)"
    )
    assert harness.busy_summary(reports[2:]) is None


def test_problems_are_listed_again_after_the_totals(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    r = harness.Report("/cache/x.pcap")
    r.steps = [
        harness.Step("open", "ok", 1.0, ""),
        harness.Step("export pcap", "problem", 1.0, "[-32002] tshark failed:\n  line two"),
        harness.Step("triage", "note", 1.0, "slow"),
    ]
    assert harness.problem_lines([r]) == ["  x.pcap: export pcap: [-32002] tshark failed: line two"]
    monkeypatch.setattr(harness, "MAX_LISTED_PROBLEMS", 1)
    r.steps.append(harness.Step("stats", "problem", 1.0, "slow"))
    assert harness.problem_lines([r])[-1] == "  … and 1 more"


def test_segments_start_after_the_syn(
    harness: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # m3ua_coverage: the first data segment reuses the SYN's sequence number.
    # A receiver (and the replay planner) drops that byte; tshark 4.6's Follow
    # keeps it, so the segments must say what the replay should have sent.
    tcp4, udp4 = "eth:ethertype:ip:tcp", "eth:ethertype:ip:udp"
    rows = [
        # protocols, stream, ip.src, ipv6.src, srcport, seq_raw, payload, udp.payload, syn
        (tcp4, "0", "192.0.2.1", "", "40001", "1", "", "", "1"),
        (tcp4, "0", "192.0.2.1", "", "40001", "1", "01000301", "", "0"),
        (tcp4, "0", "192.0.2.1", "", "40001", "5", "aabb", "", "0"),
        (tcp4, "0", "192.0.2.2", "", "2905", "7", "", "", "True"),  # the SYN-ACK
        (tcp4, "0", "192.0.2.2", "", "2905", "8", "cc", "", "False"),
        (tcp4, "1", "192.0.2.3", "", "40002", "100", "dd", "", "0"),  # no SYN captured
        (udp4, "", "", "", "", "", "", "ee", ""),
        # A tunnel's datagram holding a TCP segment: the replay sends the datagram.
        (udp4 + ":gtp:ip:tcp", "2", "10.0.0.1", "", "40003", "9", "ff", "30ff", "0"),
    ]
    out = "".join("\t".join(r) + "\n" for r in rows)
    done = subprocess.CompletedProcess(["tshark"], 0, out.encode(), b"")
    monkeypatch.setattr(harness.subprocess, "run", lambda *_a, **_k: done)
    tcp, udp = harness.segment_payloads(tmp_path / "x.pcap")
    assert tcp == [bytes.fromhex("000301aabb"), b"\xcc", b"\xdd"]
    assert udp == [b"\xee", b"\x30\xff"]


def test_tshark_counts_skip_what_a_dissector_printed(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """tshark 4.6's RDP dissector prints to stdout (drdynvc_coverage): those
    lines counted as 2 HTTP requests and 2 TLS connections."""
    junk = "(84) looks like we have a non completed packet...\nnum=134 error payload too big\n"
    outputs = {
        "http.request": junk + "7\tGET\x1ePOST\n9\tGET\n",
        "tls.handshake.type == 1": junk + "3\t\n3,5\t\n\t2\n",
        "frame.number": junk + "1\n2\n",
    }

    def run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        out = next(v for k, v in outputs.items() if any(k in a for a in args))
        return subprocess.CompletedProcess(args, 0, out.encode(), b"")

    monkeypatch.setattr(harness.subprocess, "run", run)
    assert harness.http_request_messages("x.pcap") == 3
    assert harness.tls_connections("x.pcap") == 2
    assert harness.replayable(tmp_path / "x.pcap", "tcp") == 2


def test_an_http_body_cut_at_the_limit_has_the_right_shape(harness: ModuleType) -> None:
    ok = harness.body_shape_ok
    assert ok({"hex": "abcd", "size": 2, "truncated": False})
    assert not ok({"hex": "abcd", "size": 3, "truncated": False})
    # A body past 16 MiB comes cut, saying so (http_xpress_blocks: 32 MiB).
    assert ok({"hex": "ab" * 8, "size": 16, "truncated": True})
    assert not ok({"hex": "ab" * 16, "size": 16, "truncated": True}), "cut, yet whole"
    assert not ok({"hex": "xyz0", "size": 2, "truncated": False})


def test_a_check_s_own_tshark_pass_cut_short_says_nothing(
    harness: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """MemoryWatch kills the harness's own tshark passes too: rtcp_coverage's
    datagram list, cut short, missed 25 the replay had delivered, which the
    check reported as datagrams the capture doesn't hold."""
    rows = "eth:ethertype:ip:udp\t\t10.0.0.1\t\t\t\t\tee\t\n"
    code = [-9]

    def run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[bytes]:
        return subprocess.CompletedProcess(args, code[0], rows.encode(), b"")

    monkeypatch.setattr(harness.subprocess, "run", run)
    capture = tmp_path / "x.pcap"
    assert harness.own_tshark(["tshark"]) is None
    assert harness.segment_payloads(capture) is None
    assert harness.follow_payloads(capture) is None
    assert harness.record_count(capture) is None
    assert harness.replayable(capture, "udp") is None
    assert harness.hierarchy_count(str(capture), "udp") is None
    code[0] = 0
    assert harness.segment_payloads(capture) == ([], [b"\xee"])
    code[0] = 2  # (tshark's complaint about a capture cut short: its output stands)
    assert harness.own_tshark(["tshark"]) == rows


def test_overview_rows_against_their_filters(harness: ModuleType) -> None:
    status = harness.overview_row_status
    assert status("exact", 5, 5) == "ok"
    assert status("exact", 6, 5) == "problem"
    assert status("at least", 452, 427) == "ok"
    assert status("at least", 400, 427) == "problem"
    assert status("some", 0, 3) == "problem"
    assert status("some", 1, 3) == "ok"
    # tshark's own hierarchy counts what the card does, its filter fewer: a note
    # (tshark 4.6: _ws.malformed, _ws.dissector_bug, meta_coverage's data).
    assert status("at least", 9, 13, 13) == "note"
    assert status("at least", 9, 13, 12) == "problem", "the card counts more than tshark"
    assert status("at least", 9, 13, None) == "problem"
    assert status("exact", 0, 3, 3) == "problem"


def test_counting_a_protocol_in_tshark_s_hierarchy(harness: ModuleType) -> None:
    report = """
===================================================================
Protocol Hierarchy Statistics
Filter:

frame                                    frames:24 bytes:1611
  exported_pdu                           frames:24 bytes:1611
    meta                                 frames:24 bytes:1611
      eth                                frames:4 bytes:544
        ip                               frames:4 bytes:544
          udp                            frames:4 bytes:544
            data                         frames:4 bytes:544
      atm                                frames:7 bytes:544
        data                             frames:2 bytes:144
        eth                              frames:3 bytes:240
          data                           frames:3 bytes:240
            data                         frames:1 bytes:20
      _ws.dissector_bug                  frames:7 bytes:224
      data                               frames:4 bytes:229
===================================================================
"""
    # Every row of the name adds up, but not one nested inside another (meta_coverage).
    assert harness.phs_count(report, "data") == 13
    assert harness.phs_count(report, "eth") == 7
    assert harness.phs_count(report, "_ws.dissector_bug") == 7
    assert harness.phs_count(report, "sctp") == 0
    assert harness.phs_count("tshark: The file doesn't exist.", "data") is None


def test_a_replay_tshark_cut_short_is_tshark_s(harness: ModuleType) -> None:
    killed = (
        "rtcp_coverage.pcap.gz was only partly replayed (1,734 packets read): tshark was"
        " killed (signal 9) while reading this capture."
    )
    log = [{"text": "Opened tcp 10.0.0.1:80"}, {"level": "error", "text": killed}]
    assert harness.replay_cut_short(log) == killed
    crashed = "x.pcap was only partly replayed (3 packets read): tshark crashed (a segfault)"
    assert harness.replay_cut_short([{"text": crashed}]) == crashed
    # Another reason is ours to look at, and a capture tshark can't read isn't cut short.
    other = "x.pcap was only partly replayed (3 packets read): Not a valid capture"
    assert harness.replay_cut_short([{"text": other}]) == ""
    assert harness.replay_cut_short([{"text": "x.pcap can't be read: tshark crashed (x)"}]) == ""
    assert harness.replay_cut_short([]) == ""


def test_a_replay_s_result_holds_the_log_its_progress_reports_sent(
    harness: ModuleType,
) -> None:
    """The "only partly replayed" line usually goes out with a progress
    report, which the harness otherwise drops."""
    read, write = os.pipe()
    with os.fdopen(read, "rb") as out, os.fdopen(write, "wb") as feed:
        server = object.__new__(harness.Server)
        server.proc = SimpleNamespace(stdout=out, stdin=io.BytesIO())
        server._next, server._replies, server._logs = 0, {}, {}
        server._lock = threading.Lock()
        server.notifications, server.bad_output = harness.queue.Queue(), []
        threading.Thread(target=server._read_out, daemon=True).start()
        messages = [
            {"method": "progress", "params": {"requestId": 1, "log": [{"text": "cut"}]}},
            {"method": "progress", "params": {"requestId": 1, "fraction": 0.5}},
            {"id": 1, "result": {"targets": [], "log": [{"text": "done"}]}},
        ]

        def answer() -> None:
            feed.write(b"".join(json.dumps(m).encode() + b"\n" for m in messages))
            feed.flush()

        threading.Timer(0.2, answer).start()
        result = server.call("replay", {}, 5.0)
    assert [line["text"] for line in result["log"]] == ["cut", "done"]
    assert server._logs == {}


def test_a_timeout_names_what_it_waited_on(harness: ModuleType) -> None:
    # (No busy tool: the states and any crash reporter say why next time.)
    procs = [
        harness.Proc(10, 1, 100 * 1024, 99.0, "R", "python3"),  # the backend
        harness.Proc(11, 10, 900 * 1024, 0.0, "U", "tshark"),
        harness.Proc(14, 11, 1024, 0.0, "S", "helper"),  # (any program under it)
        harness.Proc(12, 1, 50_000, 30.0, "S", "ReportCrash"),
        harness.Proc(13, 99, 150_000, 0.0, "S", "tshark"),  # someone else's
    ]
    assert harness.waiting_on(procs, 10) == [
        "backend R 99% CPU 100 MB",
        "tshark U 0% CPU 900 MB",
        "helper S 0% CPU 1 MB",
        "ReportCrash running",
    ]
    assert harness.waiting_on(procs[:1], 10) == ["backend R 99% CPU 100 MB"]


def test_stacks_are_cut_to_the_backends_own_frames(harness: ModuleType) -> None:
    dump = [
        "Thread 0x00007f0000000001 (most recent call first):",
        '  File "/usr/lib/python3.14/threading.py", line 359 in wait',
        '  File "/usr/lib/python3.14/concurrent/futures/thread.py", line 90 in _worker',
        "",
        "Thread 0x00007f0000000002 (most recent call first):",
        '  File "/r/backend/pcap_backend/stats.py", line 451 in parse_expert',
        '  File "/r/backend/pcap_backend/service/statistics.py", line 377 in _expert',
        '  File "/usr/lib/python3.14/threading.py", line 1012 in run',
        "",
        "Current thread 0x00007f0000000003 (most recent call first):",
        '  File "C:\\r\\backend\\pcap_backend\\server.py", line 80 in serve',
    ]
    assert harness.summarize_stacks(dump) == (
        "stats.py:451 parse_expert < statistics.py:377 _expert; server.py:80 serve"
    )
    assert harness.summarize_stacks([]) == ""


@pytest.mark.skipif(not hasattr(signal, "SIGUSR1"), reason="no SIGUSR1 on Windows")
def test_a_backend_says_where_its_threads_are(harness: ModuleType, tmp_path: Path) -> None:
    server = harness.Server(tmp_path)
    try:
        server.call("ping", {}, 30)  # (up and serving)
        stacks = server.stacks()
        assert "server.py" in stacks or "__main__" in stacks, stacks
        assert not any("Traceback" in line for line in server.stderr)
    finally:
        server.close()


def test_a_part_takes_every_nth_capture(harness: ModuleType) -> None:
    items = list(range(1, 8))
    assert harness.part_of(items, "1/2") == [1, 3, 5, 7]
    assert harness.part_of(items, "2/2") == [2, 4, 6]
    assert harness.part_of(items, "1/1") == items
    for bad in ("0/2", "3/2", "2", "a/b", "1/0"):
        with pytest.raises(ValueError, match="K/N"):
            harness.part_of(items, bad)
