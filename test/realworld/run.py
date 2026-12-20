"""Run every backend feature over real captures and report what breaks.

Not part of CI (it downloads captures). The generated fixtures in
test/fixtures are small and tidy; real captures have truncated packets,
odd encapsulations, many link types and broken streams. This drives the
backend the way the extension does: one ``python -m pcap_backend`` server
per capture over JSON-RPC, a streaming open with the default coloring
rules and name resolution, then each feature in turn, and checks a few
invariants (packet counts agree, exports read back, pages are complete).

    uv run python test/realworld/run.py --fetch wireshark           # every feature
    uv run python test/realworld/run.py --fetch tcpdump --quick     # 600 odd captures
    uv run python test/realworld/run.py DIR_OR_FILE …              # your own
    … --only http -j 4 --out report.json

Wireshark's test captures (about 190 after skipping its synthetic Oracle
TNS and NVMe-MI series) come from GitLab, tcpdump's (about 600, many
fuzzed: out-of-bounds reads, odd link types) from its TESTLIST on GitHub.

Captures are kept in ~/.cache/pcap-lens-realworld (never in the repository:
they aren't ours to redistribute). Every result is listed as ok, expected
(an answer the viewer shows as a message, e.g. "no TCP stream here") or a
problem: an internal error, a tshark failure, a timeout, a broken
invariant, a traceback on the server's stderr. Exit status 1 when there
are problems.

Each Wireshark tool it starts (the backends' tshark passes, its own tshark
runs) may use a share of the machine's memory (``--memory``): one that
grows past it is killed, which counts as tshark's own failure (a note),
instead of the machine running out of memory: that took down both CI
runners of a weekly run.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import queue
import re
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parents[2]
CACHE = Path.home() / ".cache" / "pcap-lens-realworld"
WIRESHARK_TREE = (
    "https://gitlab.com/api/v4/projects/wireshark%2Fwireshark/repository/tree"
    "?path=test/captures&per_page=100&ref=master&page={page}"
)
WIRESHARK_RAW = "https://gitlab.com/api/v4/projects/wireshark%2Fwireshark/repository/files/{path}/raw?ref=master"
# Generator scripts, side files, and the hundreds of synthetic Oracle TNS and
# NVMe-MI captures (one dissector each: they add time, not variety).
SKIP = re.compile(r"^(_gen_|tns_|nvme-mi-)|\.(py|cbordiag|m|xml)$|keys\.txt$|text2pcap_hash_eol")

INTERNAL_ERROR = -32603
TSHARK_FAILED = -32002
TIMEOUT_CODE = 0
# Answers the viewer shows as a message (no such stream, still indexing…).
EXPECTED_CODES = {-32602, -32010, -32011, -32012}
SLOW_S = 30.0
# The memory each Wireshark tool may use is the machine's divided by the jobs
# times this (a backend runs up to four tshark passes at once, the capture
# profile's pool, next to its own and the harness's); never below
# MIN_MEMORY_MB. tshark 4.2.2 takes dcerpc_spoolss_coverage.pcap.gz to 5 GB
# per pass and its expert pass past 10 GB (a SPOOLSS response's dissection):
# the weekly run's Linux runner (16 GB, two jobs) was shut down on it, and its
# macOS runner (7 GB, tshark 4.6.9) was lost without a log.
PROCESSES_PER_JOB = 6
MIN_MEMORY_MB = 1024
WATCH_INTERVAL_S = 0.5
# A request still waiting after SLOW_S (or timing out) while a tshark under
# its backend uses this much CPU waits on tshark's own dissection: a note.
BUSY_CPU = 50.0
# The programs MemoryWatch may stop (ps's comm: a path on macOS, 15
# characters on Linux); never the backends or the harness, whose memory is ours.
WIRESHARK_TOOLS = {"tshark", "editcap", "mergecap", "capinfos", "dumpcap", "text2pcap"}
# ``python -m pcap_backend``, with every thread's stack printed to stderr on
# SIGUSR1 (POSIX), which a timeout with no busy tool asks for: macOS (tshark
# 4.6) timed out on openflow_v6_coverage's expert statistics with no tool
# running at all, so the wait was the backend's own.
BACKEND_MAIN = (
    "import faulthandler, runpy, signal\n"
    "if hasattr(signal, 'SIGUSR1'):\n"
    "    faulthandler.register(signal.SIGUSR1, all_threads=True)\n"
    "runpy.run_module('pcap_backend', run_name='__main__', alter_sys=True)\n"
)
STACK_WAIT_S = 3.0
MAX_STACK_FRAMES = 4  # of our own code, per thread

with (ROOT / "package.json").open(encoding="utf-8") as fh:
    _PROPS: dict[str, Any] = {}
    _conf = json.load(fh)["contributes"]["configuration"]
    for _section in _conf if isinstance(_conf, list) else [_conf]:
        _PROPS.update(_section["properties"])
COLORING = [
    {"filter": r["filter"], "foreground": r["foreground"], "background": r["background"]}
    for r in _PROPS["pcapViewer.coloringRules"]["default"]
]
NAMES = {"mac": True, "network": False, "capturedDns": True, "transport": False, "external": False}


# --- fetching ---------------------------------------------------------------


def _get(url: str, timeout: float = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "pcap-lens-realworld"})  # noqa: S310
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (https only)
        data: bytes = resp.read()
    return data


def fetch_wireshark(dest: Path) -> list[Path]:
    """Wireshark's own test captures (test/captures), downloaded once."""
    dest.mkdir(parents=True, exist_ok=True)
    names: list[str] = []
    for page in range(1, 20):
        entries = json.loads(_get(WIRESHARK_TREE.format(page=page)))
        if not entries:
            break
        names += [e["name"] for e in entries if e["type"] == "blob" and not SKIP.search(e["name"])]
    for name in names:
        target = dest / name
        if target.exists() and target.stat().st_size and not _is_html(target):
            continue
        path = urllib.parse.quote(f"test/captures/{name}", safe="")
        # One at a time: GitLab answers parallel raw requests with an HTML page.
        target.write_bytes(_get(WIRESHARK_RAW.format(path=path)))
        time.sleep(0.2)
        print(f"fetched {name}", file=sys.stderr)
    return sorted(dest / n for n in names)


TCPDUMP_TESTLIST = (
    "https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/tests/TESTLIST"
)
TCPDUMP_RAW = "https://raw.githubusercontent.com/the-tcpdump-group/tcpdump/master/tests/{name}"


def fetch_tcpdump(dest: Path) -> list[Path]:
    """tcpdump's test captures (the files its TESTLIST reads), downloaded once."""
    dest.mkdir(parents=True, exist_ok=True)
    names = sorted(
        {
            cells[1]
            for line in _get(TCPDUMP_TESTLIST).decode().splitlines()
            if not line.startswith("#")
            and len(cells := line.split()) > 1
            and re.search(r"\.(pcap|pcapng|cap)$", cells[1])
        }
    )
    for name in names:
        target = dest / name
        if not (target.exists() and target.stat().st_size):
            target.write_bytes(_get(TCPDUMP_RAW.format(name=name)))
            print(f"fetched {name}", file=sys.stderr)
    return [dest / n for n in names]


def _is_html(path: Path) -> bool:
    with path.open("rb") as fh:
        return fh.read(15).lower().startswith((b"<!doctype", b"<html"))


# --- the server -------------------------------------------------------------


class RpcError(Exception):
    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.data = data


class Server:
    """``python -m pcap_backend`` with an empty home, as the tests run it."""

    def __init__(self, home: Path) -> None:
        env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("WIRESHARK_CONFIG_DIR", "WIRESHARK_PLUGIN_DIR")
        }
        env |= {
            "HOME": str(home),
            "APPDATA": str(home),
            "XDG_CONFIG_HOME": str(home / ".config"),
            "PYTHONPATH": str(ROOT / "backend"),
        }
        self.proc = subprocess.Popen(
            [sys.executable, "-c", BACKEND_MAIN],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        self._next = 0
        self._replies: dict[int, queue.Queue[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self.notifications: queue.Queue[dict[str, Any]] = queue.Queue()
        self._logs: dict[Any, list[dict[str, Any]]] = {}  # request id → progress log lines
        self.stderr: list[str] = []
        self.bad_output: list[str] = []
        threading.Thread(target=self._read_out, daemon=True).start()
        threading.Thread(target=self._read_err, daemon=True).start()

    def _read_out(self) -> None:
        assert self.proc.stdout is not None
        for raw in self.proc.stdout:
            try:
                msg = json.loads(raw)
            except ValueError:
                self.bad_output.append(raw.decode("utf-8", "replace")[:200])
                continue
            if "id" in msg and ("result" in msg or "error" in msg):
                with self._lock:
                    box = self._replies.get(msg["id"])
                if box is not None:
                    box.put(msg)
            elif msg.get("method") == "progress":
                params = msg.get("params") or {}
                if params.get("log"):  # (the replay's, joined to its result's in call())
                    with self._lock:
                        self._logs.setdefault(params.get("requestId"), []).extend(params["log"])
            else:
                self.notifications.put(msg)

    def _read_err(self) -> None:
        assert self.proc.stderr is not None
        for raw in self.proc.stderr:
            self.stderr.append(raw.decode("utf-8", "replace").rstrip())

    def stacks(self) -> str:
        """Where the backend's threads are now (``summarize_stacks`` of the
        dump SIGUSR1 makes it print), "" when it can't say (Windows, gone)."""
        sigusr1 = getattr(signal, "SIGUSR1", None)
        if sigusr1 is None or self.proc.poll() is not None:
            return ""
        mark = len(self.stderr)
        try:
            os.kill(self.proc.pid, sigusr1)
        except OSError:
            return ""
        deadline = time.monotonic() + STACK_WAIT_S
        seen = mark
        quiet_since = time.monotonic()
        while time.monotonic() < deadline:
            time.sleep(0.1)
            if len(self.stderr) != seen:
                seen, quiet_since = len(self.stderr), time.monotonic()
            elif seen > mark and time.monotonic() - quiet_since > 0.5:
                break
        return summarize_stacks(self.stderr[mark:])

    def call(self, method: str, params: dict[str, Any], timeout: float) -> Any:
        with self._lock:
            self._next += 1
            rid = self._next
            box: queue.Queue[dict[str, Any]] = queue.Queue()
            self._replies[rid] = box
        line = json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        assert self.proc.stdin is not None
        self.proc.stdin.write(line.encode() + b"\n")
        self.proc.stdin.flush()
        try:
            msg = box.get(timeout=timeout)
        except queue.Empty:
            self.proc.stdin.write(
                json.dumps(
                    {"jsonrpc": "2.0", "method": "cancel", "params": {"requestId": rid}}
                ).encode()
                + b"\n"
            )
            self.proc.stdin.flush()
            raise RpcError(TIMEOUT_CODE, f"no answer in {timeout:.0f} s") from None
        finally:
            with self._lock:
                self._replies.pop(rid, None)
                logged = self._logs.pop(rid, [])
        if "error" in msg:
            err = msg["error"]
            raise RpcError(err.get("code", 0), err.get("message", ""), err.get("data"))
        result = msg["result"]
        if logged and isinstance(result, dict) and "log" in result:
            # The replay sends its log with each progress report: all of it.
            result["log"] = logged + (result["log"] or [])
        return result

    def wait_for(self, method: str, event: set[str], timeout: float) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        while (left := deadline - time.monotonic()) > 0:
            try:
                msg = self.notifications.get(timeout=left)
            except queue.Empty:
                break
            params = msg.get("params") or {}
            if msg.get("method") == method and params.get("event") in event:
                return params
        raise RpcError(TIMEOUT_CODE, f"no {method} {'/'.join(sorted(event))} in {timeout:.0f} s")

    def close(self) -> None:
        assert self.proc.stdin is not None
        with contextlib.suppress(OSError):
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
            self.stderr.append("(server did not exit within 30 s of closing stdin)")
        for stream in (self.proc.stdout, self.proc.stderr):
            if stream is not None:
                stream.close()


# --- one capture -------------------------------------------------------------


@dataclass
class Step:
    name: str
    status: str  # ok, expected, note (tshark's own oddity), problem
    seconds: float
    detail: str = ""


@dataclass
class Report:
    capture: str
    frames: int | None = None
    steps: list[Step] = field(default_factory=list)

    def problems(self) -> list[Step]:
        return [s for s in self.steps if s.status == "problem"]


def _tsharks_own(message: str) -> bool:
    """A failure that is tshark's: Wireshark's newer test captures crash
    tshark 4.2.2, some make a dissector loop (a million-item tree for one
    packet), and some take it past the memory there is (killed: signal 9)."""
    return (
        message.startswith("tshark crashed (")
        or "too large to show" in message
        or "(signal 9)" in message
    )


class Run:
    def __init__(
        self, server: Server, report: Report, timeout: float, work: Path, quick: bool = False
    ) -> None:
        self.quick = quick
        self.server = server
        self.report = report
        self.timeout = timeout
        self.work = work

    def call(self, name: str, method: str, params: dict[str, Any] | None = None) -> Any:
        """One request, recorded; None when it failed. A slow or timed-out
        request is a note when a tshark under the backend was busy at SLOW_S
        (or at the timeout): tshark's own slowness, not the backend's."""
        start = time.monotonic()
        busy: list[str] = []
        timer = threading.Timer(SLOW_S, lambda: busy.extend(busy_tools(self.server.proc.pid)))
        timer.daemon = True
        timer.start()
        try:
            result = self.server.call(method, params or {}, self.timeout)
        except RpcError as exc:
            took = time.monotonic() - start
            waiting = ""
            if exc.code == TIMEOUT_CODE:
                busy += busy_tools(self.server.proc.pid)
                if not busy:
                    waiting = _waiting_detail(self.server.proc.pid)
                    stacks = self.server.stacks()
                    if stacks:
                        waiting += f" (backend: {stacks})"
            status = (
                "expected"
                if exc.code in EXPECTED_CODES
                else "note"
                if _tsharks_own(exc.message) or (exc.code == TIMEOUT_CODE and busy)
                else "problem"
            )
            data = f" {json.dumps(exc.data)[:300]}" if exc.data else ""
            detail = f"[{exc.code}] {exc.message}{data}{_busy_detail(busy)}{waiting}"
            self.report.steps.append(Step(name, status, took, detail))
            return None
        finally:
            timer.cancel()
            # (A check already started must land before the result is read:
            # a request answered just after SLOW_S read an empty list.)
            timer.join()
        took = time.monotonic() - start
        if took <= SLOW_S:
            self.report.steps.append(Step(name, "ok", took))
        else:
            status = "note" if busy else "problem"
            self.report.steps.append(Step(name, status, took, f"slow{_busy_detail(busy)}"))
        return result

    def check(self, name: str, ok: bool, detail: str) -> None:
        self.report.steps.append(Step(name, "ok" if ok else "problem", 0.0, "" if ok else detail))

    def check_written(self, name: str, dest: Path, kind: str, frames: int) -> None:
        """An export of every packet holds them all, or as many as tshark's
        own ``-w`` writes (tshark 4.2.2 writes a damaged block for some
        fuzzed pcapng blocks: a note, not ours)."""
        got = record_count(dest)
        if got == frames:
            self.check(name, True, "")
            return
        own = self.work / f"tshark-own.{kind}"
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            subprocess.run(
                [*tshark_args(), "-r", self.report.capture, "-F", kind, "-w", str(own)],
                capture_output=True,
                timeout=300,
                check=False,
            )
        detail = f"{got} packets written, {frames} in capture"
        if own.exists() and record_count(own) == got:
            self.report.steps.append(Step(name, "note", 0.0, f"{detail} (as tshark's own -w)"))
        else:
            self.check(name, False, detail)

    def first_frame(self, flt: str) -> int | None:
        res = self.call(f"count {flt}", "count_matches", {"filter": flt, "limit": 1})
        frames = (res or {}).get("frames") or []
        return frames[0] if frames else None


BUSY_NOTE = "tshark's own dissection"
MAX_LISTED_PROBLEMS = 200


def problem_lines(reports: list[Report]) -> list[str]:
    """One line per problem (capture, step, the start of its detail), at
    most MAX_LISTED_PROBLEMS, then how many more there are."""
    lines = [
        f"  {Path(r.capture).name}: {s.name}: {' '.join(s.detail.split())[:240]}"
        for r in reports
        for s in r.problems()
    ]
    more = len(lines) - MAX_LISTED_PROBLEMS
    return lines[:MAX_LISTED_PROBLEMS] + ([f"  … and {more} more"] if more > 0 else [])


def _busy_detail(busy: list[str]) -> str:
    return f" ({BUSY_NOTE}: {', '.join(dict.fromkeys(busy))})" if busy else ""


def busy_summary(reports: list[Report]) -> str | None:
    """How many steps were slow or timed out while tshark was busy (notes,
    not problems: tshark's own slowness), or None: printed with the totals,
    so a slowdown of ours, which tshark would be busy for too, shows as a
    jump here even though it fails nothing."""
    slow = timed_out = 0
    captures = set()
    for r in reports:
        for s in r.steps:
            if s.status == "note" and BUSY_NOTE in s.detail:
                captures.add(r.capture)
                if s.detail.startswith("slow"):
                    slow += 1
                else:
                    timed_out += 1
    if not captures:
        return None
    n = len(captures)
    return (
        f"{slow} steps slow and {timed_out} timed out while tshark was busy"
        f" (notes, in {n} capture{'' if n == 1 else 's'})"
    )


# tshark 5.0's NFLOG layout preference, which the viewer turns off (see
# CLAUDE.md, NFLOG layout): the harness's own passes must dissect as the viewer
# does, or a filter there misses what NFLOG carries (nflog.pcap's datagrams).
NFLOG_LAYOUT = ("-o", "nflog.eth_ip_layout_inside:FALSE")
_EMPTY_PCAP = bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000")
_tshark_args: tuple[str, ...] | None = None


def tshark_args() -> tuple[str, ...]:
    """The start of every tshark command line of the harness's own checks:
    ``-n``, plus NFLOG_LAYOUT when this tshark takes it (asked once)."""
    global _tshark_args  # noqa: PLW0603 - one answer per run
    if _tshark_args is None:
        knows = False
        with tempfile.TemporaryDirectory() as tmp:
            empty = Path(tmp) / "empty.pcap"
            empty.write_bytes(_EMPTY_PCAP)
            with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                argv = ["tshark", *NFLOG_LAYOUT, "-r", str(empty)]
                knows = (
                    subprocess.run(argv, capture_output=True, timeout=60, check=False).returncode
                    == 0
                )
        _tshark_args = ("tshark", "-n", *(NFLOG_LAYOUT if knows else ()))
    return _tshark_args


def own_tshark(args: list[str], timeout: float = 300) -> str | None:
    """stdout of a tshark run the harness makes for a check of its own, or
    None when it says nothing reliable: it failed to start, timed out, or
    crashed or was killed (MemoryWatch watches these too). A killed pass's
    output is cut short: rtcp_coverage's datagram list missed 25 that the
    replay had delivered, and the check called them "not in the capture"."""
    try:
        done = subprocess.run(args, capture_output=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if done.returncode < 0:
        return None
    return done.stdout.decode("utf-8", "replace")


def record_count(path: Path) -> int | None:
    """Records in a capture as tshark reads them (capinfos counts a Sysdig
    file's system-call events as 0 packets); None when tshark can't say: it
    failed to start, timed out, or crashed or was killed (MemoryWatch:
    dvb_s2_table_coverage.pcap.gz's dissector loop), its count cut short."""
    out = own_tshark([*tshark_args(), "-r", str(path), "-T", "fields", "-e", "frame.number"])
    if out is None:
        return None
    # (Lines of packet numbers only: tshark 4.6 printed 14 more words for
    # drdynvc_coverage's 139 packets, which a count of words took as packets.)
    return sum(1 for ln in out.split("\n") if ln.strip().isdigit())


def exercise(path: Path, timeout: float, quick: bool = False) -> Report:
    report = Report(str(path))
    with tempfile.TemporaryDirectory(prefix="pcap-realworld-") as tmp:
        home = Path(tmp) / "home"
        work = Path(tmp) / "out"
        home.mkdir()
        work.mkdir()
        server = Server(home)
        run = Run(server, report, timeout, work, quick)
        try:
            _exercise(run, path, Path(tmp) / "cache")
        except Exception as exc:  # noqa: BLE001 (a harness bug is reported, not fatal)
            report.steps.append(Step("harness", "problem", 0.0, f"{type(exc).__name__}: {exc}"))
        finally:
            run.call("close", "close")
            server.close()
        tracebacks = [i for i, line in enumerate(server.stderr) if "Traceback" in line]
        for i in tracebacks:
            tail = " | ".join(server.stderr[max(0, i - 1) : i + 25][-6:])
            report.steps.append(Step("stderr traceback", "problem", 0.0, tail[:600]))
        for line in server.bad_output[:3]:
            report.steps.append(Step("stdout not JSON", "problem", 0.0, line))
    return report


def _exercise(run: Run, path: Path, cache: Path) -> None:
    if run.call("initialize", "initialize", {}) is None:
        return
    opened = run.call(
        "open",
        "open",
        {
            "path": str(path),
            "stream": True,
            "names": NAMES,
            "columns": [],
            "coloring": {"rules": COLORING},
            "cache": {"dir": str(cache), "maxBytes": 1 << 30},
        },
    )
    if opened is None:
        return
    if opened.get("indexing"):
        start = time.monotonic()
        try:
            done = run.server.wait_for("index", {"done", "failed"}, run.timeout)
        except RpcError as exc:
            run.check("index done", False, exc.message)
            return
        took = time.monotonic() - start
        if done.get("event") == "failed":
            # A tshark crash is tshark's bug (Wireshark's newer test captures
            # crash 4.2.2 while indexing too), as for a request.
            status = "note" if _tsharks_own(str(done.get("message", ""))) else "problem"
            run.report.steps.append(Step("index", status, took, json.dumps(done)[:400]))
            return
        run.report.steps.append(Step("index", "ok", took))
    info = run.call("capture_info", "capture_info") or {}
    frames = int(info.get("frames") or info.get("packets") or 0)
    run.report.frames = frames
    expected = record_count(path)
    if expected is not None:
        run.check("frames = tshark", frames == expected, f"viewer {frames}, tshark {expected}")
    else:
        run.report.steps.append(Step("frames = tshark", "note", 0.0, "tshark's own count failed"))

    if run.quick:
        _quick(run, frames)
    else:
        _packet_list(run, frames)
        if frames:
            _details(run, frames)
            _filters_and_find(run)
            _streams(run)
        _statistics(run)
        _other(run, frames)
        _exports(run, path, frames)
    if frames:
        _sessions(run)
        _overview(run, frames)
        base = _replay(run, path)
        if base is not None:
            _replay_several(run, path, base)
        _follow(run, path, frames)
    # Reopening reads the saved index: same rows.
    again = run.call(
        "reopen (saved index)",
        "open",
        {
            "path": str(path),
            "stream": True,
            "names": NAMES,
            "columns": [],
            "coloring": {"rules": COLORING},
            "cache": {"dir": str(cache), "maxBytes": 1 << 30},
        },
    )
    if again is not None and not again.get("indexing"):
        page = run.call("list after reopen", "list_packets", {"offset": 0, "limit": 50}) or {}
        run.check(
            "reopen total",
            page.get("total") == frames,
            f"total {page.get('total')} after reopening, {frames} before",
        )


def _quick(run: Run, frames: int) -> None:
    """The parts most likely to meet a malformed capture, for big sets of
    small captures (tcpdump's tests): a page, a sort, the first and last
    details, one filter, the main statistics, triage and an export."""
    page = run.call("list first page", "list_packets", {"offset": 0, "limit": 200}) or {}
    run.check("list total", page.get("total") == frames, f"total {page.get('total')} vs {frames}")
    run.call(
        "sort info", "list_packets", {"offset": 0, "limit": 20, "sort": {"field": "_ws.col.info"}}
    )
    names: set[str] = set()
    for n in sorted({1, frames} - {0}):
        detail = run.call(f"detail {n}", "packet_detail", {"number": n})
        if detail:
            _collect_names(detail.get("tree") or [], names)
            _check_tree(run, n, detail)
    if names:
        run.call("field_types", "field_types", {"fields": sorted(names)[:500]})
    run.call("filter ip", "set_filter", {"expr": "ip || ipv6"})
    run.call("list ip", "list_packets", {"offset": 0, "limit": 50})
    run.call("filter clear", "set_filter", {"expr": ""})
    for params in ({"kind": "phs"}, {"kind": "conversations", "type": "ip"}, {"kind": "expert"}):
        run.call(f"stats {params['kind']}", "stats", params)
    tcp = run.first_frame("tcp") if frames else None
    if tcp is not None:
        run.call("follow tcp", "follow_stream", {"proto": "tcp", "frame": tcp})
    run.call("voip calls", "voip_calls", {})
    run.call("triage", "triage", {})
    run.call("capture profile", "capture_profile", {})
    run.call("comments", "packet_comments", {"frames": list(range(1, min(frames, 50) + 1))})
    dest = run.work / "all.pcapng"
    if run.call("export pcapng", "export", {"kind": "pcapng", "dest": str(dest), "filter": ""}):
        run.check_written("export pcapng count", dest, "pcapng", frames)


def _packet_list(run: Run, frames: int) -> None:
    page = run.call("list first page", "list_packets", {"offset": 0, "limit": 200}) or {}
    rows = page.get("rows") or []
    run.check("list total", page.get("total") == frames, f"total {page.get('total')} vs {frames}")
    run.check(
        "first page rows",
        len(rows) == min(200, frames),
        f"{len(rows)} rows, expected {min(200, frames)}",
    )
    if frames > 200:
        last = run.call("list last page", "list_packets", {"offset": frames - 50, "limit": 50})
        got = len((last or {}).get("rows") or [])
        run.check("last page rows", got == 50, f"{got} rows on the last page")
    for field_name in (
        "frame.number",
        "_ws.col.def_src",
        "_ws.col.protocol",
        "frame.len",
        "_ws.col.info",
    ):
        for desc in (False, True):
            res = run.call(
                f"sort {field_name}{' desc' if desc else ''}",
                "list_packets",
                {"offset": 0, "limit": 20, "sort": {"field": field_name, "desc": desc}},
            )
            if res is not None and field_name == "frame.number" and frames:
                first = (res.get("rows") or [{}])[0]
                want = frames if desc else 1
                got = first.get("frame", first.get("number"))
                run.check("sort by number", got == want, f"first row {got}, expected {want}")
    for fmt in ("relative", "delta_displayed", "delta_captured", "absolute", "utc", "epoch"):
        run.call(f"time {fmt}", "list_packets", {"offset": 0, "limit": 50, "timeFormat": fmt})
    run.call(
        "sort by delta time",
        "list_packets",
        {
            "offset": 0,
            "limit": 20,
            "sort": {"field": "frame.time_relative"},
            "timeFormat": "delta_displayed",
        },
    )
    if frames:
        run.call(
            "overview",
            "view_overview",
            {"buckets": 400, "sort": None, "timeFormat": "relative"},
        )


def _details(run: Run, frames: int) -> None:
    picks = sorted({1, (frames + 1) // 2, frames})
    names: set[str] = set()
    for n in picks:
        detail = run.call(f"detail {n}", "packet_detail", {"number": n})
        if detail:
            _collect_names(detail.get("tree") or [], names)
            _check_tree(run, n, detail)
    if frames <= 10_000:
        run.call("detail two-pass", "packet_detail", {"number": picks[-1], "twoPass": True})
    run.call("detail quick", "packet_detail", {"number": frames, "mode": "quick", "window": 50})
    if names:
        run.call("field_types", "field_types", {"fields": sorted(names)[:500]})
    run.call(
        "bytes export", "export", {"kind": "bytes", "number": 1, "dest": str(run.work / "b.bin")}
    )


def _collect_names(nodes: list[dict[str, Any]], out: set[str]) -> None:
    for node in nodes:
        if node.get("name"):
            out.add(node["name"])
        _collect_names(node.get("children") or [], out)


def _check_tree(run: Run, n: int, detail: dict[str, Any]) -> None:
    """Each field must lie in its byte source, with its raw value there. A
    field that fits no source at all is tshark's own position (its Babel
    dissector reports offsets past the packet): a note, not our problem. So
    is a bit field outside its source (its value is the masked one, no
    bytes to compare), which another source holds only by its length: BMC's
    fields in "Bit-reversed Data" mostly carry frame offsets, so a coding
    group at 17 fits the frame's range but not its bytes."""
    data = [bytes.fromhex(s.get("hex") or "") for s in detail.get("sources") or []]
    if not data:
        return
    wrong: list[str] = []
    upstream: list[str] = []

    def fits(i: int, pos: int, size: int, raw: str) -> bool:
        if pos + size > len(data[i]):
            return False
        return len(raw) != 2 * size or data[i][pos : pos + size].hex() == raw

    def holds(i: int, pos: int, size: int, raw: str) -> bool:
        """Evidence that source ``i`` is the field's: its bytes there, or, for
        a field without a value (QUIC's CRYPTO data), its range."""
        masked = bool(raw) and len(raw) != 2 * size
        return not masked and fits(i, pos, size, raw)

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            pos, size, src = node.get("pos"), node.get("size"), node.get("src", 0)
            if isinstance(pos, int) and isinstance(size, int) and 0 <= src < len(data):
                raw = node.get("value") or ""
                if not fits(src, pos, size, raw):
                    what = f"{node.get('name') or node.get('label', '')[:30]} {pos}+{size} in {src}"
                    others = [i for i in range(len(data)) if i != src and holds(i, pos, size, raw)]
                    (wrong if others else upstream).append(
                        what + (f", fits {others}" if others else "")
                    )
            walk(node.get("children") or [])

    walk(detail.get("tree") or [])
    run.check(f"detail {n} byte sources", not wrong, "; ".join(wrong[:4]))
    if upstream:
        run.report.steps.append(
            Step(f"detail {n} tshark positions", "note", 0.0, "; ".join(upstream[:4]))
        )


def _filters_and_find(run: Run) -> None:
    for expr in ("ip || ipv6", "tcp", "udp", "frame.len > 100", "!(arp)"):
        res = run.call(f"filter {expr}", "set_filter", {"expr": expr})
        if res is None:
            continue
        count = run.call(f"count {expr}", "count_matches", {"filter": expr})
        shown = res.get("matchCount")
        if count is not None:
            run.check(
                f"filter {expr} count",
                count.get("count") == shown,
                f"set_filter {shown}, count_matches {count}",
            )
        run.call(f"list {expr}", "list_packets", {"offset": 0, "limit": 100})
    run.call("filter clear", "set_filter", {"expr": ""})
    for mode, value, where in (
        ("string", "a", "bytes"),
        ("string", "a", "list"),
        ("string", "a", "details"),
        ("regex", "[0-9]{3}", "details"),
        ("hex", "00", "bytes"),
        ("filter", "frame.len > 60", "bytes"),
    ):
        run.call(
            f"find {mode} in {where}", "find_packet", {"mode": mode, "value": value, "in": where}
        )
    run.call("mark", "mark_packets", {"frames": [1]})
    run.call("find marked", "find_packet", {"mode": "marked"})
    run.call("neighbor", "neighbor_frame", {"frame": 1, "direction": "next"})
    run.call("ignore", "ignore_packets", {"frames": [1]})
    run.call("expert with ignored", "expert_summary", {})
    run.call("unignore", "unignore_all", {})
    run.call("filter hints", "filter_hints", {"expr": 'http.host == "Example" && tcp.port == 1'})
    for fld in ("ip.src", "frame.len", "_ws.col.protocol", "eth.src"):
        run.call(f"values {fld}", "field_values", {"field": fld, "limit": 20})


def _streams(run: Run) -> None:
    for proto, flt in (
        ("tcp", "tcp"),
        ("udp", "udp"),
        ("tls", "tls"),
        ("http", "http"),
        ("http2", "http2"),
        ("quic", "quic"),
        ("websocket", "websocket"),
    ):
        frame = run.first_frame(flt)
        if frame is not None:
            res = run.call(f"follow {proto}", "follow_stream", {"proto": proto, "frame": frame})
            if res is not None and not res.get("hint"):
                segs = res.get("segments")
                run.check(
                    f"follow {proto} segments", isinstance(segs, list), f"segments {segs!r:.80}"
                )
    tcp = run.first_frame("tcp")
    if tcp is not None:
        run.call("tcp graph", "tcp_graph", {"frame": tcp})
    run.call("flow graph", "flow_graph", {"offset": 0, "limit": 200})
    voip = run.call("voip calls", "voip_calls", {})
    streams = (voip or {}).get("streams") or []
    if streams:
        key = streams[0].get("key", streams[0])
        run.call("rtp stream", "rtp_stream", {"stream": key})
        run.call(
            "rtp audio",
            "rtp_audio",
            {"stream": key, "dest": str(run.work / "a.wav"), "format": "wav"},
        )
    run.call("voip heuristic", "voip_calls", {"heuristic": True})


STATS: list[dict[str, Any]] = [
    {"kind": "phs"},
    *({"kind": "conversations", "type": t} for t in ("eth", "ip", "ipv6", "tcp", "udp")),
    *({"kind": "endpoints", "type": t} for t in ("eth", "ip", "ipv6", "tcp", "udp")),
    {"kind": "io"},
    {
        "kind": "io",
        "series": [{"metric": "packets", "filter": "tcp"}, {"metric": "sum", "field": "frame.len"}],
    },
    {"kind": "expert"},
    {"kind": "properties"},
    *({"kind": "http", "type": t} for t in ("packets", "requests", "load")),
    {"kind": "dns"},
    {"kind": "plen"},
    {"kind": "srt", "type": "auto"},
    {"kind": "sip"},
    {"kind": "credentials"},
    *({"kind": "ipv4", "type": t} for t in ("addresses", "srcdst", "ptype", "dests")),
    *({"kind": "ipv6", "type": t} for t in ("addresses", "srcdst", "ptype", "dests")),
    {"kind": "multicast"},
    {"kind": "hosts"},
    {"kind": "sctp"},
    {"kind": "conversations", "type": "tcp", "filter": "tcp.port == 80"},
]


def _statistics(run: Run) -> None:
    for params in STATS:
        label = " ".join(str(v) if not isinstance(v, list) else "series" for v in params.values())
        res = run.call(f"stats {label}", "stats", params)
        if res is not None:
            run.check(
                f"stats {label} shape",
                isinstance(res.get("rows"), list) and isinstance(res.get("columns"), list),
                f"keys {sorted(res)[:8]}",
            )
    run.call("expert summary", "expert_summary", {})


def _other(run: Run, frames: int) -> None:
    objects = run.call("export objects", "export_objects", {})
    for obj in ((objects or {}).get("objects") or [])[:2]:
        run.call(
            "save object",
            "save_objects",
            {"ids": [obj.get("id")], "dir": str(run.work)},
        )
    run.call("comments", "packet_comments", {"frames": list(range(1, min(frames, 50) + 1))})
    run.call("triage", "triage", {})
    run.call("capture profile", "capture_profile", {})
    run.call("scans", "scans", {})
    run.call("file format", "file_format", {})
    if frames:
        run.call("colors again", "set_coloring", {"rules": COLORING})


def _exports(run: Run, path: Path, frames: int) -> None:
    for kind in ("pcapng", "pcap"):
        dest = run.work / f"all.{kind}"
        if (
            run.call(f"export {kind}", "export", {"kind": kind, "dest": str(dest), "filter": ""})
            is None
        ):
            continue
        # pcap can't hold every link type; a refusal is reported as an error above.
        run.check_written(f"export {kind} count", dest, kind, frames)
    for kind in ("csv", "json"):
        dest = run.work / f"list.{kind}"
        if run.call(f"export {kind}", "export", {"kind": kind, "dest": str(dest)}) is None:
            continue
        text = dest.read_text(encoding="utf-8")
        if kind == "json":
            try:
                rows = json.loads(text)
                run.check("export json rows", len(rows) == frames, f"{len(rows)} rows")
            except ValueError as exc:
                run.check("export json parses", False, str(exc))
        else:
            run.check("export csv rows", text.count("\n") >= frames, f"{text.count(chr(10))} lines")
    for fmt in ("text", "pdml", "json"):
        dest = run.work / f"diss.{fmt}"
        res = run.call(
            f"export dissections {fmt}",
            "export",
            {"kind": "dissections", "format": fmt, "dest": str(dest), "filter": "", "bytes": True},
        )
        if res is not None and fmt == "json" and frames:
            try:
                run.check(
                    "dissections json", len(json.loads(dest.read_text("utf-8"))) == frames, "count"
                )
            except ValueError as exc:
                run.check("dissections json parses", False, str(exc)[:200])
    run.call(
        "edit dedup", "edit_capture", {"operation": "dedup", "dest": str(run.work / "d.pcapng")}
    )
    if path.suffix != ".gz":
        run.call("probe file", "probe_file", {"path": str(path)})


def _count(run: Run, flt: str) -> int | None:
    res = run.call(f"count {flt}", "count_matches", {"filter": flt})
    return None if res is None else int(res["count"])


SESSION_ROWS = 30  # row filters counted per table
OVERVIEW_ROWS = 3  # rows counted per overview card
BODIES = 3  # HTTP response bodies read per capture


def _overview(run: Run, frames: int) -> None:
    """The capture overview: every packet counted once, the timeline adding
    up, and its rows' filters valid. Rows that count packets (addresses, DNS
    results) match their filters exactly; protocols are the hierarchy's
    layers, which a filter can exceed (a UDP header quoted in an ICMP error is
    no layer); the others count messages or connections, so their filters
    only have to match some."""
    res = run.call("overview", "overview", {})
    if res is None:
        return
    timeline = res["timeline"]
    run.check(
        "overview totals",
        res["packets"] == frames
        and sum(timeline["packets"]) == frames
        and sum(timeline["bytes"]) == res["bytes"]
        and len(timeline["packets"]) <= 120,
        f"{res['packets']} packets of {frames}, timeline {sum(timeline['packets'])} packets, "
        f"{sum(timeline['bytes'])} of {res['bytes']} bytes in {len(timeline['packets'])} buckets",
    )
    exact = [res["addresses"], res["dns"]["rcodes"]]
    at_least = [res["protocols"]]
    loose = [res["services"], res["tls"]["versions"], res["tls"]["servers"]]
    loose += [res["http"][k] for k in ("methods", "statuses", "contentTypes", "hosts")]
    loose += [res["dns"][k] for k in ("types", "names")]
    for card in exact + at_least + loose:
        for item in card["items"][:OVERVIEW_ROWS]:
            if not item.get("filter"):
                continue
            got = _count(run, item["filter"])
            if got is None:
                continue
            kind = "exact" if card in exact else "at least" if card in at_least else "some"
            own = None
            if kind == "at least" and got < item["count"]:
                own = hierarchy_count(run.report.capture, item["filter"])
            status = overview_row_status(kind, got, item["count"], own)
            detail = f"{item['filter']} matches {got}, the card counts {item['count']}"
            if status == "note":
                detail += f" ({HIERARCHY_NOTE})"
            run.report.steps.append(
                Step("overview row filter", status, 0.0, "" if status == "ok" else detail)
            )


HIERARCHY_NOTE = "tshark's own protocol hierarchy counts that too: its filter disagrees with it"


def overview_row_status(kind: str, got: int, count: int, hierarchy: int | None = None) -> str:
    """How an overview row's filter compares with the card's count: ``exact``
    rows match it, protocol rows (``at least``) match at least it, the rest
    match something. A protocol row matching fewer is a note when tshark's
    own protocol hierarchy, run apart (``hierarchy``, :func:`hierarchy_count`),
    counts what the card does: tshark dissecting a packet one way while it
    builds the hierarchy and another for the filter, not our counting. Seen
    with tshark 4.6: ``_ws.malformed`` (dpnss/epl/nfapi_coverage: card
    3/3/10, filter 2/0/4), ``_ws.dissector_bug`` (geonw_stale_sec_tvb) and
    ``data`` (meta_coverage: frames 8 to 11 are atm:eth:data in the
    hierarchy and atm:gprs-ns:bssgp under ``-Y data``); 4.2.2 agrees
    with itself."""
    if kind == "exact":
        ok = got == count
    elif kind == "at least":
        ok = got >= count
        if not ok and hierarchy == count:
            return "note"
    else:
        ok = got >= 1
    return "ok" if ok else "problem"


_PHS_ROW = re.compile(r"( *)(\S+)\s+frames:(\d+)")


def hierarchy_count(capture: str, name: str) -> int | None:
    """Packets tshark's own protocol hierarchy (``-z io,phs``) counts for a
    protocol, as the overview adds them up: every row of that name, but not
    one nested inside another of the same name."""
    out = own_tshark([*tshark_args(), "-q", "-r", capture, "-z", "io,phs"])
    if out is None:
        return None
    return phs_count(out, name)


def phs_count(report: str, name: str) -> int | None:
    """:func:`hierarchy_count` over a report's text; None without a report."""
    if "Protocol Hierarchy Statistics" not in report:
        return None
    total = 0
    path: list[tuple[int, str]] = []  # (indentation, name) of the rows above
    for line in report.split("\n"):
        row = _PHS_ROW.match(line)
        if not row:
            continue
        depth = len(row[1])
        while path and path[-1][0] >= depth:
            path.pop()
        if row[2] == name and all(above != name for _, above in path):
            total += int(row[3])
        path.append((depth, row[2]))
    return total


def _sessions(run: Run) -> None:
    """The HTTP, DNS and TLS session tables, checked against tshark's own
    filters: one row per request message and per query frame, one connection
    per TCP stream or QUIC connection with a ClientHello, and each row's
    filter matching its packets."""
    http = run.call("sessions http", "stats", {"kind": "http_requests"})
    if http is not None:
        rows = http["rows"]
        summary = http.get("summary") or {}
        messages = http_request_messages(run.report.capture)
        if messages is not None:
            run.check(
                "sessions http rows",
                len(rows) == messages == summary.get("requests"),
                f"{len(rows)} rows, summary {summary}, {messages} requests",
            )
        for row in rows[:SESSION_ROWS]:
            want = 2 if row.get("response") else 1
            got = _count(run, row["filter"])
            run.check(
                "sessions http row filter",
                got == want,
                f"{row['filter']} matches {got}, expected {want}",
            )
        answered = [r for r in rows if r.get("response")]
        for row in answered[:BODIES]:
            body = run.call("http body", "http_body", {"frame": row["response"]})
            if body is not None:
                run.check(
                    "http body shape",
                    body_shape_ok(body),
                    f"size {body['size']}, {len(body['hex'])} hex digits"
                    + (" (truncated)" if body.get("truncated") else ""),
                )
    dns = run.call("sessions dns", "stats", {"kind": "dns_queries"})
    if dns is not None:
        rows = dns["rows"]
        summary = dns.get("summary") or {}
        frames = _count(run, "dns && dns.flags.response == 0")
        if frames is not None:
            run.check(
                "sessions dns rows",
                len(rows) == frames == summary.get("queries"),
                f"{len(rows)} rows, summary {summary}, {frames} query frames",
            )
        for row in rows[:SESSION_ROWS]:
            want = 1 if row["cells"][7] == "No response" else 2
            got = _count(run, row["filter"])
            run.check(
                "sessions dns row filter",
                got == want,
                f"{row['filter']} matches {got}, expected {want}",
            )
    tls = run.call("sessions tls", "stats", {"kind": "tls_servers"})
    if tls is not None:
        rows = tls["rows"]
        summary = tls.get("summary") or {}
        conns = tls_connections(run.report.capture)
        if conns is not None:
            run.check(
                "sessions tls connections",
                sum(r["cells"][3] for r in rows) == summary.get("connections") == conns,
                f"rows {sum(r['cells'][3] for r in rows)}, summary {summary}, tshark {conns}",
            )
        for row in rows[:SESSION_ROWS]:
            got = _count(run, row["filter"])
            run.check(
                "sessions tls row filter",
                got is not None and got >= row["cells"][3],
                f"{row['filter']} matches {got} packets for {row['cells'][3]} connections",
            )


def body_shape_ok(body: dict[str, Any]) -> bool:
    """An http_body answer: hex digits for ``size`` bytes, or for fewer when
    it says ``truncated`` (a body past MAX_BODY_BYTES, 16 MiB, comes cut:
    http_xpress_blocks' decompressed 32 MiB)."""
    digits, size = len(body["hex"]), body["size"]
    whole = digits == 2 * size if not body.get("truncated") else 0 < digits < 2 * size
    return whole and digits % 2 == 0 and all(c in "0123456789abcdef" for c in body["hex"][:2000])


def http_request_messages(capture: str) -> int | None:
    """HTTP request messages as tshark reads them (pipelined requests share a packet)."""
    out = own_tshark([*tshark_args(), "-r", capture, *HTTP_REQUEST_ARGS])
    if out is None:
        return None
    # (lines of fields only: tshark 4.6's RDP dissector prints "(84) looks like we
    # have a non completed packet..." to stdout, which counted as requests)
    return sum(
        len([m for m in methods.split("\x1e") if m])
        for number, _, methods in (line.partition("\t") for line in out.split("\n"))
        if number.isdigit()
    )


HTTP_REQUEST_ARGS = (
    "-Y", "http.request", "-T", "fields", "-e", "frame.number", "-e", "http.request.method",
    "-E", "occurrence=a", "-E", "aggregator=\x1e",
)  # fmt: skip
TLS_HELLO_ARGS = (
    "-Y", "tls.handshake.type == 1",
    "-T", "fields", "-e", "tcp.stream", "-e", "quic.connection.number",
)  # fmt: skip


def tls_connections(capture: str) -> int | None:
    """TCP streams and QUIC connections with a ClientHello, as tshark reads them."""
    out = own_tshark([*tshark_args(), "-r", capture, *TLS_HELLO_ARGS])
    if out is None:
        return None
    keys = set()
    for line in out.split("\n"):
        tcp, _, quic = line.partition("\t")
        tcp, quic = tcp.split(",")[0], quic.split(",")[0]
        if tcp.isdigit() or quic.isdigit():  # (not what a dissector printed, as above)
            keys.add(f"tcp {tcp}" if tcp else f"quic {quic}")
    return len(keys)


FOLLOW_MAGICS = {
    bytes.fromhex(m)
    for m in ("a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1", "a1b2cd34", "34cdb2a1", "0a0d0d0a")
}
FOLLOW_PIECES = 4  # the copy grows in this many writes, cut anywhere (mid-record too)
FOLLOW_PAGE = 200


def _page_cells(run: Run, name: str, offset: int) -> list[list[Any]] | None:
    page = run.call(name, "list_packets", {"offset": offset, "limit": FOLLOW_PAGE})
    return None if page is None else [r.get("cells") for r in page.get("rows") or []]


def _follow(run: Run, path: Path, frames: int) -> None:
    """Follow Growing File: a copy written in pieces (cut mid-record) while
    it is followed must end with tshark's packets and the rows the plain
    open showed."""
    with path.open("rb") as fh:
        if fh.read(4) not in FOLLOW_MAGICS:
            return  # (compressed or another format: refused, by design)
    last = max(0, frames - FOLLOW_PAGE)
    before = [
        _page_cells(run, "follow: first rows", 0),
        _page_cells(run, "follow: last rows", last),
    ]
    data = path.read_bytes()
    copy = run.work / f"growing{path.suffix}"
    cuts = sorted({len(data) * i // FOLLOW_PIECES for i in range(1, FOLLOW_PIECES)} | {24})
    copy.write_bytes(data[: cuts[0]])

    def writer() -> None:
        with copy.open("ab") as fh:
            for a, b in zip(cuts, [*cuts[1:], len(data)], strict=True):
                time.sleep(0.3)
                fh.write(data[a:b])
                fh.flush()

    thread = threading.Thread(target=writer, daemon=True)
    thread.start()
    opened = run.call(
        "follow open",
        "open",
        {
            "path": str(copy),
            "follow": True,
            "stream": True,
            "names": NAMES,
            "columns": [],
            "coloring": {"rules": COLORING},
        },
    )
    thread.join()
    if opened is None:
        return
    deadline = time.monotonic() + run.timeout
    total = -1
    while time.monotonic() < deadline:
        page = run.server.call("list_packets", {"offset": 0, "limit": 1}, run.timeout)
        total = page.get("total", -1)
        if total >= frames:
            break
        time.sleep(0.2)
    run.check("follow total", total == frames, f"{total} packets shown, {frames} in the capture")
    run.call("follow stop", "capture_stop", {})
    try:
        done = run.server.wait_for("index", {"done", "failed"}, run.timeout)
    except RpcError as exc:
        run.check("follow done", False, exc.message)
        return
    info = done.get("info") or {}
    run.check(
        "follow done",
        done.get("event") == "done" and info.get("frames") == frames,
        json.dumps(done)[:300],
    )
    warnings = [w for w in info.get("warnings") or [] if "Following the file stopped" in w]
    run.check("follow no warning", not warnings, "; ".join(warnings)[:300])
    after = [
        _page_cells(run, "follow: first rows after", 0),
        _page_cells(run, "follow: last rows after", last),
    ]
    for i, (a, b) in enumerate(zip(before, after, strict=True)):
        if a is None or b is None:
            continue
        diff = next((n for n, (x, y) in enumerate(zip(a, b, strict=False)) if x != y), None)
        run.check(
            f"follow rows {'first' if i == 0 else 'last'}",
            diff is None and len(a) == len(b),
            f"{len(a)} vs {len(b)} rows" if diff is None else f"row {diff}: {a[diff]} vs {b[diff]}",
        )


# --- replay to service -------------------------------------------------------

# Streams a replay check sends: tshark's Follow runs once for each of them.
REPLAY_STREAMS = 30
REPLAY_SCOPE = f"tcp.stream < {REPLAY_STREAMS} || udp.stream < {REPLAY_STREAMS}"
# Follow's stand-in for bytes the capture lacks (a replay leaves them out).
MISSING = re.compile(rb"\[\d+ bytes missing in capture file\]\x00?")


class Sink:
    """A local TCP server and UDP socket keeping what each connection and
    datagram brought (the services a replay check sends to)."""

    def __init__(self) -> None:
        self.tcp = socket.create_server(("127.0.0.1", 0), backlog=1024)
        self.tcp.setblocking(False)
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.udp.bind(("127.0.0.1", 0))
        self.udp.setblocking(False)
        self.connections: list[bytearray] = []
        self.reset: list[bool] = []
        self.datagrams: list[bytes] = []
        self._sel = selectors.DefaultSelector()
        self._sel.register(self.tcp, selectors.EVENT_READ)
        self._sel.register(self.udp, selectors.EVENT_READ)
        self._open = 0
        self._last = time.monotonic()
        self._stopping = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def port(self, proto: str) -> int:
        return int((self.tcp if proto == "tcp" else self.udp).getsockname()[1])

    def _loop(self) -> None:
        deadline = 0.0
        while True:
            now = time.monotonic()
            if self._stopping.is_set():
                deadline = deadline or now + 10
                if now > deadline or (not self._open and now - self._last > 0.5):
                    break
            for key, _ in self._sel.select(0.05):
                self._last = time.monotonic()
                sock = key.fileobj
                assert isinstance(sock, socket.socket)
                if sock is self.tcp:
                    with contextlib.suppress(BlockingIOError):
                        conn, _ = self.tcp.accept()
                        conn.setblocking(False)
                        self._sel.register(conn, selectors.EVENT_READ, len(self.connections))
                        self.connections.append(bytearray())
                        self.reset.append(False)
                        self._open += 1
                elif sock is self.udp:
                    with contextlib.suppress(BlockingIOError):
                        self.datagrams.append(self.udp.recv(65536))
                else:
                    self._read(sock, key.data)
        for key in list(self._sel.get_map().values()):
            self._sel.unregister(key.fileobj)
            key.fileobj.close()  # type: ignore[union-attr]
        self._sel.close()

    def _read(self, sock: socket.socket, i: int) -> None:
        try:
            chunk = sock.recv(1 << 16)
        except BlockingIOError:
            return
        except OSError:
            self.reset[i] = True
            chunk = b""
        if chunk:
            self.connections[i] += chunk
            return
        self._sel.unregister(sock)
        sock.close()
        self._open -= 1

    def close(self) -> None:
        """Wait for the connections to end (10 s at most), then close everything."""
        self._stopping.set()
        self._thread.join()


def follow_payloads(path: Path) -> list[bytes] | None:
    """What tshark's Follow says each direction of the first REPLAY_STREAMS
    TCP streams carried (None: see own_tshark)."""
    args = [*tshark_args(), "-q", "-r", str(path)]
    for i in range(REPLAY_STREAMS):
        args += ["-z", f"follow,tcp,raw,{i}"]
    out = own_tshark(args, timeout=600)
    if out is None:
        return None
    sides: list[bytearray] = []
    found: list[bytearray] = []
    for line in out.split("\n"):
        if line.startswith("Follow: "):
            sides = [bytearray(), bytearray()]
            found += sides
        elif line.startswith(("=", "Filter:", "Node ")) or not line.strip():
            continue
        elif sides:
            with contextlib.suppress(ValueError):
                data = bytes.fromhex(line.strip())
                if not MISSING.fullmatch(data):
                    sides[1 if line.startswith("\t") else 0] += data
    return [bytes(t) for t in found if t]


def segment_payloads(path: Path) -> tuple[list[bytes], list[bytes]] | None:
    """Each direction of the first REPLAY_STREAMS TCP streams as its
    segments' payloads in sequence order, every byte once (the first copy;
    a packet cut by the snapshot length gives the bytes captured), from its
    first SYN's sequence number + 1 as the replay planner and a TCP receiver
    take them (a SYN's own data starts there too), and the payload of each
    datagram of the first UDP streams. (Follow UDP Stream would do for the
    datagrams, but tshark 4.2.2 crashes on some exported PDUs. tshark 4.6's
    Follow keeps data a segment sent at the SYN's own sequence number, which
    4.2's dropped: m3ua_coverage's first byte.)"""
    n = REPLAY_STREAMS
    args = [
        *tshark_args(),
        "-r",
        str(path),
        "-Y",
        f"(tcp.stream < {n} && (tcp.payload || tcp.flags.syn == 1)) || udp.stream < {n}",
    ]
    # Each packet's outermost TCP or UDP header (replay.parse_record): the first
    # occurrences, and the protocol list to tell which comes first.
    args += ["-T", "fields", "-E", "occurrence=f"]
    for name in (
        "frame.protocols",
        "tcp.stream",
        "ip.src",
        "ipv6.src",
        "tcp.srcport",
        "tcp.seq_raw",
        "tcp.payload",
        "udp.payload",
        "tcp.flags.syn",
    ):
        args += ["-e", name]
    out = own_tshark(args, timeout=600)
    if out is None:
        return None  # (see own_tshark)
    sides: dict[tuple[str, ...], dict[int, bytes]] = {}
    starts: dict[tuple[str, ...], int] = {}  # the first SYN's sequence number + 1
    udp: list[bytes] = []
    for line in out.split("\n"):
        layers, *cells = line.split("\t")
        if len(cells) != 8:
            continue
        outer = next(
            (p for p in layers.split(":") if p in ("tcp", "udp", "icmp", "icmpv6")),
            "tcp" if cells[4] else "udp",
        )
        with contextlib.suppress(ValueError):
            if outer == "tcp" and cells[4]:
                key = (cells[0], cells[1] or cells[2], cells[3])
                seq = int(cells[4])
                if cells[7] in ("1", "True", "true"):
                    seq += 1
                    starts.setdefault(key, seq)
                if cells[5]:
                    side = sides.setdefault(key, {})
                    side.setdefault(seq, bytes.fromhex(cells[5].replace(":", "")))
            elif outer == "udp" and cells[6]:
                udp.append(bytes.fromhex(cells[6].replace(":", "")))
    tcp = []
    for key, segments in sides.items():
        data = bytearray()
        end = starts.get(key)
        for seq in sorted(segments):  # (no wrap-around: these are short test captures)
            payload = segments[seq]
            if end is None:
                end = seq
            if seq + len(payload) > end:
                data += payload[max(0, end - seq) :]
                end = seq + len(payload)
        tcp.append(bytes(data))
    return tcp, udp


@dataclass
class Baseline:
    """What a clean replay of one capture sent and what arrived: a replay of
    two copies must send and deliver each of it twice."""

    targets: dict[str, dict[str, Any]]
    sent: int
    connections: Counter[bytes]
    datagrams: Counter[bytes]


def _replay(run: Run, path: Path) -> Baseline | None:
    """Replay the first streams' client side into local servers, at no
    pauses, and check what arrived against tshark's Follow. Returns what
    a clean replay (no errors, nothing lost to resets) sent and delivered."""
    known = run.call("replay targets", "replay_targets", {"filter": REPLAY_SCOPE})
    targets = (known or {}).get("targets") or []
    if not targets:
        return None
    sink = Sink()
    try:
        res = run.call(
            "replay",
            "replay",
            {
                "filter": REPLAY_SCOPE,
                "speed": 0,
                "targets": {
                    t["key"]: {"ip": "127.0.0.1", "port": sink.port(t["proto"])} for t in targets
                },
            },
        )
    finally:
        sink.close()
    if res is None:
        return None
    cut = replay_cut_short(res.get("log") or [])
    if cut:
        # tshark crashed or was killed (MemoryWatch) partway: what it read
        # before was sent, so nothing below can add up. Its failure, not ours.
        run.report.steps.append(Step("replay", "note", 0.0, cut))
        return None
    sent = {t["key"]: t for t in res.get("targets") or []}
    planned = sum(t["bytes"] for t in targets)
    errors = [f"{k}: {e}" for k, t in sent.items() for e in t.get("errors") or []]
    # Datagrams larger than UDP carries (a jumbogram, a malformed length) are
    # never sent, and the replay says so: the capture's, not a problem.
    oversized = sum(t.get("tooLarge", 0) for t in sent.values())
    only_oversized = oversized and oversized == sum(t["errorCount"] for t in sent.values())
    unsent = sum(t["dropped"] for t in sent.values()) if only_oversized else 0
    run.check(
        "replay sent = planned",
        sum(t["bytes"] for t in sent.values()) + unsent == planned,
        f"{sum(t['bytes'] for t in sent.values())} bytes sent, {planned} planned",
    )
    if only_oversized:
        run.report.steps.append(
            Step("replay errors", "note", 0.0, f"{oversized} datagrams larger than UDP carries")
        )
    else:
        run.check("replay errors", not errors, "; ".join(errors)[:600])
    tcp_sent = sum(t["bytes"] - t["dropped"] for t in sent.values() if t["key"].startswith("tcp"))
    tcp_got = sum(len(c) for c in sink.connections)
    if tcp_got < tcp_sent and any(sink.reset):
        # A recorded reset, replayed at no pauses: the receiver drops what
        # its server hadn't read yet (mptcp-v0.pcap).
        run.report.steps.append(
            Step("replay tcp received", "note", 0.0, f"{tcp_sent - tcp_got} bytes lost to resets")
        )
    else:
        run.check(
            "replay tcp received",
            tcp_got == tcp_sent,
            f"{tcp_got} bytes arrived, {tcp_sent} sent",
        )
    datagrams = sum(t["datagrams"] for t in sent.values())
    run.check(
        "replay udp received",
        len(sink.datagrams) == datagrams,
        f"{len(sink.datagrams)} datagrams arrived, {datagrams} sent",
    )
    _compare_contents(run, path, sink)
    clean = (
        not errors
        and not any(sink.reset)
        and tcp_got == tcp_sent
        and len(sink.datagrams) == datagrams
    )
    if not clean:
        return None
    return Baseline(
        {t["key"]: t for t in targets},
        sum(t["bytes"] for t in sent.values()),
        Counter(bytes(c) for c in sink.connections),
        Counter(sink.datagrams),
    )


def _compare_contents(run: Run, path: Path, sink: Sink) -> None:
    """What the replay delivered against what tshark reads in the capture:
    each connection against Follow TCP Stream's directions (else the
    segments' payloads in sequence order), each datagram against
    ``udp.payload``. A note when the check's own tshark pass crashed or was
    killed (own_tshark): there is nothing to compare with then."""
    tcp = follow_payloads(path)
    payloads = segment_payloads(path)
    if tcp is None or payloads is None:
        why = "tshark's own pass for the comparison crashed or was killed"
        run.report.steps.append(Step("replay contents", "note", 0.0, why))
        return
    segments, udp = payloads

    def matches(i: int, sides: list[bytes]) -> bool:
        c = sink.connections[i]
        return any(f == c or (sink.reset[i] and f.startswith(c)) for f in sides)

    wrong = [i for i, c in enumerate(sink.connections) if c and not matches(i, tcp)]
    # Follow shows what a dissector hands its tap, which isn't always the
    # segments' payload (DTN's TCPCLv4 transfers): those count when they
    # equal the payloads put in sequence order.
    upstream = [i for i in wrong if matches(i, segments)] if wrong else []
    wrong = [i for i in wrong if i not in upstream]
    if upstream:
        run.report.steps.append(
            Step(
                "replay tcp = follow",
                "note",
                0.0,
                f"{len(upstream)} connections equal their segments' payloads, not Follow",
            )
        )
    first = bytes(sink.connections[wrong[0]]) if wrong else b""
    run.check(
        "replay tcp = segments",
        not wrong,
        f"{len(wrong)} of {len(sink.connections)} connections differ from every Follow direction"
        f" and the segments' payloads, e.g. {len(first)} bytes {first[:24].hex()}",
    )
    pool = Counter(udp)
    pool.subtract(d for d in sink.datagrams if d)  # (an empty one has no udp.payload)
    extra = -sum(n for n in pool.values() if n < 0)
    run.check("replay udp = payloads", not extra, f"{extra} datagrams the capture doesn't hold")


def replay_cut_short(log: list[dict[str, Any]]) -> str:
    """The replay log's line saying a capture was only partly replayed
    because tshark crashed or was killed while reading it (rtcp_coverage:
    4,923 of 70,955 bytes, after MemoryWatch killed tshark), else ``""``."""
    for line in log:
        text = str(line.get("text", ""))
        _, sep, why = text.partition(" packets read): ")
        if sep and "was only partly replayed" in text and _tsharks_own(why):
            return text[:300]
    return ""


def scope_copy(path: Path, work: Path) -> Path | None:
    """The packets a replay check reads (REPLAY_SCOPE) as a capture of their
    own, written by tshark; None when it can't write them as pcapng."""
    out = work / f"replayed-{path.stem}.pcapng"
    args = [*tshark_args(), "-r", str(path), "-Y", REPLAY_SCOPE, "-F", "pcapng", "-w", str(out)]
    try:
        done = subprocess.run(args, capture_output=True, timeout=600, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return out if done.returncode == 0 and out.exists() else None


# What a replay reads of a capture (replay.FILTER; a header an ICMP error
# quotes is left out later, by replay.parse_record).
REPLAYED = "tcp || udp"


def replayable(path: Path, flt: str) -> int | None:
    """How many packets of a capture matching ``flt`` tshark reads as replayable."""
    args = [*tshark_args(), "-r", str(path), "-Y", f"({flt}) && ({REPLAYED})"]
    args += ["-T", "fields", "-e", "frame.number"]
    out = own_tshark(args, timeout=600)
    if out is None:
        return None
    return sum(word.isdigit() for word in out.split())  # (not what a dissector printed)


def _replay_several(run: Run, path: Path, base: Baseline) -> None:
    """Replay the open capture together with a copy of what it replays, one
    after another (the copy first) and merged by time (the same times: every
    flow twice at once), and check that each sends and delivers exactly
    twice what one replay did. The targets merge by key and keep the open
    capture's packets (Go to Packet)."""
    copy = scope_copy(path, run.work)
    if copy is None:
        run.report.steps.append(
            Step("replay 2 captures", "note", 0.0, "tshark can't write the replayed packets")
        )
        return
    files = [str(copy)]
    known = run.call(
        "replay targets (2 captures)", "replay_targets", {"filter": REPLAY_SCOPE, "files": files}
    )
    if known is None:
        return
    rows = known.get("sources") or []
    same = len(rows) == 2 and not rows[1]["error"] and rows[0]["packets"] == rows[1]["packets"]
    if not same and len(rows) == 2 and not rows[1]["error"]:
        # tshark may not read its own copy the same way: a pcapng can't
        # always hold the original's link-layer details (an ATM Sniffer
        # file's LANE packets stop decoding as UDP). Then there is no
        # "twice the same" to check.
        here, there = replayable(path, REPLAY_SCOPE), replayable(copy, "frame")
        if here is not None and there is not None and here != there:
            detail = f"tshark reads {there} replayable packets in the copy, {here} here"
            run.report.steps.append(Step("replay 2 captures", "note", 0.0, detail))
            return
    run.check(
        "2 captures: same packets",
        same,
        json.dumps([{k: r.get(k) for k in ("name", "packets", "error")} for r in rows])[:400],
    )
    got = {t["key"]: t for t in known.get("targets") or []}
    wrong = sorted(
        k
        for k in set(got) | set(base.targets)
        if k not in got
        or k not in base.targets
        or got[k]["bytes"] != 2 * base.targets[k]["bytes"]
        or got[k]["firstFrame"] != base.targets[k]["firstFrame"]
    )
    run.check(
        "2 captures: targets",
        not wrong,
        f"{len(wrong)} targets differ from twice one capture's, e.g. "
        + json.dumps([got.get(wrong[0]), base.targets.get(wrong[0])] if wrong else [])[:400],
    )
    want_tcp = Counter({c: 2 * n for c, n in base.connections.items()})
    want_udp = Counter({d: 2 * n for d, n in base.datagrams.items()})
    for order, open_at in (("sequence", 1), ("merged", 0)):
        name = f"replay 2 captures ({order})"
        sink = Sink()
        try:
            res = run.call(
                name,
                "replay",
                {
                    "filter": REPLAY_SCOPE,
                    "files": files,
                    "openAt": open_at,
                    "order": order,
                    "speed": 0,
                    "targets": {
                        k: {"ip": "127.0.0.1", "port": sink.port(t["proto"])}
                        for k, t in base.targets.items()
                    },
                },
            )
        finally:
            sink.close()
        if res is None:
            continue
        cut = replay_cut_short(res.get("log") or [])
        if cut:  # (tshark's failure, as in _replay)
            run.report.steps.append(Step(name, "note", 0.0, cut))
            continue
        played = [s["name"] for s in res.get("sources") or []]
        if order == "sequence":
            run.check(
                f"{name}: order",
                played == [copy.name, path.name],
                f"played {played}, the open capture second",
            )
        sent = sum(t["bytes"] for t in res.get("targets") or [])
        run.check(f"{name}: sent", sent == 2 * base.sent, f"{sent} bytes, {2 * base.sent} expected")
        errors = [
            f"{t['key']}: {e}" for t in res.get("targets") or [] for e in t.get("errors") or []
        ]
        run.check(f"{name}: errors", not errors, "; ".join(errors)[:600])
        conns = Counter(bytes(c) for c in sink.connections)
        missing, extra = want_tcp - conns, conns - want_tcp
        run.check(
            f"{name}: tcp",
            not missing and not extra,
            f"{sum(missing.values())} expected connections missing, {sum(extra.values())} others"
            f" ({sum(conns.values())} arrived, {sum(want_tcp.values())} expected)",
        )
        got_udp = Counter(sink.datagrams)
        extra_udp = got_udp - want_udp
        run.check(f"{name}: udp", not extra_udp, f"{sum(extra_udp.values())} unexpected datagrams")
        lost = sum((want_udp - got_udp).values())
        if lost:
            # (Twice the datagrams at no pauses: the loopback socket's buffer
            # can overflow; the replay's own count says what was sent.)
            run.report.steps.append(
                Step(f"{name}: udp received", "note", 0.0, f"{lost} datagrams not received")
            )


# --- main --------------------------------------------------------------------


def machine_memory_mb() -> int | None:
    """The machine's memory in MB, or None when it can't be read."""
    with contextlib.suppress(ValueError, OSError, AttributeError):
        return os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") >> 20
    with contextlib.suppress(ValueError, OSError, subprocess.SubprocessError):
        out = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "hw.memsize"], capture_output=True, check=True, timeout=10
        ).stdout
        return int(out) >> 20
    return None


class Proc(NamedTuple):
    """One process as ``ps`` lists it (``cpu``: its %CPU; ``state``: its
    run state, "R…" while running or runnable; ``program``: the command's
    base name)."""

    pid: int
    ppid: int
    rss_kb: int
    cpu: float
    state: str
    program: str


def processes() -> list[Proc]:
    """Every process, from ``ps`` (POSIX; the CPU share is the process's
    lifetime average on Linux, a decaying one on macOS). macOS's ps writes
    the CPU share by the locale ("0,0" in pt_BR, where every row was
    dropped), so it runs in the C locale, and a comma is read too."""
    out = subprocess.run(
        ["/bin/ps", "-A", "-o", "pid=,ppid=,rss=,pcpu=,stat=,comm="],
        capture_output=True,
        check=True,
        timeout=10,
        text=True,
        errors="replace",
        env={**os.environ, "LC_ALL": "C"},
    ).stdout
    rows = []
    for line in out.split("\n"):
        parts = line.split(None, 5)
        with contextlib.suppress(ValueError, IndexError):
            pid, ppid, rss, cpu = (
                int(parts[0]),
                int(parts[1]),
                int(parts[2]),
                float(parts[3].replace(",", ".")),
            )
            rows.append(Proc(pid, ppid, rss, cpu, parts[4], Path(parts[5].strip()).name))
    return rows


def descendants(procs: list[Proc], root: int) -> list[Proc]:
    """``root``'s descendants, at any depth."""
    children: dict[int, list[int]] = {}
    for p in procs:
        children.setdefault(p.ppid, []).append(p.pid)
    mine: set[int] = set()
    todo = [root]
    while todo:
        for child in children.get(todo.pop(), []):
            if child not in mine:
                mine.add(child)
                todo.append(child)
    return [p for p in procs if p.pid in mine]


def tools_under(procs: list[Proc], root: int) -> list[Proc]:
    """The Wireshark tools among ``root``'s descendants, at any depth."""
    return [p for p in descendants(procs, root) if p.program in WIRESHARK_TOOLS]


def busy_tools(root: int) -> list[str]:
    """Wireshark tools under ``root`` that are running (or runnable: two
    captures at once with looping tsharks gave each half a CPU, under
    BUSY_CPU) or have used BUSY_CPU % of a CPU, rather than sleeping on a
    pipe the backend reads: a request that waits on one waits on tshark's own
    dissection (4.2.2 loops on kafka_coverage.pcap.gz's conversations,
    ignoring SIGTERM). A tool the kernel is still dumping core for counts
    too: tshark crashed, and an Ubuntu runner's crash handler kept 4.2.2's
    two-pass crash on drdynvc_coverage.pcapng.gz from ending for over 120 s
    (it ends in 0.15 s with a plain core pattern). [] when ``ps`` can't tell
    (Windows)."""
    try:
        procs = processes()
    except (OSError, subprocess.SubprocessError):
        return []
    busy = []
    for p in tools_under(procs, root):
        if core_dumping(p.pid):
            busy.append(f"{p.program} crashed, its core still being dumped")
        elif p.state.startswith("R") or p.cpu >= BUSY_CPU:
            busy.append(f"{p.program} at {p.cpu:.0f}% CPU")
    return busy


# Programs that hold a crashed process while they write its report (macOS's
# crash reporter; Linux's apport and systemd-coredump read the core).
CRASH_REPORTERS = frozenset({"ReportCrash", "apport", "systemd-coredump"})


def waiting_on(procs: list[Proc], root: int) -> list[str]:
    """What a request that timed out with no busy tool was waiting on: the
    backend (``root``) and every process under it with its ``ps`` state,
    CPU share and memory, and any crash reporter running on the machine.
    macOS (tshark 4.6) timed out with no busy tshark on several captures
    that crash or use much memory; this says which next time."""

    def row(p: Proc, name: str) -> str:
        return f"{name} {p.state} {p.cpu:.0f}% CPU {p.rss_kb // 1024} MB"

    rows = [row(p, "backend") for p in procs if p.pid == root]
    rows += [row(p, p.program) for p in descendants(procs, root)]
    reporters = sorted({p.program for p in procs if p.program in CRASH_REPORTERS})
    return rows + [f"{r} running" for r in reporters]


def _waiting_detail(root: int) -> str:
    try:
        what = waiting_on(processes(), root)
    except (OSError, subprocess.SubprocessError):
        return ""
    return f" (waiting on: {'; '.join(what)})" if what else ""


_STACK_THREAD = re.compile(r"^(?:Current thread|Thread) (0x[0-9a-f]+)", re.IGNORECASE)
_STACK_FRAME = re.compile(r'^\s+File "(?P<file>[^"]+)", line (?P<line>\d+) in (?P<func>\S+)')


def summarize_stacks(lines: list[str]) -> str:
    """faulthandler's dump of every thread, cut to our own frames (files in
    pcap_backend, innermost first, MAX_STACK_FRAMES a thread): one
    "file:line func < caller" chain per thread that is in our code, "; "
    between threads. Threads only in the standard library (the pool's idle
    workers, the stdin reader) are left out."""
    threads: list[list[str]] = []
    for line in lines:
        if _STACK_THREAD.match(line):
            threads.append([])
            continue
        m = _STACK_FRAME.match(line)
        path = m["file"].replace("\\", "/") if m else ""
        if m and threads and "pcap_backend" in path and len(threads[-1]) < MAX_STACK_FRAMES:
            threads[-1].append(f"{path.rsplit('/', 1)[-1]}:{m['line']} {m['func']}")
    return "; ".join(" < ".join(t) for t in threads if t)


def core_dumping(pid: int) -> bool:
    """Whether the kernel is writing ``pid``'s core dump (Linux 4.15+:
    ``CoreDumping: 1`` in its status; False elsewhere or once it is gone)."""
    try:
        status = Path(f"/proc/{pid}/status").read_text(errors="replace")
    except OSError:
        return False
    return any(ln.split() == ["CoreDumping:", "1"] for ln in status.split("\n"))


class MemoryWatch:
    """Kills any Wireshark tool this process started (at any depth) whose
    resident memory passes ``cap_mb``, checking every WATCH_INTERVAL_S with
    ``ps``. The backend reports a tool killed by SIGKILL as "killed (signal
    9)", which the harness counts as tshark's own failure (a note). A polling
    watch rather than an rlimit, since macOS enforces no memory rlimit; it
    overshoots by what tshark allocates in one interval (~200 MB)."""

    def __init__(self, cap_mb: int) -> None:
        self.cap_mb = cap_mb
        self.killed: list[str] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="memory-watch", daemon=True)

    def start(self) -> MemoryWatch:
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join()

    def _run(self) -> None:
        while not self._stop.wait(WATCH_INTERVAL_S):
            with contextlib.suppress(OSError, subprocess.SubprocessError, ValueError):
                self.check(processes())

    def check(self, procs: list[Proc], root: int | None = None) -> None:
        """Kill the tools under ``root`` (this process) over the cap."""
        for p in tools_under(procs, os.getpid() if root is None else root):
            if p.rss_kb >> 10 > self.cap_mb:
                with contextlib.suppress(OSError):
                    os.kill(p.pid, signal.SIGKILL)
                    note = f"{p.program} (pid {p.pid}) at {p.rss_kb >> 10} MB"
                    self.killed.append(note)
                    message = f"memory: killed {note}, over {self.cap_mb} MB"
                    print(message, file=sys.stderr, flush=True)


def watch_memory(jobs: int, mb: int | None) -> MemoryWatch | None:
    """A started MemoryWatch with ``mb`` MB, or the machine's memory /
    (jobs times PROCESSES_PER_JOB) when None; None for 0, on Windows (no
    ``ps``), or when the machine's memory can't be read."""
    if mb == 0 or sys.platform == "win32":
        return None
    if mb is None:
        total = machine_memory_mb()
        if total is None:
            return None
        mb = max(MIN_MEMORY_MB, total // (jobs * PROCESSES_PER_JOB))
    return MemoryWatch(mb).start()


def part_of[T](items: list[T], spec: str) -> list[T]:
    """The ``K/N`` part of ``items``: every Nth from the Kth (1-based), so
    each part gets its share of the large ``*_coverage`` captures, which
    sit together in name order. macOS ran Wireshark's 1,602 captures one at
    a time and hit GitHub's 6-hour limit at 1,418; its job runs in parts."""
    k, sep, n = spec.partition("/")
    if not sep or not k.isdigit() or not n.isdigit() or not 1 <= int(k) <= int(n):
        raise ValueError(f"--part takes K/N with 1 <= K <= N, not {spec!r}")
    return items[int(k) - 1 :: int(n)]


def chosen_captures(args: argparse.Namespace) -> list[Path]:
    """The captures the command line names (fetched, given, --only, --part);
    ValueError when there are none."""
    captures: list[Path] = []
    if "wireshark" in args.fetch:
        captures += fetch_wireshark(CACHE / "wireshark")
    if "tcpdump" in args.fetch:
        captures += fetch_tcpdump(CACHE / "tcpdump")
    for p in args.paths:
        captures += sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
    if args.only:
        captures = [c for c in captures if args.only in c.name]
    if args.part:
        captures = part_of(captures, args.part)
    if not captures:
        raise ValueError("no captures: give paths or --fetch")
    return captures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("paths", nargs="*", type=Path, help="captures or folders of captures")
    ap.add_argument(
        "--fetch",
        action="append",
        choices=["wireshark", "tcpdump"],
        default=[],
        help="download and run a source's test captures (repeatable)",
    )
    ap.add_argument("--only", help="only captures whose name contains this")
    ap.add_argument("--quick", action="store_true", help="fewer steps per capture")
    ap.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    ap.add_argument("--timeout", type=float, default=120.0, help="seconds per request")
    ap.add_argument(
        "--memory",
        type=int,
        metavar="MB",
        help="memory each Wireshark tool may use (default: a share of the machine's, 0 = no cap)",
    )
    ap.add_argument("--out", type=Path, help="write the full report as JSON")
    ap.add_argument(
        "--part",
        metavar="K/N",
        help="only every Nth capture from the Kth (a CI job's share of a large set)",
    )
    args = ap.parse_args(argv)

    try:
        captures = chosen_captures(args)
    except ValueError as exc:
        ap.error(str(exc))

    watch = watch_memory(args.jobs, args.memory)
    if watch:
        print(
            f"{len(captures)} captures, {args.jobs} at a time, {watch.cap_mb} MB per tool",
            flush=True,
        )
    reports: list[Report] = []
    with ThreadPoolExecutor(args.jobs) as pool:
        for report in pool.map(lambda c: exercise(c, args.timeout, args.quick), captures):
            reports.append(report)
            bad = report.problems()
            mark = "PROBLEM" if bad else "ok"
            print(f"{mark:8} {Path(report.capture).name} ({report.frames} packets)", flush=True)
            for step in bad:
                print(f"         {step.name}: {step.detail[:300]}", flush=True)

    kinds = Counter(
        (s.name.split(" ")[0], s.detail.split("]")[0] + "]" if s.detail.startswith("[") else s.name)
        for r in reports
        for s in r.problems()
    )
    print(f"\n{len(reports)} captures, {sum(1 for r in reports if r.problems())} with problems")
    for (name, what), n in kinds.most_common(40):
        print(f"{n:5}  {name}  {what}")
    if busy := busy_summary(reports):
        print(busy)
    # Every problem again, after the totals: a CI log is read from its end (the
    # GitHub tools give its last lines), and the artifact may not be reachable.
    listed = problem_lines(reports)
    if listed:
        print("\nProblems:")
        for line in listed:
            print(line)
    if watch:
        watch.stop()
        if watch.killed:
            print(f"{len(watch.killed)} tools killed over {watch.cap_mb} MB of memory")
    if args.out:
        args.out.write_text(
            json.dumps(
                [
                    {
                        "capture": r.capture,
                        "frames": r.frames,
                        "steps": [s.__dict__ for s in r.steps],
                    }
                    for r in reports
                ],
                indent=1,
            ),
            encoding="utf-8",
        )
    return 1 if any(r.problems() for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
