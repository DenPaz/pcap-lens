"""Packet detail: the exact dissection and the quick (windowed) one."""

from __future__ import annotations

import re
import sys
from collections.abc import Callable, Mapping
from concurrent.futures import wait
from pathlib import Path
from typing import Any

from pcap_backend import pdml
from pcap_backend.cancellation import CancelledError, CancelToken
from pcap_backend.protocol import InvalidParamsError, RequestContext, RpcError, param
from pcap_backend.tshark import (
    TAIL_BYTES,
    LongLine,
    RunResult,
    StreamResult,
    ToolError,
    ToolNotFoundError,
    Tshark,
    crash,
    find_tool,
    run,
    stream_lines,
)

from .dissection import DissectionMixin
from .helpers import _stderr_warnings
from .state import _TIME_IDX, _Open

# Quick detail: packets dissected before the one asked for (see _quick_detail).
QUICK_WINDOW = 300


MIN_QUICK_WINDOW = 2


MAX_QUICK_WINDOW = 5000


# File format view: at most this much of the file is dissected (the whole
# file is one record of tshark's "MIME Files Format", and its hex dump goes to
# the panel).
FILE_FORMAT_LIMIT = 256 * 1024
# The record's wrappers, left out of the file format tree.
_WRAPPERS = ("geninfo", "frame", "mime_dlt", "fake-field-wrapper")
# "Block Type: 0x0a0d0d0a: (Section Header Block)": the type's name.
_BLOCK_TYPE_NAME = re.compile(r"\(([^()]+)\)\s*$")


def _label_pcapng_blocks(nodes: list[dict[str, Any]]) -> None:
    """Give each pcapng block the label tshark 4.x gave it, "Block 3: Enhanced
    Packet Block 1": tshark 5.0 writes only "Block 1" (the number after the
    type) unless file-pcapng.additional_block_info is on, which adds offsets
    and lengths too (and is pcapng.additional_block_info before 5.0). The
    type's name comes from the block's "Block Type" field."""
    number = 0
    for node in nodes:
        if node.get("name") != "pcapng.block":
            _label_pcapng_blocks(node.get("children") or [])
            continue
        number += 1
        label = node.get("label", "")
        if not label.startswith("Block") or ":" in label:
            continue
        kind = next(
            (c for c in node.get("children") or [] if c.get("name") == "pcapng.block.type"), None
        )
        found = _BLOCK_TYPE_NAME.search(kind.get("label", "")) if kind else None
        if found:
            node["label"] = f"Block {number}: {found.group(1)}{label[len('Block') :]}"


# Compressed captures can't be cut short (the rest wouldn't decompress).
_COMPRESSED_MAGIC = (b"\x1f\x8b", b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18")

# A packet's PDML stops being read past this: a dissector stuck in a loop
# fills tshark's tree with a million items (its own limit), gigabytes of PDML
# that were read whole and never answered (Wireshark's dvb_s2_table_coverage:
# 4 GB for one packet). Real packets stay far below it.
MAX_DETAIL_BYTES = 64 << 20
# The longest PDML line kept whole: past it a field keeps the start of its
# value (_bounded_pdml), so a large decoded body doesn't make its packet's
# details too large to show.
MAX_PDML_LINE = 4 << 20

# FT_FRAMENUM fields by name, while the field catalogue is still loading.
_FRAMENUM_HINT = re.compile(
    r"\.(?:request_in|response_in|response_to|prev_request_in|next_request_in|reassembled_in"
    r"|segment|fragment|acks_frame|duplicate_ack_frame|retransmitted_in|retransmission_of)$"
)


class DetailMixin(DissectionMixin):
    """Packet detail: the exact dissection and the quick (windowed) one."""

    def packet_detail(self, params: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Detail tree and byte sources of frame ``number``.

        ``mode``: ``exact`` (default) dissects the capture up to the frame
        (``-c N``), so its cost grows with N. ``quick`` dissects only the
        ``window`` packets up to it (cut out with editcap): fast anywhere in
        the file, but approximate (``approximate: true``, ``window: [first,
        last]``), since state from earlier packets (reassembly, TCP analysis,
        conversations) is missing. A quick request answers with the exact
        detail when that is cached or the window starts at frame 1, and with
        ``{"unavailable": reason}`` without editcap.

        ``twoPass: true`` (exact mode, for small captures) dissects the whole
        capture twice (``-2``), as Wireshark does: references to later packets
        (``http.response_in``…) appear too. Ignored while the capture is still
        indexed or captured, since the file isn't complete; such a detail
        carries ``twoPass: true``.
        """
        number = param(params, "number", int)
        mode = param(params, "mode", str, "exact")
        if mode not in ("exact", "quick"):
            raise InvalidParamsError("mode must be exact or quick")
        f = self._require_file()
        if not 1 <= number <= f.frame_count():
            raise InvalidParamsError(f"frame {number} out of range 1..{f.frame_count()}")
        with self._lock:
            complete = self._indexing is None
        two_pass = bool(params.get("twoPass")) and mode == "exact" and complete
        cached = self._details.get((number, two_pass)) or (
            self._details.get((number, False)) if mode == "quick" else None
        )
        if cached is not None:
            return cached
        if mode == "quick":
            window = param(params, "window", int, QUICK_WINDOW)
            if not MIN_QUICK_WINDOW <= window <= MAX_QUICK_WINDOW:
                raise InvalidParamsError(
                    f"window must be {MIN_QUICK_WINDOW}..{MAX_QUICK_WINDOW} packets"
                )
            if number > window:
                return self._quick_detail(f, number, window, ctx)
        detail = {"number": number, **self._dissect(f.tshark, f.path, number, ctx, two_pass)}
        if two_pass:
            detail["twoPass"] = True
        self._details.put((number, two_pass), detail)
        return detail

    def _dissect(
        self,
        tshark: Tshark,
        capture: Path,
        number: int,
        ctx: RequestContext,
        two_pass: bool = False,
    ) -> dict[str, Any]:
        """PDML tree and ``-x`` byte sources of frame ``number`` of ``capture``:
        dissecting up to it (``-c N``), or the whole capture twice (``-2``)."""
        select = ["-2"] if two_pass else ["-c", str(number)]
        select += ["-Y", f"frame.number=={number}"]
        pdml_argv = tshark.argv(*select, "-T", "pdml", capture=str(capture))
        hex_argv = tshark.argv(*select, "-x", capture=str(capture))
        hex_token = CancelToken()
        ctx.token.on_cancel(hex_token.cancel)
        hex_future = self._pool.submit(run, hex_argv, hex_token)
        try:
            pdml_res = _bounded_pdml(pdml_argv, number, ctx)
        except BaseException:
            # (A cancel, or a tree too large.) Don't return while the -x run
            # still reads the capture (a quick window is deleted right after).
            if not hex_future.cancel():
                hex_token.cancel()
                wait([hex_future])
            raise
        hex_res = hex_future.result()
        # (A tshark that crashed mid-packet left cut PDML: Wireshark's
        # rtcp_coverage under 4.6. Its crash is the answer, not a parse error.)
        if not pdml_res.stdout.strip() or crash(pdml_res.returncode):
            raise tshark.error(
                pdml_res.stderr,
                pdml_res.returncode,
                f"tshark returned no detail for frame {number}",
            )
        sources = pdml.parse_hexdump(hex_res.stdout.decode("utf-8", "replace"))
        try:
            tree = pdml.parse_pdml(
                pdml_res.stdout, max(1, len(sources)), [bytes(s.data) for s in sources]
            )
        except pdml.PdmlError as exc:
            if pdml_res.returncode == 0:
                raise
            raise tshark.error(pdml_res.stderr, pdml_res.returncode, str(exc)) from exc
        return {
            "tree": tree,
            "sources": [s.to_json() for s in sources],
            "warnings": _stderr_warnings(pdml_res.stderr),
        }

    def file_format(self, _params: dict[str, Any], ctx: RequestContext) -> dict[str, Any]:
        """Wireshark's Reload as File Format: the capture file's own structure
        (pcapng blocks with their options, a pcap header and records…) as a
        detail tree with the file's bytes, from tshark's "MIME Files Format"
        reader, which dissects the whole file as one record. Only the first
        FILE_FORMAT_LIMIT bytes of a larger file (``truncated``: its last
        block shows as cut); a larger compressed capture is refused. Returns
        ``{tree, sources, size, shown, truncated, format}``, cached per capture."""
        f = self._require_file()
        if f.file_format is not None:
            return f.file_format
        size = f.path.stat().st_size
        source = f.path
        truncated = size > FILE_FORMAT_LIMIT
        if truncated:
            with f.path.open("rb") as fh:
                head = fh.read(FILE_FORMAT_LIMIT)
            if head.startswith(_COMPRESSED_MAGIC):
                raise InvalidParamsError(
                    "this compressed capture is too large to show its file format"
                    f" (more than {FILE_FORMAT_LIMIT // 1024} KB)"
                )
            assert self._work_dir is not None
            source = self._work_dir / "file-format.bin"
            source.write_bytes(head)
        base = [str(f.tshark.path), "-X", "read_format:MIME Files Format", "-r", str(source)]
        hex_future = self._pool.submit(run, [*base, "-x"], ctx.token)
        try:
            pdml_res = run([*base, "-T", "pdml"], ctx.token)
        except BaseException:
            if not hex_future.cancel():
                wait([hex_future])
            raise
        hex_res = hex_future.result()
        if not pdml_res.stdout.strip():
            if "isn't a capture file in a format TShark understands" in pdml_res.stderr:
                # (Its reader knows pcap, pcapng and a few others, not text
                # dumps or Sniffer files: Wireshark's test captures.)
                raise InvalidParamsError(
                    "Wireshark can't show the file format of this kind of capture:"
                    " Show File Format reads pcap, pcapng and a few other formats, not this one.",
                    {"unsupported": True},
                )
            raise f.tshark.error(pdml_res.stderr, pdml_res.returncode, "tshark can't read the file")
        sources = pdml.parse_hexdump(hex_res.stdout.decode("utf-8", "replace"))
        tree = pdml.parse_pdml(
            pdml_res.stdout, max(1, len(sources)), [bytes(s.data) for s in sources]
        )
        # (geninfo, frame and the MIME wrapper first; the file's own tree last.)
        protocols = [n for n in tree if n.get("proto") and n.get("name") not in _WRAPPERS]
        _label_pcapng_blocks(protocols)
        f.file_format = {
            "tree": protocols or tree,
            "sources": [s.to_json() for s in sources],
            "size": size,
            "shown": min(size, FILE_FORMAT_LIMIT),
            "truncated": truncated,
            "format": protocols[-1].get("label", "") if protocols else "",
        }
        return f.file_format

    def _quick_detail(
        self, f: _Open, number: int, window: int, ctx: RequestContext
    ) -> dict[str, Any]:
        """Dissect only packets ``number - window + 1 .. number``: editcap copies
        them into a small pcapng (it reads records without dissecting them),
        and the tree is renumbered to the capture's frame numbers."""
        key = (number, window)
        cached = self._quick.get(key)
        if cached is not None:
            return cached
        try:
            editcap = find_tool("editcap", sibling_of=f.tshark.path)
        except ToolNotFoundError:
            return {"number": number, "unavailable": "editcap (part of Wireshark) was not found"}
        assert self._work_dir is not None
        first = number - window + 1
        part = self._work_dir / f"quick-{number}-{next(self._quick_seq)}.pcapng"
        try:
            res = run(
                [str(editcap), "-F", "pcapng", "-r", str(f.path), str(part), f"{first}-{number}"],
                ctx.token,
            )
            if res.returncode != 0 or not part.exists():
                raise ToolError(
                    res.stderr or f"editcap exited with code {res.returncode}",
                    res.stderr,
                    res.returncode,
                )
            detail = self._dissect(f.tshark, part, window, ctx)
        finally:
            part.unlink(missing_ok=True)
        pdml.renumber_tree(
            detail["tree"],
            offset=first - 1,
            window=window,
            is_framenum=self._framenum_check(),
            time_relative=f.base.rows.get(number)[_TIME_IDX] or None,
        )
        detail = {"number": number, **detail, "approximate": True, "window": [first, number]}
        self._quick.put(key, detail)
        return detail

    def _framenum_check(self) -> Callable[[str], bool]:
        """Whether a field is FT_FRAMENUM: from the field catalogue when it is
        loaded (the webview warms it after open), else known names, while the
        catalogue loads in the background (a quick view must not wait for it)."""
        tshark = self._file.tshark if self._file else self._require_tshark()
        catalog = self._field_index.get(tshark.options.lua_scripts)
        if catalog is None:
            if not self._catalog_warming.is_set():
                self._catalog_warming.set()
                self._warm_future = self._pool.submit(self._warm_catalog)
            return lambda name: bool(_FRAMENUM_HINT.search(name))

        def check(name: str) -> bool:
            entry = catalog.lookup(name)
            return entry is not None and entry.get("type") == "FT_FRAMENUM"

        return check

    def _warm_catalog(self) -> None:
        try:
            self._catalog(RequestContext(token=self._background))
        except CancelledError:
            pass  # shutdown
        except (RpcError, ToolError, OSError) as exc:  # a real request reports it
            print(f"pcap-viewer: field catalogue not loaded: {exc}", file=sys.stderr)  # noqa: T201
        finally:
            self._catalog_warming.clear()


def _bounded_pdml(
    argv: list[str],
    number: int,
    ctx: RequestContext,
    long_fields: Mapping[bytes, int] | None = None,
) -> RunResult:
    """tshark's PDML for one packet, read up to MAX_DETAIL_BYTES (a ToolError
    past that: tshark is stopped). A field line longer than MAX_PDML_LINE (a
    decoded HTTP body of 32 MiB is 168 MB of hex on one line, and tshark's
    ``data`` and ``data.data`` hold it again) keeps its attributes and the
    start of its ``show`` (``pdml.shortened_field``), so the packet's tree
    still shows; one that isn't a field counts as too large. ``long_fields``
    lets named fields keep more (HTTP Exchange: the body it shows), and the
    limit grows by twice that (a request's and a response's)."""
    keep = dict(long_fields or {})
    limit = MAX_DETAIL_BYTES + 2 * sum(keep.values())
    result = StreamResult()
    out: list[bytes] = []
    size = 0
    lines = stream_lines(argv, result, ctx.token, max_line=max([MAX_PDML_LINE, *keep.values()]))
    try:
        for raw in lines:
            line: bytes | None = raw
            length = raw.length if isinstance(raw, LongLine) else len(raw)
            if length > MAX_PDML_LINE:
                most = keep.get(pdml.field_name(raw) or b"", MAX_PDML_LINE)
                if length > most:
                    tail = raw.tail if isinstance(raw, LongLine) else raw[-TAIL_BYTES:]
                    line = pdml.shortened_field(raw[:most], tail)
            if line is None:
                size = limit + 1
                break
            size += len(line) + 1
            if size > limit:
                break
            out.append(line)
    finally:
        lines.close()
    if size > limit:
        # ("** (tshark:123) 12:00:00.000 [Epan WARNING] -- Dissector bug, …")
        why = "; ".join(
            re.sub(r"^\*\* \(\S+\) [\d:.]+ \[[^\]]*\] (?:-- )?", "", w)
            for w in _stderr_warnings(result.stderr)[:2]
        )
        raise ToolError(
            f"The details of packet {number} are too large to show: tshark's tree for it"
            f" passed {MAX_DETAIL_BYTES >> 20} MB, which usually means a dissector looping."
            + (f" tshark said: {why}" if why else ""),
            result.stderr,
            result.returncode,
        )
    return RunResult(result.returncode or 0, b"\n".join(out), result.stderr)
