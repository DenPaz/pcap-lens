"""Helpers for the ``export`` method: destination checks, atomic output files,
the packet-list writers (CSV / JSON) and the writer that joins tshark's
dissection output (text / PDML / JSON) from several passes into one file.

Packet data is untrusted. CSV cells that a spreadsheet would evaluate as a
formula (``=``, ``+``, ``@``, ``-`` followed by a non-number, tab, CR) are
prefixed with ``'`` so opening an export cannot run anything.
"""

from __future__ import annotations

import csv
import json
import os
import re
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import IO, BinaryIO

from .protocol import InvalidParamsError

CAPTURE_FORMATS = ("pcapng", "pcap")
LIST_FORMATS = ("csv", "json")
EXPORT_KINDS = (*CAPTURE_FORMATS, *LIST_FORMATS, "bytes", "dissections")
# Full dissections, as Wireshark's "Export Packet Dissections": tshark's options.
DISSECTION_FORMATS: dict[str, list[str]] = {
    "text": ["-V"],
    "pdml": ["-T", "pdml"],
    "json": ["-T", "json"],
}

_NUMBER_RE = re.compile(r"^-?\d+(\.\d+)?$")
_FORMULA_START = ("=", "+", "@", "\t", "\r")


# tshark's and editcap's refusals to write packets in a format: pcap holds one
# link type and only packets, while a pcapng can mix link types (Bluetooth
# from two adapters), hold other records (process information) or carry a
# link type Wireshark can only read ("Unknown"), which no format can store.
# Found by test/realworld.
_UNWRITABLE_RE = re.compile(r"can't be (?:written as|saved in) an? \"(?P<format>[\w-]+)\" file")
# A link type that appears only after the first packets (a pcapng interface
# declared late): tshark notices while writing, in other words, naming the
# format by its description ("Wireshark/tcpdump/... - pcap").
_LATE_LINK_TYPE_RE = re.compile(
    r"network type that differs from the network type of earlier packets, which isn't "
    r"supported in an? \"(?:[^\"]* - )?(?P<format>[\w-]+)\" file"
)
# Wireshark's pcap writer takes a packet's seconds in 31 bits: nothing after
# January 2038 (arp_coverage.pcap.gz, Wireshark's test captures). tshark 4.2
# says so; 4.6 lost the text ("Undefined error: 0", Windows "No error."), so
# the exporter also checks the packets' times when a pcap write fails.
_UNWRITABLE_TIME = "We don't support writing that record's time stamp to that file type"
PCAP_TIME_LIMIT_NS = (1 << 31) * 1_000_000_000
# tshark 4.6 reports wiretap's refusals (a link type or record the format can't
# hold) as a write error with errno 0: strerror(0) is "Undefined error: 0" on
# macOS, "Success" with glibc, "No error" on Windows. A real write failure
# (disk full, no permission) always has an errno. EyeSDN, NetMon and other
# per-packet captures exported as pcapng on macOS (test/realworld).
_LOST_REASON_RE = re.compile(
    r"An error occurred while writing to the file \"[^\n]*\": "
    r"(?:Undefined error: 0|Success|No error)\.?\s*$",
    re.MULTILINE,
)


def pcap_time_error() -> InvalidParamsError:
    """Packets a pcap file can't date."""
    return InvalidParamsError(
        "These packets can't be saved as pcap: some are dated after January 2038 (or before "
        "1970), which a pcap file can't store. Export them as pcapng instead.",
        {"format": "pcap", "pcapng": True},
    )


def pcap_link_type_error() -> InvalidParamsError:
    """Packets a pcap file can't hold (several link types, or not packets)."""
    return InvalidParamsError(
        "These packets can't be saved as pcap: a pcap file holds packets of one link "
        "type, and this capture has several, one pcap can't store, or records that aren't "
        "packets. Export them as pcapng instead.",
        {"format": "pcap", "pcapng": True},
    )


def unwritable_error(stderr: str, written: str | None = None) -> InvalidParamsError | None:
    """An explanation for a tool's refusal to write the capture's packets in a
    format (None for any other failure). ``written`` is the format the tool
    was writing: with it, a refusal whose reason the tool lost (tshark 4.6)
    counts too."""
    if _UNWRITABLE_TIME in stderr:
        return pcap_time_error()
    match = _UNWRITABLE_RE.search(stderr) or _LATE_LINK_TYPE_RE.search(stderr)
    if match is not None:
        fmt = match["format"]
    elif written is not None and _LOST_REASON_RE.search(stderr):
        fmt = written
    else:
        return None
    if fmt == "pcap":
        return pcap_link_type_error()
    return InvalidParamsError(
        f"Wireshark can't write this capture's packets as {fmt}: some have a link type or "
        "record type it can only read (shown as UNKNOWN). Exporting, editing or saving "
        "comments needs a capture it can write.",
        {"format": fmt},
    )


def check_destination(dest: str, capture: Path) -> Path:
    """Validate an export destination: absolute, in an existing folder, and
    never the open capture file itself (tshark would truncate its own input)."""
    path = Path(dest).expanduser()
    if not path.is_absolute():
        raise InvalidParamsError("dest must be an absolute path")
    if path.is_dir():
        raise InvalidParamsError(f"dest is a folder: {path}")
    if not path.parent.is_dir():
        raise InvalidParamsError(f"folder does not exist: {path.parent}")
    same = path.resolve() == capture.resolve()
    if not same and path.exists():
        try:
            same = path.samefile(capture)
        except OSError:
            same = False
    if same:
        raise InvalidParamsError("cannot export over the open capture file")
    return path


@contextmanager
def atomic_output(dest: Path) -> Iterator[Path]:
    """Yield a temporary path next to ``dest``; it replaces ``dest`` only if the
    block finishes, so a cancelled or failed export never leaves a partial file."""
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.part")
    try:
        yield tmp
        tmp.replace(dest)
    finally:
        tmp.unlink(missing_ok=True)


def csv_cell(value: str) -> str:
    """Neutralise spreadsheet formulas in untrusted text."""
    if value.startswith(_FORMULA_START) or (value.startswith("-") and not _NUMBER_RE.match(value)):
        return "'" + value
    return value


def json_value(value: str, numeric: bool) -> str | int | float:
    if numeric and _NUMBER_RE.match(value):
        return float(value) if "." in value else int(value)
    return value


class PacketListWriter:
    """Streams packet-list rows to CSV (all cells quoted, like Wireshark) or to a
    JSON array of objects keyed by column id."""

    def __init__(
        self,
        fh: IO[str],
        fmt: str,
        headers: Sequence[str],
        keys: Sequence[str],
        numeric: Sequence[bool],
    ) -> None:
        if fmt not in LIST_FORMATS:
            raise InvalidParamsError(f"unknown packet list format {fmt!r}")
        self._fh = fh
        self._fmt = fmt
        self._keys = list(keys)
        self._numeric = list(numeric)
        self.rows = 0
        if fmt == "csv":
            self._csv = csv.writer(fh, quoting=csv.QUOTE_ALL, lineterminator="\n")
            self._csv.writerow([csv_cell(h) for h in headers])
        else:
            fh.write("[")

    def write(self, rows: Iterable[Sequence[str]]) -> None:
        for cells in rows:
            if self._fmt == "csv":
                self._csv.writerow([csv_cell(c) for c in cells])
            else:
                obj = {
                    k: json_value(c, n)
                    for k, c, n in zip(self._keys, cells, self._numeric, strict=True)
                }
                self._fh.write(("\n" if self.rows == 0 else ",\n") + json.dumps(obj))
            self.rows += 1

    def close(self) -> None:
        if self._fmt == "json":
            self._fh.write("\n]\n" if self.rows else "]\n")


_TEXT_PACKET = re.compile(rb"^Frame \d+: ")


class DissectionWriter:
    """Write tshark's dissection output to one file, possibly from several passes
    (a big frame set is filtered in chunks, see ``frame_set_filters``).

    Text is concatenated. PDML keeps the first pass's header and one closing
    ``</pdml>``. JSON is one array: the passes' ``[``/``]`` lines are dropped and
    a comma joins the last object of one pass to the first of the next. Feed
    each pass's lines (without line breaks) to :meth:`line`, calling
    :meth:`next_pass` before each pass and :meth:`close` at the end.

    A dissector that prints to stdout (tshark 4.6's RDP: "(84) looks like we
    have a non completed packet...") puts its text between two packets, in
    JSON after the previous packet's ``  }``, which made the file unreadable;
    PDML and JSON leave it out (Wireshark's own export writes to a file, where
    such text can't go). Text can't tell it from a packet's, so it stays.
    """

    def __init__(self, fmt: str, out: BinaryIO) -> None:
        if fmt not in DISSECTION_FORMATS:
            raise InvalidParamsError(f"format must be one of {', '.join(DISSECTION_FORMATS)}")
        self.fmt = fmt
        self.out = out
        self.passes = 0
        self._in_header = False
        self._between = False  # PDML: after a packet, before the next (attribute values
        # hold raw line breaks, so only there is a line not starting with "<" not PDML)
        self._held: bytes | None = None  # JSON: the last line, until we know what follows
        if fmt == "json":
            out.write(b"[\n")

    def next_pass(self) -> None:
        self.passes += 1
        self._in_header = self.fmt == "pdml" and self.passes > 1

    def line(self, line: bytes) -> bool:
        """Write one line of the current pass; True if it starts a packet."""
        if self.fmt == "text":
            self.out.write(line + b"\n")
            return bool(_TEXT_PACKET.match(line))
        if self.fmt == "pdml":
            if self._in_header:  # later passes: skip up to and including <pdml ...>
                self._in_header = not line.startswith(b"<pdml")
                return False
            if line == b"</pdml>" or (self._between and line and not line.startswith(b"<")):
                return False  # (between packets: a dissector printed it, see above)
            self.out.write(line + b"\n")
            if line in (b"<packet>", b"</packet>"):
                self._between = line == b"</packet>"
            return line == b"<packet>"
        if line in (b"[", b"]", b"[]"):
            return False
        if line.startswith(b"  }") and line[3:] not in (b"", b","):
            line = b"  }"  # what a dissector printed while the next packet was dissected
        elif not line.startswith(b" ") and line != b",":
            return False  # the same, at the start of a line
        start = line == b"  {"
        if start and self._held == b"  }":
            self._held = b"  },"  # the previous pass's last packet
        if self._held is not None:
            self.out.write(self._held + b"\n")
        self._held = line
        return start

    def close(self) -> None:
        if self.fmt == "pdml":
            self.out.write(b"</pdml>\n")
        elif self.fmt == "json":
            if self._held is not None:
                self.out.write(self._held + b"\n")
            self.out.write(b"]\n")
