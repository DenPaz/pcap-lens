"""Find Packet, conversation stepping, marks, time formats and marked export."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from pcap_backend import navigation, pcap_service
from pcap_backend.pcap_service import PcapService
from pcap_backend.protocol import FilterError, InvalidParamsError, RequestContext
from pcap_backend.service import navigation as navigation_service
from pcap_backend.tshark import find_tool

# ---------------------------------------------------------------------- pure helpers


@pytest.mark.parametrize(
    ("text", "octets"),
    [
        ("474554", ["47", "45", "54"]),
        ("47 45 54", ["47", "45", "54"]),
        ("47:45:54", ["47", "45", "54"]),
        ("47-45-54", ["47", "45", "54"]),
        ("0x47 0x45", ["47", "45"]),
        ("AB", ["ab"]),
        ("a b", ["0a", "0b"]),
    ],
)
def test_parse_hex_bytes(text: str, octets: list[str]) -> None:
    assert navigation.parse_hex_bytes(text) == octets


@pytest.mark.parametrize("text", ["", "abc", "zz", "4 7 4x", "0x"])
def test_parse_hex_bytes_rejects(text: str) -> None:
    with pytest.raises(ValueError, match="pairs of hex digits"):
        navigation.parse_hex_bytes(text)


def test_find_expression() -> None:
    fe = navigation.find_expression
    assert fe("filter", "  dns  ", False) == "dns"
    assert fe("string", 'say "hi"', True) == 'frame contains "say \\"hi\\""'
    assert fe("string", "a.b", False) == 'frame matches "(?i)a\\\\.b"'
    assert fe("regex", r"GET /\w+", True) == 'frame matches "GET /\\\\w+"'
    assert fe("regex", "a|b", False) == 'frame matches "(?i)a|b"'
    assert fe("hex", "47 45 54", False) == "frame contains 47:45:54"
    assert fe("hex", "ff", False) == 'frame contains "\\xff"'
    for mode, value, error in (
        ("filter", " ", "Enter a display filter"),
        ("string", "", "Enter text"),
        ("string", "a\nb", "single line"),
        ("regex", " ", "Enter a regular expression"),
        ("bogus", "x", "unknown find mode"),
    ):
        with pytest.raises(ValueError, match=error):
            fe(mode, value, False)


def test_text_matcher() -> None:
    tm = navigation.text_matcher
    assert tm("string", "OK", False)("200 ok")
    assert not tm("string", "OK", True)("200 ok")
    assert tm("string", "STRASSE", False)("straße"), "case-folded"
    assert tm("regex", r"^Request In: \d+$", False)("Frame 5: …\nrequest in: 4")
    assert not tm("regex", r"^Request In: \d+$", True)("Frame 5: …\nrequest in: 4")
    assert not tm("regex", "a$", False)("ab\nb"), "$ at each line's end, not inside"
    for mode, value, error in (
        ("string", "  ", "Enter text"),
        ("regex", "[", "Not a valid regular expression"),
        ("regex", "a\rb", "single line"),
    ):
        with pytest.raises(ValueError, match=error):
            tm(mode, value, False)


def test_details_blocks() -> None:
    out = list(
        navigation.details_blocks(
            [
                "Frame 1: 54 bytes on wire",
                "    [Protocols in frame: eth:ip]",
                "Internet Protocol Version 4, Src: 10.0.0.1",
                "",
                "    Time to Live: 64",
                "Frame 2: 60 bytes on wire",
                "    Frame Number: 2",
            ]
        )
    )
    first = [
        "Frame 1: 54 bytes on wire",
        "Protocols in frame: eth:ip",
        "Internet Protocol Version 4, Src: 10.0.0.1",
        "Time to Live: 64",
    ]
    assert out == [(1, "\n".join(first)), (2, "Frame 2: 60 bytes on wire\nFrame Number: 2")]
    assert list(navigation.details_blocks(["junk before any frame"])) == []


def test_frame_ranges_and_chunked_filters() -> None:
    assert navigation.frame_ranges([7, 1, 2, 3, 3, 9, 10]) == ["1..3", "7", "9..10"]
    frames = list(range(1, 200_000, 2))  # 100k frames, no runs: the worst case
    filters = navigation.frame_set_filters(frames, 16_000)
    assert len(filters) > 1
    assert all(len(f) <= 16_000 and f.startswith("frame.number in {") for f in filters)
    members = [int(m) for f in filters for m in f[len("frame.number in {") : -1].split(",")]
    assert members == frames  # everything, once, in frame order
    assert navigation.frame_set_filters([5], 10) == ["frame.number in {5}"]  # never empty


def test_time_helpers() -> None:
    assert navigation.parse_ns("1700000000.123456789") == 1_700_000_000_123_456_789
    assert navigation.parse_ns("0.5") == 500_000_000
    assert navigation.parse_ns("-0.25") == -250_000_000
    assert navigation.parse_ns("") is None
    assert navigation.parse_ns("x") is None
    # A nanoseconds field of a second or more, as tshark prints it (file_pcap_coverage):
    # that many seconds more, as tshark writes the packet when it saves it.
    assert navigation.parse_ns("1700000013.(1500000000 nanosec") == 1_700_000_014_500_000_000
    assert navigation.parse_ns("13.(1499993000 nanoseconds)") == 14_499_993_000
    assert navigation.parse_ns("-1.(1500000000 nanoseconds)") == -2_500_000_000
    assert navigation.parse_ns("1.(x nanoseconds)") is None
    assert navigation.format_seconds(1_234_567_890) == "1.234567"
    assert navigation.format_seconds(-3_000_000) == "-0.003000"
    assert (
        navigation.format_absolute(1_700_000_000_000_001_000, utc=True)
        == "2023-11-14 22:13:20.000001"
    )
    # Dates Python's datetime can't hold (Wireshark's cosine_coverage capture
    # has packets tshark dates "Nov 30, -1"): plain arithmetic, UTC.
    for utc in (True, False):
        assert (
            navigation.format_absolute(-62_169_984_000_000_000_000 + 500_000, utc=utc)
            == "-0001-11-30 00:00:00.000500"
        )
        assert (
            navigation.format_absolute(-62_167_219_200_000_000_000, utc=utc)
            == "0000-01-01 00:00:00.000000"
        )
        assert (
            navigation.format_absolute(253_402_300_800_000_000_000, utc=utc)
            == "10000-01-01 00:00:00.000000"
        )


# ---------------------------------------------------------------------- integration


@pytest.fixture
def mixed(service: PcapService, fixtures: Path, ctx: RequestContext) -> PcapService:
    service.open({"path": str(fixtures / "mixed.pcapng")}, ctx)
    return service


def _find(svc: PcapService, ctx: RequestContext, **params: Any) -> Any:
    return svc.find_packet(params, ctx)["frame"]


@pytest.mark.tshark
def test_find_by_filter_wraps(mixed: PcapService, ctx: RequestContext) -> None:
    assert _find(mixed, ctx, mode="filter", value="dns") == 4
    assert _find(mixed, ctx, mode="filter", value="dns", **{"from": 4}) == 5
    res = mixed.find_packet(
        {"mode": "filter", "value": "dns", "from": 4, "direction": "previous"}, ctx
    )
    assert (res["frame"], res["index"], res["wrapped"]) == (9, 8, True)
    assert mixed._filters.get("dns") is not None  # cached like any filter
    assert _find(mixed, ctx, mode="filter", value="dns", direction="previous") == 9


@pytest.mark.tshark
def test_find_string_case(mixed: PcapService, ctx: RequestContext) -> None:
    # (DNS names are length-prefixed labels on the wire; the text is in the HTTP request.)
    assert _find(mixed, ctx, mode="string", value="INDEX.HTML") == 13  # case-insensitive
    assert _find(mixed, ctx, mode="string", value="INDEX.HTML", caseSensitive=True) is None
    assert _find(mixed, ctx, mode="string", value="index.html", caseSensitive=True) == 13
    assert _find(mixed, ctx, mode="string", value="Host: EXAMPLE.com") == 13
    assert (
        _find(mixed, ctx, mode="string", value="index.html", **{"from": 13}) == 13
    )  # only match: wraps to itself


@pytest.mark.tshark
def test_find_hex(mixed: PcapService, ctx: RequestContext) -> None:
    for value in ("47 45 54", "474554", "47:45:54"):  # "GET"
        assert _find(mixed, ctx, mode="hex", value=value) == 13
    assert _find(mixed, ctx, mode="hex", value="ff") == 1  # broadcast MAC of the ARP request


@pytest.mark.tshark
def test_find_within_filter_and_sort(mixed: PcapService, ctx: RequestContext) -> None:
    mixed.set_filter({"expr": "tcp"}, ctx)
    assert _find(mixed, ctx, mode="string", value="index.html") == 13
    assert _find(mixed, ctx, mode="filter", value="dns") is None  # not in the view
    mixed.set_filter({"expr": "udp"}, ctx)
    mixed.list_packets({"offset": 0, "limit": 1, "sort": {"field": "frame.len", "desc": True}}, ctx)
    # View order by length: 7 (102), 5 (98), 8, 9 (79), 6 (73), 4 (71), then 21..26 (55).
    assert _find(mixed, ctx, mode="filter", value="dns") == 7
    assert _find(mixed, ctx, mode="filter", value="dns", **{"from": 7}) == 5
    res = mixed.find_packet({"mode": "filter", "value": "dns", "from": 7}, ctx)
    assert res["index"] == 1


@pytest.mark.tshark
def test_find_invalid(mixed: PcapService, ctx: RequestContext) -> None:
    with pytest.raises(FilterError):
        mixed.find_packet({"mode": "filter", "value": "tcp.port =="}, ctx)
    for params in (
        {"mode": "hex", "value": "xyz"},
        {"mode": "string", "value": ""},
        {"mode": "nope", "value": "x"},
    ):
        with pytest.raises(InvalidParamsError):
            mixed.find_packet(params, ctx)


@pytest.mark.tshark
def test_find_in_list_and_details(mixed: PcapService, ctx: RequestContext) -> None:
    def find(where: str, value: str, **params: Any) -> Any:
        return _find(mixed, ctx, mode="string", value=value, **{"in": where}, **params)

    # The Info column's text, not in the packet bytes.
    assert find("bytes", "No such name") is None
    assert find("list", "No such name") == 9
    # The dissection's text, not in the list.
    assert find("list", "Recursion desired") is None
    assert find("details", "Recursion desired") == 4
    assert find("details", "Recursion desired", **{"from": 4}) == 5  # (the response's copy)
    # Generated fields read as the tree shows them (tshark's -V adds brackets).
    assert _find(mixed, ctx, mode="regex", value=r"^Request In: 4$", **{"in": "details"}) == 5
    # Each search runs once and is cached; a different case is another search.
    assert len([k for k in mixed._filters._items if k.startswith("\0find")]) >= 3
    assert find("list", "BROADCAST", caseSensitive=True) is None
    # Custom columns are searched too, as given (the SYN-ACK's raw sequence number).
    assert find("list", "4999") is None
    assert find("list", "4999", columns=["tcp.seq_raw"]) == 11
    with pytest.raises(InvalidParamsError, match="in must be"):
        find("everywhere", "x")


@pytest.mark.tshark
def test_view_overview(mixed: PcapService, ctx: RequestContext) -> None:
    # No colors, marks, comments or search: nothing to draw.
    assert mixed.view_overview({"buckets": 13}, ctx) == {
        "rows": 26, "colors": [], "flags": [], "coloringId": 0, "filterId": 1,
    }  # fmt: skip
    rules = [
        {"name": "dns", "filter": "dns", "foreground": "#000000", "background": "#aaaaff"},
        {"name": "tcp", "filter": "tcp", "foreground": "#000000", "background": "#aaffaa"},
    ]
    mixed.set_coloring({"rules": rules}, ctx)
    mixed.mark_packets({"frames": [3, 20]}, ctx)
    mixed.find_packet({"mode": "filter", "value": "udp.port == 9999"}, ctx)
    res = mixed.view_overview({"buckets": 13, "find": True}, ctx)
    # Two rows a slice: DNS (4-9) is rule 1, TCP (10-20) rule 2.
    assert res["colors"] == [0, 1, 1, 1, 1, 2, 2, 2, 2, 2, 0, 0, 0]
    marked, found = navigation_service.OVERVIEW_MARKED, navigation_service.OVERVIEW_FOUND
    assert res["flags"] == [0, marked, 0, 0, 0, 0, 0, 0, 0, marked, found, found, found]
    assert mixed.view_overview({"buckets": 13}, ctx)["flags"][10] == 0, "find: false"
    # More slices than rows: one a row; ignored packets lose their color.
    mixed.ignore_packets({"frames": [4]}, ctx)
    res = mixed.view_overview({"buckets": 100}, ctx)
    assert len(res["colors"]) == 26 and res["colors"][3] == 0 and res["colors"][4] == 1
    # In the view's order: the DNS filter, sorted by length (longest first).
    mixed.set_filter({"expr": "dns"}, ctx)
    sort = {"field": "frame.len", "desc": True}
    res = mixed.view_overview({"buckets": 6, "sort": sort}, ctx)
    # (Frame 4, the shortest, sorts last; it is ignored, so its slice has no color.)
    assert (res["rows"], res["colors"]) == (6, [1, 1, 1, 1, 1, 0])
    assert res["filterId"] == mixed._view.filter_id  # type: ignore[union-attr]


@pytest.mark.tshark
def test_view_overview_comments(service: PcapService, fixtures: Path, ctx: RequestContext) -> None:
    service.open({"path": str(fixtures / "comments.pcapng")}, ctx)
    service._file.comments_ready.wait(30)  # type: ignore[union-attr]
    commented = navigation_service.OVERVIEW_COMMENT
    flags = service.view_overview({"buckets": 100}, ctx)["flags"]
    assert [i + 1 for i, f in enumerate(flags) if f & commented] == [2, 4, 5]
    service.set_comments({"edits": {"2": "", "7": "new"}}, ctx)  # unsaved edits count
    flags = service.view_overview({"buckets": 100}, ctx)["flags"]
    assert [i + 1 for i, f in enumerate(flags) if f & commented] == [4, 5, 7]


@pytest.mark.tshark
def test_marks_and_find_marked(mixed: PcapService, ctx: RequestContext) -> None:
    res = mixed.mark_packets({"frames": [3, 20]}, ctx)
    assert res == {"count": 2, "marked": [3, 20], "unmarked": []}
    rows = mixed.list_packets({"offset": 0, "limit": 30}, ctx)["rows"]
    assert [r["number"] for r in rows if r.get("marked")] == [3, 20]
    assert _find(mixed, ctx, mode="marked", **{"from": 5}) == 20
    res = mixed.find_packet({"mode": "marked", "from": 20}, ctx)
    assert (res["frame"], res["wrapped"]) == (3, True)
    # Toggle a group: mark them all unless all are marked, then unmark them all.
    assert mixed.mark_packets({"frames": [3, 4]}, ctx)["marked"] == [3, 4]
    res = mixed.mark_packets({"frames": [3, 4]}, ctx)
    assert (res["marked"], res["unmarked"], res["count"]) == ([], [3, 4], 1)
    assert mixed.mark_packets({"frames": [4], "mark": True}, ctx)["count"] == 2
    assert mixed.mark_packets({"frames": [4], "mark": True}, ctx)["count"] == 2  # already on
    assert mixed.mark_packets({"frames": [4]}, ctx)["unmarked"] == [4]  # toggle one
    mixed.mark_packets({"frames": [3, 4]}, ctx)
    assert mixed.unmark_all({}, ctx) == {"count": 0}
    assert _find(mixed, ctx, mode="marked") is None
    with pytest.raises(InvalidParamsError):
        mixed.mark_packets({"frames": "3"}, ctx)


@pytest.mark.tshark
def test_view_frames_and_rows_of_a_selection(mixed: PcapService, ctx: RequestContext) -> None:
    mixed.set_filter({"expr": "dns || frame.number == 1 || frame.number == 20"}, ctx)
    sort = {"field": "frame.len", "desc": True}
    order = [r["number"] for r in mixed.list_packets({"sort": sort, "limit": 50}, ctx)["rows"]]
    # A Shift+click range: frames of rows 2..4 of the view.
    assert mixed.view_frames({"offset": 1, "limit": 3}, ctx)["frames"] == order[1:4]
    # A selection in view order, without the frames the filter hides (2, 99).
    res = mixed.view_frames({"frames": [20, 2, 4, 1, 99, 7]}, ctx)
    assert res["frames"] == [n for n in order if n in {20, 4, 1, 7}]
    assert res["filterId"] == mixed.list_packets({"limit": 0}, ctx)["filterId"]
    # Rows of a selection (e.g. to copy it), also in view order.
    rows = mixed.list_packets({"frames": [20, 4, 1, 2], "sort": sort}, ctx)["rows"]
    assert [r["number"] for r in rows] == [n for n in order if n in {20, 4, 1}]
    assert mixed.list_packets({"frames": [], "sort": sort}, ctx)["rows"] == []
    # inView: false: every frame asked for (in range, once), displayed or not, in the given order.
    rows = mixed.list_packets({"frames": [2, 20, 2, 999, 4], "inView": False}, ctx)["rows"]
    assert [r["number"] for r in rows] == [2, 20, 4]
    # Index requests carry the view's order, so one can't overtake the page
    # request that changes the sort (the webview relocates the selection with it).
    by_number = {"field": "frame.number", "desc": True}
    assert mixed.find_frame({"number": 1, "sort": by_number}, ctx)["index"] == 7
    assert mixed.view_frames({"offset": 0, "limit": 2, "sort": by_number}, ctx)["frames"] == [20, 9]
    assert mixed.find_frame({"number": 1}, ctx)["index"] == 7  # the order stays
    for bad in ({"limit": -1}, {"frames": "1"}, {"limit": pcap_service.MAX_SELECTION + 1}):
        with pytest.raises(InvalidParamsError):
            mixed.view_frames(bad, ctx)
    with pytest.raises(InvalidParamsError, match="more than"):
        mixed.list_packets({"frames": list(range(1, pcap_service.MAX_PAGE + 2))}, ctx)


@pytest.mark.tshark
def test_neighbor_frame(mixed: PcapService, ctx: RequestContext) -> None:
    def nb(frame: int, direction: str = "next") -> Any:
        return mixed.neighbor_frame({"frame": frame, "direction": direction}, ctx)["frame"]

    assert nb(4) == 5  # udp.stream 0
    assert nb(5) is None  # no wrap-around
    assert nb(5, "previous") == 4
    assert nb(10) == 11  # tcp.stream 0
    assert nb(20, "previous") == 19
    assert nb(2) == 3  # ICMP: address pair
    assert nb(1) is None  # ARP to Broadcast: alone
    mixed.set_filter({"expr": "tcp.flags.fin == 1 || http"}, ctx)  # 13, 16, 18, 19
    assert nb(13) == 16
    with pytest.raises(InvalidParamsError):
        nb(12)  # not displayed


def _times(svc: PcapService, ctx: RequestContext, fmt: str, **extra: Any) -> dict[int, str]:
    page = svc.list_packets({"offset": 0, "limit": 30, "timeFormat": fmt, **extra}, ctx)
    return {r["number"]: r["cells"][1] for r in page["rows"]}


@pytest.mark.tshark
def test_time_formats(opened: PcapService, ctx: RequestContext) -> None:
    rel = _times(opened, ctx, "relative")
    assert rel[1] == "0.000000" and rel[11] == "0.010000"
    assert _times(opened, ctx, "epoch")[2] == "1700000000.001000"
    assert _times(opened, ctx, "utc")[1] == "2023-11-14 22:13:20.000000"
    local = datetime.fromtimestamp(1_700_000_000, UTC).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    assert _times(opened, ctx, "absolute")[1] == f"{local}.000000"
    captured = _times(opened, ctx, "delta_captured")
    assert captured[1] == "0.000000" and captured[5] == "0.001000"
    # Without timeFormat the raw value stays (backwards compatible).
    raw = opened.list_packets({"offset": 0, "limit": 1}, ctx)["rows"][0]["cells"][1]
    assert raw == "0.000000000"
    for bad in ({"timeFormat": "fortnights"}, {"timeFormat": "relative", "timeRef": 99}):
        with pytest.raises(InvalidParamsError):
            opened.list_packets({"offset": 0, "limit": 1, **bad}, ctx)


@pytest.mark.tshark
def test_delta_displayed_is_within_the_filter(mixed: PcapService, ctx: RequestContext) -> None:
    mixed.set_filter({"expr": "http"}, ctx)  # 13, 16
    assert _times(mixed, ctx, "delta_displayed") == {13: "0.000000", 16: "0.006000"}
    # Frames 2 ms apart: 1, 4..9 (dns), 20. The previous displayed packet is the
    # previous one of the filter in capture order, whatever the sort order.
    mixed.set_filter({"expr": "dns || frame.number == 1 || frame.number == 20"}, ctx)
    sort = {"field": "frame.len", "desc": True}
    expected = {1: "0.000000", 4: "0.006000", 5: "0.002000", 9: "0.002000", 20: "0.022000"}
    times = _times(mixed, ctx, "delta_displayed", sort=sort)
    assert {n: times[n] for n in expected} == expected
    # A page that starts mid-view gives the same values.
    page = mixed.list_packets(
        {"offset": 3, "limit": 3, "sort": sort, "timeFormat": "delta_displayed"}, ctx
    )
    assert all(r["cells"][1] == expected.get(r["number"], "0.002000") for r in page["rows"])


def _order(svc: PcapService, ctx: RequestContext, **params: Any) -> list[int]:
    page = svc.list_packets({"offset": 0, "limit": 50, **params}, ctx)
    return [r["number"] for r in page["rows"]]


@pytest.mark.tshark
def test_time_column_sorts_by_time_format(mixed: PcapService, ctx: RequestContext) -> None:
    mixed.set_filter({"expr": "dns || frame.number == 1 || frame.number == 20"}, ctx)
    time_desc = {"field": "frame.time_relative", "desc": True}
    # Absolute formats keep capture order; the deltas sort by the delta shown.
    for fmt in ("relative", "utc", "epoch"):
        assert _order(mixed, ctx, sort=time_desc, timeFormat=fmt) == [20, 9, 8, 7, 6, 5, 4, 1]
    shown = _order(mixed, ctx, sort=time_desc, timeFormat="delta_displayed")
    assert shown == [20, 4, 5, 6, 7, 8, 9, 1]  # ties keep capture order
    asc = {"field": "frame.time_relative", "desc": False}
    assert _order(mixed, ctx, sort=asc, timeFormat="delta_displayed") == [1, 5, 6, 7, 8, 9, 4, 20]
    # Since the previous *captured* packet: all 2 ms apart except the first.
    assert _order(mixed, ctx, sort=asc, timeFormat="delta_captured")[0] == 1
    # Switching the format back re-sorts (the sort order is cached per format).
    assert _order(mixed, ctx, sort=time_desc, timeFormat="relative")[:2] == [20, 9]


@pytest.mark.tshark
def test_address_columns_sort_numerically(mixed: PcapService, ctx: RequestContext) -> None:
    page = mixed.list_packets(
        {"offset": 0, "limit": 50, "sort": {"field": "_ws.col.def_src", "desc": False}}, ctx
    )
    sources = list(dict.fromkeys(r["cells"][2] for r in page["rows"]))
    assert sources == [
        "8.8.8.8",
        "10.0.0.1",
        "93.184.216.34",
        "192.168.1.1",
        "192.168.1.10",
        "02:00:00:00:00:01",  # MAC after IP addresses
    ]
    # A custom column of an FT_IPv4 field sorts the same way.
    page = mixed.list_packets(
        {"offset": 0, "limit": 50, "columns": ["ip.dst"], "sort": {"field": "ip.dst"}}, ctx
    )
    dsts = list(dict.fromkeys(r["cells"][-1] for r in page["rows"]))
    assert dsts == ["8.8.8.8", "10.0.0.2", "93.184.216.34", "192.168.1.1", "192.168.1.10", ""]


@pytest.mark.tshark
def test_time_reference(opened: PcapService, ctx: RequestContext) -> None:
    rel = _times(opened, ctx, "relative", timeRef=4)
    assert rel[4] == "*REF*"
    assert rel[5] == "0.001000"
    assert rel[1] == "-0.003000"
    assert _times(opened, ctx, "utc", timeRef=4)[4] == "*REF*"


@pytest.mark.tshark
def test_field_types(opened: PcapService, ctx: RequestContext) -> None:
    types = opened.field_types(
        {"names": ["tcp.analysis.acks_frame", "dns.response_in", "ip.src", "no.such"]}, ctx
    )["types"]
    assert types["tcp.analysis.acks_frame"]["type"] == "FT_FRAMENUM"
    assert types["dns.response_in"]["type"] == "FT_FRAMENUM"
    assert types["ip.src"] == {"type": "FT_IPv4", "desc": "Source Address"}
    assert "no.such" not in types


def _exported_frames(path: Path) -> list[str]:
    out = subprocess.run(
        [str(find_tool("tshark")), "-r", str(path), "-T", "fields", "-e", "frame.time_relative"],
        capture_output=True,
        check=True,
    ).stdout.decode()
    return out.split()


@pytest.mark.tshark
def test_export_marked(opened: PcapService, ctx: RequestContext, tmp_path: Path) -> None:
    with pytest.raises(InvalidParamsError, match="No packets are marked"):
        opened.export(
            {"kind": "pcapng", "dest": str(tmp_path / "none.pcapng"), "marked": True}, ctx
        )
    opened.mark_packets({"frames": [1, 3, 5, 7, 9, 11]}, ctx)
    res = opened.export(
        {"kind": "pcapng", "dest": str(tmp_path / "marked.pcapng"), "marked": True}, ctx
    )
    assert res["packets"] == 6 and res["filter"] == "marked packets"
    assert len(_exported_frames(tmp_path / "marked.pcapng")) == 6


@pytest.mark.tshark
def test_export_large_mark_set_in_chunks(
    opened: PcapService,
    ctx: RequestContext,
    tmp_path: Path,
    patch_service: Callable[[str, object], None],
) -> None:
    """A mark set whose filter exceeds the argv budget is exported in chunks and
    joined with mergecap, keeping frame order."""
    patch_service("MAX_FILTER_ARG", 24)  # forces one chunk per mark
    opened.mark_packets({"frames": [1, 3, 5, 7, 9, 11]}, ctx)
    res = opened.export(
        {"kind": "pcap", "dest": str(tmp_path / "chunked.pcap"), "marked": True}, ctx
    )
    assert res["packets"] == 6
    times = _exported_frames(tmp_path / "chunked.pcap")
    assert times == sorted(times, key=float) and len(times) == 6
    assert sorted(p.name for p in tmp_path.iterdir()) == ["chunked.pcap"]


@pytest.mark.tshark
def test_export_selected(opened: PcapService, ctx: RequestContext, tmp_path: Path) -> None:
    res = opened.export(
        {"kind": "pcapng", "dest": str(tmp_path / "sel.pcapng"), "frames": [9, 2, 4, 99]}, ctx
    )
    assert res["packets"] == 3 and res["filter"] == "selected packets"
    # Frames 2, 4 and 9 are 1 ms apart per frame number: times relative to frame 2.
    times = _exported_frames(tmp_path / "sel.pcapng")
    assert times == ["0.000000000", "0.002000000", "0.007000000"]
    with pytest.raises(InvalidParamsError, match="No packets are selected"):
        opened.export({"kind": "pcap", "dest": str(tmp_path / "none.pcap"), "frames": []}, ctx)
    # The packet list (CSV/JSON) of a selection: its rows in view order.
    opened.list_packets({"limit": 1, "sort": {"field": "frame.number", "desc": True}}, ctx)
    res = opened.export(
        {"kind": "json", "dest": str(tmp_path / "sel.json"), "frames": [2, 9, 4]}, ctx
    )
    assert res["packets"] == 3 and res["filter"] == "selected packets"
    rows = json.loads((tmp_path / "sel.json").read_text())
    assert [r["number"] for r in rows] == [9, 4, 2]
