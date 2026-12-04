"""Display filter help: hints for a filter matching nothing, field values, and
the field search of the filter builder."""

from __future__ import annotations

from pathlib import Path

import pytest

from pcap_backend import filterhelp
from pcap_backend.fields import FieldCatalog
from pcap_backend.pcap_service import PcapService
from pcap_backend.protocol import FilterError, InvalidParamsError, RequestContext

KNOWN = {"ip.addr", "ip.src", "tcp.port", "http", "http.host", "dns", "frame.len", "eth.addr"}


def test_filter_fields() -> None:
    known = KNOWN.__contains__
    assert filterhelp.filter_fields("ip.addr == 10.0.0.1 && tcp.port == 80", known) == [
        "ip.addr",
        "tcp.port",
    ]
    # Strings, functions, keywords, numbers and addresses are not fields; a
    # value word (`http` as a port name) is kept only because it is a field too.
    assert filterhelp.filter_fields(
        'http.host contains "ip.src and dns" or len(http.host) > 3 and not tcp.port in {80, 443}',
        known,
    ) == ["http.host", "tcp.port"]
    assert filterhelp.filter_fields(
        "eth.addr == aa:bb:cc:dd:ee:ff or ip.src[0:2] == 0a:00", known
    ) == [
        "eth.addr",
        "ip.src",
    ]
    assert filterhelp.filter_fields("tcp.port == http || dns || dns", known) == [
        "tcp.port",
        "http",
        "dns",
    ]
    assert filterhelp.filter_fields("frame.len > 0x10", known) == ["frame.len"]
    assert filterhelp.filter_fields("unknown.field == 1", known) == []


def test_always_present() -> None:
    assert filterhelp.always_present("frame")
    assert filterhelp.always_present("frame.len")
    assert filterhelp.always_present("_ws.expert")
    assert not filterhelp.always_present("framed")
    assert not filterhelp.always_present("ip.addr")


def test_case_hints() -> None:
    types = {"http.host": "FT_STRING", "http.request.method": "FT_STRING", "tcp.port": "FT_UINT16"}
    hints = filterhelp.case_hints(
        'http.host == "Example.com" && http.request.method eq "get" && tcp.port == "80"'
        ' && http.host == "123" && dns.qry.name == "X"',
        types.get,
    )
    assert hints == [
        {
            "field": "http.host",
            "value": "Example.com",
            "filter": 'lower(http.host) == "example.com"',
        },
        {
            "field": "http.request.method",
            "value": "get",
            "filter": 'lower(http.request.method) == "get"',
        },
    ]
    # Quotes and backslashes in the literal stay escaped in the suggestion.
    (hint,) = filterhelp.case_hints(r'http.host == "A\"B\\C"', types.get)
    assert hint["value"] == 'A"B\\C'
    assert hint["filter"] == r'lower(http.host) == "a\"b\\c"'


def test_error_span() -> None:
    def message(expr: str, column: int, width: int) -> str:
        caret = " " * (4 + column) + "^" + "~" * (width - 1)
        return f'"x" was unexpected in this context.\n    {expr}\n{caret}'

    expr = "tcp.port in {80 443}"
    assert filterhelp.error_span(message(expr, 16, 3), expr) == (16, 19)
    # Windows line ends; a caret running past the end stops there.
    assert filterhelp.error_span(message(expr, 16, 9).replace("\n", "\r\n"), expr) == (16, 20)
    # tshark counts bytes, the span UTF-16 code units: "é" is two bytes, "🦈" four (two units).
    expr = 'frame contains "é🦈" or udp.prt'
    assert filterhelp.error_span(message(expr, 27, 7), expr) == (24, 31)
    # The end of the filter, for a filter that stops too soon.
    expr = "tcp.port == 80 && "
    assert filterhelp.error_span("Unexpected end of filter expression.", expr) == (17, 17)
    # No location: a message without one, or an echo that isn't the filter (a macro).
    assert filterhelp.error_span("Some error.", "tcp") is None
    assert filterhelp.error_span(message("${m}", 0, 4), "tcp") is None
    # FilterError carries it as data.span.
    assert FilterError(message("ab", 0, 2), {"expr": "ab"}).data == {"expr": "ab", "span": [0, 2]}
    assert FilterError("Some error.", {"expr": "ab"}).data == {"expr": "ab"}


@pytest.mark.tshark
def test_validate_filter_span(opened: PcapService, ctx: RequestContext) -> None:
    res = opened.validate_filter({"expr": "ip.addr == 10.0.0.300"}, ctx)
    assert res["valid"] is False
    assert res["span"] == [11, 21]
    assert opened.validate_filter({"expr": "ip.addr == 10.0.0.30"}, ctx) == {"valid": True}
    # Applying it says the same.
    # (tshark 4.2 marks the whole comparison of the unknown field.)
    expr = "tcp.port == 80 or udp.prt == 53"
    with pytest.raises(FilterError) as raised:
        opened.set_filter({"expr": expr}, ctx)
    assert raised.value.data is not None
    start, end = raised.value.data["span"]
    assert expr[start:end].startswith("udp.prt")


def test_count_values() -> None:
    counted = filterhelp.count_values(["a", "b\x1ea\x1ea", "", "c", "a"])
    assert dict(counted["counts"]) == {"a": 3, "b": 1, "c": 1}
    assert counted["packets"] == 4
    assert counted["more"] == 0


def test_count_values_caps_distinct(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(filterhelp, "MAX_DISTINCT", 2)
    counted = filterhelp.count_values(["a", "b", "c", "a", "d\x1eb"])
    assert dict(counted["counts"]) == {"a": 2, "b": 2}
    assert counted["more"] == 2  # c and d


def test_catalog_find() -> None:
    catalog = FieldCatalog.parse(
        "P\tInternet Protocol Version 4\tip\n"
        "P\tNETTL\tnettl\n"
        "F\tTime to Live\tip.ttl\tFT_UINT8\tip\tBASE_DEC\t0x0\t\n"
        "F\tSource Address\tip.src\tFT_IPv4\tip\tBASE_NONE\t0x0\t\n"
        "F\tTTL\tcdp.ttl\tFT_UINT8\tcdp\tBASE_DEC\t0x0\t\n"
        "F\tTime to live\tnbns.ttl\tFT_UINT32\tnbns\tBASE_DEC\t0x0\t\n"
    )
    assert [e["name"] for e in catalog.find("ttl", 10)] == [
        "ip.ttl",
        "cdp.ttl",
        "nbns.ttl",
        "nettl",
    ]
    assert [e["name"] for e in catalog.find("time to live", 10)] == ["ip.ttl", "nbns.ttl"]
    assert catalog.find("ip", 1) == [
        {"name": "ip", "desc": "Internet Protocol Version 4", "type": "protocol"}
    ]
    assert catalog.find("  ", 5) == []


# ---------------------------------------------------------------------- with tshark


@pytest.mark.tshark
def test_filter_hints(opened: PcapService, ctx: RequestContext) -> None:
    res = opened.filter_hints({"expr": 'sip.Method == "INVITE" || frame.len > 99999'}, ctx)
    assert res["fields"] == [
        {"name": "sip.Method", "present": False},
        {"name": "frame.len", "present": True},
    ]
    res = opened.filter_hints({"expr": 'http.host == "Example.com" && tcp.port == 80'}, ctx)
    assert all(f["present"] for f in res["fields"])
    assert res["caseHints"] == [
        {
            "field": "http.host",
            "value": "Example.com",
            "filter": 'lower(http.host) == "example.com"',
        }
    ]
    # No hint for a field no packet has (there is nothing to compare).
    res = opened.filter_hints({"expr": 'dns.qry.name == "Example.com"'}, ctx)
    assert res["caseHints"] == []
    assert opened.filter_hints({"expr": 'dns.qry.name == "Example.com"'}, ctx) is res  # cached
    with pytest.raises(FilterError):
        opened.filter_hints({"expr": "ip.addr =="}, ctx)
    with pytest.raises(InvalidParamsError):
        opened.filter_hints({"expr": " "}, ctx)


@pytest.mark.tshark
def test_field_values(service: PcapService, ctx: RequestContext, fixtures: Path) -> None:
    service.open({"path": str(fixtures / "mixed.pcapng")}, ctx)
    progress: list[dict[str, object]] = []
    res = service.field_values({"field": "dns.qry.name"}, RequestContext(progress=progress.append))
    assert res["type"] == "FT_STRING"
    assert res["values"] == [
        {"value": "example.com", "count": 2},
        {"value": "nonexistent.invalid", "count": 2},
        {"value": "wireshark.org", "count": 2},
    ]
    assert (res["packets"], res["distinct"], res["more"]) == (6, 3, 0)
    assert progress and progress[0]["phase"] == "values"
    # A packet holding a value twice counts once; limit cuts the list.
    res = service.field_values({"field": "ip.addr", "limit": 1}, ctx)
    assert len(res["values"]) == 1
    assert res["values"][0]["count"] <= res["packets"] == 25
    assert res["distinct"] > 1
    # A field no packet has.
    res = service.field_values({"field": "sip.Method"}, ctx)
    assert (res["values"], res["packets"]) == ([], 0)
    with pytest.raises(InvalidParamsError, match="not a field"):
        service.field_values({"field": "no.such.field"}, ctx)


@pytest.mark.tshark
def test_field_values_sample(service: PcapService, ctx: RequestContext, fixtures: Path) -> None:
    """The filter bar's value suggestions read the first packets only (-c),
    unless the whole count is cached."""
    service.open({"path": str(fixtures / "mixed.pcapng")}, ctx)
    whole = service.field_values({"field": "ip.addr"}, ctx)
    assert whole["sampled"] is False
    service._field_values.clear()
    progress: list[dict[str, object]] = []
    first = service.field_values(
        {"field": "frame.number", "sample": 3}, RequestContext(progress=progress.append)
    )
    assert first["sampled"] is True
    assert progress == [], "a sample runs in the background: no busy bar"
    assert sorted(v["value"] for v in first["values"]) == ["1", "2", "3"]
    assert first["packets"] == 3
    # A sample at least as large as the capture is the whole count.
    assert service.field_values({"field": "frame.number", "sample": 1000}, ctx)["sampled"] is False
    # With the whole count cached, a sample answers with it.
    service.field_values({"field": "ip.addr"}, ctx)
    sampled = service.field_values({"field": "ip.addr", "sample": 3}, ctx)
    assert sampled["sampled"] is False and sampled["packets"] == whole["packets"]
    with pytest.raises(InvalidParamsError, match="sample"):
        service.field_values({"field": "ip.addr", "sample": -1}, ctx)


@pytest.mark.tshark
def test_field_index_words(opened: PcapService, ctx: RequestContext) -> None:
    fields = opened.field_index({"words": "time to live", "limit": 3}, ctx)["fields"]
    assert fields[0]["name"] == "ip.ttl"
    assert len(fields) == 3
