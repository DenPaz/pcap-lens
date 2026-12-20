"""The HTTP, DNS and TLS session tables (sessions.py, ``stats`` kinds) and HTTP bodies."""

from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from pcap_backend import sessions
from pcap_backend.pcap_service import PcapService
from pcap_backend.protocol import InvalidParamsError, RequestContext
from pcap_backend.tshark import ToolError

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
sys.path.insert(0, str(FIXTURES))
import generate  # noqa: E402 - the fixtures' generator (the PNG it wrote)


def test_names() -> None:
    assert sessions.dns_type(28) == "AAAA" and sessions.dns_type(4242) == "TYPE4242"
    assert sessions.tls_version(0x0304) == "TLS 1.3" and sessions.tls_version(0x7A7A) == ""
    assert sessions.tls_version(0x7F17) == "0x7f17"
    assert sessions.cipher_suite(0x1302) == "TLS_AES_256_GCM_SHA384"
    assert sessions.cipher_suite(0xFFFF) == "0xffff"


def test_lines_tshark_cut_short_are_skipped() -> None:
    table = sessions.http_requests(["", "not a row", "4\t0.1"])
    assert table.rows == [] and table.extra["summary"] == {"requests": 0, "unanswered": 0}


def _open(service: PcapService, name: str) -> None:
    service.open({"path": str(FIXTURES / name)}, RequestContext())


def _table(service: PcapService, kind: str, **params: Any) -> dict[str, Any]:
    return service.stats({"kind": kind, **params}, RequestContext())


def _cell(table: dict[str, Any], row: dict[str, Any], label: str) -> Any:
    return row["cells"][[c["label"] for c in table["columns"]].index(label)]


def _matches(service: PcapService, flt: str) -> int:
    return int(service.count_matches({"filter": flt}, RequestContext())["count"])


@pytest.mark.tshark
def test_http_requests(service: PcapService) -> None:
    _open(service, "sessions.pcap")
    table = _table(service, "http_requests")
    assert table["summary"] == {"requests": 7, "unanswered": 1}
    times = [_cell(table, r, "Response Time (ms)") for r in table["rows"]]
    assert times == [30.0, 12.0, 250.0, 5.0, None, 20.0, 20.0]
    for row in table["rows"]:
        assert _matches(service, row["filter"]) == (2 if row["response"] else 1)
        assert row["frame"] == _cell(table, row, "No.")
    logo = table["rows"][1]
    assert logo["response"] == 10 and logo["contentType"] == "image/png"
    assert logo["label"] == "GET www.example.com/logo.png"
    assert _cell(table, logo, "Client") == "192.168.1.10:51100"


@pytest.mark.tshark
def test_pipelined_http_requests(service: PcapService) -> None:
    """Two requests in one packet, two responses in one: tshark names only the
    first response's request (http.request_in), so they pair by stream order."""
    _open(service, "sessions.pcap")
    table = _table(service, "http_requests")
    pipelined = [r for r in table["rows"] if _cell(table, r, "Host") == "pipe.example.com"]
    assert [(_cell(table, r, "Path"), _cell(table, r, "Status")) for r in pipelined] == [
        ("/a.txt", 200),
        ("/b.txt", 404),
    ]
    assert pipelined[0]["frame"] == pipelined[1]["frame"]
    assert pipelined[0]["response"] == pipelined[1]["response"]


def _tls_line(frame: int, kinds: str, alpn: str = "", **cells: str) -> str:
    values = {
        "frame.number": str(frame), "tcp.stream": "0", "ip.src": "10.0.0.1",
        "ip.dst": "10.0.0.2", "tcp.dstport": "443", "tls.handshake.type": kinds,
        "tls.handshake.extensions_alpn_str": alpn, **cells,
    }  # fmt: skip
    return "\t".join(values.get(name, "") for name in sessions.TLS_FIELDS)


def test_tls13_alpn_comes_from_the_encrypted_extensions() -> None:
    """TLS 1.3 sends the chosen ALPN in EncryptedExtensions (type 8), which
    tshark shows when it can decrypt the handshake; the ClientHello's is an offer."""
    hello = _tls_line(1, "1", "h2\x1ehttp/1.1", **{"tls.handshake.extensions_server_name": "a"})
    server = _tls_line(2, "2", **{"tls.handshake.extensions.supported_version": "0x0304"})
    extensions = _tls_line(3, "8", "h2")
    table = sessions.tls_servers([hello, server, extensions])
    columns = [c["label"] for c in table.columns]
    row = table.rows[0]["cells"]
    assert row[columns.index("Versions")] == "TLS 1.3"
    assert row[columns.index("ALPN")] == "h2"
    assert sessions.tls_servers([hello, server]).rows[0]["cells"][columns.index("ALPN")] == ""


@pytest.mark.tshark
def test_dns_queries(service: PcapService) -> None:
    _open(service, "sessions.pcap")
    table = _table(service, "dns_queries")
    assert table["summary"] == {"queries": 5, "unanswered": 1, "failed": 1}
    times = [_cell(table, r, "Response Time (ms)") for r in table["rows"]]
    assert times == [12.0, 8.0, 15.0, 20.0, None]
    assert [_cell(table, r, "ID") for r in table["rows"]][:2] == ["0x3000", "0x3001"]
    for row in table["rows"]:
        assert _matches(service, row["filter"]) in (1, 2)


@pytest.mark.tshark
def test_a_long_session_table_lists_its_first_rows(
    service: PcapService, patch_service: Callable[[str, object], None]
) -> None:
    # A capture can hold hundreds of thousands of DNS queries: the panel draws
    # every row, so the table lists the first ones; the summary counts all.
    patch_service("MAX_SESSION_ROWS", 2)
    _open(service, "sessions.pcap")
    table = _table(service, "dns_queries")
    assert table["summary"] == {"queries": 5, "unanswered": 1, "failed": 1}
    assert len(table["rows"]) == 2 and table["more"] == 3
    assert [_cell(table, r, "ID") for r in table["rows"]] == ["0x3000", "0x3001"]
    # HTTP: the requests past the limit still pair with their responses (the
    # unanswered one and the pipelined pair are among them).
    http = _table(service, "http_requests")
    assert http["summary"] == {"requests": 7, "unanswered": 1}
    assert len(http["rows"]) == 2 and http["more"] == 5
    assert [_cell(http, r, "Response Time (ms)") for r in http["rows"]] == [30.0, 12.0]
    assert "more" not in _table(service, "tls_servers")


@pytest.mark.tshark
def test_a_session_table_cut_short_by_a_failure_is_an_error(
    service: PcapService, killed_after: Callable[[int], None]
) -> None:
    _open(service, "sessions.pcap")
    killed_after(2)
    with pytest.raises(ToolError, match="signal 9"):
        _table(service, "dns_queries")


@pytest.mark.tshark
def test_tls_servers(service: PcapService) -> None:
    _open(service, "sessions.pcap")
    table = _table(service, "tls_servers")
    assert table["summary"] == {
        "servers": 2,
        "connections": 3,
        "unanswered": 1,
        "certificateProblems": 1,
    }
    first = table["rows"][0]
    # The TLS 1.2 connection's certificate (generate.SESSIONS_CERT): expired
    # when it was sent; TLS 1.3's is encrypted, the unanswered one sent none.
    assert [_cell(table, first, c) for c in ("Certificate", "Issuer", "Expires")] == [
        "api.example.com",
        "PCAP Lens Test CA",
        "2021-01-01",
    ]
    assert _cell(table, first, "Certificate Check") == "Expired 2021-01-01"
    assert _cell(table, table["rows"][1], "Certificate Check") == ""
    assert _cell(table, first, "Cipher Suites") == (
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, TLS_AES_128_GCM_SHA256"
    )
    assert first["frame"] == 40, "the first ClientHello"
    assert _matches(service, first["filter"]) == 14, "both connections, every packet"
    assert _cell(table, table["rows"][1], "ALPN") == "", "what servers chose, not offers"


@pytest.mark.tshark
def test_tls_over_quic(service: PcapService) -> None:
    """streams.pcapng's QUIC connection: the handshake inside QUIC's Initials."""
    _open(service, "streams.pcapng")
    table = _table(service, "tls_servers")
    quic = [r for r in table["rows"] if _cell(table, r, "Transport") == "QUIC"]
    assert len(quic) == 1
    assert _cell(table, quic[0], "Versions") == "TLS 1.3"
    assert quic[0]["filter"].startswith("quic.connection.number in {")
    assert _matches(service, quic[0]["filter"]) > 2


@pytest.mark.tshark
def test_ignored_packets_are_left_out(service: PcapService) -> None:
    _open(service, "sessions.pcap")
    service.ignore_packets({"frames": [36]}, RequestContext())  # lost.example.com
    table = _table(service, "dns_queries")
    assert [_cell(table, r, "Name") for r in table["rows"]][-1] == "missing.example.com"


@pytest.mark.tshark
def test_http_body(service: PcapService) -> None:
    _open(service, "sessions.pcap")
    png = service.http_body({"frame": 10}, RequestContext())
    assert bytes.fromhex(png["hex"]) == generate.SESSIONS_PNG
    assert png["size"] == len(generate.SESSIONS_PNG) and png["truncated"] is False
    assert bytes.fromhex(service.http_body({"frame": 14}, RequestContext())["hex"]) == (
        b'{"error":"boom"}'
    )
    assert service.http_body({"frame": 4}, RequestContext())["size"] == 0, "a GET has no body"
    with pytest.raises(InvalidParamsError, match="no packet 999"):
        service.http_body({"frame": 999}, RequestContext())


@pytest.mark.tshark
def test_http_exchange(service: PcapService) -> None:
    """A request and its response: first line, headers and decoded body
    each, the message of its packet that the row names (pipelining)."""
    _open(service, "sessions.pcap")
    rows = _table(service, "http_requests")["rows"]
    post = next(r for r in rows if r["frame"] == 12)
    x = service.http_exchange(
        {"request": post["frame"], "response": post["response"]}, RequestContext()
    )
    assert x["request"]["kind"] == "request" and x["request"]["line"].startswith("POST ")
    assert ["Host", "www.example.com"] in x["request"]["headers"]
    assert x["response"]["frame"] == 14 and x["response"]["line"].startswith("HTTP/1.1 500")
    assert bytes.fromhex(x["response"]["body"]) == b'{"error":"boom"}'
    assert x["response"]["bodySize"] == 16 and x["response"]["truncated"] is False
    # Two pipelined requests share packet 59, their responses packet 61.
    b = next(r for r in rows if r["label"].endswith("/b.txt"))
    assert (b["frame"], b["requestIndex"], b["response"], b["responseIndex"]) == (59, 1, 61, 1)
    x = service.http_exchange(
        {
            "request": 59,
            "requestIndex": b["requestIndex"],
            "response": 61,
            "responseIndex": b["responseIndex"],
        },
        RequestContext(),
    )
    assert x["request"]["line"] == "GET /b.txt HTTP/1.1"
    assert x["response"]["line"] == "HTTP/1.1 404 Not Found"
    first = service.http_exchange({"request": 59, "response": 61}, RequestContext())
    assert first["request"]["line"] == "GET /a.txt HTTP/1.1"
    assert first["response"]["line"].startswith("HTTP/1.1 200")
    # Unanswered: no response.
    assert service.http_exchange({"request": 26}, RequestContext())["response"] is None
    with pytest.raises(InvalidParamsError, match="no packet 999"):
        service.http_exchange({"request": 4, "response": 999}, RequestContext())
    with pytest.raises(InvalidParamsError, match="'response' must be"):
        service.http_exchange({"request": 4, "response": "6"}, RequestContext())


@pytest.mark.tshark
def test_http_exchange_decoded_bodies(service: PcapService) -> None:
    """objects.pcap: a gzip + chunked response comes back as its text, marked
    decoded; a POST's own body is the request's."""
    _open(service, "objects.pcap")
    x = service.http_exchange({"request": 8, "response": 10}, RequestContext())
    assert x["response"]["decoded"] is True
    assert ["Content-Encoding", "gzip"] in x["response"]["headers"]
    assert bytes.fromhex(x["response"]["body"]).startswith(b"report line 0\n")
    post = service.http_exchange({"request": 12, "response": 14}, RequestContext())
    assert bytes.fromhex(post["request"]["body"]) == b'{"name": "pcap-viewer", "size": 3}'
    assert post["request"]["decoded"] is False
    assert post["response"]["body"] == "" and post["response"]["line"].endswith("204 No Content")


def test_http_messages_keep_at_most_max_body() -> None:
    pdml = (
        b'<pdml><packet><proto name="frame"><field name="frame.number" show="3"/></proto>'
        b'<proto name="http"><field name="" show="HTTP/1.1 200 OK\\r\\n">'
        b'<field name="http.response.code" show="200"/></field>'
        b'<field name="http.response.line" show="Content-Type: text/plain&#10;"/>'
        b'<field name="http.file_data" size="4" show="61:62:63:64"/></proto></packet></pdml>'
    )
    [message] = sessions.http_messages(pdml, 2)[3]
    assert message["kind"] == "response" and message["line"] == "HTTP/1.1 200 OK"
    assert message["headers"] == [["Content-Type", "text/plain"]]
    assert (message["body"], message["bodySize"], message["truncated"]) == ("6162", 4, True)


def test_http_messages_read_text_that_isnt_utf8() -> None:
    # (As parse_pdml: tshark 4.6 writes a header's bytes as they are.)
    pdml = (
        b'<pdml><packet><proto name="frame"><field name="frame.number" show="3"/></proto>'
        b'<proto name="http"><field name="" show="HTTP/1.1 200 OK\\r\\n">'
        b'<field name="http.response.code" show="200"/></field>'
        b'<field name="http.response.line" show="X-Name: caf\xe9&#10;"/>'
        b"</proto></packet></pdml>"
    )
    [message] = sessions.http_messages(pdml, 2)[3]
    assert message["headers"] == [["X-Name", "caf\ufffd"]]


@pytest.mark.tshark
def test_http_body_decoded(service: PcapService) -> None:
    """objects.pcap's gzip + chunked answer comes back as the text it holds."""
    _open(service, "objects.pcap")
    body = bytes.fromhex(service.http_body({"frame": 10}, RequestContext())["hex"])
    assert body.startswith(b"report line 0\n")


@pytest.mark.tshark
def test_a_large_decoded_body_keeps_its_packet_s_details(
    service: PcapService, tmp_path: Path
) -> None:
    """A response whose gzip body decodes to 14 MiB: tshark writes it as one
    PDML line of 73 MB (its hex twice), past the 64 MB a packet's details may
    take, so the details and the HTTP exchange were "too large to show"
    (tshark 4.6 decodes http_xpress_blocks' 32 MiB the same way)."""
    import gzip  # noqa: PLC0415

    from scapy.all import wrpcap  # noqa: PLC0415

    size = 14 << 20
    body = gzip.compress(bytes(size))
    s = generate._TcpSession("192.168.1.10", "192.0.2.80", 50000, 80)
    s.handshake()
    s.client_send(b"GET /big HTTP/1.1\r\nHost: example.com\r\n\r\n")
    s.server_send(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode()
        + body
    )
    path = tmp_path / "big-body.pcap"
    wrpcap(str(path), generate._stamp(s.packets))
    service.open({"path": str(path)}, RequestContext())
    detail = service.packet_detail({"number": 6}, RequestContext())  # (5: the ACK)

    def find(nodes: list[dict[str, Any]]) -> dict[str, Any] | None:
        for n in nodes:
            if n.get("name") == "http.file_data":
                return n
            if (hit := find(n.get("children", []))) is not None:
                return hit
        return None

    field = find(detail["tree"])
    assert field is not None and str(size) in field["label"]
    assert len(field["show"]) < 5 << 20 and "value" not in field
    x = service.http_exchange({"request": 4, "response": 6}, RequestContext())
    assert x["response"]["bodySize"] == size and x["response"]["truncated"] is False
    assert len(x["response"]["body"]) == 2 * size and x["response"]["decoded"] is True
