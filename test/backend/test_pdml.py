from __future__ import annotations

import contextlib
from pathlib import Path
from typing import Any

import pytest

from pcap_backend.pcap_service import PcapService
from pcap_backend.pdml import PdmlError, parse_hexdump, parse_pdml, shortened_field
from pcap_backend.protocol import RequestContext

PDML = b"""<?xml version="1.0" encoding="utf-8"?>
<pdml version="0" creator="wireshark/4.2.2">
<packet>
  <proto name="geninfo" pos="0" showname="General information" size="60">
    <field name="num" pos="0" show="1" showname="Number" value="1" size="60"/>
  </proto>
  <proto name="frame" showname="Frame 1: 60 bytes" size="60" pos="0">
    <field name="frame.number" showname="Frame Number: 1" size="0" pos="0" show="1"/>
  </proto>
  <proto name="ip" showname="Internet Protocol Version 4, Src: 10.0.0.1" size="20" pos="14">
    <field name="ip.src" showname="Source Address: 10.0.0.1" size="4" pos="26"
           show="10.0.0.1" value="0a000001"/>
    <field name="ip.addr" showname="Address" hide="yes" size="4" pos="26" show="10.0.0.1"/>
    <field name="" show="Text item &lt;script&gt;" size="2" pos="30" value="0102"/>
    <field name="ip.flags" showname="Flags: 0x0" size="1" pos="20" show="0x00" value="00">
      <field name="ip.flags.df" showname=".0.. = Don&#x27;t fragment" size="1" pos="20"
             show="False"/>
    </field>
  </proto>
  <proto name="fake-field-wrapper">
    <field name="tcp.segments" showname="2 Reassembled TCP Segments (40 bytes)" size="40"
           pos="0" show="" value="">
      <field name="tcp.segment" showname="Frame: 1" size="0" pos="0" show="1"/>
    </field>
  </proto>
  <proto name="http" showname="Hypertext Transfer Protocol" size="40" pos="0">
    <field name="http.host" showname="Host: example.com" size="17" pos="16" show="example.com"/>
  </proto>
</packet>
</pdml>
"""


def test_parse_pdml_structure() -> None:
    tree = parse_pdml(PDML, source_count=2)
    labels = [n["label"] for n in tree]
    assert labels == [
        "Frame 1: 60 bytes",
        "Internet Protocol Version 4, Src: 10.0.0.1",
        "2 Reassembled TCP Segments (40 bytes)",
        "Hypertext Transfer Protocol",
    ]
    frame, ip, segments, http = tree
    assert frame["proto"] is True
    # size="0" fields carry no byte range.
    assert "pos" not in frame["children"][0]
    src = ip["children"][0]
    assert src == {
        "id": src["id"],
        "label": "Source Address: 10.0.0.1",
        "name": "ip.src",
        "show": "10.0.0.1",
        "value": "0a000001",
        "pos": 26,
        "size": 4,
        "src": 0,
    }
    # hidden fields are dropped, text items keep their (unescaped) text
    names = [c.get("name") for c in ip["children"]]
    assert "ip.addr" not in names
    assert ip["children"][1]["label"] == "Text item <script>"
    assert ip["children"][2]["children"][0]["label"] == ".0.. = Don't fragment"
    # reassembly moves subsequent items to the next byte source
    assert segments["src"] == 1
    assert http["src"] == 1
    assert http["children"][0]["src"] == 1
    ids = []

    def walk(nodes: list[dict]) -> None:  # type: ignore[type-arg]
        for n in nodes:
            ids.append(n["id"])
            walk(n.get("children", []))

    walk(tree)
    assert len(ids) == len(set(ids))


def test_parse_pdml_clamps_sources() -> None:
    tree = parse_pdml(PDML, source_count=1)
    assert {n["src"] for n in tree} == {0}


def test_parse_pdml_errors() -> None:
    with pytest.raises(PdmlError):
        parse_pdml(b"<pdml><packet>")
    assert parse_pdml(b"<pdml></pdml>") == []


def test_parse_pdml_reads_text_that_isnt_utf8() -> None:
    # tshark 4.6.4 writes a string from the packet into "show" as it is: MS-WSP
    # column names in Wireshark's mswsp_budget.pcap.gz (packet 12) hold bytes
    # that aren't UTF-8, which made the whole packet's PDML unreadable. They
    # show as U+FFFD, as Wireshark draws them; so does a control character
    # XML can't hold.
    pdml = (
        b'<pdml><packet><proto name="mswsp" showname="MS-WSP" pos="0" size="4">'
        b'<field name="" show="Col[12] (\xf0cc\x90!V)" size="0" pos="0"/>'
        b'<field name="" show="ctl\x01" size="0" pos="0"/>'
        b"</proto></packet></pdml>"
    )
    [proto] = parse_pdml(pdml)
    assert [c["label"] for c in proto["children"]] == ["Col[12] (\ufffdcc\ufffd!V)", "ctl\ufffd"]
    with pytest.raises(PdmlError):  # (still an error when the XML itself is broken)
        parse_pdml(b"<pdml><packet>\xf0")


HEX_SINGLE = """\
0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.
0010  00 28 00 08                                       .(..

"""

HEX_MULTI = """\
Frame (18 bytes):
0000  02 00 00 00 00 02 02 00 00 00 00 01 08 00 45 00   ..............E.
0010  41 42                                             AB
Reassembled TCP (3 bytes):
0000  48 54 54                                          HTT
"""


def test_parse_hexdump_single_source() -> None:
    (src,) = parse_hexdump(HEX_SINGLE)
    assert src.name == "Frame"
    assert src.data.hex() == "020000000002020000000001080045000028" + "0008"


def test_parse_hexdump_multi_source() -> None:
    frame, reassembled = parse_hexdump(HEX_MULTI)
    assert frame.name == "Frame"
    assert len(frame.data) == 18
    assert reassembled.name == "Reassembled TCP"
    assert bytes(reassembled.data) == b"HTT"
    # ASCII column that looks like hex must not be parsed as bytes
    assert frame.to_json()["hex"].endswith("4142")


# tshark 4.6 names the packet's own bytes "Packet" (4.2/4.4: "Frame").
HEX_MULTI_46 = HEX_MULTI.replace("Frame (18 bytes):", "Packet (18 bytes):")


def test_parse_hexdump_first_source_is_frame_in_every_version() -> None:
    assert HEX_MULTI_46.startswith("Packet (18 bytes):\n")
    for text in (HEX_MULTI, HEX_MULTI_46):
        assert [s.name for s in parse_hexdump(text)] == ["Frame", "Reassembled TCP"]
    assert parse_hexdump(HEX_MULTI_46)[0].data == parse_hexdump(HEX_MULTI)[0].data


def test_parse_hexdump_ignores_ascii_lookalikes() -> None:
    text = "0000  41 42 43 44 45 46 30 31 32 33 34 35 36 37 38 39   ABCDEF0123456789\n"
    (src,) = parse_hexdump(text)
    assert bytes(src.data) == b"ABCDEF0123456789"


def _find(nodes: list[dict[str, Any]], name: str) -> dict[str, Any]:
    for node in nodes:
        if node.get("name") == name:
            return node
        with contextlib.suppress(LookupError):
            return _find(node.get("children", []), name)
    raise LookupError(name)


def _check_sources(detail: dict[str, Any]) -> None:
    """Every field whose raw bytes are in some source has them at its position
    in its own one (tshark makes up a few values found nowhere, such as
    HPACK's 4-byte name lengths)."""
    sources = [bytes.fromhex(s["hex"]) for s in detail["sources"]]

    def walk(nodes: list[dict[str, Any]]) -> None:
        for node in nodes:
            raw = node.get("value", "")
            if "pos" in node and len(raw) == 2 * node["size"]:
                at = slice(node["pos"], node["pos"] + node["size"])
                where = [i for i, data in enumerate(sources) if data[at].hex() == raw]
                whole = [i for i, data in enumerate(sources) if data.hex() == raw]
                if where or whole:
                    assert sources[node["src"]][at].hex() == raw, node
            walk(node.get("children", []))

    walk(detail["tree"])


@pytest.mark.tshark
def test_detail_fields_lie_in_their_byte_source(
    service: PcapService, fixtures: Path, ctx: RequestContext
) -> None:
    # 6LoWPAN: the IPv6 header exists only in the "Decompressed 6LoWPAN IPHC"
    # buffer, and no reassembly item says so (found by test/realworld on
    # tcpdump's 802_15_4-data.pcap: IPv6 was highlighted over the frame's bytes).
    service.open({"path": str(fixtures / "sixlowpan.pcap")}, ctx)
    detail = service.packet_detail({"number": 1}, ctx)
    assert [s["name"] for s in detail["sources"]] == ["Frame", "Decompressed 6LoWPAN IPHC"]
    top = {n["name"]: n["src"] for n in detail["tree"] if "name" in n}
    assert (top["wpan"], top["6lowpan"], top["ipv6"], top["udp"], top["data"]) == (0, 0, 1, 1, 1)
    _check_sources(detail)

    # EAP reassembled from two RADIUS EAP-Message attributes is nested in
    # RADIUS: its fields are on "Reassembled EAP", the item itself starts in
    # the frame (found on Wireshark's coap-eap-failure.pcap).
    service.open({"path": str(fixtures / "radius-eap.pcap")}, ctx)
    detail = service.packet_detail({"number": 1}, ctx)
    assert [s["name"] for s in detail["sources"]] == ["Frame", "Reassembled EAP"]
    radius = next(n for n in detail["tree"] if n.get("name") == "radius")
    eap = _find(radius["children"], "eap")
    assert radius["src"] == 0 and eap["src"] == 0
    assert {c["src"] for c in eap["children"]} == {1}
    _check_sources(detail)


def test_parse_pdml_picks_the_source_whose_bytes_match() -> None:
    pdml = (
        b'<pdml><packet><proto name="frame" pos="0" size="4"/>'
        b'<proto name="a" pos="0" size="2">'
        b'<field name="a.x" pos="0" size="2" value="0102"/></proto>'
        b'<proto name="b" pos="1" size="2">'
        b'<field name="b.y" pos="1" size="2" value="bbcc"/></proto>'
        b'<proto name="c" pos="0" size="1"/>'
        b"</packet></pdml>"
    )
    tree = parse_pdml(pdml, 2, [bytes.fromhex("01020304"), bytes.fromhex("aabbcc")])
    # a matches the frame, b only the second buffer, c (no bytes to compare) follows b.
    assert [n["src"] for n in tree] == [0, 0, 1, 1]
    assert [n["src"] for n in parse_pdml(pdml, 2)] == [0, 0, 0, 0]  # without the buffers


@pytest.mark.tshark
def test_decrypted_tls_fields_lie_in_the_decrypted_buffers(
    service: PcapService, ctx: RequestContext, tls_keylog: tuple[Path, Path]
) -> None:
    # Decrypted handshake messages are offsets in "Decrypted TLS" under a
    # record in the frame, and tshark gives "TLS segment data" the record's
    # frame offset though its bytes are a whole decrypted buffer (found by
    # test/realworld on dtls12-aes128ccm8-dsb.pcapng's alert).
    capture, keylog = tls_keylog
    service.open({"path": str(capture), "prefs": {"tls.keylog_file": str(keylog)}}, ctx)
    decrypted = 0
    for number in range(1, service.capture_info({}, ctx)["frames"] + 1):
        detail = service.packet_detail({"number": number}, ctx)
        decrypted += any(s["name"] == "Decrypted TLS" for s in detail["sources"])
        _check_sources(detail)
    assert decrypted >= 3


@pytest.mark.tshark
@pytest.mark.parametrize("capture", ["objects.pcap", "streams.pcapng"])
def test_every_field_lies_in_its_byte_source(
    service: PcapService, fixtures: Path, ctx: RequestContext, capture: str
) -> None:
    # objects.pcap: a gzipped, chunked HTTP body ("Content-encoded entity
    # body" holds the compressed bytes, its children the uncompressed ones);
    # streams.pcapng: decrypted QUIC with several buffers per packet.
    service.open({"path": str(fixtures / capture)}, ctx)
    for number in range(1, service.capture_info({}, ctx)["frames"] + 1):
        _check_sources(service.packet_detail({"number": number}, ctx))


def test_parse_pdml_places_items_by_their_own_bytes_and_range() -> None:
    sources = [bytes(range(100)), bytes.fromhex("1f8b0800"), b"plain text here"]
    pdml = (
        b'<pdml><packet><proto name="frame" pos="0" size="100"/>'
        # An HTTP/2 body: its own value is the compressed buffer, its fields
        # the uncompressed one (found on http2_follow_multistream.pcapng).
        b'<proto name="http" pos="10" size="5">'
        b'<field name="body" pos="0" size="4" value="1f8b0800">'
        b'<field name="text" pos="0" size="5" value="706c61696e"/>'
        b'<field name="more" pos="6" size="4" value="74657874"/></field>'
        # A leaf without bytes to compare whose range can't be in the text
        # buffer (QUIC CRYPTO data, http3-qpack-reassembly-anon.pcapng).
        b'<field name="crypto" pos="40" size="30"/>'
        b"</proto></packet></pdml>"
    )
    tree = parse_pdml(pdml, 3, sources)
    body = _find(tree, "body")
    assert (body["src"], body["pos"]) == (1, 0)
    assert [c["src"] for c in body["children"]] == [2, 2]
    assert _find(tree, "crypto")["src"] == 0  # (fits only the frame)


def test_parse_pdml_ignores_masked_bit_field_values() -> None:
    # "0001 00.. = DSCP" holds 0x04, the masked value, not the byte (0x10);
    # the second buffer happens to have 04 there, which must not pull it over.
    sources = [bytes.fromhex("4510"), bytes.fromhex("0004")]
    pdml = (
        b'<pdml><packet><proto name="ip" pos="0" size="2">'
        b'<field name="ip.dsfield" pos="1" size="1" value="10">'
        b'<field name="ip.dsfield.dscp" showname="0001 00.. = DSCP: 4"'
        b' pos="1" size="1" value="04"/>'
        b"</field></proto></packet></pdml>"
    )
    tree = parse_pdml(pdml, 2, sources)
    assert tree[0]["src"] == 0, "the bytes (ip.dsfield's 10) decide, not the masked 04"
    assert _find(tree, "ip.dsfield.dscp")["src"] == 0


def test_parse_pdml_a_reassembly_list_does_not_outvote_its_header() -> None:
    # An IPv4 header in the frame holding the list of its fragments, which
    # are ranges of "Reassembled IPv4": the list has its own source, and its
    # many fields must not pull the header there (hicp_coverage.pcap).
    frame = bytes.fromhex("4500002c") + bytes(20)
    reassembled = bytes(range(40))
    fragments = b"".join(
        b'<field name="ip.fragment" pos="%d" size="4" value="%s"/>'
        % (i * 4, reassembled[i * 4 : i * 4 + 4].hex().encode())
        for i in range(10)
    )
    pdml = (
        b'<pdml><packet><proto name="ip" pos="0" size="4">'
        b'<field name="ip.len" pos="2" size="2" value="002c"/>'
        b'<field name="ip.version" showname="0100 .... = Version: 4" pos="0" size="1" value="45"/>'
        b'<field name="ip.fragments" pos="0" size="40">' + fragments + b"</field>"
        b"</proto></packet></pdml>"
    )
    tree = parse_pdml(pdml, 2, [frame, reassembled])
    assert tree[0]["src"] == 0
    assert _find(tree, "ip.len")["src"] == 0 and _find(tree, "ip.version")["src"] == 0
    assert _find(tree, "ip.fragments")["src"] == 1


def test_parse_pdml_bit_fields_break_a_tie() -> None:
    # An SDP line's base64 parameter set (its own bytes: the decoded buffer,
    # at another position) whose fields are all bit fields in the unescaped
    # buffer: nothing else decides, so their values do (h265_coverage).
    sources = [b"sprop-pps=RAHkcYES" + bytes(10), bytes.fromhex("4401e4718112"),
               bytes.fromhex("e4718112")]  # fmt: skip
    pdml = (
        b'<pdml><packet><proto name="sdp" pos="0" size="18">'
        b'<field name="pps" pos="10" size="6" value="4401e4718112">'
        b'<field name="pps.id" showname="1... .... = id: 0" pos="0" size="1" value="e4"/>'
        b'<field name="pps.flag" showname=".1.. .... = flag: 1" pos="0" size="1" value="e4"/>'
        b'<field name="pps.qp" showname="...1 .... = qp: 0" pos="1" size="1" value="71"/>'
        b"</field></proto></packet></pdml>"
    )
    tree = parse_pdml(pdml, 3, sources)
    assert (_find(tree, "pps")["src"], _find(tree, "pps")["pos"]) == (1, 0)
    assert {_find(tree, n)["src"] for n in ("pps.id", "pps.flag", "pps.qp")} == {2}


def test_a_field_line_too_long_keeps_its_attributes_and_the_start_of_show() -> None:
    """A large decoded body is one PDML line of hundreds of MB; what was kept
    of it becomes a field with its label and the start of ``show``."""
    head = (
        b'    <field name="http.file_data" showname="File Data: 33554432 bytes" size="33554432"'
        b' pos="0" show="00:01:02:0'
    )
    line = shortened_field(head, b'aabbcc"/>')
    assert line == (
        b'    <field name="http.file_data" showname="File Data: 33554432 bytes" size="33554432"'
        b' pos="0" show="00:01:02"/>'
    )
    node = parse_pdml(b"<pdml><packet><proto name='http'>" + line + b"</proto></packet></pdml>")
    field = node[0]["children"][0]
    assert field["label"] == "File Data: 33554432 bytes" and field["show"] == "00:01:02"
    assert "value" not in field
    # Text cut in an entity; a field with children stays open; the value was the long part.
    assert shortened_field(b'<field name="x" show="a &amp; b &am', b'">') == (
        b'<field name="x" show="a &amp; b ">'
    )
    assert shortened_field(b'<field name="y" show="ok" value="0102', b'03"/>') == (
        b'<field name="y" show="ok"/>'
    )
    # Text cut inside a multibyte character keeps the whole ones (Codex review
    # of the 0.39.1 PR: the cut bytes weren't UTF-8, and the PDML didn't parse).
    for cut in (1, 2, 3):
        head = '<field name="t" showname="Text" show="aé€😀'.encode()[:-cut]
        line = shortened_field(head, b'"/>')
        assert line == '<field name="t" showname="Text" show="aé€"/>'.encode(), cut
        assert parse_pdml(b"<pdml><packet><proto name='p'>" + line + b"</proto></packet></pdml>")
    # tshark's "data" holding a body has its value first, and children.
    assert shortened_field(b'<field name="data" value="0000', b'0000">') == b'<field name="data">'
    # Not a field holding a value: the caller counts it as too large.
    assert shortened_field(b'<proto name="loop" showname="' + b"x" * 50, b">") is None
