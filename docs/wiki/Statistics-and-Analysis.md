# Statistics and Analysis

Every report opens in a panel beside the capture (or below it:
`pcapViewer.panelPlacement`), can be limited to the current display filter,
and leaves out ignored packets. Its rows apply or prepare a filter, go to a
packet or copy; right-click a row for the full menu. The statistics are in
the editor title's chart menu and in **☰ › Statistics**.

The title and buttons stay in view while a long or wide table scrolls. A
progress bar runs while tshark works, and **Stop**, beside the status,
stops a slow report on a big capture; the table shown before stays.
Reports asked for at the same time share one tshark pass when tshark
dissects them alike. A panel opens with its table focused: `↑`/`↓`,
`Home`/`End` and the page keys select rows, `Enter` goes to the row's
packet (or applies its filter), and a column header sorts with `Enter`.

**Filter rows** (Ctrl+F, ⌘F on macOS) narrows a table to the rows holding
every word you type, in any column, without running tshark again: a host
name in HTTP Requests, an address in Conversations. In a tree (Protocol
Hierarchy, HTTP, DNS) a match keeps its parent rows and its own children.
Esc clears it; _Copy as CSV_ copies the rows shown. When no row is left,
the table says so with a _Clear Filter_ button.

![The protocol hierarchy of the sample capture](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/statistics.png)

## Capture Overview

**Capture Overview** shows the capture on one page: totals and rates,
packets or bytes over time (click a bar to filter that interval), the
busiest addresses, protocols, TCP services, HTTP methods, status codes and
hosts, DNS results and names, and TLS versions and server names. Every row
applies its filter, and every card opens its full report.

## General

- **Capture File Properties**: packets, times, size, link type, format.
- **Protocol Hierarchy** (each share drawn as a bar), **Conversations** and
  **Endpoints** (Ethernet,
  IPv4, IPv6, TCP, UDP). Each conversation and endpoint gets an
  **Activity** chart: its bytes over the capture, in intervals shared by
  every row (each row on its own scale; hover one for its busiest
  interval), so bursts, steady streams and late starts stand out. The
  charts come a moment after the rows: they need one more pass over the
  capture. **Group by hosts** (TCP and UDP conversations) puts one row per
  pair of hosts: its totals (each connection's directions turned to the
  pair's), first start, span and activity, and a filter for the pair's
  traffic; its button shows how many connections it holds and opens them
  beneath it. Sorting sorts the pairs and the connections within each;
  _Filter rows_ opens the pairs it matches. `→` and `←` open and close a
  pair. With MaxMind databases
  (`pcapViewer.geoip.databaseFolders`) the endpoints get country, city and
  AS columns and a world map.
- **Expert Information**: problems tshark found, by severity, each with its
  packets.
- **I/O Graph**: up to eight graphs of packets, bytes or a field's
  SUM/COUNT/MAX/MIN/AVG, as lines or bars, on a linear or log scale.
- **Flow Graph**: the conversation between hosts as arrows over time.
  Click a row or press `Enter` to go to its packet; the arrows, Page Up/Down
  and Home/End move through the packets.

![TCP conversations grouped by hosts, each row with a chart of its traffic over time; a port scan's pair opened to its five connections](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/conversations.png)

## Sessions

- **HTTP Requests**: each request with its response status, content type,
  size and response time (or _No response_). _Show Request and Response_
  opens the exchange: both first lines and headers, and both bodies as
  tshark decodes them (de-chunked, decompressed), shown pretty-printed (JSON,
  XML, HTML, form fields), as text, a hex dump or an image, with Copy, Save…
  and _Show Packet Bytes_ for other decodings. Pipelined requests each show
  their own response. _Show Response Body_ opens just the response's body
  in Show Packet Bytes.
- **DNS Queries**: name, type, result, answers and latency.
- **TLS Servers**: server name, connections, handshakes that got no
  ServerHello, the versions, cipher suites and ALPN the server chose, and
  its certificate: name, issuer and expiry, with a **Certificate Check**
  that says when it had expired (or wasn't valid yet) at the moment it was
  sent, was self-signed, or wasn't for the server name the client asked for
  (wildcards count for one label). TLS 1.3 encrypts the certificate, so its
  connections say _Encrypted (TLS 1.3)_ unless a key log decrypts them.

![An HTTP request and its response side by side: first lines, headers, and both JSON bodies pretty-printed](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/http-exchange.png)

![TLS Servers: the server's certificate, its issuer and expiry, and a Certificate Check saying it had expired](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/tls-servers.png)

## Sequence Check

**Sequence Check** finds messages missing, duplicated, late or restarted by
a field that numbers them, per stream. Name the fields that tell streams
apart and the field that numbers the messages, for example:

| Traffic                  | Streams by                  | Sequence field                 |
| ------------------------ | --------------------------- | ------------------------------ |
| GTP-U tunnels            | `gtp.teid`                  | `gtp.seq_number`               |
| An interception delivery | its LIID and CIN fields     | its sequence number field      |
| Your own protocol        | your Lua dissector's fields | your dissector's counter field |

Set **Counter wraps at** to 8, 16, 24 or 32 bits when the counter wraps.
Streams with problems come first; each problem is a row that goes to its
packet.

## Services and network

- **HTTP**, **DNS**, **SIP Statistics**, **Packet Lengths**, **Service
  Response Time** (ICMP and the protocols tshark times).
- **IPv4/IPv6 Statistics**, **UDP Multicast Streams** (bandwidth and
  bursts), **Resolved Addresses**, **SCTP Associations**.
- **Credentials**: logins sent in clear text (HTTP basic auth, FTP, POP,
  IMAP…), with the packet holding each user name.

## Streams

- **Follow Stream**: TCP, UDP, TLS, HTTP, HTTP/2, QUIC and WebSocket, as
  ASCII, UTF-8/16, EBCDIC, hex dump, C array, raw or YAML, each direction
  or both, with search. HTTP/2 and QUIC let you pick the stream inside the
  connection. _Filter Out This Stream_ hides it from the list. With one
  direction shown, the status counts its segments, a search that finds
  nothing says how many matches the other direction holds, and a direction
  that sent nothing says so, with _Show Entire Conversation_.
- **TCP Stream Graph**: Stevens (sequence numbers), throughput, round-trip
  time and window scaling, for one connection. Type a stream number, or
  step with the previous and next stream buttons (next stops at the
  capture's last stream);
  _Switch Direction_ shows the other side, and a direction that sent only
  acknowledgements says so.

## VoIP

**VoIP Calls** lists SIP, H.323, MGCP and IAX2 calls with caller, callee,
state, release reasons (Q.850), who hung up, ringing and setup times, the
voice quality of their streams (MOS from the E-model), DTMF and the problems
found: one-way audio, no RTP, codec mismatch, SSRC change, silences.
**Stop** stops reading the calls of a big capture; what is shown stays.
tshark 5.0.x finds no H.323 calls (its Q.931 dissector rejects every TPKT
packet; Wireshark has fixed it for a later release), so use another version
for them.

- The **call flow** shows the signalling and the media streams; rows go to
  their packets.
- **RTP analysis** per stream: loss, jitter, delta and skew, each lost or
  late packet, and what the receiver reported in RTCP.
- **Play** a stream or a whole call (stereo, with a waveform), or save it.
  G.711, G.722, G.726 and L16 are decoded; other codecs can be saved raw.
- _Save Call…_ exports the call's packets to a new capture.

## Export Objects

**Export Objects…** lists the files carried over HTTP, SMB, TFTP, IMF
(e-mail), DICOM and FTP-DATA, with their names, types, sizes and packets,
and saves one or all of them. Narrow the list by protocol or by text
(`Ctrl+F`, `Esc` clears); double-click or `Enter` goes to an object's
packet.
