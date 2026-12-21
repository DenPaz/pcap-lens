# Changelog

All notable changes, newest first. Each entry links to the pull request (or
commit) that made it. The format follows
[Keep a Changelog](https://keepachangelog.com); versions are plain
`major.minor.patch`.

## Unreleased

## 0.41.0 — 2026-12-21

### Changed

- On a narrow editor the packet list's columns shrink so Info stays readable
  (it was pushed out of a 600 px editor); a column you sized keeps its
  width. [40ae1c8]
- The bytes pane fits its rows to its width: 16 bytes a row, or 8 or 4 when
  16 and their text don't fit side by side (`bytesPane.bytesPerRow` `0`, the
  new default; a number keeps that many). [40ae1c8]
- In a narrow panel, a statistics table scrolled sideways keeps its first
  column in view, Capture File Properties wraps long values (a path, a
  SHA256) instead of cutting them, and Replay's destination IP and port
  come right after each recorded target instead of after its counts.
  [6a8ff5b]

[40ae1c8]: https://github.com/DenPaz/pcap-lens/commit/40ae1c8
[6a8ff5b]: https://github.com/DenPaz/pcap-lens/commit/6a8ff5b

## 0.40.5 — 2026-12-20

0.40.4 was never published: its tag was pushed before the release PR was
merged, so it names 0.40.3's code, and the repository's rules keep tags from
moving. 0.40.5 holds what 0.40.4 was to ship.

### Fixed

- A packet whose details hold text that isn't valid UTF-8 (a string straight
  from the packet, as tshark 4.6 writes it) shows its details instead of
  failing. [d9fea15]
- A compressed NetMon capture that tshark 4.6 or 5.0 calls "damaged or
  corrupt" now says why: those versions can't read compressed NetMon files,
  and unpacking it works. [2d8049d]
- With tshark 5.0, display filters such as `ip.addr == …` match the packets
  an NFLOG capture carries again: the viewer turns 5.0's
  `nflog.eth_ip_layout_inside` preference off unless you set it. [7c543a3]

[d9fea15]: https://github.com/DenPaz/pcap-lens/commit/d9fea15
[2d8049d]: https://github.com/DenPaz/pcap-lens/commit/2d8049d
[7c543a3]: https://github.com/DenPaz/pcap-lens/commit/7c543a3

## 0.40.3 — 2026-12-10

0.40.2 was never published: a review of its release found that _Compare
Captures with AI…_ could compare with the wrong file, and 0.40.3 holds it
with the fix.

### Changed

- The viewer's AI commands no longer fall back to `@pcap`, which VS Code stops
  running when it removes Copilot's Local harness (2027-02): they ask the
  PCAP Lens agent, else answer in a Markdown editor. _Compare Captures with
  AI…_ asks the agent for a baseline outside the workspace too, and names it
  so the agent compares with the file you picked. `@pcap` and
  `pcapViewer.ai.askIn: pcap` are deprecated, and `@pcap` says so once a
  window. [b5dd9c3] [6c02c0f]

### Fixed

- Conversations, Endpoints, VoIP Calls, Follow Stream, Export Objects, triage
  and the other statistics no longer run until stopped on a capture that
  sends one of tshark's dissectors into a loop (RDT, DLMS and OpenFlow, as in
  some of Wireshark's test captures): tshark now stops such a dissector, as
  it does when it shows the packet. [f6a3cee] [edc1dec]
- With tshark 5.0, a note tshark prints on every run ("JSON Dictionary: No
  config.txt…") no longer shows as a warning of every capture or in filter
  errors, and _Show File Format_ names each pcapng block's type again. tshark
  5.0.x lists no H.323 calls: its Q.931 dissector rejects every TPKT packet, a
  bug Wireshark has fixed for a later release. [906469b] [c7ba02f]

[b5dd9c3]: https://github.com/DenPaz/pcap-lens/commit/b5dd9c3
[6c02c0f]: https://github.com/DenPaz/pcap-lens/commit/6c02c0f
[f6a3cee]: https://github.com/DenPaz/pcap-lens/commit/f6a3cee
[edc1dec]: https://github.com/DenPaz/pcap-lens/commit/edc1dec
[906469b]: https://github.com/DenPaz/pcap-lens/commit/906469b
[c7ba02f]: https://github.com/DenPaz/pcap-lens/commit/c7ba02f

## 0.40.1 — 2026-12-04

0.40.0 was never published: a review of its release found three problems in
its new features, and 0.40.1 holds them with the fixes.

### Added

- _PCAP: Open in Wireshark_ (also in the editor's `…` menu) opens the capture
  in the Wireshark app with the viewer's filter, selected packet and Wireshark
  profile; `pcapViewer.wiresharkPath` names it when it isn't found. For a
  capture that isn't on disk (Live Share, an archive) it offers to open a
  copy. [e3dd877] [fe09620]
- The filter bar suggests values: after `field ==` (and the other comparisons
  but `matches` and `in`) it lists the values the capture holds, most
  frequent first with their packet counts, quoted as the filter needs them,
  then values seen in the packets you opened. [b4ba608] [fe09620]
- The bytes pane's layout: `pcapViewer.bytesPane.bytesPerRow` and `groupSize`
  set the bytes per row and where the wider gaps go, and on a narrow pane the
  text goes under the hex (`bytesPane.wrapText`). [51f4b57]

### Changed

- _PCAP: Show Log_ lists every backend request that took a second or more,
  and every one that failed, with how long it took and why it failed (never
  its filters or packet data), so a slow statistic or detail can be traced.
  [ae1824c]

[e3dd877]: https://github.com/DenPaz/pcap-lens/commit/e3dd877
[b4ba608]: https://github.com/DenPaz/pcap-lens/commit/b4ba608
[51f4b57]: https://github.com/DenPaz/pcap-lens/commit/51f4b57
[ae1824c]: https://github.com/DenPaz/pcap-lens/commit/ae1824c
[fe09620]: https://github.com/DenPaz/pcap-lens/commit/fe09620

## 0.39.1 — 2026-12-02

### Fixed

- Replay to… left out a packet whose timestamp's nanoseconds field holds a
  second or more (a damaged capture), and the overview's timeline put it at
  the start; both now read it as tshark does when it saves the packet.
  [a508b90]
- Export Packet Dissections as JSON wrote a file that couldn't be read when a
  dissector printed to tshark's output (tshark 4.6's RDP); JSON and PDML
  exports leave that text out. [004c357]
- A packet holding a large decoded HTTP body (about 12 MB or more) said its
  details were too large to show, and HTTP Exchange the same; the field now
  shows the start of its value. A 32 MiB body could take minutes first.
  [9fb6f4f] [932414f]

[a508b90]: https://github.com/DenPaz/pcap-lens/commit/a508b90
[004c357]: https://github.com/DenPaz/pcap-lens/commit/004c357
[9fb6f4f]: https://github.com/DenPaz/pcap-lens/commit/9fb6f4f
[932414f]: https://github.com/DenPaz/pcap-lens/commit/932414f

## 0.39.0 — 2026-12-01

### Fixed

- The flow graph drew every packet's row at once and scrolled the whole
  panel, so on a big capture it was slow and its title and toolbar scrolled
  away; it now scrolls inside the panel and draws only the rows on screen. [6b617ba]

### Changed

- Pickers open on the current choice, so Enter keeps it (time format,
  Wireshark profile, protocol preferences, capture helper options); Start
  Capture takes the highlighted interface on Enter instead of doing nothing;
  Open File lists capture files first; and messages that send you elsewhere
  have a button for it (Open File…, Open HTTP Requests, Stop Capture).
  [831c9a3]
- Screen readers hear how many packets a filter shows ("6 of 26 packets
  match the filter."), the empty list's Clear Filter and Previous Filter
  leave the focus on the packet list instead of the top of the page, and
  the details tree has a name. [8e4f62a]
- Panels open with their table, list or chart focused, so the arrow keys
  work without tabbing through the toolbar first (statistics, Export
  Objects, flow and TCP graphs, VoIP calls, the packet window), and
  changing a statistics panel's type keeps the focus on the picker.
  [0b02403]
- Statistics and VoIP Calls panels have a Stop button while tshark runs, so
  a slow report on a big capture can be stopped without closing the panel;
  what was shown before stays. [46d26cd]
- Go to Packet accepts "1,234" or "#42", no longer shows an error before
  anything is typed, takes packets a capture still being read already shows
  (it stopped at the first thousand), and says when a packet doesn't exist
  instead of blaming a filter that isn't there; Compare with Packet too.
  [cdcb0bb] [9ba68e2]
- Find Packet says where it looked when nothing matches ("No match in the
  packet list (6 packets shown), with Match case on") instead of "Not
  found", and closing the find bar stops a search still running, which
  jumped to its match after the bar was gone. [c68e340]
- Removing a coloring rule, or moving and removing a capture in Replay to…,
  keeps the keyboard focus in the list (the next row's button, else the
  one above) instead of sending it to the top of the panel, and a screen
  reader hears what was removed. [e27c062] [824d377]
- Export Objects: a filter that hides the selected object no longer leaves
  Save and Go to Packet acting on it, Ctrl+F and Esc work in its text box,
  and a filter that leaves nothing says so with a Clear Filter button (as
  the statistics panels' row filter now does too). [82317fb]
- Follow Stream with one direction shown: the status counts that
  direction's segments, a search that finds nothing says how many matches
  the other direction holds, and a direction that sent nothing says so with
  a Show Entire Conversation button instead of a blank page. [02811a3]
- Show Packet Bytes: the Start and End boxes show the range actually used
  (an end past the last byte stops there, a start past the end moves the
  end along), the status says which bytes are shown, and a Show All Bytes
  button brings back the whole field. [1bd35ac]
- TCP Stream Graph: a stream number can be typed, Next stops at the
  capture's last stream instead of stepping into empty ones, and a direction
  that sent only acknowledgements says so instead of drawing empty axes. [3913033]
- Compare Packets: Previous and Next Difference (F7, Shift+F7, as in VS
  Code's diff editor) step through the fields that differ, saying "2 of
  14"; two identical packets say why nothing is listed, with a Show All
  Fields button; and a pair that can't be read no longer leaves the
  previous pair's table under the error. [e08202e] [9ba68e2]
- Flow Graph: Page Up/Down and Home/End move through the packets, ↓ moves
  on past the rows read so far instead of stopping, and ↓ or ↑ with nothing
  selected starts at the first packet on screen. [6b617ba] [9ba68e2]

[831c9a3]: https://github.com/DenPaz/pcap-lens/commit/831c9a3
[8e4f62a]: https://github.com/DenPaz/pcap-lens/commit/8e4f62a
[0b02403]: https://github.com/DenPaz/pcap-lens/commit/0b02403
[46d26cd]: https://github.com/DenPaz/pcap-lens/commit/46d26cd
[cdcb0bb]: https://github.com/DenPaz/pcap-lens/commit/cdcb0bb
[c68e340]: https://github.com/DenPaz/pcap-lens/commit/c68e340
[e27c062]: https://github.com/DenPaz/pcap-lens/commit/e27c062
[824d377]: https://github.com/DenPaz/pcap-lens/commit/824d377
[82317fb]: https://github.com/DenPaz/pcap-lens/commit/82317fb
[02811a3]: https://github.com/DenPaz/pcap-lens/commit/02811a3
[1bd35ac]: https://github.com/DenPaz/pcap-lens/commit/1bd35ac
[3913033]: https://github.com/DenPaz/pcap-lens/commit/3913033
[e08202e]: https://github.com/DenPaz/pcap-lens/commit/e08202e
[6b617ba]: https://github.com/DenPaz/pcap-lens/commit/6b617ba
[9ba68e2]: https://github.com/DenPaz/pcap-lens/commit/9ba68e2

## 0.38.0 — 2026-11-27

### Added

- When TShark isn't found, _PCAP: Locate TShark…_ (offered in the
  notification, the basic view and Get Started) lets you browse to it or
  paste its path or Wireshark's folder, checks it, and reloads the open
  captures. [14a9f08]

### Changed

- The selected packet and detail field keep a visible border when you work
  in another pane, the status bar says "Selected packet: 16" (or "Selected: 4
  packets (showing 5)"), and disabled buttons in the panels look disabled. [38f2631]
- Statistics asked for at the same time share one TShark pass when TShark
  dissects them alike: a comparison's capture profile takes about 30% less
  time and a third less CPU. [39f5016]
- Statistics panels keep their title and buttons in view while a long or
  wide table scrolls, show a progress bar while TShark runs, and work from
  the keyboard: the arrow keys select rows, Enter goes to the packet (or
  applies the filter), and column headers sort with Enter. [676779b]
- The flow graph and the VoIP call flow show whole labels as far as the
  panel reaches, empty TCP streams say so instead of drawing empty axes, and
  the panels' buttons are consistent: one highlighted action per toolbar and
  an icon on every labelled button. [2b44b53]
- Filter errors show TShark's sentence with an error icon, without the
  repeated filter and `^~~~` marks (the filter box underlines the part
  TShark refused), notices look like notices, and the loading and error
  screen is cleaner. [15981c1]
- On a narrow editor the status bar keeps the packet counts (its other items
  shrink to their icons, with their text in the tooltip), and the bytes pane
  says to select a packet instead of staying blank. [fc62376]
- Find Packet looks like VS Code's find widget (↑/↓ icon buttons, more room
  for the search box), the filter's error line waits while suggestions are
  open, the comment box names its packet, and the Replay panel keeps Start
  and Stop together. [40a6a8a] [838d688]
- Panels hold up when they are narrow: buttons that belong together wrap
  together, hex dumps and C arrays keep their columns and scroll sideways
  instead of wrapping, and the Replay table's notes stay readable. [6fce867]
- Copy buttons in the panels say "Copied" for a moment (and screen readers
  hear it, from menus and the packet list too), Protocol Hierarchy draws a bar
  for each share, the sequence check writes "3 duplicates", and Follow Stream
  hides its search box when a stream has no payload. [61ea6cd]

### Fixed

- Expert Information and the status bar's expert count could miss errors the
  packets show, such as malformed SCTP chunks found only when TShark builds
  the full protocol tree, and a multi-line packet comment's row couldn't go
  to its packet. [f614507]

[f614507]: https://github.com/DenPaz/pcap-lens/commit/f614507
[38f2631]: https://github.com/DenPaz/pcap-lens/commit/38f2631
[39f5016]: https://github.com/DenPaz/pcap-lens/commit/39f5016
[676779b]: https://github.com/DenPaz/pcap-lens/commit/676779b
[2b44b53]: https://github.com/DenPaz/pcap-lens/commit/2b44b53
[15981c1]: https://github.com/DenPaz/pcap-lens/commit/15981c1
[14a9f08]: https://github.com/DenPaz/pcap-lens/commit/14a9f08
[fc62376]: https://github.com/DenPaz/pcap-lens/commit/fc62376
[40a6a8a]: https://github.com/DenPaz/pcap-lens/commit/40a6a8a
[838d688]: https://github.com/DenPaz/pcap-lens/commit/838d688
[6fce867]: https://github.com/DenPaz/pcap-lens/commit/6fce867
[61ea6cd]: https://github.com/DenPaz/pcap-lens/commit/61ea6cd

## 0.37.0 — 2026-11-25

### Changed

- The viewer's AI commands (summary, triage, compare, explain packets and
  _Ask Copilot_ in the expert, TCP stream and VoIP panels) now ask the PCAP
  Lens agent by default, since VS Code's newer Copilot chat runs no `@pcap`.
  Set `pcapViewer.ai.askIn` to `pcap` to keep asking `@pcap`. [b12b7ed]

[b12b7ed]: https://github.com/DenPaz/pcap-lens/commit/b12b7ed

## 0.36.2 — 2026-11-23

### Fixed

- A file of several BER records (call records, say) opened as one packet
  with a tshark that reads it as a single BER value (a Mac's Homebrew tshark
  4.6.9), instead of offering _Open Records as Packets…_. The viewer now
  asks tshark how it reads such a file and offers the records when it reads
  them as one. [927ebf2]
- The backend tests took minutes longer on a Mac where Wireshark's ChmodBPF
  lets the user send raw packets: scapy looked up an Ethernet address for
  every test packet. The test packets now have fixed addresses. [927ebf2]

[927ebf2]: https://github.com/DenPaz/pcap-lens/commit/927ebf2

## 0.36.1 — 2026-11-16

### Fixed

- With GeoIP databases set, tshark's `ip.geoip.*` fields and filters stayed
  empty in the viewer: its name resolution settings went to tshark as `-n`
  or `-N` without `g`, which turn MaxMind lookups off. The viewer now asks
  for geolocation (`g`) when databases are set. [0f955da]
- On Ubuntu 26.04, tshark's AppArmor profile doesn't let it run its GeoIP
  lookup helper: the permission hint (and the README) now name the rule. [0f955da]
- Replay to Service sent only part of a connection whose data a dissector
  decodes into IP packets (an interception delivery's records): it mixed
  those packets' addresses with the connection's ports and skipped most
  segments as the other side's. Each packet is now replayed as its
  outermost TCP or UDP connection, the one on the wire; a tunnel (GTP,
  VXLAN…) is replayed as its own datagrams. [5eb72be]

### Changed

- TLS Servers lists its certificate columns before the cipher suites, which
  now wrap, so a panel beside the capture shows the Certificate Check; Group
  by hosts shows each pair's number of connections as a badge. [f54f78a]

[f54f78a]: https://github.com/DenPaz/pcap-lens/commit/f54f78a
[5eb72be]: https://github.com/DenPaz/pcap-lens/commit/5eb72be
[0f955da]: https://github.com/DenPaz/pcap-lens/commit/0f955da

## 0.36.0 — 2026-11-14

### Added

- Statistics tables have a _Filter rows_ box (Ctrl+F): it narrows a table,
  a session table of 50,000 rows too, to the rows holding every word typed,
  without running tshark again; in a tree a match keeps its parents [ec47aa9]
- HTTP Requests: _Show Request and Response_ shows both side by side, their
  headers and bodies (request bodies too), JSON, XML, HTML and forms
  pretty-printed and coloured, images shown; pipelined requests each get
  their own answer [6c4373f]
- Conversations and Endpoints: an _Activity_ column charts each row's bytes
  over the capture (bursts, steady streams, late starts); the charts come a
  moment after the rows, from one more pass [16c5eed]
- TLS Servers shows each server's certificate (name, issuer, expiry) and
  checks it: expired or not yet valid when sent, self-signed, or not for the
  name the client asked for; _only problems_ in the AI tools keeps those
  servers too [4a24e68]
- Conversations: _Group by hosts_ puts TCP and UDP connections under one row
  per pair of hosts, with the pair's totals, activity and filter [4954d96]

[4954d96]: https://github.com/DenPaz/pcap-lens/commit/4954d96
[4a24e68]: https://github.com/DenPaz/pcap-lens/commit/4a24e68
[16c5eed]: https://github.com/DenPaz/pcap-lens/commit/16c5eed
[6c4373f]: https://github.com/DenPaz/pcap-lens/commit/6c4373f
[ec47aa9]: https://github.com/DenPaz/pcap-lens/commit/ec47aa9

## 0.35.1 — 2026-11-14

### Fixed

- _Copy MCP Server Configuration_ quotes a Windows argument with a long run
  of backslashes in linear time, not quadratic (CodeQL alert #37) [529828e]
- Building a filter from a long value made of colons (Apply as Filter, a
  packet-list cell) no longer takes quadratic time either [8d59984]

[529828e]: https://github.com/DenPaz/pcap-lens/commit/529828e
[8d59984]: https://github.com/DenPaz/pcap-lens/commit/8d59984

## 0.35.0 — 2026-11-13

### Added

- Copilot tools for the PCAP Lens agent: VoIP calls (`#pcapVoipCalls`: each
  call's state, timings, MOS and problems, or one call's flow, media and
  DTMF), RTP stream analysis (`#pcapRtpStream`), the sequence check
  (`#pcapSequenceCheck`), exported files (`#pcapExportObjects`) and
  clear-text logins (`#pcapCredentials`); DTMF digits, file names, user
  names and text key values only with packet data allowed [e6408d4]

### Changed

- The VoIP Calls panel's _Ask Copilot_ asks the PCAP Lens agent too when
  `pcapViewer.ai.askIn` is `agent` [e6408d4]

### Fixed

- Without packet data allowed, the digits an MGCP caller dialled are no
  longer sent to a language model: not by the MCP server's `voip_calls`, nor
  as a call's destination, nor in `@pcap`'s call explanations, which also
  leave the digits out of IAX2 and MGCP message names now [e1620c3]

[e1620c3]: https://github.com/DenPaz/pcap-lens/commit/e1620c3
[e6408d4]: https://github.com/DenPaz/pcap-lens/commit/e6408d4

## 0.34.0 — 2026-11-12

### Added

- MCP server: `rtp_stream` (one RTP or IAX2 stream's loss, jitter, lost and
  late packets and a timeline), `sequence_check` (missing, duplicated and
  reordered messages per stream, e.g. per GTP tunnel or interception),
  `export_objects` (the files a capture carries) and `credentials`
  (clear-text logins; user names only with packet data allowed) [6c3af0b]
- Expand All and Collapse All in the packet details: buttons beside Tree |
  Diagram, Ctrl+Right / Ctrl+Left (⌘ on macOS), Shift+Right for one field's
  subtree, and the tree's menu; a huge tree opens in steps instead of
  freezing [1879372]
- Import from Hex Dump reads hex streams, one packet per line (Wireshark's
  Copy as Hex Stream, `tshark -e data`, colon-separated bytes), and picks
  that layout when it sees one [3effa25]

### Changed

- MCP server: expert entries keep 20 of their packet numbers, and IAX2
  voice streams are marked as such [6c3af0b]
- The PCAP Lens agent and the analyze-capture skill know which tools need
  which AI setting and how many rows each returns, so without packet data
  they answer from statistics instead of asking for packets [e8ea0c5]

### Fixed

- tshark's own diagnostics about its tables ("Extended value string
  'mcc_mnc_codes' forced to fall back to linear search", tshark 4.6.8 with
  5G captures) go to the log instead of showing as capture warnings [02ed177]
- Saving a packet comment with a long run of spaces inside it no longer
  takes quadratic time (CodeQL's polynomial regular expression alert) [e024aca]

[6c3af0b]: https://github.com/DenPaz/pcap-lens/commit/6c3af0b
[1879372]: https://github.com/DenPaz/pcap-lens/commit/1879372
[e024aca]: https://github.com/DenPaz/pcap-lens/commit/e024aca
[e8ea0c5]: https://github.com/DenPaz/pcap-lens/commit/e8ea0c5
[3effa25]: https://github.com/DenPaz/pcap-lens/commit/3effa25
[02ed177]: https://github.com/DenPaz/pcap-lens/commit/02ed177

## 0.33.1 — 2026-11-12

### Added

- Double-clicking a column's separator in the packet list fits the column to
  its contents, as in a spreadsheet (also _Resize to Contents_ in the header
  menu) [1610f4b]

### Fixed

- CI: a backend test no longer fails when tshark reads a small capture slowly
  (Windows), and the VS Code smoke test keeps retrying its download for about
  four minutes [bc9e301] [6250fed]

[1610f4b]: https://github.com/DenPaz/pcap-lens/commit/1610f4b
[bc9e301]: https://github.com/DenPaz/pcap-lens/commit/bc9e301
[6250fed]: https://github.com/DenPaz/pcap-lens/commit/6250fed

## 0.33.0 — 2026-11-12

### Added

- A PCAP Lens agent for Copilot Chat's agent mode (and an analyze-capture
  skill), with tools any agent can call: triage, overview, failed HTTP/DNS/TLS
  sessions, TCP connection health, packet details, comparison with a baseline
  file, and applying a filter or going to a packet after you confirm [8eb5d54]
- The agent's tools also read a capture attached to the chat (`#file:`) or
  named, when it is in the workspace, open or in Recent Captures [b9f346b]
- `pcapViewer.ai.askIn`: `agent` makes the viewer's AI commands ask the PCAP
  Lens agent instead of `@pcap` (the default until VS Code drops `@pcap`)
  [e1b8bd5]

### Fixed

- Byte rates under 1 kB/s in AI prompts were written with every decimal
  ("368.2105964678441 B/s") [8eb5d54]

[8eb5d54]: https://github.com/DenPaz/pcap-lens/commit/8eb5d54
[b9f346b]: https://github.com/DenPaz/pcap-lens/commit/b9f346b
[e1b8bd5]: https://github.com/DenPaz/pcap-lens/commit/e1b8bd5

## 0.32.0 — 2026-11-12

### Added

- The basic view (no Python or tshark) filters: display filters over the
  common fields of the headers it reads, with suggestions and underlined
  errors, plus Find Packet, marks, ignored packets and the filter builder
  [acc2bbf]
- MCP server: `overview` (the capture at a glance), `sessions` (HTTP
  requests, DNS queries and TLS servers with response times, or only the
  failing ones), `voip_calls` (calls, quality, problems, RTP streams) and
  `tcp_stream` (retransmissions, zero windows, round-trip times of one
  connection), and results as structured content for clients that use it
  [d2d14d5]
- MCP server: each tool declares the shape of its result (an output schema),
  so clients that read structured results know every field and its type
  [dbf9f6b]

### Fixed

- A capture that crashes tshark partway says so instead of failing with an
  internal error ("frame 48 out of order"), and so do the details of a
  packet tshark crashes on [f501b46]
- A tshark that crashes or is killed (out of memory) partway through a
  replay, a follow, Export Objects, coloring, VoIP calls or a statistics
  table is reported, instead of replaying or showing only what came before
  it [78bc2ff]
- A display filter that crashes tshark partway is an error instead of
  showing (and remembering) only the packets before the crash, and a
  statistics table whose report runs away (a dissector looping) stops at
  256 MB instead of taking gigabytes of memory [38c7426]

[acc2bbf]: https://github.com/DenPaz/pcap-lens/commit/acc2bbf
[d2d14d5]: https://github.com/DenPaz/pcap-lens/commit/d2d14d5
[dbf9f6b]: https://github.com/DenPaz/pcap-lens/commit/dbf9f6b
[f501b46]: https://github.com/DenPaz/pcap-lens/commit/f501b46
[78bc2ff]: https://github.com/DenPaz/pcap-lens/commit/78bc2ff
[38c7426]: https://github.com/DenPaz/pcap-lens/commit/38c7426

## 0.31.0 — 2026-11-11

### Added

- Without Python or tshark, a pcap or pcapng capture (also gzip-compressed)
  opens in a basic view instead of an error: the packet list and each
  packet's link, IP, TCP/UDP, ICMP, ARP, DNS, HTTP and TLS headers with their
  bytes, read by PCAP Lens itself, with a banner to set the tools up [48e9b6e]

### Changed

- A capture that isn't a file on disk (Live Share, an archive, a virtual file
  system) opens as an unsaved copy at once, without the "Open a Copy" step,
  up to 256 MB (setting `pcapViewer.virtualFiles.autoCopyMB`; 0 always asks)
  [4579f79]
- The Marketplace lists the extension as "PCAP Lens: PCAP & PCAPNG Viewer
  (Packet Analyzer)", with a fuller description and keywords, so searches
  for a pcap viewer find it [6ee0b82]

[48e9b6e]: https://github.com/DenPaz/pcap-lens/commit/48e9b6e
[4579f79]: https://github.com/DenPaz/pcap-lens/commit/4579f79
[6ee0b82]: https://github.com/DenPaz/pcap-lens/commit/6ee0b82

## 0.30.0 — 2026-11-10

### Added

- Replay to… from the command line: `pcap-lens-replay.py` replays captures or
  a setup without VS Code (`--map`/`--to`, `--duration`, `--results`,
  `--json`, exit statuses), and the panel's _Copy Command Line…_ saves the
  setup and copies the command [aebdd84]

[aebdd84]: https://github.com/DenPaz/pcap-lens/commit/aebdd84

## 0.29.3 — 2026-11-10

### Fixed

- With tshark 4.6, exporting or editing a capture whose packets the format
  can't hold (EyeSDN, NetMon and other captures as pcapng) says so instead of
  failing with "Undefined error: 0" [05471b8]

[05471b8]: https://github.com/DenPaz/pcap-lens/commit/05471b8

## 0.29.2 — 2026-11-10

### Fixed

- With GeoIP database folders set, a tshark built without GeoIP (MaxMind)
  support no longer fails to open every capture: the viewer warns and goes
  on without tshark's `ip.geoip` fields [b3d1ed6]

[b3d1ed6]: https://github.com/DenPaz/pcap-lens/commit/b3d1ed6

## 0.29.1 — 2026-11-09

### Changed

- Statistics tables of more than 2,000 rows draw only the rows on screen, so
  HTTP Requests, DNS Queries and TLS Servers now list up to 50,000 rows
  (was 10,000), and long conversation or endpoint tables scroll smoothly
  [912b683]
- HTTP Requests keeps details only for the requests it lists, like DNS
  Queries: a capture with very many requests no longer fills the backend's
  memory (the summary still counts them all) [8554a23]
- The Replay panel is titled "Replay", like its _Replay to…_ command
  [f8e45c9]

### Fixed

- A long label in the VoIP call flow (an RTP stream's) no longer runs left
  of its arrow into the time column [f8e45c9]

[912b683]: https://github.com/DenPaz/pcap-lens/commit/912b683
[8554a23]: https://github.com/DenPaz/pcap-lens/commit/8554a23
[f8e45c9]: https://github.com/DenPaz/pcap-lens/commit/f8e45c9

## 0.29.0 — 2026-11-08

### Added

- Sequence Check: per stream (the values of fields you name), the messages a
  sequence field's numbers say are missing, duplicated, late or restarted,
  with wrapping counters and filters to each stream and problem [3dbfca8]

### Fixed

- A capture opens when a preference or Decode As rule is one tshark doesn't
  know (a Lua protocol's, when the capture doesn't load that script): it is
  left out with a warning instead of the open failing [076f493]
- The Capture Overview and Replay to… no longer wait forever after a reload
  that failed or opened from the saved index [d1a4eb4]
- Packet details whose dissector loops (gigabytes of tree for one packet)
  stop with a message instead of never arriving [22b2dec]
- VoIP Calls no longer fails on an H.323 call whose parties are dialled
  digits only [d0ae24a]
- Exporting as pcap explains a link type that appears after the first
  packets (export as pcapng), with tshark 4.6 too [df2cc48] [7b42762]
- Absolute times of packets dated outside years 1–9999 [1884699]
- The bytes of an IPv4 header holding its fragment list, and of H.265
  parameter sets in SDP, are highlighted in the right buffer [d116ff0]
- AI address stand-ins also hide IPv6 addresses spelled out in reverse
  lookup names, and every spelling of an IPv6 address is one host [de4c1ea]
- A filter that fails because the capture file was deleted is no longer
  marked as an invalid filter; opening a folder says so [076f493]
- When the system kills tshark (most often out of memory), the message says
  so [46bda82]
- The Capture Overview shows addresses, hosts and content types whole
  [da79f4e]
- HTTP Requests, DNS Queries and TLS Servers list their first 10,000 rows
  (the summary counts all): a capture with 300k DNS queries made a panel that
  never finished drawing and a backend of 450 MB [4d63b99]
- The field catalogue each capture's backend loads takes a third less memory
  (121 → 83 MB) [1f45d07]
- The Sequence Check and the session tables report a tshark that fails
  partway instead of showing what it read as the whole capture [9e8a3a5]

[3dbfca8]: https://github.com/DenPaz/pcap-lens/commit/3dbfca8
[076f493]: https://github.com/DenPaz/pcap-lens/commit/076f493
[d1a4eb4]: https://github.com/DenPaz/pcap-lens/commit/d1a4eb4
[22b2dec]: https://github.com/DenPaz/pcap-lens/commit/22b2dec
[d0ae24a]: https://github.com/DenPaz/pcap-lens/commit/d0ae24a
[df2cc48]: https://github.com/DenPaz/pcap-lens/commit/df2cc48
[7b42762]: https://github.com/DenPaz/pcap-lens/commit/7b42762
[1884699]: https://github.com/DenPaz/pcap-lens/commit/1884699
[d116ff0]: https://github.com/DenPaz/pcap-lens/commit/d116ff0
[de4c1ea]: https://github.com/DenPaz/pcap-lens/commit/de4c1ea
[46bda82]: https://github.com/DenPaz/pcap-lens/commit/46bda82
[da79f4e]: https://github.com/DenPaz/pcap-lens/commit/da79f4e
[4d63b99]: https://github.com/DenPaz/pcap-lens/commit/4d63b99
[1f45d07]: https://github.com/DenPaz/pcap-lens/commit/1f45d07
[9e8a3a5]: https://github.com/DenPaz/pcap-lens/commit/9e8a3a5

## 0.28.0 — 2026-11-08

### Added

- Pane layout: the packet details and bytes below the list (as before),
  stacked under it or beside it, with or without the bytes pane, from the
  toolbar's _Pane Layout_ button or `pcapViewer.paneLayout` [5dc38b0]
- Statistics, Follow Stream and the other panels can open below the capture
  (`pcapViewer.panelPlacement`), as tabs of one group under it [e258c06]
- The filter bar underlines the part of a filter tshark refused, and shows
  fields, operators, functions, values and strings in colour [0a4898b]

### Changed

- The MCP server dissects captures as the viewer does: your Lua dissectors,
  Decode As rules, preferences and Wireshark profile, and plugins from
  `WIRESHARK_PLUGIN_DIR`; a new `plugins` tool lists what tshark loads [1c63cd2]

[1c63cd2]: https://github.com/DenPaz/pcap-lens/commit/1c63cd2
[5dc38b0]: https://github.com/DenPaz/pcap-lens/commit/5dc38b0
[0a4898b]: https://github.com/DenPaz/pcap-lens/commit/0a4898b
[e258c06]: https://github.com/DenPaz/pcap-lens/commit/e258c06

## 0.27.1 — 2026-11-07

### Changed

- The weekly real-capture run keeps its downloaded captures when it finds
  problems, and counts tshark's own crashes and positions as notes [88c6f7a]

### Fixed

- Replay to… sends UDP datagrams up to UDP's limit on macOS too (it refused
  those over 9 KB), and says when a recorded datagram is larger than UDP
  carries [88c6f7a]

[88c6f7a]: https://github.com/DenPaz/pcap-lens/commit/88c6f7a

## 0.27.0 — 2026-10-30

### Added

- Capture Overview: the capture at a glance, from one pass. Totals and rates,
  packets or bytes over time, top addresses, protocols, TCP services, and
  HTTP, DNS and TLS breakdowns; rows apply their filters, cards open the
  full reports. [b17dbee]

### Changed

- The real-capture harness also checks the overview, and runs every Monday
  on Linux and macOS (the _Real captures_ workflow). [b17dbee]

### Fixed

- Replay to…: a connection refused on a destination's first address (as
  `localhost` on `::1` can be) no longer loses its data on macOS; it goes to
  the next address. [1af1199]

[b17dbee]: https://github.com/DenPaz/pcap-lens/commit/b17dbee
[1af1199]: https://github.com/DenPaz/pcap-lens/commit/1af1199

## 0.26.0 — 2026-10-30

### Added

- Follow Growing File: a capture another program is still writing (tcpdump
  `-w`, dumpcap, a collector) shows new packets as they arrive; the viewer
  offers it when an open file grows. [ebbe59d]
- HTTP Requests, DNS Queries and TLS Servers: one row per request (with its
  response, response time and the response body), per query (answers,
  latency) and per server (SNI, versions, cipher suites, ALPN). [ebbe59d]

### Changed

- A shorter README: every feature in a line or two. [7a0bd77]

### Fixed

- Live capture: packets that arrived in a burst before the interface went
  quiet now appear without waiting for the next packet. [ebbe59d]

[ebbe59d]: https://github.com/DenPaz/pcap-lens/commit/ebbe59d
[7a0bd77]: https://github.com/DenPaz/pcap-lens/commit/7a0bd77

## 0.25.4 — 2026-10-29

0.25.3 was never published: its tag was pushed before the release PR was
merged, so it names 0.25.2's code, and the repository's rules keep tags
from moving. 0.25.4 holds what 0.25.3 was to ship.

### Added

- Replay to…: Save Results… writes the last replay's summary, each capture's
  and target's counts and the whole log, as text or JSON. [698963e]

### Fixed

- Replay to…: a recorded target only another capture holds no longer offers
  Go to Packet, which went to an unrelated packet of the open capture; its row
  names the capture it was recorded in. [de58c3c]
- Import from Wireshark Profile writes why an import failed to the PCAP Lens
  log. [d7c06b9]

[698963e]: https://github.com/DenPaz/pcap-lens/commit/698963e
[de58c3c]: https://github.com/DenPaz/pcap-lens/commit/de58c3c
[d7c06b9]: https://github.com/DenPaz/pcap-lens/commit/d7c06b9

## 0.25.2 — 2026-10-29

### Added

- Replay to Service plays several captures in one replay, one after another
  or merged by their recorded times (Add Captures…, Add Folder…, in a
  folded _More captures…_ section: the panel shows the open capture alone
  until asked), with jitter, random UDP loss, Until stopped, a log line per
  capture, and setups saved as JSON files to share. The open capture moves
  in the list like the others, so it can play after them. [163d7d3]
  [ce54722] [8ce0175] [c86a898]

### Changed

- The command is now _PCAP: Replay to…_. [ce54722]

[163d7d3]: https://github.com/DenPaz/pcap-lens/commit/163d7d3
[ce54722]: https://github.com/DenPaz/pcap-lens/commit/ce54722
[8ce0175]: https://github.com/DenPaz/pcap-lens/commit/8ce0175
[c86a898]: https://github.com/DenPaz/pcap-lens/commit/c86a898

## 0.25.1 — 2026-10-29

### Fixed

- A capture cut short in the middle of a packet no longer fails VoIP Calls,
  Multicast Streams and other views that find nothing in it; a crash of
  tshark itself is named as one; pcap exports of packets after 2038 and Show
  File Format of formats it can't read are explained. [519ecaf]
- Replay to Service sends a retransmitted SYN's data (TCP Fast Open) once,
  not again with each copy of the SYN. [a37a525]

[519ecaf]: https://github.com/DenPaz/pcap-lens/commit/519ecaf
[a37a525]: https://github.com/DenPaz/pcap-lens/commit/a37a525

## 0.25.0 — 2026-10-28

### Added

- Replay to Service: send a capture's client side again, with the recorded
  timing, to services on your machine (an interception collector in Docker,
  a SIP server…): an IP and port per recorded server, presets, speed and
  loops, live counts per target, a log, and a status bar item with Stop.
  Only local and private destinations unless you allow others. [32b079a]
  [ffd67c6] [c0bced8] [06f71e9]

[32b079a]: https://github.com/DenPaz/pcap-lens/commit/32b079a
[ffd67c6]: https://github.com/DenPaz/pcap-lens/commit/ffd67c6
[c0bced8]: https://github.com/DenPaz/pcap-lens/commit/c0bced8
[06f71e9]: https://github.com/DenPaz/pcap-lens/commit/06f71e9

## 0.24.3 — 2026-10-27

### Fixed

- Statistics work in locales with a decimal comma (Brazilian Portuguese,
  German…): the I/O graph no longer fails and the conversations, endpoints
  and response times tables have their rows. [cefd24f] [bf0047c] [5fa1fcb]

[cefd24f]: https://github.com/DenPaz/pcap-lens/commit/cefd24f
[bf0047c]: https://github.com/DenPaz/pcap-lens/commit/bf0047c
[5fa1fcb]: https://github.com/DenPaz/pcap-lens/commit/5fa1fcb

## 0.24.2 — 2026-10-25

### Fixed

- Packet details highlight the right bytes when a protocol lives in another
  buffer: decrypted TLS and DTLS, 6LoWPAN's decompressed IPv6 header, EAP
  reassembled from RADIUS, compressed HTTP bodies and QUIC. [56a8807]
  [4d537ca] [c06d6b0] [ab1d7dd] [500cb53]
- Exporting or editing a capture that can't be written in the chosen format
  explains why (several link types in a pcap, records that aren't packets,
  link types Wireshark only reads) instead of showing tshark's message.
  [840ca09] [27f2e3a] [136e47c]
- Export Packet Dissections no longer offers hex dumps for PDML, which
  tshark refuses. [c0d66a6]
- The I/O graph works for captures spanning decades (a packet stamped 1970
  beside today's), and Follow no longer offers a TLS stream for QUIC
  packets. [0e1e415]
- Captures of a link type tshark can't read open with that reason instead
  of a tshark failure. [f2b8b7e]
- Packet colors are saved with the capture's index even when coloring
  starts before the index is saved, so the next open doesn't recompute
  them. [5a86b1d]

[56a8807]: https://github.com/DenPaz/pcap-lens/commit/56a8807
[4d537ca]: https://github.com/DenPaz/pcap-lens/commit/4d537ca
[c06d6b0]: https://github.com/DenPaz/pcap-lens/commit/c06d6b0
[ab1d7dd]: https://github.com/DenPaz/pcap-lens/commit/ab1d7dd
[500cb53]: https://github.com/DenPaz/pcap-lens/commit/500cb53
[840ca09]: https://github.com/DenPaz/pcap-lens/commit/840ca09
[27f2e3a]: https://github.com/DenPaz/pcap-lens/commit/27f2e3a
[136e47c]: https://github.com/DenPaz/pcap-lens/commit/136e47c
[c0d66a6]: https://github.com/DenPaz/pcap-lens/commit/c0d66a6
[0e1e415]: https://github.com/DenPaz/pcap-lens/commit/0e1e415
[f2b8b7e]: https://github.com/DenPaz/pcap-lens/commit/f2b8b7e
[5a86b1d]: https://github.com/DenPaz/pcap-lens/commit/5a86b1d

## 0.24.1 — 2026-10-25

### Added

- AI triage and capture summaries point out port scans and host sweeps that
  tshark's numbers show, above the answer and with an Apply filter button;
  the MCP server's `triage` lists them too. [0d96685]

### Changed

- A scan says how many of its targets answered with a TCP reset, so those
  resets read as the scan's answers rather than a server problem. [0d96685]

[0d96685]: https://github.com/DenPaz/pcap-lens/commit/0d96685

## 0.24.0 — 2026-10-24

### Added

- Compare two captures with AI: `@pcap /compare baseline.pcapng` or _PCAP:
  Compare Captures with AI…_ explains what changed (check rates, new and gone
  hosts, services and flows, port scans, protocol mix, expert messages) from
  statistics tshark computes for both; the MCP server has the same as
  `compare_captures`. [ae3cc3c]

### Changed

- The repository is now
  [github.com/DenPaz/pcap-lens](https://github.com/DenPaz/pcap-lens) (the old
  URL redirects). [3a7f0de]

### Fixed

- The MCP server's results name the capture they are about (an assistant
  comparing two captures by hand swapped their statistics), a capture can be
  named without its folder, and `statistics` takes other spellings of a kind
  ("Protocol Hierarchy", `phs`). [f7a5283]
- An assistant that runs the MCP server from a pasted configuration gets the
  new version's server once VS Code has started PCAP Lens after an update;
  before, only VS Code starting a server of its own refreshed it. [0bc33a7]
- A language model that can't answer extensions (VS Code keeps some for its
  own chat; others answer with nothing) gives a message saying so instead of a
  blank answer; automatic choice moves on to another Copilot model, and _PCAP:
  Choose Language Model…_ tries a model before saving it. [baf568a]

[3a7f0de]: https://github.com/DenPaz/pcap-lens/commit/3a7f0de
[ae3cc3c]: https://github.com/DenPaz/pcap-lens/commit/ae3cc3c
[f7a5283]: https://github.com/DenPaz/pcap-lens/commit/f7a5283
[0bc33a7]: https://github.com/DenPaz/pcap-lens/commit/0bc33a7
[baf568a]: https://github.com/DenPaz/pcap-lens/commit/baf568a

## 0.23.0 — 2026-10-24

### Added

- PCAP Lens's MCP server lets AI assistants (Claude Code, Claude Desktop,
  Cursor, VS Code's agent mode) read capture files with tshark: counts,
  statistics, triage and, if allowed, packets. _PCAP: Copy MCP Server
  Configuration…_ sets it up. [408a8c7]
- The MCP server's `field_values` tool counts a field's values (DNS response
  codes, ICMP types…), and its triage says where to look next. [1967f9c]
- The MCP server's `packet_details` can expand only the protocols asked for,
  keeping the other layers to one line each. [38cf37d]

### Changed

- Triage also counts ICMP, DNS and HTTP requests without a response, in
  captures of up to 200,000 packets (read twice for that). [1967f9c]

### Fixed

- Address stand-ins left most of an IPv4-mapped IPv6 address readable
  (`::ffff:192.168.1.2` became `IP6_PUBLIC_1.168.1.2`); it now becomes
  `::ffff:IP_PRIVATE_1`, like the IPv4 address. [8848a61]

[408a8c7]: https://github.com/DenPaz/pcap-lens/commit/408a8c7
[1967f9c]: https://github.com/DenPaz/pcap-lens/commit/1967f9c
[38cf37d]: https://github.com/DenPaz/pcap-lens/commit/38cf37d
[8848a61]: https://github.com/DenPaz/pcap-lens/commit/8848a61

## 0.22.0 — 2026-10-24

### Added

- _PCAP: Choose Language Model…_ picks the model AI help uses: Copilot's, any
  other an extension provides, or a local one (`pcapViewer.ai.model`). A
  chosen model that is missing is never replaced by another. [b6e5da3]
- Addresses and host names are replaced by stand-ins such as `IP_PRIVATE_1`
  before anything goes to the language model, and put back in its answers
  (`pcapViewer.ai.pseudonymizeAddresses`, on). [6e2bb0b]
- ✨ in _Start Capture_'s filter box turns a description into capture filters
  that dumpcap compiles before you pick one. [668f418]
- _PCAP: New Lua Dissector from Description…_ writes a dissector from the
  template and your description; tshark loads it, and its errors go back to
  the model, before it is saved. [e528baa]
- `@pcap /triage` and _PCAP: Triage Capture with AI_: ranked findings from 30
  checks tshark counts, each with a filter and packet links; the capture
  report can add them as a Findings section. [daf8400]

[b6e5da3]: https://github.com/DenPaz/pcap-lens/commit/b6e5da3
[6e2bb0b]: https://github.com/DenPaz/pcap-lens/commit/6e2bb0b
[668f418]: https://github.com/DenPaz/pcap-lens/commit/668f418
[e528baa]: https://github.com/DenPaz/pcap-lens/commit/e528baa
[daf8400]: https://github.com/DenPaz/pcap-lens/commit/daf8400

## 0.21.2 — 2026-10-24

### Fixed

- _Keep Packets_ could freeze the extension when a list of packet ranges with
  double spaces didn't parse. [78d2e86]
- _Start Capture_ showed an internal error when your user may not run dumpcap
  (Debian and Ubuntu: not in the `wireshark` group yet); it now says how to
  allow it, also for capture helpers and Capture to Files. [96e0722]

[78d2e86]: https://github.com/DenPaz/pcap-lens/commit/78d2e86
[96e0722]: https://github.com/DenPaz/pcap-lens/commit/96e0722

## 0.21.1 — 2026-10-24

### Changed

- The extension's code ships as one bundled file, so it loads faster: the
  package went from 197 files to 122 and from 785 KB to 680 KB. [8c24d7e]

### Fixed

- The VS Code Marketplace version and installs badges on the extension's page
  showed "retired badge". [edd5b1e]

[8c24d7e]: https://github.com/DenPaz/pcap-lens/commit/8c24d7e
[edd5b1e]: https://github.com/DenPaz/pcap-lens/commit/edd5b1e

## 0.21.0 — 2026-10-23

### Added

- Right-click menus in the panels: statistics rows (_Apply as Filter ›_ and
  _Prepare as Filter ›_ combined with the capture's filter, _Go to Packet_,
  _Copy ›_), Export Objects and the VoIP calls and streams; Shift+F10 or the
  menu key opens the selected row's. [c32bf02] [43a2bb1]

### Changed

- The panels look like the viewer: icons on every button, rounder buttons and
  fields, VS Code-style section headings and table headers. [c32bf02]
  [43a2bb1]
- The packet list's header shows where to drag to resize a column, and the
  selected row and field have rounded corners. [21dbb84]

[c32bf02]: https://github.com/DenPaz/pcap-lens/commit/c32bf02
[43a2bb1]: https://github.com/DenPaz/pcap-lens/commit/43a2bb1
[21dbb84]: https://github.com/DenPaz/pcap-lens/commit/21dbb84

## 0.20.0 — 2026-10-23

### Added

- Context menus with submenus (_Apply as Filter ›_, _Prepare as Filter ›_,
  _Conversation Filter ›_, _Colorize Conversation ›_, _Follow ›_, _Copy ›_),
  icons, key bindings and keyboard use; entries that don't apply are left out,
  and _Follow ›_ lists the packet's own streams. [c2018f3]
- Actions in the editor's title bar: Start/Stop Capture, Find, Follow Stream,
  a Statistics menu and the coloring switch. [dedadc8]
- A toolbar under the filter (go to, first/previous/next/last, back/forward,
  mark, find, coloring) and `pcapViewer.listDensity` for the row height.
  [95f8023]

### Changed

- ☰ All commands: icons on the headings, recently used commands first, and
  the statistics split into Streams, Statistics, Network Statistics, Service
  Statistics and Telephony. [76ca42f]
- The filter bar is one rounded field with its buttons inside and a coloured
  validity edge; filter buttons are pills; the status bar's items have icons.
  [95f8023]

[c2018f3]: https://github.com/DenPaz/pcap-lens/commit/c2018f3
[dedadc8]: https://github.com/DenPaz/pcap-lens/commit/dedadc8
[95f8023]: https://github.com/DenPaz/pcap-lens/commit/95f8023
[76ca42f]: https://github.com/DenPaz/pcap-lens/commit/76ca42f

## 0.19.0 — 2026-10-23

### Added

- VoIP Calls lists H.323, MGCP and IAX2 calls next to SIP's, with their call
  flow, media (RTP, or IAX2's voice frames), timings, release causes, DTMF
  digits, quality and media problems; IAX2 voice can be analysed, played and
  saved like RTP. [eb909ad]

[eb909ad]: https://github.com/DenPaz/pcap-lens/commit/eb909ad

## 0.18.0 — 2026-10-21

### Added

- Remote and other capture helpers (Wireshark's extcap): _Start Capture_
  lists sshdump, ciscodump, androiddump, udpdump, randpkt… with each
  helper's options in a form. [ff18c62]
- _Capture to Files…_: a new file every so many MB, seconds or packets, ring
  buffers, stop after N files, pcapng or pcap; then open or merge the files.
  [ff18c62]
- Saved capture filters in _Start Capture_'s filter box, and a Wireshark
  profile's capture filters in _Import from Wireshark Profile_. [ff18c62]
- _Capture Report…_: properties, protocol hierarchy, top conversations and
  endpoints, expert information and the packet list as Markdown or HTML.
  [515b32b]

[ff18c62]: https://github.com/DenPaz/pcap-lens/commit/ff18c62
[515b32b]: https://github.com/DenPaz/pcap-lens/commit/515b32b

## 0.17.0 — 2026-10-21

### Added

- _Export PDUs to File…_: the PDUs one of tshark's export taps collects
  (transport payloads, SIP messages, IP packets…) from the displayed or all
  packets, as a new capture. [b9403be]
- _Show Packet in New Window_ (packet list menu) keeps a packet's details and
  bytes in a panel of their own, and _Show File Format_ shows the capture
  file's own headers, records and pcapng blocks over its bytes. [09312e5]

[b9403be]: https://github.com/DenPaz/pcap-lens/commit/b9403be
[09312e5]: https://github.com/DenPaz/pcap-lens/commit/09312e5

## 0.16.0 — 2026-10-20

### Added

- _Enabled Protocols…_: switch protocols and heuristic dissectors on or off
  per workspace folder, from what Wireshark has; _Disable Protocol_ in the
  packet details' menu. [4bdc8ef]
- _Decryption Keys…_: Wi-Fi (WEP, WPA passphrases and PSKs), TLS RSA private
  keys, SSH and WireGuard key logs, IPsec ESP and Kerberos keytabs, kept in
  secret storage; capture editing embeds SSH and WireGuard key logs too.
  [710d578]
- GeoIP: MaxMind databases give IP endpoints country, city and AS columns and
  a world map, and the `ip.geoip.*` fields work. [1d9e2b0]
- IPv4 and IPv6 statistics, UDP multicast streams, resolved addresses and SCTP
  associations. [d22494f]

[4bdc8ef]: https://github.com/DenPaz/pcap-lens/commit/4bdc8ef
[710d578]: https://github.com/DenPaz/pcap-lens/commit/710d578
[1d9e2b0]: https://github.com/DenPaz/pcap-lens/commit/1d9e2b0
[d22494f]: https://github.com/DenPaz/pcap-lens/commit/d22494f

## 0.15.0 — 2026-10-20

### Added

- I/O graphs with up to eight graphs: a display filter each, packets, bytes,
  bits or SUM/COUNT/MAX/MIN/AVG/LOAD of a field, lines or bars, log scale.
  [0e017cc]
- _Use Wireshark Profile…_ (tshark runs with its preferences, Decode As and
  filter macros) and _Import from Wireshark Profile…_ (its coloring rules,
  filter buttons, saved filters and columns). [acfb607]
- _Show Packet Bytes…_ for a field: decoded (Base64, compressed, hex,
  percent-encoding, quoted-printable, ROT13) and shown as text, hex dump,
  C/Rust array, YAML or an image; search and save. [fb31e4d]
- Credentials, _Export TLS Session Keys…_ and _Firewall ACL Rules…_, as in
  Wireshark's Tools menu. [08c490f]

[0e017cc]: https://github.com/DenPaz/pcap-lens/commit/0e017cc
[acfb607]: https://github.com/DenPaz/pcap-lens/commit/acfb607
[fb31e4d]: https://github.com/DenPaz/pcap-lens/commit/fb31e4d
[08c490f]: https://github.com/DenPaz/pcap-lens/commit/08c490f

## 0.14.1 — 2026-10-20

### Fixed

- Going to a packet or applying a filter from a panel (VoIP, statistics,
  follow stream…) no longer opens the capture a second time beside it and
  leaves the first tab empty. [7aed74b]

[7aed74b]: https://github.com/DenPaz/pcap-lens/commit/7aed74b

## 0.14.0 — 2026-10-19

### Added

- _Play Call_ plays both directions of a VoIP call together (caller left,
  callee right) over a waveform you can click to seek; _Save Call Audio…_
  saves it as a stereo WAV. [452b59a]
- VoIP audio in G.722, G.726-32 and L16 besides G.711, including dynamic
  payload types the SDP names. [452b59a]
- RTCP: what each RTP stream's receiver reported (loss, jitter, round trip).
  [452b59a]
- SIP Statistics (messages, response codes, request methods, setup times)
  and a Registrations table in the VoIP panel. [452b59a]
- _Ask Copilot…_ about a VoIP call: its SIP flow, timings, stream statistics
  and problems, never audio, message bodies or DTMF digits. [452b59a]

[452b59a]: https://github.com/DenPaz/pcap-lens/commit/452b59a

## 0.13.0 — 2026-10-19

### Added

- VoIP calls show how long each call rang and took to answer, who hung up,
  the final response and its `Reason` header. [5ebe171]
- An estimated MOS (ITU-T E-model) for each RTP stream and call, from packet
  loss, jitter and codec. [5ebe171]
- The DTMF digits of a call, sent as RFC 4733 events or SIP INFO, each
  linked to its packet. [5ebe171]
- Media problems per call: no RTP or one-way audio, a codec the SDP didn't
  agree on, an SSRC change, long silences. [5ebe171]
- _Save Call…_ writes one call's SIP, RTP and RTCP packets to a new capture.
  [5ebe171]

[5ebe171]: https://github.com/DenPaz/pcap-lens/commit/5ebe171

## 0.12.0 — 2026-10-19

### Added

- A display filter builder: find a field by name or description, pick a
  relation and a value seen in the capture, then apply it. [4c54893]
- When no packet matches a filter, the list says why (a field no packet has,
  a case-sensitive comparison) and offers what to try next. [4c54893]
- A PCAP Lens view in the activity bar lists recent captures with packet
  counts, sizes and when they were opened. [4c54893]

[4c54893]: https://github.com/DenPaz/pcap-lens/commit/4c54893

## 0.11.0 — 2026-10-19

### Added

- The status bar shows the selected field's name, filter field and size, as
  in Wireshark ("Time to Live (ip.ttl), 1 byte"). [7266035]
- An overview strip beside the packet list shows the whole view's colors,
  marks, comments and Find matches; click or drag it to scroll. [7266035]
- `?` (or _PCAP: Keyboard Shortcuts_) lists the viewer's keyboard shortcuts.
  [7266035]

### Fixed

- The packet details tree reports expanded nodes to screen readers on the
  tree item, where ARIA expects it. [7266035]

[7266035]: https://github.com/DenPaz/pcap-lens/commit/7266035

## 0.10.1 — 2026-10-19

### Added

- Find Packet looks for text in the packet list's columns or the packet
  details as well as the packet bytes (a match in the details selects its
  field), and finds by regular expression. [4389b78]

[4389b78]: https://github.com/DenPaz/pcap-lens/commit/4389b78

## 0.10.0 — 2026-10-19

### Added

- Follow Stream: search the stream (`Ctrl+F`, Enter / Shift+Enter, matches
  highlighted) and _Filter Out This Stream_, which hides the stream within
  the display filter already applied. [03478e0]
- Follow HTTP/2, QUIC and WebSocket streams, with a sub-stream picker for
  the streams of an HTTP/2 or QUIC connection. [8aae6f8]
- Follow Stream shows the data as UTF-8, UTF-16, ISO 8859-1, EBCDIC, C
  arrays or YAML as well as ASCII, hex dump and raw. [8aae6f8]

[03478e0]: https://github.com/DenPaz/pcap-lens/commit/03478e0
[8aae6f8]: https://github.com/DenPaz/pcap-lens/commit/8aae6f8

## 0.9.0 — 2026-10-19

### Added

- Two-pass details for small captures (up to 10,000 packets,
  `pcapViewer.twoPassDetail`): references to later packets appear too, so a
  request names and marks its response, as in Wireshark. [f6bbeb9]
- Compare Packets: two packets' details side by side, aligned field by
  field, with the fields that differ (or exist in only one) marked and an
  _Only differences_ switch. From the packet list's menu or the ☰ menu.
  [e42090b]

[f6bbeb9]: https://github.com/DenPaz/pcap-lens/commit/f6bbeb9
[e42090b]: https://github.com/DenPaz/pcap-lens/commit/e42090b

## 0.8.0 — 2026-10-18

### Added

- The status bar shows the capture's expert information at a glance: the
  most severe findings with their count ("3 warnings"), every severity in the
  tooltip, and a click opens Expert Information. [1e2af9f]
- Related packets: while a packet is selected, the list marks the packets it
  refers to (the request it answers, the segment it acknowledges, the
  segments it reassembles…), like Wireshark's related-packet indicators.
  [26e01b9]
- Conversation Filter and Colorize Conversation in the packet list's menu:
  filter on, or color, the packet's Ethernet, IPv4, IPv6, TCP or UDP
  conversation (ten colors, for this editor only); _Reset Colorization_
  clears them. [137b196]
- Ignore packets (`Ctrl+D`, the packet list's menu): ignored packets are
  dimmed in the list and left out of statistics, the expert counts and
  exports; _Unignore All Packets_ brings them back. [dce57fe]

[1e2af9f]: https://github.com/DenPaz/pcap-lens/commit/1e2af9f
[26e01b9]: https://github.com/DenPaz/pcap-lens/commit/26e01b9
[137b196]: https://github.com/DenPaz/pcap-lens/commit/137b196
[dce57fe]: https://github.com/DenPaz/pcap-lens/commit/dce57fe

## 0.7.0 — 2026-10-18

### Added

- **Open BER Records as Packets**: a file of BER records back to back (call
  detail records and similar), which tshark refuses, opens as one packet per
  record, decoded by the dissector you choose (generic BER, any of tshark's,
  or a Lua one). Offered when such a file fails to open. [9c1afc4]
- **Packet diagram**: the details pane's _Diagram_ view draws each protocol's
  header 32 bits a row, every field to the bit, linked to the tree and bytes.
  [188ddcf]

### Fixed

- A notice under the filter bar (such as unknown columns removed) no longer
  disappears when the filter box is emptied. [985f8b3]
- A live capture's size limit now stops at the first packet past it; a fast
  interface could overshoot it by several packets. [91e898e]

[9c1afc4]: https://github.com/DenPaz/pcap-lens/commit/9c1afc4
[188ddcf]: https://github.com/DenPaz/pcap-lens/commit/188ddcf
[985f8b3]: https://github.com/DenPaz/pcap-lens/commit/985f8b3
[91e898e]: https://github.com/DenPaz/pcap-lens/commit/91e898e

## 0.6.0 — 2026-10-18

### Added

- **Protocol preferences**: right-click a protocol in the packet details (or
  run _PCAP: Protocol Preferences…_) to see its tshark preferences with their
  descriptions and current values, and change them. Values are checked, the
  capture reloads, and ↺ goes back to Wireshark's value. [3049e5e]
- The dividers between the packet list, details and bytes can be moved with
  the keyboard: focus one (Tab) and use the arrow keys. [c446d3a]

### Changed

- Screen readers: the packet list is announced as a grid with column
  headers, sort order and row numbers, the flow graph's rows as a list that
  follows the selection, and the VoIP call flow's rows as buttons. [c446d3a]

[3049e5e]: https://github.com/DenPaz/pcap-lens/commit/3049e5e
[c446d3a]: https://github.com/DenPaz/pcap-lens/commit/c446d3a

## 0.5.0 — 2026-10-17

### Added

- _PCAP: Install Python…_: when no Python is found, installs Python 3.14 with
  [uv](https://docs.astral.sh/uv/) (no admin rights needed), or links to
  python.org and uv's installer. The setup message and walkthrough offer it.
  [8b9486a]

### Changed

- Python 3.12 or newer is enough (was 3.14), so the Python that comes with
  Ubuntu 24.04 or Debian 13 works. A Python installed with uv is found even
  when it isn't on `PATH`. [8b9486a]

[8b9486a]: https://github.com/DenPaz/pcap-lens/commit/8b9486a

## 0.4.1 — 2026-10-15

### Changed

- Renamed to **PCAP Lens**: the VS Code Marketplace refused "PCAP Viewer" as
  too close to another extension's name. The extension ID, commands and
  settings are unchanged, so nothing needs reconfiguring. [#42]

[#42]: https://github.com/DenPaz/pcap-lens/pull/42

## 0.4.0 — 2026-10-15

### Added

- Packet colors follow the theme: in dark themes Wireshark's light coloring
  rules become a tint with a stripe in the rule's color, in high contrast a
  stripe only. `pcapViewer.coloringStyle` picks full colors, tint or stripe
  instead. [#39]

### Changed

- The viewer and its panels use VS Code's own icons (Codicons) instead of
  text symbols. [#39]
- The viewer and its panels share one set of sizes and controls, so buttons,
  inputs and spacing match everywhere. [#40]
- Toolbar icons look like VS Code's own: no border until hovered, and a
  highlight while pressed or switched on. [#40]
- The packet details draw indent guides, like VS Code's trees. [#40]

### Fixed

- High-contrast themes: the selected packet, tree node, menu entry and table
  row were invisible; they are outlined now, as VS Code does. [#39]

[#39]: https://github.com/DenPaz/pcap-lens/pull/39
[#40]: https://github.com/DenPaz/pcap-lens/pull/40

## 0.3.0 — 2026-10-14

### Added

- The ☰ menu's groups fold: it opens as a short list of headings with their
  command counts; a click, `Enter` or `→` unfolds one, and typing still
  searches every command. Open groups are remembered. [#34]
- _PCAP: Lua Dissectors…_ (also the status bar's _Lua_ link): choose which of
  the configured Lua scripts each capture loads, remembered per file. [#34]
- _PCAP: Open File in PCAP Viewer…_ (also in the Explorer's right-click menu):
  open any file tshark reads, whatever its name or without an extension, or
  get told why it can't be read (for example several BER records back to
  back). [#34]
- The log says why each capture (re)loads and how long starting tshark, the
  first rows and the whole index took. [#35]
- _PCAP: Show TShark Plugins_ lists the Wireshark plugins tshark loads (yours
  first) and opens the folder a new dissector plugin goes into; the README
  explains how to install one. [#36]

### Fixed

- Opening a capture failed when tshark's first run took over 30 s (macOS
  checks Wireshark.app the first time it runs after an install or update).
  tshark now gets 2 minutes, the viewer says why it's waiting after 5 s, and
  a backend that never answered is stopped. [#35]

[#34]: https://github.com/DenPaz/pcap-lens/pull/34
[#35]: https://github.com/DenPaz/pcap-lens/pull/35
[#36]: https://github.com/DenPaz/pcap-lens/pull/36

## 0.2.0 — 2026-09-28

The first published release. It adds everything since 0.1.0 below.

### Added

**Opening big captures**

- The first packets show within about half a second while the rest is
  indexed. The finished index is saved, so reopening an unchanged capture is
  instant (`pcapViewer.indexCache.*`, _PCAP: Clear Index Cache_). [#18]
- Resumable indexing: a capture closed before it was fully indexed shows the
  saved packets at once on the next open, then continues. [#29]
- A progress bar for indexing, filters, coloring and exports, with the
  percentage and packet count in the status bar. [#29]
- Quick view of late packets: from packet 20,000 on, details show in about
  0.3 s by dissecting only the 300 packets before (`pcapViewer.quickDetail.*`).
  [#17]
- Streaming filters: matches show as tshark finds them; ■ stops and keeps them.
  Finished results are saved with the index. [#19]
- Colors come with the packets: the coloring rules run in the index pass
  (about 6% slower) instead of a second full pass. [#20]

**Packet list and navigation**

- More file types open by default: gzip/zstd/lz4-compressed pcap(ng), `.ntar`,
  `tcpdump -C` pieces, snoop, ERF, PacketLogger, btsnoop; generic extensions
  via _Reopen Editor With…_. [#10]
- Find Packet (display filter, string, hex), frame links with back/forward
  history, conversation stepping, first/last packet, marks, time display
  formats and a time reference. [#12]
- Column customisation (Apply as Column, hide, rename, reorder), cell filters
  and bytes-pane copy formats. [#12]
- Multi-select (Shift/Ctrl+click, Shift+arrows, Ctrl+A) with mark, copy and
  export of the selection. [#13]
- Addresses sort numerically; the Time column sorts by the format shown. [#13]
- Packet comments: shown on rows and above the details; edit, undo and save
  them into the pcapng. [#23]
- Name resolution for MAC addresses, IP addresses and ports
  (`pcapViewer.nameResolution.*`). [#22]
- The ☰ menu in the filter bar lists every command, greyed out with the reason
  when it can't run. [#31]
- Filter buttons under the filter bar (`pcapViewer.filterButtons`). [#32]

**Analysis**

- TLS decryption with an `SSLKEYLOGFILE` key log (`pcapViewer.tlsKeyLogFile`,
  _PCAP: Set TLS Key Log File…_). [#19]
- Coloring rules editor (_PCAP: Edit Coloring Rules_). [#21]
- Flow graph and TCP stream graphs (Stevens, throughput, RTT, window). [#23]
- VoIP calls: SIP calls with a call flow, RTP streams with loss and jitter,
  per-packet stream analysis, G.711 playback and WAV export. [#30]
- HTTP, DNS, packet length and service response time statistics. [#32]

**Capture, export and import**

- Live capture on one or more interfaces into a new unsaved capture. [#24]
- Capture editing: time shift, remove duplicates, keep a range, truncate,
  split, embed TLS keys. [#24]
- Export Packet Dissections (text, PDML, JSON). [#21]
- Merge captures, and an offer to merge a rotated capture's pieces. [#21]
- Export Objects (HTTP, SMB, TFTP, IMF, DICOM, FTP-DATA). [#22]
- Import from Hex Dump (text2pcap). [#32]

**AI (optional, through VS Code's Language Model API)**

- Display filter suggestions (✨, _PCAP: Suggest Display Filter…_, `@pcap`),
  validated by tshark; no packet data is sent. [#11]
- _Ask Copilot About This Packet…_ and `@pcap /explain`, after a one-time
  consent (`pcapViewer.ai.allowPacketData`). [#16]
- Capture summaries (`@pcap /summary`), anomaly explanations
  (`@pcap /anomaly`) and read-only `@pcap` tools, gated by
  `pcapViewer.ai.allowCaptureStatistics`. [#25]

**Setup and distribution**

- _Get Started_ walkthrough, _PCAP: Check Python and TShark_ and _PCAP: Open
  Sample Capture_. [#26]
- Icon, screenshots, Marketplace details and a release workflow. [#26]
- Remote windows (WSL, SSH, Dev Containers), captures not on disk (open a
  copy) and Restricted Mode. [#27]

### Changed

- "Since previous displayed packet" is the previous packet of the filter in
  capture order, whatever the sort. [#13]
- _Manage Coloring Rules_ became _Edit Coloring Rules_, an editor instead of
  the settings. [#21]
- Statistics always show addresses, so their row filters match. [#22]
- On narrow editors the filter bar's buttons wrap to a second line. [#31]
- CI tests with tshark on Linux, macOS and Windows [#19], on the Node 24
  versions of its actions [#21].

### Fixed

- Cancelling works when AppArmor refuses to let tshark be killed. [#14]
- tshark 4.6 output: byte tabs stay named "Frame"; statistics trees parse the
  4.4+ layout. [#14], [#32]
- Ctrl+A selected the page's text instead of the packets. [#14]
- The busy indicator kept spinning after a sort; a notice could be wiped by a
  late validation. [#16]
- The list stopped growing after scrolling to its end while indexing or
  filtering. [#20]
- A streaming filter race. [#22]
- Pipes leaked when cancelling tshark. [#28]
- Closing VS Code mid-index could save a truncated index as complete. [#29]
- A background tshark outlived the backend at shutdown. [#32]

[#10]: https://github.com/DenPaz/pcap-lens/pull/10
[#11]: https://github.com/DenPaz/pcap-lens/pull/11
[#12]: https://github.com/DenPaz/pcap-lens/pull/12
[#13]: https://github.com/DenPaz/pcap-lens/pull/13
[#14]: https://github.com/DenPaz/pcap-lens/pull/14
[#16]: https://github.com/DenPaz/pcap-lens/pull/16
[#17]: https://github.com/DenPaz/pcap-lens/pull/17
[#18]: https://github.com/DenPaz/pcap-lens/pull/18
[#19]: https://github.com/DenPaz/pcap-lens/pull/19
[#20]: https://github.com/DenPaz/pcap-lens/pull/20
[#21]: https://github.com/DenPaz/pcap-lens/pull/21
[#22]: https://github.com/DenPaz/pcap-lens/pull/22
[#23]: https://github.com/DenPaz/pcap-lens/pull/23
[#24]: https://github.com/DenPaz/pcap-lens/pull/24
[#25]: https://github.com/DenPaz/pcap-lens/pull/25
[#26]: https://github.com/DenPaz/pcap-lens/pull/26
[#27]: https://github.com/DenPaz/pcap-lens/pull/27
[#28]: https://github.com/DenPaz/pcap-lens/pull/28
[#29]: https://github.com/DenPaz/pcap-lens/pull/29
[#30]: https://github.com/DenPaz/pcap-lens/pull/30
[#31]: https://github.com/DenPaz/pcap-lens/pull/31
[#32]: https://github.com/DenPaz/pcap-lens/pull/32

## 0.1.0

The project brief, never published.

### Added

- Custom editor for `.pcap`/`.pcapng`/`.cap`, backed by tshark through a
  stdlib-only Python backend. [#1]
- Packet list for millions of packets: virtualized rows, backend paging and
  sorting, custom columns. [#1]
- Protocol tree and hex view with two-way highlighting, including reassembled
  data. [#1]
- Display filters with validation, autocomplete, history and saved filters.
  [#2]
- Follow TCP/UDP/TLS/HTTP stream; statistics panels (conversations, endpoints,
  protocol hierarchy, I/O graph, expert information, capture properties). [#3]
- Lua dissectors, Decode As rules and preference overrides, per workspace
  folder. [#4], [#5]
- Coloring rules and export (pcapng/pcap, CSV/JSON, packet bytes). [#6]
- tshark permission errors under AppArmor or Snap explain the fix. [#7]
- A Makefile for installs, updates, checks and packaging. [#9]

[#1]: https://github.com/DenPaz/pcap-lens/pull/1
[#2]: https://github.com/DenPaz/pcap-lens/pull/2
[#3]: https://github.com/DenPaz/pcap-lens/pull/3
[#4]: https://github.com/DenPaz/pcap-lens/pull/4
[#5]: https://github.com/DenPaz/pcap-lens/pull/5
[#6]: https://github.com/DenPaz/pcap-lens/pull/6
[#7]: https://github.com/DenPaz/pcap-lens/pull/7
[#9]: https://github.com/DenPaz/pcap-lens/pull/9
