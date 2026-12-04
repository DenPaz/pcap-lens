# Filters and Search

## Display filters

The filter bar takes Wireshark's display filter syntax:
`tcp.port == 443`, `dns.flags.rcode != 0`, `http.request.method == "POST"`,
`ip.addr == 10.0.0.0/8 && !arp`.

- **Checked as you type**: the bar turns red when tshark refuses the filter
  and underlines the part it refused, and the line under the bar gives
  tshark's reason (it waits while suggestions are open, since a half-typed
  field is usually wrong). Fields, operators and values are colored.
- **Autocomplete** from tshark's own field list (your Lua dissectors' fields
  too), with each field's type and description. `Tab` takes the first
  suggestion, `Ctrl+Space` lists operators; `Enter` always applies.
- **Values**: after `field ==` (or `!=`, `contains`, `<`…; not `matches`
  or `in`) the list offers the values the capture holds, most frequent
  first, with how many packets have each, written as the filter needs them
  (strings quoted, booleans `1`/`0`). They are counted in the first 10,000
  packets (the count says so), or in all of them once the Filter Builder
  counted that field; values in the packets you opened come after them.
  Picking a value opens `&&` and `||` next.
- **History, saved filters and buttons**: the ★ button saves the filter or
  picks a saved one (`pcapViewer.savedFilters`); the toolbar's **+** adds a
  one-click filter button (`pcapViewer.filterButtons`).
- **Streaming**: matches appear as tshark finds them, with a progress bar;
  ■ stops a long filter and keeps the matches found so far.
- **When nothing matches**, the list says why: a field that occurs in no
  packet, or a case-sensitive comparison (with a `lower(…)` suggestion), and
  offers to clear the filter, go back to the previous one or build another.

![Completions for dns.flags.r with each field's type and description](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/filter.png)

## Filter builder

**PCAP: Build Display Filter…** (the bar's build button, or _Build Filter
from Field…_ in the details menu) finds a field by name or description,
offers the relations its type allows and the values seen in the capture
with their counts, and combines the result with the current filter
(replace, and, or, and not).

## Filters from packets

Right-click a field, a list cell or a statistics row for **Apply as
Filter ›** or **Prepare as Filter ›**: Selected, Not Selected, and with a
filter applied, …and / …or (not) Selected. The row menu's **Conversation
Filter ›** filters by the packet's Ethernet, IP, TCP or UDP conversation.

## Find Packet

**PCAP: Find Packet…** (`Ctrl+F`) opens a find bar like VS Code's. It
searches by display filter, text, regular expression or hex bytes; text is
searched in the packet bytes, the list's columns or the details,
case-sensitive or not. `F3` and `Shift+F3` (or the bar's ↑ and ↓) go to the
next and previous match; matches show in the overview strip. When nothing
matches, the bar says where it looked ("No match in the packet list (6
packets shown), with Match case on"). Closing it stops a search still
running.

## Moving around

- **Go to Packet** (`Ctrl+G`), first and last (`Ctrl+Home`, `Ctrl+End`).
  The number may be written `1,234` or `#42`; packets of a capture still
  being read can be reached as soon as they are shown. When a packet can't
  be shown it says why: hidden by the filter (with _Clear filter and go_),
  past the last packet, or not read yet.
- **Frame links**: fields that name another packet (a response's request,
  a reassembled message's segments) are links; `Alt+Left` and `Alt+Right`
  go back and forward through the jumps. Rows related to the selected
  packet get a mark in the list.
- **Conversation stepping**: `Ctrl+.` and `Ctrl+,` go to the next and
  previous packet of the same conversation.

## Name resolution

**PCAP: Name Resolution…** chooses which names replace addresses and ports:
MAC vendors, IP host names from the capture's DNS answers and your hosts
file, transport port names. Looking names up on the network is off unless
you allow it (`pcapViewer.nameResolution.external`). Filters on a cell with
a name use its address.
