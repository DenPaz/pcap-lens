# Using the Viewer

![Typing a filter with autocomplete, then opening an HTTP response's tree and bytes](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/demo.gif)

## Layout

The viewer has the filter bar and toolbar at the top, the packet list, then
the packet's details (protocol tree) and bytes. The toolbar's **Pane
Layout** button puts the details and bytes below the list, stacked or
beside it, with or without the bytes (`pcapViewer.paneLayout`,
`pcapViewer.showBytesPane`). Drag the splitters, or focus one and use the
arrow keys.

Every command is in the **☰** menu at the end of the filter bar, grouped
and searchable, with its keyboard shortcut; recently used ones come first.
Right-click a packet, a field, a byte or a column header for the commands
that apply to it. `Shift+F10` opens the same menus from the keyboard.

The status bar shows the packet counts and the selection ("Selected packet:
16", or "Selected: 4 packets (showing 5)"), the selected field, the expert
summary, the Lua scripts, name resolution and the time format (click those
three to change them). On a narrow editor it keeps the packet counts and
shrinks the other items to their icons; hover one for its text. The
selected packet and field keep a visible border while you work in another
pane.

## Packet list

- **Columns**: click a header to sort (the backend sorts every packet, not
  just the visible ones). Drag a separator to resize a column; double-click
  it to fit the column to its contents, as in a spreadsheet. The header's
  menu hides, shows, renames and reorders columns.
- **Custom columns**: right-click a field in the details and pick _Apply as
  Column_, or use **PCAP: Manage Custom Columns**.
- **Time**: **PCAP: Time Display Format…** (also the status bar) switches
  between seconds since the start, since the previous packet, absolute times
  and more (the picker opens on the current one, so `Enter` keeps it); **PCAP: Set/Unset Time Reference** (`Ctrl+T`) measures from a
  packet.
- **Density**: compact, normal or comfortable rows (`pcapViewer.listDensity`).
- **Overview strip**: beside the scroll bar, a strip shows each part of the
  list's coloring, marks, comments and Find matches; click it to jump there.

## Coloring

Packets are colored by rules like Wireshark's, evaluated by tshark.
**PCAP: Edit Coloring Rules** edits them, **PCAP: Colorize with Filter…**
adds one from a filter, and the row menu's _Colorize Conversation_ colors a
conversation until you **Reset Colorization**. **PCAP: Toggle Packet
Coloring** turns colors off. In dark and high-contrast themes the light
Wireshark colors are drawn as a tint or a stripe
(`pcapViewer.coloringStyle`).

## Details and bytes

- The protocol tree and the bytes highlight each other: select a field to
  see its bytes, click a byte to find its field. Reassembled, decrypted and
  decompressed data get their own byte tabs.
- The bytes pane shows 16 bytes a row with a wider gap after 8, or 8 or 4
  when the pane is too narrow for 16 beside their text;
  `pcapViewer.bytesPane.bytesPerRow` (4–64; `0`, the default, fits the
  pane) and `bytesPane.groupSize` (`0`: no gaps) change that. When the pane
  is too narrow for the hex and its text side by side, the text goes under
  the hex (`bytesPane.wrapText`: off keeps them side by side, scrolling
  sideways).
- On a narrow editor the packet list's columns give up room so Info stays
  readable; a column you sized keeps its width.
- Right-click a field to apply or prepare it as a filter, colorize with it,
  add it as a column, copy it, open its protocol's preferences or disable
  the protocol.
- **Expand All** and **Collapse All**: the buttons beside Tree | Diagram,
  `Ctrl+Right` and `Ctrl+Left` in the tree (`Cmd` on macOS), or the tree's
  menu, which also has **Expand Subtrees** and **Collapse Subtrees** for one
  field (`Shift+Right` expands its whole subtree). What you open stays open
  for the next packets. A huge tree opens in steps, and at most 50,000
  fields at once.
- **Packet diagram**: the details pane's _Diagram_ tab draws each header 32
  bits a row, every field to the bit, like Wireshark's.
- **Show Packet Bytes** (field menu): a field's bytes decoded (Base64,
  gzip/deflate, hex, percent-encoding, quoted-printable, ROT13) and shown as
  text, a hex dump, a C or Rust array, YAML or an image. _Start_ and _End_
  pick a range of bytes (the boxes show the range actually used, and the
  status names it, "5 of 13 bytes, from 7 to 11"); _Show All Bytes_ brings
  the whole field back. Save as… writes the text shown, Save Raw… the
  bytes.
- **Show Packet in New Window** and **Show File Format** (the pcap/pcapng
  blocks of the file itself).
- **Open in Wireshark** (_PCAP: Open in Wireshark_, the editor's `…` menu):
  the Wireshark app on the same capture, with the viewer's display filter,
  selected packet and Wireshark profile. Wireshark is looked for next to
  tshark, on `PATH` and in its usual install folders; set
  `pcapViewer.wiresharkPath` (or answer _Locate Wireshark…_) for another
  one. Unsaved comment edits aren't in the file Wireshark reads. In a
  remote window it starts on the remote machine.
- **Compare Packets…**: two packets' trees side by side, differences
  marked; _Only differences_ hides the rest. **F7** and **Shift+F7** (or the
  arrow buttons) step through the fields that differ.
- The status bar shows the selected field ("Time to Live (ip.ttl), 1 byte")
  and the expert summary (errors, warnings, notes); click the summary for
  Expert Information.

![The IPv4 and TCP headers as a diagram](https://raw.githubusercontent.com/DenPaz/pcap-lens/main/media/screenshots/diagram.png)

## Marks, ignored packets, comments and selection

- **Marks** (`Ctrl+M`) highlight packets; `Ctrl+Shift+N` / `Ctrl+Shift+B`
  go to the next or previous one; marked packets can be exported.
- **Ignored packets** (`Ctrl+D`) stay in the list, dimmed, and are left out
  of statistics and exports.
- **Packet comments** in pcapng files: `Ctrl+Alt+C` adds or edits one in the
  bar above the details. Edits have undo and redo and are saved with
  `Ctrl+S`; saving a pcap asks to save a pcapng instead.
- **Multi-select**: `Ctrl`/`Cmd`+click and `Shift`+click, `Ctrl+A` for
  every packet in the view. The row menu then acts on the selection: copy
  rows, mark, export selected packets, ask Copilot about them.

## Keyboard and screen readers

Everything works from the keyboard. `?` in the viewer lists every key (`Cmd`
for `Ctrl` on macOS). The packet list is a grid and the details a tree:
arrows, `Home`/`End` and the page keys move, `Enter` follows a link. The
splitters move with the arrow keys. Panels open with their table, list or
chart focused, so the arrows work at once; in a statistics table `Enter`
goes to the row's packet (or applies its filter) and a column header sorts
with `Enter`.

Screen readers hear what an action did: how many packets a filter shows
("6 of 26 packets match the filter."), "Copied" after a copy, and what a
removed row was. Buttons that send the focus away (Clear Filter, Show All
Bytes…) leave it on the list or box they act on.

## Keyboard shortcuts

| Key                               | Action                                 |
| --------------------------------- | -------------------------------------- |
| `Ctrl+/`                          | Apply display filter                   |
| `Ctrl+F`, `F3`, `Shift+F3`        | Find packet, next, previous            |
| `Ctrl+G`, `Ctrl+Home`, `Ctrl+End` | Go to packet, first, last              |
| `Alt+Left`, `Alt+Right`           | Back / forward                         |
| `Ctrl+.`, `Ctrl+,`                | Next / previous packet in conversation |
| `Ctrl+M`, `Ctrl+Shift+N` / `B`    | Mark; next / previous marked           |
| `Ctrl+D`, `Ctrl+T`, `Ctrl+Alt+C`  | Ignore, time reference, packet comment |
| `Ctrl+Right`, `Ctrl+Left`         | Details: expand all, collapse all      |
| `Shift+Right`                     | Details: expand the field's subtree    |
| `Ctrl+A`, `Shift`/`Ctrl`+click    | Select all, select a range or more     |
| `Shift+F10`                       | Context menu                           |
| `?`                               | List every key                         |
