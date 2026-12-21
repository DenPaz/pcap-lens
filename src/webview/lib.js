// @ts-check
/**
 * Pure helpers for the webview (no DOM access). Loaded as a classic script in
 * the webview (exposes `window.PcapLib`) and as a CommonJS module by the Node
 * unit tests in test/webview/.
 */
(function (root) {
  "use strict";

  /** Browsers cap element heights (~33M px in Chromium); stay well below. */
  const MAX_SCROLL_HEIGHT = 10_000_000;

  /**
   * Compute which rows to render for a virtualized list with fixed row height.
   * Above MAX_SCROLL_HEIGHT the scroll range is compressed: scroll position maps
   * proportionally to the first row and the rows are drawn at the viewport top.
   *
   * @param {{scrollTop: number, viewportHeight: number, total: number, rowHeight: number, maxScrollHeight?: number}} p
   * @returns {{first: number, count: number, top: number, virtualHeight: number, scaled: boolean}}
   */
  function computeWindow(p) {
    const max = p.maxScrollHeight ?? MAX_SCROLL_HEIGHT;
    const full = p.total * p.rowHeight;
    const scaled = full > max;
    const virtualHeight = scaled ? max : full;
    const visible = Math.ceil(p.viewportHeight / p.rowHeight) + 1;
    let first;
    let top;
    if (!scaled) {
      first = Math.max(0, Math.floor(p.scrollTop / p.rowHeight));
      top = first * p.rowHeight;
    } else {
      const maxFirst = Math.max(0, p.total - Math.floor(p.viewportHeight / p.rowHeight));
      const range = Math.max(1, virtualHeight - p.viewportHeight);
      first = Math.min(maxFirst, Math.floor((Math.max(0, p.scrollTop) / range) * maxFirst));
      top = Math.max(0, p.scrollTop);
    }
    first = Math.min(first, Math.max(0, p.total - 1));
    const count = Math.max(0, Math.min(visible, p.total - first));
    return { first, count, top, virtualHeight, scaled };
  }

  /**
   * pcapViewer.paneLayout: "below" (details and bytes side by side under the
   * list), "stacked" (list, details and bytes one under the other) or
   * "beside" (the list on the left, details over bytes on the right).
   */
  const PANE_LAYOUTS = /** @type {const} */ (["below", "stacked", "beside"]);

  /** @param {unknown} raw @returns {"below" | "stacked" | "beside"} */
  function paneLayout(raw) {
    return PANE_LAYOUTS.find((l) => l === raw) ?? "below";
  }

  /**
   * Which way each splitter lies in a layout: the one after the list and the
   * one between details and bytes. A "horizontal" splitter is a bar between
   * panes above and below it (dragged up and down).
   * @param {unknown} layout
   * @returns {{list: "horizontal" | "vertical", detail: "horizontal" | "vertical"}}
   */
  function splitterOrientations(layout) {
    const l = paneLayout(layout);
    return {
      list: l === "beside" ? "vertical" : "horizontal",
      detail: l === "below" ? "vertical" : "horizontal",
    };
  }

  /** Row heights per pcapViewer.listDensity (px; "normal" for anything else). */
  const DENSITY_ROW_HEIGHTS = { compact: 20, normal: 22, comfortable: 26 };

  /** @param {unknown} density @returns {number} */
  function densityRowHeight(density) {
    return Object.hasOwn(DENSITY_ROW_HEIGHTS, String(density))
      ? DENSITY_ROW_HEIGHTS[/** @type {keyof typeof DENSITY_ROW_HEIGHTS} */ (String(density))]
      : DENSITY_ROW_HEIGHTS.normal;
  }

  /** How narrow a packet-list column may get when the list is narrow (px). */
  const COLUMN_MIN_WIDTHS = /** @type {Record<string, number>} */ ({
    number: 56,
    time: 80,
    source: 112,
    destination: 112,
    protocol: 64,
    length: 52,
  });
  /** The Info column's room when the others leave it (px), and its least. */
  const INFO_WIDTH = 240;
  const INFO_MIN_WIDTH = 120;

  /**
   * Fit the packet list's columns into `available` px: Info takes what the
   * others leave, at least INFO_WIDTH; when they don't leave that much, the
   * columns the user didn't size (`fixed` false) give up their room above
   * COLUMN_MIN_WIDTHS (custom columns: 60) in proportion, and Info gets what
   * is left, at least INFO_MIN_WIDTH (the row is then cut on the right).
   * An editor half a laptop wide pushed Info out of the list.
   *
   * @param {{id: string, width: number, fixed: boolean}[]} cols the columns but Info
   * @param {number} available the list's width
   * @param {boolean} [info] whether Info is shown: hidden, no room is kept
   *   for it and the columns shrink only when they don't fit (Codex review
   *   of the 0.41.0 PR: a hidden Info still took 240 px from them)
   * @returns {{widths: number[], info: number}}
   */
  function fitColumnWidths(cols, available, info = true) {
    const widths = cols.map((c) => c.width);
    const used = widths.reduce((a, b) => a + b, 0);
    const reserved = info ? INFO_WIDTH : 0;
    const deficit = used + reserved - available;
    if (!(available > 0) || deficit <= 0) {
      return { widths, info: reserved };
    }
    const slack = cols.map((c) =>
      c.fixed ? 0 : Math.max(0, c.width - (COLUMN_MIN_WIDTHS[c.id] ?? 60)),
    );
    const total = slack.reduce((a, b) => a + b, 0);
    const share = total > 0 ? Math.min(1, deficit / total) : 0;
    const fitted = widths.map((w, i) => w - Math.round(slack[i] * share));
    const rest = available - fitted.reduce((a, b) => a + b, 0);
    if (!info) {
      return { widths: fitted, info: 0 };
    }
    return { widths: fitted, info: Math.max(INFO_MIN_WIDTH, Math.min(INFO_WIDTH, rest)) };
  }

  /**
   * The bytes pane's rows (pcapViewer.bytesPane.*, as settingsModel's
   * normalizeBytesLayout): bytes per row (4–64; else 0 = fitted, see
   * fitBytesPerRow), bytes per group (a wider gap after each; 0, or a group
   * as wide as the row, = none) and whether the text goes under the hex when
   * both don't fit.
   *
   * @param {unknown} raw @returns {{perRow: number, group: number, wrap: boolean}}
   */
  function bytesLayout(raw) {
    const o = /** @type {Record<string, unknown>} */ (raw && typeof raw === "object" ? raw : {});
    /** @param {unknown} v @param {number} min @param {number} max */
    const int = (v, min, max) =>
      typeof v === "number" && Number.isInteger(v) && v >= min && v <= max ? v : undefined;
    const perRow = int(o.perRow, 4, 64) ?? 0;
    const group = int(o.group, 0, 64) ?? 8;
    return { perRow, group: perRow && group >= perRow ? 0 : group, wrap: o.wrap !== false };
  }

  /**
   * Bytes per row for a fitted bytes pane (pcapViewer.bytesPane.bytesPerRow
   * 0): 16, else 8, else 4, the first whose row fits `room` px with its text
   * beside it (4 when none does; the text may then go under the hex). A row
   * is, in the pane's monospaced `ch`: the offset, 3 per byte (styles.css's
   * `.b`: 2.2 + 0.8), 0.8 more after each group but the row's last, and 1
   * per byte of text; plus `margins` px (the offset's and the text's).
   * A pane half an editor wide cut the hex of 16 bytes off.
   *
   * @param {{room: number, ch: number, offChars: number, group: number, margins: number}} p
   */
  function fitBytesPerRow(p) {
    if (!(p.room > 0) || !(p.ch > 0)) {
      return 16;
    }
    for (const n of [16, 8]) {
      const gaps = p.group > 0 && p.group < n ? Math.floor((n - 1) / p.group) : 0;
      if (p.ch * (p.offChars + 4 * n + 0.8 * gaps) + p.margins <= p.room) {
        return n;
      }
    }
    return 4;
  }

  /**
   * Whether the byte in column `col` (0-based) of a row ends a group and gets
   * the wider gap: not after the row's last byte.
   *
   * @param {number} col @param {{perRow: number, group: number}} layout
   */
  function byteGroupEnds(col, layout) {
    return layout.group > 0 && (col + 1) % layout.group === 0 && col + 1 < layout.perRow;
  }

  /**
   * Scroll position that makes row `index` visible (minimal movement), or the
   * current position if it already is.
   *
   * @param {{index: number, scrollTop: number, viewportHeight: number, total: number, rowHeight: number, maxScrollHeight?: number, center?: boolean}} p
   */
  function scrollTopForIndex(p) {
    const win = computeWindow(p);
    const fully = Math.max(1, Math.floor(p.viewportHeight / p.rowHeight));
    let targetFirst;
    if (p.center) {
      targetFirst = Math.max(0, p.index - Math.floor(fully / 2));
    } else if (p.index < win.first) {
      targetFirst = p.index;
    } else if (p.index >= win.first + fully) {
      targetFirst = p.index - fully + 1;
    } else if (!win.scaled && p.index === win.first && p.scrollTop > p.index * p.rowHeight) {
      targetFirst = p.index; // partially hidden at the top
    } else {
      return p.scrollTop;
    }
    if (!win.scaled) {
      if (!p.center && p.index >= win.first + fully) {
        return Math.max(0, (p.index + 1) * p.rowHeight - p.viewportHeight);
      }
      return targetFirst * p.rowHeight;
    }
    const maxFirst = Math.max(0, p.total - fully);
    const range = Math.max(1, win.virtualHeight - p.viewportHeight);
    targetFirst = Math.min(targetFirst, maxFirst);
    // Aim for the middle of the scroll band that maps to targetFirst.
    return maxFirst === 0 ? 0 : Math.min(range, ((targetFirst + 0.5) / maxFirst) * range);
  }

  /**
   * @param {number} first
   * @param {number} count
   * @param {number} pageSize
   * @param {number} total
   * @param {number} [prefetch] extra pages before/after
   */
  function pagesForRange(first, count, pageSize, total, prefetch = 0) {
    if (total <= 0) {
      return [];
    }
    const lastPage = Math.floor((total - 1) / pageSize);
    const start = Math.max(0, Math.floor(first / pageSize) - prefetch);
    const end = Math.min(
      lastPage,
      Math.floor(Math.max(first, first + count - 1) / pageSize) + prefetch,
    );
    const pages = [];
    for (let p = start; p <= end; p++) {
      pages.push(p);
    }
    return pages;
  }

  /** Small LRU map for page caches. */
  class LruMap {
    /** @param {number} max */
    constructor(max) {
      this.max = max;
      /** @type {Map<any, any>} */
      this.map = new Map();
    }
    /** @param {any} key */
    get(key) {
      if (!this.map.has(key)) {
        return undefined;
      }
      const v = this.map.get(key);
      this.map.delete(key);
      this.map.set(key, v);
      return v;
    }
    /** @param {any} key @param {any} value */
    set(key, value) {
      this.map.delete(key);
      this.map.set(key, value);
      while (this.map.size > this.max) {
        const oldest = this.map.keys().next().value;
        this.map.delete(oldest);
      }
    }
    /** @param {any} key */
    has(key) {
      return this.map.has(key);
    }
    /** @param {any} key @returns {boolean} whether it was cached */
    delete(key) {
      return this.map.delete(key);
    }
    clear() {
      this.map.clear();
    }
    /** Cached values (does not change the LRU order). */
    values() {
      return this.map.values();
    }
    /** Cached [key, value] pairs (does not change the LRU order). */
    entries() {
      return this.map.entries();
    }
    get size() {
      return this.map.size;
    }
  }

  const NUMBER_RE = /^-?\d+(\.\d+)?$/;
  const HEX_RE = /^0x[0-9a-fA-F]+$/;
  const IPV4_RE = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/;
  // Hex digits up to the first colon, then hex, colons and dots (an IPv4
  // tail). The first part can't hold a colon, so there is one way to match:
  // /^[0-9a-fA-F:]*:…/ tried every colon as the split, quadratic on a long
  // run of colons (CodeQL's polynomial regular expression alert).
  const IPV6_RE = /^[0-9a-fA-F]*:[0-9a-fA-F:.]*$/;
  const MAC_RE = /^[0-9a-fA-F]{2}([:\-.][0-9a-fA-F]{2}){2,}$/;

  /** Quote a string for a Wireshark display filter. @param {string} s */
  function quoteFilterString(s) {
    return '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  }

  /**
   * The protocol whose preferences a detail-tree node belongs to: its
   * top-level protocol (`path[0]`, e.g. "tcp"), or null for PDML's pseudo
   * protocols ("geninfo", "fake-field-wrapper").
   *
   * @param {{name?: string}[]} path the node's ancestors, from the top level
   * @returns {string | null}
   */
  function prefsProtocol(path) {
    const name = path[0]?.name;
    if (!name || !/^[A-Za-z0-9_-]+$/.test(name) || name === "geninfo") {
      return null;
    }
    return name === "fake-field-wrapper" ? null : name;
  }

  /**
   * Compare two packets' detail trees (the Compare Packets panel): one row per
   * field, the two packets' nodes aligned by their path of field names
   * (repeated names, and unnamed nodes, by occurrence), in packet A's
   * order with B's extra fields after their predecessor. `status`: "same"
   * (same label), "changed", "a" or "b" (only in that packet); `differs` is
   * true when the row or anything below it isn't "same".
   *
   * @param {any[]} treeA @param {any[]} treeB
   * @returns {{depth: number, a: string | null, b: string | null, status: "same" | "changed" | "a" | "b", differs: boolean}[]}
   */
  function comparePackets(treeA, treeB) {
    /** @type {{depth: number, a: string | null, b: string | null, status: "same" | "changed" | "a" | "b", differs: boolean}[]} */
    const rows = [];
    /** @param {any[]} nodes */
    const keys = (nodes) => {
      /** @type {Map<string, number>} */
      const seen = new Map();
      return nodes.map((n) => {
        const base = n.name || "#"; // (unnamed nodes pair up in order)
        const i = seen.get(base) ?? 0;
        seen.set(base, i + 1);
        return `${base}\u0000${i}`;
      });
    };
    /** @param {any} node @param {number} depth @param {"a" | "b"} side */
    const only = (node, depth, side) => {
      rows.push({
        depth,
        a: side === "a" ? node.label : null,
        b: side === "b" ? node.label : null,
        status: side,
        differs: true,
      });
      for (const child of node.children ?? []) {
        only(child, depth + 1, side);
      }
    };
    /** @param {any} a @param {any} b @param {number} depth */
    const pair = (a, b, depth) => {
      const row = {
        depth,
        a: a.label,
        b: b.label,
        status: /** @type {"same" | "changed"} */ (a.label === b.label ? "same" : "changed"),
        differs: false,
      };
      rows.push(row);
      const below = lists(a.children ?? [], b.children ?? [], depth + 1);
      row.differs = row.status !== "same" || below;
    };
    /** @param {any[]} as @param {any[]} bs @param {number} depth @returns {boolean} any difference */
    const lists = (as, bs, depth) => {
      const before = rows.length;
      const ka = keys(as);
      const kb = keys(bs);
      /** @type {Map<string, number>} */
      const bIndex = new Map(kb.map((k, i) => [k, i]));
      const matched = new Set(ka.filter((k) => bIndex.has(k)));
      let j = 0;
      as.forEach((a, i) => {
        const m = bIndex.get(ka[i]);
        if (m === undefined) {
          only(a, depth, "a");
          return;
        }
        for (; j < m; j++) {
          if (!matched.has(kb[j])) {
            only(bs[j], depth, "b");
          }
        }
        j = Math.max(j, m + 1);
        pair(a, bs[m], depth);
      });
      for (; j < bs.length; j++) {
        if (!matched.has(kb[j])) {
          only(bs[j], depth, "b");
        }
      }
      return rows.slice(before).some((r) => r.differs);
    };
    lists(treeA ?? [], treeB ?? [], 0);
    return rows;
  }

  /** Follow ▸'s streams: [packet_detail protocol names, label, follow kind]. */
  // [protocols, label, proto, the protocol it needs]: TLS, HTTP, HTTP/2 and
  // WebSocket follow a TCP stream, so QUIC's TLS handshake isn't one (found
  // by test/realworld: "packet N is not part of a TCP stream").
  const FOLLOWS = /** @type {const} */ ([
    [["tcp"], "TCP Stream", "tcp", ""],
    [["udp"], "UDP Stream", "udp", ""],
    [["tls", "ssl"], "TLS Stream", "tls", "tcp"],
    [["http"], "HTTP Stream", "http", "tcp"],
    [["http2"], "HTTP/2 Stream", "http2", "tcp"],
    [["quic", "http3"], "QUIC Stream", "quic", ""],
    [["websocket"], "WebSocket Stream", "websocket", "tcp"],
  ]);

  /**
   * The streams a packet can be followed in, from the protocols of its
   * detail tree (top-level protocol names, any depth: a tunnel's inner
   * packet counts), in Follow ▸'s order.
   * @param {any[]} tree packet_detail's tree
   * @returns {{label: string, proto: string}[]}
   */
  function followOptions(tree) {
    /** @type {Set<string>} */
    const names = new Set();
    /** @param {any[]} nodes */
    const walk = (nodes) => {
      for (const node of nodes) {
        if (node.proto && node.name) {
          names.add(String(node.name).toLowerCase());
        }
        if (node.proto && node.children) {
          walk(node.children.filter((/** @type {any} */ c) => c.proto));
        }
      }
    };
    walk(tree);
    return FOLLOWS.filter(
      ([protos, , , needs]) => protos.some((p) => names.has(p)) && (!needs || names.has(needs)),
    ).map(([, label, proto]) => ({ label, proto }));
  }

  /**
   * Apply/Prepare as Filter ▸'s choices for a field's filter, Wireshark's:
   * Selected, Not Selected, and with a filter applied …and/…or (not)
   * Selected, each with the expression it makes.
   * @param {string} current the applied filter @param {string} term
   * @returns {{label: string, expr: string}[]}
   */
  function filterChoices(current, term) {
    const cur = current.trim();
    const out = [
      { label: "Selected", expr: term },
      { label: "Not Selected", expr: `!(${term})` },
    ];
    if (cur) {
      out.push(
        { label: "…and Selected", expr: `(${cur}) && (${term})` },
        { label: "…or Selected", expr: `(${cur}) || (${term})` },
        { label: "…and not Selected", expr: `(${cur}) && !(${term})` },
        { label: "…or not Selected", expr: `(${cur}) || !(${term})` },
      );
    }
    return out;
  }

  /** Conversation Filter's protocols: [label, address/stream fields, filter field]. */
  const CONVERSATIONS = /** @type {const} */ ([
    ["Ethernet", ["eth.src", "eth.dst"], "eth.addr"],
    ["IPv4", ["ip.src", "ip.dst"], "ip.addr"],
    ["IPv6", ["ipv6.src", "ipv6.dst"], "ipv6.addr"],
    ["TCP", ["tcp.stream"], "tcp.stream"],
    ["UDP", ["udp.stream"], "udp.stream"],
  ]);

  /**
   * Conversation Filter / Colorize Conversation: the conversations a packet
   * belongs to, from its detail tree (the innermost value of each field, as
   * in a tunnel the inner packet's are the interesting ones): both addresses
   * for Ethernet/IPv4/IPv6, the stream index for TCP/UDP.
   *
   * @param {any[]} tree packet_detail's tree
   * @returns {{label: string, filter: string}[]}
   */
  function conversationFilters(tree) {
    /** @type {Map<string, string>} */
    const last = new Map();
    const wanted = new Set(CONVERSATIONS.flatMap(([, fields]) => fields));
    /** @param {any[]} nodes */
    const walk = (nodes) => {
      for (const node of nodes) {
        if (wanted.has(node.name) && typeof node.show === "string" && node.show) {
          last.set(node.name, node.show);
        }
        if (node.children) {
          walk(node.children);
        }
      }
    };
    walk(tree);
    /** @type {{label: string, filter: string}[]} */
    const out = [];
    for (const [label, fields, field] of CONVERSATIONS) {
      const values = fields.map((f) => last.get(f));
      if (values.some((v) => v === undefined || !/^[0-9A-Fa-f:.]+$/.test(v))) {
        continue; // (also keeps anything but an address or a number out of the filter)
      }
      out.push({
        label,
        filter:
          values.length === 1
            ? `${field} eq ${values[0]}`
            : values.map((v) => `${field} == ${v}`).join(" && "),
      });
    }
    return out;
  }

  /**
   * How a frame-number field relates the selected packet to the packet it
   * names (Wireshark's related-packet indicators): its request, its
   * response, a packet it acknowledges (or duplicates the ACK of), else
   * "related" (segments, reassembly, previous/next in a conversation…).
   *
   * @param {string} name a field of type FT_FRAMENUM, e.g. "dns.response_in"
   * @returns {"request" | "response" | "ack" | "dup-ack" | "related"}
   */
  function relatedKind(name) {
    if (/(^|\.)(request_in|request_to|response_to|request_frame)$/.test(name)) {
      return "request";
    }
    if (/(^|\.)(response_in|response_frame)$/.test(name)) {
      return "response";
    }
    if (/dup(licate)?_ack/.test(name)) {
      return "dup-ack";
    }
    if (/(^|[._])acks?_frame$/.test(name)) {
      return "ack";
    }
    return "related";
  }

  /**
   * The packets the selected packet's detail tree refers to, with how
   * (`relatedKind`): every FT_FRAMENUM field but the packet itself. A specific
   * relation wins over "related" for the same packet.
   *
   * @param {any[]} tree the detail tree
   * @param {(name: string) => string | undefined} typeOf a field's type (FT_…)
   * @param {number} self the selected packet's number
   * @returns {Map<number, string>}
   */
  function relatedFrames(tree, typeOf, self) {
    /** @type {Map<number, string>} */
    const out = new Map();
    /** @param {any[]} nodes */
    const walk = (nodes) => {
      for (const node of nodes) {
        if (node.name && typeOf(node.name) === "FT_FRAMENUM") {
          const n = Number(node.show);
          if (Number.isInteger(n) && n > 0 && n !== self) {
            const kind = relatedKind(node.name);
            if (!out.has(n) || (out.get(n) === "related" && kind !== "related")) {
              out.set(n, kind);
            }
          }
        }
        if (node.children) {
          walk(node.children);
        }
      }
    };
    walk(tree);
    return out;
  }

  /**
   * The status bar's expert information indicator, from `expert_summary`'s
   * counts: the most severe of errors, warnings and notes (Wireshark's dot),
   * else "ok"; `label` names that count, `title` lists every severity.
   *
   * @param {Record<string, number>} counts error, warning, note, chat, comment
   * @returns {{severity: "error" | "warning" | "note" | "ok", label: string, title: string}}
   */
  function expertStatus(counts) {
    const n = (/** @type {string} */ k) => counts[k] ?? 0;
    /** @param {number} count @param {string} one */
    const plural = (count, one) => `${count.toLocaleString()} ${one}${count === 1 ? "" : "s"}`;
    const all = [
      plural(n("error"), "error"),
      plural(n("warning"), "warning"),
      plural(n("note"), "note"),
      plural(n("chat"), "chat"),
      plural(n("comment"), "comment"),
    ].join(", ");
    const title = `Expert information: ${all}. Click to open it.`;
    for (const [key, one] of /** @type {const} */ ([
      ["error", "error"],
      ["warning", "warning"],
      ["note", "note"],
    ])) {
      if (n(key) > 0) {
        return { severity: key, label: plural(n(key), one), title };
      }
    }
    return { severity: "ok", label: "No problems", title };
  }

  /** Bits per packet diagram row (Wireshark draws 32). */
  const DIAGRAM_BITS = 32;
  /** Full rows of one field (or of unknown bytes) drawn before the rest is elided. */
  const DIAGRAM_FULL_ROWS = 2;
  /** Rows drawn per protocol at most. */
  const DIAGRAM_MAX_ROWS = 64;
  const BIT_PATTERN_RE = /^([01.]{4}(?: [01.]{4})*) = /;

  /**
   * A bitfield's pattern at the start of its tree label, as tshark prints it
   * ("0100 .... = Version: 4"): the pattern's width in bits, the first and
   * last bits it shows (from the left), and the label after it. Null when
   * the label has none.
   *
   * @param {string} label
   * @returns {{width: number, first: number, last: number, rest: string} | null}
   */
  function bitPattern(label) {
    const m = BIT_PATTERN_RE.exec(label);
    if (!m) {
      return null;
    }
    const bits = m[1].replace(/ /g, "");
    const first = bits.search(/[01]/);
    if (first < 0) {
      return null;
    }
    const last = Math.max(bits.lastIndexOf("0"), bits.lastIndexOf("1"));
    return { width: bits.length, first, last, rest: label.slice(m[0].length) };
  }

  /**
   * The bits a tree node covers, as absolute bit offsets in its byte source:
   * its bit pattern, placed at the end of its bytes (or of its parent's,
   * when the pattern is wider than the node's own bytes, as for TCP's flag
   * bits); else the bits its children's patterns tile together (TCP's Flags,
   * IPv4's DS field); else its whole bytes. Null without a position.
   *
   * @param {any} node @param {any} parent
   * @returns {{start: number, len: number} | null}
   */
  function diagramBits(node, parent) {
    if (node.pos === undefined || !node.size) {
      return null;
    }
    const own = bitPattern(node.label);
    if (own) {
      const box = own.width <= node.size * 8 ? node : parent;
      if (box && box.pos !== undefined && own.width <= box.size * 8) {
        const end = (box.pos + box.size) * 8;
        return { start: end - own.width + own.first, len: own.last - own.first + 1 };
      }
    }
    // (Children without a pattern, such as TCP's flags summary, restate the field.)
    const kids = (node.children ?? [])
      .filter((/** @type {any} */ c) => c.pos !== undefined)
      .map((/** @type {any} */ c) => bitPattern(c.label))
      .filter((/** @type {any} */ k) => k !== null);
    const width = kids[0]?.width ?? 0;
    if (kids.length && width <= node.size * 8 && kids.every((k) => k.width === width)) {
      const tiled = new Array(width).fill(false);
      for (const k of kids) {
        tiled.fill(true, k.first, k.last + 1);
      }
      if (tiled.every(Boolean)) {
        return { start: (node.pos + node.size) * 8 - width, len: width };
      }
    }
    return { start: node.pos * 8, len: node.size * 8 };
  }

  /**
   * @typedef {{node: any, start: number, len: number, name: string, value: string}} DiagramItem
   * @typedef {{col: number, width: number, item: number, cont: boolean, rows: number}} DiagramCell
   *   `item` -1 = bits no field describes; `cont` = not the item's first cell;
   *   `rows` > 1 = this full row stands for that many elided ones
   * @typedef {{offset: number, cells: DiagramCell[]}} DiagramRow  offset in bits from the protocol's start
   * @typedef {{node: any, title: string, items: DiagramItem[], rows: DiagramRow[], more: boolean}} DiagramProtocol
   */

  /**
   * Wireshark's packet diagram: each protocol's header as rows of 32 bits,
   * one cell per field. Only a protocol's top-level fields are drawn (bit
   * fields to the bit, see diagramBits), in order; a field overlapping one
   * already drawn (TCP's raw sequence number after the relative one) or
   * lying outside the protocol's bytes (its payload) is left out. A field or
   * gap longer than DIAGRAM_FULL_ROWS full rows keeps one, standing for all
   * (`rows`); at most DIAGRAM_MAX_ROWS rows per protocol (`more`).
   *
   * @param {any[]} tree the packet's detail tree (top-level protocols)
   * @returns {DiagramProtocol[]}
   */
  function packetDiagram(tree) {
    /** @type {DiagramProtocol[]} */
    const out = [];
    for (const proto of tree) {
      const name = proto.name ?? "";
      if (!proto.proto || proto.pos === undefined || !proto.size || !name) {
        continue;
      }
      if (name === "frame" || name.startsWith("_ws.") || name === "fake-field-wrapper") {
        continue;
      }
      const base = proto.pos * 8;
      const total = proto.size * 8;
      /** @type {DiagramItem[]} */
      const candidates = [];
      for (const child of proto.children ?? []) {
        if (child.name?.startsWith("_ws.")) {
          continue;
        }
        const bits = diagramBits(child, proto);
        if (!bits || bits.len <= 0 || bits.start < base || bits.start + bits.len > base + total) {
          continue;
        }
        // (Text lines such as HTTP's end in an escaped CRLF.)
        const text = (bitPattern(child.label)?.rest ?? child.label).replace(/\\r\\n$/, "");
        const colon = text.indexOf(": ");
        candidates.push({
          node: child,
          start: bits.start - base,
          len: bits.len,
          name: (colon > 0 ? text.slice(0, colon) : text) || child.name || child.label,
          value: colon > 0 ? text.slice(colon + 2) : "",
        });
      }
      candidates.sort((a, b) => a.start - b.start); // (stable: tree order on ties)
      /** @type {DiagramItem[]} */
      const items = [];
      let end = 0;
      for (const c of candidates) {
        if (c.start >= end) {
          items.push(c);
          end = c.start + c.len;
        }
      }
      if (!items.length) {
        continue;
      }
      // Pieces: the fields and the gaps between them, as [start, len, item].
      /** @type {[number, number, number][]} */
      const pieces = [];
      let at = 0;
      items.forEach((item, i) => {
        if (item.start > at) {
          pieces.push([at, item.start - at, -1]);
        }
        pieces.push([item.start, item.len, i]);
        at = item.start + item.len;
      });
      if (at < total) {
        pieces.push([at, total - at, -1]);
      }
      /** @type {Map<number, DiagramRow>} */
      const rows = new Map();
      for (const [start, len, item] of pieces) {
        for (let bit = start; bit < start + len;) {
          const row = Math.floor(bit / DIAGRAM_BITS);
          const col = bit % DIAGRAM_BITS;
          const width = Math.min(start + len - bit, DIAGRAM_BITS - col);
          if (width === DIAGRAM_BITS) {
            const fullRows = Math.floor((start + len - bit) / DIAGRAM_BITS);
            if (fullRows > DIAGRAM_FULL_ROWS) {
              // One row for them all.
              rows.set(row, {
                offset: bit,
                cells: [{ col: 0, width, item, cont: bit > start, rows: fullRows }],
              });
              bit += fullRows * DIAGRAM_BITS;
              continue;
            }
          }
          let r = rows.get(row);
          if (!r) {
            r = { offset: row * DIAGRAM_BITS, cells: [] };
            rows.set(row, r);
          }
          r.cells.push({ col, width, item, cont: bit > start, rows: 1 });
          bit += width;
        }
      }
      const ordered = [...rows.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
      out.push({
        node: proto,
        title: String(proto.label).split(", ")[0],
        items,
        rows: ordered.slice(0, DIAGRAM_MAX_ROWS),
        more: ordered.length > DIAGRAM_MAX_ROWS,
      });
    }
    return out;
  }

  /**
   * Build a display filter matching a detail-tree node, like Wireshark's
   * "Apply as Filter". Returns null for nodes that can't be filtered on.
   *
   * @param {{name?: string, show?: string, proto?: boolean}} node
   * @returns {string | null}
   */
  function buildFieldFilter(node) {
    const name = node.name;
    if (!name || !/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/.test(name) || name === "fake-field-wrapper") {
      return null;
    }
    const show = node.show;
    if (node.proto || show === undefined || show === "") {
      return name;
    }
    if (show === "True" || show === "False") {
      return `${name} == ${show === "True" ? 1 : 0}`;
    }
    if (
      NUMBER_RE.test(show) ||
      HEX_RE.test(show) ||
      IPV4_RE.test(show) ||
      MAC_RE.test(show) ||
      (show.includes(":") && IPV6_RE.test(show))
    ) {
      return `${name} == ${show}`;
    }
    return `${name} == ${quoteFilterString(show)}`;
  }

  /**
   * Combine an existing filter with a new term (Wireshark "…and Selected" etc).
   * @param {string} current @param {string} term @param {"replace"|"and"|"or"|"not"} op
   */
  function combineFilter(current, term, op) {
    const cur = current.trim();
    if (op === "replace" || !cur) {
      return op === "not" ? `!(${term})` : term;
    }
    if (op === "and") {
      return `(${cur}) && (${term})`;
    }
    if (op === "or") {
      return `(${cur}) || (${term})`;
    }
    return `(${cur}) && !(${term})`;
  }

  /**
   * @typedef {{id: number, label: string, name?: string, show?: string, pos?: number, size?: number, src: number, children?: TreeNode[]}} TreeNode
   */

  /**
   * Path (root → node) to the deepest, smallest node whose byte range in
   * source `src` contains `offset`; null if none does.
   *
   * @param {TreeNode[]} tree @param {number} src @param {number} offset
   * @returns {TreeNode[] | null}
   */
  function findNodeForByte(tree, src, offset) {
    /** @type {TreeNode[] | null} */
    let best = null;
    let bestSize = Infinity;
    /** @param {TreeNode[]} nodes @param {TreeNode[]} path */
    function walk(nodes, path) {
      for (const n of nodes) {
        const here = [...path, n];
        const hit =
          n.src === src &&
          n.pos !== undefined &&
          n.size !== undefined &&
          offset >= n.pos &&
          offset < n.pos + n.size;
        if (hit && (n.size ?? Infinity) <= bestSize) {
          best = here;
          bestSize = n.size ?? Infinity;
        }
        if (n.children) {
          walk(n.children, here);
        }
      }
    }
    walk(tree, []);
    return best;
  }

  /** Stable key for remembering expanded nodes across packets. @param {TreeNode[]} path */
  function nodeKey(path) {
    return path.map((n) => n.name || n.label.replace(/\d+/g, "#")).join("/");
  }

  /** Rows the details tree builds before it yields to the browser (Expand All). */
  const TREE_EXPAND_SLICE = 2000;
  /** Rows one Expand All builds at most: the rest of a huge tree stays folded. */
  const TREE_EXPAND_MAX = 50000;

  /**
   * Every node with children under `nodes` (themselves included), in
   * document order: what Expand All opens. Iterative, as trees can be deep.
   * @param {TreeNode[]} nodes
   * @returns {TreeNode[]}
   */
  function parentNodes(nodes) {
    /** @type {TreeNode[]} */
    const out = [];
    const stack = [...nodes].reverse();
    while (stack.length) {
      const node = /** @type {TreeNode} */ (stack.pop());
      if (node.children?.length) {
        out.push(node);
        for (let i = node.children.length - 1; i >= 0; i--) {
          stack.push(node.children[i]);
        }
      }
    }
    return out;
  }

  /**
   * The nodeKey of every node with children in the subtree at `path` (its
   * last node), itself included: what Collapse Subtrees forgets.
   * @param {TreeNode[]} path
   * @returns {string[]}
   */
  function subtreeKeys(path) {
    /** @type {string[]} */
    const keys = [];
    /** @type {TreeNode[][]} */
    const stack = [path];
    while (stack.length) {
      const here = /** @type {TreeNode[]} */ (stack.pop());
      const node = here[here.length - 1];
      if (node.children?.length) {
        keys.push(nodeKey(here));
        for (const child of node.children) {
          stack.push([...here, child]);
        }
      }
    }
    return keys;
  }

  /**
   * The top-level node whose subtree holds `target` (itself when it is one),
   * or null: where the selection goes when Collapse All hides it.
   * @param {TreeNode[]} nodes @param {TreeNode | null | undefined} target
   * @returns {TreeNode | null}
   */
  function topLevelOf(nodes, target) {
    if (!target) {
      return null;
    }
    for (const top of nodes) {
      const stack = [top];
      while (stack.length) {
        const node = /** @type {TreeNode} */ (stack.pop());
        if (node === target) {
          return top;
        }
        stack.push(...(node.children ?? []));
      }
    }
    return null;
  }

  // ---------------------------------------------------------------- autocomplete

  /** Comparison operators offered after a field name. */
  const COMPARISON_OPERATORS = [
    { label: "==", desc: "Equal" },
    { label: "!=", desc: "Not equal" },
    { label: ">", desc: "Greater than" },
    { label: "<", desc: "Less than" },
    { label: ">=", desc: "Greater than or equal" },
    { label: "<=", desc: "Less than or equal" },
    { label: "contains", desc: "Protocol, field or slice contains a value" },
    { label: "matches", desc: "Matches a case-insensitive Perl-compatible regular expression" },
    { label: "in", desc: "Membership, e.g. tcp.port in {80 443 8080}" },
    { label: "&&", desc: "Logical AND (the field just has to be present)" },
    { label: "||", desc: "Logical OR (the field just has to be present)" },
    { label: "and", desc: "Logical AND (the field just has to be present)" },
    { label: "or", desc: "Logical OR (the field just has to be present)" },
  ];

  /** Logical operators offered after a complete comparison. */
  const LOGICAL_OPERATORS = [
    { label: "&&", desc: "Logical AND" },
    { label: "||", desc: "Logical OR" },
    { label: "and", desc: "Logical AND" },
    { label: "or", desc: "Logical OR" },
    { label: "^^", desc: "Logical XOR" },
  ];

  const WORD_CHARS = /[A-Za-z0-9_.-]/;
  const LOGICAL_WORDS = new Set(["and", "or", "not", "xor", "&&", "||", "!", "^^", "("]);
  const COMPARISON_WORDS = new Set([
    "==",
    "!=",
    ">",
    "<",
    ">=",
    "<=",
    "eq",
    "ne",
    "gt",
    "lt",
    "ge",
    "le",
    "contains",
    "matches",
    "in",
    "~",
    "===",
    "!==",
    "~=",
  ]);

  /**
   * Work out what can be completed at `cursor` in a display filter.
   *
   * - `field`: the cursor is in (or starting) a field/protocol name
   * - `operator`: after a field name, a comparison operator is expected
   * - `logical`: after a complete comparison, `&&`/`||` is expected
   * - `value`: after `field ==` (and the other comparisons but `matches`,
   *   `~` and `in`), or in the string after one: `field`, and `quoted` when
   *   the cursor is in a string (start is then its opening quote)
   * - `none`: anything else
   *
   * `start`/`end` delimit the word under the cursor, which a completion replaces.
   *
   * @param {string} text @param {number} cursor
   * @returns {{kind: "field" | "operator" | "logical" | "value" | "none", prefix: string, start: number, end: number, field?: string, quoted?: boolean}}
   */
  function completionContext(text, cursor) {
    const before = text.slice(0, cursor);
    let start = cursor;
    while (start > 0 && WORD_CHARS.test(before[start - 1])) {
      start--;
    }
    let end = cursor;
    while (end < text.length && WORD_CHARS.test(text[end])) {
      end++;
    }
    const prefix = text.slice(start, cursor);
    const none = { kind: /** @type {const} */ ("none"), prefix, start, end };
    if (insideString(before)) {
      const quote = openingQuote(before);
      const field = comparedField(before.slice(0, quote));
      if (!field) {
        return none;
      }
      const close = closingQuote(text, cursor);
      return {
        kind: /** @type {const} */ ("value"),
        prefix: before.slice(quote + 1),
        start: quote,
        end: close < 0 ? cursor : close + 1,
        field,
        quoted: true,
      };
    }
    // A value under the cursor: an address or a number holds ":" and the like.
    let vStart = cursor;
    while (vStart > 0 && VALUE_CHARS.test(before[vStart - 1])) {
      vStart--;
    }
    const field = comparedField(before.slice(0, vStart));
    if (field) {
      let vEnd = cursor;
      while (vEnd < text.length && VALUE_CHARS.test(text[vEnd])) {
        vEnd++;
      }
      return {
        kind: /** @type {const} */ ("value"),
        prefix: before.slice(vStart),
        start: vStart,
        end: vEnd,
        field,
        quoted: false,
      };
    }
    const prev = previousToken(before.slice(0, start));
    const prevIsValue =
      prev !== null &&
      (/^["\d]/.test(prev) ||
        prev === ")" ||
        prev.startsWith("{") ||
        /^[0-9a-f]{2}([:.-][0-9a-f]{2})+$/i.test(prev));
    if (prev === null || LOGICAL_WORDS.has(prev.toLowerCase())) {
      // Start of an expression: a field or protocol name, unless a value is being typed.
      return /^\d/.test(prefix) ? none : { kind: "field", prefix, start, end };
    }
    if (COMPARISON_WORDS.has(prev.toLowerCase())) {
      return none; // a value is expected here
    }
    if (prevIsValue) {
      return { kind: "logical", prefix, start, end };
    }
    // The previous token is a field name (or a value typed without quotes, e.g. an IP
    // or a bare string, which looks the same): after a field an operator is expected;
    // after `field op value` a logical operator is.
    const prevPrev = previousToken(
      before.slice(0, before.slice(0, start).trimEnd().length - prev.length),
    );
    if (prevPrev !== null && COMPARISON_WORDS.has(prevPrev.toLowerCase())) {
      return { kind: "logical", prefix, start, end };
    }
    return { kind: "operator", prefix, start, end };
  }

  /** Characters of a value typed without quotes (addresses, numbers, names). */
  const VALUE_CHARS = /[^\s()!&|=<>~"{},]/;
  /** Comparisons whose values the filter bar suggests (not regexes or sets). */
  const VALUE_COMPARISONS = new Set([
    "==",
    "!=",
    ">",
    "<",
    ">=",
    "<=",
    "eq",
    "ne",
    "gt",
    "lt",
    "ge",
    "le",
    "contains",
    "===",
    "!==",
    "~=",
  ]);

  /**
   * The field compared at the end of `head` ("ip.src == " → "ip.src"), or
   * null when `head` doesn't end with a field and a comparison.
   *
   * @param {string} head @returns {string | null}
   */
  function comparedField(head) {
    const op = previousToken(head);
    if (op === null || !VALUE_COMPARISONS.has(op.toLowerCase())) {
      return null;
    }
    const before = head.trimEnd();
    const field = previousToken(before.slice(0, before.length - op.length));
    return field !== null && /^[A-Za-z_][A-Za-z0-9_.-]*$/.test(field) && !isKeyword(field)
      ? field
      : null;
  }

  /** @param {string} word */
  function isKeyword(word) {
    return LOGICAL_WORDS.has(word.toLowerCase()) || COMPARISON_WORDS.has(word.toLowerCase());
  }

  /** Where the string `before` ends in opened (its unescaped opening quote). @param {string} before */
  function openingQuote(before) {
    let open = -1;
    for (let i = 0; i < before.length; i++) {
      if (before[i] === "\\" && open >= 0) {
        i++;
      } else if (before[i] === '"') {
        open = open >= 0 ? -1 : i;
      }
    }
    return open;
  }

  /** The unescaped quote closing a string at or after `from`, or -1. @param {string} text @param {number} from */
  function closingQuote(text, from) {
    for (let i = from; i < text.length; i++) {
      if (text[i] === "\\") {
        i++;
      } else if (text[i] === '"') {
        return i;
      }
    }
    return -1;
  }

  /**
   * The filter bar's value suggestions for `field`: `values` (the capture's
   * most frequent first, then ones seen in packets shown, without repeats),
   * written as the filter needs them (`filterLiteral`: strings quoted,
   * booleans 1/0), those starting with what is typed first, then those
   * containing it, at most `max`.
   *
   * @param {{value: string, count?: number}[]} values
   * @param {string} type @param {string} prefix @param {number} [max]
   * @returns {{label: string, value: string, count?: number}[]}
   */
  function valueSuggestions(values, type, prefix, max = 50) {
    const typed = prefix.replace(/^"/, "").replace(/"$/, "").toLowerCase();
    const seen = new Set();
    /** @type {{label: string, value: string, count?: number, rank: number}[]} */
    const items = [];
    for (const v of values) {
      if (!v.value || seen.has(v.value)) {
        continue;
      }
      seen.add(v.value);
      const text = v.value.toLowerCase();
      const rank = !typed || text.startsWith(typed) ? 0 : text.includes(typed) ? 1 : -1;
      if (rank < 0) {
        continue;
      }
      const literal = filterLiteral(type, v.value);
      items.push({
        label: literal,
        value: literal,
        ...(v.count !== undefined ? { count: v.count } : {}),
        rank,
      });
    }
    return items
      .map((item, i) => ({ item, i }))
      .sort((a, b) => a.item.rank - b.item.rank || a.i - b.i)
      .slice(0, max)
      .map(({ item }) => {
        const { rank, ...rest } = item;
        void rank;
        return rest;
      });
  }

  /**
   * The values of named fields in a packet's detail tree (the filter bar
   * suggests them too: Crumbs' "observed values"), at most `perField` each,
   * looking at the first `maxNodes` nodes.
   *
   * @param {{name?: string, show?: string, children?: any[]}[]} tree
   * @param {number} [perField] @param {number} [maxNodes]
   * @returns {Map<string, string[]>}
   */
  function treeFieldValues(tree, perField = 20, maxNodes = 5000) {
    /** @type {Map<string, string[]>} */
    const out = new Map();
    let seen = 0;
    /** @param {any[]} nodes */
    const walk = (nodes) => {
      for (const n of nodes) {
        if (++seen > maxNodes) {
          return;
        }
        if (n.name && n.show !== undefined && n.show !== "" && !n.name.startsWith("_ws.")) {
          const list = out.get(n.name) ?? [];
          if (list.length < perField && !list.includes(n.show) && n.show.length <= 512) {
            list.push(n.show);
            out.set(n.name, list);
          }
        }
        if (n.children) {
          walk(n.children);
        }
      }
    };
    walk(tree);
    return out;
  }

  /** @param {string} before */
  function insideString(before) {
    let inside = false;
    for (let i = 0; i < before.length; i++) {
      if (before[i] === "\\" && inside) {
        i++;
      } else if (before[i] === '"') {
        inside = !inside;
      }
    }
    return inside;
  }

  /**
   * Last complete token of `text` (ignoring trailing spaces), or null at the start.
   * @param {string} text
   * @returns {string | null}
   */
  function previousToken(text) {
    const t = text.trimEnd();
    if (!t) {
      return null;
    }
    const m = t.match(
      /("(?:[^"\\]|\\.)*"|\{[^}]*\}|===|!==|==|!=|>=|<=|~=|&&|\|\||\^\^|[<>!~()]|[A-Za-z0-9_.:-]+)$/,
    );
    return m ? m[1] : t.slice(-1);
  }

  /** Words of the filter language drawn as operators. */
  const FILTER_OPERATOR_WORDS = new Set([
    ...[...COMPARISON_WORDS].filter((w) => /^[a-z]/.test(w)),
    ...["and", "or", "not", "xor", "any", "all", "bitand", "bitwise_and"],
    ...["any_eq", "all_eq", "any_ne", "all_ne"],
  ]);
  const FILTER_TOKEN =
    /\s+|r?"(?:[^"\\]|\\.)*(?:"|$)|'(?:[^'\\]|\\.)*(?:'|$)|===|!==|==|!=|>=|<=|~=|&&|\|\||\^\^|[<>!~&|^+\-*/%]|[@$]?[A-Za-z0-9_][A-Za-z0-9_.:-]*|\$\{[^}]*\}?|[\s\S]/gy;

  /**
   * What a screen reader hears when a filter has been applied (the status
   * bar's counts aren't a live region): the matches out of every packet,
   * or that the filter was cleared. Null for no match: the empty list says
   * why in its own live region.
   *
   * @param {string} expr the filter applied ("" = cleared)
   * @param {number} matches
   * @param {number} frames the capture's packets
   * @returns {string | null}
   */
  function filterAnnouncement(expr, matches, frames) {
    if (!expr) {
      return `Filter cleared: all ${frames.toLocaleString()} packets shown.`;
    }
    if (!matches) {
      return null; // (the empty list says why, in its own live region)
    }
    return `${matches.toLocaleString()} of ${frames.toLocaleString()} packets ${
      matches === 1 ? "matches" : "match"
    } the filter.`;
  }

  /**
   * What Find says when nothing matched: where it looked, among which
   * packets, and that Match case was on (the usual reason). It said only
   * "Not found".
   *
   * @param {{mode: string, where: string, caseSensitive: boolean, filter: string, shown: number}} search
   */
  function findMissText({ mode, where, caseSensitive, filter, shown }) {
    const n = shown.toLocaleString();
    const among = filter ? ` (${n} ${shown === 1 ? "packet" : "packets"} shown)` : "";
    if (mode === "filter") {
      return filter ? `No packet shown matches${among}` : "No packet matches";
    }
    const place =
      mode === "hex" || where === "bytes"
        ? "the packet bytes"
        : where === "list"
          ? "the packet list"
          : "the packet details";
    const text = mode === "string" || mode === "regex";
    return `No match in ${place}${among}${text && caseSensitive ? ", with Match case on" : ""}`;
  }

  /**
   * Why Go to Packet found no row for `frame`, and whether clearing the
   * filter would help. It always said "not displayed with the current
   * filter", also with no filter: past the capture's last packet, or past
   * the packets read so far while it is still read.
   *
   * @param {number} frame
   * @param {{filter: string, frames: number, reading: boolean}} view the
   *   applied filter, the packets known and whether more are coming
   * @returns {{text: string, clear: boolean}}
   */
  function gotoMiss(frame, { filter, frames, reading }) {
    const n = frame.toLocaleString();
    if (frame > frames) {
      return reading
        ? {
            text: `Packet ${n} hasn't been read yet (${frames.toLocaleString()} so far): try again when it is.`,
            clear: false,
          }
        : {
            text:
              frames === 1
                ? `There is no packet ${n}: the capture has one packet.`
                : `There is no packet ${n}: the capture's packets are numbered 1 to ${frames.toLocaleString()}.`,
            clear: false,
          };
    }
    return filter
      ? { text: `Packet ${n} is not displayed with the current filter.`, clear: true }
      : { text: `Packet ${n} isn't in the list.`, clear: false };
  }

  /**
   * tshark's filter error as the viewer shows it: without its echo of the
   * filter and the `^~~~` line marking the refused part under it, which the
   * filter box already underlines (`filterSegments`). An echo of anything
   * else (a macro tshark expanded) stays, since the box can't show it.
   *
   * @param {string} message
   * @param {string} expr the filter in the box
   */
  function filterErrorText(message, expr) {
    const lines = String(message).split("\n");
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].replace(/\r$/, "");
      const next = (lines[i + 1] ?? "").replace(/\r$/, "");
      if (line === `    ${expr}` && /^ *\^~*\s*$/.test(next)) {
        i++;
        continue;
      }
      out.push(line);
    }
    return out.join("\n").trim();
  }

  /**
   * A display filter cut into pieces to draw (the filter bar paints them
   * behind its input): fields, operators, functions, values and strings get
   * a `kind`, the rest none, and `error` marks the part tshark refused,
   * `span` [start, end) (validate_filter's). An empty span (the filter ends
   * too soon) adds an empty piece at its place, drawn as a marker.
   *
   * @param {string} text
   * @param {[number, number] | null | undefined} [span]
   * @returns {{text: string, kind: "field" | "operator" | "function" | "value" | "string" | null, error: boolean}[]}
   */
  function filterSegments(text, span) {
    /** @type {{start: number, end: number, kind: "field" | "operator" | "function" | "value" | "string" | null}[]} */
    const tokens = [];
    let afterComparison = false;
    let setDepth = 0;
    FILTER_TOKEN.lastIndex = 0;
    for (let m = FILTER_TOKEN.exec(text); m; m = FILTER_TOKEN.exec(text)) {
      const word = m[0];
      const start = m.index;
      /** @type {"field" | "operator" | "function" | "value" | "string" | null} */
      let kind = null;
      if (/^\s/.test(word)) {
        tokens.push({ start, end: start + word.length, kind });
        continue;
      }
      if (/^r?["']/.test(word)) {
        kind = "string";
      } else if (/^[@$A-Za-z0-9_]/.test(word) && !word.startsWith("${")) {
        const lower = word.toLowerCase();
        if (FILTER_OPERATOR_WORDS.has(lower)) {
          kind = "operator";
        } else if (
          text
            .slice(start + word.length)
            .trimStart()
            .startsWith("(")
        ) {
          kind = "function";
        } else if (
          setDepth > 0 ||
          afterComparison ||
          /^\d/.test(word) ||
          /^[0-9a-f]{1,2}(:[0-9a-f]{1,2})+$/i.test(word)
        ) {
          kind = "value";
        } else {
          kind = "field";
        }
      } else if (/^[=!<>~&|^]/.test(word)) {
        kind = "operator";
      }
      if (word === "{") {
        setDepth++;
      } else if (word === "}") {
        setDepth = Math.max(0, setDepth - 1);
      }
      afterComparison =
        kind === "operator" && COMPARISON_WORDS.has(word.toLowerCase()) && word !== "in";
      tokens.push({ start, end: start + word.length, kind });
    }
    const [from, to] = span && span[0] >= 0 && span[1] >= span[0] ? span : [-1, -1];
    /** @type {{text: string, kind: "field" | "operator" | "function" | "value" | "string" | null, error: boolean}[]} */
    const out = [];
    for (const t of tokens) {
      // Cut each token where the error starts and ends.
      const cuts = [t.start, ...[from, to].filter((c) => c > t.start && c < t.end), t.end];
      for (let i = 0; i + 1 < cuts.length; i++) {
        out.push({
          text: text.slice(cuts[i], cuts[i + 1]),
          kind: t.kind,
          error: cuts[i] >= from && cuts[i + 1] <= to && from < to,
        });
      }
    }
    if (from >= 0 && from === to && from <= text.length) {
      // An empty span: a marker where the rest of the filter should be.
      let at = 0;
      let index = 0;
      while (index < out.length && at + out[index].text.length <= from) {
        at += out[index].text.length;
        index++;
      }
      out.splice(index, 0, { text: "", kind: null, error: true });
    }
    return out;
  }

  /**
   * Static operator suggestions for an `operator`/`logical` context.
   * @param {"operator" | "logical"} kind @param {string} prefix
   */
  function operatorSuggestions(kind, prefix) {
    const list = kind === "operator" ? COMPARISON_OPERATORS : LOGICAL_OPERATORS;
    const p = prefix.toLowerCase();
    return list.filter((o) => o.label.startsWith(p));
  }

  /**
   * Insert a completion, replacing the word under the cursor.
   * Operators get spaces around them; field names are inserted as-is.
   *
   * @param {string} text
   * @param {{start: number, end: number}} ctx
   * @param {string} insert
   * @param {boolean} isOperator
   * @returns {{text: string, cursor: number}}
   */
  function applyCompletion(text, ctx, insert, isOperator) {
    let head = text.slice(0, ctx.start);
    let tail = text.slice(ctx.end);
    let piece = insert;
    if (isOperator) {
      if (head && !/\s$/.test(head)) {
        head += " ";
      }
      piece += " ";
      tail = tail.replace(/^\s+/, "");
    }
    return { text: head + piece + tail, cursor: head.length + piece.length };
  }

  const FT_NAMES = {
    FT_NONE: "label",
    FT_PROTOCOL: "protocol",
    FT_BOOLEAN: "boolean",
    FT_CHAR: "character",
    FT_STRING: "character string",
    FT_STRINGZ: "character string",
    FT_STRINGZPAD: "character string",
    FT_STRINGZTRUNC: "character string",
    FT_UINT_STRING: "character string",
    FT_BYTES: "byte sequence",
    FT_UINT_BYTES: "byte sequence",
    FT_ETHER: "Ethernet (MAC) address",
    FT_IPv4: "IPv4 address",
    FT_IPv6: "IPv6 address",
    FT_IPXNET: "IPX network number",
    FT_FCWWN: "Fibre Channel WWN",
    FT_ABSOLUTE_TIME: "date and time",
    FT_RELATIVE_TIME: "time offset",
    FT_FRAMENUM: "frame number",
    FT_FLOAT: "floating point (single precision)",
    FT_DOUBLE: "floating point (double precision)",
    FT_GUID: "GUID",
    FT_OID: "ASN.1 object identifier",
    FT_REL_OID: "ASN.1 relative object identifier",
    FT_EUI64: "EUI64 address",
    FT_AX25: "AX.25 address",
    FT_VINES: "VINES address",
    FT_SYSTEM_ID: "OSI System-ID",
    FT_PCRE: "regular expression",
  };

  /** Human-readable name for a tshark field type (FT_UINT16 -> "unsigned integer, 2 bytes"). @param {string} ft */
  function friendlyType(ft) {
    if (ft in FT_NAMES) {
      return FT_NAMES[/** @type {keyof typeof FT_NAMES} */ (ft)];
    }
    const m = ft.match(/^FT_(U?)INT(\d+)$/);
    if (m) {
      const bytes = Number(m[2]) / 8;
      return `${m[1] ? "unsigned" : "signed"} integer, ${bytes} byte${bytes === 1 ? "" : "s"}`;
    }
    return ft.replace(/^FT_/, "").toLowerCase();
  }

  /**
   * Custom columns to show: the configured ones (keeping their titles) that the
   * backend accepted when opening the file. tshark drops unknown fields there.
   *
   * @param {{field: string, title: string}[]} configured
   * @param {{field: string}[]} accepted column descriptors from `open` (base + custom)
   */
  function acceptedColumns(configured, accepted) {
    const ok = new Set(accepted.map((c) => c.field));
    return configured.filter((c) => ok.has(c.field));
  }

  /**
   * What the status bar says about the selected detail node, as Wireshark's
   * does: "Time to Live (ip.ttl), 1 byte". `desc` is the field's display name
   * from the field catalogue (empty while it loads or for unknown fields);
   * nodes without a field name (text lines) say nothing.
   * @param {{name?: string, size?: number}} node @param {string} [desc]
   */
  function fieldStatus(node, desc) {
    if (!node.name) {
      return "";
    }
    const named = desc ? `${desc} (${node.name})` : node.name;
    const size = node.size
      ? `, ${node.size.toLocaleString()} byte${node.size === 1 ? "" : "s"}`
      : "";
    return named + size;
  }

  /**
   * What the packet list says when it has no rows (null when it has some):
   * a filter still looking ("searching") or done with no match ("no-match"),
   * a live capture with no packet yet ("waiting"), packets still being read
   * ("reading"), or a capture without packets ("empty").
   * @param {{ready: boolean, total: number, filter: string, filtering?: boolean, fraction?: number | null, partial?: boolean, indexing?: boolean, capture?: {running: boolean, interfaces: string[], filter: string, follow?: boolean, file?: string} | null}} s
   * @returns {{kind: "searching" | "no-match" | "waiting" | "reading" | "empty", title: string, detail: string} | null}
   */
  function emptyState(s) {
    if (!s.ready || s.total > 0) {
      return null;
    }
    if (s.filter) {
      if (s.filtering) {
        const read =
          typeof s.fraction === "number"
            ? `${Math.floor(s.fraction * 100)}% of the capture read. `
            : "";
        return {
          kind: "searching",
          title: "Looking for matching packets…",
          detail: `${read}Matches appear here as they are found.`,
        };
      }
      let detail = "";
      if (s.partial) {
        detail = "The filter was stopped before the end of the capture.";
      } else if (s.indexing) {
        detail = "Packets are still being read; later ones may match.";
      }
      return { kind: "no-match", title: "No packets match this filter", detail };
    }
    if (s.capture?.running && s.capture.follow) {
      return {
        kind: "waiting",
        title: `Waiting for packets in ${s.capture.file || "the file"}…`,
        detail: "They are shown as the program writing the file adds them.",
      };
    }
    if (s.capture?.running) {
      return {
        kind: "waiting",
        title: `Waiting for packets on ${s.capture.interfaces.join(", ") || "the interface"}…`,
        detail: s.capture.filter ? `Capture filter: ${s.capture.filter}` : "",
      };
    }
    if (s.indexing) {
      return { kind: "reading", title: "Reading packets…", detail: "" };
    }
    return { kind: "empty", title: "This capture has no packets", detail: "" };
  }

  /**
   * The hints shown under "No packets match this filter", from the backend's
   * filter_hints: fields no packet has, case-sensitive comparisons with the
   * filter to try instead, else (every field occurs) the fields whose values
   * are worth a look (at most three).
   * @param {{fields: {name: string, present: boolean}[], caseHints: {field: string, value: string, filter: string}[]}} hints
   * @returns {({type: "missing", names: string[]} | {type: "case", field: string, value: string, filter: string} | {type: "values", names: string[]})[]}
   */
  function filterHintItems(hints) {
    /** @type {any[]} */
    const out = [];
    const missing = hints.fields.filter((f) => !f.present).map((f) => f.name);
    if (missing.length) {
      out.push({ type: "missing", names: missing });
    }
    for (const h of hints.caseHints) {
      out.push({ type: "case", field: h.field, value: h.value, filter: h.filter });
    }
    if (!out.length) {
      const names = hints.fields
        .filter((f) => f.present && f.name.includes("."))
        .map((f) => f.name);
      if (names.length) {
        out.push({ type: "values", names: names.slice(0, 3) });
      }
    }
    return out;
  }

  const STRING_FTS = new Set([
    "FT_STRING",
    "FT_STRINGZ",
    "FT_UINT_STRING",
    "FT_STRINGZPAD",
    "FT_STRINGZTRUNC",
  ]);
  const ORDERED_FT =
    /^FT_(U?INT\d+|FRAMENUM|DOUBLE|FLOAT|RELATIVE_TIME|ABSOLUTE_TIME|CHAR|IEEE_11073_\w+)$/;
  const BUILDER_OPERATORS = {
    present: { label: "is present", value: false },
    absent: { label: "is absent", value: false },
    "==": { label: "== (equal)", value: true },
    "!=": { label: "!= (not equal)", value: true },
    ">": { label: "> (greater than)", value: true },
    "<": { label: "< (less than)", value: true },
    ">=": { label: ">= (greater or equal)", value: true },
    "<=": { label: "<= (less or equal)", value: true },
    contains: { label: "contains", value: true },
    matches: { label: "matches (regular expression)", value: true },
    in: { label: "in (any of, comma-separated)", value: true },
  };

  /**
   * The filter builder's relations for a field type (FT_*, or "protocol").
   * @param {string} type
   * @returns {{op: string, label: string, value: boolean}[]}
   */
  function builderOperators(type) {
    /** @type {string[]} */
    let ops;
    if (type === "protocol" || type === "FT_PROTOCOL") {
      ops = ["present", "absent", "contains"];
    } else if (type === "FT_NONE") {
      ops = ["present", "absent"];
    } else if (type === "FT_BOOLEAN") {
      ops = ["present", "absent", "==", "!="];
    } else if (STRING_FTS.has(type)) {
      ops = ["present", "absent", "==", "!=", "contains", "matches", "in"];
    } else if (ORDERED_FT.test(type)) {
      ops = ["present", "absent", "==", "!=", ">", "<", ">=", "<=", "in"];
    } else if (type === "FT_BYTES" || type === "FT_ETHER" || type === "FT_UINT_BYTES") {
      ops = ["present", "absent", "==", "!=", "contains", "in"];
    } else {
      ops = ["present", "absent", "==", "!=", "in"];
    }
    return ops.map((op) => ({
      op,
      ...BUILDER_OPERATORS[/** @type {keyof typeof BUILDER_OPERATORS} */ (op)],
    }));
  }

  /**
   * One value written for a field of `type` in a display filter: strings,
   * times and characters quoted (unless already), booleans as 1/0 (tshark
   * prints True/False), the rest as typed.
   * @param {string} type @param {string} raw
   * @returns {string}
   */
  function filterLiteral(type, raw) {
    const v = raw.trim();
    if (/^".*"$/s.test(v)) {
      return v;
    }
    if (type === "FT_BOOLEAN") {
      if (/^(true|1)$/i.test(v)) {
        return "1";
      }
      if (/^(false|0)$/i.test(v)) {
        return "0";
      }
      return v;
    }
    if (STRING_FTS.has(type) || type === "FT_ABSOLUTE_TIME" || type === "FT_CHAR") {
      return quoteFilterString(v);
    }
    return v;
  }

  /**
   * The filter the builder makes from a field, a relation and a value (null
   * when the relation needs a value and there is none). `matches` and a
   * protocol's `contains` take the value as text; `in` takes a comma-separated
   * list (tshark 4.2 rejects a space-separated set).
   * @param {string} field @param {string} type @param {string} op @param {string} value
   * @returns {string | null}
   */
  function builderTerm(field, type, op, value) {
    if (op === "present") {
      return field;
    }
    if (op === "absent") {
      return `!${field}`;
    }
    const v = value.trim();
    if (!v) {
      return null;
    }
    if (op === "matches") {
      return `${field} matches ${/^".*"$/s.test(v) ? v : quoteFilterString(v)}`;
    }
    if (op === "contains") {
      const textual = STRING_FTS.has(type) || type === "protocol" || type === "FT_PROTOCOL";
      const asBytes = /^[0-9a-f]{2}([:.-][0-9a-f]{2})*$/i.test(v);
      return `${field} contains ${textual && !asBytes ? filterLiteral("FT_STRING", v) : v}`;
    }
    if (op === "in") {
      const items = v
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean)
        .map((x) => filterLiteral(type, x));
      return items.length ? `${field} in {${items.join(", ")}}` : null;
    }
    return `${field} ${op} ${filterLiteral(type, v)}`;
  }

  /**
   * Where the rows on screen sit in the list's overview strip: a box at least
   * 4 px tall (so it stays visible over a million rows), or null for an empty
   * list. @param {number} first @param {number} count @param {number} total @param {number} height
   */
  function overviewBox(first, count, total, height) {
    if (!total || !height) {
      return null;
    }
    const h = Math.min(height, Math.max(4, (count / total) * height));
    const y = Math.min(height - h, (first / total) * height);
    return { y: Math.max(0, y), h };
  }

  /**
   * The row an overview strip point stands for (a click scrolls there), or
   * null for an empty list. @param {number} y @param {number} height @param {number} total
   */
  function overviewIndexAt(y, height, total) {
    if (!total || !height) {
      return null;
    }
    return Math.min(total - 1, Math.max(0, Math.floor((y / height) * total)));
  }

  // ---------------------------------------------------------------- follow stream

  /**
   * Payload as text the way Wireshark's "ASCII" view shows it: printable
   * characters, tabs and newlines kept (CR before LF dropped), everything
   * else as ".".
   * @param {Uint8Array} bytes
   */
  function bytesToAscii(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (b === 0x0d && bytes[i + 1] === 0x0a) {
        continue;
      }
      out += b === 0x0a || b === 0x09 || (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : ".";
    }
    return out;
  }

  /**
   * Classic hex dump (offset, 16 bytes, ASCII) starting at `offset`.
   * @param {Uint8Array} bytes @param {number} [offset]
   */
  function hexDump(bytes, offset = 0) {
    const lines = [];
    for (let i = 0; i < bytes.length; i += 16) {
      const chunk = bytes.subarray(i, i + 16);
      const hex = [...chunk].map((b) => b.toString(16).padStart(2, "0"));
      const left = hex.slice(0, 8).join(" ");
      const right = hex.slice(8).join(" ");
      const ascii = [...chunk].map(asciiChar).join("");
      lines.push(
        `${(offset + i).toString(16).padStart(8, "0")}  ${left.padEnd(23)}  ${right.padEnd(23)}  ${ascii}`,
      );
    }
    return lines.join("\n");
  }

  /**
   * One 16-byte row of a hex dump as text pieces, with the bytes in
   * [`hiStart`, `hiEnd`) flagged (the selected field): `{offset, hex, ascii}`,
   * each piece `[text, highlighted]`, so a panel can wrap the flagged ones in
   * <mark> without building markup from bytes.
   *
   * @param {Uint8Array} bytes @param {number} row the row's first byte
   * @param {number} hiStart @param {number} hiEnd
   * @returns {{offset: string, hex: [string, boolean][], ascii: [string, boolean][]}}
   */
  function hexRowParts(bytes, row, hiStart, hiEnd) {
    /** @type {[string, boolean][]} */ const hex = [];
    /** @type {[string, boolean][]} */ const ascii = [];
    const push = (/** @type {[string, boolean][]} */ list, text, hi) => {
      const last = list[list.length - 1];
      if (last && last[1] === hi) {
        last[0] += text;
      } else {
        list.push([text, hi]);
      }
    };
    for (let i = 0; i < 16; i++) {
      const at = row + i;
      const hi = at >= hiStart && at < hiEnd;
      const sep = i === 0 ? "" : i === 8 ? "  " : " ";
      // (The space before a byte belongs to the highlight only inside it.)
      push(hex, sep, hi && at > hiStart);
      if (at < bytes.length) {
        push(hex, bytes[at].toString(16).padStart(2, "0"), hi);
        push(ascii, asciiChar(bytes[at]), hi);
      } else {
        push(hex, "  ", false);
      }
    }
    return { offset: row.toString(16).padStart(8, "0"), hex, ascii };
  }

  /**
   * Text with Follow Stream's cleaning: CR before LF dropped, and control
   * characters other than tab and newline (C0, DEL and C1) shown as ".".
   * @param {string} text
   */
  function cleanStreamText(text) {
    let out = "";
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c === 0x0d && text.charCodeAt(i + 1) === 0x0a) {
        continue;
      }
      out += c === 0x09 || c === 0x0a || (c >= 0x20 && c < 0x7f) || c > 0x9f ? text[i] : ".";
    }
    return out;
  }

  /** EBCDIC code page 037 as text (controls as ".", tab and newline kept). */
  const EBCDIC_037 =
    ".....\t.........................." +
    ".....\n.........................." +
    " .âäàáãåçñ¢.<(+|&éêëèíîïìß!$*);¬" +
    "-/ÂÄÀÁÃÅÇÑ¦,%_>?øÉÊËÈÍÎÏÌ`:#@'=\"" +
    "Øabcdefghi«»ðýþ±°jklmnopqrªºæ¸Æ¤" +
    "µ~stuvwxyz¡¿ÐÝÞ®^£¥·©§¶¼½¾[]¯¨´×" +
    "{ABCDEFGHI.ôöòóõ}JKLMNOPQR¹ûüùúÿ" +
    "\\÷STUVWXYZ²ÔÖÒÓÕ0123456789³ÛÜÙÚ.";

  /**
   * Payload decoded for Follow Stream's text views, cleaned like the ASCII
   * view (`cleanStreamText`): "ascii" (anything outside printable ASCII is
   * "."), "utf-8" and "utf-16" (little-endian; undecodable bytes become
   * U+FFFD), "latin1" (ISO 8859-1, not the web's windows-1252) or "ebcdic"
   * (code page 037). Each segment is decoded on its own, as in Wireshark.
   * @param {Uint8Array} bytes @param {string} encoding
   */
  function decodeStream(bytes, encoding) {
    switch (encoding) {
      case "utf-8":
        return cleanStreamText(new TextDecoder("utf-8").decode(bytes));
      case "utf-16":
        return cleanStreamText(new TextDecoder("utf-16le").decode(bytes));
      case "latin1": {
        let text = "";
        for (let i = 0; i < bytes.length; i++) {
          text += String.fromCharCode(bytes[i]);
        }
        return cleanStreamText(text);
      }
      case "ebcdic":
        return Array.from(bytes, (b) => EBCDIC_037[b]).join("");
      default:
        return bytesToAscii(bytes);
    }
  }

  /**
   * One segment as a C array, like Wireshark's "C Arrays" view (eight bytes
   * a line; `peer` 0 sent first, `index` counts that peer's segments).
   * @param {Uint8Array} bytes @param {number} peer @param {number} index
   */
  function cArray(bytes, peer, index) {
    const lines = [];
    for (let i = 0; i < bytes.length; i += 8) {
      const hex = Array.from(
        bytes.subarray(i, i + 8),
        (b) => `0x${b.toString(16).padStart(2, "0")}`,
      );
      lines.push(hex.join(", "));
    }
    return `char peer${peer}_${index}[] = {\n${lines.join(",\n")} };`;
  }

  /** Base64 of bytes (in chunks: String.fromCharCode takes a bounded argument list). @param {Uint8Array} bytes */
  function bytesToBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 0x8000) {
      binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    }
    return btoa(binary);
  }

  /**
   * The start of Follow Stream's YAML view (Wireshark's layout): the two
   * peers' hosts and ports (from tshark's "address:port" nodes), then the
   * `packets:` key that `yamlSegment` entries follow.
   * @param {string[]} nodes
   */
  function yamlPeers(nodes) {
    const lines = ["peers:"];
    nodes.forEach((node, peer) => {
      const cut = node.lastIndexOf(":");
      const port = cut >= 0 ? node.slice(cut + 1) : "";
      lines.push(
        `  - peer: ${peer}`,
        `    host: '${(cut >= 0 ? node.slice(0, cut) : node).replace(/'/g, "''")}'`,
      );
      if (/^\d+$/.test(port)) {
        lines.push(`    port: ${port}`);
      }
    });
    lines.push("packets:");
    return lines.join("\n");
  }

  /**
   * One segment of the YAML view: its peer, its index in the stream and its
   * bytes as base64 in lines of 64.
   * @param {Uint8Array} bytes @param {number} peer @param {number} index
   */
  function yamlSegment(bytes, peer, index) {
    const data = bytesToBase64(bytes).match(/.{1,64}/g) ?? [];
    return [
      `  - peer: ${peer}`,
      `    index: ${index}`,
      "    data: !!binary |",
      ...data.map((line) => `      ${line}`),
    ].join("\n");
  }

  /**
   * Show Packet Bytes' "Decode as" (Wireshark's): `none`, `base64`, `hex`
   * (hex digits, separators ignored), `percent`, `quoted-printable` or `rot13`.
   * Compressed data is decompressed by the panel (DecompressionStream is
   * asynchronous). Returns the decoded bytes, or an `error` and the bytes as
   * they were.
   * @param {Uint8Array} bytes @param {string} mode
   * @returns {{bytes: Uint8Array, error?: string}}
   */
  function decodeBytes(bytes, mode) {
    // (Base64 and hex digits are ASCII: anything else fails their check anyway.)
    const text = () => new TextDecoder("utf-8").decode(bytes);
    switch (mode) {
      case "base64": {
        const clean = text().replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) {
          return { bytes, error: "Not valid Base64" };
        }
        const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
        const binary = atob(padded);
        return { bytes: Uint8Array.from(binary, (c) => c.charCodeAt(0)) };
      }
      case "hex": {
        const digits = text()
          .replace(/0x/gi, "")
          .replace(/[\s:.,-]/g, "");
        if (!/^([0-9a-fA-F]{2})*$/.test(digits)) {
          return { bytes, error: "Not an even number of hex digits" };
        }
        return { bytes: hexToBytes(digits) };
      }
      case "percent": {
        const out = [];
        for (let i = 0; i < bytes.length; i++) {
          const hex = String.fromCharCode(bytes[i + 1] ?? 0, bytes[i + 2] ?? 0);
          if (bytes[i] === 0x25 && /^[0-9a-fA-F]{2}$/.test(hex)) {
            out.push(parseInt(hex, 16));
            i += 2;
          } else {
            out.push(bytes[i] === 0x2b ? 0x20 : bytes[i]); // (+ is a space in forms)
          }
        }
        return { bytes: Uint8Array.from(out) };
      }
      case "quoted-printable": {
        const out = [];
        for (let i = 0; i < bytes.length; i++) {
          if (bytes[i] !== 0x3d) {
            out.push(bytes[i]);
            continue;
          }
          const hex = String.fromCharCode(bytes[i + 1] ?? 0, bytes[i + 2] ?? 0);
          if (/^[0-9a-fA-F]{2}$/.test(hex)) {
            out.push(parseInt(hex, 16));
            i += 2;
          } else if (bytes[i + 1] === 0x0d && bytes[i + 2] === 0x0a) {
            i += 2; // a soft line break
          } else if (bytes[i + 1] === 0x0a) {
            i += 1;
          } else {
            out.push(bytes[i]);
          }
        }
        return { bytes: Uint8Array.from(out) };
      }
      case "rot13":
        return {
          bytes: bytes.map((b) =>
            b >= 0x41 && b <= 0x5a
              ? ((b - 0x41 + 13) % 26) + 0x41
              : b >= 0x61 && b <= 0x7a
                ? ((b - 0x61 + 13) % 26) + 0x61
                : b,
          ),
        };
      default:
        return { bytes };
    }
  }

  /**
   * The compression a Show Packet Bytes "Compressed" decode should use:
   * gzip by its magic, zlib by its header check, else raw deflate.
   * @param {Uint8Array} bytes
   * @returns {"gzip" | "deflate" | "deflate-raw"}
   */
  function compressionFormat(bytes) {
    if (bytes[0] === 0x1f && bytes[1] === 0x8b) {
      return "gzip";
    }
    if (bytes.length > 1 && (bytes[0] & 0x0f) === 8 && ((bytes[0] << 8) | bytes[1]) % 31 === 0) {
      return "deflate";
    }
    return "deflate-raw";
  }

  /**
   * The image type of `bytes` by its magic number (Show Packet Bytes' Image
   * view, as a data: URL in an <img>, where an SVG can't run scripts), or null.
   * @param {Uint8Array} bytes
   */
  function imageMime(bytes) {
    const start = (/** @type {number[]} */ magic, at = 0) =>
      magic.every((b, i) => bytes[at + i] === b);
    if (start([0x89, 0x50, 0x4e, 0x47])) return "image/png";
    if (start([0xff, 0xd8, 0xff])) return "image/jpeg";
    if (start([0x47, 0x49, 0x46, 0x38])) return "image/gif";
    if (start([0x52, 0x49, 0x46, 0x46]) && start([0x57, 0x45, 0x42, 0x50], 8)) return "image/webp";
    if (start([0x42, 0x4d])) return "image/bmp";
    if (start([0x00, 0x00, 0x01, 0x00])) return "image/x-icon";
    // An SVG: past an XML declaration and comments, the first element is <svg>
    // (skipped with indexOf: a regular expression for it can backtrack badly).
    let head = String.fromCharCode(...bytes.subarray(0, 256)).trimStart();
    for (;;) {
      const end = head.startsWith("<?xml")
        ? head.indexOf("?>") + 2
        : head.startsWith("<!--")
          ? head.indexOf("-->") + 3
          : 0;
      if (end < 2) {
        break;
      }
      head = head.slice(end).trimStart();
    }
    return /^<svg[\s>]/i.test(head) ? "image/svg+xml" : null;
  }

  /**
   * Show Packet Bytes' text views ("Show as"): `ascii` (Wireshark's printable
   * ASCII, other bytes as "."), `ascii-control` (control characters as their
   * Unicode Control Pictures), `latin1`, `utf-8`, `utf-16`, `ebcdic`, `hexdump`,
   * `hex` (raw hex digits), `c` and `rust` (arrays) and `yaml`.
   * @param {Uint8Array} bytes @param {string} view @param {string} [name]
   */
  function bytesAs(bytes, view, name = "packet_bytes") {
    const hex2 = (/** @type {number} */ b) => b.toString(16).padStart(2, "0");
    const rows = (/** @type {number} */ per, /** @type {(b: number) => string} */ cell) => {
      const lines = [];
      for (let i = 0; i < bytes.length; i += per) {
        lines.push(`    ${[...bytes.subarray(i, i + per)].map(cell).join(", ")}`);
      }
      return lines.join(",\n");
    };
    const ident = name.replace(/[^A-Za-z0-9_]/g, "_").replace(/^(?=\d)/, "_") || "packet_bytes";
    switch (view) {
      case "ascii":
        return Array.from(bytes, (b) =>
          b === 0x0a || b === 0x0d || b === 0x09 || (b >= 0x20 && b < 0x7f)
            ? String.fromCharCode(b)
            : ".",
        ).join("");
      case "ascii-control":
        return Array.from(bytes, (b) =>
          b === 0x0a
            ? "\u240a\n"
            : b < 0x20
              ? String.fromCharCode(0x2400 + b)
              : b === 0x7f
                ? "\u2421"
                : b < 0x7f
                  ? String.fromCharCode(b)
                  : ".",
        ).join("");
      case "latin1":
        return Array.from(bytes, (b) => String.fromCharCode(b)).join("");
      case "utf-8":
        return new TextDecoder("utf-8").decode(bytes);
      case "utf-16":
        return new TextDecoder("utf-16le").decode(bytes);
      case "ebcdic":
        return decodeStream(bytes, "ebcdic");
      case "hexdump":
        return hexDump(bytes);
      case "hex":
        return Array.from(bytes, hex2).join("");
      case "c":
        return `static const unsigned char ${ident}[${bytes.length}] = {\n${rows(8, (b) => `0x${hex2(b)}`)}\n};`;
      case "rust":
        return `let ${ident}: [u8; ${bytes.length}] = [\n${rows(8, (b) => `0x${hex2(b)}`)}\n];`;
      case "yaml": {
        const data = bytesToBase64(bytes).match(/.{1,64}/g) ?? [];
        return [
          "# Packet Bytes: Base64 encoded",
          `${ident}: !!binary |`,
          ...data.map((line) => `  ${line}`),
        ].join("\n");
      }
      default:
        return "";
    }
  }

  /** The field numbering each Follow Stream protocol's sub-streams. */
  const SUBSTREAM_FIELDS = { http2: "http2.streamid", quic: "quic.stream.stream_id" };

  /**
   * Display filter for a followed stream (and its HTTP/2 or QUIC sub-stream).
   * @param {string} proto @param {number} stream @param {number | null} [substream]
   */
  function streamFilter(proto, stream, substream) {
    const field =
      proto === "udp" ? "udp.stream" : proto === "quic" ? "quic.connection.number" : "tcp.stream";
    const sub = /** @type {Record<string, string>} */ (SUBSTREAM_FIELDS)[proto];
    const tail = sub && typeof substream === "number" ? ` and ${sub} eq ${substream}` : "";
    return `${field} eq ${stream}${tail}`;
  }

  /**
   * Where `query` occurs in `text`, ignoring case: non-overlapping [start,
   * end) ranges in order, at most `max` (Follow Stream's search).
   * @param {string} text @param {string} query @param {number} [max]
   * @returns {[number, number][]}
   */
  function findRanges(text, query, max = Infinity) {
    /** @type {[number, number][]} */
    const out = [];
    if (!query) {
      return out;
    }
    const hay = text.toLowerCase();
    const needle = query.toLowerCase();
    for (let i = hay.indexOf(needle); i >= 0 && out.length < max;) {
      out.push([i, i + needle.length]);
      i = hay.indexOf(needle, i + needle.length);
    }
    return out;
  }

  /**
   * The first node of a detail tree (depth first, in order) whose label
   * matches a Find Packet search in the packet details, as the path of nodes
   * from its protocol down (for `revealPath`), or null. `regex` searches use
   * the browser's RegExp, which reads the backend's Python patterns the same
   * way in all but exotic cases; one it can't compile matches nothing.
   * @param {any[]} tree
   * @param {{value: string, regex?: boolean, caseSensitive?: boolean}} search
   * @returns {any[] | null}
   */
  function findTreeMatch(tree, search) {
    /** @type {(label: string) => boolean} */
    let test;
    if (search.regex) {
      let pattern;
      try {
        pattern = new RegExp(search.value, search.caseSensitive ? "" : "i");
      } catch {
        return null;
      }
      test = (label) => pattern.test(label);
    } else {
      const needle = search.caseSensitive ? search.value : search.value.toLowerCase();
      test = (label) => (search.caseSensitive ? label : label.toLowerCase()).includes(needle);
    }
    /** @param {any[]} nodes @param {any[]} path @returns {any[] | null} */
    const walk = (nodes, path) => {
      for (const node of nodes) {
        const here = [...path, node];
        if (test(String(node.label ?? ""))) {
          return here;
        }
        const found = node.children?.length ? walk(node.children, here) : null;
        if (found) {
          return found;
        }
      }
      return null;
    };
    return search.value ? walk(tree, []) : null;
  }

  // ---------------------------------------------------------------- statistics tables

  /** 1234567 -> "1,234,567"; floats keep up to 6 decimals. @param {unknown} v */
  /**
   * A filter button's tooltip: its comment (if any) above its filter.
   * @param {{filter: string, comment?: string}} button
   */
  function filterButtonTitle(button) {
    return button.comment ? `${button.comment}\n${button.filter}` : button.filter;
  }

  function formatCell(v) {
    if (typeof v !== "number") {
      return v === null || v === undefined ? "" : String(v);
    }
    return Number.isInteger(v)
      ? v.toLocaleString("en-US")
      : v.toLocaleString("en-US", { maximumFractionDigits: 6 });
  }

  /** Tables of more rows than this draw only the rows on screen (stats.js). */
  const VIRTUAL_TABLE_ROWS = 2000;

  /**
   * The rows of a long table to draw: those on screen plus `overscan` either
   * side. `offset` is how far the table body's top is above the viewport's
   * top (px; negative while the body starts lower down), `viewport` its
   * height, `rowHeight` one row's.
   * @param {number} offset @param {number} viewport @param {number} rowHeight
   * @param {number} total @param {number} [overscan]
   * @returns {{start: number, end: number}}
   */
  function tableWindow(offset, viewport, rowHeight, total, overscan = 30) {
    const h = Math.max(1, rowHeight);
    const start = Math.max(0, Math.min(total, Math.floor(offset / h) - overscan));
    const end = Math.max(start, Math.min(total, Math.ceil((offset + viewport) / h) + overscan));
    return { start, end };
  }

  /**
   * Each column's width in characters for a long table drawn a window at a
   * time (its cells are monospaced): the widest cell as shown (a tree's
   * indentation counted in the first column) or the header, at most `max`.
   * Measured once, so columns don't jump while scrolling.
   * @param {string[]} labels @param {{cells: unknown[], depth?: number}[]} rows
   * @param {number[]} columns the cell indexes shown, in order @param {number} [max]
   * @returns {number[]}
   */
  function columnChars(labels, rows, columns, max = 120) {
    const widths = columns.map((_, j) => (labels[j] || "").length + 2);
    for (const row of rows) {
      columns.forEach((i, j) => {
        const text = formatCell(row.cells[i]);
        const width = text.length + (j === 0 && row.depth ? row.depth * 2 : 0);
        if (width > widths[j]) {
          widths[j] = width;
        }
      });
    }
    return widths.map((w) => Math.min(w, max));
  }

  // ------------------------------------------------------------ HTTP bodies

  /** Bodies longer than this (characters) are shown as plain text, not pretty-printed. */
  const PRETTY_MAX = 1_000_000;
  /**
   * Pretty-printed text longer than this (characters) falls back to plain
   * text: indentation grows with nesting, so a 20 kB body of 10,000 nested
   * arrays printed 200 million characters (Codex review).
   */
  const PRETTY_OUTPUT_MAX = 4_000_000;

  /** A body too deep to pretty-print (prettyJson, prettyMarkup return null). */
  class PrettyTooLarge extends Error {}

  /**
   * `push` that counts what it appended against PRETTY_OUTPUT_MAX.
   * @param {Segments} out @param {{size: number}} budget
   */
  function counted(out, budget) {
    return (/** @type {string} */ text, /** @type {string} */ cls) => {
      budget.size += text.length;
      if (budget.size > PRETTY_OUTPUT_MAX) {
        throw new PrettyTooLarge();
      }
      push(out, text, cls);
    };
  }
  /** HTML elements that have no end tag (they don't nest). */
  const VOID_ELEMENTS = new Set([
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
    "source", "track", "wbr",
  ]); // prettier-ignore

  /**
   * A Content-Type's media type, lower-cased, without its parameters.
   * @param {string} contentType
   */
  function mediaType(contentType) {
    return contentType.split(";", 1)[0].trim().toLowerCase();
  }

  /**
   * The charset a Content-Type names (TextDecoder's label), else "utf-8".
   * @param {string} contentType
   */
  function charsetOf(contentType) {
    for (const part of contentType.split(";").slice(1)) {
      const [key, value] = part.split("=", 2).map((t) => t.trim());
      if (key.toLowerCase() === "charset" && value) {
        const label = value.replace(/^["']|["']$/g, "");
        try {
          new TextDecoder(label);
          return label;
        } catch {
          return "utf-8";
        }
      }
    }
    return "utf-8";
  }

  /**
   * How an HTTP body is best shown: "image" (its bytes are one: imageMime),
   * "json", "xml", "html", "form" (application/x-www-form-urlencoded), "text"
   * (a text type, or bytes that decode as UTF-8 without control characters)
   * or "binary"; an empty body is "empty".
   * @param {string} contentType @param {Uint8Array} bytes
   * @returns {"empty"|"image"|"json"|"xml"|"html"|"form"|"text"|"binary"}
   */
  function bodyKind(contentType, bytes) {
    if (!bytes.length) {
      return "empty";
    }
    const type = mediaType(contentType);
    if (imageMime(bytes)) {
      return "image";
    }
    if (type === "application/json" || type.endsWith("+json") || type.endsWith("/json")) {
      return "json";
    }
    if (type === "text/html" || type === "application/xhtml+xml") {
      return "html";
    }
    if (type.endsWith("/xml") || type.endsWith("+xml")) {
      return "xml";
    }
    if (type === "application/x-www-form-urlencoded") {
      return "form";
    }
    if (type.startsWith("text/") || type.endsWith("javascript") || type.endsWith("ecmascript")) {
      return "text";
    }
    // Untyped (or a generic type): JSON or text when the bytes say so.
    let text;
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(0, 65536));
    } catch {
      return "binary";
    }
    // (Control characters other than tab, line feed and carriage return: binary.)
    for (let k = 0; k < text.length; k++) {
      const code = text.charCodeAt(k);
      if ((code < 0x20 && code !== 9 && code !== 10 && code !== 13) || code === 0x7f) {
        return "binary";
      }
    }
    const start = text.trimStart()[0];
    if (
      (start === "{" || start === "[") &&
      bytes.length <= PRETTY_MAX &&
      prettyJson(decodeBody(bytes, ""))
    ) {
      return "json";
    }
    return "text";
  }

  /**
   * A body's text by its Content-Type's charset (malformed bytes as U+FFFD).
   * @param {Uint8Array} bytes @param {string} contentType
   */
  function decodeBody(bytes, contentType) {
    return new TextDecoder(charsetOf(contentType)).decode(bytes);
  }

  /**
   * Pieces of text with the class that colours them ("" for none).
   * @typedef {[string, string][]} Segments
   */

  /** Appends `text` with `cls`, joining it to the last piece when they match. @param {Segments} out @param {string} text @param {string} cls */
  function push(out, text, cls) {
    const last = out[out.length - 1];
    if (last && last[1] === cls) {
      last[0] += text;
    } else if (text) {
      out.push([text, cls]);
    }
  }

  /**
   * JSON indented by two spaces, as coloured pieces (tok-key, tok-string,
   * tok-number, tok-literal), or null when `text` isn't JSON or is longer
   * than PRETTY_MAX. The text's own tokens are kept (no parse and print:
   * 12345678901234567890 and "é" stay as written).
   * @param {string} text @returns {Segments | null}
   */
  function prettyJson(text) {
    if (text.length > PRETTY_MAX) {
      return null;
    }
    try {
      JSON.parse(text);
    } catch {
      return null;
    }
    /** @type {Segments} */
    const out = [];
    const put = counted(out, { size: 0 });
    let depth = 0;
    const newline = () => put("\n" + "  ".repeat(depth), "");
    let i = 0;
    try {
      jsonTokens();
    } catch (err) {
      if (err instanceof PrettyTooLarge) {
        return null;
      }
      throw err;
    }
    return out;

    function jsonTokens() {
      while (i < text.length) {
        const c = text[i];
        if (c === " " || c === "\t" || c === "\n" || c === "\r") {
          i++;
        } else if (c === '"') {
          let j = i + 1;
          while (j < text.length && text[j] !== '"') {
            j += text[j] === "\\" ? 2 : 1;
          }
          const token = text.slice(i, j + 1);
          let k = j + 1;
          while (k < text.length && " \t\r\n".includes(text[k])) {
            k++;
          }
          put(token, text[k] === ":" ? "tok-key" : "tok-string");
          i = j + 1;
        } else if (c === "{" || c === "[") {
          // An empty object or array stays on its line.
          let k = i + 1;
          while (k < text.length && " \t\r\n".includes(text[k])) {
            k++;
          }
          if (text[k] === (c === "{" ? "}" : "]")) {
            put(c + text[k], "");
            i = k + 1;
          } else {
            put(c, "");
            depth++;
            newline();
            i++;
          }
        } else if (c === "}" || c === "]") {
          depth--;
          newline();
          put(c, "");
          i++;
        } else if (c === ",") {
          put(",", "");
          newline();
          i++;
        } else if (c === ":") {
          put(": ", "");
          i++;
        } else {
          let j = i;
          while (j < text.length && !" \t\r\n,:]}".includes(text[j])) {
            j++;
          }
          const token = text.slice(i, j);
          put(token, /^[-\d]/.test(token) ? "tok-number" : "tok-literal");
          i = j;
        }
      }
    }
  }

  /**
   * XML or HTML with one element, text or comment a line, indented by its
   * nesting, as coloured pieces (tok-tag, tok-attr, tok-string,
   * tok-comment); null past PRETTY_MAX. A forgiving scanner, not a parser:
   * HTML's void elements don't nest, a script's or style's content is kept
   * as written, and an unclosed tag ends the text.
   * @param {string} text @param {boolean} html @returns {Segments | null}
   */
  function prettyMarkup(text, html) {
    if (text.length > PRETTY_MAX) {
      return null;
    }
    /** @type {Segments} */
    const out = [];
    const put = counted(out, { size: 0 });
    let depth = 0;
    let first = true;
    /** The text lower-cased, once (a page can hold thousands of scripts). @type {string | null} */
    let lowerText = null;
    const lowered = () => (lowerText ??= text.toLowerCase());
    const line = () => {
      if (!first) {
        put("\n", "");
      }
      first = false;
      put("  ".repeat(Math.max(0, depth)), "");
    };
    try {
      markupTokens();
    } catch (err) {
      if (err instanceof PrettyTooLarge) {
        return null;
      }
      throw err;
    }
    return out;

    function markupTokens() {
      let i = 0;
      while (i < text.length) {
        if (text[i] !== "<") {
          let j = text.indexOf("<", i);
          if (j < 0) {
            j = text.length;
          }
          const content = text.slice(i, j).trim();
          if (content) {
            line();
            put(content.replace(/\s*\n\s*/g, " "), "");
          }
          i = j;
          continue;
        }
        // Comments, CDATA, declarations and processing instructions: as written.
        const special = [
          ["<!--", "-->", "tok-comment"],
          ["<![CDATA[", "]]>", ""],
          ["<?", "?>", "tok-tag"],
          ["<!", ">", "tok-tag"],
        ].find(([open]) => text.startsWith(open, i));
        if (special) {
          const end = text.indexOf(special[1], i + special[0].length);
          const stop = end < 0 ? text.length : end + special[1].length;
          line();
          put(text.slice(i, stop), special[2]);
          i = stop;
          continue;
        }
        // A tag: up to the ">" outside quotes.
        let j = i + 1;
        /** @type {string | null} */
        let quote = null;
        while (j < text.length && (quote || text[j] !== ">")) {
          if (quote) {
            if (text[j] === quote) {
              quote = null;
            }
          } else if (text[j] === '"' || text[j] === "'") {
            quote = text[j];
          }
          j++;
        }
        const tag = text.slice(i + 1, j); // (without < and >)
        const closing = tag.startsWith("/");
        const selfClosing = tag.endsWith("/");
        const body = tag.slice(closing ? 1 : 0, selfClosing ? -1 : undefined);
        let n = 0;
        while (n < body.length && !/[\s/>]/.test(body[n])) {
          n++;
        }
        const name = body.slice(0, n);
        const lower = name.toLowerCase();
        if (closing) {
          depth--;
        }
        line();
        put((closing ? "</" : "<") + name, "tok-tag");
        markupAttributes(put, body.slice(n));
        put((selfClosing ? "/" : "") + (j < text.length ? ">" : ""), "tok-tag");
        i = Math.min(j + 1, text.length);
        if (!closing && !selfClosing && !(html && VOID_ELEMENTS.has(lower))) {
          depth++;
          if (html && (lower === "script" || lower === "style")) {
            // Raw text up to its end tag, as written.
            const end = lowered().indexOf(`</${lower}`, i);
            const stop = end < 0 ? text.length : end;
            const raw = text.slice(i, stop).trim();
            if (raw) {
              line();
              put(raw, "");
            }
            i = stop;
          }
        }
      }
    }
  }

  /**
   * A tag's attributes: names (tok-attr), "=", values (tok-string).
   * @param {(text: string, cls: string) => void} put @param {string} text
   */
  function markupAttributes(put, text) {
    let i = 0;
    while (i < text.length) {
      if (/\s/.test(text[i])) {
        put(" ", "");
        while (i < text.length && /\s/.test(text[i])) {
          i++;
        }
        continue;
      }
      let j = i;
      while (j < text.length && !/[\s=]/.test(text[j])) {
        j++;
      }
      put(text.slice(i, j), "tok-attr");
      i = j;
      if (text[i] === "=") {
        put("=", "");
        i++;
        const q = text[i];
        let end;
        if (q === '"' || q === "'") {
          end = text.indexOf(q, i + 1);
          end = end < 0 ? text.length : end + 1;
        } else {
          end = i;
          while (end < text.length && !/\s/.test(text[end])) {
            end++;
          }
        }
        put(text.slice(i, end), "tok-string");
        i = end;
      }
    }
  }

  /**
   * application/x-www-form-urlencoded as one "name = value" line a pair,
   * percent-decoded ("+" is a space); null past PRETTY_MAX.
   * @param {string} text @returns {Segments | null}
   */
  function prettyForm(text) {
    if (text.length > PRETTY_MAX) {
      return null;
    }
    /** @param {string} t */
    const decode = (t) => {
      try {
        return decodeURIComponent(t.replace(/\+/g, " "));
      } catch {
        return t;
      }
    };
    /** @type {Segments} */
    const out = [];
    text
      .trim()
      .split("&")
      .filter(Boolean)
      .forEach((pair, i) => {
        const at = pair.indexOf("=");
        push(out, i ? "\n" : "", "");
        push(out, decode(at < 0 ? pair : pair.slice(0, at)), "tok-key");
        if (at >= 0) {
          push(out, " = ", "");
          push(out, decode(pair.slice(at + 1)), "tok-string");
        }
      });
    return out;
  }

  /**
   * A body's pretty form by its kind (bodyKind), or null when there is none
   * (plain text, binary, too long, not what its type says).
   * @param {string} kind @param {string} text @returns {Segments | null}
   */
  function prettyBody(kind, text) {
    switch (kind) {
      case "json":
        return prettyJson(text);
      case "xml":
        return prettyMarkup(text, false);
      case "html":
        return prettyMarkup(text, true);
      case "form":
        return prettyForm(text);
      default:
        return null;
    }
  }

  /**
   * The address of a conversation end: "10.0.0.1:443" → "10.0.0.1",
   * "[2001:db8::1]:443" and "2001:db8::1:443" (as tshark writes IPv6 ends)
   * → "2001:db8::1".
   * @param {string} end
   */
  function endAddress(end) {
    if (end.startsWith("[")) {
      return end.slice(1, end.indexOf("]"));
    }
    const at = end.lastIndexOf(":");
    return at > 0 && /^\d+$/.test(end.slice(at + 1)) ? end.slice(0, at) : end;
  }

  /**
   * TCP or UDP conversations grouped by their two hosts (Wireshark has no
   * such view; vs-shark's TCP tab has): a row per pair of addresses, its
   * cells the pair's totals (each connection turned to the pair's A → B,
   * the earliest start, the span to the last end, the summed activity), its
   * filter the pair's traffic of that transport; then its connections as
   * rows at depth 1. Groups keep the order of their first connection.
   * Parents carry `group` (their key) and `count`, children `parent`.
   * @param {{columns: {id: string}[], rows: any[]}} table
   * @param {"tcp" | "udp"} transport
   * @returns {any[]}
   */
  function groupConversations(table, transport) {
    const at = Object.fromEntries(table.columns.map((c, i) => [c.id, i]));
    /** @type {Map<string, {a: string, b: string, rows: any[]}>} */
    const groups = new Map();
    for (const row of table.rows) {
      const a = endAddress(String(row.cells[at.a]));
      const b = endAddress(String(row.cells[at.b]));
      const [x, y] = a <= b ? [a, b] : [b, a];
      const key = `${x}\u0000${y}`;
      if (!groups.has(key)) {
        groups.set(key, { a, b, rows: [] });
      }
      /** @type {any} */ (groups.get(key)).rows.push(row);
    }
    /** @type {any[]} */
    const out = [];
    for (const [key, g] of groups) {
      const sum = (/** @type {string} */ id) =>
        g.rows.reduce((n, r) => n + (r.cells[at[id]] || 0), 0);
      // A connection listed B → A counts its "A → B" in the pair's "B → A".
      const turned = (/** @type {string} */ ab, /** @type {string} */ ba) =>
        g.rows.reduce(
          (n, r) => n + (r.cells[at[endAddress(String(r.cells[at.a])) === g.a ? ab : ba]] || 0),
          0,
        );
      // (Loops, not Math.min(...rows): a pair can have 150,000 connections,
      // past the arguments a call takes.)
      let start = Infinity;
      let end = -Infinity;
      for (const r of g.rows) {
        const from = Number(r.cells[at.start]) || 0;
        start = Math.min(start, from);
        end = Math.max(end, from + (Number(r.cells[at.duration]) || 0));
      }
      const cells = table.columns.map(() => /** @type {unknown} */ (""));
      cells[at.a] = g.a;
      cells[at.b] = g.b;
      cells[at.packets] = sum("packets");
      cells[at.bytes] = sum("bytes");
      cells[at.packets_ab] = turned("packets_ab", "packets_ba");
      cells[at.bytes_ab] = turned("bytes_ab", "bytes_ba");
      cells[at.packets_ba] = turned("packets_ba", "packets_ab");
      cells[at.bytes_ba] = turned("bytes_ba", "bytes_ab");
      cells[at.start] = Number(start.toFixed(6));
      cells[at.duration] = Number((end - start).toFixed(6));
      const ip = (/** @type {string} */ address) => (address.includes(":") ? "ipv6" : "ip");
      // (A host talking to itself: both ends that host, not any of its traffic.)
      const filter =
        g.a === g.b
          ? `${ip(g.a)}.src == ${g.a} && ${ip(g.a)}.dst == ${g.a} && ${transport}`
          : `${ip(g.a)}.addr == ${g.a} && ${ip(g.b)}.addr == ${g.b} && ${transport}`;
      /** @type {any} */
      const parent = { cells, filter, group: key, count: g.rows.length };
      const charts = g.rows.map((r) => r.activity);
      if (charts.every((c) => Array.isArray(c) && c.length === charts[0].length)) {
        parent.activity = charts[0].map((/** @type {number} */ _v, /** @type {number} */ i) =>
          charts.reduce((n, c) => n + c[i], 0),
        );
      }
      out.push(parent);
      for (const r of g.rows) {
        out.push({ ...r, depth: 1, parent: key });
      }
    }
    return out;
  }

  /**
   * groupConversations' rows sorted by one column: the groups by their
   * totals, each group's connections under it by theirs.
   * @param {any[]} rows @param {number} col @param {boolean} desc
   */
  function sortGrouped(rows, col, desc) {
    /** @type {{parent: any, children: any[]}[]} */
    const groups = [];
    for (const row of rows) {
      if (row.group !== undefined) {
        groups.push({ parent: row, children: [] });
      } else if (groups.length) {
        groups[groups.length - 1].children.push(row);
      }
    }
    const parents = sortRows(
      groups.map((g) => g.parent),
      col,
      desc,
    );
    const byParent = new Map(groups.map((g) => [g.parent, g.children]));
    return parents.flatMap((p) => [p, ...sortRows(byParent.get(p) ?? [], col, desc)]);
  }

  /**
   * A row's activity chart (bytes per interval, activity.py) as bars in a
   * `width` × `height` box, the tallest filling it, any traffic at least
   * 1 px high: [{x, y, w, h}] for the intervals with traffic.
   * @param {number[]} values @param {number} width @param {number} height
   */
  function activityBars(values, width, height) {
    const max = Math.max(0, ...values);
    if (!values.length || !max) {
      return [];
    }
    const step = width / values.length;
    const w = Math.max(1, step - (step > 3 ? 1 : 0));
    /** @type {{x: number, y: number, w: number, h: number}[]} */
    const bars = [];
    values.forEach((v, i) => {
      if (v > 0) {
        const h = Math.max(1, (v / max) * height);
        bars.push({ x: i * step, y: height - h, w, h });
      }
    });
    return bars;
  }

  /**
   * What a row's activity chart shows, in words (its accessible name):
   * "Busiest 0.5–0.6 s (14.6 KB); traffic in 11 of 18 intervals of 0.1 s".
   * @param {number[]} values @param {number} interval (seconds)
   */
  function activityLabel(values, interval) {
    let peak = 0;
    values.forEach((v, i) => {
      if (v > values[peak]) {
        peak = i;
      }
    });
    const active = values.filter((v) => v > 0).length;
    /** @param {number} t */
    const at = (t) => String(Number(t.toFixed(3)));
    return (
      `Busiest ${at(peak * interval)}–${at((peak + 1) * interval)} s (${formatBytes(values[peak] ?? 0)}); ` +
      `traffic in ${active} of ${values.length} intervals of ${formatInterval(interval)}`
    );
  }

  /**
   * The rows a statistics table's text filter keeps: those whose cells (as
   * shown, `formatCell`) hold every word of `text`, case-insensitively, in
   * their order. In a tree (rows with `depth`), a match keeps its parents,
   * so it is shown where it belongs, and its own children. Empty text keeps
   * every row.
   * @template {{cells: unknown[], depth?: number}} R
   * @param {R[]} rows @param {string} text @returns {R[]}
   */
  function searchRows(rows, text) {
    const words = text.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) {
      return rows;
    }
    /** @param {R} row */
    const matches = (row) => {
      const shown = row.cells.map(formatCell).join("\n").toLowerCase();
      return words.every((w) => shown.includes(w));
    };
    const keep = new Uint8Array(rows.length);
    /** Indexes of the current row's parents, outermost first. @type {number[]} */
    const parents = [];
    /** A matching row whose children are being kept (its depth), else -1. */
    let under = -1;
    rows.forEach((row, i) => {
      const depth = row.depth ?? 0;
      while (parents.length && (rows[parents[parents.length - 1]].depth ?? 0) >= depth) {
        parents.pop();
      }
      if (under >= 0 && depth <= under) {
        under = -1;
      }
      if (under >= 0) {
        keep[i] = 1;
      } else if (matches(row)) {
        keep[i] = 1;
        parents.forEach((p) => (keep[p] = 1));
        under = depth;
      }
      parents.push(i);
    });
    return rows.filter((_row, i) => keep[i]);
  }

  /**
   * Stable sort of table rows by one column (numbers numerically, text case-insensitively).
   * @param {{cells: unknown[]}[]} rows @param {number} col @param {boolean} desc
   */
  function sortRows(rows, col, desc) {
    const dir = desc ? -1 : 1;
    return rows
      .map((row, i) => ({ row, i }))
      .sort((a, b) => {
        const x = a.row.cells[col];
        const y = b.row.cells[col];
        const c =
          typeof x === "number" && typeof y === "number"
            ? x - y
            : String(x ?? "").localeCompare(String(y ?? ""), undefined, {
                sensitivity: "base",
                numeric: true,
              });
        return c * dir || a.i - b.i;
      })
      .map((e) => e.row);
  }

  /**
   * The Endpoints map's points (GeoIP): rows with a `geo` location, grouped
   * by place (to a tenth of a degree), in map coordinates (x = longitude +
   * 180, y = 90 − latitude, like worldmap.js), each with a radius from 1.5
   * to 6 by the square root of its bytes, its rows and a tooltip. Largest
   * first, so small points are drawn on top.
   *
   * @param {{cells: any[], geo?: {lat: number, lon: number}}[]} rows
   * @param {number} bytesIndex the cell of the Bytes column (-1: equal sizes)
   * @param {(row: any) => string} describe a row's line in the tooltip
   * @returns {{x: number, y: number, r: number, rows: any[], label: string}[]}
   */
  function geoPoints(rows, bytesIndex, describe) {
    /** @type {Map<string, {x: number, y: number, bytes: number, rows: any[]}>} */
    const places = new Map();
    for (const row of rows) {
      const geo = row.geo;
      if (!geo || !Number.isFinite(geo.lat) || !Number.isFinite(geo.lon)) {
        continue;
      }
      const x = Math.min(360, Math.max(0, geo.lon + 180));
      const y = Math.min(180, Math.max(0, 90 - geo.lat));
      const key = `${x.toFixed(1)},${y.toFixed(1)}`;
      const place = places.get(key) || { x, y, bytes: 0, rows: [] };
      place.bytes += bytesIndex >= 0 ? Number(row.cells[bytesIndex]) || 0 : 1;
      place.rows.push(row);
      places.set(key, place);
    }
    const max = Math.max(1, ...[...places.values()].map((p) => p.bytes));
    return [...places.values()]
      .sort((a, b) => b.bytes - a.bytes)
      .map((p) => ({
        x: Math.round(p.x * 100) / 100,
        y: Math.round(p.y * 100) / 100,
        r: Math.round((1.5 + 4.5 * Math.sqrt(p.bytes / max)) * 100) / 100,
        rows: p.rows,
        label: p.rows.map(describe).join("\n"),
      }));
  }

  /** @param {{label: string}[]} columns @param {{cells: unknown[]}[]} rows */
  function tableToCsv(columns, rows) {
    /** @param {unknown} v */
    const q = (v) => {
      const s = v === null || v === undefined ? "" : String(v);
      return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    return [
      columns.map((c) => q(c.label)).join(","),
      ...rows.map((r) => r.cells.map(q).join(",")),
    ].join("\n");
  }

  /**
   * Packet-list rows as tab-separated text (what Copy puts on the clipboard):
   * one line per row, optionally a header line first. Tabs and line breaks in
   * cells become spaces so every row stays one line.
   * @param {string[]} titles @param {string[][]} rows @param {boolean} header
   */
  function rowsToText(titles, rows, header) {
    /** @param {string} v */
    const clean = (v) => String(v ?? "").replace(/[\t\r\n]+/g, " ");
    const lines = rows.map((cells) => cells.map(clean).join("\t"));
    return (header ? [titles.map(clean).join("\t"), ...lines] : lines).join("\n");
  }

  /**
   * Clean axis ticks from 0 to at least `max` (1-2-5 steps), e.g. 0, 20, 40, 60.
   * @param {number} max @param {number} [target] approximate number of intervals
   */
  function niceTicks(max, target = 4) {
    if (!(max > 0)) {
      return [0, 1];
    }
    const raw = max / target;
    const mag = 10 ** Math.floor(Math.log10(raw));
    const step = [1, 2, 5, 10].map((m) => m * mag).find((s) => s >= raw) ?? 10 * mag;
    const ticks = [];
    for (let v = 0; v < max + step / 2; v += step) {
      ticks.push(Math.round(v * 1e9) / 1e9);
    }
    if (ticks[ticks.length - 1] < max) {
      ticks.push(Math.round((ticks[ticks.length - 1] + step) * 1e9) / 1e9);
    }
    return ticks;
  }

  /**
   * Powers of ten covering `min`..`max` (both > 0) for a log scale: from the
   * power at or below `min` to the one at or above `max`, at least two.
   * @param {number} min @param {number} max
   * @returns {number[]}
   */
  function logTicks(min, max) {
    if (!(min > 0) || !(max > 0)) {
      return [1, 10];
    }
    const lo = Math.floor(Math.log10(Math.min(min, max)));
    const hi = Math.max(lo + 1, Math.ceil(Math.log10(max)));
    const ticks = [];
    for (let e = lo; e <= hi; e++) {
      ticks.push(Number((10 ** e).toPrecision(1)));
    }
    return ticks;
  }

  /**
   * The IO graph's series as the backend takes them and the panel keeps them:
   * up to `max` of `{metric, filter, field, style}`, unknown metrics as
   * packets, strings trimmed and capped. Anything else is dropped.
   * @param {unknown} raw @param {number} [max]
   * @returns {{metric: string, filter: string, field: string, style: "line" | "bar"}[]}
   */
  function ioSeries(raw, max = 8) {
    const metrics = ["packets", "bytes", "bits", "sum", "count", "max", "min", "avg", "load"];
    const text = (/** @type {unknown} */ v) =>
      typeof v === "string" ? v.trim().slice(0, 2000) : "";
    return (Array.isArray(raw) ? raw : [])
      .filter((s) => s && typeof s === "object")
      .slice(0, max)
      .map((/** @type {any} */ s) => ({
        metric: metrics.includes(s.metric) ? s.metric : "packets",
        filter: text(s.filter),
        field: text(s.field),
        style: s.style === "bar" ? "bar" : "line",
      }));
  }

  /** @param {string} hex */
  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length >> 1);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return out;
  }

  /** Printable ASCII for the hex pane. @param {number} b */
  function asciiChar(b) {
    return b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".";
  }

  /** @param {number} offset @param {number} length total bytes (sets width) */
  function formatOffset(offset, length) {
    const width = length > 0xffff ? 8 : 4;
    return offset.toString(16).padStart(width, "0");
  }

  /** @param {number} bytes */
  function formatBytes(bytes) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let v = bytes;
    let u = 0;
    while (v >= 1024 && u < units.length - 1) {
      v /= 1024;
      u++;
    }
    return `${u === 0 ? v : v.toFixed(1)} ${units[u]}`;
  }

  /**
   * A duration as a clock: "0:05", "12:34", "1:02:03".
   * @param {number} seconds
   */
  function formatDuration(seconds) {
    const s = Math.max(0, Math.floor(seconds));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const ss = String(s % 60).padStart(2, "0");
    return h ? `${h}:${String(m).padStart(2, "0")}:${ss}` : `${m}:${ss}`;
  }

  /**
   * A timeline interval in words: "1 ms", "0.2 s", "10 s", "2 min", "6 h", "1 day", "2 weeks".
   * @param {number} seconds
   */
  function formatInterval(seconds) {
    /** @param {number} n @param {string} unit */
    const say = (n, unit) => `${Math.round(n * 1000) / 1000} ${unit}${n === 1 ? "" : "s"}`;
    if (seconds > 0 && seconds < 0.1) {
      return `${Math.round(seconds * 1e6) / 1000} ms`;
    }
    if (seconds < 60) {
      return `${Math.round(seconds * 1000) / 1000} s`;
    }
    if (seconds < 3600) {
      return `${Math.round((seconds / 60) * 1000) / 1000} min`;
    }
    if (seconds < 86400) {
      return `${Math.round((seconds / 3600) * 1000) / 1000} h`;
    }
    if (seconds < 604800) {
      return say(seconds / 86400, "day");
    }
    return say(seconds / 604800, "week");
  }

  /**
   * A bit rate: "940 bit/s", "1.2 kbit/s", "35.4 Mbit/s" (SI units, as networks count).
   * @param {number} bitsPerSecond
   */
  function formatBitRate(bitsPerSecond) {
    const units = ["bit/s", "kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
    let v = Math.max(0, bitsPerSecond || 0);
    let u = 0;
    while (v >= 1000 && u < units.length - 1) {
      v /= 1000;
      u++;
    }
    return `${u === 0 ? Math.round(v) : v.toFixed(1)} ${units[u]}`;
  }

  /**
   * The display filter of one timeline bucket (`index`, `interval` seconds long),
   * within the overview's own filter when it was limited to one.
   * @param {number} interval @param {number} index @param {string} [scope]
   */
  function timelineFilter(interval, index, scope = "") {
    /** @param {number} v */
    const num = (v) => String(Math.round(v * 1e6) / 1e6);
    const range =
      `frame.time_relative >= ${num(index * interval)} && ` +
      `frame.time_relative < ${num((index + 1) * interval)}`;
    return scope ? `(${scope}) && ${range}` : range;
  }

  /**
   * The busiest bucket of the overview's timeline for `metric` ("packets" or
   * "bytes"): its index, value and start (seconds); null when it is empty.
   * @param {{interval: number, packets: number[], bytes: number[]}} timeline
   * @param {"packets" | "bytes"} metric
   */
  function timelinePeak(timeline, metric) {
    const values = timeline[metric] || [];
    let index = -1;
    for (let i = 0; i < values.length; i++) {
      if (index < 0 || values[i] > values[index]) {
        index = i;
      }
    }
    if (index < 0 || !values[index]) {
      return null;
    }
    return {
      index,
      value: values[index],
      start: Math.round(index * timeline.interval * 1e6) / 1e6,
    };
  }

  /**
   * The overview's summary tiles: packets, bytes, duration, average rates,
   * then from the capture's properties (when known) its format and start.
   * @param {{packets: number, bytes: number, duration: number}} o the overview
   * @param {{fileType?: string, linkType?: string, startTime?: string | number | null} | null} [info]
   * @returns {{label: string, value: string, title?: string}[]}
   */
  function overviewTiles(o, info) {
    const n = (/** @type {number} */ v) => (v || 0).toLocaleString("en-US");
    const seconds = o.duration || 0;
    const tiles = [
      { label: "Packets", value: n(o.packets) },
      { label: "Bytes", value: formatBytes(o.bytes || 0), title: `${n(o.bytes)} bytes` },
      {
        label: "Duration",
        value: seconds < 60 ? `${Math.round(seconds * 1000) / 1000} s` : formatDuration(seconds),
        title: `${seconds} s from the first packet to the last`,
      },
    ];
    if (seconds > 0) {
      tiles.push(
        { label: "Average packets/s", value: n(Math.round((o.packets / seconds) * 10) / 10) },
        { label: "Average rate", value: formatBitRate(((o.bytes || 0) * 8) / seconds) },
      );
    }
    if (info?.fileType) {
      tiles.push({
        label: "Format",
        value: info.fileType,
        title: info.linkType ? `Link type: ${info.linkType}` : undefined,
      });
    }
    if (info?.startTime) {
      const start = typeof info.startTime === "number" ? info.startTime * 1000 : info.startTime;
      const date = new Date(start);
      if (!Number.isNaN(date.getTime())) {
        tiles.push({
          label: "First packet",
          value: date.toISOString().replace("T", " ").slice(0, 19) + " UTC",
        });
      }
    }
    return tiles;
  }

  /** The statistics kinds that are session tables (one row per request, query or server). */
  const SESSION_KINDS = ["http_requests", "dns_queries", "tls_servers"];

  /**
   * The sequence check's status line from its `summary`: "4 streams · 2
   * with problems · 2 missing · 1 duplicate", plus what was left out.
   * @param {Record<string, number>} s
   */
  function sequenceSummary(s) {
    /** @param {number} n @param {string} one @param {string} many */
    const count = (n, one, many) => `${(n || 0).toLocaleString("en-US")} ${n === 1 ? one : many}`;
    const parts = [count(s.streams, "stream", "streams"), count(s.messages, "message", "messages")];
    if (!s.streams) {
      return "No packet has the sequence field";
    }
    parts.push(
      s.withProblems
        ? `${s.withProblems.toLocaleString("en-US")} with problems`
        : "every stream complete and in order",
    );
    for (const [n, one, many] of /** @type {[number, string, string][]} */ ([
      [s.missing, "missing", "missing"],
      [s.duplicates, "duplicate", "duplicates"],
      [s.late, "late", "late"],
      [s.restarts, "restart", "restarts"],
    ])) {
      if (n) {
        parts.push(count(n, one, many));
      }
    }
    if (s.unreadable) {
      parts.push(`${count(s.unreadable, "value", "values")} not a number`);
    }
    if (s.untracked) {
      parts.push(`${count(s.untracked, "message", "messages")} past the stream limit`);
    }
    if (s.more) {
      parts.push(`${count(s.more, "stream", "streams")} not listed`);
    }
    return parts.join(" · ");
  }

  /**
   * A session table's status line: "5 requests · 1 without a response".
   * @param {string} kind
   * @param {Record<string, number>} s the backend's `summary`
   */
  function sessionSummary(kind, s) {
    /** @param {number} n @param {string} one @param {string} many */
    const count = (n, one, many) => `${(n || 0).toLocaleString("en-US")} ${n === 1 ? one : many}`;
    const parts =
      kind === "http_requests"
        ? [count(s.requests, "request", "requests")]
        : kind === "dns_queries"
          ? [count(s.queries, "query", "queries")]
          : [
              count(s.servers, "server", "servers"),
              count(s.connections, "connection", "connections"),
            ];
    if (s.unanswered) {
      parts.push(
        kind === "tls_servers"
          ? `${count(s.unanswered, "handshake", "handshakes")} without a server hello`
          : `${s.unanswered.toLocaleString("en-US")} without a response`,
      );
    }
    if (s.failed) {
      parts.push(`${s.failed.toLocaleString("en-US")} failed`);
    }
    if (s.certificateProblems) {
      parts.push(`${count(s.certificateProblems, "server", "servers")} with a certificate problem`);
    }
    return parts.join(" · ");
  }

  /**
   * The status bar's text for a live capture or a followed file
   * (`capture.follow`): running "Capturing on eth0 · 0:12 · 1.2 KB" /
   * "Following trace.pcap · 0:12 · 1,234 packets", then what it did.
   * @param {{follow?: boolean, file?: string, interfaces: string[], running: boolean,
   *   seconds: number, startedAt: number, bytes: number, packets: number,
   *   dropped?: number | null}} capture
   * @param {number} now seconds since the epoch
   */
  function captureStatusText(capture, now) {
    const running = capture.running;
    const seconds = running ? Math.max(capture.seconds, now - capture.startedAt) : capture.seconds;
    const time = formatDuration(seconds);
    if (capture.follow) {
      const packets = `${capture.packets.toLocaleString("en-US")} ${capture.packets === 1 ? "packet" : "packets"}`;
      return running
        ? `Following ${capture.file} · ${time} · ${packets}`
        : `Followed ${capture.file} for ${time} · ${packets}`;
    }
    const on = capture.interfaces.join(", ");
    if (!running) {
      const dropped = capture.dropped
        ? ` · ${capture.dropped.toLocaleString("en-US")} dropped`
        : "";
      return `Captured on ${on} in ${time}${dropped}`;
    }
    return `Capturing on ${on} · ${time} · ${formatBytes(capture.bytes)}`;
  }

  // ------------------------------------------------------------------ packet-list cells

  const MAC6_RE = /^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$/;

  /**
   * Display-filter name for a Protocol column label: "TLSv1.3" → "tls",
   * "HTTP/JSON" → "http", "DNS" → "dns". null when it can't be a filter name.
   * @param {string} label
   */
  function protocolFilterName(label) {
    const first = label.trim().split(/[/\s]/)[0].toLowerCase();
    if (/^(tls|ssl)v?[\d.]*$/.test(first)) {
      return "tls";
    }
    return /^[a-z][a-z0-9_.-]*$/.test(first) ? first : null;
  }

  /**
   * Filter for a packet-list cell ("Apply as Filter" on the list), or null for
   * columns without one (Time, Info) and values that can't be matched.
   * Source/Destination pick ip/ipv6/eth by the value's form.
   * @param {{id: string, field: string, custom?: boolean}} column @param {string} value
   * @returns {string | null}
   */
  function cellFilter(column, value) {
    const v = (value ?? "").trim();
    if (!v) {
      return null;
    }
    switch (column.id) {
      case "number":
        return NUMBER_RE.test(v) ? `frame.number == ${v}` : null;
      case "length":
        return NUMBER_RE.test(v) ? `frame.len == ${v}` : null;
      case "time":
      case "info":
        return null;
      case "source":
      case "destination": {
        const dir = column.id === "source" ? "src" : "dst";
        if (IPV4_RE.test(v)) {
          return `ip.${dir} == ${v}`;
        }
        if (MAC6_RE.test(v)) {
          return `eth.${dir} == ${v}`;
        }
        return v.includes(":") && IPV6_RE.test(v) ? `ipv6.${dir} == ${v}` : null;
      }
      case "protocol":
        return protocolFilterName(v);
    }
    if (column.custom && column.field) {
      // Several occurrences come comma-separated: match the first.
      return buildFieldFilter({ name: column.field, show: v.split(",")[0].trim() });
    }
    return null;
  }

  /**
   * Flow graph: x positions of an arrow between node columns `from` and `to`
   * (-1 = a node past the limit, drawn in the "other" column after the
   * `nodes` shown). `self`: both ends are the same node.
   * @param {number} from @param {number} to @param {number} nodes
   * @param {{gutter: number, column: number}} layout
   * @returns {{x1: number, x2: number, self: boolean}}
   */
  function flowArrow(from, to, nodes, layout) {
    const x = (/** @type {number} */ i) =>
      layout.gutter + ((i < 0 ? nodes : i) + 0.5) * layout.column;
    return { x1: x(from), x2: x(to), self: from === to };
  }

  /**
   * Where an arrow's label goes (flow graph, VoIP call flow): centred over the
   * arrow when it fits between its ends, else from the arrow's left end
   * towards `right` (a row holds one arrow, so the text can run on), cut to
   * fit; never left of the arrow, where it would cover the time gutter.
   * @param {string} text @param {number} x1 @param {number} x2
   * @param {number} right the drawing's right edge
   * @param {number} char approximate width of one character
   * @param {boolean} [self] an arrow from a node to itself (drawn as a loop)
   * @returns {{x: number, middle: boolean, text: string}}
   */
  function flowLabel(text, x1, x2, right, char, self = false) {
    const span = self ? 0 : Math.abs(x2 - x1) - 12;
    if (text.length * char <= span) {
      return { x: (x1 + x2) / 2, middle: true, text };
    }
    const left = self ? x1 + 28 : Math.min(x1, x2) + 6;
    return { x: left, middle: false, text: truncate(text, Math.floor((right - left - 6) / char)) };
  }

  /**
   * Round axis ticks covering `min`..`max` (for axes that don't start at 0).
   * @param {number} min @param {number} max @param {number} [target]
   * @returns {number[]}
   */
  function niceRange(min, max, target = 4) {
    if (!(max > min)) {
      return niceTicks(max > 0 ? max : 1, target);
    }
    const ticks = niceTicks(max - min, target);
    const step = ticks[1] - ticks[0];
    const start = Math.floor(min / step) * step;
    const out = [];
    for (let v = start; v < max + step / 2; v += step) {
      out.push(Math.round(v * 1e9) / 1e9);
    }
    if (out[out.length - 1] < max) {
      out.push(Math.round((out[out.length - 1] + step) * 1e9) / 1e9);
    }
    return out;
  }

  /** TCP stream graphs (tcp_graph points): index of each field in a point. */
  const TP = { frame: 0, time: 1, dir: 2, seq: 3, len: 4, ack: 5, win: 6, rtt: 7, retrans: 8 };

  /**
   * One TCP stream graph for the data sent in direction `dir` (0 = A→B):
   * - "stevens": sequence number over time, one segment per data packet
   *   (`y`..`y2`), retransmissions flagged;
   * - "throughput": bytes per second over time, a moving average over `window`
   *   seconds (default: a twentieth of the stream's duration, 1 ms to 1 s);
   * - "rtt": round-trip times (ms) of the receiver's ACKs;
   * - "window": the receiver's advertised window (the line) and the bytes in
   *   flight (the dots) over time.
   * @param {any[][]} points @param {0 | 1} dir
   * @param {"stevens" | "throughput" | "rtt" | "window"} kind
   * @param {{window?: number}} [opts]
   * @returns {{points: {x: number, y: number, y2?: number, frame: number, flag?: boolean}[], line?: {x: number, y: number}[], xLabel: string, yLabel: string}}
   */
  function tcpGraphSeries(points, dir, kind, opts = {}) {
    const data = points.filter((p) => p[TP.dir] === dir && p[TP.len] > 0);
    const back = points.filter((p) => p[TP.dir] !== dir);
    const time = "Time (s)";
    if (kind === "stevens") {
      return {
        points: data.map((p) => ({
          x: p[TP.time],
          y: p[TP.seq],
          y2: p[TP.seq] + p[TP.len],
          frame: p[TP.frame],
          flag: !!p[TP.retrans],
        })),
        xLabel: time,
        yLabel: "Sequence number (bytes)",
      };
    }
    if (kind === "throughput") {
      const times = data.map((p) => p[TP.time]);
      const span = times.length ? times[times.length - 1] - times[0] : 0;
      const w = opts.window ?? Math.min(1, Math.max(0.001, span / 20));
      let start = 0;
      let bytes = 0;
      const out = data.map((p, i) => {
        bytes += p[TP.len];
        while (data[start][TP.time] <= p[TP.time] - w && start < i) {
          bytes -= data[start][TP.len];
          start++;
        }
        return { x: p[TP.time], y: bytes / w, frame: p[TP.frame] };
      });
      return {
        points: out,
        line: out,
        xLabel: time,
        yLabel: `Throughput (bytes/s, ${w} s average)`,
      };
    }
    if (kind === "rtt") {
      return {
        points: back
          .filter((p) => typeof p[TP.rtt] === "number")
          .map((p) => ({ x: p[TP.time], y: p[TP.rtt] * 1000, frame: p[TP.frame] })),
        xLabel: time,
        yLabel: "Round-trip time (ms)",
      };
    }
    const line = back.map((p) => ({ x: p[TP.time], y: p[TP.win] }));
    /** @type {{x: number, y: number, frame: number}[]} */
    const flight = [];
    let acked = null;
    let j = 0;
    for (const p of data) {
      while (j < back.length && back[j][TP.time] <= p[TP.time]) {
        acked = Math.max(acked ?? 0, back[j][TP.ack]);
        j++;
      }
      const sent = p[TP.seq] + p[TP.len];
      flight.push({
        x: p[TP.time],
        y: Math.max(0, sent - (acked ?? p[TP.seq])),
        frame: p[TP.frame],
      });
    }
    return { points: flight, line, xLabel: time, yLabel: "Bytes (window: line, in flight: dots)" };
  }

  /**
   * `text` cut to `max` characters with an ellipsis.
   * @param {string} text @param {number} max
   */
  function truncate(text, max) {
    if (max <= 0) {
      return "";
    }
    return text.length <= max ? text : `${text.slice(0, Math.max(0, max - 1))}…`;
  }

  /**
   * Export Objects rows shown for a protocol ("" = all) and a text that must
   * appear (case-insensitively) in the name, host or content type.
   * @template {{protocol: string, name: string, host: string, contentType: string}} T
   * @param {T[]} objects @param {string} protocol @param {string} text
   * @returns {T[]}
   */
  function filterObjects(objects, protocol, text) {
    const needle = text.trim().toLowerCase();
    return objects.filter(
      (o) =>
        (!protocol || o.protocol === protocol) &&
        (!needle || [o.name, o.host, o.contentType].some((v) => v.toLowerCase().includes(needle))),
    );
  }

  /**
   * The address behind a Source/Destination cell that shows a name (name
   * resolution: the row's `addresses`), else null.
   * @param {{id: string}} column @param {{cells: string[], addresses?: string[]} | undefined} row
   * @returns {string | null}
   */
  function cellAddress(column, row) {
    const i = column.id === "source" ? 0 : column.id === "destination" ? 1 : -1;
    const address = i >= 0 ? row?.addresses?.[i] : undefined;
    return address && address !== row?.cells[2 + i] ? address : null;
  }

  /**
   * Visible columns in display order: ids in `layout.order` first, the rest in
   * their natural order; hidden ones left out (at least one always stays).
   * `index` is the column's position in `all` (= its cell index in a row).
   * @template {{id: string}} C
   * @param {C[]} all @param {{order?: string[], hidden?: string[]} | undefined} layout
   * @returns {{column: C, index: number}[]}
   */
  function layoutColumns(all, layout) {
    const order = layout?.order ?? [];
    const hidden = new Set(layout?.hidden ?? []);
    const rank = (/** @type {string} */ id) => {
      const i = order.indexOf(id);
      return i < 0 ? order.length : i;
    };
    const indexed = all.map((column, index) => ({ column, index }));
    const sorted = [...indexed].sort(
      (a, b) => rank(a.column.id) - rank(b.column.id) || a.index - b.index,
    );
    const visible = sorted.filter((c) => !hidden.has(c.column.id));
    return visible.length ? visible : sorted.slice(0, 1);
  }

  /**
   * New display order after dragging column `id` in front of `beforeId`
   * (null: to the end). `current` is the current display order of all ids.
   * @param {string[]} current @param {string} id @param {string | null} beforeId
   */
  function moveColumn(current, id, beforeId) {
    const rest = current.filter((c) => c !== id);
    const at = beforeId === null ? rest.length : rest.indexOf(beforeId);
    rest.splice(at < 0 ? rest.length : at, 0, id);
    return rest;
  }

  // ------------------------------------------------------------------ find / bytes

  /**
   * Hex bytes for Find Packet: "474554", "47 45 54", "47:45:54", "0x47 0x45".
   * Returns lower-case byte pairs, or null when the input isn't hex bytes.
   * (The backend parses the same way; this gives immediate feedback.)
   * @param {string} text
   * @returns {string[] | null}
   */
  function parseHexBytes(text) {
    const tokens = text
      .trim()
      .split(/[\s:.,-]+/)
      .filter(Boolean)
      .map((t) => t.toLowerCase());
    /** @type {string[]} */
    const out = [];
    for (const token of tokens) {
      let t = token.startsWith("0x") ? token.slice(2) : token;
      if (tokens.length > 1 && t.length === 1) {
        t = "0" + t;
      }
      if (!t || t.length % 2 || !/^[0-9a-f]+$/.test(t)) {
        return null;
      }
      for (let i = 0; i < t.length; i += 2) {
        out.push(t.slice(i, i + 2));
      }
    }
    return out.length ? out : null;
  }

  const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  /** @param {Uint8Array} bytes */
  function toBase64(bytes) {
    let out = "";
    for (let i = 0; i < bytes.length; i += 3) {
      const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
      out += BASE64[(n >> 18) & 63] + BASE64[(n >> 12) & 63];
      out += i + 1 < bytes.length ? BASE64[(n >> 6) & 63] : "=";
      out += i + 2 < bytes.length ? BASE64[n & 63] : "=";
    }
    return out;
  }

  /** @typedef {"hexdump" | "hex" | "c" | "escaped" | "base64" | "text"} BytesFormat */

  /**
   * Bytes pane "Copy as…" formats, like Wireshark's: hex dump (offsets + ASCII),
   * hex stream, C array, escaped string, Base64 and printable text (non-printable
   * bytes dropped, line breaks and tabs kept).
   * @param {Uint8Array} bytes @param {BytesFormat} kind @param {number} [offset] first offset of the dump
   */
  function formatBytesAs(bytes, kind, offset = 0) {
    const hex2 = (/** @type {number} */ b) => b.toString(16).padStart(2, "0");
    switch (kind) {
      case "hexdump":
        return hexDump(bytes, offset);
      case "hex":
        return [...bytes].map(hex2).join("");
      case "c": {
        const lines = [];
        for (let i = 0; i < bytes.length; i += 8) {
          lines.push(
            "  " +
              [...bytes.subarray(i, i + 8)].map((b) => `0x${hex2(b)}`).join(", ") +
              (i + 8 < bytes.length ? "," : ""),
          );
        }
        return `static const unsigned char packet_bytes[${bytes.length}] = {\n${lines.join("\n")}\n};`;
      }
      case "escaped":
        return [...bytes].map((b) => `\\x${hex2(b)}`).join("");
      case "base64":
        return toBase64(bytes);
      case "text": {
        let out = "";
        for (let i = 0; i < bytes.length; i++) {
          const b = bytes[i];
          if (b === 0x0d && bytes[i + 1] === 0x0a) {
            continue;
          }
          if (b === 0x0a || b === 0x09 || (b >= 0x20 && b < 0x7f)) {
            out += String.fromCharCode(b);
          }
        }
        return out;
      }
    }
    return "";
  }

  const COLOR_RE = /^#[0-9a-fA-F]{6}$/;

  /**
   * Colors for a packet-list row: the coloring rule its `color` index names,
   * if the row came from the current coloring (`cid`) and both colors are valid.
   * @param {{color?: number, cid?: number} | undefined} row
   * @param {{id: number, rules: {foreground: string, background: string}[]} | null} coloring
   * @returns {{foreground: string, background: string} | null}
   */
  function rowColors(row, coloring) {
    if (!row || !coloring || row.cid !== coloring.id || typeof row.color !== "number") {
      return null;
    }
    const rule = coloring.rules[row.color];
    return rule && COLOR_RE.test(rule.foreground) && COLOR_RE.test(rule.background) ? rule : null;
  }

  /**
   * The color theme kind, from the class VS Code puts on the webview's <body>
   * (vscode-light, vscode-dark, vscode-high-contrast, vscode-high-contrast-light).
   * @param {{contains(name: string): boolean}} classList
   * @returns {"light" | "dark" | "hc-dark" | "hc-light"}
   */
  function themeKind(classList) {
    if (classList.contains("vscode-high-contrast-light")) {
      return "hc-light";
    }
    if (classList.contains("vscode-high-contrast")) {
      return "hc-dark";
    }
    return classList.contains("vscode-dark") ? "dark" : "light";
  }

  /** Relative luminance (WCAG) of a #rrggbb color, 0 (black) to 1 (white). */
  function luminance(/** @type {string} */ hex) {
    const channel = (/** @type {number} */ i) => {
      const c = parseInt(hex.slice(i, i + 2), 16) / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    };
    return 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  }

  /** A #rrggbb color with each channel multiplied by `factor` (< 1 darkens). */
  function scaleColor(/** @type {string} */ hex, /** @type {number} */ factor) {
    let out = "#";
    for (let i = 1; i < 7; i += 2) {
      const c = Math.round(parseInt(hex.slice(i, i + 2), 16) * factor);
      out += Math.min(255, c).toString(16).padStart(2, "0");
    }
    return out;
  }

  /**
   * How a coloring rule is drawn (pcapViewer.coloringStyle) in a theme kind:
   * "full" (the rule's colors), "subtle" (a tint of its background, the theme's
   * text color) or "stripe" (only a stripe). "auto": full in light themes; in
   * dark themes, rules made for light themes (a light background behind darker
   * text, like Wireshark's defaults) become subtle, and rules made for dark
   * backgrounds stay full; a stripe in high contrast. `stripe` is the rule's
   * own color, made visible on the theme's background: its background, except
   * in dark themes when that is dark too (rules made for dark backgrounds carry
   * their color in the text), and deepened in light themes when it is pale.
   * @param {{foreground: string, background: string}} rule
   * @param {"light" | "dark" | "hc-dark" | "hc-light"} kind
   * @param {string} style "auto", "full", "subtle" or "stripe"
   * @returns {{mode: "full" | "subtle" | "stripe", stripe: string}}
   */
  function ruleStyle(rule, kind, style) {
    const dark = kind === "dark" || kind === "hc-dark";
    const bg = luminance(rule.background);
    const fg = luminance(rule.foreground);
    const stripe = dark
      ? bg < 0.1
        ? rule.foreground
        : rule.background
      : bg > 0.5
        ? scaleColor(rule.background, 0.55)
        : rule.background;
    if (style === "full" || style === "subtle" || style === "stripe") {
      return { mode: style, stripe };
    }
    if (kind === "hc-dark" || kind === "hc-light") {
      return { mode: "stripe", stripe };
    }
    return { mode: kind === "dark" && bg > fg && bg > 0.25 ? "subtle" : "full", stripe };
  }

  /**
   * @typedef {object} IndexProgress
   * @property {string} [phase] "catching-up" (a resumed open re-reads the rows it
   *   already shows) or "indexing"
   * @property {number} frames packets indexed (shown) so far
   * @property {number | null} fraction null when it can't be estimated
   * @property {number | null} [resumedAt] rows a resumed open started with
   */

  /**
   * The status text of a streaming open's indexing, e.g. "Indexing… 42% · 420,000 packets".
   * @param {IndexProgress} p
   */
  function indexingLabel(p) {
    if (p.phase === "catching-up" && p.resumedAt) {
      return `Resuming… re-reading packets 1–${p.resumedAt.toLocaleString()} (already shown)`;
    }
    const packets = `${p.frames.toLocaleString()} packets`;
    return typeof p.fraction === "number"
      ? `Indexing… ${Math.round(clampFraction(p.fraction) * 100)}% · ${packets}`
      : `Indexing… ${packets}`;
  }

  /** @param {number} f */
  function clampFraction(f) {
    return Math.min(1, Math.max(0, f));
  }

  /**
   * What the progress bar shows: the most important work running. Each kind is
   * a fraction (0–1), null (running, amount unknown: indeterminate) or undefined
   * (not running). Indexing comes first, then a streaming filter, an export,
   * coloring and any other request that reported progress.
   * @param {{
   *   index?: IndexProgress | null,
   *   filter?: number | null,
   *   exporting?: number | null,
   *   coloring?: number | null,
   *   busy?: number | null,
   * }} work
   * @returns {{visible: boolean, fraction: number | null, secondary: boolean, label: string}}
   */
  function progressView(work) {
    if (work.index) {
      const resuming = work.index.phase === "catching-up";
      return {
        visible: true,
        fraction:
          typeof work.index.fraction === "number" ? clampFraction(work.index.fraction) : null,
        // While re-reading rows already shown: a quieter bar.
        secondary: resuming,
        label: resuming ? "Resuming indexing" : "Indexing packets",
      };
    }
    /** @type {[keyof typeof work, string][]} */
    const kinds = [
      ["filter", "Filtering packets"],
      ["exporting", "Exporting"],
      ["coloring", "Coloring packets"],
      ["busy", "Working"],
    ];
    for (const [kind, label] of kinds) {
      const value = work[kind];
      if (value !== undefined && typeof value !== "object") {
        return { visible: true, fraction: clampFraction(value), secondary: false, label };
      }
      if (value === null) {
        return { visible: true, fraction: null, secondary: false, label };
      }
    }
    return { visible: false, fraction: null, secondary: false, label: "" };
  }

  // ------------------------------------------------------------------ commands menu (☰)

  /** The menu's headings in order (src/commandMenu.ts COMMAND_GROUPS). */
  const COMMAND_GROUP_ORDER = [
    "Filters",
    "Packets",
    "Streams",
    "Statistics",
    "Network Statistics",
    "Service Statistics",
    "Telephony",
    "Export",
    "Capture",
    "Editing",
    "Dissectors",
    "AI",
    "Other",
  ];

  /** The commands run from the menu lately, above the headings. */
  const RECENT_COMMANDS = "Recently Used";
  const MAX_RECENT_COMMANDS = 5;

  /** Each heading's Codicon. @type {Record<string, string>} */
  const COMMAND_GROUP_ICONS = {
    [RECENT_COMMANDS]: "history",
    Filters: "filter",
    Packets: "list-flat",
    Streams: "debug-step-over",
    Statistics: "graph",
    "Network Statistics": "globe",
    "Service Statistics": "server",
    Telephony: "call-outgoing",
    Export: "export",
    Capture: "record",
    Editing: "edit",
    Dissectors: "symbol-namespace",
    AI: "sparkle",
    Other: "ellipsis",
  };

  /**
   * The recently used list after running `id`: it goes first, once, and the
   * list keeps MAX_RECENT_COMMANDS.
   * @param {string[]} recent @param {string} id
   */
  function rememberCommand(recent, id) {
    return [id, ...recent.filter((r) => r !== id)].slice(0, MAX_RECENT_COMMANDS);
  }

  /**
   * @typedef {{id: string, title: string, category: string, group: string,
   *   keys?: {key: string, mac?: string}, requires?: string[]}} MenuCommand
   */

  /**
   * Commands under their headings, in COMMAND_GROUP_ORDER (a group the order
   * doesn't know goes under "Other"); each group keeps the commands' order.
   * Empty groups are left out.
   * @param {MenuCommand[]} commands
   * @returns {{group: string, commands: MenuCommand[]}[]}
   */
  function groupCommands(commands) {
    /** @type {Map<string, MenuCommand[]>} */
    const byGroup = new Map(COMMAND_GROUP_ORDER.map((g) => [g, []]));
    for (const c of commands) {
      byGroup.get(COMMAND_GROUP_ORDER.includes(c.group) ? c.group : "Other")?.push(c);
    }
    return [...byGroup]
      .filter(([, list]) => list.length)
      .map(([group, list]) => ({ group, commands: list }));
  }

  /**
   * The ☰ menu's rows: a heading per group, then the commands of the groups
   * that are open. While searching every group with a match is open and its
   * heading is only a label (`foldable: false`), so results show at once.
   * The recently used commands come first (not while searching), under a
   * heading that is only a label.
   * @param {{group: string, commands: MenuCommand[]}[]} groups
   * @param {ReadonlySet<string>} openGroups @param {boolean} searching
   * @param {MenuCommand[]} [recent]
   */
  function commandMenuRows(groups, openGroups, searching, recent = []) {
    /** @type {({kind: "group", group: string, count: number, open: boolean, foldable: boolean} | {kind: "command", group: string, command: MenuCommand})[]} */
    const rows = [];
    if (!searching && recent.length) {
      rows.push({
        kind: "group",
        group: RECENT_COMMANDS,
        count: recent.length,
        open: true,
        foldable: false,
      });
      for (const command of recent) {
        rows.push({ kind: "command", group: RECENT_COMMANDS, command });
      }
    }
    for (const g of groups) {
      const open = searching || openGroups.has(g.group);
      rows.push({
        kind: "group",
        group: g.group,
        count: g.commands.length,
        open,
        foldable: !searching,
      });
      if (open) {
        for (const command of g.commands) {
          rows.push({ kind: "command", group: g.group, command });
        }
      }
    }
    return rows;
  }

  /**
   * The commands matching typed text: every word must occur (case-insensitive)
   * in the title, the heading or the package.json category.
   * @param {MenuCommand[]} commands @param {string} text
   */
  function filterCommands(commands, text) {
    const words = text.toLowerCase().split(/\s+/).filter(Boolean);
    if (!words.length) {
      return commands;
    }
    return commands.filter((c) => {
      const hay = `${c.title} ${c.group} ${c.category}`.toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }

  const KEY_NAMES = {
    left: "Left",
    right: "Right",
    up: "Up",
    down: "Down",
    escape: "Esc",
    enter: "Enter",
  };
  const MAC_SYMBOLS = { cmd: "⌘", ctrl: "⌃", alt: "⌥", shift: "⇧", meta: "⌘" };
  const MAC_KEYS = { left: "←", right: "→", up: "↑", down: "↓", escape: "⎋", enter: "↩" };
  const PC_MODIFIERS = {
    ctrl: "Ctrl",
    alt: "Alt",
    shift: "Shift",
    cmd: "Win",
    meta: "Win",
    win: "Win",
  };

  /**
   * A package.json key binding as the platform shows it: "Ctrl+Shift+N" or,
   * on macOS (its `mac` binding when there is one), "⌘⇧N". "" without one.
   * @param {{key: string, mac?: string} | undefined} keys @param {boolean} mac
   */
  function formatKeybinding(keys, mac) {
    if (!keys) {
      return "";
    }
    const binding = mac ? keys.mac || keys.key : keys.key;
    return binding
      .split(" ") // (chords: "ctrl+k ctrl+s")
      .map((chord) =>
        chord
          .split("+")
          .map((part) => {
            const p = part.toLowerCase();
            if (mac) {
              return MAC_SYMBOLS[p] ?? MAC_KEYS[p] ?? (p.length === 1 ? p.toUpperCase() : part);
            }
            return PC_MODIFIERS[p] ?? KEY_NAMES[p] ?? (p.length === 1 ? p.toUpperCase() : part);
          })
          .join(mac ? "" : "+"),
      )
      .join(" ");
  }

  /**
   * Keys the viewer handles itself (VS Code has no binding for them), by
   * area, for the shortcuts overlay. "Ctrl" reads "⌘" on macOS: the viewer
   * takes either.
   */
  const VIEWER_KEYS = [
    {
      area: "Packet list",
      keys: [
        ["↑ / ↓", "Previous / next packet"],
        ["Page Up / Page Down", "A page up / down"],
        ["Home / End", "First / last packet"],
        ["Ctrl+Home / Ctrl+End", "First / last packet, from anywhere"],
        ["Shift+↑ / Shift+↓, Shift+click", "Extend the selection"],
        ["Ctrl+click", "Add a packet to the selection, or take it out"],
        ["Ctrl+A", "Select every packet shown"],
        ["Ctrl+C", "Copy the selected rows"],
        ["Esc", "Back to one selected packet"],
        ["Enter / →", "To the packet details"],
      ],
    },
    {
      area: "Packet details",
      keys: [
        ["↑ / ↓", "Previous / next field"],
        ["→ / ←", "Expand / collapse (or to the first child / the parent)"],
        ["Home / End", "First / last field"],
        ["Enter", "Follow a link to another packet, or expand / collapse"],
        ["Space", "Expand / collapse"],
        ["Shift+→", "Expand the field and everything under it"],
        ["Ctrl+→ / Ctrl+←", "Expand / collapse every field"],
        ["← on a protocol", "Back to the packet list"],
      ],
    },
    {
      area: "Find and filter",
      keys: [
        ["Ctrl+F", "Find Packet"],
        ["F3 / Shift+F3", "Next / previous match"],
        ["Enter / Shift+Enter", "In the find box: next / previous match"],
        ["Esc", "Close the find bar"],
        ["Ctrl+Space", "Filter: field and operator completions"],
        ["Tab", "Filter: take the first completion"],
        ["↓ in an empty filter", "Saved and recent filters"],
        ["Alt+↓", "From the filter to the packet list"],
      ],
    },
    { area: "Help", keys: [["?", "This list of shortcuts"]] },
  ];

  /**
   * The basic view's banner: what is missing, and what that leaves out.
   * @param {"python" | "tshark"} missing
   * @returns {string}
   */
  function basicViewText(missing) {
    const what =
      missing === "python"
        ? "Python 3.12 or newer wasn't found"
        : "Wireshark's tshark wasn't found";
    return (
      `Basic view: ${what}, so PCAP Lens read this capture itself. Filters work on the ` +
      "common fields (Ctrl+Space lists them); sorting, statistics, streams and full " +
      "protocol details need tshark: set it up, then Reload."
    );
  }

  /**
   * The shortcuts overlay's sections: the viewer's own keys, then every
   * command with a key binding (the ☰ menu's list, `{title, keys}`), by title.
   * @param {{title: string, keys?: {key: string, mac?: string}}[]} commands
   * @param {boolean} mac
   * @returns {{area: string, keys: [string, string][]}[]}
   */
  function shortcutSections(commands, mac) {
    /** @param {string} text */
    const forMac = (text) => (mac ? text.replace(/Ctrl\+/g, "⌘") : text);
    const own = VIEWER_KEYS.map((s) => ({
      area: s.area,
      keys: s.keys.map(([k, action]) => /** @type {[string, string]} */ ([forMac(k), action])),
    }));
    const bound = commands
      .filter((c) => c.keys)
      .map((c) => /** @type {[string, string]} */ ([formatKeybinding(c.keys, mac), c.title]))
      .sort((a, b) => a[1].localeCompare(b[1]));
    return bound.length ? [...own, { area: "Commands", keys: bound }] : own;
  }

  /** Why a requirement isn't met (lib.commandUnavailable). */
  const REQUIREMENT_REASONS = {
    ai: "AI help isn't available (it needs GitHub Copilot, and pcapViewer.ai.enabled)",
    selection: "Select a packet first",
    marks: "No packets are marked",
    filter: "No display filter is applied",
    capturing: "No capture is running",
    colorized: "No conversation is colorized",
    ignored: "No packets are ignored",
  };

  /**
   * Why a command can't run now (its first requirement that isn't met), or
   * null when it can. The menu shows such entries disabled with the reason.
   * @param {MenuCommand} command
   * @param {{selected: boolean, marks: number, filter: boolean, capturing: boolean, ai: boolean, colorized?: number, ignored?: number}} ctx
   * @returns {string | null}
   */
  function commandUnavailable(command, ctx) {
    for (const need of command.requires ?? []) {
      const met =
        need === "selection"
          ? ctx.selected
          : need === "marks"
            ? ctx.marks > 0
            : need === "filter"
              ? ctx.filter
              : need === "capturing"
                ? ctx.capturing
                : need === "ai"
                  ? ctx.ai
                  : need === "colorized"
                    ? (ctx.colorized ?? 0) > 0
                    : need === "ignored"
                      ? (ctx.ignored ?? 0) > 0
                      : true;
      if (!met) {
        return REQUIREMENT_REASONS[need] ?? "Not available now";
      }
    }
    return null;
  }

  // ------------------------------------------------------------------ VoIP

  /**
   * A call's sequence diagram: the endpoints (columns, in order of first
   * appearance) and one row per signalling message (SIP, H.323, MGCP, IAX2)
   * and per media stream of the call (at the stream's start), in time order.
   * A row's `from`/`to` are column indexes; media rows carry `stream` (index
   * into `streams`) instead of a frame.
   * @param {{messages: [number, number, string, string, string][], streams: number[]}} call
   * @param {{src: string, dst: string, start: number, payload: string, packets: number, lost: number, iax2?: number}[]} streams
   * @returns {{nodes: string[], rows: {time: number, from: number, to: number, label: string, frame?: number, stream?: number}[]}}
   */
  function callFlow(call, streams) {
    /** @type {string[]} */
    const nodes = [];
    const node = (/** @type {string} */ addr) => {
      let i = nodes.indexOf(addr);
      if (i < 0) {
        i = nodes.push(addr) - 1;
      }
      return i;
    };
    /** @type {{time: number, from: number, to: number, label: string, frame?: number, stream?: number}[]} */
    const rows = call.messages.map(([frame, time, src, dst, label]) => ({
      time,
      from: node(src),
      to: node(dst),
      label,
      frame,
    }));
    for (const i of call.streams) {
      const s = streams[i];
      if (s) {
        rows.push({
          time: s.start,
          from: node(s.src),
          to: node(s.dst),
          label: `${s.iax2 === undefined ? "RTP" : "IAX2 voice"} ${rtpStreamLabel(s)}`,
          stream: i,
        });
      }
    }
    rows.sort((a, b) => a.time - b.time);
    return { nodes, rows };
  }

  /**
   * "g711U · 49 packets · 1 lost (2.0%)".
   * @param {{payload: string, packets: number, lost: number, lostPercent?: number}} s
   */
  function rtpStreamLabel(s) {
    const lost =
      s.lost > 0
        ? ` · ${s.lost.toLocaleString()} lost (${(s.lostPercent ?? 0).toFixed(1)}%)`
        : s.lost < 0
          ? ` · ${(-s.lost).toLocaleString()} duplicated`
          : "";
    return `${s.payload} · ${s.packets.toLocaleString()} packets${lost}`;
  }

  /** rtp_stream point fields (voip.POINT_FIELDS). */
  const RP = {
    frame: 0,
    time: 1,
    seq: 2,
    delta: 3,
    jitter: 4,
    skew: 5,
    marker: 6,
    status: 7,
    gap: 8,
  };

  /**
   * The packets of an analysed RTP stream that are worth a look: sequence
   * gaps, late or duplicated packets and payload type changes.
   * @param {any[][]} points
   * @returns {{frame: number, text: string}[]}
   */
  function rtpProblems(points) {
    /** @type {{frame: number, text: string}[]} */
    const out = [];
    for (const p of points) {
      const frame = p[RP.frame];
      const seq = p[RP.seq];
      switch (p[RP.status]) {
        case 1: {
          const n = p[RP.gap];
          out.push({ frame, text: `${n} packet${n === 1 ? "" : "s"} lost before seq ${seq}` });
          break;
        }
        case 2:
          out.push({ frame, text: `Seq ${seq} out of order or duplicated` });
          break;
        case 3:
          out.push({ frame, text: `Payload type changed at seq ${seq}` });
          break;
      }
    }
    return out;
  }

  /**
   * "4.40 (Best)": an E-model estimate (voip.emodel), or "" without one.
   * @param {{mos: number, rating: string} | null | undefined} q
   */
  function mosLabel(q) {
    return q ? `${q.mos.toFixed(2)} (${q.rating})` : "";
  }

  /**
   * A call's timings and how it ended, for the line above its flow: "Dialled
   * 2002" (MGCP), "rang after 0.300 s", "answered after 1.500 s", "lasted
   * 0:02", "final response 486 Busy Here" (SIP), "ended by the callee
   * (10.0.0.2)", "Reason: Q.850 cause 16: Normal call clearing".
   * @param {{ringing?: number | null, setup: number | null, duration: number | null,
   *   final?: string, endedBy?: string | null, caller: string, callee: string,
   *   reasons?: string[], dialed?: string}} call
   * @returns {string[]}
   */
  function callFacts(call) {
    const facts = [];
    if (call.dialed) {
      facts.push(`dialled ${call.dialed}`);
    }
    if (call.ringing !== null && call.ringing !== undefined) {
      facts.push(`rang after ${call.ringing.toFixed(3)} s`);
    }
    facts.push(call.setup === null ? "not answered" : `answered after ${call.setup.toFixed(3)} s`);
    if (call.duration !== null) {
      facts.push(`lasted ${formatDuration(call.duration)}`);
    }
    if (call.final) {
      facts.push(`final response ${call.final}`);
    }
    if (call.endedBy) {
      const who = call.endedBy === "caller" ? call.caller : call.callee;
      facts.push(`ended by the ${call.endedBy} (${who})`);
    }
    for (const reason of call.reasons ?? []) {
      facts.push(`Reason: ${reason}`);
    }
    if (facts.length) {
      facts[0] = facts[0][0].toUpperCase() + facts[0].slice(1);
    }
    return facts;
  }

  /**
   * The line on a call's quality: "MOS 4.23 (High, R 85.9) for 10.0.0.1:40000
   * → 10.0.0.2:50000, the call's worst stream; G.711".
   * @param {{mos: number, r: number, rating: string, codec: string, assumed: boolean,
   *   stream: number} | null} q
   * @param {{src: string, srcPort: number, dst: string, dstPort: number}[]} streams
   */
  function callQualityText(q, streams) {
    if (!q) {
      return "No media to rate.";
    }
    const s = streams[q.stream];
    const where = s
      ? ` for ${s.src}:${s.srcPort} → ${s.dst}:${s.dstPort}, the call's worst stream`
      : "";
    const codec = q.assumed ? "codec not known to the E-model: rated as G.711" : q.codec;
    return `MOS ${q.mos.toFixed(2)} (${q.rating}, R ${q.r.toFixed(1)})${where}; ${codec}`;
  }

  /**
   * "4 · RFC 4733 from 10.0.1.1, 80 ms".
   * @param {{digit: string, method: string, src: string, duration: number | null}} d
   */
  function dtmfLabel(d) {
    const ms = d.duration === null || d.duration === undefined ? "" : `, ${d.duration} ms`;
    return `${d.digit} · ${d.method} from ${d.src}${ms}`;
  }

  /**
   * The SVG path of one channel's waveform: the peaks (0-1000, voip.peaks) as
   * a filled envelope around the middle of a row ``height`` high at ``top``,
   * ``width`` wide.
   * @param {number[]} peaks @param {number} width @param {number} height @param {number} [top]
   */
  function waveformPath(peaks, width, height, top = 0) {
    const mid = top + height / 2;
    const n = peaks.length;
    if (!n) {
      return `M0,${mid}H${width}`;
    }
    const half = height / 2 - 1;
    const x = (/** @type {number} */ i) => ((i + 0.5) * width) / n;
    const y = (/** @type {number} */ v) => Math.max(0.5, (Math.min(v, 1000) / 1000) * half);
    const fmt = (/** @type {number} */ v) => Number(v.toFixed(2));
    let d = `M0,${mid}`;
    for (let i = 0; i < n; i++) {
      d += `L${fmt(x(i))},${fmt(mid - y(peaks[i]))}`;
    }
    d += `L${width},${mid}`;
    for (let i = n - 1; i >= 0; i--) {
      d += `L${fmt(x(i))},${fmt(mid + y(peaks[i]))}`;
    }
    return `${d}Z`;
  }

  /**
   * What the receiver's RTCP reports said about a stream: "RTCP from
   * 10.0.1.7 (1 report): 10.2% lost (at most 10.2%), 2 lost in all, jitter up
   * to 5 ms, round trip 41 ms".
   * @param {{reports: number, from: string, fractionLost: number, maxFractionLost: number,
   *   cumulativeLost: number, maxJitter: number, rtt: number | null} | null | undefined} r
   */
  function rtcpLabel(r) {
    if (!r) {
      return "No RTCP reports about this stream.";
    }
    const reports = `${r.reports} report${r.reports === 1 ? "" : "s"}`;
    const rtt = r.rtt === null || r.rtt === undefined ? "" : `, round trip ${r.rtt} ms`;
    return (
      `RTCP from ${r.from} (${reports}): ${r.fractionLost}% lost (at most ` +
      `${r.maxFractionLost}%), ${r.cumulativeLost} lost in all, jitter up to ` +
      `${Number(r.maxJitter.toFixed(3))} ms${rtt}`
    );
  }

  // ------------------------------------------------------------------ replay to service

  /**
   * A port typed in the Replay panel: the number, or null unless it is a
   * whole number from 1 to 65535.
   * @param {string} text
   */
  function replayPort(text) {
    const t = String(text).trim();
    if (!/^\d{1,5}$/.test(t)) {
      return null;
    }
    const n = Number(t);
    return n >= 1 && n <= 65535 ? n : null;
  }

  /**
   * Why a destination typed in the Replay panel can't be used, or "" (the
   * backend checks that it resolves, and that it is local).
   * @param {string} ip @param {string} port
   */
  function replayDestinationProblem(ip, port) {
    const host = String(ip).trim();
    if (!host) {
      return "Enter an IP address or host name";
    }
    if (/\s/.test(host)) {
      return "An IP address or host name has no spaces";
    }
    return replayPort(port) === null ? "Enter a port between 1 and 65535" : "";
  }

  /**
   * The destinations a preset gives the recorded targets: its entry for the
   * same key, else its one entry with the same protocol and port (another
   * capture of the same delivery, recorded with another server address).
   * @param {{targets: Record<string, {ip: string, port: number}>}} preset
   * @param {{key: string, proto: string, port: number}[]} targets
   * @returns {Record<string, {ip: string, port: number}>}
   */
  function presetDestinations(preset, targets) {
    /** @type {Map<string, {ip: string, port: number}[]>} */
    const byPort = new Map();
    for (const [key, dest] of Object.entries(preset.targets)) {
      const m = /^(tcp|udp) .*:(\d+)$/.exec(key);
      if (m) {
        const k = `${m[1]} ${m[2]}`;
        byPort.set(k, [...(byPort.get(k) ?? []), dest]);
      }
    }
    /** @type {Record<string, {ip: string, port: number}>} */
    const out = {};
    for (const t of targets) {
      const same = preset.targets[t.key];
      const samePort = byPort.get(`${t.proto} ${t.port}`) ?? [];
      const dest = same ?? (samePort.length === 1 ? samePort[0] : undefined);
      if (dest) {
        out[t.key] = { ip: dest.ip, port: dest.port };
      }
    }
    return out;
  }

  /**
   * The loop part of a replay's status ("loop 2 of 3", "loop 4" until stopped), or "".
   * @param {number | undefined} loop @param {number} loops (0: until stopped)
   */
  function replayLoop(loop, loops) {
    if (!loop) {
      return "";
    }
    return loops === 0 ? `loop ${loop}` : loops > 1 ? `loop ${loop} of ${loops}` : "";
  }

  /**
   * The status line while a replay runs.
   * @param {{fraction?: number | null, loop?: number, sent?: number, received?: number, open?: number,
   *   capture?: {index: number, count: number, name: string} | null}} p
   * @param {number} loops (0: until stopped)
   */
  function replayStatusText(p, loops) {
    const parts = [
      p.fraction === null || p.fraction === undefined
        ? "Replaying…"
        : `Replaying… ${Math.round(p.fraction * 100)}%`,
    ];
    if (p.capture) {
      parts.push(`${p.capture.name} (${p.capture.index} of ${p.capture.count})`);
    }
    const loop = replayLoop(p.loop, loops);
    if (loop) {
      parts.push(loop);
    }
    parts.push(`${formatBytes(p.sent ?? 0)} sent`, `${formatBytes(p.received ?? 0)} received`);
    const open = p.open ?? 0;
    parts.push(`${open} ${open === 1 ? "connection" : "connections"} open`);
    return parts.join(" · ");
  }

  /**
   * The viewer's status bar item while a replay runs: "Replaying to 2 targets
   * · 0:12 · 4.7 KB sent" (and the loop when there are several).
   * @param {{targets: number, sent: number, seconds: number, loop: number, loops: number}} r
   */
  function replayStatusLabel(r) {
    const parts = [
      `Replaying to ${r.targets} ${r.targets === 1 ? "target" : "targets"}`,
      formatDuration(r.seconds),
    ];
    const loop = replayLoop(r.loop, r.loops);
    if (loop) {
      parts.push(loop);
    }
    parts.push(`${formatBytes(r.sent)} sent`);
    return parts.join(" · ");
  }

  /**
   * What happened to one target's traffic, in a few words.
   * @param {{connections: number, opened: number, refused: number, reset: number, datagrams: number, errorCount: number, lost?: number}} s
   * @param {string} proto
   */
  function replayOutcome(s, proto) {
    const parts = [];
    if (proto === "udp") {
      parts.push(`${s.datagrams.toLocaleString()} ${s.datagrams === 1 ? "datagram" : "datagrams"}`);
      if (s.lost) {
        parts.push(`${s.lost.toLocaleString()} lost on purpose`);
      }
    } else {
      parts.push(`${s.opened.toLocaleString()} of ${s.connections.toLocaleString()} opened`);
    }
    if (s.refused) {
      parts.push(`${s.refused.toLocaleString()} refused`);
    }
    if (s.reset) {
      parts.push(`${s.reset.toLocaleString()} reset`);
    }
    const others = s.errorCount - s.refused - s.reset;
    if (others > 0) {
      parts.push(`${others.toLocaleString()} ${others === 1 ? "error" : "errors"}`);
    }
    return parts.join(", ");
  }

  /**
   * The sentence that sums a replay up.
   * @param {{stopped: boolean, seconds: number, loops: number, sources?: {name: string}[],
   *   targets: {bytes: number, dropped: number, errorCount: number, lost?: number}[]}} r
   * @param {number} loops the loops asked for (0: until stopped)
   */
  function replaySummary(r, loops) {
    const sent = r.targets.reduce((n, t) => n + t.bytes, 0);
    const dropped = r.targets.reduce((n, t) => n + t.dropped, 0);
    const lost = r.targets.reduce((n, t) => n + (t.lost ?? 0), 0);
    const errors = r.targets.reduce((n, t) => n + t.errorCount, 0);
    const time = r.seconds < 60 ? `${r.seconds.toFixed(1)} s` : formatDuration(r.seconds);
    let text = r.stopped ? `Stopped after ${time}` : `Done in ${time}`;
    const captures = r.sources?.length ?? 1;
    const of = captures > 1 ? ` of ${captures} captures` : "";
    if (loops === 0) {
      text += ` (${r.loops} ${r.loops === 1 ? "loop" : "loops"}${of})`;
    } else if (loops > 1) {
      text += ` (${r.loops} of ${loops} loops${of})`;
    } else if (of) {
      text += ` (${captures} captures)`;
    }
    text += `: ${formatBytes(sent)} sent`;
    if (dropped) {
      text += `, ${formatBytes(dropped)} not delivered`;
    }
    if (lost) {
      text += `, ${lost.toLocaleString()} ${lost === 1 ? "datagram" : "datagrams"} lost on purpose`;
    }
    text += errors
      ? `, ${errors.toLocaleString()} ${errors === 1 ? "error" : "errors"} (see the log).`
      : ", no errors.";
    return text;
  }

  const api = {
    captureStatusText,
    SESSION_KINDS,
    sessionSummary,
    COMMAND_GROUP_ORDER,
    COMMAND_GROUP_ICONS,
    RECENT_COMMANDS,
    rememberCommand,
    groupCommands,
    commandMenuRows,
    filterCommands,
    formatKeybinding,
    commandUnavailable,
    callFlow,
    rtpStreamLabel,
    rtpProblems,
    mosLabel,
    callFacts,
    callQualityText,
    dtmfLabel,
    waveformPath,
    rtcpLabel,
    RP,
    indexingLabel,
    progressView,
    MAX_SCROLL_HEIGHT,
    computeWindow,
    scrollTopForIndex,
    densityRowHeight,
    bytesLayout,
    fitColumnWidths,
    fitBytesPerRow,
    byteGroupEnds,
    sequenceSummary,
    filterSegments,
    filterErrorText,
    filterAnnouncement,
    gotoMiss,
    findMissText,
    PANE_LAYOUTS,
    paneLayout,
    splitterOrientations,
    pagesForRange,
    LruMap,
    quoteFilterString,
    buildFieldFilter,
    prefsProtocol,
    DIAGRAM_BITS,
    expertStatus,
    relatedKind,
    conversationFilters,
    followOptions,
    filterChoices,
    comparePackets,
    relatedFrames,
    decodeBytes,
    compressionFormat,
    imageMime,
    bytesAs,
    logTicks,
    ioSeries,
    bitPattern,
    packetDiagram,
    combineFilter,
    findNodeForByte,
    nodeKey,
    TREE_EXPAND_SLICE,
    TREE_EXPAND_MAX,
    parentNodes,
    subtreeKeys,
    topLevelOf,
    completionContext,
    valueSuggestions,
    treeFieldValues,
    operatorSuggestions,
    applyCompletion,
    friendlyType,
    acceptedColumns,
    bytesToAscii,
    shortcutSections,
    basicViewText,
    overviewBox,
    overviewIndexAt,
    fieldStatus,
    emptyState,
    filterHintItems,
    builderOperators,
    filterLiteral,
    builderTerm,
    decodeStream,
    cArray,
    bytesToBase64,
    yamlPeers,
    yamlSegment,
    hexDump,
    streamFilter,
    findRanges,
    findTreeMatch,
    formatCell,
    VIRTUAL_TABLE_ROWS,
    tableWindow,
    columnChars,
    filterButtonTitle,
    searchRows,
    endAddress,
    groupConversations,
    sortGrouped,
    activityBars,
    activityLabel,
    bodyKind,
    charsetOf,
    decodeBody,
    prettyBody,
    prettyJson,
    prettyMarkup,
    prettyForm,
    sortRows,
    tableToCsv,
    hexRowParts,
    geoPoints,
    rowsToText,
    niceTicks,
    hexToBytes,
    asciiChar,
    formatOffset,
    formatBytes,
    formatDuration,
    formatInterval,
    formatBitRate,
    timelineFilter,
    timelinePeak,
    overviewTiles,
    rowColors,
    themeKind,
    luminance,
    ruleStyle,
    protocolFilterName,
    cellFilter,
    cellAddress,
    filterObjects,
    flowArrow,
    flowLabel,
    niceRange,
    tcpGraphSeries,
    truncate,
    layoutColumns,
    moveColumn,
    parseHexBytes,
    toBase64,
    formatBytesAs,
    replayPort,
    replayDestinationProblem,
    presetDestinations,
    replayStatusText,
    replayStatusLabel,
    replayOutcome,
    replaySummary,
  };

  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.PcapLib = api;
  }
})(typeof window !== "undefined" ? window : globalThis);
