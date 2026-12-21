import * as assert from "node:assert/strict";
import * as path from "node:path";
import {
  audioFileName,
  COLORIZE_PALETTE,
  colorizeConversation,
  MAX_TEMPORARY_RULES,
  DEFAULT_NAME_RESOLUTION,
  nameResolutionLabel,
  parseCommentBackup,
  safeFileName,
  normalizeNameResolution,
  sameNameResolution,
  captureStem,
  coloringRulesSetting,
  configTargetFor,
  editableColoringRules,
  exportFileName,
  isColor,
  looksLikeKeyLog,
  normalizeColoringRules,
  normalizeColumns,
  normalizeBytesLayout,
  normalizePaneLayout,
  normalizePanelPlacement,
  prependColoringRule,
  filterOutExpr,
  normalizeSavedFilters,
  normalizeFilterButtons,
  moveFilterButton,
  MAX_FILTER_BUTTONS,
  pushHistory,
  resolveLuaScripts,
  applyLuaChoice,
  luaLabel,
  resolveSettingPath,
  upsertSavedFilter,
  withTlsKeyLog,
} from "../../../src/settingsModel";

suite("settingsModel", () => {
  test("normalizeColumns accepts strings and objects, drops junk", () => {
    assert.deepEqual(
      normalizeColumns([
        "tcp.stream",
        { field: "http.host", title: "Host" },
        { field: "-X" },
        42,
        "tcp.stream",
        { title: "x" },
      ]),
      [
        { field: "tcp.stream", title: "tcp.stream" },
        { field: "http.host", title: "Host" },
      ],
    );
    assert.deepEqual(normalizeColumns("nope"), []);
  });

  test("resolveLuaScripts merges explicit scripts and folder contents", () => {
    const base = path.resolve("/work");
    const res = resolveLuaScripts(
      ["a.lua", path.resolve("/abs/b.lua"), "a.lua"],
      "dissectors",
      base,
      (dir) => {
        assert.equal(dir, path.join(base, "dissectors"));
        return ["z.lua", "readme.md", "c.LUA"];
      },
    );
    assert.deepEqual(res.scripts, [
      path.join(base, "a.lua"),
      path.resolve("/abs/b.lua"),
      path.join(base, "dissectors", "c.LUA"),
      path.join(base, "dissectors", "z.lua"),
    ]);
    assert.deepEqual(res.warnings, []);
  });

  test("resolveLuaScripts reports unreadable folders", () => {
    const res = resolveLuaScripts([], "/missing", undefined, () => {
      throw new Error("ENOENT");
    });
    assert.equal(res.scripts.length, 0);
    assert.match(res.warnings[0], /ENOENT/);
  });

  test("applyLuaChoice: all configured scripts unless a choice was made", () => {
    const a = path.resolve("/d/a.lua");
    const b = path.resolve("/d/b.lua");
    const gone = path.resolve("/old/x.lua");
    assert.deepEqual(applyLuaChoice([a, b], undefined), { scripts: [a, b], missing: [] });
    assert.deepEqual(applyLuaChoice([a, b], []), { scripts: [], missing: [] }, "none");
    // Configured order wins; a chosen script that isn't configured any more is left out.
    assert.deepEqual(applyLuaChoice([a, b], [b, gone, a]), { scripts: [a, b], missing: [gone] });
    assert.deepEqual(applyLuaChoice([a, b], [path.resolve("/d/./b.lua")]).scripts, [b]);
  });

  test("luaLabel: the status-bar text for the Lua dissectors in effect", () => {
    const [a, b, c] = ["/d/a.lua", "/d/b.lua", "/d/c.lua"].map((f) => path.resolve(f));
    assert.equal(luaLabel([], [], false), "", "nothing configured: no label");
    assert.equal(luaLabel([a], [a], false), "Lua: a.lua");
    assert.equal(luaLabel([a, b, c], [a, b, c], false), "Lua: all 3");
    assert.equal(luaLabel([a, b], [a, b, c], true), "Lua: a.lua, b.lua");
    assert.equal(luaLabel([a, b, c], [a, b, c], true), "Lua: 3 of 3");
    assert.equal(luaLabel([], [a, b], true), "Lua: none");
  });

  test("pushHistory de-duplicates and caps", () => {
    assert.deepEqual(pushHistory(["a", "b"], " b "), ["b", "a"]);
    assert.deepEqual(pushHistory(["a"], "  "), ["a"]);
    assert.deepEqual(pushHistory(["a", "b", "c"], "d", 3), ["d", "a", "b"]);
  });

  test("normalizeFilterButtons keeps labelled filters in order, comments optional", () => {
    assert.deepEqual(
      normalizeFilterButtons([
        { label: " DNS errors ", filter: " dns.flags.rcode != 0 ", comment: " Failed lookups " },
        { label: "Web", filter: "http", comment: "  " },
        { label: "Web", filter: "tls" }, // labels may repeat
        { label: "", filter: "x" },
        { label: "No filter", filter: "" },
        { label: 1, filter: "x" },
        "http",
        null,
      ]),
      [
        { label: "DNS errors", filter: "dns.flags.rcode != 0", comment: "Failed lookups" },
        { label: "Web", filter: "http" },
        { label: "Web", filter: "tls" },
      ],
    );
    assert.deepEqual(normalizeFilterButtons({ label: "x", filter: "y" }), []);
    const many = Array.from({ length: MAX_FILTER_BUTTONS + 5 }, (_, i) => ({
      label: `b${i}`,
      filter: "frame",
    }));
    assert.equal(normalizeFilterButtons(many).length, MAX_FILTER_BUTTONS);
  });

  test("moveFilterButton moves one place, clamped, on a copy", () => {
    const list = ["a", "b", "c"].map((label) => ({ label, filter: label }));
    const labels = (l: { label: string }[]) => l.map((b) => b.label).join("");
    assert.equal(labels(moveFilterButton(list, 0, 1)), "bac");
    assert.equal(labels(moveFilterButton(list, 2, -1)), "acb");
    assert.equal(labels(moveFilterButton(list, 0, -1)), "abc");
    assert.equal(labels(moveFilterButton(list, 2, 5)), "abc");
    assert.equal(labels(moveFilterButton(list, 7, 1)), "abc");
    assert.equal(labels(list), "abc", "the original is untouched");
  });

  test("normalizeSavedFilters keeps valid, uniquely named entries", () => {
    assert.deepEqual(
      normalizeSavedFilters([
        { name: " Web ", filter: " http || tls " },
        { name: "Web", filter: "dns" },
        { name: "", filter: "x" },
        { name: "No filter" },
        "http",
        null,
      ]),
      [{ name: "Web", filter: "http || tls" }],
    );
    assert.deepEqual(normalizeSavedFilters({}), []);
  });

  test("upsertSavedFilter replaces by name and keeps order", () => {
    const list = [
      { name: "A", filter: "a" },
      { name: "B", filter: "b" },
    ];
    assert.deepEqual(upsertSavedFilter(list, { name: "A", filter: "aa" }), [
      { name: "A", filter: "aa" },
      { name: "B", filter: "b" },
    ]);
    assert.deepEqual(
      upsertSavedFilter(list, { name: "C", filter: "c" }).map((f) => f.name),
      ["A", "B", "C"],
    );
    assert.equal(list[0].filter, "a"); // not mutated
  });

  test("normalizePanelPlacement: beside or below, beside otherwise", () => {
    assert.equal(normalizePanelPlacement("below"), "below");
    assert.equal(normalizePanelPlacement("bottom"), "beside");
    assert.equal(normalizePanelPlacement(undefined), "beside");
  });

  test("normalizeBytesLayout: rows of 4–64 bytes or fitted, groups narrower than a row", () => {
    // 0 (the default): as many as fit, the group kept for the webview.
    assert.deepEqual(normalizeBytesLayout({}), { perRow: 0, group: 8, wrap: true });
    assert.deepEqual(normalizeBytesLayout({ perRow: 0, group: 16 }), {
      perRow: 0,
      group: 16,
      wrap: true,
    });
    assert.deepEqual(normalizeBytesLayout({ perRow: 32, group: 4, wrap: false }), {
      perRow: 32,
      group: 4,
      wrap: false,
    });
    assert.deepEqual(normalizeBytesLayout({ perRow: 8, group: 8 }), {
      perRow: 8,
      group: 0,
      wrap: true,
    });
    for (const perRow of [3, 65, 12.5, "16", -1]) {
      assert.equal(normalizeBytesLayout({ perRow }).perRow, 0, String(perRow));
    }
    assert.equal(normalizeBytesLayout({ group: 0 }).group, 0);
    assert.equal(normalizeBytesLayout({ group: -1 }).group, 8);
  });

  test("normalizePaneLayout keeps the three layouts and falls back to below", () => {
    assert.equal(normalizePaneLayout("beside"), "beside");
    assert.equal(normalizePaneLayout("stacked"), "stacked");
    assert.equal(normalizePaneLayout("left"), "below");
    assert.equal(normalizePaneLayout(undefined), "below");
  });

  test("configTargetFor writes where the setting is defined for the scope", () => {
    assert.equal(
      configTargetFor({ workspaceFolderValue: ["a"], workspaceValue: ["b"] }, true),
      "workspaceFolder",
    );
    assert.equal(
      configTargetFor({ workspaceFolderValue: ["a"], workspaceValue: ["b"] }, false),
      "workspace",
    );
    assert.equal(configTargetFor({ workspaceValue: [] }, true), "workspace");
    assert.equal(configTargetFor({}, true), "global");
    assert.equal(configTargetFor(undefined, false), "global");
  });

  test("normalizeColoringRules keeps enabled rules with a filter, in order", () => {
    const rules = normalizeColoringRules([
      { name: "HTTP", filter: " http ", foreground: "#000000", background: "#e4ffc7" },
      { name: "Off", filter: "tcp", enabled: false },
      { name: "No filter", filter: "  " },
      "udp",
      { filter: "dns" },
    ]);
    assert.deepEqual(rules, [
      { name: "HTTP", filter: "http", foreground: "#000000", background: "#e4ffc7" },
      { name: "dns", filter: "dns", foreground: "#000000", background: "#ffffff" },
    ]);
    assert.deepEqual(normalizeColoringRules({}), []);
    assert.equal(
      normalizeColoringRules(
        Array.from({ length: 300 }, (_, i) => ({ filter: `frame.number == ${i}` })),
      ).length,
      255,
    );
  });

  test("colorizeConversation: newest first, a free palette color each, ten at most", () => {
    let rules = colorizeConversation([], "tcp.stream eq 0");
    assert.deepEqual(rules, [
      {
        name: "Conversation: tcp.stream eq 0",
        filter: "tcp.stream eq 0",
        foreground: "#12272e",
        background: COLORIZE_PALETTE[0].background,
        temporary: true,
      },
    ]);
    rules = colorizeConversation(rules, "udp.stream eq 1");
    assert.deepEqual(
      rules.map((r) => [r.filter, r.background]),
      [
        ["udp.stream eq 1", COLORIZE_PALETTE[1].background],
        ["tcp.stream eq 0", COLORIZE_PALETTE[0].background],
      ],
    );
    // Again: moves to the top in another color.
    rules = colorizeConversation(rules, "tcp.stream eq 0");
    assert.deepEqual(
      rules.map((r) => [r.filter, r.background]),
      [
        ["tcp.stream eq 0", COLORIZE_PALETTE[2].background],
        ["udp.stream eq 1", COLORIZE_PALETTE[1].background],
      ],
    );
    for (let i = 0; i < 12; i++) {
      rules = colorizeConversation(rules, `ip.addr == 10.0.0.${i}`);
    }
    assert.equal(rules.length, MAX_TEMPORARY_RULES);
    assert.equal(rules[0].filter, "ip.addr == 10.0.0.11");
    assert.equal(new Set(rules.map((r) => r.background)).size, MAX_TEMPORARY_RULES);
  });

  test("filterOutExpr: the stream left out, within the filter applied", () => {
    assert.equal(filterOutExpr("", "tcp.stream eq 3"), "!(tcp.stream eq 3)");
    assert.equal(filterOutExpr("  http ", "tcp.stream eq 3"), "(http) && !(tcp.stream eq 3)");
    // Filtered to that stream already: leaving it out of itself would show nothing.
    assert.equal(filterOutExpr("tcp.stream eq 3", "tcp.stream eq 3"), "!(tcp.stream eq 3)");
  });

  test("prependColoringRule puts the new rule first and keeps raw entries", () => {
    const rule = {
      name: "x",
      filter: "ip.addr == 10.0.0.1",
      foreground: "#12272e",
      background: "#ffc0c0",
    };
    const existing = [{ name: "Off", filter: "tcp", enabled: false }];
    assert.deepEqual(prependColoringRule(existing, rule), [rule, existing[0]]);
    assert.deepEqual(prependColoringRule(undefined, rule), [rule]);
    assert.ok(COLORIZE_PALETTE.every((c) => isColor(c.background)));
    assert.ok(!isColor("red") && isColor("#A0b0C0"));
  });

  test("exportFileName suggests a file next to the capture", () => {
    assert.equal(
      exportFileName(path.join("dir", "trace.pcapng"), "filtered", "pcapng"),
      path.join("dir", "trace-filtered.pcapng"),
    );
    assert.equal(
      exportFileName(path.join("dir", "a.b.pcap"), "frame4", "bin"),
      path.join("dir", "a.b-frame4.bin"),
    );
    // Compression suffixes go too: the export is never compressed.
    assert.equal(
      exportFileName(path.join("dir", "trace.pcap.gz"), "filtered", "pcapng"),
      path.join("dir", "trace-filtered.pcapng"),
    );
    assert.equal(
      exportFileName(path.join("dir", "trace.pcapng.zst"), "packets", "csv"),
      path.join("dir", "trace-packets.csv"),
    );
  });

  test("audioFileName names a stream's audio next to the capture", () => {
    const v4 = { src: "10.0.0.1", srcPort: 40000, dst: "10.0.0.2", dstPort: 50000, ssrc: "0x11" };
    assert.equal(
      audioFileName(path.join("dir", "call.pcapng"), v4, "wav"),
      path.join("dir", "call-10.0.0.1_40000-10.0.0.2_50000-0x11.wav"),
    );
    const v6 = { src: "2001:db8::1", srcPort: 5004, dst: "::1", dstPort: 5006, ssrc: "0xab" };
    assert.equal(
      audioFileName(path.join("dir", "call.pcap.gz"), v6, "raw"),
      path.join("dir", "call-2001-db8--1_5004---1_5006-0xab.raw"),
    );
  });

  test("captureStem drops compression and format extensions", () => {
    const cases: [string, string][] = [
      ["trace.pcap", "trace"],
      ["trace.pcap.gz", "trace"],
      ["TRACE.PCAPNG.ZST", "TRACE"],
      ["trace.pcap.lz4", "trace"],
      ["trace.pcap1", "trace"],
      ["capture.1", "capture"],
      ["hci.btsnoop", "hci"],
      ["my.trace.snoop", "my.trace"],
      ["archive.gz", "archive"],
      ["noext", "noext"],
    ];
    for (const [name, stem] of cases) {
      assert.equal(captureStem(path.join("dir", name)), stem, name);
    }
  });

  test("TLS key log: resolved path, merged into the preferences", () => {
    const base = path.resolve("ws");
    assert.equal(resolveSettingPath("keys/ssl.log", base), path.join(base, "keys", "ssl.log"));
    assert.equal(resolveSettingPath("  ", base), undefined);
    const prefs = { "tcp.desegment_tcp_streams": false, "tls.keylog_file": "/old.log" };
    assert.deepEqual(withTlsKeyLog(prefs, "/new.log"), {
      "tcp.desegment_tcp_streams": false,
      "tls.keylog_file": "/new.log",
    });
    assert.deepEqual(
      withTlsKeyLog(prefs, ""),
      prefs,
      "without the setting, prefs stay as they are",
    );
  });

  test("looksLikeKeyLog", () => {
    const random = `CLIENT_RANDOM ${"ab".repeat(32)} ${"cd".repeat(48)}`;
    const tls13 = `CLIENT_TRAFFIC_SECRET_0 ${"ab".repeat(32)} ${"ef".repeat(32)}`;
    assert.equal(looksLikeKeyLog(`# TLS secrets log file\n${random}\n`), true);
    assert.equal(
      looksLikeKeyLog(
        `${tls13}\r\nSERVER_HANDSHAKE_TRAFFIC_SECRET ${"12".repeat(32)} ${"34".repeat(32)}\r\n`,
      ),
      true,
    );
    assert.equal(looksLikeKeyLog(""), true, "a fresh SSLKEYLOGFILE is empty");
    assert.equal(looksLikeKeyLog(`${random}\nCLIENT_RAN`), true, "the last line may be cut short");
    assert.equal(looksLikeKeyLog("hello world\n"), false);
    assert.equal(looksLikeKeyLog("# only comments\n"), false);
    assert.equal(looksLikeKeyLog(`${random}\n-----BEGIN PRIVATE KEY-----\n`), false);
  });

  test("coloring rules for the editor, and back", () => {
    const raw = [
      { name: "DNS", filter: " dns ", foreground: "#12272E", background: "#c8e2ff" },
      { filter: "arp", enabled: false },
      "junk",
      { name: "Bad colors", filter: "icmp", foreground: "red", background: "#12" },
    ];
    const rules = editableColoringRules(raw);
    assert.deepEqual(rules, [
      { name: "DNS", filter: "dns", foreground: "#12272e", background: "#c8e2ff", enabled: true },
      { name: "", filter: "arp", foreground: "#000000", background: "#ffffff", enabled: false },
      {
        name: "Bad colors",
        filter: "icmp",
        foreground: "#000000",
        background: "#ffffff",
        enabled: true,
      },
    ]);
    assert.deepEqual(coloringRulesSetting(rules), [
      { name: "DNS", filter: "dns", foreground: "#12272e", background: "#c8e2ff" },
      { name: "arp", filter: "arp", foreground: "#000000", background: "#ffffff", enabled: false },
      { name: "Bad colors", filter: "icmp", foreground: "#000000", background: "#ffffff" },
    ]);
    assert.deepEqual(editableColoringRules("nope"), []);
  });
});

suite("settingsModel: name resolution", () => {
  test("reads the switches, keeping defaults for missing or invalid values", () => {
    const values: Record<string, unknown> = { network: true, transport: "yes", external: false };
    const n = normalizeNameResolution((key) => values[key]);
    assert.deepEqual(n, {
      mac: true,
      network: true,
      capturedDns: true,
      transport: false,
      external: false,
    });
    assert.deepEqual(
      normalizeNameResolution(() => undefined),
      DEFAULT_NAME_RESOLUTION,
    );
    assert.ok(sameNameResolution(n, { ...n }));
    assert.ok(!sameNameResolution(n, DEFAULT_NAME_RESOLUTION));
  });

  test("labels the status bar link", () => {
    assert.equal(nameResolutionLabel(DEFAULT_NAME_RESOLUTION), "Names: MAC");
    const all = { mac: true, network: true, capturedDns: true, transport: true, external: true };
    assert.equal(nameResolutionLabel(all), "Names: MAC, network (capture, DNS server), ports");
    assert.equal(
      nameResolutionLabel({ ...all, capturedDns: false, external: false, mac: false }),
      "Names: network, ports",
    );
    assert.equal(
      nameResolutionLabel({ ...all, mac: false, network: false, transport: false }),
      "Names: off",
    );
  });
});

suite("settingsModel: object file names", () => {
  test("safeFileName makes capture-derived names safe to suggest", () => {
    assert.equal(safeFileName("logo.png"), "logo.png");
    assert.equal(safeFileName("../../etc/passwd"), ".._.._etc_passwd");
    assert.equal(safeFileName('a:b*c?"d<e>|f\x01'), "a_b_c__d_e__f_");
    assert.equal(safeFileName("nul.txt"), "_nul.txt");
    assert.equal(safeFileName(" .. "), "object");
    assert.equal(safeFileName("x".repeat(300)).length, 200);
  });
});

suite("settingsModel: packet comment backups", () => {
  test("parseCommentBackup restores unsaved edits, deletions included", () => {
    const edits = parseCommentBackup('{"3": "a comment", "7": null, "x": "no", "0": "no", "9": 5}');
    assert.deepEqual(
      [...edits],
      [
        [3, "a comment"],
        [7, ""],
      ],
    );
    assert.equal(parseCommentBackup("null").size, 0);
    assert.throws(() => parseCommentBackup("{not json"));
  });
});
