/**
 * Smoke test inside a real VS Code instance: open a fixture capture with the
 * custom editor and check that the backend indexed it and answers requests.
 */
import * as assert from "node:assert/strict";
import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import * as vscode from "vscode";
import type { PcapViewerApi } from "../../../src/extension";
import { FOLLOW_COMMANDS } from "../../../src/panels/followPanel";
import type { PluginsResult } from "../../../src/plugins";

const FIXTURES = path.resolve(__dirname, "../../../../test/fixtures");

/**
 * Remove a test folder. On Windows a capture closed a moment ago can still be
 * held open by the backend or a tshark it is stopping (EPERM/EBUSY, seen on
 * CI), so retry for a few seconds as rmSync can.
 */
function removeDir(dir: string): void {
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 250 });
}

async function waitFor<T>(fn: () => T | undefined, timeoutMs = 30_000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const value = fn();
    if (value !== undefined) {
      return value;
    }
    if (Date.now() - start > timeoutMs) {
      throw new Error("timed out waiting for condition");
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

/** The open result once indexing is done (a streaming open first reports the rows published so far). */
const indexed = (s: { openInfo?: { indexing?: boolean } }): boolean =>
  !!s.openInfo && !s.openInfo.indexing;

async function waitForAsync<T>(fn: () => Promise<T | undefined>, timeoutMs = 30_000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const value = await fn();
    if (value !== undefined) {
      return value;
    }
    if (Date.now() - start > timeoutMs) {
      throw new Error("timed out waiting for condition");
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

suite("PCAP Lens smoke test", () => {
  test("opens a capture and the backend responds", async function () {
    // The first open pays for every cold start (the webview, Python, the
    // backend, tshark's first run): close to 30 s on a slow Windows runner.
    this.timeout(120_000);
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    assert.ok(ext, "extension is installed");
    const api = (await ext.activate()) as PcapViewerApi;

    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");

    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath),
    );
    const info = await waitFor(() => (indexed(session) ? session.openInfo : undefined), 90_000);
    assert.equal(info.frames, 11);

    // The Recent Captures view lists it, with its packet count; its commands exist.
    const recent = await waitFor(() => api.recent.list().find((e) => e.path === uri.fsPath));
    assert.equal(recent.frames, 11);
    await vscode.commands.executeCommand("pcapViewer.showRecentCaptures");
    assert.ok(
      (await vscode.commands.getCommands(true)).includes("pcapViewer.recentCaptures.clear"),
    );

    const backend = session.backend;
    assert.ok(backend?.running);
    const page = await backend.request<{ rows: { number: number }[] }>("list_packets", {
      offset: 0,
      limit: 5,
    });
    assert.equal(page.rows.length, 5);
    const detail = await backend.request<{ tree: unknown[] }>("packet_detail", { number: 4 });
    assert.ok(detail.tree.length > 0);

    // The default coloring rules are applied in the background after open.
    const colored = await waitForAsync(async () => {
      const rows = await backend.request<{ rows: { color?: number }[]; coloringId: number }>(
        "list_packets",
        { offset: 0, limit: 11 },
      );
      return rows.coloringId > 0 ? rows : undefined;
    });
    assert.ok(
      colored.rows.every((r) => typeof r.color === "number"),
      "every packet of http.pcap matches a default rule",
    );

    // Colorize Conversation: a temporary rule ahead of the configured ones, until reset.
    const colorsNow = async (after: number) =>
      waitForAsync(async () => {
        const res = await backend.request<{ rows: { color?: number }[]; coloringId: number }>(
          "list_packets",
          { offset: 0, limit: 11 },
        );
        return res.coloringId > after ? res : undefined;
      });
    await session.colorizeConversation("frame.number == 4");
    const conversation = await colorsNow(colored.coloringId);
    assert.deepEqual(
      conversation.rows.map((r) => r.color),
      colored.rows.map((r, i) => (i === 3 ? 0 : (r.color ?? 0) + 1)),
    );
    assert.ok(session.resetColorization());
    const reset = await colorsNow(conversation.coloringId);
    assert.deepEqual(
      reset.rows.map((r) => r.color),
      colored.rows.map((r) => r.color),
    );
    assert.equal(session.resetColorization(), false, "nothing left to reset");

    const commands = await vscode.commands.getCommands(true);
    for (const id of [
      "pcapViewer.reloadDissectors",
      "pcapViewer.newLuaDissector",
      "pcapViewer.openDissectorsFolder",
      "pcapViewer.decodeAs",
      "pcapViewer.manageDecodeAs",
      "pcapViewer.exportFiltered",
      "pcapViewer.exportPacketList",
      "pcapViewer.exportPacketBytes",
      "pcapViewer.colorizeWithFilter",
      "pcapViewer.toggleColoring",
      "pcapViewer.resetColorization",
      ...Object.values(FOLLOW_COMMANDS),
      "pcapViewer.manageColoringRules",
      "pcapViewer.suggestFilter",
      "pcapViewer.find",
      "pcapViewer.findNext",
      "pcapViewer.findPrevious",
      "pcapViewer.goBack",
      "pcapViewer.goForward",
      "pcapViewer.nextInConversation",
      "pcapViewer.previousInConversation",
      "pcapViewer.firstPacket",
      "pcapViewer.lastPacket",
      "pcapViewer.toggleMark",
      "pcapViewer.nextMark",
      "pcapViewer.previousMark",
      "pcapViewer.unmarkAll",
      "pcapViewer.toggleIgnore",
      "pcapViewer.unignoreAll",
      "pcapViewer.comparePackets",
      "pcapViewer.showPacketInNewWindow",
      "pcapViewer.fileFormat",
      "pcapViewer.openInWireshark",
      "pcapViewer.exportPdus",
      "pcapViewer.captureToFiles",
      "pcapViewer.captureReport",
      "pcapViewer.exportMarked",
      "pcapViewer.exportSelected",
      "pcapViewer.selectAll",
      "pcapViewer.askAboutPackets",
      "pcapViewer.summarizeCapture",
      "pcapViewer.askAboutAnomaly",
      "pcapViewer.checkEnvironment",
      "pcapViewer.openSample",
      "pcapViewer.openWalkthrough",
      "pcapViewer.clearIndexCache",
      "pcapViewer.setTlsKeyLogFile",
      "pcapViewer.exportDissections",
      "pcapViewer.mergeCaptures",
      "pcapViewer.exportObjects",
      "pcapViewer.replay",
      "pcapViewer.showPlugins",
      "pcapViewer.protocolPreferences",
      "pcapViewer.openBerRecords",
      "pcapViewer.nameResolution",
      "pcapViewer.editPacketComment",
      "pcapViewer.deletePacketComment",
      "pcapViewer.deleteAllPacketComments",
      "pcapViewer.statistics.flowGraph",
      "pcapViewer.statistics.tcpStreamGraph",
      "pcapViewer.statistics.voipCalls",
      "pcapViewer.statistics.sip",
      "pcapViewer.toggleTimeReference",
      "pcapViewer.timeFormat",
    ]) {
      assert.ok(commands.includes(id), `${id} is registered`);
    }

    // Follow stream and statistics panels talk to the same backend.
    await vscode.commands.executeCommand("pcapViewer.followTcpStream", 4);
    const follow = await waitFor(() => [...api.panels.FollowPanel.panels][0]?.current);
    assert.equal(follow.stream, 0);
    assert.deepEqual(follow.bytes, [90, 491]);
    // Back to the capture from the panel beside it: in its own column, not
    // opened a second time in the panel's (which left the first one empty).
    const captureColumns = () =>
      vscode.window.tabGroups.all.flatMap((g) =>
        g.tabs
          .filter(
            (t) => t.input instanceof vscode.TabInputCustom && t.input.uri.fsPath === uri.fsPath,
          )
          .map(() => g.viewColumn),
      );
    const column = captureColumns();
    assert.equal(column.length, 1);
    session.reveal();
    await waitFor(() => {
      const input = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
      return input instanceof vscode.TabInputCustom && input.uri.fsPath === uri.fsPath
        ? true
        : undefined;
    });
    assert.deepEqual(captureColumns(), column);
    await vscode.commands.executeCommand("pcapViewer.statistics.conversations");
    const stats = await waitFor(() =>
      api.panels.StatsPanel.all.find((p) => p.kind === "conversations" && p.session === session),
    );
    // Its rows' activity over time comes after the table (stats_activity).
    const charts = await waitFor(() => stats.lastActivity);
    assert.ok(
      charts.rows.length >= 1 && charts.rows.every((r) => Array.isArray(r)),
      "every conversation of http.pcap gets a chart",
    );
    // The sequence check with fields from a command: its panel opens on this capture.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.statistics.sequences", {
      key: ["tcp.stream"],
      seq: "tcp.seq",
    });
    const sequences = await waitFor(() =>
      api.panels.StatsPanel.all.find((p) => p.kind === "sequences" && p.session === session),
    );
    sequences.panel.dispose();

    // Export Objects lists what the capture carried (tshark's --export-objects).
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.exportObjects");
    const objects = await waitFor(
      () => api.panels.ObjectsPanel.all.find((p) => p.session === session)?.objects,
    );
    assert.deepEqual(
      objects.map((o) => [o.name, o.frame]),
      [["index.html", 7]],
    );

    // HTTP Exchange: the request and its response, headers and bodies.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.httpExchange", {
      request: 4,
      response: 7,
      label: "GET /index.html",
    });
    const http = await waitFor(
      () => api.panels.HttpPanel.all.find((p) => p.session === session)?.exchange,
    );
    assert.equal(http.request?.line, "GET /index.html HTTP/1.1");
    assert.match(http.response?.line ?? "", /^HTTP\/1\.1 200/);
    assert.ok((http.response?.bodySize ?? 0) > 0, "the page's body");
    api.panels.HttpPanel.all.find((p) => p.session === session)?.panel.dispose();

    // Replay to Service: the recorded server end, replayed into a local server.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.replay");
    const replay = await waitFor(() =>
      api.panels.ReplayPanel.all.find((p) => p.session === session && p.targets),
    );
    assert.deepEqual(
      replay.targets?.map((t) => [t.key, t.connections, t.protocol]),
      [["tcp 93.184.216.34:80", 1, "HTTP"]],
    );
    const received: Buffer[] = [];
    const service = net.createServer((sock) => sock.on("data", (d) => received.push(d)));
    await new Promise<void>((resolve) => service.listen(0, "127.0.0.1", resolve));
    try {
      const port = (service.address() as net.AddressInfo).port;
      await replay.start(
        { "tcp 93.184.216.34:80": { ip: "127.0.0.1", port } },
        { speed: 0, loops: 1, scope: "all" },
      );
      assert.equal(replay.result?.stopped, false);
      assert.match(
        Buffer.concat(received).toString("latin1"),
        /^GET \/index\.html HTTP\/1\.1\r\nHost: example\.com\r\n/,
      );
      // Save Results… as text and as JSON (by the name's extension).
      const out = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-results-"));
      try {
        await replay.saveResults(vscode.Uri.file(path.join(out, "run.txt")));
        const text = fs.readFileSync(path.join(out, "run.txt"), "utf8");
        assert.match(text, /^PCAP Lens replay results\n/);
        assert.match(
          text,
          new RegExp(
            `tcp 93\\.184\\.216\\.34:80 → 127\\.0\\.0\\.1:${port}: 1 of 1 connection opened`,
          ),
        );
        await replay.saveResults(vscode.Uri.file(path.join(out, "run.json")));
        const json = JSON.parse(fs.readFileSync(path.join(out, "run.json"), "utf8"));
        assert.equal(json.format, "pcap-lens-replay-results");
        assert.equal(json.targets[0].opened, 1);
        assert.ok(json.log.length > 0);
        // Copy Command Line…: the setup it saves, replayed without VS Code by the
        // launcher in the backend copy (pcap-lens-replay.py).
        received.length = 0;
        const copied = await replay.copyCommandLine(
          {
            includeOpen: true,
            openAt: 0,
            captures: [],
            targets: { "tcp 93.184.216.34:80": { ip: "127.0.0.1", port, enabled: true } },
            options: { speed: 0, loops: 1, scope: "all", order: "sequence", jitter: 0, loss: 0 },
          },
          vscode.Uri.file(path.join(out, "setup.json")),
        );
        assert.ok(copied);
        assert.match(copied.text, /pcap-lens-replay\.py["']? --setup /);
        const [python, ...args] = copied.argv;
        const summary = await new Promise<string>((resolve, reject) =>
          execFile(python, args, { timeout: 60_000 }, (err, stdout, stderr) =>
            err ? reject(new Error(`${err.message}\n${stderr}`)) : resolve(stdout),
          ),
        );
        assert.match(summary, /^Done after /);
        assert.match(
          Buffer.concat(received).toString("latin1"),
          /^GET \/index\.html HTTP\/1\.1\r\n/,
        );
      } finally {
        removeDir(out);
      }
    } finally {
      service.close();
    }

    // With a second capture focused, focusing the first capture's panel must
    // make the first capture the target of capture commands again.
    const other = vscode.Uri.file(path.join(FIXTURES, "dns.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", other, "pcapViewer.editor");
    await waitFor(() =>
      api.provider.activeSession?.uri.fsPath === other.fsPath ? true : undefined,
    );
    stats.panel.reveal(undefined, false);
    await waitFor(() => (api.provider.activeSession === session ? true : undefined));

    // Closing the editor must stop the backend process (and close its panels).
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (backend.running ? undefined : true), 10_000);
  });

  test("exports: packets by scope and format, the packet list, dissections and bytes", async function () {
    this.timeout(120_000);
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath),
    );
    await waitFor(() => (indexed(session) ? true : undefined), 90_000);
    const backend = session.backend!;
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-export-"));
    type Result = { packets?: number; bytes?: number; path: string } | undefined;
    const run = async (command: string, args: object): Promise<Result> => {
      session.reveal();
      return vscode.commands.executeCommand<Result>(`pcapViewer.${command}`, args);
    };
    const PCAPNG = "0a0d0d0a";
    const PCAP = "d4c3b2a1";
    const magic = (file: string) => fs.readFileSync(file).subarray(0, 4).toString("hex");
    try {
      // All packets, then the displayed ones once a filter is applied.
      const all = path.join(out, "all.pcapng");
      assert.equal(
        (await run("exportFiltered", { scope: "all", format: "pcapng", dest: all }))?.packets,
        11,
      );
      assert.equal(magic(all), PCAPNG);
      await vscode.commands.executeCommand("pcapViewer.applyFilter", "http");
      await waitFor(() => (session.currentFilter === "http" ? true : undefined));
      const shown = path.join(out, "http.pcap");
      assert.equal(
        (await run("exportFiltered", { scope: "displayed", format: "pcap", dest: shown }))?.packets,
        2,
      );
      assert.equal(magic(shown), PCAP);
      // The packet list (CSV) has the displayed rows: frames 4 and 7.
      const csv = path.join(out, "list.csv");
      assert.equal((await run("exportPacketList", { format: "csv", dest: csv }))?.packets, 2);
      const lines = fs.readFileSync(csv, "utf8").trim().split(/\r?\n/);
      assert.equal(lines.length, 3, "a header and two rows");
      assert.match(lines[1], /^"?4"?,/);
      assert.match(lines[2], /^"?7"?,/);

      // Selected packets (the viewer reports its selection to the session; a
      // selection is always within the view, so the filter goes first: the
      // packet list keeps the view's rows).
      await vscode.commands.executeCommand("pcapViewer.clearFilter");
      await waitFor(() => (session.currentFilter === "" ? true : undefined));
      session.selectedFrames = [1, 2, 3];
      session.selectedFrame = 3;
      assert.equal(
        (await run("exportSelected", { format: "pcapng", dest: path.join(out, "sel.pcapng") }))
          ?.packets,
        3,
      );
      assert.equal(
        (
          await run("exportFiltered", {
            scope: "selected",
            format: "pcapng",
            dest: path.join(out, "sel2.pcapng"),
          })
        )?.packets,
        3,
      );
      const json = path.join(out, "sel.json");
      await run("exportPacketList", { scope: "selected", format: "json", dest: json });
      assert.deepEqual(
        (JSON.parse(fs.readFileSync(json, "utf8")) as { number: number }[]).map((r) => r.number),
        [1, 2, 3],
      );

      // Marked packets (marked in the backend; the viewer reports the count).
      await backend.request("mark_packets", { frames: [5, 9], mark: true });
      session.markedCount = 2;
      assert.equal(
        (await run("exportMarked", { format: "pcap", dest: path.join(out, "marked.pcap") }))
          ?.packets,
        2,
      );

      // Dissections in each format: text with hex dumps, PDML, JSON.
      const text = path.join(out, "all.txt");
      await run("exportDissections", { scope: "all", format: "text", bytes: true, dest: text });
      const dissected = fs.readFileSync(text, "utf8");
      assert.match(dissected, /^Frame 1: /m);
      assert.match(dissected, /^Frame 11: /m);
      assert.match(dissected, /^0000 {2}[0-9a-f]{2} /m, "hex dumps");
      const pdml = path.join(out, "marked.pdml");
      await run("exportDissections", { scope: "marked", format: "pdml", dest: pdml });
      assert.equal((fs.readFileSync(pdml, "utf8").match(/<packet>/g) ?? []).length, 2);
      const dissJson = path.join(out, "sel-dissections.json");
      await run("exportDissections", {
        scope: "selected",
        format: "json",
        bytes: false,
        dest: dissJson,
      });
      assert.equal((JSON.parse(fs.readFileSync(dissJson, "utf8")) as unknown[]).length, 3);

      // One packet's bytes; a source it hasn't is refused.
      const bin = path.join(out, "frame4.bin");
      const bytes = await run("exportPacketBytes", { frame: 4, source: 0, dest: bin });
      assert.ok(bytes?.bytes && bytes.bytes > 0);
      assert.equal(fs.statSync(bin).size, bytes.bytes);
      assert.equal(await run("exportPacketBytes", { frame: 4, source: 9, dest: bin }), undefined);
      // An unknown scope is refused, not guessed.
      assert.equal(
        await run("exportFiltered", {
          scope: "everything",
          format: "pcap",
          dest: path.join(out, "x.pcap"),
        }),
        undefined,
      );
      assert.equal(fs.existsSync(path.join(out, "x.pcap")), false);
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      removeDir(out);
    }
  });

  test("saved filters, columns, coloring, the TLS key log and merging, from their commands", async function () {
    this.timeout(120_000);
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const cfg = () => vscode.workspace.getConfiguration("pcapViewer");
    const keys = [
      "savedFilters",
      "filterButtons",
      "columns",
      "coloringRules",
      "colorize",
      "tlsKeyLogFile",
    ];
    const before = new Map(keys.map((k) => [k, cfg().inspect(k)?.globalValue]));
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const out = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-settings-"));
    const run = <T>(command: string, ...args: unknown[]) => {
      session.reveal();
      return vscode.commands.executeCommand<T>(`pcapViewer.${command}`, ...args);
    };
    try {
      // Save Filter with a name; an invalid filter isn't saved.
      const saved = await run<{ name: string } | undefined>("saveFilter", {
        filter: "tcp.port == 80",
        name: "Smoke web",
      });
      assert.equal(saved?.name, "Smoke web");
      assert.ok(
        cfg()
          .get<{ name: string; filter: string }[]>("savedFilters")
          ?.some((f) => f.name === "Smoke web" && f.filter === "tcp.port == 80"),
      );
      assert.equal(await run("saveFilter", { filter: "tcp.port ==", name: "Broken" }), undefined);
      assert.ok(
        !cfg()
          .get<{ name: string }[]>("savedFilters")
          ?.some((f) => f.name === "Broken"),
      );

      // Add Filter Button with its label and comment; an invalid filter isn't added.
      const button = await run<{ label: string; comment?: string } | undefined>("addFilterButton", {
        filter: "dns",
        label: "DNS",
        comment: "Name lookups",
      });
      assert.deepEqual(button, { label: "DNS", filter: "dns", comment: "Name lookups" });
      assert.ok(
        cfg()
          .get<{ label: string; filter: string }[]>("filterButtons")
          ?.some((b) => b.label === "DNS" && b.filter === "dns"),
      );
      assert.equal(await run("addFilterButton", { filter: "dns ==", label: "Broken" }), undefined);

      // Apply as Column: the field joins the columns once.
      await run("manageColumns", "http.host");
      await run("manageColumns", "http.host");
      assert.equal(
        cfg()
          .get<{ field: string }[]>("columns")
          ?.filter((c) => c.field === "http.host").length,
        1,
      );

      // Colorize with Filter: a rule on top, so the HTTP packets (4 and 7) take it.
      const rule = await run<{ name: string } | undefined>("colorizeWithFilter", {
        filter: "http",
        color: "Teal",
        name: "Smoke HTTP",
      });
      assert.equal(rule?.name, "Smoke HTTP");
      assert.equal(cfg().get<{ name: string }[]>("coloringRules")?.[0]?.name, "Smoke HTTP");
      await waitForAsync(async () => {
        const res = await session.backend?.request<{ rows: { number: number; color?: number }[] }>(
          "list_packets",
          { offset: 0, limit: 11 },
        );
        const first = res?.rows.filter((r) => r.color === 0).map((r) => r.number);
        return first?.join() === "4,7" ? true : undefined;
      });
      assert.equal(
        await run("colorizeWithFilter", { filter: "dns", color: "Plaid", name: "x" }),
        undefined,
        "an unknown color is refused",
      );
      // Toggle Packet Coloring writes the setting both ways.
      await run("toggleColoring");
      assert.equal(cfg().get("colorize"), false);
      await run("toggleColoring");
      assert.equal(cfg().get("colorize"), true);

      // Set TLS Key Log File: the capture reloads with it; a file that isn't one
      // is refused; clearing reloads without it.
      const keylog = path.join(out, "keys.log");
      fs.writeFileSync(keylog, `CLIENT_RANDOM ${"a".repeat(64)} ${"b".repeat(96)}\n`);
      await run("setTlsKeyLogFile", { file: keylog });
      await waitFor(() => (session.keyLogFile === keylog && indexed(session) ? true : undefined));
      const notKeys = path.join(out, "notes.txt");
      fs.writeFileSync(notKeys, "hello\n");
      await run("setTlsKeyLogFile", { file: notKeys });
      assert.equal(cfg().get("tlsKeyLogFile"), keylog);
      await run("setTlsKeyLogFile", { clear: true });
      await waitFor(() => (session.keyLogFile === "" && indexed(session) ? true : undefined));

      // Merge Captures by timestamp into a new file, which opens.
      const merged = path.join(out, "merged.pcapng");
      const dest = await run<string | undefined>(
        "mergeCaptures",
        [uri.fsPath, path.join(FIXTURES, "dns.pcap")],
        { dest: merged, append: false },
      );
      // (Through a Uri, as the command's own path is: Windows lower-cases the drive.)
      const mergedPath = vscode.Uri.file(merged).fsPath;
      assert.equal(dest, mergedPath);
      const mergedSession = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === mergedPath && indexed(s)),
      );
      assert.equal(mergedSession.openInfo?.frames, 11 + 6);
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      for (const [key, value] of before) {
        await cfg().update(key, value, vscode.ConfigurationTarget.Global);
      }
      removeDir(out);
    }
  });

  test("packet comments: an edit makes the capture dirty, undo and save work", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    // A copy: saving writes the comments into the file.
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-"));
    const file = path.join(dir, "comments.pcapng");
    fs.copyFileSync(path.join(FIXTURES, "comments.pcapng"), file);
    const uri = vscode.Uri.file(file);
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const comment = async (frame: number): Promise<string | undefined> => {
      const res = await session.backend?.request<{ comments: Record<string, string> }>(
        "packet_comments",
        { frames: [frame] },
      );
      return res?.comments[String(frame)];
    };
    assert.equal(await comment(2), "SYN-ACK from the server");
    const dirty = () => vscode.window.tabGroups.activeTabGroup.activeTab?.isDirty;
    assert.equal(dirty(), false);

    session.editComments(new Map([[1, "from the smoke test"]]), "Edit Packet Comment");
    await waitFor(() => (dirty() ? true : undefined));
    await waitForAsync(async () =>
      (await comment(1)) === "from the smoke test" ? true : undefined,
    );
    await vscode.commands.executeCommand("undo");
    await waitFor(() => (dirty() === false ? true : undefined));
    await waitForAsync(async () => ((await comment(1)) === undefined ? true : undefined));

    session.editComments(new Map([[1, "saved"]]), "Edit Packet Comment");
    await waitFor(() => (dirty() ? true : undefined));
    await vscode.commands.executeCommand("workbench.action.files.save");
    await waitFor(() => (dirty() === false ? true : undefined));
    assert.equal(await comment(1), "saved", "now in the file");
    assert.ok(fs.readFileSync(file).includes(Buffer.from("saved")), "written");

    // The flow graph and TCP stream graph panels talk to the same backend.
    await vscode.commands.executeCommand("pcapViewer.statistics.flowGraph");
    const flow = await waitFor(
      () => api.panels.FlowGraphPanel.all.find((p) => p.session === session)?.firstPage,
    );
    assert.equal(flow.total, 11);
    assert.deepEqual(flow.nodes, ["192.168.1.10", "93.184.216.34"]);
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.statistics.tcpStreamGraph", 4);
    const graph = await waitFor(
      () => api.panels.TcpGraphPanel.all.find((p) => p.session === session)?.current,
    );
    assert.equal(graph.stream, 0);
    assert.equal(graph.points.length, 11);
    // The overview counts the whole capture in one pass.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.statistics.overview");
    const overview = await waitFor(
      () => api.panels.OverviewPanel.all.find((p) => p.session === session)?.current,
    );
    assert.equal(overview.packets, session.openInfo?.frames);
    assert.ok((overview.http as { requests: number }).requests >= 1);
    // Compare Packets: a small capture, so both details are two-pass.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.comparePackets", { frames: [4, 7] });
    const compared = await waitFor(
      () => api.panels.ComparePanel.all.find((p) => p.session === session)?.current,
    );
    assert.deepEqual(
      compared.map((p) => [p.number, p.twoPass]),
      [
        [4, true],
        [7, true],
      ],
    );
    // Firewall ACL Rules: from packet 4's addresses and ports (the HTTP request).
    session.reveal();
    const rules = await vscode.commands.executeCommand<{ kind: string; rule: string }[]>(
      "pcapViewer.firewallRules",
      { frame: 4, product: "iptables" },
    );
    assert.ok(
      rules?.some((r) =>
        r.rule.endsWith("--source 192.168.1.10/32 --destination-port 80 --jump DROP"),
      ),
      JSON.stringify(rules),
    );
    // Open in Wireshark: the capture, the selected packet and a filter, with
    // Wireshark wherever the setting says (CI has no Wireshark app to start).
    session.reveal();
    const config = vscode.workspace.getConfiguration("pcapViewer");
    await config.update("wiresharkPath", process.execPath, vscode.ConfigurationTarget.Global);
    try {
      const launch = await vscode.commands.executeCommand<{ program: string; args: string[] }>(
        "pcapViewer.openInWireshark",
        { frame: 4, filter: "http", dryRun: true },
      );
      assert.equal(launch?.program, process.execPath);
      assert.deepEqual(launch?.args, ["-r", session.uri.fsPath, "-Y", "http", "-g", "4"]);
    } finally {
      await config.update("wiresharkPath", undefined, vscode.ConfigurationTarget.Global);
    }
    // VoIP Calls: this capture has neither SIP nor RTP.
    session.reveal();
    await vscode.commands.executeCommand("pcapViewer.statistics.voipCalls");
    const voip = await waitFor(
      () => api.panels.VoipPanel.all.find((p) => p.session === session)?.calls,
    );
    assert.deepEqual(voip, { calls: [], streams: [], registrations: [], heuristic: false });

    // The ☰ menu: a listed command runs on this capture; anything else is ignored.
    assert.ok(session.menuCommands.some((c) => c.id === "pcapViewer.statistics.endpoints"));
    assert.equal(await session.runMenuCommand("pcapViewer.statistics.endpoints"), true);
    const endpoints = await waitFor(() =>
      api.panels.StatsPanel.all.find((p) => p.kind === "endpoints" && p.session === session),
    );
    assert.equal(endpoints.session, session);
    const editors = vscode.window.tabGroups.all.flatMap((g) => g.tabs).length;
    for (const id of ["workbench.action.closeAllEditors", "pcapViewer.savedFilters", 42]) {
      assert.equal(await session.runMenuCommand(id), false, `${String(id)} is not run`);
    }
    assert.equal(
      vscode.window.tabGroups.all.flatMap((g) => g.tabs).length,
      editors,
      "nothing was closed",
    );
    // Leave the window as the later tests expect it: just the capture editor.
    endpoints.panel.dispose();
    await waitFor(() => (api.panels.StatsPanel.all.includes(endpoints) ? undefined : true));

    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    removeDir(dir);
  });

  test("live capture: an unsaved capture that fills, stops, saves elsewhere and is discarded", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = await vscode.commands.executeCommand<vscode.Uri | undefined>(
      "pcapViewer.startCapture",
      { interfaces: ["fake0"] },
    );
    assert.ok(uri, "the capture opened");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && s.capturing),
    );
    assert.ok(session.document.temporary);
    const dirty = () => vscode.window.tabGroups.activeTabGroup.activeTab?.isDirty;
    await waitFor(() => (dirty() ? true : undefined));
    await waitForAsync(async () => {
      const page = await session.backend?.request<{ total: number }>("list_packets", {
        offset: 0,
        limit: 5,
      });
      return page && page.total >= 3 ? true : undefined;
    });
    await vscode.commands.executeCommand("pcapViewer.stopCapture");
    await waitFor(() => (indexed(session) && !session.capturing ? true : undefined));
    const frames = session.openInfo!.frames;
    assert.ok(frames >= 3 && frames <= 26, `${frames} packets`);

    // Save As writes the capture elsewhere (the dialog is VS Code's; call the provider).
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-capture-"));
    const saved = vscode.Uri.file(path.join(dir, "saved.pcapng"));
    await api.provider.saveCustomDocumentAs(
      session.document,
      saved,
      new vscode.CancellationTokenSource().token,
    );
    assert.ok(fs.statSync(saved.fsPath).size > 0);

    // Closing without saving discards the temporary capture (a few seconds later).
    await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    await waitFor(() => (fs.existsSync(uri.fsPath) ? undefined : true), 20_000);
    removeDir(dir);
  });

  test("Follow Growing File: packets another program appends appear, Stop Following", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-smoke-follow-"));
    const file = path.join(dir, "growing.pcap");
    const data = fs.readFileSync(path.join(FIXTURES, "http.pcap"));
    const firstRecordEnd = 24 + 16 + data.readUInt32LE(24 + 8); // (little-endian pcap)
    fs.writeFileSync(file, data.subarray(0, firstRecordEnd));
    const uri = vscode.Uri.file(file);
    try {
      await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
      );
      assert.equal(session.openInfo?.frames, 1);
      await vscode.commands.executeCommand("pcapViewer.followFile");
      await waitFor(() => (session.following ? true : undefined));
      fs.appendFileSync(file, data.subarray(firstRecordEnd));
      await waitForAsync(async () => {
        const page = await session.backend?.request<{ total: number }>("list_packets", {
          offset: 0,
          limit: 20,
        });
        return page && page.total === 11 ? true : undefined;
      });
      await vscode.commands.executeCommand("pcapViewer.stopFollowing");
      await waitFor(() => (indexed(session) && !session.capturing ? true : undefined));
      assert.equal(session.openInfo?.frames, 11);
      assert.equal(session.following, false);
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
      removeDir(dir);
    }
  });

  test('Choose Language Model saves the model id, and "" is automatic again', async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    await ext!.activate();
    const setting = () => vscode.workspace.getConfiguration("pcapViewer").get<string>("ai.model");
    assert.equal(
      await vscode.commands.executeCommand("pcapViewer.chooseLanguageModel", {
        id: "no-such-model",
      }),
      "no-such-model",
    );
    assert.equal(setting(), "no-such-model");
    await vscode.commands.executeCommand("pcapViewer.chooseLanguageModel", { id: "" });
    assert.equal(setting(), "");
  });

  test("Copy MCP Server Configuration: a stable backend copy and every snippet", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    await ext!.activate();
    const text = (target: string) =>
      vscode.commands.executeCommand<string>("pcapViewer.copyMcpConfig", { target, quiet: true });
    const apps = JSON.parse((await text("mcp-servers")) ?? "{}");
    const server = apps.mcpServers["pcap-lens"];
    assert.ok(server.args.includes("pcap_backend.mcp"));
    const copy = server.env.PYTHONPATH as string;
    assert.ok(fs.existsSync(path.join(copy, "pcap_backend", "mcp.py")), copy);
    // (The tests' user data, and so global storage, sit inside the repository.)
    assert.ok(copy.endsWith(path.join("mcp", "backend")), copy);
    assert.notEqual(path.resolve(copy), path.resolve(ext!.extensionPath, "backend"));
    // The viewer's dissection settings, in the file the server reads again when it changes.
    const options = server.args[server.args.indexOf("--options") + 1] as string;
    assert.equal(JSON.parse(fs.readFileSync(options, "utf8")).format, "pcap-lens-dissection");
    assert.match(
      (await text("claude-code")) ?? "",
      /^claude mcp add pcap-lens --scope user --env PYTHONPATH=\S+ -- /,
    );
    assert.ok(JSON.parse((await text("vscode")) ?? "{}").servers["pcap-lens"]);
  });

  test("language model tools: registered, and answering, where VS Code has the API", async function () {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    type Result = { content: { value?: string }[] };
    const lm = vscode.lm as unknown as {
      registerTool?: unknown;
      tools?: readonly { name: string }[];
      invokeTool?: (
        name: string,
        options: { input: object; toolInvocationToken: undefined },
      ) => Thenable<Result>;
    };
    if (typeof lm.registerTool !== "function") {
      this.skip(); // (VS Code before the tools API: @pcap works without them)
    }
    const names = (lm.tools ?? []).map((t) => t.name);
    const declared = (ext!.packageJSON.contributes.languageModelTools as { name: string }[]).map(
      (t) => t.name,
    );
    assert.ok(declared.includes("pcap_triage") && declared.includes("pcap_apply_filter"));
    for (const name of declared) {
      assert.ok(names.includes(name), `${name} is registered`);
    }
    if (typeof lm.invokeTool !== "function") {
      return;
    }
    const uri = vscode.Uri.file(path.join(FIXTURES, "dns.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const text = async (name: string, input: object) =>
      (await lm.invokeTool!(name, { input, toolInvocationToken: undefined })).content
        .map((p) => p.value ?? "")
        .join("");
    // Field names aren't capture data: no consent needed.
    assert.match(await text("pcap_field_search", { prefix: "dns.flags.rc" }), /dns\.flags\.rcode/);
    // Counting is capture statistics: refused until the user allows it.
    assert.match(await text("pcap_count", { filter: "dns" }), /Not allowed/);
    // Allowed (user settings), the agent's tools answer from tshark.
    const ai = vscode.workspace.getConfiguration("pcapViewer.ai");
    await ai.update("allowCaptureStatistics", true, vscode.ConfigurationTarget.Global);
    try {
      assert.match(
        await text("pcap_triage", {}),
        /^Triage checks counted by tshark: \d+ of \d+ found packets\./m,
      );
      assert.match(await text("pcap_overview", {}), /^Capture overview: \d+ packets/m);
      assert.match(await text("pcap_sessions", { kind: "dns" }), /Not allowed/, "packet data");
      // Another capture by name (one the user attached): read in a backend of the tools' own.
      assert.match(
        await text("pcap_overview", { capture: "http.pcap" }),
        /^Capture overview: 11 packets/m,
      );
      // VoIP calls of a named capture: the call list, DTMF digits hidden without packet data.
      const calls = await text("pcap_voip_calls", { capture: "voip-calls.pcap", call: 0 });
      assert.match(calls, /^Call 0 \(SIP\): /m);
      assert.match(calls, /DTMF digits are hidden/);
      // Outside the workspace, the viewer and Recent Captures: refused.
      const outside = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "pcap-outside-")), "x.pcap");
      fs.copyFileSync(path.join(FIXTURES, "http.pcap"), outside);
      assert.match(
        await text("pcap_overview", { capture: outside }),
        /PCAP Lens's tools read captures in the workspace folders/,
      );
      // Comparing a named capture: the other's relative path is next to it first,
      // not next to the active capture (dns.pcap), where a decoy of that name is.
      const sub = fs.mkdtempSync(path.join(FIXTURES, "smoke-near-"));
      const decoy = path.join(FIXTURES, "smoke-baseline.pcap");
      try {
        fs.copyFileSync(path.join(FIXTURES, "office-after.pcap"), path.join(sub, "current.pcap"));
        fs.copyFileSync(
          path.join(FIXTURES, "office-before.pcap"),
          path.join(sub, "smoke-baseline.pcap"),
        );
        fs.copyFileSync(path.join(FIXTURES, "http.pcap"), decoy);
        assert.match(
          await text("pcap_compare", {
            capture: path.join(path.basename(sub), "current.pcap"),
            other: "smoke-baseline.pcap",
          }),
          /^Before \(baseline\): smoke-baseline\.pcap, 96 packets\. After: current\.pcap, 103 packets\./m,
        );
      } finally {
        fs.rmSync(sub, { recursive: true, force: true });
        fs.rmSync(decoy, { force: true });
      }
    } finally {
      await ai.update("allowCaptureStatistics", undefined, vscode.ConfigurationTarget.Global);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("AI buttons: by default they ask the PCAP Lens agent, naming the capture and its tools", async function () {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    if (typeof (vscode.lm as unknown as { registerTool?: unknown }).registerTool !== "function") {
      this.skip(); // (VS Code before the tools API: the buttons ask @pcap)
    }
    assert.equal(vscode.workspace.getConfiguration("pcapViewer.ai").get("askIn"), "agent");
    const uri = vscode.Uri.file(path.join(FIXTURES, "office-after.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const ai = vscode.workspace.getConfiguration("pcapViewer.ai");
    // (consent from the settings: the buttons ask it first, and a modal would wait)
    await ai.update("allowCaptureStatistics", true, vscode.ConfigurationTarget.Global);
    await ai.update("allowPacketData", true, vscode.ConfigurationTarget.Global);
    const asked = async (command: string, ...args: unknown[]) => {
      const before = api.chatRequests.length;
      await vscode.commands.executeCommand(command, ...args);
      const request = api.chatRequests[before];
      assert.ok(request, `${command} opened the chat`);
      assert.equal(request.mode, "PCAP Lens", `${command} asked the agent`);
      assert.match(request.query, /office-after\.pcap/, `${command} named the capture`);
      assert.doesNotMatch(request.query, /@pcap/);
      return request.query;
    };
    try {
      assert.match(await asked("pcapViewer.summarizeCapture"), /#pcapOverview.*#pcapTriage/);
      assert.match(await asked("pcapViewer.triageCapture"), /#pcapTriage/);
      assert.match(
        await asked("pcapViewer.compareCaptures", {
          other: path.join(FIXTURES, "office-before.pcap"),
          baseline: "other",
        }),
        /`picked:\d+\/office-before\.pcap` is the baseline.*#pcapCompare/,
      );
      // A baseline outside the workspace (picked by the user): the agent too, never
      // @pcap, which VS Code stops running; its compare tool may read that file.
      const outside = path.join(
        fs.mkdtempSync(path.join(os.tmpdir(), "pcap-baseline-")),
        "outside-baseline.pcap",
      );
      fs.copyFileSync(path.join(FIXTURES, "office-before.pcap"), outside);
      const query = await asked("pcapViewer.compareCaptures", {
        other: outside,
        baseline: "other",
      });
      // (named by its picked name: its file name could name another file)
      const name = /`(picked:\d+\/outside-baseline\.pcap)` is the baseline.*#pcapCompare/.exec(
        query,
      )?.[1];
      assert.ok(name, query);
      const lm = vscode.lm as unknown as {
        invokeTool?: (
          name: string,
          options: { input: object; toolInvocationToken: undefined },
        ) => Thenable<{ content: { value?: string }[] }>;
      };
      if (typeof lm.invokeTool === "function") {
        // A file of the same name beside the open capture, where the tools
        // look first: the picked one is compared (Codex review of 0.40.2).
        const decoy = path.join(FIXTURES, "outside-baseline.pcap");
        fs.copyFileSync(path.join(FIXTURES, "http.pcap"), decoy);
        let result: { content: { value?: string }[] };
        try {
          result = await lm.invokeTool("pcap_compare", {
            input: { other: name },
            toolInvocationToken: undefined,
          });
        } finally {
          fs.rmSync(decoy, { force: true });
        }
        assert.match(
          result.content.map((p) => p.value ?? "").join(""),
          /^Before \(baseline\): outside-baseline\.pcap, 96 packets\. After: office-after\.pcap, 103 packets\./m,
        );
      }
      assert.match(
        await asked("pcapViewer.askAboutPackets", [3, 5]),
        /Packets 3 5 .*#pcapPacketDetails/,
      );
      assert.match(
        await asked("pcapViewer.askAboutAnomaly", {
          kind: "stream",
          stream: 1,
          sessionId: session.id,
        }),
        /TCP stream 1 .*#pcapTcpStream/,
      );
      const message = "Connection reset (RST) by a made-up host";
      const expert = await asked("pcapViewer.askAboutAnomaly", {
        kind: "expert",
        rows: [
          {
            severity: "Warning",
            group: "Sequence",
            protocol: "TCP",
            summary: message,
            count: 2,
            frames: [7, 9],
          },
        ],
        sessionId: session.id,
      });
      assert.match(expert, /Warning \(Sequence, TCP\), 2 packets: 7, 9/);
      assert.ok(!expert.includes(message), "an expert row's message (packet text) isn't sent");
      const call = {
        protocol: "SIP",
        from: "alice",
        to: "bob",
        caller: "a",
        callee: "b",
        state: "Completed",
      };
      assert.match(
        await asked("pcapViewer.askAboutAnomaly", {
          kind: "call",
          call,
          callId: 2,
          sessionId: session.id,
        }),
        /Call 2 of the capture .*#pcapVoipCalls with call 2/,
      );
    } finally {
      await ai.update("allowCaptureStatistics", undefined, vscode.ConfigurationTarget.Global);
      await ai.update("allowPacketData", undefined, vscode.ConfigurationTarget.Global);
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    }
  });

  test("setup: the environment check finds Python and tshark, and the sample opens", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const status = await vscode.commands.executeCommand<{
      python: { ok: boolean; version?: string; error?: string };
      tshark: { ok: boolean; version?: string; error?: string };
    }>("pcapViewer.checkEnvironment", { quiet: true });
    assert.ok(status.python.ok, status.python.error);
    assert.ok(status.tshark.ok, status.tshark.error);
    assert.match(status.tshark.version ?? "", /^\d+\.\d+\.\d+$/);

    const sample = await vscode.commands.executeCommand<vscode.Uri>("pcapViewer.openSample");
    // A copy in the extension's storage (which the test run keeps under .vscode-test/).
    assert.notEqual(sample.fsPath, path.join(ext!.extensionPath, "media", "sample.pcapng"));
    assert.equal(path.basename(path.dirname(sample.fsPath)), "samples");
    assert.equal(sample.scheme, "file", "tshark reads files");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === sample.fsPath),
    );
    const info = await waitFor(() => (indexed(session) ? session.openInfo : undefined));
    assert.equal(info.frames, 26);

    const [walkthrough] = ext!.packageJSON.contributes.walkthroughs;
    assert.equal(walkthrough.id, "gettingStarted");
    // Opening it must not throw (the id is `<publisher>.<name>#gettingStarted`).
    await vscode.commands.executeCommand("pcapViewer.openWalkthrough");
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
  });

  test("without tshark a capture opens in the basic view; Locate TShark and Reload open the full one", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    const config = vscode.workspace.getConfiguration("pcapViewer");
    const status = await vscode.commands.executeCommand<{ tshark: { path?: string } }>(
      "pcapViewer.checkEnvironment",
      { quiet: true },
    );
    const realTshark = status.tshark.path!;
    const missing = path.join(FIXTURES, "no-such-tshark");
    await config.update("tsharkPath", missing, vscode.ConfigurationTarget.Global);
    const file = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    try {
      await vscode.commands.executeCommand("vscode.openWith", file, "pcapViewer.editor");
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === file.fsPath && s.basicView),
      );
      assert.equal(session.backend, undefined, "no backend: the host read the capture");
      assert.equal(session.openInfo?.frames, 11);
      assert.equal(session.openInfo?.fileType, "pcap");

      // Locate TShark refuses what isn't tshark and keeps the setting.
      type Located = { ok: boolean; path?: string; error?: string };
      const locate = (args: object) =>
        vscode.commands.executeCommand<Located>("pcapViewer.locateTshark", {
          ...args,
          quiet: true,
        });
      const wrong = await locate({ path: path.join(FIXTURES, "no-such-tshark") });
      assert.equal(wrong.ok, false);
      assert.equal(vscode.workspace.getConfiguration("pcapViewer").get("tsharkPath"), missing);
      // The folder tshark is in is enough: saved as tshark's path, and the
      // capture leaves the basic view by itself.
      const found = await locate({ path: path.dirname(realTshark) });
      assert.ok(found.ok, found.error);
      // (Windows' PATH search may spell the extension .EXE.)
      const same = (p?: unknown) =>
        process.platform === "win32" ? String(p).toLowerCase() : String(p);
      assert.equal(same(found.path), same(realTshark));
      assert.equal(vscode.workspace.getConfiguration("pcapViewer").get("tsharkPath"), found.path);
      await waitFor(() => (indexed(session) && !session.basicView ? true : undefined));
      // (Read again: the assertion above narrowed `backend` to undefined.)
      const reloaded = api.provider.allSessions.find((s) => s === session);
      assert.ok(reloaded?.backend?.running, "tshark located: the full viewer");
      // Search Automatically clears the setting again (tshark is on PATH here).
      const automatic = await locate({ automatic: true });
      assert.ok(automatic.ok, automatic.error);
      assert.equal(vscode.workspace.getConfiguration("pcapViewer").get("tsharkPath"), "");
      await waitFor(() => (indexed(session) ? true : undefined));
    } finally {
      await config.update("tsharkPath", undefined, vscode.ConfigurationTarget.Global);
    }
    const session = api.provider.allSessions.find((s) => s.uri.fsPath === file.fsPath)!;
    await session.load("Reload");
    await waitFor(() => (indexed(session) ? true : undefined));
    assert.equal(session.basicView, false);
    assert.ok(session.backend?.running, "tshark found again: the full viewer");
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
  });

  test("a capture that isn't on disk opens as an unsaved copy", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    // A read-only file system like Live Share's or an archive's (scheme "pcaptest").
    const bytes = fs.readFileSync(path.join(FIXTURES, "http.pcap"));
    const changed = new vscode.EventEmitter<vscode.FileChangeEvent[]>();
    const provider: vscode.FileSystemProvider = {
      onDidChangeFile: changed.event,
      watch: () => new vscode.Disposable(() => undefined),
      stat: () => ({ type: vscode.FileType.File, ctime: 0, mtime: 0, size: bytes.length }),
      readFile: () => bytes,
      readDirectory: () => [],
      createDirectory: () => undefined,
      writeFile: () => {
        throw vscode.FileSystemError.NoPermissions();
      },
      delete: () => undefined,
      rename: () => undefined,
    };
    const registration = vscode.workspace.registerFileSystemProvider("pcaptest", provider, {
      isReadonly: true,
    });
    const remote = vscode.Uri.parse("pcaptest:/shared/http.pcap");
    const isRemote = (s: { uri: vscode.Uri }) => s.uri.toString() === remote.toString();
    const config = vscode.workspace.getConfiguration("pcapViewer");

    // Small enough (pcapViewer.virtualFiles.autoCopyMB): the copy opens by itself
    // and replaces the original's tab.
    await vscode.commands.executeCommand("vscode.openWith", remote, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find(
        (s) => s.document.temporary && path.basename(s.uri.fsPath) === "http.pcap",
      ),
    );
    assert.ok(session.document.temporary, "the copy is an unsaved capture");
    const info = await waitFor(() => (indexed(session) ? session.openInfo : undefined));
    assert.equal(info.frames, 11);
    await waitFor(() => (api.provider.allSessions.some(isRemote) ? undefined : true));
    // Asking again shows the same copy while it is open.
    const again = await vscode.commands.executeCommand<vscode.Uri>("pcapViewer.openCopy", remote);
    assert.equal(again.fsPath, session.uri.fsPath);
    await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");

    // 0 = always ask: the original stays, with no backend, until "Open a Copy".
    await config.update("virtualFiles.autoCopyMB", 0, vscode.ConfigurationTarget.Global);
    try {
      await vscode.commands.executeCommand("vscode.openWith", remote, "pcapViewer.editor");
      const original = await waitFor(() => api.provider.allSessions.find(isRemote));
      assert.equal(original.backend, undefined, "no backend for a file tshark can't read");
      // Nor does Wireshark get it (its fsPath is no file; Codex review).
      original.reveal();
      await waitFor(() => (api.provider.activeSession === original ? true : undefined));
      await config.update("wiresharkPath", process.execPath, vscode.ConfigurationTarget.Global);
      try {
        const launch = await vscode.commands.executeCommand("pcapViewer.openInWireshark", {
          dryRun: true,
        });
        assert.equal(launch, undefined, "Wireshark isn't started on a capture not on disk");
      } finally {
        await config.update("wiresharkPath", undefined, vscode.ConfigurationTarget.Global);
      }
      const copy = await vscode.commands.executeCommand<vscode.Uri>("pcapViewer.openCopy", remote);
      assert.equal(path.basename(copy.fsPath), "http.pcap");
      assert.notEqual(copy.fsPath, session.uri.fsPath, "the first copy was closed: a new one");
      const second = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === copy.fsPath),
      );
      await waitFor(() => (indexed(second) ? true : undefined));
      assert.ok(api.provider.allSessions.some(isRemote), "asking leaves the original open");
      await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    } finally {
      await config.update("virtualFiles.autoCopyMB", undefined, vscode.ConfigurationTarget.Global);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    registration.dispose();
    changed.dispose();
  });

  test("import from hex dump: text2pcap's capture opens unsaved, with no capture open", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    const imported = await vscode.commands.executeCommand<string | undefined>(
      "pcapViewer.importHexDump",
      { input: path.join(FIXTURES, "hexdump", "frames.txt"), options: { offsets: "hex" } },
    );
    assert.ok(imported, "the import succeeded");
    assert.equal(path.basename(imported), "frames.pcapng");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === imported),
    );
    assert.ok(session.document.temporary, "the import is an unsaved capture");
    const info = await waitFor(() => (indexed(session) ? session.openInfo : undefined));
    assert.equal(info.frames, 11);

    await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("editing a capture: each operation opens its result as an unsaved capture", async () => {
    // Only the backend's editcap options were tested; the host's part (the
    // dialog-free path, the unsaved capture it opens) ran nowhere, and 0.21.2's
    // Keep Packets freeze was there.
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const total = session.openInfo!.frames;
    for (const [id, args, frames] of [
      ["pcapViewer.keepPackets", { frames: "2-4" }, 3],
      ["pcapViewer.truncatePackets", { snaplen: 60 }, total],
      ["pcapViewer.timeShift", { offset: "3600" }, total],
      ["pcapViewer.removeDuplicates", { window: 5 }, total],
    ] as const) {
      session.reveal();
      const out = await vscode.commands.executeCommand<string[] | undefined>(id, args);
      assert.ok(out?.length === 1, `${id} wrote a capture`);
      const edited = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === out[0] && indexed(s)),
      );
      assert.ok(edited.document.temporary, `${id}: an unsaved capture`);
      assert.equal(edited.openInfo!.frames, frames, id);
      edited.reveal();
      await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
      await waitFor(() => (api.provider.allSessions.includes(edited) ? undefined : true), 10_000);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("panels below the capture: one group under it, shared by the next panel", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const cfg = vscode.workspace.getConfiguration("pcapViewer");
    await cfg.update("panelPlacement", "below", vscode.ConfigurationTarget.Global);
    try {
      const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
      await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
      );
      const captureColumn = session.panel.viewColumn;
      await vscode.commands.executeCommand("pcapViewer.statistics.conversations");
      const conversations = await waitFor(() =>
        api.panels.StatsPanel.all.find((p) => p.kind === "conversations" && p.session === session),
      );
      // Moved out of the capture's group into a new one under it.
      const lower = await waitFor(() => {
        const c = conversations.panel.viewColumn;
        return c !== undefined && c !== captureColumn ? c : undefined;
      });
      const layout = await vscode.commands.executeCommand<{
        orientation: number;
        groups: unknown[];
      }>("vscode.getEditorLayout");
      assert.equal(layout.orientation, 1, "one group above the other");
      assert.equal(layout.groups.length, 2);
      assert.equal(session.panel.viewColumn, captureColumn, "the capture stayed where it was");
      // The next panel joins that group.
      session.reveal();
      await vscode.commands.executeCommand("pcapViewer.statistics.endpoints");
      const endpoints = await waitFor(() =>
        api.panels.StatsPanel.all.find((p) => p.kind === "endpoints" && p.session === session),
      );
      await waitFor(() => (endpoints.panel.viewColumn === lower ? true : undefined));
      assert.equal(vscode.window.tabGroups.all.length, 2);
    } finally {
      await cfg.update("panelPlacement", undefined, vscode.ConfigurationTarget.Global);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("every statistics command opens its panel and the backend answers it", async () => {
    // The statistics kinds share one panel class; each command's wiring and
    // its query through the host are only exercised here (the webview e2e
    // tests talk to the backend directly).
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const statistics = (ext!.packageJSON.contributes.commands as { command: string }[])
      .map((c) => c.command)
      .filter(
        (id) =>
          id.startsWith("pcapViewer.statistics.") &&
          // (Their own panels, covered above; the sequence check runs once asked.)
          ![
            "pcapViewer.statistics.flowGraph",
            "pcapViewer.statistics.tcpStreamGraph",
            "pcapViewer.statistics.voipCalls",
            "pcapViewer.statistics.overview",
            "pcapViewer.statistics.sequences",
          ].includes(id),
      );
    assert.ok(statistics.length >= 18, statistics.join(", "));
    for (const id of statistics) {
      session.reveal();
      const before = new Set(api.panels.StatsPanel.all);
      await vscode.commands.executeCommand(id);
      const panel = await waitFor(() =>
        api.panels.StatsPanel.all.find((p) => p.session === session && !before.has(p)),
      );
      const outcome = await waitFor(() => panel.lastOutcome);
      assert.ok(outcome.ok, `${id}: ${outcome.message}`);
      panel.panel.dispose();
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("changing name resolution re-indexes open captures", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    // The Info of frame 2, read from whichever backend the session has (it restarts on reload).
    const info = async (): Promise<string | undefined> => {
      try {
        const page = await session.backend?.request<{ rows: { cells: string[] }[] }>(
          "list_packets",
          { offset: 1, limit: 1 },
        );
        return page?.rows[0]?.cells[6];
      } catch {
        return undefined;
      }
    };
    assert.match(await waitForAsync(info), /^80 → 50000 /);
    const cfg = vscode.workspace.getConfiguration("pcapViewer");
    await cfg.update("nameResolution.transport", true, vscode.ConfigurationTarget.Global);
    try {
      // (tshark 5.0 names TCP port 80 "www-http", as IANA's registry does.)
      await waitForAsync(async () =>
        /^(?:www-)?http\(80\) → 50000/.test((await info()) ?? "") ? true : undefined,
      );
      assert.ok(session.names.transport);
    } finally {
      await cfg.update("nameResolution.transport", undefined, vscode.ConfigurationTarget.Global);
    }
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("Wireshark profiles: tshark uses the chosen one; importing copies its coloring rules", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    // A profile Wireshark ships (Bluetooth, Classic…): the tests never touch the user's own.
    const { profiles } = await session.backend!.request<{
      profiles: { name: string; global: boolean; files: string[] }[];
    }>("wireshark_profiles", {});
    assert.equal(profiles[0].name, "Default");
    const shipped = profiles.find((p) => p.global && p.files.includes("colorfilters"));
    if (!shipped) {
      console.warn("no Wireshark profile with coloring rules is installed: skipping");
      return;
    }
    const cfg = vscode.workspace.getConfiguration("pcapViewer");
    const rulesBefore = cfg.inspect("coloringRules");
    try {
      const used = await vscode.commands.executeCommand<string | undefined>(
        "pcapViewer.wiresharkProfile",
        { profile: shipped.name },
      );
      assert.equal(used, shipped.name);
      await waitFor(() =>
        session.wiresharkProfile === shipped.name && indexed(session) ? true : undefined,
      );
      assert.equal(session.openInfo?.frames, 11, "tshark read the capture with -C");
      const imported = await vscode.commands.executeCommand<Record<string, number> | undefined>(
        "pcapViewer.importWiresharkProfile",
        { profile: shipped.name, kinds: ["coloringRules"] },
      );
      assert.ok(
        imported?.coloringRules,
        `its coloring rules were imported (${shipped.name}: ${JSON.stringify(imported)})`,
      );
      const rules = vscode.workspace.getConfiguration("pcapViewer").get<unknown[]>("coloringRules");
      assert.equal(rules?.length, imported.coloringRules);
    } finally {
      // (Nothing defines them more specifically, so the commands wrote user settings.)
      await cfg.update("wiresharkProfile", undefined, vscode.ConfigurationTarget.Global);
      await cfg.update(
        "coloringRules",
        rulesBefore?.globalValue,
        vscode.ConfigurationTarget.Global,
      );
    }
    await waitFor(() => (session.wiresharkProfile === "" ? true : undefined));
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("Enabled Protocols: switching HTTP off reloads the capture without it", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const listing = await vscode.commands.executeCommand<
      | { protocols: { name: string; default: boolean }[]; heuristics: { name: string }[] }
      | undefined
    >("pcapViewer.enabledProtocols", { quiet: true });
    assert.ok(listing, "tshark answered");
    assert.ok(listing.protocols.some((p) => p.name === "http" && p.default));
    assert.ok(listing.heuristics.some((h) => h.name === "rtp_udp"));
    const http = async (): Promise<number | undefined> => {
      try {
        const res = await session.backend?.request<{ count: number }>("count_matches", {
          filter: "http",
        });
        return res?.count;
      } catch {
        return undefined;
      }
    };
    assert.equal(await waitForAsync(http), 2);
    const cfg = vscode.workspace.getConfiguration("pcapViewer");
    try {
      await vscode.commands.executeCommand("pcapViewer.enabledProtocols", {
        protocols: { http: false },
      });
      await waitForAsync(async () => ((await http()) === 0 ? true : undefined));
      assert.deepEqual(session.protocols, { http: false });
    } finally {
      await cfg.update("enabledProtocols", undefined, vscode.ConfigurationTarget.Global);
    }
    await waitForAsync(async () => ((await http()) === 2 ? true : undefined));
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("Decryption Keys: a WEP key decrypts the capture, removing it reloads without", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "wep.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    const session = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
    );
    const icmp = async (): Promise<number | undefined> => {
      try {
        const res = await session.backend?.request<{ count: number }>("count_matches", {
          filter: "icmp",
        });
        return res?.count;
      } catch {
        return undefined;
      }
    };
    assert.equal(await waitForAsync(icmp), 0);
    try {
      await vscode.commands.executeCommand("pcapViewer.decryptionKeys", {
        keys: [{ type: "wep", key: "0a1b2c3d4e" }],
      });
      await waitForAsync(async () => ((await icmp()) === 4 ? true : undefined));
      const labels = await vscode.commands.executeCommand<string[]>("pcapViewer.decryptionKeys", {
        quiet: true,
      });
      assert.deepEqual(labels, ["WEP key 0a1b… (5 bytes)"]);
    } finally {
      await vscode.commands.executeCommand("pcapViewer.decryptionKeys", { keys: [] });
    }
    await waitForAsync(async () => ((await icmp()) === 0 ? true : undefined));
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("Lua dissectors: a capture's own choice, remembered across reloads", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const example = path.resolve(FIXTURES, "../../backend/dissectors/example.lua");
    const cfg = vscode.workspace.getConfiguration("pcapViewer");
    await cfg.update("luaScripts", [example], vscode.ConfigurationTarget.Global);
    const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
    try {
      await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
      );
      await waitFor(() => (session.lua.length === 1 ? true : undefined));
      // None for this capture: it reloads without Lua, and a reload keeps the choice.
      await vscode.commands.executeCommand("pcapViewer.chooseLuaDissectors", { scripts: [] });
      await waitFor(() => (session.lua.length === 0 && indexed(session) ? true : undefined));
      await session.load();
      await waitFor(() => (indexed(session) ? true : undefined));
      assert.deepEqual(session.lua, [], "the choice is remembered");
      // All checked is the default again.
      await vscode.commands.executeCommand("pcapViewer.chooseLuaDissectors", {
        scripts: ["example.lua"],
      });
      await waitFor(() => (session.lua.length === 1 && indexed(session) ? true : undefined));
      assert.equal(path.normalize(session.lua[0]), path.normalize(example));
    } finally {
      await cfg.update("luaScripts", undefined, vscode.ConfigurationTarget.Global);
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    }
  });

  test("Open File in PCAP Lens: any name when tshark reads it, a refusal otherwise", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    // (The long path: on Windows os.tmpdir() can be an 8.3 name such as RUNNER~1.)
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "pcap-open-")));
    const record = Buffer.from("300a020105040568656c6c6f", "hex"); // one BER value
    const trace = path.join(dir, "trace"); // a pcap without an extension
    fs.copyFileSync(path.join(FIXTURES, "http.pcap"), trace);
    fs.writeFileSync(path.join(dir, "record"), record);
    fs.writeFileSync(path.join(dir, "cdrs"), Buffer.concat([record, record, record]));
    const open = (name: string) =>
      vscode.commands.executeCommand<boolean>(
        "pcapViewer.openFile",
        vscode.Uri.file(path.join(dir, name)),
      );
    try {
      for (const [name, frames] of [
        ["trace", 11],
        ["record", 1],
      ] as const) {
        assert.equal(await open(name), true, name);
        // Compared as VS Code writes it (Windows: a lower-case drive letter).
        const file = vscode.Uri.file(path.join(dir, name)).fsPath;
        const tab = vscode.window.tabGroups.activeTabGroup.activeTab?.input;
        assert.ok(tab instanceof vscode.TabInputCustom, `${name} opens in a custom editor`);
        assert.equal(tab.viewType, "pcapViewer.editor");
        const session = await waitFor(() =>
          api.provider.allSessions.find((s) => s.uri.fsPath === file && indexed(s)),
        );
        assert.equal(session.openInfo?.frames, frames, name);
      }
      // Several BER records back to back: tshark can't read it, so it doesn't open.
      const before = api.provider.allSessions.length;
      assert.equal(await open("cdrs"), false);
      assert.equal(api.provider.allSessions.length, before);
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
      removeDir(dir);
    }
  });

  test("Open BER Records as Packets: one packet per record, as an unsaved capture", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "pcap-ber-")));
    const record = Buffer.from("300a020105040568656c6c6f", "hex");
    const cdrs = path.join(dir, "cdrs.dat");
    fs.writeFileSync(cdrs, Buffer.concat([record, record, record]));
    try {
      const opened = await vscode.commands.executeCommand<string | undefined>(
        "pcapViewer.openBerRecords",
        { uri: vscode.Uri.file(cdrs), dissector: "ber" },
      );
      assert.ok(opened, "the records were split");
      assert.equal(path.basename(opened), "cdrs.pcapng");
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === opened && indexed(s)),
      );
      assert.ok(session.document.temporary, "the result is an unsaved capture");
      assert.equal(session.openInfo?.frames, 3);
      await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
      removeDir(dir);
    }
  });

  test("packet window, file format and Export PDUs (SIP messages as a new capture)", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const uri = vscode.Uri.file(path.join(FIXTURES, "voip.pcap"));
    await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
    try {
      const session = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
      );
      await vscode.commands.executeCommand("pcapViewer.showPacketInNewWindow", 1);
      const shown = await waitFor(
        () =>
          api.panels.PacketPanel.all.find((p) => p.session === session && p.view.kind === "packet")
            ?.current,
      );
      assert.equal(shown.title, "Packet 1");
      assert.ok(shown.tree.length > 0);
      session.reveal();
      await vscode.commands.executeCommand("pcapViewer.fileFormat");
      const file = await waitFor(
        () =>
          api.panels.PacketPanel.all.find((p) => p.session === session && p.view.kind === "file")
            ?.current,
      );
      assert.equal(file.title, "PCAP File Format");

      // Capture Report: a self-contained HTML page with the packet list.
      session.reveal();
      const reportDir = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-report-"));
      const dest = path.join(reportDir, "voip-report.html");
      const written = await vscode.commands.executeCommand<string | undefined>(
        "pcapViewer.captureReport",
        { format: "html", packets: true, dest },
      );
      assert.equal(written, dest);
      const report = fs.readFileSync(dest, "utf8");
      assert.match(report, /<h1>Capture report: voip\.pcap<\/h1>/);
      assert.match(report, /<h2>Protocol hierarchy<\/h2>/);
      assert.match(report, /All 110 packets/);
      removeDir(reportDir);

      session.reveal();
      const res = await vscode.commands.executeCommand<{ pdus: number; path: string } | undefined>(
        "pcapViewer.exportPdus",
        { tap: "OSI layer 7", filter: "" },
      );
      assert.equal(res?.pdus, 11);
      assert.equal(path.basename(res.path), "voip-pdus.pcapng");
      const pdus = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === res.path && indexed(s)),
      );
      assert.ok(pdus.document.temporary, "the PDUs are an unsaved capture");
      assert.equal(pdus.openInfo?.frames, 11);
      await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
    }
  });

  test("capture to files: a ring buffer of files, and extcap helpers where installed", async function () {
    this.timeout(120_000);
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "pcap-files-")));
    try {
      // The fake dumpcap's 26 packets, a new file every 10, keeping the newest two.
      const res = await vscode.commands.executeCommand<
        { files: string[]; packets: number } | undefined
      >("pcapViewer.captureToFiles", {
        interfaces: ["fake0"],
        folder: dir,
        name: "ring",
        files: { switchPackets: 10, ring: 2 },
        limits: { packets: 26 },
      });
      assert.equal(res?.packets, 26);
      assert.deepEqual(
        res.files.map((f) => path.basename(f).slice(0, 10)),
        ["ring_00002", "ring_00003"],
      );

      // Extcap: Wireshark's random packet generator, live, where it is installed.
      const uri = vscode.Uri.file(path.join(FIXTURES, "http.pcap"));
      await vscode.commands.executeCommand("vscode.openWith", uri, "pcapViewer.editor");
      const opened = await waitFor(() =>
        api.provider.allSessions.find((s) => s.uri.fsPath === uri.fsPath && indexed(s)),
      );
      const listed = await opened.backend!.request<{
        interfaces: { name: string; extcap?: boolean }[];
      }>("list_interfaces", {}, { timeoutMs: 60_000 });
      if (listed.interfaces.some((i) => i.name === "randpkt" && i.extcap)) {
        const live = await vscode.commands.executeCommand<vscode.Uri | undefined>(
          "pcapViewer.startCapture",
          { interfaces: ["randpkt"], extcap: { randpkt: { "--count": "5", "--type": "dns" } } },
        );
        assert.ok(live, "the extcap capture opened");
        const session = await waitFor(
          () => api.provider.allSessions.find((s) => s.uri.fsPath === live.fsPath && indexed(s)),
          60_000,
        );
        assert.equal(session.openInfo?.frames, 5);
        await vscode.commands.executeCommand("workbench.action.revertAndCloseActiveEditor");
      }
    } finally {
      await vscode.commands.executeCommand("workbench.action.closeAllEditors");
      await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
      removeDir(dir);
    }
  });

  test("Show TShark Plugins lists tshark's plugins and the personal plugin folder", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    await ext!.activate();
    const result = await vscode.commands.executeCommand<PluginsResult | undefined>(
      "pcapViewer.showPlugins",
      { quiet: true },
    );
    assert.ok(result, "tshark answered");
    assert.ok(Array.isArray(result.plugins));
    for (const p of result.plugins) {
      assert.ok(p.name && p.type, JSON.stringify(p));
    }
    assert.ok(result.folders.globalPlugins, "tshark names its global plugin folder");
    // Where a dissector plugin goes: <personal plugins>/<major.minor>/epan, the
    // version as 4.6, or 4-6 on macOS (code signing takes dotted folders for bundles).
    assert.ok(result.install, "tshark names a personal plugin folder");
    assert.equal(path.basename(result.install), "epan");
    assert.match(path.basename(path.dirname(result.install)), /^\d+[.-]\d+$/);
  });

  test("Protocol Preferences lists a protocol's preferences from tshark", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    await ext!.activate();
    const result = await vscode.commands.executeCommand<
      { prefs: { name: string; type: string; default: string }[] } | undefined
    >("pcapViewer.protocolPreferences", { protocol: "tcp", quiet: true });
    assert.ok(result, "tshark answered");
    const seq = result.prefs.find((p) => p.name === "tcp.analyze_sequence_numbers");
    assert.deepEqual(seq && [seq.type, seq.default], ["bool", "TRUE"]);
  });

  test("file types: capture files open in the viewer, generic extensions only on request", async () => {
    const ext = vscode.extensions.all.find((e) => e.packageJSON.name === "pcap-viewer");
    const api = (await ext!.activate()) as PcapViewerApi;
    const formats = path.join(FIXTURES, "formats");
    // What VS Code itself resolved for a plain "open" (this checks the selector globs).
    const openedAs = async (name: string): Promise<string> => {
      const uri = vscode.Uri.file(path.join(formats, name));
      await vscode.commands.executeCommand("vscode.open", uri);
      const input = await waitFor(() => {
        const i = vscode.window.tabGroups.activeTabGroup.activeTab?.input as
          { uri?: vscode.Uri } | undefined;
        return i?.uri?.fsPath === uri.fsPath ? i : undefined;
      });
      return input instanceof vscode.TabInputCustom ? input.viewType : "other";
    };

    const defaults = [
      "http.pcap.gz",
      "mixed.pcapng.gz",
      "http.pcap.zst",
      "mixed.pcapng.zst",
      "http.pcap.lz4",
      "mixed.pcapng.lz4",
      "mixed.ntar",
      "trace.pcap1",
      "http.snoop",
      "http.erf",
      "hci.pklg",
      "hci.btsnoop",
    ];
    for (const name of defaults) {
      assert.equal(await openedAs(name), "pcapViewer.editor", name);
      await vscode.commands.executeCommand("workbench.action.closeActiveEditor");
    }
    for (const name of [
      "capture.1",
      "capture.log",
      "capture.dmp",
      "capture.trc",
      "capture.ber",
      "notes.log",
    ]) {
      assert.equal(await openedAs(name), "other", `${name} must not open in the viewer by default`);
      await vscode.commands.executeCommand("workbench.action.closeActiveEditor");
    }

    // A compressed capture is indexed like any other.
    const gz = vscode.Uri.file(path.join(formats, "http.pcap.gz"));
    await vscode.commands.executeCommand("vscode.open", gz);
    const gzSession = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === gz.fsPath && indexed(s)),
    );
    assert.equal(gzSession.openInfo?.frames, 11);

    // "Reopen Editor With…" offers the viewer for generic extensions.
    const log = vscode.Uri.file(path.join(formats, "capture.log"));
    await vscode.commands.executeCommand("vscode.openWith", log, "pcapViewer.editorOptional");
    const logSession = await waitFor(() =>
      api.provider.allSessions.find((s) => s.uri.fsPath === log.fsPath && indexed(s)),
    );
    assert.equal(logSession.openInfo?.frames, 26);

    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    await waitFor(() => (api.provider.allSessions.length ? undefined : true), 10_000);
  });

  test("a picker opens on the current choice: Enter keeps it, ↓ takes the next one", async () => {
    await vscode.commands.executeCommand("workbench.action.closeAllEditors");
    const config = () => vscode.workspace.getConfiguration("pcapViewer");
    await config().update("timeFormat", "absolute", vscode.ConfigurationTarget.Global);
    // Run the picker, wait for it to show, press keys in it.
    const answer = async (...keys: string[]) => {
      const done = vscode.commands.executeCommand("pcapViewer.timeFormat");
      await new Promise((r) => setTimeout(r, 1000));
      for (const key of keys) {
        await vscode.commands.executeCommand(key);
      }
      await done;
    };
    try {
      await answer("workbench.action.acceptSelectedQuickOpenItem");
      assert.equal(config().get("timeFormat"), "absolute", "Enter kept the current format");
      await answer(
        "workbench.action.quickOpenSelectNext",
        "workbench.action.acceptSelectedQuickOpenItem",
      );
      assert.equal(config().get("timeFormat"), "utc", "↓ went on from the current one");
    } finally {
      await config().update("timeFormat", undefined, vscode.ConfigurationTarget.Global);
    }
  });
});
