/**
 * End-to-end test of the real webview (index.html + lib.js + main.js) in
 * headless Chromium, with a minimal stand-in for the extension host that
 * forwards RPCs to the real Python backend (and therefore real tshark).
 *
 * Skips when tshark, the compiled BackendClient or a Chromium build are missing.
 * Set PCAP_VIEWER_SCREENSHOT=<path> to save a screenshot of the final state.
 */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual } = require("node:util");
const { spawnSync } = require("node:child_process");
const {
  ROOT,
  HAVE_TSHARK,
  loadDeps,
  serveWebview,
  renderEditorHtml,
  startBackend,
  codiconFontLoaded,
  axeViolations,
  trackCoverage,
  FIXTURES,
  tsharkMatches,
} = require("./harness");

const deps = loadDeps();
const maybe = deps && HAVE_TSHARK ? suite : suite.skip;
/** The ☰ menu's list, as the host builds it (src/commandMenu.ts, compiled). */
const menuCommands = deps
  ? require(path.join(ROOT, "out", "src", "commandMenu.js")).buildCommandMenu(
      JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")),
    )
  : [];

maybe("webview end-to-end (Chromium + real backend)", function () {
  this.timeout(60_000);
  let server, browser, page, client;
  // What the stand-in host received / keeps (mirrors pcapEditor.ts behaviour).
  const hostLog = [];
  /** Unsaved comment edits (the real host keeps them in PcapDocument). */
  const commentEdits = {};
  let savedFilters = [{ name: "Web", filter: "http" }];
  // Stubbed "✨ Ask AI" answer (the real host validates suggestions with tshark first); null = never answer.
  /** @type {{suggestions: {filter: string, explanation: string}[], message?: string} | null} */
  let aiReply = null;
  // The stand-in host's pcapViewer.columns (Apply as Column / Remove update it and send it back).
  let customCols = [{ field: "tcp.stream", title: "Stream" }];
  let layout = { order: [], hidden: [] };
  // packet_detail requests the webview made, and a delay for exact ones (to see the quick view first).
  const detailRequests = [];
  let exactDetailDelayMs = 0;
  const cspViolations = [];
  const pageErrors = [];

  const post = (msg) => page.evaluate((m) => window.postMessage(m, "*"), msg);
  /** Wait until the stand-in host has received a matching message. */
  async function waitForHost(pred, timeoutMs = 5000) {
    const start = Date.now();
    while (!hostLog.some(pred)) {
      if (Date.now() - start > timeoutMs) {
        throw new Error("the host never received the expected message");
      }
      await new Promise((r) => setTimeout(r, 20));
    }
  }

  /** Assert that the host's last message (of `expected.type` with `ofType`) is `expected`,
   * waiting for it: messages reach the host asynchronously, after the action resolves. */
  async function expectHostLast(expected, { ofType = false } = {}) {
    const last = () => (ofType ? hostLog.filter((m) => m.type === expected.type) : hostLog).at(-1);
    const start = Date.now();
    while (!isDeepStrictEqual(last(), expected) && Date.now() - start < 5000) {
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.deepEqual(last(), expected);
  }

  suiteSetup(async function () {
    server = await serveWebview();
    const origin = `http://127.0.0.1:${server.address().port}`;
    // Live capture uses a stand-in dumpcap (no capture rights needed): it "captures"
    // mixed.pcapng's 26 packets, one every 80 ms, then stays idle until stopped.
    const venvPython = path.join(
      ROOT,
      ".venv",
      process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
    );
    process.env.PCAP_VIEWER_DUMPCAP = JSON.stringify([
      process.env.PCAP_VIEWER_PYTHON ?? (fs.existsSync(venvPython) ? venvPython : "python3"),
      path.join(ROOT, "test", "fixtures", "fake_dumpcap.py"),
    ]);
    process.env.FAKE_DUMPCAP_DELAY = "0.08";
    client = await startBackend(deps);
    // Streaming filters report their matches as "filter" notifications (see src/pcapEditor.ts).
    client.onNotification("filter", (p) => void post({ type: "filterEvent", ...p }));

    try {
      browser = await deps.chromium.launch();
      trackCoverage(browser);
    } catch (err) {
      console.warn(`skipping webview e2e: no Chromium available (${err.message.split("\n")[0]})`);
      this.skip();
    }
    page = await browser.newPage({ viewport: { width: 1200, height: 800 } });
    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("console", (m) => {
      if (/Content Security Policy/i.test(m.text())) {
        cspViolations.push(m.text());
      }
    });

    /** Webview rpc id → backend request id, for "cancel". */
    const inflight = new Map();
    // Minimal extension-host emulation (see src/pcapEditor.ts).
    await page.exposeFunction("__toHost", async (raw) => {
      const msg = JSON.parse(raw);
      if (msg.type === "ready") {
        // Like PcapEditorSession: the ☰ menu's commands come first, built from package.json.
        await post({ type: "commands", commands: menuCommands });
        const info = await client.request(
          "open",
          { path: path.join(ROOT, "test", "fixtures", "http.pcap"), columns: ["tcp.stream"] },
          { timeoutMs: 0, onProgress: (p) => void post({ type: "progress", ...p }) },
        );
        await post({
          type: "init",
          info,
          columns: customCols,
          layout,
          timeFormat: "relative",
          quickDetail: { after: 20000, window: 300 },
          filter: "",
          history: ["tcp.port == 80"],
          savedFilters,
          elapsedMs: 12,
          names: "Names: MAC",
        });
      } else if (msg.type === "saveFilter") {
        // The real host asks for a name; the stand-in uses "Saved <n>".
        hostLog.push(msg);
        savedFilters = [
          ...savedFilters,
          { name: `Saved ${savedFilters.length}`, filter: msg.expr },
        ];
        await post({ type: "savedFilters", savedFilters });
      } else if (msg.type === "aiSuggest") {
        hostLog.push(msg);
        if (aiReply) {
          await post({ type: "aiSuggestions", id: msg.id, ...aiReply });
        }
      } else if (msg.type === "aiCancel") {
        hostLog.push(msg);
      } else if (msg.type === "applyColumn") {
        hostLog.push(msg);
        if (!customCols.some((c) => c.field === msg.field)) {
          customCols = [...customCols, { field: msg.field, title: msg.title }];
        }
        await post({ type: "columns", columns: customCols, layout });
      } else if (msg.type === "removeColumn") {
        hostLog.push(msg);
        customCols = customCols.filter((c) => c.field !== msg.field);
        await post({ type: "columns", columns: customCols, layout });
      } else if (msg.type === "columnLayout") {
        hostLog.push(msg);
        layout = msg.layout;
      } else if (
        [
          "marks",
          "pickTimeFormat",
          "pickNameResolution",
          "pickLuaDissectors",
          "renameColumn",
          "exportSelected",
          "copy",
          "askAboutPackets",
          "runCommand",
          "colorizeConversation",
          "compare",
          "addFilterButton",
          "editFilterButton",
          "setPaneLayout",
        ].includes(msg.type)
      ) {
        hostLog.push(msg);
      } else if (
        [
          "manageSavedFilters",
          "filterApplied",
          "selection",
          "follow",
          "decodeAs",
          "protocolPrefs",
          "disableProtocol",
          "colorize",
          "exportBytes",
          "showPacketBytes",
          "showReplay",
          "stopReplay",
        ].includes(msg.type)
      ) {
        hostLog.push(msg);
      } else if (msg.type === "stopCapture") {
        hostLog.push(msg);
        await client.request("capture_stop", {});
      } else if (msg.type === "setComment") {
        // Like PcapDocument/pushComments: the edits go to the backend, then the viewer refreshes.
        hostLog.push(msg);
        commentEdits[msg.frame] = msg.text || null;
        await client.request("set_comments", { edits: commentEdits });
        await post({ type: "commentsChanged" });
      } else if (msg.type === "cancel") {
        // Like PcapEditorSession: cancel the backend request behind a webview rpc.
        const backendId = inflight.get(msg.id);
        if (backendId !== undefined) {
          client.cancel(backendId);
        }
      } else if (msg.type === "rpc") {
        if (msg.method === "packet_detail") {
          detailRequests.push(msg.params);
          if (!msg.params.mode && exactDetailDelayMs) {
            await new Promise((r) => setTimeout(r, exactDetailDelayMs));
          }
        }
        const pending = client.send(msg.method, msg.params, {
          timeoutMs: 0,
          onProgress: (p) =>
            void post({
              type: "progress",
              id: msg.id,
              phase: p.phase,
              fraction: p.fraction,
              frames: p.frames,
              matched: p.matched,
            }),
        });
        inflight.set(msg.id, pending.id);
        pending.promise.catch(() => undefined).then(() => inflight.delete(msg.id));
        pending.promise.then(
          (result) => post({ type: "rpcResult", id: msg.id, result }),
          // (As the host does: the error's data too, e.g. a filter error's span.)
          (err) =>
            post({
              type: "rpcError",
              id: msg.id,
              error: { code: err.code, message: err.message, data: err.data },
            }),
        );
      }
    });
    await page.setContent(renderEditorHtml(origin), { waitUntil: "load" });
  });

  suiteTeardown(async () => {
    if (process.env.PCAP_VIEWER_SCREENSHOT && page) {
      await page.screenshot({ path: process.env.PCAP_VIEWER_SCREENSHOT });
    }
    await browser?.close();
    await client?.dispose();
    server?.close();
  });

  const rowNumbers = () =>
    page.$$eval("#list-rows .list-row:not(.loading)", (rows) =>
      rows.map((r) => Number(r.children[0].textContent)),
    );

  test("renders the packet list with base and custom columns", async () => {
    await page.waitForSelector("#overlay.hidden", { state: "attached" });
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    assert.deepEqual(await rowNumbers(), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    // Nothing selected yet: the bytes pane says so too, as the details pane does.
    assert.equal(
      await page.$eval("#bytes-view", (v) => getComputedStyle(v, "::before").content),
      '"Select a packet to see its bytes."',
    );
    const headers = await page.$$eval("#list-header > div", (cells) =>
      cells.map((c) => c.firstChild.textContent),
    );
    assert.deepEqual(headers, [
      "No.",
      "Time",
      "Source",
      "Destination",
      "Protocol",
      "Length",
      "Info",
      "Stream",
    ]);
    const fourth = await page.$$eval("#list-rows .list-row", (rows) =>
      [...rows[3].children].map((c) => c.textContent),
    );
    assert.equal(fourth[1], "0.003000");
    assert.equal(fourth[4], "HTTP");
    assert.equal(fourth[7], "0");
    assert.match(await page.textContent("#status-left"), /Packets: 11/);
    // Toolbar icons are Codicons glyphs, named for screen readers by aria-label.
    assert.deepEqual(
      await page.$$eval("#filter-bar button.icon", (buttons) =>
        buttons.map((b) => [b.id, b.querySelector(".codicon")?.className, b.ariaLabel]),
      ),
      [
        ["filter-saved", "codicon codicon-star-full", "Saved and recent filters"],
        ["filter-clear", "codicon codicon-close", "Clear display filter"],
        ["filter-ai", "codicon codicon-sparkle", "Ask AI for a display filter"],
        ["filter-build", "codicon codicon-list-filter", "Build a display filter"],
        ["filter-apply", "codicon codicon-arrow-right", "Apply display filter"],
        ["filter-menu", "codicon codicon-menu", "All PCAP commands"],
      ],
    );
    assert.ok(await codiconFontLoaded(page), "the codicon font loads");
    // Toolbar icons have no border or fill until hovered or pressed (base.css).
    assert.deepEqual(
      await page.$eval("#filter-menu", (b) => {
        const style = getComputedStyle(b);
        return [style.borderTopColor, style.backgroundColor];
      }),
      ["rgba(0, 0, 0, 0)", "rgba(0, 0, 0, 0)"],
    );
  });

  test("invalid filter is flagged and not applied", async () => {
    await page.fill("#filter-input", "tcp.port ==");
    await page.waitForSelector("#filter-input.invalid");
    assert.equal(await page.getAttribute("#filter-input", "aria-invalid"), "true");
    await page.press("#filter-input", "Enter");
    await page.waitForSelector("#filter-error:not(.hidden)");
    assert.equal((await rowNumbers()).length, 11);
    // tshark's sentence with an error icon, without its echo of the filter
    // and the ^~~ line under it: the box underlines the refused part itself.
    const shown = await page.$eval("#filter-error", (e) => ({
      text: e.textContent,
      icon: !!e.querySelector(".codicon-error"),
      info: e.dataset.info,
    }));
    assert.ok(shown.icon && shown.info === "", JSON.stringify(shown));
    assert.ok(shown.text.trim() && !/\^|tcp\.port ==/.test(shown.text), shown.text);
  });

  test("the filter is drawn in colours, and the part tshark refused is underlined", async () => {
    const pieces = () =>
      page.$$eval("#filter-paint-text > span", (spans) =>
        spans
          .filter((s) => s.textContent.trim() || s.classList.contains("tok-error"))
          .map((s) => [s.textContent, s.className]),
      );
    // The copy behind the input shows the text; the input's own is transparent.
    await page.fill("#filter-input", 'ip.addr == 10.0.0.300 && http.host contains "x"');
    assert.equal(
      await page.$eval("#filter-input", (i) => getComputedStyle(i).color),
      "rgba(0, 0, 0, 0)",
    );
    await page.waitForSelector("#filter-paint-text .tok-error");
    assert.deepEqual(await pieces(), [
      ["ip.addr", "tok-field"],
      ["==", "tok-operator"],
      ["10.0.0.300", "tok-value tok-error"],
      ["&&", "tok-operator"],
      ["http.host", "tok-field"],
      ["contains", "tok-operator"],
      ['"x"', "tok-string"],
    ]);
    // Typing drops the old underline until the new text is checked.
    await page.press("#filter-input", "Backspace");
    assert.equal(await page.locator("#filter-paint-text .tok-error").count(), 0);
    // A filter that stops too soon: a mark at its end, also when applied.
    await page.fill("#filter-input", "tcp.port == 80 &&");
    await page.waitForSelector("#filter-paint-text .tok-error:empty", { state: "attached" });
    await page.press("#filter-input", "Enter");
    await page.waitForSelector("#filter-error:not(.hidden)");
    await page.waitForSelector("#filter-paint-text .tok-error:empty", { state: "attached" });
    // The copy stays on the input's pixels: same left edge as the input's text.
    const [input, copy] = await page.evaluate(() => [
      document.getElementById("filter-input")?.getBoundingClientRect().left,
      document.getElementById("filter-paint-text")?.getBoundingClientRect().left,
    ]);
    assert.ok(Math.abs(input + 4 - copy) <= 1, `${input} vs ${copy}`); // (padding-left)
    // A long filter scrolled to its end: the copy moves with it.
    const long = Array.from({ length: 30 }, (_, i) => `tcp.port == ${i}`).join(" || ");
    await page.fill("#filter-input", long);
    await page.press("#filter-input", "End");
    await page.waitForFunction(() => {
      const input = /** @type {HTMLInputElement} */ (document.getElementById("filter-input"));
      const copy = document.getElementById("filter-paint-text");
      return input.scrollLeft > 0 && copy?.style.transform === `translateX(${-input.scrollLeft}px)`;
    });
    // Ask-AI mode shows the input's own text.
    await page.fill("#filter-input", "");
    await page.press("#filter-input", "Enter");
    await page.waitForSelector("#filter-input:not(.invalid)");
    assert.equal(await page.getAttribute("#filter-input", "aria-invalid"), null);
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
  });

  test("valid filter narrows the list", async () => {
    await page.fill("#filter-input", "http");
    await page.waitForSelector("#filter-input.valid");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 2,
    );
    assert.deepEqual(await rowNumbers(), [4, 7]);
    assert.match(await page.textContent("#status-left"), /Displayed: 2/);
    // The status bar isn't a live region: screen readers hear the count.
    await page.waitForFunction(() =>
      /^2 of \d+ packets match the filter\.$/.test(document.getElementById("announce").textContent),
    );
    assert.equal(
      await page.getAttribute("#detail-tree", "aria-label"),
      "Fields of the selected packet",
    );
  });

  test("selecting a packet shows the tree and bytes, with two-way highlighting", async () => {
    await page.click("#list-rows .list-row >> nth=1"); // frame 7 (reassembled HTTP)
    await page.waitForSelector("#detail-tree .node-row");
    const protos = await page.$$eval("#detail-tree > div > .node-row .label", (ls) =>
      ls.map((l) => l.textContent),
    );
    assert.ok(protos[0].startsWith("Frame 7"));
    assert.ok(protos.some((p) => p.startsWith("Hypertext Transfer Protocol")));
    // Two byte sources: frame and reassembled TCP.
    assert.equal(await page.locator("#bytes-tabs button").count(), 2);

    // Tree -> bytes: expand IPv4 and select the source address.
    await page.click("#detail-tree .node-row:has-text('Internet Protocol Version 4') .twisty");
    await page.click("#detail-tree .node-row:has-text('Source Address')");
    const marked = await page.$$eval("#bytes-view .b.hl", (bs) =>
      bs.map((b) => b.textContent).join(" "),
    );
    assert.equal(marked, "5d b8 d8 22"); // 93.184.216.34
    // The status bar names the selected field, its filter field and its size.
    await page.waitForFunction(
      () =>
        document.querySelector("#status-field").textContent === "Source Address (ip.src), 4 bytes",
    );
    // Children are indented by level and draw one indent guide per level.
    assert.deepEqual(
      await page.$eval("#detail-tree .node-row:has-text('Source Address')", (r) => {
        const style = getComputedStyle(r);
        return [r.style.getPropertyValue("--depth"), style.paddingLeft, style.backgroundSize];
      }),
      ["1", "14px", "14px 100%"],
    );

    // Bytes -> tree: clicking an HTTP byte in the reassembled source selects an HTTP field.
    await page.click("#bytes-tabs button >> nth=1");
    await page.click("#bytes-view .b[data-i='2']");
    const selected = await page.textContent("#detail-tree .node-row.selected .label");
    assert.match(selected, /HTTP\/1\.1 200 OK|Response Version/);
  });

  test("apply-as-filter from the tree context menu", async () => {
    // Show Packet Bytes… sends the field's own bytes to the host (it opens the panel).
    await page.click("#detail-tree .node-row:has-text('Source Address')", { button: "right" });
    await pickMenu("Show Packet Bytes…");
    await waitForHost((m) => m.type === "showPacketBytes");
    const shown = hostLog.findLast((m) => m.type === "showPacketBytes");
    assert.deepEqual(
      [shown.field, shown.hex, shown.label],
      ["ip.src", "5db8d822", "Source Address: 93.184.216.34"],
    );
    assert.ok(Number.isInteger(shown.frame) && shown.frame > 0);
    await page.click("#detail-tree .node-row:has-text('Source Address')", { button: "right" });
    await pickMenu("Apply as Filter", "Selected");
    await page.waitForFunction(
      () => document.querySelector("#filter-input").value === "ip.src == 93.184.216.34",
    );
    await page.waitForFunction(() =>
      /Displayed: 5/.test(document.querySelector("#status-left").textContent),
    );
  });

  test("sorting by a column header", async () => {
    await page.click("#filter-clear");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    await page.click("#list-header > div:has-text('Length')");
    await page.click("#list-header > div:has-text('Length')"); // descending
    await page.waitForFunction(
      () => document.querySelector("#list-rows .list-row").children[5].textContent === "345",
    );
    const lengths = await page.$$eval("#list-rows .list-row", (rows) =>
      rows.slice(0, 3).map((r) => r.children[5].textContent),
    );
    assert.deepEqual(lengths, ["345", "254", "144"]);
  });

  test("keyboard navigation moves the selection", async () => {
    await page.focus("#list-viewport");
    await page.keyboard.press("Home");
    await page.keyboard.press("ArrowDown");
    await page.waitForFunction(
      () => document.querySelector("#list-rows .list-row.selected")?.dataset.index === "1",
    );
  });

  const suggestions = () =>
    page.$$eval("#suggest .suggest-item", (rows) =>
      rows.map((r) => ({
        label: r.querySelector(".suggest-label").textContent,
        detail: r.querySelector(".suggest-detail")?.textContent ?? "",
        desc: r.querySelector(".suggest-desc")?.textContent ?? "",
      })),
    );

  test("autocomplete suggests fields with type and description", async () => {
    await page.fill("#filter-input", "");
    await page.focus("#filter-input");
    await page.keyboard.type("ip.sr");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    const items = await suggestions();
    const src = items.find((i) => i.label === "ip.src");
    assert.ok(src, JSON.stringify(items));
    assert.equal(src.detail, "IPv4 address");
    assert.match(src.desc, /Source Address/);
    assert.ok(items.every((i) => i.label.startsWith("ip.sr")));
    assert.equal(await page.getAttribute("#filter-input", "aria-expanded"), "true");
    // "ip.sr" is half-typed: the box turns red, but its error line waits
    // while the suggestions are open (it shows if the list closes on it).
    await page.waitForSelector("#filter-input.invalid");
    assert.ok(await page.$eval("#filter-error", (e) => e.classList.contains("hidden")));
    await page.keyboard.press("Escape");
    await page.waitForSelector("#suggest.hidden", { state: "attached" });
    assert.match(await page.textContent("#filter-error"), /ip\.sr/);
    await page.keyboard.press("Control+Space");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    // Tab accepts the first (exact-prefix) suggestion.
    await page.keyboard.press("Tab");
    assert.equal(await page.inputValue("#filter-input"), "ip.src");
    await page.waitForSelector("#suggest.hidden", { state: "attached" });
  });

  test("operators are offered after a field, then the filter applies", async () => {
    await page.keyboard.type(" ");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    const ops = (await suggestions()).map((i) => i.label);
    assert.deepEqual(ops.slice(0, 3), ["==", "!=", ">"]);
    assert.ok(ops.includes("contains"));
    await page.keyboard.press("ArrowDown"); // Enter accepts once a suggestion is picked
    await page.keyboard.press("Enter");
    assert.equal(await page.inputValue("#filter-input"), "ip.src == ");
    await page.keyboard.type("93.184.216.34");
    // (A complete value: nothing more to suggest.)
    await page.waitForSelector("#suggest.hidden", { state: "attached" });
    await page.keyboard.press("Enter");
    await page.waitForFunction(() =>
      /Displayed: 5/.test(document.querySelector("#status-left").textContent),
    );
    assert.ok(
      hostLog.some((m) => m.type === "filterApplied" && m.expr === "ip.src == 93.184.216.34"),
    );
  });

  test("values are suggested after a field and a comparison, as the filter needs them", async () => {
    await page.fill("#filter-input", "");
    await page.focus("#filter-input");
    await page.keyboard.type("ip.src == ");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    assert.deepEqual(await suggestions(), [
      { label: "192.168.1.10", detail: "6 packets", desc: "" },
      { label: "93.184.216.34", detail: "5 packets", desc: "" },
    ]);
    // Typing narrows them; Tab takes one.
    await page.keyboard.type("93");
    await page.waitForFunction(
      () => document.querySelectorAll("#suggest:not(.hidden) .suggest-item").length === 1,
    );
    await page.keyboard.press("Tab");
    assert.equal(await page.inputValue("#filter-input"), "ip.src == 93.184.216.34 ");
    // Then the logical operators, as after any complete comparison.
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    assert.equal((await suggestions())[0].label, "&&");
    await page.keyboard.press("Escape");
    // Strings quoted; in a string, the string is replaced and closed.
    await page.fill("#filter-input", "");
    await page.keyboard.type('http.host == "ex');
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    assert.deepEqual(await suggestions(), [
      { label: '"example.com"', detail: "1 packet", desc: "" },
    ]);
    await page.keyboard.press("Tab");
    assert.equal(await page.inputValue("#filter-input"), 'http.host == "example.com" ');
    await page.waitForSelector("#filter-input.valid");
    await page.keyboard.press("Escape");
    // Booleans as the filter writes them.
    await page.fill("#filter-input", "");
    await page.keyboard.type("tcp.flags.syn == ");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    assert.deepEqual((await suggestions()).map((i) => i.label).sort(), ["0", "1"]);
    await page.keyboard.press("Escape");
    // No values for a regex.
    await page.fill("#filter-input", "");
    await page.keyboard.type('http.host matches "e');
    await page.waitForTimeout(300);
    assert.ok(await page.$eval("#suggest", (s) => s.classList.contains("hidden")));
    // A reload (or another capture) closes the old capture's values: picking
    // one would put a value of the old capture into the filter (Codex review).
    await page.fill("#filter-input", "");
    await page.keyboard.type("ip.src == ");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    const info = await client.request(
      "open",
      { path: path.join(ROOT, "test", "fixtures", "http.pcap"), columns: ["tcp.stream"] },
      { timeoutMs: 0 },
    );
    await post({
      type: "init",
      info,
      columns: customCols,
      layout,
      timeFormat: "relative",
      quickDetail: { after: 20000, window: 300 },
      filter: "",
      history: ["tcp.port == 80"],
      savedFilters,
      elapsedMs: 12,
      names: "Names: MAC",
    });
    // At once, not only when the focus leaves the box (init moves it to the list).
    assert.deepEqual(
      await page.$eval("#suggest", (s) => [s.classList.contains("hidden"), s.children.length]),
      [true, 0],
    );
    await page.fill("#filter-input", "");
  });

  test("arrow keys, Tab and Escape drive the dropdown", async () => {
    await page.fill("#filter-input", "");
    await page.keyboard.type("tcp.fl");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    const second = (await suggestions())[1].label;
    await page.keyboard.press("Tab");
    assert.equal(await page.inputValue("#filter-input"), second);
    await page.keyboard.type(" && udp.");
    await page.waitForSelector("#suggest:not(.hidden) .suggest-item");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#suggest.hidden", { state: "attached" });
    assert.equal(await page.inputValue("#filter-input"), `${second} && udp.`); // first Escape only closes
  });

  test("saved and recent filters menu: apply, save and manage", async () => {
    // Empty input: the ★ menu lists saved and recent filters.
    await page.fill("#filter-input", "");
    await page.click("#filter-saved");
    let items = await suggestions();
    assert.deepEqual(
      items.map((i) => i.label),
      ["Web", "tcp.port == 80", "Manage saved filters…"],
    );
    await page.click("#suggest .suggest-item:has-text('Web')");
    await page.waitForFunction(() =>
      /Displayed: 2/.test(document.querySelector("#status-left").textContent),
    );
    assert.equal(await page.inputValue("#filter-input"), "http");

    // Save the current filter; the host answers with the updated list.
    await page.fill("#filter-input", "tcp.len == 0");
    await page.click("#filter-saved");
    await page.click("#suggest .suggest-item:has-text('Save this filter')");
    await page.fill("#filter-input", "");
    await page.focus("#filter-input");
    await page.keyboard.press("ArrowDown"); // also opens the menu on an empty input
    // The host answers asynchronously; the open menu refreshes when it does.
    await page.waitForSelector("#suggest .suggest-item:has-text('Saved 1')");
    assert.deepEqual(hostLog.filter((m) => m.type === "saveFilter").pop(), {
      type: "saveFilter",
      expr: "tcp.len == 0",
    });
    items = await suggestions();
    assert.ok(
      items.some((i) => i.label === "Saved 1" && i.desc === "tcp.len == 0"),
      JSON.stringify(items),
    );
    await page.click("#suggest .suggest-item:has-text('Manage saved filters')");
    await expectHostLast({ type: "manageSavedFilters" });
  });

  test("an unknown custom column is dropped instead of breaking the list", async () => {
    await post({
      type: "columns",
      columns: [
        { field: "tcp.stream", title: "Stream" },
        { field: "no.such.field", title: "Typo" },
      ],
    });
    await page.waitForFunction(() =>
      /no\.such\.field/.test(document.querySelector("#filter-error").textContent),
    );
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length > 0,
    );
    // An emptied filter box's validation (250 ms later) clears errors, not notices.
    await page.focus("#filter-input");
    await page.keyboard.type("x");
    await page.keyboard.press("Backspace");
    await page.waitForTimeout(400);
    assert.match(await page.textContent("#filter-error"), /no\.such\.field/);
    await page.keyboard.press("Escape");
    const headers = await page.$$eval("#list-header > div", (cells) =>
      cells.map((c) => c.firstChild.textContent),
    );
    assert.deepEqual(headers.slice(-2), ["Info", "Stream"]);
  });

  test("the selection is reported and the packet list offers Follow Stream", async () => {
    await page.click("#filter-clear");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    await page.click("#list-header > div:has-text('No.')"); // back to frame order
    await page.waitForFunction(() => {
      const row = document.querySelectorAll("#list-rows .list-row")[3];
      return row && !row.classList.contains("loading") && row.children[0].textContent === "4";
    });
    await rightClick(page.locator("#list-rows .list-row >> nth=3")); // frame 4 (HTTP GET)
    assert.ok(hostLog.some((m) => m.type === "selection" && m.frame === 4));
    // The clicked cell's filter entries come first; what can't apply isn't listed
    // (nothing is colorized: no Reset Colorization; no comment: no Delete).
    const items = await menuLabels();
    assert.deepEqual(items.slice(0, 5), [
      "Apply as Filter",
      "Prepare as Filter",
      "Conversation Filter",
      "Colorize Conversation",
      "Follow",
    ]);
    assert.ok(!items.includes("Reset Colorization") && !items.includes("Delete Packet Comment"));
    assert.equal(
      await page.textContent("#context-menu .item:has-text('Mark Packet') .keys"),
      process.platform === "darwin" ? "⌘M" : "Ctrl+M",
    );
    // Follow ▸ offers the streams of the packet's own protocols.
    await pickMenu("Follow");
    await page.waitForSelector("#context-menu-1 .item .label:text-is('HTTP Stream')");
    assert.deepEqual(await menuLabels(1), ["TCP Stream", "HTTP Stream", "TCP Stream Graph"]);
    await pickMenu("HTTP Stream");
    await expectHostLast({ type: "follow", proto: "http", frame: 4 });
    assert.ok(await page.isHidden("#context-menu-1"), "picking closes every menu");
    await rightClick(page.locator("#list-rows .list-row >> nth=3"));
    await pickMenu("Decode As…");
    await expectHostLast({ type: "decodeAs", frame: 4 });
  });

  test("Conversation Filter and Colorize Conversation list the packet's conversations", async () => {
    await cleanView();
    const conversations = () => rightClick(rowEl(4));
    await conversations();
    await pickMenu("Conversation Filter");
    await page.waitForSelector("#context-menu-1 .item .label:text-is('TCP')");
    assert.deepEqual(await menuLabels(1), ["Ethernet", "IPv4", "TCP"]);
    await pickMenu("TCP");
    await page.waitForFunction(() =>
      /Displayed: 11/.test(document.querySelector("#status-left").textContent),
    );
    assert.equal(await page.inputValue("#filter-input"), "tcp.stream eq 0");

    await conversations();
    await pickMenu("Colorize Conversation", "IPv4");
    await expectHostLast(
      {
        type: "colorizeConversation",
        filter: "ip.addr == 192.168.1.10 && ip.addr == 93.184.216.34",
      },
      { ofType: true },
    );
    // The host colors it with a temporary rule: Reset Colorization comes alive.
    await post({
      type: "coloring",
      coloringId: 0,
      temporary: 1,
      rules: [{ name: "Conversation", foreground: "#12272e", background: "#ffc0c0" }],
    });
    await conversations();
    await pickMenu("Reset Colorization");
    await expectHostLast(
      { type: "runCommand", id: "pcapViewer.resetColorization" },
      { ofType: true },
    );
    await post({ type: "coloring", coloringId: 0, temporary: 0, rules: [] });
    await cleanView();
    await rowEl(4).click(); // (the next test starts on frame 4)
    await waitSelected(4);
  });

  test("Compare with Packet… and Compare 2 Selected Packets reach the host", async () => {
    await cleanView();
    await rightClick(rowEl(4));
    await pickMenu("Compare with Packet…");
    await expectHostLast({ type: "compare", frames: [4] }, { ofType: true });
    await rowEl(7).click({ modifiers: ["ControlOrMeta"] });
    await rightClick(rowEl(7));
    await pickMenu("Compare 2 Selected Packets");
    await expectHostLast({ type: "compare", frames: [4, 7] }, { ofType: true });
    await rowEl(4).click(); // (the next test starts on frame 4, alone)
    await waitSelected(4);
  });

  test("coloring rules color the rows; Colorize and Export Bytes reach the host", async () => {
    // Frame 4 is still selected from the previous test.
    const rules = [
      { name: "HTTP", filter: "http", foreground: "#12272e", background: "#e4ffc7" },
      { name: "TCP", filter: "tcp", foreground: "#000000", background: "#e7e6ff" },
    ];
    // A separate coloring pass shows its progress until the colors arrive.
    await post({ type: "coloringProgress", fraction: null });
    await page.waitForFunction(() =>
      / · Coloring…$/.test(document.querySelector("#status-left")?.textContent ?? ""),
    );
    await post({ type: "coloringProgress", fraction: 0.4 });
    await page.waitForFunction(() =>
      / · Coloring… 40%$/.test(document.querySelector("#status-left")?.textContent ?? ""),
    );
    const res = await client.request(
      "set_coloring",
      {
        rules: rules.map(({ filter, foreground, background }) => ({
          filter,
          foreground,
          background,
        })),
      },
      { timeoutMs: 0 },
    );
    await post({
      type: "coloring",
      coloringId: res.coloringId,
      rules: rules.map(({ name, foreground, background }) => ({ name, foreground, background })),
    });
    await page.waitForFunction(
      () => !/Coloring/.test(document.querySelector("#status-left")?.textContent ?? ""),
    );
    await page.waitForFunction(() =>
      document.querySelector("#list-rows .list-row")?.classList.contains("colored"),
    );
    const rows = await page.$$eval("#list-rows .list-row", (els) =>
      els.map((r) => ({
        frame: r.children[0].textContent,
        selected: r.classList.contains("selected"),
        rule: r.style.getPropertyValue("--rule-bg"),
        bg: getComputedStyle(r).backgroundColor,
      })),
    );
    // (No theme class on <body> here: a light theme, rules drawn in full.)
    assert.equal(rows[0].bg, "rgb(231, 230, 255)"); // TCP handshake: rule 2
    assert.equal(rows[6].bg, "rgb(228, 255, 199)"); // frame 7, HTTP response: rule 1
    assert.deepEqual(
      { frame: rows[3].frame, selected: rows[3].selected, rule: rows[3].rule },
      { frame: "4", selected: true, rule: "" },
    ); // selection colors win

    // pcapViewer.coloringStyle "auto" draws rules for the theme: in a dark theme
    // Wireshark's light rules become a tint (theme text, a stripe in the rule's
    // color), in high contrast only the stripe; an explicit style wins.
    const firstRow = () =>
      page.$$eval("#list-rows .list-row", ([r]) => ({
        mode: ["full", "subtle", "stripe"].find((m) => r.classList.contains(`rule-${m}`)),
        bg: getComputedStyle(r).backgroundColor,
        color: getComputedStyle(r).color,
        stripe: getComputedStyle(r, "::after").backgroundColor,
      }));
    const drawnAs = (mode) =>
      page.waitForFunction(
        (m) => document.querySelector("#list-rows .list-row")?.classList.contains(`rule-${m}`),
        mode,
      );
    await page.evaluate(() => {
      const root = document.documentElement.style;
      root.setProperty("--vscode-editor-background", "#1f1f1f");
      root.setProperty("--vscode-foreground", "#cccccc");
      document.body.classList.add("vscode-dark"); // as VS Code does on a theme change
    });
    await drawnAs("subtle");
    let first = await firstRow();
    assert.equal(first.stripe, "rgb(231, 230, 255)", "a stripe in the rule's color");
    assert.notEqual(first.bg, "rgb(231, 230, 255)", "a tint, not the rule's background");
    assert.equal(first.color, "rgb(204, 204, 204)", "the theme's text color");
    await page.evaluate(() =>
      document.body.classList.replace("vscode-dark", "vscode-high-contrast"),
    );
    await drawnAs("stripe");
    first = await firstRow();
    assert.equal(first.stripe, "rgb(231, 230, 255)");
    assert.notEqual(first.bg, "rgb(231, 230, 255)", "no background in high contrast");
    // High-contrast themes define no selection fill: the selection is a border.
    await page.evaluate(() =>
      document.documentElement.style.setProperty("--vscode-contrastActiveBorder", "#f38518"),
    );
    assert.deepEqual(
      await page.$eval("#list-rows .list-row.selected", (r) => {
        const style = getComputedStyle(r);
        return [style.outlineStyle, style.outlineColor];
      }),
      ["solid", "rgb(243, 133, 24)"],
    );
    await post({ type: "coloringStyle", style: "full" });
    await drawnAs("full");
    assert.equal((await firstRow()).bg, "rgb(231, 230, 255)", "full wins over the theme");
    await post({ type: "coloringStyle", style: "auto" });
    await page.evaluate(() => {
      document.body.classList.remove("vscode-high-contrast");
      document.documentElement.style.removeProperty("--vscode-contrastActiveBorder");
      document.documentElement.style.removeProperty("--vscode-editor-background");
      document.documentElement.style.removeProperty("--vscode-foreground");
    });
    await drawnAs("full");

    await page.click("#detail-tree .node-row:has-text('Source Address')", { button: "right" });
    await pickMenu("Colorize with Filter…");
    await expectHostLast({ type: "colorize", filter: "ip.src == 192.168.1.10" });
    await rightClick(page.locator("#list-rows .list-row >> nth=3"));
    await pickMenu("Export Packet Bytes…");
    await expectHostLast({ type: "exportBytes", frame: 4 });

    await post({ type: "coloring", coloringId: 0, rules: [] }); // coloring turned off
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.colored"));
    await post({ type: "coloringProgress", fraction: 0.1 });
    await post({ type: "coloringProgress", fraction: null, done: true }); // failed or cancelled
    await page.waitForFunction(
      () => !/Coloring/.test(document.querySelector("#status-left")?.textContent ?? ""),
    );
  });

  const statusText = () => page.textContent("#status-left");

  test("✨ Ask AI: describe the packets, pick a suggestion, Enter applies it", async () => {
    await page.click("#filter-clear");
    await page.waitForFunction(
      () => !/Displayed/.test(document.querySelector("#status-left").textContent),
    );
    assert.ok(
      await page.$eval("#filter-ai", (b) => b.classList.contains("hidden")),
      "hidden until the host says a model is available",
    );
    await post({ type: "aiAvailable", available: true });
    await page.waitForSelector("#filter-ai:not(.hidden)");

    await page.fill("#filter-input", "tcp"); // typed, not applied (its completions close in ask mode)
    aiReply = {
      suggestions: [
        {
          filter: "tcp.flags.syn == 1",
          explanation: "Connection attempts: packets with the SYN flag set",
        },
        { filter: "tcp.flags.reset == 1", explanation: "Connections that were reset" },
      ],
    };
    await page.click("#filter-ai");
    assert.equal(await page.inputValue("#filter-input"), "");
    assert.match(await page.getAttribute("#filter-input", "placeholder"), /Describe the packets/);
    await page.type("#filter-input", "tcp connection attempts");
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(
      await page.$eval("#suggest", (s) => s.classList.contains("hidden")),
      "no field completions while describing",
    );
    await page.press("#filter-input", "Enter");
    await page.waitForSelector("#suggest .suggest-item.kind-ai");
    assert.equal(
      hostLog.filter((m) => m.type === "aiSuggest").at(-1).request,
      "tcp connection attempts",
    );
    const items = await page.$$eval("#suggest .suggest-item", (els) =>
      els.map((e) => [
        e.querySelector(".suggest-label").textContent,
        e.querySelector(".suggest-desc").textContent,
      ]),
    );
    assert.deepEqual(items, [
      ["tcp.flags.syn == 1", "Connection attempts: packets with the SYN flag set"],
      ["tcp.flags.reset == 1", "Connections that were reset"],
    ]);
    assert.equal(
      await page.inputValue("#filter-input"),
      "tcp",
      "the filter text is back while choosing",
    );

    await page.click("#suggest .suggest-item >> nth=0");
    assert.equal(await page.inputValue("#filter-input"), "tcp.flags.syn == 1");
    assert.doesNotMatch(await statusText(), /Displayed/, "picking a suggestion doesn't apply it");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(() =>
      /Displayed: 2/.test(document.querySelector("#status-left").textContent),
    ); // SYN and SYN/ACK
  });

  test("✨ Ask AI: Esc cancels, no suggestions show a message, the action hides when unavailable", async () => {
    aiReply = null; // the host doesn't answer: the request stays in flight
    await page.click("#filter-ai");
    await page.type("#filter-input", "something slow");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(() =>
      /Asking the language model/.test(document.querySelector("#filter-error").textContent),
    );
    await page.press("#filter-input", "Escape");
    const asked = hostLog.filter((m) => m.type === "aiSuggest").at(-1);
    await waitForHost((m) => m.type === "aiCancel" && m.id === asked.id); // host messages arrive asynchronously
    assert.equal(
      await page.inputValue("#filter-input"),
      "tcp.flags.syn == 1",
      "Esc restores the filter",
    );
    assert.ok(await page.$eval("#filter-error", (e) => e.classList.contains("hidden")));

    aiReply = {
      suggestions: [],
      message: "The language model didn't come up with a valid display filter.",
    };
    await page.click("#filter-ai");
    await page.type("#filter-input", "gibberish");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(() =>
      /didn't come up with a valid display filter/.test(
        document.querySelector("#filter-error").textContent,
      ),
    );
    assert.equal(await page.inputValue("#filter-input"), "tcp.flags.syn == 1");

    await post({ type: "aiAvailable", available: false });
    await page.waitForSelector("#filter-ai.hidden", { state: "attached" });
    // Autocomplete works as before.
    await page.fill("#filter-input", "");
    await page.type("#filter-input", "tcp.fla");
    await page.waitForSelector("#suggest .suggest-item.kind-field");
  });

  // ---------------------------------------------------------------- navigation & customisation

  const status = () => page.textContent("#status-left");
  const waitSelected = (n) =>
    page.waitForFunction(
      (f) =>
        new RegExp(`(Selected packet: ${f}(\\D|$)|showing ${f}\\))`).test(
          document.querySelector("#status-left").textContent,
        ),
      n,
    );
  const rowEl = (frame) => page.locator("#list-rows .list-row").nth(frame - 1); // unfiltered, unsorted view
  const command = (name) => post({ type: "command", command: name });
  const headerIds = () =>
    page.$$eval("#list-header > div", (cells) => cells.map((c) => c.dataset.id));

  /** Open another capture in the viewer, as the host would after a reload. */
  async function reopenCapture(file, extra = {}, label = "Names: MAC", lua = "") {
    // (init applies the filter box's text when it names no filter: a test that
    // failed midway must not leave its filter to the next capture.)
    await page.fill("#filter-input", "");
    const info = await client.request(
      "open",
      { path: path.join(ROOT, "test", "fixtures", file), columns: ["tcp.stream"], ...extra },
      { timeoutMs: 0 },
    );
    await post({
      type: "init",
      info,
      columns: customCols,
      layout,
      timeFormat: "relative",
      quickDetail: { after: 20000, window: 300 },
      filter: "",
      history: [],
      savedFilters,
      elapsedMs: 1,
      names: label,
      lua,
    });
    await page.waitForFunction(
      (n) => document.querySelector("#status-left").textContent.includes(`Packets: ${n}`),
      info.frames,
    );
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length >= 11,
    );
  }

  /**
   * Right-click a packet-list row or cell, or a tree node, and wait for the menu.
   * A row whose page is being fetched again is drawn as loading for a moment and
   * opens no menu: then try again.
   * @param {import("playwright-core").Locator} target
   */
  async function rightClick(target) {
    for (let attempt = 1; ; attempt++) {
      await target.click({ button: "right" });
      try {
        await page.waitForSelector("#context-menu:not(.hidden)", { timeout: 2000 });
        return;
      } catch (err) {
        if (attempt === 5) {
          throw err;
        }
      }
    }
  }

  /** @param {string} text */
  const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

  /** The item labelled `label` in the open context menus (the deepest pane first). */
  function menuItem(label) {
    return page
      .locator(".context-menu:not(.hidden):not(.command-menu) .item")
      .filter({ has: page.locator(".label", { hasText: new RegExp(`^${escapeRe(label)}$`) }) })
      .last();
  }

  /** Pick a path through the context menus: every label but the last opens a submenu. */
  async function pickMenu(...path) {
    for (const label of path) {
      await menuItem(label).click();
    }
  }

  /** The labels of the root menu (level 0) or of the submenu open at `level`. */
  async function menuLabels(level = 0) {
    const pane = level ? `#context-menu-${level}` : "#context-menu";
    await page.waitForSelector(`${pane} .item .label`);
    return page.$$eval(`${pane} .item .label`, (els) => els.map((e) => e.textContent));
  }

  async function cleanView() {
    await post({ type: "aiAvailable", available: false });
    for (let i = 0; i < 4 && (await page.isVisible("#context-menu")); i++) {
      await page.keyboard.press("Escape"); // a failed menu test must not block the rest
    }
    for (const dialog of ["#shortcuts", "#builder"]) {
      if (await page.isVisible(dialog)) {
        await page.keyboard.press("Escape"); // a failed dialog test must not block the rest
      }
    }
    await page.click("#filter-clear");
    await page.waitForFunction(
      () => !/Displayed/.test(document.querySelector("#status-left").textContent),
    );
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    const sorted = await page.$("#list-header .sort-indicator");
    if (sorted) {
      await page.click("#list-header > div:has(.sort-indicator)"); // cycle the sort off
      await page.click("#list-header > div:has(.sort-indicator)");
    }
  }

  test("Find Packet: Ctrl+F, string / hex / filter, F3, errors and Esc", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    await page.keyboard.press("Control+f");
    await page.waitForSelector("#find-bar:not(.hidden)");
    assert.equal(await page.evaluate(() => document.activeElement.id), "find-input");
    // VS Code's find widget: ↑/↓ and × are icon buttons, none of them primary.
    assert.deepEqual(
      await page.$$eval("#find-bar button", (b) =>
        b.map((x) => [x.getAttribute("aria-label"), x.classList.contains("icon")]),
      ),
      [
        ["Previous match", true],
        ["Next match", true],
        ["Close", true],
      ],
    );

    await page.selectOption("#find-mode", "string");
    assert.ok(await page.isVisible("#find-case-label"));
    await page.fill("#find-input", "INDEX.HTML");
    await page.press("#find-input", "Enter");
    await waitSelected(4);
    assert.equal(await page.textContent("#find-status"), "Packet 4");
    await page.press("#find-input", "Enter"); // the only match: wraps to itself
    await page.waitForFunction(() =>
      /wrapped/.test(document.querySelector("#find-status").textContent),
    );

    await page.selectOption("#find-mode", "hex");
    await page.fill("#find-input", "xyz");
    assert.equal(await page.textContent("#find-status"), "Not hex bytes");
    assert.ok(await page.$eval("#find-input", (i) => i.classList.contains("invalid")));
    await page.fill("#find-input", "47 45 54"); // "GET"
    await page.press("#find-input", "Enter");
    await page.waitForFunction(() =>
      /Packet 4/.test(document.querySelector("#find-status").textContent),
    );

    await page.selectOption("#find-mode", "filter");
    await page.fill("#find-input", "tcp.flags.fin == 1");
    await page.press("#find-input", "Enter");
    await waitSelected(9);
    await page.keyboard.press("F3");
    await waitSelected(10);
    await page.keyboard.press("Shift+F3");
    await waitSelected(9);

    await page.fill("#find-input", "tcp.port ==");
    await page.press("#find-input", "Enter");
    await page.waitForFunction(() =>
      document.querySelector("#find-status").classList.contains("error"),
    );
    // One line on the bar, the whole message in its tooltip.
    const status = await page.$eval("#find-status", (e) => [e.textContent, e.title]);
    assert.ok(status[0] && !/[\n^]/.test(status[0]), status[0]);
    assert.ok(status[1].startsWith(status[0]), status[1]);
    await page.selectOption("#find-mode", "string");
    await page.fill("#find-input", "no such text anywhere");
    await page.press("#find-input", "Enter");
    // Where it looked, not just "Not found"; and that Match case was on.
    await page.waitForFunction(
      () => document.querySelector("#find-status").textContent === "No match in the packet bytes",
    );
    await page.check("#find-case");
    await page.press("#find-input", "Enter");
    await page.waitForFunction(
      () =>
        document.querySelector("#find-status").textContent ===
        "No match in the packet bytes, with Match case on",
    );
    await page.uncheck("#find-case");

    // Closing the bar stops a search still running: it used to jump to its
    // match after the bar was gone.
    await page.selectOption("#find-in", "details");
    await page.fill("#find-input", "Content-Type: text");
    await page.press("#find-input", "Enter");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#find-bar.hidden", { state: "attached" });
    await page.waitForTimeout(1500);
    assert.match(
      await page.textContent("#status-left"),
      /Selected packet: 9(\D|$)/,
      "no jump after the bar closed",
    );
    await page.keyboard.press("Control+f");
    await page.waitForSelector("#find-bar:not(.hidden)");
    await page.selectOption("#find-in", "bytes");

    // Text can be looked for in the packet list or the packet details instead of the bytes.
    assert.ok(await page.isVisible("#find-in"));
    await page.selectOption("#find-in", "list");
    assert.match(await page.getAttribute("#find-input", "placeholder"), /packet list/);
    await page.fill("#find-input", "200 ok");
    await page.press("#find-input", "Enter");
    await waitSelected(6); // the Info column of the response's first segment
    await page.selectOption("#find-in", "details");
    await page.selectOption("#find-mode", "regex");
    assert.ok(await page.isVisible("#find-in"), "regex searches pick where too");
    await page.fill("#find-input", "^content-type: text/");
    await page.press("#find-input", "Enter");
    await waitSelected(7);
    // The matching field is selected (and its protocol expanded) once the details show.
    await page.waitForFunction(() =>
      /^Content-Type: text\/html/.test(
        document.querySelector("#detail-tree .node-row.selected")?.textContent ?? "",
      ),
    );
    await page.selectOption("#find-mode", "hex");
    assert.ok(await page.isHidden("#find-in"), "hex is always the bytes");
    await page.fill("#find-input", "");

    await page.press("#find-input", "Escape");
    assert.ok(await page.$eval("#find-bar", (b) => b.classList.contains("hidden")));
  });

  test("empty list: a filter matching nothing says why and what to try", async () => {
    await cleanView();
    const applyTyped = async (expr) => {
      await page.fill("#filter-input", expr);
      await page.press("#filter-input", "Enter");
    };
    const hints = () => page.textContent("#list-empty .empty-hints");

    // A field no packet has.
    await applyTyped('dns.qry.name == "example.com"');
    await page.waitForSelector("#list-empty:not(.hidden) .empty-title");
    assert.equal(
      await page.textContent("#list-empty .empty-title"),
      "No packets match this filter",
    );
    assert.equal(
      await page.textContent("#list-empty .empty-filter"),
      'dns.qry.name == "example.com"',
    );
    await page.waitForFunction(() =>
      /No packet in this capture has dns\.qry\.name/.test(
        document.querySelector("#list-empty .empty-hints")?.textContent ?? "",
      ),
    );

    // A case-sensitive comparison: the hint's filter applies with one click.
    await applyTyped('http.host == "Example.com"');
    await page.waitForFunction(() =>
      /case-sensitive/.test(document.querySelector("#list-empty .empty-hints")?.textContent ?? ""),
    );
    assert.match(await hints(), /lower\(http\.host\) == "example\.com"/);
    await page.click("#list-empty .empty-hints button:has-text('Apply')");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 1,
    );
    assert.deepEqual(await rowNumbers(), [4]);
    assert.ok(await page.isHidden("#list-empty"));
    assert.equal(await page.inputValue("#filter-input"), 'lower(http.host) == "example.com"');

    // Every field occurs: the values are worth a look; Previous Filter goes back.
    await applyTyped("frame.len > 99999");
    await page.waitForFunction(() =>
      /Every field occurs/.test(
        document.querySelector("#list-empty .empty-hints")?.textContent ?? "",
      ),
    );
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
    const prev = page.locator("#list-empty button:has-text('Previous Filter')");
    assert.match(await prev.getAttribute("title"), /lower\(http\.host\)/);
    await page.click("#list-empty button:has-text('Values of frame.len')");
    await page.waitForSelector("#builder:not(.hidden)");
    assert.equal(await page.inputValue("#builder-search"), "frame.len");
    await page.waitForSelector("#builder-values [role=option]");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#builder.hidden", { state: "attached" });
    // From the keyboard: the button goes away with the empty list, and the
    // focus goes to the packet list (it fell to the page, Tab began again).
    await prev.focus();
    await page.keyboard.press("Enter");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 1,
    );
    await page.waitForFunction(() => document.activeElement?.id === "list-viewport");

    // Edit Filter focuses the box; Clear Filter shows every packet again.
    await applyTyped("frame.len > 99999");
    await page.waitForSelector("#list-empty:not(.hidden) .empty-actions");
    await page.click("#list-empty button:has-text('Edit Filter')");
    assert.equal(await page.evaluate(() => document.activeElement.id), "filter-input");
    await page.click("#list-empty button:has-text('Clear Filter')");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    assert.ok(await page.isHidden("#list-empty"));
  });

  test("filter builder: search a field, pick a relation and a seen value, apply or insert", async () => {
    await cleanView();
    await page.click("#filter-build");
    await page.waitForSelector("#builder:not(.hidden)");
    assert.equal(await page.evaluate(() => document.activeElement.id), "builder-search");
    // Search by description; the first match is active, Enter takes it.
    await page.fill("#builder-search", "time to live");
    await page.waitForSelector(
      "#builder-fields [role=option][aria-selected=true]:has-text('ip.ttl')",
    );
    await page.press("#builder-search", "Enter");
    assert.match(await page.textContent("#builder-field"), /Time to Live \(ip\.ttl\)/);
    assert.equal(await page.inputValue("#builder-op"), "==");
    assert.equal(await page.evaluate(() => document.activeElement.id), "builder-value");
    // The values seen in the capture, with their packet counts.
    await page.waitForSelector("#builder-values [role=option]");
    assert.match(await page.textContent("#builder-values-status"), /1 value in 11 packets/);
    await page.click("#builder-values [role=option]:has-text('64')");
    assert.equal(await page.inputValue("#builder-value"), "64");
    assert.equal(await page.textContent("#builder-preview"), "ip.ttl == 64");
    await page.waitForSelector("#builder-apply:not([disabled])");
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
    await page.click("#builder-apply");
    await page.waitForSelector("#builder.hidden", { state: "attached" });
    await page.waitForFunction(() =>
      /Displayed: 11/.test(document.querySelector("#status-left").textContent),
    );
    assert.equal(await page.inputValue("#filter-input"), "ip.ttl == 64");

    // With a filter in the bar the term is added with "and"; `in` takes a list.
    await command("buildFilter");
    await page.waitForSelector("#builder:not(.hidden)");
    assert.equal(await page.inputValue("#builder-combine"), "and");
    await page.fill("#builder-search", "http.request.method");
    await page.waitForSelector(
      "#builder-fields [role=option][aria-selected=true]:has-text('http.request.method')",
    );
    await page.press("#builder-search", "Enter");
    await page.selectOption("#builder-op", "in");
    await page.fill("#builder-value", "GET, POST");
    assert.equal(
      await page.textContent("#builder-preview"),
      '(ip.ttl == 64) && (http.request.method in {"GET", "POST"})',
    );
    await page.waitForSelector("#builder-insert:not([disabled])");
    await page.click("#builder-insert");
    await page.waitForSelector("#builder.hidden", { state: "attached" });
    assert.equal(
      await page.inputValue("#filter-input"),
      '(ip.ttl == 64) && (http.request.method in {"GET", "POST"})',
    );
    assert.equal(await page.evaluate(() => document.activeElement.id), "filter-input");

    // From a field of the details: field and value filled in; Esc closes, focus goes back.
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    const ipv4 = page.locator("#detail-tree .node-row:has-text('Internet Protocol Version 4')");
    if ((await ipv4.evaluate((r) => r.parentElement?.getAttribute("aria-expanded"))) !== "true") {
      await ipv4.locator(".twisty").click();
    }
    await page.click("#detail-tree .node-row:has-text('Source Address')", { button: "right" });
    await pickMenu("Build Filter from Field…");
    await page.waitForSelector("#builder:not(.hidden)");
    await page.waitForFunction(
      () => document.querySelector("#builder-preview").textContent !== "—",
    );
    assert.equal(await page.textContent("#builder-preview"), "ip.src == 192.168.1.10");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#builder.hidden", { state: "attached" });
    assert.equal(await page.evaluate(() => document.activeElement.id), "detail-tree");
  });

  test("keyboard shortcuts: ? and the command open the list, Esc closes it", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    await page.keyboard.press("?");
    await page.waitForSelector("#shortcuts:not(.hidden)");
    assert.equal(await page.evaluate(() => document.activeElement.id), "shortcuts-close");
    const captions = await page.$$eval("#shortcuts-body caption", (cs) =>
      cs.map((c) => c.textContent),
    );
    assert.deepEqual(captions, [
      "Packet list",
      "Packet details",
      "Find and filter",
      "Help",
      "Commands",
    ]);
    // The commands' key bindings come from package.json, as the platform shows them.
    const rows = await page.$$eval("#shortcuts-body tr", (trs) =>
      trs.map((tr) => [...tr.children].map((td) => td.textContent)),
    );
    assert.ok(
      rows.some(([k, action]) => k === "F3 / Shift+F3" && /Next \/ previous match/.test(action)),
    );
    assert.ok(
      rows.some(([k, action]) => /^(Ctrl\+M|⌘M)$/.test(k) && /Mark/.test(action)),
      JSON.stringify(rows.slice(-12)),
    );
    // Tab stays inside the dialog; Esc closes it and the focus goes back.
    await page.keyboard.press("Tab");
    assert.equal(await page.evaluate(() => document.activeElement.id), "shortcuts-body");
    await page.keyboard.press("Tab");
    assert.equal(await page.evaluate(() => document.activeElement.id), "shortcuts-close");
    // Not the bytes pane: the harness has no theme (see the packet diagram test).
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
    await page.keyboard.press("Escape");
    await page.waitForSelector("#shortcuts.hidden", { state: "attached" });
    assert.equal(await page.evaluate(() => document.activeElement.id), "list-viewport");
    // ? in the filter box is just a character.
    await page.click("#filter-input");
    await page.keyboard.press("?");
    assert.ok(await page.$eval("#shortcuts", (d) => d.classList.contains("hidden")));
    await page.fill("#filter-input", "");
    // "PCAP: Keyboard Shortcuts" (the command palette, ☰) opens it too; a click outside closes it.
    await command("showShortcuts");
    await page.waitForSelector("#shortcuts:not(.hidden)");
    await page.mouse.click(5, 5);
    await page.waitForSelector("#shortcuts.hidden", { state: "attached" });
  });

  test("frame links jump to the referenced packet; Alt+Left / Alt+Right walk the history", async () => {
    await cleanView();
    await rowEl(7).click(); // HTTP response: "[Request in frame: 4]"
    await waitSelected(7);
    const http = page
      .locator("#detail-tree .node-row:has-text('Hypertext Transfer Protocol')")
      .first();
    if ((await http.evaluate((r) => r.parentElement?.getAttribute("aria-expanded"))) !== "true") {
      await http.locator(".twisty").click();
    }
    const link = page.locator("#detail-tree .node-row.frame-link:has-text('Request in frame')");
    await link.waitFor();
    assert.match(await link.getAttribute("title"), /Go to packet 4/);
    await link.locator(".label").click();
    await waitSelected(4);
    await command("goBack"); // Alt+Left (a keybinding in VS Code)
    await waitSelected(7);
    await command("goForward");
    await waitSelected(4);

    // A link to a packet the filter hides offers to clear the filter.
    await page.fill("#filter-input", "http.response");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(() =>
      /Displayed: 1/.test(document.querySelector("#status-left").textContent),
    );
    await page.locator("#list-rows .list-row").first().click();
    await waitSelected(7);
    await page
      .locator("#detail-tree .node-row.frame-link:has-text('Request in frame') .label")
      .click();
    await page.waitForFunction(() =>
      /Packet 4 is not displayed/.test(document.querySelector("#filter-error").textContent),
    );
    await page.click("#filter-error button:has-text('Clear filter and go')");
    await waitSelected(4);
    assert.doesNotMatch(await status(), /Displayed/);

    // Past the last packet with no filter: it says so (it blamed "the
    // current filter", which there wasn't), and offers no filter to clear.
    await post({ type: "goto", number: 999 });
    await page.waitForFunction(() =>
      /There is no packet 999: the capture's packets are numbered 1 to \d+\./.test(
        document.querySelector("#filter-error").textContent,
      ),
    );
    assert.equal(await page.$$eval("#filter-error button", (bs) => bs.length), 0);
    await waitSelected(4);
  });

  test("related packets of the selected one are marked in the list", async () => {
    await cleanView();
    /** @param {number} frame */
    const markOf = (frame) =>
      page.$eval(
        "#list-rows",
        (rows, f) => {
          const row = rows.children[f - 1];
          const mark = row.querySelector(".related-mark");
          return [mark.className, mark.title, row.getAttribute("aria-description")];
        },
        frame,
      );
    /**
     * Wait until frame's row shows this mark class: a row whose page is being
     * fetched again is drawn as loading, without a mark, for a moment.
     * @param {number} frame @param {string} cls
     */
    const waitMark = (frame, cls) =>
      page.waitForFunction(
        ([f, c]) => {
          const row = document.querySelector("#list-rows").children[f - 1];
          return (
            !row.classList.contains("loading") &&
            row.querySelector(".related-mark")?.className === c
          );
        },
        [frame, cls],
      );
    await rowEl(7).click(); // HTTP response: "[Request in frame: 4]"
    await waitSelected(7);
    await waitMark(4, "related-mark codicon codicon-arrow-right");
    assert.deepEqual(await markOf(4), [
      "related-mark codicon codicon-arrow-right",
      "Request: the selected packet answers it",
      "Request: the selected packet answers it",
    ]);
    assert.deepEqual(await markOf(7), ["related-mark", "", null], "not the packet itself");
    assert.deepEqual(await markOf(1), ["related-mark", "", null]);

    // The detail dissects up to the packet only, so the request names no
    // response; selecting it drops the marks.
    await rowEl(4).click();
    await waitSelected(4);
    await page.waitForFunction(() => !document.querySelector("#list-rows .related-mark.codicon"));
    assert.equal((await markOf(4))[2], null);

    // Two-pass details (pcapViewer.twoPassDetail, for small captures) see later
    // packets too: the request names its response.
    await post({ type: "quickDetail", quickDetail: { after: 20000, window: 300, twoPass: 100 } });
    await rowEl(1).click();
    await waitSelected(1);
    await page.waitForFunction(() =>
      document.querySelector("#detail-tree")?.textContent.startsWith("Frame 1:"),
    );
    await rowEl(4).click();
    await waitSelected(4);
    await waitMark(7, "related-mark codicon codicon-arrow-left");
    assert.equal((await markOf(7))[1], "Response to the selected packet");
    const http = page
      .locator("#detail-tree .node-row:has-text('Hypertext Transfer Protocol')")
      .first();
    if ((await http.evaluate((r) => r.parentElement?.getAttribute("aria-expanded"))) !== "true") {
      await http.locator(".twisty").click();
    }
    const link = page.locator("#detail-tree .node-row.frame-link:has-text('Response in frame')");
    await link.waitFor();
    assert.match(await link.getAttribute("title"), /Go to packet 7/);
    await post({ type: "quickDetail", quickDetail: { after: 20000, window: 300 } });
  });

  test("ignore packets: Ctrl+D dims them, the menu and the status bar say so, unignore all", async () => {
    await cleanView();
    const ignored = () =>
      page.$$eval("#list-rows .list-row.ignored", (rows) =>
        rows.map((r) => Number(r.children[0].textContent)),
      );
    await rowEl(2).click();
    await waitSelected(2);
    await command("toggleIgnore"); // Ctrl+D (a keybinding in VS Code)
    await page.waitForFunction(() =>
      /Ignored: 1/.test(document.querySelector("#status-left").textContent),
    );
    assert.deepEqual(await ignored(), [2]);
    await rowEl(3).click();
    await waitSelected(3);
    assert.equal(
      await page.$eval("#list-rows .list-row.ignored", (r) => r.getAttribute("aria-description")),
      "Ignored",
    );
    // The expert summary is recounted without it (frame 2 has no expert items: same text).
    await page.waitForSelector("#status-expert:not(.hidden)");

    await rightClick(rowEl(2));
    await pickMenu("Unignore Packet");
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.ignored"));
    assert.doesNotMatch(await status(), /Ignored/);

    for (const frame of [5, 6]) {
      await rowEl(frame).click();
      await waitSelected(frame);
      await command("toggleIgnore");
      await page.waitForFunction(
        (f) =>
          document.querySelectorAll("#list-rows .list-row")[f - 1]?.classList.contains("ignored"),
        frame,
      );
    }
    assert.match(await status(), /Ignored: 2/);
    await command("unignoreAll");
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.ignored"));
    assert.doesNotMatch(await status(), /Ignored/);
  });

  test("marks: toggle, next/previous marked, the mark style wins over coloring, unmark all", async () => {
    await cleanView();
    const rules = [{ filter: "tcp", foreground: "#000000", background: "#e7e6ff" }];
    const res = await client.request("set_coloring", { rules }, { timeoutMs: 0 });
    await post({
      type: "coloring",
      coloringId: res.coloringId,
      rules: [{ name: "TCP", foreground: "#000000", background: "#e7e6ff" }],
    });
    await page.waitForFunction(() =>
      document.querySelector("#list-rows .list-row")?.classList.contains("colored"),
    );

    for (const frame of [2, 9]) {
      await rowEl(frame).click();
      await waitSelected(frame);
      await command("toggleMark"); // Ctrl+M
      await page.waitForFunction(
        (f) =>
          document.querySelectorAll("#list-rows .list-row")[f - 1]?.classList.contains("marked"),
        frame,
      );
    }
    await page.waitForFunction(() =>
      /Marked: 2/.test(document.querySelector("#status-left").textContent),
    );
    await expectHostLast({ type: "marks", count: 2 }, { ofType: true });
    // The overview strip beside the scrollbar: the rule's color down the left,
    // a lane marking the marked packets' slices.
    assert.ok(await page.isVisible("#list-overview"));
    await page.waitForFunction(() => {
      const c = /** @type {HTMLCanvasElement} */ (document.querySelector("#list-overview"));
      const ctx = c.getContext("2d");
      const r = window.devicePixelRatio || 1;
      const rows = document.querySelectorAll("#list-rows .list-row").length;
      /** The pixel of view row `row` (1-based) at `x` px from the strip's left. */
      const px = (row, x) =>
        ctx
          .getImageData(
            Math.floor(x * r),
            Math.floor(((row - 0.5) / rows) * c.clientHeight * r),
            1,
            1,
          )
          .data.join(",");
      const colorsLane = 1;
      const markLane = c.clientWidth - 5; // (lanes of 3 px: comment, mark, found)
      const emptyLane = c.clientWidth - 2; // found: nothing searched yet
      return (
        px(1, colorsLane) !== px(1, emptyLane) &&
        px(2, markLane) !== px(3, markLane) &&
        px(9, markLane) !== px(10, markLane)
      );
    });
    await rowEl(1).click(); // select another row so row 2 isn't drawn as selected
    const marked = await rowEl(2).evaluate((r) => ({
      marked: r.classList.contains("marked"),
      rule: r.style.getPropertyValue("--rule-bg"),
    }));
    assert.deepEqual(marked, { marked: true, rule: "" }, "marked rows ignore coloring rules");

    await command("nextMark"); // Shift+Ctrl+N
    await waitSelected(2);
    await command("nextMark");
    await waitSelected(9);
    await command("nextMark"); // wraps
    await waitSelected(2);
    await command("previousMark");
    await waitSelected(9);

    await rightClick(rowEl(9));
    assert.ok(await page.isVisible("#context-menu .item:has-text('Unmark Packet')"));
    await page.keyboard.press("Escape");
    await command("unmarkAll");
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.marked"));
    await post({ type: "coloring", coloringId: 0, rules: [] });
  });

  test("detail tree: Protocol Preferences of the node's protocol", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    // A field deep in the IP tree: the preferences are the protocol's (its top level).
    const src = page.locator("#detail-tree .node-row:has-text('Source Address')").first();
    await src.waitFor();
    await rightClick(src);
    await pickMenu("Protocol Preferences: ip…");
    await expectHostLast({ type: "protocolPrefs", protocol: "ip" }, { ofType: true });
  });

  test("detail tree: Disable Protocol of the node's protocol", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    const src = page.locator("#detail-tree .node-row:has-text('Source Address')").first();
    await src.waitFor();
    await rightClick(src);
    await pickMenu("Disable Protocol: ip");
    await expectHostLast({ type: "disableProtocol", protocol: "ip" }, { ofType: true });
  });

  test("expert information in the status bar opens the Expert Information panel", async () => {
    await cleanView();
    await page.waitForSelector("#status-expert:not(.hidden)");
    // http.pcap has notes (the connection closing) and chats, no errors; tshark
    // 5.0 also warns about its SYN, which has no TCP options. The most severe
    // kind is shown.
    const warned = tsharkMatches("http.pcap", "tcp.fingerprint.scanner");
    assert.equal(await page.textContent("#status-expert"), warned ? "1 warning" : "2 notes");
    assert.ok(
      await page.isVisible(
        warned
          ? "#status-expert .codicon-warning.expert-warning"
          : "#status-expert .codicon-info.expert-note",
      ),
    );
    assert.match(
      await page.getAttribute("#status-expert", "title"),
      new RegExp(
        `^Expert information: 0 errors, ${warned} warnings?, 2 notes, \\d+ chats, 0 comments\\.`,
      ),
    );
    await page.click("#status-expert");
    await expectHostLast(
      { type: "runCommand", id: "pcapViewer.statistics.expertInfo" },
      { ofType: true },
    );
  });

  test("packet diagram: headers to the bit, linked to the tree and bytes", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    await page.locator("#detail-tree .node-row:has-text('Source Address')").first().waitFor();
    assert.equal(await page.getAttribute("#view-tree", "aria-pressed"), "true");
    await page.click("#view-diagram");
    await page.waitForSelector("#detail-diagram:not(.hidden) .pd-proto");
    assert.ok(await page.isHidden("#detail-tree"));
    assert.equal(await page.getAttribute("#view-diagram", "aria-pressed"), "true");
    // IPv4's first row: Version and Header Length are 4 bits, the DS field 8, Total Length 16.
    const ipRows = await page.evaluate(() => {
      const ip = [...document.querySelectorAll(".pd-proto")].find(
        (p) => p.getAttribute("aria-label") === "Internet Protocol Version 4",
      );
      const rows = new Map();
      for (const c of ip.querySelectorAll(".pd-cell")) {
        const row = rows.get(c.style.gridRow) ?? [];
        row.push(`${c.textContent}|${c.style.gridColumn}`);
        rows.set(c.style.gridRow, row);
      }
      return [...rows.values()];
    });
    assert.deepEqual(ipRows[0], [
      "Version|2 / span 4",
      "Header Length|6 / span 4",
      "Differentiated Services Field|10 / span 8",
      "Total Length|18 / span 16",
    ]);
    assert.deepEqual(ipRows[1], [
      "Identification|2 / span 16",
      "Flags|18 / span 3",
      "Fragment Offset|21 / span 13",
    ]);
    // TCP's Flags sit after its 4-bit header length.
    assert.ok(
      await page.isVisible(
        ".pd-proto[aria-label='Transmission Control Protocol'] .pd-cell:text-is('Flags')",
      ),
    );

    // A cell selects its field: the tree's selection, the bytes, the cell's mark.
    const srcCell =
      ".pd-proto[aria-label='Internet Protocol Version 4'] .pd-cell:text-is('Source Address')";
    await page.click(srcCell);
    await page.waitForSelector(`${srcCell}.selected[aria-current='true']`);
    assert.equal(await page.locator("#bytes-view .b.hl").count(), 4);
    assert.match(await page.textContent("#detail-tree .node-row.selected"), /^Source Address: /);
    // Arrow keys move to the next field.
    await page.focus(srcCell);
    await page.keyboard.press("ArrowRight");
    await page.waitForFunction(() => document.activeElement?.textContent === "Destination Address");
    assert.match(
      await page.textContent("#detail-tree .node-row.selected"),
      /^Destination Address: /,
    );
    // A byte picks its field's cell.
    await page.click("#bytes-view .b[data-i='22']"); // IPv4's TTL
    await page.waitForSelector(".pd-cell.selected:text-is('Time to Live')");
    // The tree's menu, for a cell.
    await page.click(srcCell, { button: "right" });
    await page.waitForSelector("#context-menu .item:has-text('Apply as Filter')");
    await page.keyboard.press("Escape");
    // Values on demand.
    await page.click("#diagram-values");
    await page.waitForSelector(".pd-cell:text-is('Version: 4')");
    // (Not the bytes pane: without a theme, its field highlight is the fallback
    // blue under the browser's black text; VS Code always sets both colors.)
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
    await page.click("#diagram-values");
    await page.waitForSelector(".pd-cell:text-is('Version')");

    // Another packet redraws it; the tree comes back with the switch.
    await rowEl(1).click();
    await waitSelected(1);
    await page.waitForSelector(".pd-proto[aria-label='Transmission Control Protocol']");
    await page.click("#view-tree");
    await page.waitForSelector("#detail-tree:not(.hidden)");
    assert.ok(await page.isHidden("#detail-diagram"));
    assert.ok(await page.isHidden("#diagram-values"));
  });

  test("Apply as Column, header menu hide/show, drag to reorder", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    const src = page.locator("#detail-tree .node-row:has-text('Source Address')").first();
    await src.waitFor();
    await rightClick(src);
    await pickMenu("Apply as Column");
    await expectHostLast(
      {
        type: "applyColumn",
        field: "ip.src",
        title: "Source Address",
      },
      { ofType: true },
    );
    await page.waitForFunction(() =>
      [...document.querySelectorAll("#list-header > div")].some(
        (c) => c.dataset.id === "custom:ip.src",
      ),
    );

    await page.click("#list-header > div[data-id='time']", { button: "right" });
    await pickMenu("Hide “Time”");
    assert.ok(!(await headerIds()).includes("time"));
    assert.deepEqual(layout.hidden, ["time"]);
    await page.click("#list-header > div[data-id='number']", { button: "right" });
    // Columns ▸: the unchecked "Time" entry shows it again.
    await pickMenu("Columns");
    await page.waitForSelector("#context-menu-1 .item.checkable");
    assert.deepEqual(
      await page.$$eval("#context-menu-1 .item.checkable", (items) =>
        items
          .filter((i) => ["No.", "Time"].includes(i.textContent))
          .map((i) => [i.textContent, i.getAttribute("role"), i.getAttribute("aria-checked")]),
      ),
      [
        ["No.", "menuitemcheckbox", "true"],
        ["Time", "menuitemcheckbox", "false"],
      ],
    );
    await pickMenu("Time");
    assert.ok((await headerIds()).includes("time"));

    await page.dragAndDrop(
      "#list-header > div[data-id='protocol']",
      "#list-header > div[data-id='number']",
    );
    assert.deepEqual((await headerIds()).slice(0, 2), ["protocol", "number"]);
    assert.equal(layout.order[0], "protocol");
    await page.waitForFunction(
      () =>
        document.querySelector("#list-rows .list-row:not(.loading)")?.children[0]?.textContent ===
        "TCP",
    );

    await page.click("#list-header > div[data-id='custom:ip.src']", { button: "right" });
    await pickMenu("Remove Column");
    await page.waitForFunction(
      () =>
        ![...document.querySelectorAll("#list-header > div")].some(
          (c) => c.dataset.id === "custom:ip.src",
        ),
    );
    await page.click("#list-header > div[data-id='number']", { button: "right" });
    await pickMenu("Reset Column Order and Visibility");
    assert.deepEqual((await headerIds()).slice(0, 2), ["number", "time"]);
  });

  test("double-clicking a column's separator fits it to its contents", async () => {
    await cleanView();
    const header = "#list-header > div[data-id='source']";
    const handle = page.locator(`${header} .resize-handle`);
    const width = () => page.$eval(header, (c) => Math.round(c.getBoundingClientRect().width));
    // Every drawn Source cell shows its whole text.
    const fits = () =>
      page.$$eval("#list-rows .list-row:not(.loading)", (rows) =>
        rows.every((r) => {
          const ids = [...document.querySelectorAll("#list-header > div")].map((c) => c.dataset.id);
          const cell = /** @type {HTMLElement} */ (r.children[ids.indexOf("source")]);
          return cell.scrollWidth <= cell.clientWidth;
        }),
      );
    await page.waitForSelector("#list-rows .list-row:not(.loading)");
    // Drag the separator left until the addresses are cut.
    const box = await handle.boundingBox();
    assert.ok(box);
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.mouse.down();
    await page.mouse.move(box.x - 200, box.y + box.height / 2, { steps: 5 });
    await page.mouse.up();
    const narrow = await width();
    assert.ok(narrow < 60, `narrowed to ${narrow}px`);
    assert.equal(await fits(), false);

    await handle.dblclick();
    await page.waitForFunction(
      ({ h, before }) => document.querySelector(h).getBoundingClientRect().width > before,
      { h: header, before: narrow },
    );
    assert.equal(await fits(), true);
    // A double-click on the separator doesn't sort by the column.
    assert.equal(await page.getAttribute(header, "aria-sort"), null);
    assert.match(
      (await page.getAttribute(`${header} .resize-handle`, "title")) ?? "",
      /double-click/i,
    );

    await page.click(header, { button: "right" });
    await pickMenu("Reset Column Widths");
  });

  test("cell menu: Apply / Prepare as Filter from a packet-list cell", async () => {
    await cleanView();
    const srcCell = rowEl(1).locator("div").nth(2); // Source of frame 1: 192.168.1.10
    // (The columns as the last test left them, and the row loaded.)
    await page.waitForFunction(() => {
      const cells = document.querySelector("#list-rows .list-row:not(.loading)")?.children;
      return cells?.[0]?.textContent === "1" && cells[2]?.textContent === "192.168.1.10";
    });
    await rightClick(srcCell);
    await pickMenu("Apply as Filter", "Selected");
    await page.waitForFunction(
      () => document.querySelector("#filter-input").value === "ip.src == 192.168.1.10",
    );
    await page.waitForFunction(() =>
      /Displayed: 6/.test(document.querySelector("#status-left").textContent),
    );

    // Displayed now: 1, 3, 4, 8, 9, 11; the third row is frame 4, Protocol "HTTP".
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#list-rows .list-row:not(.loading)")[2]?.children[0]
          ?.textContent === "4",
    );
    // With a filter applied, the submenus also combine it; each entry shows its filter.
    await rightClick(rowEl(3).locator("div").nth(4));
    await pickMenu("Prepare as Filter");
    assert.deepEqual(await menuLabels(1), [
      "Selected",
      "Not Selected",
      "…and Selected",
      "…or Selected",
      "…and not Selected",
      "…or not Selected",
    ]);
    assert.equal(
      await page.textContent("#context-menu-1 .item:has-text('…and Selected') .hint"),
      "(ip.src == 192.168.1.10) && (http)",
    );
    await pickMenu("Selected");
    assert.equal(await page.inputValue("#filter-input"), "http");
    await rightClick(rowEl(1).locator("div").nth(6)); // Info: no filter
    assert.ok(!(await menuLabels()).includes("Apply as Filter"));
    await page.keyboard.press("Escape");
  });

  test("context menus from the keyboard: Shift+F10, arrows, submenus, Esc", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    await page.focus("#list-viewport");
    await page.keyboard.press("Shift+F10"); // the selected row's menu
    await page.waitForSelector("#context-menu:not(.hidden)");
    const active = () =>
      page.evaluate(() => document.activeElement?.querySelector(".label")?.textContent ?? null);
    await page.keyboard.press("ArrowDown");
    assert.equal(await active(), "Conversation Filter"); // no cell: no filter entries
    // → opens the submenu (filled once the packet's detail is read) and focuses its first item.
    await page.keyboard.press("ArrowRight");
    await page.waitForSelector("#context-menu-1 .item .label:text-is('IPv4')");
    await page.waitForFunction(() => document.activeElement?.closest("#context-menu-1"));
    assert.equal(await active(), "Ethernet");
    const parent = page.locator("#context-menu .item:has-text('Conversation Filter')");
    assert.equal(await parent.getAttribute("aria-expanded"), "true");
    assert.equal(await parent.getAttribute("aria-controls"), "context-menu-1");
    // (Menus open: no WCAG violations either.)
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
    // ← closes it and goes back to its item; a letter jumps; Esc closes and refocuses the list.
    await page.keyboard.press("ArrowLeft");
    assert.ok(await page.isHidden("#context-menu-1"));
    assert.equal(await active(), "Conversation Filter");
    await page.keyboard.press("m");
    assert.equal(await active(), "Mark Packet");
    await page.keyboard.press("Escape");
    assert.ok(await page.isHidden("#context-menu"));
    assert.equal(await page.evaluate(() => document.activeElement?.id), "list-viewport");
    // Enter runs an item.
    await page.keyboard.press("Shift+F10");
    await page.waitForSelector("#context-menu:not(.hidden)");
    await page.keyboard.press("d");
    assert.equal(await active(), "Decode As…");
    await page.keyboard.press("Enter");
    await expectHostLast({ type: "decodeAs", frame: 4 }, { ofType: true });
    assert.ok(await page.isHidden("#context-menu"));
  });

  test("time display format and time reference", async () => {
    await cleanView();
    const timeCell = (frame) => rowEl(frame).locator("div").nth(1).textContent();
    await page.click("#status-time");
    await expectHostLast({ type: "pickTimeFormat" });
    await post({ type: "timeFormat", format: "utc" }); // the host saved pcapViewer.timeFormat
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#list-rows .list-row")[0]?.children[1]?.textContent ===
        "2023-11-14 22:13:20.000000",
    );
    assert.equal(await page.textContent("#status-time"), "Time: UTC date and time");
    await post({ type: "timeFormat", format: "delta_captured" });
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#list-rows .list-row")[4]?.children[1]?.textContent ===
        "0.001000",
    );
    await post({ type: "timeFormat", format: "relative" });

    await rowEl(4).click();
    await waitSelected(4);
    await command("toggleTimeReference"); // Ctrl+T
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#list-rows .list-row")[3]?.children[1]?.textContent === "*REF*",
    );
    assert.equal(await timeCell(5), "0.001000");
    assert.equal(await timeCell(1), "-0.003000");
    assert.match(await status(), /Time reference: 4/);
    await command("toggleTimeReference");
    await page.waitForFunction(
      () =>
        document.querySelectorAll("#list-rows .list-row")[3]?.children[1]?.textContent ===
        "0.003000",
    );
  });

  test("Ctrl+Home / Ctrl+End and conversation stepping", async () => {
    await cleanView();
    await rowEl(3).click();
    await page.keyboard.press("Control+End");
    await waitSelected(11);
    await page.keyboard.press("Control+Home");
    await waitSelected(1);
    await command("nextInConversation"); // Ctrl+.
    await waitSelected(2);
    await command("previousInConversation"); // Ctrl+,
    await waitSelected(1);
    await command("previousInConversation");
    await page.waitForFunction(() =>
      /No previous packet in this conversation/.test(
        document.querySelector("#filter-error").textContent,
      ),
    );
  });

  test("multi-select: Shift/Ctrl+click, Shift+arrows, Esc, Ctrl+A; mark, copy and export the selection", async () => {
    await cleanView();
    const selectedNumbers = () =>
      page.$$eval("#list-rows .list-row.selected", (rows) =>
        rows.map((r) => Number(r.children[0].textContent)),
      );
    const waitSelection = (frames) =>
      page.waitForFunction(
        (want) =>
          [...document.querySelectorAll("#list-rows .list-row.selected")]
            .map((r) => r.children[0].textContent)
            .join() === want.join(),
        frames,
      );
    const lastSelection = () => hostLog.filter((m) => m.type === "selection").at(-1);

    await rowEl(2).click();
    await waitSelected(2);
    await rowEl(5).click({ modifiers: ["Shift"] });
    await waitSelection([2, 3, 4, 5]);
    assert.match(await status(), /Selected: 4 packets \(showing 5\)/);
    await waitForHost((m) => m.type === "selection" && m.frames?.length === 4);
    assert.deepEqual(
      [...lastSelection().frames].sort((a, b) => a - b),
      [2, 3, 4, 5],
    );
    assert.equal(lastSelection().frame, 5, "the clicked row is focused (detail pane)");
    assert.ok(await rowEl(5).evaluate((r) => r.classList.contains("focused")));

    await rowEl(8).click({ modifiers: ["ControlOrMeta"] }); // add
    await rowEl(3).click({ modifiers: ["ControlOrMeta"] }); // take out
    await waitSelection([2, 4, 5, 8]);
    await waitSelected(8);

    // Right-click inside the selection keeps it; the menu acts on all of it.
    await rightClick(rowEl(4));
    assert.deepEqual(await selectedNumbers(), [2, 4, 5, 8]);
    await pickMenu("Copy", "4 Rows");
    await waitForHost((m) => m.type === "copy" && m.text.startsWith("No.\t"));
    const copied = hostLog
      .filter((m) => m.type === "copy")
      .at(-1)
      .text.split("\n");
    assert.equal(copied.length, 5, "a header line plus one line per row");
    // VS Code's status bar says so; screen readers hear it from the viewer.
    await page.waitForFunction(() => document.getElementById("announce").textContent === "Copied");
    assert.deepEqual(
      copied.slice(1).map((l) => l.split("\t")[0]),
      ["2", "4", "5", "8"],
    );
    // Ctrl+C in the list: VS Code fires a "copy" event in the webview.
    const clip = await page.evaluate(() => {
      const viewport = /** @type {HTMLElement} */ (document.getElementById("list-viewport"));
      viewport.focus();
      const data = new window.DataTransfer();
      viewport.dispatchEvent(
        new window.ClipboardEvent("copy", { clipboardData: data, bubbles: true, cancelable: true }),
      );
      return data.getData("text/plain");
    });
    assert.equal(clip.split("\n").length, 5);

    await command("toggleMark"); // Ctrl+M marks the whole selection
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row.marked").length === 4,
    );
    await page.waitForFunction(() =>
      /Marked: 4/.test(document.querySelector("#status-left").textContent),
    );
    await command("toggleMark"); // all marked: unmark them
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.marked"));

    await rightClick(rowEl(2));
    await pickMenu("Export 4 Selected Packets…");
    await waitForHost((m) => m.type === "exportSelected");

    await page.focus("#list-viewport");
    await page.keyboard.press("Escape"); // back to one selected row: the focused one (right-clicked last)
    await waitSelection([2]);
    await rowEl(6).click();
    await page.keyboard.press("Shift+ArrowDown");
    await page.keyboard.press("Shift+ArrowDown");
    await waitSelection([6, 7, 8]);
    await waitSelected(8);
    await page.keyboard.press("Shift+ArrowUp");
    await waitSelection([6, 7]);

    // A new sort keeps the selection (same packets, new rows)...
    await page.click("#list-header > div[data-id='number']");
    await page.click("#list-header > div[data-id='number']"); // No. descending
    await page.waitForFunction(
      () =>
        document.querySelector("#list-rows .list-row:not(.loading)")?.children[0]?.textContent ===
        "11",
    );
    await waitSelection([7, 6]);
    await page.click("#list-header > div[data-id='number']"); // sort off

    // Ctrl+A: Chromium's select-all (the key, or VS Code's Select All command running
    // execCommand("selectAll") in the webview) selects every packet, not the page's text.
    await page.focus("#list-viewport");
    await page.keyboard.press("ControlOrMeta+a");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row.selected").length === 11,
    );
    assert.match(await status(), /Selected: 11 packets \(showing/);
    assert.equal(await page.evaluate(() => String(window.getSelection())), "", "no text selected");
    await page.keyboard.press("Escape");
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row.selected").length === 1,
    );
    await page.evaluate(() => document.execCommand("selectAll"));
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row.selected").length === 11,
    );
    assert.equal(await page.evaluate(() => String(window.getSelection())), "");
    // ...a new filter drops it.
    await page.fill("#filter-input", "http");
    await page.press("#filter-input", "Enter");
    await page.waitForFunction(() =>
      /Displayed: 2/.test(document.querySelector("#status-left").textContent),
    );
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row.selected").length <= 1,
    );
    assert.doesNotMatch(await status(), /packets \(showing/);
    // Ctrl+A in the filter bar selects its text, not packets (also via the palette command).
    await page.focus("#filter-input");
    await page.keyboard.press("ControlOrMeta+a");
    assert.equal(
      await page.evaluate(() => {
        const i = /** @type {HTMLInputElement} */ (document.getElementById("filter-input"));
        return i.value.slice(i.selectionStart ?? 0, i.selectionEnd ?? 0);
      }),
      "http",
    );
    await page.evaluate(() =>
      /** @type {HTMLInputElement} */ (document.getElementById("filter-input")).setSelectionRange(
        0,
        0,
      ),
    );
    await command("selectAll");
    await page.waitForFunction(() => {
      const i = /** @type {HTMLInputElement} */ (document.getElementById("filter-input"));
      return i.value.slice(i.selectionStart ?? 0, i.selectionEnd ?? 0) === "http";
    });
    assert.ok((await page.$$("#list-rows .list-row.selected")).length <= 1);
  });

  test("Ask Copilot About This Packet / N Selected Packets (only when AI help is available)", async () => {
    await cleanView(); // AI unavailable
    await rightClick(rowEl(4));
    assert.ok(
      !(await page.isVisible("#context-menu .item:has-text('Ask Copilot')")),
      "hidden without a language model",
    );
    await page.keyboard.press("Escape");

    await post({ type: "aiAvailable", available: true });
    await rightClick(rowEl(4));
    await pickMenu("Ask Copilot About This Packet…");
    await waitForHost((m) => m.type === "askAboutPackets");
    await expectHostLast(
      {
        type: "askAboutPackets",
        frames: [4],
      },
      { ofType: true },
    );

    await rowEl(7).click({ modifiers: ["ControlOrMeta"] });
    await rowEl(2).click({ modifiers: ["ControlOrMeta"] });
    await rightClick(rowEl(7)); // inside the selection: keeps it
    await pickMenu("Ask Copilot About 3 Selected Packets…");
    await waitForHost((m) => m.type === "askAboutPackets" && m.frames.length === 3);
    assert.deepEqual(
      hostLog.filter((m) => m.type === "askAboutPackets").at(-1).frames,
      [2, 4, 7],
      "frame order",
    );
    await post({ type: "aiAvailable", available: false });
  });

  test("a notice isn't wiped by the validation of a filter that was already applied", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    // Enter right after typing: the typing's validation is still pending (250 ms).
    await page.fill("#filter-input", "tcp");
    await page.press("#filter-input", "Enter");
    await command("nextMark"); // nothing is marked: a notice, right away
    const notice = () =>
      page.evaluate(() => document.getElementById("filter-error")?.textContent ?? "");
    await page.waitForFunction(() =>
      /No packets are marked/.test(document.getElementById("filter-error")?.textContent ?? ""),
    );
    await page.waitForTimeout(700); // past the stale validation
    assert.match(await notice(), /No packets are marked/);
    // A notice, not an error: its own icon and colours.
    assert.deepEqual(
      await page.$eval("#filter-error", (e) => [
        e.dataset.info,
        !!e.querySelector(".codicon-info"),
        !!e.querySelector(".codicon-error"),
      ]),
      ["1", true, false],
    );
  });

  test("☰ commands menu: button, groups, filter, keyboard, run, disabled entries", async () => {
    // A fresh open (no packet selected, nothing marked), then no filter and no AI.
    await reopenCapture("http.pcap");
    await cleanView();
    const menuOpen = () => page.$eval("#commands-menu", (m) => !m.classList.contains("hidden"));
    const button = () =>
      page.$eval("#filter-menu", (b) => ({
        after: b.previousElementSibling?.id,
        label: b.getAttribute("aria-label"),
        title: b.title,
        popup: b.getAttribute("aria-haspopup"),
        expanded: b.getAttribute("aria-expanded"),
        focused: document.activeElement === b,
      }));
    const items = () =>
      page.$$eval("#commands-list [role=menuitem][data-id]", (nodes) =>
        nodes.map((n) => ({
          id: n.dataset.id,
          title: n.querySelector(".title")?.textContent,
          keys: n.querySelector(".keys")?.textContent,
          disabled: n.getAttribute("aria-disabled") === "true",
          reason: n.title,
          active: n.classList.contains("active"),
          group: n.closest("[role=group]")?.getAttribute("aria-label"),
        })),
      );
    const headings = () =>
      page.$$eval("#commands-list [role=menuitem][data-group]", (nodes) =>
        nodes.map((n) => ({
          group: n.dataset.group,
          expanded: n.getAttribute("aria-expanded"),
          count: Number(n.querySelector(".count")?.textContent),
        })),
      );
    const activeId = () =>
      page.$eval("#commands-filter", (i) => {
        const id = i.getAttribute("aria-activedescendant");
        return id ? document.getElementById(id)?.dataset.id : null;
      });
    const activeGroup = () =>
      page.$eval("#commands-filter", (i) => {
        const id = i.getAttribute("aria-activedescendant");
        return id ? document.getElementById(id)?.dataset.group : null;
      });
    const GROUPS = [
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

    let b = await button();
    assert.deepEqual(
      [b.after, b.label, b.title, b.popup, b.expanded],
      ["filter-field", "All PCAP commands", "All PCAP commands", "menu", "false"],
    );

    // Open with a click: the headings in their order, folded, with their counts.
    await page.click("#filter-menu");
    assert.equal(await menuOpen(), true);
    assert.equal((await button()).expanded, "true");
    assert.equal(
      await page.evaluate(() => document.activeElement?.id),
      "commands-filter",
      "focus in the filter box",
    );
    assert.equal(await page.getAttribute("#commands-list", "role"), "menu");
    if (process.env.PCAP_SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.PCAP_SCREENSHOTS}/commands-menu.png` });
    }
    let hs = await headings();
    assert.deepEqual(
      hs.map((h) => h.group),
      GROUPS,
    );
    assert.ok(hs.every((h) => h.expanded === "false"));
    assert.deepEqual(
      await page.$$eval("#commands-list .heading .group-icon", (icons) =>
        icons.slice(0, 4).map((i) => i.className),
      ),
      [
        "codicon codicon-filter group-icon",
        "codicon codicon-list-flat group-icon",
        "codicon codicon-debug-step-over group-icon",
        "codicon codicon-graph group-icon",
      ],
      "each heading has its icon",
    );
    assert.equal(
      hs.reduce((n, h) => n + h.count, 0),
      menuCommands.length,
      "the counts cover every command",
    );
    assert.equal((await items()).length, 0, "groups start folded");
    assert.equal(await activeGroup(), "Filters");

    // → opens the active heading, → again goes into it, ← back to the heading, ← folds it.
    await page.keyboard.press("ArrowRight");
    hs = await headings();
    assert.equal(hs[0].expanded, "true");
    assert.equal(await activeGroup(), "Filters", "the heading stays active");
    const filters = await items();
    assert.equal(filters.length, hs[0].count);
    assert.ok(filters.every((i) => i.group === "Filters"));
    await page.keyboard.press("ArrowRight");
    assert.equal(await activeId(), "pcapViewer.applyFilter");
    await page.keyboard.press("ArrowLeft");
    assert.equal(await activeGroup(), "Filters");
    await page.keyboard.press("ArrowLeft");
    assert.equal((await headings())[0].expanded, "false");
    assert.equal((await items()).length, 0);
    // Enter toggles a heading too; ↓ moves between headings.
    await page.keyboard.press("ArrowDown");
    assert.equal(await activeGroup(), "Packets");
    await page.keyboard.press("Enter");
    assert.equal((await headings())[1].expanded, "true");
    await page.keyboard.press("Enter");
    assert.equal((await headings())[1].expanded, "false");

    // A click on each heading opens it: every command, under its heading, in order.
    for (const g of GROUPS) {
      await page.click(`#commands-list [data-group='${g}']`);
    }
    const all = await items();
    assert.equal(all.length, menuCommands.length, "every command is listed");
    assert.deepEqual([...new Set(all.map((i) => i.group))], GROUPS);
    const byId = Object.fromEntries(all.map((i) => [i.id, i]));
    // Key bindings follow the platform the webview runs on (macOS CI shows ⌘ and ⌥).
    const mac = await page.evaluate(() =>
      /Mac|iPhone|iPad/i.test(window.navigator.platform || window.navigator.userAgent),
    );
    assert.equal(mac, process.platform === "darwin");
    assert.equal(byId["pcapViewer.applyFilter"].keys, mac ? "⌘/" : "Ctrl+/");
    assert.equal(byId["pcapViewer.goBack"].keys, mac ? "⌥←" : "Alt+Left");
    assert.equal(byId["pcapViewer.statistics.conversations"].keys, "");
    // What can't run now is disabled, with the reason.
    assert.equal(byId["pcapViewer.toggleMark"].disabled, true);
    assert.equal(byId["pcapViewer.toggleMark"].reason, "Select a packet first");
    assert.equal(byId["pcapViewer.stopCapture"].reason, "No capture is running");
    assert.match(byId["pcapViewer.summarizeCapture"].reason, /AI help isn't available/);
    assert.equal(byId["pcapViewer.clearFilter"].reason, "No display filter is applied");
    assert.equal(byId["pcapViewer.statistics.conversations"].disabled, false);
    assert.equal(byId["pcapViewer.savedFilters"], undefined, "excluded");
    assert.equal(await activeGroup(), "Other", "the heading clicked last stays active");

    // A disabled entry sends nothing (click or Enter); the hint says why.
    const runsBefore = hostLog.filter((m) => m.type === "runCommand").length;
    const runs = () => hostLog.filter((m) => m.type === "runCommand").length - runsBefore;
    // (force: Playwright won't click an aria-disabled element; a person can.)
    await page.click("#commands-list [data-id='pcapViewer.toggleMark']", { force: true });
    assert.equal(await menuOpen(), true, "stays open");
    assert.equal(
      await page.textContent("#commands-menu .command-hint"),
      "Mark/Unmark Selected Packets: Select a packet first",
    );
    assert.equal(runs(), 0);

    // Typing filters (title, heading or category) over every group, folded or not; the
    // headings are then labels, and the arrows, Home/End move over the matches; Esc closes.
    await page.click("#commands-list [data-group='Statistics']"); // (fold one)
    await page.fill("#commands-filter", "statistics conv");
    assert.deepEqual(
      (await items()).map((i) => i.id),
      ["pcapViewer.statistics.conversations"],
    );
    assert.deepEqual(await headings(), [], "headings are labels while searching");
    assert.deepEqual(
      await page.$$eval("#commands-list .heading", (h) => h.map((x) => x.textContent)),
      ["Statistics"],
    );
    await page.fill("#commands-filter", "EXPORT");
    const exports = await items();
    assert.ok(exports.length >= 7 && exports.every((i) => /export/i.test(`${i.title} ${i.group}`)));
    assert.equal(await activeId(), exports.find((i) => !i.disabled).id);
    await page.keyboard.press("End");
    assert.equal(await activeId(), exports.at(-1).id);
    await page.keyboard.press("ArrowDown"); // wraps
    assert.equal(await activeId(), exports[0].id);
    await page.keyboard.press("ArrowUp");
    assert.equal(await activeId(), exports.at(-1).id);
    await page.keyboard.press("Home");
    assert.equal(await activeId(), exports[0].id);
    await page.fill("#commands-filter", "no such command");
    assert.equal((await items()).length, 0);
    assert.equal(await page.textContent("#commands-menu .command-hint"), "No matching commands");
    await page.keyboard.press("Escape");
    assert.equal(await menuOpen(), false);
    b = await button();
    assert.deepEqual([b.expanded, b.focused], ["false", true], "focus back on the button");

    // Keyboard: Enter opens it, typing filters, Enter runs the entry; focus comes back.
    await page.keyboard.press("Enter");
    assert.equal(await menuOpen(), true);
    await page.keyboard.type("protocol hier");
    await page.keyboard.press("Enter");
    await waitForHost((m) => m.type === "runCommand");
    await expectHostLast(
      {
        type: "runCommand",
        id: "pcapViewer.statistics.protocolHierarchy",
      },
      { ofType: true },
    );
    assert.equal(await menuOpen(), false);
    assert.equal((await button()).focused, true);

    // Space opens it too: what ran comes first under Recently Used, and the groups left
    // open are still open (Statistics was folded); ↓ goes from the recent entry to the
    // Filters heading, ↓ to Apply, ↓ to the disabled Clear (Enter sends nothing), ↓ again
    // runs Save.
    await page.keyboard.press(" ");
    assert.equal(await menuOpen(), true);
    const recent = () =>
      page.$$eval("#commands-list [role=group][aria-label='Recently Used'] [data-id]", (n) =>
        n.map((x) => x.dataset.id),
      );
    assert.deepEqual(await recent(), ["pcapViewer.statistics.protocolHierarchy"]);
    assert.deepEqual(
      (await headings()).filter((h) => h.expanded === "false").map((h) => h.group),
      ["Statistics"],
      "open groups are remembered",
    );
    assert.equal(await activeId(), "pcapViewer.statistics.protocolHierarchy");
    await page.keyboard.press("ArrowDown");
    assert.equal(await activeGroup(), "Filters");
    await page.keyboard.press("ArrowDown");
    assert.equal(await activeId(), "pcapViewer.applyFilter");
    await page.keyboard.press("ArrowDown");
    assert.equal(await activeId(), "pcapViewer.clearFilter");
    await page.keyboard.press("Enter");
    assert.equal(await menuOpen(), true);
    assert.equal(runs(), 1);
    await page.keyboard.press("ArrowDown");
    assert.equal(await activeId(), "pcapViewer.saveFilter");
    await page.keyboard.press("Enter");
    await waitForHost((m) => m.type === "runCommand" && m.id === "pcapViewer.saveFilter");

    // A click outside closes it; with a selected packet the entry is enabled and runs.
    await page.click("#filter-menu");
    await page.mouse.click(5, 300);
    assert.equal(await menuOpen(), false);
    await rowEl(2).click();
    await waitSelected(2);
    await page.click("#filter-menu");
    assert.equal((await items()).find((i) => i.id === "pcapViewer.toggleMark").disabled, false);
    await page.click("#commands-list [data-id='pcapViewer.toggleMark']");
    await waitForHost((m) => m.type === "runCommand" && m.id === "pcapViewer.toggleMark");
    assert.equal(runs(), 3);
    await page.keyboard.press("Escape");
    // The newest first; while searching, Recently Used isn't shown.
    await page.click("#filter-menu");
    assert.deepEqual(await recent(), [
      "pcapViewer.toggleMark",
      "pcapViewer.saveFilter",
      "pcapViewer.statistics.protocolHierarchy",
    ]);
    await page.fill("#commands-filter", "mark");
    assert.deepEqual(await recent(), []);
    await page.keyboard.press("Escape");
  });

  test("☰ does not squeeze the filter input on a narrow editor", async () => {
    try {
      for (const width of [320, 480, 800]) {
        await page.setViewportSize({ width, height: 600 });
        // (The field: the input with its buttons inside.)
        const box = await page.$eval("#filter-field", (i) => i.getBoundingClientRect().width);
        const menu = await page.$eval("#filter-menu", (m) => {
          const r = m.getBoundingClientRect();
          return { right: r.right, visible: r.width > 0 };
        });
        assert.ok(box >= Math.min(180, width - 80), `field ${box}px wide at ${width}px`);
        assert.ok(menu.visible && menu.right <= width, `☰ inside the window at ${width}px`);
        // The status bar keeps the packet counts (the right side gave way: at
        // 480 px its items show their icons, their text in the tooltip).
        const bar = await page.evaluate(() => {
          const left = document.getElementById("status-left");
          const time = document.getElementById("status-time");
          return {
            left: left?.getBoundingClientRect().width ?? 0,
            text: getComputedStyle(time?.querySelector(".status-text") ?? time).display,
            title: time?.title ?? "",
          };
        });
        assert.ok(bar.left >= Math.min(140, width * 0.4), `counts ${bar.left}px at ${width}px`);
        assert.equal(bar.text === "none", width < 640, `time text at ${width}px`);
        assert.match(bar.title, /^Time: .+\nClick to change the time format$/);
        if (process.env.PCAP_SCREENSHOTS) {
          await page.screenshot({
            path: `${process.env.PCAP_SCREENSHOTS}/filter-bar-${width}.png`,
          });
        }
      }
    } finally {
      await page.setViewportSize({ width: 1200, height: 800 });
    }
  });

  test("filter buttons: hidden without any, apply on click, pressed state, add and edit", async () => {
    await cleanView();
    await post({ type: "filterButtons", buttons: [] });
    assert.equal(await page.isHidden("#filter-buttons"), true, "no buttons: no bar");

    await post({
      type: "filterButtons",
      buttons: [
        { label: "HTTP", filter: "http" },
        { label: "Handshake", filter: "tcp.flags.syn == 1", comment: "SYN and SYN/ACK" },
      ],
    });
    await page.waitForSelector("#filter-buttons button.filter-button");
    const bar = await page.$eval("#filter-buttons", (b) => ({
      role: b.getAttribute("role"),
      label: b.getAttribute("aria-label"),
      afterFilterBar: b.previousElementSibling?.id,
      buttons: [...b.querySelectorAll("button")].map((x) => ({
        text: x.textContent,
        title: x.title,
        pressed: x.getAttribute("aria-pressed"),
      })),
    }));
    assert.deepEqual(
      { role: bar.role, label: bar.label, after: bar.afterFilterBar },
      { role: "toolbar", label: "Filter buttons", after: "nav-tools" },
    );
    assert.deepEqual(bar.buttons, [
      { text: "HTTP", title: "http", pressed: "false" },
      { text: "Handshake", title: "SYN and SYN/ACK\ntcp.flags.syn == 1", pressed: "false" },
      {
        text: "",
        title: "Add a filter button for the display filter in the filter bar…",
        pressed: null,
      },
    ]);

    // A click applies the button's filter and marks it.
    await page.click("#filter-buttons button:text-is('Handshake')");
    await page.waitForFunction(() =>
      /Displayed: 2\b/.test(document.querySelector("#status-left").textContent),
    );
    assert.equal(await page.inputValue("#filter-input"), "tcp.flags.syn == 1");
    await page.waitForFunction(
      () =>
        document
          .querySelector("#filter-buttons button[data-index='1']")
          .getAttribute("aria-pressed") === "true",
    );
    assert.equal(
      await page.getAttribute("#filter-buttons button[data-index='0']", "aria-pressed"),
      "false",
    );

    // "+" asks the host to add the filter bar's filter; right-click (or Shift+F10) edits.
    // (The value is set without typing: typing opens suggestions over the buttons.)
    await page.$eval("#filter-input", (input) => {
      /** @type {HTMLInputElement} */ (input).value = "dns";
    });
    await page.click("#filter-button-add");
    await waitForHost((m) => m.type === "addFilterButton");
    await expectHostLast(
      {
        type: "addFilterButton",
        filter: "dns",
      },
      { ofType: true },
    );
    await page.click("#filter-buttons button:text-is('HTTP')", { button: "right" });
    await waitForHost((m) => m.type === "editFilterButton");
    await page.focus("#filter-buttons button:text-is('Handshake')");
    await page.keyboard.press("Shift+F10");
    await waitForHost((m) => m.type === "editFilterButton" && m.index === 1);
    assert.deepEqual(
      hostLog.filter((m) => m.type === "editFilterButton").map((m) => [m.index, m.filter]),
      [
        [0, "http"],
        [1, "tcp.flags.syn == 1"],
      ],
    );
    if (process.env.PCAP_SCREENSHOTS) {
      await page.screenshot({ path: `${process.env.PCAP_SCREENSHOTS}/filter-buttons.png` });
    }

    // Clearing the filter releases the button; removing every button hides the bar.
    await cleanView();
    assert.equal(
      await page.getAttribute("#filter-buttons button[data-index='1']", "aria-pressed"),
      "false",
    );
    await post({ type: "filterButtons", buttons: [] });
    assert.equal(await page.isHidden("#filter-buttons"), true);
  });

  test("the toolbar: go through the packets, mark, find, coloring; one Tab stop", async () => {
    await cleanView();
    const tools = () =>
      page.$$eval("#nav-tools button", (b) =>
        b.map((x) => [
          x.id,
          x.getAttribute("aria-disabled"),
          x.getAttribute("aria-pressed"),
          x.tabIndex,
        ]),
      );
    const all = await tools();
    assert.deepEqual(
      all.map((t) => t[0]),
      [
        "tool-go-to",
        "tool-first",
        "tool-previous",
        "tool-next",
        "tool-last",
        "tool-back",
        "tool-forward",
        "tool-mark",
        "tool-find",
        "tool-coloring",
        "tool-layout",
      ],
    );
    assert.equal(await page.getAttribute("#nav-tools", "role"), "toolbar");
    assert.deepEqual(
      all.map((t) => t[3]),
      [0, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1],
      "one Tab stop",
    );
    assert.equal(
      await page.getAttribute("#tool-go-to", "title"),
      `Go to Packet… (${process.platform === "darwin" ? "⌘G" : "Ctrl+G"})`,
    );
    // The arrows move between the buttons.
    await page.focus("#tool-go-to");
    await page.keyboard.press("ArrowRight");
    assert.equal(await page.evaluate(() => document.activeElement?.id), "tool-first");
    await page.keyboard.press("End");
    assert.equal(await page.evaluate(() => document.activeElement?.id), "tool-layout");
    // Last, previous, first, next select packets.
    await page.click("#tool-last");
    await waitSelected(11);
    await page.click("#tool-previous");
    await waitSelected(10);
    await page.click("#tool-first");
    await waitSelected(1);
    await page.click("#tool-next");
    await waitSelected(2);
    // Mark acts on the selection; Go to Packet and coloring are the host's commands.
    await page.click("#tool-mark");
    await page.waitForSelector("#list-rows .list-row.marked");
    await page.click("#tool-mark");
    await page.waitForFunction(() => !document.querySelector("#list-rows .list-row.marked"));
    await page.click("#tool-go-to");
    await expectHostLast({ type: "runCommand", id: "pcapViewer.goToPacket" }, { ofType: true });
    await post({
      type: "coloring",
      coloringId: 0,
      rules: [{ name: "TCP", foreground: "#000000", background: "#e7e6ff" }],
    });
    await page.waitForSelector("#tool-coloring[aria-pressed='true']");
    await page.click("#tool-coloring");
    await expectHostLast({ type: "runCommand", id: "pcapViewer.toggleColoring" }, { ofType: true });
    await post({ type: "coloring", coloringId: 0, rules: [] });
    await page.waitForSelector("#tool-coloring[aria-pressed='false']");
    await page.click("#tool-find");
    await page.waitForSelector("#find-bar:not(.hidden)");
    await page.keyboard.press("Escape");
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
  });

  test("a running replay shows in the status bar: its panel and Stop", async () => {
    await cleanView();
    assert.ok(await page.isHidden("#status-replay"));
    const replay = { targets: 2, sent: 4800, received: 10, seconds: 12, loop: 1, loops: 3 };
    await post({ type: "replay", replay });
    await page.waitForSelector("#status-replay:not(.hidden)");
    assert.match(
      await page.textContent("#replay-show"),
      /^Replaying to 2 targets · 0:1[2-3] · loop 1 of 3 · 4\.7 KB sent$/,
    );
    assert.ok(await page.isVisible("#replay-show .codicon-debug-rerun"));
    assert.match(await page.getAttribute("#replay-show", "title"), /^10 B received/);
    await page.click("#replay-show");
    await expectHostLast({ type: "showReplay" }, { ofType: true });
    await page.click("#replay-stop");
    await expectHostLast({ type: "stopReplay" }, { ofType: true });
    await post({ type: "replay", replay: null });
    await page.waitForSelector("#status-replay", { state: "hidden" });
  });

  test("list density: pcapViewer.listDensity sets the rows' height", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    // (Packet 1's own tree: the previous packet's stays until it arrives.)
    await page.waitForFunction(() =>
      document.querySelector("#detail-tree")?.textContent.startsWith("Frame 1:"),
    );
    const height = () =>
      page.$eval("#list-rows .list-row", (r) => r.getBoundingClientRect().height);
    assert.equal(await height(), 22);
    await post({ type: "listDensity", density: "comfortable" });
    await page.waitForFunction(
      () => document.querySelector("#list-rows .list-row")?.getBoundingClientRect().height === 26,
    );
    // The details too.
    await page.waitForFunction(
      () => document.querySelector("#detail-tree .node-row")?.getBoundingClientRect().height === 26,
    );
    await post({ type: "listDensity", density: "compact" });
    await page.waitForFunction(
      () => document.querySelector("#list-rows .list-row")?.getBoundingClientRect().height === 20,
    );
    await post({ type: "listDensity", density: "normal" });
    await page.waitForFunction(
      () => document.querySelector("#list-rows .list-row")?.getBoundingClientRect().height === 22,
    );
  });

  test("bytes pane: bytes per row, groups, and the text under the hex when narrow", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    await page.waitForFunction(() =>
      document.querySelector("#detail-tree")?.textContent.startsWith("Frame 1:"),
    );
    /** The first row's bytes and which of them end a group, and where its text is. */
    const firstRow = () =>
      page.$eval("#bytes-view .hex-row", (row) => {
        const bytes = [...row.querySelectorAll(".b[data-i]")];
        const hexBox = row.querySelector(".hex").getBoundingClientRect();
        const textBox = row.querySelector(".ascii").getBoundingClientRect();
        return {
          bytes: bytes.length,
          gaps: bytes.filter((b) => b.classList.contains("gap")).map((b) => Number(b.dataset.i)),
          under: textBox.top >= hexBox.bottom - 1,
          wrapped: document.getElementById("bytes-view").classList.contains("wrap-text"),
        };
      });
    try {
      assert.deepEqual(await firstRow(), { bytes: 16, gaps: [7], under: false, wrapped: false });
      await post({ type: "bytesLayout", layout: { perRow: 8, group: 4, wrap: true } });
      await page.waitForFunction(
        () => document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length === 8,
      );
      assert.deepEqual(await firstRow(), { bytes: 8, gaps: [3], under: false, wrapped: false });
      // A byte still finds its field (byte 12: the first of the EtherType).
      await page.click("#bytes-view .b[data-i='12']");
      await page.waitForFunction(() =>
        /Type/.test(document.querySelector("#detail-tree .node-row.selected")?.textContent ?? ""),
      );
      await post({ type: "bytesLayout", layout: { perRow: 32, group: 8, wrap: true } });
      await page.waitForFunction(
        () =>
          document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length === 32,
      );
      // Too narrow for 32 bytes and their text side by side: the text goes under.
      await page.setViewportSize({ width: 700, height: 800 });
      await page.waitForFunction(() =>
        document.getElementById("bytes-view")?.classList.contains("wrap-text"),
      );
      assert.deepEqual(await firstRow(), {
        bytes: 32,
        gaps: [7, 15, 23],
        under: true,
        wrapped: true,
      });
      // The text starts under the first byte, not under the offset.
      const aligned = await page.$eval("#bytes-view .hex-row", (row) => {
        const first = row.querySelector(".b").getBoundingClientRect().left;
        const text = row.querySelector(".ascii .a").getBoundingClientRect().left;
        return Math.abs(first - text);
      });
      assert.ok(aligned < 12, `text ${aligned}px from the first byte`);
      // Without wrapping it stays beside (the pane scrolls sideways).
      await post({ type: "bytesLayout", layout: { perRow: 32, group: 8, wrap: false } });
      await page.waitForFunction(
        () => !document.getElementById("bytes-view")?.classList.contains("wrap-text"),
      );
      assert.equal((await firstRow()).under, false);
      // Wide enough again: beside.
      await post({ type: "bytesLayout", layout: { perRow: 32, group: 8, wrap: true } });
      await page.setViewportSize({ width: 2400, height: 800 });
      await page.waitForFunction(
        () => !document.getElementById("bytes-view")?.classList.contains("wrap-text"),
      );
      // Fitted (0, the default): 16 bytes beside their text where they fit,
      // 8 or 4 in a narrower pane, still beside; 16 again when it widens.
      await post({ type: "bytesLayout", layout: { perRow: 0, group: 8, wrap: true } });
      await page.waitForFunction(
        () =>
          document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length === 16,
      );
      await page.setViewportSize({ width: 700, height: 800 });
      await page.waitForFunction(
        () => document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length < 16,
      );
      const narrow = await firstRow();
      assert.ok([4, 8].includes(narrow.bytes), `${narrow.bytes} bytes a row`);
      assert.equal(narrow.under, false);
      assert.equal(narrow.wrapped, false);
      assert.deepEqual(narrow.gaps, []); // (a group of 8 is a whole row or wider)
      const fits = await page.$eval("#bytes-view", (v) => v.scrollWidth <= v.clientWidth);
      assert.ok(fits, "no sideways scrolling");
      // A byte still finds its field in the fitted rows.
      await page.click("#bytes-view .b[data-i='12']");
      await page.waitForFunction(() =>
        /Type/.test(document.querySelector("#detail-tree .node-row.selected")?.textContent ?? ""),
      );
      await page.setViewportSize({ width: 2400, height: 800 });
      await page.waitForFunction(
        () =>
          document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length === 16,
      );
    } finally {
      await page.setViewportSize({ width: 1200, height: 800 });
      await post({ type: "bytesLayout", layout: { perRow: 16, group: 8, wrap: true } });
      await page.waitForFunction(
        () =>
          document.querySelectorAll("#bytes-view .hex-row:first-child .b[data-i]").length === 16,
      );
    }
  });

  test("packet list: a narrow editor shrinks the columns, Info keeps room", async () => {
    await cleanView();
    /** The header cells' widths by column id, and the list's width. */
    const widths = () =>
      page.evaluate(() => ({
        list: document.getElementById("list-viewport")?.clientWidth ?? 0,
        cols: Object.fromEntries(
          [...document.querySelectorAll("#list-header > div")].map((c) => [
            /** @type {HTMLElement} */ (c).dataset.id,
            c.getBoundingClientRect().width,
          ]),
        ),
      }));
    try {
      const wide = await widths();
      assert.equal(wide.cols.source, 150);
      assert.ok(wide.cols.info > 240, `info ${wide.cols.info}px`);
      await page.setViewportSize({ width: 800, height: 800 });
      await page.waitForFunction(
        () =>
          (document.querySelector("#list-header > div[data-id='source']")?.getBoundingClientRect()
            .width ?? 150) < 150,
      );
      const narrow = await widths();
      assert.ok(narrow.cols.info >= 235, `info ${narrow.cols.info}px at 800 px`);
      assert.ok(narrow.cols.source >= 112, `source ${narrow.cols.source}px`);
      // The rows' cells line up with the header's.
      const aligned = await page.evaluate(() => {
        const head = document.querySelector("#list-header > div[data-id='info']");
        const rows = [...document.querySelectorAll("#list-rows .list-row")];
        const pos = [...(head?.parentElement?.children ?? [])].indexOf(head);
        const cell = rows[0]?.children[pos];
        return Math.abs(
          (head?.getBoundingClientRect().left ?? 0) - (cell?.getBoundingClientRect().left ?? -99),
        );
      });
      assert.ok(aligned < 1, `info ${aligned}px off its header`);
      // Info hidden: no room is kept for it, so the columns that fit keep
      // their widths (Codex review of the 0.41.0 PR).
      await page.click("#list-header > div[data-id='info']", { button: "right" });
      await pickMenu("Hide “Info”");
      await page.waitForFunction(
        () =>
          document
            .querySelector("#list-header > div[data-id='destination']")
            ?.getBoundingClientRect().width === 150,
      );
      await page.click("#list-header > div[data-id='source']", { button: "right" });
      await pickMenu("Columns");
      await page.waitForSelector("#context-menu-1 .item.checkable");
      await pickMenu("Info");
      await page.waitForSelector("#list-header > div[data-id='info']");
      // A column the user sized (here: fitted to its contents) keeps its width.
      await page.setViewportSize({ width: 1200, height: 800 });
      await page.dblclick("#list-header > div[data-id='source'] .resize-handle");
      await page.waitForFunction(
        () =>
          (document.querySelector("#list-header > div[data-id='source']")?.getBoundingClientRect()
            .width ?? 150) !== 150,
      );
      const sized = (await widths()).cols.source;
      await page.setViewportSize({ width: 800, height: 800 });
      await page.waitForFunction(
        () =>
          (document
            .querySelector("#list-header > div[data-id='destination']")
            ?.getBoundingClientRect().width ?? 150) < 150,
      );
      assert.equal((await widths()).cols.source, sized);
    } finally {
      await page.setViewportSize({ width: 1200, height: 800 });
      await page.click("#list-header > div[data-id='source']", { button: "right" });
      await pickMenu("Reset Column Widths");
    }
  });

  test("pane layout: below, stacked, beside, without bytes; the menu asks the host", async () => {
    await cleanView();
    await rowEl(1).click();
    await waitSelected(1);
    const boxes = () =>
      page.evaluate(() =>
        Object.fromEntries(
          ["list", "detail", "bytes", "split-h", "split-v"].map((id) => {
            const node = /** @type {HTMLElement} */ (document.getElementById(id));
            const r = node.getBoundingClientRect();
            return [
              id,
              {
                x: Math.round(r.left),
                y: Math.round(r.top),
                w: Math.round(r.width),
                h: Math.round(r.height),
                shown: node.offsetParent !== null,
                orientation: node.getAttribute("aria-orientation"),
              },
            ];
          }),
        ),
      );
    // Below (the default): details and bytes side by side under the list.
    let b = await boxes();
    assert.equal(b["split-h"].orientation, "horizontal");
    assert.equal(b["split-v"].orientation, "vertical");
    assert.ok(b.detail.y > b.list.y + b.list.h - 1 && b.bytes.x > b.detail.x);
    assert.equal(b.bytes.y, b.detail.y);
    // Stacked: one under the other, full width.
    await post({ type: "paneLayout", layout: "stacked", bytes: true });
    await page.waitForSelector("#main[data-layout='stacked']");
    b = await boxes();
    assert.equal(b["split-v"].orientation, "horizontal");
    assert.ok(b.detail.y > b.list.y && b.bytes.y > b.detail.y + b.detail.h - 1);
    assert.equal(b.bytes.x, b.detail.x);
    assert.equal(b.detail.w, b.list.w);
    // Beside: the list on the left, details over bytes on the right.
    await post({ type: "paneLayout", layout: "beside", bytes: true });
    await page.waitForSelector("#main[data-layout='beside']");
    b = await boxes();
    assert.equal(b["split-h"].orientation, "vertical");
    assert.equal(b["split-v"].orientation, "horizontal");
    assert.ok(b.detail.x > b.list.x + b.list.w - 1 && b.bytes.y > b.detail.y);
    assert.equal(b.detail.y, b.list.y);
    // The list still shows its rows, and its splitter now moves with ←/→.
    assert.ok(await rowEl(1).isVisible());
    await page.focus("#split-h");
    await page.keyboard.press("ArrowRight");
    assert.equal(await page.getAttribute("#split-h", "aria-valuenow"), "52");
    await page.keyboard.press("ArrowDown"); // (not this splitter's direction)
    assert.equal(await page.getAttribute("#split-h", "aria-valuenow"), "52");
    assert.ok((await boxes()).list.w > b.list.w);
    // Without the bytes pane the details take the rest.
    await post({ type: "paneLayout", layout: "below", bytes: false });
    await page.waitForSelector("#main.no-bytes[data-layout='below']");
    b = await boxes();
    assert.ok(!b.bytes.shown && !b["split-v"].shown);
    assert.equal(b.detail.w, b.list.w);
    assert.deepEqual(await axeViolations(page), []);
    // The toolbar's button opens the layout menu, which asks the host.
    await page.click("#tool-layout");
    assert.deepEqual(await menuLabels(), [
      "Details and Bytes Below the List",
      "List, Details and Bytes Stacked",
      "Details and Bytes Beside the List",
      "Show Packet Bytes",
      "Reset Pane Sizes",
    ]);
    assert.deepEqual(
      await page.$$eval("#context-menu .item", (items) =>
        items.slice(0, 4).map((i) => [i.getAttribute("role"), i.getAttribute("aria-checked")]),
      ),
      [
        ["menuitemradio", "true"],
        ["menuitemradio", "false"],
        ["menuitemradio", "false"],
        ["menuitemcheckbox", "false"],
      ],
    );
    await pickMenu("Show Packet Bytes");
    await expectHostLast({ type: "setPaneLayout", bytes: true }, { ofType: true });
    await page.click("#tool-layout");
    await pickMenu("List, Details and Bytes Stacked");
    await expectHostLast({ type: "setPaneLayout", layout: "stacked" }, { ofType: true });
    // Reset Pane Sizes puts both splitters back.
    await page.click("#tool-layout");
    await pickMenu("Reset Pane Sizes");
    assert.equal(await page.getAttribute("#split-h", "aria-valuenow"), "50");
    assert.equal(await page.getAttribute("#split-v", "aria-valuenow"), "55");
    await post({ type: "paneLayout", layout: "below", bytes: true });
    await page.waitForSelector("#main:not(.no-bytes)[data-layout='below']");
    assert.ok(await page.isVisible("#bytes"));
  });

  test("the busy bar goes away once a sort is done", async () => {
    await cleanView();
    // First sort by Info: the backend builds the order and reports progress.
    await page.click("#list-header > div[data-id='info']");
    await page.waitForFunction(() =>
      document.querySelector("#list-header > div[data-id='info'] .sort-indicator"),
    );
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    await page.waitForFunction(
      () => document.getElementById("busy-bar")?.classList.contains("hidden"),
      null,
      { timeout: 5000 },
    );
    await page.click("#list-header > div[data-id='info']");
    await page.click("#list-header > div[data-id='info']"); // sort off
    await page.waitForFunction(() =>
      document.getElementById("busy-bar")?.classList.contains("hidden"),
    );
  });

  test("the progress bar: indexing, indeterminate, resuming, done; with ARIA attributes", async () => {
    // The host's index events, posted by hand (the backend has the whole capture already).
    const info = await client.request(
      "open",
      { path: path.join(ROOT, "test", "fixtures", "http.pcap"), columns: ["tcp.stream"] },
      { timeoutMs: 0 },
    );
    const bar = () =>
      page.$eval("#busy-bar", (b) => ({
        hidden: b.classList.contains("hidden"),
        indeterminate: b.classList.contains("indeterminate"),
        secondary: b.classList.contains("secondary"),
        role: b.getAttribute("role"),
        min: b.getAttribute("aria-valuemin"),
        max: b.getAttribute("aria-valuemax"),
        now: b.getAttribute("aria-valuenow"),
        label: b.getAttribute("aria-label"),
        width: /** @type {HTMLElement} */ (b.querySelector(".progress-fill")).style.width,
        next: b.nextElementSibling?.id,
        afterFilterBar: !!(
          document.getElementById("filter-bar").compareDocumentPosition(b) &
          b.DOCUMENT_POSITION_FOLLOWING
        ),
      }));
    const status = () => page.textContent("#status-left");
    // A resumed open: 4 saved rows shown at once, the pass re-reads them first.
    await post({
      type: "init",
      info: { ...info, frames: 4, indexing: true, resumedAt: 4 },
      columns: customCols,
      layout,
      timeFormat: "relative",
      quickDetail: { after: 20000, window: 300 },
      filter: "",
      history: [],
      savedFilters,
      elapsedMs: 1,
      names: "Names: MAC",
    });
    await page.waitForFunction(() =>
      /Resuming/.test(document.getElementById("status-left").textContent),
    );
    let b = await bar();
    assert.equal(b.hidden, false);
    assert.equal(b.secondary, true, "a quieter bar while catching up");
    assert.equal(b.indeterminate, true, "no fraction yet");
    assert.equal(b.now, null, "no aria-valuenow while indeterminate");
    assert.deepEqual(
      [b.role, b.min, b.max, b.label],
      ["progressbar", "0", "100", "Resuming indexing"],
    );
    assert.deepEqual(
      [b.afterFilterBar, b.next],
      [true, "main"],
      "between the filter bar and the list",
    );
    assert.match(await status(), /Resuming… re-reading packets 1–4 \(already shown\)/);

    await post({
      type: "indexProgress",
      frames: 4,
      fraction: 0.2,
      phase: "catching-up",
      resumedAt: 4,
    });
    await page.waitForFunction(
      () => document.getElementById("busy-bar").getAttribute("aria-valuenow") === "20",
    );
    b = await bar();
    assert.deepEqual([b.secondary, b.indeterminate, b.width], [true, false, "20%"]);

    // Past the saved rows: a normal determinate bar that advances.
    await post({
      type: "indexProgress",
      frames: 6,
      fraction: 0.42,
      phase: "indexing",
      resumedAt: 4,
    });
    await page.waitForFunction(
      () => document.getElementById("busy-bar").getAttribute("aria-valuenow") === "42",
    );
    b = await bar();
    assert.deepEqual(
      [b.hidden, b.secondary, b.indeterminate, b.width, b.label],
      [false, false, false, "42%", "Indexing packets"],
    );
    assert.match(await status(), /Indexing… 42% · 6 packets/);
    await post({ type: "indexProgress", frames: 9, fraction: 0.8, phase: "indexing" });
    await page.waitForFunction(
      () => document.getElementById("busy-bar").getAttribute("aria-valuenow") === "80",
    );
    assert.equal((await bar()).width, "80%");

    // Progress that can't be estimated (a compressed capture): indeterminate.
    await post({ type: "indexProgress", frames: 10, fraction: null, phase: "indexing" });
    await page.waitForFunction(() =>
      document.getElementById("busy-bar").classList.contains("indeterminate"),
    );
    b = await bar();
    assert.deepEqual([b.hidden, b.now, b.width], [false, null, ""]);
    assert.match(await status(), /Indexing… 10 packets/);

    await post({ type: "indexDone", info });
    await page.waitForFunction(() =>
      document.getElementById("busy-bar").classList.contains("hidden"),
    );
    b = await bar();
    assert.deepEqual([b.indeterminate, b.secondary, b.now], [false, false, null]);
    await page.waitForFunction(
      () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
    );
    assert.doesNotMatch(await status(), /Indexing|Resuming/);
  });

  test("late packets: a quick view first, marked approximate, then the exact view replaces it", async () => {
    // Reload the capture (as the host does): the backend's detail cache starts empty.
    const reopen = async (quickDetail) => {
      const info = await client.request(
        "open",
        { path: path.join(ROOT, "test", "fixtures", "http.pcap"), columns: ["tcp.stream"] },
        { timeoutMs: 0 },
      );
      await post({
        type: "init",
        info,
        columns: customCols,
        layout,
        timeFormat: "relative",
        quickDetail,
        filter: "",
        history: [],
        savedFilters,
        elapsedMs: 1,
        names: "Names: MAC",
      });
      await page.waitForFunction(
        () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length === 11,
      );
    };
    const note = () =>
      page.evaluate(() => {
        const n = document.getElementById("detail-note");
        return n?.classList.contains("hidden") ? "" : (n?.textContent ?? "");
      });
    const firstLabel = () =>
      page.evaluate(
        () => document.querySelector("#detail-tree .node-row .label")?.textContent ?? "",
      );
    await reopen({ after: 5, window: 3 });
    exactDetailDelayMs = 1500;
    detailRequests.length = 0;
    await rowEl(9).click();
    await page.waitForFunction(
      () => !document.getElementById("detail-note")?.classList.contains("hidden"),
    );
    assert.match(
      await note(),
      /^Quick view: only packets 7–9 were dissected, so reassembly, TCP analysis .* Loading the exact view$/,
    );
    assert.match(await firstLabel(), /^Frame 9:/);
    assert.deepEqual(detailRequests, [{ number: 9 }, { number: 9, mode: "quick", window: 3 }]);
    await page.waitForFunction(
      () => document.getElementById("detail-note")?.classList.contains("hidden"),
      null,
      { timeout: 5000 },
    );
    assert.match(await firstLabel(), /^Frame 9:/, "the exact view replaced it");

    // Early packets (up to pcapViewer.quickDetail.after) only get the exact view.
    exactDetailDelayMs = 0;
    detailRequests.length = 0;
    await rowEl(4).click();
    await page.waitForFunction(() =>
      /^Frame 4:/.test(document.querySelector("#detail-tree .node-row .label")?.textContent ?? ""),
    );
    assert.deepEqual(detailRequests, [{ number: 4 }]);
    // after = 0 turns quick views off.
    await post({ type: "quickDetail", quickDetail: { after: 0, window: 3 } });
    detailRequests.length = 0;
    await rowEl(10).click();
    await page.waitForFunction(() =>
      /^Frame 10:/.test(document.querySelector("#detail-tree .node-row .label")?.textContent ?? ""),
    );
    assert.deepEqual(detailRequests, [{ number: 10 }]);
    assert.equal(await note(), "");
    await reopen({ after: 20000, window: 300 });
  });

  test("streaming open and streaming filters on a big capture", async function () {
    this.timeout(180_000);
    const venv = path.join(
      ROOT,
      ".venv",
      process.platform === "win32" ? "Scripts/python.exe" : "bin/python",
    );
    const py = process.env.PCAP_VIEWER_PYTHON ?? venv;
    const big = path.join(os.tmpdir(), `pcapviewer-e2e-${process.pid}.pcap`);
    // Big enough that indexing and filtering take a few seconds (the small fixtures finish before the first batch).
    const gen = spawnSync(
      py,
      [path.join(ROOT, "test", "fixtures", "generate.py"), "--large", "150000", big],
      { encoding: "utf8" },
    );
    if (gen.status !== 0) {
      console.warn(
        `skipping streaming e2e: could not generate a capture (${gen.stderr || gen.error})`,
      );
      this.skip();
    }
    const status = () => page.textContent("#status-left");
    const notice = () => page.textContent("#filter-error");
    const stopButton = () => page.$eval("#filter-cancel", (b) => !b.classList.contains("hidden"));
    /** The first number after `label` (a regular expression) in the status bar. */
    const count = async (label) =>
      Number(new RegExp(`${label}([\\d,]+)`).exec(await status())?.[1].replace(/,/g, "") ?? NaN);
    /** Scroll to the end, so the last (short) page is cached, then wait for the list to grow past it. */
    const growsAtTheEnd = async (label) => {
      const before = await count(label);
      await page.evaluate(() => {
        const v = /** @type {HTMLElement} */ (document.getElementById("list-viewport"));
        v.scrollTop = v.scrollHeight;
      });
      await page.waitForFunction(
        ([label, before]) => {
          const m = new RegExp(`${label}([\\d,]+)`).exec(
            document.querySelector("#status-left")?.textContent ?? "",
          );
          return !!m && Number(m[1].replace(/,/g, "")) > before;
        },
        [label, before],
      );
    };
    /** Text of column `id` in the first loaded rows (columns may have been moved by earlier tests). */
    const column = (id, n = 5) =>
      page.evaluate(
        ([id, n]) => {
          const at = [...document.querySelectorAll("#list-header > div")].findIndex(
            (h) => /** @type {HTMLElement} */ (h).dataset.id === id,
          );
          return [...document.querySelectorAll("#list-rows .list-row:not(.loading)")]
            .slice(0, n)
            .map((r) => r.children[at]?.textContent ?? "");
        },
        [id, n],
      );
    const stop = client.onNotification("index", (p) => {
      void post(
        p.event === "progress"
          ? { type: "indexProgress", frames: p.frames, fraction: p.fraction ?? null, view: p.view }
          : {
              type: "indexDone",
              info: p.info,
              error: p.event === "failed" ? p.message : undefined,
              view: p.view,
            },
      );
    });
    try {
      // Coloring rules go with open: the index pass evaluates them, so rows come colored.
      const colorRules = [
        { name: "DNS", filter: "dns", foreground: "#12272e", background: "#c8e2ff" },
        { name: "TCP", filter: "tcp", foreground: "#000000", background: "#e7e6ff" },
      ];
      const coloring = {
        rules: colorRules.map(({ filter, foreground, background }) => ({
          filter,
          foreground,
          background,
        })),
      };
      const info = await client.request(
        "open",
        { path: big, stream: true, coloring, prefs: { "tcp.analyze_sequence_numbers": false } },
        { timeoutMs: 0 },
      );
      assert.equal(info.indexing, true);
      assert.ok(info.frames > 0 && info.frames < 150_000);
      assert.ok(info.coloring?.coloringId > 0, "colored by the index pass");
      await post({
        type: "init",
        info,
        columns: customCols,
        layout,
        timeFormat: "relative",
        quickDetail: { after: 20000, window: 300 },
        filter: "",
        history: [],
        savedFilters,
        elapsedMs: 1,
        names: "Names: MAC",
      });
      await post({
        type: "coloring",
        coloringId: info.coloring.coloringId,
        rules: colorRules.map(({ name, foreground, background }) => ({
          name,
          foreground,
          background,
        })),
      });
      await page.waitForFunction(() =>
        /^Indexing… (\d+% · )?[\d,]+ packets/.test(
          document.querySelector("#status-left")?.textContent ?? "",
        ),
      );
      await page.waitForFunction(
        () =>
          document.querySelector("#list-rows .list-row:not(.loading)")?.children[0]?.textContent ===
          "1",
      );
      await page.waitForFunction(
        () =>
          getComputedStyle(document.querySelector("#list-rows .list-row:not(.loading)"))
            .backgroundColor === "rgb(200, 226, 255)",
      );
      assert.match(await status(), /^Indexing…/, "colored while still indexing");
      assert.doesNotMatch(await status(), /Coloring/, "no separate coloring pass");
      await growsAtTheEnd("Indexing… (?:\\d+% · )?");
      await page.evaluate(() => {
        /** @type {HTMLElement} */ (document.getElementById("list-viewport")).scrollTop = 0;
      });

      // A filter starts at once, over the packets indexed so far.
      await page.fill("#filter-input", "dns");
      await page.press("#filter-input", "Enter");
      await page.waitForFunction(() =>
        /^Indexing… .* · (Filtering… [\d,]+ matches so far|Displayed: [\d,]+)/.test(
          document.querySelector("#status-left")?.textContent ?? "",
        ),
      );
      // (The unfiltered rows stay drawn until the filtered page arrives: wait for it.)
      await page.waitForFunction(() => {
        const at = [...document.querySelectorAll("#list-header > div")].findIndex(
          (h) => /** @type {HTMLElement} */ (h).dataset.id === "protocol",
        );
        const cells = [...document.querySelectorAll("#list-rows .list-row:not(.loading)")].map(
          (r) => r.children[at]?.textContent,
        );
        return cells.length > 0 && cells.every((c) => c === "DNS");
      });
      await page.click("#list-header > div[data-id='length']");
      await page.waitForFunction(() =>
        /Sorting is available when indexing finishes/.test(
          document.getElementById("filter-error")?.textContent ?? "",
        ),
      );
      assert.equal(await page.$("#list-header .sort-indicator"), null, "not sorted");
      // When indexing is done, every match is shown.
      await page.waitForFunction(
        () =>
          /^Packets: 150,000 · Displayed: [\d,]+ \(33\.\d%\)/.test(
            document.querySelector("#status-left")?.textContent ?? "",
          ),
        null,
        { timeout: 120_000 },
      );
      assert.doesNotMatch(await status(), /Indexing|Filtering/);

      // A new filter streams its matches; ■ stops it and keeps what was found.
      await page.fill("#filter-input", "tcp");
      await page.press("#filter-input", "Enter");
      await page.waitForFunction(() =>
        /Filtering… [\d,]+ matches so far/.test(
          document.querySelector("#status-left")?.textContent ?? "",
        ),
      );
      await growsAtTheEnd("Filtering… ");
      assert.equal(await stopButton(), true);
      await page.click("#filter-cancel");
      await page.waitForFunction(() =>
        /^Filter stopped: showing the [\d,]+ matches found so far\.$/.test(
          document.getElementById("filter-error")?.textContent ?? "",
        ),
      );
      assert.match(await status(), /Displayed: [\d,]+ \([\d.]+%, filter stopped early\)/);
      assert.equal(await stopButton(), false);
      const stoppedAt = Number(/Displayed: ([\d,]+)/.exec(await status())?.[1].replace(/,/g, ""));
      assert.ok(stoppedAt > 0 && stoppedAt < 100_000, `stopped at ${stoppedAt}`);

      // Sorting while a filter runs applies when it's done.
      await page.fill("#filter-input", "tcp");
      await page.press("#filter-input", "Enter");
      await page.waitForFunction(() =>
        /Filtering…/.test(document.querySelector("#status-left")?.textContent ?? ""),
      );
      await page.click("#list-header > div[data-id='length']");
      assert.match(await notice(), /The list is sorted when the filter finishes/);
      await page.waitForFunction(
        () =>
          /^Packets: 150,000 · Displayed: [\d,]+ \(66\.\d%\)/.test(
            document.querySelector("#status-left")?.textContent ?? "",
          ),
        null,
        { timeout: 60_000 },
      );
      await page.waitForFunction(
        () =>
          document.querySelector("#list-rows .list-row:not(.loading)")?.children[0]?.textContent !==
          "2",
      );
      const lengths = (await column("length")).map(Number);
      assert.deepEqual(
        lengths,
        [...lengths].sort((a, b) => a - b),
        `sorted by length: ${lengths}`,
      );
      await page.click("#list-header > div[data-id='length']");
      await page.click("#list-header > div[data-id='length']"); // back to capture order

      // A click on the overview strip scrolls there: near its bottom, near the list's end.
      const box = await page.locator("#list-overview").boundingBox();
      await page.mouse.click(box.x + box.width / 2, box.y + box.height * 0.9);
      await page.waitForFunction(() => {
        const v = /** @type {HTMLElement} */ (document.getElementById("list-viewport"));
        return v.scrollTop > (v.scrollHeight - v.clientHeight) * 0.8;
      });
    } finally {
      stop();
      // Windows can't delete a file that is open: close the capture first (closing
      // cancels its passes and waits for them), then retry while a last tshark exits.
      await client.request("close", {}).catch(() => undefined);
      fs.rmSync(big, { force: true, maxRetries: 20, retryDelay: 250 });
      // Back to the small capture for the other tests, also when this one failed.
      await reopenCapture("http.pcap");
    }
  });

  test("Lua dissectors: the status link shows the capture's scripts and opens the picker", async () => {
    await cleanView();
    assert.equal(await page.isVisible("#status-lua"), false, "hidden: no scripts configured");
    try {
      await reopenCapture("http.pcap", {}, "Names: MAC", "Lua: asn1.lua");
      assert.equal(await page.textContent("#status-lua"), "Lua: asn1.lua");
      assert.ok(await page.isVisible("#status-lua"));
      await page.click("#status-lua");
      await expectHostLast({ type: "pickLuaDissectors" });
    } finally {
      await reopenCapture("http.pcap");
    }
    assert.equal(await page.isVisible("#status-lua"), false);
  });

  test("name resolution: status link, addresses as tooltips and in cell filters", async () => {
    await cleanView();
    assert.equal(await page.textContent("#status-names"), "Names: MAC");
    await page.click("#status-names");
    await expectHostLast({ type: "pickNameResolution" });
    const names = { mac: true, network: true, capturedDns: true, transport: true };
    try {
      await reopenCapture("mixed.pcapng", { names }, "Names: MAC, network (capture), ports");
      assert.equal(await page.textContent("#status-names"), "Names: MAC, network (capture), ports");
      const source = rowEl(11).locator("div").nth(2);
      assert.equal(await source.textContent(), "example.com");
      assert.equal(await source.getAttribute("title"), "93.184.216.34");
      assert.ok(
        !(await rowEl(12).locator("div").nth(2).getAttribute("title")),
        "an address: no tooltip",
      );
      await rightClick(source);
      await pickMenu("Prepare as Filter", "Selected");
      assert.equal(await page.inputValue("#filter-input"), "ip.src == 93.184.216.34");
      const broadcast = rowEl(1).locator("div").nth(3);
      assert.equal(await broadcast.textContent(), "Broadcast");
      await rightClick(broadcast);
      await pickMenu("Prepare as Filter", "Selected");
      assert.equal(await page.inputValue("#filter-input"), "eth.dst == ff:ff:ff:ff:ff:ff");
    } finally {
      await page.fill("#filter-input", "");
      await reopenCapture("http.pcap");
    }
  });

  test("packet comments: row stripe and tooltip, comment bar, edit, delete, add", async () => {
    await cleanView();
    try {
      await reopenCapture("comments.pcapng");
      await page.waitForFunction(() =>
        document.querySelectorAll("#list-rows .list-row")[1]?.classList.contains("has-comment"),
      );
      assert.equal(
        await rowEl(2).locator("div").nth(0).getAttribute("title"),
        "SYN-ACK from the server",
      );
      assert.ok(!(await rowEl(1).getAttribute("class")).includes("has-comment"));

      await rowEl(4).click();
      await page.waitForFunction(
        () => !document.querySelector("#comment-bar").classList.contains("hidden"),
      );
      assert.equal(
        await page.textContent("#comment-text"),
        "The request\nsecond line\twith a tab",
        "multi-line, shown as is",
      );
      assert.ok(await page.isHidden("#comment-edited"));

      await page.click("#comment-edit");
      assert.equal(await page.inputValue("#comment-input"), "The request\nsecond line\twith a tab");
      await page.fill("#comment-input", "edited request \t\n ");
      await page.press("#comment-input", "Control+Enter");
      await expectHostLast({ type: "setComment", frame: 4, text: "edited request" });
      await page.waitForFunction(
        () => document.querySelector("#comment-text").textContent === "edited request",
      );
      assert.ok(await page.isVisible("#comment-edited"), "unsaved");
      await page.waitForFunction(() =>
        document.querySelectorAll("#list-rows .list-row")[3]?.classList.contains("comment-edited"),
      );

      await page.click("#comment-delete");
      await expectHostLast({ type: "setComment", frame: 4, text: "" });
      await page.waitForFunction(
        () => document.querySelector("#comment-text").textContent === "(comment deleted)",
      );

      // Add one from the row menu; Esc cancels, Apply adds.
      await rightClick(rowEl(1));
      await pickMenu("Add Packet Comment…");
      await page.waitForFunction(() => document.activeElement?.id === "comment-input");
      await page.keyboard.press("Escape");
      assert.ok(await page.isHidden("#comment-editor"));
      await post({ type: "command", command: "editPacketComment" }); // Ctrl+Alt+C
      await page.waitForFunction(() => document.activeElement?.id === "comment-input");
      await page.keyboard.type("first packet");
      await page.click("#comment-apply");
      await expectHostLast({ type: "setComment", frame: 1, text: "first packet" });
      await page.waitForFunction(() =>
        document.querySelectorAll("#list-rows .list-row")[0]?.classList.contains("has-comment"),
      );
      assert.equal(await rowEl(1).locator("div").nth(0).getAttribute("title"), "first packet");
    } finally {
      for (const key of Object.keys(commentEdits)) {
        delete commentEdits[key];
      }
      await reopenCapture("http.pcap");
    }
  });

  test("details tree: Expand All and Collapse All (buttons, keys, menus, selection)", async () => {
    await cleanView();
    await rowEl(4).click();
    await waitSelected(4);
    await page.waitForSelector("#detail-tree .node-row");
    if ((await page.getAttribute("#view-tree", "aria-pressed")) !== "true") {
      await page.click("#view-tree");
    }
    /** Select packet `n` and wait for its own tree (a switch back before it lands keeps the old one). */
    const showTreeOf = async (/** @type {number} */ n) => {
      await rowEl(n).click();
      await waitSelected(n);
      await page.waitForFunction(
        (frame) =>
          document
            .querySelector("#detail-tree > [role=treeitem] .label")
            ?.textContent.startsWith(`Frame ${frame}:`),
        n,
      );
    };
    /** The details tree's state: [label, expanded] of its expandable nodes, and the selection. */
    const tree = () =>
      page.evaluate(() => {
        const items = [...document.querySelectorAll("#detail-tree [role=treeitem][aria-expanded]")];
        const sel = document.querySelector("#detail-tree .node-row.selected");
        return {
          open: items.filter((i) => i.getAttribute("aria-expanded") === "true").length,
          parents: items.length,
          top: [...document.querySelectorAll("#detail-tree > [role=treeitem]")].map(
            (i) => i.getAttribute("aria-expanded") ?? "leaf",
          ),
          selected: sel?.querySelector(".label")?.textContent ?? null,
          selectedShown: !!sel && /** @type {HTMLElement} */ (sel).offsetParent !== null,
        };
      });
    // The buttons: after the Tree | Diagram switch, named, with their keys
    // (⌘ on macOS, where Ctrl+arrows switch desktops).
    const mac = process.platform === "darwin";
    const mod = mac ? "Meta" : "Control";
    for (const [id, name, key] of [
      ["#tree-expand-all", "Expand All", mac ? "⌘→" : "Ctrl+Right"],
      ["#tree-collapse-all", "Collapse All", mac ? "⌘←" : "Ctrl+Left"],
    ]) {
      assert.ok(await page.isVisible(id), id);
      assert.ok(await page.isEnabled(id), id);
      assert.equal(await page.getAttribute(id, "aria-label"), name);
      assert.equal(await page.getAttribute(id, "title"), `${name} (${key})`);
    }
    assert.deepEqual(
      await page.$$eval("#detail-views > button:not(.hidden)", (bs) => bs.map((b) => b.id)),
      ["view-tree", "view-diagram", "tree-expand-all", "tree-collapse-all"],
    );

    // Expand All opens every node; Collapse All folds them all.
    await page.click("#tree-expand-all");
    await page.waitForFunction(() =>
      [...document.querySelectorAll("#detail-tree [role=treeitem][aria-expanded]")].every(
        (i) => i.getAttribute("aria-expanded") === "true",
      ),
    );
    const opened = await tree();
    assert.ok(opened.parents > 10, "the TCP and HTTP trees have nested nodes");
    assert.equal(opened.open, opened.parents);
    // A field four levels down is now on screen.
    assert.ok(await page.isVisible("#detail-tree .node-row:has-text('Acknowledgment')"));

    // Select a nested field; Collapse All moves the selection to its protocol.
    await page.click("#detail-tree .node-row:has-text('Source Address')");
    await page.click("#tree-collapse-all");
    let now = await tree();
    assert.equal(now.open, 0);
    assert.ok(now.top.every((t) => t === "false" || t === "leaf"));
    assert.match(now.selected, /^Internet Protocol Version 4/);
    assert.ok(now.selectedShown, "the selection stays on screen");

    // The keys, while the tree has focus: Ctrl+Right, Ctrl+Left (⌘ on macOS), Shift+Right.
    await page.focus("#detail-tree");
    await page.keyboard.press(`${mod}+ArrowRight`);
    await page.waitForFunction(
      () => !document.querySelector("#detail-tree [role=treeitem][aria-expanded=false]"),
    );
    now = await tree();
    assert.equal(now.open, now.parents);
    assert.match(now.selected, /^Internet Protocol Version 4/, "Expand All keeps the selection");
    assert.ok(now.selectedShown);
    await page.keyboard.press(`${mod}+ArrowLeft`);
    assert.equal((await tree()).open, 0);
    // Shift+Right: the selected node's whole subtree, nothing else.
    await page.click("#detail-tree .node-row:has-text('Transmission Control Protocol')");
    await page.focus("#detail-tree");
    await page.keyboard.press("Shift+ArrowRight");
    const tcpOpen = await page.evaluate(() => {
      const tcp = [...document.querySelectorAll("#detail-tree > [role=treeitem]")].find((i) =>
        i.querySelector(".label").textContent.startsWith("Transmission Control Protocol"),
      );
      const inside = [...tcp.querySelectorAll("[role=treeitem][aria-expanded]")];
      return {
        tcp: tcp.getAttribute("aria-expanded"),
        inside: inside.length,
        allOpen: inside.every((i) => i.getAttribute("aria-expanded") === "true"),
      };
    });
    assert.deepEqual(tcpOpen, { tcp: "true", inside: tcpOpen.inside, allOpen: true });
    assert.ok(tcpOpen.inside > 0, "TCP has nested nodes (flags, SEQ/ACK analysis…)");
    now = await tree();
    assert.equal(now.open, tcpOpen.inside + 1, "only TCP's subtree opened");
    // Plain arrows still move and open one level.
    await page.keyboard.press("ArrowDown");
    assert.notEqual((await tree()).selected, now.selected);

    // The tree's menu: Expand / Collapse Subtrees of the clicked node, Expand / Collapse All.
    // (TCP's Flags: IPv4 has a Flags node too, built but folded.)
    const tcpItem = page
      .locator("#detail-tree > [role=treeitem]")
      .filter({ has: page.locator(":scope > .node-row", { hasText: "Transmission Control" }) });
    const flagsItem = tcpItem
      .locator("[role=treeitem]")
      // (tshark 5.0 writes the bits first: ".... 0000 0001 1000 = Flags: 0x018 (PSH, ACK)".)
      .filter({ has: page.locator(":scope > .node-row", { hasText: /^(?:[.01 ]+= )?Flags:/ }) })
      .first();
    const flagsRow = flagsItem.locator(":scope > .node-row");
    await rightClick(flagsRow);
    const labels = await menuLabels();
    for (const label of ["Expand Subtrees", "Collapse Subtrees", "Expand All", "Collapse All"]) {
      assert.ok(labels.includes(label), label);
    }
    assert.equal(
      await menuItem("Expand All").locator(".keys").textContent(),
      mac ? "⌘→" : "Ctrl+Right",
      "the menu names the key",
    );
    await pickMenu("Collapse Subtrees");
    assert.equal(await flagsItem.getAttribute("aria-expanded"), "false");
    assert.match(
      (await tree()).selected,
      /^(?:[.01 ]+= )?Flags:/,
      "the clicked node stays selected",
    );
    await rightClick(flagsRow);
    await pickMenu("Expand Subtrees");
    assert.equal(await flagsItem.getAttribute("aria-expanded"), "true");
    await rightClick(flagsRow);
    await pickMenu("Expand All");
    await page.waitForFunction(
      () => !document.querySelector("#detail-tree [role=treeitem][aria-expanded=false]"),
    );

    // The expansion is remembered: another packet and back, still all open.
    await showTreeOf(5);
    await showTreeOf(4);
    await page.waitForFunction(() => {
      const items = document.querySelectorAll("#detail-tree [role=treeitem][aria-expanded]");
      return (
        items.length > 10 && [...items].every((i) => i.getAttribute("aria-expanded") === "true")
      );
    });

    // A huge tree opens in slices (the webview stays responsive) and stops at a cap.
    // (A slice counts rows built: fold everything and rebuild the tree first.)
    await page.click("#tree-collapse-all");
    await showTreeOf(5);
    await showTreeOf(4);
    assert.equal(await page.locator("#detail-tree .node-row").count(), 5, "rebuilt, folded");
    await page.evaluate(() => {
      window.PcapLib.TREE_EXPAND_SLICE = 3;
    });
    try {
      // (Clicked and counted in one task: the next slices come in later ones.)
      const first = await page.evaluate(() => {
        /** @type {HTMLButtonElement} */ (document.querySelector("#tree-expand-all")).click();
        const items = [...document.querySelectorAll("#detail-tree [role=treeitem][aria-expanded]")];
        return {
          open: items.filter((i) => i.getAttribute("aria-expanded") === "true").length,
          parents: items.length,
          rows: document.querySelectorAll("#detail-tree .node-row").length,
        };
      });
      assert.ok(
        first.open > 0 && first.open < first.parents,
        `only the first slice opened at once: ${first.open} of ${first.parents}`,
      );
      // A slice is 3 rows even inside one field: Frame has more children than
      // that, and they used to be built all at once (Codex review).
      assert.equal(first.rows, 5 + 3, "the 5 protocols and one slice of rows");
      await page.waitForFunction(
        () => !document.querySelector("#detail-tree [role=treeitem][aria-expanded=false]"),
      );
      await page.click("#tree-collapse-all");
      await showTreeOf(5);
      await showTreeOf(4);
      await page.evaluate(() => {
        window.PcapLib.TREE_EXPAND_MAX = 5;
      });
      await page.click("#tree-expand-all");
      await page.waitForFunction(() =>
        /Expanded the first 5 fields/.test(document.querySelector("#filter-error").textContent),
      );
      const capped = await tree();
      assert.ok(capped.open > 0 && capped.open < capped.parents, "the rest stays folded");
      assert.equal(
        await page.locator("#detail-tree .node-row").count(),
        5 + 5,
        "the cap counts rows within a field too",
      );
      // A field opened by hand builds its children a slice at a time as well.
      await page.click("#tree-collapse-all");
      await showTreeOf(5);
      await showTreeOf(4);
      await page.click("#detail-tree .node-row:has-text('Frame 4:')");
      await page.keyboard.press("ArrowRight");
      await page.waitForFunction(() => {
        const frame = document.querySelector("#detail-tree > [role=treeitem]");
        return frame?.querySelectorAll(":scope > [role=group] > [role=treeitem]").length > 3;
      });
    } finally {
      await page.evaluate(() => {
        window.PcapLib.TREE_EXPAND_SLICE = 2000;
        window.PcapLib.TREE_EXPAND_MAX = 50000;
      });
    }
    await page.click("#tree-collapse-all");

    // Diagram view: the buttons are hidden; back in Tree view they return.
    await page.click("#view-diagram");
    await page.waitForSelector("#detail-diagram:not(.hidden)");
    assert.ok(await page.isHidden("#tree-expand-all"));
    assert.ok(await page.isHidden("#tree-collapse-all"));
    await page.click("#view-tree");
    assert.ok(await page.isVisible("#tree-expand-all"));
    assert.deepEqual(await axeViolations(page, { exclude: [["#bytes"]] }), []);
  });

  test("live capture: the status bar shows it, the list follows new packets, Stop", async () => {
    await page.fill("#filter-input", ""); // (init would apply what the box holds)
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pcapviewer-e2e-capture-"));
    // Like PcapEditorSession: "index" and "capture" notifications go to the viewer.
    const stopIndex = client.onNotification("index", (p) =>
      post(
        p.event === "progress"
          ? { type: "indexProgress", frames: p.frames, fraction: p.fraction ?? null, view: p.view }
          : {
              type: "indexDone",
              info: p.info,
              error: p.event === "failed" ? p.message : undefined,
              view: p.view,
            },
      ),
    );
    const stopCapture = client.onNotification("capture", (p) =>
      post({ type: "captureEvent", ...p }),
    );
    try {
      await page.setViewportSize({ width: 1200, height: 500 }); // (so the list must scroll)
      const info = await client.request(
        "capture_start",
        { dest: path.join(tmp, "live.pcapng"), interfaces: ["fake0"], columns: ["tcp.stream"] },
        { timeoutMs: 0 },
      );
      assert.equal(info.capture.running, true);
      await post({
        type: "init",
        info,
        columns: customCols,
        layout,
        timeFormat: "relative",
        quickDetail: { after: 20000, window: 300 },
        filter: "",
        history: [],
        savedFilters,
        elapsedMs: 1,
        names: "Names: MAC",
      });
      await page.waitForSelector("#status-capture:not(.hidden)");
      assert.match(await page.textContent("#capture-text"), /^Capturing on fake0 · 0:0\d · /);
      assert.ok(await page.isVisible("#capture-stop"));
      await page.waitForFunction(() =>
        /Packets: ([2-9]\d|1[5-9])/.test(document.querySelector("#status-left").textContent),
      );
      assert.doesNotMatch(await page.textContent("#status-left"), /Indexing/);
      // The end of the list was in view: it stays in view as packets arrive.
      const atEnd = () =>
        page.$eval(
          "#list-viewport",
          (v) => v.scrollTop > 0 && v.scrollTop + v.clientHeight >= v.scrollHeight - 30,
        );
      await page.waitForFunction(() => {
        const v = document.getElementById("list-viewport");
        return v.scrollTop > 0 && v.scrollTop + v.clientHeight >= v.scrollHeight - 30;
      });
      assert.ok(await atEnd());
      await page.waitForFunction(
        () => document.querySelectorAll("#list-rows .list-row:not(.loading)").length > 0,
      );
      // Sorting waits for the end of the capture.
      await page.click('#list-header > div[data-id="length"]');
      assert.match(await page.textContent("#filter-error"), /when the capture stops/);
      await page.click("#capture-stop");
      await waitForHost((m) => m.type === "stopCapture");
      await page.waitForFunction(() =>
        document.querySelector("#status-capture").classList.contains("stopped"),
      );
      assert.match(await page.textContent("#capture-text"), /^Captured on fake0 in 0:0\d/);
      assert.equal(await page.isVisible("#capture-stop"), false);
      await page.waitForFunction(() =>
        /^Packets: \d+$/.test(document.querySelector("#status-left").textContent.split(" · ")[0]),
      );
    } finally {
      stopIndex();
      stopCapture();
      await page.setViewportSize({ width: 1200, height: 800 });
      await reopenCapture("http.pcap");
    }
    assert.equal(await page.isVisible("#status-capture"), false, "a plain file: no capture");
  });

  test("following a growing file: new packets appear as they are written, Stop", async () => {
    await page.fill("#filter-input", "");
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pcapviewer-e2e-follow-"));
    const file = path.join(tmp, "growing.pcap");
    // http.pcap's file header and records (little-endian pcap: incl_len at +8).
    const data = fs.readFileSync(path.join(FIXTURES, "http.pcap"));
    const records = [];
    for (let pos = 24; pos < data.length;) {
      const end = pos + 16 + data.readUInt32LE(pos + 8);
      records.push(data.subarray(pos, end));
      pos = end;
    }
    fs.writeFileSync(file, Buffer.concat([data.subarray(0, 24), ...records.slice(0, 3)]));
    const stopIndex = client.onNotification("index", (p) =>
      post(
        p.event === "progress"
          ? { type: "indexProgress", frames: p.frames, fraction: p.fraction ?? null, view: p.view }
          : { type: "indexDone", info: p.info, view: p.view },
      ),
    );
    const stopCapture = client.onNotification("capture", (p) =>
      post({ type: "captureEvent", ...p }),
    );
    try {
      const info = await client.request(
        "open",
        { path: file, follow: true, columns: ["tcp.stream"] },
        { timeoutMs: 0 },
      );
      assert.equal(info.capture.follow, true);
      await post({
        type: "init",
        info,
        columns: customCols,
        layout,
        timeFormat: "relative",
        quickDetail: { after: 20000, window: 300 },
        filter: "",
        history: [],
        savedFilters,
        elapsedMs: 1,
        names: "Names: MAC",
      });
      await page.waitForSelector("#status-capture:not(.hidden)");
      assert.match(
        await page.textContent("#capture-text"),
        /^Following growing\.pcap · 0:0\d · \d+ packets?$/,
      );
      assert.equal(await page.getAttribute("#capture-stop", "title"), "Stop following the file");
      await page.waitForFunction(() =>
        /^Packets: 3\b/.test(document.querySelector("#status-left").textContent),
      );
      fs.appendFileSync(file, Buffer.concat(records.slice(3)));
      await page.waitForFunction(() =>
        /^Packets: 11\b/.test(document.querySelector("#status-left").textContent),
      );
      await page.click("#capture-stop");
      await waitForHost((m) => m.type === "stopCapture");
      await page.waitForFunction(() =>
        document.querySelector("#status-capture").classList.contains("stopped"),
      );
      assert.match(
        await page.textContent("#capture-text"),
        /^Followed growing\.pcap for 0:0\d · 11 packets$/,
      );
    } finally {
      stopIndex();
      stopCapture();
      await reopenCapture("http.pcap");
    }
    assert.equal(await page.isVisible("#status-capture"), false);
  });

  test("accessibility: no WCAG A/AA violations (axe-core)", async () => {
    // The viewer as the tests above left it: rows, a selected packet's tree and bytes.
    assert.deepEqual(await axeViolations(page), []);
  });

  test("no script errors or CSP violations", () => {
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(cspViolations, []);
  });
});
