/**
 * End-to-end tests of the statistics and follow-stream panels (stats.js,
 * follow.js) in headless Chromium, with a stand-in host that forwards to the
 * real backend exactly like src/panels/*.ts does.
 */
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isDeepStrictEqual } = require("node:util");
const {
  FIXTURES,
  HAVE_TSHARK,
  tsharkMatches,
  loadDeps,
  serveWebview,
  renderPanelHtml,
  startBackend,
  newPage,
  codiconFontLoaded,
  axeViolations,
  trackCoverage,
} = require("./harness");

const deps = loadDeps();

/**
 * The stand-in host's last message, once `accept` takes it: messages reach the
 * host through an exposed function, asynchronously, so the action that posts
 * one can resolve before it arrives.
 */
async function lastMessage(log, accept, timeoutMs = 2000) {
  const end = Date.now() + timeoutMs;
  while (!(log.length && accept(log.at(-1))) && Date.now() < end) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return log.at(-1);
}

/** Assert the host's last message is `expected` (waiting for it to arrive). */
async function expectLast(log, expected) {
  assert.deepEqual(await lastMessage(log, (m) => isDeepStrictEqual(m, expected)), expected);
}

/** The host's last message, asserting its type (waiting for it to arrive). */
async function lastOfType(log, type) {
  const msg = await lastMessage(log, (m) => m.type === type);
  assert.equal(msg?.type, type);
  return msg;
}

/** Whether the page's focused element matches `selector`. */
function focusedMatches(page, selector) {
  return page.evaluate((sel) => !!document.activeElement?.matches(sel), selector);
}

const maybe = deps && HAVE_TSHARK ? suite : suite.skip;

const TITLES = {
  conversations: "Conversations",
  endpoints: "Endpoints",
  phs: "Protocol Hierarchy",
  io: "I/O Graph",
  expert: "Expert Information",
  properties: "Capture File Properties",
  http: "HTTP",
  dns: "DNS",
  plen: "Packet Lengths",
  srt: "Service Response Time",
  ipv4: "IPv4 Statistics",
  multicast: "UDP Multicast Streams",
  sctp: "SCTP Associations",
  hosts: "Resolved Addresses",
};

maybe("statistics and follow panels (Chromium + real backend)", function () {
  this.timeout(60_000);
  let server, browser, client, origin;
  const pages = [];
  // The VoIP panel's played audio (the panel's own local resource folder).
  const media = fs.mkdtempSync(path.join(os.tmpdir(), "pcapviewer-e2e-media-"));

  suiteSetup(async function () {
    server = await serveWebview({ media });
    origin = `http://127.0.0.1:${server.address().port}`;
    client = await startBackend(deps);
    await client.request("open", { path: path.join(FIXTURES, "mixed.pcapng") }, { timeoutMs: 0 });
    try {
      browser = await deps.chromium.launch();
      trackCoverage(browser);
    } catch (err) {
      console.warn(`skipping panel e2e: no Chromium available (${err.message.split("\n")[0]})`);
      this.skip();
    }
  });

  suiteTeardown(async () => {
    await browser?.close();
    await client?.dispose();
    server?.close();
    fs.rmSync(media, { recursive: true, force: true });
  });

  /** Open stats.js with a stand-in for StatsPanel (src/panels/statsPanel.ts). */
  async function openStats(
    kind,
    captureFilter = "",
    ai = false,
    io = undefined,
    { backend = client, scripts = [] } = {},
  ) {
    const { page, problems, post } = await newPage(browser);
    const log = [];
    /** @type {any} */
    let lastActivity = null;
    await page.exposeFunction("__toHost", async (raw) => {
      const msg = JSON.parse(raw);
      log.push(msg);
      if (msg.type === "ready") {
        await post({ type: "init", kind, title: TITLES[kind], filter: captureFilter, ai, io });
      } else if (msg.type === "query") {
        const params = {
          kind,
          type: msg.params.type,
          interval: msg.params.interval,
          filter: msg.params.limit ? captureFilter : "",
          series: msg.params.series,
        };
        backend.request("stats", params, { timeoutMs: 0 }).then(
          async (table) => {
            await post({ type: "result", id: msg.id, table });
            // (StatsPanel asks for the rows' activity after the table.)
            if (kind === "conversations" || kind === "endpoints") {
              const { type, filter } = params;
              const charts = await backend.request(
                "stats_activity",
                { kind, type, filter },
                { timeoutMs: 0 },
              );
              lastActivity = { type: "activity", id: msg.id, ...charts };
              await post(lastActivity);
            }
          },
          (err) =>
            post({
              type: "error",
              id: msg.id,
              message: err.message,
              cancelled: err.code === -32800,
              series: typeof err.data?.series === "number" ? err.data.series : undefined,
            }),
        );
      }
    });
    await page.setContent(renderPanelHtml(origin, "stats.js", { scripts }), { waitUntil: "load" });
    pages.push(problems);
    /** Posts the last activity charts again, as if they arrived only now. */
    const chartsAgain = () => post(lastActivity);
    return { page, log, chartsAgain };
  }

  const rows = (page) =>
    page.$$eval("table.stats tbody tr", (trs) =>
      trs.map((tr) => [...tr.children].map((td) => td.textContent)),
    );
  const waitRows = (page, n) =>
    page.waitForFunction(
      (count) => document.querySelectorAll("table.stats tbody tr").length === count,
      n,
    );

  test("endpoints: GeoIP columns and a map of the located endpoints", async () => {
    const geo = await startBackend(deps);
    try {
      await geo.request(
        "open",
        { path: path.join(FIXTURES, "mixed.pcapng"), geoip: [path.join(FIXTURES, "geoip")] },
        { timeoutMs: 0 },
      );
      const { page, log } = await openStats("endpoints", "", false, undefined, {
        backend: geo,
        scripts: ["worldmap.js"],
      });
      await page.selectOption("select[aria-label='Address type']", "ip");
      await page.waitForSelector("th:has-text('Country')");
      await waitRows(page, 6);
      assert.deepEqual(
        (await page.$$eval("table.stats th", (ths) => ths.map((th) => th.textContent))).slice(0, 5),
        ["Address", "Country", "City", "AS Number", "AS Organization"],
      );
      const google = (await rows(page)).find((r) => r[0] === "8.8.8.8");
      assert.deepEqual(google.slice(1, 3), ["United States", "Mountain View"]);
      assert.match(google[3], /^15,?169$/);
      assert.equal(google[4], "Google LLC");
      // One point per place, the busiest (example.com's 1,175 bytes) drawn first.
      const tips = await page.$$eval(".geo-map circle.geo-point title", (ts) =>
        ts.map((t) => t.textContent),
      );
      assert.deepEqual(tips, [
        "93.184.216.34, Norwell, United States",
        "8.8.8.8, Mountain View, United States",
      ]);
      assert.equal(
        await page.getAttribute(".geo-map svg", "aria-label"),
        "Map of 2 places with endpoints",
      );
      // Picking a point selects its row (and the point).
      await page.click(".geo-map circle.geo-point >> nth=1", { force: true });
      await page.waitForSelector(".geo-map circle.geo-point.selected");
      await page.click("button:has-text('Apply as Filter')");
      assert.equal(log.findLast((m) => m.type === "filter").expr, "ip.addr == 8.8.8.8");
      // Without GeoIP databases the map stays hidden (TCP endpoints have ports).
      await page.selectOption("select[aria-label='Address type']", "tcp");
      await page.waitForFunction(
        () => !document.querySelector("th:nth-child(2)")?.textContent?.includes("Country"),
      );
      assert.ok(await page.isHidden(".geo-map"));
    } finally {
      await geo.dispose();
    }
  });

  test("IPv4 statistics, multicast streams, SCTP and resolved addresses", async () => {
    const net = await startBackend(deps);
    try {
      await net.request("open", { path: path.join(FIXTURES, "network.pcap") }, { timeoutMs: 0 });
      const ipv4 = await openStats("ipv4", "", false, undefined, { backend: net });
      await ipv4.page.waitForSelector("table.stats tbody tr");
      assert.equal(await ipv4.page.textContent(".panel-title"), "IPv4 All Addresses");
      // A tree: no sorting; the report picker switches to destinations and ports.
      assert.equal(await ipv4.page.$("th[aria-sort]"), null);
      await ipv4.page.selectOption("#stats-type", "dests");
      await ipv4.page.waitForSelector(".panel-title:has-text('Destinations and Ports')");
      await ipv4.page.click("table.stats tbody tr:has-text('5001')");
      await ipv4.page.click("button:has-text('Apply as Filter')");
      assert.equal(
        ipv4.log.findLast((m) => m.type === "filter").expr,
        "ip.dst == 239.2.2.2 && udp.dstport == 5001",
      );

      const mc = await openStats("multicast", "", false, undefined, { backend: net });
      await waitRows(mc.page, 2);
      const first = (await rows(mc.page))[0];
      assert.deepEqual(first.slice(0, 5), ["10.1.1.5", "4,000", "239.1.1.1", "5,000", "80"]);
      assert.deepEqual(first.slice(8), ["60", "1"]); // max burst, burst alarms

      const sctp = await openStats("sctp", "udp", false, undefined, { backend: net });
      await waitRows(sctp.page, 2);
      await sctp.page.check("text=Limit to display filter");
      await sctp.page.waitForSelector(".status:has-text('covers the whole capture')");

      const hosts = await openStats("hosts", "", false, undefined, { backend: net });
      await waitRows(hosts.page, 1);
      assert.deepEqual((await rows(hosts.page))[0], ["10.1.1.5", "ntp.example.org"]);
    } finally {
      await net.dispose();
    }
  });

  test("conversations: type switch, sorting, row filter and CSV", async () => {
    const { page, log } = await openStats("conversations");
    await waitRows(page, 1);
    assert.equal(await page.textContent(".panel-title"), "TCP Conversations");
    // The table takes the focus when it arrives (nothing else had it), so
    // the arrows work at once.
    assert.ok(await focusedMatches(page, "table.stats"), "the table has the focus");
    assert.deepEqual((await rows(page))[0].slice(0, 3), [
      "192.168.1.10:50000",
      "93.184.216.34:80",
      "11",
    ]);

    await page.selectOption("select[aria-label='Address type']", "udp");
    await waitRows(page, 4);
    // A control the user chose keeps the focus when the new rows come.
    await page.focus("select[aria-label='Address type']");
    await page.selectOption("select[aria-label='Address type']", "tcp");
    await waitRows(page, 1);
    assert.ok(await focusedMatches(page, "select[aria-label='Address type']"));
    await page.selectOption("select[aria-label='Address type']", "udp");
    await waitRows(page, 4);
    // Each row's activity over time, named by its busiest interval (after the rows).
    await page.waitForSelector("table.stats th.spark");
    assert.equal(await page.textContent("table.stats th.spark"), "Activity");
    const sparks = await page.$$eval("table.stats tbody td.spark svg", (svgs) =>
      svgs.map((svg) => [svg.getAttribute("aria-label"), svg.querySelectorAll("rect").length]),
    );
    assert.equal(sparks.length, 4);
    for (const [label, bars] of sparks) {
      assert.match(label, /^Busiest [\d.]+–[\d.]+ s \(.+\); traffic in \d+ of \d+ intervals of /);
      assert.ok(bars >= 1);
    }
    await page.click("th:has-text('Packets A → B')"); // numeric columns sort descending first
    const sorted = (await rows(page)).map((r) => r[4]);
    assert.deepEqual(
      sorted,
      [...sorted].sort((a, b) => Number(b) - Number(a)),
    );
    assert.equal(
      await page.$eval("th[aria-sort='descending'] .codicon", (i) => i.className),
      "codicon codicon-triangle-down",
    );
    assert.ok(await codiconFontLoaded(page), "the codicon font loads in panels");
    // Panels share base.css (tokens, controls) with the viewer, not its styles.css.
    assert.deepEqual(
      await page.evaluate(() => [
        [...document.styleSheets].map((s) => s.href.split("/").pop()),
        getComputedStyle(document.documentElement).getPropertyValue("--space-4"),
      ]),
      [["codicon.css", "base.css", "panel.css"], "8px"],
    );

    await page.click("table.stats tbody tr >> nth=0");
    await page.click("button:has-text('Apply as Filter')");
    const filter = log.find((m) => m.type === "filter");
    assert.equal(filter.apply, true);
    assert.match(
      filter.expr,
      /^ip\.addr == 10\.0\.0\.1 && udp\.port == 12345 && ip\.addr == 10\.0\.0\.2 && udp\.port == 9999$/,
    );

    await page.click("button:has-text('Copy as CSV')");
    const csv = log.find((m) => m.type === "copy").text.split("\n");
    // The button says so for a moment, at the same width, and screen readers hear it.
    const copyBtn = page.locator("button.copied");
    assert.equal(await copyBtn.textContent(), "Copied");
    assert.equal(await copyBtn.locator(".codicon").getAttribute("class"), "codicon codicon-check");
    assert.ok(parseFloat(await copyBtn.evaluate((b) => b.style.minWidth)) > 0);
    await page.waitForFunction(
      () => document.querySelector("#panel-announce")?.textContent === "Copied",
    );
    await page.waitForSelector("button.copied", { state: "detached" });
    assert.equal(await page.isVisible("button:has-text('Copy as CSV') .codicon-copy"), true);
    assert.equal(
      csv[0],
      "Address A,Address B,Packets,Bytes,Packets A → B,Bytes A → B,Packets B → A,Bytes B → A,Rel Start,Duration",
    );
    assert.equal(csv.length, 5);

    // The text filter: rows holding every word, in any column, no query.
    const queries = log.filter((m) => m.type === "query").length;
    await page.fill("#stats-search", "10.0.0.2 9999");
    await page.waitForFunction(() => document.querySelectorAll("table.stats tbody tr").length < 4);
    const kept = await rows(page);
    assert.ok(kept.length >= 1, "the conversation with 10.0.0.2:9999 stays");
    assert.ok(kept.every((r) => r.join(" ").includes("10.0.0.2:9999")));
    assert.match(
      await page.textContent(".status"),
      new RegExp(`${kept.length} shown \\(filter “10\\.0\\.0\\.2 9999”\\)`),
    );
    assert.equal(log.filter((m) => m.type === "query").length, queries, "no new query");
    await page.click("button:has-text('Copy as CSV')");
    assert.equal(
      log
        .findLast((m) => m.type === "copy")
        .text.trim()
        .split("\n").length,
      kept.length + 1,
    );
    await page.fill("#stats-search", "no-such-host");
    await page.waitForSelector("tr.no-match");
    assert.equal(
      await page.textContent("tr.no-match"),
      "No row holds “no-such-host”. Clear Filter",
    );
    // The way back: Clear Filter shows every row and leaves the focus on the table.
    await page.click("#stats-search-clear");
    await waitRows(page, 4);
    assert.equal(await page.inputValue("#stats-search"), "");
    assert.ok(await focusedMatches(page, "table.stats"), "the table has the focus");
    await page.fill("#stats-search", "no-such-host");
    await page.waitForSelector("tr.no-match");
    await page.press("#stats-search", "Escape");
    await waitRows(page, 4);
    assert.equal(await page.inputValue("#stats-search"), "");
  });

  test("conversations grouped by hosts: pairs with totals, open, filter, sort and search", async () => {
    const sessions = await startBackend(deps);
    try {
      await sessions.request(
        "open",
        { path: path.join(FIXTURES, "sessions.pcap") },
        { timeoutMs: 0 },
      );
      const { page, log, chartsAgain } = await openStats("conversations", "", false, undefined, {
        backend: sessions,
      });
      await waitRows(page, 6); // (TCP: six connections)
      await page.waitForSelector("table.stats tbody td.spark svg");
      assert.ok(await page.isVisible("#stats-group"), "offered for TCP");
      await page.check("#stats-group");
      await waitRows(page, 5); // (five pairs of hosts, closed)
      assert.match(await page.textContent(".status"), / · 5 pairs of hosts$/);
      const toggle = page.locator("table.stats tbody tr button.group-toggle", {
        hasText: "2",
      });
      assert.equal(await toggle.count(), 1, "one pair has two connections");
      assert.equal(await toggle.getAttribute("aria-expanded"), "false");
      assert.equal(
        await toggle.getAttribute("aria-label"),
        "Show the 2 connections between these hosts",
      );
      const row = page.locator("table.stats tbody tr", {
        has: page.locator("button.group-toggle", { hasText: "2" }),
      });
      const cells = await row.locator("td").allTextContents();
      // (The first cell starts with its button: the number of connections.)
      assert.deepEqual(cells.slice(0, 2), ["2192.168.1.10", "198.51.100.20"]);
      await toggle.click();
      await waitRows(page, 7);
      assert.equal(await toggle.getAttribute("aria-expanded"), "true");
      assert.equal(
        await page.evaluate(() => document.activeElement?.classList.contains("group-toggle")),
        true,
        "the focus stays on the button",
      );
      const children = (await rows(page)).filter((r) => r[1] === "198.51.100.20:443");
      assert.equal(children.length, 2);
      assert.equal(
        Number(cells[2]),
        children.reduce((n, r) => n + Number(r[2]), 0),
        "the pair's packets are its connections'",
      );
      // From the keyboard: ← and → close and open the selected pair, ↓ goes
      // to its first connection and ← from there back to the pair.
      await row.click();
      // The activity charts arriving after the selection (a slow runner)
      // rebuild the groups: the selection stays on its row.
      await chartsAgain();
      await page.waitForFunction(() =>
        document
          .querySelector("table.stats tbody tr.selected")
          ?.textContent?.includes("198.51.100.20"),
      );
      const activeCells = () =>
        page.$eval("table.stats", (t) =>
          [
            ...(document.getElementById(t.getAttribute("aria-activedescendant") || "")?.children ??
              []),
          ].map((td) => td.textContent),
        );
      assert.deepEqual((await activeCells()).slice(0, 2), ["2192.168.1.10", "198.51.100.20"]);
      await page.keyboard.press("ArrowLeft");
      await waitRows(page, 5);
      assert.equal(await toggle.getAttribute("aria-expanded"), "false");
      await page.keyboard.press("ArrowRight");
      await waitRows(page, 7);
      await page.keyboard.press("ArrowDown");
      assert.equal((await activeCells())[1], "198.51.100.20:443");
      await page.keyboard.press("ArrowLeft");
      assert.deepEqual((await activeCells()).slice(0, 2), ["2192.168.1.10", "198.51.100.20"]);
      // The pair's filter: both hosts, that transport.
      await page.click("button:has-text('Apply as Filter')");
      assert.equal(
        log.findLast((m) => m.type === "filter").expr,
        "ip.addr == 192.168.1.10 && ip.addr == 198.51.100.20 && tcp",
      );
      // Sorting keeps each connection under its pair.
      await page.click("th:has-text('Packets A → B')");
      const order = (await rows(page)).map((r) => r[1]);
      const at = order.indexOf("198.51.100.20");
      assert.deepEqual(order.slice(at, at + 3), [
        "198.51.100.20",
        "198.51.100.20:443",
        "198.51.100.20:443",
      ]);
      // Searching opens the groups it matches in.
      await page.fill("#stats-search", "203.0.113.5");
      await page.press("#stats-search", "Enter");
      await waitRows(page, 2);
      assert.deepEqual(
        (await rows(page)).map((r) => r[1]),
        ["203.0.113.5", "203.0.113.5:443"],
      );
    } finally {
      await sessions.dispose();
    }
  });

  /** Pick a path through a page's context menus (menus.js): every label but the last opens a submenu. */
  async function pickMenu(page, ...path) {
    for (const label of path) {
      await page
        .locator(".context-menu:not(.hidden) .item")
        .filter({ has: page.locator(".label", { hasText: new RegExp(`^${escapeRe(label)}$`) }) })
        .last()
        .click();
    }
  }
  /** @param {string} text */
  const escapeRe = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const menuLabels = (page, level = 0) =>
    page.$$eval(`${level ? `#context-menu-${level}` : "#context-menu"} .item .label`, (els) =>
      els.map((e) => e.textContent),
    );

  test("statistics row menu: filters with the capture's, go to packet, copies", async () => {
    const { page, log } = await openStats("conversations", "http");
    await waitRows(page, 1);
    // Right-click a row: it is selected and its menu opens; Apply/Prepare as Filter
    // combine the row's filter with the capture's, each showing the filter it makes.
    await page.click("table.stats tbody tr >> nth=0 >> td >> nth=0", { button: "right" });
    await page.waitForSelector("#context-menu:not(.hidden)");
    assert.ok(await page.$eval("table.stats tbody tr", (tr) => tr.classList.contains("selected")));
    assert.deepEqual(await menuLabels(page), ["Apply as Filter", "Prepare as Filter", "Copy"]);
    await pickMenu(page, "Apply as Filter");
    await page.waitForSelector("#context-menu-1 .item");
    assert.deepEqual(await menuLabels(page, 1), [
      "Selected",
      "Not Selected",
      "…and Selected",
      "…or Selected",
      "…and not Selected",
      "…or not Selected",
    ]);
    await pickMenu(page, "…and Selected");
    const filter = log.findLast((m) => m.type === "filter");
    assert.equal(filter.apply, true);
    assert.match(filter.expr, /^\(http\) && \(ip\.addr == 192\.168\.1\.10 && tcp\.port == 50000/);
    assert.ok(await page.isHidden("#context-menu"));
    // Copy › Value copies the clicked cell; Shift+F10 opens the selected row's menu.
    await page.click("table.stats tbody tr >> nth=0 >> td >> nth=0", { button: "right" });
    await page.evaluate(() => document.querySelector("#panel-announce")?.replaceChildren());
    await pickMenu(page, "Copy", "Value");
    assert.equal(log.findLast((m) => m.type === "copy").text, "192.168.1.10:50000");
    // A menu's copy is announced too.
    await page.waitForFunction(
      () => document.querySelector("#panel-announce")?.textContent === "Copied",
    );
    await page.focus("button:has-text('Refresh')");
    await page.keyboard.press("Shift+F10");
    assert.ok(await page.isHidden("#context-menu"), "the focus isn't in the table");
    // Expert rows go to their packet.
    const expert = await openStats("expert");
    await expert.page.waitForSelector("table.stats tbody tr");
    await expert.page.click("table.stats tbody tr >> nth=0", { button: "right" });
    const labels = await menuLabels(expert.page);
    assert.ok(
      labels.some((l) => /^Go to Packet \d+$/.test(l)),
      labels.join(", "),
    );
    await pickMenu(
      expert.page,
      labels.find((l) => l.startsWith("Go to Packet")),
    );
    assert.equal(typeof expert.log.findLast((m) => m.type === "goto").frame, "number");
    // Buttons carry an icon before their label.
    assert.equal(
      await page.$eval("button:has-text('Copy as CSV') .codicon", (i) => i.className),
      "codicon codicon-copy",
    );
  });

  test("limit to the capture's display filter", async () => {
    const { page } = await openStats("conversations", "http");
    await waitRows(page, 1);
    assert.equal((await rows(page))[0][2], "11");
    await page.check("#stats-limit");
    await page.waitForFunction(
      () => document.querySelector("table.stats tbody tr td:nth-child(3)")?.textContent === "2",
    );
    assert.match(await page.textContent(".status"), /matching http/);
  });

  test("protocol hierarchy keeps the tree and indents by depth", async () => {
    const { page } = await openStats("phs");
    await waitRows(page, 11);
    // tshark 4.6 adds a top-level "frame" row (everything one level deeper than
    // 4.2), so compare depths instead of expecting absolute ones.
    const indent = (proto) =>
      page.$eval(`table.stats tbody tr:has(td:text-is('${proto}')) td`, (td) =>
        parseFloat(getComputedStyle(td).paddingLeft),
      );
    assert.equal((await indent("dns")) - (await indent("udp")), 16, "dns one level below udp");
    assert.equal((await indent("arp")) - (await indent("eth")), 16, "arp one level below eth");
    const names = (await rows(page)).map((r) => r[0]);
    const eth = names.indexOf("eth");
    assert.deepEqual(names.slice(eth, eth + 3), ["eth", "arp", "ip"]);
    // Filtering a tree keeps a match's parents (and its children).
    await page.fill("#stats-search", "dns");
    await page.press("#stats-search", "Enter");
    await page.waitForFunction(() => document.querySelectorAll("table.stats tbody tr").length < 11);
    const kept = (await rows(page)).map((r) => r[0]);
    assert.ok(kept.includes("dns"));
    assert.deepEqual(
      kept.slice(kept.indexOf("eth"), kept.indexOf("dns") + 1),
      ["eth", "ip", "udp", "dns"],
      "dns under its parents",
    );
    assert.ok(!kept.includes("arp"));
    // The shares have bars as wide as their percentage.
    const bars = await page.$$eval("table.stats tbody tr", (trs) =>
      trs.map((tr) => {
        const td = tr.querySelectorAll("td")[1];
        const fill = td.querySelector(".pct-fill");
        const meter = td.querySelector(".pct-meter");
        return [
          Number(td.textContent),
          fill.getBoundingClientRect().width / meter.clientWidth,
          meter.getAttribute("aria-hidden"),
        ];
      }),
    );
    for (const [pct, ratio, hidden] of bars) {
      assert.ok(Math.abs(ratio * 100 - pct) < 2, `${pct}% drawn as ${ratio}`);
      assert.equal(hidden, "true");
    }
  });

  test("IO graph: line chart with crosshair tooltip, keyboard and metric switch", async () => {
    const { page } = await openStats("io");
    await page.waitForSelector(".chart svg .series-line");
    assert.ok(await focusedMatches(page, ".chart"), "the chart has the focus: arrows walk it");
    assert.ok((await page.getAttribute(".chart svg .series-line", "d")).startsWith("M"));
    assert.ok((await page.$$eval(".chart .axis text", (t) => t.length)) >= 4);
    const box = await page.locator(".chart svg").boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.waitForSelector(".chart .tooltip:not(.hidden)");
    assert.match(await page.textContent(".chart .tooltip strong"), /^\d+ packets$/);
    // A resize redraws the chart (e.g. when the table below gets a scrollbar):
    // the hovered point and its tooltip stay.
    const drawn = await page.$(".chart svg");
    await page.setViewportSize({ width: 1000, height: 800 });
    await page.waitForFunction((old) => document.querySelector(".chart svg") !== old, drawn);
    assert.equal(
      await page.$eval(".chart .tooltip", (t) => t.classList.contains("hidden")),
      false,
      "the tooltip survives a redraw",
    );
    const shrunk = await page.$(".chart svg");
    await page.setViewportSize({ width: 1200, height: 800 });
    await page.waitForFunction((old) => document.querySelector(".chart svg") !== old, shrunk);
    const resized = await page.locator(".chart svg").boundingBox();
    await page.mouse.move(resized.x + resized.width / 2, resized.y + resized.height / 2);
    await page.focus(".chart");
    await page.keyboard.press("Home");
    await page.keyboard.press("ArrowRight");
    assert.match(await page.textContent(".chart .tooltip span"), /^0\.00\d+–0\.00\d+ s$/);
    await page.selectOption("select[aria-label='Y axis of graph 1']", "bytes");
    await page.mouse.move(resized.x + resized.width / 2 + 5, resized.y + resized.height / 2);
    await page.waitForFunction(() =>
      /bytes$/.test(document.querySelector(".chart .tooltip strong")?.textContent ?? ""),
    );
  });

  test("IO graph: several graphs, a field's average, bars, log scale; a bad filter names its graph", async () => {
    const { page, log } = await openStats("io");
    await page.waitForSelector(".chart svg .series-line.s0");
    const lastQuery = () => log.filter((m) => m.type === "query").at(-1);
    await page.click("button:has-text('Add Graph')");
    await page.fill("input[aria-label='Display filter of graph 2']", "http");
    await page.press("input[aria-label='Display filter of graph 2']", "Enter");
    await page.waitForSelector(".chart svg .series-line.s1");
    assert.deepEqual(lastQuery().params.series, [
      { metric: "packets", filter: "", field: "" },
      { metric: "packets", filter: "http", field: "" },
    ]);
    // The table gets a column per graph; the legend names them.
    await page.waitForSelector("table.stats th:has-text('Packets · http')");
    assert.deepEqual(
      await page.$$eval(".io-legend li", (items) => items.map((i) => i.textContent)),
      ["Packets", "Packets · http"],
    );

    // A field metric asks for its field first, then draws its value.
    await page.click("button:has-text('Add Graph')");
    await page.selectOption("select[aria-label='Y axis of graph 3']", "avg");
    assert.ok(await page.isVisible("input[aria-label='Field of graph 3']"));
    await page.fill("input[aria-label='Field of graph 3']", "frame.len");
    await page.press("input[aria-label='Field of graph 3']", "Enter");
    await page.waitForSelector(".chart svg .series-line.s2");
    await page.selectOption("select[aria-label='Style of graph 3']", "bar");
    await page.waitForSelector(".chart svg .series-bars.s2 rect");
    assert.equal(await page.$(".chart svg .series-line.s2"), null, "drawn as bars instead");
    const box = await page.locator(".chart svg").boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.waitForSelector(".chart .tooltip .tooltip-row");
    assert.equal(await page.$$eval(".chart .tooltip .tooltip-row", (r) => r.length), 3);
    assert.match(
      await page.textContent(".chart .tooltip .tooltip-row:nth-child(3)"),
      /^AVG\(frame\.len\): [\d.]+$/,
    );

    await page.check("#io-log");
    await page.waitForFunction(() =>
      /log scale/.test(document.querySelector(".chart svg")?.getAttribute("aria-label") ?? ""),
    );
    // The host keeps the graphs (styles and log scale included) for the next I/O graph.
    const kept = log.filter((m) => m.type === "ioGraphs").at(-1);
    assert.equal(kept.logScale, true);
    assert.deepEqual(
      kept.series.map((g) => [g.metric, g.filter, g.field, g.style]),
      [
        ["packets", "", "", "line"],
        ["packets", "http", "", "line"],
        ["avg", "", "frame.len", "bar"],
      ],
    );

    // tshark refuses graph 2's filter: the notice and the input say which.
    await page.fill("input[aria-label='Display filter of graph 2']", "tcp.port ==");
    await page.press("input[aria-label='Display filter of graph 2']", "Enter");
    await page.waitForSelector(".notice.error:not(.hidden)");
    assert.match(await page.textContent(".notice.error"), /^Graph 2: /);
    assert.equal(
      await page.getAttribute("input[aria-label='Display filter of graph 2']", "aria-invalid"),
      "",
    );
    await page.click("button[aria-label='Remove graph 2']");
    await page.waitForFunction(
      () =>
        !document.querySelector(".notice.error") || document.querySelector(".notice.error.hidden"),
    );
    assert.equal(await page.$$eval(".io-graph", (rows) => rows.length), 2);
  });

  test("IO graph: starts with the graphs the host kept", async () => {
    const io = {
      series: [
        { metric: "bytes", filter: "tcp", field: "", style: "bar" },
        { metric: "max", filter: "", field: "frame.len", style: "line" },
      ],
      logScale: true,
    };
    const { page, log } = await openStats("io", "", false, io);
    await page.waitForSelector(".chart svg .series-bars.s0 rect");
    await page.waitForSelector(".chart svg .series-line.s1");
    assert.equal(await page.isChecked("#io-log"), true);
    assert.equal(await page.inputValue("input[aria-label='Field of graph 2']"), "frame.len");
    assert.deepEqual(log.find((m) => m.type === "query").params.series, [
      { metric: "bytes", filter: "tcp", field: "" },
      { metric: "max", filter: "", field: "frame.len" },
    ]);
  });

  test("expert information: severity and go to packet", async () => {
    const { page, log } = await openStats("expert");
    await page.waitForSelector("table.stats tbody tr");
    assert.ok(await page.$(".sev.sev-Chat"));
    await page.click("table.stats tbody tr:has-text('Connection finish (FIN)')");
    await page.click("button:has-text('Go to Packet')");
    assert.deepEqual(
      log.find((m) => m.type === "goto"),
      { type: "goto", frame: 18 },
    );
    await page.click("button:has-text('Prepare as Filter')");
    assert.deepEqual(
      log.find((m) => m.type === "filter"),
      { type: "filter", expr: '_ws.expert.message == "Connection finish (FIN)"', apply: false },
    );
  });

  test("expert information: Ask Copilot… sends the selected row (or none) to the host", async () => {
    const hidden = await openStats("expert");
    await hidden.page.waitForSelector("table.stats tbody tr");
    assert.equal(await hidden.page.$("#ask-copilot"), null, "no AI help: no button");

    const { page, log } = await openStats("expert", "", true);
    await page.waitForSelector("table.stats tbody tr");
    await page.click("#ask-copilot");
    for (let i = 0; i < 50 && !log.some((m) => m.type === "askCopilot"); i++) {
      await page.waitForTimeout(20);
    }
    assert.deepEqual(
      log.find((m) => m.type === "askCopilot"),
      { type: "askCopilot", rows: [] },
      "nothing selected: the capture's errors and warnings",
    );
    await page.click("table.stats tbody tr:has-text('Connection finish (FIN)')");
    await page.click("#ask-copilot");
    for (let i = 0; i < 50 && log.filter((m) => m.type === "askCopilot").length < 2; i++) {
      await page.waitForTimeout(20);
    }
    const ask = log.filter((m) => m.type === "askCopilot")[1];
    assert.equal(ask.rows.length, 1);
    assert.deepEqual(ask.rows[0], {
      severity: "Chat",
      group: "Sequence",
      protocol: "TCP",
      summary: "Connection finish (FIN)",
      count: ask.rows[0].count,
      frames: ask.rows[0].frames,
    });
    assert.ok(ask.rows[0].count >= 1 && ask.rows[0].frames.includes(18));
  });

  test("capture file properties", async () => {
    const { page } = await openStats("properties");
    await page.waitForSelector("table.stats tbody tr");
    const props = Object.fromEntries((await rows(page)).map((r) => [r[0], r[1]]));
    assert.equal(props["Number of packets"], "26");
    assert.equal(await page.$("input[type=checkbox]"), null); // no filter limit for file properties
    // In a narrow panel a long value (the path, the SHA256) wraps: nothing is
    // cut off or needs scrolling sideways.
    await page.setViewportSize({ width: 480, height: 800 });
    const fits = await page.evaluate(() => {
      const results = /** @type {HTMLElement} */ (document.querySelector(".results"));
      const cells = [...document.querySelectorAll("table.stats tbody td")];
      return {
        results: results.scrollWidth <= results.clientWidth,
        cells: cells.every((td) => td.scrollWidth <= td.clientWidth),
      };
    });
    assert.deepEqual(fits, { results: true, cells: true });
  });

  test("a wide table scrolled sideways keeps its first column in view", async () => {
    const { page } = await openStats("conversations");
    await page.waitForSelector("table.stats tbody tr");
    await page.setViewportSize({ width: 420, height: 800 });
    await page.click("table.stats tbody tr >> nth=0");
    /** Where the first two cells of the selected row are, and the results' left edge. */
    const place = () =>
      page.evaluate(() => {
        const results = /** @type {HTMLElement} */ (document.querySelector(".results"));
        const [a, b] = document.querySelectorAll("table.stats tbody tr.selected td");
        return {
          edge: results.getBoundingClientRect().left,
          first: a.getBoundingClientRect().left,
          second: b.getBoundingClientRect().left,
          scrolled: results.classList.contains("scrolled-x"),
          // the pinned cell is opaque: nothing scrolls through it
          background: getComputedStyle(a).backgroundImage,
        };
      });
    const before = await place();
    assert.equal(before.scrolled, false);
    await page.$eval(".results", (r) => {
      r.scrollLeft = 150;
    });
    await page.waitForFunction(() =>
      document.querySelector(".results")?.classList.contains("scrolled-x"),
    );
    const after = await place();
    assert.ok(Math.abs(after.first - after.edge) < 1, `first cell at ${after.first}`);
    assert.ok(after.second < before.second - 100, "the other cells scrolled");
    assert.match(after.background, /linear-gradient/);
    await page.$eval(".results", (r) => {
      r.scrollLeft = 0;
    });
    await page.waitForFunction(
      () => !document.querySelector(".results")?.classList.contains("scrolled-x"),
    );
  });

  test("HTTP statistics: a tree in its own order, report switch, row filters", async () => {
    const { page, log } = await openStats("http");
    await page.waitForSelector("table.stats tbody tr");
    assert.equal(await page.textContent(".panel-title"), "HTTP Packet Counter");
    const names = (await rows(page)).map((r) => r[0]);
    assert.equal(names[0], "Total HTTP Packets");
    assert.ok(names.includes("200 OK") && names.includes("GET"), names.join(", "));
    // Trees can't be re-sorted: headers aren't sortable.
    assert.equal(await page.$("th[aria-sort]"), null);
    const indent = (name) =>
      page.$eval(`table.stats tbody tr:has(td:text-is('${name}')) td`, (td) =>
        parseFloat(getComputedStyle(td).paddingLeft),
      );
    assert.equal((await indent("200 OK")) - (await indent("2xx: Success")), 16);

    await page.click("table.stats tbody tr:has(td:text-is('200 OK'))");
    await page.click("button:has-text('Apply as Filter')");
    assert.equal(log.find((m) => m.type === "filter").expr, "http.response.code == 200");

    await page.selectOption("#stats-type", "requests");
    await page.waitForFunction(
      () => document.querySelector(".panel-title").textContent === "HTTP Requests",
    );
    await page.dblclick("table.stats tbody tr:has(td:text-is('/index.html'))");
    assert.equal(
      log.filter((m) => m.type === "filter").at(-1).expr,
      'http.host == "example.com" && http.request.uri == "/index.html"',
    );
  });

  test("DNS and packet length statistics", async () => {
    const dns = await openStats("dns");
    await dns.page.waitForSelector("table.stats tbody tr");
    const dnsRows = Object.fromEntries((await rows(dns.page)).map((r) => [r[0], r]));
    assert.equal(dnsRows["No such name"][1], "1");
    // Average/Min/Max stay: DNS has value rows (payload size, response time).
    assert.ok(await dns.page.$("th:text-is('Average')"));

    const plen = await openStats("plen");
    await plen.page.waitForSelector("table.stats tbody tr");
    const buckets = Object.fromEntries((await rows(plen.page)).map((r) => [r[0], r[1]]));
    assert.equal(buckets["Packet Lengths"], "26");
    assert.equal(buckets["40-79"], "21");
    await plen.page.dblclick("table.stats tbody tr:has(td:text-is('40-79'))");
    assert.equal(
      plen.log.find((m) => m.type === "filter").expr,
      "frame.len >= 40 && frame.len <= 79",
    );
  });

  test("service response time: picks a protocol with traffic, marks it, switches", async () => {
    const { page, log } = await openStats("srt");
    await page.waitForFunction(
      () => document.querySelector(".panel-title").textContent === "ICMP Service Response Time",
    );
    assert.equal(await page.inputValue("#stats-type"), "icmp");
    assert.equal(await page.textContent("#stats-type option[value=icmp]"), "ICMP ●");
    assert.equal(await page.textContent("#stats-type option[value=snmp]"), "SNMP");
    const [row] = await rows(page);
    assert.deepEqual(row.slice(0, 3), ["1", "1", "0"]); // requests, replies, lost

    await page.click("table.stats tbody tr >> nth=0");
    await page.click("button:has-text('Go to Packet')");
    assert.equal(log.find((m) => m.type === "goto").frame, 3);

    await page.selectOption("#stats-type", "snmp");
    await page.waitForFunction(
      () => document.querySelector(".panel-title").textContent === "SNMP Service Response Time",
    );
    assert.equal((await rows(page)).length, 0);
    assert.equal(await page.inputValue("#stats-type"), "snmp");
  });

  test("follow TCP stream: directions, formats, stepping, filter and save", async () => {
    const { page, problems, post } = await newPage(browser);
    pages.push(problems);
    const log = [];
    let target = { frame: 14 };
    const load = () =>
      client.request("follow_stream", { proto: "tcp", ...target }, { timeoutMs: 0 }).then(
        (result) => post({ type: "result", result, label: "TCP" }),
        (err) => post({ type: "error", message: err.message }),
      );
    await page.exposeFunction("__toHost", async (raw) => {
      const msg = JSON.parse(raw);
      log.push(msg);
      if (msg.type === "ready") {
        await load();
      } else if (msg.type === "stream") {
        target = { stream: msg.stream };
        await load();
      }
    });
    await page.setContent(renderPanelHtml(origin, "follow.js"), { waitUntil: "load" });
    await page.waitForSelector("pre.segment");
    assert.equal(await page.textContent(".panel-title"), "TCP stream 0");
    assert.match(
      await page.textContent(".follow-legend"),
      /192\.168\.1\.10:50000 → 93\.184\.216\.34:80/,
    );
    assert.ok(
      (await page.textContent("pre.segment.dir0")).startsWith(
        "GET /index.html HTTP/1.1\nHost: example.com",
      ),
    );
    assert.ok(
      (await page.textContent("pre.segment.dir1")).startsWith(
        "HTTP/1.1 200 OK\nContent-Type: text/html",
      ),
    );

    // Search: matches highlighted, Enter / Shift+Enter step through them, Esc clears.
    await page.fill("#follow-find", "html");
    await page.waitForFunction(() =>
      /^1 of \d+$/.test(document.querySelector("#follow-find-count").textContent),
    );
    const total = Number((await page.textContent("#follow-find-count")).split(" of ")[1]);
    assert.ok(total >= 2, "index.html and text/html at least");
    assert.equal(await page.locator("mark.find-match").count(), total);
    assert.equal(await page.textContent("mark.find-match.current"), "html");
    await page.press("#follow-find", "Enter");
    assert.equal(await page.textContent("#follow-find-count"), `2 of ${total}`);
    await page.press("#follow-find", "Shift+Enter");
    await page.press("#follow-find", "Shift+Enter");
    assert.equal(await page.textContent("#follow-find-count"), `${total} of ${total}`, "wraps");
    assert.ok(
      (await page.textContent("pre.segment.dir0")).startsWith("GET /index.html HTTP/1.1"),
      "the text around the matches is intact",
    );
    await page.fill("#follow-find", "no such text");
    await page.waitForFunction(
      () => document.querySelector("#follow-find-count").textContent === "No matches",
    );
    await page.press("#follow-find", "Escape");
    await page.waitForFunction(() => !document.querySelector("mark.find-match"));
    assert.equal(await page.textContent("#follow-find-count"), "");
    await page.fill("#follow-find", "HTTP/1.1"); // (left on for the accessibility check)

    await page.selectOption("select[aria-label='Direction']", "1");
    assert.equal(await page.locator("pre.segment.dir0").count(), 0);
    // The status counts what is shown, and a search says when the text is the other side's.
    assert.match(await page.textContent(".status"), /^\d+ of \d+ segments \(one direction\)$/);
    await page.fill("#follow-find", "GET /index.html");
    await page.waitForFunction(
      () =>
        document.querySelector("#follow-find-count").textContent ===
        "No matches · 1 in the other direction",
    );
    await page.fill("#follow-find", "HTTP/1.1");
    await page.selectOption("select[aria-label='Show data as']", "hex");
    assert.ok(
      (await page.textContent("pre.segment")).startsWith("00000000  48 54 54 50 2f 31 2e 31"),
    );
    // A dump's lines don't wrap on a narrow panel: the view scrolls sideways.
    const before = page.viewportSize();
    await page.setViewportSize({ width: 420, height: 800 });
    assert.deepEqual(
      await page.$eval("pre.segment", (p) => {
        const body = /** @type {HTMLElement} */ (p.parentElement);
        return [getComputedStyle(p).whiteSpace, body.scrollWidth > body.clientWidth];
      }),
      ["pre", true],
    );
    if (before) {
      await page.setViewportSize(before);
    }

    await page.click("button:has-text('Save as…')");
    const saveText = log.find((m) => m.type === "save");
    assert.equal(saveText.dir, 1);
    assert.equal(saveText.format, "text");
    assert.ok(saveText.text.startsWith("00000000  48 54 54 50"));
    await page.selectOption("select[aria-label='Show data as']", "raw");
    await page.click("button:has-text('Save as…')");
    assert.deepEqual(log.filter((m) => m.type === "save").at(-1), {
      type: "save",
      dir: 1,
      format: "raw",
    });

    await page.click("button:has-text('Filter to Stream')");
    assert.deepEqual(
      log.find((m) => m.type === "filter"),
      { type: "filter", expr: "tcp.stream eq 0", apply: true },
    );
    await page.click("button:has-text('Filter Out This Stream')");
    assert.deepEqual(
      log.find((m) => m.type === "filterOut"),
      {
        type: "filterOut",
        expr: "tcp.stream eq 0",
      },
    );

    // A direction that sent nothing says so, with the way back to both.
    const whole = await client.request(
      "follow_stream",
      { proto: "tcp", frame: 14 },
      { timeoutMs: 0 },
    );
    await post({
      type: "result",
      label: "TCP",
      result: {
        ...whole,
        segments: whole.segments.filter((g) => g.dir === 0),
        bytes: [whole.bytes[0], 0],
      },
    });
    await page.waitForSelector("#follow-show-both");
    assert.equal(
      await page.textContent(".status"),
      "93.184.216.34:80 → 192.168.1.10:50000 sent no payload.",
    );
    assert.equal(await page.isVisible("#follow-find"), false);
    assert.ok(await page.isDisabled("button:has-text('Save as…')"));
    await page.click("#follow-show-both");
    await page.waitForSelector("pre.segment.dir0");
    assert.equal(await page.inputValue("select[aria-label='Direction']"), "both");
    assert.ok(await focusedMatches(page, "select[aria-label='Direction']"));

    // There is only one TCP stream in the capture: the next one is empty.
    await page.click("button[title='Next stream']");
    await page.waitForFunction(
      () => document.querySelector(".panel-title").textContent === "TCP stream 1",
    );
    assert.equal(await page.textContent(".status"), "No payload in this stream.");
    assert.equal(await page.locator("pre.segment").count(), 0);
    // Nothing to search: no search box.
    assert.equal(await page.isVisible("#follow-find"), false);
    // tshark names no ends for it (":0"): no legend, no directions.
    assert.equal(await page.isVisible(".follow-legend"), false);
    assert.deepEqual(
      await page.$$eval("select[aria-label='Direction'] option", (os) =>
        os.map((o) => o.textContent),
      ),
      ["Entire conversation (0 bytes)"],
    );
  });

  test("follow HTTP/2 and QUIC: sub-streams, more views, filter and save", async () => {
    // A backend of its own on the streams capture (HTTP/2, WebSocket, QUIC).
    const streams = await startBackend(deps);
    try {
      await streams.request(
        "open",
        { path: path.join(FIXTURES, "streams.pcapng") },
        { timeoutMs: 0 },
      );
      /** follow.js with a stand-in for FollowPanel, following `proto`. */
      const openFollow = async (proto, label, first) => {
        const { page, problems, post } = await newPage(browser);
        pages.push(problems);
        const log = [];
        let target = first;
        const load = () =>
          streams.request("follow_stream", { proto, ...target }, { timeoutMs: 0 }).then(
            (result) => post({ type: "result", result, label }),
            (err) => post({ type: "error", message: err.message }),
          );
        await page.exposeFunction("__toHost", async (raw) => {
          const msg = JSON.parse(raw);
          log.push(msg);
          if (msg.type === "ready") {
            await load();
          } else if (msg.type === "stream") {
            target = { stream: msg.stream, substream: msg.substream };
            await load();
          }
        });
        await page.setContent(renderPanelHtml(origin, "follow.js"), { waitUntil: "load" });
        await page.waitForSelector("pre.segment");
        return { page, log };
      };
      const title = (page, text) =>
        page.waitForFunction((t) => document.querySelector(".panel-title").textContent === t, text);
      const options = (page) =>
        page.$$eval("#follow-substream option", (o) => o.map((x) => x.textContent));

      // HTTP/2 from packet 12: its sub-stream 3, then sub-stream 1 from the picker.
      const h2 = await openFollow("http2", "HTTP/2", { frame: 12 });
      await title(h2.page, "HTTP/2 stream 0, sub-stream 3");
      assert.deepEqual(await options(h2.page), ["0 (connection)", "1", "3"]);
      assert.equal(await h2.page.inputValue("#follow-substream"), "3");
      assert.match(await h2.page.textContent("pre.segment.dir1"), /second stream body/);
      await h2.page.selectOption("#follow-substream", "1");
      await expectLast(h2.log, { type: "stream", stream: 0, substream: 1 });
      await title(h2.page, "HTTP/2 stream 0, sub-stream 1");
      assert.match(await h2.page.textContent("pre.segment.dir1"), /first stream body/);
      await h2.page.click("button:has-text('Filter to Stream')");
      await expectLast(h2.log, {
        type: "filter",
        expr: "tcp.stream eq 0 and http2.streamid eq 1",
        apply: true,
      });
      // The WebSocket conversation is TCP stream 1: no HTTP/2 there.
      await h2.page.click("button[title='Next stream']");
      await title(h2.page, "HTTP/2 stream 1, sub-stream 0");
      assert.match(await h2.page.textContent(".notice"), /No HTTP\/2 in TCP stream 1/);
      assert.ok(await h2.page.isDisabled("#follow-substream"));

      // QUIC (decrypted with the keys in the capture), then the other views.
      const q = await openFollow("quic", "QUIC", { frame: 33 });
      await title(q.page, "QUIC stream 0, sub-stream 0");
      assert.deepEqual(await options(q.page), ["0", "4"]);
      assert.equal(await q.page.textContent("pre.segment.dir0"), "GET /hello.txt\n");
      assert.equal(await q.page.textContent("pre.segment.dir1"), "Hello over QUIC!\n");
      const as = (format) => q.page.selectOption("select[aria-label='Show data as']", format);
      await as("carray");
      assert.equal(
        await q.page.textContent("pre.segment.dir0"),
        "char peer0_0[] = {\n0x47, 0x45, 0x54, 0x20, 0x2f, 0x68, 0x65, 0x6c,\n" +
          "0x6c, 0x6f, 0x2e, 0x74, 0x78, 0x74, 0x0d, 0x0a };",
      );
      await q.page.click("button:has-text('Save as…')");
      const saved = await lastOfType(q.log, "save");
      assert.equal(saved.ext, "c");
      assert.ok(saved.text.includes("char peer1_0[] = {\n0x48, 0x65"));
      await as("yaml");
      assert.equal(
        await q.page.textContent("pre.segment:not(.dir0):not(.dir1)"),
        "peers:\n  - peer: 0\n    host: '10.0.0.1'\n    port: 50300\n" +
          "  - peer: 1\n    host: '10.0.0.2'\n    port: 443\npackets:",
      );
      assert.equal(
        await q.page.textContent("pre.segment.dir0"),
        "  - peer: 0\n    index: 0\n    data: !!binary |\n      R0VUIC9oZWxsby50eHQNCg==",
      );
      await as("utf-16");
      assert.equal(await q.page.locator("pre.segment.dir0").count(), 1);
      await as("ascii");
      await q.page.selectOption("#follow-substream", "4");
      await title(q.page, "QUIC stream 0, sub-stream 4");
      assert.equal(await q.page.textContent("pre.segment.dir0"), "second stream data\n");
      assert.equal(await q.page.locator("pre.segment.dir1").count(), 0);
      await q.page.click("button:has-text('Filter Out This Stream')");
      await expectLast(q.log, {
        type: "filterOut",
        expr: "quic.connection.number eq 0 and quic.stream.stream_id eq 4",
      });
    } finally {
      await streams.dispose();
    }
  });

  /** Open coloring.js with a stand-in for ColoringPanel (src/panels/coloringPanel.ts). */
  async function openColoring(rules, defaults) {
    const { page, problems, post } = await newPage(browser);
    const log = [];
    await page.exposeFunction("__toHost", async (raw) => {
      const msg = JSON.parse(raw);
      log.push(msg);
      if (msg.type === "ready") {
        await post({ type: "init", rules, defaults, canValidate: true });
      } else if (msg.type === "validate") {
        const res = await client.request("validate_filter", { expr: msg.filter });
        await post({
          type: "validation",
          id: msg.id,
          filter: msg.filter,
          error: res.valid ? null : res.error,
        });
      }
    });
    await page.setContent(renderPanelHtml(origin, "coloring.js"), { waitUntil: "load" });
    pages.push(problems);
    return { page, log, post };
  }

  test("coloring rules editor: edit, check filters, reorder, add, remove and save", async () => {
    const dns = {
      name: "DNS",
      filter: "dns",
      foreground: "#12272e",
      background: "#c8e2ff",
      enabled: true,
    };
    const tcp = {
      name: "TCP",
      filter: "tcp",
      foreground: "#000000",
      background: "#e7e6ff",
      enabled: true,
    };
    const arp = {
      name: "ARP",
      filter: "arp",
      foreground: "#000000",
      background: "#faf0d7",
      enabled: false,
    };
    const { page, log, post } = await openColoring([dns, tcp, arp], [dns]);
    const rowsOf = () =>
      page.$$eval("table.rules tbody tr[data-id]", (trs) =>
        trs.map((tr) => ({
          on: /** @type {HTMLInputElement} */ (tr.querySelector("input[type=checkbox]")).checked,
          name: /** @type {HTMLInputElement} */ (tr.querySelector(".rule-name")).value,
          filter: /** @type {HTMLInputElement} */ (tr.querySelector(".rule-filter")).value,
          sample: /** @type {HTMLElement} */ (tr.querySelector(".rule-sample")).style
            .backgroundColor,
        })),
      );
    await page.waitForSelector("table.rules tbody tr[data-id]");
    assert.deepEqual(await rowsOf(), [
      { on: true, name: "DNS", filter: "dns", sample: "rgb(200, 226, 255)" },
      { on: true, name: "TCP", filter: "tcp", sample: "rgb(231, 230, 255)" },
      { on: false, name: "ARP", filter: "arp", sample: "rgb(250, 240, 215)" },
    ]);
    const save = "button:has-text('Save')";
    assert.equal(await page.isDisabled(save), true, "nothing to save yet");

    // A filter tshark rejects is marked (it can still be saved: tshark skips it).
    const second = "table.rules tbody tr[data-id] >> nth=1";
    await page.fill(`${second} >> .rule-filter`, "tcp.port ==");
    await page.waitForFunction(() =>
      /\S/.test(document.querySelectorAll("table.rules .rule-problem")[1]?.textContent ?? ""),
    );
    assert.equal(await page.getAttribute(`${second} >> .rule-filter`, "aria-invalid"), "true");
    assert.equal(await page.isDisabled(save), false);
    // An empty filter can't be saved.
    await page.fill(`${second} >> .rule-filter`, "");
    assert.match(await page.textContent(`${second} >> .rule-problem`), /Enter a display filter/);
    assert.equal(await page.isDisabled(save), true);
    await page.fill(`${second} >> .rule-filter`, "tcp.port == 80");
    await page.waitForFunction(
      () => document.querySelectorAll("table.rules .rule-problem")[1]?.textContent === "",
    );

    // Add a rule on top, give it a filter and a color; move it down; remove ARP.
    await page.click("button:has-text('Add Rule')");
    await page.keyboard.type("udp");
    await page.$eval("table.rules tbody tr[data-id] input[aria-label='Row color']", (el) => {
      const input = /** @type {HTMLInputElement} */ (el);
      input.value = "#ff0000";
      input.dispatchEvent(new window.Event("input", { bubbles: true }));
    });
    await page.focus("table.rules tbody tr[data-id] >> nth=0 >> .rule-filter");
    await page.keyboard.press("Alt+ArrowDown");
    assert.equal(
      await page.evaluate(() => /** @type {HTMLInputElement} */ (document.activeElement)?.value),
      "udp",
      "focus follows the moved rule",
    );
    await page.click("table.rules tbody tr[data-id] >> nth=3 >> button[aria-label='Remove rule']");
    // The focus stays in the list (the rule above's Remove: it was the last
    // rule), and a screen reader hears which rule went.
    assert.ok(
      await page.evaluate(
        () =>
          document.activeElement ===
          document
            .querySelectorAll("table.rules tbody tr[data-id]")[2]
            ?.querySelector("button[aria-label='Remove rule']"),
      ),
      "the focus went to the rule above's Remove",
    );
    await page.waitForFunction(
      () => document.querySelector("#panel-announce")?.textContent === "Removed rule ARP.",
    );
    await page.uncheck("table.rules tbody tr[data-id] >> nth=0 >> input[type=checkbox]");
    assert.deepEqual(await rowsOf(), [
      { on: false, name: "DNS", filter: "dns", sample: "rgb(200, 226, 255)" },
      { on: true, name: "", filter: "udp", sample: "rgb(255, 0, 0)" },
      { on: true, name: "TCP", filter: "tcp.port == 80", sample: "rgb(231, 230, 255)" },
    ]);
    assert.match(await page.textContent(".status"), /3 rules, 2 enabled · unsaved changes/);

    await page.click(save);
    const saved = log.find((m) => m.type === "save");
    assert.deepEqual(saved.rules, [
      { ...dns, enabled: false },
      { name: "", filter: "udp", foreground: "#000000", background: "#ff0000", enabled: true },
      { ...tcp, filter: "tcp.port == 80" },
    ]);
    // The host answers with what the setting now holds (empty names become the filter).
    const stored = [saved.rules[0], { ...saved.rules[1], name: "udp" }, saved.rules[2]];
    await post({ type: "rules", rules: stored }); // the settings change can come first
    await post({ type: "saved", rules: stored });
    await page.waitForFunction(
      () =>
        !/unsaved|changed in settings/.test(document.querySelector(".status")?.textContent ?? ""),
    );
    assert.equal(await page.isDisabled(save), true);
    assert.equal((await rowsOf())[1].name, "udp");

    // Edited elsewhere while there are unsaved edits: say so; Revert loads them.
    await page.fill("table.rules tbody tr[data-id] >> nth=2 >> .rule-name", "Web");
    await post({ type: "rules", rules: [dns] });
    await page.waitForFunction(() =>
      /changed in settings/.test(document.querySelector(".status")?.textContent ?? ""),
    );
    await page.click("button:has-text('Restore Defaults')");
    assert.deepEqual(
      (await rowsOf()).map((r) => r.name),
      ["DNS"],
    );
    await page.click("button:has-text('Open settings.json')");
    await lastOfType(log, "openSettings");
  });

  test("export objects: list, filter, sort, go to packet and save", async () => {
    const objects = await startBackend(deps);
    try {
      await objects.request(
        "open",
        { path: path.join(FIXTURES, "objects.pcap") },
        { timeoutMs: 0 },
      );
      const { page, problems, post } = await newPage(browser);
      const log = [];
      // A stand-in for ObjectsPanel (src/panels/objectsPanel.ts).
      await page.exposeFunction("__toHost", async (raw) => {
        const msg = JSON.parse(raw);
        log.push(msg);
        if (msg.type === "ready") {
          await post({ type: "init", title: "Export Objects · objects.pcap" });
        }
        if (msg.type === "ready" || msg.type === "list") {
          const onProgress = (p) => void post({ type: "progress", fraction: p.fraction ?? null });
          objects.request("export_objects", {}, { timeoutMs: 0, onProgress }).then(
            (res) => post({ type: "objects", objects: res.objects }),
            (err) => post({ type: "error", message: err.message, cancelled: err.code === -32800 }),
          );
        }
      });
      await page.setContent(renderPanelHtml(origin, "objects.js"), { waitUntil: "load" });
      pages.push(problems);
      await waitRows(page, 7);
      assert.ok(await focusedMatches(page, "table.stats"), "the list has the focus");
      const all = await rows(page);
      assert.deepEqual(all[0], ["6", "HTTP", "example.com", "image/png", "776 B", "logo.png"]);
      assert.deepEqual(
        all.map((r) => r[5]),
        ["logo.png", "report", "upload", "dup.txt", "dup(1).txt", "config.bin", "Test report.eml"],
      );
      assert.match(await page.textContent(".status"), /^7 objects, /);
      assert.deepEqual(
        await page.$$eval("#objects-protocol option", (os) => os.map((o) => o.textContent)),
        ["All (7)", "HTTP (5)", "TFTP (1)", "IMF (1)"],
      );
      assert.ok(await page.isDisabled("#objects-save"), "nothing selected yet");

      await page.selectOption("#objects-protocol", "tftp");
      await waitRows(page, 1);
      assert.equal(await page.textContent("#objects-save-all"), "Save 1 Shown…");
      await page.selectOption("#objects-protocol", "");
      await page.fill("#objects-text", "DUP");
      await waitRows(page, 2);
      await page.fill("#objects-text", "");
      await waitRows(page, 7);

      await page.click("th:has-text('Size')"); // numeric: largest first
      assert.deepEqual((await rows(page)).map((r) => r[5]).slice(0, 3), [
        "report",
        "logo.png",
        "config.bin",
      ]);
      await page.click("th:has-text('Size')");
      assert.equal((await rows(page))[6][5], "report");

      await page.click("table.stats tbody tr:has-text('config.bin')");
      assert.ok(!(await page.isDisabled("#objects-save")));
      await page.click("#objects-save");
      await expectLast(log, { type: "save", id: 5 });
      await page.click("#objects-goto");
      await expectLast(log, { type: "goto", frame: 27 });
      await page.focus("table.stats");
      await page.keyboard.press("ArrowUp"); // (sorted by size, ascending: the mail comes before)
      await page.keyboard.press("Enter");
      await expectLast(log, { type: "goto", frame: 53 });
      await page.dblclick("table.stats tbody tr:has-text('logo.png')");
      await expectLast(log, { type: "goto", frame: 6 });
      await page.click("#objects-save-all");
      const saveAll = await lastOfType(log, "saveAll");
      assert.deepEqual([...saveAll.ids].sort(), [0, 1, 2, 3, 4, 5, 6]);
      // The row menu: right-click a row (it is selected): Go to Packet, Save…, Copy ›.
      await page.click("table.stats tbody tr:has-text('logo.png')", { button: "right" });
      assert.deepEqual(await menuLabels(page), ["Go to Packet 6", "Save…", "Copy"]);
      await pickMenu(page, "Copy", "File Name");
      await expectLast(log, { type: "copy", text: "logo.png" });

      // A filter that hides the selected object drops the selection: Save and
      // Go to Packet acted on a row no longer shown.
      await page.fill("#objects-text", "dup");
      await waitRows(page, 2);
      assert.ok(await page.isDisabled("#objects-save"), "logo.png is hidden");
      assert.ok(await page.isDisabled("#objects-goto"));
      assert.equal(await page.$$eval("tbody tr.selected", (trs) => trs.length), 0);
      // A filter that hides every object says so and offers the way back.
      await page.selectOption("#objects-protocol", "tftp");
      await page.waitForSelector("tr.no-match");
      assert.equal(
        await page.textContent("tr.no-match"),
        "No TFTP object holds “dup”. Clear Filter",
      );
      assert.ok(await page.isDisabled("#objects-save-all"));
      await page.click("#objects-clear");
      await waitRows(page, 7);
      assert.equal(await page.inputValue("#objects-text"), "");
      assert.equal(await page.inputValue("#objects-protocol"), "");
      assert.ok(await focusedMatches(page, "table.stats"), "the list has the focus");
      // Ctrl+F goes to the text filter; Escape there clears it.
      await page.keyboard.press("Control+f");
      assert.ok(await focusedMatches(page, "#objects-text"));
      await page.keyboard.type("report");
      await waitRows(page, 2);
      await page.keyboard.press("Escape");
      await waitRows(page, 7);
      assert.equal(await page.inputValue("#objects-text"), "");

      await page.click("button:has-text('Refresh')");
      await page.waitForFunction(() =>
        /^7 objects/.test(document.querySelector(".status")?.textContent ?? ""),
      );
    } finally {
      await objects.dispose();
    }
  });

  /** Open a panel script with a stand-in host that forwards `method` to the backend. */
  async function openGraphPanel(script, onMessage) {
    const { page, problems, post } = await newPage(browser);
    const log = [];
    await page.exposeFunction("__toHost", async (raw) => {
      const msg = JSON.parse(raw);
      log.push(msg);
      await onMessage(msg, post);
    });
    await page.setContent(renderPanelHtml(origin, script), { waitUntil: "load" });
    pages.push(problems);
    return { page, log, post };
  }

  test("flow graph: endpoints, arrows, go to packet, follows the filter", async () => {
    let filter = "";
    const { page, log, post } = await openGraphPanel("flowgraph.js", async (msg, reply) => {
      // A stand-in for FlowGraphPanel (src/panels/flowGraphPanel.ts).
      if (msg.type === "ready") {
        await reply({ type: "init", title: "Flow Graph · mixed.pcapng", filter });
      } else if (msg.type === "query") {
        const params = { offset: msg.offset, limit: msg.limit };
        client.request("flow_graph", params, { timeoutMs: 0 }).then(
          (pageData) => reply({ type: "page", id: msg.id, offset: msg.offset, page: pageData }),
          (err) => reply({ type: "error", id: msg.id, message: err.message }),
        );
      }
    });
    await page.waitForFunction(() => document.querySelectorAll(".flow-row").length === 26);
    assert.ok(await focusedMatches(page, ".flow-scroll"), "the graph's list has the focus");
    const nodes = await page.$$eval(".flow-node", (els) => els.map((e) => e.textContent));
    assert.deepEqual(nodes.slice(0, 3), ["02:00:00:00:00:01", "Broadcast", "192.168.1.10"]);
    assert.equal(nodes.length, 8);
    assert.match(
      await page.textContent(".status, .toolbar span"),
      /26 packets between 8 endpoints/,
    );
    const label = await page.textContent(".flow-row:nth-of-type(1) .flow-label");
    assert.match(label, /^ARP: Who has 192\.168\.1\.1\?/);
    await page.screenshot({
      path: process.env.PCAP_SCREENSHOTS ? `${process.env.PCAP_SCREENSHOTS}/flow.png` : undefined,
    });

    await page.click(".flow-row:nth-of-type(4)");
    await expectLast(log, { type: "goto", frame: 4 });
    await page.focus(".flow-scroll");
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
    await expectLast(log, { type: "goto", frame: 5 });

    // The capture's filter changes: the graph follows it.
    await client.request("set_filter", { expr: "dns" });
    filter = "dns";
    await post({ type: "reset", filter });
    await page.waitForFunction(() => document.querySelectorAll(".flow-row").length === 6);
    assert.equal((await page.$$(".flow-node")).length, 2);
    assert.match(await page.textContent(".toolbar span"), /6 packets matching dns between 2/);
    // Labels run on to the panel's edge: two endpoints leave room for the
    // whole of each query (they were cut where the columns end), inside the
    // drawing.
    const labels = await page.$$eval(".flow-row .flow-label", (ts) =>
      ts.map((t) => {
        const svg = /** @type {SVGSVGElement} */ (t.ownerSVGElement);
        const right = t.getBoundingClientRect().right - svg.getBoundingClientRect().left;
        return [t.textContent, right <= svg.width.baseVal.value];
      }),
    );
    assert.deepEqual(
      labels.map(([text]) => text?.endsWith("…")),
      labels.map(() => false),
      JSON.stringify(labels),
    );
    assert.ok(
      labels.every(([, inside]) => inside),
      JSON.stringify(labels),
    );
    await client.request("set_filter", { expr: "" });
  });

  test("flow graph: the keys move through every row, also rows not read yet", async () => {
    // A stand-in with more rows than one page (200), answering a moment
    // later, as the backend does: keys can reach rows whose page hasn't come.
    const total = 450;
    const { page, log } = await openGraphPanel("flowgraph.js", async (msg, reply) => {
      if (msg.type === "ready") {
        await reply({ type: "init", title: "Flow Graph · long.pcapng", filter: "" });
      } else if (msg.type === "query") {
        const rows = [];
        for (let i = msg.offset; i < Math.min(total, msg.offset + msg.limit); i++) {
          rows.push({
            number: i + 1,
            time: String(i / 1000),
            from: i % 2,
            to: (i + 1) % 2,
            protocol: "UDP",
            info: `datagram ${i + 1}`,
          });
        }
        setTimeout(() => {
          reply({
            type: "page",
            id: msg.id,
            offset: msg.offset,
            page: { total, nodes: ["10.0.0.1", "10.0.0.2"], more: 0, rows },
          });
        }, 40);
      }
    });
    await page.waitForSelector(".flow-row");
    assert.ok(await focusedMatches(page, ".flow-scroll"));
    // Only the rows on screen are drawn: the graph scrolls inside the panel
    // (it grew to every row's height, and drew them all).
    const drawn = await page.$$eval(".flow-row", (gs) => gs.length);
    assert.ok(drawn < 100, `${drawn} rows drawn`);
    assert.equal(await page.isVisible(".panel-title"), true);
    const selected = () =>
      page.$eval(".flow-scroll", (el) => el.getAttribute("aria-activedescendant"));
    const selectedIs = (frame) =>
      page.waitForFunction(
        (id) => document.querySelector(".flow-scroll").getAttribute("aria-activedescendant") === id,
        `flow-row-${frame}`,
      );

    // Scrolled half-way down with nothing selected, ↓ starts at the first
    // row on screen (it went back to packet 1).
    await page.$eval(".flow-scroll", (el) => (el.scrollTop = 250 * 26));
    await page.waitForSelector("#flow-row-260");
    const first = await page.$eval(".flow-row", (g) => Number(g.dataset.frame));
    assert.ok(first > 200, String(first));
    await page.keyboard.press("ArrowDown");
    await selectedIs(first);

    // End reaches the last packet, whose page wasn't read: it is selected
    // when it comes, and the view shows it. Enter pressed before it came
    // goes there when it does (it did nothing).
    await page.keyboard.press("End");
    await page.keyboard.press("Enter");
    await selectedIs(total);
    await expectLast(log, { type: "goto", frame: total });
    assert.equal(
      await page.$eval(`#flow-row-${total}`, (g) => g.getAttribute("aria-posinset")),
      String(total),
    );
    await page.keyboard.press("ArrowDown");
    assert.equal(await selected(), `flow-row-${total}`, "End stays on the last packet");
    await page.keyboard.press("Home");
    await selectedIs(1);
    await page.keyboard.press("ArrowUp");
    assert.equal(await selected(), "flow-row-1");
    // Page Down moves a screenful; repeated, it crosses into the next page.
    await page.keyboard.press("PageDown");
    await page.waitForFunction(
      () => Number(document.querySelector(".flow-row.selected")?.dataset.frame) > 5,
    );
    for (let i = 0; i < 30; i++) {
      await page.keyboard.press("PageDown");
    }
    await page.waitForFunction(
      () => Number(document.querySelector(".flow-row.selected")?.dataset.frame) > 200,
    );
    await page.keyboard.press("Enter");
    const frame = await page.$eval(".flow-row.selected", (g) => Number(g.dataset.frame));
    await expectLast(log, { type: "goto", frame });
  });

  test("TCP stream graph: the four graphs, direction, stepping, go to packet", async () => {
    const { page, log, post } = await openGraphPanel("tcpgraph.js", async (msg, reply) => {
      // A stand-in for TcpGraphPanel (src/panels/tcpGraphPanel.ts).
      if (msg.type === "ready") {
        await reply({ type: "init", frame: 14, ai: true });
      } else if (msg.type === "query") {
        const params = msg.stream !== undefined ? { stream: msg.stream } : { frame: msg.frame };
        client.request("tcp_graph", params, { timeoutMs: 0 }).then(
          (result) => reply({ type: "stream", id: msg.id, result }),
          (err) => reply({ type: "error", id: msg.id, message: err.message }),
        );
      }
    });
    // mixed.pcapng: an HTTP exchange; the server sends the most data, so it's shown first.
    await page.waitForFunction(() =>
      /^TCP stream 0: 93\.184\.216\.34:80 → 192\.168\.1\.10:50000$/.test(
        document.querySelector(".panel-title").textContent,
      ),
    );
    assert.ok(
      (await page.$$(".chart line.seg")).length >= 1,
      "Stevens: one segment per data packet",
    );
    assert.match(await page.textContent(".status"), /data segments/);
    assert.ok(await focusedMatches(page, ".chart"), "the chart has the focus");
    await page.screenshot({
      path: process.env.PCAP_SCREENSHOTS
        ? `${process.env.PCAP_SCREENSHOTS}/tcp-stevens.png`
        : undefined,
    });

    for (const [kind, selector] of [
      ["throughput", ".chart path.series-line"],
      ["rtt", ".chart circle.dot"],
      ["window", ".chart path.series-line"],
    ]) {
      await page.selectOption("select", kind);
      await page.waitForSelector(selector, { state: "attached" }); // (a flat line has no height)
    }
    await page.screenshot({
      path: process.env.PCAP_SCREENSHOTS
        ? `${process.env.PCAP_SCREENSHOTS}/tcp-window.png`
        : undefined,
    });

    await page.selectOption("select", "stevens");
    await page.click("#tcp-direction");
    assert.match(await page.textContent(".panel-title"), /192\.168\.1\.10:50000 → 93\.184/);

    const box = await page.locator(".chart svg").boundingBox();
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
    await page.waitForFunction(() =>
      /^Packet \d+/.test(document.querySelector(".chart .tooltip").textContent),
    );
    await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
    await lastOfType(log, "goto");

    // Ask Copilot… posts the stream shown; the host runs the request.
    await page.click("#tcp-ask");
    await expectLast(log, { type: "askCopilot", stream: 0 });

    // A direction that sent only acknowledgements says so instead of empty axes.
    const whole = await client.request("tcp_graph", { stream: 0 }, { timeoutMs: 0 });
    const acksOnly = whole.points.map((p) =>
      p[2] === 0 ? [...p.slice(0, 4), 0, ...p.slice(5)] : p,
    );
    await post({
      type: "stream",
      id: log.findLast((m) => m.type === "query").id,
      result: { ...whole, points: acksOnly },
    });
    await page.waitForFunction(() =>
      /^TCP stream 0: 93\.184/.test(document.querySelector(".panel-title").textContent),
    );
    await page.click("#tcp-direction");
    assert.match(
      await page.textContent(".status"),
      /^192\.168\.1\.10:50000 sent no data in this stream \(\d+ packets, acknowledgements only\)\. Switch Direction shows what 93\.184\.216\.34:80 sent\.$/,
    );
    assert.equal(await page.isVisible(".chart"), false);
    assert.ok(await focusedMatches(page, "#tcp-direction"));
    await page.click("#tcp-direction");
    assert.equal(await page.isVisible(".chart"), true);

    await page.click("button[title='Next stream']");
    await page.waitForFunction(() =>
      /^TCP stream 1/.test(document.querySelector(".panel-title").textContent),
    );
    // Past the last stream: it says so, and Next stops there (the focus on Previous).
    assert.equal(
      await page.textContent(".status"),
      "There is no TCP stream 1: stream 0 is the capture's last.",
    );
    assert.ok(await page.isDisabled("button[title='Next stream']"));
    assert.ok(await focusedMatches(page, "button[title='Previous stream']"));
    // No ends to name, no empty axes, nothing to ask about.
    assert.equal(await page.textContent(".panel-title"), "TCP stream 1");
    assert.equal(await page.isVisible(".chart"), false);
    assert.equal(await page.isDisabled("#tcp-ask"), true);
    // A stream number can be typed.
    assert.equal(await page.inputValue("#tcp-stream"), "1");
    await page.fill("#tcp-stream", "0");
    await page.press("#tcp-stream", "Enter");
    await page.waitForFunction(() =>
      /^TCP stream 0: /.test(document.querySelector(".panel-title").textContent),
    );
    assert.equal(await page.isVisible(".chart"), true);
  });

  test("compare packets: fields side by side, differences marked, only differences, swap", async () => {
    let frames = [4, 6];
    const { page, log, post } = await openGraphPanel("compare.js", async (msg, reply) => {
      // A stand-in for ComparePanel (src/panels/comparePanel.ts).
      if (msg.type === "swap") {
        frames = [frames[1], frames[0]];
      }
      if (msg.type === "ready" || msg.type === "swap") {
        await reply({ type: "loading", frames });
        const [a, b] = await Promise.all(
          frames.map((number) => client.request("packet_detail", { number }, { timeoutMs: 0 })),
        );
        await reply({ type: "show", a, b });
      }
    });
    // mixed.pcapng: frames 4 and 6 are DNS queries for example.com and wireshark.org.
    await page.waitForFunction(() =>
      /^Compare Packets 4 and 6$/.test(document.querySelector(".panel-title").textContent),
    );
    assert.match(
      await page.textContent(".status"),
      /^\d+ fields differ · 0 only in packet 4 · 0 only in packet 6$/,
    );
    const cells = () =>
      page.$$eval("table.compare tbody tr", (trs) =>
        trs.map((tr) => [tr.className, tr.children[1].textContent, tr.children[2].textContent]),
      );
    let shown = await cells();
    // Only differences (the default): every row differs or holds one that does.
    assert.ok(
      shown.some(
        ([cls, a, b]) =>
          cls === "cmp-changed" &&
          a === "example.com: type A, class IN" &&
          b === "wireshark.org: type A, class IN",
      ),
    );
    assert.ok(!shown.some(([, a]) => /^Type: IPv4/.test(a)), "Ethernet's type is the same in both");
    assert.ok(
      shown.some(([cls]) => /cmp-proto/.test(cls)),
      "protocols stay as headings",
    );
    assert.equal(
      await page.$eval(
        "table.compare tr.cmp-changed .cmp-mark .visually-hidden",
        (s) => s.textContent,
      ),
      "Differs",
    );
    // The table has the focus, and F7 / Shift+F7 step through the fields
    // that differ (not their parents), wrapping around, as the diff editor.
    assert.ok(await focusedMatches(page, "table.compare"), "the table has the focus");
    const current = () =>
      page.$$eval("table.compare tr.cmp-current", (trs) =>
        trs.map((tr) => [
          tr.getAttribute("aria-current"),
          tr.children[1].textContent,
          tr.children[2].textContent,
        ]),
      );
    const position = () => page.textContent("#cmp-position");
    const announced = (pattern) =>
      page.waitForFunction(
        (source) => new RegExp(source).test(document.querySelector("#panel-announce")?.textContent),
        pattern.source,
      );
    assert.deepEqual(await current(), [], "nothing is stepped to yet");
    const total = shown.filter(([cls]) => /cmp-(changed|a|b)/.test(cls)).length;
    assert.ok(total > 1);
    await page.keyboard.press("F7");
    await announced(/^Difference 1 of \d+: Differs, /);
    const first = await current();
    assert.equal(first.length, 1);
    assert.equal(first[0][0], "true");
    assert.equal(await position(), `1 of ${total}`);
    await page.keyboard.press("Shift+F7");
    await page.waitForFunction(
      (n) =>
        /^(\d+) of /.exec(document.querySelector("#cmp-position").textContent)?.[1] === String(n),
      total,
    );
    await page.click("#cmp-next");
    assert.deepEqual(await current(), first, "Next from the last wraps to the first");
    await page.click("#cmp-next");
    assert.equal(await position(), `2 of ${total}`);
    const second = await current();
    // Showing every field keeps the difference stepped to.
    await page.click("#cmp-only");
    shown = await cells();
    assert.ok(shown.some(([cls, a]) => cls === "cmp-same" && /^Type: IPv4/.test(a)));
    assert.deepEqual(await current(), second);
    await page.click("#cmp-only");
    await page.click("#cmp-swap");
    await page.waitForFunction(() =>
      /^Compare Packets 6 and 4$/.test(document.querySelector(".panel-title").textContent),
    );
    assert.deepEqual(await current(), [], "a new pair starts over");
    assert.equal(await position(), "");
    await page.click("#cmp-goto-a");
    await expectLast(log, { type: "goto", frame: 6 });

    // A packet compared with itself: nothing differs, so Only differences
    // lists nothing; the page says why, with Show All Fields.
    frames = [4, 4];
    await page.click("#cmp-swap");
    await page.waitForFunction(() =>
      /^Compare Packets 4 and 4$/.test(document.querySelector(".panel-title").textContent),
    );
    assert.equal(await page.textContent(".status"), "The two packets' details are the same.");
    assert.equal(await page.isVisible("table.compare"), false);
    assert.equal(await page.isVisible("p.cmp-same"), true);
    assert.equal(await page.isDisabled("#cmp-next"), true);
    assert.equal(await page.isDisabled("#cmp-prev"), true);
    await page.click("#cmp-show-all");
    assert.equal(await page.isChecked("#cmp-only"), false);
    assert.equal(await page.isVisible("p.cmp-same"), false);
    assert.ok((await cells()).length > 0);
    assert.ok(await focusedMatches(page, "table.compare"), "Show All Fields focuses the table");

    // A pair that can't be read: the previous pair's table goes with it.
    await post({ type: "loading", frames: [4, 99] });
    await post({ type: "error", message: "There is no packet 99." });
    await page.waitForSelector(".notice:not(.hidden)");
    assert.equal(await page.textContent(".panel-title"), "Compare Packets 4 and 99");
    assert.equal(await page.isVisible("table.compare"), false);
    assert.equal(await page.isVisible("#cmp-goto-a"), false);
    assert.equal(await page.isDisabled("#cmp-next"), true);
  });

  test("compare packets: the stepper stays on the rows drawn", async () => {
    // 6,000 fields that differ: only the first 5,000 rows are drawn, and a
    // step past them announced a difference it couldn't mark or show.
    const tree = (value) => [
      {
        name: "p",
        label: "Proto",
        children: Array.from({ length: 6000 }, (_, i) => ({
          name: `p.f${i}`,
          label: `Field ${i}: ${value}`,
        })),
      },
    ];
    const { page } = await openGraphPanel("compare.js", async (msg, reply) => {
      if (msg.type === "ready") {
        await reply({
          type: "show",
          a: { number: 1, tree: tree("a") },
          b: { number: 2, tree: tree("b") },
        });
      }
    });
    await page.waitForSelector("table.compare tbody tr");
    assert.match(await page.textContent(".cmp-more"), /^1,001 more rows not shown\.$/);
    await page.keyboard.press("Shift+F7");
    await page.waitForSelector("tr.cmp-current");
    assert.equal(await page.textContent("#cmp-position"), "4,999 of 4,999");
    assert.equal(
      await page.$eval("tr.cmp-current", (tr) => tr.children[1].textContent),
      "Field 4998: a",
    );
  });

  test("VoIP calls: calls, call flow, streams, analysis, audio, filters", async () => {
    const voip = await startBackend(deps);
    try {
      await voip.request("open", { path: path.join(FIXTURES, "voip.pcap") }, { timeoutMs: 0 });
      const { page, problems, post } = await newPage(browser);
      const log = [];
      let played = 0;
      // A stand-in for VoipPanel (src/panels/voipPanel.ts).
      await page.exposeFunction("__toHost", async (raw) => {
        const msg = JSON.parse(raw);
        log.push(msg);
        const reply = (method, params, ok) =>
          voip.request(method, params, { timeoutMs: 0 }).then(ok, (err) =>
            post({
              type: "error",
              id: msg.id,
              message: err.message,
              unsupported: !!err.data?.unsupported,
            }),
          );
        if (msg.type === "ready") {
          await post({ type: "init", title: "VoIP Calls · voip.pcap" });
        } else if (msg.type === "list") {
          await reply("voip_calls", { heuristic: msg.heuristic }, (r) =>
            post({ type: "calls", ...r, heuristic: msg.heuristic }),
          );
        } else if (msg.type === "analyse") {
          await reply("rtp_stream", { stream: msg.stream }, (result) =>
            post({ type: "analysis", id: msg.id, result }),
          );
        } else if (msg.type === "play") {
          const name = `stream-${++played}.wav`;
          await reply("rtp_audio", { stream: msg.stream, dest: path.join(media, name) }, (r) =>
            post({ type: "audio", id: msg.id, uri: `${origin}/media/${name}`, ...r }),
          );
        } else if (msg.type === "playCall") {
          const name = `call-${++played}.wav`;
          await reply("call_audio", { streams: msg.streams, dest: path.join(media, name) }, (r) =>
            post({
              type: "callAudio",
              id: msg.id,
              call: msg.call,
              uri: `${origin}/media/${name}`,
              ...r,
            }),
          );
        }
      });
      await page.setContent(renderPanelHtml(origin, "voip.js", { media: true }), {
        waitUntil: "load",
      });
      pages.push(problems);
      const cells = (table) =>
        page.$$eval(`${table} tbody tr`, (trs) =>
          trs.map((tr) => [...tr.children].map((td) => td.textContent)),
        );
      const waitLog = async (type) => {
        for (let i = 0; i < 100 && !log.some((m) => m.type === type); i++) {
          await page.waitForTimeout(20);
        }
        return log.filter((m) => m.type === type).at(-1);
      };

      await page.waitForFunction(
        () => document.querySelectorAll("#voip-calls tbody tr").length === 2,
      );
      assert.equal(await page.textContent(".panel-title"), "VoIP Calls · voip.pcap");
      assert.match(await page.textContent(".status"), /^2 calls, 2 streams$/);
      assert.ok(
        await focusedMatches(page, "#voip-calls tr[aria-selected='true']"),
        "the selected call has the focus",
      );
      const [call, busy] = await cells("#voip-calls");
      assert.deepEqual(call.slice(1, 5), ["SIP", "alice@10.0.0.1", "bob@10.0.0.2", "Completed"]);
      assert.equal(call[6], "0:01", "answered for about a second");
      assert.deepEqual(busy.slice(4, 8), ["Rejected (486 Busy Here)", "", "", "0"]);
      assert.deepEqual(call.slice(9), ["4.23 (High)", ""], "MOS of the worst stream, no problems");

      // The selected call's details: timings, how it ended, quality.
      assert.equal(
        await page.textContent("#voip-call-facts"),
        "Rang after 0.050 s · answered after 1.000 s · lasted 0:01 · final response 200 OK · " +
          "ended by the caller (10.0.0.1)",
      );
      assert.match(
        await page.textContent("#voip-call-quality"),
        /^MOS 4\.23 \(High, R 85\.9\) for 10\.0\.0\.1:40000 → 10\.0\.0\.2:50000/,
      );
      assert.match(await page.textContent("#voip-call-details"), /No media problems found\./);
      assert.equal(await page.$("#voip-dtmf"), null, "no DTMF in this call");
      // The whole call: caller left, callee right, a waveform with a playhead; a click seeks.
      assert.ok(await page.$eval("#voip-ask", (b) => b.classList.contains("hidden")), "no AI");
      await page.click("#voip-play-call");
      await page.waitForFunction(() => {
        const a = /** @type {HTMLAudioElement} */ (document.querySelector("#voip-call-audio"));
        return a.readyState >= 1 && a.duration > 0;
      });
      assert.ok(Math.abs((await page.$eval("#voip-call-audio", (a) => a.duration)) - 1) < 0.01);
      assert.equal(
        await page.textContent("#voip-call-audio-note"),
        "G.711 µ-law, 1.0 s, caller left, callee right",
      );
      assert.equal((await page.$$("#voip-waveform path.wave")).length, 2);
      assert.match(
        await page.getAttribute("#voip-waveform svg", "aria-label"),
        /^Waveform: Caller alice@10\.0\.0\.1, Callee bob@10\.0\.0\.2\./,
      );
      const playCallMsg = await waitLog("playCall");
      assert.deepEqual(playCallMsg.streams.map((st) => [st.srcPort, st.channel]).sort(), [
        [40000, 0],
        [50000, 1],
      ]);
      await page.evaluate(() =>
        /** @type {HTMLAudioElement} */ (document.querySelector("#voip-call-audio")).pause(),
      );
      const box = await page.$eval("#voip-waveform", (w) => {
        const r = w.getBoundingClientRect();
        return { x: r.x, y: r.y, width: r.width, height: r.height };
      });
      await page.mouse.click(box.x + box.width * 0.75, box.y + box.height / 2);
      const seeked = await page.$eval("#voip-call-audio", (a) => a.currentTime);
      assert.ok(Math.abs(seeked - 0.75) < 0.05, `seeked to ${seeked}`);
      await page.waitForFunction(
        () =>
          Math.abs(
            parseFloat(
              document.querySelector("#voip-waveform .playhead")?.getAttribute("x1") ?? "0",
            ) - 75,
          ) < 5,
      );
      await page.click("#voip-save-call-audio");
      assert.equal((await waitLog("saveCallAudio")).streams.length, 2);
      await page.click("#voip-save-call");
      assert.deepEqual((await waitLog("saveCall")).call.id, 0);
      assert.match(
        (await waitLog("saveCall")).call.filter,
        /^sip\.Call-ID == "call-1@10\.0\.0\.1"/,
      );

      // The first call is selected: its flow (7 SIP messages + 2 RTP streams) and its streams.
      assert.equal((await page.$$("#voip-flow .flow-row")).length, 9);
      assert.equal((await page.$$("#voip-flow .flow-row.voip-rtp")).length, 2);
      assert.deepEqual(
        await page.$$eval("#voip-flow .voip-node", (n) => n.map((t) => t.textContent)),
        ["10.0.0.1", "10.0.0.2"],
      );
      // A stream's label runs on to the panel's edge, whole (it was cut at
      // the second column: "1 lost (2.0").
      assert.deepEqual(
        await page.$$eval("#voip-flow .flow-row.voip-rtp text.flow-label", (t) =>
          t.map((l) => l.textContent),
        ),
        ["RTP g711U · 50 packets", "RTP g711U · 49 packets · 1 lost (2.0%)"],
      );
      assert.equal((await page.$$("#voip-streams tbody tr.linked")).length, 2);
      await page.click("#voip-flow .flow-row >> nth=0");
      assert.deepEqual(await waitLog("goto"), { type: "goto", frame: 1 });
      await page.click("#voip-filter-call");
      assert.match(
        (await waitLog("filter")).expr,
        /^sip\.Call-ID == "call-1@10\.0\.0\.1" \|\| \(rtp\.ssrc/,
      );

      // An RTP row of the flow selects its stream.
      const streams = await cells("#voip-streams");
      const alice = streams.findIndex((r) => r[0] === "10.0.0.1:40000");
      assert.deepEqual(streams[alice].slice(3, 6), ["g711U", "49", "1 (2.0%)"]);
      assert.deepEqual(streams[alice].slice(9), ["", "4.23 (High)", "", "⚠"]);
      assert.ok(await page.$eval("#voip-analyse", (b) => b.disabled), "no stream selected yet");
      await page.click("#voip-flow .flow-row.voip-rtp:has-text('1 lost')");
      await page.waitForSelector(`#voip-streams tbody tr:nth-child(${alice + 1}).selected`);
      assert.equal(await page.textContent("#voip-rtcp"), "No RTCP reports about this stream.");

      await page.click("#voip-analyse");
      await page.waitForSelector("#voip-summary");
      const summary = await page.textContent("#voip-summary");
      assert.match(summary, /^49 of 50 packets · 1 lost \(2\.0%\) · max delta 42\.3\d\d ms/);
      assert.ok(await page.$("#voip-analysis .chart path.series-line"), "the jitter line");
      assert.equal((await page.$$("#voip-analysis circle.dot.retrans")).length, 1);
      assert.deepEqual(
        await page.$$eval("#voip-problems li", (li) => li.map((l) => l.textContent)),
        ["Packet 48: 1 packet lost before seq 1021"],
      );
      await page.click("#voip-problems button");
      assert.equal((await waitLog("goto")).frame, 48);

      // Play: the backend writes a WAV into the panel's folder; the <audio> element loads it.
      await page.click("#voip-play");
      await page.waitForFunction(() => {
        const a = document.querySelector("#voip-audio");
        return a && !a.classList.contains("hidden") && a.readyState >= 1;
      });
      assert.ok(Math.abs((await page.$eval("#voip-audio", (a) => a.duration)) - 1) < 0.01);
      assert.equal(
        await page.textContent("#voip-audio-note"),
        "G.711 µ-law, 1.0 s, 0.02 s of silence for lost packets",
      );

      await page.click("#voip-save");
      assert.equal((await waitLog("save")).format, "wav");
      await page.click("#voip-filter-stream");
      assert.match(
        log.filter((m) => m.type === "filter").at(-1).expr,
        /^rtp\.ssrc == 0x11111111 && ip\.src == 10\.0\.0\.1/,
      );

      // The rejected call: no media; keyboard selection.
      await page.focus("#voip-calls tbody tr >> nth=0");
      await page.keyboard.press("ArrowDown");
      await page.keyboard.press("Enter");
      await page.waitForFunction(
        () => document.querySelectorAll("#voip-flow .flow-row").length === 4,
      );
      assert.equal((await page.$$("#voip-streams tbody tr.linked")).length, 0);
      assert.match(
        await page.textContent("#voip-call-facts"),
        /^Not answered · final response 486 Busy Here · ended by the callee \(10\.0\.0\.2\)$/,
      );
      assert.match(await page.textContent("#voip-call-details"), /Not answered: no media expected/);

      // Row menus: the toolbar's actions that can act now, then Copy ›.
      await page.click("#voip-calls tbody tr >> nth=0", { button: "right" });
      await page.waitForSelector("#context-menu:not(.hidden)");
      const callMenu = await menuLabels(page);
      assert.deepEqual(callMenu.slice(0, 2), ["Filter Call", "Save Call…"]);
      assert.equal(callMenu.at(-1), "Copy");
      await pickMenu(page, "Filter Call");
      assert.equal((await lastOfType(log, "filter")).type, "filter");
      await page.click("#voip-streams tbody tr >> nth=0", { button: "right" });
      assert.deepEqual((await menuLabels(page)).slice(0, 2), ["Analyse", "Play"]);
      await pickMenu(page, "Copy", "Row");
      assert.match((await lastOfType(log, "copy")).text, /^10\.0\.0\.1:40000\t/);

      await page.check("#voip-heuristic");
      assert.equal(
        (await waitLog("list")) && log.filter((m) => m.type === "list").at(-1).heuristic,
        true,
      );
      await page.screenshot({
        path: process.env.PCAP_SCREENSHOTS ? `${process.env.PCAP_SCREENSHOTS}/voip.png` : undefined,
      });
    } finally {
      await voip.dispose();
    }
  });

  test("VoIP call details: DTMF digits and media problems link to their packets", async () => {
    const voip = await startBackend(deps);
    try {
      await voip.request(
        "open",
        { path: path.join(FIXTURES, "voip-calls.pcap") },
        { timeoutMs: 0 },
      );
      const { page, problems, post } = await newPage(browser);
      const log = [];
      await page.exposeFunction("__toHost", async (raw) => {
        const msg = JSON.parse(raw);
        log.push(msg);
        if (msg.type === "ready") {
          await post({ type: "init", title: "VoIP Calls · voip-calls.pcap", ai: true });
        } else if (msg.type === "list") {
          const r = await voip.request("voip_calls", { heuristic: false }, { timeoutMs: 0 });
          await post({ type: "calls", ...r, heuristic: false });
        }
      });
      await page.setContent(renderPanelHtml(origin, "voip.js", { media: true }), {
        waitUntil: "load",
      });
      pages.push(problems);
      await page.waitForFunction(
        () => document.querySelectorAll("#voip-calls tbody tr").length === 5,
      );
      const calls = await page.$$eval("#voip-calls tbody tr", (trs) =>
        trs.map((tr) => [...tr.children].slice(9).map((td) => td.textContent)),
      );
      assert.deepEqual(calls, [
        ["4.40 (Best)", ""],
        ["4.40 (Best)", "⚠ 4"],
        ["", "⚠ 1"],
        ["", ""],
        ["", ""],
      ]);

      // Call 1: DTMF from both sides, the callee hung up with a Q.850 cause.
      assert.match(
        await page.textContent("#voip-call-facts"),
        / · ended by the callee \(10\.0\.1\.2\) · Reason: Q\.850 cause 16: Normal call clearing$/,
      );
      assert.equal(await page.textContent("#voip-call-details h3"), "DTMF: 4 7 #");
      assert.deepEqual(await page.$$eval("#voip-dtmf li", (li) => li.map((l) => l.textContent)), [
        "Packet 46: 4 · RFC 4733 from 10.0.1.1, 80 ms",
        "Packet 85: 7 · SIP INFO from 10.0.1.2, 250 ms",
        "Packet 128: # · RFC 4733 from 10.0.1.1, 80 ms",
      ]);
      await page.click("#voip-dtmf button >> nth=1");
      assert.deepEqual(log.at(-1), { type: "goto", frame: 85 });
      const streamDtmf = await page.$$eval("#voip-streams tbody tr", (trs) =>
        trs.map((tr) => tr.children[11].textContent),
      );
      assert.ok(streamDtmf.includes("4 #"), "the caller's stream lists its RFC 4733 digits");

      // Call 2: four media problems, each a link to its packet.
      await page.click("#voip-calls tbody tr >> nth=1");
      await page.waitForSelector("#voip-call-problems");
      const listed = await page.$$eval("#voip-call-problems li", (li) =>
        li.map((l) => l.textContent),
      );
      assert.equal(listed.length, 4);
      assert.match(listed[0], /^Packet \d+: One-way audio: only the caller sends RTP/);
      assert.match(listed[1], /sends PCMA \(8\), but the SDP answer agreed on PCMU \(0\)$/);
      assert.match(listed[2], /changed SSRC from 0x33333333 to 0x44444444/);
      assert.equal(
        listed[3],
        "Packet 225: No RTP from 10.0.1.3:34000 for 1.52 s before packet 225",
      );
      await page.click("#voip-call-problems li >> nth=3 >> button");
      assert.deepEqual(log.at(-1), { type: "goto", frame: 225 });

      // Call 3: answered, no RTP; no quality to show.
      await page.click("#voip-calls tbody tr >> nth=2");
      await page.waitForFunction(() =>
        document.querySelector("#voip-call-problems")?.textContent?.includes("No RTP after"),
      );
      assert.equal(await page.textContent("#voip-call-quality"), "No media to rate.");

      // Ask Copilot (AI help available) sends the selected call, by index.
      await page.click("#voip-ask");
      assert.deepEqual(log.at(-1), { type: "askCopilot", call: 2 });

      // Registrations: one row per REGISTER transaction; a row goes to its last packet.
      const regs = await page.$$eval("#voip-registrations tbody tr", (trs) =>
        trs.map((tr) => [...tr.children].map((td) => td.textContent)),
      );
      assert.deepEqual(
        regs.map((r) => r.slice(1)),
        [
          [
            "dave@example.test",
            "10.0.1.1",
            "10.0.1.100",
            "Registered (1 challenge)",
            "200 OK",
            "3600",
          ],
          ["frank@example.test", "10.0.1.3", "10.0.1.100", "Failed", "403 Forbidden", "3600"],
          ["grace@example.test", "10.0.1.4", "10.0.1.100", "Unregistered", "200 OK", "0"],
        ],
      );
      await page.click("#voip-registrations tbody tr >> nth=1");
      assert.deepEqual(log.at(-1), { type: "goto", frame: 287 });
    } finally {
      await voip.dispose();
    }
  });

  test("VoIP calls over H.323, MGCP and IAX2: their flows, media and details", async () => {
    const voip = await startBackend(deps);
    try {
      await voip.request(
        "open",
        { path: path.join(FIXTURES, "voip-other.pcap") },
        { timeoutMs: 0 },
      );
      const { page, problems, post } = await newPage(browser);
      await page.exposeFunction("__toHost", async (raw) => {
        const msg = JSON.parse(raw);
        if (msg.type === "ready") {
          await post({ type: "init", title: "VoIP Calls · voip-other.pcap" });
        } else if (msg.type === "list") {
          const r = await voip.request("voip_calls", { heuristic: false }, { timeoutMs: 0 });
          await post({ type: "calls", ...r, heuristic: false });
        }
      });
      await page.setContent(renderPanelHtml(origin, "voip.js", { media: true }), {
        waitUntil: "load",
      });
      pages.push(problems);
      // tshark 5.0 decodes no H.225.0 over TPKT: no H.323 call (the first three).
      const h323 = tsharkMatches("voip-other.pcap", "h225") > 0;
      const first = h323 ? 3 : 0;
      await page.waitForFunction(
        (n) => document.querySelectorAll("#voip-calls tbody tr").length === n,
        first + 4,
      );
      assert.equal(
        await page.textContent(".status"),
        h323 ? "7 calls, 7 streams" : "4 calls, 4 streams",
      );
      const calls = await page.$$eval("#voip-calls tbody tr", (trs) =>
        trs.map((tr) => [...tr.children].slice(1, 5).map((td) => td.textContent)),
      );
      const h323Calls = [
        ["H.323", "alan <1001>", "2002", "Completed"],
        ["H.323", "carl <3003>", "betty <2002>", "Completed"],
        ["H.323", "alan <1001>", "2002", "Rejected (User busy)"],
      ];
      assert.deepEqual(calls, [
        ...(h323 ? h323Calls : []),
        ["IAX2", "Mike <3001>", "4001@default", "Completed"],
        ["IAX2", "3002", "9999", "Rejected (No such context/extension)"],
        ["MGCP", "aaln/1@gw1.example.net", "aaln/1@gw2.example.net", "Completed"],
        [
          "MGCP",
          "aaln/1@gw2.example.net",
          "aaln/1@gw1.example.net",
          "Rejected (401 Phone off hook)",
        ],
      ]);
      if (h323) {
        // The H.323 call: H.245 inside H.225 messages, an H.245 DTMF digit.
        assert.equal((await page.$$("#voip-flow .flow-row.voip-rtp")).length, 2);
        assert.equal(await page.textContent("#voip-call-details h3"), "DTMF: 5");
      }

      // The IAX2 call: its voice frames are streams of their own.
      await page.click(`#voip-calls tbody tr >> nth=${first}`);
      await page.waitForFunction(
        () => document.querySelectorAll("#voip-flow .flow-row.voip-rtp").length === 2,
      );
      assert.deepEqual(
        await page.$$eval("#voip-flow .flow-row.voip-rtp text.flow-label", (t) =>
          t.map((l) => l.textContent),
        ),
        ["IAX2 voice g711U · 50 packets", "IAX2 voice g711U · 50 packets"],
      );
      const linked = await page.$$eval("#voip-streams tbody tr.linked", (trs) =>
        trs.map((tr) => tr.children[2].textContent),
      );
      assert.deepEqual(linked, ["IAX2", "IAX2"], "no SSRC");
      assert.match(
        await page.textContent("#voip-call-facts"),
        /ended by the callee \(10\.0\.3\.1\)/,
      );

      // The MGCP call: the digits dialled before it, the agent between the gateways.
      await page.click(`#voip-calls tbody tr >> nth=${first + 2}`);
      await page.waitForFunction(() =>
        document.querySelector("#voip-call-facts")?.textContent?.startsWith("Dialled 2002"),
      );
      assert.deepEqual(
        await page.$$eval("#voip-flow .voip-node", (n) => n.map((t) => t.textContent)),
        ["10.0.4.11", "10.0.4.1", "10.0.4.12"],
      );
    } finally {
      await voip.dispose();
    }
  });

  test("credentials: who logged in, by protocol, go to packet and filter", async () => {
    const creds = await startBackend(deps);
    try {
      await creds.request(
        "open",
        { path: path.join(FIXTURES, "credentials.pcap") },
        { timeoutMs: 0 },
      );
      const { page, log } = await openGraphPanel("stats.js", async (msg, reply) => {
        // A stand-in for StatsPanel (src/panels/statsPanel.ts) on its own capture.
        if (msg.type === "ready") {
          await reply({ type: "init", kind: "credentials", title: "Credentials", filter: "" });
        } else if (msg.type === "query") {
          const table = await creds.request("stats", { kind: "credentials" }, { timeoutMs: 0 });
          await reply({ type: "result", id: msg.id, table });
        }
      });
      await waitRows(page, 4);
      assert.deepEqual(
        (await rows(page)).map((r) => r.slice(1, 3)),
        [
          ["HTTP basic auth", "alice"],
          ["FTP", "bob"],
          ["POP3", "carol"],
          ["IMAP", "dave"],
        ],
      );
      await page.click("table.stats tbody tr:has-text('bob')");
      await page.click("button:has-text('Go to Packet')");
      await page.click("button:has-text('Prepare as Filter')");
      for (let i = 0; i < 50 && !log.some((m) => m.type === "filter"); i++) {
        await page.waitForTimeout(20);
      }
      const frame = Number((await rows(page))[1][0]);
      assert.deepEqual(
        log.find((m) => m.type === "goto"),
        { type: "goto", frame },
      );
      assert.deepEqual(
        log.find((m) => m.type === "filter"),
        {
          type: "filter",
          expr: `frame.number == ${frame}`,
          apply: false,
        },
      );
    } finally {
      await creds.dispose();
    }
  });

  test("session tables: HTTP requests with their responses, body, new windows; DNS and TLS", async () => {
    const sessions = await startBackend(deps);
    try {
      await sessions.request(
        "open",
        { path: path.join(FIXTURES, "sessions.pcap") },
        { timeoutMs: 0 },
      );
      /** @param {string} kind @param {string} title */
      const open = (kind, title) =>
        openGraphPanel("stats.js", async (msg, reply) => {
          // A stand-in for StatsPanel (src/panels/statsPanel.ts) on its own capture.
          if (msg.type === "ready") {
            await reply({ type: "init", kind, title, filter: "" });
          } else if (msg.type === "query") {
            const table = await sessions.request("stats", { kind }, { timeoutMs: 0 });
            await reply({ type: "result", id: msg.id, table });
          }
        });
      const { page, log } = await open("http_requests", "HTTP Requests");
      await waitRows(page, 7);
      assert.equal(await page.textContent(".status"), "7 requests · 1 without a response");
      assert.deepEqual(
        (await rows(page)).map((r) => [r[4], r[7], r[11]]),
        [
          ["GET", "200", "30"],
          ["GET", "200", "12"],
          ["POST", "500", "250"],
          ["GET", "404", "5"],
          ["GET", "", ""],
          ["GET", "200", "20"], // (two pipelined requests, answered in one packet)
          ["GET", "404", "20"],
        ],
      );
      await page.click("table.stats tbody tr >> nth=1");
      await page.click("button:has-text('Show Response Body')");
      assert.deepEqual(
        log.findLast((m) => m.type === "httpBody"),
        {
          type: "httpBody",
          frame: 10,
          label: "GET www.example.com/logo.png",
        },
      );
      await page.click("table.stats tbody tr >> nth=1 >> td >> nth=0", { button: "right" });
      assert.deepEqual(await menuLabels(page), [
        "Apply as Filter",
        "Prepare as Filter",
        "Go to Packet 8",
        "Show Request and Response",
        "Show Response Body",
        "Show Request in New Window",
        "Show Response in New Window",
        "Copy",
      ]);
      await pickMenu(page, "Show Response in New Window");
      assert.deepEqual(
        log.findLast((m) => m.type === "packetWindow"),
        {
          type: "packetWindow",
          frame: 10,
        },
      );
      // A request without a response has no body to show.
      await page.click("table.stats tbody tr >> nth=4");
      assert.ok(await page.isDisabled("button:has-text('Show Response Body')"));

      // Show Request and Response: the row's packets and which message of
      // each (the pipelined second request and its answer share packets).
      await page.click("table.stats tbody tr >> nth=6");
      await page.click("#show-exchange");
      assert.deepEqual(
        log.findLast((m) => m.type === "httpExchange"),
        {
          type: "httpExchange",
          request: 59,
          requestIndex: 1,
          response: 61,
          responseIndex: 1,
          label: "GET pipe.example.com/b.txt",
        },
      );
      await page.click("table.stats tbody tr >> nth=2");
      await page.click("#show-exchange");
      const post = log.findLast((m) => m.type === "httpExchange");
      assert.deepEqual([post.request, post.response], [12, 14]);
      // The HTTP Exchange panel, with the backend's answer (a stand-in for HttpPanel).
      const exchange = await openGraphPanel("http.js", async (msg, reply) => {
        if (msg.type === "ready") {
          const { request, requestIndex, response, responseIndex, label } = post;
          const answer = await sessions.request(
            "http_exchange",
            { request, requestIndex, response, responseIndex },
            { timeoutMs: 0 },
          );
          await reply({ type: "show", label, ...answer });
        }
      });
      const xp = exchange.page;
      await xp.waitForSelector(".http-side >> nth=1");
      assert.equal(
        await xp.textContent(".panel-title"),
        "HTTP Exchange: POST www.example.com/api/items",
      );
      assert.deepEqual(await xp.$$eval(".http-line", (els) => els.map((e) => e.textContent)), [
        "POST /api/items HTTP/1.1",
        "HTTP/1.1 500 Internal Server Error",
      ]);
      const requestHeaders = await xp.$$eval(
        ".http-side:first-of-type .http-headers tbody tr",
        (trs) => trs.map((tr) => [...tr.children].map((td) => td.textContent)),
      );
      assert.ok(requestHeaders.some(([n, v]) => n === "Host" && v === "www.example.com"));
      // The response's JSON body, pretty-printed: keys and strings coloured, as text.
      const code = ".http-side:last-of-type .http-code";
      assert.equal(await xp.textContent(code), '{\n  "error": "boom"\n}');
      assert.deepEqual(
        await xp.$$eval(`${code} span`, (els) => els.map((e) => [e.className, e.textContent])),
        [
          ["tok-key", '"error"'],
          ["tok-string", '"boom"'],
        ],
      );
      assert.equal(
        await xp.inputValue(".http-side:last-of-type select"),
        "pretty",
        "a JSON body starts pretty",
      );
      await xp.selectOption(".http-side:last-of-type select", "text");
      assert.equal(await xp.textContent(code), '{"error":"boom"}');
      await xp.selectOption(".http-side:last-of-type select", "hexdump");
      assert.match(await xp.textContent(code), /^00000000 {2}7b 22 65 72/);
      await xp.click(".http-side:last-of-type .http-body button:has-text('Copy')");
      assert.match(exchange.log.findLast((m) => m.type === "copy").text, /^00000000 {2}7b 22/);
      await xp.click(".http-side:last-of-type button:has-text('Save…')");
      const save = exchange.log.findLast((m) => m.type === "save");
      assert.equal(save.which, "response");
      assert.equal(Buffer.from(save.base64, "base64").toString(), '{"error":"boom"}');
      await xp.click(".http-side:last-of-type button:has-text('Show Packet Bytes')");
      assert.deepEqual(exchange.log.at(-1), { type: "bytes", which: "response" });
      await xp.click(".http-side:last-of-type h2 button");
      assert.deepEqual(exchange.log.at(-1), { type: "goto", frame: 14 });
      // An image body is shown as one; an unanswered request says so.
      await exchange.post({
        type: "show",
        label: "GET www.example.com/logo.png",
        ...(await sessions.request(
          "http_exchange",
          { request: 8, response: 10 },
          { timeoutMs: 0 },
        )),
      });
      await xp.waitForSelector(".http-side:last-of-type img.http-image");
      assert.match(await xp.getAttribute("img.http-image", "src"), /^data:image\/png;base64,iVBOR/);
      await exchange.post({
        type: "show",
        label: "GET api.example.net/slow",
        ...(await sessions.request("http_exchange", { request: 26 }, { timeoutMs: 0 })),
      });
      await xp.waitForSelector("text=Nothing in the capture answers this request.");
      assert.match(await xp.textContent(".status"), /no response in the capture/);

      const dns = await open("dns_queries", "DNS Queries");
      await waitRows(dns.page, 5);
      assert.equal(
        await dns.page.textContent(".status"),
        "5 queries · 1 without a response · 1 failed",
      );
      const tls = await open("tls_servers", "TLS Servers");
      await waitRows(tls.page, 2);
      assert.equal(
        await tls.page.textContent(".status"),
        "2 servers · 3 connections · 1 handshake without a server hello · 1 server with a certificate problem",
      );
      assert.equal((await rows(tls.page))[0][1], "api.example.com");
      // Its certificate (TLS 1.2 sends it in the clear): expired when captured.
      assert.deepEqual((await rows(tls.page))[0].slice(8, 12), [
        "api.example.com",
        "PCAP Lens Test CA",
        "2021-01-01",
        "Expired 2021-01-01",
      ]);
    } finally {
      await sessions.dispose();
    }
  });

  test("statistics busy bar: shown while tshark runs, filled as it reports, gone with the result", async () => {
    /** @type {(msg: any) => Promise<void>} */
    let answer = async () => undefined;
    const { page, log } = await openGraphPanel("stats.js", async (msg, reply) => {
      if (msg.type === "ready") {
        await reply({ type: "init", kind: "expert", title: "Expert Information", filter: "" });
      } else if (msg.type === "query") {
        answer = async (m) => reply({ id: msg.id, ...m });
      }
    });
    await page.waitForSelector(".panel-busy.indeterminate:not(.hidden)");
    assert.equal(await page.textContent(".status"), "Running tshark…");
    assert.ok(await page.isVisible("#stats-stop"), "Stop is offered while tshark runs");
    assert.equal(await page.getAttribute(".panel-busy", "aria-valuenow"), null);
    await answer({ type: "progress", fraction: 0.42 });
    await page.waitForSelector(".panel-busy:not(.indeterminate)[aria-valuenow='42']");
    assert.equal(await page.textContent(".status"), "Running tshark… 42%");
    await answer({
      type: "result",
      table: {
        kind: "expert",
        title: "Expert Information",
        columns: [
          { id: "severity", label: "Severity", numeric: false },
          { id: "summary", label: "Summary", numeric: false },
          { id: "group", label: "Group", numeric: false },
          { id: "protocol", label: "Protocol", numeric: false },
          { id: "count", label: "Count", numeric: true },
        ],
        rows: [{ cells: ["Warning", "Duplicate ACK", "Sequence", "TCP", 1], frame: 4 }],
      },
    });
    await page.waitForSelector(".panel-busy.hidden", { state: "attached" });
    assert.ok(await page.isHidden("#stats-stop"), "no Stop once the result is in");

    // Stop: the run is cancelled, the status says so and the table stays.
    await page.click(".toolbar button:has-text('Refresh')");
    await page.waitForSelector("#stats-stop:not(.hidden)");
    const running = await lastOfType(log, "query");
    await page.focus("#stats-stop");
    await page.keyboard.press("Enter");
    assert.deepEqual(await lastMessage(log, (m) => m.type === "cancel"), {
      type: "cancel",
      id: running.id,
    });
    await answer({ type: "error", message: "Request cancelled", cancelled: true });
    await page.waitForSelector("#stats-stop.hidden", { state: "attached" });
    assert.equal(
      await page.textContent(".status"),
      "Stopped. The table below is from the run before.",
    );
    assert.equal(await page.$$eval("table.stats tbody tr", (trs) => trs.length), 1);
    assert.ok(
      await focusedMatches(page, "table.stats"),
      "the focus left the hidden Stop button for the table",
    );
    // The leftmost button is the primary one, as in every other table.
    assert.deepEqual(
      (
        await page.$$eval(".toolbar:not([role]) button", (bs) => bs.map((b) => b.textContent))
      ).slice(0, 3),
      ["Apply as Filter", "Prepare as Filter", "Go to Packet"],
    );
  });

  test("VoIP calls: Stop while the calls are read", async () => {
    const { page, log, post } = await openGraphPanel("voip.js", async (msg, reply) => {
      // A stand-in for VoipPanel that never answers "list" by itself.
      if (msg.type === "ready") {
        await reply({ type: "init", title: "VoIP Calls · big.pcap" });
      }
    });
    await page.waitForSelector("#voip-stop:not(.hidden)");
    assert.equal(await page.textContent(".status"), "Reading calls and media streams…");
    await page.focus("#voip-stop");
    await page.keyboard.press("Enter");
    await lastOfType(log, "stopList");
    // (VoipPanel cancels the request; its error comes back cancelled.)
    await post({ type: "error", message: "Request cancelled", cancelled: true });
    await page.waitForSelector("#voip-stop.hidden", { state: "attached" });
    assert.equal(await page.textContent(".status"), "Stopped.");
    assert.ok(await focusedMatches(page, "#voip-refresh"), "the focus went to Refresh");
    // Refresh reads them again, and the answer hides Stop.
    await page.click("#voip-refresh");
    await page.waitForSelector("#voip-stop:not(.hidden)");
    await post({ type: "calls", calls: [], streams: [], registrations: [], heuristic: false });
    await page.waitForSelector("#voip-stop.hidden", { state: "attached" });
    assert.match(await page.textContent(".status"), /^0 calls, 0 streams$/);
  });

  test("a long table draws only the rows on screen: scrolling, selecting, sorting, copying", async () => {
    // 50,000 DNS queries (a capture can hold 300k): drawing every row never
    // finished. A stand-in for StatsPanel with a made-up table.
    const n = 50000;
    const table = {
      kind: "dns_queries",
      title: "DNS Queries",
      columns: [
        { id: "frame", label: "No.", numeric: true },
        { id: "name", label: "Name", numeric: false },
        { id: "ms", label: "Response Time (ms)", numeric: true },
      ],
      rows: Array.from({ length: n }, (_, i) => ({
        cells: [i + 1, `host${i}.example.com`, i % 97],
        frame: i + 1,
        filter: `frame.number == ${i + 1}`,
      })),
      summary: { queries: n + 10000, unanswered: 0, failed: 0 },
      more: 10000,
    };
    const { page, log } = await openGraphPanel("stats.js", async (msg, reply) => {
      if (msg.type === "ready") {
        await reply({ type: "init", kind: "dns_queries", title: "DNS Queries", filter: "" });
      } else if (msg.type === "query") {
        await reply({ type: "result", id: msg.id, table });
      }
    });
    await page.waitForSelector("table.stats.virtual tbody tr[aria-rowindex]");
    const drawn = () =>
      page.$$eval("table.stats tbody tr:not(.spacer)", (trs) =>
        trs.map((tr) => [Number(tr.getAttribute("aria-rowindex")), tr.children[0].textContent]),
      );
    let rowsNow = await drawn();
    assert.ok(rowsNow.length > 10 && rowsNow.length < 300, `${rowsNow.length} rows drawn`);
    assert.deepEqual(rowsNow[0], [2, "1"]);
    assert.equal(await page.getAttribute("table.stats", "aria-rowcount"), String(n + 1));
    // Narrower than the sized columns: the text column keeps its room (the
    // table scrolls sideways) instead of being squeezed to nothing.
    const size = page.viewportSize();
    await page.setViewportSize({ width: 200, height: size?.height ?? 600 });
    const nameWidth = await page.$eval("table.stats th:nth-child(2)", (th) => th.clientWidth);
    const charWidth = await page.$eval("table.stats td", (td) => {
      const probe = document.createElement("span");
      probe.textContent = "0".repeat(10);
      td.append(probe);
      const w = probe.getBoundingClientRect().width / 10;
      probe.remove();
      return w;
    });
    assert.ok(nameWidth >= 20 * charWidth, `Name column ${nameWidth}px wide`);
    if (size) {
      await page.setViewportSize(size);
    }
    assert.match(
      await page.textContent(".status"),
      /^60,000 queries · the first 50,000 listed \(10,000 more: limit to a display filter/,
    );
    // Halfway down: those rows are drawn, spacers stand for the rest. The
    // results scroll on their own: the title and the buttons stay in view.
    const toolbarTop = () => page.$eval(".toolbar", (t) => t.getBoundingClientRect().top);
    const before = await toolbarTop();
    await page.$eval(".results", (r) => (r.scrollTop = r.scrollHeight / 2));
    await page.waitForFunction(() => {
      const tr = document.querySelector("table.stats tbody tr:not(.spacer)");
      return tr && Number(tr.getAttribute("aria-rowindex")) > 20000;
    });
    rowsNow = await drawn();
    const [index, frame] = rowsNow[Math.floor(rowsNow.length / 2)];
    assert.equal(Number(frame.replace(/,/g, "")), index - 1, "row N is the query of frame N");
    const box = await page.locator(`tr[aria-rowindex="${index}"]`).boundingBox();
    assert.ok(box && box.y > 0 && box.y < 800, "drawn where the results are scrolled to");
    assert.equal(await toolbarTop(), before, "the toolbar stayed where it was");
    await page.dblclick(`tr[aria-rowindex="${index}"]`);
    await expectLast(log, { type: "goto", frame: index - 1 });
    assert.equal(await page.getAttribute(`tr[aria-rowindex="${index}"]`, "class"), "selected");
    // The keys move the selection (the grid's active row), drawing rows not
    // drawn yet; Enter does what a double-click does.
    assert.equal(await page.evaluate(() => document.activeElement?.matches("table.stats")), true);
    const active = () =>
      page.$eval("table.stats", (t) => {
        const tr = document.getElementById(t.getAttribute("aria-activedescendant") || "");
        return tr && [Number(tr.getAttribute("aria-rowindex")), tr.getAttribute("aria-selected")];
      });
    await page.keyboard.press("ArrowDown");
    assert.deepEqual(await active(), [index + 1, "true"]);
    await page.keyboard.press("End");
    assert.deepEqual(await active(), [n + 1, "true"]);
    await page.keyboard.press("Enter");
    await expectLast(log, { type: "goto", frame: n });
    await page.keyboard.press("PageUp");
    const [afterPage] = /** @type {[number, string]} */ (await active());
    assert.ok(afterPage < n + 1 && afterPage > n - 100, `PageUp went to row ${afterPage}`);
    await page.keyboard.press("Home");
    assert.deepEqual(await active(), [2, "true"]);
    assert.equal(await page.$eval(".results", (r) => r.scrollTop), 0);
    // Sorting sorts every row; the top shows the new first. A header sorts
    // from the keyboard too, and keeps the focus.
    await page.focus("th:has-text('Response Time')");
    await page.keyboard.press("Enter");
    assert.equal(
      await page.evaluate(() => document.activeElement?.textContent),
      "Response Time (ms)",
    );
    await page.$eval(".results", (r) => (r.scrollTop = 0));
    await page.waitForFunction(
      () =>
        document.querySelector("table.stats tbody tr:not(.spacer)")?.children[2].textContent ===
        "96",
    );
    // Copy as CSV: every row, not the ones drawn.
    await page.click("button:has-text('Copy as CSV')");
    const csv = log
      .findLast((m) => m.type === "copy")
      .text.trim()
      .split("\n");
    assert.equal(csv.length, n + 1);
    // Ctrl+F goes to the text filter; a filter over every row, not the drawn ones.
    await page.click("table.stats tbody tr:not(.spacer) >> nth=0");
    await page.keyboard.press("Control+f");
    assert.equal(await page.evaluate(() => document.activeElement?.id), "stats-search");
    await page.keyboard.type("host4999.");
    await page.waitForFunction(() => !document.querySelector("table.stats.virtual"));
    assert.deepEqual(
      await page.$$eval("table.stats tbody tr", (trs) =>
        trs.map((tr) => tr.children[1].textContent),
      ),
      ["host4999.example.com"],
    );
    assert.match(await page.textContent(".status"), / · 1 shown \(filter “host4999\.”\)$/);
  });

  test("sequence check: name the fields, Check, streams with their problems, a refused field", async () => {
    const gtp = await startBackend(deps);
    try {
      await gtp.request("open", { path: path.join(FIXTURES, "sequences.pcap") }, { timeoutMs: 0 });
      const { page, log, post } = await openGraphPanel("stats.js", async (msg, reply) => {
        // A stand-in for StatsPanel: no fields chosen yet.
        if (msg.type === "ready") {
          await reply({ type: "init", kind: "sequences", title: "Sequence Check", filter: "" });
        } else if (msg.type === "query") {
          const params = { kind: "sequences", ...msg.params.sequence };
          gtp.request("stats", params, { timeoutMs: 0 }).then(
            (table) => reply({ type: "result", id: msg.id, table }),
            (err) =>
              reply({ type: "error", id: msg.id, message: err.message, field: err.data?.field }),
          );
        }
      });
      // Nothing runs until the sequence field is named.
      await page.waitForSelector("#seq-field");
      assert.match(await page.textContent(".status"), /^Name the field that numbers/);
      assert.equal(log.filter((m) => m.type === "query").length, 0);
      await page.fill("#seq-key", "gtp.teid");
      await page.click("#seq-run");
      assert.equal(await page.textContent(".status"), "Name the field that numbers the messages.");
      await page.fill("#seq-field", "gtp.seq_number");
      await page.selectOption("#seq-wrap", String(2 ** 16));
      await page.fill("#seq-reorder", "2");
      await page.press("#seq-field", "Enter");
      await waitRows(page, 9);
      assert.deepEqual(log.findLast((m) => m.type === "query").params.sequence, {
        key: ["gtp.teid"],
        seq: "gtp.seq_number",
        wrap: 65536,
        reorder: 2,
      });
      assert.equal(
        await page.textContent(".status"),
        "4 streams · 28 messages · 2 with problems · 2 missing · 1 duplicate · 1 late · 1 restart",
      );
      const table = await rows(page);
      assert.deepEqual(table[0], [
        "0x00000200",
        "9",
        "1",
        "10",
        "2",
        "1",
        "1",
        "0",
        "2 missing, 1 duplicate, 1 late",
      ]);
      assert.deepEqual(
        table.slice(1, 5).map((r) => r[0]),
        ["Missing 4\u20135 (2)", "Reordered: 8 arrived late", "Late 8", "Duplicate 9"],
      );
      assert.equal(table[5][0], "0x00000400");
      // Problem rows are indented under their stream, and go to their packet.
      assert.ok(
        (await page.$eval("table.stats tbody tr:nth-child(2) td", (td) =>
          parseInt(getComputedStyle(td).paddingLeft),
        )) > 16,
      );
      await page.click("table.stats tbody tr >> nth=1 >> td >> nth=0", { button: "right" });
      assert.deepEqual(await menuLabels(page), [
        "Apply as Filter",
        "Prepare as Filter",
        "Go to Packet 14",
        "Copy",
      ]);
      await pickMenu(page, "Apply as Filter", "Selected");
      assert.deepEqual(
        log.findLast((m) => m.type === "filter"),
        {
          type: "filter",
          expr: "frame.number == 14",
          apply: true,
        },
      );
      // The stream's own filter.
      await page.click("table.stats tbody tr >> nth=0");
      await page.click("button:has-text('Prepare as Filter')");
      assert.equal(
        log.findLast((m) => m.type === "filter").expr,
        "gtp.teid == 0x00000200 && gtp.seq_number",
      );
      assert.deepEqual(await axeViolations(page), []);
      // A field tshark doesn't know: the notice, and its input marked.
      await page.fill("#seq-key", "gtp.tied");
      await page.click("#seq-run");
      await page.waitForSelector(".notice:not(.hidden)");
      assert.match(await page.textContent(".notice"), /no field 'gtp.tied'/);
      assert.equal(await page.getAttribute("#seq-key", "aria-invalid"), "true");
      assert.equal(await page.getAttribute("#seq-field", "aria-invalid"), null);
      // A command with fields runs them in the open panel.
      await post({
        type: "sequence",
        sequence: { key: ["gtp.teid"], seq: "gtp.seq_number", wrap: 0, reorder: 1000 },
      });
      await waitRows(page, 12);
      assert.equal(await page.inputValue("#seq-key"), "gtp.teid");
      assert.equal(await page.getAttribute("#seq-key", "aria-invalid"), null);
    } finally {
      await gtp.dispose();
    }
  });

  test("capture overview: summary, timeline, cards whose rows apply filters, open the full statistics", async () => {
    const sessions = await startBackend(deps);
    try {
      await sessions.request(
        "open",
        { path: path.join(FIXTURES, "sessions.pcap") },
        { timeoutMs: 0 },
      );
      const queries = [];
      const { page, log, post } = await openGraphPanel("overview.js", async (msg, reply) => {
        // A stand-in for OverviewPanel (src/panels/overviewPanel.ts) on its own capture.
        if (msg.type === "ready") {
          await reply({ type: "init", filter: "dns" });
        } else if (msg.type === "query") {
          queries.push(msg);
          const filter = msg.limit ? "dns" : "";
          const overview = await sessions.request("overview", { filter }, { timeoutMs: 0 });
          const info = await sessions.request("capture_info", {});
          const { counts } = await sessions.request("expert_summary", {}, { timeoutMs: 0 });
          await reply({ type: "result", id: msg.id, overview, info, expert: counts });
        }
      });
      await page.waitForSelector(".overview-card");
      const headings = await page.$$eval(".overview-card h2", (els) =>
        els.map((e) => e.textContent),
      );
      assert.deepEqual(headings, [
        "Summary",
        "Packets over time",
        "Top addresses",
        "Protocols",
        "TCP services",
        "HTTP",
        "DNS",
        "TLS",
      ]);
      assert.equal(await page.textContent(".status"), "62 packets");
      const tiles = await page.$$eval(".overview-tile", (els) =>
        els.map((e) => [e.querySelector("dt")?.textContent, e.querySelector("dd")?.textContent]),
      );
      assert.deepEqual(tiles.slice(0, 3), [
        ["Packets", "62"],
        ["Bytes", "5.5 KB"],
        ["Duration", "3.03 s"],
      ]);
      assert.ok(tiles.some(([label]) => label === "Format"));
      assert.match(await page.textContent(".overview-expert"), /Expert information:/);
      // The timeline: one bar per non-empty 0.1 s, the busiest one as a button.
      assert.ok((await page.$$(".overview-bar")).length > 10);
      assert.match(await page.textContent("#overview-peak"), /^Busiest: 7 from 0 s$/);
      await page.click("#overview-peak");
      await expectLast(log, {
        type: "filter",
        expr: "frame.time_relative >= 0 && frame.time_relative < 0.1",
        apply: true,
      });
      await page.selectOption("select[aria-label='Count']", "bytes");
      // (2 s: the TLS 1.2 handshake with its certificate.)
      assert.match(await page.textContent("#overview-peak"), /^Busiest: 1016 B from 2 s$/);
      // A row applies its filter; right-click offers the other choices.
      const dns = page.locator("section", { has: page.locator("h2", { hasText: /^DNS$/ }) });
      await dns.locator(".overview-item", { hasText: "NXDomain" }).click();
      await expectLast(log, {
        type: "filter",
        expr: "dns.flags.response == 1 && dns.flags.rcode == 3",
        apply: true,
      });
      await dns.locator(".overview-item", { hasText: "NXDomain" }).click({ button: "right" });
      assert.deepEqual(await menuLabels(page), ["Apply as Filter", "Prepare as Filter", "Copy"]);
      await pickMenu(page, "Prepare as Filter", "…and not Selected");
      await expectLast(log, {
        type: "filter",
        expr: "(dns) && !(dns.flags.response == 1 && dns.flags.rcode == 3)",
        apply: false,
      });
      await dns.locator("button.link", { hasText: "Open DNS Queries" }).click();
      await expectLast(log, { type: "command", id: "pcapViewer.statistics.dnsQueries" });
      await page.click(".overview-expert button");
      await expectLast(log, { type: "command", id: "pcapViewer.statistics.expertInfo" });
      await page.screenshot({
        path: process.env.PCAP_SCREENSHOTS
          ? `${process.env.PCAP_SCREENSHOTS}/overview.png`
          : undefined,
        fullPage: true,
      });

      // Limited to the capture's filter: only DNS, and rows keep within it.
      await page.check("input[type='checkbox']");
      await page.waitForFunction(() =>
        document.querySelector(".status")?.textContent?.startsWith("9 packets"),
      );
      assert.equal(await page.textContent(".status"), "9 packets matching dns · no HTTP or TLS");
      assert.equal(queries.at(-1).limit, true);
      const names = page.locator("section", { has: page.locator("h2", { hasText: /^DNS$/ }) });
      await names.locator(".overview-item", { hasText: "lost.example.com" }).click();
      await expectLast(log, {
        type: "filter",
        expr: '(dns) && (dns.flags.response == 0 && dns.qry.name == "lost.example.com")',
        apply: true,
      });
      // The capture's filter cleared: nothing to limit to, so it counts every packet again.
      await post({ type: "filterChanged", filter: "" });
      await page.waitForSelector("input[type='checkbox']:disabled");
      await page.waitForFunction(
        () => document.querySelector(".status")?.textContent === "62 packets",
      );
      assert.equal(queries.at(-1).limit, false);
      await post({ type: "error", id: queries.length, message: "tshark failed" });
      await page.waitForSelector(".notice.error:not(.hidden)");
      assert.equal(await page.textContent(".notice.error"), "tshark failed");
    } finally {
      await sessions.dispose();
    }
  });

  test("packet bytes: decode as Base64 or compressed, show as text, arrays or an image, find, save", async () => {
    const zlib = require("node:zlib");
    const hex = (/** @type {Buffer | string} */ b) => Buffer.from(b).toString("hex");
    let field = {
      frame: 7,
      field: "http.authbasic",
      label: "Credentials: SGVsbG8sIFdvcmxkIQ==",
      hex: hex("SGVsbG8sIFdvcmxkIQ=="),
    };
    const { page, log, post } = await openGraphPanel("bytes.js", async (msg, reply) => {
      // A stand-in for BytesPanel (src/panels/bytesPanel.ts).
      if (msg.type === "ready") {
        await reply({ type: "show", ...field });
      }
    });
    const text = () => page.textContent(".bytes-text");
    await page.waitForSelector(".bytes-text");
    assert.equal(await page.textContent(".panel-title"), "Packet Bytes · packet 7");
    assert.equal(await text(), "SGVsbG8sIFdvcmxkIQ==");
    // Copy, Save as… and Save Raw… stay on one line when the toolbar wraps.
    const size = page.viewportSize();
    for (let width = 1400; width >= 700; width -= 20) {
      await page.setViewportSize({ width, height: 800 });
      const tops = await page.$$eval(".toolbar button", (b) =>
        b
          .filter((x) => /^(Copy|Save as…|Save Raw…)$/.test(x.textContent.trim()))
          .map((x) => Math.round(x.getBoundingClientRect().top)),
      );
      assert.equal(tops.length, 3);
      assert.equal(new Set(tops).size, 1, `at ${width}px`);
    }
    if (size) {
      await page.setViewportSize(size);
    }
    await page.selectOption("select[aria-label='Decode as']", "base64");
    await page.waitForFunction(
      () => document.querySelector(".bytes-text")?.textContent === "Hello, World!",
    );
    assert.equal(await page.textContent(".status"), "13 of 13 bytes (decoded from 20)");
    // Find highlights in the text; Enter steps.
    await page.fill("#bytes-find", "o");
    await page.press("#bytes-find", "Enter");
    await page.waitForFunction(
      () => document.querySelectorAll(".bytes-text mark.find-match").length === 2,
    );
    // Start and end bytes cut what is shown (and saved).
    await page.fill("#bytes-start", "7");
    await page.fill("#bytes-end", "11");
    await page.press("#bytes-end", "Enter");
    await page.waitForFunction(
      () => document.querySelector(".bytes-text")?.textContent === "World",
    );
    await page.selectOption("select[aria-label='Show as']", "c");
    assert.equal(
      await text(),
      "static const unsigned char http_authbasic[5] = {\n    0x57, 0x6f, 0x72, 0x6c, 0x64\n};",
    );
    await page.click("button:has-text('Save Raw…')");
    await page.click("button:has-text('Save as…')");
    await page.click("button:has-text('Copy')");
    for (let i = 0; i < 50 && log.filter((m) => m.type === "save").length < 2; i++) {
      await page.waitForTimeout(20);
    }
    const saves = log.filter((m) => m.type === "save");
    assert.deepEqual(saves[0], { type: "save", base64: Buffer.from("World").toString("base64") });
    assert.equal(saves[1].ext, "c");
    assert.match(saves[1].text, /^static const unsigned char/);
    assert.match(log.find((m) => m.type === "copy")?.text ?? "", /0x57, 0x6f/);
    // The status names the range, and the boxes show the range applied: an end
    // past the last byte stops at it, a start past the end moves the end along.
    assert.equal(
      await page.textContent(".status"),
      "5 of 13 bytes, from 7 to 11 (decoded from 20)",
    );
    await page.fill("#bytes-end", "500");
    await page.press("#bytes-end", "Enter");
    assert.equal(await page.inputValue("#bytes-end"), "12");
    assert.equal(
      await page.textContent(".status"),
      "6 of 13 bytes, from 7 to 12 (decoded from 20)",
    );
    await page.fill("#bytes-end", "9");
    await page.press("#bytes-end", "Enter");
    await page.fill("#bytes-start", "11");
    await page.press("#bytes-start", "Enter");
    assert.deepEqual(
      [await page.inputValue("#bytes-start"), await page.inputValue("#bytes-end")],
      ["11", "11"],
    );
    // Show All Bytes is the way back (the focus then on Start).
    await page.click("#bytes-show-all");
    assert.equal(await page.textContent(".status"), "13 of 13 bytes (decoded from 20)");
    assert.deepEqual(
      [await page.inputValue("#bytes-start"), await page.inputValue("#bytes-end")],
      ["0", "12"],
    );
    assert.equal(await page.isVisible("#bytes-show-all"), false);
    assert.ok(await focusedMatches(page, "#bytes-start"));

    // A gzip body, decompressed in the panel; a field that isn't compressed says so.
    field = {
      frame: 9,
      field: "http.file_data",
      label: "File Data: 31 bytes",
      hex: hex(zlib.gzipSync("compressed text")),
    };
    await post({ type: "show", ...field });
    await page.selectOption("select[aria-label='Show as']", "ascii");
    await page.selectOption("select[aria-label='Decode as']", "compressed");
    await page.waitForFunction(
      () => document.querySelector(".bytes-text")?.textContent === "compressed text",
    );
    assert.match(await page.textContent(".status"), /gzip decompressed/);
    await post({ type: "show", frame: 9, field: "data", label: "Data", hex: hex("plain") });
    await page.waitForSelector(".notice.error:not(.hidden)");
    assert.match(
      await page.textContent(".notice.error"),
      /^Not deflate-raw data: showing the bytes as they are\.$/,
    );

    // An image is shown as one (a 1×1 PNG).
    const png =
      "89504e470d0a1a0a0000000d4948445200000001000000010806000000" +
      "1f15c4890000000d49444154789c63f8cfc0f01f0005000201a6d5eb2a0000000049454e44ae426082";
    await post({ type: "show", frame: 3, field: "png", label: "PNG", hex: png });
    await page.selectOption("select[aria-label='Decode as']", "none");
    await page.selectOption("select[aria-label='Show as']", "image");
    await page.waitForSelector(".bytes-image");
    assert.match(
      await page.getAttribute(".bytes-image", "src"),
      /^data:image\/png;base64,iVBORw0KGgo/,
    );
    await page.waitForFunction(
      () =>
        /** @type {HTMLImageElement} */ (document.querySelector(".bytes-image")).naturalWidth === 1,
    );
    await page.click("button:has-text('Go to Packet')");
    for (let i = 0; i < 50 && !log.some((m) => m.type === "goto"); i++) {
      await page.waitForTimeout(20);
    }
    assert.ok(log.some((m) => m.type === "goto"));
    await page.selectOption("select[aria-label='Show as']", "hexdump");
    // A dump's lines don't wrap on a narrow panel ("…IHD" / "R" before): it
    // scrolls sideways.
    const before = page.viewportSize();
    await page.setViewportSize({ width: 420, height: 800 });
    assert.deepEqual(
      await page.$eval("pre.bytes-text", (p) => [
        getComputedStyle(p).whiteSpace,
        p.scrollWidth > p.clientWidth,
      ]),
      ["pre", true],
    );
    if (before) {
      await page.setViewportSize(before);
    }
  });

  test("packet window: tree over bytes, field highlight, keyboard, filters", async () => {
    const { page, log, post } = await openGraphPanel("packet.js", async (msg, reply) => {
      // A stand-in for PacketPanel (src/panels/packetPanel.ts).
      if (msg.type === "ready") {
        const d = await client.request("packet_detail", { number: 4 }, { timeoutMs: 0 });
        await reply({ type: "show", title: "Packet 4", frame: 4, ...d });
      }
    });
    await page.waitForSelector(".packet-node");
    assert.equal(await page.textContent(".panel-title"), "Packet 4");
    // Top-level protocols start open; the first is selected and takes Tab.
    const top = await page.$$eval(".packet-node[aria-level='1']", (els) =>
      els.map((e) => [e.textContent, e.getAttribute("aria-expanded")]),
    );
    assert.ok(top.length >= 4 && top.every(([, open]) => open === "true"), String(top));
    assert.equal(await page.getAttribute(".packet-node.selected", "tabindex"), "0");
    assert.ok(await focusedMatches(page, ".packet-node.selected"), "the tree has the focus");
    // Pick the DNS query name: its bytes are highlighted, filters are offered.
    await page.click("button[aria-label='Expand all']");
    await page.click(".packet-node:text-is('Name: example.com')");
    assert.equal(await page.getAttribute(".packet-node.selected", "aria-level"), "4");
    const marked = await page.$$eval(".packet-hex .hex-ascii mark", (els) =>
      els.map((e) => e.textContent).join(""),
    );
    assert.equal(marked, ".example.com.");
    await page.click("button:has-text('Apply as Filter')");
    await expectLast(log, { type: "filter", expr: 'dns.qry.name == "example.com"', apply: true });
    await page.click("button:has-text('Copy Value')");
    await expectLast(log, { type: "copy", text: "example.com" });
    // Arrow keys: Left goes to the parent (and closes it), Right opens and enters.
    await page.focus(".packet-node.selected");
    await page.keyboard.press("ArrowLeft");
    assert.match(await page.textContent(".packet-node.selected"), /^example\.com: type A/);
    await page.keyboard.press("ArrowLeft");
    assert.equal(await page.getAttribute(".packet-node.selected", "aria-expanded"), "false");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    assert.match(await page.textContent(".packet-node.selected"), /^Name: example\.com$/);
    // Collapse all leaves the top level.
    await page.click("button[aria-label='Collapse all']");
    assert.equal(await page.locator(".packet-node").count(), top.length);
    await page.click("button:has-text('Go to Packet')");
    await expectLast(log, { type: "goto", frame: 4 });

    // The file view: the file's own tree (only its first node open), no frame.
    const file = await client.request("file_format", {}, { timeoutMs: 0 });
    await post({ type: "show", title: file.format, ...file, expand: false });
    await page.waitForFunction(
      () => document.querySelector(".panel-title")?.textContent === "PCAPNG File Format",
    );
    assert.ok(await page.isHidden("button:has-text('Go to Packet')"));
    assert.match(
      await page.textContent(".packet-node[aria-level='2']"),
      /^Block 1: Section Header Block/,
    );
    assert.match(await page.textContent(".hex-row .hex-bytes"), /^0a 0d 0d 0a/);
  });

  test("replay to service: targets, destinations, presets, replay, errors and stop", async () => {
    // (The captures list is a table.stats too: these count the targets' rows.)
    const rows = (page) =>
      page.$$eval("table.replay tbody tr", (trs) =>
        trs.map((tr) => [...tr.children].map((td) => td.textContent)),
      );
    const waitRows = (page, n) =>
      page.waitForFunction(
        (count) => document.querySelectorAll("table.replay tbody tr").length === count,
        n,
      );
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pcap-replay-"));
    const later = path.join(tmp, "later.pcap"); // another capture of the same delivery
    fs.copyFileSync(path.join(FIXTURES, "replay.pcap"), later);
    const net = require("node:net");
    const dgram = require("node:dgram");
    /** A TCP server keeping what each connection sent (a stand-in collector). */
    const collector = async () => {
      const got = [];
      const server = net.createServer((sock) => {
        const chunks = [];
        got.push(chunks);
        sock.on("data", (d) => chunks.push(d));
        sock.on("error", () => {}); // (the recorded reset)
      });
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      return { server, got, port: server.address().port };
    };
    const hi2 = await collector();
    const hi3 = await collector();
    const udp = dgram.createSocket("udp4");
    const datagrams = [];
    udp.on("message", (m) => datagrams.push(m));
    await new Promise((resolve) => udp.bind(0, "127.0.0.1", resolve));
    const closed = await collector(); // a port nothing listens on
    await new Promise((resolve) => closed.server.close(resolve));
    const HI2 = "tcp 10.20.0.5:11000";
    const HI3 = "tcp 10.20.0.5:11001";
    const UDP = "udp 10.20.0.5:11002";
    const DNS = "udp 10.0.0.53:53";
    const replay = await startBackend(deps);
    try {
      await replay.request("open", { path: path.join(FIXTURES, "replay.pcap") }, { timeoutMs: 0 });
      const { page, problems, post } = await newPage(browser);
      const log = [];
      /** What a Load Setup… answers (set by the test). */
      let setupToLoad = null;
      /** The last targets answer (posted again to redraw the list). */
      let lastTargets = null;
      // A stand-in for ReplayPanel (src/panels/replayPanel.ts).
      await page.exposeFunction("__toHost", async (raw) => {
        const msg = JSON.parse(raw);
        log.push(msg);
        const filter = (scope) => (scope === "filter" ? "tcp" : "");
        if (msg.type === "ready") {
          await post({
            type: "init",
            title: "Replay · replay.pcap",
            filter: "tcp",
            destinations: { [HI2]: { ip: "127.0.0.1", port: hi2.port } },
            options: { speed: 0, loops: 1, scope: "all", order: "sequence", jitter: 0, loss: 0 },
            presets: [
              {
                name: "Local",
                targets: {
                  [HI2]: { ip: "127.0.0.1", port: hi2.port },
                  "tcp 10.20.0.9:11001": { ip: "127.0.0.1", port: hi3.port }, // same port
                  [UDP]: { ip: "127.0.0.1", port: udp.address().port },
                },
              },
            ],
            allowPublic: false,
            running: false,
          });
        } else if (msg.type === "targets") {
          const params = { filter: filter(msg.scope), capture: msg.capture, files: msg.files };
          replay.request("replay_targets", params, { timeoutMs: 0 }).then(
            (res) => {
              lastTargets = res;
              return post({ type: "targets", ...res });
            },
            (err) => post({ type: "error", where: "targets", message: err.message }),
          );
        } else if (msg.type === "start") {
          await post({ type: "started" });
          const onProgress = (p) => void post({ type: "progress", progress: p });
          const params = {
            filter: filter(msg.scope),
            capture: msg.capture,
            files: msg.files,
            order: msg.order,
            targets: msg.targets,
            speed: msg.speed,
            loops: msg.loops,
            jitter: msg.jitter,
            loss: msg.loss,
            allowPublic: false,
          };
          replay.request("replay", params, { timeoutMs: 0, onProgress }).then(
            (result) => post({ type: "done", result }),
            (err) =>
              post({
                type: "error",
                where: "replay",
                message: err.message,
                target: err.data?.target,
                publicTarget: /must be allowed explicitly/.test(err.message),
              }),
          );
        } else if (msg.type === "stop") {
          await replay.request("replay_stop", {});
        } else if (msg.type === "addCaptures") {
          await post({ type: "filesAdded", files: [later], enabled: true });
        } else if (msg.type === "saveResults") {
          await post({ type: "resultsSaved", name: "run.txt" });
        } else if (msg.type === "copyCommand") {
          await post({ type: "commandCopied", name: "replay-lab.json" });
        } else if (msg.type === "loadSetup" && setupToLoad) {
          await post({ type: "setup", name: "replay-setup.json", ...setupToLoad });
        }
      });
      await page.setContent(renderPanelHtml(origin, "replay.js"), { waitUntil: "load" });
      pages.push(problems);
      await waitRows(page, 4);
      // The open capture alone: other captures wait in a folded section.
      const moreOpen = () => page.$eval("#replay-more", (d) => d.open);
      assert.equal(await moreOpen(), false);
      assert.ok(!(await page.isVisible("#replay-add-captures")));
      assert.ok(!(await page.isVisible(".replay-capture-list")));
      assert.equal(await page.textContent("#replay-more-count"), "");
      const all = await rows(page);
      assert.deepEqual(
        all.map((r) => [r[1], r[4], r[5], r[6]]), // (2 and 3: the destination)
        [
          [DNS, "DNS", "1", "1"],
          [HI2, "TCP", "3", "6"],
          [UDP, "UDP", "1", "3"],
          [HI3, "TCP", "2", "5"],
        ],
      );
      assert.match(all[3][10], /1 retransmitted \(sent once\), 1 gap/);
      const dest = (key) =>
        page.$eval(`tr[data-key="${key}"]`, (tr) =>
          [...tr.querySelectorAll("input[type=text]")].map((i) => i.value),
        );
      assert.deepEqual(await dest(HI2), ["127.0.0.1", String(hi2.port)], "remembered");
      assert.deepEqual(await dest(DNS), ["127.0.0.1", "53"], "the recorded port");
      assert.match(await page.textContent("#replay-status"), /^4 recorded targets, 0:00 of/);

      // The preset: the same key, or the same protocol and port; the others are unchecked.
      await page.selectOption("#replay-preset", "Local");
      assert.deepEqual(await dest(HI3), ["127.0.0.1", String(hi3.port)]);
      assert.equal(await page.isChecked(`tr[data-key="${DNS}"] input[type=checkbox]`), false);
      assert.match(await page.textContent("#replay-status"), /"Local": 3 of 4 recorded targets/);

      // A bad port blocks Start, with the reason.
      const port3 = `tr[data-key="${HI3}"] .replay-port`;
      await page.fill(port3, "70000");
      assert.ok(await page.isDisabled("#replay-start"));
      assert.equal(await page.getAttribute(port3, "aria-invalid"), "true");
      assert.match(await page.getAttribute("#replay-start", "title"), /port between 1 and 65535/);
      await page.fill(port3, String(hi3.port));
      assert.ok(!(await page.isDisabled("#replay-start")));
      // Start and Stop stay side by side when the toolbar wraps.
      const size = page.viewportSize();
      for (let width = 1400; width >= 700; width -= 20) {
        await page.setViewportSize({ width, height: 800 });
        const tops = await page.$$eval("#replay-start, #replay-stop", (b) =>
          b.map((x) => Math.round(x.getBoundingClientRect().top)),
        );
        assert.equal(tops[0], tops[1], `at ${width}px`);
      }
      if (size) {
        await page.setViewportSize(size);
      }
      assert.ok(await page.isDisabled("#replay-save-results"), "nothing to save yet");

      await page.click("#replay-start");
      const start = await lastOfType(log, "start");
      assert.deepEqual(start, {
        type: "start",
        targets: {
          [HI2]: { ip: "127.0.0.1", port: hi2.port },
          [UDP]: { ip: "127.0.0.1", port: udp.address().port },
          [HI3]: { ip: "127.0.0.1", port: hi3.port },
        },
        speed: 0,
        loops: 1,
        scope: "all",
        order: "sequence",
        jitter: 0,
        loss: 0,
        capture: true,
        files: [],
        openAt: 0,
      });
      await page.waitForFunction(() =>
        /^Done in/.test(document.querySelector("#replay-status")?.textContent ?? ""),
      );
      assert.match(await page.textContent("#replay-status"), /no errors\.$/);
      assert.equal(hi2.got.length, 3);
      assert.equal(hi3.got.length, 2);
      assert.equal(datagrams.length, 3);
      const result = (key) => page.textContent(`tr[data-key="${key}"] td:last-child`);
      assert.equal(await result(HI2), "3 of 3 opened");
      assert.equal(await result(UDP), "3 datagrams");
      assert.equal(await result(DNS), "Not replayed");
      const hi3Bytes = hi3.got.flat().reduce((n, b) => n + b.length, 0);
      assert.equal(
        await page.getAttribute(`tr[data-key="${HI3}"] td:nth-child(9)`, "title"),
        `${hi3Bytes.toLocaleString()} bytes`,
      );
      assert.ok(
        (await page.$$eval("#replay-log li", (lis) => lis.map((li) => li.textContent))).some((t) =>
          t.includes(`connection 1 to 127.0.0.1:${hi3.port} opened`),
        ),
      );
      // Save Results… once a replay ended (the host writes the file).
      assert.ok(!(await page.isDisabled("#replay-save-results")));
      await page.click("#replay-save-results");
      await expectLast(log, { type: "saveResults" });
      await page.waitForFunction(
        () => document.querySelector("#replay-status")?.textContent === "Results saved as run.txt.",
      );

      // Nothing listening: the row says so, in the error color, and the log has why.
      await page.fill(port3, String(closed.port));
      await page.click("#replay-start");
      await page.waitForFunction(() =>
        /^Done in/.test(document.querySelector("#replay-status")?.textContent ?? ""),
      );
      assert.match(await page.textContent("#replay-status"), /2 errors \(see the log\)\.$/);
      assert.equal(await result(HI3), "0 of 2 opened, 2 refused");
      assert.ok(await page.$(`tr[data-key="${HI3}"] td.replay-failed`));
      assert.equal(await page.locator("#replay-log li.log-error").count(), 2);

      // A public destination is refused: the notice offers the setting.
      await page.fill(`tr[data-key="${HI3}"] .replay-ip`, "8.8.8.8");
      await page.click("#replay-start");
      await page.waitForSelector(".notice.error:not(.hidden)");
      assert.match(await page.textContent(".notice.error"), /must be allowed explicitly/);
      await page.click("button:has-text('Allow Public Destinations…')");
      await expectLast(log, { type: "openSetting" });

      // In a panel 700 px wide the destination inputs are in view, right
      // after the recorded target (they were past the counts, off the edge).
      await page.setViewportSize({ width: 700, height: 800 });
      const inView = await page.$eval(port3, (el) => el.getBoundingClientRect().right);
      assert.ok(inView <= 700, `port input ends at ${inView}px`);
      await page.setViewportSize({ width: 1200, height: 800 });

      // Real time, many loops: Stop ends it with a summary.
      await page.fill(`tr[data-key="${HI3}"] .replay-ip`, "127.0.0.1");
      await page.fill(port3, String(hi3.port));
      await page.selectOption("#replay-speed", "1");
      await page.fill("#replay-loops", "1000");
      await page.click("#replay-start");
      await page.waitForFunction(() =>
        /^Replaying/.test(document.querySelector("#replay-status")?.textContent ?? ""),
      );
      assert.ok(await page.isDisabled(port3), "no edits while replaying");
      await page.click("#replay-stop");
      await page.waitForFunction(() =>
        /^Stopped after .* \(\d+ of 1000 loops\)/.test(
          document.querySelector("#replay-status")?.textContent ?? "",
        ),
      );
      assert.ok(!(await page.isDisabled(port3)));

      // Another capture of the same delivery: its targets add up, it plays too.
      await page.selectOption("#replay-speed", "0");
      await page.fill("#replay-loops", "1");
      await page.click("#replay-more > summary");
      assert.equal(await moreOpen(), true);
      assert.ok(await page.isVisible(".replay-capture-list"));
      assert.ok(await page.isDisabled("#replay-order"), "one capture: no order to choose");
      assert.ok(await page.isDisabled("#replay-jitter"), "no pauses: no jitter");
      await page.click("#replay-add-captures");
      await page.waitForFunction(
        () =>
          document.querySelector(`table.replay tbody tr td:nth-child(6)`)?.textContent === "2" &&
          /4 targets/.test(document.querySelector(".replay-capture-list")?.textContent ?? ""),
      );
      const captureRows = () =>
        page.$$eval(".replay-capture-list tbody tr", (trs) =>
          trs.map((tr) => [tr.children[1].textContent, tr.children[2].textContent]),
        );
      assert.deepEqual(
        (await captureRows()).map((r) => r[0]),
        ["replay.pcap (open in the viewer)", "later.pcap"],
      );
      assert.match((await captureRows())[1][1], /^4 targets · 15 packets · 0:00$/);
      assert.equal(await page.textContent("#replay-more-count"), " (1 added, 1 plays)");
      assert.deepEqual(await axeViolations(page), [], "the section open, its list filled");
      assert.equal((await rows(page)).find((r) => r[1] === HI2)?.[5], "6");
      // A target only later.pcap records (the open capture limited to TCP):
      // its frame numbers aren't the viewer's, so there is no Go to Packet.
      const protocolIs = (key, name) =>
        page.waitForFunction(
          ([k, n]) =>
            document.querySelector(`tr[data-key="${k}"] td:nth-child(5)`)?.textContent === n,
          [key, name],
        );
      await page.selectOption("#replay-scope", "filter");
      await protocolIs(DNS, "UDP"); // (later.pcap's: the transport)
      const dnsCell = `tr[data-key="${DNS}"] td:nth-child(2)`;
      assert.equal(await page.textContent(dnsCell), `${DNS} (later.pcap)`);
      assert.match(await page.getAttribute(dnsCell, "title"), /^Recorded in later\.pcap, not in/);
      await page.click(dnsCell, { button: "right" });
      assert.deepEqual(await menuLabels(page), ["Copy"]);
      await page.keyboard.press("Escape");
      await page.click(`tr[data-key="${HI2}"] td:nth-child(2)`, { button: "right" });
      assert.match((await menuLabels(page))[0], /^Go to Packet \d+$/);
      await page.keyboard.press("Escape");
      await page.selectOption("#replay-scope", "all");
      await protocolIs(DNS, "DNS"); // (the open capture's again)
      // The open capture can play later too: it moves like the others.
      assert.ok(await page.isDisabled('button[aria-label="Play replay.pcap earlier"]'));
      await page.click('button[aria-label="Play replay.pcap later"]');
      // Moved to the end, its "later" button is disabled: the focus went to
      // its "earlier" one, not to the page.
      assert.ok(await focusedMatches(page, 'button[aria-label="Play replay.pcap earlier"]'));
      assert.deepEqual(
        (await captureRows()).map((r) => r[0]),
        ["later.pcap", "replay.pcap (open in the viewer)"],
      );
      assert.ok(await page.isDisabled('button[aria-label="Play replay.pcap later"]'));
      assert.equal(
        await page.textContent("#replay-more-count"),
        " (1 added, 1 plays; the open capture plays after 1 other)",
      );
      await page.selectOption("#replay-order", "merged");
      assert.match(await page.textContent("#replay-status"), /\(merged\)\.$/);
      const before = hi2.got.length;
      await page.click("#replay-start");
      const both = await lastOfType(log, "start");
      assert.deepEqual(
        [both.capture, both.files, both.openAt, both.order],
        [true, [later], 1, "merged"],
      );
      await page.waitForFunction(() =>
        /^Done in .* \(2 captures\)/.test(
          document.querySelector("#replay-status")?.textContent ?? "",
        ),
      );
      assert.equal(hi2.got.length - before, 6);
      const lines = await page.$$eval("#replay-log li", (lis) => lis.map((li) => li.textContent));
      assert.ok(lines.some((t) => t.includes("Finished later.pcap: ")));

      // UDP loss and jitter are checked; until stopped needs no loop count.
      await page.fill("#replay-loss", "150");
      assert.match(await page.getAttribute("#replay-start", "title"), /UDP loss must be/);
      await page.fill("#replay-loss", "100");
      await page.check("#replay-forever");
      assert.ok(await page.isDisabled("#replay-loops"));
      await page.click("#replay-start");
      const forever = await lastOfType(log, "start");
      assert.deepEqual([forever.loops, forever.loss], [0, 100]);
      await page.waitForFunction(() =>
        /^Replaying/.test(document.querySelector("#replay-status")?.textContent ?? ""),
      );
      await page.click("#replay-stop");
      await page.waitForFunction(() =>
        /^Stopped after .* \(\d+ loops? of 2 captures\).*datagrams? lost on purpose/.test(
          document.querySelector("#replay-status")?.textContent ?? "",
        ),
      );
      assert.match(
        await page.textContent(`tr[data-key="${UDP}"] td:last-child`),
        /lost on purpose/,
      );

      // Save Setup… sends the panel as it is; Load Setup… applies one.
      const laterRow = page.locator(".replay-capture-list tbody tr", { hasText: "later.pcap" });
      await laterRow.locator("input[type=checkbox]").click();
      await page.waitForFunction(
        () => document.querySelector(`table.replay tbody tr td:nth-child(6)`)?.textContent === "1",
      );
      await page.click("#replay-save-setup");
      const setup = (await lastOfType(log, "saveSetup")).setup;
      assert.deepEqual(setup.captures, [{ path: later, enabled: false }]);
      assert.equal(setup.includeOpen, true);
      assert.equal(setup.openAt, 1, "after later.pcap");
      assert.deepEqual(setup.targets[HI3], { ip: "127.0.0.1", port: hi3.port, enabled: true });
      assert.deepEqual(setup.options, {
        speed: 0, loops: 0, scope: "all", order: "merged", jitter: 0, loss: 100,
      }); // prettier-ignore
      // Copy Command Line… sends the same setup (the host saves it and copies the command).
      await page.click("#replay-copy-command");
      assert.deepEqual((await lastOfType(log, "copyCommand")).setup, setup);
      await page.waitForFunction(() =>
        document
          .querySelector("#replay-status")
          ?.textContent?.startsWith("Setup saved as replay-lab.json; its command line"),
      );
      setupToLoad = {
        setup: {
          ...setup,
          captures: [...setup.captures, { path: path.join(tmp, "gone.pcap"), enabled: true }],
          targets: { ...setup.targets, [HI3]: { ip: "127.0.0.2", port: 9, enabled: false } },
          options: { ...setup.options, loops: 2, loss: 0 },
        },
        problems: [],
        missing: [path.join(tmp, "gone.pcap")],
      };
      await page.click("#replay-more > summary"); // (folded: the setup opens it)
      assert.equal(await moreOpen(), false);
      assert.equal(await page.textContent("#replay-more-count"), " (1 added, 0 play)");
      await page.click("#replay-load-setup");
      await page.waitForSelector(".notice.error:not(.hidden)");
      assert.match(await page.textContent(".notice.error"), /gone\.pcap wasn't found/);
      await page.waitForFunction(
        (key) => document.querySelector(`tr[data-key="${key}"] .replay-ip`)?.value === "127.0.0.2",
        HI3,
      );
      assert.equal(await page.isChecked(`tr[data-key="${HI3}"] input[type=checkbox]`), false);
      assert.equal(await page.inputValue("#replay-loops"), "2");
      assert.ok(!(await page.isChecked("#replay-forever")));
      assert.ok(await page.isDisabled(".replay-capture-list tbody tr:nth-child(3) input"));
      assert.match((await captureRows())[2][1], /^File not found$/);
      assert.deepEqual(
        (await captureRows()).map((r) => r[0]),
        ["later.pcap", "replay.pcap (open in the viewer)", "gone.pcap"],
        "the setup's order",
      );
      assert.equal(await moreOpen(), true, "a setup with other captures opens the section");
      // (Back to the open capture alone, its destinations as before.)
      await page.click(`.replay-capture-list button[aria-label="Remove gone.pcap"]`);
      // The focus goes to another capture's Remove, then to Add Captures….
      assert.ok(await focusedMatches(page, 'button[aria-label="Remove later.pcap"]'));
      // An answer that redraws the list (the setup's targets, late on a slow
      // machine: macOS CI) leaves the focus where it was.
      await page.$eval(".replay-capture-list", (t) => t.setAttribute("data-old", ""));
      await post({ type: "targets", ...lastTargets });
      await page.waitForFunction(() => !document.querySelector(".replay-capture-list[data-old]"));
      assert.ok(await focusedMatches(page, 'button[aria-label="Remove later.pcap"]'));
      await page.keyboard.press("Enter");
      await page.waitForFunction(() => document.activeElement?.id === "replay-add-captures");
      assert.equal(await page.textContent("#replay-more-count"), "");
      // A setup of the open capture alone leaves the section as it is.
      await page.click("#replay-more > summary");
      setupToLoad = { setup: { ...setup, captures: [] }, problems: [], missing: [] };
      await page.click("#replay-load-setup");
      await page.waitForFunction(
        (key) => document.querySelector(`tr[data-key="${key}"] .replay-ip`)?.value === "127.0.0.1",
        HI3,
      ); // (the setup's destination, as saved)
      assert.equal(await moreOpen(), false);
      assert.equal(await page.inputValue(port3), String(hi3.port));
      assert.ok(await page.isChecked(`tr[data-key="${HI3}"] input[type=checkbox]`));
      await page.selectOption("#replay-preset", "Local"); // (a loaded setup cleared it)

      // Save Preset, the row menu, and the displayed packets only.
      await page.click("#replay-save-preset");
      const saved = await lastOfType(log, "savePreset");
      assert.equal(saved.name, "Local");
      assert.deepEqual(Object.keys(saved.targets).sort(), [HI2, HI3, UDP].sort());
      await page.click(`tr[data-key="${HI3}"] td:nth-child(2)`, { button: "right" });
      assert.deepEqual(await menuLabels(page), ["Go to Packet 20", "Copy"]);
      await pickMenu(page, "Go to Packet 20");
      await expectLast(log, { type: "goto", frame: 20 });
      await page.selectOption("#replay-scope", "filter");
      await waitRows(page, 2);
      assert.deepEqual(
        (await rows(page)).map((r) => r[1]),
        [HI2, HI3],
      );
    } finally {
      await replay.dispose();
      fs.rmSync(tmp, { recursive: true, force: true });
      hi2.server.close();
      hi3.server.close();
      udp.close();
    }
  });

  // PCAP_SCREENSHOTS=<folder>: every panel as its test left it, in a VS Code theme
  // (PCAP_SCREENSHOTS_THEME: dark, light or hc), for checking the styling;
  // PCAP_SCREENSHOTS_WIDTH=<px> as wide as that (a panel beside the capture
  // is often half the window).
  test("screenshots of every panel (only with PCAP_SCREENSHOTS)", async function () {
    if (!process.env.PCAP_SCREENSHOTS) {
      this.skip();
    }
    const { applyTheme } = require("../../scripts/themes");
    const width = Number(process.env.PCAP_SCREENSHOTS_WIDTH) || 0;
    for (const [i, { page }] of pages.entries()) {
      if (width) {
        await page.setViewportSize({ width, height: 800 });
      }
      await applyTheme(page, process.env.PCAP_SCREENSHOTS_THEME || "dark");
      const title = await page.evaluate(() => document.querySelector("h1, h2")?.textContent ?? "");
      const name = `${String(i).padStart(2, "0")}-${title.replace(/[^A-Za-z0-9]+/g, "-")}.png`;
      await page.screenshot({ path: path.join(process.env.PCAP_SCREENSHOTS, name) });
    }
  });

  test("every panel's toolbars: one primary button at most, an icon before every label", async () => {
    // Each panel as its test left it. A second blue button made two actions
    // look like the one to press (Coloring Rules' Add Rule and Save), and a
    // label without an icon stood out beside its neighbours.
    const found = [];
    for (const { page } of pages) {
      found.push(
        ...(await page.evaluate(() => {
          const title = document.querySelector("h1, h2")?.textContent;
          const out = [];
          for (const bar of document.querySelectorAll(".toolbar")) {
            const buttons = [...bar.querySelectorAll("button:not(.icon):not(.link)")].filter(
              (b) => !b.closest(".context-menu") && (b.offsetWidth || b.offsetHeight),
            );
            const primary = buttons.filter((b) => !b.classList.contains("secondary"));
            if (primary.length > 1) {
              out.push(`${title}: ${primary.map((b) => b.textContent?.trim()).join(" and ")}`);
            }
            for (const b of buttons) {
              if (b.textContent?.trim() && !b.querySelector(".codicon")) {
                out.push(`${title}: no icon on ${b.textContent.trim()}`);
              }
            }
          }
          return out;
        })),
      );
    }
    assert.deepEqual(found, []);
  });

  test("accessibility: no WCAG A/AA violations in any panel (axe-core)", async () => {
    // Each panel as its test left it (tables filled, graphs drawn, a call selected…).
    const found = [];
    for (const { page } of pages) {
      const title = await page.evaluate(() => document.querySelector("h1, h2")?.textContent);
      for (const v of await axeViolations(page)) {
        found.push(`${title}: ${v}`);
      }
    }
    assert.deepEqual(found, []);
  });

  test("no script errors or CSP violations in any panel", () => {
    for (const p of pages) {
      assert.deepEqual(p.errors, []);
      assert.deepEqual(p.csp, []);
    }
  });
});
