// @ts-check
/**
 * Compare Packets panel: two packets' detail trees side by side, aligned by
 * field (lib.comparePackets), with the fields that differ marked. "Only
 * differences" hides the rows that are the same in both (keeping the
 * protocols and parents of those that differ). Previous/Next Difference
 * (F7 / Shift+F7, as in VS Code's diff editor) step through the fields that
 * differ, marking the current one.
 */
(function () {
  "use strict";

  const vscode = acquireVsCodeApi();
  /** @type {any} */
  const lib = /** @type {any} */ (window).PcapLib;
  /** Rows drawn at most (a packet pair can have thousands of fields). */
  const MAX_ROWS = 5000;
  /** Indentation per tree level, in px. */
  const INDENT = 14;

  const state = {
    /** @type {{number: number, tree: any[]}[] | null} */ packets: null,
    /** @type {ReturnType<typeof lib.comparePackets>} */ rows: [],
    onlyDifferences: true,
    /** The difference stepped to (a row of `rows`), else null. */
    /** @type {any} */ current: null,
    /** The pair being read (for the title when reading it fails). @type {number[] | null} */
    loading: null,
  };
  /** Each drawn row's element, by row. @type {Map<any, HTMLElement>} */
  const drawn = new Map();

  const app = /** @type {HTMLElement} */ (document.getElementById("app"));

  /** @param {string} tag @param {Record<string, string>} [attrs] @param {(Node | string)[]} [children] */
  const kit = /** @type {any} */ (window).PcapPanel;
  const h = kit.h;

  /** A Codicons glyph (codicons/codicon.css), hidden from screen readers. @param {string} name */
  const icon = (name) => h("span", { class: `codicon codicon-${name}`, "aria-hidden": "true" });

  const title = h("h1", { class: "panel-title" }, ["Compare Packets"]);
  const only = /** @type {HTMLInputElement} */ (h("input", { type: "checkbox", id: "cmp-only" }));
  only.checked = state.onlyDifferences;
  const swap = h("button", { type: "button", class: "secondary", id: "cmp-swap" }, [
    icon("arrow-swap"),
    " Swap",
  ]);
  const prevBtn = h(
    "button",
    {
      type: "button",
      class: "secondary",
      id: "cmp-prev",
      title: "Previous Difference (Shift+F7)",
      "aria-label": "Previous difference",
      "aria-keyshortcuts": "Shift+F7",
    },
    [icon("arrow-up")],
  );
  const nextBtn = h(
    "button",
    {
      type: "button",
      class: "secondary",
      id: "cmp-next",
      title: "Next Difference (F7)",
      "aria-label": "Next difference",
      "aria-keyshortcuts": "F7",
    },
    [icon("arrow-down")],
  );
  // "2 of 14", as VS Code's find widget counts (the step itself is announced).
  const position = h("span", { class: "cmp-position", id: "cmp-position", "aria-hidden": "true" });
  const gotoA = h("button", { type: "button", class: "secondary with-icon", id: "cmp-goto-a" });
  const gotoB = h("button", { type: "button", class: "secondary with-icon", id: "cmp-goto-b" });
  const toolbar = h("div", { class: "toolbar", role: "toolbar" }, [
    h("label", {}, [only, "Only differences"]),
    h("span", { class: "toolbar-group" }, [prevBtn, nextBtn, position]),
    swap,
    h("span", { class: "spacer" }),
    h("span", { class: "toolbar-group" }, [gotoA, gotoB]),
  ]);
  const status = h("div", { class: "status", role: "status" });
  const notice = h("div", { class: "notice error hidden", role: "alert" });
  const headA = h("th", { scope: "col" });
  const headB = h("th", { scope: "col" });
  const body = h("tbody");
  // Identical packets with Only differences on: no row to show, so say why.
  const showAll = kit.withIcon(
    h("button", { type: "button", class: "link", id: "cmp-show-all" }, ["Show All Fields"]),
    "list-tree",
  );
  const same = h("p", { class: "cmp-same hidden" }, [
    "Only differences is on, so no field is listed. ",
    showAll,
  ]);
  const table = h("table", { class: "stats compare hidden", tabindex: "0" }, [
    h("thead", {}, [
      h("tr", {}, [
        h("th", { scope: "col", class: "cmp-mark" }, [
          h("span", { class: "visually-hidden" }, ["Difference"]),
        ]),
        headA,
        headB,
      ]),
    ]),
    body,
  ]);
  app.append(title, toolbar, notice, status, same, table);

  only.addEventListener("change", () => {
    state.onlyDifferences = only.checked;
    render();
    revealCurrent();
  });
  showAll.addEventListener("click", () => {
    only.checked = false;
    state.onlyDifferences = false;
    render();
    table.focus();
  });
  prevBtn.addEventListener("click", () => step(-1));
  nextBtn.addEventListener("click", () => step(1));
  document.addEventListener("keydown", (e) => {
    if (e.key === "F7" && !e.ctrlKey && !e.altKey && !e.metaKey) {
      e.preventDefault();
      step(e.shiftKey ? -1 : 1);
    }
  });
  swap.addEventListener("click", () => vscode.postMessage({ type: "swap" }));
  gotoA.addEventListener("click", () => goto(0));
  gotoB.addEventListener("click", () => goto(1));

  /** @param {0 | 1} side */
  function goto(side) {
    const p = state.packets?.[side];
    if (p) {
      vscode.postMessage({ type: "goto", frame: p.number });
    }
  }

  window.addEventListener("message", (event) => {
    // VS Code posts to this frame with its own origin as the target; ignore other senders.
    if (event.origin !== window.origin) {
      return;
    }
    const msg = event.data;
    switch (msg.type) {
      case "loading":
        state.loading = msg.frames;
        status.textContent = `Reading packets ${msg.frames[0]} and ${msg.frames[1]}…`;
        notice.classList.add("hidden");
        break;
      case "show":
        state.packets = [msg.a, msg.b];
        state.rows = lib.comparePackets(msg.a.tree, msg.b.tree);
        state.current = null;
        notice.classList.add("hidden");
        render();
        kit.focusIfIdle(table.classList.contains("hidden") ? showAll : table);
        break;
      case "error":
        // The pair asked for couldn't be read: the previous pair's table
        // stayed under the error, its title naming the other packets.
        notice.textContent = msg.message;
        notice.classList.remove("hidden");
        status.textContent = "";
        state.packets = null;
        state.rows = [];
        state.current = null;
        clear();
        break;
    }
  });

  /** No pair shown (reading it failed): only the title says which. */
  function clear() {
    title.textContent = state.loading
      ? `Compare Packets ${state.loading[0]} and ${state.loading[1]}`
      : "Compare Packets";
    body.replaceChildren();
    drawn.clear();
    table.classList.add("hidden");
    same.classList.add("hidden");
    gotoA.classList.add("hidden");
    gotoB.classList.add("hidden");
    updateStepper();
  }

  /**
   * The rows that differ (not their parents) among those drawn: what
   * Previous/Next step through. Past MAX_ROWS rows aren't drawn, and a step
   * to one announced a difference it could neither mark nor show (Codex
   * review).
   */
  const differences = () => state.rows.filter((r) => r.status !== "same" && drawn.has(r));

  /** Enable the stepper and show where the current difference is. */
  function updateStepper() {
    const diffs = differences();
    const at = state.current ? diffs.indexOf(state.current) : -1;
    for (const b of [prevBtn, nextBtn]) {
      /** @type {HTMLButtonElement} */ (b).disabled = !diffs.length;
    }
    position.textContent =
      at >= 0 ? `${(at + 1).toLocaleString()} of ${diffs.length.toLocaleString()}` : "";
  }

  /**
   * Step to the next (1) or previous (-1) difference, wrapping around, as
   * the diff editor does; nothing yet picked starts at the first or last.
   * @param {1 | -1} by
   */
  function step(by) {
    const diffs = differences();
    if (!diffs.length || !state.packets) {
      return;
    }
    const at = state.current ? diffs.indexOf(state.current) : -1;
    const i = at < 0 ? (by > 0 ? 0 : diffs.length - 1) : (at + by + diffs.length) % diffs.length;
    state.current = diffs[i];
    render();
    revealCurrent();
    const [a, b] = state.packets;
    const r = state.current;
    kit.announce(
      `Difference ${(i + 1).toLocaleString()} of ${diffs.length.toLocaleString()}: ${describe(r.status, a.number, b.number)}, ${r.a ?? r.b}`,
    );
  }

  /** Scroll the current difference's row into view. */
  function revealCurrent() {
    drawn.get(state.current)?.scrollIntoView({ block: "nearest" });
  }

  function render() {
    const packets = state.packets;
    if (!packets) {
      return;
    }
    gotoA.classList.remove("hidden");
    gotoB.classList.remove("hidden");
    const [a, b] = packets;
    title.textContent = `Compare Packets ${a.number} and ${b.number}`;
    headA.textContent = `Packet ${a.number}`;
    headB.textContent = `Packet ${b.number}`;
    // (The label changes with the pair: the icon stays.)
    gotoA.replaceChildren(kit.icon("go-to-file"), `Go to Packet ${a.number}`);
    gotoB.replaceChildren(kit.icon("go-to-file"), `Go to Packet ${b.number}`);
    const counts = { changed: 0, a: 0, b: 0 };
    for (const r of state.rows) {
      if (r.status !== "same") {
        counts[r.status]++;
      }
    }
    status.textContent =
      counts.changed + counts.a + counts.b === 0
        ? "The two packets' details are the same."
        : [
            `${counts.changed.toLocaleString()} field${counts.changed === 1 ? "" : "s"} differ`,
            `${counts.a.toLocaleString()} only in packet ${a.number}`,
            `${counts.b.toLocaleString()} only in packet ${b.number}`,
          ].join(" · ");
    const shown = state.onlyDifferences ? state.rows.filter((r) => r.differs) : state.rows;
    const frag = document.createDocumentFragment();
    drawn.clear();
    for (const r of shown.slice(0, MAX_ROWS)) {
      const tr = row(r, a.number, b.number);
      drawn.set(r, tr);
      frag.append(tr);
    }
    if (shown.length > MAX_ROWS) {
      frag.append(
        h("tr", {}, [
          h("td", { colspan: "3", class: "cmp-more" }, [
            `${(shown.length - MAX_ROWS).toLocaleString()} more rows not shown.`,
          ]),
        ]),
      );
    }
    body.replaceChildren(frag);
    table.classList.toggle("hidden", !shown.length);
    table.setAttribute("aria-label", `Fields of packets ${a.number} and ${b.number}`);
    same.classList.toggle("hidden", shown.length > 0 || !state.rows.length);
    if (!shown.length && table.contains(document.activeElement)) {
      kit.focusFirst(showAll, only); // (a hidden table can't keep it)
    }
    updateStepper();
  }

  /**
   * What a row's mark says, for screen readers and as its tooltip.
   * @param {string} statusName @param {number} na @param {number} nb
   */
  function describe(statusName, na, nb) {
    switch (statusName) {
      case "changed":
        return "Differs";
      case "a":
        return `Only in packet ${na}`;
      case "b":
        return `Only in packet ${nb}`;
      default:
        return "Same";
    }
  }

  /** @param {any} r @param {number} na @param {number} nb */
  function row(r, na, nb) {
    const what = describe(r.status, na, nb);
    const glyph = { changed: "diff-modified", a: "diff-removed", b: "diff-added" }[
      /** @type {"changed" | "a" | "b"} */ (r.status)
    ];
    const mark = h("td", { class: "cmp-mark", title: what }, [
      ...(glyph ? [icon(glyph)] : []),
      h("span", { class: "visually-hidden" }, [what]),
    ]);
    /** @param {string | null} text @param {string} side */
    const cell = (text, side) => {
      const td = h("td", { class: `cmp-cell cmp-${side}` }, [text ?? ""]);
      td.style.paddingLeft = `calc(var(--space-4) + ${r.depth * INDENT}px)`;
      return td;
    };
    const current = r === state.current;
    const tr = h(
      "tr",
      {
        class: `cmp-${r.status}${r.depth === 0 ? " cmp-proto" : ""}${current ? " cmp-current" : ""}`,
        ...(current ? { "aria-current": "true" } : {}),
      },
      [mark, cell(r.a, "a"), cell(r.b, "b")],
    );
    return tr;
  }

  vscode.postMessage({ type: "ready" });
})();
