// @ts-check
/**
 * What the panels share (a classic script: exposes `window.PcapPanel`):
 * Codicons, buttons with an icon before their label, and row menus for their
 * tables and lists on top of menus.js (right-click, Shift+F10 or the menu
 * key on the selected row).
 */
(function () {
  "use strict";

  /**
   * An element with attributes (`class` too) and children: what every panel
   * builds its page with (never markup, so packet text stays text).
   * @param {string} tag
   * @param {Record<string, string>} [attrs]
   * @param {(Node | string)[]} [children]
   */
  function h(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, v);
    }
    node.append(...children);
    return node;
  }

  /**
   * An SVG element with attributes and, optionally, its text (charts and maps).
   * @param {string} tag
   * @param {Record<string, string | number>} [attrs]
   * @param {string} [text]
   */
  function s(tag, attrs = {}, text) {
    const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs)) {
      node.setAttribute(k, String(v));
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  /** A Codicons glyph (codicons/codicon.css), hidden from screen readers. @param {string} name */
  function icon(name) {
    const span = document.createElement("span");
    span.className = `codicon codicon-${name}`;
    span.setAttribute("aria-hidden", "true");
    return span;
  }

  /**
   * Put a Codicon before a button's label (its text stays its name).
   * @template {HTMLElement} T @param {T} button @param {string} name @returns {T}
   */
  function withIcon(button, name) {
    button.classList.add("with-icon");
    button.prepend(icon(name));
    return button;
  }

  /**
   * Shift+F10 and the menu key: Chromium turns them into "contextmenu" on
   * Windows and Linux but not on macOS, so they're handled here, and the
   * "contextmenu" that may follow them is ignored.
   */
  let keyMenuAt = -Infinity;

  /**
   * A menu for the rows of a table or list: right-click a row (it is selected
   * first), or Shift+F10 / the menu key while the focus is inside `container`
   * (the selected row's menu, below it).
   * @param {HTMLElement} container
   * @param {object} spec
   * @param {string} spec.rows a selector for the rows inside `container`
   * @param {string} [spec.selected] a selector for the selected row ("<rows>.selected")
   * @param {(row: HTMLElement) => void} spec.select selects a row (a click on it, say)
   * @param {(row: HTMLElement, cell: HTMLElement | null) => any[] | null} spec.entries
   *   the menu's entries (menus.js), or null for none
   */
  function rowMenu(container, spec) {
    const menus = /** @type {any} */ (window).PcapMenus;
    const selected = spec.selected ?? `${spec.rows}.selected`;
    /**
     * @param {HTMLElement | null} row @param {HTMLElement | null} cell
     * @param {number | null} x @param {number | null} y
     */
    const open = (row, cell, x, y) => {
      if (!row) {
        return false;
      }
      spec.select(row);
      // (Selecting may draw the rows again: the menu is the row's as it is now.)
      const current = /** @type {HTMLElement} */ (container.querySelector(selected) ?? row);
      const entries = spec.entries(current, cell);
      if (!entries || !entries.length) {
        return false;
      }
      const rect = current.getBoundingClientRect();
      menus.show(x ?? rect.left + 24, y ?? rect.bottom, entries);
      return true;
    };
    container.addEventListener("contextmenu", (e) => {
      const target = /** @type {HTMLElement} */ (e.target);
      const fromKeys = e.button !== 2;
      if (fromKeys && Date.now() - keyMenuAt < 1000) {
        e.preventDefault(); // (already opened on the key)
        return;
      }
      const row = /** @type {HTMLElement | null} */ (target.closest(spec.rows));
      const pick = row && container.contains(row) ? row : null;
      const opened = fromKeys
        ? open(container.querySelector(selected), null, null, null)
        : open(
            pick,
            /** @type {HTMLElement | null} */ (target.closest("td, th")),
            e.clientX,
            e.clientY,
          );
      if (opened) {
        e.preventDefault();
      }
    });
    container.addEventListener("keydown", (e) => {
      if ((e.key === "F10" && e.shiftKey) || e.key === "ContextMenu") {
        if (open(container.querySelector(selected), null, null, null)) {
          e.preventDefault();
          keyMenuAt = Date.now();
        }
      }
    });
  }

  /**
   * The width of one character of a monospaced SVG text class, measured in
   * `svg` (which must be on the page), else `fallback`: the sequence
   * diagrams cut their labels by it, and a guess cut them too late.
   * @param {SVGSVGElement} svg @param {string} className @param {number} fallback
   */
  function charWidth(svg, className, fallback) {
    const probe = /** @type {SVGTextElement} */ (s("text", { class: className, x: 0, y: -100 }));
    probe.textContent = "0".repeat(20);
    svg.append(probe);
    const width = probe.getComputedTextLength() / 20;
    probe.remove();
    return width > 0 ? width : fallback;
  }

  /** How long a copy button says "Copied". */
  const COPIED_MS = 1500;
  /** @type {WeakMap<HTMLElement, {children: Node[], timer: number}>} */
  const copiedButtons = new WeakMap();
  /** @type {HTMLElement | null} */
  let live = null;

  /**
   * Say something short to screen readers (a polite live region of the panel's own).
   * @param {string} text
   */
  function announce(text) {
    if (!live) {
      live = h("div", {
        id: "panel-announce",
        class: "visually-hidden",
        role: "status",
        "aria-live": "polite",
      });
      document.body.append(live);
    }
    const region = live;
    region.textContent = "";
    // (Cleared first, so the same words twice are read twice.)
    setTimeout(() => (region.textContent = text), 50);
  }

  /**
   * After a copy (the host writes the clipboard): the button, when there is
   * one, shows a check and "Copied" for a moment, keeping its width so the
   * toolbar doesn't move; screen readers hear "Copied" either way (a menu's
   * Copy too). VS Code's status bar said so only at the window's bottom.
   * @param {HTMLElement | null} [button]
   */
  function copied(button) {
    announce("Copied");
    if (!button) {
      return;
    }
    const was = copiedButtons.get(button);
    if (was) {
      clearTimeout(was.timer);
    } else {
      button.style.minWidth = `${button.getBoundingClientRect().width}px`;
    }
    const children = was ? was.children : [...button.childNodes];
    if (!was) {
      button.replaceChildren(icon("check"), "Copied");
      button.classList.add("copied");
    }
    const timer = window.setTimeout(() => {
      copiedButtons.delete(button);
      button.replaceChildren(...children);
      button.classList.remove("copied");
      button.style.minWidth = "";
    }, COPIED_MS);
    copiedButtons.set(button, { children, timer });
  }

  /**
   * Focus a panel's main table, list or chart when its first content
   * arrives and nothing in the panel has the focus yet: a panel opened with
   * the keyboard started on the page itself, with the toolbar to Tab
   * through first. A control the user already chose keeps the focus.
   * @param {Element | null | undefined} target
   */
  function focusIfIdle(target) {
    const active = document.activeElement;
    if (target instanceof HTMLElement && (!active || active === document.body)) {
      target.focus({ preventScroll: true });
    }
  }

  /**
   * Focus the first candidate that can take it (on the page, not disabled,
   * not hidden): where the focus goes after a row it was in is redrawn,
   * moved or removed, which left it on the page.
   * @param {...(Element | null | undefined)} candidates
   */
  function focusFirst(...candidates) {
    for (const c of candidates) {
      if (
        c instanceof HTMLElement &&
        c.isConnected &&
        !(/** @type {HTMLButtonElement} */ (c).disabled) &&
        c.getClientRects().length
      ) {
        c.focus();
        return c;
      }
    }
    return null;
  }

  /** @type {any} */ (window).PcapPanel = {
    h,
    s,
    icon,
    withIcon,
    rowMenu,
    charWidth,
    announce,
    copied,
    focusIfIdle,
    focusFirst,
  };
})();
