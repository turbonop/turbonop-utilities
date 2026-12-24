// What every page has, before its own scripts: its place in VS Code's
// state, so that it comes back after a reload with what it showed (the
// extension's pages.js gives that, in the body's data-page); Back and
// Forward, over a page that followed links; and Ctrl+click (or the middle
// button) on a link, which opens it in a page of its own.
"use strict";

(function () {
  const acquire = window.acquireVsCodeApi;
  let page = JSON.parse(document.body.dataset.page || "null");
  let api = null;
  let aside = false;
  // What a link asks for that Ctrl+click opens in a page of its own.
  const ASIDE = ["inspect", "disassemble", "layout", "beforeAfter", "ask"];

  // The page's own state is kept by its kind, beside what it shows: a
  // listing's view isn't a datum's.
  const kept = () => (api && api.getState()) || {};
  const keep = () => page && api.setState({ ...kept(), page: { visits: page.visits, at: page.at } });
  if (typeof acquire === "function") {
    window.acquireVsCodeApi = () => {
      api = acquire();
      keep();
      return {
        postMessage: (m) => api.postMessage(aside && m && ASIDE.includes(m.command) ? { ...m, aside } : m),
        getState: () => (page ? (kept().views || {})[page.kind] : api.getState()),
        setState: (s) => {
          if (page) {
            api.setState({ ...kept(), views: { ...kept().views, [page.kind]: s } });
          } else {
            api.setState(s);
          }
          return s;
        },
      };
    };
  }

  /**
   * What VS Code's context menu needs for a symbol's name: its binary, and
   * its kind ("code" or "data"), if known. (An element's data-vscode-context.)
   */
  window.hexcSymbolContext = (file, name, kind) =>
    JSON.stringify({ webviewSection: "symbol", file, name, symbolKind: kind, canQuery: true, canData: true, preventDefaultContextMenuItems: true });

  /**
   * A symbol's name as a link to its page, with the context menu symbols
   * have; as it is, if it stands for no symbol ("(in no symbol)", "[section .data]").
   */
  window.hexcSymbolLink = (file, name, kind) => {
    if (!file || !name || /^(\[|\((?!anonymous namespace\)))/.test(name)) {
      return name;
    }
    const a = document.createElement("a");
    a.href = "#";
    a.className = "sym";
    a.textContent = name;
    a.title = `Open ${name} (${kind || "code or data"}); right-click for more`;
    a.setAttribute("data-vscode-context", window.hexcSymbolContext(file, name, kind));
    a.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      if (api) {
        api.postMessage({ command: "inspect", name, hint: kind, aside });
      }
    });
    return a;
  };
  /** The same, as a sortable table's cell (table.js). */
  window.hexcSymbolCell = (file, name, kind) => {
    // (Made as its row is drawn: a table may have a great many.)
    return { text: name, sort: name, node: () => window.hexcSymbolLink(file, name, kind) };
  };

  function draw() {
    const nav = document.getElementById("history");
    if (!nav || !page) {
      return;
    }
    const button = (command, arrow, title, key) => {
      const b = document.createElement("button");
      b.className = command;
      b.textContent = title ? (command === "back" ? `${arrow} ${title}` : `${title} ${arrow}`) : arrow;
      b.title = title ? `${key}: ${title}` : "";
      b.setAttribute("aria-label", `${command === "back" ? "Back" : "Forward"}${title ? ` to ${title}` : ""}`);
      b.disabled = !title;
      b.addEventListener("click", () => api && api.postMessage({ command }));
      return b;
    };
    nav.hidden = !page.back && !page.forward;
    nav.replaceChildren(button("back", "←", page.back, "Back (Alt+Left)"), button("forward", "→", page.forward, "Forward (Alt+Right)"));
  }

  // Every script of the page has run, and listens: the extension's pages.js
  // tells it nothing before.
  window.addEventListener("load", () => {
    if (page && api) {
      api.postMessage({ command: "listening", visit: page.visit });
    }
  });

  window.addEventListener("message", (e) => {
    if (e.data && e.data.kind === "visits") {
      e.stopImmediatePropagation();
      page = e.data.page;
      keep();
      draw();
    }
  });

  // (Before the link's own handler, which posts what it opens.)
  const during = (e) => {
    aside = e.ctrlKey || e.metaKey || e.button === 1;
    setTimeout(() => (aside = false), 0);
  };
  document.addEventListener("click", during, true);
  document.addEventListener("auxclick", (e) => {
    const link = e.button === 1 && e.target.closest && e.target.closest('a[href="#"]');
    if (link) {
      e.preventDefault();
      link.dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true, ctrlKey: true }));
    }
  });
  // (The mouse's own back and forward buttons.)
  document.addEventListener("mouseup", (e) => {
    if (e.button === 3 || e.button === 4) {
      e.preventDefault();
      if (api) {
        api.postMessage({ command: e.button === 3 ? "back" : "forward" });
      }
    }
  });
  draw();
})();

// ------------------------------------------- what the pages draw with

/** Gives element `e` its attributes: "on..." a listener, and any other as text. */
function setAttribute(e, name, value) {
  if (name.startsWith("on")) {
    e.addEventListener(name.slice(2), value);
  } else {
    e.setAttribute(name, value === true ? "" : value);
  }
}

/** Puts `children` (nodes, or text; lists of them; null and false for none) in `e`. */
function appendAll(e, children) {
  for (const c of children.flat(Infinity)) {
    if (c !== undefined && c !== null && c !== false) {
      e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
  }
  return e;
}

/**
 * An element: `attrs` its attributes ("class", "on..." listeners, `style`
 * an object; undefined, null, and false leave one out), and its children
 * (see appendAll).
 */
function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) {
      continue;
    }
    if (k === "class") {
      e.className = v;
    } else if (k === "style") {
      // (By the DOM: the page's policy refuses a style attribute.)
      Object.assign(e.style, v);
    } else {
      setAttribute(e, k, v);
    }
  }
  return appendAll(e, children);
}

/** An SVG element, as `el` makes HTML's. */
function svgEl(tag, attrs, ...children) {
  const e = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    setAttribute(e, k, v);
  }
  return appendAll(e, children);
}

/** A tree row's indentation, `depth` deep. */
function guides(depth) {
  return Array.from({ length: depth }, () => el("span", { class: "guide none" }));
}

/**
 * The heading of a column that sorts: `sort` ({ key, desc }) is the order
 * now, `onclick` changes it, and `more` has its class and title, if any.
 */
function sortHeading(sort, key, label, onclick, more) {
  const by = sort.key === key;
  return el(
    "th",
    {
      class: ((more && more.class) || "") + " sortable" + (by ? " sorted" : ""),
      title: more && more.title,
      "aria-sort": by ? (sort.desc ? "descending" : "ascending") : undefined,
      onclick,
    },
    label,
    by ? (sort.desc ? " ▾" : " ▴") : ""
  );
}
