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

  // The page's own state is kept by its kind, beside what it shows: a
  // listing's view isn't a datum's.
  const kept = () => (api && api.getState()) || {};
  const keep = () => page && api.setState({ ...kept(), page: { visits: page.visits, at: page.at } });
  if (typeof acquire === "function") {
    window.acquireVsCodeApi = () => {
      api = acquire();
      keep();
      return {
        postMessage: (m) => api.postMessage(aside && m && (m.command === "inspect" || m.command === "disassemble") ? { ...m, aside } : m),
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
