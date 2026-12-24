// What VS Code's webviews show, read through its debugging port (Chrome's
// DevTools protocol): a webview's document is out of an extension's reach.
"use strict";

const later = (/** @type {number} */ ms) => new Promise((r) => setTimeout(r, ms));

/** One webview's end of the protocol. */
class Target {
  constructor(/** @type {string} */ url) {
    this.socket = new WebSocket(url);
    this.next = 0;
    /** @type {Map<number, (answer: any) => void>} */
    this.waiting = new Map();
    /** What went wrong in it, @type {string[]} */
    this.wrong = [];
    this.socket.onmessage = (e) => this.heard(JSON.parse(String(e.data)));
    this.socket.onclose = () => {
      this.gone = true;
      this.waiting.forEach((answer) => answer({}));
    };
    this.gone = false;
    this.opened = new Promise((resolve) => {
      this.socket.onopen = () => resolve(true);
      this.socket.onerror = () => resolve(false);
      setTimeout(() => resolve(false), 5000);
    });
  }

  heard(/** @type {any} */ m) {
    const answer = m.id && this.waiting.get(m.id);
    if (answer) {
      this.waiting.delete(m.id);
      answer(m);
    } else if (m.method === "Runtime.exceptionThrown") {
      const d = m.params.exceptionDetails;
      this.wrong.push(`a script's error: ${(d.exception && d.exception.description) || d.text}`);
    } else if (m.method === "Log.entryAdded" && m.params.entry.source === "security") {
      this.wrong.push(`its content policy: ${m.params.entry.text}`);
    }
  }

  /** @returns {Promise<any>} */
  ask(/** @type {string} */ method, params = {}) {
    if (this.gone) {
      return Promise.resolve({});
    }
    const id = ++this.next;
    return new Promise((resolve) => {
      // (A webview may go without a word.)
      const timer = setTimeout(() => resolve({}), 5000);
      this.waiting.set(id, (m) => {
        clearTimeout(timer);
        resolve(m);
      });
      this.socket.send(JSON.stringify({ id, method, params }));
    });
  }

  async start() {
    if (await this.opened) {
      // (What was thrown and logged before is told again.)
      await this.ask("Runtime.enable");
      await this.ask("Log.enable");
    }
    return this;
  }

  /**
   * What it shows: its page is a frame within VS Code's own. `null`: no
   * page yet.
   * @returns {Promise<{ text: string, loading: boolean } | null>}
   */
  async shown() {
    const expression = `(() => {
      const frame = document.getElementById("active-frame");
      const page = frame && frame.contentDocument;
      if (!page || !page.body || !page.body.dataset.page) return null;
      const loading = page.getElementById("loading");
      return { text: page.body.innerText, loading: !loading || !loading.hidden };
    })()`;
    const answer = await this.ask("Runtime.evaluate", { expression, returnByValue: true });
    return (answer.result && answer.result.result && answer.result.result.value) || null;
  }
}

/** VS Code's webviews. */
class Pages {
  constructor(/** @type {number} */ port) {
    this.port = port;
    /** @type {Map<string, Target>} */
    this.targets = new Map();
  }

  /** Those there are now. */
  async all() {
    /** @type {any} */
    const list = await (await fetch(`http://127.0.0.1:${this.port}/json/list`)).json();
    const webviews = list.filter((/** @type {any} */ t) => t.type !== "service_worker" && String(t.url).startsWith("vscode-webview://"));
    const now = new Map();
    for (const t of webviews) {
      now.set(t.id, this.targets.get(t.id) || (await new Target(t.webSocketDebuggerUrl).start()));
    }
    this.targets = now;
    return [...now.values()];
  }

  /**
   * Waits for the one page there is to be drawn, with `text` in it, for
   * `patience` ms at most: what it shows, and what is wrong with it.
   */
  async drawn(/** @type {string} */ text, /** @type {number} */ patience) {
    const until = Date.now() + patience;
    let last = null;
    while (Date.now() < until) {
      for (const target of await this.all()) {
        const shown = await target.shown();
        if (!shown) {
          continue;
        }
        last = shown;
        if (!shown.loading && shown.text.trim() && shown.text.includes(text)) {
          // (What it does once drawn may go wrong yet.)
          await later(100);
          return { text: shown.text, wrong: target.wrong };
        }
      }
      await later(100);
    }
    const wrong = [...this.targets.values()].flatMap((t) => t.wrong);
    const instead = last ? `${last.loading ? "still loading; " : ""}it shows ${JSON.stringify(last.text.slice(0, 300))}` : "no page";
    return { text: "", wrong: [...wrong, `not drawn${text ? ` with "${text}"` : ""}: ${instead}`] };
  }

  /** Waits for every page to be gone. */
  async closed(/** @type {number} */ patience) {
    const until = Date.now() + patience;
    while (Date.now() < until && (await this.all()).length) {
      await later(50);
    }
  }
}

module.exports = { Pages };
