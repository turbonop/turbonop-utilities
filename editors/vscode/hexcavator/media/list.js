// Long lists, for the webviews: only the rows in view are drawn, and
// everything else (the keyboard, selecting, copying, finding) looks at every
// row. A page makes a RowList for each of its tables; Ctrl+F opens the
// page's own find, since the browser's sees only what is drawn.
//
// Plain functions and classes, no DOM until used: the arithmetic is tested
// under Node.
"use strict";

// ------------------------------------------------------------------- where

// The tallest a list's rows are together, in pixels. (Browsers stop an
// element at 16 to 33 million; a list taller than this is scaled.)
const TALLEST = 8000000;

/**
 * Where a list of `count` rows of `row` pixels is, scrolled so that `y` of
 * its pixels are above the view's top, `view` pixels tall. Past TALLEST the
 * list is shorter than its rows: `real` is its height, `whole` its rows'.
 * Between its ends, y and the rows' own offset are in proportion; before
 * and after them, pixel for pixel.
 */
class Extent {
  constructor(count, row, view, tallest) {
    this.count = count;
    this.row = row;
    this.view = view;
    this.whole = count * row;
    this.real = Math.min(this.whole, Math.max(tallest || TALLEST, 4 * view));
    this.scaled = this.real < this.whole;
    this.rowsRange = this.whole - view;
    this.realRange = this.real - view;
  }

  /** The offset into the rows shown at the view's top. */
  toRows(y) {
    if (!this.scaled || y <= 0) {
      return y;
    }
    return y >= this.realRange ? this.rowsRange + (y - this.realRange) : (y * this.rowsRange) / this.realRange;
  }

  /** The other way: how far to scroll for `v` of the rows to be above the top. */
  toReal(v) {
    if (!this.scaled || v <= 0) {
      return v;
    }
    return v >= this.rowsRange ? this.realRange + (v - this.rowsRange) : (v * this.realRange) / this.rowsRange;
  }

  /**
   * The rows to draw (first, last: past the end) with `v` of them above the
   * view's top and `y` of the list, `more` rows beyond the view each way;
   * and the space before and after them.
   */
  window(y, v, more) {
    const { count, row, view, real } = this;
    let first = Math.max(0, Math.floor(v / row) - more, Math.ceil((v - y) / row));
    first = Math.min(first, count);
    let last = Math.min(count, Math.ceil((v + view) / row) + more, Math.floor((real + v - y) / row + 1e-6));
    last = Math.max(first, last);
    const before = first * row - (v - y);
    return { first, last, before, after: Math.max(0, real - before - (last - first) * row) };
  }
}

// ------------------------------------------------------------ rows that come

/** Rows asked for at a time: to show, and to look through (find, copy). */
const PAGE = 200;
const MANY = 20000;

/**
 * The rows of a list that hexcavator keeps: only those that come into view
 * are asked for, a page at a time. `ask({ generation, from, n })` asks for
 * `n` rows from row `from`; came() takes the answer. A new filter or order
 * is a new `generation`: answers to an older one are dropped.
 */
class PagedRows {
  constructor(ask) {
    this.asks = ask;
    this.generation = 0;
    this.restart();
  }

  /** Forgets the rows: another list's come. */
  restart() {
    this.generation++;
    this.rows = new Map();
    this.asked = new Set();
    this.waiting = [];
    /** How many there are; null until an answer says. */
    this.count = null;
  }

  /** Row `i`, if it has come. */
  get(i) {
    return this.rows.get(i);
  }

  request(from, n) {
    this.asks({ generation: this.generation, from, n });
  }

  /** Rows `a` to `b` (past the end) are wanted: asked for, unless they have been. */
  need(a, b) {
    for (let from = Math.floor(a / PAGE) * PAGE; from < Math.max(b, a + 1); from += PAGE) {
      if (!this.asked.has(from)) {
        this.asked.add(from);
        this.request(from, PAGE);
      }
    }
  }

  /** The first row that hasn't come. */
  missing() {
    let k = 0;
    while (k < this.count && this.rows.has(k)) {
      k++;
    }
    return k;
  }

  /** Runs `done` once every row has come (to look through them all). */
  every(done) {
    if (this.count !== null && this.missing() >= this.count) {
      done();
      return;
    }
    this.waiting.push(done);
    if (this.waiting.length === 1 && this.count !== null) {
      this.request(this.missing(), MANY);
    }
  }

  /**
   * `rows` came, from row `from` of `count`; `show()` draws them, before
   * what waits for every row goes on. Whether they are this list's.
   */
  came({ generation, from, count, rows }, show) {
    if (generation !== this.generation) {
      return false;
    }
    const had = this.rows.size;
    this.count = count;
    rows.forEach((row, k) => this.rows.set(from + k, row));
    if (show) {
      show();
    }
    if (this.waiting.length) {
      const next = this.missing();
      // (An answer that gave nothing new: there is no more to have.)
      if (next < count && this.rows.size > had) {
        this.request(next, MANY);
      } else {
        this.waiting.splice(0).forEach((done) => done());
      }
    }
    return true;
  }
}

// --------------------------------------------------------------- selections

/** Selected rows, as sorted ranges [from, to] that don't touch. */
const ranges = {
  has: (list, i) => list.some(([a, b]) => i >= a && i <= b),
  size: (list) => list.reduce((n, [a, b]) => n + b - a + 1, 0),
  add(list, from, to) {
    const out = [];
    let [a, b] = from <= to ? [from, to] : [to, from];
    for (const [c, d] of list) {
      if (d < a - 1 || c > b + 1) {
        out.push([c, d]);
      } else {
        a = Math.min(a, c);
        b = Math.max(b, d);
      }
    }
    out.push([a, b]);
    return out.sort((x, y) => x[0] - y[0]);
  },
  remove(list, i) {
    return list.flatMap(([a, b]) => (i < a || i > b ? [[a, b]] : [[a, i - 1], [i + 1, b]].filter(([c, d]) => c <= d)));
  },
};

// ---------------------------------------------------------------- long work

/**
 * Runs `steps` (an iterator; its return value is the result) to its end,
 * then `done(result)`: at once if that takes under `at once` ms, else a
 * little at a time, so that the page never stalls. Returns a function that
 * stops it. (Each step should be short: a millisecond or so.)
 */
function gradually(steps, done, slice) {
  const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());
  let stopped = false;
  const run = () => {
    if (stopped) {
      return;
    }
    const until = now() + (slice || 20);
    for (;;) {
      const r = steps.next();
      if (r.done) {
        done(r.value);
        return;
      }
      if (now() >= until) {
        setTimeout(run, 0);
        return;
      }
    }
  };
  run();
  return () => {
    stopped = true;
  };
}

/** The numbers i < count for which `test(i)`, as steps. */
function* scan(count, test, from) {
  const out = [];
  for (let k = 0; k < count; k++) {
    const i = from ? from[k] : k;
    if (test(i)) {
      out.push(i);
    }
    if ((k & 1023) === 1023) {
      yield;
    }
  }
  return out;
}

/** `order` (numbers) sorted by `compare`, as steps: runs, then merges. */
function* sorted(order, compare) {
  const n = order.length;
  const RUN = 2048;
  let ordered = true;
  for (let i = 1; i < n && ordered; i++) {
    ordered = compare(order[i - 1], order[i]) <= 0;
    if ((i & 4095) === 0) {
      yield;
    }
  }
  if (ordered) {
    return order;
  }
  let from = new Array(n);
  for (let a = 0; a < n; a += RUN) {
    const run = order.slice(a, a + RUN).sort(compare);
    for (let k = 0; k < run.length; k++) {
      from[a + k] = run[k];
    }
    yield;
  }
  let to = new Array(n);
  for (let width = RUN; width < n; width *= 2) {
    for (let a = 0; a < n; a += 2 * width) {
      const mid = Math.min(a + width, n);
      const end = Math.min(a + 2 * width, n);
      let i = a;
      let j = mid;
      for (let k = a; k < end; k++) {
        to[k] = i < mid && (j >= end || compare(from[i], from[j]) <= 0) ? from[i++] : from[j++];
        if ((k & 4095) === 4095) {
          yield;
        }
      }
    }
    [from, to] = [to, from];
  }
  return from;
}

// ----------------------------------------------------------------- the list

/** Every list on the page (those of tables since replaced are dropped). */
const lists = new Set();
/** The list the keyboard is for: the last clicked or focused. */
let active = null;
let listIds = 0;

function liveLists() {
  for (const l of lists) {
    if (l.mounted && !l.table.isConnected) {
      l.gone();
    }
  }
  return [...lists]
    .filter((l) => l.table.isConnected)
    .sort((a, b) => (a.table.compareDocumentPosition(b.table) & Node.DOCUMENT_POSITION_FOLLOWING ? -1 : 1));
}

const isTyping = (t) => !!t && (t.tagName === "INPUT" ? !/^(checkbox|radio|button)$/.test(t.type) : t.tagName === "TEXTAREA" || t.tagName === "SELECT" || !!t.isContentEditable);

/** The nearest element around `e` that scrolls up and down. */
function scrollerOf(e) {
  for (let p = e.parentElement; p; p = p.parentElement) {
    if (/auto|scroll/.test(getComputedStyle(p).overflowY)) {
      return p;
    }
  }
  return document.scrollingElement || document.documentElement;
}

/**
 * The rows of `table` (its body `body`; a <table>, or any element whose
 * rows are elements), drawn as they come into view.
 *
 *   count()       how many rows
 *   row(i)        row i's element (made each time it comes into view)
 *   text(i)       its text, a tab between columns: what copying gives, and
 *                 what find looks in (unless `find`)
 *   height        a row's height (measured once drawn)
 *   prose         (of a short list) text to select and copy as any text is:
 *                 no cursor, only find
 *   whole         draw every row, however tall each (short lists)
 *   scroller      what scrolls (found, if not given)
 *   open(i, e)    Enter
 *   key(e, i, list)  another key, with the cursor's row (-1: none); true if
 *                 used
 *   select(i)     the cursor moved to row i
 *   keep(i)       a row's identity: the cursor stays on it through refresh()
 *   need(a, b)    rows a to b are about to be shown (to fetch them)
 *   all(done)     fetch every row, then done()
 *   find          { count(), text(i), go(i), start(done) }: what find looks
 *                 in, if not the rows (a tree's closed ones, say)
 *   copy(text)    copies text got too late for the copy event
 *   columns       how many, of a table with no header row
 *   header        false if the table has no header row
 */
class RowList {
  constructor(table, body, options) {
    this.table = table;
    this.body = body;
    this.o = options;
    this.id = `rows${++listIds}`;
    this.height = options.height || 22;
    this.drawn = new Map();
    this.stale = [];
    this.cursor = -1;
    this.anchor = -1;
    this.selected = [];
    this.pin = null;
    this.mounted = false;
    this.scroller = options.scroller || null;
    this.header = options.header === false ? 0 : 1;
    const isTable = body.tagName === "TBODY";
    const spacer = () => {
      const s = document.createElement(isTable ? "tr" : "div");
      s.className = "spacer";
      s.setAttribute("aria-hidden", "true");
      if (isTable) {
        const td = document.createElement("td");
        // (No more than there are: each would be a column, with its share.)
        td.colSpan = options.columns || (table.tHead ? table.tHead.rows[0].cells.length : 1);
        s.append(td);
      }
      return s;
    };
    this.before = spacer();
    this.after = spacer();
    this.fixed = !options.whole;
    table.classList.toggle("fixedrows", this.fixed);
    if (!options.prose) {
      table.tabIndex = 0;
      if (!table.hasAttribute("role")) {
        table.setAttribute("role", "grid");
      }
      table.setAttribute("aria-multiselectable", "true");
    }
    if (this.header && table.tHead && table.tHead.rows[0]) {
      table.tHead.rows[0].setAttribute("aria-rowindex", "1");
    }
    table.addEventListener("focus", () => (active = this));
    body.addEventListener("mousedown", (e) => this.mousedown(e));
    // (A click with no mouse, as a screen reader's: it selects too.)
    body.addEventListener("click", (e) => e.detail === 0 && this.mousedown(e));
    body.addEventListener("contextmenu", (e) => this.contextmenu(e));
    this.onscroll = () => (this.table.isConnected ? this.paint() : this.gone());
    this.onwheel = (e) => this.wheel(e);
    lists.add(this);
    this.count = options.count();
    findSoon();
    // (Drawn as soon as the page has put the table where it goes.)
    queueMicrotask(() => this.paint());
  }

  /** The list's table is no longer on the page. */
  gone() {
    if (this.scroller) {
      this.scroller.removeEventListener("scroll", this.onscroll);
      this.scroller.removeEventListener("wheel", this.onwheel);
    }
    if (this.watch) {
      this.watch.disconnect();
    }
    lists.delete(this);
    if (active === this) {
      active = null;
    }
  }

  mount() {
    this.scroller = this.scroller || scrollerOf(this.table);
    this.scroller.addEventListener("scroll", this.onscroll, { passive: true });
    this.scroller.addEventListener("wheel", this.onwheel, { passive: false });
    if (typeof ResizeObserver !== "undefined") {
      this.watch = new ResizeObserver(this.onscroll);
      this.watch.observe(this.scroller);
    }
    this.mounted = true;
  }

  /** The rows changed: all drawn again, the cursor on the row it was on. */
  refresh(options) {
    Object.assign(this.o, options || {});
    const key = this.cursor >= 0 ? this.cursorKey : undefined;
    this.count = this.o.count();
    let at = -1;
    if (key !== undefined && this.o.keep) {
      for (let i = 0; i < this.count && at < 0; i++) {
        at = this.o.keep(i) === key ? i : -1;
      }
    }
    this.put(at);
    this.pin = null;
    findSoon();
    this.redraw();
  }

  /** Rows `from` to `to` (past the end) have come, or changed: drawn anew. */
  renew(from, to) {
    for (const [k, e] of this.drawn) {
      if (k >= from && k < to) {
        // (It goes once the new are there: see redraw.)
        this.stale.push(e);
        this.drawn.delete(k);
      }
    }
    this.paint();
  }

  /** The same rows, each drawn anew. */
  redraw() {
    // (The old go once the new are there: with neither, the list would be
    // shorter for a moment, and its scroller stop short.)
    this.stale.push(...this.drawn.values());
    this.drawn.clear();
    this.paint();
    // (Fewer rows than before: the scroller may have stopped short, just
    // now, of where it was.)
    this.paint();
  }

  /** Where the list is in its scroller. */
  place() {
    const s = this.scroller;
    const page = s === document.scrollingElement;
    const box = this.body.getBoundingClientRect();
    const top = page ? 0 : s.getBoundingClientRect().top + s.clientTop;
    const y = top - box.top;
    const extent = new Extent(this.count, this.height, s.clientHeight || 600);
    const pinned = this.pin && Math.abs(this.pin.y - y) < 1.5 && this.pin.count === this.count;
    return { y, v: pinned ? this.pin.v : extent.toRows(y), extent };
  }

  /** What covers the rows at the top of the view: the headings that stay there. */
  covered() {
    const head = this.table.tHead;
    let h = 0;
    if (head && head.rows[0] && head.rows[0].cells[0]) {
      const th = head.rows[0].cells[0];
      const style = getComputedStyle(th);
      if (style.position === "sticky") {
        // (It stops at the scroller's padding, and `top` from there.)
        h = th.offsetHeight + (parseFloat(style.top) || 0) + (parseFloat(getComputedStyle(this.scroller).paddingTop) || 0);
      }
    }
    return h;
  }

  paint() {
    if (!this.table.isConnected) {
      return;
    }
    if (!this.mounted) {
      this.mount();
    }
    // (In a closed card, say: nothing to see.)
    if (this.fixed && !this.table.getClientRects().length) {
      return;
    }
    if (!this.o.prose) {
      this.table.setAttribute("aria-rowcount", String(this.count + this.header));
    }
    let w = { first: 0, last: this.count, before: 0, after: 0 };
    if (this.fixed) {
      const p = this.place();
      w = p.extent.window(p.y, p.v, 20);
    }
    if (this.o.need && w.last > w.first) {
      this.o.need(w.first, w.last);
    }
    const focus = this.body.contains(document.activeElement) ? document.activeElement : null;
    for (const [k, e] of this.drawn) {
      if (k < w.first || k >= w.last) {
        e.remove();
        this.drawn.delete(k);
      }
    }
    if (this.fixed) {
      if (this.before.parentNode !== this.body || this.after.parentNode !== this.body) {
        this.body.replaceChildren(this.before, ...this.drawn.values(), this.after);
      }
      this.before.style.height = w.before + "px";
      this.after.style.height = w.after + "px";
      this.before.hidden = w.before <= 0;
      this.after.hidden = w.after <= 0;
    }
    let fresh = false;
    let next = this.fixed ? this.after : null;
    for (let k = w.last - 1; k >= w.first; k--) {
      let e = this.drawn.get(k);
      if (!e) {
        e = this.o.row(k);
        if (!this.o.prose) {
          e.setAttribute("aria-rowindex", String(k + 1 + this.header));
          e.id = `${this.id}-${k}`;
        }
        e.dataset.row = String(k);
        this.drawn.set(k, e);
        fresh = true;
      }
      if (e.parentNode !== this.body || e.nextSibling !== next) {
        this.body.insertBefore(e, next);
      }
      next = e;
    }
    for (const e of this.stale.splice(0)) {
      e.remove();
    }
    this.mark();
    // (A link in a row that scrolled away: the list keeps the keyboard.)
    if (focus && !focus.isConnected) {
      this.table.focus({ preventScroll: true });
    }
    if (fresh) {
      this.measure(w);
      drawFound(this);
    }
  }

  /** Rows drawn taller than thought (a larger font): their height, once (each is as tall). */
  measure(w) {
    if (!this.fixed || w.last - w.first < 1 || this.measured) {
      return;
    }
    this.measured = true;
    const a = this.drawn.get(w.first).getBoundingClientRect();
    const b = this.drawn.get(w.last - 1).getBoundingClientRect();
    const h = (b.bottom - a.top) / (w.last - w.first);
    if (h > 0 && Math.abs(h - this.height) > 0.05) {
      this.height = h;
      this.pin = null;
      this.paint();
    }
  }

  /** The drawn rows' looks: which are selected, which is the cursor's. */
  mark() {
    if (this.o.prose) {
      return;
    }
    for (const [k, e] of this.drawn) {
      const on = ranges.has(this.selected, k);
      e.classList.toggle("selected", on);
      e.classList.toggle("cursor", k === this.cursor);
      e.setAttribute("aria-selected", String(on));
    }
    const at = this.drawn.get(this.cursor);
    if (at) {
      this.table.setAttribute("aria-activedescendant", at.id);
    } else {
      this.table.removeAttribute("aria-activedescendant");
    }
  }

  /** The cursor, and the selection, at row `i` alone (-1: none), not told. */
  put(i) {
    this.cursor = this.anchor = i;
    this.selected = i >= 0 ? [[i, i]] : [];
    this.cursorKey = i >= 0 && this.o.keep ? this.o.keep(i) : undefined;
  }

  /** Moves the cursor to row `i` (extending the selection), in view. */
  move(i, extend, where) {
    if (!this.count) {
      return;
    }
    const to = Math.max(0, Math.min(this.count - 1, i));
    const anchor = this.anchor;
    this.put(to);
    if (extend && anchor >= 0) {
      this.anchor = anchor;
      this.selected = ranges.add([], anchor, to);
    }
    active = this;
    this.reveal(to, where);
    if (this.o.prose) {
      this.put(-1);
    }
    this.mark();
    if (this.o.select) {
      this.o.select(to);
    }
  }

  /** Scrolls row `i` into view: as little as that takes, or to the middle. */
  reveal(i, where) {
    if (!this.mounted) {
      this.paint();
    }
    for (let p = this.table.parentElement; p; p = p.parentElement) {
      if (p.tagName === "DETAILS" && !p.open) {
        p.open = true;
      }
    }
    if (!this.mounted) {
      return;
    }
    const above = this.covered();
    const s = this.scroller;
    if (!this.fixed) {
      this.paint();
      const e = this.drawn.get(i);
      if (e) {
        const r = e.getBoundingClientRect();
        const top = s === document.scrollingElement ? 0 : s.getBoundingClientRect().top;
        if (where === "center" || r.top < top + above || r.bottom > top + s.clientHeight) {
          s.scrollTop += where === "center" ? r.top - top - s.clientHeight / 2 : r.top < top + above ? r.top - top - above : Math.min(r.bottom - top - s.clientHeight, r.top - top - above);
        }
      }
      return;
    }
    const { v, extent } = this.place();
    const top = i * this.height;
    const view = extent.view;
    if (where === "center") {
      this.scrollTo(top - Math.max(above, view / 2));
    } else if (top < v + above) {
      this.scrollTo(top - above);
    } else if (top + this.height > v + view) {
      this.scrollTo(top + this.height - view);
    } else {
      this.paint();
    }
  }

  /** Scrolls so that `v` of the rows' pixels are above the view, exactly. */
  scrollTo(v) {
    const { y, extent } = this.place();
    this.scroller.scrollTop += extent.toReal(v) - y;
    this.pin = null;
    const now = this.place();
    if (extent.scaled && now.y > 0 && now.y < extent.realRange) {
      this.pin = { y: now.y, v, count: this.count };
    }
    this.paint();
  }

  /** (A scaled list turns by the wheel's own pixels, not the scale's.) */
  wheel(e) {
    if (e.ctrlKey || e.shiftKey || !e.deltaY || !this.fixed || !this.table.isConnected || !this.table.getClientRects().length) {
      return;
    }
    const { y, v, extent } = this.place();
    if (!extent.scaled) {
      return;
    }
    const by = e.deltaY * (e.deltaMode === 1 ? this.height : e.deltaMode === 2 ? extent.view : 1);
    if (y + by <= 0 || y >= extent.realRange || v + by >= extent.rowsRange) {
      return;
    }
    e.preventDefault();
    this.scrollTo(v + by);
  }

  rowAt(e) {
    let t = e.target;
    while (t && t.parentNode !== this.body) {
      t = t.parentNode;
    }
    return t && t.dataset && t.dataset.row !== undefined ? Number(t.dataset.row) : -1;
  }

  mousedown(e) {
    const i = this.rowAt(e);
    if (i < 0 || e.button !== 0) {
      return;
    }
    active = this;
    if (this.o.prose) {
      return;
    }
    // (A link or a twisty does what it does; the row is still selected.)
    if (e.shiftKey && this.anchor >= 0) {
      e.preventDefault();
      const anchor = this.anchor;
      this.put(i);
      this.anchor = anchor;
      this.selected = ranges.add([], anchor, i);
    } else if (e.ctrlKey || e.metaKey) {
      const was = this.selected;
      const on = ranges.has(was, i);
      this.put(i);
      this.selected = on ? ranges.remove(was, i) : ranges.add(was, i, i);
    } else {
      this.put(i);
      if (e.type === "mousedown") {
        this.drag(i);
      }
    }
    this.mark();
    this.table.focus({ preventScroll: true });
    if (this.o.select) {
      this.o.select(i);
    }
  }

  /** Dragged over other rows: they are selected (in a row, its text is). */
  drag(from) {
    let turning = 0;
    const to = (i) => {
      const at = Math.max(0, Math.min(this.count - 1, i));
      if (at === this.cursor && at === from) {
        return;
      }
      window.getSelection().removeAllRanges();
      this.cursor = at;
      this.cursorKey = this.o.keep ? this.o.keep(at) : undefined;
      this.anchor = from;
      this.selected = ranges.add([], from, at);
      this.mark();
    };
    const move = (e) => {
      clearInterval(turning);
      const box = this.scroller.getBoundingClientRect();
      const past = e.clientY < box.top ? -1 : e.clientY > box.top + this.scroller.clientHeight ? 1 : 0;
      if (past) {
        turning = setInterval(() => {
          to(this.cursor + past * 2);
          this.reveal(this.cursor);
        }, 40);
        return;
      }
      const i = this.rowAt(e);
      if (i >= 0) {
        to(i);
      }
    };
    const up = () => {
      clearInterval(turning);
      document.removeEventListener("mousemove", move);
      document.removeEventListener("mouseup", up);
    };
    document.addEventListener("mousemove", move);
    document.addEventListener("mouseup", up);
  }

  contextmenu(e) {
    const i = this.rowAt(e);
    if (i >= 0 && !this.o.prose && !ranges.has(this.selected, i)) {
      active = this;
      this.put(i);
      this.mark();
      if (this.o.select) {
        this.o.select(i);
      }
    }
  }

  keydown(e) {
    if (this.o.prose) {
      return false;
    }
    const ctrl = e.ctrlKey || e.metaKey;
    if (ctrl && !e.altKey && !e.shiftKey && (e.key === "a" || e.key === "A")) {
      if (!this.count) {
        return false;
      }
      this.selected = [[0, this.count - 1]];
      this.anchor = 0;
      if (this.cursor < 0) {
        this.cursor = 0;
      }
      this.mark();
      return true;
    }
    if (ctrl || e.altKey || !this.count) {
      return !ctrl && !!this.o.key && this.o.key(e, this.cursor, this);
    }
    if (this.o.key && this.o.key(e, this.cursor, this)) {
      return true;
    }
    const page = () => Math.max(1, Math.floor((this.scroller.clientHeight - this.covered()) / this.height) - 1);
    const at = this.cursor;
    switch (e.key) {
      case "ArrowDown":
        this.move(at + 1, e.shiftKey);
        return true;
      case "ArrowUp":
        this.move(at < 0 ? 0 : at - 1, e.shiftKey);
        return true;
      case "PageDown":
        this.move(Math.max(at, 0) + page(), e.shiftKey);
        return true;
      case "PageUp":
        this.move(at - page(), e.shiftKey);
        return true;
      case "Home":
        this.move(0, e.shiftKey);
        return true;
      case "End":
        this.move(this.count - 1, e.shiftKey);
        return true;
      case "Enter":
        if (at >= 0 && this.o.open) {
          this.o.open(at, e);
          return true;
        }
        return false;
      default:
        return false;
    }
  }

  /** The selected rows' text, whole. */
  selection() {
    const out = [];
    for (const [a, b] of this.selected) {
      for (let i = a; i <= Math.min(b, this.count - 1); i++) {
        out.push(this.o.text(i));
      }
    }
    return out.join("\n");
  }

  copied(e) {
    if (!this.selected.length) {
      return;
    }
    e.preventDefault();
    if (this.o.all) {
      this.o.all(() => this.o.copy(this.selection()));
    } else {
      e.clipboardData.setData("text/plain", this.selection());
    }
  }
}

/**
 * What Ctrl+F looks in where there are no rows to draw (a graph): `find`,
 * as a RowList's, over `box`; `drawn` (a Map) has the elements to mark
 * what is found in.
 */
function findOnly(box, find, drawn) {
  const none = () => false;
  const it = { table: box, mounted: true, o: { find }, drawn, cursor: -1, paint: none, keydown: none, copied: none, gone: () => lists.delete(it) };
  lists.add(it);
  findSoon();
}

/**
 * A tree's own keys (a list's `key`): Right opens a row, or goes into it;
 * Left closes it, or goes to the row it is in; Enter and Space open and
 * close. `open(i)`: whether row i is open (undefined: nothing to open);
 * `depth(i)`: how deep it is; `toggle(i)` opens or closes it.
 */
function treeKeys({ open, depth, toggle }) {
  return (e, i, list) => {
    if (i < 0) {
      return false;
    }
    const now = open(i);
    if (e.key === "ArrowRight") {
      if (now === false) {
        toggle(i);
      } else if (now) {
        list.move(i + 1);
      }
      return true;
    }
    if (e.key === "ArrowLeft") {
      if (now) {
        toggle(i);
        return true;
      }
      let up = i - 1;
      while (up >= 0 && depth(up) >= depth(i)) {
        up--;
      }
      if (up >= 0) {
        list.move(up);
      }
      return true;
    }
    if ((e.key === "Enter" || e.key === " ") && now !== undefined) {
      toggle(i);
      return true;
    }
    return false;
  };
}

/**
 * `data` (bytes) as a debugger shows memory, sixteen to a line, in an
 * element of its own to put on the page.
 */
function hexList(data) {
  const box = document.createElement("div");
  box.className = "hex";
  const text = (i) => {
    const row = data.subarray(i * 16, i * 16 + 16);
    const hex = Array.from(row, (b) => b.toString(16).padStart(2, "0")).join(" ");
    const ascii = Array.from(row, (b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    return `${(i * 16).toString(16).padStart(8, "0")}  ${hex.padEnd(48)} ${ascii}`;
  };
  new RowList(box, box, {
    count: () => Math.ceil(data.length / 16),
    row: (i) => Object.assign(document.createElement("div"), { textContent: text(i) }),
    text,
    height: 18,
    header: false,
  });
  return box;
}

// -------------------------------------------------------------------- find

/** The page's find: what it looks for, where it is, and what it found. */
const finding = { bar: null, query: "", hits: [], at: -1, stop: null, busy: false, going: false, again: 0 };

/** What a list has to look in: its rows, or what it says (`find`). */
const sourceOf = (l) => l.o.find || { count: () => l.count, text: (i) => l.o.text(i), go: (i) => l.move(i, false, "center"), start: l.o.all };

function openFind() {
  if (!finding.bar) {
    const make = (tag, props, ...kids) => {
      const e = Object.assign(document.createElement(tag), props);
      e.append(...kids);
      return e;
    };
    const input = make("input", { type: "text", placeholder: "Find", title: "Looks at every row, drawn or not: Enter for the next, Shift+Enter for the one before, Esc to close" });
    input.setAttribute("aria-label", "Find");
    const count = make("span", { className: "count" });
    count.setAttribute("role", "status");
    const button = (text, title, onclick) => make("button", { title, onclick }, text);
    finding.input = input;
    finding.count = count;
    finding.bar = make(
      "div",
      { className: "findbar" },
      input,
      count,
      button("↑", "The one before (Shift+Enter)", () => step(-1)),
      button("↓", "The next (Enter)", () => step(1)),
      button("×", "Close (Esc)", closeFind)
    );
    finding.bar.setAttribute("role", "search");
    let typing = 0;
    input.addEventListener("input", () => {
      clearTimeout(typing);
      typing = setTimeout(() => find(input.value), 80);
    });
    finding.bar.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        closeFind();
      } else if (e.key === "Enter" && e.target === input) {
        clearTimeout(typing);
        if (input.value !== finding.query) {
          find(input.value);
        } else {
          step(e.shiftKey ? -1 : 1);
        }
      } else {
        return;
      }
      e.preventDefault();
      e.stopPropagation();
    });
  }
  if (!finding.bar.isConnected) {
    document.body.append(finding.bar);
  }
  const picked = String(window.getSelection()).trim();
  if (picked && !/\n/.test(picked)) {
    finding.input.value = picked;
  }
  finding.input.focus();
  finding.input.select();
  if (finding.input.value) {
    find(finding.input.value);
  }
}

function closeFind() {
  if (finding.stop) {
    finding.stop();
  }
  Object.assign(finding, { query: "", hits: [], at: -1, stop: null, busy: false });
  if (finding.bar) {
    finding.bar.remove();
  }
  for (const l of liveLists()) {
    drawFound(l);
  }
  const l = active || liveLists()[0];
  if (l) {
    l.table.focus({ preventScroll: true });
  }
}

/** Looks for `query` in every row of every list, from the cursor on. */
function find(query, stay) {
  if (finding.stop) {
    finding.stop();
  }
  const q = query.toLowerCase();
  Object.assign(finding, { query, hits: [], at: -1, stop: null, busy: !!q });
  const all = liveLists();
  all.forEach(drawFound);
  if (!q) {
    showFound();
    return;
  }
  const start = Math.max(0, all.indexOf(active));
  const from = [start, all[start] && !all[start].o.find ? all[start].cursor : -1];
  // (The first at or after the cursor is gone to as soon as it is found.)
  const reach = () => {
    if (finding.at < 0 && !stay) {
      const k = finding.hits.findIndex((h) => h.n > from[0] || (h.n === from[0] && h.i >= from[1]));
      if (k >= 0) {
        go(k);
      }
    }
  };
  /** @type {Promise<any>} */
  let ready = Promise.resolve();
  const sources = all.map(sourceOf);
  const waiting = sources.filter((s) => s.start);
  if (waiting.length) {
    ready = Promise.all(waiting.map((s) => new Promise((done) => s.start(done))));
  }
  let stopped = false;
  finding.stop = () => {
    stopped = true;
  };
  showFound();
  const begin = () => {
    if (stopped) {
      return;
    }
    finding.stop = gradually(
      (function* () {
        for (let n = 0; n < all.length; n++) {
          const s = sources[n];
          const count = s.count();
          for (let i = 0; i < count; i++) {
            if (s.text(i).toLowerCase().includes(q)) {
              finding.hits.push({ n, i, source: s });
            }
            if ((i & 511) === 511) {
              yield;
            }
            if ((i & 0xffff) === 0xffff) {
              reach();
              showFound();
            }
          }
        }
      })(),
      () => {
        finding.busy = false;
        finding.stop = null;
        reach();
        if (finding.at < 0 && finding.hits.length && !stay) {
          go(0);
        }
        showFound();
      }
    );
  };
  if (waiting.length) {
    ready.then(begin);
  } else {
    begin();
  }
}

function step(by) {
  const n = finding.hits.length;
  if (n) {
    go(finding.at < 0 ? (by > 0 ? 0 : n - 1) : (finding.at + by + n) % n);
  }
}

function go(k) {
  finding.at = k;
  // (Going there may open a tree's rows: the same rows are found.)
  finding.going = true;
  finding.hits[k].source.go(finding.hits[k].i);
  finding.going = false;
  showFound();
}

function showFound() {
  if (!finding.count) {
    return;
  }
  const n = finding.hits.length.toLocaleString();
  const more = finding.busy ? "…" : "";
  finding.count.textContent = !finding.query ? "" : finding.hits.length ? `${finding.at >= 0 ? (finding.at + 1).toLocaleString() : "?"} of ${n}${more}` : finding.busy ? "looking…" : "none";
  finding.bar.classList.toggle("none", !!finding.query && !finding.busy && !finding.hits.length);
}

/** Marks what is found in the rows of `list` that are drawn. */
function drawFound(list) {
  if (typeof CSS === "undefined" || !CSS.highlights || typeof Highlight === "undefined") {
    return;
  }
  for (const r of list.marks || []) {
    const h = CSS.highlights.get("found");
    if (h) {
      h.delete(r);
    }
  }
  list.marks = [];
  const q = finding.query.toLowerCase();
  if (!q) {
    return;
  }
  if (!CSS.highlights.has("found")) {
    CSS.highlights.set("found", new Highlight());
  }
  const found = CSS.highlights.get("found");
  for (const e of list.drawn.values()) {
    const walk = document.createTreeWalker(e, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const node = /** @type {Text} */ (walk.currentNode);
      const text = node.data.toLowerCase();
      for (let at = text.indexOf(q); at >= 0; at = text.indexOf(q, at + q.length)) {
        if (at + q.length > node.length) {
          break;
        }
        const r = new StaticRange({ startContainer: node, startOffset: at, endContainer: node, endOffset: at + q.length });
        found.add(r);
        list.marks.push(r);
      }
    }
  }
}

/** The page's lists changed (a filter, an order): what is found, again. */
function findSoon() {
  if (finding.query && !finding.going) {
    clearTimeout(finding.again);
    finding.again = setTimeout(() => finding.query && find(finding.query, true), 30);
  }
}

// ---------------------------------------------------------------- the page

if (typeof document !== "undefined") {
  document.addEventListener("keydown", (e) => {
    if (e.defaultPrevented) {
      return;
    }
    const all = liveLists();
    if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === "f" || e.key === "F") && all.length) {
      e.preventDefault();
      openFind();
      return;
    }
    if (e.key === "F3" && finding.query) {
      e.preventDefault();
      step(e.shiftKey ? -1 : 1);
      return;
    }
    const t = e.target;
    if (isTyping(t) || (t && t.closest && t.closest("button, summary, .findbar") && (e.key === "Enter" || e.key === " "))) {
      return;
    }
    // (A link's Enter is the link's.)
    if (e.key === "Enter" && t && t.tagName === "A") {
      return;
    }
    const l = active && active.table.isConnected ? active : all.length === 1 ? all[0] : null;
    if (l && l.keydown(e)) {
      e.preventDefault();
    }
  });
  document.addEventListener("copy", (e) => {
    const l = active;
    if (l && l.table.isConnected && !isTyping(e.target) && window.getSelection().isCollapsed) {
      l.copied(e);
    }
  });
  // A card opened: its table is to be drawn.
  document.addEventListener("toggle", () => liveLists().forEach((l) => l.paint()), true);
}

if (typeof module !== "undefined") {
  module.exports = { TALLEST, Extent, PagedRows, ranges, gradually, scan, sorted, liveLists, RowList, findOnly, treeKeys, hexList };
}
