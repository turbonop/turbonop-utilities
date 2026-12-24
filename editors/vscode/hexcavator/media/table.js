// Sortable tables, for the webviews: a column header sorts by it (again:
// the other way). A cell is text, a number, or { text, sort, node,
// title, cls }: `sort` is what it sorts by (a size's bytes, say), `node`
// what is shown in place of its text. A long table draws only the rows in
// view (list.js), and sorts and filters all of them a little at a time.
// What orders the rows is plain functions, tested under Node.
"use strict";

/** What a cell sorts by. */
function sortKey(cell) {
  if (cell && typeof cell === "object" && !(typeof Node !== "undefined" && cell instanceof Node)) {
    return cell.sort !== undefined ? cell.sort : cell.text;
  }
  return cell;
}

const isEmpty = (x) => x === undefined || x === null || x === "";

/**
 * Text as a string that sorts naturally by its characters alone: ignoring
 * case and accents, its numbers by their value ("item9" before "item10").
 * (Much faster than a collator, a million rows at a time.)
 */
function naturalKey(text) {
  let s = String(text).toLowerCase();
  if (/[^\x00-\x7f]/.test(s)) {
    s = s.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
  }
  // (A number: how many digits it has, then the digits.)
  return /\d/.test(s) ? s.replace(/0*(\d+)/g, (_, d) => "0" + String.fromCharCode(0x30 + Math.min(d.length, 0x7f)) + d) : s;
}

/**
 * How the rows 0 to `count` compare by `key(i)`: numbers as numbers, the
 * rest as text (naturally), empty last whether `desc` or not, and equal
 * ones as they were. As steps (see gradually); returns the function.
 */
function* comparison(count, key, desc) {
  const keys = new Array(count);
  let numbers = true;
  for (let i = 0; i < count; i++) {
    const k = key(i);
    keys[i] = isEmpty(k) ? null : k;
    numbers = numbers && (typeof k === "number" || keys[i] === null);
    if ((i & 2047) === 2047) {
      yield;
    }
  }
  if (!numbers) {
    for (let i = 0; i < count; i++) {
      keys[i] = keys[i] === null ? null : naturalKey(keys[i]);
      if ((i & 1023) === 1023) {
        yield;
      }
    }
  }
  const down = desc ? -1 : 1;
  return (a, b) => {
    const x = keys[a];
    const y = keys[b];
    if (x === null || y === null) {
      return x === y ? a - b : x === null ? 1 : -1;
    }
    return x < y ? -down : x > y ? down : a - b;
  };
}

/** The rows in order by column `col`, descending or not (stable). */
function sortRows(rows, col, desc) {
  const all = (steps) => {
    for (;;) {
      const r = steps.next();
      if (r.done) {
        return r.value;
      }
    }
  };
  const compare = all(comparison(rows.length, (i) => sortKey(rows[i][col]), desc));
  return rows
    .map((_, i) => i)
    .sort(compare)
    .map((i) => rows[i]);
}

/** Past this many rows, a table's are one line each, drawn as they come into view. */
const SHORT = 200;

/**
 * A table of `rows` under `columns` ({ label, numeric, cls, title }),
 * sorted by `sort` ({ col, desc }) at first if given. Options:
 *
 *   cell(row, c)  its cell (made as it is drawn); else row[c]
 *   key(row, c)   what it sorts by; else its cell's
 *   text(row, c)  its text, whole (to copy and find); else its cell's
 *   onrow(tr, row)  may decorate each row
 *   open(row)     Enter, or a double click
 *   select(row)   the cursor came to a row
 *   filter(row)   whether to show a row
 *   changed(n)    how many rows it shows now (null: it is still looking)
 *   pages         a PagedRows, for a table that hexcavator filters and
 *                 sorts: its rows are those (`rows`: the first, which its
 *                 columns' widths go by). `came(from, to)` draws those that
 *                 have come; without them, all, of a new filter or order
 *   order(sort)   sorts them ({ col, desc }), as a heading asks
 *
 * The table's `filter(test)` filters it anew, and `shown()` gives its rows
 * as filtered and sorted.
 */
function sortableTable(columns, rows, options) {
  const o = options || {};
  const cellOf = o.cell || ((r, c) => r[c]);
  const keyOf = o.key || ((r, c) => sortKey(cellOf(r, c)));
  const textOf =
    o.text ||
    ((r, c) => {
      const cell = cellOf(r, c);
      const t = cell && typeof cell === "object" ? (cell instanceof Node ? cell.textContent : cell.text) : cell;
      return isEmpty(t) ? "" : String(t);
    });
  let sort = o.sort ? { ...o.sort } : null;
  let test = o.filter || null;
  // Every row's index, in order; and those the filter leaves.
  let order = rows.map((_, i) => i);
  let shown = order;
  let unsorted = !!sort;
  let stop = null;
  const pages = o.pages || null;
  const rowAt = (i) => (pages ? pages.get(i) : rows[shown[i]]);
  // (Until a new filter's or order's first rows come, as many as there were.)
  let count = pages ? pages.count : 0;
  const table = document.createElement("table");
  const long = !!pages || rows.length > SHORT;
  table.className = "rows sortable-table" + (o.cls ? " " + o.cls : "");
  const thead = document.createElement("thead");
  const head = document.createElement("tr");
  const tbody = document.createElement("tbody");
  const cellNode = (cell) => {
    if (cell && typeof cell === "object" && !(cell instanceof Node)) {
      return (typeof cell.node === "function" ? cell.node() : cell.node) || document.createTextNode(isEmpty(cell.text) ? "" : String(cell.text));
    }
    return cell instanceof Node ? cell : document.createTextNode(isEmpty(cell) ? "" : String(cell));
  };
  const draw = (r) => {
    const tr = document.createElement("tr");
    if (!r) {
      tr.className = "pending";
      tr.append(Object.assign(document.createElement("td"), { colSpan: columns.length, className: "muted", textContent: "…" }));
      return tr;
    }
    columns.forEach((col, i) => {
      const cell = cellOf(r, i);
      const td = document.createElement("td");
      td.className = [col.numeric ? "n" : "", col.cls || "", cell && cell.cls ? cell.cls : ""].filter(Boolean).join(" ");
      if (cell && typeof cell === "object" && cell.title) {
        td.title = cell.title;
      } else if (long && !col.numeric) {
        td.title = textOf(r, i);
      }
      td.append(cellNode(cell));
      tr.append(td);
    });
    if (o.open) {
      tr.addEventListener("dblclick", () => o.open(r));
    }
    if (o.onrow) {
      o.onrow(tr, r);
    }
    return tr;
  };
  let list = null;
  /** Sorts and filters as now asked; a long table's, a little at a time. */
  const update = () => {
    if (stop) {
      stop();
    }
    let done = false;
    stop = gradually(
      (function* () {
        if (unsorted) {
          const { col, desc } = sort;
          const compare = yield* comparison(rows.length, (i) => keyOf(rows[i], col), desc);
          order = yield* sorted(order, compare);
          unsorted = false;
        }
        return test ? yield* scan(order.length, (i) => test(rows[i]), order) : order;
      })(),
      (result) => {
        done = true;
        stop = null;
        shown = result;
        if (list) {
          list.refresh();
        }
        if (o.changed) {
          o.changed(shown.length);
        }
      }
    );
    if (!done && o.changed) {
      o.changed(null);
    }
  };
  const headings = () => {
    [...head.children].forEach((th, i) => {
      const on = !!sort && sort.col === i;
      th.classList.toggle("sorted", on);
      th.querySelector(".arrow").textContent = on ? (sort.desc ? " ▾" : " ▴") : "";
      if (on) {
        th.setAttribute("aria-sort", sort.desc ? "descending" : "ascending");
      } else {
        th.removeAttribute("aria-sort");
      }
    });
  };
  columns.forEach((c, i) => {
    const th = document.createElement("th");
    th.className = ["sortable", c.numeric ? "n" : "", c.cls || ""].filter(Boolean).join(" ");
    th.title = c.title || `Sort by ${c.label}`;
    th.tabIndex = 0;
    th.append(document.createTextNode(c.label), Object.assign(document.createElement("span"), { className: "arrow" }));
    const by = () => {
      sort = sort && sort.col === i ? { col: i, desc: !sort.desc } : { col: i, desc: !!c.numeric };
      unsorted = true;
      headings();
      if (pages) {
        o.order(sort);
      } else {
        update();
      }
    };
    th.addEventListener("click", by);
    th.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        by();
      }
    });
    head.append(th);
  });
  thead.append(head);
  table.append(thead, tbody);
  if (long) {
    fitColumns(table, columns, rows, textOf);
  }
  headings();
  if (!pages) {
    update();
  }
  const ifCome = (f) => (i) => rowAt(i) && f(rowAt(i));
  list = new RowList(table, tbody, {
    count: () => (pages ? count : shown.length),
    row: (i) => draw(rowAt(i)),
    text: (i) => (rowAt(i) ? columns.map((_, c) => textOf(rowAt(i), c).replace(/\s*[\t\r\n]\s*/g, " ")).join("\t") : ""),
    keep: pages ? undefined : (i) => shown[i],
    whole: !long,
    open: o.open ? ifCome(o.open) : undefined,
    select: o.select ? ifCome(o.select) : undefined,
    need: pages ? (a, b) => pages.need(a, b) : undefined,
    all: pages ? (done) => pages.every(done) : undefined,
    copy: o.copy,
  });
  table.came = (from, to) => {
    if (from === undefined) {
      count = pages.count;
      list.refresh();
    } else {
      list.renew(from, to);
    }
  };
  table.list = list;
  table.filter = (f) => {
    test = f;
    update();
  };
  table.shown = () => shown.map((i) => rows[i]);
  return table;
}

/**
 * Gives a long table's columns widths of their own (they can't follow the
 * rows, which come and go): the longest text's takes what the others leave.
 * A heading's right edge drags its column's.
 */
function fitColumns(table, columns, rows, textOf) {
  const step = Math.max(1, Math.floor(rows.length / 500));
  const wide = columns.map((c, i) => {
    let most = c.label.length + 2;
    for (let k = 0; k < rows.length; k += step) {
      most = Math.max(most, textOf(rows[k], i).length);
    }
    return most;
  });
  const texts = columns.map((c, i) => i).filter((i) => !columns[i].numeric);
  const rest = texts.length ? texts.reduce((a, b) => (wide[b] >= wide[a] ? b : a)) : -1;
  const group = document.createElement("colgroup");
  let sum = 0;
  const cols = columns.map((c, i) => {
    const col = document.createElement("col");
    if (i !== rest) {
      const ch = Math.min(wide[i], c.numeric ? 24 : 40);
      sum += ch + 3;
      col.style.width = `calc(${ch}ch + 20px)`;
    }
    group.append(col);
    return col;
  });
  table.style.minWidth = `${sum + 30}ch`;
  table.prepend(group);
  [...table.tHead.rows[0].cells].forEach((th, i) => {
    const grip = document.createElement("span");
    grip.className = "grip";
    grip.title = "Drag to change the column's width";
    grip.addEventListener("click", (e) => e.stopPropagation());
    grip.addEventListener("mousedown", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const from = e.clientX - th.offsetWidth;
      const move = (m) => (cols[i].style.width = Math.max(30, m.clientX - from) + "px");
      const up = () => {
        document.removeEventListener("mousemove", move);
        document.removeEventListener("mouseup", up);
      };
      document.addEventListener("mousemove", move);
      document.addEventListener("mouseup", up);
    });
    th.append(grip);
  });
}

// ------------------------------------------------- hexcavator's JSON as tables

/** Keys that hold sizes in bytes. */
const SIZE_KEY = /^(size|bytes|waste|padding|bitPadding|file|vm|saving|wasted|wastedFile|wastedVm|perSlot|oldFile|oldVm|oldWaste|newWaste|old|new)$|Size$/;

/** A key as a column's heading: camelCase and snake_case as words. */
function heading(key) {
  const words = String(key)
    .replace(/_/g, " ")
    .replace(/([a-z])([A-Z])/g, "$1 $2")
    .toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** A value in a cell, as text: lists joined, objects by their name. */
function cellText(v) {
  if (v === null || v === undefined) {
    return "";
  }
  if (Array.isArray(v)) {
    return v.map((x) => (x && typeof x === "object" ? [x.edge && x.edge.replace("-", " "), x.name].filter(Boolean).join(" ") || JSON.stringify(x) : String(x))).join("; ");
  }
  if (typeof v === "object") {
    return v.name !== undefined ? String(v.name) : JSON.stringify(v);
  }
  if (typeof v === "boolean") {
    return v ? "yes" : "";
  }
  return String(v);
}

/**
 * hexcavator's JSON as tables: each list of objects in it (at the top, or in an
 * object at the top) a table, its columns the objects' keys; and the
 * numbers and words beside them a summary. (Its `notes` are
 * sentences on the whole.) `sizes` tells which columns
 * hold sizes.
 */
function tablesOf(json) {
  const summary = [];
  const tables = [];
  const notes = [];
  const addList = (title, list) => {
    // (Every row: a key may first appear in the last.) Each key: whether
    // its values, where it has any, are all numbers.
    const keys = new Map();
    for (const row of list) {
      for (const k in row) {
        const v = row[k];
        const was = keys.get(k);
        if (v === undefined || v === null) {
          if (was === undefined) {
            keys.set(k, null);
          }
        } else if (was !== false) {
          keys.set(k, typeof v === "number");
        }
      }
    }
    const columns = [...keys].map(([k, n]) => {
      const numeric = n === true;
      return { key: k, label: heading(k), numeric, size: numeric && SIZE_KEY.test(k) };
    });
    tables.push({ title, columns, rows: list });
  };
  const isList = (v) => Array.isArray(v) && v.every((x) => x && typeof x === "object" && !Array.isArray(x));
  if (isList(json)) {
    addList("", json);
    return { summary, tables, notes };
  }
  for (const [k, v] of Object.entries(json || {})) {
    if (k === "notes" && Array.isArray(v) && v.every((n) => typeof n === "string")) {
      notes.push(...v);
    } else if (isList(v)) {
      addList(heading(k), v);
    } else if (v && typeof v === "object" && !Array.isArray(v)) {
      for (const [k2, v2] of Object.entries(v)) {
        if (isList(v2)) {
          addList(`${heading(k)} › ${heading(k2).toLowerCase()}`, v2);
        } else if (v2 === null || typeof v2 !== "object") {
          summary.push({ label: `${heading(k)}: ${heading(k2).toLowerCase()}`, value: v2, size: SIZE_KEY.test(k2) || SIZE_KEY.test(k) });
        }
      }
    } else if (v === null || typeof v !== "object") {
      summary.push({ label: heading(k), value: v, size: SIZE_KEY.test(k) });
    } else if (Array.isArray(v)) {
      summary.push({ label: heading(k), value: v.map(String).join(", "), size: false });
    }
  }
  return { summary, tables, notes };
}

if (typeof module !== "undefined") {
  module.exports = { sortKey, naturalKey, sortRows, sortableTable, heading, cellText, tablesOf, SIZE_KEY };
}
