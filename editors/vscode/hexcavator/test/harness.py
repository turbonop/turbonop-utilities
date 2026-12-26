"""Renders media/view.js in headless Edge with real reports and checks the
result: `python harness.py <hexcavator.exe> <image> <another image> [shots]` (the
second image is the base of a diff; with a directory `shots`, it also saves
screenshots of each view there, to look at).

Builds a page that loads the view's scripts and posts it a report as the
extension does, runs a script against it (a click, a search), then dumps the
DOM and checks what was drawn.
"""

import html
import json
import re
import shutil
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
# The repository: test/ is in editors/vscode/hexcavator.
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(HERE))))
MEDIA = os.path.join(os.path.dirname(HERE), "media")
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"

# A theme's variables, as VS Code gives a webview, and its body's class (a
# page's colors differ by it): dark, or what HARNESS_THEME names.
FONTS = """
  --vscode-font-family: "Segoe UI", system-ui, sans-serif;
  --vscode-font-size: 13px;
"""
THEMES = {
    "dark": """
  --vscode-foreground: #cccccc;
  --vscode-descriptionForeground: #9d9d9d;
  --vscode-editor-background: #1f1f1f;
  --vscode-sideBar-background: #181818;
  --vscode-panel-border: #2b2b2b;
  --vscode-textLink-foreground: #4daafc;
  --vscode-focusBorder: #0078d4;
  --vscode-list-activeSelectionBackground: #04395e;
""",
    "light": """
  --vscode-foreground: #3b3b3b;
  --vscode-descriptionForeground: #3b3b3b;
  --vscode-editor-background: #ffffff;
  --vscode-sideBar-background: #f8f8f8;
  --vscode-panel-border: #e5e5e5;
  --vscode-textLink-foreground: #005fb8;
  --vscode-focusBorder: #005fb8;
  --vscode-list-activeSelectionBackground: #e8e8e8;
  --vscode-list-activeSelectionForeground: #000000;
  --vscode-list-hoverBackground: #f2f2f2;
  --vscode-input-background: #ffffff;
  --vscode-input-foreground: #3b3b3b;
  --vscode-input-border: #cecece;
  --vscode-button-background: #005fb8;
  --vscode-button-foreground: #ffffff;
  --vscode-button-secondaryBackground: #e5e5e5;
  --vscode-button-secondaryForeground: #3b3b3b;
  --vscode-button-secondaryHoverBackground: #cccccc;
  --vscode-editorWidget-background: #f8f8f8;
  --vscode-editorWidget-border: #e5e5e5;
  --vscode-editorHoverWidget-background: #f8f8f8;
  --vscode-badge-background: #cccccc;
  --vscode-badge-foreground: #3b3b3b;
  --vscode-errorForeground: #f85149;
""",
    # (High Contrast: no selection or hover background is given, but borders.)
    "high-contrast": """
  --vscode-foreground: #ffffff;
  --vscode-descriptionForeground: rgba(255, 255, 255, 0.7);
  --vscode-editor-background: #000000;
  --vscode-sideBar-background: #000000;
  --vscode-panel-border: #6fc3df;
  --vscode-contrastBorder: #6fc3df;
  --vscode-contrastActiveBorder: #f38518;
  --vscode-textLink-foreground: #21a6ff;
  --vscode-focusBorder: #f38518;
  --vscode-list-hoverBackground: rgba(255, 255, 255, 0.1);
  --vscode-input-background: #000000;
  --vscode-input-foreground: #ffffff;
  --vscode-input-border: #6fc3df;
  --vscode-button-foreground: #ffffff;
  --vscode-button-border: #6fc3df;
  --vscode-button-secondaryForeground: #ffffff;
  --vscode-editorWidget-background: #0c141f;
  --vscode-editorWidget-border: #6fc3df;
  --vscode-badge-background: #000000;
  --vscode-badge-foreground: #ffffff;
""",
}
THEME_NAME = os.environ.get("HARNESS_THEME", "dark")
THEME = ":root {" + FONTS + THEMES[THEME_NAME] + "}\n"


# VS Code's webview API, recording what the view posts (shown in
# <pre id="posted"> for the DOM dump).
VSCODE_STUB = """
window.__posted = [];
window.acquireVsCodeApi = function () {
  return {
    postMessage: function (m) {
      window.__posted.push(m);
      var p = document.getElementById("posted");
      p.textContent = JSON.stringify(window.__posted);
    },
    getState: function () { return null; },
    setState: function () {},
  };
};
"""


# The pages' Content-Security-Policy, as pages.js gives them it (the
# Resources page may show data: images too). Here the scripts and styles are
# in the page, by nonce, where the extension's are files; what is refused is
# otherwise the same: a style="" attribute set from a script, an inline
# handler, eval.
NONCE = "harness"


def policy(images=False):
    with open(os.path.join(os.path.dirname(HERE), "pages.js"), encoding="utf-8") as f:
        given = re.findall(r'http-equiv="Content-Security-Policy" content="(.*)">', f.read())
    assert len(given) == 1, f"the pages' policies: {given}"
    extra = """${k.images ? " img-src data:;" : ""}"""
    assert extra in given[0], given
    p = given[0].replace(extra, "")
    for ours, name in [("${webview.cspSource}", f"'nonce-{NONCE}'"), ("${nonce}", NONCE)]:
        assert ours in p, p
        p = p.replace(ours, name)
    assert "$" not in p and "unsafe" not in p, p
    return p + (" img-src data:;" if images else "")


def head(images=False):
    """A page's start: its policy, and a note on <html> of what it refuses."""
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="{policy(images)}">
<script nonce="{NONCE}">document.addEventListener("securitypolicyviolation", function (e) {{
  document.documentElement.setAttribute("data-refused", e.effectiveDirective + " " + e.blockedURI + " at line " + e.lineNumber);
}});</script>"""


def refused(dom):
    """What the page's policy refused, or None."""
    m = re.search(r'<html[^>]* data-refused="([^"]*)"', dom)
    return m and html.unescape(m.group(1))


def without_scripts(dom):
    """`dom` without its script elements (any case, any end tag's spacing)."""
    return re.sub(r"<script\b.*?</script\b[^>]*>", "", dom, flags=re.S | re.I)


def page(message, then="", vscode=False):
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    return f"""{head()}<style nonce="{NONCE}">{THEME}{read("view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div>
<div id="main"><div id="map"></div><div id="tip"></div></div>
<div id="legend"></div><div id="details"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{VSCODE_STUB if vscode else ""}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("treemap.js")}</script>
<script nonce="{NONCE}">{read("disasm.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
<script nonce="{NONCE}">{read("table.js")}</script>
<script nonce="{NONCE}">{read("report-options.js")}</script>
<script nonce="{NONCE}">{read("view.js")}</script>
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 50);</script>
</body></html>"""


def disasm_page(message, then="", vscode=False, state=None):
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    stub = VSCODE_STUB if vscode else ""
    if state is not None:
        stub = (stub or "window.acquireVsCodeApi = function () { return { postMessage: function () {}, setState: function () {}, getState: function () { return null; } }; };").replace(
            "getState: function () { return null; }", "getState: function () { return %s; }" % json.dumps(state)
        )
    return f"""{head()}<style nonce="{NONCE}">{THEME}{read("disasm-view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div><div id="body"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{stub}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("graph.js")}</script>
<script nonce="{NONCE}">{read("disasm.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
<script nonce="{NONCE}">{read("disasm-view.js")}</script>
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 50);</script>
</body></html>"""


def data_page(message, then="", state=None):
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    stub = VSCODE_STUB
    if state is not None:
        stub = stub.replace("getState: function () { return null; }", "getState: function () { return %s; }" % json.dumps(state))
    return f"""{head()}<style nonce="{NONCE}">{THEME}{read("disasm-view.css")}{read("data-view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div><div id="body"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{stub}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
<script nonce="{NONCE}">{read("data-view.js")}</script>
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 50);</script>
</body></html>"""


def table_page(message, then="", rows=None):
    """The table page; of a query's rows (`rows`: all of them) asked for as
    they are looked at, a stand-in for the extension filters, sorts, and
    gives them."""
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    answers = "" if rows is None else f"""
(function () {{
  var all = {json.dumps(rows)};
  var post = window.acquireVsCodeApi().postMessage;
  window.acquireVsCodeApi = function () {{ return {{
    postMessage: function (m) {{
      post(m);
      if (m.command !== "page") return;
      var some = all.filter(function (r) {{ return JSON.stringify(r).toLowerCase().includes((m.filter || "").toLowerCase()); }});
      if (m.sort) some.sort(function (a, b) {{ return (a[m.sort] < b[m.sort] ? -1 : a[m.sort] > b[m.sort] ? 1 : 0) * (m.desc ? -1 : 1); }});
      setTimeout(function () {{
        window.postMessage({{ kind: "page", generation: m.generation, from: m.from, rowCount: some.length, rows: some.slice(m.from, m.from + m.n) }}, "*");
      }}, 5);
    }},
    getState: function () {{ return null; }}, setState: function () {{}} }}; }};
}})();
"""
    return f"""{head()}<style nonce="{NONCE}">{THEME}{read("disasm-view.css")}{read("table-view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div><div id="body"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{VSCODE_STUB}{answers}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
<script nonce="{NONCE}">{read("table.js")}</script>
<script nonce="{NONCE}">{read("shapes.js")}</script>
<script nonce="{NONCE}">{read("table-view.js")}</script>
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 50);</script>
</body></html>"""


# hexcavator's path (main sets it), and each file's tools, as `hexcavator info --json`
# says them (the extension gives every page its file's).
EXE = None
TOOLS = {}


def tools_of(file):
    """What hexcavator says `file` supports, or None (no such file, or no hexcavator)."""
    if EXE is None or not os.path.exists(file):
        return None
    if file not in TOOLS:
        info = subprocess.run([EXE, "info", "--json", file], capture_output=True, text=True)
        TOOLS[file] = None
        if info.returncode == 0:
            lib = os.path.join(os.path.dirname(HERE), "lib", "hexcavator.js")
            of = "const i = JSON.parse(fs.readFileSync(0)).files[0]; JSON.stringify(require(process.argv[1]).toolsOf(i))"
            tools = subprocess.run(["node", "-p", of, lib], input=info.stdout, capture_output=True, text=True, check=True)
            TOOLS[file] = json.loads(tools.stdout)
    return TOOLS[file]


def edge(arguments):
    """Runs Edge. (On a machine that is busy with something else, one now and
    then doesn't end: it is started again.)"""
    for attempt in range(3):
        try:
            return subprocess.run(arguments, capture_output=True, text=True, encoding="utf-8", timeout=120)
        except subprocess.TimeoutExpired:
            if attempt == 2:
                raise


def render(message, then="", shot=None, vscode=False, html_page=None, budget=3000):
    # (A page's message has its file's tools, as the extension gives them.)
    if isinstance(message, dict) and "tools" not in message and isinstance(message.get("file"), str):
        tools = tools_of(message["file"])
        if tools is not None:
            message = dict(message, tools=tools)
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "page.html")
        with open(path, "w", encoding="utf-8") as f:
            f.write(html_page if html_page is not None else page(message, then, vscode))
        url = "file:///" + path.replace("\\", "/")
        # (A renderer is of idle priority in the background: on a busy machine
        # it would never end, and what it writes to is waited for.)
        busy = ["--disable-renderer-backgrounding", "--disable-backgrounding-occluded-windows"]
        common = [EDGE, "--headless", "--disable-gpu", "--hide-scrollbars", "--window-size=1200,800", f"--virtual-time-budget={budget}", *busy]
        if shot:
            edge(common + [f"--screenshot={shot}", url])
        out = edge(common + ["--dump-dom", url])
        assert refused(out.stdout) is None, f"the page's policy refused {refused(out.stdout)}"
        return out.stdout


def hexcavator(*args):
    # (1 is an answer: two files that differ.)
    out = subprocess.run(list(args), capture_output=True, text=True)
    assert out.returncode <= 1, (args, out.stderr)
    return json.loads(out.stdout)


def contrast(a, b):
    """The contrast of two colors (`rgb(r, g, b)`), as WCAG reckons it."""
    def luminance(c):
        parts = [int(float(x)) / 255 for x in re.findall(r"[\d.]+", c)[:3]]
        r, g, b = [x / 12.92 if x <= 0.04045 else ((x + 0.055) / 1.055) ** 2.4 for x in parts]
        return 0.2126 * r + 0.7152 * g + 0.0722 * b

    x, y = sorted([luminance(a), luminance(b)])
    return (y + 0.05) / (x + 0.05)


# Every element's text color, with what it is, for legibility_checks.
COLORS_OF = """
var found = {};
document.querySelectorAll('#body *').forEach(function (e) {
  if (!Array.from(e.childNodes).some(function (n) { return n.nodeType === 3 && n.textContent.trim(); })) return;
  found[e.tagName + '.' + e.className] = getComputedStyle(e).color;
});
document.getElementById('posted').textContent = JSON.stringify(found);
"""


def legibility_checks(what, page_with):
    """A page (`page_with(script)`) is legible in every theme: each kind of
    text (a register, a label, a value) against its background."""
    global THEME, THEME_NAME
    was = (THEME, THEME_NAME)
    backgrounds = {"dark": "rgb(31, 31, 31)", "light": "rgb(255, 255, 255)", "high-contrast": "rgb(0, 0, 0)"}
    for THEME_NAME, background in backgrounds.items():
        THEME = ":root {" + FONTS + THEMES[THEME_NAME] + "}\n"
        dom = render(None, html_page=page_with(COLORS_OF))
        found = json.loads(html.unescape(re.search(r'<pre id="posted">([^<]*)</pre>', dom).group(1)))
        assert found, what
        faint = {k: c for k, c in found.items() if contrast(c, background) < 3}
        assert not faint, f"{what}, {THEME_NAME}: too faint: {faint}"
    THEME, THEME_NAME = was


def policy_checks():
    """That a page's policy is in force, and what it refuses is seen."""
    try:
        render(None, html_page=types_page({}, "document.body.setAttribute('style', 'color: red');", script="layout-view.js"))
    except AssertionError as e:
        assert "style-src" in str(e), e
    else:
        raise AssertionError("a style attribute set by a script was not refused")


def main():
    # (A full path: Windows can't start `target/release/hexcavator.exe`, a relative
    # path with forward slashes, as given in CI.)
    exe, image, other = os.path.abspath(sys.argv[1]), sys.argv[2], sys.argv[3]
    global EXE
    EXE = exe
    shots = sys.argv[4] if len(sys.argv) > 4 else None
    shot = (lambda name: os.path.join(shots, name + ".png")) if shots else (lambda name: None)
    policy_checks()
    report = hexcavator(exe, "size", "-d", "sections,symbols", "-n", "20", "--json", image)
    # (The page opens as a tree: the map checks switch to the treemap.)
    to_map = "document.querySelectorAll('.segmented')[1].firstChild.click();"
    dom = render({"kind": "report", "file": image, "report": report}, to_map, shot=shot("treemap"))
    top = [c for c in report["total"]["children"] if abs(c["file"]) > 0]
    classes = re.findall(r'class="(box[^"]*)"', dom)
    outer = len([c for c in classes if "inner" not in c.split()])
    assert outer == len(top), f"{outer} top-level boxes for {len(top)} sections"
    assert "TOTAL" in dom and "by sections" in dom, "toolbar"
    for child in top:
        assert html.escape(child["name"]) in dom, child["name"]
    assert 'class="chip"' in dom, "header chips"
    assert dom.count("<tr") == 1 + len(report["total"]["children"]), "table rows"
    # Zoom into a section: its symbols, under breadcrumbs.
    zoomable = [c for c in top if c.get("children")]
    first = max(zoomable, key=lambda c: abs(c["file"]))
    dom = render({"kind": "report", "file": image, "report": report}, to_map + "setTimeout(function () { document.querySelector('.box.zoomable').click(); }, 100);", shot=shot("zoomed"))
    assert '<span class="here">' + html.escape(first["name"]) + "</span>" in dom, "breadcrumb"
    assert "by symbols" in dom, "level"
    # The filter: a symbol's name (as typed), the rows that have it and the
    # sections they are in, opened; their sizes summed again.
    leaf = next((g for c in zoomable for g in c["children"] if not g["name"].startswith("[")), None)
    if leaf:
        needle = json.dumps(leaf["name"][:12])
        dom = render(
            {"kind": "report", "file": image, "report": report},
            f"var s = document.getElementById('search'); s.value = {needle}; s.dispatchEvent(new Event('input'));",
            shot=shot("filter"),
        )
        assert html.escape(leaf["name"][:12]) in dom and "match" in dom, "filtered rows"
        matching = [g for c in zoomable for g in c["children"] if leaf["name"][:12].lower() in g["name"].lower()]
        holders = {c["name"] for c in zoomable for g in c["children"] if g in matching}
        assert dom.count('role="row"') == len(matching) + len(holders), f"{dom.count('role=\"row\"')} rows for {len(matching)} matches in {len(holders)} sections"
        assert "filtered, of" in dom, "the whole, beside what the filter leaves"
        # A section that holds a match closes when its twisty is clicked.
        dom = render(
            {"kind": "report", "file": image, "report": report},
            f"var s = document.getElementById('search'); s.value = {needle}; s.dispatchEvent(new Event('input'));"
            " setTimeout(function () { document.querySelector('.twisty:not(.leaf)').click(); }, 100);",
        )
        assert dom.count('aria-expanded="false"') == 1, "a filtered row closed"
        # A regular expression that doesn't compile: marked, the rows kept.
        dom = render(
            {"kind": "report", "file": image, "report": report},
            "document.querySelector('button.toggle').click(); var s = document.getElementById('search'); s.value = '(['; s.dispatchEvent(new Event('input'));",
        )
        assert 'class="invalid"' in dom, "invalid regular expression"
    # In VS Code, a symbols level's rows can be disassembled (in ELF,
    # Mach-O, and WebAssembly files): a button on each named row posts its
    # name.
    zoom_then_click = to_map + (
        "setTimeout(function () { var code = Array.from(document.querySelectorAll('.box.zoomable')).find(function (b) { return /^Code/.test(b.textContent); }) || document.querySelector('.box.zoomable');"
        " code.click(); setTimeout(function () { var b = document.querySelector('td.acts .act'); if (b) b.click(); }, 600); }, 100);"
    )
    module = os.path.join(REPO, "testdata", "wasm", "module.wasm")
    wasm = hexcavator(exe, "size", "-d", "sections,symbols", "--json", module)
    dom = render({"kind": "report", "file": module, "report": wasm}, zoom_then_click, vscode=True)
    assert 'class="act"' in dom, "disassemble buttons"
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"command":"inspect"' in html.unescape(posted.group(1)) and '"hint":"code"' in html.unescape(posted.group(1)), "disassemble message"
    # Each row carries what VS Code's context menu needs.
    assert "data-vscode-context" in dom and "webviewSection" in html.unescape(dom), "context menu data"
    # A data section's symbols in a PE image: a View Data button.
    data_then_click = to_map + (
        "setTimeout(function () { var d = Array.from(document.querySelectorAll('.box.zoomable')).find(function (b) { return /^[.]rdata/.test(b.textContent); });"
        " d.click(); setTimeout(function () { var b = document.querySelector('td.acts .act'); if (b) b.click(); }, 600); }, 100);"
    )
    dom = render({"kind": "report", "file": image, "report": report}, data_then_click, vscode=True)
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"hint":"data"' in html.unescape(posted.group(1)), "view data message"
    # The grouping chips: Section on (the report's level), the others not.
    assert re.search(r'class="gchip on"[^>]*data-id="sections"', dom), "Section chip on"
    assert re.search(r'class="gchip"[^>]*data-id="compileunits"', dom), "Object chip off"
    # A chip clicked: grouped by it too, symbols last.
    dom = render({"kind": "report", "file": image, "report": report}, "document.querySelector('.gchip[data-id=\"compileunits\"]').click();", vscode=True)
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"sources":["sections","compileunits","symbols"]' in html.unescape(posted.group(1)), "regroup"
    # A section's opens its own page; an object's too. Not for a COFF object
    # (not yet), nor outside VS Code.
    dom = render({"kind": "report", "file": module, "report": wasm}, "document.querySelector('.act[aria-label$=\": Code\"]').click();", vscode=True)
    assert posted_by(dom)[-1] == {"command": "ask", "part": "Code", "kind": "section"}, posted_by(dom)
    dom = render({"kind": "report", "file": "C:\\x\\a.obj", "report": wasm}, zoom_then_click, vscode=True)
    assert 'class="act"' not in dom, "no buttons for a COFF object"
    # The sunburst.
    dom = render({"kind": "report", "file": image, "report": report}, "document.querySelectorAll('.segmented')[1].children[1].click();", shot=shot("sunburst"))
    assert dom.count('class="arc') >= len(top), "sunburst arcs"
    # The tree: a row per section, closed; open the first (by its twisty),
    # then the second by the keyboard (down, right).
    tree_report = hexcavator(exe, "size", "-d", "sections,compileunits,symbols", "-n", "20", "--json", image)
    sections = tree_report["total"]["children"]
    to_tree = "document.querySelectorAll('.segmented')[1].lastChild.click();"
    dom = render({"kind": "report", "file": image, "report": tree_report})
    assert 'class="rows tree ' in dom, "a tree, at first"
    assert dom.count('role="row"') == len(sections), "a row per section"
    assert 'id="details"></div>' in dom, "no table below the tree"
    ordered = sorted(sections, key=lambda c: -abs(c["file"]))
    first, second = ordered[0], ordered[1]
    then = to_tree + """
      setTimeout(function () {
        document.querySelector('.twisty').click();
        setTimeout(function () {
          var key = function (k) { document.dispatchEvent(new KeyboardEvent('keydown', { key: k, bubbles: true })); };
          var n = %d;
          for (var i = 0; i < n; i++) key('ArrowDown');
          key('ArrowRight');
        }, 100);
      }, 100);""" % (1 + len(first.get("children", [])))
    dom = render({"kind": "report", "file": image, "report": tree_report}, then, shot=shot("tree"))
    want = len(sections) + len(first.get("children", [])) + len(second.get("children", []))
    got = int(re.search(r'aria-rowcount="(\d+)"', dom).group(1)) - 1
    assert got == want, f"{got} rows after opening two sections, expected {want}"
    assert dom.count('aria-expanded="true"') == 2, "two open rows"
    assert 'class="guide elbow' in dom, "guide lines"
    # Rollups: each open section's share of the whole, and its item count.
    assert re.search(r'<tr class="selected[^"]*"[^>]*aria-level="1"', dom), "the second section selected"
    # Going to a symbol's row (from the sidebar) opens its ancestors.
    sym_path = next(
        ([s["name"], c["name"], g["name"]] for s in sections for c in s.get("children", []) for g in c.get("children", []) if not g["name"].startswith("[")),
        None,
    )
    if sym_path:
        dom = render({"kind": "report", "file": image, "report": tree_report, "at": sym_path}, "", vscode=False)
        sel = re.search(r'<tr class="selected[^"]*"[^>]*data-key="([^"]*)"', dom)
        assert sel and html.unescape(sel.group(1)).split("\u0000") == sym_path, "goto: the symbol's row, selected"
        dom = render({"kind": "report", "file": image, "report": tree_report}, to_tree + "setTimeout(function () { window.postMessage(%s, '*'); }, 100);" % json.dumps({"kind": "goto", "at": sym_path}))
        sel = re.search(r'<tr class="selected[^"]*"[^>]*data-key="([^"]*)"', dom)
        assert sel and html.unescape(sel.group(1)).split("\u0000") == sym_path, "goto in the tree selects the symbol"
    # A diff: growth and shrinkage are colored.
    diff = hexcavator(exe, "size", "-d", "sections,symbols", "-n", "20", "--json", image, "--", other)
    dom = render({"kind": "report", "file": image, "base": other, "report": diff}, to_map, shot=shot("diff"))
    assert ("grows" in dom) or ("shrinks" in dom), "diff colors"
    assert "grew" in dom, "diff legend"
    # (Nothing of the file's size, but of memory's: said, not only that there
    # is no change.)
    kids = diff["total"]["children"]
    only_in_memory = any(k["vm"] for k in kids) and not any(k["file"] for k in kids)
    assert ("Show Virtual" in dom) == only_in_memory, "where there is a change"
    findings = hexcavator(exe, "findings", "--json", image)
    dom = render({"kind": "findings", "file": image, "findings": findings}, shot=shot("findings"))
    for heading in ["Duplicate data", "Wasteful virtuals", "Template families"]:
        assert f"<h2>{heading}</h2>" in dom, heading
    # An Android package's: a card for each kind, none of a native image's.
    apk = os.path.join(REPO, "testdata", "android", "debug.apk")
    packaging = hexcavator(exe, "findings", "--json", "-n", "0", apk)
    pdom = render({"kind": "findings", "file": apk, "findings": packaging}, "document.querySelectorAll('details').forEach(function (d) { d.open = true; });", shot=shot("findings-package"))
    for g in packaging["packaging"]:
        assert f"<h2>{g['title']}</h2>" in pdom, g["title"]
    assert "org.turbonop.shared.Shared" in pdom and "<h2>Wasteful virtuals</h2>" not in pdom, "a package's findings"
    # The build changes (hexcavator recommend), first, each with its saving.
    recs = hexcavator(exe, "recommend", "--json", "-n", "0", image)
    # (Its duplicated variables are Duplicate data's: not listed twice, nor
    # counted twice.)
    dup = {"kind": "duplicates", "advice": "define 3 variables once", "saving": 1000000, "examples": []}
    with_dup = dict(recs, recommendations=recs["recommendations"] + [dup], saving=recs["saving"] + dup["saving"])
    rdom = render({"kind": "findings", "file": image, "findings": findings, "recommendations": with_dup}, "document.querySelector('details').open = true;", shot=shot("buildchanges"))
    drawn = without_scripts(rdom)
    assert "define 3 variables once" not in drawn, "duplicates left to Duplicate data"
    assert "save 976 KiB" not in drawn and "Size Reduction Opportunities" in drawn
    assert "<h2>Build changes</h2>" in rdom and rdom.index("Build changes") < rdom.index("Duplicate data"), "build changes first"
    # Exception handling: by function, from hexcavator recommend's report.
    if recs.get("exceptions"):
        assert "<h2>Exception handling</h2>" in rdom, "exception handling"
        top = recs["exceptions"]["functions"][0]["name"]
        assert html.escape(top, quote=False) in rdom, f"exception handling's {top}"
    for r in recs["recommendations"]:
        assert html.escape(r["advice"], quote=False) in rdom, r["advice"]
    assert f"save " in rdom, "the saving"
    assert "Recoverable" in dom, "findings header"
    rows = sum(int(n) for n in re.findall(r'aria-rowcount="(\d+)"', dom))
    # A heading row per section with items, and a row per item.
    counts = [findings["duplicateData"]["count"], len(findings["wastefulVirtuals"]["items"]), len(findings["templateFamilies"]["items"])]
    expected = sum(1 + n for n in counts if n)
    assert dom.count('<p class="none">None found.</p>') == counts.count(0), "empty sections"
    assert rows == expected, f"{rows} rows, expected {expected}"
    # Closed at first; tables sortable by any column.
    assert "<details open" not in dom and 'class="card"' in dom, "cards closed"
    if any(counts):
        assert 'class="sortable n sorted"' in dom, "sorted by the first column"
        # Sorting by the last column (a name) sorts the rows by it.
        dom = render(
            {"kind": "findings", "file": image, "findings": findings},
            "document.querySelectorAll('details').forEach(function (d) { d.open = true; });"
            " var t = document.querySelector('table.sortable-table'); var ths = t.querySelectorAll('th'); ths[ths.length - 1].click();",
        )
        table = re.search(r'<table class="rows sortable-table"[^>]*>(.*?)</table>', dom, re.S).group(1)
        body = table.split("<tbody>", 1)[1]
        names = [html.unescape(re.findall(r"<td[^>]*>([^<]*)</td>", tr)[-1]) for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", body, re.S)]
        assert names and names == sorted(names, key=str.lower), f"sorted by name: {names[:5]}"
    # The Stripped box: for a format a strip takes something from, as the
    # setting is; unchecked, it asks for the whole file.
    elf = os.path.join(os.path.dirname(HERE), "..", "..", "..", "testdata", "elf", "program-x86_64-linux-gnu")
    stripped_table = hexcavator(exe, "size", "--stripped", "--table", elf)
    msg = {"kind": "report", "file": elf, "table": stripped_table, "levels": ["symbols"], "format": "elf", "tools": [], "stripped": True, "strippable": True}
    dom = render(msg, "document.querySelector('label.stripped input').click();", vscode=True)
    assert re.search(r'<label class="toggle stripped"[^>]*><input type="checkbox"', dom), "the Stripped box"
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    assert '"command":"stripped","on":false' in posted, "Stripped unchecked: " + posted
    assert not any(x.startswith((".debug", "[section .debug", ".symtab")) for x in stripped_table["strings"]), "nothing stripped in the table"
    dom = render(dict(msg, stripped=False), vscode=True)
    assert re.search(r'label class="toggle stripped"', dom), "unchecked, still there"
    dom = render(dict(msg, strippable=False), vscode=True)
    assert "<label class=\"toggle stripped\"" not in dom, "no box for PE"
    # The pane's spinner: gone once the report is there; over it while
    # hexcavator runs again (a refresh), saying what it does, with Cancel.
    dom = render({"kind": "report", "file": image, "report": report}, vscode=True)
    assert re.search(r'<div id="loading" role="status" aria-live="polite" hidden', dom), "hidden once loaded"
    # From hexcavator's table (every label of every symbol at once): grouped here
    # by the chips, without asking the extension to run hexcavator again.
    table = hexcavator(exe, "size", "--table", image)
    dom = render(
        {"kind": "report", "file": image, "table": table, "levels": ["symbols"], "format": "pe", "tools": []},
        "document.querySelector('.gchip[data-id=\"sections\"]').click();",
        vscode=True,
    )
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    assert '"local":true' in posted, "regrouped here"
    want = hexcavator(exe, "size", "-d", "sections,symbols", "-n", "0", "--json", image)
    for c in want["total"]["children"]:
        assert html.escape(c["name"]) in dom, "a section row: " + c["name"]
    assert "by sections" in dom, "grouped by section"
    # The Source chip: the table has no source files (they're costly), so
    # the extension is asked for the table that has.
    dom = render(
        {"kind": "report", "file": image, "table": table, "levels": ["symbols"], "format": "pe", "tools": []},
        "document.querySelector('.gchip[data-id=\"sourcefiles\"]').click();",
        vscode=True,
    )
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    assert '"sources":["sourcefiles","symbols"]' in posted and '"local":true' not in posted, "asked for the source files' table"
    # Given it: grouped by source file, then symbol.
    sources_table = hexcavator(exe, "size", "--table", "-d", "sourcefiles,symbols", image)
    dom = render({"kind": "report", "file": image, "table": sources_table, "levels": ["sourcefiles", "symbols"], "format": "pe", "tools": []}, vscode=True)
    want = hexcavator(exe, "size", "-d", "sourcefiles", "-n", "0", "--json", image)
    files = [c["name"] for c in want["total"]["children"] if not c["name"].startswith("[")]
    assert files and all(html.escape(f) in dom for f in files[:5]), "source file rows"
    # Every symbol, ungrouped (the page's first view): only the rows in view
    # are drawn, the rest spacers.
    flat = hexcavator(exe, "size", "-d", "symbols", "-n", "0", "--json", image)
    count = len(flat["total"]["children"])
    dom = render({"kind": "report", "file": image, "report": flat}, shot=shot("symbols"))
    drawn = dom.count('role="row"')
    assert count > 100 and drawn < count and 'class="spacer"' in dom, f"{drawn} of {count} rows drawn"
    dom = render(
        {"kind": "report", "file": image, "report": report},
        "window.postMessage({ kind: 'loading', text: 'Reading x.exe…' }, '*'); setTimeout(function () { document.querySelector('#loading .cancel').click(); }, 50);",
        shot=shot("loading"),
        vscode=True,
    )
    assert 'id="loading" role="status" aria-live="polite" class="over"' in dom, "over the report"
    assert "Cancelling…" in dom, "cancel"
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"command":"cancel"' in html.unescape(posted.group(1)), "cancel posted"
    modes = disasm_checks(exe, shot)
    data_checks(exe, shot)
    table_checks(exe, image, shot)
    shape_checks(exe, shot)
    types_checks(exe, image, shot)
    build_checks(exe, shot)
    deps_checks(exe, shot)
    init_checks(exe, shot)
    resources_checks(exe, shot)
    relocations_checks(exe, shot)
    managed_checks(exe, shot)
    bytecode_checks(exe, shot)
    bitcode_checks(exe, shot)
    long_table_checks(shot)
    long_symbols_checks(shot)
    diff_checks(exe, shot)
    sources_checks(exe, shot)
    share_checks(exe, shot)
    print(f"ok: {outer} sections in the treemap; zoom, search, disassembly actions, sunburst, tree, diff, and findings ({rows} rows) render; disassembly: {modes}")


# What hexcavator makes a custom source of, as a page gives it.
RULES = {"name": "kind", "base": "sections", "rewrites": [{"pattern": "^[.](debug|sym|str|shstr).*", "replacement": "names (\\1)"}]}


def config_text(source):
    q = json.dumps
    rules = "".join(f" rewrite: {{ pattern: {q(r['pattern'])} replacement: {q(r['replacement'])} }}" for r in source["rewrites"])
    return f"custom_data_source: {{ name: {q(source['name'])} base_data_source: {q(source['base'])}{rules} }}"


def sources_checks(exe, shot):
    """The Symbols page by any sources, in any order, as deep as they go, in
    the tree and the treemap; and its Sources panel: levels chosen and moved,
    custom sources defined with their effect shown, the source filter, and
    the files."""
    elf, other = (os.path.join(REPO, "testdata", "four-formats", n) for n in ("shop.elf", "shop-v2.elf"))
    config = config_text(RULES)
    levels = ["kind", "compileunits", "symbols", "sections"]
    size = lambda *a: hexcavator(exe, "size", *a)
    table = size("--table", "-d", ",".join(levels), "--config-text", config, elf)
    want = size("--json", "-n", "0", "-d", ",".join(levels), "--config-text", config, elf)["total"]
    listed = size("--list-sources", "--json", "--config-text", config)
    sources = {"builtIn": listed["sources"], "custom": [dict(listed["custom"][0], own=True)], "config": "C:\\x\\rules.bloaty"}
    message = {"kind": "report", "file": elf, "table": table, "levels": levels, "format": "elf", "sources": sources}
    show = lambda then="", more=None, name=None: render(dict(message, **(more or {})), then, vscode=True, shot=shot(name) if name else None)
    openly = "document.getElementById('sources').click(); "
    flat = lambda row: [x for c in row.get("children", []) for x in [c, *flat(c)]]
    deep = lambda row: 1 + max((deep(c) for c in row.get("children", [])), default=0)
    rows = [r for r in flat(want) if r["file"] or r["vm"]]
    assert deep(want) >= 4, f"levels: {deep(want)}"
    # Every row at every level, none folded.
    expand = "Array.from(document.querySelectorAll('.tablebar a')).find(function (a) { return a.textContent === 'Expand all'; }).click(); "
    dom = show(expand, name="sources-tree")
    assert f">{len(rows):,} rows<" in dom, f"{len(rows)} rows: " + re.search(r'<div class="tablebar"><span>([^<]*)', dom).group(1)
    chips = re.findall(r'class="gchip on"[^>]*data-id="([^"]*)"[^>]*>([^<]*)<', dom)
    assert chips == [("kind", "1 kind"), ("compileunits", "2 Object"), ("symbols", "3 Symbol"), ("sections", "4 Section")], chips
    # The treemap, as deep.
    to_map = "document.querySelectorAll('.segmented')[1].firstChild.click(); "
    dom = show(to_map, name="sources-map")
    assert dom.count('class="box') > 20, "boxes"
    # The text filter: of the symbols' names, or another level's, with all that is in a match.
    typed = "var l = document.getElementById('filterlevel'); l.value = %s; l.dispatchEvent(new Event('change')); var s = document.getElementById('search'); s.value = %s; s.dispatchEvent(new Event('input'));"
    # A symbol opens though there are levels in it.
    dom = show(typed % ("'symbols'", "'price_table'") + " setTimeout(function () { " + expand + "var b = document.querySelector('.act[aria-label$=\" shop::price_table\"]'); if (b) b.click(); }, 500);")
    assert posted_by(dom)[-1:] and posted_by(dom)[-1]["command"] == "inspect" and posted_by(dom)[-1]["name"] == "shop::price_table", posted_by(dom)
    dom = show(typed % ("'kind'", "'names (sym)'"))
    symtab = next(c for c in want["children"] if c["name"] == "names (sym)")
    shown = re.search(r"<b>File </b>([^<]*)<", dom).group(1)
    assert size_text(symtab["file"]) == shown, f"filtered by a level: {shown}"
    dom = show(typed % ("''", "'nothing has this name'"))
    assert ">0 rows match<" in dom, "in any level"
    # The panel: each source, those chosen first and numbered; moved, added,
    # and removed. In the same columns, regrouped here.
    dom = show(openly, name="sources-panel")
    named = re.findall(r'<li class="source[^"]*" data-source="([^"]*)"', dom)
    assert named[: len(levels)] == levels and set(named) == {"kind", *(s["name"] for s in listed["sources"])}, named
    assert "rewritten by 1 rule" in dom and "rules.bloaty" in dom, "the custom source, and the file"
    row = "document.querySelector('li[data-source=\"%s\"]')"
    last = lambda dom: [m for m in posted_by(dom) if m["command"] == "regroup"][-1]
    dom = show(openly + (row % "symbols") + ".querySelectorAll('.moves button')[0].click();")
    assert last(dom) == {"command": "regroup", "sources": ["kind", "symbols", "compileunits", "sections"], "local": True}, last(dom)
    dom = show(openly + (row % "segments") + ".querySelector('input').click();")
    assert last(dom) == {"command": "regroup", "sources": [*levels, "segments"]}, last(dom)
    dom = show("var c = document.querySelector('.gchip[data-id=\"sections\"]'); c.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', altKey: true, bubbles: true }));")
    assert last(dom)["sources"] == ["kind", "compileunits", "sections", "symbols"], last(dom)
    # A filter, sent; one hexcavator refuses, said below it, the report kept.
    wrong = subprocess.run([exe, "size", "--source-filter=(", elf], capture_output=True, text=True).stderr
    enter = "var f = document.getElementById('sourcefilter'); f.value = '('; f.dispatchEvent(new Event('input')); f.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); "
    dom = show(openly + enter + f"window.postMessage({json.dumps({'kind': 'failed', 'message': wrong, 'filter': '('})}, '*');", name="sources-filter")
    assert {"command": "filter", "filter": "("} in posted_by(dom), posted_by(dom)
    assert re.search(r'<pre class="problem" role="alert">[^<]*unclosed group', dom) and 'class="box' not in dom and f">{len(want['children'])} rows<" in dom, "a bad filter"
    filtered = size("--table", "-d", ",".join(levels), "--config-text", config, "--source-filter=shop", elf)
    dom = show(openly, {"table": filtered, "filter": "shop"})
    assert "left out: " + size_text(filtered["filtered"]["file"]) in dom and 'value="shop"' in dom, "a filter's report"
    # Defined here: its effect shown as it is typed, by hexcavator.
    preview = size("--table", "-d", "sections,(new)", "--config-text", config_text(dict(RULES, name="(new)")), elf)
    make = "Array.from(document.querySelectorAll('#options button')).find(function (b) { return b.textContent === '%s'; }).click(); "
    fill = "".join(
        f"var i = document.querySelector({json.dumps(sel)}); i.value = {json.dumps(v)}; i.dispatchEvent(new Event('{ev}')); "
        for sel, v, ev in [
            ("[data-field=name]", "kind2", "input"),
            (".editor select", "sections", "change"),
            ("[data-rule='0 pattern']", RULES["rewrites"][0]["pattern"], "input"),
            ("[data-rule='0 replacement']", RULES["rewrites"][0]["replacement"], "input"),
        ]
    )
    reply = "setTimeout(function () { var a = window.__posted.filter(function (m) { return m.command === 'preview'; }).pop(); window.postMessage({ kind: 'preview', id: a.id, table: %s }, '*'); }, 500); " % json.dumps(preview)
    dom = show(openly + make % "New source…" + fill + reply + "setTimeout(function () { " + make % "Define it" + "}, 900);", name="sources-define")
    changed = {preview["strings"][r[0]] for r in preview["rows"] if r[0] != r[1]}
    assert changed and f">{len(changed)} of " in dom and "names (debug)" in dom, "the preview"
    sent = [m for m in posted_by(dom) if m["command"] == "define"]
    assert sent == [{"command": "define", "was": None, "source": dict(RULES, name="kind2")}], sent
    assert posted_by(dom)[-2]["command"] == "preview" and posted_by(dom)[-2]["source"] == dict(RULES, name="kind2"), posted_by(dom)[-2]
    # Several files, by which: more of them than one, so no symbol opens.
    both = size("--table", "-d", "inputfiles,symbols", elf, other)
    more = {"table": both, "levels": ["inputfiles", "symbols"], "more": [other], "given": {"map": "C:\\x\\a.map"}}
    dom = show(openly + expand, more, name="sources-files")
    assert "+ 1 more" in dom and "shop-v2.elf</li>" not in dom and "a.map" in dom, "the files"
    assert 'class="act"' not in dom, "a symbol of which file?"
    # Where each symbol is, once asked for; sorted by it, the rest last.
    plain = size("--table", elf)
    where = size("--addresses", elf)
    flat_page = {"table": plain, "levels": ["symbols"]}
    tick = "document.querySelector('label.addresses input').click(); "
    dom = show(tick, flat_page)
    assert {"command": "addresses"} in posted_by(dom), "asked for"
    came = tick + "document.querySelector('th.address').click(); window.postMessage(%s, '*');" % json.dumps({"kind": "addresses", "names": where["names"]})
    dom = show(came, flat_page, name="addresses")
    cells = re.findall(r'<span class="label"[^>]*>([^<]*)</span>.*?<td class="address mono" title="[^"]*">([^<]*)', dom, re.S)
    names = {n["name"]: n["addresses"] for n in where["names"]}
    seen = [a for _, a in cells if a]
    assert len(seen) > 5 and seen == sorted(seen, key=lambda a: int(a, 16)) and all(names[html.unescape(n)][0] == a for n, a in cells if a), cells[:5]


def share_checks(exe, shot):
    """What a part nested in another opens in the Symbols page: what of the one
    is in the other; of two builds, both."""
    elf, newer = (os.path.join(REPO, "testdata", "four-formats", n) for n in ("shop.elf", "shop-v2.elf"))
    open_part = "Array.from(document.querySelectorAll('.tablebar a')).find(function (a) { return a.textContent === 'Expand all'; }).click(); document.querySelector('.act[aria-label$=\": %s\"]').click();"
    for levels, name, ask in [
        ("sections,compileunits,symbols", "shop.cpp", {"part": "shop.cpp", "kind": "object", "withinKind": "section"}),
        ("compileunits,sections,symbols", ".text", {"kind": "object", "within": ".text", "withinKind": "section"}),
    ]:
        for base in [None, elf]:
            table = hexcavator(exe, "size", "--table", "-d", levels, *([newer, "--", base] if base else [elf]))
            dom = render({"kind": "report", "file": newer if base else elf, "base": base, "table": table, "levels": levels.split(",")}, open_part % name, vscode=True)
            sent = posted_by(dom)[-1]
            assert sent["command"] == "ask" and ask.items() <= sent.items() and sent.get("both", False) == bool(base) and sent["within"].startswith(".") and sent["part"], sent


def size_text(n):
    """A size as the pages show it (media/format.js)."""
    units = ["B", "KiB", "MiB", "GiB"]
    u = 0
    while n >= 1024 and u < 3:
        n, u = n / 1024, u + 1
    return f"{n:.{0 if u == 0 or n >= 100 else 1 if n >= 10 else 2}f} {units[u]}"


def types_page(message, then="", pages=None, script="types-view.js"):
    """A page of ours (the Types or Layout page), with a stand-in for the
    extension that answers its questions from `pages`: "page" requests (by
    their filter) and "expand" requests (by type), as hexcavator would."""
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    answers = f"""
window.__answers = {json.dumps(pages or {})};
(function () {{
  var post = window.acquireVsCodeApi().postMessage;
  window.acquireVsCodeApi = function () {{ return {{
    postMessage: function (m) {{
      post(m);
      var a = m.command === "page" ? window.__answers["page:" + (m.filter || "")] : m.command === "expand" ? window.__answers["ty:" + m.ty] : null;
      if (a) setTimeout(function () {{
        if (m.command === "page") window.postMessage(Object.assign({{ kind: "page", generation: m.generation }}, a), "*");
        else window.postMessage({{ kind: "inner", ty: m.ty, layout: a }}, "*");
      }}, 5);
    }},
    getState: function () {{ return null; }}, setState: function () {{}} }}; }};
}})();
"""
    return f"""{head(images="resources-view.js" in script)}<style nonce="{NONCE}">{THEME}{read("view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="treemode vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div><div id="main"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{VSCODE_STUB}{answers}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
{"".join(f"<script nonce='{NONCE}'>{read(s)}</script>" for s in ([script] if isinstance(script, str) else script))}
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 100);</script>
</body></html>"""


def types_checks(exe, image, shot):
    """The Types page: the rows in view asked of hexcavator a page at a time,
    sorted by name; filtered as typed (asked again); a double click asks
    for the layout. The Layout page: by offset, a member that is a
    structure opens to show its own."""
    first = hexcavator(exe, "types", "--json", "-n", "200", "--from", "0", "--sort", "name", "--owned", image)
    names = [t["name"] for t in first["types"]]
    assert names == sorted(names, key=lambda n: (n.lower(), n)), "by name"
    filtered = hexcavator(exe, "types", "--json", "-n", "200", "--from", "0", "--sort", "name", "--owned", "--filter", "except", image)
    pages = {"page:": first, "page:except": filtered}
    message = {"kind": "types", "file": image}
    dom = render(None, shot=shot("types"), html_page=types_page(message, pages=pages))
    drawn = dom.count("data-vscode-context")
    assert 0 < drawn <= len(first["types"]), f"{drawn} rows drawn"
    assert "webviewSection&quot;:&quot;type" in dom, "rows' context menu"
    assert html.escape(names[0]) in dom, "the first by name"
    dom = render(
        None,
        html_page=types_page(
            message,
            "var s = document.getElementById('search'); s.value = 'except'; s.dispatchEvent(new Event('input'));"
            " setTimeout(function () { document.querySelector('tbody tr:not(.spacer):not(.pending)').dispatchEvent(new MouseEvent('dblclick', { bubbles: true })); }, 300);",
            pages=pages,
        ),
    )
    assert f"{filtered['matchCount']} of {filtered['typeCount']} types match" in dom, "filtered"
    # Typing keeps the filter box's focus while the rows come.
    focus = render(
        None,
        html_page=types_page(
            message,
            "var s = document.getElementById('search'); s.focus(); s.value = 'except'; s.dispatchEvent(new Event('input'));"
            " setTimeout(function () { document.getElementById('posted').setAttribute('data-focus', document.activeElement.id); }, 300);",
            pages=pages,
        ),
    )
    assert 'data-focus="search"' in focus, "the filter box keeps its focus"
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    assert '"filter":"except"' in posted, "the filter asked of hexcavator"
    assert '"command":"layout"' in posted, "layout asked for"
    # The layout: EHExceptionRecord's params (a structure) opens.
    layout = hexcavator(exe, "types", "--layout", "EHExceptionRecord", "--json", image)
    member = next(p for p in layout["parts"] if p["name"] == "params")
    inner = hexcavator(exe, "types", "--expand", str(member["expand"]), "--json", image)
    offsets = [p["offset"] for p in layout["parts"]]
    assert offsets == sorted(offsets), "by offset"
    dom = render(
        None,
        shot=shot("layout"),
        html_page=types_page(
            {"kind": "layout", "file": image, "layout": layout},
            "Array.from(document.querySelectorAll('.twisty')).find(function (t) { return t.closest('tr').textContent.indexOf('params') >= 0; }).click();",
            pages={"ty:%d" % member["expand"]: inner},
            script="layout-view.js",
        ),
    )
    assert "magicNumber" in dom and 'aria-expanded="true"' in dom, "params opened"
    # Its members at their offsets in the outer type.
    magic = next(p for p in inner["parts"] if p["name"] == "magicNumber")
    assert f'<td class="n">{member["offset"] + magic["offset"]}</td>' in dom, "absolute offsets"
    # A Rust enum: its discriminant, then its variants, each one's members
    # below it.
    enums = os.path.join(REPO, "testdata", "rust", "enums-x86_64-linux")
    layout = hexcavator(exe, "types", "--layout", "enums::Shape", "--json", enums)
    dom = render(
        None,
        shot=shot("enumlayout"),
        html_page=types_page({"kind": "layout", "file": enums, "layout": layout}, "", script="layout-view.js"),
    )
    rows = [
        " ".join(html.unescape(re.sub(r"<[^>]*>", " ", r)).split())
        for r in re.findall(r"<tr[^>]* data-row=[^>]*>(.*?)</tr>", re.search(r"<tbody>(.*?)</tbody>", dom, re.S).group(1), re.S)
    ]
    assert rows == [
        "0 1 [discriminant] u8",
        "2 2 [padding]",
        "variant Empty discriminant 0",
        "variant Circle discriminant 1",
        "8 8 __0 f64",
        "variant Dot discriminant 2",
        "1 1 __0 u8",
        "variant Rectangle discriminant 3",
        "4 4 width u32",
        "8 4 height u32",
    ], rows


def diff_checks(exe, shot):
    """A diff's tree (testdata/diff): each row marked added, removed, grew,
    or shrank; sorted by the change in file size, either way, or by name."""
    repo = REPO
    new = os.path.join(repo, "testdata", "diff", "diff-v2.exe")
    old = os.path.join(repo, "testdata", "diff", "diff-v1.exe")
    report = hexcavator(exe, "size", "-d", "symbols", "-n", "0", "--json", new, "--", old)
    message = {"kind": "report", "file": new, "base": old, "report": report}
    dom = render(message, shot=shot("difftree"))

    def mark(name):
        m = re.search(r'<span class="change (\w+)"[^>]*>[^<]*</span><span class="label"[^>]*>' + re.escape(html.escape(name)) + "<", dom)
        return m and m.group(1)

    for name, want in [
        ("added_fn(int)", "added"),
        ("g_added_table", "added"),
        ("removed_fn(int)", "removed"),
        ("g_removed_table", "removed"),
        ("transform(int)", "grew"),
        ("g_lookup", "grew"),
    ]:
        assert mark(name) == want, f"{name}: {mark(name)}"

    def order(d):
        return re.findall(r'<span class="label"[^>]*>([^<]*)</span>', d)

    # File: descending at the first click (growth first), ascending at the
    # second (shrinkage first); and by name.
    click = "var h = Array.from(document.querySelectorAll('table.tree th')).find(function (t) { return t.textContent.indexOf('%s') === 0; }); h.click();"
    down = order(render(message, click % "File"))
    up = order(render(message, click % "File" + click % "File"))
    by_name = order(render(message, click % "Name"))
    rows = {c["name"]: c["file"] for c in report["total"]["children"]}
    shown = lambda names: [html.unescape(n) for n in names if html.unescape(n) in rows]
    assert shown(up) == sorted(shown(up), key=lambda n: rows[n]), "ascending: shrinkage first"
    assert shown(down) == sorted(shown(down), key=lambda n: -rows[n]), "descending: growth first"
    assert shown(up)[0] == "g_removed_table" and shown(down)[0] == "g_added_table"
    assert shown(by_name) == sorted(shown(by_name), key=lambda n: n.lower()) or shown(by_name) == sorted(shown(by_name)), "by name"

    # From hexcavator's diff table (what the extension sends): the same marks,
    # grouped here by the chips, and filtered by what happened.
    table = hexcavator(exe, "size", "--table", new, "--", old)
    tmessage = {"kind": "report", "file": new, "base": old, "table": table, "levels": ["symbols"], "format": "pe", "tools": []}
    dom = render(tmessage, vscode=True)
    for name, want in [("added_fn(int)", "added"), ("removed_fn(int)", "removed"), ("transform(int)", "grew"), ("g_removed_table", "removed")]:
        assert mark(name) == want, f"table: {name}: {mark(name)}"
    assert html.escape("kept_same(int)") not in without_scripts(dom), "the unchanged left out"
    # Only what was added.
    dom = render(tmessage, "document.querySelector('.gchip.kind[data-kind=\"added\"]').click();", vscode=True)
    drawn = [html.unescape(n) for n in order(without_scripts(dom))]
    assert sorted(drawn) == ["added_fn(int)", "g_added_table"], f"added only: {drawn}"
    # By section, here (no hexcavator asked).
    dom = render(tmessage, "document.querySelector('.gchip[data-id=\"sections\"]').click();", vscode=True)
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    assert '"local":true' in posted, "a diff regrouped here"
    assert html.escape("[section .text]") not in dom or ".text" in dom
    # Each symbol has a button for it before and after, removed ones too.
    dom = render(tmessage, "document.querySelectorAll('button.act').forEach(function (b) { b.click(); });", vscode=True, shot=shot("diffbuttons"))
    asked = [m["name"] for m in posted_by(dom) if m["command"] == "beforeAfter"]
    assert {"transform(int)", "added_fn(int)", "removed_fn(int)", "g_lookup"} <= set(asked), asked
    assert not [n for n in asked if n.startswith("[")], asked
    # A changed function's menu compares its code; an added one's doesn't.
    dom = render(tmessage, vscode=True)
    ctx = {}
    for m in re.finditer(r'<tr[^>]*data-vscode-context="([^"]*)"[^>]*>(.*?)</tr>', dom, re.S):
        label = re.search(r'<span class="label"[^>]*>([^<]*)<', m.group(2))
        if label:
            ctx[html.unescape(label.group(1))] = json.loads(html.unescape(m.group(1)))
    # (What package.json's menu asks of the row: a diff's symbol, code,
    # in both builds.)
    t = ctx["transform(int)"]
    assert t["webviewSection"] == "diffSymbol" and t["symbolKind"] != "data", t
    assert t["symbolChange"] == "grew" and t["base"] == old and t["canCompare"]
    assert ctx["added_fn(int)"]["symbolChange"] == "added"
    menu = json.load(open(os.path.join(os.path.dirname(HERE), "package.json"), encoding="utf-8"))["contributes"]["menus"]["webview/context"]
    when = next(m["when"] for m in menu if m["command"] == "hexcavator.row.disassemblyDiff")
    for key in ("webviewSection == 'diffSymbol'", "symbolChange == 'grew'"):
        assert key in when, when


def build_checks(exe, shot):
    """The Build Information page: the security options, the options that
    differ (a value's objects shown at a click), the linker's command line,
    and the objects, grouped by library and filtered as typed."""
    repo = REPO
    image = os.path.join(repo, "testdata", "types", "types.exe")
    report = hexcavator(exe, "security", "--audit", "--json", image)["files"][0]
    builds = report["audit"]["builds"]
    unsigned = json.loads(subprocess.run([exe, "signature", "--json", image], capture_output=True, text=True).stdout)["files"][0]
    message = {"kind": "build", "file": image, "report": report, "signature": unsigned}
    page = lambda then="": types_page(message, then, script="buildinfo-view.js")
    dom = render(None, shot=shot("buildinfo"), html_page=page())
    for title in ("Security Options", "Signature", "Mismatching Build Options", "Toolchain", "Objects"):
        assert f"<h2>{title}</h2>" in dom, title
    assert "No embedded signature" in dom, "unsigned"
    # A record of the link alone (no debug information) says nothing of how
    # the objects were built.
    bare = dict(report, auditError="no debug information found", audit=dict(report["audit"], objectCount=0, compilerOptions=[], builds=[]))
    dom = render(None, html_page=types_page(dict(message, report=bare), script="buildinfo-view.js"))
    assert "No build records: no debug information found" in dom, "why there are no records"
    assert '<p class="none">Every object' not in dom, "no claim without records"
    # A file's version details, at the top of the section.
    versioned = os.path.join(repo, "testdata", "sizebench", "bin", "SizeBenchV2.AnalysisEngine.Tests.CodePageWin32Rsrc.dll")
    vsig = json.loads(subprocess.run([exe, "signature", "--json", versioned], capture_output=True, text=True).stdout)["files"][0]
    dom = render(None, html_page=types_page({"kind": "build", "file": versioned, "report": report, "signature": vsig}, script="buildinfo-view.js"))
    assert "TODO: &lt;Company name&gt;" in dom and "Product version" in dom, "version details"
    assert "/DYNAMICBASE" in dom, "a check's detail"
    assert "link.exe" in dom and "/OPT:REF" in dom, "the linker's command line"
    # Grouped by library and compiler: the inner groups set in, by a style
    # the page's policy lets it set.
    two = render(
        None,
        html_page=page("document.querySelector('.gchip[data-id=\"compiler\"]').click(); document.querySelector('#objwrap .twisty').click();"),
    )
    assert re.search(r'<tr class="group"[^>]*aria-level="2".*?<span class="indent" style="width: 16px;"', two, re.S), "an inner group's indent"
    # Grouped by library: the groups, closed.
    assert "MSVCRT.lib" in dom and "(not from a library)" in dom, "library groups"
    assert '<td class="mono cmd"' not in dom, "groups start closed"
    # Filtered: the groups open to the objects left.
    dom = render(
        None,
        html_page=page(
            "var s = document.getElementById('search'); s.value = 'types.cpp'; s.dispatchEvent(new Event('input'));"
            " setTimeout(function () { document.querySelector('#objwrap tbody tr:not(.group):not(.spacer)').click(); }, 200);"
        ),
    )
    want = sum(1 for b in builds if "types.cpp" in " ".join(b[k] or "" for k in ("object", "library", "source", "compiler", "command")).lower())
    assert f"{want} of {len(builds)} objects" in dom, "filtered"
    assert re.search(r'<td class="mono cmd"[^>]*>-nologo -c -O1', dom), "the object's command line"
    assert '<div class="objinfo"><h3>types.obj</h3>' in dom and ">Copy Command Line</button>" in dom, "its details"
    # A value of a differing option: its objects only.
    differing = [o for o in report["audit"]["compilerOptions"] if len(o["values"]) > 1 and o["option"] not in ("language", "compiler")]
    if differing:
        v = differing[0]["values"][-1]
        dom = render(None, html_page=page("document.querySelectorAll('.vchip')[%d].click();" % (len(differing[0]["values"]) - 1)))
        assert f"{len(v['objects'])} of {len(builds)} objects" in dom, "a value's objects"
        assert "Built with" in dom
    # A signed file: the verdict, the checks, the chain (its certificates'
    # details open), each signature (the nested one too).
    signed = os.path.join(repo, "testdata", "signature", "signed.exe")
    root = os.path.join(repo, "testdata", "signature", "test-root.cer")
    sig = hexcavator(exe, "signature", "--json", "--root", root, signed)["files"][0]
    dom = render(
        None,
        shot=shot("signature"),
        html_page=types_page(
            {"kind": "build", "file": signed, "report": report, "signature": sig},
            "document.getElementById('signature').scrollIntoView(); document.querySelector('#signature details.cert').open = true;",
            script="buildinfo-view.js",
        ),
    )
    assert "Authenticode (nested)" in dom and "Hexcavator Test Signer" in dom, "both signatures"
    assert ">Verified<" in dom and "trusted root" in dom, "verified, to the test root"
    assert "SHA-256 thumbprint" in dom and sig["authenticode"][1]["certificates"][0]["sha256"] in dom, "a certificate's details"
    assert "File hash" in dom and "Chain" in dom, "the checks"
    assert f"own list of {sig['rootCount']} roots" in dom, "how many roots are trusted"
    # A package's signatures, alone: nothing else to say of how it was built.
    jar = os.path.join(repo, "testdata", "signature", "two-signers.jar")
    sig = json.loads(subprocess.run([exe, "signature", "--json", jar], capture_output=True, text=True).stdout)["files"][0]
    sig["packages"][0]["signedContents"]["changedFiles"] = ["a/Changed.class"]
    dom = render(None, html_page=types_page({"kind": "build", "file": jar, "report": None, "signature": sig}, script="buildinfo-view.js"))
    assert "fixture rsa" in dom and "fixture ec" in dom, "each signer"
    assert "Changed since (1)" in dom and "a/Changed.class" in dom, "what changed since"
    assert "<h2>Signature</h2>" in dom and "<h2>Security Options</h2>" not in dom, "the signatures alone"
    # A chip clicked down the page: the page stays where it was scrolled to
    # (only the Objects section is drawn again), grouped anew.
    dom = render(
        None,
        html_page=page(
            "var p = document.querySelector('.bpage'); p.scrollTop = document.getElementById('objects').offsetTop; var before = p.scrollTop;"
            " document.querySelector('.gchip[data-id=\"compiler\"]').click();"
            " setTimeout(function () { document.body.setAttribute('data-scroll', before + ':' + document.querySelector('.bpage').scrollTop); }, 50);"
        ),
    )
    before, after = re.search(r'data-scroll="(\d+):(\d+)"', dom).groups()
    assert int(before) > 0 and before == after, f"scrolled from {before} to {after}"
    assert '>2 </span>Compiler' in dom or '2 Compiler' in html.unescape(re.sub("<[^>]+>", "", dom)), "grouped by compiler too"
    # Ungrouped: a list.
    dom = render(None, html_page=page("document.querySelector('.gchip[data-id=\"library\"]').click();"))
    assert '<tr class="group"' not in dom and re.search(r'<td class="mono cmd"[^>]*>-nologo -c -O1', dom), "a list"


def deps_checks(exe, shot):
    """The Dependencies page: the tree (each library once, then above), the
    problems (one opens its library in the tree), the selected library's
    imports, and the filter; the libraries, each once; the process; and a
    library's exports, asked for and shown."""
    pe = os.path.join(REPO, "testdata", "deps", "pe")
    image = os.path.join(pe, "app", "app.exe")
    asked = lambda *more: json.loads(subprocess.run([exe, "deps", "--json", "--sysroot", os.path.join(pe, "windows"), *more, image], capture_output=True, text=True).stdout)
    graph = asked()
    message = {"kind": "deps", "file": image, "graph": graph}
    page = lambda then="", message=message: types_page(message, then, script=["table.js", "deps-view.js"])
    text_of = lambda dom: re.sub(r"\s+", " ", html.unescape(re.sub("<[^>]+>", "", dom)))
    posted_of = lambda dom: html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    dom = render(None, shot=shot("deps"), html_page=page())
    text = html.unescape(re.sub("<[^>]+>", " ", dom))
    assert "1 warning" in text and "2 errors" in text, "the counts"
    assert "helper.dll" in text and "api-ms-win-test-l1-1-0.dll → apihost.dll" in text, "the tree"
    assert "(above, under " in text, "a library again: above, and where"
    assert "The program doesn't load: 2 errors." in text, "the conclusion"
    assert "Its process:" in text, "what the process gets, in short"
    assert "gone.dll (loaded by helper.dll): not found" in text, "a problem"
    # A problem clicked: its library shown and selected, its imports below.
    dom = render(None, shot=shot("deps-problem"), html_page=page("document.querySelectorAll('.problem')[1].click();"))
    sel = re.search(r'<tr data-key="[^"]*" class="[^"]*\bselected\b[^"]*"[^>]*>(.*?)</tr>', dom, re.S)
    assert sel and "gone.dll" in sel.group(1), "the problem's library selected"
    details = html.unescape(dom.split('id="depdetails"')[1].split("</div></div>")[0])
    assert "GoneFn" in details and "null" not in details, "its imports"
    # Filtered: only the rows to what matches.
    dom = render(None, html_page=page("var s = document.querySelector('.searchbox input'); s.value = 'apihost'; s.dispatchEvent(new Event('input'));"))
    rows = re.findall(r'<tr data-key="[^"]*"[^>]*>.*?<span class="label">([^<]*)</span>', dom, re.S)
    assert rows and all("apihost" in html.unescape(r) or r in ("kernel32.dll", "helper.dll") for r in rows), rows
    assert not any("gone" in r for r in rows), rows
    # A library's own: asked for again with --system.
    dom = render(None, html_page=page("document.getElementById('system').click();"))
    assert '"command":"refresh","system":true' in posted_of(dom), posted_of(dom)
    # The libraries, each once: what their files say is asked for, then shown.
    libraries = "document.querySelector('[data-view=libraries]').click();"
    dom = render(None, html_page=page(libraries))
    assert '"command":"refresh","system":false,"facts":true' in posted_of(dom), posted_of(dom)
    whole = dict(message, graph=asked("--modules"))
    dom = render(None, shot=shot("deps-libraries"), html_page=page(libraries, whole))
    rows = re.findall(r'<tr[^>]*data-module="(\d+)"', dom)
    assert sorted(map(int, rows)) == list(range(len(graph["modules"]))), rows
    assert '"command":"refresh"' not in posted_of(dom), "nothing asked again"
    text = text_of(dom)
    assert "Checksum" in text and "Preferred base" in text and "File size" in text, text
    # The process: each protection, why, and the modules without it.
    dom = render(None, shot=shot("deps-process"), html_page=page("document.querySelector('[data-view=process]').click();"))
    keys = re.findall(r'<section data-key="([^"]*)"', dom)
    process = graph["process"]
    assert keys == [p["key"] for p in process["protections"] + process["requirements"]], keys
    text = text_of(dom)
    assert "null" not in text.split("[{")[0], text
    for p in process["protections"]:
        assert p["why"] in text, p
        assert all(r["why"] in text for r in p["without"]), p
        assert not p["later"] or p["later"] in text, p
    # A library's exports, beside what's imported from it: asked for, then
    # shown, those used first.
    helper = next(m for m in graph["modules"] if m["name"] == "helper.dll")
    exports = asked("--exports", helper["path"])
    assert exports["module"] == helper["id"], exports["module"]
    answer = json.dumps(dict(exports, kind="exports"))
    click = f"document.querySelectorAll('tr[data-key] .label').forEach(function (l) {{ if (l.textContent === 'helper.dll') l.closest('tr').dispatchEvent(new MouseEvent('click', {{ bubbles: true }})); }});"
    dom = render(None, shot=shot("deps-exports"), html_page=page(f"{click} setTimeout(function () {{ window.postMessage({answer}, '*'); }}, 400);"))
    assert '"command":"exports"' in posted_of(dom), posted_of(dom)
    details = text_of(dom.split('id="depdetails"')[1])
    used = [e for e in exports["exports"] if e["usedBy"]]
    assert f"Exports ({len(exports['exports'])}; {len(used)} used)" in details, details
    assert all((e["name"] or "") in details for e in exports["exports"]), details
    # The search order: a step moved, a directory put first, the loader's again.
    steps = [s["step"] for s in graph["searched"]]
    dom = render(None, html_page=page("document.querySelectorAll('#searchorder li')[1].querySelector('button').click();"))
    moved = json.dumps([steps[1], steps[0], *steps[2:]], separators=(",", ":"))
    assert f'"search":{moved}' in posted_of(dom), posted_of(dom)
    dom = render(None, html_page=page("window.postMessage({ kind: 'directory', path: 'C:/mine' }, '*');"))
    assert '"search":["directory C:/mine",' in posted_of(dom), posted_of(dom)
    first = asked("--search", "directory " + os.path.join(pe, "app"), "--search", "default")
    lines = [s["step"] or "directory " + s["directories"][0] for s in first["searched"]]
    own = dict(message, graph=first, search=lines)
    dom = render(None, shot=shot("deps-order"), html_page=page("document.querySelector('#searchorder').open = true;", own))
    assert "yours, not the loader's</b>" in dom and "<b>a directory given</b>" in dom, text_of(dom)
    dom = render(None, html_page=page("document.getElementById('loaders').click();", own))
    assert '"search":null' in posted_of(dom).rsplit('"command"', 1)[1], posted_of(dom)
    # A saved graph: nothing is asked of the files it names; compared, each
    # difference is a row.
    kept = os.path.join(REPO, "testdata", "deps", "saved-graph.json")
    read = lambda *more: json.loads(subprocess.run([exe, "deps", "--json", *more], capture_output=True, text=True, encoding="utf-8").stdout)
    dom = render(None, html_page=page(libraries, dict(message, file=kept, graph=read(kept))))
    assert "Saved graph" in text_of(dom) and '"command":"refresh"' not in posted_of(dom), posted_of(dom)
    assert 'data-command="saveGraph"' in dom and 'data-command="pickDirectory"' not in dom, "what needs files"
    differs = read("--sysroot", os.path.join(pe, "windows"), "--search", "program", image, "--", kept)
    assert differs["differs"], differs
    dom = render(None, shot=shot("deps-compared"), html_page=page(f"window.postMessage({json.dumps(dict(kind='compared', comparison=differs))}, '*');"))
    text = text_of(dom)
    assert "(a saved graph)" in text and "null" not in text.split("[{")[0], text
    named = [m["name"] for part in ("removed", "added", "changed") for m in differs[part]]
    assert named and all(n in text for n in named), named
    # Of a program that was run by whoever saved it: what it loaded then. The
    # page has no way to run one.
    ran = os.path.join(REPO, "testdata", "deps", "saved-run.json")
    ran = dict(message, file=ran, graph=read(ran))
    dom = render(None, shot=shot("deps-run"), html_page=page("document.querySelector('[data-view=run]').click();", ran))
    text = text_of(dom)
    for part in ("exited with status 3", "Found only by running it", "Not loaded in this run", "computed.dll", "plugin_absent", "not found (0xc0000135)", "just before 0x1054"):
        assert part in text, f"{part}: {text}"
    assert dom.count("<tr") > len(ran["graph"]["run"]["loaded"]) and '"command":"refresh"' not in posted_of(dom), text
    assert 'data-view="run"' not in render(None, html_page=page("")), "a run that wasn't"
    # A chain deeper than calls can go: found, and shown.
    deep = json.loads(json.dumps(graph))
    model = deep["modules"][1]
    deep["problems"], deep["cycles"], deep["process"] = [], [], dict(program=True, protections=[], requirements=[])
    deep["modules"] = [dict(model, id=i, name=f"m{i}.dll", deps=[dict(module=i + 1, name=f"m{i + 1}.dll", kind="import", imports=[], missingCount=0)] if i < 4000 else []) for i in range(4001)]
    dom = render(None, html_page=page("var s = document.querySelector('.searchbox input'); s.value = 'm4000'; s.dispatchEvent(new Event('input')); document.body.setAttribute('data-rows', document.querySelector('table.deps').getAttribute('aria-rowcount') || document.querySelectorAll('table.deps tbody tr').length);", dict(message, graph=deep)))
    assert re.search(r'data-rows="\d+"', dom), "a deep graph"
    # What is loaded by name as it runs: each call, how its name is known, and
    # what it comes to; marked in the tree, and no fault where it isn't there.
    by_name = os.path.join(REPO, "testdata", "deps", "dynamic")
    program = os.path.join(by_name, "x64.exe")
    dynamic = dict(message, file=program, graph=read("--sysroot", os.path.join(pe, "windows"), "--dynamic", program))
    calls = dynamic["graph"]["modules"][0]["runTime"]["calls"]
    dom = render(None, shot=shot("deps-by-name"), html_page=page("document.querySelector('[data-view=calls]').click();", dynamic))
    text = text_of(dom)
    assert dom.count("<tr") >= len(calls), text
    for part in ("plugin_start", "certain", "possible", "not known", "LoadLibraryExA", "0x800", "nothing read here loads it"):
        assert part in text, f"{part}: {text}"
    dom = render(None, shot=shot("deps-dynamic"), html_page=page("", dynamic))
    text = text_of(dom)
    assert "[by name, as it runs]" in text and "[possibly by name, as it runs]" in text, text
    assert "0 warnings" in text and '<tr class="grows' not in dom, text
    dom = render(None, html_page=page("document.getElementById('dynamic').click();"))
    assert '"dynamic":true' in posted_of(dom).rsplit('"command"', 1)[1], posted_of(dom)
    assert "data-view=\"calls\"" not in dom, "a view of what wasn't looked for"
    # A .NET program's: its framework, assemblies, and P/Invokes.
    with tempfile.TemporaryDirectory() as laid:
        put = lambda name, to: (os.makedirs(os.path.dirname(os.path.join(laid, to)), exist_ok=True), shutil.copy(os.path.join(REPO, "testdata", "deps", "dotnet", name), os.path.join(laid, to)))
        for name in ("System.Private.CoreLib.dll", "System.Runtime.dll"):
            put(name, f"net/shared/Microsoft.NETCore.App/8.0.1/{name}")
        for name, to in (("nat.dll", "windows/System32/ntdll.dll"), ("app.dll", "app/app.dll"), ("Lib-1.dll", "app/Lib.dll"), ("nat.dll", "app/nat.dll")):
            put(name, to)
        with open(os.path.join(laid, "app", "app.runtimeconfig.json"), "w") as f:
            f.write('{"runtimeOptions": {"framework": {"name": "Microsoft.NETCore.App", "version": "8.0.0"}}}')
        managed = read("--sysroot", os.path.join(laid, "windows"), "--dotnet-root", os.path.join(laid, "net"), os.path.join(laid, "app", "app.dll"))
    text = text_of(render(None, shot=shot("deps-dotnet"), html_page=page("", dict(message, graph=managed))))
    for part in ("[framework]", "[.NET assembly]", "[P/Invoke]", "wrong version: ", "is 1.0.0.0, not 2.0.0.0"):
        assert part in text, f"{part}: {text}"
    # What can't be told, what goes round, and what is only optional.
    odd = json.loads(json.dumps(graph))
    odd["cycles"] = [[1, 2]]
    odd["modules"][1].update(status="unknown", path=None, how=None, statusDetail={"why": "it depends on the program"})
    odd["modules"][0]["deps"][0]["kind"] = "optional-assembly"
    text = text_of(render(None, html_page=page("", dict(message, graph=odd))))
    assert "can't be told: it depends on the program" in text and "[optional assembly]" in text, text
    assert "2 modules load each other" in text, text


def init_page(message, answers, then=""):
    """The Initialization page, with a stand-in for the extension that
    answers its "callees" requests from `answers` (by node), as hexcavator
    would."""
    def read(name):
        with open(os.path.join(MEDIA, name), encoding="utf-8") as f:
            return f.read()

    stub = f"""
window.__answers = {json.dumps(answers)};
(function () {{
  var post = window.acquireVsCodeApi().postMessage;
  window.acquireVsCodeApi = function () {{ return {{
    postMessage: function (m) {{
      post(m);
      var a = m.command === "callees" ? window.__answers[String(m.node)] : null;
      if (a) setTimeout(function () {{ window.postMessage(Object.assign({{ kind: "callees" }}, a), "*"); }}, 5);
    }},
    getState: function () {{ return null; }}, setState: function () {{}} }}; }};
}})();
"""
    return f"""{head()}<style nonce="{NONCE}">{THEME}{read("view.css")}{read("loading.css")}{read("list.css")}</style></head><body class="treemode vscode-{THEME_NAME}">
<header id="header"></header><div id="toolbar"></div><div id="main"></div><pre id="posted"></pre>
<script nonce="{NONCE}">{VSCODE_STUB}{stub}</script>
<script nonce="{NONCE}">{read("format.js")}</script>
<script nonce="{NONCE}">{read("page.js")}</script>
<script nonce="{NONCE}">{read("loading.js")}</script>
<script nonce="{NONCE}">{read("list.js")}</script>
<script nonce="{NONCE}">{read("init-view.js")}</script>
<script nonce="{NONCE}">window.postMessage({json.dumps(message)}, "*");
setTimeout(function () {{ {then} }}, 150);</script>
</body></html>"""


def managed_checks(exe, shot):
    """The pages of a .NET assembly: what its metadata has is drawn, and
    what it can't answer said."""
    image = os.path.join(REPO, "testdata", "clr", "Sample.dll")
    text = lambda dom: html.unescape(re.sub("<[^>]+>", " ", without_scripts(dom)))
    # Every symbol, by section.
    report = hexcavator(exe, "size", "-d", "sections,symbols", "--json", image)
    dom = render({"kind": "report", "file": image, "report": report}, vscode=True)
    assert ".text" in text(dom), "the Symbols page"
    # Its types: a size only where it is recorded.
    types = hexcavator(exe, "types", "--json", "-n", "200", "--sort", "name", "--owned", image)
    dom = render(None, shot=shot("managed-types"), html_page=types_page({"kind": "types", "file": image}, pages={"page:": types}))
    assert "Sample.Circle" in text(dom) and "the runtime decides" in text(dom), "the Types page"
    for name, row in (("Sample.Circle", ["?", "8", "radius", "float64"]), ("Sample.Union", ["0", "4", "I", "int32"])):
        layout = hexcavator(exe, "types", "--layout", name, "--json", image)
        dom = render(None, html_page=types_page({"kind": "layout", "file": image, "layout": layout}, script="layout-view.js"))
        rows = [text(r).split() for r in re.findall(r"<tr[^>]* data-row=[^>]*>.*?</tr>", dom, re.S)]
        assert row in rows, f"{name}: {rows}"
        assert ("the runtime decides" in text(dom)) == (name == "Sample.Circle"), name
    # A method's IL, in each mode: its handlers above it, its locals named.
    listing = hexcavator(exe, "disasm", "--json", image, "Sample.Code::Exceptions")
    for mode in ("raw", "blocks", "source", "graph"):
        message = {"kind": "disasm", "file": image, "listing": listing, "sources": []}
        # (The heading is above the listing, or the graph, not under it.)
        place = """var b = document.getElementById('body').children;
var below = Array.from(b).slice(1).every(function (e) { return e.getBoundingClientRect().top >= b[0].getBoundingClientRect().bottom; });
document.getElementById('posted').textContent = b[0].className + (below ? ' above' : ' over') + ' the rest';"""
        dom = render(None, shot=shot("managed-" + mode), html_page=disasm_page(message, place, vscode=True, state={"mode": mode}))
        assert "heading muted above the rest" in text(dom), f"the heading's place: {mode}"
        assert "finally" in text(dom) and "ldarg.0" in text(dom), f"IL: {mode}"
        if mode == "graph":
            assert dom.count('class="gnode') == len(listing["blocks"]) > 4, "a node per block"
        if mode == "raw":
            assert "argument 0 = " in text(dom), "an argument named"
    # One compiled ahead of time: its IL, or its native code, by a button.
    compiled = os.path.join(REPO, "testdata", "clr", "ReadyToRun.dll")
    listing = hexcavator(exe, "disasm", "--json", compiled, "Compiled.Program::Guarded")
    choose = """Array.from(document.querySelectorAll('#toolbar button')).find(function (b) { return b.textContent === 'native'; }).click();"""
    for mode in ("raw", "blocks", "source", "graph"):
        message = {"kind": "disasm", "file": compiled, "listing": listing, "sources": []}
        il = text(render(None, html_page=disasm_page(message, "", vscode=True, state={"mode": mode})))
        assert "endfinally" in il and "funclet 1" in il and "rsp" not in il, f"its IL: {mode}"
        native = text(render(None, shot=shot("native-" + mode), html_page=disasm_page(message, choose, vscode=True, state={"mode": mode})))
        assert "rsp" in native and "before it first runs" in native, f"its native code: {mode}"
        assert ("; IL_0000: ldarg.0" in native) == (mode != "graph"), f"the IL it is of: {mode}"
    listing = hexcavator(exe, "disasm", "--json", compiled, "Compiled.Program::Same")
    message = {"kind": "disasm", "file": compiled, "listing": listing, "sources": []}
    dom = render(None, shot=shot("native-instances"), html_page=disasm_page(message, "", vscode=True, state={"mode": "raw"}))
    assert "Same<int32>(!!0) 140006070" in " ".join(text(dom).split()), "its instantiations"
    # What it can't answer, said.
    findings = hexcavator(exe, "findings", "--json", image)
    recs = hexcavator(exe, "recommend", "--json", image)
    dom = render({"kind": "findings", "file": image, "findings": findings, "recommendations": recs})
    assert "made as a .NET assembly runs" in text(dom), "the Size Reduction page"
    relocations = hexcavator(exe, "relocations", "--json", image)
    dom = render(None, html_page=types_page({"kind": "relocations", "file": image, "report": relocations}, script=["table.js", "relocations-view.js"]))
    assert "native entry stub" in text(dom), "the Relocations page"
    init = hexcavator(exe, "init", "--json", "--calls", image)
    dom = render(None, html_page=init_page({"kind": "init", "file": image, "data": init}, {}))
    assert "type initializers" in text(dom), "the Initialization page"


def bytecode_checks(exe, shot):
    """The pages of a DEX file, a Java class, and a JAR: every byte drawn, a
    method's bytecode in each mode, and what a page can't answer said."""
    text = lambda dom: html.unescape(re.sub("<[^>]+>", " ", without_scripts(dom)))
    dex = os.path.join(REPO, "testdata", "dex", "Sample-035.dex")
    class_file = os.path.join(REPO, "testdata", "java", "main", "fixture", "Everything.class")
    jar = os.path.join(REPO, "testdata", "java", "fixtures.jar")
    for image, shown in ((dex, "code_item"), (class_file, "constant_pool"), (jar, "central directory")):
        report = hexcavator(exe, "size", "-d", "sections,symbols", "--json", image)
        dom = render({"kind": "report", "file": image, "report": report}, vscode=True)
        assert shown in text(dom), f"the Symbols page of {image}"
        relocations = hexcavator(exe, "relocations", "--json", image)
        dom = render(None, html_page=types_page({"kind": "relocations", "file": image, "report": relocations}, script=["table.js", "relocations-view.js"]))
        assert "bytecode has no relocations" in text(dom), "the Relocations page"
    methods = (
        (dex, "dex.sample.Sample.exceptions(java.lang.String)", "invoke-static", "v4 = "),
        (class_file, "fixture.Everything.<init>(int)", "invokespecial", "argument 1 = "),
    )
    for image, name, instruction, variable in methods:
        listing = hexcavator(exe, "disasm", "--json", image, name)
        for mode in ("raw", "blocks", "source", "graph"):
            message = {"kind": "disasm", "file": image, "listing": listing, "sources": []}
            dom = render(None, shot=shot(f"bytecode-{listing['isa']}-{mode}"), html_page=disasm_page(message, vscode=True, state={"mode": mode}))
            assert instruction in text(dom), f"{name}: {mode}"
            if mode == "graph":
                assert dom.count('class="gnode') == len(listing["blocks"]), "a node per block"
            if mode == "raw":
                assert variable in text(dom), f"{name}: a variable named"
            if image == dex and mode != "graph":
                assert "catch java.lang.NumberFormatException" in text(dom), "its handlers"


def bitcode_checks(exe, shot):
    """The pages of LLVM bitcode: every byte drawn, a function's IR in each
    mode, its values and callees marked, and what a page can't answer said."""
    text = lambda dom: html.unescape(re.sub("<[^>]+>", " ", without_scripts(dom)))
    image = os.path.join(REPO, "testdata", "llvm-bitcode", "kinds.bc")
    report = hexcavator(exe, "size", "-d", "sections,symbols", "--json", image)
    dom = render({"kind": "report", "file": image, "report": report}, vscode=True)
    assert "FUNCTION_BLOCK" in text(dom), "the Symbols page"
    relocations = hexcavator(exe, "relocations", "--json", image)
    dom = render(None, html_page=types_page({"kind": "relocations", "file": image, "report": relocations}, script=["table.js", "relocations-view.js"]))
    assert "bitcode has no relocations" in text(dom), "the Relocations page"
    listing = hexcavator(exe, "disasm", "--json", image, "kinds_main")
    for mode in ("raw", "blocks", "source", "graph"):
        message = {"kind": "disasm", "file": image, "listing": listing, "sources": []}
        dom = render(None, shot=shot(f"bitcode-{mode}"), html_page=disasm_page(message, vscode=True, state={"mode": mode}))
        assert "getelementptr" in text(dom), mode
        assert 'data-reg="%0"' in dom, f"{mode}: values light"
        assert "@dispatch</a>" in dom, f"{mode}: a callee's link"
        if mode == "graph":
            assert dom.count('class="gnode') == len(listing["blocks"]), "a node per block"


def init_checks(exe, shot):
    """The Initialization page: the phases in order, closed, with what each
    function calls given with them (hexcavator init --calls: nothing asked of hexcavator
    to open one); a callee opened further (asked of hexcavator); the program's
    own code last; and a long tree that keeps its scroll while callees
    arrive."""
    image = os.path.join(REPO, "testdata", "init", "init.exe")
    data = hexcavator(exe, "init", "--json", "--calls", image)
    # (What a click a level further opens, as hexcavator would answer.)
    answers = {}
    for f in [e for p in data["phases"] for e in p["entries"]] + [data["main"]]:
        for c in f.get("calls") or []:
            if str(c["node"]) not in answers:
                answers[str(c["node"])] = hexcavator(exe, "init", "--json", "--callees", str(c["node"]), image)
    message = {"kind": "init", "file": image, "data": data}

    def shown(dom):
        """The page's text (not its scripts': the message is in one)."""
        return html.unescape(re.sub("<[^>]+>", " ", without_scripts(dom)))

    def posted(dom):
        return html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))

    open_row = ("var rows = Array.from(document.querySelectorAll('tr')).filter(function (r) {{ return r.textContent.indexOf({!r}) >= 0; }});"
                " rows[0].querySelector('.twisty').click();")
    dom = render(None, shot=shot("init"), html_page=init_page(message, answers))
    text = shown(dom)
    phases = [p["name"] for p in data["phases"]]
    at = [text.find(p) for p in phases]
    assert all(i >= 0 for i in at) and at == sorted(at), f"the phases in order: {phases}"
    assert "tls_callback" in text and "c_initializer" in text, "the phases' functions"
    assert "Widget::Widget()" not in text, "closed, to begin"
    assert text.rfind("Then the program's own code") > at[-1] and "main()" in text, "main last"
    assert '"command":"callees"' not in posted(dom), "nothing asked of hexcavator to begin"
    # An initializer opened: its calls, as given (nothing asked).
    dom = render(None, html_page=init_page(message, answers, open_row.format("dynamic initializer for 'widget'")))
    text = shown(dom)
    assert "jumps to" in text and "Widget::Widget()" in text, "a constructor's callee, opened"
    assert '"command":"callees"' not in posted(dom), "given with the list"
    # A callee opened further: Widget::Widget's own, asked of hexcavator.
    dom = render(
        None,
        html_page=init_page(
            message,
            answers,
            open_row.format("dynamic initializer for 'widget'") + " setTimeout(function () { " + open_row.format("Widget::Widget()") + " }, 50);",
        ),
    )
    text = shown(dom)
    assert "Widget::prepare()" in text, "a callee's callee"
    assert '"command":"callees"' in posted(dom), "asked of hexcavator"
    # Its context: the symbol menu's (Disassemble, Why, References, Go to Source).
    assert '&quot;webviewSection&quot;:&quot;symbol&quot;' in dom, "the row menu"
    # A long tree (as a large program's thousands of initializers): scrolled
    # down, then callees arrive (each drawing it again): it stays where it
    # was scrolled to, in the same scrolling element.
    xcu = next(p for p in data["phases"] if p["name"] == ".CRT$XCU")
    many = json.loads(json.dumps(data))
    next(p for p in many["phases"] if p["name"] == ".CRT$XCU")["entries"] = xcu["entries"] * 2000
    widget = xcu["entries"][0]["calls"][0]
    arrive = "".join(
        f"window.postMessage({{kind: 'callees', node: {1000000 + i}, callees: []}}, '*');" for i in range(50)
    )
    dom = render(
        None,
        html_page=init_page(
            {"kind": "init", "file": image, "data": many},
            answers,
            "var w = document.querySelector('.treewrap'); w.scrollTop = 20000; window.__w = w;"
            + arrive
            + " setTimeout(function () { var x = document.querySelector('.treewrap');"
            " document.getElementById('posted').textContent += 'scrolled ' + x.scrollTop + ' same ' + (x === window.__w)"
            " + ' rows ' + x.querySelector('table').getAttribute('aria-rowcount'); }, 300);",
        ),
    )
    got = re.search(r"scrolled (\d+) same (\w+) rows (\d+)", posted(dom))
    assert got, "the long tree drawn"
    assert int(got.group(3)) > 2000, f"{got.group(3)} rows"
    assert got.group(1) == "20000" and got.group(2) == "true", f"scrolled to {got.group(1)}, same element: {got.group(2)}"
    assert widget["name"] not in shown(dom), "the long tree closed too"


# What the checks of long lists use: keys pressed, a turn waited for, what
# copying gives, and the rows in view; what `done` is given is what
# long_result reads.
LONG = """
  var key = function (k, more) { (document.activeElement || document.body).dispatchEvent(new KeyboardEvent('keydown', Object.assign({ key: k, bubbles: true, cancelable: true }, more || {}))); };
  var wait = function (ms) { return new Promise(function (r) { setTimeout(r, ms || 30); }); };
  // (Headless, no frame comes to tell the page of a scroll.)
  var frame = function (scroller) { scroller.dispatchEvent(new Event('scroll')); return wait(); };
  var until = async function (what) { for (var i = 0; i < 2000 && !what(); i++) await wait(10); return what(); };
  var type = function (id, text) { var f = document.getElementById(id); f.value = text; f.dispatchEvent(new Event('input')); };
  var copy = function () { var d = new DataTransfer(); (document.activeElement || document.body).dispatchEvent(new ClipboardEvent('copy', { clipboardData: d, bubbles: true, cancelable: true })); return d.getData('text/plain'); };
  var rowsOf = function (t) { return Array.from(t.querySelectorAll('[data-row]')); };
  // (The rows a person sees: those within what scrolls, below its headings.)
  var seen = function (t, scroller) {
    var b = scroller.getBoundingClientRect(); var th = t.querySelector('th'); var top = th ? th.getBoundingClientRect().bottom : b.top;
    return rowsOf(t).filter(function (r) { var x = r.getBoundingClientRect(); return x.top >= Math.max(top, b.top) - 1 && x.bottom <= b.bottom + 1; }).map(function (r) { return Number(r.dataset.row); });
  };
  var done = function (r) { document.body.replaceChildren(); document.documentElement.setAttribute('data-result', JSON.stringify(r)); };
  window.addEventListener('unhandledrejection', function (e) { done({ error: String(e.reason && e.reason.stack || e.reason) }); });
"""


def long_result(html_page, shot=None):
    """What a check of a long list found (its `done`)."""
    dom = render(None, shot=shot, html_page=html_page, budget=60000)
    m = re.search(r'<html[^>]* data-result="([^"]*)"', dom)
    assert m, "the check of a long list didn't finish"
    r = json.loads(html.unescape(m.group(1)))
    assert "error" not in r, r["error"]
    return r


def long_table_checks(shot):
    """A table of a million rows (made in the page): only those in view are
    drawn, and every one is reached (by scrolling and the keyboard),
    filtered, found, sorted, selected, and copied."""
    n = 1_000_000
    script = LONG + """
  (async function () {
    var r = {}, n = %d, rows = new Array(n);
    for (var i = 0; i < n; i++) rows[i] = { name: 'function_' + ((i * 7919) %% n), size: n - i, file: 'C:/src/file' + (i %% 97) + '.cpp' };
    rows[n - 1].late = 'only in the last';
    window.dispatchEvent(new MessageEvent('message', { data: { kind: 'table', title: 'Long', file: 'a.exe', debug: true, command: 'hexcavator', json: { rows: rows } } }));
    var table = document.querySelector('table.rows'), body = document.getElementById('body');
    var count = function () { return document.querySelector('.tablebar .muted').textContent; };
    await until(function () { return count() === n.toLocaleString() + ' rows'; });
    r.columns = Array.from(table.querySelectorAll('th')).map(function (t) { return t.firstChild.data; });
    r.drawn = rowsOf(table).length; r.rowcount = table.getAttribute('aria-rowcount');
    r.height = body.scrollHeight; r.widths = Array.from(table.querySelectorAll('th')).map(function (t) { return t.offsetWidth; });
    // Every part of it: the rows seen follow the scroll bar, without gaps.
    r.places = [];
    for (var p = 0; p <= 20; p++) {
      body.scrollTop = (body.scrollHeight - body.clientHeight) * p / 20; await frame(body);
      var s = seen(table, body);
      r.places.push([s[0], s[s.length - 1], s.length]);
    }
    // The wheel, from there: row by row, not by the scale.
    body.scrollTop = body.scrollHeight / 2; await frame(body);
    var before = seen(table, body)[0];
    body.dispatchEvent(new WheelEvent('wheel', { deltaY: 44, bubbles: true, cancelable: true })); await wait();
    r.wheel = seen(table, body)[0] - before;
    // The keyboard.
    table.focus(); table.list.move(0);
    var at = function () { var c = table.querySelector('.cursor'); return c && document.activeElement === table && table.getAttribute('aria-activedescendant') === c.id && seen(table, body).indexOf(Number(c.dataset.row)) >= 0 ? Number(c.getAttribute('aria-rowindex')) - 2 : null; };
    r.keys = [];
    var keys = ['Home', 'ArrowDown', 'ArrowDown', 'ArrowUp', 'End', 'ArrowDown', 'ArrowUp', 'PageUp', 'Home', 'PageDown', 'PageDown', 'PageUp'];
    for (var k of keys) { key(k); await wait(); r.keys.push(at()); }
    // Far down, row by row: each step one row, always in view.
    table.list.move(777777); await wait(); r.steps = [];
    for (var j = 0; j < 60; j++) { key('ArrowDown'); r.steps.push(at()); }
    // A selection larger than what is drawn, copied whole.
    table.list.move(100); await wait(); table.list.move(50099, true); await wait();
    var lines = copy().split('\\n'); r.copied = [lines.length, lines[0], lines[lines.length - 1], new Set(lines).size];
    key('a', { ctrlKey: true }); r.all = copy().split('\\n').length;
    // The filter, to the last row; then a letter more, and none.
    type('filter', 'only in the last'); await until(function () { return /^1 of/.test(count()); });
    r.filtered = [count(), table.querySelector('tbody [data-row]').textContent];
    type('filter', 'nothing has this'); await until(function () { return /^0 of/.test(count()); });
    r.none = [count(), !document.querySelector('p.note').hidden];
    type('filter', ''); await until(function () { return count() === n.toLocaleString() + ' rows'; });
    // Sorted by name: item 2 before item 10.
    table.querySelectorAll('th')[0].click(); await until(function () { return count() === n.toLocaleString() + ' rows'; });
    body.scrollTop = 0; await frame(body);
    r.byname = rowsOf(table).slice(0, 3).map(function (t) { return t.cells[0].textContent; });
    // Find (Ctrl+F): every row, drawn or not; the next, and the one before.
    key('f', { ctrlKey: true });
    var find = document.querySelector('.findbar input'); r.findfocus = document.activeElement === find;
    find.value = 'FILE96.cpp'; find.dispatchEvent(new Event('input'));
    var told = function () { return document.querySelector('.findbar .count').textContent; };
    await until(function () { return /^1 of [0-9,]+$/.test(told()); }); r.found = [told()];
    var cursor = function () { var c = table.querySelector('.cursor'); return c && seen(table, body).indexOf(Number(c.dataset.row)) >= 0 ? c.cells[2].textContent : null; };
    r.foundrow = [cursor()];
    key('Enter'); await wait(); r.found.push(told()); r.foundrow.push(cursor());
    key('Enter', { shiftKey: true }); key('Enter', { shiftKey: true }); await wait(); r.found.push(told()); r.foundrow.push(cursor());
    key('Escape'); r.closed = !document.querySelector('.findbar') && document.activeElement === table;
    done(r);
  })();""" % n
    r = long_result(table_page({"kind": "none"}, script))
    assert r["columns"] == ["Name", "Size", "File", "Late"], f"a column only the last row has: {r['columns']}"
    assert r["drawn"] < 200 and r["rowcount"] == str(n + 1), r
    assert r["widths"][0] > 100 and all(w > 40 for w in r["widths"]) and sum(r["widths"]) > 1100, f"the columns' widths: {r['widths']}"
    assert r["height"] < 16_000_000, f"taller than browsers allow: {r['height']}"
    seen = r["places"]
    assert seen[0][0] == 0 and seen[-1][1] == n - 1, f"both ends: {seen}"
    for k, (first, last, count) in enumerate(seen):
        assert last - first + 1 == count > 20, f"a gap: {seen[k]}"
        assert abs(first - n * k / 20) < n / 1000, f"place {k}: {seen[k]}"
    assert r["wheel"] == 2, f"two rows of the wheel moved {r['wheel']}"
    keys = r["keys"]
    assert None not in keys, f"the cursor's row in view, with the focus on its table: {keys}"
    assert keys[:7] == [0, 1, 2, 1, n - 1, n - 1, n - 2], keys
    page = keys[9]
    assert keys[7] == n - 2 - page and page > 15 and keys[8:] == [0, page, 2 * page, page], keys
    assert r["steps"] == list(range(777778, 777838)), r["steps"]
    assert r["copied"][0] == 50_000 and r["copied"][3] == 50_000, r["copied"]
    assert r["copied"][1].split("\t")[1] == str(n - 100) and r["copied"][2].split("\t")[1] == str(n - 50_099), r["copied"]
    assert r["all"] == n, f"all copied: {r['all']}"
    assert r["filtered"][0] == "1 of 1,000,000 rows" and "only in the last" in r["filtered"][1], r["filtered"]
    assert r["none"] == ["0 of 1,000,000 rows", True], r["none"]
    assert r["byname"] == ["function_0", "function_1", "function_2"], r["byname"]
    hits = f"{len(range(96, n, 97)):,}"
    assert r["findfocus"] and r["closed"], r
    assert r["found"] == [f"1 of {hits}", f"2 of {hits}", f"{hits} of {hits}"], r["found"]
    assert r["foundrow"] == ["file96.cpp"] * 3, r["foundrow"]


def long_symbols_checks(shot):
    """The Symbols page of 200,000 symbols in sections: the tree, all of it
    open, and the table below a map: every row there, reached, filtered,
    found (in closed rows too), and copied."""
    n, per = 200_000, 50_000
    script = LONG + """
  (async function () {
    var r = {}, n = %d, per = %d, kids = [];
    for (var s = 0; s * per < n; s++) {
      var c = [];
      for (var i = 0; i < per; i++) c.push({ name: 'symbol_' + (s * per + i), file: n - s * per - i, vm: 1 });
      kids.push({ name: '.s' + s, file: c.reduce(function (a, x) { return a + x.file; }, 0), vm: per, children: c });
    }
    var total = { name: 'TOTAL', file: kids.reduce(function (a, x) { return a + x.file; }, 0), vm: n, children: kids };
    window.dispatchEvent(new MessageEvent('message', { data: { kind: 'report', file: 'a.exe', report: { sources: ['sections', 'symbols'], total: total } } }));
    await wait();
    var tree = function () { return document.querySelector('table.tree'); }, wrap = function () { return document.querySelector('.treewrap'); };
    var name = function () { var c = document.querySelector('.cursor .label, .cursor .name'); return c && c.textContent; };
    r.closed = tree().getAttribute('aria-rowcount');
    // Find looks in the closed rows, and opens what holds what it finds.
    key('f', { ctrlKey: true });
    var find = document.querySelector('.findbar input'), told = function () { return document.querySelector('.findbar .count').textContent; };
    find.value = 'symbol_19999'; find.dispatchEvent(new Event('input'));
    await until(function () { return /^1 of [0-9]+$/.test(told()); }); r.found = [told(), name()];
    find.focus(); key('Enter', { shiftKey: true }); await wait(); r.found.push(told(), name(), document.activeElement === find); key('Escape');
    // Everything opened: no limit to it.
    Array.from(document.querySelectorAll('.tablebar a')).find(function (a) { return a.textContent === 'Expand all'; }).click();
    r.open = [tree().getAttribute('aria-rowcount'), document.querySelector('.tablebar').textContent];
    tree().focus(); key('End'); r.end = name(); key('PageUp'); key('Home'); r.home = name(); key('ArrowDown'); r.second = name();
    r.drawn = rowsOf(tree()).length;
    // To the row it is in; closed, and open again.
    key('End'); key('ArrowLeft'); r.up = name(); key('ArrowLeft'); r.shut = tree().getAttribute('aria-rowcount'); r.focus = document.activeElement === tree(); key('ArrowRight');
    // Selected from one end to the other, and copied.
    key('Home'); key('End', { shiftKey: true }); r.copied = copy().split('\\n').length;
    // The filter, to the last symbol.
    type('search', 'symbol_199999'); await wait(100); r.filtered = Array.from(document.querySelectorAll('table.tree .label')).map(function (x) { return x.textContent; });
    type('search', ''); await wait(100);
    // The table below the treemap: a section's symbols, all of them.
    document.querySelectorAll('.segmented')[1].firstChild.click(); await wait();
    r.legend = document.getElementById('legend').textContent;
    document.querySelector('.box.zoomable').click(); await wait(300);
    var table = document.querySelector('#details table');
    r.below = [document.querySelector('#details .tablebar').textContent, table.getAttribute('aria-rowcount')];
    table.focus(); key('End'); r.last = name(); r.seen = seen(table, document.getElementById('details')).length;
    done(r);
  })();""" % (n, per)
    r = long_result(page(None, script), shot=shot("symbols-long"))
    assert r["closed"] == "5", r
    # (symbol_19999, then symbol_199990 to symbol_199999.)
    assert r["found"] == ["1 of 11", "symbol_19999", "11 of 11", "symbol_199999", True], r["found"]
    assert r["open"][0] == str(n + 5) and f"{n + 4:,} rows" in r["open"][1], r["open"]
    assert (r["end"], r["home"], r["second"]) == ("symbol_199999", ".s0", "symbol_0"), r
    assert r["drawn"] < 200, r["drawn"]
    assert r["up"] == ".s3" and r["shut"] == str(n + 5 - per) and r["focus"], r
    assert r["copied"] == n + 4, r["copied"]
    assert r["filtered"] == [".s3", "symbol_199999"], r["filtered"]
    assert f"{per:,} rows" in r["below"][0] and r["below"][1] == str(per + 1), r["below"]
    assert r["last"] == "symbol_49999" and r["seen"] > 3, r


def relocations_checks(exe, shot):
    """The Relocations page: libptrs.so's (testdata/linkopts), its tables and
    breakdowns as cards, sortable; and the page of an image with none."""
    image = os.path.join(REPO, "testdata", "linkopts", "libptrs.so")
    report = hexcavator(exe, "relocations", "--json", "-n", "0", image)
    message = {"kind": "relocations", "file": image, "report": report}
    dom = render(None, shot=shot("relocations"), html_page=types_page(message, script=["table.js", "relocations-view.js"]))
    # A symbol's name is a link to it, with a symbol's context menu; what is
    # none ("[PE Directory] Load Config") is as it was.
    names = [x["name"] for x in report["symbols"]]
    links = [html.unescape(m) for m in re.findall(r'<a href="#" class="sym"[^>]*>([^<]*)</a>', dom)]
    assert set(n for n in names if n[0] not in "([") <= set(links), f"symbols linked: {names} {links}"
    assert not [l for l in links if l[0] in "(["], links
    clicked = render(None, html_page=types_page(message, "document.querySelector('a.sym').dispatchEvent(new MouseEvent('click', { bubbles: true, ctrlKey: true }));", script=["table.js", "relocations-view.js"]))
    posted = json.loads(html.unescape(re.search(r'<pre id="posted">([^<]*)</pre>', clicked).group(1)))
    assert posted[-1] == {"command": "inspect", "name": links[0], "aside": True}, posted
    for want in ["Relocations", "Tables", ".rela.dyn", "By type", "R_X86_64_RELATIVE", "By section", ".data.rel.ro", "By what each patches", "color_names", "vtable for Shape", "Pointer tables"]:
        assert want in dom, f"the Relocations page lacks {want!r}"
    assert dom.count("<details") >= 6, "the Relocations page's cards"
    none = hexcavator(exe, "relocations", "--json", os.path.join(REPO, "testdata", "linkopts", "funcs-plain"))
    dom = render(None, html_page=types_page({"kind": "relocations", "file": "funcs-plain", "report": none}, script=["table.js", "relocations-view.js"]))
    assert "No relocations" in dom, "the Relocations page of an image with none"


def resources_checks(exe, shot):
    """The Resources page: the list by group (the first selected, asked
    for), filtered as typed; a dialog drawn from its template; an icon
    group's images; version information as a table."""
    image = os.path.join(REPO, "testdata", "resources", "resources.exe")
    listed = hexcavator(exe, "resources", "--json", image)
    message = {"kind": "resources", "file": image, "list": listed}

    def page(id=None):
        """The page, with `id` clicked and its decoding (as hexcavator gives it)
        delivered."""
        then = ""
        if id:
            item = hexcavator(exe, "resources", "--json", "--show", id, image)
            then = (f"document.querySelector('tr.res[data-id=\"{id}\"]').click();"
                    f"window.postMessage({{kind: 'item', item: {json.dumps(item)}}}, '*');")
        return types_page(message, then, script="resources-view.js")

    dom = render(None, shot=shot("resources"), html_page=page())
    text = html.unescape(re.sub("<[^>]+>", " ", dom))
    assert "VERSION" in text and "Hexcavator tests 1.2.3.4 (Hexcavator)" in text, "the list"
    assert "needs Microsoft.Windows.Common-Controls; runs asInvoker" in text, "a manifest's gist"
    posted = html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1))
    first = listed["items"][0]["id"]
    assert f'"command":"show","id":"{first}"' in posted, posted
    # A dialog: its controls where its template puts them.
    dom = render(None, shot=shot("resources-dialog"), html_page=page("DIALOG/#100/1033"))
    assert len(re.findall(r'class="dlgctl ', dom)) == 4, "four controls"
    assert 'class="dlgtitle">About Resources<' in dom, "its title"
    assert re.search(r'class="dlgctl button"[^>]*>OK<', dom), "its button"
    # An icon group: each image, as an icon file of its own.
    dom = render(None, shot=shot("resources-icon"), html_page=page("GROUP_ICON/#1/1033"))
    assert len(re.findall(r'<img src="data:image/x-icon;base64,', dom)) == 2, "two images"
    assert "32×32, 32 bits, PNG" in html.unescape(dom), "the PNG's caption"
    # Version information: the fixed part and the strings.
    dom = render(None, html_page=page("VERSION/#1/1033"))
    text = html.unescape(re.sub("<[^>]+>", " ", dom))
    assert "File version" in text and "1.2.3.4" in text and "Resource test program" in text, "the version"
    # Filtered: only what matches.
    dom = render(None, html_page=types_page(message, "var s = document.querySelector('.searchbox input'); s.value = 'ressourcen'; s.dispatchEvent(new Event('input'));", script="resources-view.js"))
    rows = re.findall(r'<tr class="res[^"]*" data-id="([^"]*)"', dom)
    assert rows == ["STRING/#1/1031"], rows
    # An Android package: its layout as XML, its strings by language.
    apk = os.path.join(REPO, "testdata", "android", "debug.apk")
    message = {"kind": "resources", "file": apk, "list": hexcavator(exe, "resources", "--json", apk)}
    for id, expected in (("res/layout/main.xml", 'android:text="@string/app_name"'), ("resources.arsc/string", "app_name (de)")):
        item = hexcavator(exe, "resources", "--json", "--show", id, apk)
        then = (f"document.querySelector('tr.res[data-id=\"{id}\"]').click();"
                f"window.postMessage({{kind: 'item', item: {json.dumps(item)}}}, '*');")
        dom = render(None, shot=shot("resources-" + id.split("/")[1]), html_page=types_page(message, then, script="resources-view.js"))
        assert expected in html.unescape(dom), f"{id} of an APK"


def table_checks(exe, image, shot):
    """Tools' output as tables: the unreachable list (sizes sortable,
    names that open), and a query with its query to edit."""
    unreachable = hexcavator(exe, "refs", "--json", "--unreachable", "-n", "0", image)
    message = {"kind": "table", "title": "Unreachable Code and Data", "file": image, "debug": True, "command": "hexcavator refs --unreachable", "json": unreachable}
    dom = render(None, shot=shot("table"), html_page=table_page(message))
    rows = len(unreachable["unreachable"])
    assert f"{rows} rows" in dom, "the row count"
    named = len([u for u in unreachable["unreachable"] if not u["name"].startswith("[")])
    assert dom.count('<a href="#" class="sym"') == named, "names open their symbols"
    assert 'class="chip"' in dom, "the summary"
    assert "data-vscode-context" in dom, "context menus"
    # Sorted by size, largest first; then by name.
    sizes = [int(m) for m in re.findall(r'<td class="n" title="([\d,]+) bytes"', dom.replace(",", ""))]
    assert sizes == sorted(sizes, reverse=True), f"by size: {sizes[:6]}"
    # The filter.
    first = unreachable["unreachable"][0]["name"]
    dom = render(None, html_page=table_page(message, "var f = document.getElementById('filter'); f.value = %s; f.dispatchEvent(new Event('input'));" % json.dumps(first)))
    assert re.search(r"(\d+) of %d rows" % rows, dom), "filtered"
    # A name opens its symbol.
    dom = render(None, html_page=table_page(message, "document.querySelector('a.sym').click();"))
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"command":"inspect"' in html.unescape(posted.group(1)), "inspect"
    # A query: its box, and Enter runs it.
    query = hexcavator(exe, "symbols", "--json", image, "group by library")
    qmessage = {"kind": "table", "title": "Query", "file": image, "debug": True, "query": "group by library", "command": "hexcavator symbols", "json": query}
    dom = render(None, shot=shot("query"), html_page=table_page(qmessage, "var q = document.getElementById('query'); q.value = 'kind=data'; q.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));"))
    assert 'id="query"' in dom, "the query box"
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"query":"kind=data"' in html.unescape(posted.group(1)), "a query runs"
    # A long query's rows, asked for as they are looked at: the last of them,
    # scrolled to; filtered and sorted by hexcavator; found, and copied, all.
    many = [{"name": f"function_{n:04}()", "kind": "function", "file": 5000 - n, "rva": hex(0x1000 + n)} for n in range(3000)]
    long = dict(qmessage, paged=True, json={"matchCount": 3000, "rowCount": 3000, "from": 0, "rows": many[:200]})
    drawn = lambda dom: dom[dom.index('<div id="body"'):dom.index('<pre id="posted"')]
    asked = lambda dom: [m for m in json.loads(html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1)) or "[]") if m["command"] == "page"]
    dom = render(None, shot=shot("query-long"), html_page=table_page(long, rows=many))
    assert "3,000 rows" in dom and "function_0000()" in drawn(dom) and 'aria-rowcount="3001"' in dom, "the first of a long query's rows"
    assert all(m["from"] < 400 for m in asked(dom)), "no more asked for than is seen"
    end = "var t = document.querySelector('table.rows'); t.list.move(2999); t.list.paint();"
    dom = render(None, html_page=table_page(long, end, rows=many))
    assert "function_2999()" in drawn(dom) and "function_1500()" not in drawn(dom), "the last of them"
    filtering = "var f = document.getElementById('filter'); f.value = 'FUNCTION_29'; f.dispatchEvent(new Event('input'));"
    dom = render(None, html_page=table_page(long, filtering, rows=many))
    assert "100 of 3,000 rows" in dom and "function_2900()" in drawn(dom) and "function_0000()" not in drawn(dom), "filtered by hexcavator"
    dom = render(None, html_page=table_page(long, "document.querySelectorAll('table.rows th')[2].click(); document.querySelectorAll('table.rows th')[2].click();", rows=many))
    assert asked(dom)[-1]["sort"] == "file" and not asked(dom)[-1]["desc"], "sorted by hexcavator"
    assert "function_2999()" in drawn(dom) and "function_0000()" not in drawn(dom), "the smallest first"
    copying = "Array.from(document.querySelectorAll('.tablebar a')).find(function (a) { return a.textContent === 'Copy as CSV'; }).click();"
    dom = render(None, html_page=table_page(long, copying, rows=many))
    assert '"command":"copyRows"' in html.unescape(dom), "copied, all of them"
    selecting = "var t = document.querySelector('table.rows'); t.focus(); t.dispatchEvent(new KeyboardEvent('keydown', { key: 'a', ctrlKey: true, bubbles: true })); t.list.copied({ clipboardData: null, preventDefault: function () {} });"
    dom = render(None, html_page=table_page(long, selecting, rows=many))
    assert asked(dom)[-1]["n"] > 200, "every row fetched to be copied"
    # Functions compared: a removed one (and an old name) opens in the base
    # build, the others in the new.
    new, old = (os.path.join(REPO, "testdata", "diff", f"diff-v{n}.exe") for n in (2, 1))
    compared = {"kind": "table", "title": "Functions Compared", "file": new, "base": old, "debug": True, "command": "hexcavator diff --functions", "json": hexcavator(exe, "diff", "--functions", "--json", "-n", "0", old, new)}
    dom = render(None, shot=shot("functions-compared"), html_page=table_page(compared, "document.querySelectorAll('a.sym').forEach(function (a) { a.click(); });"))
    posted = json.loads(html.unescape(re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S).group(1)))
    opened = {(m["name"], m.get("base", False)) for m in posted if m["command"] == "inspect"}
    assert {("added_fn(int)", False), ("removed_fn(int)", True), ("transform(int)", True), ("transform(int)", False)} <= opened, opened
    contexts = [json.loads(html.unescape(c)) for c in re.findall(r'data-vscode-context="([^"]*)"', dom)]
    assert {c["name"]: c["file"] for c in contexts}["removed_fn(int)"] == old, "a removed function's menu"
    # A symbol that isn't there: said so, and why.
    about = hexcavator(exe, "about", "--json", image, "no_such_function(int)")
    dom = render(None, shot=shot("about"), html_page=table_page({"kind": "table", "title": "About", "file": image, "debug": True, "command": "hexcavator about", "json": about}))
    drawn = without_scripts(dom)
    assert re.search(r"<b>Found </b>no</span>", drawn) and html.escape(about["reason"], quote=False) in drawn, "why it isn't there"


def posted_by(dom):
    """What a page posted."""
    m = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    return json.loads(html.unescape(m.group(1)) or "[]")


def rows_of(dom):
    """Each table's rows, as text: a list of cells each."""
    return [
        [[" ".join(html.unescape(re.sub(r"<[^>]*>", "", c)).split()) for c in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)] for r in re.findall(r"<tr[^>]* data-row=[^>]*>(.*?)</tr>", body, re.S)]
        for body in re.findall(r"<tbody>(.*?)</tbody>", without_scripts(dom), re.S)
    ]


def shape_checks(exe, shot):
    """The answers with tables of their own (shapes.js): what they show,
    what their links and menus lead to, and that each is legible."""
    def data(*parts):
        return os.path.join(REPO, "testdata", *parts)

    def answer(shape, title, args, file, base=None):
        return {"kind": "table", "title": title, "file": file, "base": base, "debug": True, "shape": shape, "command": "hexcavator " + args[0], "json": hexcavator(exe, args[0], "--json", *args[1:])}

    def view(name, message, then=""):
        """The page drawn (and seen, in every theme); or after a script."""
        if not then:
            legibility_checks(name, lambda script: table_page(message, script))
        return render(None, shot=None if then else shot(name), html_page=table_page(message, then))

    def click(text):
        """Clicks the first link that says so."""
        return "Array.from(document.querySelectorAll('td a')).find(function (a) { return a.textContent === %s; }).click();" % json.dumps(text)

    def menus(dom):
        return [json.loads(html.unescape(c)) for c in re.findall(r'data-vscode-context="([^"]*)"', dom)]

    # Types compared: each leads to its layout before and after.
    new, old = data("layouts", "layouts-v2-x86_64-windows.dll"), data("layouts", "layouts-x86_64-windows.dll")
    types = answer("typesDiff", "Types", ["types", "-n", "0", new, "--", old], new, old)
    dom = view("types-compared", types)
    assert rows_of(dom)[0][0] == ["-8 B", "56 B", "48 B", "2 B", "0 B", "layouts::Data"], rows_of(dom)
    menu = {c["name"]: c for c in menus(dom)}
    assert menu["layouts::Old"]["file"] == old and menu["layouts::Data"]["file"] == new, "whose type each is"
    assert menu["layouts::Data"]["webviewSection"] == "type" and menu["layouts::Data"]["canCompare"], menu["layouts::Data"]
    dom = view("types-compared", types, click("layouts::Everything"))
    assert posted_by(dom)[-1] == {"command": "layout", "name": "layouts::Everything"}, posted_by(dom)
    # That: each part, by what became of it.
    layout = answer("layoutDiff", "Layout Before and After: layouts::Everything", ["types", "--layout", "layouts::Everything", new, "--", old], new, old)
    dom = view("layout-compared", layout)
    assert "32 → 24 B (−8)" in dom and "layouts-v2-x86_64-windows.dll vs layouts-x86_64-windows.dll" in dom, "its size, and the builds"
    rows = rows_of(dom)[0]
    assert rows[4] == ["~", "10", "8", "2 → 4", "count", "u16 → u32", "moved, resized, another type"], rows
    assert re.search(r'<tr[^>]* class="[^"]*added[^"]*"[^>]*>\s*<td[^>]*aria-label="added"', dom), "an added part, said in words too"
    dom = view("layout-compared", layout, click("layouts::Inner"))
    assert posted_by(dom)[-1] == {"command": "layout", "name": "layouts::Inner"}, posted_by(dom)
    # (The filter looks at what the cells say.)
    dom = view("layout-compared", layout, "var f = document.getElementById('filter'); f.value = '2 → 4'; f.dispatchEvent(new Event('input'));")
    assert [r[4] for r in rows_of(dom)[0]] == ["count"], rows_of(dom)
    # A symbol before and after: what differs, its code by line, and it in
    # each build a link.
    new, old = data("diff", "diff-v2.exe"), data("diff", "diff-v1.exe")
    name = "transform(int)"
    about = answer("aboutDiff", f"Before and After: {name}", ["about", new, name, "--", old], new, old)
    dom = view("symbol-compared", about)
    facts, lines = rows_of(dom)[:2]
    assert facts[0] == ["", "Name", name, name] and any(r[0] == "~" and r[1] == "Size" for r in facts), facts
    assert {"+", "−", ""} == {r[0] for r in lines}, lines
    dom = view("symbol-compared", about, "document.querySelectorAll('a.sym').forEach(function (a) { a.click(); });")
    assert [m.get("base", False) for m in posted_by(dom) if m.get("name") == name] == [True, False], posted_by(dom)
    # From its page, of two builds compared; not of one alone.
    code = {"kind": "disasm", "file": new, "listing": hexcavator(exe, "disasm", "--json", new, name), "sources": [], "mode": "blocks"}
    press = "var b = document.querySelector('button[aria-label=\"Before and After\"]'); if (b) b.click();"
    dom = render(None, shot=shot("disasm-of-two-builds"), html_page=disasm_page(dict(code, base=old), press, vscode=True))
    assert posted_by(dom)[-1] == {"command": "beforeAfter", "name": name}, posted_by(dom)
    assert "Before and After" not in without_scripts(render(None, html_page=disasm_page(code, vscode=True))), "one build alone"
    # Rust's: its generic functions (one selected, its copies alone), its
    # panics, and its futures (each a link to its layout).
    image = data("rust", "shop-x86_64-windows.exe")
    generics = answer("generics", "Generic Functions (Rust)", ["generics", "-n", "0", image], image)
    dom = view("generics", generics)
    assert rows_of(dom)[0][0][5] == "shop::run<_>" and len(rows_of(dom)[2]) == 6, rows_of(dom)
    dom = view("generics", generics, click("sorting::sort<_>"))
    assert [r[1][:13] for r in rows_of(dom)[2]] == ["sorting::sort"] * 2, rows_of(dom)
    panics = answer("panics", "Panics (Rust)", ["panics", "-n", "0", image], image)
    dom = view("panics", panics)
    assert len(rows_of(dom)) == 5 and rows_of(dom)[0][0][2] == "Functions that do nothing but panic", rows_of(dom)
    assert {"core::panicking::panic_bounds_check", "shop::start"} <= {c["name"] for c in menus(dom)}, "their menus"
    futures = answer("futures", "Futures (Rust)", ["futures", "-n", "0", image], image)
    dom = view("futures", futures)
    assert [r[3] for r in rows_of(dom)[0]][:2] == ["shop::checkout::{async_fn_env#0}", "shop::fetch::{async_fn_env#0}"], rows_of(dom)
    dom = view("futures", futures, click("shop::fetch::{async_fn_env#0}"))
    assert posted_by(dom)[-1] == {"command": "layout", "name": "shop::fetch::{async_fn_env#0}"}, posted_by(dom)
    dom = view("futures", futures, click("1 wait"))
    # What it holds, and the future that holds it.
    assert {r[6] for r in rows_of(dom)[1]} == {"shop::checkout::{async_fn#0}::{async_block_env#0}", "shop::checkout::{async_fn_env#0}"}, rows_of(dom)
    # One symbol, and what each part of the answer leads to; the object it
    # is from; an inlined function's copies.
    image = data("four-formats", "shop.elf")
    about = answer("about", "About run(int)", ["about", "-n", "0", image, "run"], image)
    dom = view("about", about)
    assert ["Name", "run(int)"] in rows_of(dom)[0], rows_of(dom)
    dom = view("about", about, click(".text") + click("shop.cpp") + click("shop::clamp"))
    assert posted_by(dom)[-3:] == [{"command": "ask", "part": ".text", "kind": "section"}, {"command": "ask", "part": "shop.cpp", "kind": "object"}, {"command": "ask", "inlinee": "shop::clamp"}], posted_by(dom)
    part = answer("part", "Object: shop.cpp", ["part", "-n", "0", image, "shop.cpp"], image)
    dom = view("object", part)
    assert "<h2>Built with</h2>" in dom and any(r[4] == "run(int)" for r in rows_of(dom)[-1]), rows_of(dom)
    # Its share of a section, from its page; and what it is a share of.
    dom = view("object", part, click("its symbols there"))
    assert posted_by(dom)[-1] == {"command": "ask", "part": "shop.cpp", "kind": "object", "within": ".rodata", "withinKind": "section"}, posted_by(dom)
    share = answer("part", "Object: shop.cpp in .text", ["part", "-n", "0", "--kind", "object", "--in", ".text", image, "shop.cpp"], image)
    dom = view("object-share", share)
    assert [r[3:5] for r in rows_of(dom)[0]] == [["section", ".text"], ["object", "shop.cpp"]] and len(rows_of(dom)) == 2, rows_of(dom)
    # A part of two builds: what differs of it, each before and after.
    newer = data("four-formats", "shop-v2.elf")
    compared = answer("partDiff", "Before and After: Object: shop.cpp", ["part", "-n", "0", newer, "shop.cpp", "--", image], newer, image)
    dom = view("part-compared", compared, click("shop::refund(int)") + click(".text"))
    assert posted_by(dom)[-2:] == [{"command": "ask", "about": "shop::refund(int)", "both": True}, {"command": "ask", "part": ".text", "kind": "section", "both": True}], posted_by(dom)
    assert [r[0] for r in rows_of(dom)[-1]].count("+") == 1 and "shop::refund(int)" in [c["name"] for c in menus(dom)], rows_of(dom)
    copies = answer("copies", "Inlined: shop::clamp", ["inlines", "-n", "0", "--of", "shop::clamp", image], image)
    dom = view("copies", copies)
    assert len(rows_of(dom)[1]) == 4 and all(r[3].startswith("0x") for r in rows_of(dom)[1]), rows_of(dom)
    # A findings diff: a class leads to its layout, being no symbol.
    new, old = data("sizebench", "bin", "SizeBenchV2.AnalysisEngine.Tests.CppTestCasesAfter.dll"), data("sizebench", "bin", "SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll")
    compared = answer("findingsDiff", "Findings Compared", ["findings", "-n", "0", new, "--", old], new, old)
    dom = view("findings-compared", compared)
    dom = view("findings-compared", compared, "document.querySelectorAll('td a').forEach(function (a) { a.click(); });")
    for link in [{"command": "layout", "name": "std::exception"}, {"command": "ask", "template": "std::vector<>::_Reallocate", "base": True}, {"command": "inspect", "name": "duplicatedPointArray"}]:
        assert link in posted_by(dom), f"{link}: {posted_by(dom)}"
    # The findings: each class, function, template, and variable a link.
    image = old
    message = {"kind": "findings", "file": image, "findings": hexcavator(exe, "findings", "--com", "--json", "-n", "0", image), "recommendations": hexcavator(exe, "recommend", "--json", "-n", "0", image)}
    dom = render(message, "setTimeout(function () { document.querySelectorAll('details').forEach(function (d) { d.open = true; }); document.querySelectorAll('td a').forEach(function (a) { a.click(); }); }, 200);", vscode=True, shot=shot("findings-links"))
    sent = posted_by(dom)
    for link in [
        {"command": "layout", "name": "Base1_Derived1"},
        {"command": "ask", "about": "Base1_Derived1::VirtualFunctionWithNoOverrides(int)"},
        {"command": "ask", "copiesOf": "duplicatedPointArray"},
        {"command": "ask", "template": "std::vector<>::_Reallocate"},
        {"command": "ask", "about": "asmVeryLongBasicBlock()"},
        {"command": "ask", "changes": True},
    ]:
        assert link in sent, f"{link}: {sent}"
    # Templates: by what folding would save; one selected, its instances
    # alone, each a link to its code.
    image = data("generics", "generics-x86_64-windows.dll")
    templates = answer("templates", "Function Templates", ["types", "--templates", "-n", "0", image], image)
    dom = view("templates", templates)
    assert [r[6] for r in rows_of(dom)[0]] == ["generics::fill<>", "generics::weigh<>"] and len(rows_of(dom)[1]) == 6, rows_of(dom)
    dom = view("templates", templates, click("generics::weigh<>") + " setTimeout(function () { document.querySelector('a.sym').click(); }, 200);")
    assert [r[1][:15] for r in rows_of(dom)[1]] == ["generics::weigh"] * 2, "one template's instances"
    assert posted_by(dom)[-1]["command"] == "inspect" and posted_by(dom)[-1]["name"].startswith("generics::weigh<"), posted_by(dom)


def data_checks(exe, shot):
    """The data view of a structure of the types test program: its tree
    and its bytes, linked."""
    repo = REPO
    image = os.path.join(repo, "testdata", "types", "types.exe")
    data = hexcavator(exe, "data", "--json", image, "g_sample")
    message = {"kind": "data", "file": image, "data": data}
    # Open everything: each member's row, and the bytes.
    dom = render(None, shot=shot("data"), html_page=data_page(message, "document.querySelector('.tablebar a').click();"))
    legibility_checks("data", lambda script: data_page(message, "document.querySelector('.tablebar a').click();" + script))
    assert 'class="vtree"' in dom, "the typed tree"
    for name in ["padded", "bits", "color", "ratio", "text", "numbers", "either"]:
        assert f'<span class="label" title="{name}">{name}</span>' in dom, name
    assert "Green (2)" in dom, "an enumerator"
    assert dom.count('class="hrow"') == (data["vm"] + 15) // 16, "a line per 16 bytes"
    assert 'class="b ptr' in dom, "the pointer's bytes"
    assert 'class="target"' in dom and "hello" in dom, "the pointer's target"
    # A pointer's target opens it.
    dom = render(None, html_page=data_page(message, "document.querySelector('a.target').click();"))
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"command":"inspect"' in html.unescape(posted.group(1)), "a pointer opens its target"
    # Hex only, by quadwords.
    dom = render(None, html_page=data_page(message, state={"mode": "hex", "unit": 8}))
    assert 'class="vtree"' not in dom and 'class="cells u8"' in dom, "quadwords"
    # Pointing at a member lights its bytes.
    dom = render(None, html_page=data_page(message, "var r = document.querySelector('tr[data-key=\"/0\"]'); r.dispatchEvent(new MouseEvent('mouseenter'));"))
    assert dom.count(" hot") >= 12, "a member's bytes lit"
    # What is at an address nothing names (an image away from its PDB): the
    # text its pointers hold the address of, links to it, and what refers to
    # it.
    with tempfile.TemporaryDirectory() as away:
        bare = shutil.copy(os.path.join(repo, "testdata", "four-formats", "shop.exe"), away)
        unnamed = {"kind": "data", "file": bare, "data": hexcavator(exe, "data", "--json", bare, "0x140003100")}
        text = {"kind": "data", "file": bare, "data": hexcavator(exe, "data", "--json", bare, "0x140002438")}
    dom = html.unescape(render(None, shot=shot("data-unnamed"), html_page=data_page(unnamed, "document.querySelector('.hexpane a.target').click();")))
    assert "Nothing names what is here" in dom and "What refers to it (" in dom, "data nothing names"
    assert '"welcome to the shop"' in dom, "the text a pointer is to"
    assert '"name":"0x140002438"' in dom, "a pointer opens what is at its address"
    dom = html.unescape(render(None, html_page=data_page(text)))
    assert "Text (1, recognized)" in dom and "points to" in dom, "text, and what points to it"
    # A long one: a million elements' bytes, and thousands of its values;
    # closed values are found, and opened; and the rest of it can be asked for.
    script = LONG + """
  (async function () {
    var r = {}, n = 1 << 22, kids = [];
    for (var i = 0; i < 6000; i++) kids.push({ name: '[' + i + ']', kind: 'struct', type: 'Pair', offset: i * 8, size: 8, text: '', children: [
      { name: 'first', kind: 'integer', type: 'int', offset: i * 8, size: 4, text: 'value_' + i }, { name: 'second', kind: 'integer', type: 'int', offset: i * 8 + 4, size: 4, text: '7' }] });
    var d = { name: 'g_long', kind: 'data', address: '0x140001000', section: '.data', vm: 2 * n, file: 2 * n, read: n, bytes: '00010203'.repeat(n / 4 - 1) + 'cafebabe', pointers: [], decoded: { name: '', type: 'Pair[]', kind: 'array', offset: 0, size: n, text: '', children: kids } };
    window.dispatchEvent(new MessageEvent('message', { data: { kind: 'data', file: 'a.exe', data: d } })); await wait();
    var tree = document.querySelector('.vtree'), hex = document.querySelector('.hex');
    r.rows = [tree.getAttribute('aria-rowcount'), hex.getAttribute('aria-rowcount')]; r.drawn = [rowsOf(tree).length, rowsOf(hex).length];
    hex.focus(); key('End'); r.last = hex.querySelector('.cursor').textContent;
    key('Home'); key('End', { shiftKey: true }); r.copied = copy().split('\\n').length;
    tree.focus(); key('f', { ctrlKey: true });
    var find = document.querySelector('.findbar input'); find.value = 'value_5999'; find.dispatchEvent(new Event('input'));
    await until(function () { return document.querySelector('.findbar .count').textContent === '1 of 1'; });
    r.found = document.querySelector('.vtree .cursor').textContent; key('Escape');
    r.marked = document.querySelectorAll('.hex .sel').length;
    document.querySelector('.tablebar a').click(); await wait(); r.all = document.querySelector('.vtree').getAttribute('aria-rowcount');
    document.getElementById('readall').click(); r.asked = window.__posted.pop();
    done(r);
  })();"""
    r = long_result(data_page({"kind": "none"}, script))
    assert r["rows"] == ["6002", str((1 << 22) // 16)] and max(r["drawn"]) < 200, r
    assert r["last"].endswith("....") and "ca" in r["last"] and "0000000140400ff0" in r["last"], r["last"]
    assert r["copied"] == (1 << 22) // 16, r["copied"]
    assert "first" in r["found"] and "value_5999" in r["found"], r["found"]
    assert r["all"] == str(2 + 6000 * 3), r["all"]
    assert r["asked"] == {"command": "readAll", "size": 1 << 23}, r["asked"]


def disasm_checks(exe, shot):
    """The disassembly view, in each mode, of a function of the xref test
    image (with branches, a loop, calls, and source lines)."""
    repo = REPO
    image = os.path.join(repo, "testdata", "xref", "xref-x64.exe")
    name = "__scrt_common_main_seh()"
    listing = hexcavator(exe, "disasm", "--json", image, name)
    sources = []
    for f in listing["sources"]:
        try:
            with open(f, encoding="utf-8") as fh:
                sources.append({"path": f, "lines": fh.read().split("\n")})
        except OSError:
            sources.append({"path": f, "lines": None})
    message = {"kind": "disasm", "file": image, "listing": listing, "sources": sources}
    blocks = listing["blocks"]
    labels = [b["label"] for b in blocks if b["label"]]

    def view(mode, then=""):
        return render(None, shot=shot("disasm-" + mode), html_page=disasm_page(message, then, vscode=True, state={"mode": mode}))

    # Raw: a line per instruction, labels L1.. beside the lines they label.
    dom = view("raw")
    assert dom.count('class="ln"') == len(listing["lines"]), "raw lines"
    assert '<span class="lab">L1:</span>' in dom, "raw labels"
    assert dom.count('class="lbl"') >= 5, "branch labels are links"
    assert 'class="callee"' in dom, "calls are links"
    # Blocks: a section per block, each with where it goes after it.
    dom = view("blocks")
    assert dom.count('<section class="block"') == len(blocks), "a section per block"
    assert dom.count('class="bfoot"') == len(blocks), "where each goes"
    assert f'<span class="bname">{labels[0]}:</span>' in dom, "block labels"
    # Clicking a label scrolls to its block (and flashes it).
    legibility_checks("disassembly", lambda script: disasm_page(message, script, vscode=True, state={"mode": "blocks"}))
    dom = render(None, html_page=disasm_page(message, "document.querySelector('a.lbl').click();", vscode=True, state={"mode": "blocks"}))
    assert "flash" in dom, "a label goes to its block"
    # Clicking a callee asks the extension to disassemble it.
    dom = render(None, html_page=disasm_page(message, "document.querySelector('a.callee').click();", vscode=True, state={"mode": "raw"}))
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"command":"disassemble"' in html.unescape(posted.group(1)), "a callee's code"
    # Clicking a register pins every use of its family (ecx and rcx alike).
    dom = render(None, html_page=disasm_page(message, "document.querySelector('.reg[data-reg=rcx]').click();", vscode=True, state={"mode": "raw"}))
    pinned = re.findall(r'<span class="reg pinned" data-reg="([^"]*)"[^>]*>([^<]*)</span>', dom)
    assert len(pinned) >= 3 and {f for f, _ in pinned} == {"rcx"}, f"pinned: {pinned[:5]}"
    assert {"ecx", "rcx"} <= {n for _, n in pinned}, "a family's parts"
    # Source: a heading per source line, with its text where the file is here.
    dom = view("source")
    assert 'class="src"' in dom and "exe_common.inl:" in dom, "source headings"
    # Graph: a node per block, an edge per successor, back edges dashed.
    dom = view("graph")
    assert dom.count('class="gnode') == len(blocks), "a node per block"
    edges = sum(len(b["successors"]) for b in blocks)
    assert len(re.findall(r'<path d="[^"]*" class="edge ', dom)) == edges, "an edge per successor"
    assert "edge taken" in dom and "edge not-taken" in dom, "edge kinds"
    # Variables (from the PDB): registers and memory named, through
    # pointers too (p->b), and their list.
    types_exe = os.path.join(repo, "testdata", "types", "types.exe")
    use = hexcavator(exe, "disasm", "--json", types_exe, "use(Padded*, Bits*, Derived*, WithEmpty*, Diamond*, Either*, Grows*)")
    assert [v["name"] for v in use["variables"]] == ["p", "b", "d", "w", "m", "e", "g"], use["variables"]
    vmessage = {"kind": "disasm", "file": types_exe, "listing": use, "sources": []}
    dom = render(None, html_page=disasm_page(vmessage, vscode=True, state={"mode": "raw"}))
    assert "[rbp+4] = p-&gt;b" in dom and "rcx = p" in dom, "variables named"
    assert "d-&gt;x" in dom, "a base's member through a pointer"
    assert "Variables (7)" in dom, "the list"
    dom = render(None, html_page=disasm_page(vmessage, vscode=True, state={"mode": "raw", "vars": False}))
    assert 'class="vars"' not in dom, "off"
    # A WebAssembly module's: its blocks, its locals named, its callees links.
    module = lambda *a: hexcavator(exe, "disasm", "--json", os.path.join(repo, "testdata", *a[:-1]), a[-1])
    wasm = module("four-formats", "shop.wasm", "shop::total")
    dom = render(None, shot=shot("disasm-wasm"), html_page=disasm_page({"kind": "disasm", "file": "shop.wasm", "listing": wasm, "sources": []}, vscode=True, state={"mode": "graph"}))
    assert dom.count('class="gnode') == len(wasm["blocks"]) > 4, "a node per block"
    assert "local 2 = n" in dom, "a local's variable"
    wasm = module("wasm", "module.wasm", "main")
    dom = render(None, html_page=disasm_page({"kind": "disasm", "file": "module.wasm", "listing": wasm, "sources": []}, "document.querySelector('a.callee').click();", vscode=True, state={"mode": "raw"}))
    posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
    assert posted and '"name":"add"' in html.unescape(posted.group(1)), "a WebAssembly callee's code"
    # Bytecode's calls, whose text has the callee otherwise than by its name:
    # only those of the file's own methods are links.
    for path, caller, callee in [(("java", "program.jar"), "other.Main.more", "other.Main.load(java.lang.String)"), (("dex", "Sample-039.dex"), "dex.sample.Shape.describe", "dex.sample.Shape.area()")]:
        code = module(*path, caller)
        calls = [l["callee"] for l in code["lines"] if "callee" in l]
        assert calls == [callee], calls
        dom = render(None, html_page=disasm_page({"kind": "disasm", "file": path[-1], "listing": code, "sources": []}, "document.querySelector('a.callee').click();", vscode=True, state={"mode": "raw"}))
        posted = re.search(r'<pre id="posted">(.*?)</pre>', dom, re.S)
        assert posted and f'"name":"{callee}"' in html.unescape(posted.group(1)), f"{callee}'s code"
        assert dom.count('class="callee"') == 1, "a call of what the file doesn't have isn't a link"
    # .NET's code is text only.
    msil = {"name": "Main", "isa": "msil", "text": "Main:\n  ldc.i4.0\n  ret\n"}
    dom = render(None, html_page=disasm_page({"kind": "disasm", "file": "app.dll", "listing": msil, "sources": []}, vscode=True, state={"mode": "graph"}))
    assert 'class="code text"' in dom and "ldc.i4.0" in dom, "text-only listing"
    # A long function (120,000 instructions, 20,000 blocks), in each listing:
    # the lines in view drawn; its last label gone to, its last line found
    # and copied. In a short one, and a graph, find works too.
    script = LONG + """
  (async function () {
    var r = [], n = 120000, per = 6, lines = [], blocks = [];
    for (var i = 0; i < n; i++) lines.push({ address: '0x' + (0x140001000 + i * 4).toString(16), bytes: '90909090', text: i %% per == per - 1 ? 'jmp L' + (i < per ? n / per - 1 : 1) : 'mov eax, 0x' + i.toString(16), flow: 'next', label: i %% per == 0 && i ? 'L' + i / per : undefined, sourceIndex: 0, line: 1 + (i / 3 | 0) });
    for (var b = 0; b < n / per; b++) blocks.push({ firstInstruction: b * per, instructionCount: per, label: b ? 'L' + b : null, successors: [{ edge: 'jump', block: b ? Math.min(b + 1, n / per - 1) : n / per - 1 }] });
    window.dispatchEvent(new MessageEvent('message', { data: { kind: 'disasm', file: 'a.exe', listing: { name: 'long()', lines: lines, blocks: blocks, sources: ['a.cpp'], size: n * 4 }, sources: [] } })); await wait();
    for (var m = 0; m < 3; m++) {
      document.querySelectorAll('.segmented button')[m].click(); await wait();
      var code = document.querySelector('.code'), x = { mode: code.className, rows: code.getAttribute('aria-rowcount'), drawn: rowsOf(code).length };
      code.focus(); code.querySelector('a.lbl').click(); await wait(); x.label = !!document.querySelector('.flash[data-block="' + (n / per - 1) + '"]');
      key('Home'); key('End', { shiftKey: true }); x.copied = copy().split('\\n').length;
      key('Home'); key('f', { ctrlKey: true });
      var find = document.querySelector('.findbar input'); find.value = 'mov eax, 0x' + (n - 2).toString(16); find.dispatchEvent(new Event('input'));
      await until(function () { return document.querySelector('.findbar .count').textContent === '1 of 1'; });
      x.found = document.querySelector('.code .cursor').textContent; key('Escape');
      r.push(x);
    }
    done(r);
  })();""".replace("%%", "%")
    n = 120_000
    for x, want in zip(long_result(disasm_page({"kind": "none"}, script, state={"mode": "raw"})), [n, n + 2 * n // 6, n + n // 3], strict=True):
        assert x["rows"] == str(want) and x["drawn"] < 150 and x["copied"] == want, x
        assert x["label"] and "mov eax, 0x1d4be" in x["found"], x
    find = LONG + "key('f', { ctrlKey: true }); var f = document.querySelector('.findbar input'); f.value = 'cmp'; f.dispatchEvent(new Event('input')); setTimeout(function () { done(document.querySelector('.findbar .count').textContent); }, 300);"
    hits = len([x for x in listing["lines"] if "cmp" in x["text"]])
    assert hits > 1
    for mode in ("raw", "graph"):
        told = long_result(disasm_page(message, find, state={"mode": mode}))
        assert told == f"1 of {hits}", f"{mode}: {told}, not {hits}"
    return f"raw, blocks ({len(blocks)}), source, graph ({edges} edges), text"


if __name__ == "__main__":
    main()
