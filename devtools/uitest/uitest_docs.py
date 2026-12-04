"""Docs page, in ONE headless Edge instance against a TEMP results folder and a temp docs root.
Run: uv run --no-project python devtools/uitest/uitest_docs.py"""
import json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dashboard
import uihelp
from uitest import WS, EDGE, ok, fails, passes, EVENTS


def free_port():
    while True:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        if port not in (8080, 8090, 8765, 18080) and not 18180 <= port <= 18189:
            return port


DBG = free_port()
REAL = "--real" in sys.argv

FENCE = re.compile(r"^\s*(```+|~~~+)\s*[\w+-]*\s*$")
HEAD = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
LINK = re.compile(r"\[(?:[^\[\]]|\[[^\]]*\])+\]\(\s*([^)\s]+)(?:\s+\"[^\"]*\")?\s*\)")
SEP = re.compile(r"^\s*\|?\s*:?-+:?\s*(\|\s*:?-+:?\s*)*\|?\s*$")
EXT = re.compile(r"^[a-z][a-z0-9+.-]*:", re.I)


def split_cells(line):
    s = line.strip()
    s = s[1:] if s.startswith("|") else s
    s = s[:-1] if s.endswith("|") and not s.endswith("\\|") else s
    return re.split(r"(?<!\\)\|", s)


def parse_source(text):
    """Expected structure of a markdown file, outside code fences: headings, table column counts, code blocks, link targets."""
    lines = text.replace("\r\n", "\n").split("\n")
    heads, tables, codes, links, i, items = [], [], [], [], 0, 0
    while i < len(lines):
        ln = lines[i]
        m = FENCE.match(ln)
        if m:
            f, buf = m.group(1), []
            i += 1
            while i < len(lines) and not (lines[i].strip().startswith(f) and not lines[i].strip().strip(f[0])):
                buf.append(lines[i]); i += 1
            codes.append("\n".join(buf)); i += 1
            continue
        hm = HEAD.match(ln)
        if hm:
            heads.append((len(hm.group(1)), hm.group(2)))
        if "|" in ln and i + 1 < len(lines) and SEP.match(lines[i + 1]) and "-" in lines[i + 1]:
            tables.append(len(split_cells(ln)))
        items += bool(re.match(r"^\s*([-*+]|\d+[.)])\s+", ln))
        links += LINK.findall(re.sub(r"`[^`]*`", "", ln))
        i += 1
    return {"heads": heads, "tables": tables, "codes": codes, "links": links, "items": items}


def plain(t):
    return re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", re.sub(r"[`*]", "", t))


DOM_JS = r"""(() => {
  const md = document.querySelector('.docs-md'); if (!md) return null;
  const sa = md.querySelector('.lazy-foot button'); if (sa && !sa.parentNode.hidden) sa.click();      // the page draws in batches: Show all
  const txt = (e) => e.textContent;
  const heads = [...md.querySelectorAll('h1,h2,h3,h4,h5,h6')].map((e) => [Number(e.tagName[1]), txt(e), e.id]);
  const tables = [...md.querySelectorAll('table')].map((t) => [t.querySelectorAll('thead th').length, [...t.querySelectorAll('tbody tr')].map((r) => r.children.length)]);
  const codes = [...md.querySelectorAll('pre')].map((p) => p.children.length === 1 && p.firstChild.tagName === 'CODE' ? txt(p) : null);
  const bad = [];
  for (const e of md.querySelectorAll('p,td,th,li,h1,h2,h3,h4,h5,h6,summary')) {
    if (e.closest('pre')) continue;
    const own = [...e.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join('');
    if (/\*\*|`|\]\(|^\s*\||^\s*#/.test(own)) bad.push(txt(e).slice(0, 80));
  }
  const links = [...md.querySelectorAll('a.dlink')].filter((a) => !a.closest('.docs-toc')).length;
  const toc = [...md.querySelectorAll('.docs-toc a')].map((a) => [txt(a), a.getAttribute('href')]);
  const ids = [...md.querySelectorAll('[id^="d-"]')].map((e) => e.id);
  const items = md.querySelectorAll('li').length - md.querySelectorAll('.docs-toc li').length;
  return { heads, tables, codes, bad, links, toc, ids, items };
})()"""


def real_checks(ev, until, ws, base, root):
    """Every listed document, rendered from the repo's real files: structure, leftover markdown, links, anchors, the contents list."""
    ws.call("Page.navigate", url=base + "/"); until("!!document.getElementById('docsbtn')")
    docs = json.load(urllib.request.urlopen(base + "/api/docs", timeout=5))["docs"]
    ok(len(docs) >= 7, f"/api/docs lists README and the guides ({len(docs)})")
    by_file = {d["file"]: d for d in docs}
    dom, src = {}, {}

    def open_doc(d):
        ev(f"location.hash = '#tab=docs&doc={d['name']}'")
        return until(f"(document.querySelector('.docs-bar .label')||{{}}).textContent === {json.dumps(d['file'])} && !!document.querySelector('.docs-md h1')")

    for d in docs:
        f = d["file"]
        src[f] = s = parse_source(open(os.path.join(root, f), encoding="utf-8").read())
        ok(open_doc(d), f"{f}: opens")
        r = dom[f] = ev(DOM_JS)
        if r is None:
            ok(False, f"{f}: renders"); continue
        ok([h[1] for h in r["heads"]] == [plain(h[1]) for h in s["heads"]], f"{f}: {len(s['heads'])} headings render with the source text (got {len(r['heads'])})")
        ok([t[0] for t in r["tables"]] == s["tables"] and all(set(t[1]) <= {t[0]} for t in r["tables"]), f"{f}: {len(s['tables'])} tables with column counts {s['tables']}")
        ok(r["codes"] == s["codes"], f"{f}: {len(s['codes'])} code blocks, exact text")
        ok(not r["bad"], f"{f}: no leftover markdown in rendered text {r['bad'][:2]}")
        ok(r["items"] == s["items"], f"{f}: {s['items']} list items render (got {r['items']})")
        h2 = [plain(h[1]) for h in s["heads"] if h[0] == 2]
        ok([t[0] for t in r["toc"]] == (h2 if len(h2) > 1 else []), f"{f}: On this page lists the {len(h2)} '##' headings")
        want = sum(1 for x in s["links"] if re.match(r"^https?://", x, re.I) or not EXT.match(x))
        ok(r["links"] == want, f"{f}: {want} links render as links (got {r['links']})")
    n = 0
    for d in docs:
        for href in src[d["file"]]["links"]:
            if EXT.match(href):
                continue
            path, _, anchor = href.partition("#")
            target = d["file"] if not path else os.path.normpath(os.path.join(os.path.dirname(d["file"]), path)).replace("\\", "/")
            n += 1
            ok(target in dom, f"{d['file']}: link {href} points at a listed document")
            if anchor and target in dom:
                ok("d-" + anchor.lower() in dom[target]["ids"], f"{d['file']}: anchor {href} is a heading of {target}")
    ok(n > 0, f"{n} relative links checked")
    pick = None
    for d in docs:
        for href in src[d["file"]]["links"]:
            p, _, a = href.partition("#")
            if p and a and not EXT.match(href):
                pick = (d, href, os.path.normpath(os.path.join(os.path.dirname(d["file"]), p)).replace("\\", "/"), a); break
        if pick:
            break
    ok(pick is not None, "a cross-doc link with an anchor exists to click")
    if pick:
        d, href, tfile, anchor = pick
        open_doc(d)
        ev(f"[...document.querySelectorAll('.docs-md a.dlink')].find((a) => !a.closest('.docs-toc') && a.href.endsWith('doc=' + encodeURIComponent({json.dumps(by_file[tfile]['name'])}))).click()")
        ok(until(f"document.querySelector('.docs-bar .label').textContent === {json.dumps(tfile)} && !!document.getElementById('d-{anchor.lower()}')"),
           f"clicking a link to {href} in {d['file']} switches to {tfile} and heading #{anchor} exists")
        time.sleep(0.3)
        ok(ev(f"(() => {{ const r = document.getElementById('d-{anchor.lower()}').getBoundingClientRect(); return r.top >= -2 && r.top < innerHeight; }})()"), "the target heading is scrolled into view")
    big = max(docs, key=lambda d: len(dom[d["file"]]["toc"]) if dom.get(d["file"]) else 0)
    open_doc(big)
    ev("[...document.querySelectorAll('.docs-toc a')].pop().click()")
    time.sleep(0.4)
    ok(ev("(() => { const a = [...document.querySelectorAll('.docs-toc a')].pop(); const e = document.getElementById(a.getAttribute('href').slice(1)); const r = e.getBoundingClientRect(); return r.top >= -2 && r.top < innerHeight / 2; })()"),
       f"On this page click scrolls to its heading in {big['file']}")
    errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
    ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")


def main():
    hard = threading.Timer(250, lambda: (print("HARD TIMEOUT 250 s"), os._exit(2))); hard.daemon = True; hard.start()
    tmp = tempfile.mkdtemp(prefix="dash-docs-ui-")
    res = os.path.join(tmp, "res"); os.makedirs(res)
    root = os.path.join(tmp, "root"); os.makedirs(os.path.join(root, "docs"))
    fixture_files = lambda: None
    if not REAL:     # --real serves the repo's own README.md and docs/ (dashboard.HERE as it is), read-only
      open(os.path.join(root, "README.md"), "w", encoding="utf-8").write(
        "# Fixture readme\n\nSee the [guide](docs/guide.md#second-part) and [web](https://example.com/) and [bad](javascript:alert(1)).\n\n## First\n\n- one\n- two\n\n## Second\n\n```\ncode here\n```\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
      open(os.path.join(root, "docs", "guide.md"), "w", encoding="utf-8").write("# Guide title\n\ntext\n\n## First part\n\nx\n\n## Second part\n\n[back](../README.md)\n")
      dashboard.HERE = root     # the docs routes read from HERE
    srv = dashboard.make_server(res, 0)
    srv.ctl.port_busy = lambda port=dashboard.BENCH_PORT: False
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    edge = subprocess.Popen([EDGE, *uihelp.browser_args(), "--headless=new", f"--remote-debugging-port={DBG}", "--user-data-dir=" + os.path.join(tmp, "edge"), "--window-size=1300,900",
                             "--no-first-run", "--disable-gpu", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ws = None
        for _ in range(8):
            try:
                target = next(t for t in json.load(urllib.request.urlopen(f"http://127.0.0.1:{DBG}/json", timeout=2)) if t.get("type") == "page")
                ws = WS(target["webSocketDebuggerUrl"]); ws.call("Runtime.enable"); ws.call("Page.enable")
                break
            except Exception:
                ws = None; time.sleep(1.5)

        def ev(js):
            r = ws.call("Runtime.evaluate", expression=js, awaitPromise=True, returnByValue=True)
            if "exceptionDetails" in r:
                raise RuntimeError(json.dumps(r["exceptionDetails"])[:600])
            return r["result"].get("value")

        def until(js, secs=15):
            t0 = time.time()
            while time.time() - t0 < secs:
                try:
                    if ev(js):
                        return True
                except RuntimeError:
                    pass
                time.sleep(0.25)
            return False

        BTN = lambda label: f"[...document.querySelectorAll('button')].find((b) => b.textContent === {json.dumps(label)})"
        if not REAL:
            ws.call("Page.navigate", url=base + "/"); until("!!document.getElementById('docsbtn')")
            ok(ev("!!document.getElementById('docsbtn')"), "Docs button exists in the sidebar footer")
            ev("document.getElementById('docsbtn').click()")
            ok(until("document.querySelectorAll('.docs-md h1').length > 0"), "Docs button opens the page; README renders with a heading")
            ok(ev("document.querySelector('.docs-md h1').textContent") == "Fixture readme", "README title rendered")
            ok(ev("document.querySelectorAll('.docs-item').length") == 2, "list has README and the guide")
            ok(ev("document.querySelector('.docs-md .dtable table') !== null && document.querySelector('.docs-md pre code').textContent === 'code here'"), "table and code block rendered")
            ok(ev("document.querySelector('a[target=_blank]').rel") == "noopener noreferrer", "http link opens in a new tab safely")
            ok(not ev("[...document.querySelectorAll('.docs-md a')].some((a) => (a.getAttribute('href') || '').startsWith('javascript'))"), "javascript: link is not a link")
            ev(BTN("Raw") + ".click()")
            ok(until("!!document.querySelector('.docs-raw')") and ev("document.querySelector('.docs-raw').textContent.startsWith('# Fixture readme')"), "Raw shows the file text")
            ok(ev("getComputedStyle(document.querySelector('.docs-raw')).whiteSpace") == "pre", "raw does not wrap")
            ev(BTN("Rendered") + ".click()")
            ev("[...document.querySelectorAll('.docs-md a')].find((a) => a.textContent === 'guide').click()")
            ok(until("document.querySelector('.docs-md h1') && document.querySelector('.docs-md h1').textContent === 'Guide title'"), "relative link switches to the other doc")
            ok("doc=guide" in ev("location.hash"), "hash carries the doc")
            ev(BTN("Raw") + ".click()"); time.sleep(0.3)
            ws.call("Page.reload"); time.sleep(1.0)
            ok(until("!!document.querySelector('.docs-raw') && document.querySelector('.docs-raw').textContent.startsWith('# Guide title')"), "reload keeps doc and mode")
            ev(BTN("Rendered") + ".click()")
            ev("[...document.querySelectorAll('.docs-md a')].find((a) => a.textContent === 'back').click()")
            ok(until("document.querySelector('.docs-md h1') && document.querySelector('.docs-md h1').textContent === 'Fixture readme'"), "../README.md link goes back")
            errs = [json.dumps(e)[:300] for e in EVENTS if e.get("method") == "Runtime.exceptionThrown" or (e.get("params", {}).get("type") == "error")]
            ok(not errs, f"no uncaught JS exceptions or console errors: {errs[:3]}")
        else:
            real_checks(ev, until, ws, base, dashboard.HERE)
    finally:
        edge.terminate(); srv.shutdown(); srv.server_close(); time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"\nDOCS UI TEST {'FAILED (%d)' % len(fails) if fails else 'OK'}  ({passes[0]} passed)")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
