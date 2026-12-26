# Dashboard design kit

The dashboard has one look for lists of runs, queue items and results: terminal-style rows in mono type on dark panels. The look was first built for the queue and Finished lists on the Queue page. This guide is the kit those lists use, so every other page can be moved onto it. Code lives in three places: the CSS block `design kit: terminal lists` in `dashboard/app.css`, the helpers on `window.Bench` in `dashboard/app.js`, and `dashboard/pages/queue.js` as the reference page.

## Tokens
Use only the tokens at the top of `app.css`. The kit adds no colours.

| Token | Use |
|---|---|
| `--accent` | green: success, any score above zero, the selected chip, primary action |
| `--fail` | red: failure, a zero score |
| `--warn` | amber: stopped, paused, a warning |
| `--dim`, `--muted`, `--bright` | text steps: dim for labels and "not run", muted for secondary data, bright for the row's subject |
| `--border`, `--border-2` | row rules, tag and chip outlines |
| `--panel`, `--inset` | panel and chip backgrounds |
| `--mono`, `--sans` | type, see below |

## Type
Sans for prose (notes, page text). Mono for data and labels: rows, glyphs, tags, chips, column headers, panel labels. Data rows are 13 px mono, labels and column headers 11 px with letter spacing, tags 11 px, chips and links 12 px.

## Glyphs
`B.glyph(state)` returns the status glyph for a state.

| Glyph | States | Colour |
|---|---|---|
| `[ok]` | ok | green |
| `[!!]` | failed, timed_out, interrupted (and any unknown state) | red |
| `[--]` | cancelled, skipped, paused | amber |
| `[>]` | running | green |
| `[..]` | waiting | dim |

Colour meaning everywhere: green is ok or any score above zero; red is a failure or a zero score; amber is stopped, paused or a warning; dim is not run.

## Rules
- Only the result text is coloured, never the row or its background.
- The PASS badge appears only on Live monitor section headers at full marks. No PASS badges anywhere else.
- No explanatory footnotes or helper notes on pages. If a column needs a sentence, rename the column.
- Column headers are one line.
- Lists scroll with the page, never in their own box, and update in place: a poll must not move the page, replace a row that did not change or reset a hover.
- Actions are quiet text links at the right end of the row. A missing action shows as dim text with the reason in its `title`.
- Score colour has one rule, `B.scoreTone(x, y)`: red at `x === 0`, green otherwise; `pass` is true at full marks. The Live monitor and every list use this same function.

## Patterns
Every class below starts with `k-` and works on any page. A list sets its columns with the CSS variable `--k-cols` on a page class, for example `.qfin { --k-cols: 40px 52px minmax(140px, 300px) 62px 1fr auto; }`.

Panel header (label, count, right-aligned controls):
```js
h('div', { class: 'panel k-panel' }, h('div', { class: 'k-head' },
  h('div', { class: 'k-headl' }, h('span', { class: 'label' }, 'finished'), h('span', { class: 'note' }, '3 today')),
  h('div', { class: 'k-headr' }, chips)), colsRow, list)
```

Column label row and list row (same grid):
```js
h('div', { class: 'k-row k-cols' }, ['', 'Ended', 'Model'].map((t) => h('span', {}, t)))   // right-align a cell with k-r
// rows are built by keyedList (below) and get class k-row
```

Day label: `.k-day`, text from `B.dayLabel(ts)` (TODAY, YESTERDAY or YYYY-MM-DD).

Glyph and tags:
```js
B.glyph('failed')            // <span class="k-glyph k-fail">[!!]</span>
B.tags(['tools', 'quick'])   // <span class="k-tags"><span class="k-tag">tools</span>...
```

Result text: `.k-ok`, `.k-zero`, `.k-fail`, `.k-warn`, `.k-dim` (also `.k-muted`, `.k-bright`). Parts are joined with a dim dot.
```js
B.resultText([{ label: 'tools', x: 8, y: 10 }, { label: 'hard', x: 0, y: 10 }, '41.2 tok/s'])   // green, red, dim
B.resultText([{ text: 'model did not load', tone: 'fail', clamp: true, title: 'model did not load' }])
```
A score part is green unless `x === 0`. A text part takes `tone` ok, zero, fail, warn or dim; `clamp` cuts it to one line with an ellipsis; `pre` adds a dim prefix.

Filter chips (`.k-chip`, selected `.k-on`):
```js
const chips = B.filterChips([['all', 'all'], ['ok', 'ok 3']], 'all', (key) => { filter = key; repaint(); });
chips.update([['all', 'all'], ['ok', 'ok 4']], filter);   // later: labels and selection change in place
```

Quiet actions (`.k-act`, primary `.k-pri`, disabled text `.k-off` with a `title`):
```js
B.rowActions({ replay: { href: '#tab=live&lf=' + id }, relaunch: { click: fn }, detail: { off: 'no result file for this call' } })
```
Each spec is `{href}`, `{click}` or `{off: 'reason'}`. Replay and Detail show "no replay" and "no detail" when off; Relaunch shows a disabled button.

Popover (an in-window dialog in the terminal look; the Live monitor's test card): `.k-pop-back` is the hidden overlay, `.k-pop` the dialog (scrolls inside itself), `.k-pop-head` the one-line header, `.k-pop-row` a label and value row (`.k-pop-l`, `.k-pop-v`), `.k-pop-acts` the quiet link row. Open it by clearing `hidden` on the overlay, move focus into the dialog, close on Escape, a click on the overlay or a close link, and return focus to the opener. Update the same nodes while it is open.
```js
const pop = h('div', { class: 'k-pop', tabindex: '-1' }, h('div', { class: 'k-pop-head' }, B.glyph('running'), h('b', {}, 'hard')),
  h('div', { class: 'k-pop-row' }, h('span', { class: 'k-pop-l' }, 'score'), h('span', { class: 'k-pop-v' }, B.resultText([{ label: 'score', x: 3, y: 10 }]))));
pop.setAttribute('role', 'dialog'); pop.setAttribute('aria-label', 'test card');
const back = h('div', { class: 'k-pop-back' }, pop); back.hidden = true;
```

Prompt text block and side-by-side diff (`prompts.js`): `h('pre', { class: 'k-text' }, text)` is a read-only monospace block that wraps and scrolls inside itself; `.k-diff` is a two-column grid of `.k-dl` lines (add `k-dim`, `k-fail` or `k-ok`); `.k-field` styles an input or textarea.

Progress bar: `h('div', { class: 'k-bar' }, h('i', {}))`, set the width of the `i`.

Show more row: `h('div', { class: 'k-more' }, button)`; hide it with the `hidden` property.

In-place keyed list, the update path for any list that is polled:
```js
B.keyedList(container, items, { key: (it) => it.id, sig: (it) => JSON.stringify([it.state, it.ended_t]),
  build: (it) => [B.glyph(it.state), ...], group: (it) => B.dayLabel(it.ended_t) })
```
A row's children are rebuilt only when `sig` changes; rows are reordered with `insertBefore`, never `replaceChildren` on the container; day label nodes are cached. `update(rowEl, it)` is an optional per-pass hook for cheap changes.

## Pages and their state
| Page file | State |
|---|---|
| `queue.js` (Queue page: queue and Finished panels) | on the kit; the reference |
| `launch.js` | old look |
| `runs.js` | on the kit (a real table in the kit look, so sort, resize and reorder keep working) |
| `live.js` | old look; shares `B.scoreTone` and the PASS rule |
| `detail.js`, `inspect.js` | old look |
| `compare.js`, `compare_score.js`, `compare_tests.js`, `compare_trends.js` | old look |
| `perf.js`, `time.js`, `board.js` | old look |
| `configs.js`, `configedit.js`, `builder.js`, `tune.js`, `settings.js` | old look |
| `docs.js`, `changelog.js` | old look |

When a page moves onto the kit, change its row in this table.
