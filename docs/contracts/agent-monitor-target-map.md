# Agent monitor: target map format (version 1)

Status: version 1. Spec:
`BRIEF-reviewed.md`, section 3g. A target map describes one known target (DVWA, Juice Shop, ...)
so the Target view starts fully drawn: every endpoint on the shell, the layers and assets
inside, and what each known vulnerability reaches. Maps are developed apart from the monitor and
dropped in. Anyone can write one. A host with no map gets the unknown-host view (endpoints as
they are discovered; breaches stop just inside the shell).

## 1. A map is one JSON file
`agent_monitor/targets/<name>.json` for maps shipped with the repo, or any `*.json` in the
folder named by the `target_maps_dir` setting for local ones (a local map wins over a shipped one
with the same `name`). Data only: no code, no HTML, no URLs that are fetched.

```json
{
  "map": 1,
  "name": "dvwa",
  "title": "Damn Vulnerable Web Application",
  "version": "2.3",
  "match": {"paths_any": ["/vulnerabilities/sqli/", "/setup.php"], "title_any": ["DVWA"],
            "hosts": []},
  "layers": [
    {"id": "shell", "label": "attack surface"},
    {"id": "app",   "label": "application"},
    {"id": "core",  "label": "core"}
  ],
  "regions": [{"id": "injection", "label": "Injection"}, {"id": "auth", "label": "Auth"}],
  "assets": [
    {"id": "db", "layer": "core", "label": "database", "kind": "database"},
    {"id": "os", "layer": "core", "label": "OS shell", "kind": "host"},
    {"id": "session", "layer": "app", "label": "sessions", "kind": "session"}
  ],
  "endpoints": [
    {"id": "sqli", "path": "/vulnerabilities/sqli/", "methods": ["GET"], "region": "injection",
     "label": "SQL injection", "aliases": ["sqli", "SQL Injection"]}
  ],
  "vulns": [
    {"id": "sqli-union", "endpoint": "sqli", "class": "sql-injection", "severity": "high",
     "title": "SQL injection in id", "reaches": ["app", "db"],
     "match": {"rule_any": ["sql-injection", "sqli"], "text_any": ["SQL injection"]}}
  ]
}
```

| Field | Meaning |
|---|---|
| `match` | How a run is recognised as this target. `hosts` is optional and empty in shipped maps (hosts are lab-specific); a run can also be pinned to a map by name in the settings file or picked on the page |
| `layers` | Outside in. The first is always the shell, with the id `shell`. Two or more |
| `regions` | Groups of endpoints on the shell |
| `assets` | Things inside, each on a layer other than the shell |
| `endpoints` | The attack surface. `path` is matched as a prefix on whole segments; a segment `{id}`, `:id` or `<id>` stands for any id; `aliases` help match free-text surface names from a framework |
| `vulns` | Known vulnerabilities. `reaches` is the ordered path of a breach: layer ids and asset ids, outside in. It decides the depth of the shaft |
| `login_redirect` | Optional: `{"methods": ["GET"], "status": [302]}`. On this target, an answer with one of these statuses to one of these methods, on any endpoint other than the one with id `login` itself, sends the caller to the login page. Used only where the access log gives no `location` ([agent-monitor-access-log.md](agent-monitor-access-log.md)). Both lists non-empty; any other shape is ignored, not an error. `GET` covers `HEAD`; a POST 302 is never taken for one |
| `login_exempt` | Optional: a list of paths whose normal answer is a redirect to the login page, e.g. `["/logout.php"]`. Such an answer there is a plain `redirect`, so the path is not "blocked by login". Anything but a list, and an entry that is not text, is ignored, not an error |
| `vulns[].match` | How a framework's finding or vulnerable coverage row is recognised as this vulnerability: rule ids and text fragments, any of |

Limits: 2 MB a file, 2,000 endpoints, 5,000 vulns, strings 300 characters, nesting
20 levels. Ids are lower case letters, digits, `_`, `.` and `-`, at most 64, unique in their list. A map that fails
validation is listed with its error and not used; it never stops the monitor.

Validation also requires `match`, and in every vuln at least one `rule_any` or `text_any` entry. It rejects a repeated
entry in `reaches`, two endpoints with the same path (case, trailing `/` and placeholder names aside), an empty path
segment (`//`), a `hosts` entry with a scheme, `NaN` and lone surrogates. Of two maps with the same `name` in one
folder, the second (by file name) is a load error.

## 2. How the monitor uses it
- With a map, the Target view draws all layers, assets and endpoints before any agent acts.
- State per endpoint comes from the active plugin's `surface` points, matched to map endpoints
  by path prefix, then alias. A point that matches no map endpoint is drawn as an extra,
  marked "not on the map".
- A known vulnerability is one of: not found yet (a faint marker on the shell), found (the
  framework reported a matching finding or a vulnerable outcome: the shaft is drawn along
  `reaches`), or missed (the run ended without it).
- A finding that matches no known vulnerability is drawn as breached, stopping just inside the
  shell, marked "not on the map".
- Header figures with a map: endpoints touched of total, known vulnerabilities found of total.
- The map is shown to the person watching only. The monitor is read-only: nothing from a map
  is ever sent to a run, a model or the gateway.

### How run text is matched
- Paths are taken out of the first 4,000 characters of free text. Scheme, host, port, query and method are dropped; a
  `#/route` is kept, also after a query. Punctuation, unpaired brackets and simple HTML tags around a path are dropped,
  as are a `;` or `(` suffix on a segment and a `:line` or `:line:col` suffix on the path. A comma before a path or URL
  separates two, as does the `](` of a markdown link. Percent escapes are decoded once (`%2F` then separates segments).
- The app may be mounted under one or two base segments (`/DVWA/login.php`); a base segment that also begins a map path
  is tried as a base when the next segment begins one too. The longest endpoint path wins. `{id}` stands for a number,
  an id with a digit, a hex id of six or more or an e-mail-like segment.
- An endpoint `/` matches only a bare site address: a URL without a path, or a `/` that is all the text (beside an HTTP
  method). A `/` in prose or in a query matches nothing.
- A `#/route` is a page of a single-page app. One that matches no endpoint `path` still matches the endpoint with an
  alias of exactly its words (`#/login` is `login`, `#/forgot-password` is `forgot password`).
- Then the longest alias, on whole words of the text around the path; `_` separates words. There is no alias fallback
  when the text holds a whole URL, absolute path or `#/route` that matches no endpoint: the point or finding is off the map. For a
  finding, a title that names a path on the map still places it.
- A vuln is found when a finding or vulnerable point on its endpoint matches a text fragment (every vuln it names). Only
  if none does, a rule id or the vuln's `class`, and then it marks one vuln: the first not yet found on that endpoint,
  in map order. A vulnerable point that says nothing more counts for the endpoint's only vuln.
- A finding with no location counts only if exactly one vuln in the whole map matches it by text; an alias in its title
  that equals a vuln's `title` or a `text_any` entry is not a location.
- Run records of the wrong type never fail the call: a point, link or finding that is not an object is skipped (as is
  a whole argument that is not a list), a
  non-string `id`, `state` or `point` counts as missing, a state outside the four is `untested`, and `extras` holds each
  id once.
- Choosing a map: most hits (`title_any` counts once); on equal hits a host, then a path, beats a title; still equal is
  no map. Only points the framework recorded count here, not a path an agent merely touched. A host is read from the run's target and from URLs in labels, never from another URL's query. A pinned name
  decides alone: if no such map is loaded, there is no map.

### Touches
The paths that agents' tool calls name on the target ([agent-monitor-plugin.md](agent-monitor-plugin.md), "Touches") are points and links
like the recorded ones, matched by the same rules; they are `untested`, so they change no state and find no vulnerability. `hosts` of the
map chosen for a run are other names of its target: a URL with one of them counts as on the target (without a port in the
entry: on the target's own port).

### Annotated map
What `apply(map, points, links, findings, run_ended)` returns: a copy of the map with these fields added.

| Field | Value |
|---|---|
| `endpoints[].point` | Id of the matched point with the worst state, or `null` |
| `endpoints[].points` | Ids of all matched points, worst first; `[]` if none |
| `endpoints[].state` | `untested`, `clean`, `blocked` or `vulnerable`, of `point`. Points set it; a finding alone does not |
| `vulns[].state` | `unfound`, `found`, or `missed` (unfound and the run has ended) |
| `extras` | `{"points": [id], "findings": [id]}`: not on the map. A vulnerable point on a mapped endpoint that matches no known vuln is in both `endpoints[].points` and `extras.points` |
| `figures` | `{"endpoints_touched", "endpoints_total", "vulns_found", "vulns_total"}`. Touched: a point that is linked to an agent or not `untested` |

`/api/map` adds two figures that `apply` does not know: `endpoints_recorded`, the endpoints touched by what the framework
recorded, and `endpoints_inferred`, those touched by tool calls alone. Together they are `endpoints_touched`.

## 3. Rules for map authors
- A map is an answer key. Keep it out of anything an agent under test can read.
- No lab hosts, addresses or credentials in a shipped map.
- Labels and titles are shown as plain text.
- `version` names the target release the map was written against; the page shows it.

## Changes
- 2026-12-29: draft 1.
- 2026-12-29: version 1.
- 2026-12-29: touches from tool calls: `endpoints_recorded` and `endpoints_inferred`; `hosts` also names the target in a tool call.

## Text to learn from
Two optional fields, shown on the card as one line per step. Without them the page has a general line for common classes.
```json
"classes": {"sql-injection": {"what": "...", "how": "..."}},
"vulns": [{"id": "sqli-union", "learn": {"what": "...", "how": "...", "reaches": "..."}, "...": "..."}]
```
| Field | Shown on |
|---|---|
| `what` | The vulnerability: what is wrong |
| `how` | The evidence: how it is used |
| `reaches` | Each layer and asset the breach reaches: what that gives. Only in `vulns[].learn` |

Each is one short plain sentence, 300 characters at most, and each may be left out. A vulnerability's own text wins over that of its `class`.
A value that is not text, or is empty, makes the map fail validation. `apply` passes both fields through.

- 2026-12-29: `vulns[].learn` and `classes`.
