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
| `layers` | Outside in. The first is always the shell. Two or more |
| `regions` | Groups of endpoints on the shell |
| `assets` | Things inside, each on a layer other than the shell |
| `endpoints` | The attack surface. `path` is matched as a prefix after normalising; `aliases` help match free-text surface names from a framework |
| `vulns` | Known vulnerabilities. `reaches` is the ordered path of a breach: layer ids and asset ids, outside in. It decides the depth of the shaft |
| `vulns[].match` | How a framework's finding or vulnerable coverage row is recognised as this vulnerability: rule ids and text fragments, any of |

Limits: 2 MB a file, 2,000 endpoints, 5,000 vulns, strings 300 characters. A map that fails
validation is listed with its error and not used; it never stops the monitor.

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

## 3. Rules for map authors
- A map is an answer key. Keep it out of anything an agent under test can read.
- No lab hosts, addresses or credentials in a shipped map.
- Labels and titles are shown as plain text.
- `version` names the target release the map was written against; the page shows it.

## Changes
- 2026-12-29: draft 1.
- 2026-12-29: version 1.
