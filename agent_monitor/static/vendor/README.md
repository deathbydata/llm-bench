# Vendored files

Served from this folder; the page loads nothing from another host. Loaded only when the Target view opens.

| File | What | Version | Size | SHA-256 |
|---|---|---|---|---|
| `three.module.min.js` | three.js, minified ES module (MIT) | 0.170.0 | 691648 bytes | `08fd7545d13d2c7fb65ab691530a802dafefd638596501854f267d0fb13c39e7` |
| `LICENSE` | its licence | 0.170.0 | 1081 bytes | `4c40a1ef62450b857c3b2aaf294936304cd552d965fbcd9d32d4c5bcf4ba4454` |

Source: `https://registry.npmjs.org/three/-/three-0.170.0.tgz` (files `package/build/three.module.min.js` and
`package/LICENSE`, unchanged; tarball SHA-1 `6087f97aab79e9e9312f9c89fcef6808642dfbb7`, as the registry lists it).

Why 0.170.0: it is the last release whose module build is one file. From 0.171.0 on, `three.module.min.js` imports a
second file, `three.core.min.js`. To update, copy both files, change this table, and run
`agent_monitor/tests/uitest_target.py`.
