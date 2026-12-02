# Scoring and parser bugs

| | |
|---|---|
| **Kind** | Internal research artifact (hard-core adjacent) |
| **Status** | Active — append bugs with evidence; mark fixed with date and unit/commit when closed |
| **Started** | 2026-12 (Pacific/Auckland) |
| **Authors** | Repo owner (slide) and Cursor agents; first evidence runs include `20261201-170429` |
| **See also** | `CLAUDE.md` (internal research + hard core), `docs/model-tuning.md` |

Known bugs in test response parsing and scoring. Do not fix strict scorers as a side effect of other work: anything in `FP_FILES` or `test_*` changes `module_fps` and makes older results non-comparable, so strict fixes belong in a dedicated `[scores change]` unit (or in `lenient.py`, which does not affect `module_fps`).

## Open

### 1. `sast_cases.parse_findings()` drops bare JSON arrays when `[` appears earlier in the reply
- **Where:** `sast_cases.py:82` (`m.start() == text.find("[")`).
- **Symptom:** If a model emits a bare JSON array `[...]` instead of `{"findings": [...]}`, any earlier `[` anywhere in the text (e.g. `[My thinking process]`, markdown links `[text](url)`, code snippets `arr[i]`) makes `m.start() == text.find("[")` false, so the valid array is skipped and `parse_findings()` returns `([], False)`.
- **Evidence:** Run `20261201-170429` (`foundation-sec-8b-reasoning`, `xss/x08`) started with `[My thinking process]\n</think>\n` followed by a valid 2-finding JSON array (both true positives, CWE-79 lines 32 and 44). Scored as `parsed=False`, `tp=0`.
- **Fix direction:** Remove the `m.start() == text.find("[")` guard (still requiring `all(isinstance(x, dict) for x in obj)` and checking for expected finding keys such as `"cwe"`/`"line"`, or preferring `{"findings": [...]}` and the last valid candidate).

### 2. `sast_cases.parse_findings()` does not strip unparsed `</think>` reasoning prefixes
- **Where:** `sast_cases.py:71-83`.
- **Symptom:** When a server/template fails to split `<think>...</think>` into `reasoning_content` (leaving reasoning + `</think>` in `content`), `parse_findings()` scans from index 0 and extracts the first JSON block — which can be a scratchpad draft inside thinking rather than the final answer after `</think>`.
- **Evidence:** Run `20261201-170429` (`foundation-sec-8b-reasoning`): 13/20 SAST, 5/12 SQLi, and 6/12 XSS replies had stray `</think>` in `content`. On `sast/g01`, `sqli/q06`, `sqli/q12`, and `xss/x08`, parsing before vs. after `</think>` produced different findings; on `g05` and `g13`, draft JSON appeared only before `</think>`.
- **Fix direction:** If `</think>` appears in `text`, try parsing `text.rsplit("</think>", 1)[-1]` first (falling back to full `text` only if nothing parses after `</think>`, or treating empty post-`</think>` as no answer).

### 3. Invalid JSON escapes (`\``) and `//` comments in model JSON fail both strict and lenient SAST parsing
- **Where:** `sast_cases.py:76` (strict) and `lenient.py:30-80` (lenient `_repair()` only repairs mismatched brackets).
- **Symptom:** Models frequently escape markdown backticks inside JSON strings (`` \`func\` ``), leave an unescaped `"` inside a prose description, or add trailing `// comment` annotations. Strict JSON rejects these (arguably fine for strict), but `lenient.py` also fails to recover them.
- **Evidence:** Run `20261201-170429` (`foundation-sec-8b-reasoning`):
  - `sast/g15` (`InvoiceParser.java`): valid `{"findings": [{"cwe": "CWE-611", "line": 36, ...}]}` (true-positive XXE) failed solely due to `` \`parseInvoice\` `` and `` \`parseManifest\` `` in `"description"` (`parsed=False`, `tp=0`).
  - `xss/x07`: true-positive CWE-79 line 32 dropped because an earlier finding contained unescaped `"` in `` (`"` -> `&quot;`) ``.
  - `xss/x12`: JS-style `// ...` comment inside the JSON array caused `parsed=False`.
- **Fix direction:** Leave strict `parse_findings()` strict if JSON validity is part of the strict signal, and extend `lenient.py` to strip invalid non-JSON backslash escapes (e.g. `\` before `` ` `` or `'`) and outside-string `//` line comments.

### 4. Empty `{cwe: None, line: None}` dict entries inside `findings` are kept and counted as false positives
- **Where:** `sast_cases.py:86-94`.
- **Symptom:** Any dict inside a parsed `findings` list is appended even when `cwe` is `None`, `line` is `None`, and `description` is empty (for instance, when a model nests `{"findings": [...]}` dicts inside a `findings` array or repeats malformed wrapper dicts). Each empty dict is then counted as an unmatched false positive.
- **Evidence:** Run `20261201-170429` (`foundation-sec-8b-reasoning`, `sast/g14`): model looped on nested `[{"findings": [...]}]` wrappers; `parse_findings()` returned 1 real finding plus 3 empty `{'cwe': None, 'line': None, 'source': '', 'type': '', 'description': ''}` dicts, inflating `fp` by 3.
- **Fix direction:** Filter out wrapper/empty dicts that have neither `cwe` nor `line` nor `description` (or unwrap nested `findings` dicts in `lenient.py`).
