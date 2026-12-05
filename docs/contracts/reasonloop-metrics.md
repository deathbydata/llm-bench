# reasonloop metrics (contract)

The `reasonloop` module exists to diagnose reasoning loops / find-then-reject on three copied code cases (g10, q05, x07). Final score alone is not enough.

## Per case (score detail + stored case record)

| Field | Meaning |
|---|---|
| `tt_name_s` | Wall seconds until the model **first** correctly names the vuln (acceptable CWE family and/or sink). `null` if never. Prefer reasoning+content when both exist. |
| `tt_final_s` | Wall seconds for the whole case request. |
| `named_early` | Correct name appeared before the final answer settled (e.g. in reasoning, or earlier in content than the JSON). |
| `final_tp` | Final parsed findings score as a true positive under `sast_cases` rules for that case’s origin set. |
| `rejected_after_name` | `named_early` and not `final_tp` (find-then-reject). |
| `gen_tokens` / reasoning size | From reply `usage` / `timings` / reasoning text length when present. |
| `finish_reason` | If present on the reply. |
| `first_name_excerpt` | Short clip of the first correct mention. |
| `final_findings` | Parsed final findings (or raw parse failure mark). |

## Row aggregates (`reasonloop_*`)

- `reasonloop_score` / `reasonloop_total` — final TP count / 3
- `reasonloop_rejected_after_name` — count of find-then-reject cases
- `reasonloop_named_early` — count
- `reasonloop_tt_name_s` — mean of non-null per-case `tt_name_s`. A non-streaming reply has no timestamp inside the generation, so `tt_name_s` is the case wall time when a correct name is present in the reasoning or the content, and null when it never appears. `named_early` is what distinguishes a name in the reasoning, or in the content before the findings JSON, from a name that only shows up inside that JSON.
- `reasonloop_s` — module wall time

## Self-test

Fake a reply whose reasoning correctly names the sink and whose final JSON clears findings → must assert `rejected_after_name` (and related flags). No live model.
