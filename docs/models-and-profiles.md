# Models and profiles

This guide covers the models config: adding models (local files or hosted APIs), the request options that change what a model is sent, per-model sampling profiles, the Config editor page and the Tune search. Read it when you set up or adjust a model; the config file is the one thing on this PC that has opinions.

## Add a model
Add an entry to the "models" map in models.json: "path", optional "args" (appended to base_args), "ctx" list, optional "mmproj", optional "sampling" and "system_prefix" (see [Model profile](#model-profile-sampling-and-system-prefix)). You can also edit entries in the browser, see [Config editor page](#config-editor-page).

### Hosted API endpoints as models
An entry can give `endpoint` and `api_model` instead of `path`; the benchmark then sends its requests to that API instead of starting llama-server. Typical use: hosted APIs, a model on another machine or VM, Ollama, LM Studio, or a llama-server you started yourself (for that one, see [`server: llama`](#a-llama-server-on-another-machine-server-llama)).

```json
"example-remote": {
  "endpoint": "https://api.example.com/v1",
  "api_model": "example-model",
  "api_key_env": "EXAMPLE_API_KEY",
  "ctx": [32768]
}
```

Test prompts are sent to that host and may cost money. Set the key in the environment before the run (PowerShell), then pass `--allow-remote`:
`$env:EXAMPLE_API_KEY = "..."` and `run-bench.cmd --models example-remote --allow-remote`.

- Keys: `endpoint` is an http(s) base URL; requests go to `<endpoint>/chat/completions`. `api_model` is required. `api_key_env` (optional) names the environment variable holding the key, sent as a Bearer token; the key is never stored, logged or hashed. `max_tokens_field` (default `max_tokens`) and `drop_fields` (extra request-body fields to remove) adapt the body; `ctx`, `sampling` and `system_prefix` work as for local models.
- An entry has exactly one of `path` or `endpoint`. `cache_prompt`, `top_k`, `min_p` and `repeat_penalty` are always dropped from remote request bodies.
- Temperature: sent only when it is set, by `--temp` or by the entry's `sampling` (not with `--no-profile`); otherwise the request has no `temperature` and the endpoint uses its own default. The row's `temperature` is then blank and `run_start` records null. Models that refuse a temperature below 1 (newer Claude models on Anthropic's OpenAI-compatible endpoint) therefore no longer need `"drop_fields": ["temperature"]`; that entry still works and still removes a set temperature.
- Skipped: llama-server start, port and health checks, VRAM/RAM/load measurement (those columns stay blank). The `prefill` test gets status "skipped: needs llama-server timings".
- Estimated: token counts (characters / 4) and `gen` tok/s (completion tokens / request wall time, flagged `speed_estimated`; it includes network and prompt time, so it is not comparable with local speed).
- Consent: `localhost`, 127.0.0.0/8, ::1, 10/8, 172.16/12, 192.168/16, 169.254/16 and fe80::/10 need no flag. Any other IP or host name needs `--allow-remote`; without it the run exits before any request, listing host, model and selected tests.
- Errors: HTTP 429 and 5xx are retried up to 5 times, honouring Retry-After; 401/403 stop the run for that model with a message naming the environment variable.
- Fingerprint: hashes the endpoint host and path, `api_model`, `max_tokens_field`, `drop_fields` and the sampling settings; never the key.
- Output: rows and history.csv get `remote`, `endpoint_host`, `api_model` and `speed_estimated`. `--list-models` shows `remote <host> model <api_model>`.

#### A llama-server on another machine (`server: llama`)
When the endpoint is a llama-server you run elsewhere, add `"server": "llama"` (the only accepted value, valid only together with `endpoint`). The run then measures nearly as much as a local one:

```json
"rig-example": {
  "endpoint": "http://192.0.2.10:8080/v1",
  "api_model": "example-model",
  "api_key_env": "RIG_API_KEY",
  "server": "llama",
  "ctx": [32768],
  "sampling": {"temperature": 0.6, "top_p": 0.95, "top_k": 20, "min_p": 0.05, "repeat_penalty": 1.05}
}
```

- **Sent:** `cache_prompt`, `top_k`, `min_p` and `repeat_penalty` are no longer dropped (the entry's own `drop_fields` still applies). `top_k`, `min_p` and `repeat_penalty` are sent when set, as for a local model. Everything else is as above: URL, key, `max_tokens_field`, retries, the consent rule, and temperature only when it is set.
- **Token counts** the tests need for sizing prompts come from the server's `/tokenize`, not from an estimate.
- **Measured:** `gen` and prompt tok/s and token counts from the server's own `timings`, so network time is not in them; `speed_estimated` is false. The `prefill` test runs. If a `gen` reply has no `timings`, that reply's speed is estimated as for a hosted API and `speed_estimated` is true; a `prefill` reply without them leaves its speeds blank.
- **Read from the server:** before the first test of each run (each model, context and repeat) one GET of `/props` on the server root (the endpoint without a trailing `/v1`), with the same key, a 10 s timeout and one retry. Row fields, also in `run_start` and `history.csv`: `server_n_ctx` (context per slot), `server_model` (file name, else the alias), `server_build`, `server_slots` and `tmpl_parallel_tools`; `remote_server` is `llama`. If `/props` cannot be read, or names no context size, those fields stay blank, one warning is printed and the run goes on without the context check.
- **Context check:** if `server_n_ctx` is smaller than the context the run asks for, that model and context stop before any test, with both numbers in the error. A larger one is fine; both are recorded. With several slots, llama-server may divide its `-c` between them.
- **Left blank:** load time, VRAM and RAM. They belong to the other machine and the API does not report them.
- **Set on the other machine:** the server's start arguments (context, GPU layers, chat template). An entry's `args` are ignored, with one notice. Sampling values that the entry and the flags leave unset are that server's own defaults.
- **Thinking budget:** the global thinking budget of the Settings page applies as to a local model: each request carries `reasoning_budget_tokens` and a `max_tokens` raised by it (not `gen` and `prefill`), and the row records it. With the global off, `reasoning_budget_pin: true` or `reasoning_budget_tokens` in `drop_fields`, neither is sent and the server's own start budget applies.
- **Fingerprint:** `server` is hashed only when set, so other entries keep theirs. Adding it to an entry makes a new configuration. A fork is refused when the entry's `server` differs from what its parent ran with.
- `--list-models` shows `remote llama-server <host> model <api_model>`.
- On the dashboard, Tune stays disabled for these entries.

#### From the dashboard
- The Launch page can start runs against hosted-endpoint models. The model list shows the endpoint's host and whether the API key variable is set in the dashboard's environment. The key itself and the full URL are never shown, and a locked remote device sees neither the host nor the variable name.
- A public endpoint needs a ticked confirmation on the Launch page for every launch (it adds `--allow-remote`); it is never ticked by default. Localhost and private addresses need none.
- The confirmation is never remembered or copied: History shows a past command without `--allow-remote`, and "run again" on a hosted run fills the command with the box unticked instead of starting it; a reloaded draft, a Queue relaunch and a command sent from another page arrive unticked; duplicating a queued hosted run is refused (launch it again from the Launch page and tick the box). Editing a waiting queue item shows its command without `--allow-remote`: type it again to save a hosted item, and an edit that keeps `--allow-remote` while changing `--models` is refused (remove the item and add the run again for the new models).
- A fork from the Live monitor of a run on a hosted endpoint also goes to that host and needs its own confirmation each time. It is checked as a run of the forked request's test, so a fork of a scan, scanplus or juiceshop request needs ports 8090 and 18080 free, and the notice names that test. The fork editor sends back the host named in the notice with the confirmation; if the model now points to another host, the fork is refused.
- For Launch-page runs and queued items the confirmation is not tied to a host: if the model's endpoint in the config changes between the tick and the start, that is not detected.
- If the key variable is not set, Run is disabled and says which variable.
- For a hosted endpoint, top-k, min-p and repeat penalty are not sent; top-p and seed are, and temperature only when it is set. The context size is not sent; it is the context size the tests assume. Prefill is skipped and speed is estimated.
- A run that uses only hosted endpoints can start while another benchmark holds port 8090, unless it includes scan, scanplus or juiceshop, which need ports 8090 and 18080 free.
- Tune cannot run against a hosted endpoint; the Tune page lists such models as disabled.

See [Launch page](dashboard.md#launch-page-run-dashboardcmd---control) for the rest of the controls.

### Send earlier reasoning back (`--send-reasoning`)
The multi-turn tests (agent, hard, the scan modules) rebuild each assistant turn from its content and tool calls and drop the model's reasoning, so the server never sees earlier reasoning. With `--send-reasoning` the harness keeps each response's `reasoning_content` and adds it to that same assistant message in later requests of the same conversation (the field llama.cpp's `/v1/chat/completions` reads and hands to the chat template). Off by default: without the flag requests, `config_fp` and every module fingerprint are exactly as before; with it the flag is part of `config_fp` and each row records `send_reasoning`.

- It only matters if the model's chat template renders earlier reasoning. Start the model with the template option that keeps it, e.g. `--chat-template-kwargs {"preserve_thinking":true}` in the model's `args`. Templates differ: some render the reasoning of turns after the last user message even without such an option, and these tests have a single user message, so compare a run with and without the flag rather than assuming no effect.
- Kept reasoning is prompt: it grows every turn and uses context (the hard module's own context estimate does not count it until the server reports the real prompt size on the next response).
- So the kept reasoning cannot fill the context (#178): before each request the harness estimates the prompt, and when it would leave less than the request's `max_tokens` plus 512 tokens free, it leaves the reasoning off the oldest assistant turns first until it fits; the newest reasoning is kept longest. A request that fits is sent exactly as before. If a reply still comes back empty because the context was full (finish reason `length`, prompt plus generated tokens at the context size), that request is sent once more with only the newest turn's reasoning, and the test gets that second reply, whatever it is (no empty-reply retries follow it). The normal later stages still apply to that reply, so up to one more request can follow it: a still-empty final answer gets the usual final re-ask, and a reply cut at the token cap is continued. The resend runs even in a suite with `empty_retries` 0. The recording shows it as a `ctx_full_retry` event and a request labelled `<label> empty retry 1`, so a fork replays it like an empty-reply retry. The row counts both per module: `<module>_reasoning_trimmed` (requests sent with older reasoning left off) and `<module>_ctx_full_retries` (context-full replies sent again); neither field is written when it did not happen.
- `agent` runs with prompt caching off, so only its quality can change, not its speed; `hard` uses caching, so both can. Nothing is carried between cases or modules.
- From the dashboard: the flag is accepted on the Launch page ("send reasoning" / "preserve thinking" in a request); Compare shows it in the configuration label and as a setting in Trends and Details.

### Thinking effort (`--effort`)
How hard the model should think, for models whose chat template has such a switch. Give it for a run with `--effort LEVEL`, or for one model with `"effort": "LEVEL"` in its entry. The flag wins over the entry; `--no-profile` ignores the entry's value. When neither is set, or the value is `default`, nothing is sent and the model's own default applies.

- **Sent:** every chat request of every test, including the ones the harness adds (forced finals, re-asks, empty retries, continuations), carries `"chat_template_kwargs": {"reasoning_effort": "LEVEL"}`. For `off` it is `{"enable_thinking": false}` instead, because some llama.cpp builds answer `reasoning_effort: "off"` with an error. A template without an `enable_thinking` switch ignores `off`.
- **Levels belong to the model.** LEVEL is a lower-case word of 2 to 12 letters. One model may report `low`, `high` and `xhigh`, another other words or none, so the same word on two models need not mean the same amount of thinking.
- **Check before the first test:** the harness reads the levels from the server's `/props` (for a local model, after it has loaded). If the server rejects the level, does not list it, or takes no levels at all, that model stops before any test and the error names the accepted levels. `off` is not checked. If the server does not report levels (an older build), one warning is printed and the run goes on.
- **Works with** local models and with `"server": "llama"` entries. A hosted API entry is refused before any request, because each vendor has its own field; `--effort default` lets it run. An entry whose `drop_fields` removes `chat_template_kwargs` is refused too. Tune does not send an effort: it refuses the flag and ignores the entry's value.
- **With other settings:** `--chat-template-kwargs` in an entry's `args` still applies, but the request's value overrides it for the same key. The thinking budget is separate and still limits each reply. With `off`, `--send-reasoning` runs but has no reasoning to send back.
- **Recorded:** `effort` (blank when nothing was sent) and `server_effort_levels` in the row and in `history.csv`; the recording's `run_start` and each request show what was sent. Compare shows it in the configuration label and as a setting in Trends and Details. The effort is part of `config_fp` only when one is sent. A fork uses its parent's effort.

### Force JSON answers (`--force-json`)
Default off. sast, sqli and xss requests carry `response_format` with a JSON schema of the findings answer, so llama-server constrains the reply. It is its own variant: part of `config_fp`, row field `force_json`. The schema requires every field the prompt asks for and `line` as an integer, which is stricter than the normal parser (that also accepts `line` as a string, a bare list, or missing optional fields), so the variant forces some content as well as format. No other module is affected. For hosted endpoints the field is sent unless the entry's `drop_fields` lists `response_format`. Not yet confirmed with a real run: how it interacts with a model's reasoning phase.

### Find new models (`run-bench.cmd --rescan [--dry-run]`)
Walks the model folders for `*.gguf` files that no entry references yet and adds one entry per file, then exits (no server). Folders come from the optional top-level config key `"model_dirs": ["G:/openweights", ...]`; without it, from the folders of the configured models (a model in a subfolder of its own counts as its parent folder; never a drive root), and the folders used are printed.

Skipped:
- files with `mmproj` in the name;
- split parts other than `-00001-of-NNNNN`;
- files already referenced (compared case-insensitively);
- files modified in the last 60 seconds, with a `.part` / `.crdownload` / `.incomplete` / `.aria2` file beside them or with split parts missing (reported as "still downloading").

A new entry gets: name = lower-case file name without a trailing quantisation tag when that is unique (else the full name, else numbered), `path` with forward slashes, `ctx` [32768], `mmproj` when exactly one mmproj gguf sits in the same folder, and `args` = only `--reasoning-budget <V>` with V the most common value among the existing entries ([] if none has the flag). No sampling or prefix. These are defaults to review. Entries whose file is missing are listed and kept. The previous config is copied to `models.json.bak` and the rewrite is atomic; `--dry-run` prints the same and writes nothing; `--config` is honoured. Not available from the dashboard.

## Model profile (sampling and system prefix)
Each model entry may carry its own recommended settings; both fields are optional:

```
"qwen36": { "path": "...", "ctx": [32768],
            "sampling": { "temperature": 0.7, "top_p": 0.8, "top_k": 20, "min_p": 0.0, "repeat_penalty": 1.05 },
            "system_prefix": "You are Qwen, created by Alibaba Cloud. You are a helpful assistant." }
```

- `sampling`: any of temperature (0..2), top_p (0..1), top_k (0..1000, integer), min_p (0..1), repeat_penalty (0..3), presence_penalty (0..2), frequency_penalty (0..2). Only the values that are set are added to each chat request; the two penalties are also sent to hosted endpoints, join `config_fp` only when set and are recorded in the row and history.csv.
- `system_prefix`: at most 4000 characters, put in front of every test's own system prompt (prefix, blank line, test prompt); a request without a system message gets one. The live recording shows the messages as sent.
- Precedence per value: flag (`--temp`, `--top-p`, `--top-k`, `--min-p`, `--repeat-penalty`, `--presence-penalty`, `--frequency-penalty`) > the model's profile > the default (temperature 0, the others not sent). `--no-profile` ignores both fields for the run; flags still apply.
- A model without these fields runs exactly as before: same request body, same `config_fp`, so earlier results still match for `--rerun`. With them, the effective values and the prefix text are part of `config_fp`, and each row records `temperature`, `top_p`, `top_k`, `min_p`, `repeat_penalty` (blank = not sent), `profile` (true when the model's profile was applied), `system_prefix` and `system_prefix_fp` (history.csv has all but the prefix text).
- Edit profiles by hand or, with `run-dashboard.cmd --control`, on the dashboard's Configurations page ("model profiles": per model, the five values and the prefix, Save). That editor can change only these two fields of an existing entry (`POST /api/control/model-profile`, same token/Host/Origin checks as Launch, refused while a call runs; an empty value removes the field). `--list-models` shows a model's profile. To edit anything else in an entry, use the [Config editor page](#config-editor-page).
- The prefix costs context: the prefill and hard modules size their prompts without it, so keep it short.

### Keeping an entry's own thinking budget (`reasoning_budget_pin`)
Optional bool, absent = false: when true, the entry's own `--reasoning-budget` is used even while the global thinking budget on the Settings page is on (the config editor has a tick box for it).

### Re-asking a forced final (`final_reask`)
At the turn cap, the hard, scan and scanplus tests send one last request with tools off (the "forced final"). Some models answer it with a tool call written as text, or with notes, and the test then scores 0. From this version the harness asks again, once, when that reply holds no answer: this is on by default for every model. "No answer" means the reply has no JSON object, or its only JSON objects are tool calls written as text (an object with `name` and `arguments` or `parameters` and none of the test's answer keys). A final answer wrapped in a tool call (the answer keys inside the call's `arguments` or `parameters`, at any depth) is an answer, because the tests' scoring reads it: it is not asked again. The reply goes back as an assistant message (the text `(no reply text)` when it was empty), followed by a fixed prompt that tools are gone and only the final JSON answer is wanted. The re-ask's reply is scored as the forced final only when it holds an answer; when it is no better, or the extra request fails (the run goes on, with a `final_reask_error` problem in the recording), the test scores the first reply exactly as it would have without the re-ask, so a re-ask never makes a result worse. A model entry's optional `"final_reask"` (integer 0..2, default 1) sets how many times it may ask: set `0` to get the old behaviour (never ask again), `2` to allow a second extra prompt. It is not part of the profile, so `--no-profile` leaves it on, and it is not used after End test. The test fingerprints (`module_fps`) do not change, and `config_fp` names the value only when it is not 1, so a model's rows from before this version and its new rows stay in the same report column even though the new ones may score higher; an entry set to 0 or 2 gets a column of its own. Every row records `final_reask` (the setting in effect; rows from before this version have no such field and ran without re-asking) and, when a module needed any, `<module>_final_reasks` (how many extra prompts it was sent), and the live recording shows each extra request and reply with a `final_reask` event. Every forced final whose first reply holds no answer is also counted, with `final_reask` at 0 too and whether or not the re-ask recovers it: a module's row fields are `<module>_final_forced` (forced finals that got a reply), `<module>_final_missed`, `<module>_final_missed_kinds` (one of `tool_call_text`, `tool_call_api`, `no_json`, `empty` per miss, the kinds the cap test uses) and `<module>_final_unrecovered` (still no answer after the re-asks), each present only when above 0. Every row carries the run totals `final_forced`, `final_missed` and `final_unrecovered` (0 when none; also columns of `history.csv`), the recording gets one `final_missed` event per miss, and the report prints one line such as `forced final ignored: hard 1 (tool_call_text), re-asked 1, unrecovered 0` when a run had a miss. Set it by hand in `models.json`: the dashboard's Config editor does not know the field yet. A fork at or after a re-asked request is refused (the parent has one more request than the test made, so the replay could not be exact): fork from an earlier request, or from a run with `final_reask` 0. Forks before any re-ask work as before.

### Parallel tool calls (`parallel_tool_calls`)
When a request leaves out `parallel_tool_calls`, llama-server uses the chat template's own capability; when the template lacks it, the grammar allows only one tool call per reply. A model entry's optional `"parallel_tool_calls": true` or `false` sends that field in every chat request that offers tools (local and remote entries); requests without tools never get it, and an entry without the key sends nothing, as before. Any other value is refused before the run starts. It is not part of the profile, so `--no-profile` leaves it on. `config_fp` names it only when set, so an entry without it keeps its report column. A row records `parallel_tool_calls` and the run's `run_start` settings carry it, both only when set; every local row also records `tmpl_parallel_tools`, the template's own capability (see `docs/scoring-and-results.md`). Set it by hand in `models.json`.

## Config editor page
CONTROL > Config editor edits the models configuration from the browser, so you do not have to open `models.json` in a text editor and count braces. It needs the dashboard started with `--control`: without it the page shows "Control is off" and the editor routes answer 404.

- Entries are grouped by model file.
- Server arguments are shown as flag/value rows beside the base arguments, with a preview of the effective command.
- You can edit, rename, duplicate and delete entries, and save.
- Saves are accepted only from the PC that runs the dashboard, not from a remote device.
- A stale-file check stops a save when the config changed on disk since the page loaded.
- Every save makes an automatic backup under `models.backups/`; the newest 50 are kept. Pick a backup and press Restore to bring it back.

## Tune a model (`scripts/tune.py`, dashboard CONTROL > Tune)
```
run-bench.cmd --tune --model qwen36 --ctx 32768             (same as: python scripts/tune.py --model ... --ctx ...)
run-bench.cmd --tune --model qwen36 --ctx 32768 --params temperature,top_p --seeds 3
```

A series of short trials that looks for better request settings for ONE model: system prefix on/off, temperature (0, 0.1, 0.3, 0.7), top_p (1.0, 0.95, 0.9, 0.8), repeat_penalty (1.0, 1.05, 1.1) and the reasoning budget (0, 1024, 4096), one parameter at a time in that order, starting from the model's current profile and keeping the best so far. Speed parameters (batch size, GPU layers, threads) are not tuned.

- Each trial runs the quick modules through the harness's own tests and scoring: tools (10 prompts), sqli (12 files = 13 scored items: 9 injections found + 4 clean files left alone) and agent (4 answer fields). Score = mean of the three fractions, so one case is worth 3.3 / 2.6 / 8.3 points of 100: a one-case difference is noise.
- A trial at temperature 0 runs once; at temperature > 0 it runs `--seeds` times (1..5, default 3) with different seeds and reports mean, min and max. A candidate replaces the incumbent only when its mean is higher by more than BOTH 0.03 and the larger of the two trials' min-max ranges; otherwise the verdict is "no clear difference" and the incumbent stays. tok/s is recorded for display only. top_p is skipped while the best temperature is 0 (llama.cpp's top-p always keeps the most probable token, and at temperature <= 0 only the highest logit survives, so it cannot change the pick).
- The model is loaded once; sampling values change per request. Only a reasoning-budget trial restarts the server (the value after `--reasoning-budget` in the model's args is swapped, the flag added if absent). The server it started is always stopped, also on Ctrl+C. A failed trial is recorded and the search continues; three in a row abort the tune.
- Output: one console line per trial, a summary table, and `results/tune/<stamp>_<model>_<ctx>.jsonl` (events tune_start, trial_start, trial_end, param_done, tune_end; the server log is beside it). Tune trials write no rows to `results/*.json` or history.csv, so they never appear on Runs/Compare, and the config is never changed by tune.py.
- Dashboard (needs `--control` to start one): the Tune page picks model, context, parameters and seeds, shows the trial count before starting, then progress with an ETA, the trial table, the verdict per parameter, the console and past tunes. A tune uses the same single process slot as Launch (Stop works; a launch and a tune block each other). When no setting was clearly better it says so and offers nothing to apply. "Apply to profile" saves only the recommended sampling values; a winning "prefix off" or reasoning budget is explained in text (the exact `"args"` line to paste), never applied automatically. API: `POST /api/control/tune`, `GET /api/tune`, `GET /api/tune/<id>`.
