# Spike results

Statuses: `confirmed` / `changed` / `not found` for facts; `worked` / `worked with workaround` /
`failed` / `not supported` / `not run: <reason>` for runs. File references are to
`openminion` tag `v0.1.25` (commit `19ec40cd`) unless stated.

## S1. Install and version facts

| Fact | Status | Evidence |
|---|---|---|
| Released version | 0.1.25 (latest on PyPI, 2026-12-06) | `uv tool install openminion`; `openminion --version` |
| Installed wheel equals tag `v0.1.25` | confirmed | `diff -rq` of `src/openminion` vs site-packages: only README and data files differ |
| Spec's reading commit `a9a798c` vs release | `a9a798c` is 17 commits after `v0.1.25`, no changes under `src/` | `git rev-list --count v0.1.25..a9a798c`; `git diff --stat v0.1.25 a9a798c -- src` empty |
| `Agent(instructions, output_type, runtime, config_path, agent_id, model, tools, forced_tools, handoffs, name, session_id, ...)` | confirmed, plus `subagent_context`, `delegated_memory_request` | `api/agent.py:69-84` |
| `Handoff` tool always returns `ok: True`, no approval callback passed | confirmed by reading | `api/handoff.py:168-181` (`handoff.target.run(message)`; `return {"ok": True, ...}`) |
| `TASK_CONTEXT_MAX_CHARS = 12_000` | confirmed | `modules/brain/constants.py:21` |
| Portal preset: openai adapter, `https://api.cortensor.app/v1`, `CORTENSOR_API_KEY`, `oss-20b`, 480 s | confirmed | `modules/llm/setup_catalog.py:128-141` |
| Portal not retried; simultaneous requests can give `502 router_v4_correlation_mismatch` | confirmed | `docs/getting-started.md:290-297` |
| GitHub tools `github.fetch_pr`, `fetch_diff`, `post_pr_review` | confirmed (also list_prs, fetch_checks, fetch_comments, merge_pr, commit_files, create_release, workflows) | `tools/github/plugin.py:56`, `:194` |
| `examples/sdk/` contents | changed: also `application_runtime.py`, `error_handling.py`, `provider_switching.py`, `tool_agent.py` | `ls examples/sdk` |
| `output_type` validated after the fact, first `{...}` only, no schema sent | confirmed by reading: `model_validate_json(text)`, then `_extract_json_object` returns the first decodable JSON object only; no `model_json_schema` use in `api/` | `api/agent.py:253-284`, `:443-456` |
| Non-pydantic `output_type` | new: coerced with `output_type(text)`; for `list[X]` this would be `list(text)` | `api/agent.py:278`; run in S3 |
| `OPENMINION_HOME` | confirmed; it acts as the home folder: config lands in `$OPENMINION_HOME/.openminion/agents.json` | `base/constants.py:3`; `openminion config init` output |
| `run_stream` events `tool_started`, `tool_completed`, `status`; `budget_event` | `budget_event` emitted from brain loop, not `api/` | `modules/brain/loop/tools/engine.py`; run in S3 |
| `subagent(parent, ...)` | confirmed; `timeout_seconds`, `deadline_iso`, memory grant params | `api/handoff.py:250-262` |
| Permission modes | confirmed values `default`, `readonly`, `auto` (`BYPASS = "auto"` alias found) | grep of `src/openminion` |
| `approval_callback` | confirmed on `Agent.run` | `api/agent.py:294` |
| `echo` provider is the default | confirmed | `openminion doctor --json`: `"provider": "echo"`, 22 ok, 3 warn, 0 fail |
| `openminion mcp serve`, daemon `POST /v1/turn` | present | `cli/commands/mcp_parser.py`, `api/server/streaming.py` |
| Tasks `NotImplementedError` paths | present | `modules/task/runtime/lifecycle_schedule.py`, `modules/task/cron_payloads.py`, `modules/task/runtime/lifecycle_models.py`; detail in S5 |
| Gemma anywhere in the SDK | not found | `grep -ri gemma src/openminion` |
| Turns above 12,000 chars return a clarifying question | not yet checked | S3 case 5 |
| Shared-runtime `@tool` turns serialised by a registry lock | not yet checked | S4 |
| `doctor --json` output | stdout is clean JSON; INFO logs go to stderr | `openminion doctor --json 2>err >out` |

Providers offered by `openminion setup --list-providers`: openai, anthropic, openrouter,
ollama (local, no credential, `http://127.0.0.1:11434`), cerebras, groq, cortensor-portal,
cortensor-router (direct, `http://127.0.0.1:8080`), minimax, kimi, zai, zai-coding, deepseek,
qwen-dashscope, gemini, xai, mistral, together, custom OpenAI- and Anthropic-compatible.

## S2. Provider quick-starts

Isolated `OPENMINION_HOME` per provider under `/tmp/om-spike/`.

| Provider / model | Command | Outcome | Evidence |
|---|---|---|---|
| `echo` | `openminion run "hello"` | worked: prints `openminion: hello`, exit 0, 13.0 s wall time (cold start) | |
| `echo` | `openminion doctor --check-turn --json` | worked: ok=25 warn=3 fail=0 | warns: identity profile missing, untrusted-content boundary posture, security summary |
| `ollama` / `hf.co/HauhauCS/Qwen3.5-9B-...:Q4_K_M` (local, thinking + tools capable) | `openminion setup --no-chat --provider ollama --model <m> --check-provider` | failed: `provider.connection_smoke: ollama response did not include text or tool calls` after 39.8 s | Root cause reproduced with curl: the smoke check sends `max_output_tokens=128` (`cli/commands/doctor.py` ~line 893, mapped to Ollama `num_predict` at `modules/llm/providers/ollama/adapter.py:280`); the model spends all 128 tokens thinking and returns `content=''`, `done_reason=length`. Same prompt with `num_predict=1024` or `think:false` returns `ok`. Rough edge: smoke check is unusable for thinking models. Also its remediation text prints a literal `{model}` placeholder. |
| same Ollama model | `openminion run "Reply with the single word: ok"` | failed: exit 2, `PROVIDER_ERROR ... ollama request failed with HTTP 500: ... raise_exception('System message must be at the...` | Model template rejects any request with two system messages or a non-leading system message (reproduced with curl: two system messages → same error; one leading system message → `ok`). Inferred, not captured: OpenMinion's turn sends more than one system message or a non-leading one. Not yet checked with a model whose template allows several system messages (e.g. `llama3.1`, the preset's recommended model; pulling it is a 4.7 GB download, not done). |
| openai, anthropic, openrouter, groq, cerebras, gemini, deepseek, mistral, together, xai, others | — | not run: no key | no `*_API_KEY` set in the environment |
| `cortensor-portal` / `oss-20b` | — | not run: no key | `CORTENSOR_API_KEY` not set |

Consequence for plan 2 so far: no live provider works on this machine yet. `echo` works for
offline paths.
