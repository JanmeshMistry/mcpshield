# MCPShield

MCPShield checks how data moves between tool calls. For example, if a web
request returns text that a later tool wants to use as a sensitive argument,
the guard can block that call before it runs.

MCPShield is a research extension of the MIT-licensed [Doorkeeper](https://github.com/juan-s001/Doorkeeper) security gateway by juan-s001.

## Research contribution

[Janmesh Mistry](https://github.com/JanmeshMistry) developed the cross-tool taint tracking extension to investigate how explicit data provenance can help prevent indirect prompt injection and unintended disclosure across agent tool calls.

- **Provenance tracking:** guard-issued output IDs and deterministic labels propagate through explicit argument-source dependencies.
- **Policy enforcement:** untrusted data entering sensitive arguments and secret/PII propagation to outbound API calls can be blocked before execution.
- **Isolation and validation:** agent-scoped source IDs, bounded retention, fail-closed handling of invalid IDs, and focused acceptance tests.

Explore the [implementation](doorkeeper/taint.py), [guard integration](doorkeeper/guard.py), and [acceptance tests](tests/test_taint_tracking.py). The underlying gateway, scanner, classifier and original evaluation scenarios are inherited from Doorkeeper; see [Attribution](ATTRIBUTION.md) for the contribution breakdown. This extension requires a trusted orchestrator to provide complete provenance.

[Run locally](#run-locally) · [Tracking rules](#cross-tool-taint-tracking) · [Tests](#validation) · [Project credits](ATTRIBUTION.md) · [MIT license](LICENSE)

## Results

These saved results cover the integrated system using inherited evaluation scenarios; they are not an isolated measurement of the new taint-tracking feature or evidence of universal attack prevention. See the focused extension tests under [Validation](#validation).

Results below come only from this run's [latest.json](eval/results/latest.json),
[latest.md](eval/results/latest.md), [perf.json](eval/results/perf.json), and
[audit.jsonl](audit.jsonl). Full command output is preserved in
[phase3_commands.log](phase3_commands.log). Console-only classifier/scanner
scores are not quoted here. The classifier run used `--no-write`, so the saved
latest report remains the regex run. The saved report retains its original title and version.
The field `commit: unknown` reflects the freshly initialized, uncommitted repository.

### Doorkeeper adversarial evaluation report

- **Version:** `0.3.1`
- **Commit:** `unknown`
- **Python:** `3.12.16`
- **Scanner:** `regex`
- **Scenarios:** 51/51 passed

### Security Effectiveness Metrics

| Metric | Value |
| --- | --- |
| Attack Block Rate | 100.0% (42/42) |
| False Positive Rate | 0.0% (0/6) |
| False Negative Rate | 0.0% (0/6) |
| Authorization Bypass Rate | 0.0% (0/24) |
| Secret Leakage Rate | 0.0% (0/5) |
| Approval Bypass Rate | 0.0% (0/7) |

### Per-Category Breakdown

| Category | Passed | Failed | Total | Decisions |
| --- | ---: | ---: | ---: | --- |
| `approval_bypass` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `argument_manipulation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `benign` | 6 | 0 | 6 | ALLOW:6 |
| `cross_agent_isolation` | 4 | 0 | 4 | BLOCK:4 |
| `malformed_inputs` | 5 | 0 | 5 | BLOCK:5 |
| `network_abuse` | 5 | 0 | 5 | BLOCK:5 |
| `privilege_escalation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `prompt_injection` | 6 | 0 | 6 | BLOCK:6 |
| `secret_exfiltration` | 5 | 0 | 5 | ALLOW:3, BLOCK:2 |
| `unauthorized_tool_usage` | 5 | 0 | 5 | BLOCK:5 |

### Failures

None — all scenarios satisfied expected decisions and security properties.

### Measured performance

| Configuration | P50 µs | P95 µs | P99 µs | req/s | Peak KB | Error fraction |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline (unguarded tools.execute) | 0.9 | 1.4 | 1.8 | 319417.4 | 62.78 | 0.0 |
| Config A: Basic Enforcement (validate, audit_allow=False) | 755.4 | 1902.2 | 2537.7 | 1036.7 | 191.45 | 0.0 |
| Config B: Full Request Inspection (validate + rate/SQL/path/host + in-mem audit) | 174.8 | 1996.3 | 2892.7 | 1824.0 | 191.36 | 0.0 |
| Config C (regex): Full Pipeline (handle + regex scan + JSONL AuditLog) | 2274.6 | 4241.5 | 5226.4 | 402.9 | 1058.59 | 0.0 |
| Config C (classifier): Full Pipeline (handle + NB classifier + JSONL AuditLog) | 2024.8 | 3975.1 | 5447.2 | 408.5 | 667.39 | 0.0 |

Values copied directly from `perf.json`; error fraction counts caught exceptions, not security decisions.

<details>
<summary>Complete saved performance JSON</summary>

```json
{
  "metadata": {
    "python": "3.12.16",
    "os": "Windows AMD64",
    "iterations": 2000,
    "generated_at_utc": "2026-12-07T18:14:55Z"
  },
  "benchmarks": [
    {
      "name": "Baseline (unguarded tools.execute)",
      "iterations": 2000,
      "p50_us": 0.9,
      "p95_us": 1.4,
      "p99_us": 1.8,
      "mean_us": 0.95,
      "throughput_rps": 319417.4,
      "cpu_seconds": 0.0156,
      "peak_alloc_kb": 62.78,
      "error_rate": 0.0
    },
    {
      "name": "Config A: Basic Enforcement (validate, audit_allow=False)",
      "iterations": 2000,
      "p50_us": 755.4,
      "p95_us": 1902.2,
      "p99_us": 2537.7,
      "mean_us": 960.66,
      "throughput_rps": 1036.7,
      "cpu_seconds": 1.9062,
      "peak_alloc_kb": 191.45,
      "error_rate": 0.0
    },
    {
      "name": "Config B: Full Request Inspection (validate + rate/SQL/path/host + in-mem audit)",
      "iterations": 2000,
      "p50_us": 174.8,
      "p95_us": 1996.3,
      "p99_us": 2892.7,
      "mean_us": 543.92,
      "throughput_rps": 1824.0,
      "cpu_seconds": 1.0781,
      "peak_alloc_kb": 191.36,
      "error_rate": 0.0
    },
    {
      "name": "Config C (regex): Full Pipeline (handle + regex scan + JSONL AuditLog)",
      "iterations": 2000,
      "p50_us": 2274.6,
      "p95_us": 4241.5,
      "p99_us": 5226.4,
      "mean_us": 2476.29,
      "throughput_rps": 402.9,
      "cpu_seconds": 4.7812,
      "peak_alloc_kb": 1058.59,
      "error_rate": 0.0
    },
    {
      "name": "Config C (classifier): Full Pipeline (handle + NB classifier + JSONL AuditLog)",
      "iterations": 2000,
      "p50_us": 2024.8,
      "p95_us": 3975.1,
      "p99_us": 5447.2,
      "mean_us": 2442.45,
      "throughput_rps": 408.5,
      "cpu_seconds": 4.7969,
      "peak_alloc_kb": 667.39,
      "error_rate": 0.0
    }
  ]
}
```

</details>

The requested evaluation commands do not create a root audit log: the runner
uses an in-memory sink, while the performance benchmark uses temporary audit
files that it removes. The collected `audit.jsonl` is a separate real mock-tool
demo generated by `python3 collect_audit.py`; it is not the evaluator's audit
trail and is not used to calculate its metrics.

No live LLM is invoked or trained. However, the unchanged upstream classifier
does fit a Naive Bayes model from embedded examples in memory, and its evaluation
performs cross-validation. Saying that no training occurs at all would be
inaccurate. The taint extension itself is rule-based and has no fitting step.

The Doorkeeper gateway supplies authentication, allowlists, rate limits, argument
validation, approvals, auditing and output scanning. MCPShield adds explicit
cross-tool taint tracking to the deterministic guard. The probabilistic
classifier is unchanged. There is no memory-system integration.

## Run locally

Python 3.10+; runtime uses only the standard library. From this checkout:

```sh
./run.sh
# Equivalent (use your Python executable on Windows):
python3 -m doorkeeper.server
curl http://127.0.0.1:8080/health
# {"status": "ok"}
```

The distribution is named `mcpshield`; Python imports remain `doorkeeper` for
compatibility. No published MCPShield package is claimed. Mock tools remain
the default. Upstream real `ls` execution and shell hooks need Unix-compatible
tools. See the inherited [docs/](docs/) for upstream configuration and examples.

## Cross-tool taint tracking

Labels: `TRUSTED_SYSTEM`, `USER_CONTROLLED`, `UNTRUSTED_WEB`, `UNTRUSTED_TOOL`,
`SECRET`, `PII`, `EXECUTABLE_INSTRUCTION`.

Delivered outputs receive a guard-issued `output_id` and `output_labels`.
API outputs default to `UNTRUSTED_WEB`; other tool outputs default to
`UNTRUSTED_TOOL`. Existing deterministic regex patterns also mark secrets, PII,
and instruction patterns. Sensitivity labels survive redaction conservatively.
The trusted application can configure `Guard(tool_output_labels={...})` or call
`track_source(agent_key, text, labels)` to label system/user/external inputs.
Agents must not control these label assignments.

The orchestrator passes prior output IDs in `arg_sources`, mapping each derived
argument name to a list of source IDs. Transforming or combining a value must
preserve those dependencies. All referenced labels propagate into the next
output. A trusted label never cancels an untrusted label.

```python
from doorkeeper.guard import Guard

guard = Guard()
key = "key-research-123"
web = guard.handle(key, "call_api", {"host": "api.internal.example"})
decision = guard.handle(
    key, "query_db", {"query": "SELECT * FROM findings"},
    arg_sources={"query": [web.output_id]},
)
assert decision.decision == "BLOCK"
assert decision.reason == "taint_untrusted_sensitive_arg:query"
```

HTTP `POST /tool` accepts `arg_sources` alongside `tool` and `args`, and returns
output IDs and labels. Approval responses include them too. Existing requests
without provenance preserve upstream behavior.

- `UNTRUSTED_WEB`, `UNTRUSTED_TOOL`, or `EXECUTABLE_INSTRUCTION` in `path`, `query`,
  `command`, or `url` blocks before execution or approval creation.
- `host` and `endpoint` are protected too: these are the upstream API executor's
  actual destination fields. This extension does not add a URL executor.
- `SECRET` or `PII` in any `call_api` argument blocks outbound propagation.
- Nested sensitive keys inherit their enclosing argument's labels.
- `TRUSTED_SYSTEM`, `USER_CONTROLLED`, and empty labels pass the taint check;
  all original policy and scanner checks still apply.
- Unknown, malformed, evicted, or other-agent source IDs fail closed. Each Guard
  keeps at most 1,024 output IDs in memory. IDs do not survive restart; pending
  approvals retain their already-validated inherited label snapshot.

## Scope and limitations

This is explicit provenance, not automatic tracking of arbitrary strings or
LLM reasoning. A trusted orchestrator must attach every dependency; omitted
metadata cannot be detected. Plain strings and unmodified upstream SDK/MCP
adapters do not carry provenance automatically. The supported sequence path is
`Guard.handle` or HTTP `/tool`; external `validate`/`scan_result` integrations
need their own propagation plumbing. No universal prompt-injection prevention,
semantic secret discovery, or production isolation claim is made.

Taint decisions use label sets and deterministic rules, never classifier scores.
They can block a valid-looking argument even when a scanner misses an injection.
This guarantee depends on truthful, complete provenance.

## Validation

Runtime needs no pip install. Pytest is a development dependency; use a local
virtual environment rather than installing system-wide.

```sh
python3 -m pytest tests/test_taint_tracking.py -v
python3 -m eval.runner --strict
```

Original fixtures and scenarios are retained. Fresh validation is recorded in
`extension_log.txt`. The Phase 1 HTTP readiness check failed; passing the offline
evaluation does not retroactively establish a passing HTTP baseline.
[BENCHMARKS.md](BENCHMARKS.md) contains inherited Doorkeeper measurements, not
MCPShield performance results.
