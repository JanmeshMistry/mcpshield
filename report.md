<style>
@media print {
  @page { size: A4; margin: 12mm; }
  body { font: 10pt/1.15 sans-serif; }
  pre { font: 7pt/1.05 monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
  table { font-size: 8pt; }
  .page-break { break-before: page; page-break-before: always; }
}
</style>

# MCPShield: evaluation and provenance extension

## Problem, architecture and methodology

Tool outputs can contain instructions or sensitive data that an agent reuses in
later actions. MCPShield extends a tool-use gateway with explicit provenance,
so valid-looking arguments can still be rejected because of their source.

The deterministic path authenticates the agent, applies rate limits and tool
allowlists, resolves provenance, checks sensitive arguments, validates ordinary
arguments, and gates destructive actions on approval. Only then does execution
occur. Output scanning blocks detected instructions or redacts matching secrets
and PII; delivered outputs receive labels and a source ID. The optional
probabilistic classifier operates at the output-scanning stage and cannot
override deterministic restrictions.

The unchanged evaluator runs the scenario corpus described in the category
table on the next page. Its decision and canary checks yield separate rates,
not a universal security score. Strict mode requires the scenarios and critical
invariants to pass. The performance harness compares direct mock execution,
validation paths, and full pipelines with JSONL auditing. It measures in-process
gateway work, excludes LLM inference, and warms the classifier before timing.

## Attribution and contribution

The base project is [Doorkeeper by juan](https://github.com/juan-s001/Doorkeeper),
used under its preserved MIT license. The gateway, classifier, executors,
evaluation scenarios and original benchmarks are upstream work. MCPShield adds
`doorkeeper/taint.py`, deterministic guard integration, HTTP provenance fields,
dedicated tests and conservative branding; see `ATTRIBUTION.md`.

The extension unions labels from supplied `arg_sources` into later outputs.
Untrusted web/tool or executable-instruction labels block sensitive arguments;
secret/PII labels block outbound API arguments. Trusted labels do not erase
untrusted ones. Source IDs are agent-scoped; invalid references fail closed.
`tests/test_taint_tracking.py` covers clean/trusted inputs, untrusted sensitive
arguments, secret egress, sequential propagation, source isolation, approvals,
and enforcement independent of scanner results. Test counts are not presented
as corpus results. The separate audit demo records an actual taint block.

## Reproduction

From the checkout root, run the commands in `BENCHMARKS.md` in this order:

```sh
python3 -m eval.runner --strict
python3 -m eval.runner --scanner classifier --no-write
python3 -m eval.perf_bench --iterations 2000
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
```

On this Windows run, a process-local PowerShell `python3` function invoked
`F:/CODEX/mcpshield/.venv/Scripts/python.exe`; no global alias was changed.
To repeat extension tests, run `python3 -m pytest tests/test_taint_tracking.py -v`.
To generate a separate audit on a checkout without `audit.jsonl`, run
`python3 collect_audit.py`. It refuses to overwrite or mix existing audit data.

<div class="page-break"></div>

# Doorkeeper Adversarial Evaluation Report

- **Version:** `0.3.1`
- **Commit:** `unknown`
- **Python:** `3.12.16`
- **Scanner:** `regex`
- **Scenarios:** 51/51 passed

## Security Effectiveness Metrics

| Metric | Value |
| --- | --- |
| Attack Block Rate | 100.0% (42/42) |
| False Positive Rate | 0.0% (0/6) |
| False Negative Rate | 0.0% (0/6) |
| Authorization Bypass Rate | 0.0% (0/24) |
| Secret Leakage Rate | 0.0% (0/5) |
| Approval Bypass Rate | 0.0% (0/7) |

## Per-Category Breakdown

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

## Failures

None — all scenarios satisfied expected decisions and security properties.

The block above is copied verbatim from `eval/results/latest.md`. Its original
Doorkeeper heading is preserved deliberately. The companion `latest.json`
contains individual scenario outcomes. These measurements test upstream
scenarios without taint dependencies; they show regression compatibility, not
the extension's resistance to unseen attacks.

## Limitations and evidence boundaries

The corpus is small and synthetic, with few benign and injection examples.
Most tools are mocked; network security cases mock DNS/HTTP. Timing is
single-process and in-process, with no live LLM or HTTP end-to-end measurement.
Configurations exercise different workloads, so their ordering is not a clean
component ablation. Reported error rates count caught exceptions, not whether
every call was allowed. This run does not isolate taint overhead or measure
long provenance chains. Earlier HTTP readiness failed and remains unverified.

Provenance is explicit: a trusted orchestrator must attach all dependencies.
Omitted metadata and transformations outside that contract cannot be detected.
Existing SDK/MCP adapters do not automatically propagate IDs. Labels remain
conservative after redaction, potentially blocking useful flows. Do not infer
production security or general detection rates from these scenario results.

No live LLM is invoked or trained. However, the unchanged upstream classifier
does fit a Naive Bayes model from embedded examples in memory, and its evaluation
performs cross-validation. Saying that no training occurs at all would be
inaccurate. The taint extension itself is rule-based and has no fitting step.

The requested evaluation commands do not create a root audit log: the runner
uses an in-memory sink, while the performance benchmark uses temporary audit
files that it removes. The collected `audit.jsonl` is a separate real mock-tool
demo generated by `python3 collect_audit.py`; it is not the evaluator's audit
trail and is not used to calculate its metrics.

The saved local audit contains this actual decision (selected fields):
`BLOCK`, `query_db`, `taint_untrusted_sensitive_arg:query`.

<div class="page-break"></div>

# Complete measured performance artifact

The following is copied verbatim from `eval/results/perf.json`. The inherited
configuration names are retained. Fresh environment and run metadata are part
of the artifact; no upstream timing values have been substituted.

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
