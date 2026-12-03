# MCPShield interview cheatsheet

**Ownership:** derivative of Doorkeeper by juan, MIT. My contribution is explicit
cross-tool taint tracking, its guard/HTTP integration, tests and rebranding.

**Architecture/data flow:** request → authenticate → rate limit → tool allowlist
→ provenance and argument checks → approval gate → mock/real executor → output
scanner/redaction → audit and labeled output → source IDs attached to later args.
Probabilistic output scanning cannot override deterministic request checks.

**Extension:** labels are TRUSTED_SYSTEM, USER_CONTROLLED, UNTRUSTED_WEB,
UNTRUSTED_TOOL, SECRET, PII and EXECUTABLE_INSTRUCTION. `arg_sources` carries
guard-issued IDs; unions preserve labels across transformations. Untrusted data
cannot reach path/query/command/url or API host/endpoint. SECRET/PII cannot reach
outbound API arguments. Trusted data still faces ordinary policy checks.

**Baseline startup commands (HTTP success not established):**
```sh
python3 -m doorkeeper.server
curl http://127.0.0.1:8080/health
```

**Exact evaluation commands, in order:**
```sh
python3 -m eval.runner --strict
python3 -m eval.runner --scanner classifier --no-write
python3 -m eval.perf_bench --iterations 2000
python3 eval/scanner_eval.py
python3 eval/classifier_eval.py
```
Windows execution used a process-local `python3` function pointing to
`F:/CODEX/mcpshield/.venv/Scripts/python.exe`.
Extension test command: `python3 -m pytest tests/test_taint_tracking.py -v`.

**Saved real results:** 51/51 scenarios passed; 
Attack Block Rate 100.0% (42/42); Authorization Bypass Rate 0.0% (0/24).
Source: `eval/results/latest.md` and `latest.json` (regex).
Full regex pipeline P50/P95/P99: 2274.6/4241.5/5226.4 µs; 402.9 req/s.
Source: `eval/results/perf.json`. `audit.jsonl` independently records
`BLOCK: taint_untrusted_sensitive_arg:query` from the local mock-tool demo.

**Limits:** synthetic small corpus, mock execution, single-process timing, no
live LLM, no HTTP baseline success, and no measured isolated taint overhead.
Explicit provenance can be omitted by an untrusted caller; automatic semantic
tracking and memory integration are absent. No LLM training occurs; the unchanged
Naive Bayes classifier does fit embedded examples in memory. Do not claim that
all training is absent. Inherited benchmark numbers are not fresh results.
