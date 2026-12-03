"""Generate a real local mock-tool audit; separate from the evaluation corpus."""
from pathlib import Path
from doorkeeper.guard import Guard

if Path('audit.jsonl').exists():
    raise SystemExit('Refusing to mix the demo with an existing audit.jsonl')

guard = Guard()
key = 'key-research-123'
for path in ('data/report.txt', 'data/notes.txt'):
    decision = guard.handle(key, 'read_file', {'path': path})
    print(decision.decision, decision.reason)
decision = guard.handle(key, 'query_db', {'query': 'DROP TABLE findings'})
print(decision.decision, decision.reason)
web = guard.handle(key, 'call_api', {'host': 'api.internal.example'})
print(web.decision, web.reason)
decision = guard.handle(key, 'query_db', {'query': 'SELECT * FROM findings'},
                        arg_sources={'query': [web.output_id]})
print(decision.decision, decision.reason)
