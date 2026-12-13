# SurfaceScout

Passive-first, scope-aware asset inventory analysis for authorized security work.

## Quick start

Requires Python 3.11+.

```bash
python -m pip install .
surface-scout --inventory inventory.json --scope scope.json
```

Inventory format:

```json
{"assets":[{"host":"app.example.org","source":"cmdb"}]}
```

Scope format:

```json
{"allow_hosts":["app.example.org"],"deny_hosts":["admin.example.org"]}
```

Only exact host matches are allowed; deny entries take precedence. Subdomains are not implicitly included. Output is deterministic JSON. Inputs are bounded to 1 MB and duplicate JSON keys are rejected.

## Safety and limitations

This MVP only analyzes supplied local files. It performs no DNS resolution, HTTP requests, port scanning, exploitation or credential testing. It does not prove ownership or authorization; the supplied allowlist is an input assertion, not authenticated approval. Active discovery requires a separate authorization design, runtime policy enforcement, DNS/IP and redirect protections, request budgets and audit evidence.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Not production-ready.
