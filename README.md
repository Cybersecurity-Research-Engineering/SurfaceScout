# SurfaceScout

Passive-first, scope-aware asset inventory analysis with an optional, strictly bounded active assessment mode for authorized security work.

## Offline inventory mode

Requires Python 3.11+.

```bash
python -m pip install .
surface-scout --inventory inventory.json --scope scope.json
```

Inventory:

```json
{"assets":[{"host":"app.example.org","source":"cmdb"}]}
```

Offline scope:

```json
{"allow_hosts":["app.example.org"],"deny_hosts":["admin.example.org"]}
```

Only exact host matches are allowed; deny entries take precedence. Subdomains are not implicitly included. This mode only analyzes local files and performs no network activity.

## Active assessment mode

Active assessment requires a detached Ed25519 authorization manifest signed by an authorized security approver. A plain scope JSON file is never accepted as authorization.

```bash
export SURFACESCOUT_AUTH_PUBLIC_KEY='<base64-encoded-32-byte-Ed25519-public-key>'
surface-scout \
  --active \
  --inventory inventory.json \
  --authorization authorization.json \
  --audit-log assessment-2026-001.jsonl \
  --out assessment-2026-001.json
```

The trusted public key is configured out-of-band by the environment administrator. The scanner does not accept a public key supplied alongside the manifest, and it never needs the signing private key. A signature is verified over the manifest with the `signature` property removed and canonical JSON encoded using UTF-8, sorted keys, compact separators, and no non-standard numeric constants (the package's `canonical_json()` helper implements this encoding).

Authorization manifest shape:

```json
{
  "schema_version": "1.0",
  "authorization_id": "AUTH-2026-0001",
  "authorized_subject": "security-operations",
  "purpose": "approved assessment under ticket SEC-123",
  "issued_at": "2026-12-15T08:00:00Z",
  "not_before": "2026-12-15T08:00:00Z",
  "expires_at": "2026-12-15T16:00:00Z",
  "allow_hosts": ["app.example.org"],
  "deny_hosts": ["admin.example.org"],
  "allow_ips": [],
  "deny_ips": [],
  "allow_cidrs": ["198.51.100.0/24"],
  "deny_cidrs": ["198.51.100.128/25"],
  "allow_ports": [443, 8443],
  "deny_ports": [8443],
  "tls_ports": [443],
  "max_probes": 16,
  "max_dns_queries": 64,
  "rate_limit_per_second": 1.0,
  "connect_timeout_seconds": 2.0,
  "max_runtime_seconds": 60,
  "signature": "<base64 Ed25519 signature over all preceding properties>"
}
```

The documentation IP range above is illustrative and is not a routable assessment target. Replace it with the approved address scope in a real authorization.

### Enforced controls

- The manifest signature must verify against the configured trusted Ed25519 public key.
- Authorization must be currently valid, timezone-aware, and expire within 24 hours of issue.
- Hosts are exact-match entries only. No wildcard hostnames, suffix expansion, URL inputs, CIDR target enumeration, or implicit subdomain inclusion.
- Deny-host, deny-IP and deny-CIDR rules take precedence.
- Every DNS A/AAAA answer must be inside the signed `allow_ips` or `allow_cidrs` and outside denied ranges. Loopback, link-local, multicast, unspecified and reserved addresses are rejected even when listed.
- DNS answers are re-resolved before each TCP connection. Any changed answer or answer outside signed scope stops probing that host.
- Ports are individually enumerated in signed `allow_ports`; deny ports take precedence. Wildcard or port-range expansion is not supported.
- Maximum authorization limits are 32 hosts, 16 ports, 256 TCP probes, 512 resolver calls, 2 network operations per second, 3 seconds per TCP/TLS attempt and 120 seconds total.
- No concurrency is used. Per-run limits may be lower than these hard maximums.
- The audit log and report output are created exclusively (existing files are never overwritten), use mode 0600, and the audit log forms a SHA-256 hash chain. Each audit event is flushed to disk. Output-path checks occur before active network work.
- The `--out` path cannot overwrite the inventory, authorization manifest, offline scope, or audit log.

### What active checks do

SurfaceScout performs system-resolver DNS lookups and TCP connect checks against the exact signed ports and addresses. For ports explicitly included in `tls_ports`, it performs a TLS handshake and records certificate metadata (SHA-256 fingerprint, subject, issuer, validity interval and SANs). It sends no HTTP requests, application-layer payloads, credentials, exploit probes, or destructive commands. It does not follow redirects or enumerate adjacent IPs/ports.

TLS certificate metadata collection does not validate certificate trust or hostname identity. An open TCP port is not proof of a vulnerable service; a closed, timeout, or error result is not proof of safety. DNS uses the operating system resolver, whose internal retries are outside the process-level resolver-call counter.

## Development

```bash
python -m pip install -e . pytest
pytest -q
```

CI covers Python 3.11–3.13. Active-mode tests use injected resolver/probe functions; CI does not perform live network assessment. This is an MVP and is not a production-readiness or security-effectiveness claim.
