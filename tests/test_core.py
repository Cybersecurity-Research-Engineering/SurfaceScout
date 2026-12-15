import base64
import hashlib
import ipaddress
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from surfacescout.cli import (
    AuditWriter,
    RateLimiter,
    analyze,
    canonical_json,
    host,
    run_active,
    verify_authorization,
)


def test_exact_scope_and_deny_precedence():
    result = analyze(
        {"assets": [{"host": "a.example"}, {"host": "b.example"}, {"host": "sub.a.example"}]},
        {"allow_hosts": ["a.example", "b.example"], "deny_hosts": ["b.example"]},
    )
    assert [item["in_scope"] for item in result["assets"]] == [True, False, False]
    assert result["network_activity"] is False


def test_reject_url_with_path():
    with pytest.raises(ValueError):
        host("https://example.com/admin")


def test_reject_empty_allowlist():
    with pytest.raises(ValueError):
        analyze({"assets": []}, {"allow_hosts": []})


def test_reject_url_instead_of_bare_host():
    with pytest.raises(ValueError):
        host("https://example.com")


def test_normalizes_idn_and_single_trailing_root_dot():
    assert host("BÜCHER.example.") == "xn--bcher-kva.example"


def test_rejects_multiple_trailing_root_dots():
    with pytest.raises(ValueError, match="at most one trailing root dot"):
        host("target.example..")


def test_rejects_invalid_dns_label():
    with pytest.raises(ValueError):
        host("-bad.example")


def test_output_is_independent_of_input_order():
    scope = {"allow_hosts": ["a.example", "b.example"]}
    left = analyze({"assets": [{"host": "b.example"}, {"host": "a.example"}]}, scope)
    right = analyze({"assets": [{"host": "a.example"}, {"host": "b.example"}]}, scope)
    assert left == right


def make_signed_manifest(monkeypatch, **overrides):
    now = datetime.now(timezone.utc)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    manifest = {
        "schema_version": "1.0",
        "authorization_id": "AUTH-2026-0001",
        "authorized_subject": "security-operations",
        "purpose": "approved external assessment under ticket SEC-123",
        "issued_at": (now - timedelta(minutes=5)).isoformat(),
        "not_before": (now - timedelta(minutes=5)).isoformat(),
        "expires_at": (now + timedelta(hours=2)).isoformat(),
        "allow_hosts": ["scan.example.org"],
        "deny_hosts": [],
        "allow_ips": [],
        "deny_ips": [],
        "allow_cidrs": ["8.8.8.0/24"],
        "deny_cidrs": [],
        "allow_ports": [443],
        "deny_ports": [],
        "tls_ports": [443],
        "max_probes": 16,
        "max_dns_queries": 64,
        "rate_limit_per_second": 1.0,
        "connect_timeout_seconds": 1.0,
        "max_runtime_seconds": 30.0,
    }
    manifest.update(overrides)
    signature = private_key.sign(canonical_json(manifest))
    manifest["signature"] = base64.b64encode(signature).decode("ascii")
    public_b64 = base64.b64encode(public_key).decode("ascii")
    monkeypatch.setenv("SURFACESCOUT_AUTH_PUBLIC_KEY", public_b64)
    return manifest


def verified_policy(monkeypatch, **overrides):
    return verify_authorization(make_signed_manifest(monkeypatch, **overrides))


def verify_audit_chain(path):
    previous = "0" * 64
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    for sequence, record in enumerate(records, 1):
        assert record["sequence"] == sequence
        assert record["previous_hash"] == previous
        payload = {key: value for key, value in record.items() if key != "event_hash"}
        digest = hashlib.sha256(canonical_json(payload)).hexdigest()
        assert record["event_hash"] == digest
        previous = digest
    return records


def test_signed_authorization_verifies_and_preserves_scope(monkeypatch):
    policy = verified_policy(monkeypatch)
    assert policy["authorization_id"] == "AUTH-2026-0001"
    assert policy["allow_hosts"] == {"scan.example.org"}
    assert policy["ports"] == [443]
    assert policy["scope_hash"]


def test_tampered_manifest_fails_signature_verification(monkeypatch):
    manifest = make_signed_manifest(monkeypatch)
    manifest["allow_ports"] = [22]
    with pytest.raises(ValueError, match="signature verification failed"):
        verify_authorization(manifest)


def test_missing_trusted_public_key_fails_closed(monkeypatch):
    manifest = make_signed_manifest(monkeypatch)
    monkeypatch.delenv("SURFACESCOUT_AUTH_PUBLIC_KEY")
    with pytest.raises(ValueError, match="trusted public key is missing"):
        verify_authorization(manifest)


def test_expired_authorization_is_rejected(monkeypatch):
    now = datetime.now(timezone.utc)
    manifest = make_signed_manifest(
        monkeypatch,
        issued_at=(now - timedelta(hours=2)).isoformat(),
        not_before=(now - timedelta(hours=2)).isoformat(),
        expires_at=(now - timedelta(minutes=1)).isoformat(),
    )
    with pytest.raises(ValueError, match="expired"):
        verify_authorization(manifest, now=now)


def test_authorization_lifetime_cannot_exceed_24_hours(monkeypatch):
    now = datetime.now(timezone.utc)
    manifest = make_signed_manifest(
        monkeypatch,
        issued_at=(now - timedelta(minutes=1)).isoformat(),
        not_before=(now - timedelta(minutes=1)).isoformat(),
        expires_at=(now + timedelta(hours=25)).isoformat(),
    )
    with pytest.raises(ValueError, match="24-hour"):
        verify_authorization(manifest, now=now)


def test_signed_allow_network_must_be_narrow(monkeypatch):
    with pytest.raises(ValueError, match="must be /24 or narrower"):
        verified_policy(monkeypatch, allow_cidrs=["0.0.0.0/0"])


def test_deny_network_can_be_broad_and_is_retained(monkeypatch):
    policy = verified_policy(monkeypatch, deny_cidrs=["10.0.0.0/8"])
    assert len(policy["deny_cidrs"]) == 1
    assert str(policy["deny_cidrs"][0]) == "10.0.0.0/8"


def test_invalid_port_or_tls_scope_is_rejected(monkeypatch):
    with pytest.raises(ValueError, match="TCP port integers"):
        verified_policy(monkeypatch, allow_ports=[0])
    with pytest.raises(ValueError, match="subset"):
        verified_policy(monkeypatch, allow_ports=[443], tls_ports=[8443])


def test_hard_probe_and_runtime_limits_are_enforced(monkeypatch):
    with pytest.raises(ValueError, match="max_probes"):
        verified_policy(monkeypatch, max_probes=257)
    with pytest.raises(ValueError, match="max_runtime_seconds"):
        verified_policy(monkeypatch, max_runtime_seconds=121)


def test_active_run_uses_only_authorized_hosts_and_ports_and_writes_hash_chain(monkeypatch, tmp_path):
    policy = verified_policy(
        monkeypatch,
        allow_ports=[443, 8443],
        deny_ports=[8443],
        tls_ports=[443],
    )
    resolver_calls = []
    probe_calls = []

    def resolver(target):
        resolver_calls.append(target)
        return [ipaddress.ip_address("8.8.8.8")]

    def fake_probe(address, port, hostname, use_tls, timeout):
        probe_calls.append((str(address), port, hostname, use_tls, timeout))
        return {"state": "open", "tls": {"state": "handshake_complete", "sha256": "ab" * 32}}

    audit = tmp_path / "audit.jsonl"
    result = run_active(
        {"assets": [{"host": "SCAN.example.org", "source": "cmdb"}]},
        policy,
        audit,
        resolver=resolver,
        probe=fake_probe,
        clock=lambda: 0.0,
        sleeper=lambda _delay: None,
    )
    assert result["summary"] == {"authorized_hosts": 1, "dns_queries": 2, "tcp_probes": 1}
    assert result["results"][0]["services"][0]["port"] == 443
    assert resolver_calls == ["scan.example.org", "scan.example.org"]
    assert probe_calls == [("8.8.8.8", 443, "scan.example.org", True, 1.0)]
    assert stat.S_IMODE(audit.stat().st_mode) == 0o600
    records = verify_audit_chain(audit)
    assert records[0]["event"] == "run_started"
    assert records[-1]["event"] == "run_completed"


def test_deny_host_takes_precedence_over_allow_host(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch, deny_hosts=["scan.example.org"])
    called = []

    def resolver(target):
        called.append(target)
        return [ipaddress.ip_address("8.8.8.8")]

    result = run_active(
        {"assets": [{"host": "scan.example.org"}]},
        policy,
        tmp_path / "deny.jsonl",
        resolver=resolver,
        clock=lambda: 0.0,
        sleeper=lambda _delay: None,
    )
    assert result["results"][0]["state"] == "denied"
    assert called == []


def test_out_of_scope_host_is_never_resolved(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch)
    called = []

    def resolver(target):
        called.append(target)
        return [ipaddress.ip_address("8.8.8.8")]

    result = run_active(
        {"assets": [{"host": "other.example.org"}]},
        policy,
        tmp_path / "out-of-scope.jsonl",
        resolver=resolver,
    )
    assert result["results"][0]["state"] == "out_of_scope"
    assert called == []


def test_dns_answer_outside_signed_ip_range_is_rejected(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch)
    called = []

    def resolver(_target):
        return [ipaddress.ip_address("1.1.1.1")]

    def probe(*args):
        called.append(args)
        return {"state": "open"}

    result = run_active(
        {"assets": [{"host": "scan.example.org"}]},
        policy,
        tmp_path / "address-rejected.jsonl",
        resolver=resolver,
        probe=probe,
        clock=lambda: 0.0,
        sleeper=lambda _delay: None,
    )
    assert result["results"][0]["state"] == "address_rejected"
    assert called == []


def test_loopback_and_link_local_answers_are_rejected_even_if_in_allowlist(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch, allow_ips=["127.0.0.1"])
    result = run_active(
        {"assets": [{"host": "scan.example.org"}]},
        policy,
        tmp_path / "loopback.jsonl",
        resolver=lambda _target: [ipaddress.ip_address("127.0.0.1")],
    )
    assert result["results"][0]["state"] == "address_rejected"


def test_dns_rebinding_stops_before_tcp_probe(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch)
    calls = []
    answers = [
        [ipaddress.ip_address("8.8.8.8")],
        [ipaddress.ip_address("1.1.1.1")],
    ]

    def resolver(target):
        calls.append(target)
        return answers.pop(0)

    probes = []
    result = run_active(
        {"assets": [{"host": "scan.example.org"}]},
        policy,
        tmp_path / "rebind.jsonl",
        resolver=resolver,
        probe=lambda *args: probes.append(args) or {"state": "open"},
        clock=lambda: 0.0,
        sleeper=lambda _delay: None,
    )
    assert result["results"][0]["state"] == "dns_changed"
    assert probes == []
    assert len(calls) == 2
    assert verify_audit_chain(tmp_path / "rebind.jsonl")[-1]["event"] == "run_completed"


def test_dns_query_budget_stops_additional_probes_and_is_audited(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch, max_dns_queries=1)
    with pytest.raises(ValueError, match="DNS query budget"):
        run_active(
            {"assets": [{"host": "scan.example.org"}]},
            policy,
            tmp_path / "budget.jsonl",
            resolver=lambda _target: [ipaddress.ip_address("8.8.8.8")],
            clock=lambda: 0.0,
            sleeper=lambda _delay: None,
        )
    records = verify_audit_chain(tmp_path / "budget.jsonl")
    assert records[-1]["event"] == "run_failed"


def test_existing_audit_log_is_never_overwritten(monkeypatch, tmp_path):
    policy = verified_policy(monkeypatch)
    audit = tmp_path / "existing.jsonl"
    audit.write_text("keep-me", encoding="utf-8")
    with pytest.raises(FileExistsError):
        run_active({"assets": []}, policy, audit)
    assert audit.read_text(encoding="utf-8") == "keep-me"


def test_rate_limiter_enforces_minimum_spacing():
    now = [0.0]
    sleeps = []

    def clock():
        return now[0]

    def sleeper(delay):
        sleeps.append(delay)
        now[0] += delay

    limiter = RateLimiter(2.0, clock, sleeper)
    limiter.wait()
    limiter.wait()
    limiter.wait()
    assert sleeps == [pytest.approx(0.5), pytest.approx(0.5)]


def test_audit_writer_rejects_reuse(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditWriter(path) as audit:
        audit.write("first")
    with pytest.raises(FileExistsError):
        with AuditWriter(path):
            pass


def test_offline_mode_remains_network_free():
    result = analyze(
        {"assets": [{"host": "example.org", "source": "local-inventory"}]},
        {"allow_hosts": ["example.org"], "deny_hosts": []},
    )
    assert result["network_activity"] is False


def test_rejects_scoped_ipv6_targets():
    with pytest.raises(ValueError, match="bare hostname or IP address"):
        host("fe80::1%eth0")


def test_ipv4_mapped_ipv6_cannot_bypass_special_use_address_filter():
    from surfacescout.cli import _is_forbidden_ip

    assert _is_forbidden_ip(ipaddress.ip_address("::ffff:127.0.0.1")) is True
    assert _is_forbidden_ip(ipaddress.ip_address("::ffff:169.254.1.1")) is True


def test_authorization_must_allow_at_least_one_non_denied_port(monkeypatch):
    with pytest.raises(ValueError, match="at least one non-denied"):
        verified_policy(monkeypatch, allow_ports=[443], deny_ports=[443], tls_ports=[])


def test_output_collision_is_checked_before_active_network_work(monkeypatch, tmp_path):
    import surfacescout.cli as cli

    inventory = tmp_path / "inventory.json"
    inventory.write_text(
        json.dumps({"assets": [{"host": "scan.example.org"}]}),
        encoding="utf-8",
    )
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setattr(
        "sys.argv",
        [
            "surface-scout",
            "--active",
            "--inventory",
            str(inventory),
            "--authorization",
            str(tmp_path / "authorization.json"),
            "--audit-log",
            str(audit),
            "--out",
            str(inventory),
        ],
    )
    monkeypatch.setattr(
        cli,
        "run_active",
        lambda *args, **kwargs: pytest.fail("active assessment started before output-path validation"),
    )
    assert cli.main() == 2
    assert json.loads(inventory.read_text(encoding="utf-8"))["assets"][0]["host"] == "scan.example.org"
    assert not audit.exists()


def test_output_path_may_not_overwrite_audit_log():
    from argparse import Namespace
    from surfacescout.cli import _validate_output_path

    args = Namespace(
        inventory="inventory.json",
        scope=None,
        authorization="authorization.json",
        audit_log="audit.jsonl",
        out="audit.jsonl",
    )
    with pytest.raises(ValueError, match="must not overwrite"):
        _validate_output_path(args)


def test_existing_output_file_is_rejected_before_active_assessment(monkeypatch, tmp_path):
    import surfacescout.cli as cli

    inventory = tmp_path / "inventory.json"
    inventory.write_text(json.dumps({"assets": [{"host": "scan.example.org"}]}), encoding="utf-8")
    output = tmp_path / "existing-report.json"
    output.write_text("keep", encoding="utf-8")
    audit = tmp_path / "audit.jsonl"
    monkeypatch.setattr(
        "sys.argv",
        [
            "surface-scout", "--active",
            "--inventory", str(inventory),
            "--authorization", str(tmp_path / "authorization.json"),
            "--audit-log", str(audit),
            "--out", str(output),
        ],
    )
    monkeypatch.setattr(
        cli, "run_active",
        lambda *args, **kwargs: pytest.fail("active assessment started before output preflight"),
    )
    assert cli.main() == 2
    assert output.read_text(encoding="utf-8") == "keep"
    assert not audit.exists()


def test_private_output_is_mode_0600_and_never_overwrites(tmp_path):
    import stat
    from surfacescout.cli import _write_private_output

    path = tmp_path / "private-report.json"
    _write_private_output(path, '{"ok": true}\n')
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(FileExistsError):
        _write_private_output(path, '{"changed": true}\n')
    assert path.read_text(encoding="utf-8") == '{"ok": true}\n'


def test_signed_manifest_rejects_unknown_fields_even_when_signed(monkeypatch):
    manifest = make_signed_manifest(monkeypatch, deny_cdir=["8.8.4.0/24"])
    with pytest.raises(ValueError, match="unsupported fields"):
        verify_authorization(manifest)
