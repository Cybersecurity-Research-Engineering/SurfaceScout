from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

MAX_BYTES = 1_000_000
MAX_AUTH_BYTES = 128_000
MAX_HOSTS = 32
MAX_PORTS = 16
MAX_ADDRESSES_PER_HOST = 8
MAX_PROBES_HARD = 256
MAX_DNS_QUERIES_HARD = 512
MAX_AUTH_LIFETIME = timedelta(hours=24)
MAX_RUNTIME_HARD = 120.0
MAX_RATE_HARD = 2.0
MAX_CONNECT_TIMEOUT_HARD = 3.0
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def canonical_json(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"value cannot be canonically encoded: {exc}") from exc


def reject_json_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON numeric constant: {token}")


def load(path: str | Path, max_bytes: int = MAX_BYTES) -> dict[str, Any]:
    raw = Path(path).read_bytes()
    if len(raw) > max_bytes:
        raise ValueError(f"{path}: exceeds {max_bytes} bytes")

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out

    value = json.loads(
        raw.decode("utf-8", "strict"),
        object_pairs_hook=pairs,
        parse_constant=reject_json_constant,
    )
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value


def host(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("host must be non-empty text without surrounding whitespace")
    if "://" in value or any(char in value for char in "/\\?#@[]%"):
        raise ValueError(f"expected a bare hostname or IP address, not a URL: {value}")

    try:
        return ipaddress.ip_address(value).compressed.lower()
    except ValueError:
        pass

    trailing_dots = len(value) - len(value.rstrip("."))
    if trailing_dots > 1:
        raise ValueError("hostname may contain at most one trailing root dot")
    name = value[:-1] if trailing_dots == 1 else value
    if ":" in name:
        raise ValueError(f"invalid hostname or IP address: {value}")
    try:
        name = name.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"invalid internationalized hostname: {value}") from exc
    if len(name) > 253 or not name:
        raise ValueError(f"invalid hostname: {value}")
    labels = name.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        raise ValueError(f"invalid hostname: {value}")
    return name


def analyze(inventory: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    assets, allow, deny = inventory.get("assets"), scope.get("allow_hosts"), scope.get("deny_hosts", [])
    if not isinstance(assets, list) or not isinstance(allow, list) or not isinstance(deny, list):
        raise ValueError("assets and allow_hosts/deny_hosts must be arrays")
    allowed, denied = {host(x) for x in allow}, {host(x) for x in deny}
    if not allowed:
        raise ValueError("allow_hosts must not be empty")
    result = []
    for index, item in enumerate(assets):
        if not isinstance(item, dict) or not isinstance(item.get("host"), str):
            raise ValueError(f"assets[{index}] requires host")
        source = item.get("source", "unspecified")
        if not isinstance(source, str):
            raise ValueError(f"assets[{index}].source must be text")
        normalized = host(item["host"])
        in_scope = normalized in allowed and normalized not in denied
        result.append({
            "host": normalized,
            "in_scope": in_scope,
            "decision": "allow_exact_match" if in_scope else (
                "deny_exact_match" if normalized in denied else "not_explicitly_allowed"
            ),
            "source": source,
        })
    result.sort(key=lambda item: (item["host"], item["source"], item["decision"]))
    return {
        "schema_version": "1.0",
        "mode": "offline_inventory_only",
        "network_activity": False,
        "assets": result,
    }


def _parse_timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ValueError(f"authorization.{field} must be an ISO 8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"authorization.{field} is not a valid ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError(f"authorization.{field} must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def _unique_hosts(value: Any, field: str, *, required: bool = False) -> list[str]:
    if not isinstance(value, list) or (required and not value):
        raise ValueError(f"authorization.{field} must be a non-empty array" if required else f"authorization.{field} must be an array")
    if len(value) > MAX_HOSTS:
        raise ValueError(f"authorization.{field} exceeds {MAX_HOSTS} entries")
    normalized = [host(item) for item in value]
    if len(set(normalized)) != len(normalized):
        raise ValueError(f"authorization.{field} contains duplicates")
    return normalized


def _unique_ips(value: Any, field: str) -> set[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    if not isinstance(value, list) or len(value) > 128:
        raise ValueError(f"authorization.{field} must be an array of at most 128 IP addresses")
    if any(not isinstance(item, str) or not item for item in value):
        raise ValueError(f"authorization.{field} must contain IP address strings")
    try:
        parsed = {ipaddress.ip_address(item) for item in value}
    except (ValueError, TypeError) as exc:
        raise ValueError(f"authorization.{field} contains an invalid IP address") from exc
    if len(parsed) != len(value):
        raise ValueError(f"authorization.{field} contains duplicates")
    return parsed


def _unique_networks(
    value: Any, field: str, *, restrict_breadth: bool = False
) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    if not isinstance(value, list) or len(value) > 64:
        raise ValueError(f"authorization.{field} must be an array of at most 64 CIDR networks")
    if any(not isinstance(item, str) or not item for item in value):
        raise ValueError(f"authorization.{field} must contain CIDR strings")
    try:
        parsed = [ipaddress.ip_network(item, strict=True) for item in value]
    except (ValueError, TypeError) as exc:
        raise ValueError(f"authorization.{field} contains an invalid CIDR network") from exc
    if restrict_breadth and any(
        (network.version == 4 and network.prefixlen < 24)
        or (network.version == 6 and network.prefixlen < 64)
        for network in parsed
    ):
        raise ValueError(f"authorization.{field} networks must be /24 or narrower for IPv4 and /64 or narrower for IPv6")
    if len(set(parsed)) != len(parsed):
        raise ValueError(f"authorization.{field} contains duplicates")
    return parsed


def _unique_ports(value: Any, field: str, *, required: bool = False) -> list[int]:
    if not isinstance(value, list) or (required and not value):
        raise ValueError(f"authorization.{field} must be a non-empty array" if required else f"authorization.{field} must be an array")
    if len(value) > MAX_PORTS:
        raise ValueError(f"authorization.{field} exceeds {MAX_PORTS} entries")
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in value):
        raise ValueError(f"authorization.{field} must contain TCP port integers from 1 to 65535")
    if len(set(value)) != len(value):
        raise ValueError(f"authorization.{field} contains duplicates")
    return sorted(value)


def _bounded_number(value: Any, field: str, low: float, high: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"authorization.{field} must be a number")
    numeric = float(value)
    if numeric != numeric or numeric in (float("inf"), float("-inf")) or not low <= numeric <= high:
        raise ValueError(f"authorization.{field} must be between {low} and {high}")
    return numeric


def verify_authorization(
    manifest: dict[str, Any],
    public_key_b64: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify the detached Ed25519 signature and enforce the signed scope."""
    if not isinstance(manifest, dict):
        raise ValueError("authorization manifest must be a JSON object")
    allowed_fields = {
        "schema_version", "authorization_id", "authorized_subject", "purpose",
        "issued_at", "not_before", "expires_at", "allow_hosts", "deny_hosts",
        "allow_ips", "deny_ips", "allow_cidrs", "deny_cidrs", "allow_ports",
        "deny_ports", "tls_ports", "max_probes", "max_dns_queries",
        "rate_limit_per_second", "connect_timeout_seconds", "max_runtime_seconds",
        "signature",
    }
    unknown_fields = set(manifest) - allowed_fields
    if unknown_fields:
        raise ValueError(
            "authorization manifest contains unsupported fields: "
            + ", ".join(sorted(str(field) for field in unknown_fields))
        )
    signature_text = manifest.get("signature")
    if not isinstance(signature_text, str) or not signature_text:
        raise ValueError("authorization manifest requires an Ed25519 signature")
    if public_key_b64 is None:
        public_key_b64 = os.environ.get("SURFACESCOUT_AUTH_PUBLIC_KEY")
    if not isinstance(public_key_b64, str) or not public_key_b64:
        raise ValueError("trusted public key is missing; set SURFACESCOUT_AUTH_PUBLIC_KEY")
    try:
        public_key_raw = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_text, validate=True)
        if len(public_key_raw) != 32 or len(signature) != 64:
            raise ValueError("Ed25519 public key or signature has an invalid length")
        public_key = Ed25519PublicKey.from_public_bytes(public_key_raw)
        payload = {key: value for key, value in manifest.items() if key != "signature"}
        public_key.verify(signature, canonical_json(payload))
    except Exception as exc:
        raise ValueError("authorization signature verification failed") from exc

    if manifest.get("schema_version") != "1.0":
        raise ValueError("unsupported authorization schema_version")
    authorization_id = manifest.get("authorization_id")
    subject = manifest.get("authorized_subject")
    purpose = manifest.get("purpose")
    if not all(isinstance(value, str) and value.strip() for value in (authorization_id, subject, purpose)):
        raise ValueError("authorization_id, authorized_subject and purpose are required")

    issued_at = _parse_timestamp(manifest.get("issued_at"), "issued_at")
    not_before = _parse_timestamp(manifest.get("not_before"), "not_before")
    expires_at = _parse_timestamp(manifest.get("expires_at"), "expires_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    skew = timedelta(seconds=60)
    if issued_at > current + skew or not_before > current + skew:
        raise ValueError("authorization is not yet valid")
    if expires_at <= current:
        raise ValueError("authorization has expired")
    if expires_at <= issued_at or not_before < issued_at or not_before >= expires_at:
        raise ValueError("authorization timestamps are inconsistent")
    if expires_at - issued_at > MAX_AUTH_LIFETIME:
        raise ValueError("authorization lifetime exceeds the 24-hour hard limit")

    allow_hosts = _unique_hosts(manifest.get("allow_hosts"), "allow_hosts", required=True)
    deny_hosts = _unique_hosts(manifest.get("deny_hosts", []), "deny_hosts")
    allow_ips = _unique_ips(manifest.get("allow_ips", []), "allow_ips")
    deny_ips = _unique_ips(manifest.get("deny_ips", []), "deny_ips")
    allow_cidrs = _unique_networks(
        manifest.get("allow_cidrs", []), "allow_cidrs", restrict_breadth=True
    )
    deny_cidrs = _unique_networks(manifest.get("deny_cidrs", []), "deny_cidrs")
    if not allow_ips and not allow_cidrs:
        raise ValueError("authorization requires explicit allow_ips or allow_cidrs")
    allow_ports = _unique_ports(manifest.get("allow_ports"), "allow_ports", required=True)
    deny_ports = _unique_ports(manifest.get("deny_ports", []), "deny_ports")
    tls_ports = _unique_ports(manifest.get("tls_ports", []), "tls_ports")
    effective_ports = set(allow_ports) - set(deny_ports)
    if not effective_ports:
        raise ValueError("authorization must allow at least one non-denied TCP port")
    if set(tls_ports) - effective_ports:
        raise ValueError("tls_ports must be a subset of non-denied allow_ports")

    max_probes = manifest.get("max_probes")
    max_dns_queries = manifest.get("max_dns_queries")
    if isinstance(max_probes, bool) or not isinstance(max_probes, int) or not 1 <= max_probes <= MAX_PROBES_HARD:
        raise ValueError(f"authorization.max_probes must be between 1 and {MAX_PROBES_HARD}")
    if isinstance(max_dns_queries, bool) or not isinstance(max_dns_queries, int) or not 1 <= max_dns_queries <= MAX_DNS_QUERIES_HARD:
        raise ValueError(f"authorization.max_dns_queries must be between 1 and {MAX_DNS_QUERIES_HARD}")
    rate = _bounded_number(manifest.get("rate_limit_per_second"), "rate_limit_per_second", 0.1, MAX_RATE_HARD)
    timeout = _bounded_number(manifest.get("connect_timeout_seconds"), "connect_timeout_seconds", 0.5, MAX_CONNECT_TIMEOUT_HARD)
    runtime = _bounded_number(manifest.get("max_runtime_seconds"), "max_runtime_seconds", 1.0, MAX_RUNTIME_HARD)

    return {
        "authorization_id": authorization_id,
        "authorized_subject": subject,
        "purpose": purpose,
        "issued_at": issued_at,
        "not_before": not_before,
        "expires_at": expires_at,
        "allow_hosts": set(allow_hosts),
        "deny_hosts": set(deny_hosts),
        "allow_ips": allow_ips,
        "deny_ips": deny_ips,
        "allow_cidrs": allow_cidrs,
        "deny_cidrs": deny_cidrs,
        "allow_ports": allow_ports,
        "deny_ports": set(deny_ports),
        "ports": [port for port in allow_ports if port not in deny_ports],
        "tls_ports": set(tls_ports),
        "max_probes": max_probes,
        "max_dns_queries": max_dns_queries,
        "rate_limit_per_second": rate,
        "connect_timeout_seconds": timeout,
        "max_runtime_seconds": runtime,
        "scope_hash": hashlib.sha256(canonical_json(payload)).hexdigest(),
    }


def _is_forbidden_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return _is_forbidden_ip(address.ipv4_mapped)
    return (
        address.is_unspecified
        or address.is_multicast
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
    )


def _ip_allowed(address: ipaddress.IPv4Address | ipaddress.IPv6Address, policy: dict[str, Any]) -> bool:
    if _is_forbidden_ip(address) or address in policy["deny_ips"]:
        return False
    if any(address.version == net.version and address in net for net in policy["deny_cidrs"]):
        return False
    if address in policy["allow_ips"]:
        return True
    return any(address.version == net.version and address in net for net in policy["allow_cidrs"])


def resolve_addresses(target: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        literal = ipaddress.ip_address(target)
        return [literal]
    except ValueError:
        pass
    try:
        records = socket.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed: {type(exc).__name__}") from exc
    addresses = set()
    for record in records:
        raw = record[4][0].split("%", 1)[0]
        try:
            addresses.add(ipaddress.ip_address(raw))
        except ValueError:
            continue
    if not addresses:
        raise ValueError("DNS returned no usable A or AAAA addresses")
    if len(addresses) > MAX_ADDRESSES_PER_HOST:
        raise ValueError(f"DNS returned more than {MAX_ADDRESSES_PER_HOST} addresses")
    return sorted(addresses, key=lambda item: (item.version, int(item)))


def _certificate_summary(der: bytes) -> dict[str, Any]:
    certificate = x509.load_der_x509_certificate(der)
    result: dict[str, Any] = {
        "sha256": hashlib.sha256(der).hexdigest(),
        "subject": certificate.subject.rfc4514_string(),
        "issuer": certificate.issuer.rfc4514_string(),
        "not_before": certificate.not_valid_before_utc.isoformat(),
        "not_after": certificate.not_valid_after_utc.isoformat(),
    }
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        result["dns_names"] = sorted(san.get_values_for_type(x509.DNSName))
        result["ip_addresses"] = sorted(str(value) for value in san.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        result["dns_names"] = []
        result["ip_addresses"] = []
    return result


def probe_tcp(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    port: int,
    hostname: str,
    use_tls: bool,
    timeout: float,
) -> dict[str, Any]:
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        destination = (str(address), port, 0, 0) if address.version == 6 else (str(address), port)
        sock.connect(destination)
        result: dict[str, Any] = {"state": "open"}
        if not use_tls:
            return result
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            server_name = None if _is_ip_literal(hostname) else hostname
            with context.wrap_socket(sock, server_hostname=server_name) as tls_sock:
                sock = None
                certificate_der = tls_sock.getpeercert(binary_form=True)
                if not certificate_der:
                    result["tls"] = {"state": "no_peer_certificate"}
                else:
                    result["tls"] = {"state": "handshake_complete", **_certificate_summary(certificate_der)}
        except (OSError, ssl.SSLError, ValueError) as exc:
            result["tls"] = {"state": "handshake_failed", "error": type(exc).__name__}
        return result
    except ConnectionRefusedError:
        return {"state": "closed"}
    except (socket.timeout, TimeoutError):
        return {"state": "timeout"}
    except OSError as exc:
        return {"state": "error", "error": type(exc).__name__}
    finally:
        if sock is not None:
            sock.close()


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


class AuditWriter:
    """Create a new private JSONL audit file with a SHA-256 hash chain."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._stream = None
        self._sequence = 0
        self._previous_hash = "0" * 64

    def __enter__(self):
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        fd = os.open(self.path, flags, 0o600)
        self._stream = os.fdopen(fd, "w", encoding="utf-8", newline="\n")
        return self

    def write(self, event_type: str, **fields: Any) -> str:
        if self._stream is None:
            raise RuntimeError("audit writer is not open")
        self._sequence += 1
        event = {
            "sequence": self._sequence,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            "previous_hash": self._previous_hash,
            **fields,
        }
        event_hash = hashlib.sha256(canonical_json(event)).hexdigest()
        record = {**event, "event_hash": event_hash}
        self._stream.write(canonical_json(record).decode("utf-8") + "\n")
        self._stream.flush()
        os.fsync(self._stream.fileno())
        self._previous_hash = event_hash
        return event_hash

    def __exit__(self, exc_type, exc, tb):
        if self._stream is not None:
            if exc_type is not None:
                try:
                    self.write("run_failed", error=exc_type.__name__)
                except OSError:
                    pass
            self._stream.close()
            self._stream = None


class RateLimiter:
    def __init__(self, rate_per_second: float, clock: Callable[[], float], sleeper: Callable[[float], None]):
        self.interval = 1.0 / rate_per_second
        self.clock = clock
        self.sleeper = sleeper
        self.next_allowed = clock()

    def wait(self) -> None:
        now = self.clock()
        delay = self.next_allowed - now
        if delay > 0:
            self.sleeper(delay)
        self.next_allowed = max(self.next_allowed, self.clock()) + self.interval


def run_active(
    inventory: dict[str, Any],
    policy: dict[str, Any],
    audit_path: str | Path,
    *,
    resolver: Callable[[str], list[ipaddress.IPv4Address | ipaddress.IPv6Address]] = resolve_addresses,
    probe: Callable[[Any, int, str, bool, float], dict[str, Any]] = probe_tcp,
    clock: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    assets = inventory.get("assets")
    if not isinstance(assets, list):
        raise ValueError("inventory.assets must be an array")
    selected: list[tuple[str, str]] = []
    seen_hosts: set[str] = set()
    for index, item in enumerate(assets):
        if not isinstance(item, dict) or not isinstance(item.get("host"), str):
            raise ValueError(f"assets[{index}] requires host")
        normalized = host(item["host"])
        if normalized in seen_hosts:
            raise ValueError(f"inventory contains duplicate target host: {normalized}")
        seen_hosts.add(normalized)
        source = item.get("source", "unspecified")
        if not isinstance(source, str):
            raise ValueError(f"assets[{index}].source must be text")
        selected.append((normalized, source))

    if datetime.now(timezone.utc) >= policy["expires_at"]:
        raise ValueError("authorization expired before assessment began")

    with AuditWriter(audit_path) as audit:
        audit.write(
            "run_started",
            authorization_id=policy["authorization_id"],
            authorized_subject=policy["authorized_subject"],
            purpose=policy["purpose"],
            scope_hash=policy["scope_hash"],
        )
        in_scope = []
        results = []
        for target, source in selected:
            if target in policy["deny_hosts"]:
                audit.write("host_denied", host=target, reason="explicit_deny")
                results.append({"host": target, "source": source, "state": "denied", "reason": "explicit_deny"})
            elif target not in policy["allow_hosts"]:
                audit.write("host_out_of_scope", host=target, reason="not_exactly_allowlisted")
                results.append({"host": target, "source": source, "state": "out_of_scope"})
            else:
                in_scope.append((target, source))

        if len(in_scope) > MAX_HOSTS:
            raise ValueError(f"inventory contains more than {MAX_HOSTS} authorized hosts")
        limiter = RateLimiter(policy["rate_limit_per_second"], clock, sleeper)
        started = clock()
        dns_queries = 0
        probe_count = 0

        for target, source in in_scope:
            if datetime.now(timezone.utc) >= policy["expires_at"]:
                raise ValueError("authorization expired during assessment")
            if clock() - started > policy["max_runtime_seconds"]:
                raise ValueError("authorization runtime budget exceeded")
            if dns_queries >= policy["max_dns_queries"]:
                raise ValueError("authorization DNS query budget exceeded")
            limiter.wait()
            dns_queries += 1
            try:
                initial = resolver(target)
            except ValueError as exc:
                audit.write("dns_failed", host=target, reason=str(exc))
                results.append({"host": target, "source": source, "state": "dns_failed", "reason": str(exc)})
                continue
            initial = sorted(set(initial), key=lambda item: (item.version, int(item)))
            if not initial:
                audit.write("dns_failed", host=target, reason="no_addresses")
                results.append({"host": target, "source": source, "state": "dns_failed"})
                continue
            if any(not _ip_allowed(address, policy) for address in initial):
                audit.write(
                    "dns_rejected",
                    host=target,
                    addresses=[str(address) for address in initial],
                    reason="resolved_address_outside_signed_allow_networks_or_denied",
                )
                results.append({
                    "host": target,
                    "source": source,
                    "state": "address_rejected",
                    "addresses": [str(address) for address in initial],
                })
                continue
            audit.write("dns_resolved", host=target, addresses=[str(address) for address in initial])
            ports = policy["ports"]
            planned = len(initial) * len(ports)
            if probe_count + planned > policy["max_probes"]:
                raise ValueError("authorization TCP probe budget would be exceeded")
            host_results = []
            dns_changed = False
            for address in initial:
                for port in ports:
                    if datetime.now(timezone.utc) >= policy["expires_at"]:
                        raise ValueError("authorization expired during assessment")
                    if clock() - started > policy["max_runtime_seconds"]:
                        raise ValueError("authorization runtime budget exceeded")
                    if dns_queries >= policy["max_dns_queries"]:
                        raise ValueError("authorization DNS query budget exceeded")
                    limiter.wait()
                    dns_queries += 1
                    try:
                        current = sorted(set(resolver(target)), key=lambda item: (item.version, int(item)))
                    except ValueError as exc:
                        audit.write("dns_revalidation_failed", host=target, port=port, reason=str(exc))
                        host_results.append({
                            "address": str(address), "port": port,
                            "state": "dns_revalidation_failed", "reason": str(exc),
                        })
                        dns_changed = True
                        break
                    if current != initial or any(not _ip_allowed(item, policy) for item in current):
                        audit.write(
                            "dns_revalidation_rejected",
                            host=target,
                            port=port,
                            original_addresses=[str(item) for item in initial],
                            current_addresses=[str(item) for item in current],
                            reason="dns_answer_changed_or_left_signed_network_scope",
                        )
                        host_results.append({
                            "address": str(address), "port": port,
                            "state": "dns_changed_or_out_of_scope",
                        })
                        dns_changed = True
                        break
                    limiter.wait()
                    if clock() - started > policy["max_runtime_seconds"]:
                        raise ValueError("authorization runtime budget exceeded")
                    probe_count += 1
                    use_tls = port in policy["tls_ports"]
                    observation = probe(
                        address,
                        port,
                        target,
                        use_tls,
                        policy["connect_timeout_seconds"],
                    )
                    if not isinstance(observation, dict) or observation.get("state") not in {
                        "open", "closed", "timeout", "error"
                    }:
                        observation = {"state": "error", "error": "invalid_probe_result"}
                    entry = {"address": str(address), "port": port, **observation}
                    host_results.append(entry)
                    audit.write(
                        "tcp_probe_result",
                        host=target,
                        address=str(address),
                        port=port,
                        tls_requested=use_tls,
                        observation=observation,
                    )
                if dns_changed:
                    break
            results.append({
                "host": target,
                "source": source,
                "state": "dns_changed" if dns_changed else "assessed",
                "addresses": [str(item) for item in initial],
                "services": host_results,
            })

        audit.write(
            "run_completed",
            authorized_hosts=len(in_scope),
            dns_queries=dns_queries,
            tcp_probes=probe_count,
            results=len(results),
        )

    results.sort(key=lambda item: item["host"])
    return {
        "schema_version": "1.0",
        "mode": "active_authorized_dns_and_tcp_assessment",
        "network_activity": True,
        "authorization_id": policy["authorization_id"],
        "scope_hash": policy["scope_hash"],
        "summary": {
            "authorized_hosts": len(in_scope),
            "dns_queries": dns_queries,
            "tcp_probes": probe_count,
        },
        "results": results,
        "limitations": [
            "Only signed exact-host and signed IP/CIDR scope is used; deny entries take precedence.",
            "DNS answers are re-resolved before every TCP probe and must remain identical and in signed address scope.",
            "TCP assessment sends no application data. TLS ports receive a TLS handshake only; no HTTP or exploit payloads are sent.",
            "A closed, timeout, or error result is not proof that a service is absent or safe.",
            "DNS resolution uses the operating system resolver; its internal retry behavior is outside this process's DNS query counter.",
        ],
    }


def _validate_output_path(args: argparse.Namespace) -> None:
    if not args.out:
        return
    paths = [Path(args.inventory).resolve()]
    if args.scope:
        paths.append(Path(args.scope).resolve())
    if args.authorization:
        paths.append(Path(args.authorization).resolve())
    if args.audit_log:
        paths.append(Path(args.audit_log).resolve())
    if Path(args.out).resolve() in paths:
        raise ValueError("--out must not overwrite an input file or the audit log")


def _write_private_output(path: str | Path, output: str) -> None:
    """Create a new private report file; never follow links or overwrite existing files."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            fd = -1
            stream.write(output)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        if fd >= 0:
            os.close(fd)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--scope", help="offline exact-host allow/deny scope JSON")
    parser.add_argument("--authorization", help="Ed25519-signed active authorization manifest")
    parser.add_argument("--active", action="store_true", help="perform bounded, signed-scope DNS/TCP assessment")
    parser.add_argument("--audit-log", help="new JSONL audit log path (required in active mode)")
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        _validate_output_path(args)
        if args.out and Path(args.out).exists():
            raise ValueError("--out must be a new file; existing report paths are never overwritten")
        inventory = load(args.inventory)
        if args.active:
            if args.scope:
                raise ValueError("--scope is not accepted in active mode; the signed manifest defines scope")
            if not args.authorization or not args.audit_log:
                raise ValueError("active mode requires --authorization and --audit-log")
            manifest = load(args.authorization, MAX_AUTH_BYTES)
            policy = verify_authorization(manifest)
            result = run_active(inventory, policy, args.audit_log)
        else:
            if not args.scope:
                raise ValueError("offline mode requires --scope")
            if args.authorization or args.audit_log:
                raise ValueError("--authorization and --audit-log require --active")
            result = analyze(inventory, load(args.scope))
        output = json.dumps(result, indent=2, sort_keys=True) + "\n"
        if args.out:
            _write_private_output(args.out, output)
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"surface-scout: refused: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
