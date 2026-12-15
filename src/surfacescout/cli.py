from __future__ import annotations
import argparse, json, re, sys
from pathlib import Path

MAX_BYTES = 1_000_000
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")

def load(path: str) -> dict:
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError(f"{path}: exceeds {MAX_BYTES} bytes")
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
        parse_constant=lambda token: (_ for _ in ()).throw(ValueError(f"invalid number: {token}")),
    )
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected JSON object")
    return value

def host(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("host must be non-empty text without surrounding whitespace")
    if "://" in value or any(char in value for char in "/\\?#@"):
        raise ValueError(f"expected a bare hostname, not a URL: {value}")
    trailing_dots = len(value) - len(value.rstrip("."))
    if trailing_dots > 1:
        raise ValueError("hostname may contain at most one trailing root dot")
    name = value[:-1] if trailing_dots == 1 else value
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

def analyze(inventory: dict, scope: dict) -> dict:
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
    return {"schema_version": "1.0", "mode": "offline_inventory_only", "network_activity": False, "assets": result}

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--scope", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    try:
        output = json.dumps(analyze(load(args.inventory), load(args.scope)), indent=2, sort_keys=True) + "\n"
        if args.out:
            Path(args.out).write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        return 0
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"surface-scout: refused: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
