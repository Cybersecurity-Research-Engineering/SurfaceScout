from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 1_000_000

def load(path: str) -> dict:
    raw = Path(path).read_bytes()
    if len(raw) > MAX_BYTES: raise ValueError(f"{path}: exceeds {MAX_BYTES} bytes")
    def pairs(items):
        out = {}
        for k, v in items:
            if k in out: raise ValueError(f"duplicate JSON key: {k}")
            out[k] = v
        return out
    value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=pairs, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(f"invalid number: {x}")))
    if not isinstance(value, dict): raise ValueError(f"{path}: expected JSON object")
    return value

def host(value: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip(): raise ValueError("host must be non-empty text without surrounding whitespace")
    candidate = value if "://" in value else "//" + value
    parsed = urlsplit(candidate)
    if parsed.username or parsed.password or parsed.port or parsed.path not in ("", "/") or parsed.query or parsed.fragment: raise ValueError(f"not a bare hostname: {value}")
    name = (parsed.hostname or "").rstrip(".").lower()
    if not name or len(name) > 253 or any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") for label in name.split(".")): raise ValueError(f"invalid hostname: {value}")
    if any(not all(c.isalnum() or c == "-" for c in label) for label in name.split(".")): raise ValueError(f"invalid hostname: {value}")
    return name

def analyze(inventory: dict, scope: dict) -> dict:
    assets, allow, deny = inventory.get("assets"), scope.get("allow_hosts"), scope.get("deny_hosts", [])
    if not isinstance(assets, list) or not isinstance(allow, list) or not isinstance(deny, list): raise ValueError("assets and allow_hosts/deny_hosts must be arrays")
    allowed, denied = {host(x) for x in allow}, {host(x) for x in deny}
    if not allowed: raise ValueError("allow_hosts must not be empty")
    result=[]
    for i, item in enumerate(assets):
        if not isinstance(item, dict) or not isinstance(item.get("host"), str): raise ValueError(f"assets[{i}] requires host")
        h=host(item["host"]); in_scope=h in allowed and h not in denied
        result.append({"host":h,"in_scope":in_scope,"decision":"allow_exact_match" if in_scope else ("deny_exact_match" if h in denied else "not_explicitly_allowed"),"source":item.get("source","unspecified")})
    return {"schema_version":"1.0","mode":"offline_inventory_only","network_activity":False,"assets":sorted(result,key=lambda x:x["host"])}

def main() -> int:
    p=argparse.ArgumentParser(description=__doc__); p.add_argument("--inventory",required=True); p.add_argument("--scope",required=True); p.add_argument("--out"); a=p.parse_args()
    try:
        out=json.dumps(analyze(load(a.inventory),load(a.scope)),indent=2,sort_keys=True)+"\\n"
        if a.out: Path(a.out).write_text(out,encoding="utf-8")
        else: print(out,end="")
        return 0
    except (OSError,ValueError,json.JSONDecodeError) as e: print(f"surface-scout: refused: {e}",file=sys.stderr); return 2
if __name__ == "__main__": raise SystemExit(main())
