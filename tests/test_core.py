import pytest
from surfacescout.cli import analyze, host

def test_exact_scope_and_deny_precedence():
    r=analyze({"assets":[{"host":"a.example"},{"host":"b.example"},{"host":"sub.a.example"}]},{"allow_hosts":["a.example","b.example"],"deny_hosts":["b.example"]})
    assert [x["in_scope"] for x in r["assets"]] == [True,False,False]
    assert r["network_activity"] is False

def test_reject_url_with_path():
    with pytest.raises(ValueError): host("https://example.com/admin")

def test_reject_empty_allowlist():
    with pytest.raises(ValueError): analyze({"assets":[]},{"allow_hosts":[]})
