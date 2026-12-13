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


def test_reject_url_instead_of_bare_host():
    with pytest.raises(ValueError):
        host("https://example.com")

def test_normalizes_idn_and_trailing_dot():
    assert host("BÜCHER.example.") == "xn--bcher-kva.example"

def test_rejects_invalid_dns_label():
    with pytest.raises(ValueError):
        host("-bad.example")

def test_output_is_independent_of_input_order():
    scope = {"allow_hosts": ["a.example", "b.example"]}
    left = analyze({"assets": [{"host": "b.example"}, {"host": "a.example"}]}, scope)
    right = analyze({"assets": [{"host": "a.example"}, {"host": "b.example"}]}, scope)
    assert left == right
