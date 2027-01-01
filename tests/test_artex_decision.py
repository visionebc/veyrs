"""The ARTEX decision rule, in isolation (no database, no network).

`decide()` must answer one question correctly: can a WAF signature block this
finding at the request layer, or must the backend code be fixed? A wrong "yes"
ships a customer a signature that cannot help; a wrong "no" withholds the
stop-gap that buys them time. Both the CWE path and the vulnclass-substring
path are exercised, plus the FORGE title-length floor.
"""
from __future__ import annotations

from veyrs.services.artex_decision import ArtexDecision, decide
from veyrs.services.importers.base import ScanRecord


def _rec(vulnclass, cwe=None, title="Example finding", **kw):
    return ScanRecord(title=title, cwe=cwe,
                      evidence={"artex": {"vulnclass": vulnclass}}, **kw)


def test_sqli_is_waf_addressable_and_gets_a_signature_request():
    r = _rec("SQL Injection", cwe="CWE-89", title="SQLi in /login",
             description="union-based sqli", solution="use parameterised queries",
             unique_id="artex-1", hostname="app.example.com", path="/login")
    d = decide(r)
    assert isinstance(d, ArtexDecision)
    assert d.waf_addressable is True
    assert d.signature_request is not None
    sr = d.signature_request
    assert 4 <= len(sr["title"]) <= 300
    assert sr["source_ref"] == "artex-1"
    assert sr["cves"] == []
    assert sr["evidence"]  # falls back to summary when no raw evidence
    assert "sql" in d.customer_message.lower()
    assert "WAF" in d.customer_message
    assert "parameterised" in d.customer_message
    assert "/login" in d.customer_message


def test_business_logic_flaw_is_not_waf_addressable():
    r = _rec("Business Logic - IDOR", cwe="CWE-639",
             description="horizontal privilege escalation",
             solution="enforce object-level authorization")
    d = decide(r)
    assert d.waf_addressable is False
    assert d.signature_request is None
    assert "WAF" not in d.customer_message
    assert "backend" in d.customer_message.lower()


def test_detection_by_vulnclass_substring_without_cwe():
    assert decide(_rec("Reflected XSS")).waf_addressable is True
    assert decide(_rec("Server-Side Request Forgery")).waf_addressable is True
    assert decide(_rec("Command Injection")).waf_addressable is True
    assert decide(_rec("Weak TLS configuration")).waf_addressable is False


def test_detection_by_cwe_number_without_vulnclass():
    assert decide(_rec(None, cwe="CWE-22")).waf_addressable is True     # path traversal
    assert decide(_rec(None, cwe="CWE-918")).waf_addressable is True    # ssrf
    assert decide(_rec(None, cwe="CWE-611")).waf_addressable is True    # xxe
    assert decide(_rec(None, cwe="CWE-200")).waf_addressable is False   # info disclosure


def test_short_title_is_padded_to_the_forge_minimum():
    r = _rec("XSS", cwe="CWE-79", title="RCE")   # 'RCE' is 3 chars, below FORGE's 4
    sr = decide(r).signature_request
    assert sr is not None and len(sr["title"]) >= 4
