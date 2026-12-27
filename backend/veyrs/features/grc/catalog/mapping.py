"""Cross-framework control mapping, curated by VEYRS.

Each concept groups the controls of different catalogues that ask for the
same security outcome. The table is editorial: it is VEYRS' reading of the
public documents, it is not endorsed by any publisher, and the API labels it
"VEYRS mapping" everywhere it is shown.

Basis (documented per concept in `basis`):

* NIST's own informative references where they exist -- the CSF 2.0 CPRT
  export links Subcategories to SP 800-53 Rev. 5 controls, and NIST publishes
  a CSF-to-ISO/IEC 27001:2022 mapping. Where VEYRS follows them the basis
  says "NIST informative reference".
* Otherwise, the outcome each control requires (identifiers and our own
  descriptions in this package), matched by a VEYRS analyst. Those rows say
  "VEYRS analysis".

MITRE ATT&CK techniques are referenced **by ID only** (`attack`), as
techniques the concept helps prevent or detect. The technique catalogue
itself belongs to the detection module; nothing here reproduces ATT&CK text.

`collectors` names the automatic evidence collectors (grc/evidence.py) whose
measurements are relevant to every control in the concept.
"""
from __future__ import annotations

CONCEPTS: tuple[dict, ...] = (
    {
        "key": "vulnerability-management",
        "title": "Technical vulnerabilities are identified, prioritised and remediated",
        "basis": "NIST informative reference (CSF ID.RA-01 -> SP 800-53 RA-5) and VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.8"], "iso-27002": ["8.8"],
            "nist-csf": ["ID.RA-01", "ID.RA-08", "PR.PS-02"],
            "nist-800-53": ["RA-5", "RA-5(2)", "SI-2"],
            "cis-controls": ["7.1", "7.2", "7.5", "7.6", "7.7"],
            "pci-dss": ["6.3", "6.3.1", "11.3", "11.3.1", "11.3.2"],
            "nis2": ["Art.21(2)(e)"], "dora": ["Art.8", "Art.25"],
            "owasp-asvs": ["V14.2.1"],
        },
        "attack": ["T1190", "T1203", "T1210", "T1068"],
        "collectors": ["vulnerability_scan_coverage", "kev_exposure", "sla_compliance"],
    },
    {
        "key": "patch-management",
        "title": "Security updates are applied within defined deadlines",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.8", "A.8.19"], "iso-27002": ["8.8", "8.19"],
            "nist-csf": ["PR.PS-02"], "nist-800-53": ["SI-2", "SI-2(2)"],
            "cis-controls": ["7.3", "7.4"], "pci-dss": ["6.3.3"],
            "nis2": ["Art.21(2)(e)"],
        },
        "attack": ["T1190", "T1068"],
        "collectors": ["patch_latency", "sla_compliance"],
    },
    {
        "key": "asset-inventory",
        "title": "Hardware and software assets are inventoried and owned",
        "basis": "NIST informative reference (CSF ID.AM -> SP 800-53 CM-8) and VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.9"], "iso-27002": ["5.9"],
            "nist-csf": ["ID.AM-01", "ID.AM-02"], "nist-800-53": ["CM-8"],
            "cis-controls": ["1.1", "1.2", "2.1", "2.4"], "pci-dss": ["6.3.2", "12.5"],
            "nis2": ["Art.21(2)(i)"], "dora": ["Art.8"],
        },
        "attack": [],
        "collectors": ["asset_inventory_quality"],
    },
    {
        "key": "secure-configuration",
        "title": "Systems run hardened, documented configurations",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.9"], "iso-27002": ["8.9"], "nist-csf": ["PR.PS-01"],
            "nist-800-53": ["CM-2", "CM-6", "CM-7"],
            "cis-controls": ["4.1", "4.2", "4.8"], "pci-dss": ["2.2"],
        },
        "attack": ["T1133", "T1078"],
        "collectors": [],
    },
    {
        "key": "multi-factor-authentication",
        "title": "Strong, multi-factor authentication protects access",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.5", "A.5.17"], "iso-27002": ["8.5", "5.17"],
            "nist-csf": ["PR.AA-03"], "nist-800-53": ["IA-2(1)", "IA-2(2)"],
            "cis-controls": ["6.3", "6.4", "6.5"], "pci-dss": ["8.4", "8.5"],
            "nis2": ["Art.21(2)(j)"],
        },
        "attack": ["T1078", "T1110", "T1621"],
        "collectors": ["mfa_policy"],
    },
    {
        "key": "access-review",
        "title": "Access rights are granted, reviewed and revoked deliberately",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.15", "A.5.18", "A.8.2"], "iso-27002": ["5.15", "5.18", "8.2"],
            "nist-csf": ["PR.AA-05"], "nist-800-53": ["AC-2", "AC-6"],
            "cis-controls": ["5.1", "5.3", "6.1", "6.2", "6.8"], "pci-dss": ["7.2", "8.2"],
            "nis2": ["Art.21(2)(i)"],
        },
        "attack": ["T1078", "T1098"],
        "collectors": ["access_review"],
    },
    {
        "key": "logging",
        "title": "Security-relevant activity is logged, protected and reviewed",
        "basis": "NIST informative reference (CSF DE.CM -> SP 800-53 AU) and VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.15"], "iso-27002": ["8.15"], "nist-csf": ["DE.CM-09"],
            "nist-800-53": ["AU-2", "AU-6", "AU-12"],
            "cis-controls": ["8.2", "8.9", "8.11"], "pci-dss": ["10.2", "10.4"],
            "dora": ["Art.10"], "owasp-asvs": ["V7.2.1"],
        },
        "attack": ["T1070", "T1685"],
        "collectors": ["log_collection"],
    },
    {
        "key": "security-monitoring",
        "title": "Networks and systems are monitored to detect attacks",
        "basis": "NIST informative reference (CSF DE.CM-01 -> SP 800-53 SI-4) and VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.16"], "iso-27002": ["8.16"],
            "nist-csf": ["DE.CM-01", "DE.AE-02"], "nist-800-53": ["SI-4"],
            "cis-controls": ["13.1", "13.3"], "pci-dss": ["10.4", "11.5"],
            "dora": ["Art.10"],
        },
        "attack": ["T1021", "T1071", "T1046"],
        "collectors": ["log_collection", "incident_response"],
    },
    {
        "key": "incident-response",
        "title": "Incidents are handled, reported and learned from",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.24", "A.5.26", "A.6.8"], "iso-27002": ["5.24", "5.26", "6.8"],
            "nist-csf": ["RS.MA-01"], "nist-800-53": ["IR-4", "IR-6", "IR-8"],
            "cis-controls": ["17.1", "17.3", "17.4"], "pci-dss": ["12.10"],
            "nis2": ["Art.21(2)(b)", "Art.23"], "dora": ["Art.17", "Art.19"],
            "gdpr": ["Art.33", "Art.34"],
        },
        "attack": [],
        "collectors": ["incident_response"],
    },
    {
        "key": "backup-recovery",
        "title": "Backups exist, are protected and restores are tested",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.13"], "iso-27002": ["8.13"], "nist-csf": ["PR.DS-11"],
            "nist-800-53": ["CP-9", "CP-10"], "cis-controls": ["11.2", "11.3", "11.4", "11.5"],
            "nis2": ["Art.21(2)(c)"], "dora": ["Art.12"],
        },
        "attack": ["T1486", "T1490"],
        "collectors": ["backup_verification"],
    },
    {
        "key": "threat-intelligence",
        "title": "Threat information is collected and acted upon",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.7"], "iso-27002": ["5.7"],
            "nist-csf": ["ID.RA-02", "ID.RA-03"], "nist-800-53": ["PM-16"],
            "dora": ["Art.45"],
        },
        "attack": [],
        "collectors": ["threat_intel_feeds"],
    },
    {
        "key": "risk-assessment",
        "title": "Cyber risk is assessed and drives prioritisation",
        "basis": "VEYRS analysis",
        "members": {
            "nist-csf": ["ID.RA-05"], "nist-800-53": ["RA-3"], "pci-dss": ["12.3"],
            "nis2": ["Art.21(2)(a)"], "dora": ["Art.6"], "gdpr": ["Art.32", "Art.35"],
        },
        "attack": [],
        "collectors": ["risk_register_currency"],
    },
    {
        "key": "risk-treatment",
        "title": "Risk responses are chosen, planned, tracked and accepted formally",
        "basis": "VEYRS analysis",
        "members": {
            "nist-csf": ["ID.RA-06"], "nist-800-53": ["RA-7"], "pci-dss": ["12.3"],
            "dora": ["Art.6"],
        },
        "attack": [],
        "collectors": ["risk_register_currency"],
    },
    {
        "key": "security-testing",
        "title": "Defences are tested, including penetration testing",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.29"], "iso-27002": ["8.29"], "nist-csf": ["ID.IM-02"],
            "nist-800-53": ["CA-8"], "cis-controls": ["16.13", "18.1", "18.2", "18.3"],
            "pci-dss": ["11.4"], "dora": ["Art.24", "Art.25", "Art.26"],
        },
        "attack": [],
        "collectors": [],
    },
    {
        "key": "secure-development",
        "title": "Software is designed, coded and verified securely",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.25", "A.8.28"], "iso-27002": ["8.25", "8.28"],
            "nist-csf": ["PR.PS-06"], "nist-800-53": ["SA-8", "SA-11", "SA-15"],
            "cis-controls": ["16.1", "16.9", "16.12"], "pci-dss": ["6.2"],
            "nis2": ["Art.21(2)(e)"], "owasp-asvs": ["V1.1.1", "V1.1.2"],
        },
        "attack": [],
        "collectors": [],
    },
    {
        "key": "supplier-security",
        "title": "Supplier and ICT third-party risk is managed",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.19", "A.5.21"], "iso-27002": ["5.19", "5.21"],
            "nist-csf": ["GV.SC-01"], "nist-800-53": ["SA-9", "SR-3"],
            "cis-controls": ["15.1", "15.4"], "pci-dss": ["12.8"],
            "nis2": ["Art.21(2)(d)", "Art.21(3)"], "dora": ["Art.28", "Art.30"],
            "gdpr": ["Art.28"],
        },
        "attack": ["T1195"],
        "collectors": [],
    },
    {
        "key": "security-policy",
        "title": "Security policies are approved, published and reviewed",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.1"], "iso-27002": ["5.1"], "nist-csf": ["GV.PO-01", "GV.PO-02"],
            "nist-800-53": ["PM-1"], "pci-dss": ["12.1"], "nis2": ["Art.21(2)(a)"],
            "dora": ["Art.5", "Art.6"],
        },
        "attack": [],
        "collectors": ["policy_currency"],
    },
    {
        "key": "security-awareness",
        "title": "People are trained to recognise and report threats",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.6.3"], "iso-27002": ["6.3"], "nist-csf": ["PR.AT-01", "PR.AT-02"],
            "nist-800-53": ["AT-2", "AT-3"], "cis-controls": ["14.1", "14.9"],
            "pci-dss": ["12.6"], "nis2": ["Art.21(2)(g)"], "dora": ["Art.13"],
        },
        "attack": ["T1566"],
        "collectors": [],
    },
    {
        "key": "cryptography",
        "title": "Data is protected with managed cryptography at rest and in transit",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.24"], "iso-27002": ["8.24"], "nist-csf": ["PR.DS-01", "PR.DS-02"],
            "nist-800-53": ["SC-8", "SC-12", "SC-13"], "cis-controls": ["3.10", "3.11"],
            "pci-dss": ["3.5", "4.2"], "nis2": ["Art.21(2)(h)"], "gdpr": ["Art.32"],
            "owasp-asvs": ["V9.1.1"],
        },
        "attack": ["T1040", "T1557"],
        "collectors": [],
    },
    {
        "key": "change-management",
        "title": "Changes to systems are controlled",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.8.32"], "iso-27002": ["8.32"], "nist-800-53": ["CM-3"],
            "pci-dss": ["6.5"],
        },
        "attack": [],
        "collectors": [],
    },
    {
        "key": "privacy-accountability",
        "title": "Personal data processing is recorded and its protection demonstrable",
        "basis": "VEYRS analysis",
        "members": {
            "iso-27001": ["A.5.34"], "iso-27002": ["5.34"],
            "gdpr": ["Art.5(2)", "Art.24", "Art.25", "Art.30"],
        },
        "attack": [],
        "collectors": [],
    },
)

#: Swiss catalogues (swiss.py) joined to the concepts above -- VEYRS analysis of the
#: outcome each Swiss requirement asks for; there is no official crosswalk.
_SWISS: dict[str, dict[str, list[str]]] = {
    "vulnerability-management": {"ch-si001": ["T4"], "ch-fadp": ["DPO Art.3(2)(f)"]},
    "patch-management": {"ch-si001": ["S2", "A2"], "ch-fadp": ["DPO Art.3(2)(f)"]},
    "asset-inventory": {"ch-si001": ["O1", "O2.1"]},
    "secure-configuration": {"ch-si001": ["T2.1", "T2.2"]},
    "multi-factor-authentication": {"ch-si001": ["T6.1", "T6.3"]},
    "access-review": {"ch-si001": ["T5.2"], "ch-isa": ["Art.21"], "ch-fadp": ["DPO Art.3(1)(a)"]},
    "logging": {"ch-si001": ["T2.1", "T8.1"], "ch-fadp": ["DPO Art.4", "DPO Art.3(3)(a)"]},
    "security-monitoring": {"ch-si001": ["Z5.1"]},
    "incident-response": {"ch-si001": ["O4", "P2", "S4.2"],
                          "ch-isa": ["Art.10", "Art.74a", "Art.74e"],
                          "ch-cso": ["Art.15", "Art.16"],
                          "ch-fadp": ["FADP Art.24(1)", "DPO Art.3(3)(c)"]},
    "backup-recovery": {"ch-si001": ["I3.2"], "ch-fadp": ["DPO Art.3(2)(d)"]},
    "threat-intelligence": {"ch-cso": ["Art.9", "Art.11"]},
    "risk-assessment": {"ch-isa": ["Art.8"], "ch-fadp": ["DPO Art.1"]},
    "risk-treatment": {"ch-isa": ["Art.8"]},
    "secure-development": {"ch-si001": ["A1.1", "A1.2"], "ch-fadp": ["FADP Art.7"]},
    "supplier-security": {"ch-isa": ["Art.9"], "ch-si001": ["O2.1"], "ch-fadp": ["FADP Art.9"]},
    "security-policy": {"ch-isa": ["Art.7"]},
    "security-awareness": {"ch-si001": ["P1.1"], "ch-isa": ["Art.20"]},
    "cryptography": {"ch-si001": ["I2.1"]},
    "change-management": {"ch-si001": ["T2.2"]},
    "privacy-accountability": {"ch-fadp": ["FADP Art.12", "FADP Art.22"]},
}
for _concept in CONCEPTS:
    _concept["members"].update(_SWISS.get(_concept["key"], {}))


def concepts_for(slug: str, ref: str) -> list[dict]:
    return [c for c in CONCEPTS if ref in c["members"].get(slug, ())]


def equivalents(slug: str, ref: str) -> dict[str, list[str]]:
    """Every control the curated table places alongside slug:ref."""
    out: dict[str, set[str]] = {}
    for concept in concepts_for(slug, ref):
        for other_slug, refs in concept["members"].items():
            for other in refs:
                if (other_slug, other) != (slug, ref):
                    out.setdefault(other_slug, set()).add(other)
    return {k: sorted(v) for k, v in sorted(out.items())}


def controls_for_collector(collector: str) -> list[tuple[str, str]]:
    seen: list[tuple[str, str]] = []
    for concept in CONCEPTS:
        if collector not in concept["collectors"]:
            continue
        for slug, refs in concept["members"].items():
            for ref in refs:
                if (slug, ref) not in seen:
                    seen.append((slug, ref))
    return seen


def controls_for_technique(technique_id: str) -> list[tuple[str, str]]:
    tid = technique_id.upper().split(".")[0]
    out: list[tuple[str, str]] = []
    for concept in CONCEPTS:
        if tid in concept["attack"]:
            for slug, refs in concept["members"].items():
                out.extend((slug, r) for r in refs if (slug, r) not in out)
    return out
