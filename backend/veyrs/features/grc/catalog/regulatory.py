"""PCI DSS 4.0.1, DORA, NIS2 and GDPR catalogues.

* **PCI DSS v4.0.1** is (c) PCI Security Standards Council. Free to download,
  not free to reproduce: VEYRS ships requirement identifiers (the 12 principal
  requirements, every second-level requirement, and the third-level
  requirements vulnerability management evidences directly) with descriptions
  written by VEYRS. The testing procedures and guidance are not shipped.
* **DORA** (Regulation (EU) 2022/2554), **NIS2** (Directive (EU) 2022/2555)
  and **GDPR** (Regulation (EU) 2016/679) are EU legislation. EUR-Lex content
  may be reused with acknowledgement of the source (Commission Decision
  2011/833/EU). VEYRS ships the article/paragraph references and the official
  article headings, plus a one-line summary of the obligation in its own words.
  Only the official Journal text is authentic; the summaries are not legal
  advice.
"""
from __future__ import annotations


# ---------------------------------------------------------------------------
# PCI DSS v4.0.1
# ---------------------------------------------------------------------------
_PCI_PRINCIPAL = {
    "1": "Network security controls are installed and maintained",
    "2": "Secure configurations are applied to all system components",
    "3": "Stored account data is protected",
    "4": "Cardholder data is protected with strong cryptography in transit over open networks",
    "5": "Systems and networks are protected from malicious software",
    "6": "Systems and software are developed and maintained securely",
    "7": "Access to system components and cardholder data is limited by business need to know",
    "8": "Users are identified and access to system components is authenticated",
    "9": "Physical access to cardholder data is restricted",
    "10": "Access to system components and cardholder data is logged and monitored",
    "11": "Security of systems and networks is tested regularly",
    "12": "Information security is supported by organizational policies and programmes",
}
_PCI_SUB: tuple[tuple[str, str], ...] = (
    ("1.1", "Network security control processes are defined, assigned and understood"),
    ("1.2", "Network security controls are configured and kept current"),
    ("1.3", "Network access to and from the cardholder data environment is restricted"),
    ("1.4", "Connections between trusted and untrusted networks are controlled"),
    ("1.5", "Risk from devices that reach both untrusted networks and the CDE is reduced"),
    ("2.1", "Secure configuration processes are defined, assigned and understood"),
    ("2.2", "System components are configured and managed securely"),
    ("2.3", "Wireless environments are configured and managed securely"),
    ("3.1", "Account data protection processes are defined, assigned and understood"),
    ("3.2", "Stored account data is kept to the minimum needed"),
    ("3.3", "Sensitive authentication data is not kept after authorisation"),
    ("3.4", "Display and copying of full PAN is restricted"),
    ("3.5", "Stored PAN is protected wherever it is kept"),
    ("3.6", "Keys that protect stored account data are secured"),
    ("3.7", "Key management covers the whole key lifecycle"),
    ("4.1", "Transmission protection processes are defined, assigned and understood"),
    ("4.2", "PAN is protected with strong cryptography during transmission"),
    ("5.1", "Anti-malware processes are defined, assigned and understood"),
    ("5.2", "Malware is prevented, or detected and addressed"),
    ("5.3", "Anti-malware mechanisms are active, maintained and monitored"),
    ("5.4", "Anti-phishing mechanisms protect users"),
    ("6.1", "Secure development processes are defined, assigned and understood"),
    ("6.2", "Bespoke and custom software is developed securely"),
    ("6.3", "Security vulnerabilities are identified and addressed"),
    ("6.3.1", "New vulnerabilities are identified from reputable sources and risk-ranked"),
    ("6.3.2", "An inventory of bespoke software and third-party components is kept"),
    ("6.3.3", "Security patches are installed, critical ones within a short deadline"),
    ("6.4", "Public-facing web applications are protected against attacks"),
    ("6.5", "Changes to system components are managed securely"),
    ("7.1", "Access restriction processes are defined, assigned and understood"),
    ("7.2", "Access is defined and assigned appropriately"),
    ("7.3", "Access is enforced through access control systems"),
    ("8.1", "Identification and authentication processes are defined, assigned and understood"),
    ("8.2", "User identification and accounts are managed throughout their lifecycle"),
    ("8.3", "Strong authentication is established for users and administrators"),
    ("8.4", "Multi-factor authentication protects access into the CDE"),
    ("8.5", "MFA systems are configured to prevent misuse"),
    ("8.6", "Application and system accounts and their credentials are tightly managed"),
    ("9.1", "Physical security processes are defined, assigned and understood"),
    ("9.2", "Physical access controls manage entry to facilities and systems"),
    ("9.3", "Physical access for staff and visitors is authorised and managed"),
    ("9.4", "Media holding cardholder data is protected"),
    ("9.5", "Point-of-interaction devices are protected from tampering and substitution"),
    ("10.1", "Logging and monitoring processes are defined, assigned and understood"),
    ("10.2", "Audit logs record the events needed to detect anomalies and investigate"),
    ("10.3", "Audit logs are protected from destruction and unauthorised change"),
    ("10.4", "Audit logs are reviewed to find anomalies or suspicious activity"),
    ("10.5", "Audit log history is retained and available for analysis"),
    ("10.6", "Time-synchronisation keeps clocks consistent across systems"),
    ("10.7", "Failures of critical security control systems are detected and handled promptly"),
    ("11.1", "Security testing processes are defined, assigned and understood"),
    ("11.2", "Wireless access points are identified and monitored"),
    ("11.3", "Internal and external vulnerabilities are found, prioritised and addressed"),
    ("11.3.1", "Internal vulnerability scans run at least quarterly and after significant change"),
    ("11.3.2", "External vulnerability scans run at least quarterly by an approved vendor"),
    ("11.4", "Internal and external penetration tests run and findings are corrected"),
    ("11.5", "Network intrusions and unexpected file changes are detected and answered"),
    ("11.6", "Unauthorised changes on payment pages are detected and answered"),
    ("12.1", "A comprehensive security policy is known and current"),
    ("12.2", "Acceptable use of end-user technology is defined and enforced"),
    ("12.3", "Risks to the CDE are formally identified, evaluated and managed"),
    ("12.4", "PCI DSS compliance is managed with assigned accountability"),
    ("12.5", "PCI DSS scope is documented and validated"),
    ("12.6", "Security awareness education runs continuously"),
    ("12.7", "Personnel are screened to reduce insider risk"),
    ("12.8", "Risk from third-party service providers is managed"),
    ("12.9", "Third-party service providers support their customers' PCI DSS compliance"),
    ("12.10", "Suspected and confirmed incidents affecting the CDE are responded to immediately"),
)


def _pci_rows() -> list[dict]:
    rows: list[dict] = []
    for number, text in _PCI_PRINCIPAL.items():
        rows.append({"ref": number, "title": text, "theme": f"Requirement {number}",
                     "parent": None, "text": None, "meta": {"kind": "principal"}})
        for ref, desc in _PCI_SUB:
            if ref.split(".")[0] != number:
                continue
            parent = ".".join(ref.split(".")[:-1])
            rows.append({"ref": ref, "title": desc, "theme": f"Requirement {number}",
                         "parent": parent, "text": None,
                         "meta": {"kind": "requirement", "level": ref.count(".") + 1}})
    return rows


PCI_DSS = {
    "slug": "pci-dss", "name": "PCI DSS", "version": "4.0.1",
    "publisher": "PCI Security Standards Council",
    "description": ("Payment Card Industry Data Security Standard: 12 principal requirements "
                    "and their defined requirements, with VEYRS descriptions."),
    "source_url": "https://www.pcisecuritystandards.org/document_library/",
    "licence_note": ("PCI DSS is (c) PCI Security Standards Council, LLC. VEYRS ships "
                     "requirement identifiers with descriptions written by VEYRS; requirement "
                     "text, testing procedures and guidance must be read in the PCI SSC "
                     "document. The third level is shipped only where VEYRS data evidences it."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _pci_rows(),
}

# ---------------------------------------------------------------------------
# DORA -- Regulation (EU) 2022/2554
# ---------------------------------------------------------------------------
# (article, official heading, VEYRS summary, chapter)
_DORA: tuple[tuple[str, str, str, str], ...] = (
    ("5", "Governance and organisation",
     "The management body defines, approves and is accountable for the ICT risk framework",
     "II"),
    ("6", "ICT risk management framework",
     "A documented, reviewed ICT risk management framework protects ICT assets", "II"),
    ("7", "ICT systems, protocols and tools",
     "ICT systems are kept reliable, sufficient in capacity and technologically resilient",
     "II"),
    ("8", "Identification",
     "ICT functions, assets, dependencies and risk sources are identified and classified",
     "II"),
    ("9", "Protection and prevention",
     "Security policies, tools and access controls protect ICT systems and data", "II"),
    ("10", "Detection",
     "Mechanisms promptly detect anomalous activity, including network performance issues",
     "II"),
    ("11", "Response and recovery",
     "An ICT business continuity policy with response and recovery plans is maintained and "
     "tested", "II"),
    ("12", "Backup policies and procedures, restoration and recovery procedures and methods",
     "Backups, restoration and recovery are defined, segregated and tested", "II"),
    ("13", "Learning and evolving",
     "Lessons from incidents and tests improve the framework; staff receive training", "II"),
    ("14", "Communication",
     "Crisis communication plans cover staff, clients, counterparts and the public", "II"),
    ("16", "Simplified ICT risk management framework",
     "Smaller entities apply a proportionate, documented ICT risk framework", "II"),
    ("17", "ICT-related incident management process",
     "A process detects, manages, records and notifies ICT-related incidents", "III"),
    ("18", "Classification of ICT-related incidents and cyber threats",
     "Incidents and threats are classified by impact using the regulatory criteria", "III"),
    ("19", "Reporting of major ICT-related incidents and voluntary notification of "
           "significant cyber threats",
     "Major incidents are reported to the competent authority on the set timeline", "III"),
    ("23", "Operational or security payment-related incidents concerning credit institutions, "
           "payment institutions, account information service providers, and electronic "
           "money institutions",
     "Payment-related operational or security incidents follow the same reporting duties",
     "III"),
    ("24", "General requirements for the performance of digital operational resilience "
           "testing",
     "A risk-based digital operational resilience testing programme is maintained", "IV"),
    ("25", "Testing of ICT tools and systems",
     "Testing covers vulnerability assessments, scans, scenario and penetration tests", "IV"),
    ("26", "Advanced testing of ICT tools, systems and processes based on TLPT",
     "Designated entities run threat-led penetration testing at least every three years",
     "IV"),
    ("27", "Requirements for testers for the carrying out of TLPT",
     "TLPT testers meet suitability, certification and independence requirements", "IV"),
    ("28", "General principles",
     "ICT third-party risk is managed as part of the ICT risk framework, with a register "
     "of contractual arrangements", "V"),
    ("29", "Preliminary assessment of ICT concentration risk at entity level",
     "Concentration risk is assessed before contracting ICT services for critical functions",
     "V"),
    ("30", "Key contractual provisions",
     "ICT service contracts contain the mandatory security, audit and exit clauses", "V"),
    ("45", "Information-sharing arrangements on cyber threat information and intelligence",
     "Entities may share cyber threat information within trusted communities", "VI"),
)
_DORA_CHAPTERS = {
    "II": "ICT risk management", "III": "ICT-related incident management, classification "
    "and reporting", "IV": "Digital operational resilience testing",
    "V": "Managing of ICT third-party risk", "VI": "Information-sharing arrangements",
}


def _dora_rows() -> list[dict]:
    rows = [{"ref": f"Ch.{c}", "title": t, "theme": f"Chapter {c}", "parent": None,
             "text": None, "meta": {"kind": "chapter"}} for c, t in _DORA_CHAPTERS.items()]
    for art, heading, summary, chapter in _DORA:
        rows.append({"ref": f"Art.{art}", "title": heading, "theme": f"Chapter {chapter}",
                     "parent": f"Ch.{chapter}", "text": None,
                     "meta": {"kind": "article", "summary": summary}})
    return rows


DORA = {
    "slug": "dora", "name": "Digital Operational Resilience Act (DORA)",
    "version": "2022/2554", "publisher": "European Union",
    "description": ("Regulation (EU) 2022/2554 on digital operational resilience for the "
                    "financial sector: the articles that place obligations on financial "
                    "entities (Chapters II-VI)."),
    "source_url": "https://eur-lex.europa.eu/eli/reg/2022/2554/oj",
    "licence_note": ("EU legislation, reused with acknowledgement of EUR-Lex as the source "
                     "(Commission Decision 2011/833/EU). Article headings are official; the "
                     "summaries are VEYRS' own and not legal advice. Articles 31-44 (oversight "
                     "of critical ICT third-party providers) and articles addressed to "
                     "authorities are not listed as entity obligations."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _dora_rows(),
}

# ---------------------------------------------------------------------------
# NIS2 -- Directive (EU) 2022/2555
# ---------------------------------------------------------------------------
_NIS2: tuple[tuple[str, str, str | None], ...] = (
    ("Art.20", "Governance: management bodies approve and oversee the cybersecurity risk "
               "measures and are trained", None),
    ("Art.21", "Cybersecurity risk-management measures", None),
    ("Art.21(1)", "Appropriate and proportionate technical, operational and organisational "
                  "measures manage risk to network and information systems", "Art.21"),
    ("Art.21(2)", "The measures follow an all-hazards approach and include at least (a)-(j)",
     "Art.21"),
    ("Art.21(2)(a)", "Policies on risk analysis and information system security", "Art.21(2)"),
    ("Art.21(2)(b)", "Incident handling", "Art.21(2)"),
    ("Art.21(2)(c)", "Business continuity, backup management, disaster recovery and crisis "
                     "management", "Art.21(2)"),
    ("Art.21(2)(d)", "Supply chain security, including supplier relationships", "Art.21(2)"),
    ("Art.21(2)(e)", "Security in acquisition, development and maintenance, including "
                     "vulnerability handling and disclosure", "Art.21(2)"),
    ("Art.21(2)(f)", "Policies and procedures to assess whether the risk measures are "
                     "effective", "Art.21(2)"),
    ("Art.21(2)(g)", "Basic cyber hygiene practices and cybersecurity training", "Art.21(2)"),
    ("Art.21(2)(h)", "Policies on cryptography and, where appropriate, encryption",
     "Art.21(2)"),
    ("Art.21(2)(i)", "Human resources security, access control policies and asset management",
     "Art.21(2)"),
    ("Art.21(2)(j)", "Multi-factor or continuous authentication and secured communications, "
                     "including emergency communications", "Art.21(2)"),
    ("Art.21(3)", "Supplier-specific vulnerabilities and supplier practices are taken into "
                  "account", "Art.21"),
    ("Art.21(4)", "Non-compliance with the measures is corrected without undue delay",
     "Art.21"),
    ("Art.23", "Reporting obligations: significant incidents are notified (early warning "
               "within 24 h, notification within 72 h, final report within one month)", None),
)


def _nested_rows(rows: tuple[tuple[str, str, str | None], ...]) -> list[dict]:
    parents = {parent for _, _, parent in rows if parent}
    return [{"ref": ref, "title": title, "theme": ref.split("(")[0], "parent": parent,
             "text": None,
             "meta": {"kind": "group" if ref in parents
                      else ("article" if parent is None else "paragraph")}}
            for ref, title, parent in rows]


def _nis2_rows() -> list[dict]:
    return _nested_rows(_NIS2)


NIS2 = {
    "slug": "nis2", "name": "NIS2 Directive", "version": "2022/2555",
    "publisher": "European Union",
    "description": ("Directive (EU) 2022/2555: governance (Art. 20), the cybersecurity "
                    "risk-management measures of Art. 21 and the reporting duties of Art. 23."),
    "source_url": "https://eur-lex.europa.eu/eli/dir/2022/2555/oj",
    "licence_note": ("EU legislation, reused with acknowledgement of EUR-Lex as the source "
                     "(Commission Decision 2011/833/EU). Descriptions are VEYRS summaries of "
                     "the provisions; national transpositions may add requirements."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _nis2_rows(),
}

# ---------------------------------------------------------------------------
# GDPR -- Regulation (EU) 2016/679
# ---------------------------------------------------------------------------
_GDPR: tuple[tuple[str, str, str | None], ...] = (
    ("Art.5", "Principles relating to processing of personal data", None),
    ("Art.5(1)(a)", "Lawfulness, fairness and transparency", "Art.5"),
    ("Art.5(1)(b)", "Purpose limitation", "Art.5"),
    ("Art.5(1)(c)", "Data minimisation", "Art.5"),
    ("Art.5(1)(d)", "Accuracy", "Art.5"),
    ("Art.5(1)(e)", "Storage limitation", "Art.5"),
    ("Art.5(1)(f)", "Integrity and confidentiality", "Art.5"),
    ("Art.5(2)", "Accountability: the controller can demonstrate compliance with the "
                 "principles", "Art.5"),
    ("Art.24", "Responsibility of the controller", None),
    ("Art.25", "Data protection by design and by default", None),
    ("Art.25(1)", "Data protection by design", "Art.25"),
    ("Art.25(2)", "Data protection by default", "Art.25"),
    ("Art.28", "Processor", None),
    ("Art.30", "Records of processing activities", None),
    ("Art.32", "Security of processing", None),
    ("Art.33", "Notification of a personal data breach to the supervisory authority", None),
    ("Art.34", "Communication of a personal data breach to the data subject", None),
    ("Art.35", "Data protection impact assessment", None),
)


def _gdpr_rows() -> list[dict]:
    return _nested_rows(_GDPR)


GDPR = {
    "slug": "gdpr", "name": "General Data Protection Regulation (GDPR)",
    "version": "2016/679", "publisher": "European Union",
    "description": ("Regulation (EU) 2016/679: the principles (Art. 5), accountability and "
                    "security articles (24, 25, 28, 30, 32-35) a security programme evidences."),
    "source_url": "https://eur-lex.europa.eu/eli/reg/2016/679/oj",
    "licence_note": ("EU legislation, reused with acknowledgement of EUR-Lex as the source "
                     "(Commission Decision 2011/833/EU). Official article headings; a "
                     "selection, not the whole Regulation."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _gdpr_rows(),
}
