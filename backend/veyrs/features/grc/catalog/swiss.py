"""Swiss federal catalogues: ISA (ISG), CSO (CSV), Si001 and the FADP/DPO security rules.

Sources, read from the official publications (2026-12-19):

* **ISA** -- Federal Act on Information Security in the Federal Government
  (Informationssicherheitsgesetz, ISG), SR 128, consolidated version of
  1 October 2025 (fedlex ELI cc/2022/232). Chapter 5 (Art. 73a-79) also binds
  critical-infrastructure operators that are not federal bodies (Art. 2(5));
  the reporting duty is in force since 1 April 2025, Art. 74g-74h since
  1 October 2025.
* **CSO** -- Cybersecurity Ordinance (Cybersicherheitsverordnung, CSV),
  SR 128.51, 7 March 2025, in force 1 April 2025 (AS 2025 169).
* **Si001** -- "IT-Grundschutz in der Bundesverwaltung", version 5.1 of
  5 July 2024: the minimum requirements of the "baseline protection" security
  level (ISA Art. 17(1); Information Security Ordinance ISV,
  SR 128.1, Art. 29(1)). Issued by BACS; since the ISA came
  into force the Federal Information Security Unit at SEPOS publishes it.
* **FADP / DPO** -- Federal Act on Data Protection (DSG), SR 235.1, version of
  7 July 2025, and Data Protection Ordinance (DSV), SR 235.11, version of
  1 December 2025: the data-security articles.

Swiss enactments and official decisions are not protected by copyright
(Art. 5 Copyright Act). Only the German, French and Italian texts are
authentic: refs are the official article/requirement numbers, titles are
VEYRS' English summaries and not legal advice. `meta.applies` says who the
row binds, as the source document states it.
"""
from __future__ import annotations

Row = tuple[str, str, "str | None", "str | None"]  # ref, title, parent, applies


def _rows(rows: tuple[Row, ...], theme_of, leaf_kind: str) -> list[dict]:
    parents = {p for _, _, p, _ in rows if p}
    applies_of = {ref: a for ref, _, _, a in rows}
    by_ref = {ref: parent for ref, _, parent, _ in rows}

    def applies(ref: str | None) -> str | None:
        while ref and not applies_of.get(ref):
            ref = by_ref.get(ref)
        return applies_of.get(ref) if ref else None

    out = []
    for ref, title, parent, _ in rows:
        meta = {"kind": "group" if ref in parents else leaf_kind}
        if applies(ref):
            meta["applies"] = applies(ref)
        out.append({"ref": ref, "title": title, "theme": theme_of(ref), "parent": parent,
                    "text": None, "meta": meta})
    return out


# ---------------------------------------------------------------------------
# ISA / ISG -- SR 128
# ---------------------------------------------------------------------------
_FED = "Federal authorities and organisations (ISA Art. 2(1)-(3))"
_CI = "Critical-infrastructure operators (ISA Art. 2(5), Art. 74b)"
_FSP = "Companies taking security-sensitive federal contracts (ISA Art. 49-50)"
_ISA: tuple[Row, ...] = (
    ("Ch.2", "General measures", None, _FED),
    ("Art.6", "Information security: protection needs are assessed and information is kept "
              "confidential, available, intact and traceable; IT resources are protected "
              "against misuse and disruption", "Ch.2", None),
    ("Art.7", "Ultimate management responsibility: security is organised, implemented and "
              "reviewed to the state of the art, with set objectives, risk parameters and "
              "consequences of breaches", "Ch.2", None),
    ("Art.8", "Risk management: risks are assessed continuously and reduced to an acceptable "
              "level; retained risks are accepted demonstrably", "Ch.2", None),
    ("Art.9", "Cooperation with third parties: the Act's requirements are written into "
              "contracts and their implementation is checked", "Ch.2", None),
    ("Art.10", "Information security breaches are detected quickly, their causes investigated "
               "and their impact minimised; contingency plans are exercised", "Ch.2", None),
    ("Art.11", "Information meeting the Art. 13 criteria is classified, as little and for as "
               "short a time as possible", "Ch.2", None),
    ("Art.13", "Classification levels: internal, confidential, secret", "Ch.2", None),
    ("Art.14", "Access to classified information only for trustworthy people who need it for "
               "a legal task or a contracted assignment", "Ch.2", None),
    ("Art.16", "Security procedure for IT resources: protection-needs assessment, measures "
               "and their review, security approval, handling of changed risks", "Ch.2", None),
    ("Art.17", "Security levels: baseline protection for every IT resource, high or very high "
               "protection where a breach would harm the protected interests significantly "
               "or seriously", "Ch.2", None),
    ("Art.18", "Minimum requirements per security level; every IT resource meets the "
               "baseline, very-high-protection measures are tested periodically "
               "(baseline = Si001)", "Ch.2", None),
    ("Art.19", "Security in operation: whoever operates an IT resource ensures its security",
     "Ch.2", None),
    ("Art.20", "People with access to federal information, IT, premises are carefully "
               "selected, identified according to risk, trained and bound to secrecy where "
               "needed", "Ch.2", None),
    ("Art.21", "Access rights are granted only as needed and withdrawn when the job, contract "
               "or task ends", "Ch.2", None),
    ("Art.22", "Information and IT resources are physically protected against misuse and "
               "disruption", "Ch.2", None),
    ("Art.23", "Security zones may be designated where classified information or high/very "
               "high protection IT is handled", "Ch.2", None),
    ("Art.24", "Identity management systems verify people, machines and systems centrally; "
               "each has a responsible unit", "Ch.2", None),
    ("Ch.3", "Personnel security screening (Art. 27-48)", None, _FED),
    ("Art.29", "People who carry out security-sensitive activities are screened before they "
               "start", "Ch.3", None),
    ("Ch.4", "Facility security procedure (Art. 49-72)", None, _FSP),
    ("Art.59", "The contractor writes a security concept to the requirements of the facility "
               "security unit", "Ch.4", None),
    ("Art.60", "Staff foreseen for security-sensitive work undergo personnel security "
               "screening", "Ch.4", None),
    ("Art.63", "The contractor applies its security concept continuously and reports every "
               "security-relevant change and incident without delay", "Ch.4", None),
    ("Ch.5", "Federal measures to protect Switzerland against cyber threats (Art. 73a-79)",
     None, _CI),
    ("Art.73b", "Cyber incidents and threats may be reported to BACS, anonymously if wished; "
                "manufacturers must fix reported vulnerabilities within the deadline BACS "
                "sets", "Ch.5", "Anyone (reports); hardware and software manufacturers "
                                "(vulnerability fixes, Art. 73b(3))"),
    ("Art.74a", "Cyber attacks on the organisation's IT resources are reported to BACS; BACS "
                "rules on request whether the duty applies", "Ch.5", None),
    ("Art.74b", "Scope determined: the organisation knows whether it falls under one of the "
                "21 sectors of Art. 74b(1) a-u (also for attacks on IT abroad that affect "
                "Switzerland)", "Ch.5", None),
    ("Art.74d", "Reportable attacks: functioning of the critical infrastructure endangered, "
                "information manipulated or leaked, undetected for a long time, or linked "
                "to extortion, threats or coercion", "Ch.5", None),
    ("Art.74e", "Report within 24 hours of discovery, with the attack, its impact, measures "
                "taken and next steps; completed as information becomes known", "Ch.5", None),
    ("Art.74f", "Reports use the BACS secure system and can be forwarded to other "
                "authorities from there", "Ch.5", None),
    ("Art.74g", "On signs of a missed report BACS sets a deadline, then issues a ruling",
     "Ch.5", None),
    ("Art.74h", "Wilfully ignoring a final BACS ruling: fine up to CHF 100,000 (in force "
                "1 October 2025)", "Ch.5", None),
)


def _isa_theme(ref: str) -> str:
    if ref.startswith("Ch."):
        return f"Chapter {ref[3:]}"
    n = int("".join(ch for ch in ref[4:] if ch.isdigit()))
    return ("Chapter 2" if n <= 26 else "Chapter 3" if n <= 48
            else "Chapter 4" if n <= 72 else "Chapter 5")


ISA = {
    "slug": "ch-isa", "name": "Swiss Information Security Act (ISA / ISG)",
    "version": "SR 128 (1 October 2025)", "publisher": "Swiss Confederation",
    "description": ("Federal Act on Information Security in the Federal Government. "
                    "Chapters 2-4 bind federal authorities, the federal administration and "
                    "contractors on security-sensitive federal work; chapter 5 also binds "
                    "every critical-infrastructure operator of Art. 74b (universities, "
                    "authorities, energy, banks and insurers, hospitals, labs, pharma, "
                    "social insurers, SRG, news agencies, post, rail and public transport, "
                    "aviation, Rhine shipping, essential supplies, telecoms, domain "
                    "registries, voting services, cloud/search/trust services and data "
                    "centres, makers of remotely maintained or OT/public-safety products): "
                    "report cyber attacks to BACS within 24 hours."),
    "source_url": "https://www.fedlex.admin.ch/eli/cc/2022/232/de",
    "licence_note": ("Swiss federal enactment, not protected by copyright (Art. 5 Copyright "
                     "Act). German, French and Italian are authentic; titles are VEYRS' "
                     "English summaries, not legal advice. A selection: the articles that "
                     "place an obligation on the bodies the Act binds."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _rows(_ISA, _isa_theme, "article"),
}

# ---------------------------------------------------------------------------
# CSO / CSV -- SR 128.51
# ---------------------------------------------------------------------------
_CSO_CI = "Critical-infrastructure operators (ISA Art. 74b) not exempted by Art. 12"
_CSO: tuple[Row, ...] = (
    ("Sec.3", "Tasks of BACS", None, None),
    ("Art.6", "Coordinated vulnerability disclosure: manufacturers get 90 days to fix a "
              "vulnerability; shorter if critical infrastructure is endangered, the product "
              "is widespread or the flaw is exploited", "Sec.3",
     "Hardware and software manufacturers"),
    ("Sec.4", "Information sharing", None,
     "Organisations using the BACS secure information-sharing system"),
    ("Art.9", "Register for the BACS communication system (company, address, contact person) "
              "and report changes without delay", "Sec.4", None),
    ("Art.10", "Cybersecurity service providers may be registered by the operator they serve",
     "Sec.4", None),
    ("Art.11", "Information received is protected; providers use it only to protect critical "
               "infrastructure", "Sec.4", None),
    ("Sec.5", "Reporting duty", None, _CSO_CI),
    ("Art.12", "Exemptions checked: universities under 2,000 students; electricity companies "
               "outside protection levels A/B; gas pipelines under 400 GWh/year; transport "
               "and aviation companies outside the listed duties; cloud, search, trust and "
               "data-centre providers not serving third parties for pay; labs, pharma, post "
               "and essential-supply companies under 50 staff and CHF 10 million in the "
               "affected area", "Sec.5", None),
    ("Art.13", "All documents BACS needs to decide whether the duty applies are provided",
     "Sec.5", None),
    ("Art.14", "Reportable attack criteria", "Sec.5", None),
    ("Art.14(1)", "Functioning endangered: staff or third parties hit by outages, or "
                  "operations only possible on contingency plans", "Art.14", None),
    ("Art.14(2)", "Manipulation or leak: business information seen, changed or disclosed by "
                  "unauthorised people, or a breach notified under FADP Art. 24",
     "Art.14", None),
    ("Art.14(3)", "Undetected for a long time: the incident is more than 90 days old",
     "Art.14", None),
    ("Art.14(4)", "Extortion, threats or coercion against the organisation or its people",
     "Art.14", None),
    ("Art.15", "Report content: discovery and attack date/time, attacker, extortion and "
               "criminal complaint, impact on availability, integrity, confidentiality and "
               "on operations", "Sec.5", None),
    ("Art.16", "Missing details are completed within 14 days of the 24-hour report",
     "Sec.5", None),
    ("Art.17", "Reporting may be outsourced, alone or jointly, to a third party", "Sec.5", None),
)

CSO = {
    "slug": "ch-cso", "name": "Swiss Cybersecurity Ordinance (CSO / CSV)",
    "version": "SR 128.51 (1 April 2025)", "publisher": "Swiss Confederation",
    "description": ("Implementing ordinance of the ISA reporting duty: exemptions, what "
                    "makes an attack reportable, report content and the 14-day completion "
                    "period, plus coordinated vulnerability disclosure (90 days) and the "
                    "BACS information-sharing system."),
    "source_url": "https://www.fedlex.admin.ch/eli/cc/2025/169/de",
    "licence_note": ("Swiss federal enactment, not protected by copyright (Art. 5 Copyright "
                     "Act). German, French and Italian are authentic; titles are VEYRS' "
                     "English summaries, not legal advice. Articles addressed only to BACS "
                     "or the Federal Council are not listed."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _rows(_CSO, lambda ref: (f"Section {ref[4:]}" if ref.startswith("Sec.")
                                         else "Section 3" if ref == "Art.6"
                                         else "Section 4" if ref in ("Art.9", "Art.10", "Art.11")
                                         else "Section 5"), "article"),
}

# ---------------------------------------------------------------------------
# Si001 v5.1 -- IT baseline protection in the Federal Administration
# ---------------------------------------------------------------------------
_ALWAYS = "Always required"
_DEV = "Always required; documented deviation allowed (*)"
_SYS = "Where IT systems are in scope"
_APP = "Where applications are in scope"
_ZONE = "Where network zones are in scope"
_SI001: tuple[Row, ...] = (
    ("3", "Principles and tenets", None, "Always considered"),
    ("3.1", "Applies to internal and external service providers alike", "3", None),
    ("3.2", "Applies to dedicated and virtualised hardware alike", "3", None),
    ("3.3", "Zero trust: the object meets its requirements on its own, assuming little "
            "about its surroundings", "3", None),
    ("3.4", "Defence in depth: complementary preventive, detective and reactive measures",
     "3", None),
    ("3.5", "State of the art: outdated or vulnerable measures are replaced promptly",
     "3", None),
    ("3.6", "Least privilege and need to know for rights, features and communication",
     "3", None),
    ("3.8", "Security by design", "3", None),
    ("3.9", "Security by default", "3", None),
    ("3.10", "Product neutrality", "3", None),
    ("O", "Organisation", None, _ALWAYS),
    ("O1", "A named, competent person is responsible for each protected IT object", "O", None),
    ("O2", "Documentation", "O", None),
    ("O2.1", "Current documentation agreed with providers covers the whole life cycle: "
             "supply chain, physical protection, security settings, key management, change/"
             "repair/disposal, contracts and audits", "O2", None),
    ("O2.2", "Objects run outside a federal zone (e.g. public cloud) document how protection "
             "needs are met and which complementary measures protect other objects",
     "O2", None),
    ("O3", "Business continuity is ensured through ITSCM/BCM as the protection-needs "
           "analysis requires", "O", None),
    ("O4", "The object is part of the cyber-incident handling process", "O", None),
    ("P", "Personnel", None, _ALWAYS),
    ("P1", "Awareness and training", "P", None),
    ("P1.1", "All users receive role-appropriate security awareness and training", "P1", None),
    ("P1.2", "All users know and are bound to the relevant usage policies", "P1", None),
    ("P2", "Users report security events (suspicious behaviour, loss) promptly", "P", None),
    ("T", "Technology", None, _ALWAYS),
    ("T1", "Operated to the state of the art and industry best practice", "T", None),
    ("T2", "Configuration and settings", "T", None),
    ("T2.1", "Before go-live: protected against unauthorised access, hardened to a minimal "
             "configuration, security events logged with timestamps and reviewed promptly",
     "T2", None),
    ("T2.2", "Security settings are changed only with authorisation", "T2", None),
    ("T3", "Production is separated from development and test; logical separation is "
           "justified and documented", "T", None),
    ("T4", "Vulnerability scanning before go-live and regularly in operation, preferably "
           "automated, by protection need and internet exposure", "T", None),
    ("T5", "Authentication and authorisation", "T", None),
    ("T5.1", "Every access is authenticated by protection need and authorised by least "
             "privilege / need to know", "T5", None),
    ("T5.2", "Access rights are managed in a documented process and reviewed at least "
             "yearly; unneeded rights and accounts are removed", "T5", None),
    ("T5.3", "Authentication means are managed over their whole life cycle (emergency "
             "access, blocking, reset, revocation, disposal)", "T5", None),
    ("T6", "User authentication", "T", None),
    ("T6.1", "Workstations and servers: at least level \"medium\" (Annex B) or two-factor "
             "authentication", "T6", None),
    ("T6.2", "Mobile devices: OS methods such as a non-trivial PIN of 6+ characters or "
             "biometrics", "T6", None),
    ("T6.3", "Network components: at least level \"high\" (hardware-bound key)", "T6", None),
    ("T7", "Passwords", "T", None),
    ("T7.1", "Passwords are personal, unique, not shared or written down, 10+ characters "
             "(18+ for privileged users) from 3 of 4 classes, not trivial", "T7", _DEV),
    ("T7.2", "Initial passwords set by an administrator are changed on first use", "T7", _DEV),
    ("T7.3", "A new password differs from the last 10", "T7", _DEV),
    ("T7.4", "Locked after at most 5 failed attempts; unlocked through a defined process",
     "T7", _DEV),
    ("T7.5", "Changed at once when disclosure or misuse is suspected", "T7", None),
    ("T7.6", "Stored server-side so it cannot be read in clear or easily cracked", "T7", _DEV),
    ("T8", "Administrative and remote access", "T", None),
    ("T8.1", "Admin access is documented, controlled, encrypted, logged and reviewed",
     "T8", None),
    ("T8.2", "Dedicated admin systems (ideally a management zone); personal, minimal, "
             "short-lived privileged accounts per tier, never used for internet access",
     "T8", None),
    ("T8.3", "Vendor remote access only with owner consent, dedicated account at level "
             "\"medium\", time-limited and monitored, via jump host, encrypted, auditable",
     "T8", None),
    ("I", "Information (data)", None, _ALWAYS),
    ("I1", "Business information is stored only on federal systems or systems contractually "
           "bound to these requirements (e.g. cloud)", "I", _DEV),
    ("I2", "Confidentiality and integrity", "I", None),
    ("I2.1", "Protected with cryptography by protection need, test data included; keys "
             "managed so data can always be recovered (key recovery, tested)", "I2", None),
    ("I2.2", "Systems used are fit to protect confidentiality and integrity", "I2", None),
    ("I3", "Availability", "I", None),
    ("I3.1", "Availability is ensured by protection need", "I3", None),
    ("I3.2", "Backup strategy with multiple generations and offline copies so data survives "
             "ransomware", "I3", None),
    ("I4", "Storage media are protected; repair and disposal processes are defined", "I", None),
    ("S", "IT systems", None, _SYS),
    ("S1", "Each system belongs to a zone and follows its zone policy", "S", None),
    ("S2", "Vendor patches available for the whole life and applied promptly, or the system "
           "is isolated with complementary measures (max. 2 years if replacement is planned)",
     "S", None),
    ("S3", "Service accounts", "S", None),
    ("S3.1", "Service accounts are specific and minimally privileged", "S3", None),
    ("S3.2", "Service accounts are managed automatically with strong (ideally asymmetric) "
             "authentication", "S3", "Where IT systems are in scope; documented deviation "
                                     "allowed (*)"),
    ("S4", "Integrity and malware protection", "S", None),
    ("S4.1", "Software integrity is ensured (e.g. signatures); high-protection servers get "
             "regular integrity checks", "S4", None),
    ("S4.2", "On integrity loss: disconnect, preserve, investigate; rebuild after confirmed "
             "compromise", "S4", None),
    ("S4.3", "Part of a malware-protection concept (SB003) that defines incident handling",
     "S4", None),
    ("S5", "Federal clients", "S", None),
    ("S5.1", "Internal storage is encrypted; mobile devices can be wiped remotely", "S5", None),
    ("S5.2", "Screen lock after 15 minutes (workstations) or 3 minutes (mobile)", "S5", None),
    ("S5.3", "No autorun for external media", "S5", None),
    ("S5.4", "Users have no local administrator rights", "S5", None),
    ("S5.5", "Support admin access only with the user's explicit prior consent", "S5", None),
    ("S6", "Peripheral devices", "S", None),
    ("S6.1", "Only federally procured devices confirmed secure by the provider", "S6", None),
    ("S6.2", "Minimally configured and protected against unauthorised change", "S6", None),
    ("S6.3", "Printing classified documents: local or authenticated release, overwritable "
             "storage", "S6", None),
    ("S6.4", "Private peripherals for mobile working follow usage policy E026", "S6", None),
    ("A", "Applications", None, _APP),
    ("A1", "Procurement and development", "A", None),
    ("A1.1", "Acquired or developed methodically (preferably HERMES) with security best "
             "practice from the start", "A1", None),
    ("A1.2", "Source code stored securely, repository access controlled, build pipeline "
             "monitored, software tested regularly, integrity ensured (signatures)",
     "A1", None),
    ("A2", "Professional maintenance of the application and its libraries over its life, "
           "including security updates", "A", None),
    ("Z", "Zones", None, _ZONE),
    ("Z1", "Conformity", "Z", None),
    ("Z1.1", "Conforms to the federal zone model with owner, unique name, zone policy and "
             "operator; cloud connectivity described", "Z1", None),
    ("Z1.2", "The operator allows only policy-conformant traffic and isolates/segments it",
     "Z1", None),
    ("Z1.3", "The zone is listed in a register kept for the information security officer",
     "Z1", None),
    ("Z2", "Access", "Z", None),
    ("Z2.1", "Restricted access needs level \"medium\" authentication (\"high\" for zones "
             "with elevated protection), with defined exceptions", "Z2", None),
    ("Z2.2", "Unrestricted access only from a federal client, level \"high\", encrypted",
     "Z2", None),
    ("Z3", "All cross-zone traffic passes a policy enforcement zone with precise allow "
           "lists", "Z", None),
    ("Z4", "Policy enforcement zones", "Z", None),
    ("Z4.1", "Enforcement points are virtualised only inside their own zone", "Z4", None),
    ("Z4.2", "The owner regulates which internet resources may be reached", "Z4", None),
    ("Z4.3", "Internet uplink is highly available and protected against (D)DoS", "Z4", None),
    ("Z5", "Monitoring", "Z", None),
    ("Z5.1", "Traffic inside the zone is monitored to detect attacks (e.g. IDS/IPS)",
     "Z5", None),
    ("Z5.2", "Monitoring data is retained lawfully and protected against tampering",
     "Z5", None),
)
_SI001_THEMES = {"3": "Principles", "O": "Organisation", "P": "Personnel", "T": "Technology",
                 "I": "Information", "S": "IT systems", "A": "Applications", "Z": "Zones"}

SI001 = {
    "slug": "ch-si001", "name": "Si001 IT baseline protection (Swiss Federal Administration)",
    "version": "5.1 (5 July 2024)", "publisher": "Swiss Confederation (BACS / SEPOS)",
    "description": ("Minimum requirements of the baseline protection level (ISA Art. 17-18) "
                    "for every federal IT resource, binding on organisations under the "
                    "Information Security Ordinance (ISV, SR 128.1) Art. 2(1)-(3) and on their service providers. Organisation, personnel, "
                    "technology and information requirements always apply; IT systems, "
                    "applications and zones apply where present. Requirements marked (*) "
                    "allow a documented deviation."),
    "source_url": "https://www.sepos.admin.ch/de/sicherheitsverfahren",
    "licence_note": ("Official directive of the Swiss Federal Administration (Art. 5 "
                     "Copyright Act). Requirement numbers are official; titles are VEYRS' "
                     "English summaries of the German version 5.1. Annexes (zone model, "
                     "authentication levels, blue network domain) are not listed. Chapter 3 "
                     "has no paragraph 7 in the official text."),
    "is_partial": False,
    "official_control_count": None,
    "controls": _rows(_SI001, lambda ref: _SI001_THEMES[ref[0]], "requirement"),
}

# ---------------------------------------------------------------------------
# FADP (DSG, SR 235.1) + DPO (DSV, SR 235.11) -- data security
# ---------------------------------------------------------------------------
_ALL = "Every controller and processor of personal data"
_FADP: tuple[Row, ...] = (
    ("FADP", "Federal Act on Data Protection", None, _ALL),
    ("FADP Art.7", "Data protection by design and by default", "FADP", None),
    ("FADP Art.8", "Data security appropriate to the risk, through technical and "
                   "organisational measures that prevent breaches", "FADP", None),
    ("FADP Art.9", "Processing by processors only under contract or law, with the "
                   "controller ensuring the processor's data security", "FADP", None),
    ("FADP Art.12", "Records of processing activities", "FADP",
     "Controllers and processors (exemption: under 250 staff with low risk)"),
    ("FADP Art.22", "Data protection impact assessment before high-risk processing",
     "FADP", None),
    ("FADP Art.24", "Data security breaches", "FADP", None),
    ("FADP Art.24(1)", "Breaches likely to cause a high risk are notified to the FDPIC as "
                       "soon as possible", "FADP Art.24", None),
    ("FADP Art.24(3)", "Processors notify the controller of any breach as soon as possible",
     "FADP Art.24", None),
    ("FADP Art.24(4)", "Data subjects are informed when needed for their protection or the "
                       "FDPIC requires it", "FADP Art.24", None),
    ("DPO", "Data Protection Ordinance: minimum data-security requirements (fine up to "
            "CHF 250,000 for wilful breach, FADP Art. 61(c))", None, _ALL),
    ("DPO Art.1", "Protection needs and risk are determined, measures chosen by state of the "
                  "art and cost, and all three reviewed over the processing life", "DPO", None),
    ("DPO Art.2", "Measures make data confidential, available, intact and traceable as their "
                  "protection need requires", "DPO", None),
    ("DPO Art.3", "Technical and organisational measures", "DPO", None),
    ("DPO Art.3(1)(a)", "Access control: people reach only the data their tasks need",
     "DPO Art.3", None),
    ("DPO Art.3(1)(b)", "Physical entry control to premises and installations", "DPO Art.3",
     None),
    ("DPO Art.3(1)(c)", "User control: no unauthorised use of systems over data links",
     "DPO Art.3", None),
    ("DPO Art.3(2)(a)", "Media control", "DPO Art.3", None),
    ("DPO Art.3(2)(b)", "Storage control", "DPO Art.3", None),
    ("DPO Art.3(2)(c)", "Transport control for disclosures and media in transit", "DPO Art.3",
     None),
    ("DPO Art.3(2)(d)", "Recovery: availability and access restored quickly after an "
                        "incident", "DPO Art.3", None),
    ("DPO Art.3(2)(e)", "Availability, reliability (faults reported) and data integrity",
     "DPO Art.3", None),
    ("DPO Art.3(2)(f)", "System security: OS and applications kept up to date and known "
                        "critical vulnerabilities closed", "DPO Art.3", None),
    ("DPO Art.3(3)(a)", "Input control: who entered or changed which data when",
     "DPO Art.3", None),
    ("DPO Art.3(3)(b)", "Disclosure control: to whom data was disclosed", "DPO Art.3", None),
    ("DPO Art.3(3)(c)", "Detection and remediation of data security breaches", "DPO Art.3",
     None),
    ("DPO Art.4", "Logging of storage, change, disclosure, deletion and access", "DPO",
     "Private controllers processing sensitive data at large scale or high-risk profiling; "
     "federal bodies"),
    ("DPO Art.5", "Processing regulations covering organisation, procedures and data "
                  "security, kept current", "DPO",
     "Private controllers processing sensitive data at large scale or high-risk profiling"),
    ("DPO Art.15", "Breach notification content; breaches documented and the record kept "
                   "for at least two years", "DPO", None),
)

FADP = {
    "slug": "ch-fadp", "name": "Swiss Data Protection Act - data security (FADP / DSG + DPO)",
    "version": "DSG 2025-07-07, DSV 2025-12-01",
    "publisher": "Swiss Confederation",
    "description": ("The security duties of the revised Federal Act on Data Protection and its "
                    "ordinance (FADP SR 235.1 as of 7 July 2025, DPO SR 235.11 as of 1 December 2025), "
                    "which bind every organisation processing personal data in "
                    "Switzerland: risk-based measures, the DPO Art. 3 control objectives, "
                    "logging, records, DPIA and breach notification to the FDPIC."),
    "source_url": "https://www.fedlex.admin.ch/eli/cc/2022/491/de",
    "licence_note": ("Swiss federal enactments, not protected by copyright (Art. 5 Copyright "
                     "Act). German, French and Italian are authentic; titles are VEYRS' "
                     "English summaries, not legal advice. A selection: data-security and "
                     "accountability articles only."),
    "is_partial": True,
    "official_control_count": None,
    "controls": _rows(_FADP, lambda ref: ref.split(" ")[0], "article"),
}
