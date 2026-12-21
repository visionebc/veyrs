"""ISO/IEC 27001:2022 Annex A and ISO/IEC 27002:2022 -- identifiers only.

ISO/IEC standards are copyrighted and sold by ISO and the national bodies.
What ships here is:

* the 93 control **identifiers** (5.1 ... 8.34), which are facts needed to map
  to the standard;
* a **short description written by VEYRS** for each one -- deliberately not
  the standard's control title or text -- so a list of identifiers is usable
  in a console without the licensed document open beside it;
* **VEYRS-assigned attributes** using the attribute *taxonomy* of ISO/IEC
  27002:2022 clause 4.2 (control type and cybersecurity concept). The values
  are our own classification, not a reproduction of the standard's attribute
  table, and are labelled as such in the API.

An organization that licenses the standard imports the normative text through
`POST /compliance/frameworks/{id}/controls:import`; the seed never overwrites
a control that carries imported text.
"""
from __future__ import annotations

# (number, VEYRS short description, control type, cybersecurity concept)
# control type: preventive | detective | corrective
# concept: identify | protect | detect | respond | recover
ANNEX_A: tuple[tuple[str, str, str, str], ...] = (
    # --- 5 Organizational
    ("5.1", "A management-approved set of security policies exists, is communicated and reviewed", "preventive", "identify"),
    ("5.2", "Security responsibilities are defined and assigned to named roles", "preventive", "identify"),
    ("5.3", "Conflicting duties are split so no one person controls a whole sensitive process", "preventive", "protect"),
    ("5.4", "Managers require staff to follow the security policies", "preventive", "identify"),
    ("5.5", "Contacts with regulators and authorities are kept current", "preventive", "identify"),
    ("5.6", "Contacts with security forums and professional groups are maintained", "preventive", "protect"),
    ("5.7", "Information about threats is gathered and analysed to inform defences", "preventive", "identify"),
    ("5.8", "Security is built into project management from start to finish", "preventive", "identify"),
    ("5.9", "An owned inventory of information and supporting assets is maintained", "preventive", "identify"),
    ("5.10", "Rules for acceptable use and handling of assets are defined and applied", "preventive", "protect"),
    ("5.11", "Assets are returned when employment or a contract ends", "preventive", "protect"),
    ("5.12", "Information is classified by its confidentiality, integrity and availability needs", "preventive", "identify"),
    ("5.13", "Classified information is labelled according to an agreed scheme", "preventive", "protect"),
    ("5.14", "Rules protect information transferred inside and outside the organization", "preventive", "protect"),
    ("5.15", "Physical and logical access rules are defined from business and security needs", "preventive", "protect"),
    ("5.16", "Identities are managed across their whole lifecycle", "preventive", "protect"),
    ("5.17", "Passwords and other authentication secrets are issued and handled securely", "preventive", "protect"),
    ("5.18", "Access rights are granted, reviewed, changed and removed under a defined process", "preventive", "protect"),
    ("5.19", "Security risks of using suppliers are identified and managed", "preventive", "identify"),
    ("5.20", "Supplier agreements state the security requirements that apply", "preventive", "protect"),
    ("5.21", "Security risks in the ICT product and service supply chain are managed", "preventive", "identify"),
    ("5.22", "Supplier security performance and service changes are monitored and reviewed", "preventive", "identify"),
    ("5.23", "Acquiring, using and exiting cloud services follows security requirements", "preventive", "protect"),
    ("5.24", "Incident management responsibilities and procedures are planned in advance", "corrective", "respond"),
    ("5.25", "Security events are assessed and classified to decide whether they are incidents", "detective", "detect"),
    ("5.26", "Incidents are responded to under documented procedures", "corrective", "respond"),
    ("5.27", "Lessons from incidents feed back into the controls", "preventive", "identify"),
    ("5.28", "Evidence about security events is identified, collected and preserved", "corrective", "detect"),
    ("5.29", "Security is maintained at an appropriate level during disruption", "preventive", "protect"),
    ("5.30", "ICT readiness for business continuity is planned, tested and maintained", "corrective", "respond"),
    ("5.31", "Legal, regulatory and contractual security obligations are identified and tracked", "preventive", "identify"),
    ("5.32", "Intellectual property rights are respected and protected", "preventive", "identify"),
    ("5.33", "Records are protected from loss, destruction, falsification and unauthorised access", "preventive", "identify"),
    ("5.34", "Privacy and personal data are protected according to applicable rules", "preventive", "identify"),
    ("5.35", "The security approach is reviewed independently at planned intervals", "preventive", "identify"),
    ("5.36", "Conformance with security policies and standards is reviewed regularly", "preventive", "identify"),
    ("5.37", "Operating procedures for processing facilities are documented and available", "preventive", "protect"),
    # --- 6 People
    ("6.1", "Candidates are background-checked in proportion to role and risk", "preventive", "protect"),
    ("6.2", "Employment terms state the security responsibilities of both parties", "preventive", "protect"),
    ("6.3", "Staff receive security awareness, education and role-specific training", "preventive", "protect"),
    ("6.4", "A formal disciplinary process addresses security policy violations", "corrective", "respond"),
    ("6.5", "Security duties that survive termination or role change are enforced", "preventive", "protect"),
    ("6.6", "Confidentiality agreements reflect the organization's protection needs", "preventive", "protect"),
    ("6.7", "Security measures protect information when people work remotely", "preventive", "protect"),
    ("6.8", "People have a channel to report observed or suspected security events quickly", "detective", "detect"),
    # --- 7 Physical
    ("7.1", "Perimeters protect areas holding information and processing facilities", "preventive", "protect"),
    ("7.2", "Entry to secure areas is controlled at access points", "preventive", "protect"),
    ("7.3", "Offices, rooms and facilities are physically secured", "preventive", "protect"),
    ("7.4", "Premises are monitored for unauthorised physical access", "detective", "detect"),
    ("7.5", "Facilities are protected against physical and environmental hazards", "preventive", "protect"),
    ("7.6", "Rules govern work carried out inside secure areas", "preventive", "protect"),
    ("7.7", "Desks are cleared of papers and media, and unattended screens are locked", "preventive", "protect"),
    ("7.8", "Equipment is sited and protected against environmental and access risks", "preventive", "protect"),
    ("7.9", "Assets used off-site are protected", "preventive", "protect"),
    ("7.10", "Storage media are handled securely from acquisition to disposal", "preventive", "protect"),
    ("7.11", "Facilities are protected against failure of supporting utilities", "preventive", "protect"),
    ("7.12", "Power and data cabling is protected from interception and damage", "preventive", "protect"),
    ("7.13", "Equipment is maintained to keep it available and intact", "preventive", "protect"),
    ("7.14", "Sensitive data is removed before equipment is disposed of or reused", "preventive", "protect"),
    # --- 8 Technological
    ("8.1", "Information on endpoint devices is protected", "preventive", "protect"),
    ("8.2", "Privileged access is restricted, allocated and managed", "preventive", "protect"),
    ("8.3", "Access to information is restricted according to the access rules", "preventive", "protect"),
    ("8.4", "Read and write access to source code and tooling is managed", "preventive", "protect"),
    ("8.5", "Authentication technology and procedures match the access being protected", "preventive", "protect"),
    ("8.6", "Resource use is monitored and capacity is planned", "preventive", "identify"),
    ("8.7", "Defences against malware are deployed and supported by user awareness", "preventive", "protect"),
    ("8.8", "Technical vulnerabilities are identified, evaluated and remediated in time", "preventive", "identify"),
    ("8.9", "Secure configurations are defined, applied, monitored and reviewed", "preventive", "protect"),
    ("8.10", "Information no longer needed is deleted from systems and media", "preventive", "protect"),
    ("8.11", "Data masking limits exposure of sensitive data where required", "preventive", "protect"),
    ("8.12", "Measures detect and prevent leakage of sensitive data", "detective", "protect"),
    ("8.13", "Backups of information, software and systems are made and restore-tested", "corrective", "recover"),
    ("8.14", "Processing facilities have enough redundancy to meet availability needs", "preventive", "protect"),
    ("8.15", "Logs of activity, exceptions and events are produced, protected and analysed", "detective", "detect"),
    ("8.16", "Networks, systems and applications are monitored for anomalous behaviour", "detective", "detect"),
    ("8.17", "System clocks are synchronised to approved time sources", "detective", "protect"),
    ("8.18", "Utility programs able to override controls are restricted and controlled", "preventive", "protect"),
    ("8.19", "Installing software on operational systems is controlled", "preventive", "protect"),
    ("8.20", "Networks and network devices are secured, managed and controlled", "preventive", "protect"),
    ("8.21", "Security mechanisms and service levels of network services are defined and monitored", "preventive", "protect"),
    ("8.22", "Groups of services, users and systems are separated into network segments", "preventive", "protect"),
    ("8.23", "Access to external websites is filtered to reduce exposure to malicious content", "preventive", "protect"),
    ("8.24", "Rules for using cryptography, including key management, are defined and applied", "preventive", "protect"),
    ("8.25", "Rules for the secure development of software and systems are established", "preventive", "protect"),
    ("8.26", "Security requirements are identified when developing or acquiring applications", "preventive", "protect"),
    ("8.27", "Secure engineering principles are defined and applied to system design", "preventive", "protect"),
    ("8.28", "Secure coding principles are applied to software development", "preventive", "protect"),
    ("8.29", "Security testing is defined and performed during development and acceptance", "detective", "identify"),
    ("8.30", "Outsourced development is directed, monitored and reviewed", "preventive", "identify"),
    ("8.31", "Development, test and production environments are kept separate", "preventive", "protect"),
    ("8.32", "Changes to facilities and systems follow change management", "preventive", "protect"),
    ("8.33", "Test information is selected, protected and managed", "preventive", "protect"),
    ("8.34", "Audit testing of operational systems is planned to limit disruption", "preventive", "protect"),
)

THEMES = {"5": "Organizational", "6": "People", "7": "Physical", "8": "Technological"}
THEME_TITLES = {
    "5": "Organizational controls", "6": "People controls",
    "7": "Physical controls", "8": "Technological controls",
}


def _theme_rows(prefix: str) -> list[dict]:
    return [{"ref": f"{prefix}{n}", "title": THEME_TITLES[n], "theme": THEMES[n],
             "parent": None, "text": None, "meta": {"kind": "theme"}} for n in THEMES]


def _rows(prefix: str) -> list[dict]:
    rows = _theme_rows(prefix)
    for number, description, ctype, concept in ANNEX_A:
        theme = number.split(".")[0]
        rows.append({
            "ref": f"{prefix}{number}", "title": description, "theme": THEMES[theme],
            "parent": f"{prefix}{theme}", "text": None,
            "meta": {"kind": "control",
                     "attributes": {"control_type": ctype, "cybersecurity_concept": concept,
                                    "assigned_by": "VEYRS"}},
        })
    return rows


ISO_27001 = {
    "slug": "iso-27001", "name": "ISO/IEC 27001 Annex A", "version": "2022",
    "publisher": "ISO/IEC",
    "description": ("Annex A reference control set of ISO/IEC 27001:2022: 93 controls in four "
                    "themes. VEYRS ships identifiers with its own short descriptions."),
    "source_url": "https://www.iso.org/standard/27001",
    "licence_note": ("ISO/IEC 27001:2022 is copyright ISO/IEC. VEYRS ships the 93 control "
                     "identifiers with short descriptions written by VEYRS (not the standard's "
                     "titles or text). The normative text must be obtained from ISO or a "
                     "national standards body; import your licensed copy to add it."),
    # All identifiers are present; the normative text is not, so the catalogue
    # stays flagged partial (models/compliance.py: identifiers without text).
    "is_partial": True,
    "official_control_count": 93,
    "controls": _rows("A."),
}

ISO_27002 = {
    "slug": "iso-27002", "name": "ISO/IEC 27002", "version": "2022",
    "publisher": "ISO/IEC",
    "description": ("Guidance for the 93 ISO/IEC 27001:2022 Annex A controls, with "
                    "VEYRS-assigned attributes (control type, cybersecurity concept)."),
    "source_url": "https://www.iso.org/standard/75652.html",
    "licence_note": ("ISO/IEC 27002:2022 is copyright ISO/IEC. Identifiers only, with VEYRS "
                     "descriptions; the attribute values are VEYRS' own classification using "
                     "the standard's attribute taxonomy, not its attribute table. The "
                     "implementation guidance is not shipped."),
    "is_partial": True,
    "official_control_count": 93,
    "controls": _rows(""),
}
