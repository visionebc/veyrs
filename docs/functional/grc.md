---
title: GRC (governance, risk and compliance)
purpose: Describe the GRC module - the framework library and its licence position, the cross-framework mapping, policies, automatic and manual evidence, assessments, statement of applicability, treatment plans, exceptions, audit packages and finding-to-control links.
scope: The optional module `grc` (feature package backend/veyrs/features/grc, API tag "GRC" under /grc, three jobs, console module grc.js). It extends the built-in Compliance section (functional/compliance.md); it does not replace it.
version: 0.93.0
verified: 2026-12-20
status: Verified
sources: [backend/veyrs/features/grc/__init__.py, backend/veyrs/features/grc/catalog/__init__.py, backend/veyrs/features/grc/catalog/iso.py, backend/veyrs/features/grc/catalog/cis.py, backend/veyrs/features/grc/catalog/regulatory.py, backend/veyrs/features/grc/catalog/swiss.py, backend/veyrs/features/grc/catalog/mapping.py, backend/veyrs/features/grc/service.py, backend/veyrs/features/grc/evidence.py, backend/veyrs/features/grc/governance.py, backend/veyrs/features/grc/assessments.py, backend/veyrs/features/grc/package.py, backend/veyrs/features/grc/api.py, frontend/console/modules/grc.js, scripts/grc-build-catalogs.py, tests/test_mod_grc_library.py, tests/test_mod_grc_evidence.py, tests/test_mod_grc_workflow.py]
related: [functional/compliance.md, functional/risk-register.md, functional/dashboards.md, functional/reporting.md]
---

# GRC

The `grc` module (name "GRC", domain "Governance, Risk & Compliance",
**off by default**, depends on the built-in `compliance` section) turns the
compliance catalogue into a working GRC programme (`features/grc/__init__.py:14-41`). It never states
conformance: statuses are the organization's own assessed claims, and
automatic evidence is a measurement for an assessor to weigh.

Console: a *Governance* menu group before *Reporting* with *GRC posture*
(tabs Posture, Framework library, Automatic evidence), *Assessments*,
*Policies*, *Risk treatment*, *Exceptions* and *Audit packages*
(`registerModule`, `frontend/console/modules/grc.js:673-686`); every page carries
the 0.91.0 ⓘ *About this section* help (`PAGE_HELP` keys `grc`, `grc-assessments`,
`grc-policies`, `grc-treatment`, `grc-exceptions`, `grc-packages`). The
console never calls `POST /grc/library/seed`, `GET /grc/mappings`,
`GET /grc/attack/{technique_id}/controls`,
`GET /grc/assessments/{id}/snapshots/{snapshot_id}`, `PATCH /grc/policies/{id}`
or `DELETE /grc/treatment-plans/{id}`: those are API only.

## Framework library

| Catalogue | Shipped | Licence position |
|---|---|---|
| ISO/IEC 27001:2022 Annex A | 93 control identifiers in 4 themes, short descriptions written by VEYRS | Copyright ISO/IEC: no titles or text from the standard. Import a licensed copy to add the text. |
| ISO/IEC 27002:2022 | the same 93, with VEYRS-assigned attributes (control type, cybersecurity concept) using the standard's attribute taxonomy | Copyright ISO/IEC: the attribute *values* are VEYRS' own classification. |
| NIST CSF 2.0 | 6 functions, 22 categories, 106 subcategories with text | U.S. Government work; generated from the NIST CPRT export. |
| NIST SP 800-53 Rev. 5 | 20 families, 300 base controls and 714 enhancements with statement text and LOW/MODERATE/HIGH baseline membership (160 withdrawn controls omitted) | U.S. Government work; generated from NIST's OSCAL catalog. |
| CIS Controls v8 | 18 controls, 153 safeguards with the lowest Implementation Group (56 IG1, 74 more in IG2, 23 more in IG3) and VEYRS one-line descriptions | CC BY-NC-ND 4.0: the safeguard text, and any commercial use of it, needs the CIS document/licence. |
| OWASP ASVS 4.0.3 | 14 chapters, 71 sections, 286 requirements with text, L1/L2/L3 and CWE | CC BY-SA 3.0, attribution in the licence note; the generated file is under the same licence. |
| PCI DSS 4.0.1 | 12 principal and 63 defined requirements plus the five third-level requirements vulnerability data evidences (6.3.1-6.3.3, 11.3.1-11.3.2), VEYRS descriptions | Copyright PCI SSC: identifiers only. |
| DORA (Reg. (EU) 2022/2554) | Articles 5-14, 16-19, 23-30 and 45 (the obligations on financial entities), with official headings and VEYRS summaries | EU law, reused under Commission Decision 2011/833/EU. Articles 31-44 (oversight) are not entity obligations. |
| NIS2 (Dir. (EU) 2022/2555) | Art. 20, Art. 21(1)-(4) including (2)(a)-(j), Art. 23 | EU law. |
| GDPR (Reg. (EU) 2016/679) | Art. 5(1)(a)-(f) and 5(2), 24, 25(1)-(2), 28, 30, 32-35 | EU law. |
| Swiss ISA / ISG (SR 128, 1 Oct 2025) | Art. 6-24 (general measures), 29, 59-63 (facility security), 73b and 74a-74h (24-hour cyber-attack reporting for the critical infrastructure of Art. 74b, CHF 100,000 fine) | Swiss enactment, no copyright (Art. 5 CopA). Each row says who it binds (`meta.applies`). |
| Swiss CSO / CSV (SR 128.51, 1 Apr 2025) | Art. 6 (90-day vulnerability disclosure), 9-11 (information sharing), 12-17 (exemptions, reportable attacks, report content, 14-day completion) | Swiss enactment. |
| Swiss Si001 v5.1 (5 Jul 2024) | Every requirement of chapter 4 (O, P, T, I always; S, A, Z where present; (*) = documented deviation allowed) and the chapter 3 principles | Official federal directive (BACS, now SEPOS). VEYRS English summaries of the German text. |
| Swiss FADP / DSG + DPO / DSV | FADP Art. 7-9, 12, 22, 24; DPO Art. 1-5 (Art. 3 control objectives one by one) and 15 | Swiss enactments. |
| MITRE ATT&CK | referenced by technique ID only, from the mapping table | The technique catalogue belongs to the detection module. |

The Swiss catalogues (0.89.0, slugs `ch-isa`, `ch-cso`, `ch-si001`, `ch-fadp`) live in `backend/veyrs/features/grc/catalog/swiss.py:143-471`; they arrived with library version `2026.12.1` (`LIBRARY_VERSION`, `catalog/__init__.py:33`), installed by the next `grc.seed_library` run. They were
read from the official texts (fedlex consolidated versions, SEPOS for Si001); every row
carries `meta.applies`, shown as a chip, naming who it binds. Their crosswalk rows
(`mapping._SWISS`) are VEYRS analysis: there is no official Swiss crosswalk.

The three generated files (`catalog/generated/*.json`) come from
`scripts/grc-build-catalogs.py`, which records the sha256 of each input
publication. The library is installed by the job `grc.seed_library` (and
`POST /grc/library/seed`, platform administrators). Frameworks the core
already seeds (ISO 27001/27002, CSF 2.0, CIS v8) are **extended in place** --
same rows, so tenants keep their implementations and evidence -- and
recorded as adopted in `installation_settings['compliance_catalog']`, which
stops `veyrs init-db` from reverting them to the smaller built-in subset. A
control that carries imported licensed text keeps its imported title.

## Cross-framework mapping

`catalog/mapping.py` holds 21 curated concepts (vulnerability management,
patching, asset inventory, MFA, access review, logging, monitoring, incident
response, backup, secure configuration, threat intelligence, risk assessment and treatment,
security testing, secure development, supplier security, policy, awareness,
cryptography, change management, privacy accountability). Each lists the
member controls per framework, ATT&CK technique IDs, the automatic
collectors that measure it and its **basis** ("NIST informative reference"
where NIST publishes the link, otherwise "VEYRS analysis"). Example:
ISO A.8.8 <-> CSF ID.RA-01/ID.RA-08/PR.PS-02 <-> 800-53 RA-5/SI-2 <-> CIS
7.1-7.7 <-> PCI 6.3/11.3. Every response labels it "VEYRS mapping
(editorial, not publisher-endorsed)". A test checks that every member
reference exists in its catalogue.

## Evidence

* **Manual**: documents, screenshots, configuration, tickets, attestations
  through the core endpoint `POST /compliance/controls/{id}/evidence`.
* **Automatic** (`evidence.py`, job `grc.collect_evidence` every 6 h, or
  `POST /grc/collectors/run`): vulnerability scan coverage, KEV exposure, SLA
  compliance, patch latency, asset inventory ownership, MFA policy, access
  review (dormant accounts), log collection (event source health), incident
  response metrics (cases), intelligence feed currency (last successful NVD,
  KEV and EPSS run, plus enabled threat sources, within 7 days), risk
  register currency, policy currency. Backup verification is reported
  `unavailable`: VEYRS holds no backup data.
* **Modules decide what is measured** (0.90.0, `REQUIRES`, `features/grc/evidence.py:46-51`):
  log collection needs `events`, incident response `cases`, risk register
  currency `risk_register`, policy currency `grc`. With a required module
  off the collector is `unavailable`, writes nothing, and its earlier
  evidence is flagged `module_off`: kept in the history, never counted as
  fresh (control summary, posture, SoA, assessment evidence picker). The
  posture reports per framework `measurable_controls` (a collector measures
  them with the modules on now), `needs_modules` (controls a switched-off
  module would make measurable, per module) and `manual_only_controls`;
  `GET /grc/posture` lists the switched-off modules in `modules_off`.
* Every item carries source, query (in words), the raw measurement, a
  coverage block (measured/total/ratio), collection time and freshness
  (`valid_until`). Outcomes are `supporting`, `contradicting`,
  `insufficient_coverage` or `informational` -- never "compliant".
* **Coverage first**: an outcome that rests on the absence of findings
  (no KEV past SLA) is `supporting` only when at least 90 % of active assets
  were positively scanned in 30 days (succeeded scan job or a scanner
  sighting). Ratios on fewer than 10 records are `insufficient_coverage`.
* Recording evidence never changes a control's status. Identical fresh
  evidence is deduplicated; evidence on mapped controls is shown once with
  "also on N mapped controls".
* `record_evidence(session, org_id, control_ref, *, source, summary,
  payload, collected_at)` (`features/grc/service.py:210`) is the public
  function other modules call; it refuses verdict words and returns None
  while grc is off or the control is unknown.

## Policies

Versioned documents (`grc_policies`, `grc_policy_versions`): owner, category,
review period, mapped controls (`slug:ref`), immutable versions with sha256,
draft -> in review -> approved (four eyes: the author of a version cannot
approve it; `grc:admin`), superseded versions kept, retire. A new draft of an
approved policy keeps the approved version in force until it is approved.

## Assessments, SoA, audit packages

* An assessment is the core `compliance_assessments` row plus a scope
  (asset tags, asset ids, teams, environments, business units, description,
  exclusions) and per-control results (`grc_control_results`, append-only:
  the newest row is current, all rows are the history). Statuses:
  implemented / partial / not implemented / not applicable; N/A needs a
  justification, implemented/partial need evidence or a justification. The
  result also updates the core implementation record.
* Snapshots (`grc_assessment_snapshots`) freeze the results with a sha256;
  completion takes a final snapshot and runs the core completion (gaps).
* Statement of applicability: `GET /grc/frameworks/{id}/soa?assessment_id=&format=json|csv|xlsx|pdf`
  -- every control with applicability, status and its source, justification,
  assessor, fresh evidence, mapped policies and active exceptions. Unassessed
  controls stay visible as "unknown".
* Audit package: `POST /grc/audit-packages` builds a ZIP (manifest with the
  sha256 of every file, summary PDF, SoA CSV, one JSON per control with
  result/history/evidence/findings/exceptions/policies, evidence index,
  findings list, approved policy texts) and stores it; `format=pdf` returns
  the summary only. Packages are re-downloadable byte for byte; the job
  `grc.lifecycle` keeps the newest 50 per organization and deletes older ones
  (`prune`, `features/grc/package.py:170`).

## Treatment plans and exceptions

* Treatment plans (`grc_treatment_plans`) attach to a risk-register entry:
  strategy (mitigate/transfer/avoid/accept), controls, owner, due date,
  actions with done flags (progress), target residual score.
* Exceptions (`grc_exceptions`) bind a control to the existing risk
  acceptance workflow: approval (`grc:admin`, not the requester) needs an
  **active** risk acceptance; the exception expires with it (job
  `grc.lifecycle`) or on its own date, whichever is first.
  `GET /exceptions` is paged: `status`, `offset`, `limit` (default 100, at
  most 500), newest first, with `total`; the console asks for 500 and says
  "N of T rows" when there are more.

## Finding <-> control links

One finding links to many controls (`POST /grc/findings/{id}/controls`,
stored in the core `control_risk_links`), with suggestions from the mapping
(vulnerability management and patching concepts; ATT&CK techniques when
given).

## API (prefix /grc, tag "GRC")

GET /library · POST /library/seed · GET /frameworks/{id}/controls ·
GET /controls/{id} · GET /mappings · GET /attack/{technique}/controls ·
GET /posture · GET /collectors · POST /collectors/run ·
GET|POST /findings/{id}/controls · DELETE /findings/{id}/controls/{control_id} ·
GET|POST /policies · GET|PATCH /policies/{id} · POST /policies/{id}/versions ·
POST /policies/{id}/submit · POST /policies/{id}/versions/{number}/approve ·
POST /policies/{id}/retire · GET|POST /assessments · GET /assessments/{id} ·
PUT /assessments/{id}/scope · GET /assessments/{id}/results ·
PUT /assessments/{id}/results/{control_id} · GET .../history ·
POST /assessments/{id}/snapshots · GET .../snapshots/{sid} ·
POST /assessments/{id}/complete · GET /frameworks/{id}/soa ·
GET|POST /treatment-plans · PATCH|DELETE /treatment-plans/{id} ·
GET|POST /exceptions · POST /exceptions/{id}/decision ·
GET|POST /audit-packages · GET /audit-packages/{id}/download.

Permissions: grc:read / grc:write / grc:admin (approve, decide, seed) /
grc:delete; manual evidence uses evidence:write. Every write is audited
(`grc.*`). Team-scoped principals are refused (tag in `REFUSED_TAGS`).

## Status

Verified in code; tested by `tests/test_mod_grc_library.py`,
`tests/test_mod_grc_evidence.py` and `tests/test_mod_grc_workflow.py`. The
mapping is installation-wide reference data in `catalog/mapping.py`; there is
no per-tenant custom mapping.
