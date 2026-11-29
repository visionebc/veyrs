"""API display text in the caller's language (docs/functional/i18n.md, "API display text").

The module registry, job descriptions and the code-defined vocabularies the
module APIs serve (dashboard widgets, SOAR step types, Sentinel's catalog, the
network requirements, workflow actions...) are translated server-side through
`veyrs.i18n`: the user's stored language, else Accept-Language, else English.
Identifiers never change, the English answer is unchanged, and the
per-process registry cache cannot freeze one caller's language for another.
"""
from __future__ import annotations

import concurrent.futures
import dataclasses
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from tests._module_helpers import restore_module_state, switch
from tests.conftest import auth_headers
from veyrs import i18n, modules
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.remediation_plus import templates
from veyrs.features.sentinel import actions
from veyrs.models import User
from veyrs.services import network_requirements as nr

ROOT = Path(__file__).resolve().parents[1]
CAT = ROOT / "backend" / "veyrs" / "i18n"
EN = json.loads((CAT / "en.json").read_text(encoding="utf-8"))
DE = json.loads((CAT / "de.json").read_text(encoding="utf-8"))
FR = json.loads((CAT / "fr.json").read_text(encoding="utf-8"))


@pytest.fixture(autouse=True)
def _state():
    i18n.reload()
    with restore_module_state():
        yield
    i18n.reload()


def _superuser(client, org, locale: str | None = None) -> dict[str, str]:
    org_id, slug, email = org
    with SessionLocal() as s:
        set_tenant(s, org_id)
        user = s.execute(select(User).where(User.email == email)).scalar_one()
        user.is_superuser = True
        if locale:
            user.locale = locale
        s.commit()
    return auth_headers(client, email, slug)


@pytest.fixture()
def padmin(client, org_a):
    return _superuser(client, org_a)


# --------------------------------------------------------------------------
# The catalog is complete (independent of the extractor's producers)
# --------------------------------------------------------------------------
def _registry_strings() -> set[str]:
    from veyrs.features.dashboards import layouts, widgets
    from veyrs.features.sentinel import config, correlate, incident, modes, scoring
    from veyrs.features.soar import steps
    from veyrs.services import workflow

    out: set[str] = set()
    for spec in modules.registry().values():
        out |= {spec.name, spec.domain, spec.description, spec.resource_note}
        out |= {j.description for j in spec.jobs}
    for w in widgets.REGISTRY.values():
        out |= {w.title, w.description}
    for b in layouts.BUILTIN.values():
        out |= {b["name"], b["description"]}
    for st in steps.REGISTRY.values():
        out |= {st.label, st.summary}
        out |= {f.get("label", "") for f in st.fields} | {f.get("help", "") for f in st.fields}
    out |= {o["label"] for o in steps.READ_OPERATIONS.values()}
    for a in actions.CATALOG.values():
        out |= {a.label, a.summary, a.blast}
    out |= {label for _, label, _ in actions.CONTROLS} | {why for _, _, why in actions.CONTROLS}
    out |= set(scoring.LABELS.values()) | set(correlate.LAYER_LABELS.values())
    out |= {label for _, label in incident.FP_REASONS} | {label for _, label in config.GROUPS}
    out |= {s["label"] for s in config.SPEC} | {s.get("help", "") for s in config.SPEC}
    for m in [*modes.MODES, modes.CUSTOM]:
        out |= {m["label"], m["summary"], m["risk"]}
    for p in templates.PLATFORMS.values():
        out |= {p.label} | {x["label"] for x in p.params} | {x.get("help", "") for x in p.params}
    for d in nr.REGISTRY:
        out |= {d.purpose, d.used_by, d.offline, d.note or ""}
    out |= {label for _, label in nr.GROUPS} | {nr.BROWSER_TEXT, nr.INBOUND_TEXT}
    out |= set(workflow.TRIGGER_HELP.values())
    for a in workflow.ACTION_SCHEMA.values():
        out |= {a.get("label", ""), a.get("summary", ""), a.get("requires", "")}
        for f in a.get("fields", []):
            out |= {f.get("label", ""), f.get("help", "")}
            out |= {o.get("label", "") for o in f.get("options", []) if isinstance(o, dict)}
    return {s for s in out if s}


def test_every_display_string_of_the_registries_is_in_the_english_catalog():
    missing = _registry_strings() - set(EN)
    assert not missing, f"run scripts/i18n-extract-api.py: {sorted(missing)[:20]}"


@pytest.mark.parametrize("lang", ["de", "es", "fr", "it"])
def test_every_display_string_is_translated(lang):
    data = json.loads((CAT / f"{lang}.json").read_text(encoding="utf-8"))
    untranslated = sorted(k for k in _registry_strings() if not data.get(k))
    assert not untranslated, f"{lang}: {untranslated[:20]}"


# --------------------------------------------------------------------------
# localize(): copies, never mutates, keys only
# --------------------------------------------------------------------------
def test_localize_translates_display_keys_only_and_never_mutates():
    payload = {"type": "notify", "label": "Notify", "name": "Notify",
               "fields": [{"name": "to", "label": "Recipients"}], "trigger_help": {"x": "Notify"}}
    snapshot = json.loads(json.dumps(payload))
    out = i18n.localize(payload, "de", frozenset({"label"}), frozenset({"trigger_help"}))
    assert out["label"] == DE["Notify"] and out["fields"][0]["label"] == DE["Recipients"]
    assert out["trigger_help"]["x"] == DE["Notify"]
    assert out["type"] == "notify" and out["name"] == "Notify" and out["fields"][0]["name"] == "to"
    assert payload == snapshot                                   # the source is untouched
    assert i18n.localize(payload, "en", frozenset({"label"})) is payload
    assert i18n.localize(payload, None, frozenset({"label"})) is payload


def test_the_registry_is_never_modified_by_a_translation():
    before = {k: dataclasses.astuple(s) for k, s in modules.registry().items()}
    for loc in ("de", "fr", "it", "en"):
        for s in modules.registry().values():
            modules.localized(s.as_public(), loc)
    assert {k: dataclasses.astuple(s) for k, s in modules.registry().items()} == before
    assert modules.get("ai").domain == "AI Security Intelligence"


def test_concurrent_locales_do_not_leak_through_the_caches():
    ai = modules.get("ai").as_public()

    def one(loc: str) -> tuple[str, str]:
        return loc, modules.localized(ai, loc)["domain"]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, ["de", "fr", "en", "de", "fr", "en"] * 20))
    want = {"de": DE["AI Security Intelligence"], "fr": FR["AI Security Intelligence"],
            "en": "AI Security Intelligence"}
    assert all(dom == want[loc] for loc, dom in results)


# --------------------------------------------------------------------------
# The module pages
# --------------------------------------------------------------------------
def _ai_and_events(body: dict) -> tuple[dict, dict]:
    by = {m["key"]: m for m in body["modules"]}
    return by["ai"], by["events"]


def test_english_by_default_and_identifiers_unchanged(client, padmin):
    body = client.get("/api/v1/admin/modules", headers=padmin).json()
    ai, events = _ai_and_events(body)
    spec = modules.get("ai")
    assert (ai["name"], ai["domain"], ai["description"], ai["resource_note"]) == \
        (spec.name, spec.domain, spec.description, spec.resource_note)
    ev = modules.get("events")
    assert [j["description"] for j in events["jobs"]] == [j.description for j in ev.jobs]


def test_the_stored_german_language_translates_the_module_pages(client, org_a):
    h = _superuser(client, org_a, locale="de")
    body = client.get("/api/v1/admin/modules", headers=h).json()
    ai, events = _ai_and_events(body)
    assert ai["domain"] == DE["AI Security Intelligence"] != "AI Security Intelligence"
    assert ai["description"] == DE[modules.get("ai").description]
    assert ai["resource_note"] == DE["No model calls; the AI pages and endpoints disappear."]
    assert ai["name"] == DE["AI assistant"]
    ev = modules.get("events")
    assert [j["description"] for j in events["jobs"]] == [DE[j.description] for j in ev.jobs]
    # identifiers as they are
    assert ai["key"] == "ai" and events["depends"] == list(ev.depends)
    assert [j["name"] for j in events["jobs"]] == [j.name for j in ev.jobs]
    assert events["units"] == list(ev.units) and events["console"] == list(ev.console)

    jobs = {j["name"]: j for j in client.get("/api/v1/system/jobs", headers=h).json()["jobs"]}
    assert jobs["events.partitions"]["description"] == DE[ev.jobs[0].description]
    assert jobs["events.partitions"]["module"] == "events"

    sysm = client.get("/api/v1/system/modules", headers=h).json()
    names = {m["key"]: m["name"] for m in sysm["modules"] + sysm["disabled"]}
    assert names["ai"] == DE["AI assistant"] and names["events"] == DE["Security events"]
    assert sysm["locale"] == "de" and "ai" in sysm["enabled"]

    r = client.put("/api/v1/admin/modules/ai", json={"enabled": True}, headers=h)
    assert r.status_code == 200 and r.json()["domain"] == DE["AI Security Intelligence"]


def test_accept_language_applies_when_no_account_language_is_known(client, padmin, org_a):
    """An API key (no user) has no stored language: the header decides."""
    from veyrs.api.v1.updates import platform_admin
    from veyrs.main import app
    from veyrs.security.deps import Principal

    key = Principal(user_id=None, organization_id=org_a[0], label="api key", permissions=frozenset(),
                    is_superuser=True, kind="apikey")
    app.dependency_overrides[platform_admin] = lambda: key
    try:
        de = client.get("/api/v1/admin/modules", headers={**padmin, "Accept-Language": "de-CH,de;q=0.9"})
        en = client.get("/api/v1/admin/modules", headers=padmin)
        fr = client.get("/api/v1/system/jobs", headers={**padmin, "Accept-Language": "fr"})
    finally:
        app.dependency_overrides.pop(platform_admin, None)
    ai_de, _ = _ai_and_events(de.json())
    ai_en, _ = _ai_and_events(en.json())
    assert ai_de["domain"] == DE["AI Security Intelligence"]
    assert ai_de["resource_note"] == DE["No model calls; the AI pages and endpoints disappear."]
    assert ai_en["domain"] == "AI Security Intelligence"
    job = next(j for j in fr.json()["jobs"] if j["name"] == "events.partitions")
    assert job["description"] == FR[modules.get("events").jobs[0].description]


def test_two_users_in_two_languages_interleaved(client, org_a, org_b):
    de = _superuser(client, org_a, locale="de")
    fr = _superuser(client, org_b, locale="fr")
    seen = []
    for h, want in ((de, DE), (fr, FR), (de, DE), (fr, FR)):
        ai, _ = _ai_and_events(client.get("/api/v1/admin/modules", headers=h).json())
        seen.append(ai["domain"] == want["AI Security Intelligence"])
    assert all(seen), seen


# --------------------------------------------------------------------------
# Module catalogs
# --------------------------------------------------------------------------
def test_feature_catalogs_follow_the_language(client, org_a):
    switch(soar=True, dashboards=True, events=True, sentinel=True, remediation_plus=True)
    en_h = _superuser(client, org_a)
    soar_en = client.get("/api/v1/soar/catalogue", headers=en_h).json()
    assert client.put("/api/v1/auth/me/locale", json={"locale": "de"}, headers=en_h).status_code == 200
    h = en_h

    soar = client.get("/api/v1/soar/catalogue", headers=h).json()
    by_en = {s["type"]: s for s in soar_en["steps"]}
    for st in soar["steps"]:
        src = by_en[st["type"]]
        assert st["label"] == DE[src["label"]] and st["summary"] == DE[src["summary"]]
        assert [f["name"] for f in st["fields"]] == [f["name"] for f in src["fields"]]
        assert [f.get("options") for f in st["fields"]] == [f.get("options") for f in src["fields"]]
    assert soar["functions"] == soar_en["functions"] and soar["classes"] == soar_en["classes"]

    widgets = client.get("/api/v1/dashboards/widgets", headers=h).json()["widgets"]
    w = next(x for x in widgets if x["key"] == "vm.open_findings")
    assert w["title"] == DE["Open findings"] and w["renderer"] == "kpi"
    dash = client.get("/api/v1/dashboards/posture", headers=h).json()
    assert dash["name"] == DE["Security posture"] and dash["key"] == "posture"

    cat = client.get("/api/v1/sentinel/catalog", headers=h).json()
    assert {m["key"]: m["label"] for m in cat["modes"]}["alert_only"] == DE["Alert only"]
    assert cat["ack_text"] == "I understand Ultra high can block legitimate traffic without an approval"
    assert [c["label"] for c in cat["controls"]] == [DE[label] for _, label, _ in actions.CONTROLS]
    assert [c["key"] for c in cat["controls"]] == [k for k, _, _ in actions.CONTROLS]
    st = client.get("/api/v1/sentinel/settings", headers=h).json()
    assert st["groups"][0]["label"] == DE["Detection and correlation"]
    assert st["groups"][0]["settings"][0]["key"] == "enabled"

    plats = client.get("/api/v1/remediation/platforms", headers=h).json()["items"]
    assert [p["label"] for p in plats] == [DE[p.label] for p in templates.PLATFORMS.values()]
    assert [p["key"] for p in plats] == list(templates.PLATFORMS)

    net = client.get("/api/v1/admin/system/network", headers=h).json()
    assert net["browser"] == DE[nr.BROWSER_TEXT]
    nvd = next(d for d in net["destinations"] if d["key"] == "nvd")
    assert nvd["hosts"] == ["services.nvd.nist.gov"] or nvd.get("moved")
    assert nvd["purpose"] == DE["CVE records, CVSS vectors and CPE applicability (NVD API 2.0)"]
    assert any(p["key"] == "database" and p["purpose"] == DE["all state"] for p in net["platform"])

    wf = client.get("/api/v1/workflows/actions", headers=h).json()
    assert wf["action_schema"]["notify"]["label"] == DE["Notify somebody"]
    assert wf["trigger_help"]["sla.breached"] == DE["A deadline has passed with the finding still open."]
    assert "notify" in wf["actions"]
