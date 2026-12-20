"""Server-side i18n (veyrs/i18n.py): source-keyed catalogs, per-string fallback.

The English catalog is the list of every source string the backend passes to
`gettext`/`N_` with a literal plus every display string of the code-defined
catalogs the API localizes (veyrs.i18n_catalogs), built by
scripts/i18n-extract-api.py, so a translator always has the complete set and
a new message cannot ship without being listed.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from veyrs import i18n, modules

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend" / "veyrs"
PH = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@pytest.fixture(autouse=True)
def _fresh():
    i18n.reload()
    yield
    i18n.reload()


def test_fallback_is_english_per_string(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"de": {"Hello {name}": "Hallo {name}"}})
    assert i18n.gettext("Hello {name}", "de", name="Ana") == "Hallo Ana"
    assert i18n.gettext("Not translated", "de") == "Not translated"
    assert i18n.gettext("Hello {name}", "rm", name="Ana") == "Hello Ana"   # withdrawn (0.48)
    assert i18n.gettext("Hello {name}", None, name="Ana") == "Hello Ana"
    assert i18n.gettext("Hello {name}", "xx", name="Ana") == "Hello Ana"


def test_a_translation_that_drops_a_placeholder_is_not_used(monkeypatch):
    monkeypatch.setattr(i18n, "_catalogs", {"fr": {"{n} findings": "Des résultats"}})
    assert i18n.gettext("{n} findings", "fr", n=3) == "3 findings"


def test_a_placeholder_named_like_a_parameter_is_fine():
    assert i18n.gettext("Unsupported language {locale}.", "en", locale="xx") == \
        "Unsupported language xx."


@pytest.mark.parametrize("header,expected", [
    ("de-CH,de;q=0.9,en;q=0.8", "de"),
    ("en;q=0.2, it;q=0.9", "it"),
    ("rm, de;q=0.5", "de"),                 # Romansh withdrawn in 0.48
    ("ja,zh;q=0.9", None),
    ("fr;q=0, it", "it"),
    ("", None),
    (None, None),
])
def test_accept_language(header, expected):
    assert i18n.parse_accept_language(header) == expected


def test_the_stored_language_wins_over_the_header():
    assert i18n.resolve_locale(user_locale="it", accept_language="de") == "it"
    assert i18n.resolve_locale(user_locale=None, accept_language="de") == "de"
    assert i18n.resolve_locale(user_locale="xx", accept_language=None) == "en"


def test_the_five_languages():
    # Romansh was withdrawn in 0.48 (owner request).
    assert i18n.CODES == ("en", "de", "es", "fr", "it")


def _extractor():
    import importlib.util

    spec = importlib.util.spec_from_file_location("i18n_extract_api", ROOT / "scripts" / "i18n-extract-api.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_english_catalog_is_exactly_what_the_extractor_builds():
    """en.json = every gettext()/N_() literal + every display catalog string
    (scripts/i18n-extract-api.py). Stale either way fails: a new label without
    its entry, or an entry nothing serves any more."""
    en = json.loads((BACKEND / "i18n" / "en.json").read_text(encoding="utf-8"))
    assert all(k == v for k, v in en.items()), "en.json maps every source to itself"
    built = _extractor().build()
    assert set(built) - set(en) == set(), \
        f"run scripts/i18n-extract-api.py; missing: {sorted(set(built) - set(en))[:20]}"
    assert set(en) - set(built) == set(), f"no longer used: {sorted(set(en) - set(built))[:20]}"


def test_the_source_scan_finds_literals_by_reference_too():
    sources = _extractor().source_strings()
    for enabled in (True, False):                  # DependencyConflict.source, via N_()
        assert modules.DependencyConflict("a", enabled, ["b"]).source in sources
    assert "Executive security report" in sources  # a gettext() literal


@pytest.mark.parametrize("lang", [c for c in i18n.CODES if c != "en"])
def test_every_backend_catalog_is_valid(lang):
    en = json.loads((BACKEND / "i18n" / "en.json").read_text(encoding="utf-8"))
    path = BACKEND / "i18n" / f"{lang}.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    assert isinstance(data, dict)
    assert set(data) <= set(en), f"{lang}: unknown keys {sorted(set(data) - set(en))}"
    for k, v in data.items():
        assert set(PH.findall(v)) == set(PH.findall(k)), f"{lang}: placeholders differ in {k!r}"
