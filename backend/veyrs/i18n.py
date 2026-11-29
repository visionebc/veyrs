"""Server-side translation of user-facing text: ``gettext(source, locale, **vars)``.

The same scheme as the console (docs/functional/i18n.md): a message is keyed
by its ENGLISH source text, with ``{name}`` placeholders; a catalog
``veyrs/i18n/<lang>.json`` maps source -> translation. A missing catalog or a
missing string falls back to English, string by string, so an untranslated
message is never an error and never an empty answer.

Used for API error details a person reads (the module switches' 409s), report
labels, and the display fields of the code-defined catalogs the API serves
(``localize``; the catalogs are listed in ``veyrs.i18n_catalogs``). API *codes*
(``module_disabled``) and identifiers are never translated: clients match on
them. ``N_`` marks a literal for scripts/i18n-extract-api.py without
translating it on the spot.

Locale resolution (``resolve_locale``): the signed-in user's stored language
(``users.locale``, the same column notifications use) when it is one of
``LANGUAGES``, else the first supported language of ``Accept-Language``,
else English.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

#: The console and API languages, in menu order: (code, native name).
LANGUAGES: tuple[tuple[str, str], ...] = (
    ("en", "English"),
    ("de", "Deutsch"),
    ("es", "Español"),
    ("fr", "Français"),
    ("it", "Italiano"),
)
CODES = tuple(code for code, _ in LANGUAGES)
DEFAULT = "en"
CATALOG_DIR = Path(__file__).resolve().parent / "i18n"

_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_lock = threading.Lock()
_catalogs: dict[str, dict[str, str]] = {}


def normalize(locale: str | None) -> str | None:
    """'de-CH' / 'DE_ch' / 'de' -> 'de'; anything unsupported -> None."""
    if not locale:
        return None
    code = str(locale).strip().replace("_", "-").split("-")[0].lower()
    return code if code in CODES else None


def catalog(locale: str) -> dict[str, str]:
    code = normalize(locale) or DEFAULT
    if code == DEFAULT:
        return {}
    cached = _catalogs.get(code)
    if cached is not None:
        return cached
    with _lock:
        path = CATALOG_DIR / f"{code}.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
        except (OSError, ValueError):
            data = {}
        _catalogs[code] = {str(k): str(v) for k, v in data.items() if isinstance(v, str) and v}
        return _catalogs[code]


def reload() -> None:
    """Drop cached catalogs (tests; a catalog edited on a running node)."""
    with _lock:
        _catalogs.clear()


def _fill(template: str, values: dict[str, Any]) -> str:
    return _PLACEHOLDER.sub(lambda m: str(values[m.group(1)]) if m.group(1) in values
                            else m.group(0), template)


def gettext(source: str, locale: str | None = None, /, **values: Any) -> str:
    """Translate ``source`` into ``locale`` and fill its ``{placeholders}``.

    A translation that lost or invented a placeholder is not used (the
    English source is): a message missing the module name it is about is
    worse than an English one.
    """
    text = catalog(locale or DEFAULT).get(source) or source
    if text is not source and set(_PLACEHOLDER.findall(text)) != set(_PLACEHOLDER.findall(source)):
        text = source
    return _fill(text, values)


def N_(source: str) -> str:  # noqa: N802 - the gettext_noop convention
    """Mark a literal as a display string without translating it here.

    The string is translated later, where the request's locale is known
    (``gettext(value, locale)`` / ``localize``). ``scripts/i18n-extract-api.py``
    collects every literal passed to ``N_`` or ``gettext`` into ``en.json``.
    """
    return source


def localize(obj: Any, locale: str | None, keys: frozenset[str] | set[str],
             maps: frozenset[str] | set[str] = frozenset()) -> Any:
    """A copy of a catalog payload with its display fields translated.

    ``keys``: dict keys whose string value is display text (``label``,
    ``summary``...), at any depth. ``maps``: dict keys whose value is a
    ``{identifier: display text}`` mapping. Everything else -- keys, codes,
    identifiers, numbers -- is copied unchanged. For CATALOGS only (code-defined
    vocabularies): never pass user or tenant data through it.

    English returns the object itself; the source objects (module registry,
    step registries, frozen specs) are never modified, so a cached registry
    cannot freeze one caller's language for everybody.
    """
    code = normalize(locale) or DEFAULT
    if code == DEFAULT:
        return obj

    def tr(value: Any) -> Any:
        return gettext(value, code) if isinstance(value, str) and value else value

    def walk(x: Any) -> Any:
        if isinstance(x, dict):
            out = {}
            for k, v in x.items():
                if k in keys and isinstance(v, str):
                    out[k] = tr(v)
                elif k in maps and isinstance(v, dict):
                    out[k] = {mk: tr(mv) for mk, mv in v.items()}
                else:
                    out[k] = walk(v)
            return out
        if isinstance(x, (list, tuple)):
            return [walk(v) for v in x]
        return x

    return walk(obj)


def display_strings(obj: Any, keys: frozenset[str] | set[str],
                    maps: frozenset[str] | set[str] = frozenset()) -> set[str]:
    """Every string ``localize(obj, ..., keys, maps)`` would translate (extraction)."""
    out: set[str] = set()

    def walk(x: Any) -> None:
        if isinstance(x, dict):
            for k, v in x.items():
                if k in keys and isinstance(v, str):
                    if v:
                        out.add(v)
                elif k in maps and isinstance(v, dict):
                    out.update(mv for mv in v.values() if isinstance(mv, str) and mv)
                else:
                    walk(v)
        elif isinstance(x, (list, tuple)):
            for v in x:
                walk(v)

    walk(obj)
    return out


def parse_accept_language(header: str | None) -> str | None:
    """The best supported language of an Accept-Language header, by q-value."""
    if not header:
        return None
    best: list[tuple[float, int, str]] = []
    for i, part in enumerate(header.split(",")):
        bits = part.strip().split(";")
        code = normalize(bits[0])
        if not code:
            continue
        q = 1.0
        for b in bits[1:]:
            b = b.strip()
            if b.startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        if q > 0:
            best.append((-q, i, code))
    return sorted(best)[0][2] if best else None


def resolve_locale(*, user_locale: str | None = None, accept_language: str | None = None) -> str:
    return normalize(user_locale) or parse_accept_language(accept_language) or DEFAULT


def request_locale(request, session=None, principal=None) -> str:  # noqa: ANN001
    """Locale for one API request: the user's stored language, else the header."""
    user_locale = None
    if session is not None and principal is not None and getattr(principal, "user_id", None):
        from .models.tenancy import User

        user = session.get(User, principal.user_id)
        user_locale = getattr(user, "locale", None)
    header = request.headers.get("accept-language") if request is not None else None
    return resolve_locale(user_locale=user_locale, accept_language=header)
