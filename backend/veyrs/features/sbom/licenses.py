"""License risk classes from SPDX license expressions.

Classes, least to most restrictive for a distributor of the software:

* ``permissive``        -- MIT, BSD, Apache-2.0, ISC, ...
* ``weak_copyleft``     -- LGPL, MPL, EPL, CDDL: copyleft on the library itself;
  also a strong-copyleft license WITH a linking exception (Classpath, GCC RLE);
* ``strong_copyleft``   -- GPL, EUPL, CC-BY-SA: copyleft on the combined work;
* ``network_copyleft``  -- AGPL, SSPL, OSL, RPL: copyleft triggered by network use;
* ``unknown``           -- anything not recognised (LicenseRef-, NOASSERTION, absent).

Expressions follow SPDX annex D: ``WITH`` binds tightest, then ``AND``, then
``OR``. An ``OR`` is a choice, so it takes the LEAST restrictive operand; an
``AND`` binds every operand, so it takes the MOST restrictive. ``unknown`` ranks
above everything for ``AND`` (an unknown obligation is not a light one) and
loses every ``OR`` against a known license (the recipient may pick the known).
The table below is a classification of license identifiers, written for this
module; it is policy input, not legal advice.
"""
from __future__ import annotations

import re

CLASSES = ("permissive", "weak_copyleft", "strong_copyleft", "network_copyleft", "unknown")
RANK = {c: i for i, c in enumerate(CLASSES)}
DECISIONS = ("allow", "warn", "deny")
DEFAULT_POLICY = {"permissive": "allow", "weak_copyleft": "allow", "strong_copyleft": "warn",
                  "network_copyleft": "deny", "unknown": "warn"}

_PERMISSIVE = """
MIT MIT-0 MIT-CMU MIT-Modern-Variant X11 ISC 0BSD BSD-1-Clause BSD-2-Clause BSD-2-Clause-Patent
BSD-3-Clause BSD-3-Clause-Clear BSD-4-Clause Apache-1.0 Apache-1.1 Apache-2.0 Zlib zlib-acknowledgement
Unlicense CC0-1.0 BSL-1.0 PSF-2.0 Python-2.0 Python-2.0.1 WTFPL PostgreSQL NCSA OpenSSL SSLeay
curl Libpng libpng-2.0 IJG FTL HPND ICU Unicode-3.0 Unicode-DFS-2015 Unicode-DFS-2016 W3C W3C-20150513
AFL-2.1 AFL-3.0 Artistic-2.0 CC-BY-3.0 CC-BY-4.0 BlueOak-1.0.0 UPL-1.0 MS-PL NTP Ruby
OFL-1.1 Vim X11-distribute-modifications-variant JSON Beerware
"""
_WEAK = """
LGPL-2.0-only LGPL-2.0-or-later LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later
LGPL-2.0 LGPL-2.1 LGPL-3.0 LGPL-2.0+ LGPL-2.1+ LGPL-3.0+ MPL-1.0 MPL-1.1 MPL-2.0
MPL-2.0-no-copyleft-exception EPL-1.0 EPL-2.0 CDDL-1.0 CDDL-1.1 CPL-1.0 IPL-1.0 MS-RL APSL-2.0
CECILL-C Artistic-1.0 Artistic-1.0-Perl
"""
_STRONG = """
GPL-1.0-only GPL-1.0-or-later GPL-2.0-only GPL-2.0-or-later GPL-3.0-only GPL-3.0-or-later
GPL-1.0 GPL-2.0 GPL-3.0 GPL-1.0+ GPL-2.0+ GPL-3.0+ EUPL-1.0 EUPL-1.1 EUPL-1.2 CC-BY-SA-3.0
CC-BY-SA-4.0 CECILL-2.0 CECILL-2.1 Sleepycat QPL-1.0 ODbL-1.0
"""
_NETWORK = """
AGPL-1.0 AGPL-1.0-only AGPL-1.0-or-later AGPL-3.0 AGPL-3.0-only AGPL-3.0-or-later AGPL-3.0+
SSPL-1.0 OSL-1.0 OSL-2.0 OSL-2.1 OSL-3.0 RPL-1.1 RPL-1.5 CPAL-1.0 EUPL-1.2-network
"""
#: Exceptions that let proprietary code link against a copyleft library.
_LINKING_EXCEPTIONS = {
    "classpath-exception-2.0", "gcc-exception-2.0", "gcc-exception-3.1", "llvm-exception",
    "openjdk-assembly-exception-1.0", "font-exception-2.0", "libtool-exception",
    "autoconf-exception-2.0", "autoconf-exception-3.0", "bison-exception-2.2",
    "universal-foss-exception-1.0", "lgpl-3.0-linking-exception", "gpl-cc-1.0",
    "freertos-exception-2.0", "ecos-exception-2.0", "wxwindows-exception-3.1",
}

TABLE: dict[str, str] = {}
for _cls, _blob in (("permissive", _PERMISSIVE), ("weak_copyleft", _WEAK),
                    ("strong_copyleft", _STRONG), ("network_copyleft", _NETWORK)):
    for _ident in _blob.split():
        TABLE[_ident.lower()] = _cls
_CANONICAL = {k: k for k in TABLE}
for _cls, _blob in (("permissive", _PERMISSIVE), ("weak_copyleft", _WEAK),
                    ("strong_copyleft", _STRONG), ("network_copyleft", _NETWORK)):
    for _ident in _blob.split():
        _CANONICAL[_ident.lower()] = _ident

#: Free-text names that tools write instead of ids.
_NAMES = {
    "the mit license": "MIT", "mit license": "MIT", "apache license 2.0": "Apache-2.0",
    "apache license, version 2.0": "Apache-2.0", "apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0",
    "the apache software license, version 2.0": "Apache-2.0", "bsd license": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause", "simplified bsd license": "BSD-2-Clause",
    "gnu general public license v3": "GPL-3.0-only", "gnu general public license v2": "GPL-2.0-only",
    "gnu lesser general public license": "LGPL-2.1-or-later", "mozilla public license 2.0": "MPL-2.0",
    "eclipse public license 2.0": "EPL-2.0", "isc license": "ISC", "public domain": "CC0-1.0",
    "gnu affero general public license v3": "AGPL-3.0-only",
}


def known_id(name: str) -> str | None:
    """The SPDX id a license id or common free-text name stands for, if known."""
    key = (name or "").strip().lower()
    if key in _CANONICAL:
        return _CANONICAL[key]
    return _NAMES.get(key)


def classify_id(ident: str) -> str:
    key = ident.strip().lower()
    if key.endswith("+") and key not in TABLE:
        key = key[:-1]
    return TABLE.get(key, "unknown")


_TOKEN = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    def __init__(self, text: str):
        self.tokens = _TOKEN.findall(text)
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str | None:
        tok = self.peek()
        self.pos += 1
        return tok

    def expr_or(self) -> str:
        left = self.expr_and()
        while (self.peek() or "").upper() == "OR":
            self.take()
            right = self.expr_and()
            left = min(left, right, key=lambda c: RANK[c])
        return left

    def expr_and(self) -> str:
        left = self.expr_with()
        while (self.peek() or "").upper() == "AND":
            self.take()
            right = self.expr_with()
            left = max(left, right, key=lambda c: RANK[c])
        return left

    def expr_with(self) -> str:
        tok = self.take()
        if tok is None:
            return "unknown"
        if tok == "(":
            inner = self.expr_or()
            if self.peek() == ")":
                self.take()
            base = inner
        elif tok == ")":
            return "unknown"
        else:
            base = classify_id(tok)
        if (self.peek() or "").upper() == "WITH":
            self.take()
            exception = (self.take() or "").lower()
            if exception in _LINKING_EXCEPTIONS and base in ("strong_copyleft", "network_copyleft"):
                base = "weak_copyleft"
        return base


def classify(expression: str | None) -> str:
    """Risk class of an SPDX license expression (None/empty -> unknown)."""
    if not expression or not expression.strip() or expression.strip().upper() in ("NOASSERTION", "NONE"):
        return "unknown"
    try:
        return _Parser(expression).expr_or()
    except Exception:  # noqa: BLE001 - a malformed expression is an unknown license
        return "unknown"


def decide(license_class: str, policy: dict[str, str] | None) -> str:
    effective = {**DEFAULT_POLICY, **(policy or {})}
    value = effective.get(license_class, "warn")
    return value if value in DECISIONS else "warn"
