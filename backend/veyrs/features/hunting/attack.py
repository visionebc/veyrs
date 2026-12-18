"""ATT&CK tactics and techniques for hunting, read from the shared catalogue.

Hunting has no catalogue of its own: tactics, technique names and the
technique -> tactics mapping come from :mod:`veyrs.data.attack` (MITRE ATT&CK
Enterprise, the same copy the detection module's coverage matrix uses). The
catalogue is reference data, not a module, so this works with detection off.
Unknown technique ids found in hunts or templates are still shown, without a
name.

ATT&CK(R) is a registered trademark of The MITRE Corporation; tactic and
technique identifiers and names are used under MITRE's terms of use.
"""
from __future__ import annotations

from ...data import attack as _catalogue

#: (tactic id, short name, name) in kill-chain order.
TACTICS: tuple[tuple[str, str, str], ...] = tuple(
    (t["id"], t["shortname"], t["name"]) for t in _catalogue.tactics())
TACTIC_SHORT = frozenset(t[1] for t in TACTICS)

#: technique id -> (name, tactic short names), every technique and sub-technique.
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    t["id"]: (t["name"], tuple(t["tactics"])) for t in _catalogue.catalogue()["techniques"]}

#: Techniques without a parent: the rows of the coverage view (sub-techniques
#: appear there only once a hunt, template or rule names them).
TOP_LEVEL: frozenset[str] = frozenset(t["id"] for t in _catalogue.top_level())

tactics_of = _catalogue.tactics_of
name_of = _catalogue.name_of
