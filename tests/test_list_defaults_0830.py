"""0.83.0 (owner request): what a person selects on a list (filters, layout,
group by, order) can be saved to their profile, so the list always opens the
same way for them. Stored in `users.preferences.list_defaults`, merged per
list; "" removes one list's default."""
from pathlib import Path

import pytest

URL = "/api/v1/auth/me/preferences"
SRC = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()


def test_each_list_keeps_its_own_default_and_one_can_be_removed(client, admin_a):
    client.patch(URL, json={"list_defaults": {"findings": "", "assets": ""}}, headers=admin_a)
    r = client.patch(URL, json={"list_defaults": {"findings": "by=team&severity=critical"}}, headers=admin_a)
    assert r.status_code == 200
    client.patch(URL, json={"list_defaults": {"assets": "layout=list&type=vm"}}, headers=admin_a)
    got = client.get(URL, headers=admin_a).json()["list_defaults"]
    # merged per list: saving Assets left Findings alone
    assert got["findings"] == "by=team&severity=critical" and got["assets"] == "layout=list&type=vm"
    # another preference key leaves them alone too
    client.patch(URL, json={"ui_appearance": "dark"}, headers=admin_a)
    client.patch(URL, json={"list_defaults": {"findings": ""}}, headers=admin_a)
    got = client.get(URL, headers=admin_a).json()["list_defaults"]
    assert "findings" not in got and got["assets"] == "layout=list&type=vm"
    client.patch(URL, json={"list_defaults": {"assets": ""}}, headers=admin_a)


@pytest.mark.parametrize("body", [
    {"list_defaults": {"Findings": "x=1"}},            # not a route name
    {"list_defaults": {"../admin": "x=1"}},
    {"list_defaults": {"findings": "x" * 2001}},       # bounded value
    {"list_defaults": {f"l{i}": "a=1" for i in range(101)}},
])
def test_only_bounded_route_defaults_are_stored(client, admin_a, body):
    assert client.patch(URL, json=body, headers=admin_a).status_code == 422


def test_the_bare_list_opens_as_the_default_and_clear_shows_the_bare_list():
    assert "if (![...params.keys()].length && listDefaults[route]) {" in SRC
    assert "listDefaults = (p && p.list_defaults) || {};" in SRC
    # "Clear filters" / "Clear all" / "Saved view: none" must not bounce back to the default
    assert SRC.count('href="${base}?clear=1"') == 2
    assert ": base + '?clear=1';" in SRC
    assert "const LIST_DEFAULT_SKIP = ['offset', 'limit', 'clear'];" in SRC
