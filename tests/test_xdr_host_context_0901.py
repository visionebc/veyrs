"""0.90.1: XDR as context -- host activity panel, and the timeline keeps the newest signals."""
from __future__ import annotations

import datetime as dt
import pathlib

import pytest

from _module_helpers import restore_module_state
from grc_support import switch
from veyrs.db import SessionLocal, set_tenant
from veyrs.features.xdr import service
from veyrs.features.xdr.models import XdrSignal

UTC = dt.timezone.utc
CONSOLE = pathlib.Path(__file__).resolve().parents[1] / "frontend" / "console"


@pytest.fixture(autouse=True)
def _mods():
    with restore_module_state():
        switch(events=True, detection=True, xdr=True)
        yield


def test_timeline_keeps_the_newest_signals_of_a_busy_host(org_a):
    org = org_a[0]
    now = dt.datetime.now(UTC)
    with SessionLocal() as s:
        set_tenant(s, org)
        s.add_all([XdrSignal(organization_id=org, ts=now - dt.timedelta(hours=100, seconds=i),
                             dataset="xdr.wazuh", domain="endpoint", kind="edr_alert", severity=46,
                             host_name="busy-0901", summary="old rootcheck") for i in range(1000)])
        s.add(XdrSignal(organization_id=org, ts=now - dt.timedelta(minutes=5), dataset="xdr.wazuh",
                        domain="endpoint", kind="edr_alert", severity=80, host_name="busy-0901",
                        summary="fresh alert"))
        s.commit()
        tl = service.timeline(s, org, "host", "busy-0901", hours=168, include_events=False)
    items = tl["items"]
    assert len(items) == 1000
    assert items[-1]["summary"] == "fresh alert"
    assert [i["ts"] for i in items] == sorted(i["ts"] for i in items)


def test_host_panel_is_registered_on_finding_and_asset_pages():
    app = (CONSOLE / "app.js").read_text(encoding="utf-8")
    xdr = (CONSOLE / "modules" / "xdr.js").read_text(encoding="utf-8")
    assert "fillPanels('asset-detail', view, { asset: a, id });" in app
    assert "panels: { 'finding-detail': hostPanel, 'asset-detail': hostPanel }" in xdr
    # signals only: raw events would make every finding page run a VQL query
    assert "?hours=168&events=false" in xdr
