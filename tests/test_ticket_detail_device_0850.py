"""0.85.0: the ticket Detail card spans the row in two columns (ticket | device),
shows what the sources synced about the device, and folds external links under
Next states only when there are any."""
from pathlib import Path

APP = (Path(__file__).resolve().parents[1] / "frontend/console/app.js").read_text()
CSS = (Path(__file__).resolve().parents[1] / "frontend/console/console.css").read_text()


def _detail():
    start = APP.index("const ticketList = listView(")
    return APP[start:APP.index("$('#tr').onclick", start)]


def test_no_external_links_card_and_the_fold_only_when_linked():
    d = _detail()
    assert "<h2>External links</h2>" not in d
    assert "${links.length ? `<details class=\"tk-links" in d
    # the fold sits after Next states, inside the ticket column
    assert d.index("<dt>Next states</dt>") < d.index("tk-links")


def test_link_columns_read_what_the_api_sends():
    d = _detail()
    for key in ("r.remote_url", "r.remote_key", "r.remote_status", "connName[r.connector_id]"):
        assert key in d
    assert "r.last_synced_at" not in d and "r.connector_name" not in d


def test_device_column_reads_asset_and_synced_records():
    assert "get(`/assets/${assetId}/synced`)" in APP
    d = _detail()
    assert "loadTicketDevice($('#tk-device', view), t.asset_id)" in d
    assert "details.tk-dev" in d and "dataset.loaded" in d  # groups load each device on open
    assert "details.tk-dev" in CSS


def test_asset_page_and_ticket_share_the_synced_renderer():
    assert APP.count("${syncedRecord(rec)}") == 2
