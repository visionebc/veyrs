"""AUD-11: the six handlers that took a bare `dict` body declare a pydantic model."""
from __future__ import annotations

import pytest

from veyrs.main import app

#: (method, path, body model, a field it must declare, whether any field name is allowed)
BODIES = [
    ("post", "/api/v1/ai/scan", "ScanTextIn", "text", False),
    ("post", "/api/v1/policies/assignment/test", "AssignmentContext", None, True),
    ("put", "/api/v1/cases/settings", "CaseSettingsIn", "grouping", False),
    ("put", "/api/v1/detection/settings", "DetectionSettingsIn", None, False),
    ("put", "/api/v1/tip/settings", "TipSettingsIn", None, False),
    ("put", "/api/v1/ueba/settings", "UebaSettingsIn", "min_samples", False),
]


@pytest.mark.parametrize("method,path,model,field,open_keys", BODIES)
def test_the_body_is_a_named_model(method, path, model, field, open_keys):  # noqa: ANN001
    spec = app.openapi()
    body = spec["paths"][path][method]["requestBody"]["content"]["application/json"]["schema"]
    assert body == {"$ref": f"#/components/schemas/{model}"}
    schema = spec["components"]["schemas"][model]
    if open_keys:
        # Rule conditions may name any field; the values must be flat.
        assert schema["type"] == "object" and "anyOf" in str(schema["additionalProperties"])
    else:
        assert schema["additionalProperties"] is False and schema["properties"]
        if field:
            assert field in schema["properties"]


def test_unknown_keys_are_refused_and_known_ones_still_work(client, admin_a):
    r = client.post("/api/v1/ai/scan", headers=admin_a, json={"text": "password: hunter2hunter2", "x": 1})
    assert r.status_code == 422
    r = client.post("/api/v1/ai/scan", headers=admin_a, json={"text": "password: hunter2hunter2"})
    assert r.status_code == 200 and r.json()["has_secrets"] is True
    r = client.post("/api/v1/policies/assignment/test", headers=admin_a,
                    json={"vendor": "Fortinet", "asset_tags": ["dmz"], "kev": True})
    assert r.status_code == 200, r.text
    assert client.post("/api/v1/policies/assignment/test", headers=admin_a,
                       json={"vendor": {"nested": 1}}).status_code == 422
