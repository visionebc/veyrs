"""A digest row has no endpoint, so the webhook transport cannot carry it (0.93.0)."""
import pytest

from veyrs.db import SessionLocal
from veyrs.services import digest


def test_a_digest_refuses_the_webhook_channel(org_a):
    with SessionLocal() as session:
        with pytest.raises(digest.DigestError):
            digest.set_policy(session, org_a[0], {"channels": ["email", "webhook"]})
        assert digest.set_policy(session, org_a[0], {"channels": ["email"]})["channels"] == ["email"]
