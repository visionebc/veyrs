"""Only a built-in catalogue may be a global framework (0.87.5).

A framework with no organization is shown to every tenant. Test fixtures once
wrote global "Tiny" frameworks into production, and tenant cleanup (which
cascades from organizations) never reached them.
"""
import uuid

import pytest
from sqlalchemy.exc import IntegrityError

from veyrs.db import SessionLocal
from veyrs.models import ComplianceFramework


def _framework(**kw):
    return ComplianceFramework(slug=f"g-{uuid.uuid4().hex[:6]}", name="G", version="1",
                               publisher="T", **kw)


def test_a_global_framework_must_be_builtin():
    with SessionLocal() as session:
        session.add(_framework())
        with pytest.raises(IntegrityError, match="ck_compliance_frameworks_global_is_builtin"):
            session.flush()


def test_a_tenant_framework_and_a_builtin_are_accepted(org_a):
    with SessionLocal() as session:
        session.add_all([_framework(organization_id=org_a[0]), _framework(is_builtin=True)])
        session.flush()
        session.rollback()
