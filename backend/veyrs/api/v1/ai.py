"""AI gateway, assistant and natural-language search endpoints (spec 19/20).

Authorization note that applies to every route here: the `require(...)` on the
decorator is the *route* gate, and `gateway.invoke()` independently re-checks
the capability's own permission against the live principal. Two checks, because
a future refactor that loosens a decorator must not silently loosen what the AI
can reach.
"""
from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select

from ...models import (
    AiCapability, AiConversation, AiMessage, AiPolicy, AiProvider, CAPABILITY_PERMISSION,
    Finding,
)
from ...models.audit import AiAuditLog
from ...security.deps import CurrentPrincipal, Principal, TenantSession, require
from ...security.secrets import encrypt, mask, try_decrypt
from ...services import audit, shared_settings
from ...services.ai import (
    capabilities, connection_test, gateway, guardrails, nlquery, token_auth,
)
from .schemas import Page

router = APIRouter(prefix="/ai", tags=["ai"])


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class PolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    allow_external: bool
    allow_local: bool
    allowed_providers: list[str]
    allowed_models: list[str]
    max_external_classification: str
    max_local_classification: str
    redact_secrets: bool
    redact_pii: bool
    block_on_injection: bool
    disabled_capabilities: list[str]
    max_prompt_chars: int
    daily_call_limit: int


class PolicyWrite(BaseModel):
    allow_external: bool | None = None
    allow_local: bool | None = None
    allowed_providers: list[str] | None = None
    allowed_models: list[str] | None = None
    max_external_classification: str | None = None
    max_local_classification: str | None = None
    redact_secrets: bool | None = None
    redact_pii: bool | None = None
    block_on_injection: bool | None = None
    disabled_capabilities: list[str] | None = None
    max_prompt_chars: int | None = Field(default=None, ge=500, le=200_000)
    daily_call_limit: int | None = Field(default=None, ge=0, le=1_000_000)


class ProviderOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    slug: str
    name: str
    kind: str
    base_url: str | None
    model: str
    is_external: bool
    is_enabled: bool
    is_default: bool
    capabilities: list[str]
    last_error: str | None
    last_used_at: dt.datetime | None
    auth_mode: str | None = None
    #: Non-secret sign-in settings only; the password / client secret is never
    #: returned.
    auth_config: dict | None = None
    timeout_seconds: int
    temperature: float
    max_output_tokens: int
    direct: bool | None = None


class ProviderDetail(ProviderOut):
    api_key_masked: str | None = ""
    #: Shared by the main organization: it is only changed there.
    shared: bool = False
    #: Whether the assistant asks this one: ``used`` and, if not, ``reason`` and the change of
    #: the policy that would let it (``policy``, null when it is not a matter of the policy).
    assistant: dict[str, Any] = Field(default_factory=dict)


class ProviderWrite(BaseModel):
    slug: str = Field(min_length=1, max_length=60)
    name: str = Field(min_length=1, max_length=160)
    kind: str
    model: str = Field(min_length=1, max_length=160)
    base_url: str | None = None
    api_key: str | None = None
    is_external: bool
    is_enabled: bool = True
    is_default: bool = False
    capabilities: list[str] = Field(default_factory=list)
    #: How long the model may say nothing before VEYRS gives up.
    timeout_seconds: int = Field(default=180, ge=1, le=240)
    #: These two are not sent to ``openai`` and ``openai_compatible``.
    temperature: float = Field(default=0.1, ge=0.0, le=2.0)
    max_output_tokens: int = Field(default=1500, ge=64, le=32_000)
    #: True: asked, and signed in to, without the outbound proxy.
    direct: bool = False
    #: api_key (default) | session | oauth2 -- see services/ai/token_auth.py.
    auth_mode: str = "api_key"
    auth_config: dict[str, Any] = Field(default_factory=dict)
    #: Password (session) or client secret (oauth2). Write-only.
    auth_secret: str | None = Field(default=None, max_length=4000)


class AskRequest(BaseModel):
    question: str = Field(min_length=1, max_length=4000)
    conversation_id: uuid.UUID | None = None
    locale: str = "en"


class NlSearchRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)


class AiAnswer(BaseModel):
    text: str
    decision: str
    provider: str
    model: str
    external: bool
    degraded: bool
    block_reason: str | None = None
    #: Why no model answered, when ``degraded``.
    degraded_reason: str | None = None
    citations: list[dict] = Field(default_factory=list)
    redactions: dict = Field(default_factory=dict)
    facts: dict[str, Any] = Field(default_factory=dict)


VALID_KINDS = ("deterministic", "openai", "openai_compatible", "anthropic", "gemini", "ollama")
VALID_CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")


def _answer(result, facts: dict | None = None) -> AiAnswer:
    return AiAnswer(
        text=result.text, decision=result.decision, provider=result.provider,
        model=result.model, external=result.external, degraded=result.degraded,
        block_reason=result.block_reason, degraded_reason=result.degraded_reason,
        citations=result.citations, redactions=result.redactions, facts=facts or {},
    )


# ---------------------------------------------------------------------------
# Policy administration
# ---------------------------------------------------------------------------
@router.get("/policy", response_model=PolicyOut)
def read_policy(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> PolicyOut:
    return PolicyOut.model_validate(gateway.get_policy(session, principal.organization_id))


@router.put("/policy", response_model=PolicyOut)
def write_policy(
    payload: PolicyWrite,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> PolicyOut:
    for field in ("max_external_classification", "max_local_classification"):
        value = getattr(payload, field)
        if value is not None and value not in VALID_CLASSIFICATIONS:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"{field} must be one of {list(VALID_CLASSIFICATIONS)}")
    if payload.disabled_capabilities is not None:
        unknown = set(payload.disabled_capabilities) - set(CAPABILITY_PERMISSION)
        if unknown:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY,
                                f"unknown capabilities: {sorted(unknown)}")

    policy = session.execute(
        select(AiPolicy).where(AiPolicy.organization_id == principal.organization_id)
    ).scalar_one_or_none()
    created = policy is None
    if created:
        policy = gateway.get_policy(session, principal.organization_id)
        session.add(policy)

    before = policy.as_dict(exclude={"id", "organization_id", "created_at", "updated_at"})
    for field, value in payload.model_dump(exclude_unset=True).items():
        if value is not None:
            setattr(policy, field, value)
    session.flush()

    audit.record(
        session, action="ai.policy.updated" if not created else "ai.policy.created",
        object_type="ai_policy", object_id=policy.id,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
        changes=audit.diff(before, policy.as_dict(
            exclude={"id", "organization_id", "created_at", "updated_at"})),
    )
    session.commit()
    return PolicyOut.model_validate(policy)


# ---------------------------------------------------------------------------
# Providers
# ---------------------------------------------------------------------------
@router.get("/providers", response_model=list[ProviderDetail])
def list_providers(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> list[ProviderDetail]:
    rows = session.execute(
        select(AiProvider)
        .where(AiProvider.organization_id == principal.organization_id,
               shared_settings.in_use(session, principal.organization_id, AiProvider))
        .order_by(AiProvider.is_default.desc(), AiProvider.slug)
    ).scalars().all()
    out = []
    policy = gateway.get_policy(session, principal.organization_id)
    for row in rows:
        detail = ProviderDetail.model_validate(row)
        # A shared copy carries the main organization's key: not even its ends are shown.
        detail.api_key_masked = None if row.shared_from_id else mask(try_decrypt(row.api_key_enc))
        detail.shared = row.shared_from_id is not None
        detail.timeout_seconds = row.wait_seconds
        detail.assistant = gateway.assistant_use(session, policy, row)
        out.append(detail)
    return out


def _own_provider(session, principal: Principal, provider_id: uuid.UUID) -> AiProvider:
    provider = session.get(AiProvider, provider_id)
    if provider is None or provider.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "provider not found")
    return provider


def _host(url: str | None) -> tuple:
    parts = urlsplit(url or "")
    return parts.scheme, parts.netloc.lower()


def _apply(provider: AiProvider, payload: ProviderWrite) -> None:
    """Put a checked ``payload`` in the row. An empty secret keeps the stored one, but only
    towards the hosts it was saved for: whoever may edit the address must not be able to
    have the secret sent somewhere else."""
    def refuse(why: str) -> None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, why)

    if payload.kind not in VALID_KINDS:
        refuse(f"kind must be one of {list(VALID_KINDS)}")
    unknown = set(payload.capabilities) - set(CAPABILITY_PERMISSION)
    if unknown:
        refuse(f"unknown capabilities: {sorted(unknown)}")
    if payload.auth_mode != "api_key" and payload.kind not in token_auth.KINDS_WITH_TOKEN_AUTH:
        refuse(f"auth_mode {payload.auth_mode!r} needs kind {' or '.join(token_auth.KINDS_WITH_TOKEN_AUTH)}")
    token_mode = payload.auth_mode in token_auth.TOKEN_MODES
    column, typed = ("auth_secret_enc", payload.auth_secret) if token_mode else ("api_key_enc", payload.api_key)
    kept = getattr(provider, column) if (provider.auth_mode or "api_key") == payload.auth_mode else None
    if kept and not typed and (
            (provider.kind, _host(provider.base_url)) != (payload.kind, _host(payload.base_url))
            or token_mode and _host((provider.auth_config or {}).get("token_url"))
            != _host(payload.auth_config.get("token_url"))):
        refuse("type the key, password or client secret again: it was saved for another address")
    try:
        config = token_auth.validate_config(payload.auth_mode, payload.auth_config,
                                            has_secret=bool(typed or kept))
    except ValueError as exc:
        refuse(str(exc))
    for field, value in payload.model_dump(exclude={"api_key", "auth_mode", "auth_config", "auth_secret"}).items():
        setattr(provider, field, value)
    provider.auth_mode = payload.auth_mode if token_mode else None
    provider.auth_config = config or None
    # One credential per provider: a token mode never keeps a static key, nor the reverse.
    provider.api_key_enc = provider.auth_secret_enc = None
    setattr(provider, column, encrypt(typed) if typed else kept)


def _slug_is_free(session, principal: Principal, slug: str, but: uuid.UUID | None = None) -> None:
    taken = session.scalar(select(AiProvider.id).where(
        AiProvider.organization_id == principal.organization_id, AiProvider.slug == slug))
    if taken is not None and taken != but:
        raise HTTPException(status.HTTP_409_CONFLICT, f"provider {slug!r} already exists")


@router.post("/providers", response_model=ProviderOut, status_code=status.HTTP_201_CREATED)
def create_provider(
    payload: ProviderWrite,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> ProviderOut:
    _slug_is_free(session, principal, payload.slug)
    provider = AiProvider(organization_id=principal.organization_id)
    _apply(provider, payload)
    if payload.is_default:
        _clear_default(session, principal.organization_id)
    session.add(provider)
    session.flush()
    audit.record(
        session, action="ai.provider.created", object_type="ai_provider",
        object_id=provider.id, object_label=provider.slug,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
        changes={"kind": provider.kind, "model": provider.model,
                 "is_external": provider.is_external,
                 "auth_mode": provider.auth_mode or "api_key"},
    )
    session.commit()
    return ProviderOut.model_validate(provider)


#: What an audit entry of a provider never has: secrets, and what is not a setting.
_NOT_AUDITED = {"id", "organization_id", "created_at", "updated_at", "api_key_enc", "auth_secret_enc",
                "last_error", "last_used_at", "shared_from_id"}


@router.put("/providers/{provider_id}", response_model=ProviderOut)
def update_provider(
    provider_id: uuid.UUID,
    payload: ProviderWrite,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> ProviderOut:
    """Replace the settings of a provider.

    Leave ``api_key`` or ``auth_secret`` out to keep the stored one. It has to be sent
    again when the kind, the sign-in mode, or the host of the base URL or of the token
    URL changes (422). A provider shared by the main organization cannot be changed (409).
    """
    provider = _own_provider(session, principal, provider_id)
    if provider.shared_from_id is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this provider is shared by the main organization: change it there")
    _slug_is_free(session, principal, payload.slug, provider.id)
    before = provider.as_dict(exclude=_NOT_AUDITED)
    _apply(provider, payload)
    if payload.is_default:
        _clear_default(session, principal.organization_id)
        provider.is_default = True
    provider.last_error = None          # it was about the settings that were there before
    session.flush()
    audit.record(
        session, action="ai.provider.updated", object_type="ai_provider",
        object_id=provider.id, object_label=provider.slug,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
        changes={**audit.diff(before, provider.as_dict(exclude=_NOT_AUDITED)),
                 "key_replaced": bool(payload.api_key or payload.auth_secret)},
    )
    session.commit()
    return ProviderOut.model_validate(provider)


class ProviderTry(ProviderWrite):
    #: The saved provider these settings edit: its secret is used when none is sent.
    provider_id: uuid.UUID | None = None


@router.post("/providers/test")
def check_unsaved_provider(
    payload: ProviderTry,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> dict[str, Any]:
    """Test settings before they are saved. Saves nothing; the answer is the one of
    ``POST /ai/providers/{provider_id}/test``."""
    trial = AiProvider(organization_id=principal.organization_id)
    if payload.provider_id is not None:
        saved = _own_provider(session, principal, payload.provider_id)
        if saved.shared_from_id is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, "this provider is shared by the main organization: change it there")
        for field in ("kind", "base_url", "api_key_enc", "auth_mode", "auth_config", "auth_secret_enc"):
            setattr(trial, field, getattr(saved, field))
    _apply(trial, ProviderWrite(**payload.model_dump(exclude={"provider_id"})))
    result = _test(session, trial)
    audit.record(
        session, action="ai.provider.sign_in_tested", object_type="ai_provider",
        object_id=payload.provider_id, object_label=payload.slug,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
        # Where a typed secret was sent is what an auditor asks about a test.
        changes={"ok": result["ok"], "saved": False, "base_url": trial.base_url,
                 "token_url": (trial.auth_config or {}).get("token_url")},
    )
    session.commit()
    return result


def _test(session, provider: AiProvider) -> dict[str, Any]:
    if provider.kind == "deterministic":
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "this kind has no model to ask")
    gateway.allow_long_call(session)
    spec = gateway.build_spec(provider)
    return {"auth_mode": spec.auth.mode if spec.auth else "api_key", **connection_test.run(spec)}


@router.post("/providers/{provider_id}/test")
def check_provider_connection(
    provider_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> dict[str, Any]:
    """Sign in when the provider needs it, then ask the model one word (``reply``).

    When the base URL of an OpenAI-compatible provider answers 404 and another address of
    the same host serves the model, that address is saved (``base_url_found``,
    ``base_url_saved``). When the outbound proxy does not reach the provider and a direct
    connection does, or the reverse, that is saved too (``direct_found``, ``direct_saved``,
    and the same with ``sign_in_`` for the address it signs in to). A provider
    shared by another organization is only reported. Answers 200 with ``ok: false`` and the
    reason when it fails: a failed test is a result, not a server error. Never returns
    the token, the password or the client secret.
    """
    provider = _own_provider(session, principal, provider_id)
    result = _test(session, provider)
    changes = {"ok": result["ok"], "lifetime_source": result.get("lifetime_source")}
    mine = provider.shared_from_id is None
    for column in ("base_url", "direct"):
        if f"{column}_found" not in result:
            continue
        result[f"{column}_saved"] = mine
        if mine:
            changes[column] = {"from": getattr(provider, column), "to": result[f"{column}_found"]}
            setattr(provider, column, result[f"{column}_found"])
    if "sign_in_direct_found" in result:
        result["sign_in_direct_saved"] = mine
        if mine:
            changes["sign_in_direct"] = result["sign_in_direct_found"]
            provider.auth_config = {**(provider.auth_config or {}), "direct": result["sign_in_direct_found"]}
    if mine:
        provider.last_error = None if result["ok"] else provider.last_error
    audit.record(
        session, action="ai.provider.sign_in_tested", object_type="ai_provider",
        object_id=provider.id, object_label=provider.slug,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
        changes=changes,
    )
    session.commit()
    return result


@router.delete("/providers/{provider_id}", status_code=204, response_model=None,
               response_class=Response)
def delete_provider(
    provider_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:admin"))],
) -> None:
    provider = _own_provider(session, principal, provider_id)
    audit.record(
        session, action="ai.provider.deleted", object_type="ai_provider",
        object_id=provider.id, object_label=provider.slug,
        organization_id=principal.organization_id, actor_id=principal.user_id,
        actor_label=principal.label,
    )
    session.delete(provider)
    session.commit()


def _clear_default(session, organization_id: uuid.UUID) -> None:
    for row in session.execute(
        select(AiProvider).where(AiProvider.organization_id == organization_id,
                                 AiProvider.is_default.is_(True))
    ).scalars().all():
        row.is_default = False


# ---------------------------------------------------------------------------
# Capability endpoints
# ---------------------------------------------------------------------------
@router.get("/capabilities")
def list_capabilities(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> dict[str, Any]:
    """What this caller can actually use right now, and why not otherwise."""
    policy = gateway.get_policy(session, principal.organization_id)
    disabled = set(policy.disabled_capabilities or [])
    out = []
    for capability in AiCapability:
        needed = CAPABILITY_PERMISSION[capability.value]
        reasons = []
        if capability.value in disabled:
            reasons.append("disabled by organization policy")
        if not principal.can(needed):
            reasons.append(f"requires {needed}")
        out.append({
            "capability": capability.value,
            "permission": needed,
            "available": not reasons,
            "reasons": reasons,
        })
    provider, reason = gateway.select_provider(
        session, principal.organization_id, policy, AiCapability.ASSISTANT.value,
        gateway.ASSISTANT_CLASSIFICATION,
    )
    return {
        "capabilities": out,
        "provider": provider.slug if provider else None,
        "provider_available": provider is not None,
        "provider_reason": reason or None,
        "degraded": provider is None,
    }


@router.post("/cve/{cve_id}/analysis", response_model=AiAnswer)
def analyze_cve(
    cve_id: str,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("cve:read"))],
    locale: str = Query(default="en"),
) -> AiAnswer:
    facts, result = capabilities.analyze_cve(
        session, organization_id=principal.organization_id, cve_id=cve_id,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id, locale=locale,
    )
    session.commit()
    return _answer(result, facts)


@router.post("/findings/{finding_id}/explain", response_model=AiAnswer)
def explain_finding_risk(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("risk:read"))],
    locale: str = Query(default="en"),
) -> AiAnswer:
    finding = _get_finding(session, principal, finding_id)
    facts, result = capabilities.explain_risk(
        session, organization_id=principal.organization_id, finding=finding,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id, locale=locale,
    )
    session.commit()
    return _answer(result, facts)


@router.post("/findings/{finding_id}/remediation", response_model=AiAnswer)
def recommend_remediation(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
    locale: str = Query(default="en"),
) -> AiAnswer:
    finding = _get_finding(session, principal, finding_id)
    facts, result = capabilities.recommend_remediation(
        session, organization_id=principal.organization_id, finding=finding,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id, locale=locale,
    )
    session.commit()
    return _answer(result, facts)


@router.post("/findings/{finding_id}/ticket-draft")
def draft_ticket(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ticket:write"))],
    locale: str = Query(default="en"),
) -> dict[str, Any]:
    finding = _get_finding(session, principal, finding_id)
    draft, result = capabilities.draft_ticket(
        session, organization_id=principal.organization_id, finding=finding,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id, locale=locale,
    )
    session.commit()
    # Explicitly a DRAFT: the caller must POST /tickets to create anything.
    return {"draft": draft, "ai": _answer(result).model_dump()}


@router.post("/findings/{finding_id}/suggest-team")
def suggest_team(
    finding_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("finding:read"))],
) -> dict[str, Any]:
    finding = _get_finding(session, principal, finding_id)
    suggestion, result = capabilities.suggest_team(
        session, organization_id=principal.organization_id, finding=finding,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id,
    )
    session.commit()
    return {"suggestion": suggestion, "ai": _answer(result).model_dump()}


@router.post("/threat-summary", response_model=AiAnswer)
def threat_summary(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("intel:read"))],
    days: int = Query(default=7, ge=1, le=90),
    locale: str = Query(default="en"),
) -> AiAnswer:
    facts, result = capabilities.summarize_threats(
        session, organization_id=principal.organization_id, days=days,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id, locale=locale,
    )
    session.commit()
    return _answer(result, facts)


@router.post("/search")
def natural_language_search(
    payload: NlSearchRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> dict[str, Any]:
    out = capabilities.natural_language_search(
        session, organization_id=principal.organization_id, question=payload.question,
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id,
    )
    session.commit()
    return out


@router.get("/search/grammar")
def search_grammar(
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> dict[str, Any]:
    """The closed query grammar, so the UI can offer it and users can verify it."""
    return {
        "fields": {
            name: {"kind": spec.kind, "operators": list(spec.operators),
                   "values": list(spec.values)}
            for name, spec in nlquery.FIELDS.items()
        },
        "sortable": list(nlquery.SORTABLE),
        "max_filters": nlquery.MAX_FILTERS,
        "max_limit": nlquery.MAX_LIMIT,
    }


# ---------------------------------------------------------------------------
# Assistant conversations
# ---------------------------------------------------------------------------
@router.post("/ask", response_model=AiAnswer)
def ask(
    payload: AskRequest,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> AiAnswer:
    """Free-form assistant turn, grounded in reports, records and written texts the caller may read."""
    conversation = _resolve_conversation(session, principal, payload)

    facts, notes, citations = capabilities.ground(
        session, organization_id=principal.organization_id, question=payload.question,
        permissions=principal.permissions, is_superuser=principal.is_superuser, scope=principal.scope,
        user_id=principal.user_id,
    )

    session.add(AiMessage(
        organization_id=principal.organization_id, conversation_id=conversation.id,
        role="user", content=payload.question[:8000],
    ))

    result = gateway.invoke(
        session, organization_id=principal.organization_id,
        request=gateway.AiRequest(
            capability=AiCapability.ASSISTANT.value,
            prompt=(
                "Answer the analyst's question using only the VEYRS data below. "
                "Start with the answer itself, with its names and figures. VEYRS "
                "computed each REPORT for this question over every record the analyst "
                "may read, so its counts are exact; other lines are records that "
                "contain a name of the question. The third-party content is what this "
                "team wrote in VEYRS: comments, resolutions, decisions, documents. It is "
                "VEYRS data too. When it answers the question, start with it, without "
                "saying that other data is missing, and name the ticket or document it "
                "comes from. For figures the REPORT is right. If the filters of a REPORT are not what "
                "was asked, say what it covers. Only if the data does not contain "
                "the answer, say what is missing and which VEYRS page has it.\n\n"
                f"Question: {payload.question}"
            ),
            facts=facts,
            untrusted=notes,
            classification=gateway.ASSISTANT_CLASSIFICATION,
            locale=payload.locale,
            citations=citations,
        ),
        permissions=principal.permissions, is_superuser=principal.is_superuser,
        user_id=principal.user_id,
    )

    session.add(AiMessage(
        organization_id=principal.organization_id, conversation_id=conversation.id,
        role="assistant", content=result.text or (result.block_reason or ""),
        citations=result.citations, provider=result.provider, model=result.model,
        blocked=result.blocked, block_reason=result.block_reason,
        redactions=result.redactions, duration_ms=result.duration_ms,
    ))
    session.commit()
    return _answer(result, {"records": "\n\n".join(filter(None, [facts, notes and f"WRITTEN IN VEYRS:\n{notes}"]))})


def _resolve_conversation(session, principal: Principal, payload: AskRequest) -> AiConversation:
    if payload.conversation_id is not None:
        conversation = session.get(AiConversation, payload.conversation_id)
        if conversation is None or conversation.organization_id != principal.organization_id:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "conversation not found")
        if conversation.user_id not in (None, principal.user_id) and not principal.is_superuser:
            # Threads are private to their author: another user's questions can
            # reveal what they were investigating.
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not your conversation")
        return conversation
    conversation = AiConversation(
        organization_id=principal.organization_id, user_id=principal.user_id,
        title=payload.question[:200], locale=payload.locale,
        permission_snapshot=sorted(principal.permissions),
    )
    session.add(conversation)
    session.flush()
    return conversation


@router.get("/conversations", response_model=Page[dict])
def list_conversations(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> Page[dict]:
    statement = select(AiConversation).where(
        AiConversation.organization_id == principal.organization_id
    )
    if not principal.is_superuser:
        statement = statement.where(AiConversation.user_id == principal.user_id)
    total = session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = session.execute(
        statement.order_by(AiConversation.updated_at.desc()).limit(limit).offset(offset)
    ).scalars().all()
    return Page(
        items=[{"id": str(c.id), "title": c.title, "locale": c.locale,
                "created_at": c.created_at.isoformat(),
                "updated_at": c.updated_at.isoformat()} for c in rows],
        total=total, limit=limit, offset=offset,
    )


@router.get("/conversations/{conversation_id}")
def read_conversation(
    conversation_id: uuid.UUID,
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> dict[str, Any]:
    conversation = session.get(AiConversation, conversation_id)
    if conversation is None or conversation.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "conversation not found")
    if conversation.user_id not in (None, principal.user_id) and not principal.is_superuser:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "not your conversation")
    return {
        "id": str(conversation.id),
        "title": conversation.title,
        "locale": conversation.locale,
        "messages": [
            {"role": m.role, "content": m.content, "citations": m.citations,
             "provider": m.provider, "model": m.model, "blocked": m.blocked,
             "created_at": m.created_at.isoformat()}
            for m in conversation.messages
        ],
    }


# ---------------------------------------------------------------------------
# AI audit trail
# ---------------------------------------------------------------------------
@router.get("/audit", response_model=Page[dict])
def ai_audit(
    session: TenantSession,
    principal: Annotated[Principal, Depends(require("audit:read"))],
    decision: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> Page[dict]:
    statement = select(AiAuditLog).where(
        AiAuditLog.organization_id == principal.organization_id
    )
    if decision:
        statement = statement.where(AiAuditLog.decision == decision)
    total = session.execute(select(func.count()).select_from(statement.subquery())).scalar_one()
    rows = session.execute(
        statement.order_by(AiAuditLog.created_at.desc()).limit(limit).offset(offset)
    ).scalars().all()
    return Page(
        items=[r.as_dict() for r in rows], total=total, limit=limit, offset=offset
    )


class ScanTextIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    #: Only the first 100,000 characters are scanned.
    text: str | None = None


@router.post("/scan")
def scan_text(
    payload: ScanTextIn,
    principal: Annotated[Principal, Depends(require("ai:read"))],
) -> dict[str, Any]:
    """Dry-run the guardrails on arbitrary text.

    Operators use this to answer "would this document be allowed out?" before
    enabling an external provider. Returns the report only -- never the
    redacted text, so the endpoint cannot be used as a redaction oracle to
    confirm a guessed secret.
    """
    text = (payload.text or "")[:100_000]
    scan = guardrails.sanitize(text)
    return {
        "report": scan.report,
        "has_secrets": scan.has_secrets,
        "has_pii": scan.has_pii,
        "injection_score": scan.injection_score,
        "injection_detected": scan.injection_detected,
        "would_block": scan.injection_detected,
    }


def _get_finding(session, principal: Principal, finding_id: uuid.UUID) -> Finding:
    finding = session.get(Finding, finding_id)
    if finding is None or finding.organization_id != principal.organization_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return finding
