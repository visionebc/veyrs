"""One-time codes sent by e-mail for account recovery and e-mail changes (0.44.0).

Two purposes, kept apart so a code for one can never be spent on the other:

* ``reset`` -- "I forgot my password". Sent to the account's address. Asked
  for WITHOUT signing in, so the request endpoint answers the same whether
  or not the account exists (nobody learns which addresses have accounts),
  and nothing is sent to an account that cannot use it.
* ``email`` -- "change my address". Sent to the NEW address, after the
  current password was proved; the code is the proof the person reads that
  mailbox. The pending address travels with the code, not in the request.

Same machinery and guarantees as the second-factor codes
(`security/mfa_delivery.py`): kept in Redis (shared by every app node) only as
a SHA-256 of user id + code, eight digits, valid `ACCOUNT_CODE_TTL` seconds,
single use (deleted when accepted), five wrong guesses burn it, one message per
30 s and six per 15 minutes per account. No Redis = no code: it fails closed.
"""
from __future__ import annotations

import hmac
import json
import re
import secrets
from typing import Any

from . import mfa_delivery as md

PURPOSES = ("reset", "email")
DIGITS = 8
TTL_SECONDS = 900
MAX_TRIES = 5


def _key(purpose: str, kind: str, user_id: Any) -> str:
    assert purpose in PURPOSES
    return f"veyrs:acct:{purpose}:{kind}:{user_id}"


def _message(purpose: str, code: str) -> tuple[str, str]:
    minutes = TTL_SECONDS // 60
    if purpose == "reset":
        return (f"VEYRS password reset code: {code}",
                f"Your VEYRS password reset code is {code}\n\n"
                f"It expires in {minutes} minutes and works once.\n"
                "If you did not ask to reset your VEYRS password, ignore this message: "
                "your password has not changed.\n")
    return (f"VEYRS e-mail confirmation code: {code}",
            f"Your VEYRS confirmation code is {code}\n\n"
            f"Enter it in My account to make this the e-mail address of your VEYRS account. "
            f"It expires in {minutes} minutes and works once.\n"
            "If you did not ask for this, ignore this message.\n")


def issue(user: Any, purpose: str, address: str, *, payload: dict | None = None) -> str:
    """Send a fresh code to `address`; return the address masked.

    Raises mfa_delivery.Throttled (nothing sent) or DeliveryError (nothing stored).
    """
    st = md.store()
    sent = _key(purpose, "sent", user.id)
    if st.get(sent):
        raise md.Throttled("a code was sent less than 30 seconds ago", st.ttl(sent) or md.RESEND_SECONDS)
    count = _key(purpose, "count", user.id)
    if st.incr(count, md.WINDOW_SECONDS) > md.MAX_SENDS_PER_WINDOW:
        raise md.Throttled("too many codes were sent to this account; wait a few minutes",
                           st.ttl(count) or md.WINDOW_SECONDS)
    code = f"{secrets.randbelow(10 ** DIGITS):0{DIGITS}d}"
    subject, body = _message(purpose, code)
    md.send_email(address, subject, body)          # raises DeliveryError: nothing stored
    st.set(_key(purpose, "otp", user.id),
           json.dumps({"h": md._digest(user.id, code), "p": payload or {}}), TTL_SECONDS)
    st.delete(_key(purpose, "tries", user.id))
    st.set(sent, "1", md.RESEND_SECONDS)
    return md.mask_email(address)


def check(user: Any, purpose: str, code: str | None) -> dict | None:
    """The payload stored with the code, once, for the right code; else None."""
    code = re.sub(r"[\s-]", "", code or "")
    if not re.fullmatch(rf"\d{{{DIGITS}}}", code):
        return None
    st = md.store()
    key = _key(purpose, "otp", user.id)
    raw = st.get(key)
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        st.delete(key)
        return None
    tries_key = _key(purpose, "tries", user.id)
    tries = st.incr(tries_key, max(1, st.ttl(key)))
    if tries > MAX_TRIES:
        st.delete(key)
        return None
    if hmac.compare_digest(str(data.get("h", "")), md._digest(user.id, code)):
        st.delete(key)
        st.delete(tries_key)
        st.delete(_key(purpose, "sent", user.id))
        return data.get("p") or {}
    if tries >= MAX_TRIES:
        st.delete(key)
    return None
