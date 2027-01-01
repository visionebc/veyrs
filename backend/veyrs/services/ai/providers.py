"""Provider abstraction layer (spec section 19).

One interface, several backends. The interface is deliberately narrow -- a
single `complete()` that takes a system prompt plus a user prompt and returns
text with token accounting. VEYRS does not expose provider-native tool calling
to tenants: a model that can invoke tools inside a multi-tenant security product
is an authorization boundary made of prose. Structured output is obtained by
asking for JSON and validating it against a schema we control (`capabilities`).

Every backend is optional. If none is reachable, `DeterministicProvider` still
answers -- from VEYRS data only, with no generative text. That is what keeps the
platform usable in an air-gapped install and what makes the test suite
hermetic: no test in this repo reaches the network.
"""
from __future__ import annotations

import dataclasses
import json
import logging
import re
import time
from typing import Any, Callable, Protocol

log = logging.getLogger("veyrs.ai.providers")


class ProviderError(RuntimeError):
    """Backend failed. Callers degrade; they never surface raw provider text.

    ``status`` is the HTTP status when the failure was an HTTP answer, so a
    caller can tell an expired token (401) from everything else. ``answer`` is
    the backend's own error text, kept out of the message: only the connection
    test, which sends no tenant data, may show it.
    """

    def __init__(self, message: str, *, status: int | None = None, answer: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.answer = answer


@dataclasses.dataclass(frozen=True)
class Completion:
    text: str
    provider: str
    model: str
    prompt_tokens: int | None = None
    completion_tokens: int | None = None
    duration_ms: int = 0
    degraded: bool = False   # produced without a model (deterministic fallback)


@dataclasses.dataclass(frozen=True)
class ProviderSpec:
    """Everything a backend needs, resolved from an `AiProvider` row."""

    slug: str
    kind: str
    model: str
    base_url: str | None = None
    api_key: str | None = None
    timeout_seconds: int = 180
    #: A streamed answer ends by then: the console's nginx waits 300 s for the API.
    limit_seconds: float = 240.0
    #: These two are for Anthropic, Gemini and Ollama; see `OpenAICompatibleProvider`.
    temperature: float = 0.1
    max_output_tokens: int = 1500
    #: Asked without the outbound proxy (``AiProvider.direct``).
    direct: bool = False
    #: `token_auth.TokenAuth` when the endpoint takes a renewable token instead
    #: of a static key. Typed loosely to keep this module free of that import.
    auth: Any = None


class Provider(Protocol):
    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion: ...


def _estimate_tokens(text: str) -> int:
    """~4 chars/token. Good enough for budgeting; never used for billing."""
    return max(1, len(text) // 4)


#: Reasoning models emit a chain of thought around the answer. A paired-tag
#: regex is not enough: some builds close with `</think>` having never opened a
#: `<think>`, so the unmatched closer has to be handled on its own.
_THINK_BLOCK = re.compile(r"<(think|thinking|reasoning)\b[^>]*>.*?</\1\s*>",
                          re.DOTALL | re.IGNORECASE)
_THINK_CLOSE = re.compile(r"</(?:think|thinking|reasoning)\s*>", re.IGNORECASE)
_THINK_ANY_TAG = re.compile(r"</?(?:think|thinking|reasoning)\b[^>]*>",
                            re.IGNORECASE)


def _strip_reasoning(text: str) -> str:
    """Drop a model's chain of thought, keeping only the answer.

    Applied to every backend, not just the local ones: reasoning traces are a
    property of the model, not of the transport. Suppressing them here means no
    downstream caller -- guardrails, capability schemas, the UI -- has to know
    that some models narrate before they answer.

    `think: false` on Ollama is not sufficient. This fleet's Foundation-Sec
    build ships a template with no `<think>` opener, so the runtime cannot
    detect it as a thinking model and a bare `</think>` reaches the caller
    intermittently. Two shapes were observed in production, and they put the
    answer on *opposite* sides of the marker:

      reasoning... </think> answer     -> the answer follows the marker
      answer... </think>               -> the marker is a stray terminator and
                                          the answer precedes it

    So the tail is preferred and the head is the fallback, rather than assuming
    a fixed side. Whatever survives is stripped of any leftover markers, which
    is what guarantees no raw tag reaches an analyst's browser.
    """
    cleaned = _THINK_BLOCK.sub("", text)
    matches = list(_THINK_CLOSE.finditer(cleaned))
    if matches:
        last = matches[-1]
        tail = cleaned[last.end():].strip()
        # Prefer the tail (reasoning-then-answer); fall back to the head
        # (answer-then-stray-terminator).
        cleaned = tail or cleaned[:last.start()].strip()
    cleaned = _THINK_ANY_TAG.sub("", cleaned).strip()
    cleaned = _drop_restated_answer(cleaned)
    return cleaned or text.strip()


#: A markdown heading whose only content is "Answer" (optionally "Final
#: Answer"), on its own line. Anchored to a line start and end so a sentence
#: that merely contains the word is never treated as a delimiter.
_ANSWER_HEADING = re.compile(
    r"^[ \t]*(?:#{1,6}[ \t]*|\*\*)(?:final[ \t]+)?answer\s*:?\s*(?:\*\*)?[ \t]*$",
    re.IGNORECASE | re.MULTILINE)


def _drop_restated_answer(text: str) -> str:
    """Keep only the final-answer section when a model restates itself.

    Not every reasoning model marks its chain of thought with a tag. The
    Metis/Minerva family (Foundation-Sec) writes its analysis in prose and then
    repeats the conclusion under a literal `# Answer` heading, so the tag-based
    strip above sees nothing to remove and the analyst gets the same paragraph
    twice.

    Only a heading that is *nothing but* the word "Answer" counts, and only when
    real content follows it -- a report that happens to discuss an answer keeps
    its text. If the section turns out to be trivially short, the original is
    kept: truncating a genuine answer is a worse failure than repeating one.
    """
    matches = list(_ANSWER_HEADING.finditer(text))
    if not matches:
        return text
    tail = text[matches[-1].end():].strip()
    return tail if len(tail) >= 40 else text


# ---------------------------------------------------------------------------
# Deterministic provider (always available)
# ---------------------------------------------------------------------------
class DeterministicProvider:
    """Answers from the supplied context without a model.

    This is not a mock: it is a first-class degraded mode. It echoes the
    structured VEYRS context that the capability layer already assembled and
    labels the result as degraded, so the UI can show "AI unavailable -- showing
    computed values" instead of an error page. Because it invents nothing, it is
    also the safest default for `RESTRICTED` data.
    """

    name = "deterministic"

    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion:
        started = time.monotonic()
        text = _deterministic_answer(prompt)
        return Completion(
            text=text,
            provider=spec.slug or self.name,
            model="deterministic",
            prompt_tokens=_estimate_tokens(prompt),
            completion_tokens=_estimate_tokens(text),
            duration_ms=int((time.monotonic() - started) * 1000),
            degraded=True,
        )


def _deterministic_answer(prompt: str) -> str:
    """Re-present the VEYRS FACTS block, which the capability layer always adds."""
    marker = "VEYRS FACTS:"
    if marker in prompt:
        facts = prompt.split(marker, 1)[1].strip()
        return (
            "AI generation is unavailable, so this answer is assembled directly "
            "from VEYRS data with no model involved:\n\n" + facts
        )
    return (
        "AI generation is unavailable and no structured VEYRS context was "
        "supplied for this request, so no answer can be produced."
    )


# ---------------------------------------------------------------------------
# HTTP-backed providers
# ---------------------------------------------------------------------------
#: Opening the connection is not the model thinking: a dead host fails in seconds.
CONNECT_TIMEOUT = 10.0


def _error_text(response: Any) -> str:
    """The error field of a JSON error answer; anything else is not repeated."""
    if "text/html" in response.headers.get("content-type", ""):
        return "a web page, not an answer of the model: a proxy or a load balancer in between wrote it"
    try:
        body = response.json()
    except ValueError:
        return ""
    if not isinstance(body, dict):
        return ""
    found = body.get("error") or body.get("message") or body.get("detail") or ""
    if isinstance(found, dict):
        found = found.get("message") or ""
    return str(found)[:300]


def _request(url: str, payload: dict, headers: dict, timeout: float, direct: bool) -> tuple[Any, dict]:
    """The client and the arguments to call ``url``; `ProviderError` when it may not be called."""
    import httpx  # local import: keeps `import veyrs` free of network libs

    from .. import net_guard, outbound_proxy, trust_store

    try:
        net_guard.check_url(url)
    except net_guard.OutboundBlocked as exc:
        raise ProviderError(f"outbound connection refused: {exc}") from None
    return outbound_proxy.guarded_client(trust_store.httpx_verify(), direct=direct), {
        "json": payload, "headers": headers,
        "timeout": httpx.Timeout(timeout, connect=min(timeout, CONNECT_TIMEOUT))}


def _transport_error(exc: Exception) -> ProviderError:
    return ProviderError(f"transport error: {exc.__class__.__name__}", answer=str(exc)[:300])


def _body(response: Any) -> dict:
    if response.status_code >= 400:
        # Body may contain the echoed prompt; never put it in the message.
        raise ProviderError(f"provider returned HTTP {response.status_code}",
                            status=response.status_code, answer=_error_text(response))
    try:
        return response.json()
    except ValueError as exc:
        raise ProviderError("provider returned non-JSON body") from exc


def _post_json(url: str, payload: dict, headers: dict, timeout: float, direct: bool = False) -> dict:
    client, kwargs = _request(url, payload, headers, timeout, direct)
    try:
        with client:
            response = client.post(url, **kwargs)
    except Exception as exc:  # noqa: BLE001 - any transport failure is the same to us
        raise _transport_error(exc) from exc
    return _body(response)


def _post_stream(url: str, payload: dict, headers: dict, spec: ProviderSpec) -> dict:
    """A chat completion read while it is written, returned as the one that is not streamed.

    A gateway closes a connection that says nothing for about a minute (504), and a
    model that reasons says nothing until it ends unless it is asked to stream.
    ``timeout_seconds`` is the longest silence. A gateway that does not stream answers JSON.
    """
    try:
        return _read_stream(url, {**payload, "stream": True, "stream_options": {"include_usage": True}},
                            headers, spec)
    except ProviderError as exc:
        if exc.status != 400:
            raise
    # Some gateways refuse `stream_options`: the answer matters more than its token count.
    return _read_stream(url, {**payload, "stream": True}, headers, spec)


def _read_stream(url: str, payload: dict, headers: dict, spec: ProviderSpec) -> dict:
    client, kwargs = _request(url, payload, headers, spec.timeout_seconds, spec.direct)
    text, last, end = [], {}, time.monotonic() + spec.limit_seconds
    try:
        with client, client.stream("POST", url, **kwargs) as response:
            if response.status_code >= 400 or "event-stream" not in response.headers.get("content-type", ""):
                response.read()
                return _body(response)
            for line in response.iter_lines():
                if time.monotonic() > end:
                    raise ProviderError(f"the answer did not end in {spec.limit_seconds:.0f} s")
                if not line.startswith("data:") or line[5:].strip() in ("", "[DONE]"):
                    continue
                event = json.loads(line[5:])
                if event.get("error"):
                    raise ProviderError("the provider stopped the answer with an error",
                                        answer=str(event["error"])[:300])
                for choice in (event.get("choices") or [])[:1]:
                    text.append((choice.get("delta") or {}).get("content") or "")
                last |= {k: event[k] for k in ("model", "usage") if event.get(k)}
    except ProviderError:
        raise
    except (ValueError, AttributeError) as exc:
        raise ProviderError("malformed chat completion stream") from exc
    except Exception as exc:  # noqa: BLE001 - any transport failure is the same to us
        raise _transport_error(exc) from exc
    return {**last, "choices": [{"message": {"content": "".join(text)}}]}


def chat_url(base_url: str) -> str:
    """Where an OpenAI-compatible base URL serves chat.

    Gateways use paths of their own, so a full endpoint URL is taken as it is.
    """
    base = base_url.strip().rstrip("/")
    if base.endswith("/chat/completions"):
        return base
    return base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")


class OpenAICompatibleProvider:
    """OpenAI `/v1/chat/completions`. Covers OpenAI, Azure-style gateways,
    vLLM, llama.cpp server, LiteLLM and Ollama's compatibility endpoint.

    The request has the model, the messages and ``stream``, nothing else: gateways
    refuse or mishandle ``temperature`` and ``max_tokens`` for some models."""

    name = "openai_compatible"
    default_base = "https://api.openai.com"

    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion:
        started = time.monotonic()
        payload = {
            "model": spec.model,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": prompt},
            ],
        }
        url = chat_url(spec.base_url or self.default_base)
        if spec.auth is not None:
            body = self._post_with_token(spec, url, payload)
        else:
            headers = {"Content-Type": "application/json"}
            if spec.api_key:
                headers["Authorization"] = f"Bearer {spec.api_key}"
            body = _post_stream(url, payload, headers, spec)
        try:
            text = body["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("malformed chat completion response") from exc
        usage = body.get("usage") or {}
        return Completion(
            text=_strip_reasoning(text),
            provider=spec.slug,
            model=body.get("model") or spec.model,
            prompt_tokens=usage.get("prompt_tokens"),
            completion_tokens=usage.get("completion_tokens"),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


    @staticmethod
    def _post_with_token(spec: ProviderSpec, url: str, payload: dict) -> dict:
        """Send with a renewable token; on 401 sign in again and retry ONCE."""
        from . import token_auth

        def send(token: str) -> dict:
            return _post_stream(url, payload, {"Content-Type": "application/json",
                                               "Authorization": f"Bearer {token}"}, spec)

        try:
            return send(token_auth.get_token(spec.auth))
        except ProviderError as exc:
            if exc.status != 401:
                raise
        token_auth.invalidate(spec.auth.cache_key)
        return send(token_auth.get_token(spec.auth, fresh=True))


class AnthropicProvider:
    name = "anthropic"
    default_base = "https://api.anthropic.com"

    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion:
        started = time.monotonic()
        base = (spec.base_url or self.default_base).rstrip("/")
        body = _post_json(
            f"{base}/v1/messages",
            {
                "model": spec.model,
                "system": system,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": spec.temperature,
                "max_tokens": spec.max_output_tokens,
            },
            {
                "Content-Type": "application/json",
                "x-api-key": spec.api_key or "",
                "anthropic-version": "2023-06-01",
            },
            spec.timeout_seconds, spec.direct,
        )
        try:
            parts = body["content"]
            text = "".join(p.get("text", "") for p in parts if p.get("type") == "text")
        except (KeyError, TypeError) as exc:
            raise ProviderError("malformed messages response") from exc
        usage = body.get("usage") or {}
        return Completion(
            text=_strip_reasoning(text),
            provider=spec.slug,
            model=body.get("model") or spec.model,
            prompt_tokens=usage.get("input_tokens"),
            completion_tokens=usage.get("output_tokens"),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


class GeminiProvider:
    name = "gemini"
    default_base = "https://generativelanguage.googleapis.com"

    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion:
        started = time.monotonic()
        base = (spec.base_url or self.default_base).rstrip("/")
        url = f"{base}/v1beta/models/{spec.model}:generateContent"
        headers = {"Content-Type": "application/json"}
        if spec.api_key:
            headers["x-goog-api-key"] = spec.api_key
        body = _post_json(
            url,
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": prompt}]}],
                "generationConfig": {
                    "temperature": spec.temperature,
                    "maxOutputTokens": spec.max_output_tokens,
                },
            },
            headers,
            spec.timeout_seconds, spec.direct,
        )
        try:
            parts = body["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts)
        except (KeyError, IndexError, TypeError) as exc:
            raise ProviderError("malformed generateContent response") from exc
        usage = body.get("usageMetadata") or {}
        return Completion(
            text=_strip_reasoning(text),
            provider=spec.slug,
            model=spec.model,
            prompt_tokens=usage.get("promptTokenCount"),
            completion_tokens=usage.get("candidatesTokenCount"),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


class OllamaProvider:
    """Native Ollama `/api/chat`.

    `think: false` is sent explicitly: qwen3-class models otherwise return their
    reasoning in a separate field and leave `message.content` empty, which reads
    downstream as "the model returned nothing" (a trap this fleet has hit
    before).
    """

    name = "ollama"
    default_base = "http://127.0.0.1:11434"

    def complete(self, spec: ProviderSpec, system: str, prompt: str) -> Completion:
        started = time.monotonic()
        base = (spec.base_url or self.default_base).rstrip("/")
        body = _post_json(
            f"{base}/api/chat",
            {
                "model": spec.model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "stream": False,
                "think": False,
                "options": {
                    "temperature": spec.temperature,
                    "num_predict": spec.max_output_tokens,
                },
            },
            {"Content-Type": "application/json"},
            spec.timeout_seconds, spec.direct,
        )
        text = _strip_reasoning((body.get("message") or {}).get("content") or "")
        if not text:
            raise ProviderError("ollama returned an empty message")
        return Completion(
            text=text,
            provider=spec.slug,
            model=body.get("model") or spec.model,
            prompt_tokens=body.get("prompt_eval_count"),
            completion_tokens=body.get("eval_count"),
            duration_ms=int((time.monotonic() - started) * 1000),
        )


#: kind -> factory. Adding a provider is one entry here plus a class above.
REGISTRY: dict[str, Callable[[], Provider]] = {
    "deterministic": DeterministicProvider,
    "openai": OpenAICompatibleProvider,
    "openai_compatible": OpenAICompatibleProvider,
    "anthropic": AnthropicProvider,
    "gemini": GeminiProvider,
    "ollama": OllamaProvider,
}

#: Kinds that are external by nature. An administrator may still mark an
#: `openai_compatible` endpoint internal (a self-hosted vLLM), but they cannot
#: mark the hosted vendors internal -- that is not a local decision to make.
INHERENTLY_EXTERNAL = frozenset({"openai", "anthropic", "gemini"})


def get_provider(kind: str) -> Provider:
    factory = REGISTRY.get(kind)
    if factory is None:
        raise ProviderError(f"unknown provider kind {kind!r}")
    return factory()


def parse_json_object(text: str) -> dict[str, Any]:
    """Extract the first JSON object from a model reply.

    Models wrap JSON in prose or fences no matter how firmly you ask them not
    to. Parsing is bounded and failure is explicit -- the capability layer then
    falls back to computed values rather than shipping a half-parsed dict.
    """
    stripped = text.strip()
    if stripped.startswith("```"):
        stripped = stripped.split("```")[1] if "```" in stripped[3:] else stripped[3:]
        if stripped.lstrip().lower().startswith("json"):
            stripped = stripped.lstrip()[4:]
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start == -1 or end <= start:
        raise ProviderError("no JSON object in model output")
    try:
        parsed = json.loads(stripped[start:end + 1])
    except json.JSONDecodeError as exc:
        raise ProviderError("model output was not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise ProviderError("model output was not a JSON object")
    return parsed
