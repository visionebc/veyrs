"""ClickHouse backend over the HTTP interface (httpx through the trust store).

* Table: `<database>.security_events` (DDL in ``schema.CLICKHOUSE_DDL``):
  MergeTree, ``PARTITION BY toYYYYMMDD(ts)``, ``ORDER BY (organization_id, ts)``,
  a TTL at the installation retention. Create it with
  :meth:`ClickHouseStore.ensure_schema` (``veyrs`` never alters it otherwise).
* Insert: ``INSERT INTO ... FORMAT JSONEachRow`` with one batch per request.
* Query: the compiled VQL statement with ClickHouse query parameters
  (``{name:Type}`` placeholders, values sent as ``param_<name>`` - the
  server substitutes them; nothing is concatenated into the SQL text) and
  ``FORMAT JSONCompact``.
* Tenant isolation: ClickHouse has no RLS. Every statement this class or the
  VQL compiler builds starts from ``organization_id = {__org:UUID}``, and the
  value of ``__org`` is the ``organization_id`` argument, which callers take
  from the authenticated principal. A caller-supplied ``__org`` is refused.
* Outbound policy: the URL is checked by ``net_guard`` and TLS is verified with
  ``trust_store.httpx_verify`` (private CAs from the trust store).

Duplicate counts across batches (`add_counts`) are not applied on this backend:
a ClickHouse UPDATE is an asynchronous mutation. Within a batch, duplicates
still collapse into one row with `event_count`; the source statistics count
every suppressed duplicate.
"""
from __future__ import annotations

import datetime as dt
import json
import uuid
from pathlib import Path
from typing import Any

import httpx

from ....services import net_guard, trust_store
from ....services import outbound_proxy
from ..fields import COLUMNS
from . import EventStore, StoreError

UTC = dt.timezone.utc
_DT_COLUMNS = {"ts", "ingested_at"}


def ch_literal(value: Any) -> str:
    """A query-parameter value in ClickHouse's text format (sent as param_x)."""
    if value is None:
        return "\\N"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, dt.datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    if isinstance(value, (list, tuple)):
        def q(v: Any) -> str:
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return str(v)
            return "'" + str(v).replace("\\", "\\\\").replace("'", "\\'") + "'"
        return "[" + ",".join(q(v) for v in value) + "]"
    return str(value)


def _ch_value(col: str, value: Any) -> Any:
    if value is None:
        return [] if col == "threat_technique_ids" else ("{}" if col == "labels" else None)
    if col in _DT_COLUMNS:
        return value.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    if col in ("labels", "doc"):
        return json.dumps(value, separators=(",", ":"), default=str)
    if isinstance(value, uuid.UUID):
        return str(value)
    return value


class ClickHouseStore(EventStore):
    name = "clickhouse"

    def __init__(self, url: str, *, database: str = "veyrs", user: str = "default",
                 password: str = "", timeout: float = 30.0, verify: bool = True,
                 transport: httpx.BaseTransport | None = None, check_url: bool = True) -> None:
        if not url:
            raise StoreError("VEYRS_CLICKHOUSE_URL is not set")
        if not database.replace("_", "").isalnum():
            raise StoreError("VEYRS_CLICKHOUSE_DATABASE must be alphanumeric/underscore")
        self._guard = check_url      # pin the connection to the judged address too
        if check_url:
            try:
                net_guard.check_url(url)
            except net_guard.OutboundBlocked as exc:
                raise StoreError(f"ClickHouse URL refused by the outbound policy: {exc}") from None
        self.url = url.rstrip("/") + "/"
        self.database = database
        self._headers = {"X-ClickHouse-User": user}
        if password:
            self._headers["X-ClickHouse-Key"] = password
        self._timeout = timeout
        self._verify = verify
        self._transport = transport

    @classmethod
    def from_settings(cls, cfg) -> "ClickHouseStore":  # noqa: ANN001 - EventsSettings
        password = ""
        if cfg.clickhouse_password_file:
            password = Path(cfg.clickhouse_password_file).read_text().strip()
        return cls(cfg.clickhouse_url, database=cfg.clickhouse_database, user=cfg.clickhouse_user,
                   password=password, timeout=cfg.clickhouse_timeout,
                   verify=cfg.clickhouse_verify_tls)

    @property
    def table(self) -> str:
        return f"{self.database}.security_events"

    def _client(self) -> httpx.Client:
        return httpx.Client(timeout=self._timeout, headers=self._headers,
                            **outbound_proxy.client_kwargs(trust_store.httpx_verify(self._verify), self._transport,
                                                           guard=self._guard))

    def _post(self, body: bytes | str, params: dict[str, str]) -> httpx.Response:
        try:
            with self._client() as client:
                response = client.post(self.url, params=params,
                                       content=body.encode() if isinstance(body, str) else body)
        except httpx.HTTPError as exc:
            raise StoreError(f"ClickHouse request failed: {exc.__class__.__name__}") from None
        if response.status_code >= 400:
            # ClickHouse puts the error text in the body; it never contains our data values
            # beyond what the query echoes, so cap it.
            raise StoreError(f"ClickHouse error {response.status_code}: {response.text[:300]}")
        return response

    # --- schema --------------------------------------------------------------
    def ensure_schema(self, retention_days: int) -> None:
        from ..schema import CLICKHOUSE_DDL

        self._post(CLICKHOUSE_DDL.format(db=self.database, retention_days=int(retention_days)),
                   {"database": self.database})

    # --- write ----------------------------------------------------------------
    def insert(self, session, organization_id: uuid.UUID, rows: list[dict]) -> int:  # noqa: ANN001
        if not rows:
            return 0
        lines = []
        for r in rows:
            if r.get("organization_id") != organization_id:
                raise StoreError("row of another organization in the batch")
            lines.append(json.dumps({c: _ch_value(c, r.get(c)) for c in COLUMNS},
                                    separators=(",", ":"), default=str))
        self._post("\n".join(lines) + "\n",
                   {"database": self.database,
                    "query": f"INSERT INTO {self.table} FORMAT JSONEachRow"})
        return len(rows)

    def add_counts(self, session, organization_id, counts) -> int:  # noqa: ANN001
        return 0

    # --- read -------------------------------------------------------------------
    def execute(self, session, organization_id: uuid.UUID, sql: str, params: dict[str, Any], *,  # noqa: ANN001
                timeout_seconds: float, max_rows: int,
                param_types: dict[str, str] | None = None) -> tuple[list[str], list[list]]:
        if "__org" in params and params["__org"] != organization_id:
            raise StoreError("the tenant parameter is bound by the store, not the caller")
        query_params = {"database": self.database, "max_execution_time": str(int(timeout_seconds)),
                        "max_result_rows": str(max_rows), "result_overflow_mode": "break",
                        "readonly": "2", "param___org": str(organization_id)}
        for name, value in params.items():
            if name == "__org":
                continue
            query_params[f"param_{name}"] = ch_literal(value)
        response = self._post(sql + "\nFORMAT JSONCompact", query_params)
        try:
            body = response.json()
        except ValueError:
            raise StoreError("ClickHouse returned a non-JSON body") from None
        columns = [m["name"] for m in body.get("meta", [])]
        rows = [list(r) for r in body.get("data", [])][:max_rows]
        return columns, rows

    def get(self, session, organization_id: uuid.UUID, event_id: uuid.UUID,  # noqa: ANN001
            ts: dt.datetime | None = None) -> dict | None:
        sql = (f"SELECT * FROM {self.table} WHERE organization_id = {{__org:UUID}} "
               "AND id = {id:UUID}")
        params: dict[str, Any] = {"id": str(event_id)}
        if ts is not None:
            sql += " AND ts = {ts:DateTime64(3, 'UTC')}"
            params["ts"] = ts
        columns, rows = self.execute(None, organization_id, sql + " LIMIT 1", params,
                                     timeout_seconds=self._timeout, max_rows=1)
        if not rows:
            return None
        out = dict(zip(columns, rows[0]))
        for key in ("doc", "labels"):
            if isinstance(out.get(key), str):
                try:
                    out[key] = json.loads(out[key])
                except ValueError:
                    pass
        return out

    def delete_before(self, session, organization_id: uuid.UUID, before: dt.datetime, *,  # noqa: ANN001
                      batch: int = 50000) -> int:
        # A lightweight DELETE (ClickHouse >= 23.3); asynchronous on the server.
        self._post(f"DELETE FROM {self.table} WHERE organization_id = {{__org:UUID}} "
                   "AND ts < {before:DateTime64(3, 'UTC')}",
                   {"database": self.database, "param___org": str(organization_id),
                    "param_before": ch_literal(before)})
        return 0
