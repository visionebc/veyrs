"""VQL - the VEYRS event query language (a pipe language inspired by, but not
compatible with, SPL / KQL / ES|QL). Reference: docs/functional/security-events.md.

Public API:

    from veyrs.features.events import vql
    result = vql.run(session, org_id, 'event.dataset=fortiweb.attack | stats count() by source.ip',
                     earliest="-24h", latest="now", limit=100)
    result.kind, result.columns, result.rows, result.stats, result.plan, result.timechart
    vql.parse(text) -> vql.ast.Query          # syntax only, raises vql.VQLError(position)
    vql.compile_query(org_id, text, ...)      # -> Compiled(sql, params, columns, kind, ...)
"""
from . import ast
from .errors import VQLError
from .executor import Result, compile_query, run
from .parser import parse

__all__ = ["run", "parse", "compile_query", "Result", "VQLError", "ast"]
