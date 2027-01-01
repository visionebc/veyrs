"""VEYRS operational CLI.

    python -m veyrs init-db                     create schema + RLS + built-in roles
    python -m veyrs sync-schema                 add model columns missing from the DB
    python -m veyrs bootstrap --org acme ...    create the first organization + admin
    python -m veyrs sync-kev                    refresh the CISA KEV catalogue
    python -m veyrs sync-epss                   refresh EPSS scores
    python -m veyrs prune-epss-history          trim EPSS snapshots past the retention
    python -m veyrs sync-cwe                    refresh the MITRE CWE dictionary
    python -m veyrs recompute-risk [--org SLUG] re-run the risk engine
    python -m veyrs reassign-findings [--org SLUG] [--apply]
                                                open findings follow their asset's team (dry run default)
    python -m veyrs group-tickets [--org SLUG] [--backfill] [--apply]
                                                finding tickets become sub-tickets of one parent per
                                                vulnerability and team; --backfill also tickets every
                                                finding the auto-ticket policy covers (dry run default)
    python -m veyrs run-sla                     evaluate SLA breaches + escalations
    python -m veyrs asset-sources sync-due      sync the asset sources whose interval elapsed
    python -m veyrs connectors sync-due         read the scanner and ITSM connectors that are due
    python -m veyrs maintenance                 tick housekeeping: dispatch, reap, expire, prune
    python -m veyrs prune [--apply]             retention (dry run by default)
    python -m veyrs seed-defaults --org SLUG    add missing built-in SLA policies/risk profiles
    python -m veyrs recompute-escalation        one-off: escalation levels from the SLA deadline
    python -m veyrs check                       self-test: config, DB, engines
    python -m veyrs api-role [--apply]          SEC-08: the API's non-owner role and its grants
    python -m veyrs jobs run-due|list|run NAME  module jobs (veyrs-jobs.timer runs run-due)
    python -m veyrs modules list|set|is-enabled|sync-units   optional modules
    python -m veyrs secrets status|migrate|rekey|gc   where stored credentials live
    python -m veyrs sentinel-responder          one Sentinel responder tick (veyrs-responder.timer)
    python -m veyrs dedupe rehash|merge-duplicates [--org SLUG] [--apply]
                                                one-off identity migrations (dry run default)
    python -m veyrs keygen                      print a fresh VEYRS_ENCRYPTION_KEY
    python -m veyrs platform-admin --email ...  grant or revoke platform administration
    python -m veyrs update-git-source           the update repository as shell assignments (root updater)
    python -m veyrs sync-nvd                    incrementally pull CVE records from NVD
    python -m veyrs intel-due [--quiet]         which intelligence feeds are due now
    python -m veyrs intel-refresh ...           refresh every feed now (the console button), or report
    python -m veyrs intel-sources list|due|sync|recompute   intel_plus sources
    python -m veyrs tick start|finish           record the start/finish of an hourly tick
    python -m veyrs digest                      queue and deliver the daily digests that are due
    python -m veyrs import-inventory --file F --org SLUG   load assets and installed software
    python -m veyrs tls-sync                    install the active web certificate on this node
    python -m veyrs mfa-reset|mfa-setup|unlock --email ...   account recovery
    python -m veyrs mfa-test --method M --to ADDRESS   send one test message
    python -m veyrs diagnose [collect|report]   this node's diagnostics report, or the verdict
    python -m veyrs ingest-syslog|ingest-worker events module: syslog receiver, stream drain
    python -m veyrs soar-worker                 SOAR: execute due playbook runs
    python -m veyrs sbom ...                    SBOM module: maintain the local OSV advisory store

Everything is idempotent: re-running never duplicates rows.
"""
from __future__ import annotations

import argparse
import getpass
import os
import sys
import uuid

from sqlalchemy import select, text

from .config import settings
from .db import SessionLocal, engine, set_tenant
from .models import Base, Organization, Role, User, UserRole
from .security import permissions as perms
from .security.auth import hash_password

RLS_TABLES_SKIP = {
    # global reference data + append-only logs handled explicitly
    "organizations", "roles", "cve", "cwe", "cpe", "epss_scores", "epss_history",
    "kev_entries", "vendors", "products", "product_versions",
    "compliance_frameworks", "compliance_controls", "cve_references", "cve_cpe_match",
    "auth_events",
}

# Credential-keyed tables. Authentication necessarily queries these BEFORE the
# tenant is known (login looks a user up by email; refresh by token hash; API
# keys by prefix), so a strict policy would make login impossible. They get a
# permissive-when-unbound policy instead: with `veyrs.current_org` unset the row
# is visible (pre-auth window only - get_principal binds it immediately after
# resolving the credential), and once bound the tenant predicate applies exactly
# as it does everywhere else. Documented in docs/THREAT_MODEL.md (T-TENANT-01).
RLS_TABLES_PREAUTH = {"users", "refresh_tokens", "api_keys", "exec_agents"}

# Audit trails whose tenant column is nullable in the model but which are still
# strictly isolated. A nullable tenant would otherwise mean "platform-level row,
# left to the app layer" -- and an audit trail readable across tenants leaks who
# changed what in every other organization. Every writer passes a tenant
# (`services/audit.py`); production has forced these since before 0.32, and a
# fresh install was the laxer of the two until 0.32.3.
RLS_TABLES_STRICT_NULLABLE = {"audit_log", "ai_audit_log"}

STRICT_POLICY = (
    "organization_id::text = NULLIF(current_setting('veyrs.current_org', true), '')"
)
PREAUTH_POLICY = (
    "organization_id::text = COALESCE("
    "NULLIF(current_setting('veyrs.current_org', true), ''), organization_id::text)"
)


def sync_columns(*, verbose: bool = True) -> dict[str, int]:
    """Add columns, indexes and FKs that exist in the models but not in the DB.

    `Base.metadata.create_all()` creates missing TABLES and silently ignores
    missing COLUMNS on tables that already exist. VEYRS has no migration tool,
    so every model change after the first deployment was invisible to the
    database: the code would reference `findings.dedupe_algorithm`, the column
    would not be there, and the failure surfaced as an UndefinedColumn error at
    request time rather than at deploy time.

    This closes that gap for the additive case, which is the case that matters:

    * **Adds** columns, single-column indexes and foreign keys. Idempotent via
      `IF NOT EXISTS` and constraint-name checks.
    * **Widens** a VARCHAR whose model is now longer, or TEXT. That is the one
      retype that cannot lose data, and PostgreSQL does it without rewriting
      the table. Without it, `cve_references.url` stayed VARCHAR(1000) on every
      existing install after the model moved to TEXT, and the NVD feed kept
      failing on the record that caused the change.
    * **Never** drops, renames, narrows or otherwise retypes anything. A
      destructive change is a decision, not a reconciliation, and is reported
      for a human instead.
    * **Refuses** to add a NOT NULL column with no default to a non-empty table
      - Postgres cannot, and guessing a backfill value is exactly the kind of
      invention this codebase does not do. It prints the DDL the operator needs.
    """
    from sqlalchemy import UniqueConstraint, inspect
    from sqlalchemy.exc import DBAPIError, IntegrityError
    from sqlalchemy.schema import CreateIndex

    stats = {"columns": 0, "widened": 0, "relaxed": 0, "indexes": 0, "constraints": 0, "manual": 0}

    with engine.begin() as conn:
        inspector = inspect(conn)  # on another connection it would wait for the ALTERs below
        live_tables = set(inspector.get_table_names())
        for name, table in Base.metadata.tables.items():
            if name not in live_tables:
                continue  # create_all() already made it, columns and all
            live_info = {c["name"]: c for c in inspector.get_columns(name)}
            live_types = {k: c["type"] for k, c in live_info.items()}
            live_columns = set(live_types)

            for column in table.columns:
                if column.name in live_columns:
                    # The model came to allow NULL: every row it has stays valid.
                    if column.nullable and not live_info[column.name]["nullable"]:
                        conn.execute(text(f'ALTER TABLE "{name}" ALTER COLUMN "{column.name}" DROP NOT NULL'))
                        stats["relaxed"] += 1
                        if verbose:
                            print(f"  ~ column {name}.{column.name} may be NULL now")
                    target = _widened_type(live_types[column.name], column.type)
                    if target is None:
                        continue
                    type_sql = target.compile(dialect=engine.dialect)
                    try:
                        # A savepoint, because a view over the column makes
                        # Postgres refuse the ALTER, and a refused statement
                        # would abort the whole reconcile transaction.
                        with conn.begin_nested():
                            conn.execute(text(
                                f'ALTER TABLE "{name}" ALTER COLUMN "{column.name}" '
                                f"TYPE {type_sql}"
                            ))
                    except DBAPIError as exc:
                        stats["manual"] += 1
                        print(
                            f"  ! {name}.{column.name} could not be widened to "
                            f"{type_sql}: {exc.orig}\n"
                            f"      ALTER TABLE \"{name}\" ALTER COLUMN {column.name} "
                            f"TYPE {type_sql};"
                        )
                        continue
                    stats["widened"] += 1
                    if verbose:
                        print(f"  ~ column {name}.{column.name} widened to {type_sql}")
                    continue
                type_sql = column.type.compile(dialect=engine.dialect)
                default_sql = _literal_default(column)
                if not column.nullable and default_sql is None:
                    stats["manual"] += 1
                    print(
                        f"  ! {name}.{column.name} is NOT NULL with no default; "
                        f"backfill it manually:\n"
                        f"      ALTER TABLE \"{name}\" ADD COLUMN {column.name} {type_sql};\n"
                        f"      UPDATE \"{name}\" SET {column.name} = <value>;\n"
                        f"      ALTER TABLE \"{name}\" ALTER COLUMN {column.name} SET NOT NULL;"
                    )
                    continue
                clause = f'ADD COLUMN IF NOT EXISTS "{column.name}" {type_sql}'
                if default_sql is not None:
                    clause += f" DEFAULT {default_sql}"
                if not column.nullable:
                    clause += " NOT NULL"
                conn.execute(text(f'ALTER TABLE "{name}" {clause}'))
                stats["columns"] += 1
                if verbose:
                    print(f"  + column {name}.{column.name} {type_sql}")

                for fk in column.foreign_keys:
                    constraint = f"fk_{name}_{column.name}_{fk.column.table.name}"
                    on_delete = (fk.ondelete or "NO ACTION").upper()
                    conn.execute(text(
                        f'ALTER TABLE "{name}" DROP CONSTRAINT IF EXISTS "{constraint}"'
                    ))
                    conn.execute(text(
                        f'ALTER TABLE "{name}" ADD CONSTRAINT "{constraint}" '
                        f'FOREIGN KEY ("{column.name}") '
                        f'REFERENCES "{fk.column.table.name}" ("{fk.column.name}") '
                        f"ON DELETE {on_delete}"
                    ))
                    stats["constraints"] += 1
                    if verbose:
                        print(f"  + fk {constraint}")

            live_indexes = {i["name"] for i in inspector.get_indexes(name)}
            for index in table.indexes:
                if index.name in live_indexes:
                    continue
                conn.execute(text(
                    str(CreateIndex(index, if_not_exists=True)
                        .compile(dialect=engine.dialect))
                ))
                stats["indexes"] += 1
                if verbose:
                    print(f"  + index {index.name}")

            # UNIQUE constraints declared on an ALREADY-EXISTING table were the
            # blind spot this loop shared with create_all(): the column landed,
            # the invariant did not, and nothing said so. `users.username`
            # shipped that way -- the model promised one username per tenant
            # while the database allowed a second, which the login route can
            # only answer with a 409 that neither account is able to satisfy.
            #
            # Built as a UNIQUE INDEX rather than ADD CONSTRAINT so that
            # `IF NOT EXISTS` makes it idempotent; Postgres backs a unique
            # constraint with exactly such an index either way.
            live_uniques = {u["name"] for u in inspector.get_unique_constraints(name)}
            live_uniques |= {i["name"] for i in inspector.get_indexes(name)}
            for uq in table.constraints:
                if not isinstance(uq, UniqueConstraint) or not uq.name:
                    continue
                if uq.name in live_uniques:
                    continue
                cols = ", ".join('"' + c.name + '"' for c in uq.columns)
                try:
                    conn.execute(text(
                        'CREATE UNIQUE INDEX IF NOT EXISTS "' + uq.name + '" '
                        'ON "' + name + '" (' + cols + ')'
                    ))
                except IntegrityError:
                    # Duplicate rows already exist. Reconciliation does not get
                    # to choose which one to delete; print the query and move on.
                    stats["manual"] += 1
                    print(
                        f"  ! {name} already holds duplicate ({cols}); the unique "
                        f"index was NOT created. Find them with:\n"
                        f"      SELECT {cols}, count(*) FROM \"{name}\" "
                        f"GROUP BY {cols} HAVING count(*) > 1;"
                    )
                    continue
                stats["constraints"] += 1
                if verbose:
                    print(f"  + unique {uq.name} on {name} ({cols})")

    print(
        f"schema reconcile: {stats['columns']} columns, {stats['indexes']} indexes, "
        f"{stats['constraints']} constraints added"
        + (f", {stats['widened']} columns widened" if stats["widened"] else "")
        + (f", {stats['relaxed']} columns may be NULL now" if stats["relaxed"] else "")
        + (f", {stats['manual']} need manual migration" if stats["manual"] else "")
    )
    return stats


def _widened_type(live, model):  # noqa: ANN001, ANN202 - SQLAlchemy types
    """The type to widen a live VARCHAR column to, or None to leave it alone.

    Only VARCHAR(n) -> VARCHAR(m > n) and VARCHAR(n) -> TEXT qualify: both keep
    every value, and PostgreSQL does them without a table rewrite. A narrower
    model, a different family, or an Enum (a String subclass with its own DDL)
    is not a widening and is left as it is.
    """
    from sqlalchemy import Enum, String, Text

    if not isinstance(live, String) or isinstance(live, (Text, Enum)):
        return None
    if live.length is None:
        return None  # already unbounded
    if not isinstance(model, String) or isinstance(model, Enum):
        return None
    if isinstance(model, Text) or model.length is None:
        return Text()
    if model.length > live.length:
        return String(model.length)
    return None


def _literal_default(column) -> str | None:  # noqa: ANN001 - SQLAlchemy Column
    """SQL literal for a column's default, or None if there isn't a usable one.

    Only scalar defaults translate. A callable default (`lambda: now()`) runs in
    Python and cannot be expressed as DDL, so such a column is reported for
    manual migration rather than being added with a wrong constant.
    """
    server_default = getattr(column, "server_default", None)
    if server_default is not None and getattr(server_default, "arg", None) is not None:
        return str(server_default.arg.text if hasattr(server_default.arg, "text")
                   else server_default.arg)
    default = getattr(column, "default", None)
    if default is None:
        return None
    if not getattr(default, "is_scalar", False):
        # `default=dict` / `default=list` are the JSONB idiom used by every
        # tenant table in this schema. They are CALLABLES, so the scalar test
        # above rejects them - which meant every new NOT NULL JSONB column on
        # an existing table was reported as needing a manual migration, on
        # every deployment. They are also constant and deterministic, unlike
        # the `lambda: now()` case this guard exists for, so they translate
        # exactly. Identity checks, not duck-typing: an arbitrary callable that
        # happens to return {} must still be refused.
        # SQLAlchemy wraps a zero-argument callable so it can be invoked with
        # an execution context, so `default.arg` is that wrapper and the
        # original is on `__wrapped__`. Comparing the wrapper would silently
        # never match, which is how this fix would look applied and do nothing.
        argument = getattr(default, "arg", None)
        argument = getattr(argument, "__wrapped__", argument)
        if argument is dict:
            return "'{}'::jsonb"
        if argument is list:
            return "'[]'::jsonb"
        return None
    value = default.arg
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        escaped = value.replace("'", "''")
        return f"'{escaped}'"
    if isinstance(value, dict):
        return "'{}'::jsonb"
    if isinstance(value, list):
        return "'[]'::jsonb"
    return None


def init_db(_: argparse.Namespace) -> int:
    """Create every table, reconcile added columns, then bind RLS."""
    Base.metadata.create_all(engine)
    print(f"schema: {len(Base.metadata.tables)} tables ensured")
    sync_columns()

    strict = preauth = 0
    with engine.begin() as conn:
        for name, table in Base.metadata.tables.items():
            if name in RLS_TABLES_SKIP or "organization_id" not in table.c:
                continue
            if (table.c.organization_id.nullable and name not in RLS_TABLES_PREAUTH
                    and name not in RLS_TABLES_STRICT_NULLABLE):
                # nullable tenant column = platform-level row (e.g. audit_log for
                # a superuser action); handled by the app layer, not RLS.
                continue
            is_preauth = name in RLS_TABLES_PREAUTH
            predicate = PREAUTH_POLICY if is_preauth else STRICT_POLICY
            conn.execute(text(f'ALTER TABLE "{name}" ENABLE ROW LEVEL SECURITY'))
            conn.execute(text(f'ALTER TABLE "{name}" FORCE ROW LEVEL SECURITY'))
            conn.execute(text(f'DROP POLICY IF EXISTS veyrs_tenant_isolation ON "{name}"'))
            conn.execute(text(
                f'CREATE POLICY veyrs_tenant_isolation ON "{name}" '
                f"USING ({predicate}) WITH CHECK ({predicate})"
            ))
            if is_preauth:
                preauth += 1
            else:
                strict += 1
    print(f"row level security: {strict} tables strictly isolated, "
          f"{preauth} credential-keyed (permissive only while unbound)")
    from veyrs.schema_steps import apply_all  # noqa: PLC0415 - DDL beyond create_all
    applied = apply_all(engine)
    print(f"schema steps: {applied} idempotent statements applied")
    from .services import background_jobs

    print(f"background jobs: {background_jobs.forget_secret_results()} stored secret responses blanked")
    seed_roles()
    seed_compliance()
    if settings.api_db_role:
        from .services import db_roles

        try:
            db_roles.grant(engine, settings.api_db_role)
            print(f"api role: grants re-applied to {settings.api_db_role}")
        except ValueError as exc:
            # A restore onto a fresh cluster has no role yet: the schema is fine,
            # the installer (re-run) creates the role and grants it.
            print(f"api role: NOT granted: {exc}")
    return 0


def api_role(args: argparse.Namespace) -> int:
    """Report (and with --apply, grant) the API's non-owner role (SEC-08)."""
    from .services import db_roles

    role = args.role or settings.api_db_role
    with engine.connect() as conn:
        st = db_roles.status(conn)
    print(f"connected as {st['role']}; tables owned by {st['owner']}")
    print(f"VEYRS_API_DB_ROLE = {settings.api_db_role or '(not set)'}")
    if not args.apply:
        return 0
    if not role:
        print("no role: pass --role or set VEYRS_API_DB_ROLE")
        return 2
    if not st["owns_tables"]:
        print("refused: grants must be run as the table owner (VEYRS_DATABASE_URL in .env)")
        return 2
    try:
        n = db_roles.grant(engine, role)
    except ValueError as exc:
        print(str(exc))
        return 2
    print(f"granted: {n} statements for {role}")
    return 0


def keygen(_: argparse.Namespace) -> int:
    """Print a Fernet key for VEYRS_ENCRYPTION_KEY.

    Deliberately prints and exits rather than writing .env: the operator
    decides where secrets live, and a tool that edits secret files without
    being asked is a tool people stop trusting.
    """
    from .security.secrets import generate_key

    print(generate_key())
    return 0


def seed_compliance() -> None:
    """Install the built-in framework catalogues (global reference data)."""
    from .services import compliance as compliance_service

    with SessionLocal() as session:
        stats = compliance_service.seed_frameworks(session)
        session.commit()
    print(f"compliance catalogues: {stats['frameworks']} frameworks, "
          f"{stats['controls']} controls created, {stats['updated']} updated")


def seed_roles() -> None:
    """Insert/refresh the built-in roles (organization_id NULL = global)."""
    with SessionLocal() as session:
        existing = {
            r.slug: r for r in session.execute(
                select(Role).where(Role.organization_id.is_(None))
            ).scalars().all()
        }
        created = updated = 0
        for slug, spec in perms.BUILTIN_ROLES.items():
            role = existing.get(slug)
            if role is None:
                session.add(Role(
                    slug=slug, name=spec["name"], description=spec["description"],
                    permissions=spec["permissions"], is_builtin=True, organization_id=None,
                ))
                created += 1
            elif any(getattr(role, k) != spec[k] for k in ("permissions", "name", "description")):
                role.permissions = spec["permissions"]
                role.name = spec["name"]
                role.description = spec["description"]
                updated += 1
        session.commit()
        print(f"builtin roles: {created} created, {updated} updated, "
              f"{len(perms.BUILTIN_ROLES)} total")


def bootstrap(args: argparse.Namespace) -> int:
    """Create the first organization and its administrator.

    The password is taken from --password, else from the environment variable
    VEYRS_BOOTSTRAP_PASSWORD, else prompted. The environment is how every
    installer passes it: an argument is readable by any local account in
    ps(1) for as long as the process lives -- and a container's processes are
    in the HOST's process table, so the init container is no exception.
    """
    password = (args.password or os.environ.get("VEYRS_BOOTSTRAP_PASSWORD")
                or getpass.getpass("admin password: "))
    if len(password) < settings.password_min_length:
        print(f"password must be at least {settings.password_min_length} characters",
              file=sys.stderr)
        return 2
    with SessionLocal() as session:
        # A previous slug names the same organization (services/org_slug.py):
        # an installer re-run with the slug it was first given must not create
        # a second tenant after an administrator renamed the first.
        from .services import org_slug as org_slug_service
        org = org_slug_service.find(session, args.org)
        if org is None:
            from .services import audit as _audit, organizations as _organizations
            try:
                org = _organizations.create(session, name=args.name or args.org.title(), slug=args.org,
                                            locale=args.locale, invoicing_code=args.invoicing_code)
            except _organizations.OrganizationError as exc:
                print(f"organization not created: {exc}", file=sys.stderr)
                return 2
            set_tenant(session, org.id)
            _audit.record(session, action="organization.created", object_type="organization",
                          object_id=org.id, object_label=org.slug, organization_id=org.id,
                          actor_label="veyrs bootstrap", changes={"name": {"to": org.name}})
            print(f"organization created: {org.slug} ({org.id})")
        else:
            print(f"organization exists: {org.slug} ({org.id})")
        # every table touched below is RLS-forced; bind the tenant first
        set_tenant(session, org.id)
        # A tenant with no SLA policy has no due dates and no escalation, and one
        # with no risk profile scores on engine defaults. Seed a tenant that has
        # none of either; one that already has policies keeps exactly what it has
        # (use `seed-defaults` to top it up deliberately).
        from .services import sla as _sla, tenant_defaults as _defaults

        gap = _sla.missing_builtin_policies(session, org.id)
        has_any_sla = len(gap["sla"]) < len(_sla.BUILTIN_SLA_POLICIES)
        if not has_any_sla:
            added = _defaults.seed(session, org.id)
            print(f"built-in defaults added: {added}")

        user = session.execute(
            select(User).where(User.organization_id == org.id, User.email == args.email.lower())
        ).scalar_one_or_none()
        if user is None:
            user = User(organization_id=org.id, email=args.email.lower(),
                        full_name=args.full_name or args.email.split("@")[0],
                        password_hash=hash_password(password),
                        is_superuser=bool(args.superuser), locale=args.locale)
            session.add(user)
            session.flush()
            print(f"user created: {user.email} ({user.id})")
        else:
            user.password_hash = hash_password(password)
            print(f"user exists, password reset: {user.email}")

        admin_role = session.execute(
            select(Role).where(Role.slug == "org-admin", Role.organization_id.is_(None))
        ).scalar_one_or_none()
        if admin_role is None:
            seed_roles()
            admin_role = session.execute(
                select(Role).where(Role.slug == "org-admin", Role.organization_id.is_(None))
            ).scalar_one()
        already = session.execute(
            select(UserRole).where(UserRole.user_id == user.id,
                                   UserRole.role_id == admin_role.id,
                                   UserRole.team_id.is_(None))
        ).scalar_one_or_none()
        if already is None:
            session.add(UserRole(organization_id=org.id, user_id=user.id, role_id=admin_role.id))
            print("granted role: org-admin")
        session.commit()
    return 0


def prune_epss_history(args: argparse.Namespace) -> int:
    from .services import intelligence

    keep = settings.epss_history_days if args.days is None else args.days
    if keep < 0:
        print("--days must be 0 (keep everything) or more")
        return 2
    if keep == 0:
        print("epss history: retention is 0 (keep everything); nothing to do")
        return 0
    with SessionLocal() as session:
        out = intelligence.prune_epss_history(
            session, keep, dry_run=args.dry_run, commit_between_days=True,
        )
    if out["cutoff"] is None:
        print("epss history: empty; nothing to do")
        return 0
    verb = "would delete" if args.dry_run else "deleted"
    print(f"epss history: keep {keep} days before the newest snapshot "
          f"(cutoff {out['cutoff']}); {verb} {out['rows']} rows over {out['days']} days")
    return 0


def check(_: argparse.Namespace) -> int:
    """Self-test that does not require a running API."""
    problems: list[str] = []
    print(f"VEYRS {settings.version} / {settings.environment}")

    try:
        with engine.connect() as conn:
            version = conn.execute(text("SHOW server_version")).scalar_one()
        print(f"  database          ok (postgres {version})")
        from .services import db_roles

        with engine.connect() as conn:
            st = db_roles.status(conn)
        if st["owns_tables"]:
            print(f"  database role     {st['role']} owns the tables (the API/worker units "
                  "should use .env.api, SEC-08)")
        elif st["owner"]:
            print(f"  database role     ok ({st['role']}, not the owner {st['owner']})")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"database: {exc}")
        print(f"  database          FAIL {type(exc).__name__}")

    try:
        import redis

        redis.Redis.from_url(settings.redis_url, socket_timeout=3).ping()
        print("  redis             ok")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"redis: {exc}")
        print(f"  redis             FAIL {type(exc).__name__}")

    from .engines import cvss

    checks = [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
        ("AV:N/AC:L/Au:N/C:C/I:C/A:C", 10.0),
    ]
    for vector, expected in checks:
        got = cvss.score(vector).score
        state = "ok" if abs(got - expected) < 1e-9 else f"FAIL got {got}"
        if state != "ok":
            problems.append(f"cvss {vector}: {state}")
    print(f"  cvss engine       {'ok' if not any('cvss' in p for p in problems) else 'FAIL'}"
          f" ({len(checks)} spot checks)")

    perms.validate_builtins()
    print(f"  rbac              ok ({len(perms.ALL_PERMISSIONS)} permissions, "
          f"{len(perms.BUILTIN_ROLES)} builtin roles)")

    if problems:
        print("\nFAILED:")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("\nall checks passed")
    return 0


def reassign_findings(org_slug: str | None = None, apply: bool = False) -> int:
    """`python -m veyrs reassign-findings` - open findings follow their asset's owner.

    Since 0.77.0 a change of an asset's team/owner does this on commit; this
    catches up the findings left behind before (dry run unless --apply).
    """
    from sqlalchemy import select

    from .db import SessionLocal, set_tenant
    from .models import Organization
    from .services import correlation

    with SessionLocal() as session:
        orgs = session.execute(
            select(Organization).where(
                Organization.slug == org_slug if org_slug else Organization.is_active.is_(True)
            )
        ).scalars().all()
        if not orgs:
            print(f"no organization matched {org_slug!r}")
            return 1
        for org in orgs:
            set_tenant(session, org.id)
            changed = correlation.reassign_asset_findings(
                session, organization_id=org.id, actor="reassign-findings")
            if apply:
                session.commit()
            else:
                session.rollback()
            print(f"{org.slug}: {changed} findings {'reassigned' if apply else 'would be reassigned'}")
    return 0


def group_tickets(org_slug: str | None = None, backfill: bool = False,
                  apply: bool = False) -> int:
    """`python -m veyrs group-tickets` - catch up 0.79.0 grouping on existing tickets."""
    from sqlalchemy import select

    from .db import SessionLocal, set_tenant
    from .models import Organization
    from .services import autoticket, ticketing

    with SessionLocal() as session:
        orgs = session.execute(
            select(Organization).where(
                Organization.slug == org_slug if org_slug else Organization.is_active.is_(True)
            )
        ).scalars().all()
        if not orgs:
            print(f"no organization matched {org_slug!r}")
            return 1
        for org in orgs:
            set_tenant(session, org.id)
            grouped = ticketing.group_existing(session, org.id)
            created = 0
            if backfill:
                created = autoticket.backfill(session, org.id, dry_run=not apply)["created"]
            if apply:
                session.commit()
            else:
                session.rollback()
            verb = "" if apply else "would be "
            print(f"{org.slug}: {grouped} tickets {verb}grouped, {created} tickets {verb}created")
    return 0


def import_inventory(args) -> int:  # noqa: ANN001
    """`python -m veyrs import-inventory` - initial load from an existing CMDB.

    Exists because the correlation engine is only as good as the inventory
    underneath it, and nobody types a fleet in by hand. Takes the same payload
    shape as `POST /assets/inventory/import` so a one-off load and the ongoing
    API path cannot drift apart.
    """
    import json

    from sqlalchemy import select

    from .db import SessionLocal, set_tenant
    from .models import Organization
    from .services import correlation, inventory

    with open(args.file, encoding="utf-8") as handle:
        payload = json.load(handle)
    hosts = payload.get("hosts") if isinstance(payload, dict) else payload
    if not hosts:
        print(f"{args.file}: no hosts to import")
        return 1

    with SessionLocal() as session:
        org = session.execute(
            select(Organization).where(Organization.slug == args.org)
        ).scalars().first()
        if org is None:
            print(f"no organization with slug {args.org!r}")
            return 1
        set_tenant(session, org.id)

        totals = {"hosts": 0, "created": 0, "added": 0, "matched": 0,
                  "unmatched": 0, "findings": 0}
        for host in hosts:
            items = host.get("items") or []
            spec = {k: v for k, v in host.items() if k != "items"}
            asset, created = inventory.upsert_asset(session, org.id, spec)
            result = inventory.install(
                session, asset, items, detected_by=args.source,
                replace=args.replace,
            )
            findings = 0
            if items and not args.no_correlate:
                findings = correlation.correlate_asset(
                    session, org.id, asset
                )["created"]
            # Commit per host: a fleet load is long, and losing forty good hosts
            # because the forty-first had a malformed record helps nobody.
            session.commit()
            totals["hosts"] += 1
            totals["created"] += int(created)
            totals["added"] += result["added"]
            totals["matched"] += result["matched"]
            totals["unmatched"] += result["unmatched"]
            totals["findings"] += findings
            print(f"  {asset.name:28} {'new' if created else 'upd'} "
                  f"{result['added']:>4} installs  {result['matched']:>4} matchable  "
                  f"{findings:>3} findings")

        print(f"\n{totals['hosts']} hosts ({totals['created']} new), "
              f"{totals['added']} installations, {totals['matched']} matchable, "
              f"{totals['unmatched']} unmatched, {totals['findings']} findings raised")
        if totals["unmatched"]:
            print("Unmatched rows are recorded but inert. "
                  "GET /api/v1/assets/inventory/coverage lists them with suggestions.")
    return 0


def intel_refresh_cli(args) -> int:  # noqa: ANN001
    # `veyrs intel-refresh run-requested | hourly-due | request | status` (0.59.0).
    # run-requested and hourly-due are what scripts/sync-intel.sh asks every
    # minute; request/status are the console button from a shell.
    import json

    from .services import intel_refresh

    if args.action == "run-requested":
        return intel_refresh.run_requested()
    if args.action == "hourly-due":
        try:
            return 0 if intel_refresh.hourly_due() else 1
        except Exception as exc:  # noqa: BLE001
            # Unknown = due: the hourly work then fails loudly on its own
            # instead of the tick going quiet every minute while the DB is down.
            print(f"!!! could not tell whether the hourly work is due: {exc}")
            return 0
    from .db import SessionLocal

    with SessionLocal() as session:
        if args.action == "request":
            try:
                intel_refresh.request(session, full_nvd=args.full_nvd, actor_label="cli")
            except intel_refresh.RefreshError as exc:
                print(f"!!! {exc}")
                return 1
            session.commit()
            print("queued: the intelligence worker starts it within a minute")
            return 0
        print(json.dumps(intel_refresh.overview(session), default=str, indent=2))
    return 0


def intel_due(args) -> int:  # noqa: ANN001
    """Print which feeds the current tick should run.

    Exit code is always 0, including when nothing is due: "no feed needs
    refreshing right now" is a correct outcome, and returning non-zero would
    paint every quiet hour red in `systemctl --failed`.

    The non-quiet form prints the REASON for every feed, due or not. A skip
    that prints nothing is indistinguishable from a run that crashed before it
    started -- which is exactly how `veyrs-intel-sync` went three nights
    without anybody noticing.
    """
    from .services import intel_schedule

    with SessionLocal() as session:
        decisions = intel_schedule.due_feeds(session)

    if args.quiet:
        for decision in decisions:
            if decision["due"]:
                print(decision["feed"])
        return 0

    for decision in decisions:
        mark = "DUE " if decision["due"] else "skip"
        print(f"{mark} {decision['feed']:<5} {decision['reason']}")
    return 0


def platform_admin(args) -> int:  # noqa: ANN001
    """Grant (or --revoke) platform administration: the installation-wide pages.

    For installations whose first administrator was created without it -- every
    Docker install from 0.32.0 to 0.34.0. Host-only and audited; refuses to
    revoke the last platform administrator, which would leave nobody able to
    update the installation from the console.
    """
    from .services import audit

    from .services import mfa_admin

    email = args.email.strip().lower()
    with SessionLocal() as session:
        try:
            user = mfa_admin.find_account(session, email, getattr(args, "org", None))
        except mfa_admin.AccountLookupError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if user is None:
            print(f"no account {email}", file=sys.stderr)
            return 2
        want = not args.revoke
        if user.is_superuser == want:
            print(f"{email} is {'already' if want else 'not'} a platform administrator: nothing to do")
            return 0
        if not want:
            # Across EVERY organization, so not in this tenant-bound session:
            # RLS would hide the platform administrators of the others.
            with SessionLocal() as unbound:
                others = unbound.execute(select(User.id).where(
                    User.is_superuser.is_(True), User.deleted_at.is_(None), User.id != user.id)).all()
            if not others:
                print(f"refused: {email} is the last platform administrator", file=sys.stderr)
                return 2
        user.is_superuser = want
        audit.record(session, action="user.platform_admin." + ("grant" if want else "revoke"),
                     object_type="user", object_id=user.id, object_label=user.email,
                     organization_id=user.organization_id, actor_id=None,
                     actor_label="operator (veyrs platform-admin on the host)")
        session.commit()
    print(f"{email}: platform administrator {'granted' if want else 'revoked'} "
          "(takes effect at the next sign-in)")
    return 0



# --- extended: handler of `veyrs sbom osv-import` --------------------
def sbom_osv_import(args) -> int:  # noqa: ANN001 - argparse.Namespace
    """`veyrs sbom osv-import FILE`: fill the installation-wide OSV store.

    The store is global intelligence (no tenant binding); the SBOM module reads
    it when matching components (features/sbom/osv.py).
    """
    from pathlib import Path

    from .features.sbom import osv

    path = Path(args.file)
    try:
        payload = path.read_bytes()
    except OSError as exc:
        print(f"cannot read {path}: {exc}", file=sys.stderr)
        return 2
    with SessionLocal() as session:
        result = osv.import_osv(session, payload, origin="import")
        session.commit()
    print(f"stored {result['stored']} advisories, skipped {result['skipped']}")
    return 0

#: Commands that repair or inspect an installation. They load feature hooks
#: leniently (a module whose hooks fail to import is logged and skipped); every
#: other command needs the hooks and stops on a broken one. init-db still
#: creates every module's tables: those come from the models (veyrs.models), not the hooks.
RECOVERY_COMMANDS = frozenset({
    "init-db", "sync-schema", "check", "keygen", "bootstrap", "platform-admin",
    "update-git-source", "modules", "secrets", "diagnose",
})


def main(argv: list[str] | None = None) -> int:
    from . import modules as _modules
    from .observability import setup_cli_logging
    from .services import shared_settings  # noqa: F401 - registers the read-only guard here too

    setup_cli_logging()
    parser = argparse.ArgumentParser(prog="veyrs", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init-db", help="create schema, RLS policies and built-in roles")
    sub.add_parser(
        "sync-schema",
        help="add columns/indexes/FKs present in the models but missing from the DB",
    )
    sub.add_parser("check", help="self-test configuration, storage and engines")
    ar = sub.add_parser("api-role", help="SEC-08: show or grant the API's non-owner database role")
    ar.add_argument("--apply", action="store_true", help="grant (run as the table owner)")
    ar.add_argument("--role", help="role name (default VEYRS_API_DB_ROLE)")
    sub.add_parser("update-git-source",
                   help="print the git update repository in force as shell assignments "
                        "(used by the root updater; prints the token)")
    sub.add_parser("keygen", help="print a fresh VEYRS_ENCRYPTION_KEY")

    boot = sub.add_parser("bootstrap", help="create the first organization + administrator")
    boot.add_argument("--org", required=True, help="organization slug")
    boot.add_argument("--name", help="organization display name")
    boot.add_argument("--email", required=True)
    boot.add_argument("--full-name")
    boot.add_argument("--password", help="visible in ps(1); prefer the "
                      "VEYRS_BOOTSTRAP_PASSWORD environment variable. "
                      "Omit both to be prompted")
    boot.add_argument("--invoicing-code")
    boot.add_argument("--locale", default="en", choices=["en", "es", "de", "fr", "it"])
    boot.add_argument("--superuser", action="store_true")

    pa = sub.add_parser("platform-admin",
                        help="grant or revoke platform administration (installation-wide pages)")
    pa.add_argument("--email", required=True)
    pa.add_argument("--org", help="organization slug (needed when the e-mail exists in several)")
    pa.add_argument("--revoke", action="store_true")

    for name, help_text in (
        ("sync-kev", "refresh the CISA KEV catalogue"),
        ("sync-epss", "refresh EPSS scores"),
        ("sync-nvd", "incrementally pull CVE records from NVD"),
        ("sync-cwe", "refresh the MITRE CWE weakness dictionary"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--full", action="store_true", help="ignore watermarks, reload everything")
        p.add_argument(
            "--no-correlate", action="store_true",
            help="ingest only; skip raising/rescoring tenant findings. Use for a "
                 "bulk backfill you will correlate afterwards in one pass.",
        )

    risk = sub.add_parser("recompute-risk", help="re-run the risk engine")
    risk.add_argument("--org", help="limit to one organization slug")

    reassign = sub.add_parser(
        "reassign-findings",
        help="open findings follow their asset's current team/owner (dry run by default)",
    )
    reassign.add_argument("--org", help="limit to one organization slug")
    reassign.add_argument("--apply", action="store_true", help="write the changes")

    grp = sub.add_parser(
        "group-tickets",
        help="put finding tickets under one parent per vulnerability+team (dry run by default)",
    )
    grp.add_argument("--org", help="limit to one organization slug")
    grp.add_argument("--backfill", action="store_true",
                     help="also ticket every finding the auto-ticket policy covers")
    grp.add_argument("--apply", action="store_true", help="write the changes")

    sub.add_parser("run-sla", help="evaluate SLA state and fire escalations")

    rec = sub.add_parser(
        "recompute-escalation",
        help="one-off after upgrading to 0.41.0: re-derive escalation levels from the "
             "SLA deadline (dry run unless --apply; silent unless --notify)",
    )
    rec.add_argument("--org", help="limit to one organization slug")
    rec.add_argument("--apply", action="store_true", help="write; without it only report")
    rec.add_argument("--notify", action="store_true",
                     help="also send the level notice for findings left above level 0")

    srcs = sub.add_parser("asset-sources", help="asset sources (NetBox, CMDB): the scheduled syncs")
    srcs.add_argument("action", choices=["sync-due"],
                      help="sync every enabled source whose interval elapsed (the hourly tick)")

    conn = sub.add_parser("connectors", help="scanner and ITSM connectors: the scheduled reads")
    conn.add_argument("action", choices=["sync-due"],
                      help="read every enabled connector whose interval elapsed (the hourly tick)")

    sub.add_parser(
        "maintenance",
        help="the tick's housekeeping: dispatch notifications, reap agent leases, "
             "expire risk acceptances, prune by retention",
    )
    tickp = sub.add_parser("tick", help="record the start/finish of an hourly tick")
    tickp.add_argument("phase", choices=["start", "finish"])
    tickp.add_argument("--status", type=int, default=0,
                       help="exit status of the tick (finish only); 0 = success")

    pr = sub.add_parser(
        "prune",
        help="delete rows past their retention (the retention_*_days settings); dry run unless --apply",
    )
    pr.add_argument("--apply", action="store_true", help="delete; without it only count")
    pr.add_argument("--table", action="append", metavar="TABLE",
                    help="limit to a table (repeatable); default: all")

    sd = sub.add_parser(
        "seed-defaults",
        help="add the built-in SLA policies, escalation ladder and risk profiles a "
             "tenant is missing (never overwrites; dry run unless --apply)",
    )
    sd.add_argument("--org", required=True, help="organization slug")
    sd.add_argument("--apply", action="store_true", help="write; without it only report")

    dig = sub.add_parser(
        "digest",
        help="queue and deliver the daily digest for every organization whose "
             "configured hour this is",
    )
    dig.add_argument("--dry-run", action="store_true",
                     help="build every recipient's digest and report, send nothing")
    dig.add_argument("--force", action="store_true",
                     help="ignore both the enabled flag and the hour. For an "
                          "operator asking for it now, not for the timer.")

    prune = sub.add_parser(
        "prune-epss-history",
        help="delete EPSS snapshots older than the retention (VEYRS_EPSS_HISTORY_DAYS)",
    )
    prune.add_argument("--days", type=int,
                       help="retention for this run, overriding the setting (0 = keep all)")
    prune.add_argument("--dry-run", action="store_true",
                       help="count what would be deleted, delete nothing")

    refresh = sub.add_parser(
        "intel-refresh",
        help="refresh every intelligence feed now (the console button), or report on it",
    )
    refresh.add_argument("action", choices=("run-requested", "hourly-due", "request", "status"),
                         help="run-requested: run a queued refresh (the tick does this every "
                              "minute); hourly-due: exit 0 when the hourly work is due; "
                              "request: queue a refresh; status: print its state as JSON")
    refresh.add_argument("--full-nvd", action="store_true",
                         help="with request: reload the whole NVD history from 2002")

    due = sub.add_parser(
        "intel-due",
        help="print which intelligence feeds are due to run right now",
    )
    due.add_argument(
        "--quiet", action="store_true",
        help="print only the due feed names, one per line, for a shell loop",
    )

    imp = sub.add_parser(
        "import-inventory",
        help="load assets and their installed software from a JSON file",
    )
    imp.add_argument("--file", required=True, help="JSON: {\"hosts\": [...]}")
    imp.add_argument("--org", required=True, help="organization slug")
    imp.add_argument("--source", default="cmdb",
                     help="detected_by label recorded on every installation")
    imp.add_argument("--replace", action="store_true",
                     help="treat this as the complete inventory from --source and "
                          "drop what it no longer lists")
    imp.add_argument("--no-correlate", action="store_true",
                     help="load only; do not raise findings yet")

    sec = sub.add_parser(
        "secrets",
        help="stored third-party credentials: local Fernet or an external vault",
    )
    sec_sub = sec.add_subparsers(dest="secrets_command", required=True)
    sec_sub.add_parser("status", help="mode, vault health and counts per column, all tenants")
    sec_mig = sec_sub.add_parser(
        "migrate", help="re-store every credential as local, mirror or vault (dry run by default)")
    sec_mig.add_argument("--to", required=True, choices=["local", "mirror", "vault"])
    sec_mig.add_argument("--apply", action="store_true", help="write; without it nothing changes")
    sec_mig.add_argument("--org", action="append", metavar="SLUG",
                         help="limit to an organization (repeatable); default: all")
    sec_rk = sec_sub.add_parser(
        "rekey", help="re-seal every local copy under the current VEYRS_ENCRYPTION_KEY "
                      "(key rotation; dry run by default)")
    sec_rk.add_argument("--apply", action="store_true", help="write; without it nothing changes")
    sec_rk.add_argument("--org", action="append", metavar="SLUG",
                        help="limit to an organization (repeatable); default: all")
    sec_gc = sec_sub.add_parser(
        "gc", help="list (or with --apply delete) vault entries no row references")
    sec_gc.add_argument("--apply", action="store_true", help="delete; without it only list")
    sec_gc.add_argument("--min-age-minutes", type=int, default=60,
                        help="never delete an entry younger than this (default 60)")

    from .services import mfa_admin

    tls = sub.add_parser(
        "tls-sync",
        help="install the active web certificate on THIS node (root; run by veyrs-tls-sync.timer)")
    tls.add_argument("--tls-dir", default=None, help="default /etc/veyrs/tls")
    tls.add_argument("--container", action="store_true",
                     help="Docker stack: write into the shared volume for the console container "
                          "(no root, no nginx here; the compose service `tls` runs this)")
    mfa_admin.add_parsers(sub)

    # --- ingest workstream: `veyrs dedupe rehash|merge-duplicates` -----------
    from .services import ingest_admin

    ingest_admin.add_parsers(sub)
    # --- end ingest workstream ------------------------------------------------
    from .services import jobs as jobs_admin  # module jobs + switches (platform core)

    jobs_admin.add_parsers(sub)
    from .services import diagnostics as diagnostics_cli  # veyrs diagnose [collect|report]

    diagnostics_cli.add_parsers(sub)

    # --- events module: long-running ingestion processes (systemd units) ------
    sub.add_parser("ingest-syslog", help="security events: syslog receiver (UDP+TCP)")
    sub.add_parser("ingest-worker", help="security events: drain the event streams into storage")
    # --- end events module -----------------------------------------------------
    # --- extended: SBOM / cloud / identity / secrets exposure -------
    sbom_p = sub.add_parser("sbom", help="SBOM module: maintain the local OSV advisory store")
    sbom_sub = sbom_p.add_subparsers(dest="sbom_command", required=True)
    osv_p = sbom_sub.add_parser("osv-import",
                                help="load an OSV export (JSON, JSON Lines or a zip of JSON files)")
    osv_p.add_argument("file", help="path to the OSV export")
    # --- end extended -----------------------------------------------------------

    # --- intel: `veyrs intel-sources list|sync [--due|--all|KEY...]|recompute` ----
    from .features.intel_plus import cli as intel_plus_cli

    intel_plus_cli.add_parsers(sub)
    # --- end intel ------------------------------------------------------------

    # --- sentinel: the response runner (veyrs-responder.service, user veyrs-responder)
    sub.add_parser("sentinel-responder",
                   help="sentinel: one responder tick (expire, verify devices, execute, judge)")
    # --- end sentinel ------------------------------------------------------------

    # --- soar: the playbook executor loop (veyrs-soar-worker.service) ----------
    sub.add_parser("soar-worker", help="SOAR: execute due playbook runs every 15 s")
    # --- end soar ----------------------------------------------------------------

    args = parser.parse_args(argv)
    # Feature hooks are loaded after parsing: a recovery command survives a broken one.
    _modules.load_hooks(strict=args.command not in RECOVERY_COMMANDS)
    if args.command in intel_plus_cli.HANDLERS:  # intel workstream
        return intel_plus_cli.HANDLERS[args.command](args)
    if args.command == "sentinel-responder":  # sentinel module
        from .features.sentinel import responder

        return responder.run_cli(args)
    if args.command in ("ingest-syslog", "ingest-worker"):  # events module
        from .features.events import syslog_receiver, worker

        return (syslog_receiver if args.command == "ingest-syslog" else worker).run_cli(args)
    if args.command == "sbom":  # extended: SBOM module
        return sbom_osv_import(args)
    if args.command == "soar-worker":  # soar
        from .features.soar import worker as soar_worker

        return soar_worker.run_cli(args)
    if args.command in mfa_admin.HANDLERS:
        return mfa_admin.HANDLERS[args.command](args)
    if args.command in ingest_admin.HANDLERS:  # ingest workstream
        return ingest_admin.HANDLERS[args.command](args)
    if args.command in jobs_admin.HANDLERS:
        return jobs_admin.HANDLERS[args.command](args)
    if args.command == "diagnose":
        return diagnostics_cli.run_cli(args)
    handlers = {"init-db": init_db, "bootstrap": bootstrap, "check": check,
                "api-role": api_role,
                "keygen": keygen, "prune-epss-history": prune_epss_history,
                "platform-admin": platform_admin,
                "sync-schema": lambda _: (sync_columns(), 0)[1]}
    if args.command in handlers:
        return handlers[args.command](args)

    # Feed/engine commands live in their own modules to keep imports lazy.
    if args.command in ("sync-kev", "sync-epss", "sync-nvd", "sync-cwe"):
        from .intel import feeds

        return feeds.run_cli(
            args.command,
            full=getattr(args, "full", False),
            correlate=not getattr(args, "no_correlate", False),
        )
    if args.command == "tls-sync":
        from .services import web_tls

        return web_tls.run_cli(args)
    if args.command == "intel-due":
        return intel_due(args)
    if args.command == "intel-refresh":
        return intel_refresh_cli(args)
    if args.command == "update-git-source":
        from .services import updates

        sys.stdout.write(updates.shell_source())
        return 0
    if args.command == "secrets":
        from .services import secret_storage

        return secret_storage.run_cli(args)
    if args.command == "recompute-risk":
        from .engines import risk

        return risk.run_cli(org_slug=args.org)
    if args.command == "reassign-findings":
        return reassign_findings(org_slug=args.org, apply=args.apply)
    if args.command == "group-tickets":
        return group_tickets(org_slug=args.org, backfill=args.backfill, apply=args.apply)
    if args.command == "import-inventory":
        return import_inventory(args)
    if args.command == "digest":
        from .services import digest

        return digest.run_cli(dry_run=args.dry_run, force=args.force)
    if args.command == "run-sla":
        # The engine lives in services, not engines — the old import pointed at
        # a module that never existed, so `run-sla` failed on import since v1.
        from .services import sla

        return sla.run_cli()
    if args.command == "recompute-escalation":
        from .services import sla

        return sla.run_recompute_cli(apply=args.apply, notify=args.notify, org_slug=args.org)
    if args.command == "asset-sources":
        from .services import cmdb

        return cmdb.run_due()
    if args.command == "connectors":
        from .services import sync_schedule

        return sync_schedule.run_connectors()
    if args.command == "maintenance":
        from .services import tick

        return tick.run_maintenance()
    if args.command == "tick":
        from .services import tick

        if args.phase == "start":
            for slug, gap in tick.mark_start().items():
                since = "never succeeded" if gap is None else f"{gap:.0f} min since last success"
                print(f"tick start: {slug}: {since}")
            return 0
        tick.mark_finish(args.status == 0, f"exit status {args.status}")
        print(f"tick finish: {'ok' if args.status == 0 else 'failed'}")
        return 0
    if args.command == "prune":
        from .services import retention

        return retention.run_cli(apply=args.apply, tables=args.table)
    if args.command == "seed-defaults":
        from .services import tenant_defaults

        return tenant_defaults.run_cli(args.org, apply=args.apply)
    parser.error(f"unhandled command {args.command}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
