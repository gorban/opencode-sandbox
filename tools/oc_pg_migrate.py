"""Guided major-version PostgreSQL migration helper invoked by oc-sandbox.

Subcommands:
  estimate  Read volume/SELinux/mountpoint JSON from stdin and emit source size
            and free-space JSON on stdout (no credentials needed).
  run       Read migration config JSON (including credentials) strictly from
            stdin pipe so passwords never appear in argv, environment variables,
            or disk files, then execute the 6-step fail-closed migration.
"""

from __future__ import annotations

import json
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from typing import Any

PODMAN_BIN = "/usr/bin/podman"
PODMAN_TIMEOUT_SEC = 120
STREAM_TIMEOUT_SEC = 12 * 3600
STREAM_PROGRESS_INTERVAL_SEC = 30
READY_ATTEMPTS = 60
STOP_TIMEOUT_SEC = 30
MIN_FREE_BYTES = 128 * 1024 * 1024
MAX_STDERR_BYTES = 65536

LABEL_SANDBOX = "oc.sandbox=1"
LABEL_ROLE_MIGRATE = "oc.role=pg-migrate"
PG_ENTRYPOINT = "docker-entrypoint.sh"
OPT_HBA_FILE = "hba_file=/run/secrets/oc-pg-hba"
OPT_SCRAM = "password_encryption=scram-sha-256"
PG_SOCKET_DIR = "/var/run/postgresql"
PG_LOOPBACK = "127.0.0.1"
SRC_PG_PORT = "5432"
DST_PG_PORT = "5433"
PG_DB_POSTGRES = "postgres"
PG_DB_TEMPLATE1 = "template1"
PG_DEFAULT_COMMENT = "default administrative connection database"
ENV_SRC_PGPASS = "PGPASSFILE=/run/secrets/oc-pgpass-src"
ENV_DST_PGPASS = "PGPASSFILE=/run/secrets/oc-pgpass-dst"
OPT_ON_ERROR_STOP = "ON_ERROR_STOP=1"
FLAG_NET_NONE = "--network=none"
FLAG_NO_NEW_PRIVS = "--security-opt=no-new-privileges"
FLAG_CAP_DROP_ALL = "--cap-drop=ALL"
OPT_CORE_ZERO = "core=0"
FLAG_PULL_NEVER = "--pull=never"
# Postgres quotes failing statements and rows. Podman would copy them to the system journal.
FLAG_NO_LOG = "--log-driver=none"

SQL_DB_META = (
    "SELECT COALESCE(json_agg(json_build_object("
    "'name', d.datname, "
    "'owner', pg_get_userbyid(d.datdba), "
    "'encoding', pg_encoding_to_char(d.encoding), "
    "'provider', COALESCE(to_jsonb(d)->>'datlocprovider', 'c'), "
    "'collate', d.datcollate, "
    "'ctype', d.datctype, "
    "'locale', COALESCE(to_jsonb(d)->>'datlocale', to_jsonb(d)->>'daticulocale', ''), "
    "'connlimit', d.datconnlimit, "
    "'acl', COALESCE(d.datacl, acldefault('d', d.datdba))::text[], "
    "'default_acl', acldefault('d', d.datdba)::text[], "
    "'comment', COALESCE(shobj_description(d.oid, 'pg_database'), ''), "
    "'allowconn', d.datallowconn"
    ") ORDER BY d.datname), '[]'::json) "
    "FROM pg_database d WHERE NOT d.datistemplate"
)
SQL_DB_ROLE_SETTINGS = (
    "SELECT COALESCE(json_agg(json_build_object("
    "'db', CASE WHEN s.setdatabase = 0 THEN '' ELSE d.datname END, "
    "'role', CASE WHEN s.setrole = 0 THEN '' ELSE pg_get_userbyid(s.setrole) END, "
    "'config', COALESCE(s.setconfig, ARRAY[]::text[])"
    ") ORDER BY s.setdatabase, s.setrole), '[]'::json) "
    "FROM pg_db_role_setting s "
    "LEFT JOIN pg_database d ON d.oid = s.setdatabase "
    "WHERE s.setdatabase = 0 OR NOT d.datistemplate"
)
SQL_ROLES = "SELECT COALESCE(json_agg(rolname), '[]'::json) FROM pg_roles WHERE NOT starts_with(rolname, 'pg_')"
SQL_EXTENSIONS = "SELECT COALESCE(json_agg(extname ORDER BY extname), '[]'::json) FROM pg_extension"
SQL_RELKIND_COUNTS = (
    "SELECT COALESCE(json_object_agg(relkind::text, cnt), '{}'::json) FROM ("
    "SELECT c.relkind, count(*) AS cnt FROM pg_class c "
    "JOIN pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relkind IN ('r','p','v','m','S','f') "
    "AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND NOT starts_with(n.nspname, 'pg_toast') AND NOT starts_with(n.nspname, 'pg_temp_') "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend dep WHERE dep.classid = 'pg_class'::regclass "
    "AND dep.objid = c.oid AND dep.deptype = 'e') "
    "GROUP BY c.relkind) t"
)
SQL_LO_COUNT = "SELECT count(*) FROM pg_largeobject_metadata"
SQL_TEMPLATE1_CUSTOM_OBJECTS = (
    "SELECT ("
    "(SELECT count(*) FROM pg_class c WHERE c.oid >= 16384) + "
    "(SELECT count(*) FROM pg_proc p WHERE p.oid >= 16384 "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend d JOIN pg_extension e ON e.oid = d.refobjid "
    "WHERE d.classid = 'pg_proc'::regclass AND d.objid = p.oid AND d.deptype = 'e' AND e.extname = 'plpgsql')) + "
    "(SELECT count(*) FROM pg_type t WHERE t.oid >= 16384) + "
    "(SELECT count(*) FROM pg_namespace n WHERE n.oid >= 16384 "
    "AND NOT starts_with(n.nspname, 'pg_temp_') AND NOT starts_with(n.nspname, 'pg_toast_temp_'))"
    ")"
)
SQL_TEMPLATE1_ACL_AND_SETTINGS = (
    "SELECT json_build_object("
    "'owner', (SELECT pg_get_userbyid(d.datdba) FROM pg_database d WHERE d.datname = 'template1'), "
    "'acl', COALESCE((SELECT json_agg(json_build_object("
    "'grantee', CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(a.grantee) END, "
    "'priv', a.privilege_type, 'grantable', a.is_grantable) "
    "ORDER BY a.grantee, a.privilege_type) "
    "FROM pg_database d, LATERAL aclexplode(COALESCE(d.datacl, acldefault('d', d.datdba))) a "
    "WHERE d.datname = 'template1'), '[]'::json), "
    "'settings', COALESCE((SELECT json_agg(s.setconfig) FROM pg_db_role_setting s "
    "JOIN pg_database d ON d.oid = s.setdatabase WHERE d.datname = 'template1'), '[]'::json)"
    ")"
)
SQL_NON_PLPGSQL_LANGS = (
    "SELECT COALESCE(json_agg(lanname ORDER BY lanname), '[]'::json) "
    "FROM pg_language WHERE lanispl AND lanname != 'plpgsql'"
)
SQL_STANDALONE_C_FUNCS = (
    "SELECT COALESCE(json_agg(n.nspname || '.' || p.proname ORDER BY n.nspname, p.proname), '[]'::json) "
    "FROM pg_proc p JOIN pg_language l ON l.oid = p.prolang "
    "JOIN pg_namespace n ON n.oid = p.pronamespace "
    "WHERE l.lanname = 'c' AND n.nspname NOT IN ('pg_catalog', 'information_schema') "
    "AND NOT EXISTS (SELECT 1 FROM pg_depend dep WHERE dep.classid = 'pg_proc'::regclass "
    "AND dep.objid = p.oid AND dep.deptype = 'e')"
)
SQL_REPLICATION_SLOTS = "SELECT COALESCE(json_agg(slot_name ORDER BY slot_name), '[]'::json) FROM pg_replication_slots"

VOL_SIZE_PY = (
    "import os, stat, sys\n"
    "total = 0\n"
    "stack = [os.open('/vol', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)]\n"
    "while stack:\n"
    "    dfd = stack.pop()\n"
    "    try:\n"
    "        for name in os.listdir(dfd):\n"
    "            try:\n"
    "                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)\n"
    "            except OSError:\n"
    "                continue\n"
    "            if stat.S_ISDIR(st.st_mode):\n"
    "                try:\n"
    "                    stack.append(os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dfd))\n"
    "                except OSError:\n"
    "                    pass\n"
    "            elif stat.S_ISREG(st.st_mode):\n"
    "                total += st.st_size\n"
    "    finally:\n"
    "        os.close(dfd)\n"
    "print(total)\n"
)


class MigrationError(RuntimeError):
    """Fail-closed migration error with clear operator diagnostics."""


def pgpass_escape(value: str) -> str:
    """Escape backslashes and colons for libpq pgpass fields."""
    return value.replace("\\", "\\\\").replace(":", "\\:")


def quote_ident(ident: str) -> str:
    """PostgreSQL double-quoted identifier."""
    return '"' + ident.replace('"', '""') + '"'


def quote_literal(value: str) -> str:
    """PostgreSQL single-quoted string literal."""
    return "'" + value.replace("'", "''") + "'"


def format_bytes(num_bytes: int) -> str:
    """Human-readable MiB/GiB size formatting."""
    if num_bytes >= 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024 * 1024):.2f} GiB"
    return f"{max(1, (num_bytes + 1024 * 1024 - 1) // (1024 * 1024))} MiB"


def _scan_dollar_tag(sql: str, pos: int) -> str | None:
    """Return dollar-quote delimiter starting at '$' pos (e.g. '$$' or '$tag$'), or None."""
    end = pos + 1
    while end < len(sql) and (sql[end].isalnum() or sql[end] == "_"):
        end += 1
    if end < len(sql) and sql[end] == "$":
        tag = sql[pos : end + 1]
        if len(tag) == 2 or not tag[1].isdigit():
            return tag
    return None


def _is_escape_string_start(sql: str, pos: int, n: int) -> bool:
    """Return True if pos starts a PostgreSQL E'...' / e'...' escape string literal."""
    if sql[pos] not in ("E", "e") or pos + 1 >= n or sql[pos + 1] != "'":
        return False
    return pos == 0 or not (sql[pos - 1].isalnum() or sql[pos - 1] in ("_", "$"))


def _skip_block_comment(sql: str, pos: int, n: int) -> int:
    depth = 1
    pos += 2
    while pos < n and depth > 0:
        pair = sql[pos : pos + 2]
        if pair == "/*":
            depth += 1
            pos += 2
        elif pair == "*/":
            depth -= 1
            pos += 2
        else:
            pos += 1
    return pos


def _skip_quoted(sql: str, pos: int, n: int, quote: str, *, escape_backslash: bool = False) -> int:
    pos += 1
    while pos < n:
        ch = sql[pos]
        if escape_backslash and ch == "\\":
            pos += 2
            continue
        if ch != quote:
            pos += 1
            continue
        if pos + 1 < n and sql[pos + 1] == quote:
            pos += 2
            continue
        return pos + 1
    return n


def _advance_sql_token(sql: str, pos: int, n: int) -> tuple[int, bool]:
    """Advance past comments/quotes; returns (new_pos, is_semicolon)."""
    ch = sql[pos]
    pair = sql[pos : pos + 2]
    if pair == "--":
        nl = sql.find("\n", pos + 2)
        return (n if nl < 0 else nl + 1), False
    if pair == "/*":
        return _skip_block_comment(sql, pos, n), False
    if _is_escape_string_start(sql, pos, n):
        return _skip_quoted(sql, pos + 1, n, "'", escape_backslash=True), False
    if ch in ("'", '"'):
        return _skip_quoted(sql, pos, n, ch), False
    if ch == "$":
        tag = _scan_dollar_tag(sql, pos)
        if tag is not None:
            close = sql.find(tag, pos + len(tag))
            return (n if close < 0 else close + len(tag)), False
    return pos + 1, (ch == ";")


def _try_split_metacommand(sql: str, pos: int, n: int) -> tuple[int, str] | None:
    """If pos is at the start of a line-leading psql backslash metacommand, return (next_pos, line)."""
    if pos != 0 and sql[pos - 1] != "\n":
        return None
    peek = pos
    while peek < n and sql[peek] in (" ", "\t"):
        peek += 1
    if peek >= n or sql[peek] != "\\":
        return None
    nl = sql.find("\n", peek)
    end = n if nl < 0 else nl
    return (n if nl < 0 else nl + 1), sql[peek:end].strip()


def split_pg_statements(sql: str) -> list[str]:
    """Split a PostgreSQL SQL/psql globals script into top-level statements and metacommands."""
    statements: list[str] = []
    start = 0
    pos = 0
    n = len(sql)
    while pos < n:
        meta = _try_split_metacommand(sql, pos, n)
        if meta is not None:
            prev = sql[start:pos].strip()
            if prev:
                statements.append(prev)
            next_pos, meta_line = meta
            statements.append(meta_line)
            pos = next_pos
            start = next_pos
            continue
        pos, is_semi = _advance_sql_token(sql, pos, n)
        if is_semi:
            statements.append(sql[start:pos].strip())
            start = pos
    tail = sql[start:].strip()
    if tail:
        statements.append(tail)
    return statements


def _read_quoted_ident(stmt: str, pos: int, n: int) -> tuple[str, int]:
    end = pos + 1
    chars: list[str] = []
    while end < n:
        if stmt[end] != '"':
            chars.append(stmt[end])
            end += 1
            continue
        if end + 1 < n and stmt[end + 1] == '"':
            chars.append('"')
            end += 2
            continue
        return "".join(chars), end + 1
    return "".join(chars), n


def _skip_ws_and_comments(stmt: str, pos: int, n: int) -> int:
    while pos < n:
        if stmt[pos].isspace():
            pos += 1
        elif stmt[pos : pos + 2] == "--":
            nl = stmt.find("\n", pos + 2)
            pos = n if nl < 0 else nl + 1
        elif stmt[pos : pos + 2] == "/*":
            pos = _skip_block_comment(stmt, pos, n)
        else:
            break
    return pos


def _scan_one_sql_token(stmt: str, pos: int, n: int) -> tuple[str, str, int, int]:
    ch = stmt[pos]
    if ch == '"':
        ident, end = _read_quoted_ident(stmt, pos, n)
        return ("ident", ident, pos, end)
    if _is_escape_string_start(stmt, pos, n):
        end = _skip_quoted(stmt, pos + 1, n, "'", escape_backslash=True)
        return ("str", stmt[pos:end], pos, end)
    if ch == "'":
        end = _skip_quoted(stmt, pos, n, "'")
        return ("str", stmt[pos:end], pos, end)
    if ch == "$":
        tag = _scan_dollar_tag(stmt, pos)
        if tag is not None:
            close = stmt.find(tag, pos + len(tag))
            end = n if close < 0 else close + len(tag)
            return ("str", stmt[pos:end], pos, end)
    if ch.isalpha() or ch == "_":
        end = pos + 1
        while end < n and (stmt[end].isalnum() or stmt[end] in ("_", "$")):
            end += 1
        return ("word", stmt[pos:end].lower(), pos, end)
    return ("sym", ch, pos, pos + 1)


def _scan_sql_tokens(stmt: str, limit: int = 0) -> list[tuple[str, str, int, int]]:
    """Tokenize SQL ignoring comments/whitespace, returning (kind, text, start, end)."""
    tokens: list[tuple[str, str, int, int]] = []
    pos = 0
    n = len(stmt)
    while limit == 0 or len(tokens) < limit:
        pos = _skip_ws_and_comments(stmt, pos, n)
        if pos >= n:
            break
        tok = _scan_one_sql_token(stmt, pos, n)
        tokens.append(tok)
        pos = tok[3]
    return tokens


def _is_password_value(tok: tuple[str, str, int, int]) -> bool:
    return tok[0] == "str" or (tok[0] == "word" and tok[1] == "null")


def _find_password_spans(tokens: list[tuple[str, str, int, int]]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    i = 0
    total = len(tokens)
    while i < total:
        kind, text, start, _ = tokens[i]
        if (
            kind == "word"
            and text in ("encrypted", "unencrypted")
            and i + 2 < total
            and tokens[i + 1][:2] == ("word", "password")
            and _is_password_value(tokens[i + 2])
        ):
            spans.append((start, tokens[i + 2][3]))
            i += 3
        elif (
            kind == "word"
            and text == "password"
            and i + 1 < total
            and _is_password_value(tokens[i + 1])
        ):
            spans.append((start, tokens[i + 1][3]))
            i += 2
        else:
            i += 1
    return spans


def _strip_role_password_options(stmt: str) -> str | None:
    """Remove role-option PASSWORD clauses using token spans so quoted literals stay intact."""
    tokens = _scan_sql_tokens(stmt)
    spans = _find_password_spans(tokens)
    if spans:
        parts: list[str] = []
        cursor = 0
        for s_start, s_end in spans:
            parts.append(stmt[cursor:s_start])
            cursor = s_end
        parts.append(stmt[cursor:])
        cleaned = re.sub(r"[ \t]+", " ", "".join(parts)).replace(" ;", ";").strip()
    else:
        cleaned = stmt
    cleaned = re.sub(r"\bWITH\s*;$", ";", cleaned, flags=re.IGNORECASE)
    rem = _scan_sql_tokens(cleaned, limit=6)
    if len(rem) <= 4 and rem[-1][:2] == ("sym", ";"):
        return None
    return cleaned


def _rewrite_global_statement(
    stmt: str,
    existing_roles: set[str],
    bootstrap_user: str,
) -> str | None:
    head = _scan_sql_tokens(stmt, limit=5)
    if not head:
        return None
    w0 = head[0][1] if head[0][0] == "word" else ""
    w1 = head[1][1] if len(head) > 1 and head[1][0] == "word" else ""
    if w0 == "create" and w1 == "tablespace":
        raise MigrationError("Custom tablespaces cannot be migrated automatically; refusing.")
    if w0 == "create" and w1 == "role" and len(head) >= 3 and head[2][1] in existing_roles:
        return None
    if w0 == "alter" and w1 == "role" and len(head) >= 4 and head[2][1] == bootstrap_user:
        if head[3][0] == "word" and head[3][1] in ("set", "reset", "in", "rename"):
            return stmt
        return _strip_role_password_options(stmt)
    return stmt


def filter_globals_sql(
    globals_sql: str,
    existing_roles: set[str],
    bootstrap_user: str,
) -> str:
    """Filter pg_dumpall --globals-only SQL deterministically for ON_ERROR_STOP=1 replay."""
    out: list[str] = []
    for stmt in split_pg_statements(globals_sql):
        rewritten = _rewrite_global_statement(stmt, existing_roles, bootstrap_user)
        if rewritten is not None:
            out.append(rewritten)
    return "\n".join(out) + ("\n" if out else "")


def sanitize_error_text(text: str, secrets_to_redact: tuple[str, ...]) -> str:
    """Ensure no password bytes ever leak into error diagnostics."""
    cleaned = text
    for secret in secrets_to_redact:
        if secret:
            cleaned = cleaned.replace(secret, "<redacted>")
    return cleaned


def _drain_bounded(stream: Any, chunks: list[bytes], cap: int = MAX_STDERR_BYTES) -> None:
    """Read stream completely to EOF while keeping at most cap bytes in memory."""
    kept = 0
    while True:
        chunk = stream.read(4096)
        if not chunk:
            break
        if kept < cap:
            take = chunk[: cap - kept]
            chunks.append(take)
            kept += len(take)


def _reap_process(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def _close_proc_stderr(proc: subprocess.Popen[bytes] | None) -> None:
    if proc is not None:
        proc.stderr.close()


def _join_thread(thread: threading.Thread | None) -> None:
    if thread is not None:
        thread.join(timeout=5)


def _normalize_settings(rows: list[dict[str, Any]]) -> dict[tuple[str, str], list[str]]:
    return {(r["db"], r["role"]): sorted(r["config"]) for r in rows}


def _db_meta_compare_key(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "owner": entry["owner"],
        "encoding": entry["encoding"],
        "provider": entry["provider"],
        "collate": entry["collate"],
        "ctype": entry["ctype"],
        "locale": entry["locale"],
        "connlimit": entry["connlimit"],
        "acl": sorted(entry["acl"]),
        "comment": entry["comment"],
    }


def _wait_with_progress(proc: subprocess.Popen[bytes], db_name: str) -> int:
    start = time.monotonic()
    deadline = start + STREAM_TIMEOUT_SEC
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise MigrationError(f"Streaming migration of database {db_name!r} timed out.")
        step = min(STREAM_PROGRESS_INTERVAL_SEC, remaining)
        try:
            return proc.wait(timeout=step)
        except subprocess.TimeoutExpired:
            elapsed = int(time.monotonic() - start)
            print(f"  still migrating database {db_name!r} ({elapsed}s elapsed)...", flush=True)


class PodmanClient:
    """Thin wrapper around Podman with secret redaction."""

    def __init__(
        self,
        secrets_to_redact: tuple[str, ...],
        podman_bin: str = PODMAN_BIN,
    ) -> None:
        self.base_cmd = [podman_bin]
        self.secrets_to_redact = secrets_to_redact

    def run(
        self,
        args: list[str],
        *,
        stdin_text: str | None = None,
        check: bool = True,
        timeout: int = PODMAN_TIMEOUT_SEC,
    ) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            [*self.base_cmd, *args],
            input=stdin_text,
            stdin=subprocess.DEVNULL if stdin_text is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
        if check and proc.returncode != 0:
            err = sanitize_error_text(proc.stderr.strip(), self.secrets_to_redact)
            raise MigrationError(f"podman {' '.join(args[:2])} failed (exit {proc.returncode}): {err}")
        return proc

    def popen(
        self,
        args: list[str],
        *,
        stdin: Any = subprocess.DEVNULL,
        stdout: Any = subprocess.PIPE,
        stderr: Any = subprocess.PIPE,
    ) -> subprocess.Popen[bytes]:
        return subprocess.Popen(
            [*self.base_cmd, *args],
            stdin=stdin,
            stdout=stdout,
            stderr=stderr,
        )


def _pg_server_base_args(
    *,
    name: str,
    pod: str,
    seccomp: str,
    run_nonce: str,
    extra_security_opts: list[str],
) -> list[str]:
    return [
        "run", "-d",
        "--name", name,
        "--pod", pod,
        "--label", LABEL_SANDBOX,
        "--label", LABEL_ROLE_MIGRATE,
        "--label", f"oc.pg.migrate_run={run_nonce}",
        FLAG_NO_NEW_PRIVS,
        *extra_security_opts,
        FLAG_CAP_DROP_ALL,
        "--cap-add=CHOWN",
        "--cap-add=SETUID",
        "--cap-add=SETGID",
        "--cap-add=FOWNER",
        "--cap-add=DAC_OVERRIDE",
        "--pids-limit=256",
        "--memory=2g",
        "--security-opt", f"seccomp={seccomp}",
        "--ulimit", OPT_CORE_ZERO,
        FLAG_NO_LOG, FLAG_PULL_NEVER,
    ]


class PostgresMigrator:
    """Executes the 6-step fail-closed PostgreSQL major-version migration."""

    def __init__(self, cfg: dict[str, Any], pm: PodmanClient | None = None) -> None:
        self.cfg = cfg
        redacted = (str(cfg.get("src_password", "")), str(cfg.get("dst_password", "")))
        self.pm = pm or PodmanClient(redacted)
        self.run_hex = secrets.token_hex(8)
        self.run_nonce = secrets.token_hex(16)
        self.prefix = f"oc-pgmig-{self.run_hex}"
        self.pod_id = ""
        self.src_cid = ""
        self.src_stopped = False
        self.dst_cid = ""
        self.verify_cid = ""
        self.secret_ids: list[str] = []
        self.dst_vol_created = False
        self.verified = False
        self.rollback_status = "not needed"

    def estimate_source_bytes(self) -> int:
        res = self.pm.run([
            "run", "--rm", FLAG_NET_NONE, "--read-only", "--user", "0",
            FLAG_CAP_DROP_ALL, "--cap-add=DAC_READ_SEARCH",
            FLAG_NO_NEW_PRIVS,
            "--security-opt", f"label=level:{self.cfg['src_mcs']}",
            "--security-opt", f"seccomp={self.cfg['seccomp']}",
            "--ulimit", OPT_CORE_ZERO, "--pids-limit=64", "--memory=256m", FLAG_NO_LOG, FLAG_PULL_NEVER,
            "-v", f"{self.cfg['src_vol']}:/vol:ro",
            "--entrypoint", "python3", self.cfg["agent_img"], "-IB", "-c", VOL_SIZE_PY,
        ])
        raw = res.stdout.strip()
        if not raw.isdigit():
            raise MigrationError(f"Could not estimate source volume size (got {raw!r}).")
        return int(raw)

    def available_storage_bytes(self) -> int:
        mp = self.cfg.get("src_mountpoint", "")
        probe = os.path.dirname(mp) if mp.startswith("/") else "/"
        while probe != "/" and not os.path.exists(probe):
            probe = os.path.dirname(probe)
        st = os.statvfs(probe)
        return st.f_bavail * st.f_frsize

    def _create_ephemeral_secret(self, name: str, payload: str) -> str:
        res = self.pm.run(
            [
                "secret", "create",
                "--label", LABEL_SANDBOX,
                "--label", LABEL_ROLE_MIGRATE,
                "--label", f"oc.pg.migrate_run={self.run_nonce}",
                "--", name, "-",
            ],
            stdin_text=payload,
        )
        sid = res.stdout.strip()
        if not sid:
            raise MigrationError(f"Secret creation returned empty ID for {name}.")
        self.secret_ids.append(sid)
        return name

    def _setup_ephemeral_env(self) -> dict[str, str]:
        print("[1/6] Creating isolated --network=none migration pod and ephemeral secrets...", flush=True)
        # Share only net so src_cid and dst_cid keep separate /dev/shm IPC namespaces under
        # their own SELinux MCS labels without label=disable.
        pod_res = self.pm.run([
            "pod", "create",
            "--name", f"{self.prefix}-pod",
            "--share", "net",
            FLAG_NET_NONE,
            "--label", LABEL_SANDBOX,
            "--label", LABEL_ROLE_MIGRATE,
            "--label", f"oc.pg.migrate_run={self.run_nonce}",
        ])
        self.pod_id = pod_res.stdout.strip()
        if not self.pod_id:
            raise MigrationError("Ephemeral migration pod creation returned no ID.")

        hba = "local all all trust\nhost all all 127.0.0.1/32 scram-sha-256\nhost all all ::1/128 scram-sha-256\n"
        src_pass = (
            f"{PG_LOOPBACK}:{SRC_PG_PORT}:*:{pgpass_escape(self.cfg['src_user'])}:"
            f"{pgpass_escape(self.cfg['src_password'])}\n"
        )
        dst_pass = (
            f"{PG_LOOPBACK}:{SRC_PG_PORT}:{pgpass_escape(self.cfg['dst_db'])}:"
            f"{pgpass_escape(self.cfg['dst_user'])}:{pgpass_escape(self.cfg['dst_password'])}\n"
        )
        return {
            "dst_pw": self._create_ephemeral_secret(f"{self.prefix}-dst-pw", self.cfg["dst_password"]),
            "hba": self._create_ephemeral_secret(f"{self.prefix}-hba", hba),
            "src_pass": self._create_ephemeral_secret(f"{self.prefix}-src-pass", src_pass),
            "dst_pass": self._create_ephemeral_secret(f"{self.prefix}-dst-pass", dst_pass),
        }

    def _create_dst_volume(self) -> None:
        self.pm.run([
            "volume", "create",
            "--label", LABEL_SANDBOX,
            "--label", f"oc.instance={self.cfg['dst_ilabel']}",
            "--label", f"oc.pgcfg={self.cfg['dst_sig']}",
            "--label", f"oc.pg.major={self.cfg['to_major']}",
            "--label", f"oc.pg.layout={self.cfg['to_layout']}",
            "--label", f"oc.pg.migrated_from={self.cfg['src_vol']}",
            "--label", f"oc.pg.migrate_run={self.run_nonce}",
            "--", self.cfg["dst_vol"],
        ])
        self.dst_vol_created = True

    def _wait_ready(
        self,
        exec_cid: str,
        host: str,
        port: str,
        user: str,
        server_cid: str = "",
    ) -> None:
        watch_cid = server_cid or exec_cid
        for _ in range(READY_ATTEMPTS):
            r = self.pm.run(
                ["exec", exec_cid, "pg_isready", "-h", host, "-p", port, "-U", user, "-d", PG_DB_POSTGRES, "-q"],
                check=False,
                timeout=10,
            )
            if r.returncode == 0:
                return
            st = self.pm.run(
                ["container", "inspect", "--format", "{{.State.Status}}", watch_cid],
                check=False,
                timeout=10,
            )
            status = st.stdout.strip()
            if st.returncode == 0 and status in ("exited", "dead"):
                raise MigrationError(
                    f"PostgreSQL container {watch_cid[:12]} exited before becoming ready (status {status!r})."
                )
            time.sleep(1)
        raise MigrationError(f"PostgreSQL container {watch_cid[:12]} did not become ready on {host}:{port}.")

    def _start_source_server(self, sec: dict[str, str]) -> None:
        print(
            f"[2/6] Starting read-only source server (Postgres {self.cfg['from_major']}) "
            f"for preflight inspection before creating target volume...",
            flush=True,
        )
        src_args = [
            *_pg_server_base_args(
                name=f"{self.prefix}-src",
                pod=self.pod_id,
                seccomp=self.cfg["seccomp"],
                run_nonce=self.run_nonce,
                extra_security_opts=["--security-opt", f"label=level:{self.cfg['src_mcs']}"],
            ),
            "-v", f"{self.cfg['src_vol']}:{self.cfg['from_mount']}",
            "--secret", f"{sec['hba']},type=mount,target=/run/secrets/oc-pg-hba,mode=0444",
            "--entrypoint", PG_ENTRYPOINT, self.cfg["from_image_id"], "postgres",
            "-c", f"listen_addresses={PG_LOOPBACK}",
            "-c", "default_transaction_read_only=on",
            "-c", OPT_HBA_FILE,
            "-c", OPT_SCRAM,
        ]
        self.src_cid = self.pm.run(src_args).stdout.strip()
        if not self.src_cid:
            raise MigrationError("Source Postgres container creation returned no ID.")
        self._wait_ready(self.src_cid, PG_SOCKET_DIR, SRC_PG_PORT, self.cfg["src_user"])

    def _start_target_server(self, sec: dict[str, str]) -> None:
        self._create_dst_volume()
        # Start target with -e POSTGRES_DB=postgres (never pre-creating user DBs) and -c port=5433
        # as a server argument (not PGPORT) so docker-entrypoint's temporary initdb server on 5432
        # cannot satisfy pg_isready on 5433.
        dst_args = [
            *_pg_server_base_args(
                name=f"{self.prefix}-dst",
                pod=self.pod_id,
                seccomp=self.cfg["seccomp"],
                run_nonce=self.run_nonce,
                extra_security_opts=[],
            ),
            "-v", f"{self.cfg['dst_vol']}:{self.cfg['to_mount']}:Z",
            "--secret", f"{sec['dst_pw']},type=mount,target=/run/secrets/postgres-password",
            "--secret", f"{sec['hba']},type=mount,target=/run/secrets/oc-pg-hba,mode=0444",
            "--secret", f"{sec['src_pass']},type=mount,target=/run/secrets/oc-pgpass-src,mode=0600",
            "--secret", f"{sec['dst_pass']},type=mount,target=/run/secrets/oc-pgpass-dst,mode=0600",
            "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/postgres-password",
            "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
            "-e", f"POSTGRES_USER={self.cfg['dst_user']}",
            "-e", f"POSTGRES_DB={PG_DB_POSTGRES}",
            "--entrypoint", PG_ENTRYPOINT, self.cfg["to_image_id"], "postgres",
            "-c", "listen_addresses=",
            "-c", f"port={DST_PG_PORT}",
            "-c", OPT_HBA_FILE,
            "-c", OPT_SCRAM,
        ]
        self.dst_cid = self.pm.run(dst_args).stdout.strip()
        if not self.dst_cid:
            raise MigrationError("Target Postgres container creation returned no ID.")
        self._wait_ready(self.dst_cid, PG_SOCKET_DIR, DST_PG_PORT, self.cfg["dst_user"])
        self._wait_ready(self.dst_cid, PG_LOOPBACK, SRC_PG_PORT, self.cfg["src_user"], server_cid=self.src_cid)
        if self._query_src_text(PG_DB_POSTGRES, "SELECT 1") != "1":
            raise MigrationError("SCRAM login to ephemeral source Postgres failed.")

    def _query_src_local_text(self, db: str, sql: str) -> str:
        res = self.pm.run([
            "exec",
            "-e", f"PGDATABASE={db}",
            self.src_cid,
            "psql", "-w", "-X", "-h", PG_SOCKET_DIR, "-p", SRC_PG_PORT,
            "-U", self.cfg["src_user"], "-Atqc", sql,
        ])
        return res.stdout.strip()

    def _query_src_local_json(self, db: str, sql: str) -> Any:
        return json.loads(self._query_src_local_text(db, sql))

    def _query_src_text(self, db: str, sql: str) -> str:
        res = self.pm.run([
            "exec",
            "-e", ENV_SRC_PGPASS,
            "-e", f"PGDATABASE={db}",
            self.dst_cid,
            "psql", "-w", "-X", "-h", PG_LOOPBACK, "-p", SRC_PG_PORT,
            "-U", self.cfg["src_user"], "-Atqc", sql,
        ])
        return res.stdout.strip()

    def _query_dst_text(self, db: str, sql: str) -> str:
        res = self.pm.run([
            "exec",
            "-e", f"PGDATABASE={db}",
            self.dst_cid,
            "psql", "-w", "-X", "-h", PG_SOCKET_DIR, "-p", DST_PG_PORT,
            "-U", self.cfg["dst_user"], "-Atqc", sql,
        ])
        return res.stdout.strip()

    def _exec_dst_sql(self, db: str, sql: str) -> None:
        self.pm.run(
            [
                "exec", "-i",
                "-e", f"PGDATABASE={db}",
                self.dst_cid,
                "psql", "-q", "-v", OPT_ON_ERROR_STOP, "-X",
                "-h", PG_SOCKET_DIR, "-p", DST_PG_PORT, "-U", self.cfg["dst_user"],
            ],
            stdin_text=sql,
            timeout=STREAM_TIMEOUT_SEC,
        )

    def _query_src_json(self, db: str, sql: str) -> Any:
        return json.loads(self._query_src_text(db, sql))

    def _query_dst_json(self, db: str, sql: str) -> Any:
        return json.loads(self._query_dst_text(db, sql))

    def _probe_target_image_extensions(self) -> set[str]:
        res = self.pm.run([
            "run", "--rm", FLAG_NET_NONE, "--read-only",
            "--tmpfs", f"{self.cfg['to_mount']}:rw,noexec,nosuid,size=1m",
            FLAG_CAP_DROP_ALL, FLAG_NO_NEW_PRIVS,
            "--security-opt", f"seccomp={self.cfg['seccomp']}",
            "--ulimit", OPT_CORE_ZERO, "--pids-limit=64", "--memory=256m", FLAG_NO_LOG, FLAG_PULL_NEVER,
            "--entrypoint", "sh", self.cfg["to_image_id"], "-c",
            'ls -1 "$(pg_config --sharedir)/extension"',
        ])
        exts: set[str] = set()
        for line in res.stdout.splitlines():
            name = line.strip()
            if name.endswith(".control"):
                exts.add(name[:-8])
        return exts

    def _preflight_cluster_objects(self, blockers: list[str]) -> None:
        checks = (
            (
                "SELECT COALESCE(json_agg(spcname ORDER BY spcname), '[]'::json) "
                "FROM pg_tablespace WHERE spcname NOT IN ('pg_default', 'pg_global')",
                "custom tablespaces",
            ),
            (
                "SELECT COALESCE(json_agg(datname ORDER BY datname), '[]'::json) "
                "FROM pg_database WHERE datistemplate AND datname NOT IN ('template0', 'template1')",
                "custom template databases",
            ),
            (
                "SELECT COALESCE(json_agg(subname ORDER BY subname), '[]'::json) FROM pg_subscription",
                "logical replication subscriptions",
            ),
            (
                SQL_REPLICATION_SLOTS,
                "replication slots",
            ),
            (
                "SELECT COALESCE(json_agg(rolname ORDER BY rolname), '[]'::json) "
                f"FROM pg_authid WHERE rolname != {quote_literal(self.cfg['dst_user'])} AND rolpassword LIKE 'md5%'",
                "secondary roles with legacy MD5 passwords",
            ),
        )
        for sql, label in checks:
            found = self._query_src_local_json(PG_DB_POSTGRES, sql)
            if found:
                items = ", ".join(repr(x) for x in found)
                blockers.append(f"{label}: {items}")

    def _preflight_template1(self, blockers: list[str]) -> None:
        t1_custom_objs = int(self._query_src_local_text(PG_DB_TEMPLATE1, SQL_TEMPLATE1_CUSTOM_OBJECTS))
        t1_exts = [e for e in self._query_src_local_json(PG_DB_TEMPLATE1, SQL_EXTENSIONS) if e != "plpgsql"]
        t1_meta = self._query_src_local_json(PG_DB_POSTGRES, SQL_TEMPLATE1_ACL_AND_SETTINGS)
        t1_owner = t1_meta["owner"]
        expected_t1_acl = sorted(
            (
                ("PUBLIC", "CONNECT", False),
                (t1_owner, "CONNECT", False),
                (t1_owner, "CREATE", False),
                (t1_owner, "TEMPORARY", False),
            )
        )
        actual_t1_acl = sorted(
            (item["grantee"], item["priv"], item["grantable"]) for item in t1_meta["acl"]
        )
        if (
            t1_custom_objs > 0
            or t1_exts
            or t1_owner != self.cfg["src_user"]
            or actual_t1_acl != expected_t1_acl
            or t1_meta["settings"]
        ):
            blockers.append(
                "changed 'template1' database (custom owner, objects, extensions, privileges, or settings)"
            )

    def _preflight_postgres_db(self, src_dbs: list[dict[str, Any]], blockers: list[str]) -> None:
        src_pg = next((d for d in src_dbs if d["name"] == PG_DB_POSTGRES), None)
        if src_pg is None:
            return
        reasons: list[str] = []
        if src_pg["owner"] != self.cfg["src_user"]:
            reasons.append(f"owner={src_pg['owner']!r}")
        if src_pg["connlimit"] != -1:
            reasons.append(f"connlimit={src_pg['connlimit']}")
        if sorted(src_pg["acl"]) != sorted(src_pg["default_acl"]):
            reasons.append("custom privileges")
        if src_pg["comment"] != PG_DEFAULT_COMMENT:
            reasons.append("custom comment")
        settings: list[dict[str, Any]] = self._query_src_local_json(PG_DB_POSTGRES, SQL_DB_ROLE_SETTINGS)
        if any(row["db"] == PG_DB_POSTGRES for row in settings):
            reasons.append("custom settings")
        if reasons:
            blockers.append(f"'postgres' database customizations ({', '.join(reasons)})")

    def _preflight_per_database(self, src_dbs: list[dict[str, Any]], blockers: list[str]) -> None:
        dst_avail_exts = self._probe_target_image_extensions()
        missing_exts: set[str] = set()
        for entry in src_dbs:
            name = entry["name"]
            if not entry["allowconn"] or "\n" in name or "\r" in name:
                continue
            src_exts = self._query_src_local_json(name, SQL_EXTENSIONS)
            missing_exts.update(set(src_exts) - dst_avail_exts)
            langs = self._query_src_local_json(name, SQL_NON_PLPGSQL_LANGS)
            if langs:
                safe_langs = ", ".join(repr(x) for x in langs)
                blockers.append(f"unsupported procedural languages in {name!r}: {safe_langs}")
            c_funcs = self._query_src_local_json(name, SQL_STANDALONE_C_FUNCS)
            if c_funcs:
                safe_funcs = ", ".join(repr(x) for x in c_funcs)
                blockers.append(f"standalone C functions outside extensions in {name!r}: {safe_funcs}")
        if missing_exts:
            safe_ext = ", ".join(repr(x) for x in sorted(missing_exts))
            blockers.append(f"extensions missing from target image: {safe_ext}")

    def _preflight_source_before_target(self) -> list[dict[str, Any]]:
        blockers: list[str] = []
        self._preflight_cluster_objects(blockers)
        self._preflight_template1(blockers)

        src_dbs: list[dict[str, Any]] = self._query_src_local_json(PG_DB_POSTGRES, SQL_DB_META)
        bad_names = [d["name"] for d in src_dbs if "\n" in d["name"] or "\r" in d["name"]]
        if bad_names:
            blockers.append("database names containing CR/LF newlines: " + ", ".join(repr(x) for x in bad_names))
        disallowed = [d["name"] for d in src_dbs if not d["allowconn"]]
        if disallowed:
            blockers.append("databases with datallowconn=false: " + ", ".join(repr(x) for x in disallowed))

        self._preflight_postgres_db(src_dbs, blockers)
        self._preflight_per_database(src_dbs, blockers)
        if blockers:
            bullets = "\n".join(f"  - {item}" for item in blockers)
            raise MigrationError(
                "Source cluster requires manual migration (see docs/services.md) before creating any target volume:\n"
                + bullets
            )
        return src_dbs

    def _check_postgres_db_compat(self, src_dbs: list[dict[str, Any]]) -> None:
        src_pg = next((d for d in src_dbs if d["name"] == PG_DB_POSTGRES), None)
        if src_pg is None:
            return
        dst_dbs: list[dict[str, Any]] = self._query_dst_json(PG_DB_POSTGRES, SQL_DB_META)
        dst_pg = next((d for d in dst_dbs if d["name"] == PG_DB_POSTGRES), None)
        if dst_pg is None:
            raise MigrationError("Target cluster is missing the 'postgres' database.")
        for field in ("encoding", "provider", "collate", "ctype", "locale"):
            if src_pg[field] != dst_pg[field]:
                raise MigrationError(
                    f"Source 'postgres' database {field} ({src_pg[field]!r}) does not match "
                    f"target 'postgres' database {field} ({dst_pg[field]!r}); use manual migration (docs/services.md)."
                )

    def _migrate_roles(self) -> None:
        print("[3/6] Migrating roles and cluster globals...", flush=True)
        existing_roles = set(self._query_dst_json(PG_DB_POSTGRES, SQL_ROLES))
        dump_res = self.pm.run(
            [
                "exec",
                "-e", ENV_SRC_PGPASS,
                self.dst_cid,
                "pg_dumpall", "--globals-only",
                "-h", PG_LOOPBACK, "-p", SRC_PG_PORT, "-U", self.cfg["src_user"],
            ],
            timeout=STREAM_TIMEOUT_SEC,
        )
        filtered = filter_globals_sql(dump_res.stdout, existing_roles, self.cfg["dst_user"])
        if filtered.strip():
            self._exec_dst_sql(PG_DB_POSTGRES, filtered)

    def _stream_database(self, db_name: str, *, with_create: bool) -> None:
        dump_flags = ["--create"] if with_create else ["--clean", "--if-exists"]
        dump_proc = self.pm.popen(
            [
                "exec",
                "-e", ENV_SRC_PGPASS,
                "-e", f"PGDATABASE={db_name}",
                self.dst_cid,
                "pg_dump", *dump_flags,
                "-h", PG_LOOPBACK, "-p", SRC_PG_PORT, "-U", self.cfg["src_user"],
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        dump_err_chunks: list[bytes] = []
        dump_err_thread = threading.Thread(
            target=_drain_bounded,
            args=(dump_proc.stderr, dump_err_chunks),
            daemon=True,
        )
        dump_err_thread.start()
        restore_proc: subprocess.Popen[bytes] | None = None
        restore_err_chunks: list[bytes] = []
        restore_err_thread: threading.Thread | None = None
        dump_rc = 1
        restore_rc = 1
        try:
            restore_proc = self.pm.popen(
                [
                    "exec", "-i",
                    self.dst_cid,
                    "psql", "-q", "-v", OPT_ON_ERROR_STOP, "-X",
                    "-h", PG_SOCKET_DIR, "-p", DST_PG_PORT, "-U", self.cfg["dst_user"], "-d", PG_DB_POSTGRES,
                ],
                stdin=dump_proc.stdout,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            dump_proc.stdout.close()
            restore_err_thread = threading.Thread(
                target=_drain_bounded,
                args=(restore_proc.stderr, restore_err_chunks),
                daemon=True,
            )
            restore_err_thread.start()
            restore_rc = _wait_with_progress(restore_proc, db_name)
            if restore_rc != 0 and dump_proc.poll() is None:
                dump_proc.terminate()
            try:
                dump_rc = dump_proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                raise MigrationError(f"pg_dump did not exit after streaming database {db_name!r}.") from None
        finally:
            _reap_process(restore_proc)
            _reap_process(dump_proc)
            dump_proc.stdout.close()
            _join_thread(dump_err_thread)
            _join_thread(restore_err_thread)
            dump_proc.stderr.close()
            _close_proc_stderr(restore_proc)
        if dump_rc != 0 or restore_rc != 0:
            d_msg = sanitize_error_text(
                b"".join(dump_err_chunks).decode("utf-8", "replace").strip(),
                self.pm.secrets_to_redact,
            )
            r_msg = sanitize_error_text(
                b"".join(restore_err_chunks).decode("utf-8", "replace").strip(),
                self.pm.secrets_to_redact,
            )
            raise MigrationError(
                f"Streaming migration failed for database {db_name!r} "
                f"(pg_dump exit {dump_rc}, psql exit {restore_rc}): {d_msg or r_msg}"
            )

    def _migrate_databases(self, src_dbs: list[dict[str, Any]]) -> None:
        print("[4/6] Streaming databases and preserving database metadata...", flush=True)
        total = len(src_dbs)
        migrated_names: set[str] = set()
        for idx, entry in enumerate(src_dbs, 1):
            name = entry["name"]
            migrated_names.add(name)
            print(f"  [{idx}/{total}] Migrating database {name!r}...", flush=True)
            self._stream_database(name, with_create=(name != PG_DB_POSTGRES))
        dst_db = self.cfg["dst_db"]
        if dst_db != PG_DB_POSTGRES and dst_db not in migrated_names:
            self._exec_dst_sql(
                PG_DB_POSTGRES,
                f"CREATE DATABASE {quote_ident(dst_db)} WITH OWNER = {quote_ident(self.cfg['dst_user'])};\n",
            )

    def _stop_source_cleanly(self) -> None:
        if not self.src_cid or self.src_stopped:
            return
        res = self.pm.run(["stop", "-t", str(STOP_TIMEOUT_SEC), self.src_cid], check=False, timeout=STOP_TIMEOUT_SEC + 30)
        if res.returncode != 0:
            raise MigrationError(
                f"Clean shutdown (podman stop -t {STOP_TIMEOUT_SEC}) of source Postgres failed "
                f"(exit {res.returncode}); inspect container {self.src_cid[:12]} before reusing {self.cfg['src_vol']}."
            )
        self.src_stopped = True

    def _verify_database_metadata(self, src_dbs: list[dict[str, Any]]) -> None:
        dst_dbs_by_name = {d["name"]: d for d in self._query_dst_json(PG_DB_POSTGRES, SQL_DB_META)}
        missing_dbs = sorted(d["name"] for d in src_dbs if d["name"] not in dst_dbs_by_name)
        if missing_dbs:
            safe_dbs = ", ".join(repr(x) for x in missing_dbs)
            raise MigrationError(f"Parity check failed: databases missing on target: {safe_dbs}")
        for src_entry in src_dbs:
            name = src_entry["name"]
            src_cmp = _db_meta_compare_key(src_entry)
            dst_entry = dst_dbs_by_name[name]
            dst_cmp = _db_meta_compare_key(dst_entry)
            if name == PG_DB_POSTGRES:
                src_cmp["owner"] = self.cfg["dst_user"]
                src_cmp["acl"] = sorted(dst_entry["default_acl"])
            if src_cmp != dst_cmp:
                diffs = [k for k in src_cmp if src_cmp[k] != dst_cmp[k]]
                raise MigrationError(
                    f"Parity check failed for database {name!r}: metadata mismatch on {', '.join(diffs)}"
                )
        src_settings = _normalize_settings(self._query_src_json(PG_DB_POSTGRES, SQL_DB_ROLE_SETTINGS))
        dst_settings = _normalize_settings(self._query_dst_json(PG_DB_POSTGRES, SQL_DB_ROLE_SETTINGS))
        for key, expected_cfg in src_settings.items():
            if dst_settings.get(key) != expected_cfg:
                raise MigrationError(
                    f"Parity check failed: pg_db_role_setting mismatch for database {key[0]!r} role {key[1]!r}"
                )

    def _verify_per_db_objects(self, db_name: str) -> None:
        src_exts = set(self._query_src_json(db_name, SQL_EXTENSIONS))
        dst_exts = set(self._query_dst_json(db_name, SQL_EXTENSIONS))
        missing_exts = sorted(src_exts - dst_exts)
        if missing_exts:
            safe_exts = ", ".join(repr(x) for x in missing_exts)
            raise MigrationError(f"Parity check failed in database {db_name!r}: missing extensions {safe_exts}")

        src_lo = self._query_src_text(db_name, SQL_LO_COUNT)
        dst_lo = self._query_dst_text(db_name, SQL_LO_COUNT)
        if src_lo != dst_lo:
            raise MigrationError(
                f"Parity check failed in database {db_name!r}: large-object count source={src_lo!r} target={dst_lo!r}"
            )

        src_counts = self._query_src_json(db_name, SQL_RELKIND_COUNTS)
        dst_counts = self._query_dst_json(db_name, SQL_RELKIND_COUNTS)
        if src_counts != dst_counts:
            raise MigrationError(
                f"Parity check failed in database {db_name!r}: object counts per kind "
                f"source={src_counts!r} target={dst_counts!r}"
            )

    def _verify_parity_and_scram(self, sec: dict[str, str], src_dbs: list[dict[str, Any]]) -> None:
        print(
            "[5/6] Verifying version, database metadata/settings, roles, extensions, "
            "object counts per kind, large-object counts, and SCRAM-SHA-256 TCP login...",
            flush=True,
        )
        ver_raw = self._query_dst_text(PG_DB_POSTGRES, "SHOW server_version_num")
        if not ver_raw.isdigit() or int(ver_raw) // 10000 != int(self.cfg["to_major"]):
            raise MigrationError(f"Target reported unexpected server_version_num {ver_raw!r}.")

        self._verify_database_metadata(src_dbs)

        src_roles = set(self._query_src_json(PG_DB_POSTGRES, SQL_ROLES))
        dst_roles = set(self._query_dst_json(PG_DB_POSTGRES, SQL_ROLES))
        missing_roles = sorted(src_roles - dst_roles)
        if missing_roles:
            safe_roles = ", ".join(repr(x) for x in missing_roles)
            raise MigrationError(f"Parity check failed: roles missing on target: {safe_roles}")

        for entry in src_dbs:
            self._verify_per_db_objects(entry["name"])

        self._stop_source_cleanly()
        self.pm.run(["stop", "-t", str(STOP_TIMEOUT_SEC), self.dst_cid], timeout=STOP_TIMEOUT_SEC + 30)
        self.pm.run(["rm", self.dst_cid])
        self.dst_cid = ""

        verify_args = [
            *_pg_server_base_args(
                name=f"{self.prefix}-verify",
                pod=self.pod_id,
                seccomp=self.cfg["seccomp"],
                run_nonce=self.run_nonce,
                extra_security_opts=[],
            ),
            "-v", f"{self.cfg['dst_vol']}:{self.cfg['to_mount']}:Z",
            "--secret", f"{sec['hba']},type=mount,target=/run/secrets/oc-pg-hba,mode=0444",
            "--secret", f"{sec['dst_pass']},type=mount,target=/run/secrets/oc-pgpass-dst,mode=0600",
            "--entrypoint", PG_ENTRYPOINT, self.cfg["to_image_id"], "postgres",
            "-c", f"listen_addresses={PG_LOOPBACK}",
            "-c", OPT_HBA_FILE,
            "-c", OPT_SCRAM,
        ]
        self.verify_cid = self.pm.run(verify_args).stdout.strip()
        if not self.verify_cid:
            raise MigrationError("Final SCRAM verification container returned no ID.")
        self._wait_ready(self.verify_cid, PG_LOOPBACK, SRC_PG_PORT, self.cfg["dst_user"])
        scram_ok = self.pm.run([
            "exec",
            "-e", ENV_DST_PGPASS,
            "-e", f"PGDATABASE={self.cfg['dst_db']}",
            self.verify_cid,
            "psql", "-w", "-X", "-h", PG_LOOPBACK, "-p", SRC_PG_PORT,
            "-U", self.cfg["dst_user"], "-Atqc",
            "SELECT CASE WHEN rolpassword LIKE 'SCRAM-SHA-256$%' THEN 'ok' ELSE 'non-scram' END "
            "FROM pg_authid WHERE rolname = current_user",
        ]).stdout.strip()
        if scram_ok != "ok":
            raise MigrationError(f"Target TCP SCRAM-SHA-256 verification failed ({scram_ok!r}).")
        self.pm.run(["stop", "-t", str(STOP_TIMEOUT_SEC), self.verify_cid], timeout=STOP_TIMEOUT_SEC + 30)
        self.verified = True

    def _rollback_dst_volume_if_owned(self) -> None:
        if not self.dst_vol_created or self.verified:
            return
        dst_vol = self.cfg["dst_vol"]
        ins = self.pm.run(["volume", "inspect", "--format", "{{json .Labels}}", "--", dst_vol], check=False)
        if ins.returncode != 0:
            self.rollback_status = f"retained (could not inspect labels on {dst_vol})"
            return
        try:
            labels = json.loads(ins.stdout)
        except ValueError:
            self.rollback_status = f"retained (malformed labels on {dst_vol})"
            return
        expected = {
            "oc.sandbox": "1",
            "oc.instance": self.cfg["dst_ilabel"],
            "oc.pg.migrated_from": self.cfg["src_vol"],
            "oc.pg.migrate_run": self.run_nonce,
        }
        if not isinstance(labels, dict) or any(labels.get(k) != v for k, v in expected.items()):
            self.rollback_status = f"retained (ownership/nonce labels on {dst_vol} did not match)"
            return
        rm_res = self.pm.run(["volume", "rm", "--", dst_vol], check=False)
        if rm_res.returncode == 0:
            self.rollback_status = f"removed incomplete volume {dst_vol}"
        else:
            self.rollback_status = f"retained (failed to remove {dst_vol})"

    def _cleanup_source_container(self) -> None:
        if not self.src_cid:
            return
        if not self.src_stopped:
            res = self.pm.run(
                ["stop", "-t", str(STOP_TIMEOUT_SEC), self.src_cid],
                check=False,
                timeout=STOP_TIMEOUT_SEC + 30,
            )
            if res.returncode == 0:
                self.src_stopped = True
            else:
                print(
                    f"WARNING: clean stop of source container {self.src_cid[:12]} failed (exit {res.returncode}); "
                    f"source container retained for manual inspection.",
                    file=sys.stderr,
                )
        if self.src_stopped:
            self.pm.run(["rm", self.src_cid], check=False)

    def _cleanup_ephemeral_pod(self) -> None:
        if not self.pod_id:
            return
        if self.src_cid and not self.src_stopped:
            print(f"WARNING: retaining ephemeral pod {self.pod_id[:12]} because source did not stop cleanly.", file=sys.stderr)
            return
        self.pm.run(["pod", "rm", "-f", self.pod_id], check=False)

    def _cleanup(self) -> None:
        prev_sigint = signal.signal(signal.SIGINT, signal.SIG_IGN)
        prev_sigterm = signal.signal(signal.SIGTERM, signal.SIG_IGN)
        try:
            print(
                "[6/6] Cleaning up ephemeral migration containers, pod, and secrets "
                "(ignoring interrupt signals until cleanup finishes)...",
                flush=True,
            )
            self._cleanup_source_container()
            for cid in (self.verify_cid, self.dst_cid):
                if cid:
                    self.pm.run(["stop", "-t", str(STOP_TIMEOUT_SEC), cid], check=False, timeout=STOP_TIMEOUT_SEC + 30)
                    self.pm.run(["rm", "-f", cid], check=False)
            self._cleanup_ephemeral_pod()
            for sid in reversed(self.secret_ids):
                self.pm.run(["secret", "rm", sid], check=False)
            self._rollback_dst_volume_if_owned()
        finally:
            signal.signal(signal.SIGINT, prev_sigint)
            signal.signal(signal.SIGTERM, prev_sigterm)

    def execute(self) -> int:
        try:
            sec = self._setup_ephemeral_env()
            self._start_source_server(sec)
            src_dbs = self._preflight_source_before_target()
            self._start_target_server(sec)
            self._check_postgres_db_compat(src_dbs)
            self._migrate_roles()
            self._migrate_databases(src_dbs)
            self._verify_parity_and_scram(sec, src_dbs)
        except (Exception, KeyboardInterrupt) as exc:
            self._cleanup()
            print(f"Postgres migration failed: {exc}", file=sys.stderr)
            print(f"  Source volume '{self.cfg['src_vol']}': no user data changed; old volume kept (never removed).", file=sys.stderr)
            print(f"  Target volume '{self.cfg['dst_vol']}': {self.rollback_status}.", file=sys.stderr)
            print(
                f"  Next command: inspect the error above; your old instance stays available via "
                f"{self.cfg['prog']} -i {self.cfg['src_ilabel']} -p (with Postgres {self.cfg['from_major']}).",
                file=sys.stderr,
            )
            return 1
        self._cleanup()
        print(
            "Postgres migration complete and verified "
            "(target version, databases with owner/encoding/locale/provider/limit/ACLs/settings/comments, "
            "non-system roles, extensions, object counts per kind, large-object counts, "
            "and TCP SCRAM-SHA-256 authentication; row counts are not compared)."
        )
        print(f"  New volume '{self.cfg['dst_vol']}' (Postgres {self.cfg['to_major']}): ready.")
        print(f"  Old volume '{self.cfg['src_vol']}' (Postgres {self.cfg['from_major']}): no user data changed; old volume kept (never removed).")
        print(f"  Next command: {self.cfg['prog']} -i {self.cfg['dst_ilabel']} -p")
        print(
            f"  Only after verifying your application against '{self.cfg['dst_ilabel']}', you may "
            f"optionally remove the old volume: {self.cfg['prog']} -i {self.cfg['src_ilabel']} -d && "
            f"podman volume rm {self.cfg['src_vol']}"
        )
        return 0


def _raise_interrupted(_signum: int, _frame: Any) -> None:
    raise KeyboardInterrupt("interrupted")


def _run_estimate_mode(cfg: dict[str, Any]) -> int:
    migrator = PostgresMigrator(cfg)
    src_bytes = migrator.estimate_source_bytes()
    needed_bytes = max(src_bytes * 2, MIN_FREE_BYTES)
    avail_bytes = migrator.available_storage_bytes()
    print(json.dumps({
        "src_bytes": src_bytes,
        "needed_bytes": needed_bytes,
        "avail_bytes": avail_bytes,
        "src_human": format_bytes(src_bytes),
        "needed_human": format_bytes(needed_bytes),
        "avail_human": format_bytes(avail_bytes),
    }))
    return 0


_CLOSED_LAYOUTS = ("legacy-data", "versioned-root")
_CLOSED_MOUNTS = ("/var/lib/postgresql/data", "/var/lib/postgresql")
_VOL_NAME_RE = re.compile(r"^oc-(?:[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?-)?pg\Z", re.ASCII)
_INST_LABEL_RE = re.compile(r"^(?:default|[a-z0-9](?:[a-z0-9-]{0,22}[a-z0-9])?)\Z", re.ASCII)
_MCS_RE = re.compile(r"^s0(?::c\d+(?:,c\d+)*)?\Z", re.ASCII)
_IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][^\x00-\x20\x7f]*\Z", re.ASCII)
_MAJOR_RE = re.compile(r"^[1-9]\d*\Z", re.ASCII)


def _pick_closed(raw: Any, allowed: tuple[str, ...], field: str) -> str:
    for item in allowed:
        if raw == item:
            return item
    raise MigrationError(f"Unsupported {field} value.")


def _check_pattern(raw: Any, pattern: re.Pattern[str], field: str) -> str:
    if not isinstance(raw, str) or not pattern.match(raw):
        raise MigrationError(f"Invalid {field} value.")
    return raw


def _check_abs_path(raw: Any, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(raw, str):
        raise MigrationError(f"Invalid {field} path.")
    if allow_empty and raw == "":
        return ""
    if not raw.startswith("/") or any(c in raw for c in ("\x00", "\n", "\r")) or ".." in raw.split("/"):
        raise MigrationError(f"Invalid {field} path.")
    return raw


def validate_config(data: dict[str, Any], *, is_estimate: bool) -> dict[str, Any]:
    """Validate stdin JSON fields and rebuild closed-set options from fixed constants."""
    cfg = dict(data)
    cfg["src_vol"] = _check_pattern(cfg.get("src_vol"), _VOL_NAME_RE, "src_vol")
    cfg["src_mcs"] = _check_pattern(cfg.get("src_mcs"), _MCS_RE, "src_mcs")
    cfg["seccomp"] = _check_abs_path(cfg.get("seccomp"), "seccomp")
    cfg["agent_img"] = _check_pattern(cfg.get("agent_img"), _IMAGE_REF_RE, "agent_img")
    cfg["src_mountpoint"] = _check_abs_path(cfg.get("src_mountpoint", ""), "src_mountpoint", allow_empty=True)
    if is_estimate:
        return cfg
    cfg["src_ilabel"] = _check_pattern(cfg.get("src_ilabel"), _INST_LABEL_RE, "src_ilabel")
    cfg["dst_ilabel"] = _check_pattern(cfg.get("dst_ilabel"), _INST_LABEL_RE, "dst_ilabel")
    cfg["dst_vol"] = _check_pattern(cfg.get("dst_vol"), _VOL_NAME_RE, "dst_vol")
    cfg["from_image_id"] = _check_pattern(cfg.get("from_image_id"), _IMAGE_REF_RE, "from_image_id")
    cfg["to_image_id"] = _check_pattern(cfg.get("to_image_id"), _IMAGE_REF_RE, "to_image_id")
    cfg["from_layout"] = _pick_closed(cfg.get("from_layout"), _CLOSED_LAYOUTS, "from_layout")
    cfg["to_layout"] = _pick_closed(cfg.get("to_layout"), _CLOSED_LAYOUTS, "to_layout")
    cfg["from_mount"] = _pick_closed(cfg.get("from_mount"), _CLOSED_MOUNTS, "from_mount")
    cfg["to_mount"] = _pick_closed(cfg.get("to_mount"), _CLOSED_MOUNTS, "to_mount")
    cfg["from_major"] = str(int(_check_pattern(cfg.get("from_major"), _MAJOR_RE, "from_major")))
    cfg["to_major"] = str(int(_check_pattern(cfg.get("to_major"), _MAJOR_RE, "to_major")))
    return cfg


def load_config_from_stdin(*, is_estimate: bool = False) -> dict[str, Any]:
    data = json.load(sys.stdin)
    if not isinstance(data, dict):
        raise MigrationError("Migration config on stdin must be a JSON object.")
    return validate_config(data, is_estimate=is_estimate)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in ("estimate", "run"):
        print("Usage: oc_pg_migrate.py <estimate|run>", file=sys.stderr)
        return 2
    is_estimate = args[0] == "estimate"
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _raise_interrupted)
    try:
        cfg = load_config_from_stdin(is_estimate=is_estimate)
    except (OSError, ValueError, MigrationError) as exc:
        print(f"Postgres migration failed to read configuration: {exc}", file=sys.stderr)
        return 1
    try:
        if is_estimate:
            return _run_estimate_mode(cfg)
        return PostgresMigrator(cfg).execute()
    except MigrationError as exc:
        print(f"Postgres migration aborted: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
