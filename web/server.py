#!/usr/bin/env python3
"""FortiSOC agent provisioning web UI -- FastAPI backend.

Runs ``provision_agent.py`` as a subprocess and streams its output to the
browser over Server-Sent Events, and offers a Manage view of the agent's
connectors (FortiSOC REST API, same API key).

Security model (details in SECURITY.md):
  * every /api route except login/session/logout needs a login session;
  * state-changing requests need ``X-Requested-With`` and a matching Origin;
  * the FortiSOC host must be on ``FSOC_ALLOWED_HOSTS`` (default: none);
  * secrets reach the provisioner through its environment, never its argv;
  * one provisioning run at a time; the run's output is redacted.

Run locally:    python3 web/server.py      (then open http://127.0.0.1:8080)
Run in Docker:  see README.md
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shlex
import socket
import sys
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import quote

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

WEB_DIR = Path(__file__).resolve().parent
REPO_ROOT = WEB_DIR.parent
STATIC_DIR = WEB_DIR / "static"
if str(WEB_DIR) not in sys.path:
    sys.path.insert(0, str(WEB_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import provision_agent as pa  # noqa: E402  (shared FortiSOC client and rules)
import auth  # noqa: E402
import manage  # noqa: E402
from app_config import Settings, effective_hub, load_settings, read_state, write_state  # noqa: E402

log = logging.getLogger("agent-web")

SESSION_COOKIE = "fsoc_provisioner_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "fsoc-provisioner"
CONNECTOR_ENTRY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(?::[0-9A-Za-z._-]+)?$")
CONNECTOR_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HOST_PORT_RE = pa.HOST_PORT_RE
SSH_USER_RE = pa.SSH_USER_RE
MAX_LINE = 64 * 1024
MAX_BUFFER_LINES = 5000
STATUS_CACHE_TTL = 8.0
JOB_TIMEOUT_S = 240
PUBLIC_API_PATHS = {"/api/session", "/api/login", "/api/logout"}

# One generic message for every host-level failure. The reason goes to the log.
GENERIC_HOST_ERROR = "This FortiSOC host cannot be used (see the server log for the reason)."
GENERIC_HUB_ERROR = "The FortiSOC request failed (see the server log)."


# ---------------------------------------------------------------------------
# App context
# ---------------------------------------------------------------------------
@dataclass
class Session:
    """One provisioning run: process handle, log buffer, SSE subscribers."""
    session_id: str
    status: str = "pending"
    process: Optional[asyncio.subprocess.Process] = None
    log_buffer: list = field(default_factory=list)
    subscribers: set = field(default_factory=set)
    started_at: str = field(default_factory=lambda: _now_iso())
    finished_at: Optional[str] = None
    exit_code: Optional[int] = None
    request_echo: Optional[dict] = None
    task: Optional[asyncio.Task] = None


@dataclass
class Job:
    """A background FortiSOC operation (install, health check) the Manage view polls."""
    job_id: str
    kind: str
    state: str = "running"
    message: str = ""
    started: float = field(default_factory=time.time)


@dataclass
class Ctx:
    settings: Settings
    admin_hash: str
    limiter: auth.LoginLimiter
    sessions: auth.SessionStore
    provisions: dict
    jobs: dict
    precheck_sem: asyncio.Semaphore
    run_lock: asyncio.Lock
    status_cache: dict
    tasks: set


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ctx(request: Request) -> Ctx:
    return request.app.state.ctx


# ---------------------------------------------------------------------------
# Host allowlist
# ---------------------------------------------------------------------------
def host_problem(settings: Settings, host: str, *, resolve: bool = True) -> Optional[str]:
    """Why ``host`` may not be contacted, or None. The detail goes to the log;
    clients only ever see GENERIC_HOST_ERROR."""
    if not HOST_PORT_RE.match(host or ""):
        return "malformed host"
    if not settings.allowed_hosts:
        return "FSOC_ALLOWED_HOSTS is not set, so no FortiSOC host is allowed"
    name = host.rsplit(":", 1)[0].lower() if host.count(":") == 1 else host.lower()
    if not any(name == a or (a.startswith(".") and name.endswith(a)) for a in settings.allowed_hosts):
        return f"{name!r} is not in FSOC_ALLOWED_HOSTS"
    if not resolve:
        return None
    try:
        addrs = {ai[4][0] for ai in socket.getaddrinfo(name, None)}
    except OSError as e:
        return f"cannot resolve {name!r}: {e}"
    if any(pa.blocked_peer(a) for a in addrs):
        return f"{name!r} resolves to an address that cannot be a FortiSOC hub"
    return None


def normalize_host(value: str) -> str:
    """``host[:port]`` from a pasted URL (``https://host/path`` -> ``host``)."""
    host = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", (value or "").strip())
    return host.split("/", 1)[0].strip()


def _hub(ctx: Ctx) -> "pa.FSRClient":
    """A FortiSOC client for the configured hub. Raises HTTP errors when unusable."""
    host, key, _ = effective_hub(ctx.settings)
    if not host or not key:
        raise HTTPException(409, "FortiSOC is not configured yet. Set FSOC_HOST and "
                                 "FSOC_API_KEY, or provision an agent once.")
    problem = host_problem(ctx.settings, host, resolve=False)
    if problem:
        log.warning("manage: refusing FortiSOC host: %s", problem)
        raise HTTPException(403, GENERIC_HOST_ERROR)
    return pa.FSRClient(host, api_key=key)


async def _call(fn, *args, **kwargs):
    """Run a blocking FortiSOC call off the event loop, mapping failures to HTTP."""
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except HTTPException:
        raise
    except pa.ConfigError as e:
        raise HTTPException(400, str(e))
    except pa.FSRError as e:
        log.warning("FortiSOC call failed: %s", e)
        raise HTTPException(502, GENERIC_HUB_ERROR)
    except Exception:
        log.exception("FortiSOC call failed")
        raise HTTPException(502, GENERIC_HUB_ERROR)


# ---------------------------------------------------------------------------
# Auth and CSRF dependencies
# ---------------------------------------------------------------------------
def require_session(request: Request) -> None:
    if not _ctx(request).sessions.valid(request.cookies.get(SESSION_COOKIE)):
        raise HTTPException(401, "Login required.")


def require_csrf(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if (request.headers.get(CSRF_HEADER) or "") != CSRF_VALUE:
        raise HTTPException(403, "Missing X-Requested-With header.")
    origin = request.headers.get("origin")
    if origin is None:
        return
    allowed = {f"{request.url.scheme}://{request.headers.get('host', '')}".lower()}
    allowed |= {o.lower().rstrip("/") for o in _ctx(request).settings.allowed_origins}
    if origin.lower().rstrip("/") not in allowed:
        raise HTTPException(403, "Cross-origin request refused.")


def _secure_cookie(request: Request, ctx: Ctx) -> bool:
    return ctx.settings.cookie_secure or request.url.scheme == "https"


# ---------------------------------------------------------------------------
# Provisioning runs
# ---------------------------------------------------------------------------
def _broadcast(session: Session, entry: dict) -> None:
    session.log_buffer.append(entry)
    if len(session.log_buffer) > MAX_BUFFER_LINES:
        del session.log_buffer[: len(session.log_buffer) - MAX_BUFFER_LINES]
    for q in list(session.subscribers):
        try:
            q.put_nowait(entry)
        except asyncio.QueueFull:
            pass


def _finish(session: Session) -> None:
    session.finished_at = _now_iso()
    end = {"type": "end", "status": session.status, "exit_code": session.exit_code,
           "timestamp": _now_iso()}
    for q in list(session.subscribers):
        try:
            q.put_nowait(end)
            q.put_nowait(None)
        except asyncio.QueueFull:
            pass


def _prune_sessions(ctx: Ctx) -> None:
    finished = [s for s in ctx.provisions.values() if s.status in ("success", "failed")]
    excess = len(finished) - ctx.settings.max_sessions
    for s in sorted(finished, key=lambda s: s.started_at)[:max(0, excess)]:
        ctx.provisions.pop(s.session_id, None)


def build_provision_command(settings: Settings, session_id: str, req: "ProvisionBody",
                            host: str, agent_name: str, connectors: list[str],
                            installer: str) -> tuple[list[str], dict, str, tuple[str, ...]]:
    """(argv, env, display, secret values). Secrets go in ``env`` only."""
    log_path = settings.log_dir / f"provision-{session_id}.log"
    argv = [sys.executable, str(settings.provision_script), "--action", "provision",
            "--fsoc-host", host, "--installer-type", installer,
            "--agent-name", agent_name, "--log-file", str(log_path)]
    if settings.verbose:
        argv.append("--verbose")
    if settings.insecure:
        argv.append("--insecure")
    if settings.ca_bundle:
        argv += ["--fsoc-ca-file", settings.ca_bundle]
    if settings.mode == "remote":
        argv += ["--remote", "--agent-host", req.agent_host,
                 "--agent-ssh-user", req.ssh_user, "--agent-ssh-port", str(req.ssh_port)]
        if settings.ssh_known_hosts:
            argv += ["--ssh-known-hosts", settings.ssh_known_hosts]
    if connectors:
        argv += ["--connectors", ",".join(connectors)]
    if req.force:
        argv.append("--force")
    env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "LANG": "C.UTF-8",
        "PYTHONUNBUFFERED": "1",
        "FSOC_BLOCK_LOCAL_PEERS": "1",
        "FSOC_API_KEY": req.fsoc_api_key,
    }
    if settings.insecure:
        env["FSOC_INSECURE"] = "1"
    secrets = [req.fsoc_api_key]
    if settings.mode == "remote":
        env["AGENT_SSH_PASS"] = req.ssh_password
        secrets.append(req.ssh_password)
        if req.sudo_password:
            env["AGENT_SUDO_PASS"] = req.sudo_password
            secrets.append(req.sudo_password)
    display = "$ " + " ".join(shlex.quote(a) for a in argv)
    return argv, env, display, tuple(s for s in secrets if s)


async def _read_stream(stream, kind: str, session: Session, secrets: tuple) -> None:
    """Chunked line reader: no StreamReader line limit to overrun."""
    buf = b""

    def emit(raw: bytes) -> None:
        text = raw.decode(errors="replace").rstrip("\r")
        if text:
            _broadcast(session, {"line": pa.redact_text(text, secrets), "type": kind,
                                 "timestamp": _now_iso()})

    while True:
        chunk = await stream.read(65536)
        if not chunk:
            break
        buf += chunk
        while True:
            i = buf.find(b"\n")
            if i < 0:
                if len(buf) > MAX_LINE:
                    emit(buf[:MAX_LINE] + b" ...[line truncated]")
                    buf = b""
                break
            emit(buf[:i])
            buf = buf[i + 1:]
    if buf:
        emit(buf)


async def run_provision(ctx: Ctx, session: Session, argv: list, env: dict, display: str,
                        secrets: tuple, req: "ProvisionBody", host: str, agent_name: str,
                        connectors: list[str], installer: str) -> None:
    try:
        _broadcast(session, {"line": display, "type": "stdout", "timestamp": _now_iso()})
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, cwd=str(ctx.settings.data_dir), env=env,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        except OSError as exc:
            log.error("cannot start the provisioner: %s", exc)
            _broadcast(session, {"line": "ERROR: could not start the provisioner (see the server log)",
                                 "type": "stderr", "timestamp": _now_iso()})
            session.status, session.exit_code = "failed", -1
            return
        session.process = proc
        session.status = "running"
        await asyncio.gather(_read_stream(proc.stdout, "stdout", session, secrets),
                             _read_stream(proc.stderr, "stderr", session, secrets))
        code = await proc.wait()
        session.exit_code = code
        session.status = "success" if code == 0 else "failed"
        _broadcast(session, {"line": f"[provision exited with code {code}]",
                             "type": "stderr" if code else "stdout", "timestamp": _now_iso()})
        if code == 0:
            try:
                write_state(ctx.settings, {
                    "FSOC_HOST": host,
                    "FSOC_API_KEY": req.fsoc_api_key,
                    "AGENT_NAME": agent_name,
                    "INSTALLER_TYPE": installer,
                    "CONNECTORS": ",".join(connectors),
                    "AGENT_HOST": req.agent_host if ctx.settings.mode == "remote" else "",
                    "AGENT_SSH_USER": req.ssh_user if ctx.settings.mode == "remote" else "",
                })
                ctx.status_cache.clear()
            except Exception as exc:
                log.warning("could not save state: %s", exc)
                _broadcast(session, {"line": "WARNING: could not save settings (see the server log)",
                                     "type": "stderr", "timestamp": _now_iso()})
    except Exception:
        log.exception("provisioning run %s failed", session.session_id)
        session.status = "failed"
        session.exit_code = session.exit_code if session.exit_code is not None else -1
        _broadcast(session, {"line": "ERROR: the provisioning run failed (see the server log)",
                             "type": "stderr", "timestamp": _now_iso()})
    finally:
        _finish(session)


# ---------------------------------------------------------------------------
# Precheck (form validation against the live hub)
# ---------------------------------------------------------------------------
def _precheck_sync(ctx: Ctx, host: str, api_key: str, agent_name: str) -> dict:
    errors: dict[str, str] = {}
    out: dict = {"errors": errors, "connectors": [], "name_status": None,
                 "required_connectors": list(pa.REQUIRED_CONNECTORS)}
    if not host:
        errors["fsoc_host"] = "FortiSOC URL is required"
    elif (problem := host_problem(ctx.settings, host)):
        log.warning("precheck: %s", problem)
        errors["fsoc_host"] = GENERIC_HOST_ERROR
    if not api_key:
        errors["fsoc_api_key"] = "API key is required"  # pragma: allowlist secret
    if not agent_name:
        errors["agent_name"] = "Agent name is required"
    elif not pa.AGENT_NAME_RE.match(agent_name):
        errors["agent_name"] = ("Use 1-64 letters, digits, '.', '_' or '-' "
                                "(starting with a letter or digit)")
    if "fsoc_host" in errors or "fsoc_api_key" in errors:
        return out
    fsr = pa.FSRClient(host, api_key=api_key)
    try:
        fsr.authenticate()
    except pa.FSRError as e:
        if any(c in str(e) for c in ("401", "403")):
            errors["fsoc_api_key"] = "FortiSOC rejected the API key"  # pragma: allowlist secret
        else:
            log.warning("precheck: FortiSOC error from %s: %s", host, e)
            errors["fsoc_host"] = GENERIC_HOST_ERROR
        return out
    except Exception as e:  # DNS, TLS, timeout, refused
        log.warning("precheck: cannot use %s: %s", host, e)
        errors["fsoc_host"] = GENERIC_HOST_ERROR
        return out
    try:
        out["connectors"] = pa.list_catalog_connectors(fsr)[:1000]
    except Exception as e:
        log.warning("precheck: listing connectors on %s failed: %s", host, e)
        errors["connectors"] = "Could not list connectors (see the server log)"
    if agent_name and "agent_name" not in errors:
        same = [a for a in fsr.list_agents() if a.get("name") == agent_name]
        if ctx.settings.mode == "local":
            owned = _owned_agents(host)
            theirs = [a for a in same if a.get("uuid") not in owned]
            mine = [a for a in same if a.get("uuid") in owned]
            out["name_status"] = "taken" if theirs else "own" if mine else "free"
            if theirs:
                errors["agent_name"] = (f"'{agent_name}' is already used by another agent "
                                        "on this FortiSOC -- pick another name")
        else:
            # Remote mode: the ownership ledger lives on the agent VM, which this
            # host cannot read. An existing record is a warning, not an error.
            out["name_status"] = "exists" if same else "free"
    return out


def _owned_agents(host: str) -> set[str]:
    """Agent UUIDs this box created (local mode only; see the provisioner's ledger)."""
    try:
        lines = Path(pa.OWNED_AGENTS_PATH).read_text().splitlines()
    except OSError:
        return set()
    return {p[1] for p in (ln.split() for ln in lines) if len(p) == 2 and p[0] == host}


async def run_precheck(ctx: Ctx, host: str, api_key: str, agent_name: str) -> dict:
    async with ctx.precheck_sem:
        return await asyncio.to_thread(_precheck_sync, ctx, host, api_key, agent_name)


def _form_key(ctx: Ctx, typed: str, host: str) -> str:
    """Blank key = the configured key, but only for the configured host. The
    saved key is never sent to whatever host was typed."""
    if typed.strip():
        return typed.strip()
    cfg_host, cfg_key, _ = effective_hub(ctx.settings)
    if host and cfg_host and normalize_host(cfg_host).lower() == host.lower():
        return cfg_key
    return ""


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------
class LoginBody(BaseModel):
    password: str = Field(default="", max_length=auth.MAX_PASSWORD_CHARS)


class PrecheckBody(BaseModel):
    fsoc_host: str = Field(default="", max_length=300)
    fsoc_api_key: str = Field(default="", max_length=4096)   # blank = configured key
    agent_name: str = Field(default="", max_length=64)


class ProvisionBody(BaseModel):
    fsoc_host: str = Field(default="", max_length=300)
    fsoc_api_key: str = Field(default="", max_length=4096)
    agent_name: str = Field(default="", max_length=64)
    connectors: list[str] = Field(default_factory=list, max_length=200)
    force: bool = False
    agent_host: str = Field(default="", max_length=253)
    ssh_user: str = Field(default="root", max_length=32)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_password: str = Field(default="", max_length=1024)
    sudo_password: str = Field(default="", max_length=1024)


class ConfigBody(BaseModel):
    name: str = Field(default="", min_length=1, max_length=128)
    default: bool = False
    values: dict[str, Any] = Field(default_factory=dict)


class InstallBody(BaseModel):
    name: str = Field(default="", max_length=128)
    # Remote mode: how to reach the agent host. Never stored, never logged.
    agent_host: str = Field(default="", max_length=253)
    ssh_user: str = Field(default="root", max_length=32)
    ssh_port: int = Field(default=22, ge=1, le=65535)
    ssh_password: str = Field(default="", max_length=1024)
    sudo_password: str = Field(default="", max_length=1024)


# ---------------------------------------------------------------------------
# Manage helpers (agent records, connectors, configurations)
# ---------------------------------------------------------------------------
def _valid_agent_host(value: str) -> bool:
    try:
        pa.validate_hostname(value or "", "agent host")
        return True
    except pa.ConfigError:
        return False


def _check_uuid(value: str, what: str) -> str:
    if not UUID_RE.match(value or ""):
        raise HTTPException(400, f"invalid {what}")
    return value


def _check_name(value: str) -> str:
    if not CONNECTOR_NAME_RE.match(value or ""):
        raise HTTPException(400, "invalid connector name")
    return value


def _agent_record(fsr: "pa.FSRClient", agent_uuid: str) -> dict:
    rec = fsr.get_agent(agent_uuid)
    if not isinstance(rec, dict) or rec.get("role") == "self" or not rec.get("agentId"):
        raise HTTPException(404, "agent not found")
    return rec


def _agent_rows(fsr: "pa.FSRClient", agent_id: str) -> list[dict]:
    resp = fsr._req("POST", f"/api/integration/connector_details/?format=json&agent={quote(agent_id)}",
                    body={})
    rows = resp.get("data", []) if isinstance(resp, dict) else []
    return [r for r in rows if isinstance(r, dict)]


def _installed_row(rows: list[dict], name: str) -> dict:
    row = next((r for r in rows if r.get("name") == name), None)
    if row is None:
        raise HTTPException(404, f"{name} is not installed on this agent")
    return row


def _definition_fields(fsr: "pa.FSRClient", name: str, version: str) -> list:
    defn = fsr._req("POST", f"/api/integration/connectors/{quote(name)}/{quote(version)}/?format=json",
                    body={})
    schema = (defn.get("config_schema") or {}) if isinstance(defn, dict) else {}
    fields = schema.get("fields") if isinstance(schema, dict) else None
    return fields if isinstance(fields, list) else []


def _agent_summary(a: dict, provisioned_name: str, now: float) -> dict:
    health = (a.get("configurationHealth") or {}).get("itemValue") or ""
    last = a.get("healthCheckLastSync")
    age = None
    if isinstance(last, (int, float)) and last > 0:
        ts = last / 1000.0 if last > 1e11 else float(last)
        age = max(0, int(now - ts))
    return {"name": a.get("name", ""), "uuid": a.get("uuid", ""), "health": health,
            "connected": health == pa.CONNECTED_HEALTH, "last_answered_seconds": age,
            "provisioned_here": bool(provisioned_name) and a.get("name") == provisioned_name}


def build_add_connectors_command(settings: Settings, host: str, api_key: str, agent_name: str,
                                 name: str, req: "InstallBody") -> tuple[list[str], dict, tuple]:
    """(argv, env, secrets) for ``provision_agent.py --action add-connectors``.

    It runs the agent installer's own connector steps on the agent host, the
    method proven to work on a live agent. FortiSOC's own push to an agent
    stalls at in-progress, so it is not used. Secrets go in ``env`` only."""
    argv = [sys.executable, str(settings.provision_script), "--action", "add-connectors",
            "--fsoc-host", host, "--agent-name", agent_name, "--connectors", name,
            "--log-file", str(settings.log_dir / f"add-connectors-{uuid.uuid4().hex[:12]}.log")]
    if settings.insecure:
        argv.append("--insecure")
    if settings.ca_bundle:
        argv += ["--fsoc-ca-file", settings.ca_bundle]
    env = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
           "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8",
           "PYTHONUNBUFFERED": "1", "FSOC_BLOCK_LOCAL_PEERS": "1", "FSOC_API_KEY": api_key}
    if settings.insecure:
        env["FSOC_INSECURE"] = "1"
    secrets = [api_key]
    if settings.mode == "remote":
        argv += ["--remote", "--agent-host", req.agent_host,
                 "--agent-ssh-user", req.ssh_user, "--agent-ssh-port", str(req.ssh_port)]
        if settings.ssh_known_hosts:
            argv += ["--ssh-known-hosts", settings.ssh_known_hosts]
        env["AGENT_SSH_PASS"] = req.ssh_password
        secrets.append(req.ssh_password)
        if req.sudo_password:
            env["AGENT_SUDO_PASS"] = req.sudo_password
            secrets.append(req.sudo_password)
    return argv, env, tuple(x for x in secrets if x)


def _install_job(ctx: Ctx, argv: list, env: dict, secrets: tuple, name: str) -> dict:
    """Run the add-connectors action and report its outcome."""
    import subprocess
    try:
        proc = subprocess.run(argv, cwd=str(ctx.settings.data_dir), env=env, capture_output=True,
                              text=True, timeout=JOB_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": f"Timed out adding {name} to the agent."}
    lines = [manage.redact_values(l, list(secrets)).strip()
             for l in (proc.stdout + "\n" + proc.stderr).splitlines()]
    lines = [l for l in lines if l]
    tail = " ".join(lines[-3:])[:400]
    if proc.returncode == 0:
        return {"ok": True, "message": f"{name} is installed on the agent and the agent answers. {tail}"}
    return {"ok": False, "message": f"Adding {name} failed (exit {proc.returncode}). {tail}"}


def _healthcheck_job(fsr: "pa.FSRClient", name: str, version: str, config_id: str,
                     secret_values: list[str]) -> dict:
    resp = fsr._req("GET", f"/api/integration/connectors/healthcheck/{quote(name)}/{quote(version)}/"
                    f"?config={quote(config_id)}&format=json", expect=(200,), timeout=150)
    body = resp if isinstance(resp, dict) else {}
    remote = body.get("remote_status") if isinstance(body.get("remote_status"), dict) else {}
    request_id = body.get("id")
    if not body.get("status") and remote.get("status") == "in-progress" and request_id is not None:
        # On an agent the check is queued: the answer lands later in the
        # configuration's health_status, tagged with this request id.
        body = {"status": "no answer from the agent", "message": ""}
        deadline = time.time() + 90
        while time.time() < deadline:
            time.sleep(3)
            rec = fsr._req("GET", f"/api/integration/configuration/{quote(config_id)}/?format=json",
                           expect=(200,))
            health = rec.get("health_status") if isinstance(rec, dict) else None
            if isinstance(health, dict) and str(health.get("request_id")) == str(request_id):
                body = health
                break
    status = str(body.get("status") or remote.get("status") or "unknown")
    message = manage.redact_values(str(body.get("message") or ""), secret_values)
    return {"ok": status.lower() in ("available", "ok", "success"),
            "message": f"{name} {version}: {status}" + (f". {message}" if message else "")}


async def _run_job(ctx: Ctx, job: Job, fn, *args) -> None:
    try:
        result = await asyncio.wait_for(asyncio.to_thread(fn, *args), timeout=JOB_TIMEOUT_S + 60)
        job.state = "completed" if result.get("ok") else "failed"
        job.message = str(result.get("message", ""))[:500]
    except pa.ConfigError as e:
        job.state, job.message = "failed", str(e)[:500]
    except HTTPException as e:
        job.state, job.message = "failed", str(e.detail)[:500]
    except Exception as e:
        log.warning("%s job failed: %s", job.kind, e)
        job.state, job.message = "failed", GENERIC_HUB_ERROR
    _prune_jobs(ctx)


def _prune_jobs(ctx: Ctx) -> None:
    if len(ctx.jobs) <= 100:
        return
    done = sorted((j for j in ctx.jobs.values() if j.state != "running"), key=lambda j: j.started)
    for j in done[: len(ctx.jobs) - 100]:
        ctx.jobs.pop(j.job_id, None)


def _new_job(ctx: Ctx, kind: str) -> Job:
    job = Job(job_id=uuid.uuid4().hex[:12], kind=kind)
    ctx.jobs[job.job_id] = job
    return job


# ---------------------------------------------------------------------------
# App factory and routes
# ---------------------------------------------------------------------------
def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or load_settings()
    if settings.mode not in ("remote", "local"):
        raise ValueError("mode must be 'remote' or 'local'")
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.log_dir.mkdir(parents=True, exist_ok=True)
    os.environ["FSOC_BLOCK_LOCAL_PEERS"] = "1"   # every FortiSOC connection refuses loopback/link-local peers

    admin_hash = auth.resolve_admin_hash(settings.admin_password, settings.admin_password_hash,
                                         settings.admin_hash_file)
    ctx = Ctx(
        settings=settings,
        admin_hash=admin_hash,
        limiter=auth.LoginLimiter(),
        sessions=auth.SessionStore(settings.session_hours * 3600),
        provisions={},
        jobs={},
        precheck_sem=asyncio.Semaphore(4),
        run_lock=asyncio.Lock(),
        status_cache={"at": 0.0, "result": None},
        tasks=set(),
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        yield
        for s in list(ctx.provisions.values()):
            proc = s.process
            if proc and proc.returncode is None:
                try:
                    proc.terminate()
                    await asyncio.wait_for(proc.wait(), timeout=5)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass

    app = FastAPI(title="FortiSOC Agent Provisioning", lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    app.state.ctx = ctx

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Content-Security-Policy",
                                    "default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                    "img-src 'self' data:; script-src 'self'; connect-src 'self'; "
                                    "frame-ancestors 'none'")
        return response

    # Public: session status, login, logout (logout only needs the CSRF check).
    public = APIRouter(prefix="/api", dependencies=[Depends(require_csrf)])
    # Everything else: login required, then CSRF.
    api = APIRouter(prefix="/api", dependencies=[Depends(require_session), Depends(require_csrf)])

    @public.get("/session")
    async def session_status(request: Request):
        return {"authenticated": _ctx(request).sessions.valid(request.cookies.get(SESSION_COOKIE))}

    @public.post("/login")
    async def login(body: LoginBody, request: Request, response: Response):
        c = _ctx(request)
        key = request.client.host if request.client else "unknown"
        wait = c.limiter.retry_after(key)
        if wait > 0:
            raise HTTPException(429, f"Too many failed attempts. Try again in {int(wait) + 1} seconds.")
        ok = await asyncio.to_thread(auth.verify_password, body.password, c.admin_hash)
        if not ok:
            c.limiter.record_failure(key)
            await asyncio.sleep(0.5)
            raise HTTPException(401, "Wrong password.")
        c.limiter.reset(key)
        token = c.sessions.create()
        response.set_cookie(SESSION_COOKIE, token, max_age=int(c.settings.session_hours * 3600),
                            httponly=True, samesite="strict", secure=_secure_cookie(request, c),
                            path="/")
        return {"ok": True}

    @public.post("/logout")
    async def logout(request: Request, response: Response):
        c = _ctx(request)
        c.sessions.revoke(request.cookies.get(SESSION_COOKIE))
        response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, samesite="strict",
                               secure=_secure_cookie(request, c))
        return {"ok": True}

    @api.get("/config")
    async def get_config(request: Request):
        c = _ctx(request)
        host, key, agent = effective_hub(c.settings)
        saved = read_state(c.settings)
        return {
            "mode": c.settings.mode,
            "fsoc_host": host,
            "fsoc_api_key_configured": bool(key),
            "agent_name": agent,
            "agent_host": saved.get("AGENT_HOST", ""),
            "ssh_user": saved.get("AGENT_SSH_USER", "") or "root",
            "installer_type": saved.get("INSTALLER_TYPE", "") or "docker",
            "connectors": [x.strip() for x in saved.get("CONNECTORS", "").split(",") if x.strip()],
            "allowed_hosts_configured": bool(c.settings.allowed_hosts),
        }

    @api.post("/precheck")
    async def precheck(body: PrecheckBody, request: Request):
        c = _ctx(request)
        host = normalize_host(body.fsoc_host)
        return await run_precheck(c, host, _form_key(c, body.fsoc_api_key, host), body.agent_name.strip())

    @api.post("/provision")
    async def provision(body: ProvisionBody, request: Request):
        c = _ctx(request)
        host = normalize_host(body.fsoc_host)
        api_key = _form_key(c, body.fsoc_api_key, host)
        agent_name = body.agent_name.strip()
        check = await run_precheck(c, host, api_key, agent_name)
        errors = dict(check["errors"])
        errors.pop("connectors", None)
        connectors: list[str] = []
        if not errors and body.connectors:
            bad = [x for x in body.connectors if not CONNECTOR_ENTRY_RE.match(x.strip())]
            if bad:
                errors["connectors"] = f"Invalid connector entry: {bad[0][:60]!r}"
            else:
                try:
                    normalized = pa.validate_connectors(
                        ",".join(x.strip() for x in body.connectors), check["connectors"])
                    connectors = [x for x in normalized.split(",") if x]
                except pa.ConfigError as e:
                    errors["connectors"] = str(e)
        if c.settings.mode == "remote":
            if not _valid_agent_host(body.agent_host):
                errors["agent_host"] = "Enter the agent VM's host name or IP address"
            if not SSH_USER_RE.match(body.ssh_user or ""):
                errors["ssh_user"] = "Enter a valid SSH user name"
            if not body.ssh_password:
                errors["ssh_password"] = "The SSH password is required"
        if errors:
            raise HTTPException(status_code=400, detail={"errors": errors})

        installer = (read_state(c.settings).get("INSTALLER_TYPE") or "docker").strip()
        if installer not in ("docker", "bash"):
            installer = "docker"
        session_id = uuid.uuid4().hex[:12]
        argv, env, display, secrets = build_provision_command(
            c.settings, session_id, body, host, agent_name, connectors, installer)
        async with c.run_lock:
            if any(s.status in ("pending", "running") for s in c.provisions.values()):
                raise HTTPException(409, "A provisioning run is already in progress")
            session = Session(session_id=session_id)
            session.request_echo = {"fsoc_host": host, "installer_type": installer,
                                    "agent_name": agent_name}
            c.provisions[session_id] = session
            _prune_sessions(c)
        session.task = asyncio.create_task(run_provision(
            c, session, argv, env, display, secrets, body, host, agent_name, connectors, installer))
        c.tasks.add(session.task)
        session.task.add_done_callback(c.tasks.discard)
        return {"session_id": session_id, "status": session.status, "agent_name": agent_name}

    @api.get("/agent/status")
    async def agent_status(request: Request):
        c = _ctx(request)
        host, key, agent_name = effective_hub(c.settings)
        if not host or not key:
            return {"provisioned": False, "reason": "not configured"}
        if not agent_name:
            return {"provisioned": False, "reason": "no agent provisioned yet"}
        problem = host_problem(c.settings, host, resolve=False)
        if problem:
            log.warning("status: %s", problem)
            return {"provisioned": False, "reason": GENERIC_HOST_ERROR}
        cache = c.status_cache
        now = time.monotonic()
        if cache["result"] is not None and cache.get("key") == (host, agent_name) \
                and now - cache["at"] < STATUS_CACHE_TTL:
            return cache["result"]
        result = await asyncio.to_thread(_status_sync, host, key, agent_name)
        cache.update({"at": now, "result": result, "key": (host, agent_name)})
        return result

    @api.get("/sessions")
    async def list_sessions(request: Request):
        c = _ctx(request)
        items = [{"session_id": s.session_id, "status": s.status, "exit_code": s.exit_code,
                  "started_at": s.started_at, "finished_at": s.finished_at,
                  "agent_name": (s.request_echo or {}).get("agent_name", "")}
                 for s in sorted(c.provisions.values(), key=lambda s: s.started_at, reverse=True)]
        return {"sessions": items}

    def _session_or_404(request: Request, session_id: str) -> Session:
        s = _ctx(request).provisions.get(session_id)
        if s is None:
            raise HTTPException(404, "unknown session")
        return s

    @api.get("/sessions/{session_id}/status")
    async def get_status(session_id: str, request: Request):
        s = _session_or_404(request, session_id)
        return {"session_id": s.session_id, "status": s.status, "exit_code": s.exit_code,
                "started_at": s.started_at, "finished_at": s.finished_at,
                "request": s.request_echo, "lines": s.log_buffer[-50:]}

    @api.get("/sessions/{session_id}/stream")
    async def stream(session_id: str, request: Request):
        s = _session_or_404(request, session_id)

        async def event_generator():
            queue: asyncio.Queue = asyncio.Queue(maxsize=10000)
            s.subscribers.add(queue)
            try:
                for entry in list(s.log_buffer):
                    yield f"data: {json.dumps(entry)}\n\n"
                if s.status in ("success", "failed"):
                    yield "data: " + json.dumps({"type": "end", "status": s.status,
                                                 "exit_code": s.exit_code,
                                                 "timestamp": _now_iso()}) + "\n\n"
                    return
                while True:
                    entry = await queue.get()
                    if entry is None:
                        break
                    yield f"data: {json.dumps(entry)}\n\n"
            finally:
                s.subscribers.discard(queue)

        return StreamingResponse(event_generator(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no",
                                          "Connection": "keep-alive"})

    # ---- Manage view ------------------------------------------------------
    @api.get("/manage/agents")
    async def manage_agents(request: Request):
        c = _ctx(request)
        fsr = _hub(c)
        agents = await _call(fsr.list_agents)
        _, _, provisioned = effective_hub(c.settings)
        now = time.time()
        return {"agents": [_agent_summary(a, provisioned, now) for a in agents
                           if isinstance(a, dict) and a.get("role") != "self"]}

    @api.post("/manage/agents/{agent_uuid}/heartbeat")
    async def heartbeat(agent_uuid: str, request: Request):
        """Ask the agent to answer. The answer lands in healthCheckLastSync."""
        fsr = _hub(_ctx(request))
        _check_uuid(agent_uuid, "agent id")
        rec = await _call(_agent_record, fsr, agent_uuid)
        await _call(fsr._req, "GET", f"/api/integration/agent-heartbeat/{quote(rec['agentId'])}/")
        return {"queued": True}

    @api.get("/manage/catalog")
    async def catalog(request: Request):
        fsr = _hub(_ctx(request))
        rows = await _call(pa.list_catalog_connectors, fsr)
        by_name: dict[str, dict] = {}
        for r in rows:
            by_name.setdefault(r["name"], {"name": r["name"], "label": r.get("label") or r["name"],
                                           "system": r.get("system", False), "versions": []})
            by_name[r["name"]]["versions"].append(r.get("version"))
        out = []
        for item in by_name.values():
            versions = pa.newest_first(item.pop("versions"))
            if versions:
                out.append({**item, "version": versions[0]})
        return {"connectors": sorted(out, key=lambda x: x["label"].lower())}

    @api.get("/manage/agents/{agent_uuid}/connectors")
    async def agent_connectors(agent_uuid: str, request: Request):
        fsr = _hub(_ctx(request))
        _check_uuid(agent_uuid, "agent id")
        rec = await _call(_agent_record, fsr, agent_uuid)
        rows = await _call(_agent_rows, fsr, rec["agentId"])
        return {"connectors": [{
            "name": r.get("name"), "version": r.get("version"), "status": r.get("status"),
            "configurations": [{"config_id": c.get("config_id"), "name": c.get("name"),
                                "default": bool(c.get("default"))}
                               for c in (r.get("configuration") or []) if isinstance(c, dict)],
        } for r in rows]}

    @api.post("/manage/agents/{agent_uuid}/connectors/install")
    async def install(agent_uuid: str, body: InstallBody, request: Request):
        c = _ctx(request)
        fsr = _hub(c)
        _check_uuid(agent_uuid, "agent id")
        _check_name(body.name)
        if c.settings.mode == "remote":
            if not _valid_agent_host(body.agent_host.strip()):
                raise HTTPException(422, "Enter the agent host: connectors are installed over SSH.")
            if not body.ssh_password:
                raise HTTPException(422, "Enter the SSH password for the agent host.")
            body.agent_host = body.agent_host.strip()
        rec = await _call(_agent_record, fsr, agent_uuid)
        host, key, _ = effective_hub(c.settings)
        argv, env, secrets = build_add_connectors_command(
            c.settings, host, key, str(rec.get("name") or ""), body.name, body)
        job = _new_job(c, "install")
        task = asyncio.create_task(_run_job(c, job, _install_job, c, argv, env, secrets, body.name))
        c.tasks.add(task)
        task.add_done_callback(c.tasks.discard)
        return {"job_id": job.job_id}

    @api.get("/manage/jobs/{job_id}")
    async def job_status(job_id: str, request: Request):
        job = _ctx(request).jobs.get(job_id)
        if job is None:
            raise HTTPException(404, "unknown job")
        return {"job_id": job.job_id, "kind": job.kind, "state": job.state, "message": job.message}

    @api.get("/manage/agents/{agent_uuid}/connectors/{name}")
    async def connector_detail(agent_uuid: str, name: str, request: Request):
        fsr = _hub(_ctx(request))
        _check_uuid(agent_uuid, "agent id")
        _check_name(name)
        rec = await _call(_agent_record, fsr, agent_uuid)
        rows = await _call(_agent_rows, fsr, rec["agentId"])
        row = _installed_row(rows, name)
        fields = await _call(_definition_fields, fsr, name, row.get("version") or "")
        secrets = manage.secret_names(fields)
        configs = []
        for cfg in row.get("configuration") or []:
            if not isinstance(cfg, dict):
                continue
            values, secret_set = manage.public_config(cfg.get("config"), secrets)
            configs.append({"config_id": cfg.get("config_id"), "name": cfg.get("name"),
                            "default": bool(cfg.get("default")), "values": values,
                            "secret_set": secret_set})
        return {"name": name, "version": row.get("version"),
                "fields": manage.sanitize_schema(fields), "defaults": manage.defaults_for(fields),
                "configurations": configs}

    @api.post("/manage/agents/{agent_uuid}/connectors/{name}/configurations")
    async def create_configuration(agent_uuid: str, name: str, body: ConfigBody, request: Request):
        fsr = _hub(_ctx(request))
        _check_uuid(agent_uuid, "agent id")
        _check_name(name)
        rec = await _call(_agent_record, fsr, agent_uuid)
        rows = await _call(_agent_rows, fsr, rec["agentId"])
        row = _installed_row(rows, name)
        version = row.get("version") or ""
        fields = await _call(_definition_fields, fsr, name, version)
        try:
            config = manage.build_config(manage.defaults_for(fields), body.values, fields)
        except ValueError as e:
            raise HTTPException(400, str(e))
        missing = manage.missing_required(fields, config)
        if missing:
            raise HTTPException(400, "Required: " + ", ".join(missing))
        req = {"connector": row.get("id"), "connector_name": name, "connector_version": version,
               "name": body.name, "default": body.default, "config": config,
               "agent": rec["agentId"]}
        resp = await _call(fsr._req, "POST", "/api/integration/configuration/?format=json",
                           body=req, expect=(200, 201))
        return {"config_id": (resp or {}).get("config_id") if isinstance(resp, dict) else None,
                "name": body.name}

    @api.put("/manage/agents/{agent_uuid}/configurations/{config_id}")
    async def update_configuration(agent_uuid: str, config_id: str, body: ConfigBody, request: Request):
        fsr = _hub(_ctx(request))
        _check_uuid(agent_uuid, "agent id")
        _check_uuid(config_id, "configuration id")
        rec = await _call(_agent_record, fsr, agent_uuid)
        stored = await _call(_stored_config, fsr, config_id, rec["agentId"])
        cname, cver = stored["connector_name"], stored["connector_version"]
        rows = await _call(_agent_rows, fsr, rec["agentId"])
        row = _installed_row(rows, cname)
        fields = await _call(_definition_fields, fsr, cname, cver)
        try:
            config = manage.build_config(stored["config"], body.values, fields)
        except ValueError as e:
            raise HTTPException(400, str(e))
        missing = manage.missing_required(fields, config)
        if missing:
            raise HTTPException(400, "Required: " + ", ".join(missing))
        req = {"connector": row.get("id"), "connector_name": cname, "connector_version": cver,
               "name": body.name, "default": body.default, "config_id": config_id,
               "config": config, "agent": rec["agentId"]}
        await _call(fsr._req, "PUT", f"/api/integration/configuration/{quote(config_id)}/",
                    body=req, expect=(200, 201, 204))
        return {"config_id": config_id, "name": body.name}

    @api.post("/manage/agents/{agent_uuid}/configurations/{config_id}/healthcheck")
    async def healthcheck(agent_uuid: str, config_id: str, request: Request):
        c = _ctx(request)
        fsr = _hub(c)
        _check_uuid(agent_uuid, "agent id")
        _check_uuid(config_id, "configuration id")
        rec = await _call(_agent_record, fsr, agent_uuid)
        stored = await _call(_stored_config, fsr, config_id, rec["agentId"])
        fields = await _call(_definition_fields, fsr, stored["connector_name"], stored["connector_version"])
        secret_values = [str(v) for k, v in stored["config"].items()
                         if (k in manage.secret_names(fields)) and isinstance(v, str) and v]
        job = _new_job(c, "healthcheck")
        task = asyncio.create_task(_run_job(c, job, _healthcheck_job, fsr, stored["connector_name"],
                                            stored["connector_version"], config_id, secret_values))
        c.tasks.add(task)
        task.add_done_callback(c.tasks.discard)
        return {"job_id": job.job_id}

    app.include_router(public)
    app.include_router(api)

    # Static UI last, so the API routes above take precedence.
    app.mount("/", StaticFiles(directory=str(STATIC_DIR), html=True), name="static")
    return app


def _stored_config(fsr: "pa.FSRClient", config_id: str, agent_id: str) -> dict:
    """A configuration record, only if it belongs to this agent (never a hub config)."""
    rec = fsr._req("GET", f"/api/integration/configuration/{quote(config_id)}/", expect=(200,))
    if not isinstance(rec, dict) or str(rec.get("agent") or "") != str(agent_id):
        raise HTTPException(404, "configuration not found on this agent")
    name, version = rec.get("connector_name"), rec.get("connector_version")
    if (not name or not version) and rec.get("connector") is not None:
        # FortiSOC (7.6.6) names the connector only by its integer install id.
        rows = fsr._req("POST", f"/api/integration/connector_details/?agent={quote(str(agent_id))}&format=json",
                        body={}, expect=(200,))
        rows = rows.get("data", []) if isinstance(rows, dict) else (rows or [])
        hit = next((r for r in rows if str(r.get("id")) == str(rec.get("connector"))), None)
        if hit:
            name, version = hit.get("name"), hit.get("version")
    if not name or not version:
        raise HTTPException(409, "the configuration does not name its connector and version")
    config = rec.get("config") if isinstance(rec.get("config"), dict) else {}
    return {"connector_name": str(name), "connector_version": str(version), "config": config}


def _status_sync(host: str, api_key: str, agent_name: str) -> dict:
    fsr = pa.FSRClient(host, api_key=api_key)
    try:
        resp = fsr._req("GET", f"/api/3/agents?name={quote(agent_name)}&$limit=10")
    except Exception as e:
        log.warning("status: hub unreachable: %s", e)
        return {"provisioned": False, "reason": "hub unreachable (see the server log)"}
    for a in pa.extract_members(resp):
        if a.get("name") == agent_name:
            health = (a.get("configurationHealth") or {}).get("itemValue") or "Unknown"
            return {"provisioned": True, "agent_name": agent_name, "host": host, "health": health,
                    "connected": health == pa.CONNECTED_HEALTH, "uuid": a.get("uuid", "")}
    return {"provisioned": False, "reason": f"agent '{agent_name}' not found on {host}"}


def main() -> None:
    import uvicorn
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    settings = load_settings()
    if settings.host not in ("127.0.0.1", "localhost", "::1") and not settings.cookie_secure:
        log.warning("Serving plain HTTP on %s. Put TLS in front and set "
                    "PROVISIONER_COOKIE_SECURE=1.", settings.host)
    app = create_app(settings)
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
