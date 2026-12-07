#!/usr/bin/env python3
"""Automation-agent provisioning orchestrator.

Single entry point that brings an automation-agent VM into "Remote Node
Connected" state against a target FortiSOC (or FortiSOAR) appliance,
regardless of the starting state:

| VM state            | FSoC state                      | Action            |
| ------------------- | ------------------------------- | ----------------- |
| no agent installed  | no matching lab-managed record  | install fresh     |
| no agent installed  | matching record exists          | install fresh     |
| agent installed     | already pointed there + healthy | no-op (verify)    |
| agent installed     | needs different FSoC or agentId | repoint via swap  |

Driven by live testing against FortiSOC 7.6.x and 8.0.x appliances.

Execution modes:
    LOCAL (default): run this script on the agent VM itself as root. No SSH;
       the script invokes subprocess directly. Use this when distributing the
       script to customer-controlled collector VMs.
    REMOTE (--remote): orchestrate a remote agent VM over SSH (paramiko).
       Use this for lab-admin workflows where one host drives many agent VMs.

Usage (LOCAL -- run on the agent VM as root):
    export FSOC_API_KEY=...            # or --fsoc-api-key-file <chmod 600 file>
    sudo -E python3 provision_agent.py --fsoc-host fsoc.example.com

Usage (REMOTE -- drive an agent VM over SSH):
    export FSOC_API_KEY=... AGENT_SSH_PASS=...
    python3 provision_agent.py --remote --fsoc-host fsoc.example.com \\
        --agent-host agent.example.com --ssh-known-hosts ~/.ssh/known_hosts

TLS: the FortiSOC certificate is verified. For a self-signed lab appliance use
--fsoc-ca-file <pem> or, as an explicit opt-out, --insecure / FSOC_INSECURE=1.

Common options:
    [--installer-type bash|docker] [--sme-host <fqdn>]
    [--action provision|teardown|status] [--ready-timeout 300]
    [--force] [--dry-run] [--verbose]

See docs/API_KEY_SETUP.md for how to mint the FSoC API key (SOC Team + Full
App Permissions is the recommended pairing).

Dependencies:
    Python 3.10+
    LOCAL mode: zero third-party deps (stdlib only).
    --remote mode: pip install paramiko

Exit codes:
    0  success
    1  config / argument error
    2  FSoC-side failure (auth, agent create, callback timeout)
    3  agent-VM-side failure (SSH, install, repoint, restart)
    4  verification timeout (agent didn't reach Remote Node Connected)
    5  partial failure but rollback succeeded
    6  partial failure and rollback ALSO failed (manual intervention needed)
"""
from __future__ import annotations

import argparse
import base64
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Inlined from pyfsr.pagination rather than imported. LOCAL mode is documented in
# the module docstring as stdlib-only, and this was the one import that broke that
# promise: being module-level, on a fresh agent host with no pyfsr the script died
# at import time -- before argparse -- so the operator got a bare ImportError
# instead of a usable message. paramiko, the only other third-party dep, is
# already deferred to _require_paramiko for exactly this reason.
_MEMBER_KEY = "hydra:member"


def extract_members(response) -> list:
    """The ``hydra:member`` list from a Hydra collection response, else ``[]``.
    Tolerates a bare list (already unwrapped) and non-dict responses."""
    if isinstance(response, list):
        return response
    if isinstance(response, dict):
        members = response.get(_MEMBER_KEY)
        if isinstance(members, list):
            return members
    return []

paramiko = None  # type: ignore  # lazily imported in --remote mode (see _require_paramiko)


def _require_paramiko():
    """Import paramiko on demand. Only --remote needs it; LOCAL mode has zero
    third-party deps."""
    global paramiko
    if paramiko is None:
        try:
            import paramiko as _p  # type: ignore
            paramiko = _p
        except ImportError:
            sys.exit("--remote requires paramiko: pip install paramiko\n"
                     "(LOCAL mode, the default, has no third-party deps.)")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# Hardcoded in FortiSOC/FortiSOAR Doctrine fixtures (identical on every install).
SELF_AGENT_UUID = "973c17df-bb4b-41e5-b59c-a408666fdf27"
SELF_TENANT_UUID = "b3a700f7-00be-4ef9-90c6-3c8fe6e1be63"

INSTALLER_PICKLISTS = {
    "bash": "/api/3/picklists/a8181039-30a0-4807-b470-50de69d37561",
    "docker": "/api/3/picklists/d9f874be-3068-4282-9aed-100eba51e61b",
}

# Paths on the agent VM
AGENT_CFG_PATH = "/opt/cyops/configs/integrations/agent/agent_config.yml"
AGENT_CA_PATH = "/opt/cyops/configs/integrations/agent/ca_cert.pem"
AGENT_CLIENT_CERT_PATH = "/opt/cyops/configs/integrations/agent/client-cert.pem"
AGENT_CLIENT_KEY_PATH = "/opt/cyops/configs/integrations/agent/client-key.pem"
AGENT_ENCKEY_PATH = "/opt/cyops/configs/keys/PASSWORD_ENCRYPTION_KEY"  # pragma: allowlist secret
AGENT_LOCK_PATH = "/var/lock/lab-provision.lock"
AGENT_BACKUP_DIR = "/var/lib/lab-provision/backup"
# Every agent record this box created, one "<fsoc-host> <uuid>" per line. It is
# the only proof a record is ours: the host= description tag is not, because
# every student's agent is cloned from one config and shares its hostname, so
# a host-scoped sweep reaches into every other student's records on the tenant.
# Lives outside /fabric so a config backup never carries it to another box.
OWNED_AGENTS_PATH = "/var/lib/lab-provision/owned-agents"

CONNECTED_HEALTH = "Remote Node Connected"
AWAITING_HEALTH = "Awaiting Remote Node Connection"
UNREACHABLE_HEALTH = "Remote Node Unreachable"
INPROGRESS_HEALTH = "Configuration In Progress"

LAB_MANAGED_TAG_PREFIX = "lab-managed:"

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ProvisionError(Exception):
    """Base for orchestrator failures."""
    exit_code = 1


class ConfigError(ProvisionError):
    exit_code = 1


class FSRError(ProvisionError):
    exit_code = 2


class AgentVMError(ProvisionError):
    exit_code = 3

    def __init__(self, msg: str, *, permanent: bool = True):
        """`permanent=False` marks a transient failure (service still
        activating, gunicorn crash-looping while postgres warms up). The
        orchestrator preserves the FSoC agent record in that case so a
        subsequent run picks up where this one left off instead of churning
        records."""
        super().__init__(msg)
        self.permanent = permanent


class DockerInstallFailed(AgentVMError):
    """The Docker Compose installer did not report success. The orchestrator
    falls back to the next install route."""


class DockerImageMissing(DockerInstallFailed):
    """The matching agent image isn't loaded and this attempt may not download
    it. Nothing ran on the VM, so the next route starts clean."""


class VerifyTimeout(ProvisionError):
    exit_code = 4


class RollbackOK(ProvisionError):
    exit_code = 5


class RollbackFailed(ProvisionError):
    exit_code = 6


# ---------------------------------------------------------------------------
# Input validation, secret redaction, TLS policy
# ---------------------------------------------------------------------------

HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
# host[:port] as typed for the FortiSOC URL (no scheme, no path).
HOST_PORT_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})(?::[0-9]{1,5})?$")
AGENT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
SSH_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,31}$")


def validate_hostname(value: str, what: str) -> str:
    """Return ``value`` if it is a plain host name or IP address, else raise.

    Hub-supplied and operator-supplied hosts end up in /etc/hosts lines and in
    root shell commands, so only these shapes are accepted."""
    v = (value or "").strip()
    try:
        ipaddress.ip_address(v)
        return v
    except ValueError:
        pass
    if HOSTNAME_RE.match(v):
        return v
    raise ConfigError(f"{what} is not a valid host name or IP address: {v[:80]!r}")


def validate_agent_name(value: str) -> str:
    if not AGENT_NAME_RE.match(value or ""):
        raise ConfigError("agent name must be 1-64 letters, digits, '.', '_' or '-', "
                          "starting with a letter or digit")
    return value


_SECRET_PATTERNS = [
    (re.compile(r"(API-KEY|Bearer)\s+[^\s'\"]+", re.I), r"\1 <REDACTED>"),
    (re.compile(r"(--(?:fsoc-api-key|fsoc-pass|agent-ssh-pass|agent-sudo-pass|"
                r"import-key|encrypt)(?:=|\s+))(?:'[^']*'|\"[^\"]*\"|\S+)"),
     r"\1<REDACTED>"),
    (re.compile(r"((?:PGPASSWORD|FSOC_API_KEY|AGENT_SSH_PASS|AGENT_SUDO_PASS|FSOC_PASS)=)\S+"),
     r"\1<REDACTED>"),
    (re.compile(r"(?i)((?:password|passwd|secret|token|api_key|encryption_key|cipher)"
                r"[\"']?\s*[=:]\s*)[^\s,;'\"]+"), r"\1<REDACTED>"),
]


def redact_text(text: str, secrets: tuple = ()) -> str:
    """Mask known secret values and secret-looking flags/assignments."""
    out = str(text)
    for s in secrets:
        if s and len(s) >= 4:
            out = out.replace(s, "<REDACTED>")
    for pat, rep in _SECRET_PATTERNS:
        out = pat.sub(rep, out)
    return out


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def ssl_context() -> ssl.SSLContext:
    """TLS context for FortiSOC API calls: certificates are verified.

    Lab appliances often carry self-signed certificates, so verification is
    switched off only by an explicit FSOC_INSECURE=1 (--insecure). FSOC_CA_BUNDLE
    names a CA file to trust instead."""
    if _env_flag("FSOC_INSECURE"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=os.environ.get("FSOC_CA_BUNDLE") or None)


def curl_tls_flag() -> str:
    """curl flag for commands run ON the agent VM (which uses its own trust
    store): ``-k `` only under an explicit FSOC_INSECURE opt-in."""
    return "-k " if _env_flag("FSOC_INSECURE") else ""


def read_secret_file(path: str, what: str) -> str:
    """Contents of a secret file. Refuses files readable by group or others."""
    try:
        st = os.stat(path)
        if st.st_mode & 0o077:
            raise ConfigError(f"{what} file {path} is readable by group or others; "
                              "chmod 600 it")
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError as e:
        raise ConfigError(f"cannot read {what} file {path}: {e}")


class _RedactFilter(logging.Filter):
    """Every record leaving the provisioner (console, log file, web stream)
    passes through redact_text, so a command echoed at DEBUG cannot leak a key."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(record.getMessage())
            record.args = ()
        except Exception:  # never let a logging filter raise
            pass
        if record.exc_info:
            import traceback
            record.exc_text = redact_text("".join(traceback.format_exception(*record.exc_info)))
            record.exc_info = None
        return True


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

log = logging.getLogger("provision")

# Custom level between INFO (20) and WARNING (30) for high-signal "milestone"
# lines shown on the console by default. INFO becomes file-only unless --verbose.
STEP_LEVEL = 25
logging.addLevelName(STEP_LEVEL, "STEP")


def _step(self, msg, *args, **kwargs):
    if self.isEnabledFor(STEP_LEVEL):
        self._log(STEP_LEVEL, msg, args, **kwargs)


logging.Logger.step = _step


def setup_logging(log_file: Path, verbose: bool) -> None:
    log.setLevel(logging.DEBUG)
    if not any(isinstance(f, _RedactFilter) for f in log.filters):
        log.addFilter(_RedactFilter())
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(name)s :: %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    # The log names the hub and the agent and records every command: owner-only.
    fd = os.open(log_file, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    os.close(fd)
    os.chmod(log_file, 0o600)
    fh = logging.FileHandler(log_file)
    fh.setFormatter(fmt)
    fh.setLevel(logging.DEBUG)
    log.addHandler(fh)
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    sh.setLevel(logging.DEBUG if verbose else STEP_LEVEL)
    log.addHandler(sh)


# ---------------------------------------------------------------------------
# FSoC API client (lightweight, urllib only)
# ---------------------------------------------------------------------------


def _hint_for_status(code: int, path: str, body: bytes) -> str:
    """One-line fix hint to append to FSRError messages for common failures.
    Keep these *concrete* -- they point at the recipe in docs/API_KEY_SETUP.md."""
    body_l = body.lower()
    if code == 401:
        return ("auth failed. Check the API key value; the Authorization header "
                "must be 'API-KEY <key>' (capital, with hyphen). If the key is "
                "expired, regenerate it in FortiSOC → Access Keys.")
    if code == 403:
        return ("authenticated but forbidden. The API key's Role lacks "
                "permissions for this endpoint. Edit the key in FortiSOC → "
                "Access Keys → API Key and assign 'Full Admin' (or "
                "equivalent). See docs/API_KEY_SETUP.md.")
    if code == 400 and b"does not exists" in body_l and "agent-installer" in path:
        return ("the agent record exists in cyops-api but the installer service "
                "can't see it -- this is the SOC Team trap. Edit the API key in "
                "FortiSOC → Access Keys → API Key and check ☑ SOC Team. See "
                "docs/API_KEY_SETUP.md, 'Why SOC Team matters'.")
    if code == 404 and "/agents/" in path:
        return ("agent record not found. Either the UUID is wrong or your API "
                "key's role doesn't include 'Agent: read'.")
    return ""


def blocked_peer(addr: str) -> bool:
    """True for an address that is never a FortiSOC hub: loopback, link-local
    (cloud metadata is 169.254.169.254), multicast, unspecified. IPv4-mapped
    and 6to4 IPv6 forms are unwrapped first, so ::ffff:127.0.0.1 counts."""
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        ip = ip.ipv4_mapped or ip.sixtofour or ip
    return ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified


def _guarded_create_connection(address, *args, **kwargs):
    """socket.create_connection, then refuse a blocked peer before any TLS or
    request bytes go out. Checking the CONNECTED address (not a lookup done
    earlier) leaves no DNS-rebinding window, and covers redirects too."""
    sock = socket.create_connection(address, *args, **kwargs)
    peer = sock.getpeername()[0]
    if blocked_peer(peer):
        sock.close()
        raise FSRError(f"refusing to connect to {address[0]}: it resolves to {peer}")
    return sock


class _GuardedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _guarded_create_connection


class _GuardedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._create_connection = _guarded_create_connection


class _GuardedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_GuardedHTTPConnection, req)


class _GuardedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_GuardedHTTPSConnection, req, context=self._context)


def _urlopen(req, ctx, timeout: float):
    """urlopen, or -- when FSOC_BLOCK_LOCAL_PEERS=1 -- an opener that refuses
    loopback/link-local peers. The web UI sets it (its hub host is typed into
    an open form); the CLI leaves it off so ssh-tunnelled localhost hubs work."""
    if os.environ.get("FSOC_BLOCK_LOCAL_PEERS") != "1":
        return urllib.request.urlopen(req, context=ctx, timeout=timeout)
    opener = urllib.request.build_opener(_GuardedHTTPHandler(),
                                         _GuardedHTTPSHandler(context=ctx))
    return opener.open(req, timeout=timeout)


@dataclass
class FSRClient:
    host: str
    user: str = ""
    password: str = ""
    api_key: str = ""   # if set, used instead of user/password (MFA-friendly)
    token: str = ""
    self_agent_id: str = ""  # FSoC's Self agent agentId (== runtime masterId)
    ready_timeout_s: int = 0  # if >0, authenticate() retries on connect errors

    @property
    def ip(self) -> str:
        """``host`` with any ``:port`` stripped -- the bare IP/hostname.

        HTTPS dialing keeps the port (``https://host:13000/…``), but an
        ``/etc/hosts`` mapping line takes an address only: ``192.0.2.10:13000 soar``
        is a malformed entry, so the SME hostname never resolves and the agent
        can't reach RabbitMQ. Use this wherever ``host`` feeds an address field.
        """
        h = self.host
        # keep IPv6 literals ([::1]:13000) intact; only strip a trailing :port
        if h.startswith("["):
            return h.split("]", 1)[0] + "]" if "]" in h else h
        return h.rsplit(":", 1)[0] if h.count(":") == 1 else h

    def _req(self, method: str, path: str, body: Optional[dict] = None,
             expect: tuple = (200, 201, 204), timeout: float = 30) -> dict:
        url = f"https://{self.host}{path}"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"API-KEY {self.api_key}"
        elif self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        ctx = ssl_context()
        try:
            with _urlopen(req, ctx, timeout=timeout) as resp:
                code = resp.status
                raw = resp.read()
        except urllib.error.HTTPError as e:
            code = e.code
            raw = e.read()
        log.debug("FSoC %s %s -> %d (%d bytes)", method, path, code, len(raw))
        if code not in expect:
            hint = _hint_for_status(code, path, raw)
            raise FSRError(
                f"FSoC {method} {path} returned {code}: {raw[:300]!r}"
                + (f"\n  → {hint}" if hint else ""))
        if not raw:
            return {}
        return json.loads(raw)

    def authenticate(self) -> None:
        """Establish auth and fetch the Self-agent record. With --fsoc-api-key,
        skips /auth/authenticate (machine auth, MFA-friendly). Otherwise does
        the JWT password flow. The whole flow is in the readiness retry loop
        because mid-boot FSoC appliances can accept the first call and refuse the next."""
        if self.api_key:
            log.info("FSoC authenticate via API-KEY @ %s", self.host)
        else:
            log.info("FSoC authenticate as %s @ %s", self.user, self.host)
        body = {"credentials": {"loginid": self.user, "password": self.password}}
        deadline = time.time() + max(0, self.ready_timeout_s)
        delay = 3.0
        last_err: Optional[Exception] = None
        while True:
            try:
                if not self.api_key:
                    resp = self._req("POST", "/auth/authenticate", body=body)
                    self.token = resp["token"]
                    log.debug("got JWT, len=%d", len(self.token))
                # Self agent UUID is a hardcoded Doctrine fixture; agentId per-install
                self_record = self._req("GET", f"/api/3/agents/{SELF_AGENT_UUID}")
                self.self_agent_id = self_record["agentId"]
                log.debug("FSoC masterId=%s", self.self_agent_id)
                return
            except FSRError as e:
                msg = str(e)
                # Application errors (401/403/404) are NOT readiness issues -- fail fast.
                if any(c in msg for c in ("401", "403", "404")):
                    raise
                last_err = e
                self.token = ""  # reset so next retry re-auths cleanly
            except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
                last_err = e
                self.token = ""
            now = time.time()
            if now >= deadline:
                if self.ready_timeout_s > 0:
                    raise FSRError(
                        f"FSoC {self.host} not ready after {self.ready_timeout_s}s: {last_err}")
                raise last_err  # type: ignore[misc]
            log.info("FSoC %s not ready yet (%s); retrying in %.0fs",
                     self.host, type(last_err).__name__, delay)
            time.sleep(min(delay, max(1.0, deadline - now)))
            delay = min(delay * 1.5, 20.0)
        # Self agent UUID is a hardcoded Doctrine fixture; agentId is per-install
        self_record = self._req("GET", f"/api/3/agents/{SELF_AGENT_UUID}")
        self.self_agent_id = self_record["agentId"]
        log.debug("FSoC masterId=%s", self.self_agent_id)

    def discover_router(self) -> tuple[str, str, str, str, str]:
        """Returns (router IRI, router uuid, server certificate PEM, address, sni).

        The `sni` is critical for TLS -- FortiSOC's broker presents a cert whose
        SAN matches the long per-tenant FQDN (`<tenant>.us-west-1...`), not the
        short region FQDN (`us-west-1...`). Agent must send the long FQDN as
        SNI even when dialing the short hostname (resolved via /etc/hosts).
        """
        resp = self._req("GET", "/api/3/routers?$limit=1&$orderby=%2Bname")
        members = extract_members(resp)
        if not members:
            raise FSRError(
                f"No router configured on {self.host}. "
                "Run `sudo csadm secure-message-exchange enable` on the master.")
        r = members[0]
        sni = (r.get("sni") or r["address"]).strip()
        log.debug("router %r addr=%r sni=%r cert_len=%d", r["name"], r["address"],
                  sni, len(r.get("certificate") or ""))
        return r["@id"], r["uuid"], r["certificate"], r["address"], sni

    def list_agents(self) -> list[dict]:
        return extract_members(self._req("GET", "/api/3/agents?$limit=2147483647"))

    def get_agent(self, uuid: str) -> dict:
        return self._req("GET", f"/api/3/agents/{uuid}")

    def create_agent(self, name: str, router_iri: str, installer_type: str,
                     description: str) -> dict:
        body = {
            "name": name,
            "router": router_iri,
            "installerType": INSTALLER_PICKLISTS[installer_type],
            "description": description,
        }
        return self._req("POST", "/api/3/agents", body=body)

    def delete_agent(self, uuid: str) -> int:
        try:
            self._req("DELETE", f"/api/3/agents/{uuid}", expect=(204,))
            return 204
        except FSRError as e:
            log.warning("DELETE failed for %s: %s", uuid, e)
            return 0

    def download_installer(self, agent_id: str, connectors: Optional[list] = None,
                           include_last_known_configurations: bool = False) -> bytes:
        require_concrete_versions(connectors, "agent-installer")
        body = {
            "agent": agent_id,
            "connectors": connectors or [],
            "include_last_known_configurations": include_last_known_configurations,
        }
        url = f"https://{self.host}/api/integration/agent-installer/?format=json"
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"API-KEY {self.api_key}"
        elif self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        ctx = ssl_context()
        path = "/api/integration/agent-installer/?format=json"
        # On FSR 8.0 the agent record propagates to the integration service
        # asynchronously, so an installer request issued immediately after
        # `POST /api/3/agents` can 400 with "is not yet created in integration"
        # (7.6.x wording: "does not exists"). Both clear within a few seconds --
        # retry with backoff rather than failing the whole provision.
        deadline = time.monotonic() + 30
        attempt = 0
        while True:
            attempt += 1
            req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                         headers=headers, method="POST")
            try:
                with _urlopen(req, ctx, timeout=120) as resp:
                    code = resp.status
                    data = resp.read()
                break
            except urllib.error.HTTPError as e:
                code = e.code
                err_body = e.read()
                body_l = err_body.lower()
                transient = code == 400 and (
                    b"not yet created in integration" in body_l
                    or b"does not exists" in body_l)
                if transient and time.monotonic() < deadline:
                    log.info("installer not ready yet (attempt %d): agent still "
                             "propagating to integration service; retrying in 3s",
                             attempt)
                    time.sleep(3)
                    continue
                hint = _hint_for_status(code, path, err_body)
                raise FSRError(
                    f"FSoC POST {path} returned {code}: {err_body[:300]!r}"
                    + (f"\n  → {hint}" if hint else ""))
        if code != 200:
            raise FSRError(f"Installer download failed: {code}")
        if len(data) < 1000:
            raise FSRError(f"Installer suspiciously small ({len(data)} bytes)")
        log.debug("installer .bin size=%d, last4=%s", len(data),
                  data[-4:].hex())
        return data

    def wait_for_health(self, uuid: str, target: str | tuple[str, ...],
                        timeout_s: int = 60, poll_s: int = 2) -> str:
        if isinstance(target, str):
            targets = (target,)
        else:
            targets = target
        log.info("waiting for agent %s health in %r (timeout %ds)", uuid,
                 targets, timeout_s)
        deadline = time.monotonic() + timeout_s
        last = ""
        while time.monotonic() < deadline:
            try:
                a = self.get_agent(uuid)
            except FSRError as e:
                log.warning("poll failed: %s", e)
                time.sleep(poll_s); continue
            last = (a.get("configurationHealth") or {}).get("itemValue") or ""
            log.debug("  health=%r", last)
            if last in targets:
                return last
            time.sleep(poll_s)
        hint = ""
        if last == UNREACHABLE_HEALTH:
            hint = ("\n  → Agent record exists but the agent isn't dialing in. "
                    "Common causes:\n"
                    "    1. TLS handshake failing (cert CN/SNI mismatch). Run:\n"
                    "         journalctl -u cyops-integrations-agent -n 80 --no-pager\n"
                    "       and look for 'SSLError' / 'certificate verify failed' / "
                    "'hostname mismatch'.\n"
                    "    2. Agent service crashed after restart. Run:\n"
                    "         systemctl status cyops-integrations-agent\n"
                    "    3. Outbound 5671/tcp to the FortiSOC host is blocked.")
        elif last == AWAITING_HEALTH:
            hint = ("\n  → FortiSOC created the record but never saw a connection "
                    "attempt. The agent service is probably stopped or pointed at "
                    "a different host. Run:\n"
                    "         systemctl is-active cyops-integrations-agent\n"
                    "         grep cyops.rabbitmq.host /opt/cyops/configs/"
                    "integrations/agent/agent_config.yml")
        elif last == INPROGRESS_HEALTH:
            hint = ("\n  → FortiSOC stuck in 'Configuration In Progress' usually "
                    "means the cyops-integrations callback never fired. This is "
                    "almost always the SOC Team trap -- see docs/API_KEY_SETUP.md.")
        raise VerifyTimeout(f"Agent {uuid} did not reach {targets} in {timeout_s}s, "
                            f"last health={last!r}" + hint)


# ---------------------------------------------------------------------------
# Agent VM client (paramiko SSH with sudo support)
# ---------------------------------------------------------------------------


@dataclass
class AgentVM:
    host: str
    ssh_user: str
    ssh_pass: str
    sudo_pass: str = ""
    ssh_port: int = 22
    ready_timeout_s: int = 0  # if >0, connect() retries on transport errors
    known_hosts: str = ""     # OpenSSH known_hosts file; "" = ~/.ssh/known_hosts
    accept_new: bool = False  # --ssh-accept-new: trust an unseen host key once
    _client: Optional[paramiko.SSHClient] = None
    _sudo_needs_pass: Optional[bool] = None

    def __post_init__(self):
        if not self.sudo_pass:
            self.sudo_pass = self.ssh_pass

    def connect(self) -> None:
        _require_paramiko()
        log.info("SSH connect %s@%s", self.ssh_user, self.host)
        deadline = time.time() + max(0, self.ready_timeout_s)
        delay = 3.0
        last_err: Optional[Exception] = None
        while True:
            c = paramiko.SSHClient()
            self._apply_host_key_policy(c)
            try:
                c.connect(self.host, port=self.ssh_port, username=self.ssh_user, password=self.ssh_pass,
                          timeout=15, banner_timeout=15, auth_timeout=15,
                          look_for_keys=False, allow_agent=False)
                self._client = c
                return
            except paramiko.AuthenticationException:
                raise  # credentials wrong -- never a readiness issue
            except paramiko.BadHostKeyException as e:
                raise AgentVMError(f"SSH host key for {self.host} does not match the one "
                                   f"on record -- refusing to connect ({e})")
            except paramiko.SSHException as e:
                if "not found in known_hosts" in str(e):
                    raise AgentVMError(
                        f"SSH host key for {self.host} is not in known_hosts. Add it "
                        "(ssh-keyscan), pass --ssh-known-hosts, or pass --ssh-accept-new "
                        "to trust it on first use.")
                last_err = e
            except (socket.timeout, ConnectionError, OSError) as e:
                last_err = e
            now = time.time()
            if now >= deadline:
                if self.ready_timeout_s > 0:
                    raise AgentVMError(
                        f"agent VM {self.host} SSH not ready after "
                        f"{self.ready_timeout_s}s: {last_err}")
                raise AgentVMError(f"SSH connect failed: {last_err}")
            log.info("agent VM %s SSH not ready yet (%s); retrying in %.0fs",
                     self.host, type(last_err).__name__, delay)
            time.sleep(min(delay, max(1.0, deadline - now)))
            delay = min(delay * 1.5, 20.0)

    def _apply_host_key_policy(self, c) -> None:
        """Verify the VM's host key. Default: only keys already in known_hosts
        are accepted. --ssh-accept-new trusts an unseen key (and still refuses
        a changed one)."""
        if self.accept_new:
            log.warning("SSH host key for %s is trusted on first use (--ssh-accept-new)",
                        self.host)
            c.load_system_host_keys()
            c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            return
        try:
            if self.known_hosts:
                c.load_host_keys(self.known_hosts)
            else:
                c.load_system_host_keys()
        except (OSError, paramiko.SSHException) as e:
            raise ConfigError(f"cannot read known_hosts {self.known_hosts or '~/.ssh/known_hosts'}: {e}")
        c.set_missing_host_key_policy(paramiko.RejectPolicy())

    def close(self) -> None:
        if self._client:
            self._client.close()
            self._client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, *a):
        self.close()

    def run(self, cmd: str, sudo: bool = False, check: bool = True,
            timeout: int = 60, input_data: Optional[bytes] = None,
            redact: tuple[str, ...] = ()) -> tuple[int, str, str]:
        """Run a command. Returns (exit_code, stdout, stderr).

        Secrets travel on stdin (input_data), never inside ``cmd``; the log
        filter masks anything that still reaches a log line."""
        assert self._client
        display = cmd
        for r in redact:
            if r:
                display = display.replace(r, "<REDACTED>")
        log.debug("ssh%s$ %s", " sudo" if sudo else "", display[:240])
        # sudo reads a password from stdin only when it has to ask for one. Root
        # never needs sudo, and passwordless sudo never asks: in both cases a
        # password line written to stdin would be prepended to input_data.
        send_pass = False
        if sudo and self.ssh_user != "root":
            if self._sudo_needs_pass is None:
                probe = self._client.exec_command("sudo -n true", timeout=20)[1]
                self._sudo_needs_pass = probe.channel.recv_exit_status() != 0
            send_pass = self._sudo_needs_pass
            flag = "-S -p ''" if send_pass else "-n"
            full = f"sudo {flag} bash -c {_sh_quote(cmd)}"
        else:
            full = cmd
        stdin, stdout, stderr = self._client.exec_command(full, timeout=timeout)
        if send_pass:
            stdin.write(self.sudo_pass + "\n")
            stdin.flush()
        if input_data:
            stdin.write(input_data)
            stdin.flush()
        stdin.channel.shutdown_write()
        out = stdout.read().decode(errors="replace")
        err = stderr.read().decode(errors="replace")
        rc = stdout.channel.recv_exit_status()
        if check and rc != 0:
            raise AgentVMError(redact_text(
                f"SSH cmd failed (rc={rc}): {display[:200]}\nstdout={out[:400]}\nstderr={err[:400]}",
                redact))
        return rc, out, err

    def upload(self, local_bytes: bytes, remote_path: str,
               mode: int = 0o644, sudo: bool = False) -> None:
        """Upload bytes to remote path. Uses tee for sudo, sftp otherwise."""
        log.debug("upload %d bytes -> %s%s", len(local_bytes), remote_path,
                  " (sudo)" if sudo else "")
        if sudo:
            # The payload (it can hold keys) goes over stdin, base64-encoded so
            # binary content survives; the command line only names the path.
            b64 = base64.b64encode(local_bytes) + b"\n"
            self.run(
                f"umask 077; base64 -d > {_sh_quote(remote_path)}"
                f" && chmod {mode:o} {_sh_quote(remote_path)}",
                sudo=True, check=True, timeout=120, input_data=b64)
        else:
            assert self._client
            sftp = self._client.open_sftp()
            try:
                with sftp.file(remote_path, "wb") as f:
                    f.write(local_bytes)
                sftp.chmod(remote_path, mode)
            finally:
                sftp.close()


def _sh_quote(s: str) -> str:
    """POSIX shell single-quote escape."""
    return "'" + s.replace("'", "'\"'\"'") + "'"


def sme_hosts_command(sme_host: str, fsr_host: str) -> str:
    """Shell that makes ``sme_host`` resolve on the VM, writing ``/etc/hosts`` only if needed.

    An ``/etc/hosts`` line takes an ADDRESS first. ``fsr.ip`` only strips a
    port, so a cloud hub's hostname used to land as ``<hub-host> <sme-host>``:
    a malformed line glibc ignores (live: a FortiSOC tenant). Pinning the SME name
    to the hub is also wrong on FortiSOC, where the RabbitMQ host
    (``us-west-1.fortisoc.forticloud.com``) is not the hub. So: drop any
    malformed line for the SME name, leave a name that already resolves
    alone, and otherwise pin it to the hub's address as resolved on the VM.
    """
    sme, hub = _sh_quote(sme_host), _sh_quote(fsr_host)
    return (
        # a line for the SME name whose first field is not an IPv4/IPv6 address
        f"awk -v h={sme} '{{for(i=2;i<=NF;i++) if($i==h && $1 !~ /^[0-9.]+$|:/) next}} 1' "
        "/etc/hosts > /etc/hosts.sme && cat /etc/hosts.sme > /etc/hosts && rm -f /etc/hosts.sme; "
        f"if getent hosts {sme} >/dev/null; then echo 'SME resolves'; else "
        f"ip=$(getent ahostsv4 {hub} | awk '{{print $1; exit}}'); "
        f"if [ -n \"$ip\" ]; then echo \"$ip \"{sme} >> /etc/hosts && echo \"pinned $ip\"; "
        "else echo 'hub address unresolved' >&2; exit 3; fi; fi"
    )


def _pin_sme_host(vm, sme_host: str, fsr_host: str) -> None:
    validate_hostname(sme_host, "SME host")
    validate_hostname(fsr_host, "FortiSOC host")
    rc, out, err = vm.run(sme_hosts_command(sme_host, fsr_host), sudo=True, check=False, timeout=20)
    if rc != 0:
        raise RuntimeError(f"cannot make {sme_host} resolve on the VM: {(err or out).strip()[:200]}")
    log.info("SME host %s: %s", sme_host, out.strip())


def _make_vm(args):
    """Return AgentVM (--remote) or LocalVM (default)."""
    if args.remote:
        return AgentVM(args.agent_host, args.agent_ssh_user, args.agent_ssh_pass,
                       args.agent_sudo_pass or args.agent_ssh_pass,
                       ssh_port=getattr(args, 'agent_ssh_port', 22),
                       ready_timeout_s=args.ready_timeout,
                       known_hosts=getattr(args, "ssh_known_hosts", ""),
                       accept_new=getattr(args, "ssh_accept_new", False))
    return LocalVM(args.agent_host or "localhost",
                   ready_timeout_s=args.ready_timeout)


# ---------------------------------------------------------------------------
# Local-exec VM client -- same interface as AgentVM, used when the script
# runs on the agent VM itself (default mode; SSH path requires --remote).
# Assumes the process is root (or invoked via sudo); does NOT prompt for or
# elevate to sudo on its own.
# ---------------------------------------------------------------------------


@dataclass
class LocalVM:
    host: str = "localhost"
    ready_timeout_s: int = 0   # unused; kept for API parity with AgentVM

    def connect(self) -> None:
        log.info("LOCAL exec mode (running on the agent VM itself as %s)",
                 os.environ.get("USER", "?"))
        if os.geteuid() != 0:
            raise ConfigError(
                f"not running as root (euid={os.geteuid()}). Provisioning "
                f"writes to /opt/cyops/*, restarts systemd units, and "
                f"rewrites encrypted keystores -- these need root. Re-run "
                f"under sudo:\n"
                f"  sudo {' '.join([sys.executable, sys.argv[0]] + sys.argv[1:])}")

    def close(self) -> None:
        pass

    def __enter__(self):
        self.connect(); return self

    def __exit__(self, *a):
        self.close()

    def run(self, cmd: str, sudo: bool = False, check: bool = True,
            timeout: int = 60, input_data: Optional[bytes] = None,
            redact: tuple[str, ...] = ()) -> tuple[int, str, str]:
        import subprocess
        display = cmd
        for r in redact:
            if r:
                display = display.replace(r, "<REDACTED>")
        log.debug("local%s$ %s", " (root)" if sudo else "", display[:240])
        # sudo flag is informational here -- caller is already expected to be
        # root. We do NOT prefix `sudo` because the user said the script is
        # invoked under `sudo python3 ...` or as root; double-sudo can hang
        # waiting for a password we don't have.
        try:
            proc = subprocess.run(["bash", "-c", cmd], input=input_data,
                                  capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise AgentVMError(f"local cmd could not run: {display[:120]}: {e}")
        out = proc.stdout.decode(errors="replace")
        err = proc.stderr.decode(errors="replace")
        rc = proc.returncode
        if check and rc != 0:
            raise AgentVMError(
                f"local cmd failed (rc={rc}): {display[:200]}\n"
                f"stdout={out[:400]}\nstderr={err[:400]}")
        return rc, out, err

    def upload(self, local_bytes: bytes, remote_path: str,
               mode: int = 0o644, sudo: bool = False) -> None:
        log.debug("local write %d bytes -> %s", len(local_bytes), remote_path)
        # Create with the final mode so the content is never briefly world-readable.
        fd = os.open(remote_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(local_bytes)
        os.chmod(remote_path, mode)


# ---------------------------------------------------------------------------
# Agent VM state inspection
# ---------------------------------------------------------------------------


@dataclass
class AgentVMState:
    installed: bool
    rpm_version: Optional[str] = None
    masterId: Optional[str] = None
    agentId: Optional[str] = None
    rabbit_host: Optional[str] = None
    rabbit_user: Optional[str] = None
    service_active: Optional[bool] = None
    is_docker: bool = False
    docker_container: Optional[str] = None

    def __str__(self) -> str:
        if not self.installed:
            return "no automation agent installed"
        kind = "docker" if self.is_docker else "bash"
        return (f"installed ({kind} rpm={self.rpm_version}) "
                f"masterId={self.masterId} agentId={self.agentId} "
                f"rabbit={self.rabbit_host}:{self.rabbit_user} "
                f"service_active={self.service_active}")


def _detect_docker_container(vm, agent_name: str = "") -> Optional[str]:
    """Find the running FortiSOAR agent docker container name, if any."""
    rc, out, _ = vm.run(
        "docker ps --format '{{.Names}}' 2>/dev/null | grep -i 'agent' | head -5",
        check=False, timeout=10)
    names = [n.strip() for n in out.splitlines() if n.strip()]
    if not names:
        return None
    if agent_name:
        target = f"{agent_name}_agent"
        for n in names:
            if n == target:
                return n
    # Fall back to first agent-like container
    for n in names:
        if "_agent" in n:
            return n
    return names[0] if names else None


def inspect_agent_vm(vm: AgentVM, agent_name: str = "") -> AgentVMState:
    log.info("Inspecting agent VM state")
    # Check for docker agent first (may not have RPM on host)
    container = _detect_docker_container(vm, agent_name)
    if container:
        log.info("  docker agent container: %s", container)
        rc, cfg, _ = vm.run(
            f"docker exec {container} cat {AGENT_CFG_PATH} 2>/dev/null || true",
            check=False, timeout=15)
        parsed = _parse_yml_pairs(cfg)
        rc, svc, _ = vm.run(
            f"docker exec {container} systemctl is-active cyops-integrations-agent 2>/dev/null || true",
            check=False, timeout=10)
        return AgentVMState(
            installed=True,
            rpm_version="docker",
            masterId=parsed.get("cyops.instance.masterId"),
            agentId=parsed.get("cyops.instance.agentId"),
            rabbit_host=parsed.get("cyops.rabbitmq.host"),
            rabbit_user=parsed.get("cyops.rabbitmq.user"),
            service_active=svc.strip() == "active",
            is_docker=True,
            docker_container=container,
        )
    rc, out, _ = vm.run("rpm -q cyops-integrations-agent || true", check=False)
    if "not installed" in out or rc != 0 and "cyops-integrations" not in out:
        log.info("  agent NOT installed")
        return AgentVMState(installed=False)
    version = out.strip()
    log.info("  agent installed: %s", version)
    # Read agent_config.yml
    rc, cfg, _ = vm.run(f"cat {AGENT_CFG_PATH} 2>/dev/null || true",
                        sudo=True, check=False)
    parsed = _parse_yml_pairs(cfg)
    rc, svc, _ = vm.run("systemctl is-active cyops-integrations-agent || true",
                        check=False)
    return AgentVMState(
        installed=True,
        rpm_version=version,
        masterId=parsed.get("cyops.instance.masterId"),
        agentId=parsed.get("cyops.instance.agentId"),
        rabbit_host=parsed.get("cyops.rabbitmq.host"),
        rabbit_user=parsed.get("cyops.rabbitmq.user"),
        service_active=svc.strip() == "active",
    )


def _parse_yml_pairs(text: str) -> dict[str, str]:
    """Cheap parser for FSR's flat 'key: value' style agent_config.yml."""
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].rstrip()
        if not line or ":" not in line:
            continue
        k, _, v = line.partition(":")
        out[k.strip()] = v.strip().strip("'").strip('"')
    return out


# ---------------------------------------------------------------------------
# Operations
# ---------------------------------------------------------------------------


def patch_encryption_key_in_installer(bin_data: bytes, enc_key: str) -> bytes:
    """Patch s_user_input="" in the bash installer .bin so it can run non-interactively."""
    pat = re.compile(rb'^s_user_input="[^"]*"', re.MULTILINE)
    new = pat.sub(f's_user_input="{enc_key}"'.encode(), bin_data, count=1)
    if new == bin_data:
        raise FSRError("Failed to patch s_user_input -- installer format changed?")
    return new


def patch_encryption_key_in_docker_installer(bin_data: bytes, enc_key: str) -> bytes:
    """Patch #enc_key# in the docker installer's embedded docker-compose YAML
    and neutralize the interactive prompt_shared_enc_key function so the
    installer can run non-interactively."""
    placeholder = b"#enc_key#"
    if placeholder not in bin_data:
        raise FSRError("Failed to find #enc_key# placeholder -- docker installer format changed?")
    new = bin_data.replace(placeholder, enc_key.encode())

    # Neutralize prompt_shared_enc_key: the function reads from /dev/tty
    # (not stdin), so piping input won't work. Since we've already patched
    # #enc_key# in the compose YAML, the function's sed at the end is a
    # no-op. Just make the function return immediately.
    prompt_func = b'prompt_shared_enc_key() {\n  enc=""'
    prompt_replacement = b'prompt_shared_enc_key() {\n  return 0\n  enc=""'
    if prompt_func in new:
        new = new.replace(prompt_func, prompt_replacement, 1)
    else:
        log.warning("Could not find prompt_shared_enc_key function to neutralize")

    return new


def _skip_image_download_in_installer(bin_data: bytes) -> bytes:
    """Patch the docker installer to skip the curl download + docker load
    steps when the agent image is already loaded (pre-baked in the LXC image).
    The installer still creates the compose YAML, starts the container, etc.

    Only call this when :func:`_prebaked_image_matches` says the installer's
    own image is loaded -- otherwise the container start fails on an image
    nobody downloaded. The curl line is matched by the image variable, not the
    full URL: 8.0 added ``$product_name`` to the path and the old literal
    silently stopped matching."""
    text = bin_data.decode(errors="replace")
    text = re.sub(
        r"^(\s*)curl [^\n]*\$f_fortisoar_agent_docker_image[^\n]*$",
        r'\1echo "SKIP: agent image pre-baked -- skipping download"',
        text, flags=re.M)
    text = text.replace(
        "docker load --input ./$f_fortisoar_agent_docker_image",
        'echo "SKIP: agent image already loaded"')
    text = text.replace(
        "rm -f ./$f_fortisoar_agent_docker_image",
        "true")
    return text.encode()


def _installer_var(bin_data: bytes, name: str) -> Optional[str]:
    """Value of a ``name="..."`` assignment in the (filled-in) installer."""
    m = re.search(rb'^\s*' + re.escape(name.encode()) + rb'="([^"\n]*)"',
                  bin_data, re.M)
    return m.group(1).decode() if m else None


def _prebaked_image_matches(loaded_images: str, bin_data: bytes) -> bool:
    """True when ``docker images`` already lists the exact image this
    installer would download (``fortisoar_agent_docker:<product_version>``).

    The fortisoar-agent device pre-loads ONE image (7.6.5). Skipping the
    download for any other hub version left the installer starting a
    container from an image that was never pulled ("pull access denied").
    No match means: run SOAR's installer as shipped and let it download."""
    version = _installer_var(bin_data, "product_version")
    if not version or version.startswith("@"):
        return False
    return f"fortisoar_agent_docker:{version}" in loaded_images.split()


def is_docker_installer(bin_data: bytes) -> bool:
    """Detect whether the installer blob is a docker installer (bash script with
    docker-compose YAML) vs a traditional bash self-extracting .bin."""
    return b"#enc_key#" in bin_data and b"__PAYLOAD_STARTS_AFTER_THIS__" not in bin_data


def extract_install_artifacts(bin_data: bytes) -> dict:
    """Extract ca_cert / client_cert / client_key PEM blobs and connectors JSON
    from the installer .bin.

    Handles two formats:
    - **Bash installer**: embeds certs as single-quoted bash heredocs
      (``ca_cert='-----BEGIN CERTIFICATE-----\\n...'``)
    - **Docker installer**: embeds certs as YAML ``content: |`` blocks
      under ``configs:`` in the docker-compose YAML
    """
    if is_docker_installer(bin_data):
        return _extract_docker_artifacts(bin_data)
    return _extract_bash_artifacts(bin_data)


def _extract_bash_artifacts(bin_data: bytes) -> dict:
    """Extract from bash installer (heredoc format)."""
    head = bin_data.split(b"\n__PAYLOAD_STARTS_AFTER_THIS__\n", 1)[0]
    text = head.decode("utf-8", errors="replace")
    out = {}
    for var in ("ca_cert", "client_cert", "client_key"):
        m = re.search(rf"^\s*{var}='([^']+)'\s*$", text, re.MULTILINE)
        if not m:
            raise FSRError(
                f"Failed to extract {var!r} from bash installer -- format changed?")
        out[var] = m.group(1).strip() + "\n"
    m = re.search(
        r"connectors=\$\(\s*\n?\s*cat <<EOF\s*\n(.*?)\nEOF",
        text, re.DOTALL)
    if not m:
        raise FSRError("Failed to extract 'connectors' JSON from bash installer -- format changed?")
    out["connectors"] = m.group(1).strip() + "\n"
    return out


def _extract_docker_artifacts(bin_data: bytes) -> dict:
    """Extract from docker installer (YAML content blocks).

    The docker installer embeds certs as YAML ``content: |`` blocks:
    ::
        configs:
          ca_cert:
            content : |
              -----BEGIN CERTIFICATE-----
              ...
              -----END CERTIFICATE-----
          client_cert:
            content : |
              ""
          client_key:
            content : |
              ""
          connectors:
            content : >-
              [{"name":"cyops_utilities",...}]
    """
    text = bin_data.decode("utf-8", errors="replace")
    out = {}
    for var in ("ca_cert", "client_cert", "client_key"):
        pattern = rf"^\s*{var}:\s*\n\s*content\s*:\s*\|\s*\n((?:\s{{2,}}.*\n?)+)"
        m = re.search(pattern, text, re.MULTILINE)
        if not m:
            raise FSRError(
                f"Failed to extract {var!r} from docker installer -- format changed?")
        raw = m.group(1)
        stripped = "\n".join(line.strip() for line in raw.splitlines() if line.strip())
        out[var] = stripped + "\n" if stripped else ""
    # connectors uses content : >- (folded, no trailing newline)
    m = re.search(r"^\s*connectors:\s*\n\s*content\s*:\s*>-?\s*\n\s+(.*)", text, re.MULTILINE)
    if not m:
        raise FSRError("Failed to extract 'connectors' JSON from docker installer -- format changed?")
    out["connectors"] = m.group(1).strip() + "\n"
    return out


REQUIRED_CONNECTORS = ("cyops_utilities", "fortigate-firewall", "code-snippet")
# Short (RPM-style) names, as older connectors.json files carry them -> the
# hub catalog's connector name.
CONNECTOR_ALIASES = {"fortigate": "fortigate-firewall", "code_snippet": "code-snippet"}
DEFAULT_CONNECTOR_VERSION = "latest"
BRIDGE_CONNECTOR = "fsr-agent-communication-bridge"


_NUMERIC_VERSION = re.compile(r"^\d+(\.\d+)*$")


def require_concrete_versions(connectors: list, where: str) -> list:
    """Refuse to send a connector list with a version that isn't a real number.

    FortiSOC registers every entry it is sent as-is. A version such as "latest"
    becomes a record stuck at "in-progress" that can't be uninstalled while the
    agent is down, and on the main box it makes every later connector import fail
    ("invalid literal for int() with base 10: 'latest'"). normalize_connectors()
    resolves versions; this is the last check before anything is sent."""
    bad = [f"{c.get('name')}:{c.get('version')!r}" for c in connectors or []
           if c.get("name") != BRIDGE_CONNECTOR
           and not _NUMERIC_VERSION.match(str(c.get("version") or ""))]
    if bad:
        raise ConfigError(f"{where}: refusing connector(s) without a concrete catalog "
                          f"version: {', '.join(bad)} (resolve them with normalize_connectors)")
    return connectors


def _ensure_required(connectors: list) -> list:
    """Guarantee REQUIRED_CONNECTORS are present; preserve existing version if any."""
    have = {CONNECTOR_ALIASES.get(c.get("name"), c.get("name")) for c in connectors}
    for name in REQUIRED_CONNECTORS:
        if name not in have:
            log.info("Required connector %r missing from list -- adding (version=%s)",
                     name, DEFAULT_CONNECTOR_VERSION)
            connectors.append({"name": name, "version": DEFAULT_CONNECTOR_VERSION,
                               "rpm_full_name": "", "rpm_installed": False})
    return connectors


def resolve_connectors(vm: AgentVM, explicit: Optional[str]) -> list:
    """Resolve the connectors list to send to /api/integration/agent-installer.

    Precedence:
      1. --connectors NAME[:VERSION][,NAME[:VERSION]...] CLI override
      2. Existing /opt/cyops/configs/integrations/agent/connectors.json on VM
         (preserves what was previously installed across a repoint -- without
         this, the new agent record on FSoC has zero registered connectors
         and the agent's Python code raises ModuleNotFoundError trying to
         import e.g. connectors.cyops_utilities).
      3. [] (FSoC default behavior, only the bridge gets pulled in)

    REQUIRED_CONNECTORS are added regardless of source so a repoint always
    ships cyops_utilities (the agent's playbook execution path imports it).
    """
    if explicit:
        out = []
        for item in (s.strip() for s in explicit.split(",")):
            if not item:
                continue
            if ":" in item:
                name, version = item.split(":", 1)
            else:
                name, version = item, DEFAULT_CONNECTOR_VERSION
            out.append({"name": name, "version": version,
                        "rpm_full_name": "", "rpm_installed": False})
        out = _ensure_required(out)
        log.info("Using explicit connector list (%d): %s",
                 len(out), ", ".join(c["name"] for c in out))
        return out

    rc, raw, _ = vm.run(
        "cat /opt/cyops/configs/integrations/agent/connectors.json 2>/dev/null || true",
        sudo=True, check=False, timeout=10)
    raw = raw.strip()
    if raw:
        try:
            existing = json.loads(raw)
            if isinstance(existing, list) and existing:
                existing = _ensure_required(existing)
                names = [c.get("name", "?") for c in existing]
                log.info("Auto-detected %d connector(s) from VM connectors.json: %s",
                         len(existing), ", ".join(names))
                return existing
        except json.JSONDecodeError:
            log.warning("connectors.json on VM is not valid JSON; ignoring")
    log.info("No prior connectors.json on VM -- using REQUIRED_CONNECTORS only")
    return _ensure_required([])


def _catalog_versions(fsr: "FSRClient", name: str) -> list[str]:
    """Versions of ``name`` in the FSoC catalog, newest first ([] if absent).
    FortiSOC hides system connectors such as cyops_utilities here; on-prem
    FortiSOAR lists them."""
    resp = fsr._req("GET", f"/api/integration/connectors/?name={name}&format=json",
                    expect=(200,))
    rows = resp.get("data", []) if isinstance(resp, dict) else []
    return newest_first(r.get("version") for r in rows)


def newest_first(versions) -> list[str]:
    """Real version numbers only, highest first. The catalog's own order isn't
    guaranteed, and it can carry a leftover "latest" record; picking that as
    "the newest" would send it straight back to FortiSOC."""
    real = {str(v) for v in versions if v and _NUMERIC_VERSION.match(str(v))}
    return sorted(real, key=lambda v: tuple(int(p) for p in v.split(".")), reverse=True)


def normalize_connectors(fsr: "FSRClient", connectors: list) -> list:
    """Rewrite the installer's connector list in the catalog's own terms.

    The installer registers every entry with FSoC as given, so a short name
    ("fortigate") or "latest" becomes a record stuck at "in-progress" that
    never installs. Each entry gets its catalog name and a concrete catalog
    version; entries the catalog doesn't list are dropped (cyops_utilities on
    FortiSOC -- _ensure_cyops_utilities installs it). The bridge is passed
    through untouched: the installer handles it itself."""
    out, seen = [], set()
    for c in connectors:
        name = CONNECTOR_ALIASES.get(c.get("name"), c.get("name"))
        if not name or name in seen:
            continue
        seen.add(name)
        if name == BRIDGE_CONNECTOR:
            out.append({**c, "name": name})
            continue
        versions = _catalog_versions(fsr, name)
        if not versions:
            log.info("%s is not in %s's connector catalog -- not sent to the installer",
                     name, fsr.host)
            continue
        version = c.get("version") or DEFAULT_CONNECTOR_VERSION
        if version not in versions:
            if version != DEFAULT_CONNECTOR_VERSION:
                log.info("%s v%s is not in the catalog -- using v%s", name, version, versions[0])
            version = versions[0]
        out.append({"name": name, "version": version,
                    "rpm_full_name": "", "rpm_installed": False})
    log.info("Connectors for the installer: %s",
             ", ".join(f"{c['name']}:{c['version']}" for c in out) or "(none)")
    return out


def list_catalog_connectors(fsr: "FSRClient") -> list[dict]:
    """Connectors installed on the FSoC master -- the only ones the agent
    installer can bundle. The default page size is 30; page_size lifts it.

    Checked end to end: an agent gets its connector packages from the main box.
    A connector Content Hub offers but the main box hasn't installed, or a newer
    version than the main box has, is never installed on the agent and leaves a
    record stuck at "in-progress". Install it on the main box first."""
    resp = fsr._req("GET", "/api/integration/connectors/?format=json&page_size=1000",
                    expect=(200,))
    rows = resp.get("data", []) if isinstance(resp, dict) else []
    return sorted(
        ({"name": r["name"], "version": r.get("version") or "",
          "label": r.get("label") or r["name"], "system": bool(r.get("system"))}
         for r in rows if r.get("name")),
        key=lambda c: c["label"].lower())


def validate_connectors(explicit: str, catalog: list[dict]) -> str:
    """Check a NAME[:VERSION][,...] list against the FSoC catalog and return it
    normalized to catalog names with the catalog version filled in. Short
    names ("fortigate") are accepted. A REQUIRED_CONNECTORS entry the catalog
    doesn't list passes through (cyops_utilities on FortiSOC --
    _ensure_cyops_utilities installs it). Raises ConfigError naming every bad
    entry."""
    versions = {c["name"]: c["version"] for c in catalog}
    out, bad = [], []
    for item in (s.strip() for s in explicit.split(",")):
        if not item:
            continue
        name, _, version = item.partition(":")
        name = CONNECTOR_ALIASES.get(name, name)
        if name in REQUIRED_CONNECTORS and name not in versions:
            out.append(f"{name}:{version}" if version else name)
        elif name not in versions:
            bad.append(f"{name!r} is not installed on the FortiSOC")
        elif version and version not in (versions[name], DEFAULT_CONNECTOR_VERSION):
            bad.append(f"{name!r} version {version} not available "
                       f"(FortiSOC has {versions[name]})")
        else:
            out.append(f"{name}:{versions[name]}")
    if bad:
        raise ConfigError("Invalid --connectors: " + "; ".join(bad))
    return ",".join(out)


def agent_name_owners(fsr: "FSRClient", name: str,
                      owned: set[str]) -> tuple[list[dict], list[dict]]:
    """Split FSoC's records named ``name`` into (theirs, mine): ``mine`` are
    records this box created (``owned`` ledger). Names are unique on FSoC --
    the create handler rejects a duplicate ("Agent Name: <name> already
    exists, use different Agent Name"), though the schema doesn't show it."""
    same = [a for a in fsr.list_agents() if a.get("name") == name]
    return ([a for a in same if a["uuid"] not in owned],
            [a for a in same if a["uuid"] in owned])


def _destroy_docker_agent(vm, dc: str) -> None:
    """Stop + remove a docker agent container and its named volumes."""
    vm.run(f"docker stop {dc} 2>/dev/null; docker rm {dc} 2>/dev/null",
           sudo=True, check=False, timeout=30)
    for vol in ("connectors", "database", "flags", "log"):
        prefix = f"fabric_{dc.replace('_agent', '')}_agent_{vol}"
        vm.run(f"docker volume rm {prefix} 2>/dev/null; "
               f"docker volume rm agent_{dc.replace('_agent','')}_{dc}_{vol} 2>/dev/null",
               sudo=True, check=False, timeout=10)


# Last-resort connector RPM repo. The installer's own package host
# ($product_yum_server) is tried first; FortiSOC's (fsr-os.secops-content.
# forticloud.com) carried no connectors/x86_64/ when last checked, so on
# FortiSOC this is where the RPM actually comes from.
CONNECTOR_RPM_REPO = "https://repo.fortisoar.fortinet.com/connectors/x86_64/"
_CYOPS_UTIL_RPM_RE = re.compile(
    r'href="(cyops-connector-cyops_utilities-(\d+(?:\.\d+)+)-\d+\.el9\.x86_64\.rpm)"')
# A bare host[:port]. The package host comes from the installer or the
# agent's pip.conf and ends up in a root shell command, so nothing else passes.
_PKG_HOST_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})(?::\d{1,5})?")


def _vm_product_yum_server(vm: AgentVM, dx: str = "") -> str:
    """The installer's package host, read back from the agent: the installer
    points the agent's pip index-url at https://$product_yum_server/..."""
    _, out, _ = vm.run(f"{dx}cat /opt/cyops-integrations/.env/pip.conf",
                       sudo=True, check=False, timeout=10)
    m = re.search(r"index-url\s*=\s*https?://([^/\s]+)", out)
    return m.group(1) if m and _PKG_HOST_RE.fullmatch(m.group(1)) else ""


def _connector_rpm_repos(yum_server: str) -> list[str]:
    """Connector RPM repos in the order to try them: the installer's
    $product_yum_server first, then the public repo."""
    repos = []
    if yum_server and _PKG_HOST_RE.fullmatch(yum_server):
        repos.append(f"https://{yum_server}/connectors/x86_64/")
    elif yum_server:
        log.warning("Ignoring package host %r: not a plain host[:port]", yum_server)
    return repos + [r for r in (CONNECTOR_RPM_REPO,) if r not in repos]


def _find_cyops_utilities_rpm(vm: AgentVM, repos: list[str]) -> tuple[str, tuple, str]:
    """(repo, version tuple, rpm file) for the newest el9 cyops_utilities
    RPM, from the first repo whose listing has one."""
    for repo in repos:
        _, listing, _ = vm.run(f"curl -fs {curl_tls_flag()}--max-time 60 {_sh_quote(repo)}",
                               sudo=True, check=False, timeout=75)
        found = sorted((tuple(int(p) for p in m.group(2).split(".")), m.group(1))
                       for m in _CYOPS_UTIL_RPM_RE.finditer(listing))
        if found:
            return (repo, *found[-1])
        log.info("No cyops_utilities RPM listed at %s", repo)
    raise AgentVMError("No el9 cyops_utilities RPM found in " + ", ".join(repos))


def _stage_dir(vm) -> str:
    """A fresh 0700 directory on the VM for installers and key material.
    Callers remove it with _drop_stage. Predictable /tmp names are never used:
    a local user could pre-create them and read or replace what root writes."""
    _, out, _ = vm.run('d=$(mktemp -d /tmp/fsoc-prov.XXXXXXXX) && chmod 700 "$d" && echo "$d"',
                       sudo=True, timeout=15)
    d = (out.strip().splitlines() or [""])[-1]
    if not re.fullmatch(r"/tmp/fsoc-prov\.[A-Za-z0-9]{6,}", d):
        raise AgentVMError(f"unexpected staging directory from the VM: {d[:80]!r}")
    return d


def _drop_stage(vm, stage: str) -> None:
    vm.run(f"rm -rf {_sh_quote(stage)}", sudo=True, check=False, timeout=15)


def _ensure_cyops_utilities(vm: AgentVM, fsr: "FSRClient", agent_id: str,
                            docker_container: str = None,
                            yum_server: str = "") -> None:
    """Guarantee `cyops_utilities` is installed under the agent.

    cyops_utilities is required for any playbook that uses Create/Update/Fetch
    Record steps -- without it the agent throws `ModuleNotFoundError:
    connectors.cyops_utilities` on app start.

    Recipe (proven on the lab):
      1. If the FSoC catalog lists cyops_utilities (on-prem FortiSOAR does,
         FortiSOC hides it), push it through the hub like any connector.
      2. Otherwise find the newest el9 RPM: the installer's package host
         ($product_yum_server, ``yum_server`` or read off the agent) first,
         then the public connector repo.
      3. Download + `rpm -ivh --nodeps` (deps are master-side RPMs we lack).
         The RPM only lays down a .tgz under /opt/cyops-connector-<name>/.
      4. Extract that .tgz, rename to `<name>_<ver_underscore>/`, chown,
         symlink at /opt/cyops-integrations/integrations/connectors/<name>.

    Idempotent: if the symlink already resolves to a valid dir with the
    expected `info.json`, skip.
    """
    cs_dir = "/opt/cyops/configs/integrations/connectors"
    link = "/opt/cyops-integrations/integrations/connectors/cyops_utilities"
    # For Docker: run commands inside the container via docker exec
    dx = f"docker exec {docker_container} " if docker_container else ""
    # Idempotency check
    rc, _, _ = vm.run(
        f"{dx}bash -c 'test -L {link} && test -f $(readlink {link})/info.json'",
        sudo=True, check=False, timeout=5)
    if rc == 0:
        log.info("cyops_utilities already present on agent (skip install)")
        return

    versions = _catalog_versions(fsr, "cyops_utilities")
    if versions:
        log.info("Installing cyops_utilities v%s through %s", versions[0], fsr.host)
        _install_connectors_via_hub(fsr, agent_id,
                                    [{"name": "cyops_utilities", "version": versions[0]}])
        return

    repos = _connector_rpm_repos(yum_server or _vm_product_yum_server(vm, dx))
    log.info("cyops_utilities is not in %s's catalog -- installing its RPM", fsr.host)
    repo, latest_ver_tuple, latest_rpm = _find_cyops_utilities_rpm(vm, repos)
    latest_ver_underscore = "_".join(str(p) for p in latest_ver_tuple)
    target = f"{cs_dir}/cyops_utilities_{latest_ver_underscore}"
    log.info("Latest cyops_utilities RPM: %s%s  → %s", repo, latest_rpm, target)

    # Step 3: download + rpm -ivh --nodeps (RPM deps are master-side).
    # The RPM and the extraction happen in a private 0700 directory on the VM.
    # For Docker, the rpm lands on the host and the .tgz is copied into the
    # container.
    stage = _stage_dir(vm)
    try:
        vm.run(
            f"curl -fs {curl_tls_flag()}--max-time 120 -o {stage}/util.rpm "
            f"{_sh_quote(repo + latest_rpm)} && "
            f"rpm -Uvh --replacepkgs --nodeps {stage}/util.rpm",
            sudo=True, timeout=180)
        if docker_container:
            vm.run(
                f"docker cp /opt/cyops-connector-cyops_utilities/cyops_utilities.tgz "
                f"{docker_container}:/tmp/cyops_utilities.tgz",
                sudo=True, timeout=180)
    finally:
        _drop_stage(vm, stage)

    # Step 4: extract the inner .tgz, rename with version suffix, symlink.
    # mkdir -p the target dir -- fresh Docker volumes may not have it yet.
    if docker_container:
        vm.run(
            f"{dx}bash -c 'set -e; "
            f"rm -rf /tmp/conn-extract && mkdir -p /tmp/conn-extract && "
            f"mkdir -p {cs_dir} && "
            f"tar -C /tmp/conn-extract -xzf /tmp/cyops_utilities.tgz && "
            f"rm -rf {target} && "
            f"mv /tmp/conn-extract/cyops_utilities {target} && "
            f"chown -R fortisoar:fortisoar {target} && "
            f"mkdir -p $(dirname {link}) && "
            f"ln -sfn {target} {link} && "
            f"chown -h fortisoar:fortisoar {link} && "
            f"rm -rf /tmp/conn-extract /tmp/cyops_utilities.tgz'",
            sudo=True, timeout=60)
    else:
        stage = _stage_dir(vm)
        try:
            vm.run(
                "set -e; "
                f"rm -rf {stage}/extract && mkdir -p {stage}/extract && "
                f"mkdir -p {cs_dir} && "
                f"tar -C {stage}/extract -xzf /opt/cyops-connector-cyops_utilities/cyops_utilities.tgz && "
                f"rm -rf {target} && "
                f"mv {stage}/extract/cyops_utilities {target} && "
                f"chown -R fortisoar:fortisoar {target} && "
                f"ln -sfn {target} {link} && "
                f"chown -h fortisoar:fortisoar {link}",
                sudo=True, timeout=60)
        finally:
            _drop_stage(vm, stage)

    rc, target_dir, _ = vm.run(f"{dx}readlink {link}", sudo=True, timeout=5)
    log.info("cyops_utilities installed at %s", target_dir.strip())

    # Nothing to register: FSoC only accepts (name, version) pairs from its
    # own catalog, and this branch runs because cyops_utilities isn't in it.
    log.info("cyops_utilities is on disk; %s doesn't list it, so the UI won't "
             "show it under this agent", fsr.host)


# The bash installer runs `yum clean all` then installs postgresql16, so every
# run re-downloads all repo metadata from whatever mirror Rocky's mirrorlist
# hands out. dnf's stock minrate (1000 bytes/s) lets a crawling mirror win: one
# lab session spent ~4 min pulling AppStream metadata at 121 kB/s after a stale
# mirror 404'd. Below minrate for `timeout` seconds, dnf drops to the next one.
#
# Scoped so it can never fail an install that stock dnf would finish:
#  - only the mirrorlist repos get the options; the single-host FortiSOAR repos
#    have no next mirror to fall back to, so they keep stock dnf behaviour;
#  - the options are only kept if a trial makecache of those repos succeeds;
#  - the original .repo files are restored after the installer either way.
DNF_MIRROR_REPOS = ("baseos", "appstream")
DNF_MIRROR_OPTS = {"minrate": "500k", "timeout": "15"}
DNF_REPO_BACKUP_DIR = "/var/lib/lab-provision/yum.repos.d.orig"
_DNF_RESTORE_SH = (f"if [ -d {DNF_REPO_BACKUP_DIR} ]; then "
                   f"cp -p {DNF_REPO_BACKUP_DIR}/*.repo /etc/yum.repos.d/ 2>/dev/null; "
                   f"rm -rf {DNF_REPO_BACKUP_DIR}; fi;")


def _harden_dnf_mirrors(vm: AgentVM) -> None:
    """Apply DNF_MIRROR_OPTS to DNF_MIRROR_REPOS for the installer run.

    Any failure (no such repos, edit, trial makecache, timeout) restores the
    original .repo files and logs a warning, leaving stock dnf behaviour."""
    bak = DNF_REPO_BACKUP_DIR
    ids = "|".join(DNF_MIRROR_REPOS)
    opts = "\\n".join(f"{k}={v}" for k, v in DNF_MIRROR_OPTS.items())
    seds = " ".join(f"-e '/^\\[{r}\\]$/a {opts}'" for r in DNF_MIRROR_REPOS)
    rc, out, err = vm.run(
        f"{_DNF_RESTORE_SH} "  # a run that died mid-install left edits behind
        f"files=$(grep -lE '^\\[({ids})\\]$' /etc/yum.repos.d/*.repo) && "
        f"mkdir -p {bak} && cp -p $files {bak}/ && sed -i {seds} $files && echo $files",
        sudo=True, check=False, timeout=10)
    if rc != 0:
        log.warning("Could not set dnf mirror options (%s) -- using stock dnf",
                    (err or out).strip() or "no baseos/appstream repo")
        _restore_dnf_repos(vm)
        return
    # Trial run of exactly the repos that got the options. Shell-side `timeout`
    # so a hang comes back as rc=124 instead of raising.
    repos = " ".join(f"--repo {r}" for r in DNF_MIRROR_REPOS)
    rc, out2, err = vm.run(f"timeout 300 dnf -q makecache --refresh {repos}",
                           sudo=True, check=False, timeout=330)
    if rc != 0:
        log.warning("dnf makecache failed with %s (rc=%d: %s) -- using stock dnf",
                    DNF_MIRROR_OPTS, rc, (err or out2).strip()[-300:])
        _restore_dnf_repos(vm)
        return
    log.info("dnf: %s on %s in %s for the installer run (skip slow mirrors)",
             " ".join(f"{k}={v}" for k, v in DNF_MIRROR_OPTS.items()),
             ",".join(DNF_MIRROR_REPOS), out.strip())


def _restore_dnf_repos(vm: AgentVM) -> None:
    """Put back the .repo files saved by _harden_dnf_mirrors (no-op if none)."""
    vm.run(f"{_DNF_RESTORE_SH} true", sudo=True, check=False, timeout=10)


def patch_postgres_guard_in_installer(bin_data: bytes) -> bytes:
    """Fix a real bug in FortiSOC's bash installer: install_configure_postgres
    skips initdb + db bootstrap when postgresql16-server RPM is already
    present, even if the data dir is empty. Result: a half-installed prior
    attempt (or pre-baked image with the RPM but no initdb) leaves PG dead and
    the agent service crashlooping. Rewrite the guard to gate on data-dir
    emptiness instead of RPM presence."""
    old = b'if ! rpm -qa | grep -q postgresql$pg_version-server; then'
    new_line = b'if [ ! -s /var/lib/pgsql/$pg_version/data/PG_VERSION ]; then'
    if old not in bin_data:
        log.debug("postgres guard pattern not present (installer format change?) -- skipping patch")
        return bin_data
    return bin_data.replace(old, new_line, 1)


def install_fresh(vm: AgentVM, fsr: FSRClient, agent_uuid: str, agent_id: str,
                  enc_key: str, sme_host: str,
                  connectors: Optional[list] = None,
                  agent_name: str = "",
                  download_image: bool = False) -> None:
    """Run the installer on a clean VM (bash or docker).

    Docker: a pre-baked image matching the master's version is always used
    (download skipped). Without one, ``download_image`` lets the installer
    fetch it from the master's package server ($product_yum_server, e.g.
    fsr-os.secops-content.forticloud.com for FortiSOC); otherwise
    DockerImageMissing is raised before anything runs."""
    log.info("Downloading installer for agent %s (connectors=%d)",
             agent_id, len(connectors or []))
    bin_data = fsr.download_installer(agent_id, connectors=connectors)

    docker = is_docker_installer(bin_data)
    if docker:
        log.info("Detected docker installer format")
        bin_patched = patch_encryption_key_in_docker_installer(bin_data, enc_key)
        # Skip the installer's image download only when the exact
        # fortisoar_agent_docker:<product_version> is already loaded (the
        # device pre-bakes one version via setup.d/20-load-agent-image). A
        # skip without that image leaves compose pulling the tag from Docker
        # Hub ("pull access denied").
        _, loaded, _ = vm.run("docker images --format '{{.Repository}}:{{.Tag}}'",
                              sudo=True, check=False, timeout=30)
        want = _installer_var(bin_data, "product_version")
        if _prebaked_image_matches(loaded, bin_data):
            log.info("fortisoar_agent_docker:%s already loaded -- skipping download", want)
            bin_patched = _skip_image_download_in_installer(bin_patched)
        elif download_image:
            log.info("fortisoar_agent_docker:%s not loaded -- the installer will "
                     "download it from %s", want,
                     _installer_var(bin_data, "product_yum_server"))
        else:
            raise DockerImageMissing(f"fortisoar_agent_docker:{want} is not loaded on the VM")
    else:
        log.info("Detected bash installer format")
        bin_patched = patch_encryption_key_in_installer(bin_data, enc_key)
        bin_patched = patch_postgres_guard_in_installer(bin_patched)
    log.info("Patched encryption key into installer (%d bytes)", len(bin_patched))

    log.info("Configure /etc/hosts on VM for SME hostname %s", sme_host)
    _pin_sme_host(vm, sme_host, fsr.ip)

    if not docker:
        _harden_dnf_mirrors(vm)

    stage = _stage_dir(vm)
    installer_path = f"{stage}/installer.sh" if docker else f"{stage}/installer.bin"
    log.info("Writing the installer to a private staging directory and running it (%s)",
             "docker compose" if docker else "5-10 min")
    try:
        vm.upload(bin_patched, installer_path, mode=0o600, sudo=True)
        rc, out, err = vm.run(
            f"bash {_sh_quote(installer_path)} 2>&1 | tail -30", sudo=True, check=False,
            timeout=1200)
    finally:
        if not docker:
            _restore_dnf_repos(vm)
        _drop_stage(vm, stage)
    log.debug("installer last 30 lines:\n%s", out)

    success_markers = (
        "Agent Deployed Successfully",
        "Successfully started the FortiSOAR agent container",
    )
    extra_hosts_error = "extra_hosts must be a mapping" in out

    if extra_hosts_error and docker:
        log.warning("Docker compose extra_hosts format error -- fixing and restarting")
        compose_file = f"/root/docker-compose-{agent_name}.yaml" if agent_name else None
        if not compose_file:
            rc, cf, _ = vm.run("ls /root/docker-compose-*.yaml 2>/dev/null | head -1",
                              check=False, timeout=5)
            compose_file = cf.strip()
        if compose_file:
            _fix_docker_extra_hosts(vm, compose_file)
            vm.run(f"cd /root && docker compose -f {os.path.basename(compose_file)} up -d 2>&1 | tail -10",
                   sudo=True, check=False, timeout=120)
            time.sleep(5)

    if not any(m in out for m in success_markers) and not extra_hosts_error:
        raise (DockerInstallFailed if docker else AgentVMError)(
            f"Installer did not report success. rc={rc}. Last output:\n{out[-2000:]}")
    log.info("Agent installer completed successfully")

    docker_container = f"{agent_name}_agent" if (docker and agent_name) else None

    if not docker:
        _ensure_postgres_initialized(vm)
        _finalize_bash_secret_keys(vm, fsr)
    else:
        _init_docker_agent(vm, docker_container, fsr)
        _sync_encryption_key(vm, enc_key, docker_container=docker_container)
        vm.run(f"docker exec {docker_container} systemctl restart cyops-integrations-agent",
               sudo=True, check=False, timeout=30)
        log.info("Docker: agent service restarted after enc-key sync")
    try:
        _ensure_cyops_utilities(vm, fsr, agent_id, docker_container=docker_container,
                                yum_server=_installer_var(bin_data, "product_yum_server"))
    except Exception as e:
        log.warning("cyops_utilities install failed (will retry next provision): %s", e)

    # Same fail-fast probe as repoint -- catches TLS/mTLS issues without waiting
    # out the 180s 'Remote Node Connected' poll.
    problem = diagnose_agent_amqp(vm, sme_host,
                                 docker_container=docker_container)
    if problem:
        msg, permanent = problem
        raise AgentVMError(f"post-install AMQP failure: {msg}", permanent=permanent)

    # Install connectors via hub API (both bash and docker). cyops_utilities
    # was handled by _ensure_cyops_utilities above; fortigate and the other
    # connectors still need hub-side registration. For docker, none of the
    # connectors were installed by the pre-baked image except what was baked
    # in at image build time.
    hub_connectors = [c for c in (connectors or [])
                      if c["name"] not in (BRIDGE_CONNECTOR, "cyops_utilities")]
    if hub_connectors:
        log.info("Installing %d connectors via hub API", len(hub_connectors))
        _install_connectors_via_hub(fsr, agent_id, hub_connectors)


def _finalize_bash_secret_keys(vm, fsr) -> None:
    """Fresh bash install: db_config.yml, then write_secret_key, then restart.

    The bash installer never writes db_config.yml. Without its
    verification_key the agent still reaches Remote Node Connected and passes
    a connector healthcheck, but every real operation fails on the agent with
    "missing integrations verification key". Same order as repoint.
    """
    _ensure_verification_key(vm, fsr)
    _run_write_secret_key(vm)
    vm.run("systemctl restart cyops-integrations-agent",
           sudo=True, check=False, timeout=60)


def _ensure_verification_key(vm, fsr, docker_container=None) -> None:
    """Create /opt/cyops/configs/database/db_config.yml on the remote node.

    The verification_key is used locally by write_secret_key to derive the
    Django SECRET_KEY -- it does NOT need to match the hub.  The hub signs
    AMQP messages with the peerwise encryptionKey (synced separately via
    _sync_encryption_key into PASSWORD_ENCRYPTION_KEY).

    Skip if db_config.yml already exists and is non-empty -- the keys were
    set during the initial install (_init_docker_agent for Docker).  Over-
    writing them breaks write_secret_key and the node goes Unreachable.
    """
    db_config_path = "/opt/cyops/configs/database/db_config.yml"
    dx = f"docker exec {docker_container} " if docker_container else ""
    rc, sz, _ = vm.run(f"{dx}bash -c 'test -s {db_config_path} && echo ok'",
                      sudo=True, check=False, timeout=5)
    if rc == 0 and "ok" in sz:
        log.debug("db_config.yml already exists on remote node (skip)")
        return

    log.info("Creating db_config.yml with verification_key on remote node")
    import secrets as _secrets
    import string as _string
    import base64 as _b64
    alphabet = _string.ascii_letters + _string.digits
    gen = lambda: "".join(_secrets.choice(alphabet) for _ in range(32))
    content = (
        "verification_key:\n"
        f"  router: {gen()}\n"
        f"  das: {gen()}\n"
        f"  integrations: {gen()}\n"
    )
    # base64 for both: `printf %s <repr>` (the old bash branch) writes the
    # repr's backslash-n escapes literally, so the YAML was one invalid line.
    # The keys travel on stdin, never in the command line (logs, process list).
    b64 = _b64.b64encode(content.encode()) + b"\n"
    write = (f"bash -c 'mkdir -p $(dirname {db_config_path}) && "
             f"base64 -d > {db_config_path}'")
    if docker_container:
        vm.run(f"docker exec -i {docker_container} {write}", sudo=True, timeout=15,
               input_data=b64)
    else:
        vm.run(write, sudo=True, timeout=10, input_data=b64)
    log.info("db_config.yml created on remote node")


def _run_write_secret_key(vm, docker_container: Optional[str] = None) -> None:
    """Run manage.py write_secret_key on the agent (generates INTEGRATIONS_SECRET_KEY).

    Must be called AFTER db_config.yml is created -- write_secret_key reads
    verification_key from db_config.yml to derive the secret key. The installer
    runs it once but before db_config.yml exists, so the key is incomplete.
    """
    log.info("Running write_secret_key on agent")
    py = "/opt/cyops-integrations/.env/bin/python3"
    manage = "/opt/cyops-integrations/integrations/manage.py"
    if docker_container:
        vm.run(
            f"docker exec {docker_container} {py} {manage} write_secret_key 2>&1 | tail -5",
            sudo=True, check=False, timeout=30)
    else:
        vm.run(f"{py} {manage} write_secret_key 2>&1 | tail -5",
               sudo=True, check=False, timeout=30)
    log.info("write_secret_key completed")


def _fix_docker_extra_hosts(vm, compose_file: str) -> None:
    """Fix the docker compose extra_hosts format from list to mapping.

    The 8.0.0 installer generates list-style extra_hosts entries:
        extra_hosts:
          - "soar=203.0.113.10"
    Docker compose v2 on some systems requires mapping format:
        extra_hosts:
          soar: 203.0.113.10
    Also deduplicates entries (the installer often has duplicate soar entries).
    """
    log.info("Fixing extra_hosts format in %s", compose_file)
    vm.run(
        f"python3 -c \""
        f"lines = open('{compose_file}').read().split('\\n')\n"
        f"result = []\n"
        f"in_eh = False\n"
        f"seen = set()\n"
        f"for line in lines:\n"
        f"    s = line.strip()\n"
        f"    if s.startswith('extra_hosts:'):\n"
        f"        in_eh = True\n"
        f"        result.append(line)\n"
        f"        continue\n"
        f"    if in_eh:\n"
        f"        if s.startswith('- '):\n"
        f"            entry = s[2:].strip().strip('\\\"').strip(\"'\")\n"
        f"            if '=' in entry:\n"
        f"                host, ip = entry.split('=', 1)\n"
        f"            elif ':' in entry:\n"
        f"                host, ip = entry.split(':', 1)\n"
        f"            else:\n"
        f"                result.append(line)\n"
        f"                continue\n"
        f"            host = host.strip()\n"
        f"            if host in seen: continue\n"
        f"            seen.add(host)\n"
        f"            indent = line[:len(line) - len(line.lstrip())]\n"
        f"            result.append(f'{{indent}}{{host}}: {{ip.strip()}}')\n"
        f"        elif s.startswith('#') or s == '':\n"
        f"            result.append(line)\n"
        f"        else:\n"
        f"            in_eh = False\n"
        f"            result.append(line)\n"
        f"    else:\n"
        f"        result.append(line)\n"
        f"open('{compose_file}', 'w').write('\\n'.join(result))\n"
        f"print('Fixed extra_hosts format (deduped)')\n"
        f"\"",
        sudo=True, check=False, timeout=15)


def _ensure_postgres_initialized(vm) -> None:
    """The FortiSOC bash installer sometimes finishes 'Agent Deployed
    Successfully' without ever running `postgresql-16-setup initdb`, leaving
    /var/lib/pgsql/16/data empty and the agent service unable to connect to
    its local DB. Detect and repair."""
    rc, _, _ = vm.run("test -s /var/lib/pgsql/16/data/PG_VERSION",
                      sudo=True, check=False)
    if rc == 0:
        log.debug("PostgreSQL 16 data dir initialized")
        return
    log.warning("PostgreSQL 16 data dir empty -- running initdb (installer skipped it)")
    vm.run("/usr/pgsql-16/bin/postgresql-16-setup initdb", sudo=True, timeout=120)
    vm.run("systemctl enable --now postgresql-16", sudo=True, timeout=30)
    # Restart the agent so it picks up the now-working DB
    vm.run("systemctl restart cyops-integrations-agent", sudo=True,
           check=False, timeout=30)
    log.info("PostgreSQL 16 initialized and started; agent service restarted")


def _init_docker_agent(vm: AgentVM, container: str, fsr: "FSRClient") -> None:
    """Consolidated Docker-in-LXC post-install fix.

    Docker-in-LXC requires the vfs storage driver (overlay2 can't handle
    whiteout files inside an LXC container). The vfs driver doesn't populate
    named volumes from image content, so several things that "just work" on
    overlay2 need manual intervention:

    1. Venv: the compose file mounts a named volume at /opt/cyops/configs/
       which shadows the image's venv at .../packages/integrations_env.
       Extract it from the image and copy it into the container.
    2. pg_hba: the image's pg_hba requires md5 auth, but su - postgres has
       no password. Temporarily switch to trust, create role+DBs, then restore.
    3. Databases: cyberpgsql + connectors may not exist. Create both.
    4. Migrations: Django tables may be missing. Run manage.py migrate.
    5. db_config.yml: needed by the agent's verify_secret_key(). Create it.
    6. write_secret_key: must run AFTER db_config.yml exists.
    """
    if not container:
        return

    # Detect which agent image version is loaded (pre-baked or downloaded)
    rc, img_ver, _ = vm.run(
        "docker images --format '{{.Repository}}:{{.Tag}}' "
        "| grep '^fortisoar_agent_docker:' | head -1",
        sudo=True, check=False, timeout=10)
    image = img_ver.strip() or "fortisoar_agent_docker:8.0.0"

    # 1. Venv: check if gunicorn exists; if not, extract from image
    rc, _, _ = vm.run(
        f"docker exec {container} test -x /opt/cyops-integrations/.env/bin/gunicorn",
        sudo=True, check=False, timeout=10)
    if rc != 0:
        log.info("Docker: venv missing from volume -- extracting from image %s", image)
        vm.run(f"docker create --name tmp-venv-extract {image} /bin/true",
               sudo=True, check=False, timeout=30)
        stage = _stage_dir(vm)
        try:
            vm.run(f"docker cp tmp-venv-extract:/opt/cyops/configs/integrations/packages/integrations_env {stage}/venv",
                   sudo=True, timeout=120)
            vm.run("docker rm tmp-venv-extract", sudo=True, check=False, timeout=10)
            vm.run(f"docker exec {container} mkdir -p /opt/cyops/configs/integrations/packages/integrations_env",
                   sudo=True, timeout=10)
            vm.run(f"docker cp {stage}/venv/. {container}:/opt/cyops/configs/integrations/packages/integrations_env/",
                   sudo=True, timeout=120)
        finally:
            _drop_stage(vm, stage)
        log.info("Docker: venv populated")
    else:
        log.debug("Docker: venv already populated")

    # 2. Wait for postgres to be ready, then set pg_hba to trust for local connections
    log.info("Docker: fixing pg_hba + creating databases")
    # Wait for postgres to come up (it may still be starting after container boot)
    vm.run(
        f"docker exec {container} bash -c 'for i in $(seq 1 15); do "
        f"systemctl is-active postgresql-16 >/dev/null 2>&1 && break; sleep 2; done'",
        sudo=True, timeout=60)
    # Use pg_ctlcluster reload instead of systemctl restart (faster, no downtime)
    vm.run(
        f"docker exec {container} bash -c \""
        f"sed -i 's/md5/trust/g' /var/lib/pgsql/16/data/pg_hba.conf 2>/dev/null; "
        f"pg_ctl reload -D /var/lib/pgsql/16/data 2>/dev/null || systemctl reload postgresql-16 2>/dev/null || true"
        f"\"", sudo=True, timeout=30)

    # 3. Get pg_password from agent_config.yml
    rc, pg_pw, _ = vm.run(
        f"docker exec {container} grep '^postgres.pg_password' /opt/cyops/configs/integrations/agent/agent_config.yml 2>/dev/null | awk '{{print $2}}'",
        sudo=True, check=False, timeout=10)
    pg_pw = pg_pw.strip()
    if not pg_pw:
        log.warning("Docker: no pg_password in agent_config.yml -- using random")
        import secrets as _s
        pg_pw = _s.token_hex(16)

    # Create role + databases via a base64-encoded script (avoids nested quoting)
    import base64 as _b64
    _db_script = f"""set -e
su - postgres -c "psql -c \\"CREATE ROLE cyberpgsql WITH LOGIN PASSWORD '{pg_pw}'\\"" 2>/dev/null || true
su - postgres -c "psql -c \\"ALTER ROLE cyberpgsql WITH LOGIN PASSWORD '{pg_pw}'\\"" 2>/dev/null || true
su - postgres -c "psql -tc \\"SELECT 1 FROM pg_database WHERE datname='cyberpgsql'\\"" | grep -q 1 || su - postgres -c "psql -c \\"CREATE DATABASE cyberpgsql OWNER cyberpgsql\\""
su - postgres -c "psql -tc \\"SELECT 1 FROM pg_database WHERE datname='connectors'\\"" | grep -q 1 || su - postgres -c "psql -c \\"CREATE DATABASE connectors OWNER cyberpgsql\\""
"""
    _b64_script = _b64.b64encode(_db_script.encode()).decode()
    # `systemctl is-active` (above) is still true while postgres shuts down for a
    # restart, so the create could hit "the database system is shutting down"
    # (live: a FortiSOC tenant) -- and a warning here left an agent with no
    # database that never reached Remote Node Connected. Wait until it ACCEPTS
    # connections, retry, and fail the install if it never does.
    for attempt in range(1, 7):
        vm.run(
            f"docker exec {container} bash -c 'for i in $(seq 1 30); do "
            f"su - postgres -c \"pg_isready -q\" && break; sleep 2; done'",
            sudo=True, check=False, timeout=90)
        rc, out, err = vm.run(
            f"docker exec -i {container} bash -c 'base64 -d | bash'",
            sudo=True, check=False, timeout=30, input_data=_b64_script.encode() + b"\n")
        if rc == 0:
            break
        log.warning("Docker: DB creation attempt %d returned rc=%d: %s", attempt, rc, err[:200])
        time.sleep(5)
    else:
        raise RuntimeError(f"Docker: could not create the agent databases: {err[:200]}")
    log.info("Docker: databases created")

    # 4. Restore pg_hba to md5 and reload
    vm.run(
        f"docker exec {container} bash -c \""
        f"sed -i 's/trust/md5/g' /var/lib/pgsql/16/data/pg_hba.conf; "
        f"pg_ctl reload -D /var/lib/pgsql/16/data 2>/dev/null || systemctl reload postgresql-16 2>/dev/null || true"
        f"\"", sudo=True, timeout=30)

    # 5. Run Django migrations
    log.info("Docker: running Django migrations")
    rc, out, _ = vm.run(
        f"docker exec {container} bash -c 'cd /opt/cyops-integrations/integrations && "
        f"/opt/cyops-integrations/.env/bin/python3 manage.py migrate --noinput 2>&1 | tail -5'",
        sudo=True, check=False, timeout=120)
    if rc == 0:
        log.info("Docker: migrations applied")
    else:
        log.warning("Docker: migrate failed (rc=%d): %s", rc, out[-200:])

    # 6. Create db_config.yml with fresh verification keys
    log.info("Docker: creating db_config.yml")
    import secrets as _secrets
    import string as _string
    import base64 as _b64
    alphabet = _string.ascii_letters + _string.digits
    gen = lambda: "".join(_secrets.choice(alphabet) for _ in range(32))
    db_config_content = (
        "verification_key:\n"
        f"  router: {gen()}\n"
        f"  das: {gen()}\n"
        f"  integrations: {gen()}\n"
    )
    b64_content = _b64.b64encode(db_config_content.encode()) + b"\n"
    vm.run(
        f"docker exec -i {container} bash -c 'mkdir -p /opt/cyops/configs/database && "
        f"base64 -d > /opt/cyops/configs/database/db_config.yml'",
        sudo=True, timeout=15, input_data=b64_content)
    log.info("Docker: db_config.yml created")

    # 7. Run write_secret_key (must be AFTER db_config.yml)
    log.info("Docker: running write_secret_key")
    vm.run(
        f"docker exec {container} bash -c 'cd /opt/cyops-integrations/integrations && "
        f"/opt/cyops-integrations/.env/bin/python3 manage.py write_secret_key 2>&1 | tail -3'",
        sudo=True, check=False, timeout=30)
    log.info("Docker: write_secret_key completed")

     # 8. Restart the agent service so it picks up everything
    vm.run(f"docker exec {container} systemctl restart cyops-integrations-agent",
           sudo=True, check=False, timeout=30)
    log.info("Docker: agent service restarted")


def _sync_encryption_key(vm: AgentVM, enc_key: str,
                         docker_container: Optional[str] = None) -> None:
    """Import the agent's peerwise encryption key into the PASSWORD_ENCRYPTION_KEY
    keystore and promote it to Active Key.

    The hub encrypts connector config passwords (api_key, tokens) with this key.
    Without the import, the agent can't decrypt configs sent via AMQP and every
    connector operation fails with "Invalid secret key provided" from
    connectors/utils.so (PyNaCl crypto_box).

    For Docker agents the pre-baked image has a DIFFERENT Active Key baked in;
    the installer patches the key into the compose YAML (shared_enc_key →
    agent_shared_key) but never touches PASSWORD_ENCRYPTION_KEY. This function
    closes that gap.

    Repoint already does this inline (lines ~1826-1850); this helper lets the
    fresh-install path reuse the same logic.
    """
    if not enc_key:
        log.warning("sync_encryption_key: empty enc_key -- skipping")
        return

    py_bin = "/opt/cyops-integrations/.env/bin/python3"
    manage_pw = "/opt/cyops/scripts/manage_passwords.py"
    dx = f"docker exec {docker_container} " if docker_container else ""

    log.info("Ensure keystore exists (seed empty file if missing)")
    vm.run(
        f"{dx}mkdir -p $(dirname {AGENT_ENCKEY_PATH}) && "
        f"{dx}sh -c '[ -s {AGENT_ENCKEY_PATH} ] || printf e30= > {AGENT_ENCKEY_PATH}'",
        sudo=True, timeout=10)

    log.info("Import peerwise encryption key into keystore")
    vm.run(
        f"{dx}{py_bin} {manage_pw} --import-key {_sh_quote(enc_key)} >/dev/null",
        sudo=True, timeout=30, redact=(enc_key,))

    new_key_id = ".".join(enc_key.split(".")[:2])
    log.info("Promote key %s to active (AK) via direct keystore rewrite", new_key_id)
    if docker_container:
        vm.run(
            f"docker exec -i {docker_container} {py_bin} - <<'PYEOF'\n"
            "import ast, base64\n"
            f"new_id = {new_key_id!r}\n"
            f"path = {AGENT_ENCKEY_PATH!r}\n"
            "raw = base64.b64decode(open(path, 'rb').read()).decode()\n"
            "data = ast.literal_eval(raw)\n"
            "if new_id not in data.get('DK', {}):\n"
            "    raise SystemExit(f'ERROR: new id {new_id!r} not in DK')\n"
            "data['AK'] = { new_id: data['DK'][new_id] }\n"
            "open(path, 'wb').write(base64.b64encode(repr(data).encode()))\n"
            "print(f'AK <- {new_id}')\n"
            "PYEOF",
            sudo=True, timeout=15)
    else:
        vm.run(_promote_ak_script(new_key_id), sudo=True, timeout=15)
    log.info("Encryption key synced: AK=%s", new_key_id)


def _agent_install_state(rows, agent_id: str) -> tuple[str, Optional[dict]]:
    """Fold the hub's install-status rows for one agent into one verdict.

    The hub can keep SEVERAL rows per (connector, version, agent) -- a stale
    'in-progress' row next to the 'Completed' one (seen live on 8.0). Reading
    only the first row waited out the whole timeout on an install that had
    already finished. Any completed row wins; then any failed row; else the
    install is still pending. Returns (state, a representative row or None).
    """
    mine = [r for r in (rows or []) if r.get("agent") == agent_id]
    if not mine:
        return "pending", None

    def _done(r):
        return (r.get("status") == "Completed"
                or (r.get("remote_status") or {}).get("status") == "finished")

    def _bad(r):
        return (r.get("status") in ("Failed", "failed")
                or (r.get("remote_status") or {}).get("status") in ("failed", "error"))

    for r in mine:
        if _done(r):
            return "completed", r
    for r in mine:
        if _bad(r):
            return "failed", r
    return "pending", mine[0]


def _agent_missing_connectors(fsr: "FSRClient", agent_id: str, connectors: list) -> list:
    """The hub-installed connectors the hub no longer lists as Completed on this agent."""
    missing = []
    for conn in connectors or []:
        if conn["name"] in (BRIDGE_CONNECTOR, "cyops_utilities"):
            continue
        version = conn.get("version", "latest")
        if version == "latest":
            continue  # resolved at install time; nothing stable to check against
        try:
            rows = fsr._req("POST", f"/api/integration/connectors/agents/{conn['name']}/"
                                    f"{version}/?format=json&active=true", body={}, expect=(200,))
        except Exception:
            continue
        if isinstance(rows, dict):
            rows = rows.get("data") or rows.get("hydra:member") or []
        if _agent_install_state(rows, agent_id)[0] != "completed":
            missing.append(conn)
    return missing


def _reverify_agent_connectors(fsr: "FSRClient", agent_id: str, connectors: list,
                               settle_s: int = 30) -> None:
    """Re-check the agent's connector installs once it is connected; reinstall lost ones.

    An install the hub reported Completed can vanish afterwards: the agent
    re-publishes its connector registry on every AMQP reconnect, and one early
    reconnect (live: SSLError mid-provision on a FortiSOC tenant) dropped the
    activedirectory row -- the run said "install Completed" while config
    creation later failed with "not installed on agent".
    """
    if not connectors:
        return
    time.sleep(settle_s)
    missing = _agent_missing_connectors(fsr, agent_id, connectors)
    if not missing:
        log.info("Connector installs still registered on agent %s", agent_id)
        return
    log.warning("Hub lost %d connector install(s) on agent %s after connect: %s -- reinstalling",
                len(missing), agent_id, ", ".join(c["name"] for c in missing))
    _install_connectors_via_hub(fsr, agent_id, missing)
    still = _agent_missing_connectors(fsr, agent_id, missing)
    if still:
        log.warning("Still not registered on agent %s: %s", agent_id,
                    ", ".join(c["name"] for c in still))


def _install_connectors_via_hub(fsr: "FSRClient", agent_id: str,
                                connectors: list,
                                timeout_s: int = 120) -> None:
    """Push connectors to a remote agent via the hub API.

    Uses POST /api/integration/install-connector/ which sends the connector
    to the agent over AMQP -- the agent extracts and installs it. This is the
    supported remote-agent install path (vs the manual RPM extraction in
    _ensure_cyops_utilities which is for bash/self-agent installs).

    Each connector entry is {"name": str, "version": str}. "latest" resolves
    to the catalog's latest version.
    """
    for conn in connectors:
        name = conn["name"]
        version = conn.get("version", "latest")

        # Resolve "latest" and canonical name from the hub catalog. The
        # connectors.json uses short RPM names (e.g. "fortigate") but the
        # catalog uses the full connector name (e.g. "fortigate-firewall").
        catalog = fsr._req(
            "GET", f"/api/integration/connectors/?name={name}&format=json",
            expect=(200,))
        rows = catalog.get("data", []) if isinstance(catalog, dict) else []
        if not rows and name in CONNECTOR_ALIASES:
            alias = CONNECTOR_ALIASES[name]
            catalog = fsr._req(
                "GET", f"/api/integration/connectors/?name={alias}&format=json",
                expect=(200,))
            rows = catalog.get("data", []) if isinstance(catalog, dict) else []
            if rows:
                name = alias
        if not rows:
            log.warning("Hub catalog has no %s entry -- skipping", name)
            continue
        if version == "latest":
            found = newest_first(r.get("version") for r in rows)
            if not found:
                log.warning("Hub catalog has no numeric version of %s -- skipping", name)
                continue
            version = found[0]
            log.info("Resolved %s:latest → v%s", name, version)

        try:
            require_concrete_versions([{"name": name, "version": version}], "install-connector")
        except ConfigError as e:
            log.warning("%s -- skipping", e)
            continue
        log.info("Installing %s v%s on agent %s via hub API", name, version, agent_id)
        try:
            body = {
                "name": name,
                "label": name,
                "version": version,
                "rpm_full_name": "",
                "publisher": "Fortinet",
                "description": name,
                "agent": [agent_id],
            }
            fsr._req("POST", "/api/integration/install-connector/?format=json",
                     body=body, expect=(200, 201, 202, 204))
        except Exception as e:
            log.warning("Hub install request for %s failed: %s", name, e)
            continue

        status_path = (f"/api/integration/connectors/agents/{name}/"
                       f"{version}/?format=json&active=true")
        deadline = time.time() + timeout_s
        last_status = None
        while time.time() < deadline:
            try:
                rows = fsr._req("POST", status_path, body={}, expect=(200,))
            except Exception:
                time.sleep(3)
                continue
            state, mine = _agent_install_state(rows, agent_id)
            if not mine:
                time.sleep(3)
                continue
            last_status = mine.get("status")
            if state == "completed":
                log.info("%s v%s install Completed on agent", name, version)
                break
            if state == "failed":
                log.warning("%s v%s install failed: %s", name, version, mine)
                break
            time.sleep(3)
        else:
            log.warning("Timed out waiting for %s v%s install (last=%s)",
                        name, version, last_status)


def diagnose_agent_amqp(vm: AgentVM, sme_host: str,
                        settle_s: int = 8,
                        docker_container: Optional[str] = None) -> Optional[tuple[str, bool]]:
    """After the agent service starts, look for fail-fast AMQP / TLS / DNS
    signatures so we can raise a descriptive error instead of waiting out the
    180s 'Remote Node Connected' poll.

    Returns `(problem, is_permanent)` if a known failure is detected, else None.
    `is_permanent=False` means a transient state (service still activating,
    gunicorn worker crash-looping while a dependency like postgres warms up);
    callers should preserve the FSoC agent record on transient failures so a
    retry can recover.
    Looks at:
      • the agent's integrations.log for pika/SSL/auth tracebacks
      • TCP state to broker:5671 (many FIN-WAIT-1 = broker rejecting TLS/mTLS)
      • client-cert.pem CN vs expected user_<agentId> in agent_config.yml
      • DNS / /etc/hosts mapping for sme_host

    When ``docker_container`` is set, commands are run inside the container
    via ``docker exec`` (paths and service checks are different for docker).
    """
    time.sleep(settle_s)

    if docker_container:
        # Docker agent: run diagnostics inside the container
        _exec = f"docker exec {docker_container}"
        log_path = "/var/log/cyops/cyops-integrations/integrations.log"
        rc, tail, _ = vm.run(
            f"{_exec} sh -c 'test -f {log_path} && tail -200 {log_path}' 2>&1 || true",
            sudo=True, check=False, timeout=15)

        signatures = [
            ("AMQPConnectorStackTimeout",
             "AMQP transport timeout -- broker accepted TCP but never completed TLS. "
             "Almost always: client-cert.pem signed by wrong CA, or CN doesn't match the "
             "broker-expected vhost/user."),
            ("certificate verify failed",
             "TLS verify failed -- ca_cert.pem doesn't chain to the broker's cert."),
            ("TLSV13_ALERT_CERTIFICATE_REQUIRED",
             "Broker demands mTLS but agent did not present a client cert -- "
             "agent_config.yaml is missing clientCertFileName / clientKeyFileName, "
             "or the files don't exist on disk."),
            ("TLSV1_ALERT_UNKNOWN_CA",
             "Broker rejected agent's client cert -- signed by wrong CA. "
             "client-cert.crt is from a different cluster than this broker."),
            ("TLSV13_ALERT_BAD_CERTIFICATE",
             "Broker rejected agent's client cert -- bad/expired/wrong CN."),
            ("hostname mismatch", "TLS SNI/hostname mismatch -- agent dialing wrong name."),
            ("ACCESS_REFUSED",
             "RabbitMQ refused credentials -- rabbit user/password in agent_config.yaml "
             "doesn't match the broker's expected user for the new agentId."),
            ("NOT_ALLOWED - vhost",
             "RabbitMQ refused vhost -- vhost in agent_config.yaml doesn't match the broker."),
            ("Failed to decrypt", "Rabbit password decrypt failed -- PASSWORD_ENCRYPTION_KEY not synced."),
            ("InvalidToken", "Rabbit password decrypt failed -- PASSWORD_ENCRYPTION_KEY not synced."),
            ("Name or service not known",
             f"DNS lookup failed for {sme_host} -- extra_hosts mapping missing or wrong."),
            ("Connection refused", "Broker refused TCP -- port 5671 closed or wrong host."),
        ]
        for needle, reason in signatures:
            if needle in tail:
                match_line = next((ln for ln in tail.splitlines() if needle in ln), needle)
                permanent = "Connection refused" not in needle
                return (f"{reason}  [log: {match_line.strip()[:200]}]", permanent)

        # Check container health instead of systemctl
        rc, st, _ = vm.run(f"docker inspect -f '{{{{.State.Health.Status}}}}' {docker_container} 2>/dev/null || docker inspect -f '{{{{.State.Status}}}}' {docker_container} 2>/dev/null",
                           sudo=True, check=False, timeout=10)
        container_state = st.strip()
        if container_state not in ("healthy", "running"):
            return ((f"docker container {docker_container} is {container_state!r} -- "
                     "check 'docker logs' for details. No TLS/cert/auth signature seen; "
                     "treating as transient (likely DB warm-up race)."), False)

        return None

    # --- Bash installer path (original) ---
    time.sleep(settle_s)
    log_path = "/var/log/cyops/cyops-integrations/integrations.log"
    rc, tail, _ = vm.run(
        f"test -f {log_path} && tail -200 {log_path} || true",
        sudo=True, check=False, timeout=15)

    # Pattern → human-readable cause
    signatures = [
        ("AMQPConnectorStackTimeout",
         "AMQP transport timeout -- broker accepted TCP but never completed TLS. "
         "Almost always: client-cert.pem signed by wrong CA, or CN doesn't match the "
         "broker-expected vhost/user."),
        ("certificate verify failed",
         "TLS verify failed -- ca_cert.pem doesn't chain to the broker's cert."),
        ("TLSV13_ALERT_CERTIFICATE_REQUIRED",
         "Broker demands mTLS but agent did not present a client cert -- "
         "agent_config.yml is missing cyops.rabbitmq.clientCertFileName / clientKeyFileName, "
         "or the files don't exist on disk."),
        ("TLSV1_ALERT_UNKNOWN_CA",
         "Broker rejected agent's client cert -- signed by wrong CA. "
         "client-cert.pem is from a different cluster than this broker."),
        ("TLSV13_ALERT_BAD_CERTIFICATE",
         "Broker rejected agent's client cert -- bad/expired/wrong CN."),
        ("hostname mismatch", "TLS SNI/hostname mismatch -- agent dialing wrong name."),
        ("ACCESS_REFUSED",
         "RabbitMQ refused credentials -- rabbit user/password in agent_config.yml "
         "doesn't match the broker's expected user for the new agentId."),
        ("NOT_ALLOWED - vhost",
         "RabbitMQ refused vhost -- vhost in agent_config.yml doesn't match the broker."),
        ("Failed to decrypt", "Rabbit password decrypt failed -- PASSWORD_ENCRYPTION_KEY AK promotion didn't take."),
        ("InvalidToken", "Rabbit password decrypt failed -- PASSWORD_ENCRYPTION_KEY AK promotion didn't take."),
        ("Name or service not known",
         f"DNS lookup failed for {sme_host} -- /etc/hosts mapping missing or wrong."),
        ("Connection refused", "Broker refused TCP -- port 5671 closed or wrong host."),
    ]
    for needle, reason in signatures:
        if needle in tail:
            # grab the matching line for context
            match_line = next((ln for ln in tail.splitlines() if needle in ln), needle)
            # Connection refused to localhost:5432 means PG isn't up yet --
            # transient (the install_configure_postgres step in the bash
            # installer races with gunicorn first start; PG recovers within
            # a few seconds usually). All other signatures are permanent
            # (TLS / cert / CA / vhost / auth -- won't fix themselves).
            permanent = "Connection refused" not in needle
            return (f"{reason}  [log: {match_line.strip()[:200]}]", permanent)

    # FIN-WAIT-1 storm to 5671 → broker silently dropping (mTLS reject)
    rc, ss_out, _ = vm.run(
        "ss -tn state fin-wait-1 '( dport = :5671 )' 2>/dev/null | wc -l",
        sudo=True, check=False, timeout=10)
    try:
        fw1 = int(ss_out.strip() or "0")
    except ValueError:
        fw1 = 0
    if fw1 >= 4:
        return ((f"{fw1} FIN-WAIT-1 connections to broker:5671 -- broker is dropping the "
                 "TLS session after ClientHello. Client cert is almost certainly signed "
                 "by the wrong CA for this broker (mTLS reject)."), True)

    # Cross-check: client-cert.pem CN must match user_<agentId> in agent_config.yml
    rc, cn_out, _ = vm.run(
        f"openssl x509 -in {AGENT_CLIENT_CERT_PATH} -noout -subject 2>/dev/null",
        sudo=True, check=False, timeout=10)
    rc, cfg_user, _ = vm.run(
        f"awk -F': ' '/^cyops.rabbitmq.user:/ {{print $2}}' {AGENT_CFG_PATH}",
        sudo=True, check=False, timeout=10)
    cn = ""
    m = re.search(r"CN\s*=\s*(\S+)", cn_out)
    if m:
        cn = m.group(1).strip()
    expected = cfg_user.strip()
    if cn and expected and cn != expected:
        return ((f"client-cert.pem CN={cn!r} does not match agent_config.yml "
                 f"rabbit user={expected!r} -- repoint left a stale client cert behind."), True)

    # Service may also have crashed. "activating" / "failed" without a TLS/auth
    # signature above is typically gunicorn worker crash-loop while postgres
    # warms up -- transient. Treat as such so we don't burn the FSoC record;
    # caller can retry or report and move on.
    rc, svc, _ = vm.run("systemctl is-active cyops-integrations-agent",
                        sudo=True, check=False, timeout=10)
    svc_state = svc.strip()
    if svc_state != "active":
        return ((f"agent service is {svc_state!r} -- check journalctl -u "
                 "cyops-integrations-agent. No TLS/cert/auth signature seen; "
                 "treating as transient (likely PG/gunicorn warm-up race)."),
                False)

    return None


def repoint(vm: AgentVM, fsr: FSRClient, new_uuid: str, new_agent_id: str,
            new_enc_key: str, new_rabbit_user: str, new_rabbit_vhost: str,
            new_rabbit_password_plain: str, sme_host: str,
            rabbit_sni: str, connectors: Optional[list] = None,
            docker_container: Optional[str] = None) -> None:
    """Swap an existing agent's config to point at a different agent record.

    Pulls the new ca_cert / client-cert / client-key from the FSoC installer
    bundle for new_agent_id -- the on-disk client cert/key are tied to the
    *previous* agent record and broker (mTLS), so reusing them causes the
    broker to drop every TLS session ("Awaiting Remote Node Connection" loop).

    When ``docker_container`` is set, all commands run inside the container
    via ``docker exec``, and the compose file's ``extra_hosts`` is updated
    to point at the new hub.
    """
    is_docker = docker_container is not None
    log.info("Repoint: stop agent service, swap configs, restart (%s)",
             "docker" if is_docker else "bash")

    def _exec(cmd: str, **kw) -> tuple:
        """Run cmd in container (docker) or on host (bash)."""
        if is_docker:
            kw.setdefault('sudo', True)
            kw.setdefault('check', kw.get('check', True))
            kw.setdefault('timeout', kw.get('timeout', 30))
            return vm.run(f"docker exec {docker_container} {cmd}", **kw)
        return vm.run(cmd, **kw)

    def _upload_to(data: bytes, path: str, mode: int = 0o644) -> None:
        """Upload bytes to path (in container if docker)."""
        if is_docker:
            # Stage on the host (private dir, payload over stdin), then docker cp.
            stage = _stage_dir(vm)
            try:
                vm.upload(data, f"{stage}/payload", mode=mode, sudo=True)
                vm.run(f"docker cp {stage}/payload {docker_container}:{path}",
                       sudo=True, check=True, timeout=30)
            finally:
                _drop_stage(vm, stage)
        else:
            vm.upload(data, path, mode=mode, sudo=True)

    log.info("Download installer for new agent %s (connectors=%d) to extract fresh CA + client cert/key",
             new_agent_id, len(connectors or []))
    bin_data = fsr.download_installer(new_agent_id, connectors=connectors)
    artifacts = extract_install_artifacts(bin_data)
    new_ca_pem = artifacts["ca_cert"]
    new_client_cert_pem = artifacts["client_cert"]
    new_client_key_pem = artifacts["client_key"]
    new_connectors_json = artifacts["connectors"]

    if not is_docker:
        log.info("Backup current agent_config.yml / ca_cert.pem / client-cert.pem / client-key.pem / PASSWORD_ENCRYPTION_KEY")
        ts = int(time.time())
        vm.run(f"mkdir -p {AGENT_BACKUP_DIR}", sudo=True)
        backup_pairs = [
            (AGENT_CFG_PATH, f"{AGENT_BACKUP_DIR}/agent_config.yml.{ts}"),
            (AGENT_CA_PATH, f"{AGENT_BACKUP_DIR}/ca_cert.pem.{ts}"),
            (AGENT_CLIENT_CERT_PATH, f"{AGENT_BACKUP_DIR}/client-cert.pem.{ts}"),
            (AGENT_CLIENT_KEY_PATH, f"{AGENT_BACKUP_DIR}/client-key.pem.{ts}"),
            (AGENT_ENCKEY_PATH, f"{AGENT_BACKUP_DIR}/PASSWORD_ENCRYPTION_KEY.{ts}"),
        ]
        vm.run(
            " ; ".join(f"[ -f {src} ] && cp {src} {dst} || true" for src, dst in backup_pairs),
            sudo=True)

    log.info("Ensure /etc/hosts maps %s -> %s", sme_host, fsr.host)
    vm.run(
        f"sed -i '/[[:space:]]{re.escape(sme_host)}$/d' /etc/hosts && "
        f"echo '{fsr.ip} {sme_host}' >> /etc/hosts",
        sudo=True, timeout=10)

    if is_docker:
        # Update the compose file's extra_hosts to point at the new hub
        rc, cf, _ = vm.run("ls /root/docker-compose-*.yaml 2>/dev/null | head -1",
                          check=False, timeout=5)
        compose_file = cf.strip()
        if compose_file:
            log.info("Updating extra_hosts in %s to point at %s", compose_file, fsr.ip)
            _fix_docker_extra_hosts(vm, compose_file)
            # Also ensure the SME host mapping is in extra_hosts
            _ensure_compose_extra_host(vm, compose_file, sme_host, fsr.ip)

    log.info("Stop agent service")
    if is_docker:
        vm.run(f"docker exec {docker_container} systemctl stop cyops-integrations-agent",
               sudo=True, check=False, timeout=30)
    else:
        vm.run("systemctl stop cyops-integrations-agent", sudo=True, timeout=30)

    # Keystore operations -- needed for both bash and docker.  The agent
    # service expects the RabbitMQ password in agent_config.yml to be
    # encrypted with the peerwise encryption key (``encryptionKey`` from
    # the agent-create response).  Docker agents on 8.0 use password auth
    # for TLS but still require the RabbitMQ password to be encrypted.
    py_bin = "/opt/cyops-integrations/.env/bin/python3"
    manage_pw = "/opt/cyops/scripts/manage_passwords.py"

    def _docker_prefix() -> str:
        return f"docker exec {docker_container} " if is_docker else ""

    log.info("Ensure keystore exists (seed empty file if missing post-teardown)")
    vm.run(
        f"{_docker_prefix()}mkdir -p $(dirname {AGENT_ENCKEY_PATH}) && "
        f"{_docker_prefix()}sh -c '[ -s {AGENT_ENCKEY_PATH} ] || printf e30= > {AGENT_ENCKEY_PATH}'",
        sudo=True, timeout=10)

    log.info("Import new peerwise key into keystore")
    vm.run(
        f"{_docker_prefix()}{py_bin} {manage_pw} "
        f"--import-key {_sh_quote(new_enc_key)} >/dev/null",
        sudo=True, timeout=30, redact=(new_enc_key,))

    new_key_id = ".".join(new_enc_key.split(".")[:2])
    log.info("Promote new key %s to active (AK) via direct keystore rewrite", new_key_id)
    if is_docker:
        vm.run(
            f"docker exec -i {docker_container} {py_bin} - <<'PYEOF'\n"
            "import ast, base64\n"
            f"new_id = {new_key_id!r}\n"
            f"path = {AGENT_ENCKEY_PATH!r}\n"
            "raw = base64.b64decode(open(path, 'rb').read()).decode()\n"
            "data = ast.literal_eval(raw)\n"
            "if new_id not in data.get('DK', {}):\n"
            "    raise SystemExit(f'ERROR: new id {new_id!r} not in DK')\n"
            "data['AK'] = { new_id: data['DK'][new_id] }\n"
            "open(path, 'wb').write(base64.b64encode(repr(data).encode()))\n"
            "print(f'AK <- {new_id}')\n"
            "PYEOF",
            sudo=True, timeout=15)
    else:
        vm.run(_promote_ak_script(new_key_id), sudo=True, timeout=15)

    log.info("Encrypt new rabbit password with new active key")
    rc, out, _ = vm.run(
        f"{_docker_prefix()}{py_bin} {manage_pw} "
        f"--encrypt {_sh_quote(new_rabbit_password_plain)} | tail -1",
        sudo=True, timeout=15, redact=(new_rabbit_password_plain,))
    new_rabbit_cipher = out.strip()
    if not new_rabbit_cipher.startswith(new_key_id.split(".")[0]):
        raise AgentVMError(f"unexpected encrypted output: {new_rabbit_cipher!r}")

    # pg_password: preserve the existing PostgreSQL password from the old
    # agent_config.yml.  The pg_password is set when the database is first
    # initialised (fresh install) and must not change across repoints --
    # changing it would leave the agent unable to authenticate to the
    # local PostgreSQL instance.
    rc, pg_line, _ = vm.run(
        f"{_docker_prefix()}grep ^postgres.pg_password {AGENT_CFG_PATH} 2>/dev/null | awk '{{print $2}}' || true",
        sudo=True, check=False, timeout=10)
    pg_cipher = pg_line.strip()
    if not pg_cipher:
        log.info("No prior pg_password -- using new agentId as pg_password")
        pg_cipher = new_agent_id

    log.info("Write new ca_cert.pem (%d bytes)", len(new_ca_pem))
    _upload_to(new_ca_pem.encode(), AGENT_CA_PATH)
    if not is_docker:
        vm.run(f"chown root:fortisoar {AGENT_CA_PATH}", sudo=True)

    use_client_cert = _is_real_pem(new_client_cert_pem)
    if use_client_cert:
        log.info("Write new client-cert.pem + client-key.pem")
        _upload_to(new_client_cert_pem.encode(), AGENT_CLIENT_CERT_PATH)
        _upload_to(new_client_key_pem.encode(), AGENT_CLIENT_KEY_PATH)
        if not is_docker:
            vm.run(f"chown fortisoar:fortisoar {AGENT_CLIENT_CERT_PATH} {AGENT_CLIENT_KEY_PATH}",
                   sudo=True)
    else:
        log.info("Password-auth agent (no client cert) -- removing stale certs if any")
        if is_docker:
            vm.run(f"docker exec {docker_container} rm -f {AGENT_CLIENT_CERT_PATH} {AGENT_CLIENT_KEY_PATH}",
                   sudo=True, check=False, timeout=5)
        else:
            vm.run(f"rm -f {AGENT_CLIENT_CERT_PATH} {AGENT_CLIENT_KEY_PATH}",
                   sudo=True, check=False, timeout=5)

    log.info("Write new connectors.json (%d bytes)", len(new_connectors_json))
    connectors_json_path = "/opt/cyops/configs/integrations/agent/connectors.json"
    _upload_to(new_connectors_json.encode(), connectors_json_path)
    if not is_docker:
        vm.run(f"chown fortisoar:fortisoar {connectors_json_path}", sudo=True)

    log.info("Write new agent_config.yml")
    new_yml = _compose_agent_yml(
        agent_id=new_agent_id,
        master_id=fsr.self_agent_id,
        rabbit_user=new_rabbit_user,
        rabbit_vhost=new_rabbit_vhost,
        rabbit_password_cipher=new_rabbit_cipher,
        rabbit_host=sme_host,
        rabbit_sni=rabbit_sni,
        pg_password_cipher=pg_cipher,
        use_client_cert=use_client_cert,
    )
    _upload_to(new_yml.encode(), AGENT_CFG_PATH, mode=0o640)
    if not is_docker:
        vm.run(f"chown root:fortisoar {AGENT_CFG_PATH}", sudo=True)

    log.info("Start agent service")
    if is_docker:
        vm.run(f"docker exec {docker_container} systemctl enable --now cyops-integrations-agent",
               sudo=True, check=False, timeout=30)
        vm.run(f"docker exec {docker_container} systemctl restart cyops-integrations-agent",
               sudo=True, check=False, timeout=30)
        time.sleep(5)
    else:
        vm.run("systemctl enable --now cyops-integrations-agent", sudo=True, timeout=30)
        svc = ""
        for _ in range(20):
            time.sleep(1)
            rc, svc, _ = vm.run("systemctl is-active cyops-integrations-agent",
                                sudo=True, check=False, timeout=5)
            if svc.strip() == "active":
                break
        if svc.strip() != "active":
            raise AgentVMError(f"agent service did not become active after restart: {svc.strip()!r}")
        log.info("Service active")

    if not is_docker:
        log.info("Install connectors listed in connectors.json")
        rc, out, err = vm.run(
            "sudo -u fortisoar /opt/cyops-integrations/.env/bin/python "
            "/opt/cyops-integrations/integrations/manage.py install_connector "
            f"--connectors_path {connectors_json_path} 2>&1 | tail -30",
            sudo=True, check=False, timeout=600)
        log.info("install_connector output (last 30 lines):\n%s", out[-2000:])

    log.info("Fail-fast AMQP/TLS health probe")
    problem = diagnose_agent_amqp(vm, sme_host,
                                docker_container=docker_container)
    if problem:
        msg, permanent = problem
        raise AgentVMError(f"post-repoint AMQP failure: {msg}", permanent=permanent)

    _ensure_verification_key(vm, fsr, docker_container=docker_container)
    _run_write_secret_key(vm, docker_container=docker_container)

    if is_docker:
        # Restart agent service after write_secret_key
        vm.run(f"docker exec {docker_container} systemctl restart cyops-integrations-agent",
               sudo=True, check=False, timeout=30)

    try:
        _ensure_cyops_utilities(vm, fsr, new_agent_id, docker_container=docker_container,
                                yum_server=_installer_var(bin_data, "product_yum_server"))
    except Exception as e:
        log.warning("cyops_utilities install failed (will retry next provision): %s", e)

    # Install connectors via hub API (both bash and docker). For bash, the
    # install_connector above handled local install, but the hub-side
    # registration via install-connector API ensures the FSoC UI shows them
    # as installed on the agent. For docker, this is the ONLY install path --
    # the pre-baked image may have some connectors on disk, but they're not
    # registered with the hub. cyops_utilities is _ensure_cyops_utilities's.
    hub_connectors = [c for c in (connectors or [])
                      if c["name"] not in (BRIDGE_CONNECTOR, "cyops_utilities")]
    if hub_connectors:
        log.info("Installing %d connectors via hub API", len(hub_connectors))
        _install_connectors_via_hub(fsr, new_agent_id, hub_connectors)


def _ensure_compose_extra_host(vm, compose_file: str, host: str, ip: str) -> None:
    validate_hostname(host, "extra_hosts name")
    ipaddress.ip_address(ip)  # ValueError on anything else
    """Ensure the compose file's extra_hosts has host->ip mapping."""
    vm.run(
        f"python3 -c \""
        f"lines = open('{compose_file}').read().split('\\n')\n"
        f"result = []\n"
        f"in_eh = False\n"
        f"found = False\n"
        f"for line in lines:\n"
        f"    s = line.strip()\n"
        f"    if s.startswith('extra_hosts:'):\n"
        f"        in_eh = True\n"
        f"        result.append(line)\n"
        f"        continue\n"
        f"    if in_eh and (s.endswith(': ' + '{ip}') or s == '{host}: {ip}'):\n"
        f"        found = True\n"
        f"    if in_eh and s.startswith('#'):\n"
        f"        result.append(line)\n"
        f"        continue\n"
        f"    if in_eh and not s.startswith('-') and not s.startswith('#') and ':' in s and not s.endswith(':'):\n"
        f"        # This is a mapping entry like 'soar: 203.0.113.10'\n"
        f"        h, _, i = s.partition(':')\n"
        f"        if h.strip() == '{host}':\n"
        f"            found = True\n"
        f"        result.append(line)\n"
        f"        continue\n"
        f"    if in_eh and (s == '' or s.startswith('restart:') or s.startswith('configs:') or s.startswith('volumes:')):\n"
        f"        if not found:\n"
        f"            indent = '    '\n"
        f"            result.append(f'{{indent}}{host}: {ip}')\n"
        f"        in_eh = False\n"
        f"        result.append(line)\n"
        f"        continue\n"
        f"    result.append(line)\n"
        f"open('{compose_file}', 'w').write('\\n'.join(result))\n"
        f"\"",
        sudo=True, check=False, timeout=15)


def _promote_ak_script(new_key_id: str) -> str:
    """Return a shell-line that rewrites PASSWORD_ENCRYPTION_KEY to make new_key_id the AK.

    Uses ast.literal_eval instead of the fragile replace("'", '"') approach --
    the keystore is in Python-repr format, not JSON. literal_eval handles
    single quotes, nested dicts, and values containing quotes correctly.
    """
    return (
        "/opt/cyops-integrations/.env/bin/python3 - <<'PYEOF'\n"
        "import ast, base64\n"
        f"new_id = {new_key_id!r}\n"
        f"path = {AGENT_ENCKEY_PATH!r}\n"
        "raw = base64.b64decode(open(path, 'rb').read()).decode()\n"
        "data = ast.literal_eval(raw)\n"
        "if new_id not in data.get('DK', {}):\n"
        "    raise SystemExit(f'ERROR: new id {new_id!r} not in DK')\n"
        "data['AK'] = { new_id: data['DK'][new_id] }\n"
        "open(path, 'wb').write(base64.b64encode(repr(data).encode()))\n"
        "print(f'AK <- {new_id}')\n"
        "PYEOF"
    )


def _is_real_pem(blob: str) -> bool:
    """True if ``blob`` looks like an actual PEM cert/key, not a placeholder.

    FortiSOAR 8.0 agents authenticate to RabbitMQ with username/password, so
    their installer ships an EMPTY ``client_cert``/``client_key`` (the extracted
    value is a ~13-byte placeholder, not a PEM). 7.6.x cert-auth agents ship a
    real ``-----BEGIN …-----`` body. Gate client-cert config on this so an 8.0
    agent isn't told to do mTLS with an empty cert (which silently prevents it
    from ever dialing the broker → stuck at "Awaiting Remote Node Connection")."""
    return "-----BEGIN" in (blob or "")


def _compose_agent_yml(*, agent_id: str, master_id: str, rabbit_user: str,
                       rabbit_vhost: str, rabbit_password_cipher: str,
                       rabbit_host: str, rabbit_sni: str,
                       pg_password_cipher: str, use_client_cert: bool = True) -> str:
    client_cert_lines = (
        f"cyops.rabbitmq.clientCertFileName: {AGENT_CLIENT_CERT_PATH}\n"
        f"cyops.rabbitmq.clientKeyFileName: {AGENT_CLIENT_KEY_PATH}\n"
        if use_client_cert else ""
    )
    return (
        f"cyops.instance.agentId: {agent_id}\n"
        f"cyops.instance.agentUuid: {SELF_AGENT_UUID}\n"
        f"cyops.instance.lwAgent: true\n"
        f"cyops.instance.masterId: {master_id}\n"
        f"cyops.instance.tenantUuid: {SELF_TENANT_UUID}\n"
        f"cyops.rabbitmq.authType: /api/3/picklists/0ec67016-990f-4117-a599-7b12a259d3d3\n"
        f"cyops.rabbitmq.heartbeat: 120\n"
        f"cyops.rabbitmq.host: {rabbit_host}\n"
        f"cyops.rabbitmq.password: {rabbit_password_cipher}\n"
        f"cyops.rabbitmq.port: 5671\n"
        f"cyops.rabbitmq.sni: {rabbit_sni}\n"
        f"cyops.rabbitmq.ssl: true\n"
        f"cyops.rabbitmq.sslFileName: {AGENT_CA_PATH}\n"
        f"{client_cert_lines}"
        f"cyops.rabbitmq.user: {rabbit_user}\n"
        f"cyops.rabbitmq.vhost: {rabbit_vhost}\n"
        f"postgres.pg_host: localhost\n"
        f"postgres.pg_password: {pg_password_cipher}\n"
        f"postgres.pg_user: cyberpgsql\n"
    )


# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------


def read_owned_agents(vm, fsoc_host: str) -> set[str]:
    """UUIDs of the agent records this box created on ``fsoc_host``."""
    _, out, _ = vm.run(f"cat {OWNED_AGENTS_PATH} 2>/dev/null || true",
                       sudo=True, check=False, timeout=10)
    owned = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == fsoc_host:
            owned.add(parts[1])
    return owned


def record_owned_agent(vm, fsoc_host: str, uuid: str) -> None:
    vm.run(f"mkdir -p {OWNED_AGENTS_PATH.rsplit('/', 1)[0]} && "
           f"echo {_sh_quote(f'{fsoc_host} {uuid}')} >> {OWNED_AGENTS_PATH}",
           sudo=True, check=False, timeout=10)


def forget_owned_agents(vm, fsoc_host: str, uuids) -> None:
    for uuid in uuids:
        vm.run(f"[ -f {OWNED_AGENTS_PATH} ] && "
               f"grep -vxF {_sh_quote(f'{fsoc_host} {uuid}')} {OWNED_AGENTS_PATH} "
               f"> {OWNED_AGENTS_PATH}.tmp; mv -f {OWNED_AGENTS_PATH}.tmp {OWNED_AGENTS_PATH} "
               f"2>/dev/null || true", sudo=True, check=False, timeout=10)


def cleanup_stale_lab_agents(fsr: FSRClient, keep_uuid: str,
                             owned: set[str],
                             awaiting_max_age_s: int = 600,
                             unreachable_max_age_s: int = 0,
                             connected_max_age_s: Optional[int] = None,
                             dry_run: bool = False) -> int:
    """Delete stale agent records this box created. Returns the deleted UUIDs.

    Only UUIDs in ``owned`` (see OWNED_AGENTS_PATH) are ever candidates. The
    tenant is shared by every lab and every student provisioning at once; any
    record this box did not create belongs to someone else, whatever its tag,
    name or health.

    A connected agent is alive by definition, so it is never deleted unless the
    caller sets ``connected_max_age_s`` (teardown/uninstall pass 0). The old
    default of one day deleted a month-old, connected agent belonging to a
    different lab during a routine provision.
    """
    log.info("Cleanup stale records this box created on %s (keep=%s, owned=%d)",
             fsr.host, keep_uuid, len(owned))
    limits = {
        AWAITING_HEALTH: awaiting_max_age_s,
        UNREACHABLE_HEALTH: unreachable_max_age_s,
        CONNECTED_HEALTH: connected_max_age_s,
        INPROGRESS_HEALTH: awaiting_max_age_s,
    }
    now = time.time()
    deleted: list[str] = []
    for a in fsr.list_agents():
        uuid = a["uuid"]
        desc = a.get("description") or ""
        health = (a.get("configurationHealth") or {}).get("itemValue") or ""
        age = now - (a.get("modifyDate") or a.get("createDate") or now)
        if uuid == keep_uuid:
            log.debug("  keep %s (--keep)", uuid)
            continue
        if a.get("role") == "self":
            continue
        if uuid not in owned:
            log.debug("  skip %s name=%r (not created by this box)", uuid, a.get("name"))
            continue
        if not desc.startswith(LAB_MANAGED_TAG_PREFIX):
            log.debug("  skip %s name=%r (no lab-managed tag)", uuid, a.get("name"))
            continue
        cap = limits.get(health, None)
        if cap is None:
            log.debug("  skip %s (%r has no age limit)", uuid, health)
            continue
        if age < cap:
            log.debug("  keep %s (%s, age=%ds < %ds)", uuid, health, age, cap)
            continue
        log.info("  DEL %s name=%r health=%r age=%ds", uuid, a.get("name"), health, int(age))
        if not dry_run:
            fsr.delete_agent(uuid)
            deleted.append(uuid)
    return deleted


# ---------------------------------------------------------------------------
# Locking
# ---------------------------------------------------------------------------


@contextmanager
def vm_lock(vm: AgentVM, session_id: str):
    """Acquire an exclusive lock on the VM via /var/lock/lab-provision.lock."""
    lock_id = f"{session_id}-{os.getpid()}"
    # noclobber makes the create atomic: a second run cannot slip in between the
    # existence check and the write.
    rc, _, _ = vm.run(
        f"mkdir -p $(dirname {AGENT_LOCK_PATH}) && "
        f"( set -C; echo {_sh_quote(lock_id)} > {AGENT_LOCK_PATH} ) 2>/dev/null || "
        f"{{ echo OWNED $(cat {AGENT_LOCK_PATH} 2>/dev/null); exit 1; }}",
        sudo=True, check=False)
    if rc != 0:
        raise AgentVMError(f"agent VM lock {AGENT_LOCK_PATH} is held by another session")
    log.debug("acquired VM lock %s", lock_id)
    try:
        yield
    finally:
        vm.run(f"rm -f {AGENT_LOCK_PATH}", sudo=True, check=False)
        log.debug("released VM lock")


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

DISPATCH_PROBE_CONFIG = "dispatch-probe (auto-removed)"
DISPATCH_PROBE_REJECT = "Invalid secret key provided."  # pragma: allowlist secret -- a log message, not a credential
DISPATCH_PROBE_DOC = ("troubleshooting/INVESTIGATION-fsoc-agent-execute-"  # pragma: allowlist secret -- a doc path, not a credential
                      "invalid-secret-key.md in the fortisoar corpus")


def _connector_id_via_agent_listing(fsr: "FSRClient", connector: str,
                                    agent_id: str) -> Optional[dict]:
    """One installed connector's row from the agent-scoped listing.

    ``POST /api/integration/connector_details/?agent=<agentId>`` lists what is
    installed ON THE AGENT -- including system connectors (cyops_utilities)
    that ``GET /api/integration/connectors/?name=...`` hides on FSoC. Needed
    because the configuration endpoint requires the integer connector id (a
    name-only body 500s)."""
    resp = fsr._req("POST", "/api/integration/connector_details/?format=json"
                    f"&agent={agent_id}", body={})
    rows = resp.get("data", []) if isinstance(resp, dict) else []
    return next((r for r in rows if r.get("name") == connector), None)


def _probe_agent_dispatch(vm: AgentVM, fsr: "FSRClient", agent_id: str,
                          agent_name: str, docker_container: Optional[str],
                          timeout_s: int = 20) -> None:
    """Post-install smoke test: prove agent-bound connector EXECUTION works.

    Health-green does NOT exercise the hub->agent execute dispatch. A broken
    dispatch (the agent's connectors consumer rejecting every message with
    "Invalid secret key provided.") is invisible both to the health picklist
    and to the connector install-status rows -- install messages ride a
    different message class and complete fine. Live evidence: an FSoC agent
    was green with every install Completed while ALL agent-bound executions
    were rejected; the hub's stored execute record showed
    ``request_payload.secret_key = ""`` and a credential-less ``no_op`` was
    rejected identically to a credential-bearing one (so it is the envelope,
    not config decryption).

    The probe binds a throwaway credential-less configuration (cyops_utilities
    has no required config fields) to the agent, executes ``no_op`` through
    it, then diffs the agent's connectors.log for a NEW rejection warning.
    The probe config is deleted afterwards; every failure mode here only
    WARNS (with the troubleshooting pointer) -- it must never fail a
    provision whose install and health are already good.
    """
    def _count(pattern: str) -> Optional[int]:
        path = "/var/log/cyops/cyops-integrations/connectors.log"
        grep = f"grep -cE {_sh_quote(pattern)} {path} 2>/dev/null"
        cmd = f"docker exec {docker_container} {grep}" if docker_container else grep
        rc, out, _ = vm.run(cmd, sudo=True, check=False, timeout=timeout_s)
        try:
            return int((out or "").strip().splitlines()[-1])
        except (ValueError, IndexError):
            return None  # log missing (fresh container) == nothing logged

    # What the agent DID with the execute decides the verdict -- not the
    # "Invalid secret key provided." warning: the hub sends an empty secret_key
    # on EVERY dispatch and the agent logs that warning and then runs the
    # connector anyway (live: a FortiSOC tenant, every working AD step logs it).
    ran = r"In execute\(\) Operation: no_op"
    broke = r"ERROR .*(cyops_utilities|no_op)"

    if docker_container is None:
        # A fresh docker install leaves `state` stale -- detect the container
        # by the installer's own naming ({agent_name}_agent); a bash-installed
        # agent logs to the host path instead.
        rc, names, _ = vm.run("docker ps --format '{{.Names}}'",
                              sudo=True, check=False, timeout=timeout_s)
        if rc == 0 and f"{agent_name}_agent" in (names or "").split():
            docker_container = f"{agent_name}_agent"

    try:
        log.step("Probing agent-bound dispatch (cyops_utilities no_op)")
        row = _connector_id_via_agent_listing(fsr, "cyops_utilities", agent_id)
        version = (row or {}).get("version") or ""
        connector_id = (row or {}).get("id")
        if not connector_id:
            log.warning("Dispatch probe skipped: cyops_utilities not found in the "
                        "agent's connector listing (id needed by the config endpoint)")
            return
        before = (_count(ran), _count(broke), _count(re.escape(DISPATCH_PROBE_REJECT)))
        body = {"connector": connector_id, "connector_name": "cyops_utilities",
                "connector_version": version, "name": DISPATCH_PROBE_CONFIG,
                "default": False, "config": {}, "agent": agent_id}
        created = fsr._req("POST", "/api/integration/configuration/?format=json",
                           body=body)
        # The delete endpoint takes the integer id (the listing omits uuid);
        # trailing slash is mandatory or the gateway 403s the call.
        probe_id = (created or {}).get("id") or (created or {}).get("uuid") or ""
        try:
            resp = fsr._req("POST", "/api/integration/execute/?format=json", body={
                "connector": "cyops_utilities", "operation": "no_op",
                "version": version, "config": DISPATCH_PROBE_CONFIG,
                "params": {}})
            log.info("Dispatch probe sent (execute record id %s, remote_status %s)",
                     resp.get("id"), (resp.get("remote_status") or "n/a"))
        finally:
            if probe_id:
                try:
                    fsr._req("DELETE",
                             f"/api/integration/configuration/{probe_id}/?format=json")
                except Exception as e:
                    log.warning("Dispatch probe config %s not removed (%s) -- "
                                "delete it by hand", probe_id, e)
        time.sleep(8)  # consumer poll interval is seconds; give the message time
        after = (_count(ran), _count(broke), _count(re.escape(DISPATCH_PROBE_REJECT)))
        new = [(a - b) if a is not None and b is not None else None for a, b in zip(after, before)]
        n_ran, n_broke, n_secret = new
        note = (f" (it also logged {n_secret} '{DISPATCH_PROBE_REJECT}' warning(s): those are "
                "the known non-fatal empty-secret-key notice)") if n_secret else ""
        if n_broke:
            log.warning("Dispatch probe FAILED: the agent logged %d new error(s) for the no_op. "
                        "Agent-bound connector operations may fail at runtime. See %s.",
                        n_broke, DISPATCH_PROBE_DOC)
        elif n_ran:
            log.info("Dispatch probe OK: the agent executed the no_op%s.", note)
        else:
            log.info("Dispatch probe inconclusive: no execution line in connectors.log "
                     "(the agent may log above INFO) and no error%s -- not treated as a failure.",
                     note)
    except Exception as probe_err:
        log.warning("Dispatch probe could not run (%s) -- health and installs "
                    "were verified independently; investigate agent-bound "
                    "execution separately if playbooks target this agent.",
                    str(probe_err).splitlines()[0])


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------


def provision(args) -> int:
    fsr = FSRClient(args.fsoc_host, args.fsoc_user, args.fsoc_pass,
                    api_key=args.fsoc_api_key,
                    ready_timeout_s=args.ready_timeout)
    fsr.authenticate()
    if args.connectors:
        args.connectors = validate_connectors(args.connectors, list_catalog_connectors(fsr))
    router_iri, router_uuid, ca_pem, router_addr, router_sni = fsr.discover_router()
    # SME hostname (must match the server cert CN). Priority:
    #   1. explicit --sme-host
    #   2. router.address from FSoC API (typically the appliance's internal hostname,
    #      matches its self-signed cert CN)
    #   3. fall back to the FSoC API host (works only if router cert was
    #      regenerated with an IP SAN)
    sme_host = validate_hostname(args.sme_host or router_addr or args.fsoc_host, "SME host")
    log.info("Using SME host=%r (cert match needed for TLS handshake)", sme_host)

    extra = ":".join(args.tag) if args.tag else ""
    description = (f"{LAB_MANAGED_TAG_PREFIX}host={args.agent_host}"
                   f":created={int(time.time())}"
                   + (f":{extra}" if extra else ""))
    agent_name = validate_agent_name(
        args.agent_name or f"lab-{args.agent_host.replace('.', '-')}-{int(time.time())}")

    with _make_vm(args) as vm:
        with vm_lock(vm, args.agent_host):
            state = inspect_agent_vm(vm, agent_name=agent_name)
            log.info("Agent VM state: %s", state)
            owned = read_owned_agents(vm, fsr.host)
            # A record matching the on-disk agentId is NOT adopted into the
            # ledger: a box cloned after its agent was installed carries the
            # same agentId, so that match would hand this box delete rights
            # over another student's record. Only create_agent results are
            # recorded. _find_existing_agent_for_host still matches agentId,
            # so an install that is already healthy is reused, never deleted.

            # Decide if existing install already targets the right FSR.
            # --force skips this short-circuit and always cuts a new agent record.
            existing: Optional[dict] = None
            if (not getattr(args, "force", False)
                    and state.installed and state.masterId == fsr.self_agent_id
                    and state.service_active):
                # Possibly already healthy -- search for an existing matching agent record
                existing = _find_existing_agent_for_host(fsr, owned, state.agentId)
                if existing and existing["uuid"]:
                    log.info("Agent already points at FSoC=%s, uuid=%s", fsr.host,
                             existing["uuid"])
                    health = fsr.wait_for_health(
                        existing["uuid"],
                        (CONNECTED_HEALTH, AWAITING_HEALTH, UNREACHABLE_HEALTH),
                        timeout_s=15, poll_s=2)
                    if health == CONNECTED_HEALTH:
                        # Even on the fast-path, re-ensure cyops_utilities. The
                        # symlink/RPM can be wiped (manual cleanup, OS upgrade,
                        # snapshot rebase) without affecting agent health, so
                        # idempotence here ≠ connector still being on disk.
                        # _ensure_cyops_utilities is itself idempotent: no-op
                        # when the symlink + info.json already resolve.
                        log.info("Idempotent: agent already in target state; "
                                 "verifying cyops_utilities still installed")
                        _ensure_cyops_utilities(vm, fsr, state.agentId,
                                                docker_container=state.docker_container)
                        return 0
                    log.info("Pointing at right FSoC but unhealthy (%s); will repoint", health)

            # Resolve which connectors the installer should bundle. Done BEFORE
            # the new agent POST so the connector list shown in logs reflects
            # what FSoC will register.
            connectors_list = normalize_connectors(
                fsr, resolve_connectors(vm, args.connectors or None))

            # Agent names are unique on FSoC, so a same-name record must go
            # before the POST. Only a record this box created is ever deleted:
            # with many students on one tenant, a same-name record is usually
            # someone else's, so that is a naming clash to report, not to "fix".
            theirs, mine = agent_name_owners(fsr, agent_name, owned)
            if theirs:
                raise ConfigError(
                    f"agent name {agent_name!r} is already used on {fsr.host} by a "
                    f"record this box did not create ({theirs[0]['uuid']}). "
                    f"Pick a unique Agent Name and run again.")
            for a in mine:
                log.info("Deleting this box's previous agent record %s (name=%s)",
                         a.get("uuid"), agent_name)
                fsr.delete_agent(a["uuid"])
                forget_owned_agents(vm, fsr.host, [a["uuid"]])
                if existing and existing.get("uuid") == a["uuid"]:
                    existing = None
            if getattr(args, "force", False):

                # --force + docker: always destroy the container + volumes so
                # install_fresh runs with clean state. This handles both
                # crash-looping containers AND version mismatches (e.g. 7.6.5
                # agent repointed to 8.0.0 hub -- the agent binary is incompatible).
                # A fresh install then uses the matching pre-baked image, or
                # falls back to the Bash Script installer.
                if state.is_docker and state.installed:
                    log.info("--force: destroying docker container %s + volumes for clean reinstall",
                             state.docker_container)
                    _destroy_docker_agent(vm, state.docker_container)
                    # Clear state so the provision takes the install_fresh path
                    state.installed = False
                    state.service_active = False

            # Create new agent record on FSR
            log.info("POST agent on FSR: name=%s", agent_name)
            resp = fsr.create_agent(agent_name, router_iri, args.installer_type,
                                    description)
            new_uuid = resp["uuid"]
            record_owned_agent(vm, fsr.host, new_uuid)
            new_agent_id = resp["agentId"]
            new_enc = resp["encryptionKey"]
            new_pw = resp["password"]
            new_usr = resp["username"]
            new_vh = resp["vhost"]
            log.info("Created uuid=%s agentId=%s", new_uuid, new_agent_id)

            try:
                fsr.wait_for_health(new_uuid, AWAITING_HEALTH, timeout_s=30)
            except VerifyTimeout:
                fsr.delete_agent(new_uuid)
                forget_owned_agents(vm, fsr.host, [new_uuid])
                raise

            # Branch on VM state. If anything fails between here and the
            # final CONNECTED verify, delete the freshly-created agent record
            # so the FSoC Agents UI doesn't accumulate stuck "Awaiting Remote
            # Node Connection" entries on every retry.
            try:
                # "Installed but creds wiped" (post-teardown snapshot template):
                # RPM + postgres still present, agent_config.yml absent. The
                # bash installer refuses to run when it detects a partial prior
                # install, so we route through repoint() -- which now handles
                # missing prior config (skips backups of nonexistent files,
                # generates fresh pg_password cipher). ~10s instead of 5-10min.
                #
                # Fallback order (left = preferred):
                #   1. repoint the existing agent (docker: only if its image is
                #      the master's agent version)
                #   2. fresh install via the Docker Compose installer, using the
                #      matching pre-baked image (no download)
                #   3. the same, letting the installer download the image from
                #      the master's package server (only when 2 lacked the image)
                #   4. fresh install via the Bash Script installer
                creds_wiped = state.installed and not state.agentId
                record_type = args.installer_type
                fresh = not state.installed
                if state.installed and state.is_docker:
                    want = _installer_var(
                        fsr.download_installer(new_agent_id, connectors=connectors_list),
                        "product_version")
                    _, have, _ = vm.run(
                        f"docker inspect -f '{{{{.Config.Image}}}}' {state.docker_container}",
                        sudo=True, check=False, timeout=10)
                    have = have.strip()
                    if want and have != f"fortisoar_agent_docker:{want}":
                        log.info("Existing container runs %s but the master wants "
                                 "fortisoar_agent_docker:%s -- skipping repoint",
                                 have or "(unknown)", want)
                        _destroy_docker_agent(vm, state.docker_container)
                        state.installed = False
                        fresh = True
                if state.installed:
                    if creds_wiped:
                        log.step("Repointing agent (%s present, creds wiped -- snapshot template path)",
                                 "container" if state.is_docker else "RPM")
                    else:
                        log.info("=== REPOINT path (VM has agent installed) ===")
                        log.step("Repointing existing agent to new FSoC")
                    try:
                        repoint(vm, fsr, new_uuid, new_agent_id, new_enc, new_usr, new_vh,
                                new_pw, sme_host, router_sni, connectors=connectors_list,
                                docker_container=state.docker_container)
                    except (AgentVMError, RollbackOK, RollbackFailed) as e:
                        # A docker agent can be torn down and reinstalled; a
                        # host RPM install can't be safely, so that still fails.
                        if not state.is_docker or not getattr(e, "permanent", True):
                            raise
                        log.warning("Repoint failed (%s) -- destroying container %s "
                                    "and falling back to a fresh install",
                                    str(e).splitlines()[0], state.docker_container)
                        _destroy_docker_agent(vm, state.docker_container)
                        record_type = None  # repoint used this record; start clean
                        fresh = True
                if fresh:
                    log.info("=== FRESH INSTALL path ===")
                    log.step("Installing agent from scratch")
                    # (installer kind, may download the image); --installer-type
                    # bash skips the docker routes.
                    routes = ([("docker", False), ("docker", True), ("bash", False)]
                              if args.installer_type == "docker" else [("bash", False)])
                    image_was_present = False
                    for i, (kind, download) in enumerate(routes):
                        last = i == len(routes) - 1
                        if download and image_was_present:
                            continue  # the image was there and docker still failed
                        if kind != record_type:
                            # installerType is fixed per agent record (it picks
                            # which installer FSoC generates), so swap the record.
                            fsr.delete_agent(new_uuid)
                            forget_owned_agents(vm, fsr.host, [new_uuid])
                            resp = fsr.create_agent(agent_name, router_iri, kind,
                                                    description)
                            new_uuid = resp["uuid"]
                            record_owned_agent(vm, fsr.host, new_uuid)
                            new_agent_id = resp["agentId"]
                            new_enc = resp["encryptionKey"]
                            record_type = kind
                            log.info("Created %s-installer uuid=%s agentId=%s",
                                     kind, new_uuid, new_agent_id)
                            fsr.wait_for_health(new_uuid, AWAITING_HEALTH, timeout_s=30)
                        try:
                            install_fresh(vm, fsr, new_uuid, new_agent_id, new_enc, sme_host,
                                          connectors=connectors_list,
                                          agent_name=agent_name,
                                          download_image=download)
                            if not last:
                                # Verify here, not just below, so a docker agent
                                # that installs but never connects still falls back.
                                fsr.wait_for_health(new_uuid, CONNECTED_HEALTH,
                                                    timeout_s=max(180, args.ready_timeout))
                            break
                        except (AgentVMError, VerifyTimeout) as e:
                            # Transient (service warming up) -> keep it, rerun later.
                            if last or not getattr(e, "permanent", True):
                                raise
                            if isinstance(e, DockerImageMissing):
                                log.info("%s -- next: let the installer download it", e)
                                continue
                            image_was_present = not download
                            log.warning("Docker install failed (%s) -- removing its "
                                        "container and falling back", str(e).splitlines()[0])
                            _destroy_docker_agent(vm, f"{agent_name}_agent")

                # Verify. Honor --ready-timeout when it is larger than the
                # default 180s (slow first-connect on pod-NAT'd 8.0 SOARs).
                health = fsr.wait_for_health(new_uuid, CONNECTED_HEALTH,
                                             timeout_s=max(180, args.ready_timeout))
                log.info("=== SUCCESS: agent %s is %s ===", new_uuid, health)
                log.step("SUCCESS: agent %s is %s", new_uuid, health)
                _reverify_agent_connectors(fsr, new_agent_id, connectors_list)
            except Exception as exc:
                # Only delete the FSoC agent record on PERMANENT failures
                # (TLS/cert reject, ACCESS_REFUSED, FIN-WAIT-1 storm). On
                # transient failures (service still activating while postgres
                # warms up, gunicorn crash-loop) keep the record -- the agent
                # is fundamentally provisioned correctly and a rerun (or just
                # waiting) will pick up where this left off without churning
                # FSoC records.
                permanent = getattr(exc, "permanent", True)
                if permanent:
                    log.warning("Provisioning failed (permanent) -- deleting orphan "
                                "agent record %s", new_uuid)
                    try:
                        fsr.delete_agent(new_uuid)
                        forget_owned_agents(vm, fsr.host, [new_uuid])
                    except Exception as cleanup_err:
                        log.warning("Failed to delete orphan %s: %s", new_uuid, cleanup_err)
                else:
                    log.warning("Provisioning failed (transient) -- KEEPING agent "
                                "record %s. Rerun `provision-agent --action provision` "
                                "once the VM stabilizes (or wait -- gunicorn/PG warm-up "
                                "race usually clears in <60s).", new_uuid)
                raise

            # Health-green does not prove agent-bound EXECUTION works (the
            # hub->agent dispatch can still be rejected by the agent's
            # connectors consumer while health and installs are fine). Probe
            # it now, warn-only: this must never fail a good provision.
            _probe_agent_dispatch(vm, fsr, new_agent_id, agent_name,
                                  docker_container=(state.docker_container
                                                    if state.is_docker and state.installed
                                                    else None))

            # Now that the new agent is healthy, retire the previous record we
            # were repointing away from (if any) so each successful run is
            # net-zero on agent count.
            old_uuid = (existing or {}).get("uuid") if state.installed else None
            if old_uuid and old_uuid != new_uuid and old_uuid in owned:
                log.info("Repoint succeeded; deleting previous agent record %s", old_uuid)
                try:
                    fsr.delete_agent(old_uuid)
                except Exception as e:
                    log.warning("Failed to delete previous record %s: %s", old_uuid, e)

            # Cleanup
            if not args.no_cleanup:
                deleted = cleanup_stale_lab_agents(fsr, keep_uuid=new_uuid,
                                                   owned=read_owned_agents(vm, fsr.host),
                                                   dry_run=args.dry_run)
                forget_owned_agents(vm, fsr.host, deleted)
                log.info("Cleanup deleted %d stale record(s) this box created", len(deleted))
    return 0


def teardown(args) -> int:
    """Remove this agent VM's footprint so the VM can be snapshotted as a
    'fresh' agent template.

    Default behavior (snapshot-ready):
      • Delete the matching agent record on FSoC.
      • Cleanup stale lab-managed records.
      • Stop + disable cyops-integrations-agent.
      • Wipe agent_config.yml / ca_cert.pem / client-cert.pem / client-key.pem
        / connectors.json / PASSWORD_ENCRYPTION_KEY (--no-wipe-creds opts out).
      • Wipe per-VM provisioning backup dir.

    Re-running `provision-agent --action provision` on a torn-down VM still
    works -- the inspector now detects "RPM installed but no agent_config.yml"
    and routes to install_fresh (which the bash installer handles idempotently
    when the RPM is already in place).
    """
    fsr = FSRClient(args.fsoc_host, args.fsoc_user, args.fsoc_pass,
                    api_key=args.fsoc_api_key,
                    ready_timeout_s=args.ready_timeout)
    fsr.authenticate()
    with _make_vm(args) as vm:
        state = inspect_agent_vm(vm)
        log.info("State at teardown: %s", state)
        # Find the agent record on FSoC matching this agentId
        if state.agentId:
            for a in fsr.list_agents():
                if a.get("agentId") == state.agentId:
                    log.info("DELETE matching agent record %s", a["uuid"])
                    fsr.delete_agent(a["uuid"])
                    forget_owned_agents(vm, fsr.host, [a["uuid"]])
                    break
        # Aggressively cleanup all matching session
        deleted = cleanup_stale_lab_agents(fsr, keep_uuid="<none>",
                                           owned=read_owned_agents(vm, fsr.host),
                                           awaiting_max_age_s=0, unreachable_max_age_s=0,
                                           connected_max_age_s=0, dry_run=args.dry_run)
        forget_owned_agents(vm, fsr.host, deleted)
        if not args.keep_vm_state:
            log.info("Stop + disable cyops-integrations-agent on VM")
            vm.run("systemctl stop cyops-integrations-agent", sudo=True, check=False, timeout=30)
            vm.run("systemctl disable cyops-integrations-agent", sudo=True, check=False, timeout=15)

        if not getattr(args, "keep_creds", False):
            log.info("Light-wipe agent creds (FSoC-tied bits only; preserve PG auth chain "
                     "so the next provision is ~10s instead of a full re-install)")
            # Wipe certs and the SME→tenant /etc/hosts mapping outright.
            vm.run("rm -f " + " ".join([
                AGENT_CA_PATH, AGENT_CLIENT_CERT_PATH, AGENT_CLIENT_KEY_PATH,
                "/opt/cyops/configs/integrations/agent/connectors.json",
            ]), sudo=True, check=False, timeout=15)
            vm.run(f"rm -rf {AGENT_BACKUP_DIR}", sudo=True, check=False, timeout=15)
            vm.run("sed -i '/[[:space:]]*fortisoc\\.forticloud\\.com/d' /etc/hosts",
                   sudo=True, check=False, timeout=10)
            # In agent_config.yml, keep ONLY the postgres.* lines so the local
            # cyops_utilities DB connection still works after re-provision.
            # Rabbit/instance/cyops.* lines are dropped -- repoint rewrites them.
            vm.run(
                f"[ -f {AGENT_CFG_PATH} ] && "
                f"awk '/^postgres\\./' {AGENT_CFG_PATH} > {AGENT_CFG_PATH}.pg && "
                f"mv {AGENT_CFG_PATH}.pg {AGENT_CFG_PATH} && "
                f"chown root:fortisoar {AGENT_CFG_PATH} && chmod 0640 {AGENT_CFG_PATH} "
                f"|| true",
                sudo=True, check=False, timeout=10)
            # PASSWORD_ENCRYPTION_KEY is preserved so the surviving pg_password
            # cipher remains decryptable. New FSoC's peerwise key will be added
            # alongside it on the next repoint.
            log.info("Light-wipe complete. Preserved: PASSWORD_ENCRYPTION_KEY + "
                     "postgres.pg_password cipher. Wiped: ca_cert / client-cert "
                     "/ client-key / connectors.json / FSoC-tied agent_config.yml lines.")

        if getattr(args, "purge_logs", False):
            log.info("--purge-logs: scrubbing agent logs, journal, per-run logs, bash history")
            _purge_local_artifacts(vm)
            log.step("Purged agent logs, journal, per-run .log files, and bash history")
    log.step("Teardown complete%s",
             " (logs/journal/history purged)" if getattr(args, "purge_logs", False) else "")
    return 0


def uninstall(args) -> int:
    """Full uninstall -- scrub all FortiSOAR/FortiSOC integration-agent footprint
    so the VM returns to a bare RHEL/Rocky 9 state. Use this when you want to
    re-test the from-scratch install path, NOT for snapshot templating (use
    teardown for that -- it preserves PG auth + RPM for ~10s re-provision).

    Wipes:
      • FSoC agent record (same as teardown).
      • A docker agent's container, volumes and compose file (the image stays).
      • cyops-integrations-agent RPM.
      • All cyops-connector-* RPMs.
      • /opt/cyops-integrations, /opt/cyops, /opt/cyops-connector-*,
        /var/log/cyops, /etc/yum.repos.d/cyops-*.repo and fsr-*.repo (the
        installer's fsr-os repo).
      • cyberpgsql postgres role + database (best-effort; survives if PG is
        already gone).
      • /etc/hosts mapping for fortisoc.forticloud.com.

    After this, `provision-agent --action provision` exercises the full
    install_fresh path: bash installer download → systemd unit setup →
    RabbitMQ + Postgres bootstrap → cyops_utilities install + register.
    """
    fsr = FSRClient(args.fsoc_host, args.fsoc_user, args.fsoc_pass,
                    api_key=args.fsoc_api_key,
                    ready_timeout_s=args.ready_timeout)
    fsr.authenticate()
    with _make_vm(args) as vm:
        state = inspect_agent_vm(vm)
        log.info("State at uninstall: %s", state)
        # FSoC-side cleanup (same as teardown)
        if state.agentId:
            for a in fsr.list_agents():
                if a.get("agentId") == state.agentId:
                    log.info("DELETE matching agent record %s", a["uuid"])
                    fsr.delete_agent(a["uuid"])
                    forget_owned_agents(vm, fsr.host, [a["uuid"]])
                    break
        deleted = cleanup_stale_lab_agents(fsr, keep_uuid="<none>",
                                           owned=read_owned_agents(vm, fsr.host),
                                           awaiting_max_age_s=0, unreachable_max_age_s=0,
                                           connected_max_age_s=0, dry_run=args.dry_run)
        forget_owned_agents(vm, fsr.host, deleted)

        if state.docker_container:
            # The agent's RPMs, /opt and postgres live inside the container, so
            # the bash cleanup below never touches it. The image stays: it is
            # the pre-baked one the next install reuses.
            log.info("Remove docker agent container %s + its volumes and compose file",
                     state.docker_container)
            _destroy_docker_agent(vm, state.docker_container)
            agent = state.docker_container.removesuffix("_agent")
            vm.run(f"rm -f /root/docker-compose-{agent}.yaml",
                   sudo=True, check=False, timeout=10)

        log.info("Stop + disable cyops-integrations-agent")
        vm.run("systemctl stop cyops-integrations-agent", sudo=True, check=False, timeout=30)
        vm.run("systemctl disable cyops-integrations-agent", sudo=True, check=False, timeout=15)

        log.info("Stop postgresql-16 + wipe data dir so installer's patched "
                 "bootstrap re-runs initdb + role/db create")
        # Stopping + wiping the data dir is the ONLY way to force the bash
        # installer's install_configure_postgres step to re-run end-to-end.
        # The DROP ROLE/DATABASE psql approach leaves the cluster intact but
        # the agent_config.yml peerwise-key/pg_password chain still wouldn't
        # match a freshly-bootstrapped role on next provision, so the wipe is
        # mandatory for a clean uninstall→install cycle.
        vm.run("systemctl stop postgresql-16 2>&1 || true",
               sudo=True, check=False, timeout=30)
        vm.run("systemctl disable postgresql-16 2>&1 || true",
               sudo=True, check=False, timeout=15)
        vm.run("rm -rf /var/lib/pgsql/16/data /var/lib/pgsql/16/initdb.log",
               sudo=True, check=False, timeout=30)

        log.info("rpm -e all cyops-connector-* + cyops-integrations-agent")
        # List then remove; one shot, --nodeps for any leftover linked rpms.
        vm.run(
            "rpms=$(rpm -qa | grep -E '^cyops-connector-|^cyops-integrations-agent' || true); "
            "if [ -n \"$rpms\" ]; then "
            "  echo \"removing: $rpms\"; "
            "  rpm -e --nodeps $rpms || true; "
            "fi",
            sudo=True, check=False, timeout=120)

        log.info("rm -rf /opt/cyops* /var/log/cyops /etc/yum.repos.d/{cyops,fsr}-*.repo")
        vm.run(
            "rm -rf /opt/cyops-integrations /opt/cyops /opt/cyops-connector-* "
            "/var/log/cyops /etc/yum.repos.d/cyops-*.repo /etc/yum.repos.d/fsr-*.repo "
            "/var/lock/lab-provision.lock",
            sudo=True, check=False, timeout=30)

        log.info("Remove /etc/hosts fortisoc.forticloud.com mapping")
        vm.run("sed -i '/[[:space:]]*fortisoc\\.forticloud\\.com/d' /etc/hosts",
               sudo=True, check=False, timeout=10)

        log.info("Reload systemd so removed unit files don't linger")
        vm.run("systemctl daemon-reload && systemctl reset-failed 2>&1 || true",
               sudo=True, check=False, timeout=15)

        # Verify a clean slate so the user knows the uninstall actually took.
        rc, leftover, _ = vm.run(
            "rpm -qa | grep -E 'cyops-' || true; "
            "ls -d /opt/cyops* /var/log/cyops 2>/dev/null || true; "
            "docker ps -a --format 'container {{.Names}}' 2>/dev/null "
            "| grep -i agent || true",
            sudo=True, check=False, timeout=15)
        if leftover.strip():
            log.warning("Residual artifacts after uninstall:\n%s", leftover)
        else:
            log.info("Uninstall verified: no cyops-* RPMs, no /opt/cyops* dirs, "
                     "no agent container")
            log.step("Uninstall complete -- VM returned to bare RHEL/Rocky 9 state")
    return 0


def _purge_local_artifacts(vm) -> None:
    """Scrub agent logs, journal, this script's per-run logs, and bash history.
    Shared by `clean-slate` and `teardown --purge-logs`.
    """
    log.info("Truncate agent runtime logs in /var/log/cyops/cyops-integrations/")
    vm.run(
        "find /var/log/cyops/cyops-integrations/ -type f \\( -name '*.log' "
        "-o -name '*.log.*' \\) -exec truncate -s 0 {} + 2>/dev/null || true",
        sudo=True, check=False, timeout=15)
    log.info("Rotate + vacuum cyops-integrations-agent journal")
    vm.run(
        "journalctl --rotate 2>&1 || true; "
        "journalctl --vacuum-time=1s 2>&1 | tail -5 || true",
        sudo=True, check=False, timeout=30)
    log.info("Remove ./provision-fsoc-agent-*.log per-run log files")
    vm.run(
        "rm -f /root/provision-fsoc-agent-*.log "
        "/usr/local/bin/provision-fsoc-agent-*.log "
        "/tmp/provision-fsoc-agent-*.log 2>/dev/null || true",
        sudo=True, check=False, timeout=10)
    log.info("Truncate root ~/.bash_history (may contain FSR API keys)")
    vm.run(
        "truncate -s 0 /root/.bash_history 2>/dev/null || true; "
        "find /home -maxdepth 2 -name .bash_history -exec truncate -s 0 {} + "
        "2>/dev/null || true",
        sudo=True, check=False, timeout=10)


def clean_slate(args) -> int:
    """Teardown + scrub all transient state so the VM is ready for a fresh
    provision run with no carry-over from prior testing. Use between dev
    iterations; for a full RPM-level wipe use --action uninstall instead.

    Sequence:
      1. Run teardown (light wipe -- same as --action teardown).
      2. Truncate agent runtime logs under /var/log/cyops/cyops-integrations/
         and rotate+vacuum the cyops-integrations-agent journal.
      3. Remove this script's per-run log files (./provision-fsoc-agent-*.log).
      4. Truncate root's ~/.bash_history (prior runs may have left API keys
         or FSoC hostnames in shell history).
    """
    rc = teardown(args)
    if rc != 0:
        log.warning("teardown returned %d -- continuing clean-slate scrub anyway", rc)
    with _make_vm(args) as vm:
        _purge_local_artifacts(vm)
    log.info("Clean slate complete. Run `provision-agent --action provision ...` "
             "to bring the VM back online.")
    log.step("Clean slate complete -- run `provision-agent --action provision ...` to bring the VM back online")
    return 0



# ---------------------------------------------------------------------------
# add-connectors: install more connectors on an agent that is already running
# ---------------------------------------------------------------------------
AGENT_INTEGRATIONS_DIR = "/opt/cyops-integrations"
AGENT_CONNECTORS_DIR = "/opt/cyops/configs/integrations/connectors"


def connector_folder(name: str, version: str) -> str:
    """The folder the agent unpacks a connector into: name_1_2_3."""
    return f"{name}_{version.replace('.', '_')}"


def add_connectors_commands(list_path: str, connectors: list) -> list[str]:
    """The installer's own connector steps, for a running agent.

    The installer writes connectors.json, runs ``manage.py install_connector``
    (which fetches each package from the main box and reports to FortiSOC),
    then pip-installs each connector's requirements. Running only these steps
    adds connectors without a new installer: no private key leaves FortiSOC
    and the agent services keep running."""
    py = f"{AGENT_INTEGRATIONS_DIR}/.env/bin/python"
    cmds = [f"chown fortisoar {_sh_quote(list_path)}",
            f"cd {AGENT_INTEGRATIONS_DIR} && sudo -u fortisoar {py} integrations/manage.py "
            f"install_connector --connectors_path {_sh_quote(list_path)}"]
    for c in connectors:
        req = f"{AGENT_CONNECTORS_DIR}/{connector_folder(c['name'], c['version'])}/requirements.txt"
        cmds.append(f"if [ -s {_sh_quote(req)} ]; then sudo -u fortisoar {py} -m pip install -q "
                    f"-r {_sh_quote(req)}; fi")
    return cmds


def _wait_agent_connector(fsr: "FSRClient", agent_id: str, name: str, version: str,
                          timeout_s: int = 300) -> str:
    path = (f"/api/integration/connectors/agents/{urllib.parse.quote(name)}/"
            f"{urllib.parse.quote(version)}/?format=json&active=true")
    deadline = time.time() + timeout_s
    state = "pending"
    while time.time() < deadline:
        try:
            rows = fsr._req("POST", path, body={}, expect=(200,))
        except FSRError:
            rows = []
        if isinstance(rows, dict):
            rows = rows.get("data") or rows.get("hydra:member") or []
        state, _ = _agent_install_state(rows, agent_id)
        if state != "pending":
            return state
        time.sleep(3)
    return state


def agent_answers(fsr: "FSRClient", agent_uuid: str, timeout_s: int = 60) -> bool:
    """Real liveness: ask for a heartbeat, then look for a fresh healthCheckLastSync.
    The Online badge alone is stale."""
    rec = fsr.get_agent(agent_uuid) or {}
    before = rec.get("healthCheckLastSync")
    try:
        fsr._req("GET", f"/api/integration/agent-heartbeat/{urllib.parse.quote(str(rec.get('agentId')))}/",
                 expect=(200, 201, 202, 204))
    except FSRError as e:
        log.info("heartbeat request failed: %s", e)
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        time.sleep(3)
        now = (fsr.get_agent(agent_uuid) or {}).get("healthCheckLastSync")
        if now and now != before:
            return True
    return False


def add_connectors(args) -> int:
    if not args.connectors:
        raise ConfigError("--action add-connectors needs --connectors")
    fsr = FSRClient(args.fsoc_host, args.fsoc_user, args.fsoc_pass,
                    api_key=args.fsoc_api_key, ready_timeout_s=args.ready_timeout)
    fsr.authenticate()
    names = validate_connectors(args.connectors, list_catalog_connectors(fsr))
    wanted = []
    for item in names.split(","):
        n, _, v = item.strip().partition(":")
        if n:
            wanted.append({"name": n, "version": v})
    connectors = [c for c in normalize_connectors(fsr, wanted) if c["name"] != BRIDGE_CONNECTOR]
    if not connectors:
        raise ConfigError("none of those connectors is installed on the main box, so the "
                          "agent can't get them; install them on FortiSOC first")
    require_concrete_versions(connectors, "add-connectors")

    with _make_vm(args) as vm:
        state = inspect_agent_vm(vm, args.agent_name or "")
        if not state.installed or not state.agentId:
            raise AgentVMError("no provisioned agent on this host; run --action provision first")
        record = next((a for a in fsr.list_agents() if a.get("agentId") == state.agentId), None)
        if record is None:
            raise ConfigError(f"this host's agent ({state.agentId}) has no FortiSOC record")
        log.step("Adding %s to agent %s", ", ".join(f"{c['name']} {c['version']}" for c in connectors),
                 record.get("name"))
        if args.dry_run:
            log.step("dry run: not changing the agent")
            return 0
        stage = _stage_dir(vm)
        try:
            list_path = f"{stage}/connectors.json"
            vm.upload(json.dumps(connectors).encode(), list_path, mode=0o644, sudo=True)
            # stage is 0700 root: the fortisoar user needs to read the list.
            vm.run(f"chmod 711 {_sh_quote(stage)}", sudo=True, timeout=15)
            dc = _sh_quote(state.docker_container or "")
            if state.is_docker:
                # Same steps inside the agent container, with the list copied in.
                vm.run(f"docker exec {dc} mkdir -p {_sh_quote(stage)} && "
                       f"docker cp {_sh_quote(list_path)} {dc}:{_sh_quote(list_path)}",
                       sudo=True, timeout=60)
            try:
                for cmd in add_connectors_commands(list_path, connectors):
                    if state.is_docker:
                        cmd = f"docker exec {dc} bash -c {_sh_quote(cmd)}"
                    vm.run(cmd, sudo=True, timeout=900)
            finally:
                if state.is_docker:
                    vm.run(f"docker exec {dc} rm -rf {_sh_quote(stage)}", sudo=True,
                           check=False, timeout=30)
        finally:
            _drop_stage(vm, stage)

    failed = []
    for c in connectors:
        verdict = _wait_agent_connector(fsr, state.agentId, c["name"], c["version"])
        log.step("  %s %s: %s", c["name"], c["version"], verdict)
        if verdict != "completed":
            failed.append(c["name"])
    alive = agent_answers(fsr, record["uuid"])
    log.step("Agent answers a heartbeat: %s", "yes" if alive else "NO")
    return 0 if not failed and alive else 4


def status(args) -> int:
    fsr = FSRClient(args.fsoc_host, args.fsoc_user, args.fsoc_pass,
                    api_key=args.fsoc_api_key,
                    ready_timeout_s=args.ready_timeout)
    fsr.authenticate()
    with _make_vm(args) as vm:
        state = inspect_agent_vm(vm)
        print(f"AGENT VM ({args.agent_host}): {state}")

        # PG service state
        rc, pg_active, _ = vm.run("systemctl is-active postgresql-16",
                                  sudo=True, check=False, timeout=5)
        rc, pg_data, _ = vm.run("test -s /var/lib/pgsql/16/data/PG_VERSION && echo present || echo missing",
                                sudo=True, check=False, timeout=5)
        print(f"  postgres-16: service={pg_active.strip()!r} data_dir={pg_data.strip()}")

        # cyops_utilities on-disk state
        rc, link_target, _ = vm.run(
            "readlink /opt/cyops-integrations/integrations/connectors/cyops_utilities "
            "2>/dev/null || echo MISSING",
            sudo=True, check=False, timeout=5)
        link_target = link_target.strip()
        if link_target == "MISSING":
            print("  cyops_utilities (disk): not installed")
        else:
            rc, ver, _ = vm.run(
                f"python3 -c 'import json;print(json.load(open(\"{link_target}/info.json\")).get(\"version\",\"?\"))' "
                "2>/dev/null || echo '?'",
                sudo=True, check=False, timeout=5)
            print(f"  cyops_utilities (disk): {link_target} version={ver.strip()}")

    print(f"\nFSoC ({args.fsoc_host}) masterId={fsr.self_agent_id}")

    # Match this VM's agentId against FSoC records to surface provisioned/
    # orphan state explicitly instead of making the user eyeball it.
    matching = None
    if state.agentId:
        for a in fsr.list_agents():
            if a.get("agentId") == state.agentId:
                matching = a
                break
        if matching:
            print(f"  Provisioning: PROVISIONED (VM agentId matches FSoC uuid "
                  f"{matching['uuid']})")
        else:
            print(f"  Provisioning: ORPHAN (VM has agentId={state.agentId} but no "
                  f"matching FSoC record -- run --action provision to recover)")
    elif state.installed:
        print("  Provisioning: TEARDOWN/CLEAN-SLATE (RPM installed, creds wiped; "
              "ready for --action provision)")
    else:
        print("  Provisioning: NOT INSTALLED")

    # FSoC-side cyops_utilities registration for THIS agent
    if state.agentId:
        try:
            rows = fsr._req(
                "POST",
                "/api/integration/connectors/agents/cyops_utilities/3.7.1/"
                "?format=json&active=true",
                body={}, expect=(200,))
            mine = next((r for r in (rows or []) if r.get("agent") == state.agentId), None)
            if mine:
                rs = (mine.get("remote_status") or {}).get("status", "?")
                print(f"  cyops_utilities (FSoC): status={mine.get('status')!r} "
                      f"remote_status={rs!r} version={mine.get('conn_version')}")
            else:
                print("  cyops_utilities (FSoC): no registration row for this agent")
        except Exception as e:
            print(f"  cyops_utilities (FSoC): lookup failed ({e})")

    print("\nFSoC agents:")
    for a in fsr.list_agents():
        h = (a.get("configurationHealth") or {}).get("itemValue") or ""
        d = (a.get("description") or "")[:60]
        marker = " *THIS VM*" if a is matching else ""
        print(f"  {a['uuid']}  name={a.get('name'):30}  health={h:35}  desc={d!r}{marker}")
    return 0


def _find_existing_agent_for_host(fsr: FSRClient, owned: set[str],
                                  agentId: Optional[str]) -> Optional[dict]:
    """Find this box's record: the installed agentId, else one we created.

    A host= tag match is NOT ours -- cloned boxes share a hostname, and a
    record adopted that way is later retired (deleted) as the "old" one."""
    agents = fsr.list_agents()
    for a in agents:
        if agentId and a.get("agentId") == agentId:
            return a
    for a in agents:
        if a["uuid"] in owned:
            return a
    return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def parse_args(argv: Optional[list] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=__doc__,
        epilog=(
            "Actions:\n"
            "  provision    Bring the VM to 'Remote Node Connected' on FSoC. (default)\n"
            "  teardown     Unbind from FSoC + light wipe of FSoC-tied creds. RPM, PG\n"
            "               auth, and logs preserved. Add --purge-logs to also scrub\n"
            "               agent logs, journal, per-run logs, and bash history.\n"
            "  clean-slate  teardown + always purge logs/journal/history. For dev iteration.\n"
            "  uninstall    Full wipe -- RPMs, /opt/cyops*, /var/log/cyops, PG role.\n"
            "               Use to re-test the from-scratch install path.\n"
            "  status       Print VM + FSoC state. No changes.\n"
            "  add-connectors  Install --connectors on the agent already on this host\n"
            "               (they must be installed on the main box). No new installer.\n"
        ),
    )

    # ---- Action ----
    g_action = p.add_argument_group("Action")
    g_action.add_argument("--action",
                          choices=("provision", "teardown", "clean-slate", "uninstall", "status", "add-connectors"),
                          default="provision",
                          help="What to do. See 'Actions' below. Default: provision")

    # ---- FortiSOC connection ----
    g_fsoc = p.add_argument_group("FortiSOC connection")
    g_fsoc.add_argument("--fsoc-host", default="",
                        help="FortiSOC (or FortiSOAR) appliance hostname/IP. "
                             "If omitted on an interactive TTY, you'll be prompted.")
    g_fsoc.add_argument("--fsoc-api-key", default=os.environ.get("FSOC_API_KEY", ""),
                        help="FortiSOC API key. Prefer the FSOC_API_KEY environment "
                             "variable or --fsoc-api-key-file: a flag value is visible "
                             "to other users in `ps` and in shell history. The key MUST "
                             "be created with SOC Team selected -- otherwise the installer "
                             "callback is dropped by team-scoping. See docs/API_KEY_SETUP.md.")
    g_fsoc.add_argument("--fsoc-api-key-file", default=os.environ.get("FSOC_API_KEY_FILE", ""),
                        help="File holding the API key (must be chmod 600). Preferred over "
                             "--fsoc-api-key.")
    g_fsoc.add_argument("--fsoc-user", default="csadmin",
                        help="Username for password-auth fallback. Ignored when "
                             "--fsoc-api-key is set. Default: csadmin")
    g_fsoc.add_argument("--fsoc-pass", default=os.environ.get("FSOC_PASS", ""),
                        help="Password for password-auth fallback (prefer FSOC_PASS or "
                             "--fsoc-pass-file). Ignored when --fsoc-api-key is set.")
    g_fsoc.add_argument("--fsoc-pass-file", default=os.environ.get("FSOC_PASS_FILE", ""),
                        help="File holding the password-auth password (chmod 600).")
    g_fsoc.add_argument("--fsoc-ca-file", default=os.environ.get("FSOC_CA_BUNDLE", ""),
                        help="PEM CA bundle that signs the FortiSOC certificate. Use this "
                             "instead of --insecure whenever you can.")
    g_fsoc.add_argument("--insecure", action="store_true",
                        default=_env_flag("FSOC_INSECURE"),
                        help="Do NOT verify the FortiSOC TLS certificate (self-signed lab "
                             "appliances). Also FSOC_INSECURE=1. Off by default.")
    g_fsoc.add_argument("--sme-host", default="",
                        help="Hostname the agent uses to dial SME (must match FSoC "
                             "cert CN). Default: extracted from FSR's router certificate.")

    # ---- Agent VM (local vs remote) ----
    g_vm = p.add_argument_group(
        "Agent VM",
        "Default runs LOCALLY (script must be on the agent VM as root). "
        "Pass --remote to drive a remote VM over SSH instead.",
    )
    g_vm.add_argument("--remote", action="store_true",
                      help="Drive a remote agent VM over SSH (lab-admin workflows). "
                           "Default is local execution.")
    g_vm.add_argument("--agent-host", default="",
                      help="Agent VM hostname/IP. Required with --remote; "
                           "informational in local mode.")
    g_vm.add_argument("--agent-ssh-user", default="root",
                      help="SSH user for --remote. Default: root")
    g_vm.add_argument("--agent-ssh-pass", default="",
                      help="SSH password for --remote. Prefer AGENT_SSH_PASS or "
                           "--agent-ssh-pass-file (flag values show in `ps`).")
    g_vm.add_argument("--agent-ssh-pass-file", default=os.environ.get("AGENT_SSH_PASS_FILE", ""),
                      help="File holding the SSH password (chmod 600).")
    g_vm.add_argument("--agent-ssh-port", type=int, default=22,
                      help="SSH port for --remote. Default: 22")
    g_vm.add_argument("--agent-sudo-pass", default="",
                      help="sudo password for --remote. Defaults to the SSH password. "
                           "Prefer AGENT_SUDO_PASS or --agent-sudo-pass-file.")
    g_vm.add_argument("--agent-sudo-pass-file", default=os.environ.get("AGENT_SUDO_PASS_FILE", ""),
                      help="File holding the sudo password (chmod 600).")
    g_vm.add_argument("--ssh-known-hosts", default=os.environ.get("SSH_KNOWN_HOSTS", ""),
                      help="OpenSSH known_hosts file for --remote. Default: ~/.ssh/known_hosts. "
                           "The VM's host key must already be recorded there.")
    g_vm.add_argument("--ssh-accept-new", action="store_true",
                      help="For --remote: trust an unseen SSH host key on first use. Off by "
                           "default; a changed key is always refused.")

    # ---- Naming & tagging on the FSoC record ----
    g_meta = p.add_argument_group("FSoC record naming & tagging")
    g_meta.add_argument("--agent-name", default="",
                        help="Display name in FSoC UI. Default: lab-<agent-host>")
    g_meta.add_argument("--tag", action="append", default=[],
                        help="Extra k=v tag attached to the FSoC record's description "
                             "for traceability. Repeatable. Example: "
                             "--tag student=alice --tag cohort=2026Q2")

    # ---- Provision-time installer options ----
    g_install = p.add_argument_group("Provision: installer options")
    g_install.add_argument("--installer-type", choices=("bash", "docker"), default="docker",
                           help="Fresh-install preference. docker (default) runs the "
                                "Docker Compose installer -- with the pre-baked agent "
                                "image, else letting it download the image -- and falls "
                                "back to the Bash Script installer; bash skips docker.")
    g_install.add_argument("--connectors", default="",
                           help="Comma-separated connector list to bundle into the "
                                "installer (e.g. 'cyops_utilities:3.7.1,fsr-agent-"
                                "communication-bridge'). If unset, auto-detected from "
                                "the VM's existing connectors.json so a repoint "
                                "preserves the previously-installed connectors.")
    g_install.add_argument("--force", action="store_true",
                           help="Skip the idempotent no-op short-circuit; always "
                                "create a new FSoC record and run the repoint/install "
                                "path even if the VM already targets this FSoC healthily.")

    # ---- Teardown / clean-slate behavior ----
    g_tear = p.add_argument_group("Teardown / clean-slate options")
    g_tear.add_argument("--keep-vm-state", action="store_true",
                        help="On teardown, leave cyops-integrations-agent running.")
    g_tear.add_argument("--keep-creds", action="store_true",
                        help="On teardown, preserve agent_config.yml / ca_cert.pem / "
                             "client-cert.pem / client-key.pem / "
                             "PASSWORD_ENCRYPTION_KEY. Default is to wipe them so the "
                             "VM can be snapshotted as a clean agent template.")
    g_tear.add_argument("--purge-logs", action="store_true",
                        help="On teardown, also scrub agent logs "
                             "(/var/log/cyops/cyops-integrations/), the systemd "
                             "journal, this script's per-run .log files, and "
                             "~/.bash_history. Equivalent to the log-scrub half of "
                             "--action clean-slate, without escalating to clean-slate.")

    # ---- Output & runtime behavior ----
    g_run = p.add_argument_group("Output & runtime")
    g_run.add_argument("--dry-run", action="store_true",
                       help="Print what would happen without changing state.")
    g_run.add_argument("--verbose", "-v", action="store_true",
                       help="DEBUG-level logging.")
    g_run.add_argument("--no-cleanup", action="store_true",
                       help="Skip cleanup of stale lab-managed records on success.")
    g_run.add_argument("--ready-timeout", type=int, default=300, metavar="SECONDS",
                       help="Wait up to SECONDS for the FSoC HTTPS endpoint and the "
                            "agent VM SSH endpoint to become reachable before "
                            "failing. Set 0 to fail fast. Default: 300")
    g_run.add_argument("--log-file", default="",
                       help="Default: ./provision-fsoc-agent-<ts>.log in cwd (created 0600)")

    return p.parse_args(argv)


_SECRET_FLAGS = ("--fsoc-api-key", "--fsoc-pass", "--agent-ssh-pass", "--agent-sudo-pass")


def _resolve_secrets(args) -> None:
    """Fill secrets from their *-file options (chmod 600 enforced)."""
    if args.fsoc_api_key_file:
        args.fsoc_api_key = read_secret_file(args.fsoc_api_key_file, "API key")
    if args.fsoc_pass_file:
        args.fsoc_pass = read_secret_file(args.fsoc_pass_file, "FortiSOC password")
    if args.agent_ssh_pass_file:
        args.agent_ssh_pass = read_secret_file(args.agent_ssh_pass_file, "SSH password")
    if args.agent_sudo_pass_file:
        args.agent_sudo_pass = read_secret_file(args.agent_sudo_pass_file, "sudo password")
    args.agent_sudo_pass = args.agent_sudo_pass or os.environ.get("AGENT_SUDO_PASS", "")
    args.agent_ssh_pass = args.agent_ssh_pass or os.environ.get("AGENT_SSH_PASS", "")


def main(argv: Optional[list] = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else list(argv)
    args = parse_args(argv)
    shown = [f for f in _SECRET_FLAGS
             if any(a == f or a.startswith(f + "=") for a in raw_argv)]
    if shown:
        print("warning: secret passed on the command line (" + ", ".join(shown) + "); it is "
              "visible in `ps` and shell history. Use the environment variable or the "
              "matching *-file option instead.", file=sys.stderr)
    try:
        _resolve_secrets(args)
    except ConfigError as e:
        sys.exit(f"error: {e}")
    if args.insecure:
        os.environ["FSOC_INSECURE"] = "1"
        print("warning: TLS certificate verification is OFF (--insecure / FSOC_INSECURE=1)",
              file=sys.stderr)
    if args.fsoc_ca_file:
        if not os.path.isfile(args.fsoc_ca_file):
            sys.exit(f"error: --fsoc-ca-file {args.fsoc_ca_file} does not exist")
        os.environ["FSOC_CA_BUNDLE"] = args.fsoc_ca_file
    if args.ssh_known_hosts and args.remote and not os.path.isfile(args.ssh_known_hosts):
        sys.exit(f"error: --ssh-known-hosts {args.ssh_known_hosts} does not exist")

    # Normalize host: tolerate users pasting a full URL ("https://x/", "http://x")
    # straight from the browser bar. Strip scheme, trailing slash, and any path.
    def _normalize_host(h: str) -> str:
        h = h.strip()
        for prefix in ("https://", "http://"):
            if h.lower().startswith(prefix):
                h = h[len(prefix):]
                break
        h = h.split("/", 1)[0]      # drop any /path
        return h.rstrip(":").strip()
    args.fsoc_host = _normalize_host(args.fsoc_host)

    # Interactive prompts for missing host/key (only when on a TTY, so scripts
    # and CI still fail fast instead of hanging on stdin).
    if not args.fsoc_host:
        if sys.stdin.isatty():
            args.fsoc_host = _normalize_host(
                input("FortiSOC host (e.g. fsoc.example.com): "))
        if not args.fsoc_host:
            sys.exit("error: --fsoc-host is required (or run interactively).")
    if not HOST_PORT_RE.match(args.fsoc_host):
        sys.exit(f"error: invalid --fsoc-host {args.fsoc_host[:80]!r}")
    if not args.fsoc_api_key and not args.fsoc_pass:
        if sys.stdin.isatty():
            import getpass
            args.fsoc_api_key = getpass.getpass(
                "FortiSOC API key (input hidden; leave blank to use --fsoc-pass): ").strip()
        if not args.fsoc_api_key and not args.fsoc_pass:
            sys.exit("error: must supply an API key (FSOC_API_KEY, --fsoc-api-key-file) "
                     "or --fsoc-pass.")

    if args.agent_name:
        try:
            validate_agent_name(args.agent_name)
        except ConfigError as e:
            sys.exit(f"error: {e}")
    if args.remote:
        if not args.agent_host or not args.agent_ssh_pass:
            if sys.stdin.isatty() and args.agent_host and not args.agent_ssh_pass:
                import getpass
                args.agent_ssh_pass = getpass.getpass(f"SSH password for {args.agent_ssh_user}@"
                                                      f"{args.agent_host} (hidden): ")
            if not args.agent_host or not args.agent_ssh_pass:
                sys.exit("error: --remote requires --agent-host and an SSH password "
                         "(AGENT_SSH_PASS, --agent-ssh-pass-file, or --agent-ssh-pass).")
        try:
            args.agent_host = validate_hostname(args.agent_host, "--agent-host")
        except ConfigError as e:
            sys.exit(f"error: {e}")
    else:
        # local mode -- default agent-host to this machine's hostname for the
        # FSoC record's `name` and `description` fields. Doesn't affect routing.
        if not args.agent_host:
            args.agent_host = socket.gethostname() or "localhost"

    log_path = Path(args.log_file or
                    f"provision-fsoc-agent-{int(time.time())}.log")
    setup_logging(log_path, args.verbose)
    log.info("=== provision_agent.py action=%s agent=%s fsoc=%s ===",
             args.action, args.agent_host, args.fsoc_host)
    log.info("FSoC=%s  agent VM=%s", args.fsoc_host, args.agent_host)
    log.info("log file: %s", log_path)
    log.step("%s: agent=%s  fsoc=%s  (full log: %s)",
             args.action, args.agent_host, args.fsoc_host, log_path)

    try:
        if args.action == "provision":
            return provision(args)
        elif args.action == "teardown":
            return teardown(args)
        elif args.action == "clean-slate":
            return clean_slate(args)
        elif args.action == "uninstall":
            return uninstall(args)
        elif args.action == "status":
            return status(args)
        elif args.action == "add-connectors":
            return add_connectors(args)
    except ConfigError as e:
        log.error("CONFIG ERROR: %s", e)
        return 1
    except FSRError as e:
        log.error("FSoC ERROR: %s", e)
        return 2
    except AgentVMError as e:
        log.error("AGENT VM ERROR: %s", e)
        return 3
    except VerifyTimeout as e:
        log.error("VERIFY TIMEOUT: %s", e)
        return 4
    except Exception as e:
        log.exception("UNEXPECTED ERROR: %s", e)
        return 1


if __name__ == "__main__":
    sys.exit(main())
