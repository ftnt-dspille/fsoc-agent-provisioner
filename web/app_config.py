"""Web UI settings and the saved provisioning state.

Everything comes from environment variables (see .env.example). The saved
state file (``<data dir>/fsoc.env``) remembers the last successful run so the
form and the Manage view can reuse the hub, key and agent name. It is written
owner-only because it holds the API key.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

WEB_DIR = Path(__file__).resolve().parent
REPO_ROOT = WEB_DIR.parent


def _csv(value: Optional[str]) -> tuple[str, ...]:
    return tuple(h.strip().lower() for h in (value or "").split(",") if h.strip())


def _flag(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    host: str = "127.0.0.1"
    port: int = 8080
    mode: str = "remote"                 # "remote" (SSH to agent VMs) or "local" (on the VM, as root)
    provision_script: Path = REPO_ROOT / "provision_agent.py"
    admin_password: str = ""             # plain password from the environment (hashed at startup)
    admin_password_hash: str = ""        # scrypt hash from the environment
    session_hours: float = 8.0
    cookie_secure: bool = False
    allowed_origins: tuple[str, ...] = ()
    verbose: bool = False
    allowed_hosts: tuple[str, ...] = ()  # FortiSOC hosts/suffixes this UI may contact; empty = none
    fsoc_host: str = ""                  # configured hub (env); the saved state fills in the rest
    fsoc_api_key: str = ""               # configured key (env); never sent to the browser
    insecure: bool = False               # passes --insecure to the provisioner
    ca_bundle: str = ""                  # passes --fsoc-ca-file to the provisioner
    ssh_known_hosts: str = ""            # passes --ssh-known-hosts (remote mode)
    max_sessions: int = 50
    block_local_peers: bool = True       # refuse loopback/link-local FortiSOC peers

    @property
    def state_file(self) -> Path:
        return self.data_dir / "fsoc.env"

    @property
    def admin_hash_file(self) -> Path:
        return self.data_dir / "admin.hash"

    @property
    def log_dir(self) -> Path:
        return self.data_dir / "logs"


def load_settings(env: Optional[dict] = None) -> Settings:
    env = os.environ if env is None else env
    mode = (env.get("PROVISIONER_MODE") or "remote").strip().lower()
    if mode not in ("remote", "local"):
        raise ValueError("PROVISIONER_MODE must be 'remote' or 'local'")
    api_key = env.get("FSOC_API_KEY", "").strip()
    if not api_key and env.get("FSOC_API_KEY_FILE"):
        api_key = Path(env["FSOC_API_KEY_FILE"]).read_text().strip()
    origins = _csv(env.get("PROVISIONER_ALLOWED_ORIGINS"))
    return Settings(
        data_dir=Path(env.get("PROVISIONER_DATA_DIR") or (REPO_ROOT / "data")).resolve(),
        host=env.get("PROVISIONER_HOST") or "127.0.0.1",
        port=int(env.get("PROVISIONER_PORT") or 8080),
        mode=mode,
        provision_script=Path(env.get("PROVISION_AGENT_SCRIPT")
                              or (REPO_ROOT / "provision_agent.py")).resolve(),
        admin_password=env.get("PROVISIONER_ADMIN_PASSWORD", ""),
        admin_password_hash=env.get("PROVISIONER_ADMIN_PASSWORD_HASH", "").strip(),
        session_hours=float(env.get("PROVISIONER_SESSION_HOURS") or 8),
        cookie_secure=_flag(env.get("PROVISIONER_COOKIE_SECURE")),
        allowed_origins=origins,
        verbose=_flag(env.get("PROVISIONER_VERBOSE")),
        allowed_hosts=_csv(env.get("FSOC_ALLOWED_HOSTS")),
        fsoc_host=env.get("FSOC_HOST", "").strip(),
        fsoc_api_key=api_key,
        insecure=_flag(env.get("FSOC_INSECURE")),
        ca_bundle=env.get("FSOC_CA_BUNDLE", "").strip(),
        ssh_known_hosts=env.get("SSH_KNOWN_HOSTS", "").strip(),
    )


# ---------------------------------------------------------------------------
# Saved state (fsoc.env style: KEY=value lines, owner-only)
# ---------------------------------------------------------------------------
def read_state(settings: Settings) -> dict[str, str]:
    cfg: dict[str, str] = {}
    try:
        text = settings.state_file.read_text()
    except OSError:
        return cfg
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip()
    return cfg


def write_state(settings: Settings, values: dict[str, str]) -> None:
    """Merge ``values`` into the state file, keeping other keys. Refuses any
    value with a line break: a CR/LF would add its own KEY= line."""
    for k, v in values.items():
        if any(c in v for c in "\r\n\0"):
            raise ValueError(f"refusing to save {k}: value contains a line break")
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    path = settings.state_file
    lines = path.read_text().splitlines() if path.exists() else []
    pending = dict(values)
    out = []
    for line in lines:
        key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
        if key in pending:
            out.append(f"{key}={pending.pop(key)}")
        else:
            out.append(line)
    out += [f"{k}={v}" for k, v in pending.items()]
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write("\n".join(out) + "\n")
    os.replace(tmp, path)
    os.chmod(path, 0o600)


def effective_hub(settings: Settings) -> tuple[str, str, str]:
    """(FortiSOC host, API key, agent name) the UI works against: environment
    first, then the last successful run. The key is never returned to a client."""
    saved = read_state(settings)
    host = settings.fsoc_host or saved.get("FSOC_HOST", "")
    key = settings.fsoc_api_key or saved.get("FSOC_API_KEY", "")
    return host.strip(), key.strip(), saved.get("AGENT_NAME", "").strip()
