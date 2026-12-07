# fsoc-agent-provisioner: full reference

Provisions a FortiSOC / FortiSOAR **execution agent** (the "remote node" that runs
connector actions for playbooks) and brings it to *Remote Node Connected*.
It runs in two forms:

- **`provision_agent.py`**, a stdlib-only command line tool. Run it on the agent
  VM as root (local mode), or from any machine that can SSH to the VM (`--remote`).
- **A web UI** that wraps the same provisioner. It has a login, a provisioning
  form that streams the run's output, and a **Manage** view that lists an agent's
  connectors, installs more from the catalog, and creates or edits connector
  configurations on that agent.

The provisioner is idempotent. It reuses an agent that already points at the hub,
replaces an agent this box created, and refuses to touch a record it did not create.

> Connector versions: the provisioner only ever sends real, numeric catalog
> versions to FortiSOC. A `latest` record breaks later connector imports on the hub.

## Quick start: command line on the agent VM

Requires Python 3.10+. No third-party packages in local mode.

```bash
git clone https://github.com/<your-org>/fsoc-agent-provisioner.git
cd fsoc-agent-provisioner
export FSOC_API_KEY='<your-api-key>'     # or --fsoc-api-key-file <chmod 600 file>
sudo -E python3 provision_agent.py --fsoc-host fsoc.example.com \
    --fsoc-ca-file /path/to/fortisoc-ca.pem
```

The key needs SOC Team and Full Admin (or an equivalent role). See
[docs/API_KEY_SETUP.md](API_KEY_SETUP.md).

Drive a remote VM over SSH instead (needs `paramiko`: `pip install -r web/requirements.txt`):

```bash
export FSOC_API_KEY='<your-api-key>' AGENT_SSH_PASS='<ssh-password>'
python3 provision_agent.py --remote --fsoc-host fsoc.example.com \
    --agent-host agent.example.com --ssh-known-hosts ~/.ssh/known_hosts
```

Run `python3 provision_agent.py --help` for every option.

## Quick start: web UI in Docker (provisions remote VMs over SSH)

```bash
docker build -t fsoc-agent-provisioner .

cp .env.example .env            # edit: admin password, FSOC_ALLOWED_HOSTS, FSOC_HOST, FSOC_API_KEY
mkdir -p data && sudo chown 10001:10001 data     # the container runs as uid 10001
ssh-keyscan agent.example.com > known_hosts      # record the agent VM's host key, then check it

docker run --rm -p 127.0.0.1:8080:8080 \
  --env-file .env \
  -v "$PWD/data:/data" \
  -v "$PWD/known_hosts:/run/secrets/known_hosts:ro" \
  fsoc-agent-provisioner
```

Open <http://127.0.0.1:8080>. If you did not set `PROVISIONER_ADMIN_PASSWORD`,
the first start prints a generated password once. Only its hash is kept in
`data/`.

The image has no Docker socket and runs as a non-root user. It can only do
remote (`--remote`) provisioning.

## Quick start: web UI from source (development)

```bash
python3 -m venv .venv
.venv/bin/pip install -r web/requirements.txt
export PROVISIONER_ADMIN_PASSWORD='<choose-a-long-password>'
export FSOC_ALLOWED_HOSTS=fsoc.example.com
.venv/bin/python web/server.py          # http://127.0.0.1:8080
```

Do not `source` a `.env` file: a password hash contains `$`. Use `--env-file`
with Docker, or export variables one at a time.

## Configuration

Web UI (environment; `.env.example` has every value):

| Variable | Default | Meaning |
|---|---|---|
| `PROVISIONER_HOST` / `PROVISIONER_PORT` | `127.0.0.1` / `8080` | Bind address. The image sets `0.0.0.0`. |
| `PROVISIONER_MODE` | `remote` | `remote` = SSH to agent VMs. `local` = run the provisioner on this host as root (on-box lab use; not for containers). |
| `PROVISIONER_DATA_DIR` | `./data` | Saved state (`fsoc.env`), admin hash, run logs. Owner-only files. |
| `PROVISIONER_ADMIN_PASSWORD` | unset | Admin password. Or set `PROVISIONER_ADMIN_PASSWORD_HASH` (create one with `python3 web/auth.py --hash`). If neither is set, one is generated and printed once. |
| `PROVISIONER_SESSION_HOURS` | `8` | Session lifetime. Sessions live in memory: a restart logs everyone out. |
| `PROVISIONER_COOKIE_SECURE` | `0` | Set `1` when the UI is served over HTTPS. |
| `PROVISIONER_ALLOWED_ORIGINS` | unset | Extra origins allowed for state-changing requests. |
| `PROVISIONER_VERBOSE` | `0` | Pass `--verbose` to the provisioner. |
| `FSOC_ALLOWED_HOSTS` | **none** | Comma list of FortiSOC hosts the UI may contact. `.example.com` matches subdomains. Empty means the UI contacts nothing. |
| `FSOC_HOST` | unset | Default FortiSOC host (also remembered after a successful run). |
| `FSOC_API_KEY` / `FSOC_API_KEY_FILE` | unset | FortiSOC API key used by the form and the Manage view. Never sent to the browser. |
| `FSOC_CA_BUNDLE` | unset | CA file that signs the FortiSOC certificate. |
| `FSOC_INSECURE` | `0` | `1` turns off certificate verification (self-signed lab appliances). Explicit opt-in. |
| `SSH_KNOWN_HOSTS` | `~/.ssh/known_hosts` | Known-hosts file for `--remote` SSH. |
| `PROVISION_AGENT_SCRIPT` | repo copy | Path to `provision_agent.py`. |

Provisioner (CLI): `--fsoc-host`, `--fsoc-api-key` / `FSOC_API_KEY` /
`--fsoc-api-key-file`, `--fsoc-ca-file` / `FSOC_CA_BUNDLE`, `--insecure` /
`FSOC_INSECURE`, `--remote`, `--agent-host`, `--agent-ssh-user`,
`--agent-ssh-pass` / `AGENT_SSH_PASS` / `--agent-ssh-pass-file`,
`--agent-sudo-pass` / `AGENT_SUDO_PASS` / `--agent-sudo-pass-file`,
`--ssh-known-hosts`, `--ssh-accept-new`, `--agent-name`, `--connectors`,
`--installer-type docker|bash`, `--force`, `--action provision|status|teardown|clean-slate|uninstall|add-connectors`.

To add connectors to an agent that is already running, use `--action add-connectors
--connectors whois-rdap,code-snippet` with the same agent host options.
Secret flags still work but print a warning, because a command-line value is
visible in `ps` and in shell history.

## The Manage view

After an agent is provisioned (or once `FSOC_HOST`/`FSOC_API_KEY` are set), the
**Manage** tab uses the same API key to:

- **List agents** on the FortiSOC, excluding the hub's own record.
- **Check now** asks an agent to answer a heartbeat. "Last answered" is the time
  of the agent's most recent reply. Health alone is not liveness.
- **List connectors** installed on an agent, with their configurations.
- **Install a connector** on the agent. Only connectors installed on FortiSOC
  itself are offered, at that version: an agent gets its packages from there.
  The install runs the agent installer's own connector steps on the agent host
  (`manage.py install_connector`, then the connector's pip requirements), over
  SSH in remote mode, so it asks for the agent's SSH login. No new installer is
  downloaded and the agent keeps running. FortiSOC's own push to an agent is not
  used: it stays "in-progress". Uninstall is not offered: it does not work
  reliably when the agent is offline.
- **Create or edit a configuration** for an agent-bound connector. The form is
  built from the connector's schema. A blank secret keeps the stored value.
  Secret fields are never sent back to the browser. A configuration that belongs
  to another agent or to the hub cannot be edited from here.
- **Health check** a configuration. For agent-bound connectors the check can take up to two minutes.

## Security model

See [SECURITY.md](../SECURITY.md) for the full list. In short:

- Login is required for every API route. Passwords are stored as scrypt hashes.
  Logins are rate-limited per client. Sessions are server-side and expire.
- State-changing requests need `X-Requested-With`, plus a matching `Origin` when one is sent.
- The FortiSOC host must be on `FSOC_ALLOWED_HOSTS`. Host-level errors reach the browser as one generic message.
- TLS verification is on everywhere. Turning it off is an explicit opt-in.
- Secrets reach the provisioner through its environment or 0600 files, and reach
  the agent VM on stdin. Logs and the browser stream are redacted.
- Staging directories on the agent VM are private (0700) and removed afterwards.
  SSH host keys are checked against known_hosts.

## Tests

```bash
.venv/bin/pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
```

The suite covers login and hashing, the rate limit and session expiry, CSRF,
login on every `/api` route, the host allowlist, generic errors, the connector
version guards, redaction, file permissions, TLS defaults, and the Manage view
against a fake FortiSOC. It does not contact a real FortiSOC or agent.

## Repository layout

```
provision_agent.py       the provisioner (stdlib in local mode)
web/server.py            FastAPI app: routes, provisioning runs, Manage view
web/auth.py              password hashing, login rate limit, sessions
web/manage.py            schema and configuration handling (secret-safe)
web/app_config.py        settings and the saved-state file
web/static/              single-page UI (index.html, app.js, app.css)
tests/                   pytest suite
ansible/                 example playbook (uses the same FortiSOC API; review before use)
docs/API_KEY_SETUP.md    how to create the FortiSOC API key
dev/                     privileged test infrastructure (not part of the product)
```

## Limits

- The FortiSOC installer runs as root on the agent VM. Only point this tool at
  a FortiSOC you trust.
- The web UI has one shared admin login and in-memory sessions. Run it behind TLS
  and a network you control.
- One provisioning run at a time.
- The Ansible playbook is an example. It has not been re-validated against every release.

## End-to-end test (CI)

`.github/workflows/e2e.yml` provisions a real agent on a throwaway Rocky 9
container (systemd + sshd, `dev/Dockerfile.e2e-target`) through `--remote`,
checks that the agent answers a FortiSOC heartbeat, then tears it down and
confirms the agent record is gone. It runs by hand (**Actions → e2e → Run
workflow**) or weekly, never on pull requests.

It needs two secrets in the repository's `e2e` environment, for a FortiSOC or
FortiSOAR you may create and delete agents on:

```
gh secret set FSOC_HOST    --env e2e   # e.g. fsoc.example.com
gh secret set FSOC_API_KEY --env e2e
```
