# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
"Report a vulnerability" button (Security tab > Advisories). Do not open a
public issue for a vulnerability.

## What this project protects, and how

- **Web UI login.** Every `/api` route except login, session status and logout
  requires a session. The admin password is stored only as an scrypt hash.
  Logins are rate-limited per client. Sessions are random server-side tokens
  (only their digests are kept), HttpOnly, SameSite=Strict, and expire.
- **CSRF.** State-changing requests must carry `X-Requested-With` and, when an
  `Origin` header is present, a matching origin.
- **FortiSOC reach.** The web UI contacts only hosts in `FSOC_ALLOWED_HOSTS`
  (default: none). Loopback and link-local addresses are refused at connect
  time. Host-level errors are returned to the browser as one generic message;
  details go to the server log.
- **TLS.** FortiSOC certificates are verified. Turning verification off needs
  an explicit `--insecure` or `FSOC_INSECURE=1`.
- **Secrets.** API keys and passwords reach the provisioner through its
  environment or 0600 files, not its command line. Secrets are sent to the agent
  VM on stdin, not inside shell commands. Logs and the web stream are redacted.
  The API key is never returned to the browser; connector secret fields are
  shown only as "set" or "not set".
- **SSH to agent VMs.** Host keys are checked against known_hosts. Trusting an
  unknown key needs `--ssh-accept-new`. A changed key is always refused.
- **On the agent VM.** The installer and key material are staged in private
  0700 directories and removed afterwards. Hub-supplied host names are validated
  before they reach `/etc/hosts` or a root shell command.

## Known limits

- The provisioner runs the FortiSOC installer as root on the agent VM. Trust
  the FortiSOC appliance that serves it.
- The admin login is a single shared password. Put the UI behind TLS
  (`PROVISIONER_COOKIE_SECURE=1`) and a network boundary you trust.
- A few agent-VM commands still pass a value (for example the `--import-key` or
  `--encrypt` argument of the agent's key tool) on the VM's process list for the
  length of that one command. Only local users on that VM can see it during the call.
- `dev/` contains privileged test infrastructure. It is not part of the
  provisioner and should not run on shared hosts.
