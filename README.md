# fsoc-agent-provisioner

Sets up a FortiSOC / FortiSOAR **automation agent** on a Linux VM and gets it to
*Remote Node Connected*, then lets you manage its connectors. Use it from a web
page or from the command line.

![Provision an agent](docs/img/provision.png)

## Run the web UI (Docker)

```bash
git clone https://github.com/ftnt-dspille/fsoc-agent-provisioner.git
cd fsoc-agent-provisioner
cp .env.example .env        # set FSOC_HOST, FSOC_API_KEY, FSOC_ALLOWED_HOSTS, an admin password
docker build -t fsoc-agent-provisioner .
mkdir -p data && sudo chown 10001:10001 data
ssh-keyscan agent.example.com > known_hosts      # the agent VM's SSH host key
docker run --rm -p 127.0.0.1:8080:8080 --env-file .env -v "$PWD/data:/data" \
  -v "$PWD/known_hosts:/run/secrets/known_hosts:ro" fsoc-agent-provisioner
```

Open <http://127.0.0.1:8080>, log in, and fill in the form: the agent VM's
address and SSH login, a name, and the connectors you want. The run's output
streams on the page.

The API key needs the SOC Team and Full Admin roles:
[docs/API_KEY_SETUP.md](docs/API_KEY_SETUP.md).

## Manage agents after setup

The **Manage** tab shows every agent and whether it really answers now
(**Check now** asks it), not just FortiSOC's status badge.

![Agents](docs/img/manage-agents.png)

Open an agent to see its connectors, install more, and add or edit connector
configurations.

![Connectors on an agent](docs/img/manage-connectors.png)

Only connectors installed on FortiSOC itself can go onto an agent: the agent
downloads them from there. Install a new one on FortiSOC first.

## Or use the command line

On the agent VM, as root (Python 3.10+, nothing to install):

```bash
export FSOC_API_KEY='<your-api-key>'
sudo -E python3 provision_agent.py --fsoc-host fsoc.example.com
```

Add connectors to an agent that is already running:

```bash
sudo -E python3 provision_agent.py --action add-connectors \
    --fsoc-host fsoc.example.com --connectors whois-rdap,code-snippet
```

Add `--remote --agent-host <vm>` to do either from another machine over SSH.
`python3 provision_agent.py --help` lists every option.

## More

- [Full reference](docs/REFERENCE.md): every setting, the security model, tests, CI.
- [SECURITY.md](SECURITY.md): how secrets and logins are handled.
