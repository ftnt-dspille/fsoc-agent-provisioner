# Creating a FortiSOC API key for `provision_agent.py`

The provisioner and the web UI both use one FortiSOC API key. Store it with
`FSOC_API_KEY` in the environment or in a `chmod 600` file (`FSOC_API_KEY_FILE`),
never on the command line.

API-key auth is machine auth -- no interactive login, no
MFA prompt, no SSO redirect -- so it works against FortiSOC appliances that
have any of those enabled on regular users.

## TL;DR

1. **Settings (gear icon, top-right) → Access Keys → API Key tab**
2. Click **New API Key**
3. Fill in:
   - **Name**: anything, e.g. `provisioner`
   - **Valid Till**: number of days, e.g. `365`
   - **Teams**: check **SOC Team**
   - **Roles**: check **Full Admin** (easy mode), or see "tight mode"
     below
4. Save → a popup shows the key with the warning *"There will be no way to
   ever see the API key again without regenerating new key."* Copy it now.
5. Run the provisioner:

   ```bash
   export FSOC_API_KEY='<paste-key>'        # or FSOC_API_KEY_FILE=/path/to/chmod-600-file
   export AGENT_SSH_PASS='<ssh-password>'  # remote mode only
   python3 provision_agent.py --remote \
       --fsoc-host fsoc.example.com \
       --agent-host agent.example.com
   ```

That's the whole flow. The rest of this doc explains *why* you pick those
specific values and what goes wrong if you don't.

## Why SOC Team matters

Creating the agent record only needs basic permissions, but the
**installer-download** endpoint (`POST /api/integration/agent-installer/`)
relies on a server-side callback chain:

```
provision_agent.py
  └─ POST /api/3/agents  (cyops-api creates the record)
       └─ AgentSubscriber publishes a "new agent" event to RabbitMQ
            └─ cyops-integrations consumes it and seeds its sibling DB
                 └─ provision_agent.py then POSTs /api/integration/agent-installer/
                      └─ cyops-integrations finds the agent in its DB → returns the .bin
```

The consumer that does step 3 is the system **Agent appliance actor**, and it
filters its inbox by team. If the API key is not on a team that the Agent
actor shares, the callback never lands, cyops-integrations never sees the
record, and the installer endpoint returns `400 "Agent <agentId> does not
exists."`

**SOC Team** is the canonical intersection -- the Agent appliance actor lives
there out of the box on every FortiSOC install. Picking SOC Team when you
mint the key is the one-step fix for nearly every "my API key authenticates
but fresh-install 400s" report.

You can multi-select teams on the API key form -- adding additional teams
doesn't break anything, but SOC Team is the only one strictly required for
the provisioner's flows.

## Role: easy mode vs tight mode

The provisioner hits these endpoints. Role permissions gate each one
independently of auth.

| FortiSOC resource | Permission needed | Endpoint(s) |
|---|---|---|
| **Application** | read | `/api/3/routers` |
| **Agent** | read, create, delete | `/api/3/agents` CRUD |
| **People** | read | resolving the appliance Agent actor |

- **Easy mode**: check **Full Admin** when minting the key. Covers
  everything (and a lot more) -- fine for a provisioning host you control.
- **Tight mode**: clone a role in Role Management, grant only the four
  permissions above, save it, and pick that role on the API key form
  instead. Useful when your security policy disallows broad admin roles for
  service accounts.

`FortiSOC Agent` role on the form looks tempting but is wrong -- it's the role
that gets auto-assigned to *agent appliances themselves*, not to clients that
manage agents.

## Verifying the key before running the provisioner

A 10-second smoke test that doesn't touch the agent VM:

```bash
curl -ks -H "Authorization: API-KEY <paste-key>" \
    "https://fsoc.example.com/api/3/agents/973c17df-bb4b-41e5-b59c-a408666fdf27"
```

Expected: HTTP 200 with a JSON body containing `"agentId":"...","name":"Self"...`.

Common failures:

| Response | Meaning | Fix |
|---|---|---|
| `401 {"message":"An authentication exception occurred."}` | Wrong header case (`api-key`, `apikey`, `ApiKey`) or wrong key. Header MUST be `API-KEY` (all caps, hyphen). | Re-copy key from FortiSOC UI; check header capitalization |
| `403 {"type":"AccessDeniedException"}` | Auth passed but the role lacks permissions for that endpoint | Edit the key in Access Keys, pick a role with Agent + Application read |
| `400 "Agent ... does not exists"` (only on installer endpoint) | Team-scoping callback dropped the record before cyops-integrations saw it | Edit the key, add **SOC Team** |
| `404` on `/api/3/agents/973c17df-...` | The Self agent UUID is hardcoded across all FortiSOC installs; if you get 404 the API key genuinely can't see ANY agent records | Pick a role that includes Agent: read |

## Rotating / revoking a key

- **Access Keys → API Key tab** lists every existing key
- Editing a key lets you change teams/roles/expiry but **does not** re-display
  the key value (once issued, the secret is gone from FortiSOC's side too --
  it's stored as a hash)
- **Delete** invalidates the key immediately
- **Regenerate** issues a new value and shows the popup again (copy
  immediately); the old value stops working

## Expiry

Set **Valid Till** to a value that matches your operational rotation cadence,
not to "forever." Pick a window that matches your rotation policy. The provisioner will fail with the same `401` as a wrong key once the
expiry passes -- nothing more graceful, since the appliance treats expired
keys as invalid.
