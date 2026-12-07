"""Manage view against a fake FortiSOC: listing, install, configurations, health check."""
import time

import pytest

import provision_agent as pa
from conftest import CSRF

AGENT_UUID = "11111111-2222-3333-4444-555555555555"
AGENT_ID = "a" * 32
SELF_UUID = "973c17df-bb4b-41e5-b59c-a408666fdf27"
CFG_ID = "66666666-7777-8888-9999-000000000000"
OTHER_CFG_ID = "66666666-7777-8888-9999-000000000001"
SECRET = "SECRET-VALUE-123"
FIELDS = [
    {"name": "server", "type": "text", "required": True, "title": "Server"},
    {"name": "password", "type": "password", "required": True, "title": "Password"},
    {"name": "verify_ssl", "type": "checkbox", "value": True, "title": "Verify SSL"},
]


class FakeHub:
    def __init__(self):
        self.calls = []
        self.put_body = None
        self.post_body = None
        self.install_body = None
        self.heartbeat_agent = None
        self.config_agent = AGENT_ID

    def req(self, fsr, method, path, body=None, expect=(200, 201, 204), timeout=30):
        self.calls.append((method, path))
        if method == "POST" and path.startswith("/api/integration/connector_details/"):
            return {"data": [
                {"id": 7, "name": "fortigate-firewall", "version": "1.0.0", "status": "Completed",
                 "configuration": [{"config_id": CFG_ID, "name": "prod", "default": True,
                                    "config": {"server": "192.0.2.10", "password": SECRET,
                                               "verify_ssl": True}}]},
                {"id": 8, "name": "cyops_utilities", "version": "3.7.1", "status": "Completed",
                 "configuration": []},
            ]}
        if method == "POST" and path.startswith("/api/integration/connectors/fortigate-firewall/1.0.0/"):
            return {"config_schema": {"fields": FIELDS}}
        if method == "GET" and path.startswith("/api/integration/configuration/" + CFG_ID):
            return {"agent": self.config_agent, "connector": 7, "connector_name": None,
                    "connector_version": None, "name": "prod",
                    "health_status": ({"request_id": 42, "status": "Disconnected",
                                       "message": "Invalid endpoint or credentials"}
                                      if getattr(self, "health_ready", False) else {}),
                    "config": {"server": "192.0.2.10", "password": SECRET, "verify_ssl": True}}
        if method == "GET" and path.startswith("/api/integration/configuration/" + OTHER_CFG_ID):
            return {"agent": "someone-elses-agent", "connector_name": "fortigate-firewall",
                    "connector_version": "1.0.0", "config": {}}
        if method == "PUT" and path.startswith("/api/integration/configuration/"):
            self.put_body = body
            return {}
        if method == "POST" and path.startswith("/api/integration/configuration/"):
            self.post_body = body
            return {"config_id": CFG_ID}
        if method == "GET" and path.startswith("/api/integration/connectors/?"):
            catalog = [
                {"name": "fortigate-firewall", "version": "1.0.0", "label": "FortiGate"},
                {"name": "fortigate-firewall", "version": "1.0.1", "label": "FortiGate"},
                {"name": "fortigate-firewall", "version": "latest", "label": "FortiGate"},
                {"name": "cyops_utilities", "version": "3.7.1", "label": "Utilities", "system": True},
            ]
            if "name=" in path:  # the per-name listing filters; the full listing does not
                wanted = path.split("name=")[1].split("&")[0]
                catalog = [c for c in catalog if c["name"] == wanted]
            return {"data": catalog}
        if method == "POST" and path.startswith("/api/integration/install-connector/"):
            self.install_body = body
            return {}
        if method == "POST" and "/api/integration/connectors/agents/" in path:
            return {"data": [{"agent": AGENT_ID, "status": "Completed"}]}
        if method == "GET" and path.startswith("/api/integration/agent-heartbeat/"):
            self.heartbeat_agent = path
            return {"id": 1}
        if method == "GET" and path.startswith("/api/integration/connectors/healthcheck/"):
            if getattr(self, "queued_health", False):
                # FortiSOC agent shape: the check is queued, the answer lands later
                # in the configuration's health_status with the same request id.
                self.health_ready = True
                return {"id": 42, "action": "health-check", "remote_status": {"status": "in-progress"}}
            return {"status": "Available", "message": f"login ok (password {SECRET})"}
        raise AssertionError(f"unexpected FortiSOC call: {method} {path}")


@pytest.fixture
def hub(monkeypatch):
    fake = FakeHub()
    monkeypatch.setattr(pa.FSRClient, "_req", lambda self, *a, **kw: fake.req(self, *a, **kw))
    monkeypatch.setattr(pa.FSRClient, "list_agents", lambda self: [
        {"name": "fsr-self", "uuid": SELF_UUID, "agentId": "s" * 32, "role": "self"},
        {"name": "student-agent", "uuid": AGENT_UUID, "agentId": AGENT_ID, "role": "custom",
         "configurationHealth": {"itemValue": "Remote Node Connected"},
         "healthCheckLastSync": int(time.time()) - 600},
    ])
    monkeypatch.setattr(pa.FSRClient, "get_agent", lambda self, uuid: {
        "name": "student-agent", "uuid": uuid, "agentId": AGENT_ID, "role": "custom"}
        if uuid == AGENT_UUID else {"role": "self"})
    return fake


def _wait_job(client, job_id):
    for _ in range(100):
        body = client.get(f"/api/manage/jobs/{job_id}").json()
        if body["state"] != "running":
            return body
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_agents_list_excludes_self_and_shows_last_answer(authed, hub):
    rows = authed.get("/api/manage/agents").json()["agents"]
    assert [r["name"] for r in rows] == ["student-agent"]
    assert rows[0]["connected"] is True
    assert 590 <= rows[0]["last_answered_seconds"] <= 700
    assert "agentId" not in rows[0] and AGENT_ID not in str(rows)


def test_heartbeat_asks_the_agent_by_agent_id(authed, hub):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/heartbeat", headers=CSRF)
    assert r.status_code == 200 and r.json() == {"queued": True}
    assert hub.heartbeat_agent == f"/api/integration/agent-heartbeat/{AGENT_ID}/"


def test_connectors_on_agent_never_include_config_values(authed, hub):
    body = authed.get(f"/api/manage/agents/{AGENT_UUID}/connectors").text
    assert SECRET not in body and "192.0.2.10" not in body
    assert "fortigate-firewall" in body


def test_connector_detail_masks_secret_fields(authed, hub):
    r = authed.get(f"/api/manage/agents/{AGENT_UUID}/connectors/fortigate-firewall")
    assert r.status_code == 200
    assert SECRET not in r.text
    cfg = r.json()["configurations"][0]
    assert cfg["values"] == {"server": "192.0.2.10", "verify_ssl": True}
    assert cfg["secret_set"] == {"password": True}
    pw = next(f for f in r.json()["fields"] if f["name"] == "password")
    assert pw["secret"] is True and "value" not in pw


def test_create_configuration_sends_secret_but_never_returns_it(authed, hub):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/fortigate-firewall/configurations",
                    headers=CSRF, json={"name": "lab", "default": False,
                                        "values": {"server": "192.0.2.2", "password": "NEW-PW-999"}})
    assert r.status_code == 200, r.text
    assert "NEW-PW-999" not in r.text
    assert hub.post_body["config"]["password"] == "NEW-PW-999"
    assert hub.post_body["agent"] == AGENT_ID
    assert hub.post_body["connector_version"] == "1.0.0"
    assert hub.post_body["config"]["verify_ssl"] is True   # schema default filled in


def test_update_keeps_stored_secret_when_left_blank(authed, hub):
    r = authed.put(f"/api/manage/agents/{AGENT_UUID}/configurations/{CFG_ID}", headers=CSRF,
                   json={"name": "prod", "values": {"server": "192.0.2.9", "password": ""}})
    assert r.status_code == 200, r.text
    assert hub.put_body["config"]["password"] == SECRET
    assert hub.put_body["config"]["server"] == "192.0.2.9"
    assert hub.put_body["config_id"] == CFG_ID


def test_update_refuses_a_configuration_on_another_agent(authed, hub):
    r = authed.put(f"/api/manage/agents/{AGENT_UUID}/configurations/{OTHER_CFG_ID}", headers=CSRF,
                   json={"name": "x", "values": {}})
    assert r.status_code == 404


def test_unknown_field_is_refused(authed, hub):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/fortigate-firewall/configurations",
                    headers=CSRF, json={"name": "lab", "values": {"server": "a", "password": "p",
                                                                   "evil_key": "x"}})
    assert r.status_code == 400 and "evil_key" in r.json()["detail"]


def test_required_field_is_enforced(authed, hub):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/fortigate-firewall/configurations",
                    headers=CSRF, json={"name": "lab", "values": {"server": "a"}})
    assert r.status_code == 400 and "password" in r.json()["detail"]


SSH = {"agent_host": "agent.example.com", "ssh_password": "ssh-" + SECRET}


@pytest.fixture
def ran(monkeypatch):
    import subprocess
    calls = []

    def fake_run(argv, **kw):
        calls.append({"argv": argv, "env": kw["env"]})
        return subprocess.CompletedProcess(argv, 0, stdout=f"whois-rdap 1.0.2: completed {SSH['ssh_password']}\n",
                                           stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_install_runs_add_connectors_over_ssh(authed, hub, ran):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/install", headers=CSRF,
                    json={"name": "whois-rdap", **SSH})
    assert r.status_code == 200
    job = _wait_job(authed, r.json()["job_id"])
    assert job["state"] == "completed", job
    argv, env = ran[0]["argv"], ran[0]["env"]
    i = argv.index("--action")
    assert argv[i + 1] == "add-connectors"
    assert argv[argv.index("--connectors") + 1] == "whois-rdap"
    assert argv[argv.index("--agent-name") + 1] == "student-agent"
    assert argv[argv.index("--agent-host") + 1] == "agent.example.com"
    assert env["AGENT_SSH_PASS"] == SSH["ssh_password"]
    assert not any(SSH["ssh_password"] in a for a in argv)       # secrets never in argv
    assert SSH["ssh_password"] not in job["message"]              # nor in the job message
    assert hub.install_body is None                              # no FortiSOC push to the agent


def test_install_needs_ssh_details_in_remote_mode(authed, hub, ran):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/install", headers=CSRF,
                    json={"name": "whois-rdap"})
    assert r.status_code == 422 and not ran


@pytest.mark.parametrize("name", ["../etc", "a b", "x" * 200])
def test_install_rejects_bad_names(authed, hub, name):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/connectors/install", headers=CSRF,
                    json={"name": name, **SSH})
    assert r.status_code in (400, 404, 422)


def test_healthcheck_job_redacts_secret_echo(authed, hub):
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/configurations/{CFG_ID}/healthcheck",
                    headers=CSRF, json={})
    job = _wait_job(authed, r.json()["job_id"])
    assert job["state"] == "completed"
    assert SECRET not in job["message"] and "<redacted>" in job["message"]
    assert "Available" in job["message"]


def test_healthcheck_waits_for_queued_agent_answer(authed, hub):
    hub.queued_health = True
    r = authed.post(f"/api/manage/agents/{AGENT_UUID}/configurations/{CFG_ID}/healthcheck",
                    headers=CSRF, json={})
    job = _wait_job(authed, r.json()["job_id"])
    assert job["state"] == "failed"
    assert "Disconnected" in job["message"] and "in-progress" not in job["message"]


def test_fortisoc_errors_are_generic(authed, monkeypatch):
    def boom(self, *a, **kw):
        raise pa.FSRError("FSoC GET /api/3/agents returned 500: internal details here")
    monkeypatch.setattr(pa.FSRClient, "list_agents", boom)
    r = authed.get("/api/manage/agents")
    assert r.status_code == 502
    assert "internal details" not in r.text
