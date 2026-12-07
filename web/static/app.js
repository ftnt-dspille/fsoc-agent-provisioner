"use strict";
// FortiSOC agent provisioning UI. Plain JavaScript, no inline handlers (CSP).
// Every server-supplied string is written with textContent, never innerHTML.

const CSRF_HEADERS = { "X-Requested-With": "fsoc-provisioner", "Content-Type": "application/json" };
const $ = (id) => document.getElementById(id);

// ---- API helper --------------------------------------------------------------
async function api(path, opts = {}) {
  const method = opts.method || "GET";
  const init = { method, credentials: "same-origin", headers: {} };
  if (method !== "GET") { init.headers = { ...CSRF_HEADERS }; }
  if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
  let resp;
  try { resp = await fetch(path, init); }
  catch (err) { return { ok: false, status: 0, data: { detail: "Network error: " + err.message } }; }
  let data = null;
  try { data = await resp.json(); } catch (_) { data = null; }
  if (resp.status === 401 && path !== "/api/login" && path !== "/api/session") {
    showLogin("Your session has ended. Log in again.");
  }
  return { ok: resp.ok, status: resp.status, data: data || {} };
}

function detailText(data, fallback) {
  const d = data && data.detail;
  if (!d) return fallback;
  if (typeof d === "string") return d;
  if (d.errors) return Object.values(d.errors).join("; ");
  return fallback;
}

function escapeText(s) { return String(s == null ? "" : s); }

function ago(seconds) {
  if (seconds == null) return "never";
  if (seconds < 90) return seconds + " s ago";
  if (seconds < 5400) return Math.round(seconds / 60) + " min ago";
  if (seconds < 172800) return Math.round(seconds / 3600) + " h ago";
  return Math.round(seconds / 86400) + " d ago";
}

// ---- Views and login ---------------------------------------------------------
function showView(id) {
  for (const v of ["loginView", "provisionView", "manageView"]) $(v).hidden = (v !== id);
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.dataset.view === id));
}

function showLogin(message) {
  $("navRow").hidden = true;
  showView("loginView");
  if (message) setMsg("loginMsg", "err", message);
  $("loginPassword").focus();
}

$("loginForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  setMsg("loginMsg", "", "");
  $("loginBtn").disabled = true;
  const r = await api("/api/login", { method: "POST", body: { password: $("loginPassword").value } });
  $("loginBtn").disabled = false;
  if (!r.ok) { setMsg("loginMsg", "err", detailText(r.data, "Login failed.")); return; }
  $("loginPassword").value = "";
  startApp();
});

$("logoutBtn").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" });
  showLogin("You are logged out.");
});

document.querySelectorAll(".tab").forEach((t) => t.addEventListener("click", () => {
  showView(t.dataset.view);
  if (t.dataset.view === "manageView") loadAgents();
}));

async function boot() {
  const r = await api("/api/session");
  if (r.ok && r.data.authenticated) startApp(); else showLogin();
}

let appStarted = false;
function startApp() {
  $("navRow").hidden = false;
  showView("provisionView");
  if (appStarted) { loadConfigAndStatus(); return; }
  appStarted = true;
  loadConfigAndStatus();
}

// ---- Provisioning ------------------------------------------------------------
const PHASES = [
  { level: 1, label: "Connecting", re: /authenticate|SSH connect|Inspecting agent VM|Agent VM state|FSoC .* not ready|ready_timeout|connect/i },
  { level: 2, label: "Creating agent record", re: /POST agent on FSR|create_agent|Created uuid|Created agent|wait_for_health.*Awaiting/i },
  { level: 3, label: "Installing", re: /Installing agent from scratch|FRESH INSTALL|Detected .* installer|Downloading installer|Writing the installer|Patched encryption/i, alt: null },
  { level: 3, label: "Repointing", re: /Repoint|=== REPOINT|Repointing|swap configs|Import new peerwise key|Promote new key/i, alt: "repoint" },
  { level: 4, label: "Verifying", re: /waiting for agent|wait_for_health|Remote Node Connected|SUCCESS: agent|=== SUCCESS|verifying|Verify/i },
];
let currentLevel = 0, step3Mode = null, evtSource = null, keyConfigured = false, precheckOk = false;
let catalog = [], precheckSeq = 0, provisionMode = "remote";
const selectedConnectors = new Set();
const stepper = $("stepper"), step3label = $("step3label"), step5label = $("step5label");
const logArea = $("logArea"), statusCard = $("statusCard"), statusBadge = $("statusBadge");
const provisionBtn = $("provisionBtn"), resetBtn = $("resetBtn");

function setMsg(id, cls, text) {
  const el = $(id); el.className = "field-msg" + (cls ? " " + cls : ""); el.textContent = text || "";
}
function markInvalid(id, bad) { $(id).classList.toggle("invalid", !!bad); }

function showAgentName(name) {
  if (!name) return;
  document.querySelectorAll(".agent-name-value").forEach((el) => { el.textContent = name; });
  $("runAgentName").hidden = false;
}

async function loadConfigAndStatus() {
  const cfgR = await api("/api/config");
  const cfg = cfgR.ok ? cfgR.data : {};
  provisionMode = cfg.mode || "remote";
  $("installSsh").hidden = provisionMode !== "remote";
  if (cfg.agent_host) $("inst_agent_host").value = cfg.agent_host;
  $("vmGrid").hidden = provisionMode !== "remote";
  $("vmTitle").hidden = provisionMode !== "remote";
  if (provisionMode === "remote") {
    if (cfg.agent_host) $("agent_host").value = cfg.agent_host;
    if (cfg.ssh_user) $("ssh_user").value = cfg.ssh_user;
  }
  const stR = await api("/api/agent/status");
  const st = stR.ok ? stR.data : {};
  if (st.provisioned && st.connected) {
    $("loadingCard").hidden = true;
    $("connectedCard").hidden = false;
    $("formCard").hidden = true;
    $("connectedHost").textContent = st.host || "";
    $("connectedName").textContent = st.agent_name || "";
    showAgentName(st.agent_name);
    return;
  }
  $("loadingCard").hidden = true;
  $("connectedCard").hidden = true;
  $("formCard").hidden = false;
  if (cfg.fsoc_host) $("fsoc_host").value = cfg.fsoc_host;
  if (cfg.fsoc_api_key_configured) {
    keyConfigured = true;
    $("fsoc_api_key").placeholder = "Configured on the server (leave blank to use it)";
  }
  if (cfg.agent_name) $("agent_name").value = cfg.agent_name;
  (cfg.connectors || []).forEach((c) => selectedConnectors.add(c.split(":")[0]));
  runPrecheck();
}

$("reconfigureBtn").addEventListener("click", () => {
  $("connectedCard").hidden = true;
  $("formCard").hidden = false;
});
$("showLogsBtn").addEventListener("click", () => {
  statusCard.hidden = !statusCard.hidden;
  $("showLogsBtn").textContent = statusCard.hidden ? "Show details" : "Hide details";
});
document.querySelectorAll(".toggle-vis").forEach((btn) => btn.addEventListener("click", () => {
  const input = $(btn.dataset.target);
  const show = input.type === "password";
  input.type = show ? "text" : "password";
  btn.textContent = show ? "hide" : "show";
}));
$("advancedToggle").addEventListener("click", () => {
  $("advancedToggle").classList.toggle("open");
  $("advancedBody").classList.toggle("open");
});

function setBadge(status) { statusBadge.className = "badge " + status; statusBadge.textContent = status; }
function setStep(level, mode) {
  stepper.querySelectorAll(".step").forEach((s) => {
    const lv = parseInt(s.dataset.level, 10);
    s.classList.remove("active");
    if (lv < level) s.classList.add("reached");
    else if (lv === level) s.classList.add("reached", "active");
    else s.classList.remove("reached");
  });
  if (level === 3 && mode) step3label.textContent = mode === "repoint" ? "Repointing" : "Installing";
}
function finishSteps(success) {
  stepper.querySelectorAll(".step").forEach((s) => {
    s.classList.remove("active"); s.classList.add("reached");
    if (success) s.classList.add("done-success");
    else if (parseInt(s.dataset.level, 10) === 5) s.classList.add("done-failed");
  });
  step5label.textContent = success ? "Done" : "Failed";
}
function appendLog(entry) {
  const line = document.createElement("span");
  line.className = "line " + (entry.type || "stdout");
  const text = escapeText(entry.line);
  if (/STEP\s+provision\b|SUCCESS:|=== SUCCESS|Agent Deployed Successfully/i.test(text)) line.classList.add("step-marker");
  if (/ERROR:|FSoC ERROR|AGENT VM ERROR|VERIFY TIMEOUT|CONFIG ERROR|UNEXPECTED ERROR|Traceback/i.test(text)) line.classList.add("error");
  const tag = document.createElement("span"); tag.className = "tag"; tag.textContent = entry.type === "stderr" ? "ERR" : "OUT";
  const ts = document.createElement("span"); ts.className = "ts";
  ts.textContent = entry.timestamp ? new Date(entry.timestamp).toLocaleTimeString() : "";
  line.append(tag, ts, document.createTextNode(text));
  logArea.appendChild(line);
  if ($("autoscroll").checked) logArea.scrollTop = logArea.scrollHeight;
}
function updatePhase(text) {
  for (const p of PHASES) {
    if (!p.re.test(text)) continue;
    if (p.level > currentLevel) {
      currentLevel = p.level; step3Mode = p.alt || step3Mode; setStep(currentLevel, step3Mode);
    } else if (p.level === currentLevel && p.alt && step3Mode !== p.alt) {
      step3Mode = p.alt; setStep(currentLevel, step3Mode);
    }
    return;
  }
}

// Live precheck: host, key, agent name and the connector catalog.
const connList = $("connList"), connFilter = $("connFilter"), connNote = $("connNote");
function formValues() {
  return {
    fsoc_host: $("fsoc_host").value.trim(),
    fsoc_api_key: $("fsoc_api_key").value.trim(),
    agent_name: $("agent_name").value.trim(),
  };
}
function showErrors(errors) {
  markInvalid("fsoc_host", errors.fsoc_host);
  markInvalid("fsoc_api_key", errors.fsoc_api_key);
  markInvalid("agent_name", errors.agent_name);
  markInvalid("agent_host", errors.agent_host);
  markInvalid("ssh_password", errors.ssh_password);
  const connErr = errors.fsoc_host || errors.fsoc_api_key;
  if (connErr) setMsg("connMsg", "err", connErr);
  if (errors.agent_name) setMsg("nameMsg", "err", errors.agent_name);
  setMsg("connectorsMsg", errors.connectors ? "err" : "", errors.connectors || "");
}
function updateButton() { if (provisionBtn.textContent !== "Provisioning...") provisionBtn.disabled = !precheckOk; }
function renderConnectors() {
  const q = connFilter.value.trim().toLowerCase();
  connList.textContent = "";
  if (!catalog.length) { connList.innerHTML = ""; const d = document.createElement("div"); d.className = "empty"; d.textContent = "Connect to FortiSOC to load its connectors."; connList.appendChild(d); return; }
  const rows = catalog.filter((c) => !q || c.label.toLowerCase().includes(q) || c.name.toLowerCase().includes(q));
  if (!rows.length) { const d = document.createElement("div"); d.className = "empty"; d.textContent = "No connectors match the filter."; connList.appendChild(d); return; }
  for (const c of rows) {
    const lab = document.createElement("label"); lab.className = "conn-item";
    const cb = document.createElement("input"); cb.type = "checkbox"; cb.dataset.name = c.name; cb.checked = selectedConnectors.has(c.name);
    const label = document.createElement("span"); label.textContent = c.label;
    const nm = document.createElement("span"); nm.className = "name"; nm.textContent = c.name;
    const ver = document.createElement("span"); ver.className = "ver"; ver.textContent = "v" + c.version;
    lab.append(cb, label, nm, ver); connList.appendChild(lab);
  }
}
connList.addEventListener("change", (e) => {
  const name = e.target.dataset && e.target.dataset.name;
  if (!name) return;
  if (e.target.checked) selectedConnectors.add(name); else selectedConnectors.delete(name);
});
connFilter.addEventListener("input", renderConnectors);

async function runPrecheck() {
  const seq = ++precheckSeq;
  const v = formValues();
  precheckOk = false; updateButton();
  if (!v.fsoc_host || (!v.fsoc_api_key && !keyConfigured)) {
    setMsg("connMsg", "", "Enter the FortiSOC URL and API key.");
    return null;
  }
  setMsg("connMsg", "", "Checking connection...");
  const r = await api("/api/precheck", { method: "POST", body: v });
  if (seq !== precheckSeq) return null;
  if (!r.ok) { setMsg("connMsg", "err", detailText(r.data, "Precheck failed.")); return null; }
  const data = r.data, errors = data.errors || {};
  const connected = !errors.fsoc_host && !errors.fsoc_api_key;
  if (connected) {
    markInvalid("fsoc_host", false); markInvalid("fsoc_api_key", false);
    setMsg("connMsg", "ok", "Connected to FortiSOC.");
    catalog = data.connectors || [];
    connFilter.disabled = !catalog.length;
    connNote.textContent = (data.required_connectors || []).length ? "Always installed: " + data.required_connectors.join(", ") + "." : "";
  } else {
    catalog = []; connFilter.disabled = true; connNote.textContent = "";
  }
  renderConnectors();
  if (!errors.agent_name) {
    markInvalid("agent_name", false);
    if (connected && v.agent_name) {
      setMsg("nameMsg", "ok", data.name_status === "own" ? "This VM's existing agent record. It will be replaced."
        : data.name_status === "exists" ? "A record with this name exists. The run replaces it only if this VM created it."
        : "Name is available.");
    } else if (!v.agent_name) {
      setMsg("nameMsg", "", "Must be unique on the FortiSOC.");
    }
  }
  showErrors(errors);
  precheckOk = connected && !!v.agent_name && !Object.keys(errors).length;
  updateButton();
  return data;
}
function debounce(fn, ms) { let t; return () => { clearTimeout(t); t = setTimeout(fn, ms); }; }
const precheckSoon = debounce(runPrecheck, 600);
["fsoc_host", "fsoc_api_key", "agent_name"].forEach((id) => {
  $(id).addEventListener("input", () => { precheckOk = false; updateButton(); precheckSoon(); });
});
provisionBtn.disabled = true;

$("provisionForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = {
    ...formValues(),
    connectors: catalog.filter((c) => selectedConnectors.has(c.name)).map((c) => c.name + ":" + c.version),
    force: $("force").checked,
    agent_host: $("agent_host").value.trim(),
    ssh_user: $("ssh_user").value.trim() || "root",
    ssh_password: $("ssh_password").value,
    sudo_password: $("sudo_password").value,
  };
  if (provisionMode !== "remote") { body.agent_host = ""; body.ssh_password = ""; body.sudo_password = ""; }
  const check = await runPrecheck();
  if (!check || Object.keys(check.errors || {}).length) return;
  if (provisionMode === "remote" && (!body.agent_host || !body.ssh_password)) {
    showErrors({ agent_host: body.agent_host ? undefined : "Enter the agent VM host.", ssh_password: body.ssh_password ? undefined : "Enter the SSH password." });
    return;
  }
  provisionBtn.disabled = true; provisionBtn.textContent = "Provisioning...";
  resetBtn.hidden = true; statusCard.hidden = false; logArea.textContent = "";
  currentLevel = 0; step3Mode = null; setBadge("pending"); setStep(0);
  step3label.textContent = "Installing"; step5label.textContent = "Done";
  // The password fields are cleared once the request is built; the server keeps nothing.
  $("ssh_password").value = ""; $("sudo_password").value = "";
  const r = await api("/api/provision", { method: "POST", body });
  if (!r.ok) {
    if (r.data.detail && r.data.detail.errors) showErrors(r.data.detail.errors);
    appendLog({ type: "stderr", timestamp: new Date().toISOString(), line: "Failed to start provisioning: " + detailText(r.data, "request failed") });
    setBadge("failed"); finishSteps(false);
    provisionBtn.textContent = "Provision agent"; updateButton(); resetBtn.hidden = false;
    return;
  }
  $("sessionIdText").textContent = r.data.session_id;
  showAgentName(r.data.agent_name);
  setBadge("running"); setStep(1);
  openStream(r.data.session_id);
});

function openStream(sessionId) {
  if (evtSource) evtSource.close();
  evtSource = new EventSource("/api/sessions/" + encodeURIComponent(sessionId) + "/stream");
  evtSource.onmessage = (e) => {
    let data; try { data = JSON.parse(e.data); } catch (_) { return; }
    if (data.type === "end") {
      evtSource.close(); evtSource = null;
      const ok = data.status === "success";
      setBadge(data.status);
      if (ok && currentLevel < 4) { currentLevel = 4; setStep(4, step3Mode); }
      finishSteps(ok);
      provisionBtn.textContent = "Provision agent"; updateButton(); resetBtn.hidden = false;
      if (ok) loadConfigAndStatus();
      return;
    }
    appendLog(data);
    if (data.line) updatePhase(data.line);
  };
  evtSource.onerror = () => { /* the stream closes itself at the end */ };
}

resetBtn.addEventListener("click", () => {
  statusCard.hidden = true; resetBtn.hidden = true;
  provisionBtn.textContent = "Provision agent"; runPrecheck();
});

// ---- Manage ------------------------------------------------------------------
let currentAgent = null;     // {name, uuid}
let currentConnector = null; // connector name whose configurations are open
let currentFields = [];      // sanitized schema for the open connector
let currentDefaults = {};
let editingConfigId = null;  // null = creating

async function loadAgents() {
  const r = await api("/api/manage/agents");
  const tbody = $("agentRows");
  tbody.textContent = "";
  if (!r.ok) {
    setNotice("manageNotice", "err", detailText(r.data, "Could not list agents."));
    return;
  }
  setNotice("manageNotice", "", "");
  const agents = r.data.agents || [];
  if (!agents.length) {
    const tr = document.createElement("tr"); const td = document.createElement("td");
    td.colSpan = 4; td.className = "muted"; td.textContent = "No agents on this FortiSOC yet.";
    tr.appendChild(td); tbody.appendChild(tr); return;
  }
  for (const a of agents) {
    const tr = document.createElement("tr"); tr.className = "selectable";
    if (currentAgent && currentAgent.uuid === a.uuid) tr.classList.add("selected");
    const name = document.createElement("td");
    name.textContent = a.name + (a.provisioned_here ? " (this app)" : "");
    const health = document.createElement("td");
    const pill = document.createElement("span");
    pill.className = "pill " + (a.connected ? "ok" : "warn"); pill.textContent = a.health || "Unknown";
    health.appendChild(pill);
    const last = document.createElement("td");
    last.textContent = ago(a.last_answered_seconds);
    const actions = document.createElement("td");
    const check = document.createElement("button");
    check.type = "button"; check.className = "btn btn-ghost btn-small"; check.textContent = "Check now";
    check.addEventListener("click", (ev) => { ev.stopPropagation(); checkNow(a.uuid, check); });
    actions.appendChild(check);
    tr.append(name, health, last, actions);
    tr.addEventListener("click", () => selectAgent(a));
    tbody.appendChild(tr);
  }
}

async function checkNow(uuid, button) {
  button.disabled = true; button.textContent = "Asked...";
  const r = await api("/api/manage/agents/" + encodeURIComponent(uuid) + "/heartbeat", { method: "POST", body: {} });
  if (!r.ok) setNotice("manageNotice", "err", detailText(r.data, "The check could not be sent."));
  else setNotice("manageNotice", "", "Check sent. The agent usually answers within a few seconds.");
  setTimeout(() => { button.disabled = false; button.textContent = "Check now"; loadAgents(); }, 6000);
}

function setNotice(id, cls, text) {
  const el = $(id);
  el.className = "notice" + (cls ? " " + cls : "");
  el.hidden = !text;
  el.textContent = text || "";
}

async function selectAgent(agent) {
  currentAgent = agent;
  $("agentCard").hidden = false;
  $("agentTitle").textContent = agent.name;
  $("configCard").hidden = true;
  loadAgents();
  loadConnectors();
  loadCatalog();
  $("agentCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

$("refreshAgentsBtn").addEventListener("click", loadAgents);
$("refreshConnectorsBtn").addEventListener("click", loadConnectors);

async function loadConnectors() {
  if (!currentAgent) return;
  const tbody = $("connectorRows");
  tbody.textContent = "";
  const r = await api("/api/manage/agents/" + encodeURIComponent(currentAgent.uuid) + "/connectors");
  if (!r.ok) { setNotice("jobNotice", "err", detailText(r.data, "Could not load connectors.")); return; }
  const rows = r.data.connectors || [];
  if (!rows.length) {
    const tr = document.createElement("tr"); const td = document.createElement("td");
    td.colSpan = 5; td.className = "muted"; td.textContent = "No connectors installed on this agent yet.";
    tr.appendChild(td); tbody.appendChild(tr);
    return;
  }
  for (const c of rows) {
    const tr = document.createElement("tr");
    const name = document.createElement("td"); name.textContent = c.name || "";
    const ver = document.createElement("td"); ver.textContent = c.version || "";
    const st = document.createElement("td"); st.textContent = c.status || "";
    const n = document.createElement("td"); n.textContent = String((c.configurations || []).length);
    const act = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button"; btn.className = "btn btn-ghost btn-small"; btn.textContent = "Configurations";
    btn.addEventListener("click", () => openConfigs(c.name));
    act.appendChild(btn);
    tr.append(name, ver, st, n, act);
    tbody.appendChild(tr);
  }
}

async function loadCatalog() {
  const sel = $("catalogSelect");
  sel.textContent = "";
  const r = await api("/api/manage/catalog");
  if (!r.ok) { const o = new Option("Catalog unavailable", ""); sel.appendChild(o); $("installBtn").disabled = true; return; }
  sel.appendChild(new Option("Choose a connector...", ""));
  for (const c of r.data.connectors || []) {
    const opt = new Option(c.label + " (" + c.name + ") v" + c.version, c.name);
    sel.appendChild(opt);
  }
  $("installBtn").disabled = false;
}

$("installBtn").addEventListener("click", async () => {
  const name = $("catalogSelect").value;
  if (!name || !currentAgent) return;
  $("installBtn").disabled = true;
  const body = { name };
  if (provisionMode === "remote") {
    body.agent_host = $("inst_agent_host").value.trim();
    body.ssh_user = $("inst_ssh_user").value.trim() || "root";
    body.ssh_port = parseInt($("inst_ssh_port").value, 10) || 22;
    body.ssh_password = $("inst_ssh_password").value;
    body.sudo_password = $("inst_sudo_password").value;
    if (!body.agent_host || !body.ssh_password) {
      $("installBtn").disabled = false;
      setNotice("jobNotice", "err", "Enter the agent host and SSH password first.");
      return;
    }
  }
  const r = await api("/api/manage/agents/" + encodeURIComponent(currentAgent.uuid) + "/connectors/install", { method: "POST", body });
  $("inst_ssh_password").value = ""; $("inst_sudo_password").value = "";
  $("installBtn").disabled = false;
  if (!r.ok) { setNotice("jobNotice", "err", detailText(r.data, "Install could not start.")); return; }
  setNotice("jobNotice", "", "Installing " + name + " on the agent over SSH. This takes a minute or two...");
  pollJob(r.data.job_id, "jobNotice", () => loadConnectors());
});

function pollJob(jobId, noticeId, done) {
  const timer = setInterval(async () => {
    const r = await api("/api/manage/jobs/" + encodeURIComponent(jobId));
    if (!r.ok) { clearInterval(timer); setNotice(noticeId, "err", detailText(r.data, "Lost track of the job.")); return; }
    if (r.data.state === "running") return;
    clearInterval(timer);
    setNotice(noticeId, r.data.state === "completed" ? "" : "err", r.data.message || r.data.state);
    if (r.data.state === "completed") setNotice(noticeId, "", r.data.message);
    if (done) done(r.data);
  }, 3000);
}

// ---- Configurations ----------------------------------------------------------
async function openConfigs(name) {
  if (!currentAgent) return;
  currentConnector = name;
  $("configCard").hidden = false;
  $("configConnector").textContent = name;
  $("configForm").hidden = true;
  setNotice("configNotice", "", "");
  const r = await api("/api/manage/agents/" + encodeURIComponent(currentAgent.uuid) + "/connectors/" + encodeURIComponent(name));
  if (!r.ok) { setNotice("configNotice", "err", detailText(r.data, "Could not load the configurations.")); return; }
  currentFields = r.data.fields || [];
  currentDefaults = r.data.defaults || {};
  renderConfigRows(r.data.configurations || [], r.data.version);
  $("configCard").scrollIntoView({ behavior: "smooth", block: "start" });
}

function renderConfigRows(configs, version) {
  const tbody = $("configRows");
  tbody.textContent = "";
  if (!configs.length) {
    const tr = document.createElement("tr"); const td = document.createElement("td");
    td.colSpan = 3; td.className = "muted"; td.textContent = "No configurations yet for this connector on this agent.";
    tr.appendChild(td); tbody.appendChild(tr);
  }
  for (const cfg of configs) {
    const tr = document.createElement("tr");
    const name = document.createElement("td"); name.textContent = cfg.name || "";
    const def = document.createElement("td"); def.textContent = cfg.default ? "yes" : "";
    const act = document.createElement("td");
    act.className = "row";
    const edit = document.createElement("button");
    edit.type = "button"; edit.className = "btn btn-ghost btn-small"; edit.textContent = "Edit";
    edit.addEventListener("click", () => openForm(cfg));
    const hc = document.createElement("button");
    hc.type = "button"; hc.className = "btn btn-ghost btn-small"; hc.textContent = "Health check";
    hc.addEventListener("click", () => healthCheck(cfg.config_id));
    act.append(edit, hc);
    tr.append(name, def, act);
    tbody.appendChild(tr);
  }
}

$("newConfigBtn").addEventListener("click", () => openForm(null));
$("configCancelBtn").addEventListener("click", () => { $("configForm").hidden = true; });
$("closeConfigBtn").addEventListener("click", () => { $("configCard").hidden = true; });

function openForm(cfg) {
  editingConfigId = cfg ? cfg.config_id : null;
  $("configFormTitle").textContent = cfg ? "Edit configuration: " + cfg.name : "New configuration";
  const values = cfg ? { ...(cfg.values || {}) } : { ...currentDefaults };
  const nameInput = { name: "__name", type: "text", title: "Configuration name", required: true };
  const fields = [nameInput, ...currentFields];
  renderFields(fields, values, cfg ? (cfg.secret_set || {}) : {}, cfg ? cfg.name : "");
  $("configForm").hidden = false;
  setNotice("configFormMsg", "", "");
}

function renderFields(fields, values, secretSet, configName) {
  const grid = $("configFields");
  grid.textContent = "";
  for (const f of fields) {
    grid.appendChild(fieldControl(f, values, secretSet, configName));
    const subs = f.onchange && typeof f.onchange === "object" ? f.onchange : null;
    if (subs && f.type === "select") {
      // Sub-fields show only for the selected option; re-render when it changes.
      const holder = document.createElement("div");
      holder.className = "full";
      holder.dataset.parent = f.name;
      grid.appendChild(holder);
    }
  }
  wireOnchange(fields, values, secretSet, configName);
}

function fieldControl(f, values, secretSet, configName) {
  const wrap = document.createElement("label");
  wrap.className = "field" + (f.type === "textarea" ? " full" : "");
  const lbl = document.createElement("span"); lbl.className = "lbl";
  lbl.textContent = (f.title || f.name) + (f.required ? " *" : "");
  wrap.appendChild(lbl);
  let input;
  if (f.type === "checkbox") {
    input = document.createElement("input"); input.type = "checkbox";
    input.checked = !!values[f.name];
    wrap.className = "checkbox-row";
  } else if (f.type === "select" && Array.isArray(f.options)) {
    input = document.createElement("select");
    for (const o of f.options) input.appendChild(new Option(String(o), String(o)));
    if (values[f.name] !== undefined) input.value = String(values[f.name]);
  } else if (f.type === "select" && f.onchange) {
    input = document.createElement("select");
    for (const o of Object.keys(f.onchange)) input.appendChild(new Option(o, o));
    if (values[f.name] !== undefined) input.value = String(values[f.name]);
  } else {
    input = document.createElement("input");
    input.type = f.secret ? "password" : (f.type === "integer" || f.type === "number") ? "number" : "text";
    if (f.secret) {
      input.autocomplete = "new-password";
      input.placeholder = secretSet[f.name] ? "Stored. Leave blank to keep it." : "";
    } else if (values[f.name] !== undefined && values[f.name] !== null) {
      input.value = String(values[f.name]);
    }
  }
  input.dataset.field = f.name;
  if (f.secret) input.dataset.secret = "1";
  input.dataset.ftype = f.type || "text";
  if (configName) input.dataset.config = configName;
  wrap.appendChild(input);
  if (f.secret && secretSet[f.name]) {
    const hint = document.createElement("span"); hint.className = "secret-hint"; hint.textContent = "Stored on the server; not shown.";
    wrap.appendChild(hint);
  }
  return wrap;
}

function wireOnchange(fields, values, secretSet, configName) {
  for (const f of fields) {
    if (!(f.type === "select" && f.onchange)) continue;
    const select = document.querySelector('#configFields [data-field="' + f.name + '"]');
    const holder = document.querySelector('#configFields [data-parent="' + f.name + '"]');
    if (!select || !holder) continue;
    const showSubs = () => {
      holder.textContent = "";
      const subs = f.onchange[select.value] || [];
      if (!subs.length) return;
      const sub = document.createElement("div"); sub.className = "grid";
      for (const sf of subs) sub.appendChild(fieldControl(sf, values, secretSet, configName));
      holder.appendChild(sub);
    };
    select.addEventListener("change", showSubs);
    showSubs();
  }
}

function collectValues(isCreate) {
  const out = {};
  document.querySelectorAll("#configFields [data-field]").forEach((el) => {
    const name = el.dataset.field;
    if (name === "__name") return;
    if (el.offsetParent === null && el.dataset.ftype !== "checkbox") return; // hidden branch
    if (el.dataset.ftype === "checkbox") { out[name] = el.checked; return; }
    const v = el.value;
    if (el.dataset.secret === "1") { if (v !== "") out[name] = v; return; }
    if (isCreate && v === "") return;
    out[name] = v;
  });
  return out;
}

$("configFormEl").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!currentAgent || !currentConnector) return;
  const nameEl = document.querySelector('#configFields [data-field="__name"]');
  const name = nameEl ? nameEl.value.trim() : "";
  const isCreate = editingConfigId === null;
  const values = collectValues(isCreate);
  const body = { name: name || currentConnector, default: false, values };
  const base = "/api/manage/agents/" + encodeURIComponent(currentAgent.uuid);
  $("configSaveBtn").disabled = true;
  const r = isCreate
    ? await api(base + "/connectors/" + encodeURIComponent(currentConnector) + "/configurations", { method: "POST", body })
    : await api(base + "/configurations/" + encodeURIComponent(editingConfigId), { method: "PUT", body });
  $("configSaveBtn").disabled = false;
  if (!r.ok) { setNotice("configFormMsg", "err", detailText(r.data, "Save failed.")); return; }
  setNotice("configFormMsg", "", "");
  $("configForm").hidden = true;
  setNotice("configNotice", "", isCreate ? "Configuration created." : "Configuration saved.");
  openConfigs(currentConnector);
});

async function healthCheck(configId) {
  if (!currentAgent) return;
  setNotice("configNotice", "", "Running the health check. An agent-bound connector can take up to two minutes...");
  const r = await api("/api/manage/agents/" + encodeURIComponent(currentAgent.uuid) + "/configurations/" + encodeURIComponent(configId) + "/healthcheck", { method: "POST", body: {} });
  if (!r.ok) { setNotice("configNotice", "err", detailText(r.data, "The health check could not start.")); return; }
  pollJob(r.data.job_id, "configNotice");
}

boot();
