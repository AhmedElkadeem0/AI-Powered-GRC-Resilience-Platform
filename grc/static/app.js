// The GRC screen. Text from Red and Blue is not trusted, so everything reaches the page through textContent, never as HTML.
"use strict";
const $ = id => document.getElementById(id);
const store = sessionStorage;
const KIND = { web_app: "Web application", api: "API", llm_chatbot: "AI chatbot", database: "Database", windows_ad: "Windows domain controller", linux_host: "Linux server", firewall: "Firewall" };
const CONTAINMENT = { not_started: ["Not contained", "bad"], pending_approval: ["Waiting for approval", "warn"], in_progress: ["Being contained", "warn"],
  contained: ["Contained", "good"], failed: ["Containment failed", "bad"], rolled_back: ["Containment undone", "bad"] };
const RESIDUAL = { unknown: "Not known", exposure_observed: "Still exposed", containment_observed: "Containment confirmed", remediation_observed: "Fix confirmed" };
const LINK = { resolved: "linked", pending: "not received yet", mismatch: "belongs to another asset or exercise" };
const PAGES = { overview: ["Overview", overview], assets: ["Assets", assetsPage], findings: ["Red findings", findingsPage], incidents: ["Blue incidents", incidentsPage], activity: ["Activity", activityPage, "read_activity"] };
let me = null, session = 0, drawing = 0, find = "", wanted = 100;

// Show control and direction-changing characters instead of obeying them: they can disguise a text.
const visible = s => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in el ? el[k] = v : el.setAttribute(k, v);
  el.append(...children.flat().filter(c => c != null && c !== "").map(c => c instanceof Node ? c : visible(c)));
  return el;
}
const badge = ([text, tone]) => h("span", { className: `badge ${tone}` }, text);
const tier = n => badge([`Tier ${n}`, n === 1 ? "bad" : n === 2 ? "warn" : ""]);
const soft = (...text) => h("p", { className: "soft" }, ...text);
const facts = rows => h("dl", null, rows.map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, v ?? "Not known"))));
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const when = s => s ? s.slice(0, 19).replace("T", " ") + " UTC" : "Not known";
function minutes(m) {
  if (m && m % 1440 === 0) return plural(m / 1440, "day");
  return m && m % 60 === 0 ? plural(m / 60, "hour") : `${m} min`;
}
const seconds = s => s == null ? "Not measured" : s < 120 ? `${s} s` : minutes(Math.round(s / 60));

function problem(text) { $("problem").textContent = text; $("problem").hidden = !text; if (text) done(""); }
function done(text) { $("done").textContent = text; $("done").hidden = !text; }

async function call(path, body) {
  const mine = session;
  let r;
  try {
    r = await fetch(path, { method: body ? "PUT" : "GET", cache: "no-store", body: body && JSON.stringify(body),
      headers: { Authorization: `Bearer ${store.token}`, ...(body && { "Content-Type": "application/json" }) } });
  } catch { throw new Error("Can't reach the server. Check that the platform is running, then reload."); }
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { if (mine === session) signOut(); throw new Error("That token was not accepted. Sign in again."); }
  if (!r.ok) throw Object.assign(new Error(typeof data.detail === "string" ? `The server refused: ${data.detail}.` : `The server returned an error (${r.status}).`), { fields: Array.isArray(data.detail) ? data.detail : [] });
  return data;
}

function signOut() {
  session++; drawing++; me = null; find = ""; wanted = 100;
  store.clear(); $("editor").close(); $("asset").replaceChildren(); $("page").replaceChildren(); $("me").textContent = $("mode").textContent = ""; done("");
  $("page").hidden = $("menu").hidden = $("signout").hidden = true; $("signin").hidden = false; $("token").value = ""; $("token").focus();
}

async function enter() {
  const mine = session;
  try {
    const who = await call("/api/v1/me");
    if (mine !== session) return;
    me = who; $("me").textContent = visible(`${me.name}, ${me.title}`);
    $("mode").textContent = me.mode === "standalone" ? "Standalone: Red and Blue data are samples" : "Connected to Red and Blue";
    $("menu").replaceChildren(...Object.entries(PAGES).filter(([, p]) => can(p[2])).map(([id, [name]]) => h("a", { href: `#${id}` }, name)));
    $("signin").hidden = true; $("page").hidden = $("menu").hidden = $("signout").hidden = false;
    problem(""); show();
  } catch (e) { problem(e.message); }
}
const can = right => !right || me.rights.includes(right);

// A page is built completely before it replaces the old one, and a slow answer never overwrites a newer page.
async function show() {
  if (!me) return;
  const asked = location.hash.slice(1), id = PAGES[asked] && can(PAGES[asked][2]) ? asked : "overview", mine = ++drawing;
  for (const a of $("menu").children) a.hash === `#${id}` ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current");
  document.title = `${PAGES[id][0]} - GRC platform`;
  try {
    const body = await PAGES[id][1]();
    if (mine === drawing) { $("page").replaceChildren(...body); $("page").dataset.page = id; problem(""); }
  } catch (e) { if (mine === drawing || !me) { if (me) $("page").replaceChildren(); problem(e.message); } }
}

const uncontained = x => x.incident.containment_status !== "contained";
async function overview() {
  const [assets, findings, incidents, log] = await Promise.all([call("/api/v1/assets"), call("/api/v1/findings"), call("/api/v1/incidents"), can("read_activity") ? call("/api/v1/activity?limit=5") : null]);
  const tile = (to, name, n, note) => h("a", { className: "tile", href: `#${to}` }, h("span", null, name), h("b", null, String(n)), h("span", { className: "soft" }, note));
  const open = incidents.filter(uncontained).length, top = assets.filter(a => a.criticality_tier === 1);
  return [
    h("h2", null, `Hello, ${me.name}`), soft(`${me.title}: ${me.duty.toLowerCase()}.`),
    h("div", { className: "tiles" },
      tile("assets", "Assets", assets.length, `${top.length} in tier 1, the most critical`),
      tile("findings", "Verified Red findings", findings.length, findings.length ? `On ${plural(new Set(findings.map(f => f.finding.target_asset)).size, "asset")}` : "None received yet"),
      tile("incidents", "Blue incidents", incidents.length, !incidents.length ? "None received yet" : open ? `${open} not contained` : "All contained")),
    h("section", null, h("h3", null, "Most critical assets"), h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["Asset", "Owner", "Longest downtime", "Most data loss", "Findings", "Incidents"].map(t => h("th", { scope: "col" }, t)))),
      h("tbody", null, top.map(a => h("tr", null, h("td", null, h("strong", null, a.name)), h("td", null, a.business_owner), h("td", null, minutes(a.mtd_minutes)), h("td", null, minutes(a.rpo_minutes)),
        h("td", null, String(findings.filter(f => f.finding.target_asset === a.asset_id).length)), h("td", null, String(incidents.filter(i => i.incident.target_asset === a.asset_id).length)))))))),
    log && h("section", null, h("h3", null, "Latest activity"), entries(log)),
  ].filter(Boolean);
}

async function assetsPage() {
  const rows = await call("/api/v1/assets"), may = can("edit_assets");
  return [
    h("div", { className: "top" }, h("h2", null, "Assets"), may ? h("button", { type: "button", id: "add", className: "primary", onclick: () => editor() }, "Add asset") : null),
    soft("The invented company this platform protects. Red and Blue can read each asset's ID, host name, address, tier, limits and standards. Owners and purposes stay here."),
    h("section", null, h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["Asset", "Tier", "Owner", "Address", "Longest downtime", "Most data loss", "Standards", ...(may ? ["Change"] : [])].map(t => h("th", { scope: "col" }, t)))),
      h("tbody", null, rows.map(a => h("tr", null,
        h("td", null, h("strong", null, a.name), h("span", { className: "soft" }, `${KIND[a.kind] || a.kind}. ${a.purpose}`)), h("td", null, tier(a.criticality_tier)), h("td", null, a.business_owner),
        h("td", null, a.ip_or_url, h("div", { className: "soft" }, a.hostname)), h("td", { className: "keep" }, minutes(a.mtd_minutes)), h("td", { className: "keep" }, minutes(a.rpo_minutes)), h("td", null, a.applicable_standards.join(", ") || "None"),
        may ? h("td", null, h("button", { type: "button", id: `edit-${a.asset_id}`, "aria-label": `Edit ${a.name}`, onclick: () => editor(a) }, "Edit")) : null)))))),
  ];
}

const FIELDS = [["name", "Name"], ["kind", "Type"], ["business_owner", "Business owner", "A role, not a person's name"], ["criticality_tier", "Criticality tier", "1 is the most critical"], ["purpose", "Purpose", "", "wide"], ["hostname", "Host name"], ["ip_or_url", "Address", "IP address or URL"],
  ["mtd_minutes", "Longest downtime", "In minutes (MTD)"], ["rpo_minutes", "Most data loss", "In minutes (RPO)"], ["applicable_standards", "Standards", "Separated by commas", "wide"], ["reason", "Reason for this change", "Kept in the activity log", "wide"]];
function editor(a) {
  const options = { kind: Object.entries(KIND), criticality_tier: [1, 2, 3, 4].map(n => [n, `Tier ${n}`]) };
  const field = ([id, name, hint, wide]) => h("div", { className: wide || "" }, h("label", { htmlFor: `e-${id}` }, name, hint ? h("span", { className: "soft" }, ` ${hint}`) : null),
    options[id] ? h("select", { id: `e-${id}` }, options[id].map(([value, text]) => h("option", { value, selected: a ? a[id] === value : id === "criticality_tier" && value === 3 }, text)))
      : h("input", { id: `e-${id}`, autocomplete: "off", inputMode: id.endsWith("minutes") ? "numeric" : "text", value: a && id in a ? [].concat(a[id]).join(", ") : "" }));
  $("asset").replaceChildren(h("h2", { id: "editor-title" }, a ? `Edit ${a.name}` : "Add asset"),
    h("div", { className: "fields" }, a ? null : field(["asset_id", "ID", "Small letters, digits and hyphens. It cannot be changed later", "wide"]), FIELDS.map(field)),
    h("p", { id: "wrong", className: "bad", role: "alert" }),
    h("div", { className: "buttons" }, h("button", { className: "primary", id: "save" }, a ? "Save changes" : "Add asset"), h("button", { type: "button", onclick: () => $("editor").close() }, "Cancel")));
  $("asset").onsubmit = e => { e.preventDefault(); save(a); };
  $("editor").showModal();
}

async function save(a) {
  const value = id => $(`e-${id}`).value.trim(), empty = FIELDS.find(([id]) => id !== "applicable_standards" && !value(id));
  const wrong = (text, id) => { $("wrong").textContent = text; if (id) $(`e-${id}`).focus(); };
  if (!a && !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(value("asset_id"))) return wrong("The ID needs small letters, digits and single hyphens, such as web-shop.", "asset_id");
  if (empty) return wrong(`Fill in: ${empty[1]}.`, empty[0]);
  for (const id of ["mtd_minutes", "rpo_minutes"]) if (!/^\d{1,7}$/.test(value(id))) return wrong(`${FIELDS.find(f => f[0] === id)[1]} must be a whole number of minutes.`, id);
  const body = Object.fromEntries(FIELDS.map(([id]) => [id, value(id)]));
  for (const id of ["criticality_tier", "mtd_minutes", "rpo_minutes"]) body[id] = Number(body[id]);
  body.applicable_standards = [...new Set(body.applicable_standards.split(",").map(s => s.trim()).filter(Boolean))];
  $("save").disabled = true;
  try {
    const now = await call(`/api/v1/assets/${a ? a.asset_id : value("asset_id")}`, { ...body, version: a ? a.version : 0 });
    $("editor").close(); await show(); done(`${now.name} was saved.`); $(a ? `edit-${a.asset_id}` : "add")?.focus();
  } catch (e) {
    if (!me) return problem(e.message);
    const first = e.fields?.[0], id = first?.loc?.[1];
    wrong(first ? `${(FIELDS.find(f => f[0] === id) || [, id])[1]}: ${first.msg.replace(/^Value error, /, "")}.` : e.message);
  } finally { if ($("save")) $("save").disabled = false; }
}

async function findingsPage() {
  const [rows, assets] = await Promise.all([call("/api/v1/findings"), call("/api/v1/assets")]), name = id => assets.find(a => a.asset_id === id)?.name || id;
  return [h("h2", null, "Red findings"), soft("Weaknesses that Red proved and someone else verified. Unverified findings are refused."),
    ...(rows.length ? rows.map(({ finding: f, reviewed, received_at, format, incidents }) => h("section", { id: `f-${f.finding_id}` },
      h("h3", null, `${f.cwe_id} on ${name(f.target_asset)}`), h("div", { className: "badges" }, badge(["Verified", "good"]), h("span", null, plural(f.chain_steps.length, "step")), h("span", { className: "soft" }, `Received ${when(received_at)} as ${format}`)),
      facts([["Threat type (STRIDE)", f.stride_category.replaceAll("_", " ")], ["Attack technique", f.mitre_technique_id || "None matched"], ["Severity (CVSS)", f.cvss_vector], ["Verified", when(f.verified_poc.verified_at)], ["Finding ID", f.finding_id], ["Exercise", f.exercise_run_id], ["Blue incidents", incidents.join(", ") || "None linked"]]),
      reviewed.length ? null : soft("Weakness type, threat type and severity are Red's own statement. The verifier did not check them."),
      h("h3", null, "How the attack went"), h("ol", null, f.chain_steps.map(s => h("li", null, s.observation, h("div", { className: "soft" }, `${when(s.observed_at)} on ${name(s.asset_id)}. Proof: ${s.evidence_refs.join(", ")}`)))),
      h("h3", null, "How it was verified"), h("p", null, f.verified_poc.method))) : [none("findings")])];
}

async function incidentsPage() {
  const [rows, assets] = await Promise.all([call("/api/v1/incidents"), call("/api/v1/assets")]), name = id => assets.find(a => a.asset_id === id)?.name || id;
  return [h("h2", null, "Blue incidents"), soft("The latest version of each incident. A claim without proof, such as a containment nobody confirmed, is refused."),
    ...(rows.length ? rows.map(({ incident: i, received_at, links }) => h("section", { id: `i-${i.incident_id}` },
      h("h3", null, `${i.xai.summary} on ${name(i.target_asset)}`), h("div", { className: "badges" }, badge(CONTAINMENT[i.containment_status] || [i.containment_status, ""]), h("span", { className: "soft" }, `Version ${i.revision}, received ${when(received_at)}`)),
      facts([["Time to detect", seconds(i.mttd_sec)], ["Time to contain", seconds(i.mttc_sec)], ["Time to recover", seconds(i.mttr_sec)], ["What Blue sees now", RESIDUAL[i.residual_status] || i.residual_status], ["Detected", when(i.timeline.detected_at)], ["Attack technique", i.mitre_technique_id || "None matched"], ["Confidence", i.xai.confidence ?? "Not given"], ["Incident ID", i.incident_id], ["Exercise", i.exercise_run_id]]),
      h("h3", null, "Why Blue raised it"), h("ul", null, i.xai.indicators.map(t => h("li", null, t))), h("p", null, i.xai.decision_rationale), soft(`Proof: ${i.xai.evidence_refs.join(", ")}`),
      i.containment_action ? [h("h3", null, "What Blue did"), h("p", null, i.containment_action.intent), soft(i.containment_action.approval_ref ? `Approved: ${i.containment_action.approval_ref}` : "No approval recorded")] : null,
      links.length ? [h("h3", null, "Red findings behind it"), h("ul", null, links.map(l => h("li", null, `${l.finding_id}: ${LINK[l.state]}`)))] : null)) : [none("incidents")])];
}
const none = what => h("section", null, h("p", null, `No ${what} yet.`), me.mode === "standalone" ? soft("Load the samples with: python3 -m grc.load_mock") : null);

const value = v => Array.isArray(v) ? v.join(", ") || "none" : v == null ? "nothing" : typeof v === "object" ? JSON.stringify(v) : String(v);
const entries = log => log.entries.length ? h("ol", { className: "log" }, log.entries.map(e => h("li", null, h("span", { className: "soft" }, when(e.at)),
  h("div", null, h("strong", null, e.who), `: ${e.what} (${e.subject})`,
    Object.keys(e.details).length ? h("details", null, h("summary", null, "Details"), h("ul", null, Object.entries(e.details).flatMap(([k, v]) => k === "changes" ?
      Object.entries(v).map(([f, c]) => h("li", null, `${(FIELDS.find(x => x[0] === f) || [, f])[1]}: ${value(c.from)} → ${value(c.to)}`)) : [h("li", null, `${k}: ${value(v)}`)]))) : null)))) : soft("Nothing matches.");

async function activityPage() {
  const log = await call(`/api/v1/activity?limit=${wanted}&find=${encodeURIComponent(find)}`);
  const list = h("div", { id: "entries" });
  const fill = got => list.replaceChildren(h("p", { className: "soft", role: "status" }, `Showing ${got.entries.length} of ${plural(got.matching, "matching entry", "matching entries")}, newest first.`), entries(got),
    got.matching > got.entries.length ? h("button", { type: "button", onclick: () => { wanted = Math.min(1000, wanted + 200); again(); } }, "Show more") : "");
  let turn = 0;
  const again = async () => { const mine = ++turn; try { const got = await call(`/api/v1/activity?limit=${wanted}&find=${encodeURIComponent(find)}`); if (mine === turn) fill(got); } catch (e) { problem(e.message); } };
  fill(log);
  return [h("div", { className: "top" }, h("h2", null, "Activity"), badge(log.intact ? ["Log intact", "good"] : ["Log has been altered", "bad"])),
    soft("Who changed what, and every message accepted or refused. Entries cannot be edited or removed here."),
    h("section", null, h("label", { htmlFor: "find" }, "Search"), h("input", { id: "find", type: "search", autocomplete: "off", maxLength: 200, value: find, oninput: e => { find = e.target.value; again(); } }), list)];
}

$("signin").addEventListener("submit", e => { e.preventDefault(); session++; store.token = $("token").value.trim(); enter(); });
$("signout").addEventListener("click", () => { signOut(); problem(""); });
addEventListener("hashchange", () => { done(""); show(); });
if (store.token) enter(); else signOut();
