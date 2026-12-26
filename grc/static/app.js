// The GRC screen. Text from Red and Blue is not trusted, so everything reaches the page through textContent, never as HTML.
"use strict";
const $ = id => document.getElementById(id);
const store = sessionStorage;
const KIND = { web_app: "Web application", api: "API", llm_chatbot: "AI chatbot", database: "Database", windows_ad: "Windows domain controller", linux_host: "Linux server", firewall: "Firewall" };
const CONTAINMENT = { not_started: ["Not contained", "bad"], pending_approval: ["Waiting for approval", "warn"], in_progress: ["Being contained", "warn"],
  contained: ["Contained", "good"], failed: ["Containment failed", "bad"], rolled_back: ["Containment undone", "bad"] };
const RESIDUAL = { unknown: "Not known", exposure_observed: "Still exposed", containment_observed: "Containment confirmed", remediation_observed: "Fix confirmed" };
const LINK = { resolved: "linked", pending: "not received yet", mismatch: "belongs to another asset or exercise" };
const RELATION = { equivalent: ["Equivalent", "good"], overlapping: ["Overlapping", ""], partial: ["Partially overlapping", ""], unrelated: ["Not related", ""] };
const VERDICT = { real: ["Real conflict", "bad"], not_real: ["Not a conflict", "good"] };
const COVER = { covered: ["Claimed", ""], partial: ["Partly claimed", "warn"], missing: ["Missing", "bad"] };
const FOUND = { both: ["Both readers", "good"], rules: ["Rules only, check", "warn"], ai: ["Qwen only, check", "warn"] };
const SUPPORT = { both: ["Both readers", "good"], one: ["One reader, check", "warn"] };
const TEXT = { official: ["Official text", "good"], summary: ["Own summary, not official", "warn"], uploaded: ["Uploaded", ""] };
const PAGES = { overview: ["Overview", overview], risks: ["Risks", risksPage], treatment: ["Treatment", treatmentPage], budget: ["Budget", budgetPage], architecture: ["Dependencies", architecturePage], regulations: ["Regulations", regulationsPage], ask: ["Ask", askPage], controls: ["Controls", controlsPage], policies: ["Policies", policiesPage], models: ["AI models", modelsPage],
  findings: ["Red findings", findingsPage], incidents: ["Blue incidents", incidentsPage], evidence: ["Evidence", evidencePage], breaches: ["Data breaches", breachesPage], reviews: ["Reviews", reviewsPage], continuity: ["Recovery", continuityPage], contracts: ["Contracts", contractsPage], assets: ["Assets", assetsPage], activity: ["Activity", activityPage, "read_activity"] };
const GROUPS = { Overview: ["overview"], Risk: ["risks", "treatment", "budget", "architecture"], Rules: ["regulations", "ask", "controls", "policies", "models"], Incidents: ["findings", "incidents", "evidence", "breaches", "reviews"], Continuity: ["continuity", "contracts"], Company: ["assets", "activity"] };
let me = null, session = 0, drawing = 0, find = "", wanted = 100;

// Show control and direction-changing characters instead of obeying them: they can disguise a text.
const visible = s => String(s).replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/g,
  c => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) k in el ? el[k] = v : el.setAttribute(k, v);
  el.append(...children.flat(Infinity).filter(c => c != null && c !== "").map(c => c instanceof Node ? c : visible(c)));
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

async function call(path, body, { method = body ? "PUT" : "GET", as = "json" } = {}) {
  const mine = session;
  let r;
  try {
    r = await fetch(path, { method, cache: "no-store", body: body instanceof Blob ? body : body && JSON.stringify(body),
      headers: { Authorization: `Bearer ${store.token}`, ...(body && { "Content-Type": body instanceof Blob ? "application/octet-stream" : "application/json" }) } });
  } catch { throw new Error("Can't reach the server. Check that the platform is running, then reload."); }
  if (r.ok && as === "blob") return r.blob();
  const data = await r.json().catch(() => ({}));
  if (r.status === 401) { if (mine === session) signOut(); throw new Error(String(data.detail).includes("has expired") ? "Your login has expired. Ask whoever runs the platform for a new one." : "You are signed out. Sign in again."); }
  if (!r.ok) throw Object.assign(new Error(typeof data.detail === "string" ? `The server refused: ${data.detail}.` : `The server returned an error (${r.status}).`), { fields: Array.isArray(data.detail) ? data.detail : [] });
  return data;
}

function signOut() {
  session++; drawing++; me = null; spots = {}; built = ""; Object.keys(counted).forEach(k => delete counted[k]); find = ""; wanted = 100;
  store.clear(); only = "all"; $("editor").close(); $("asset").replaceChildren(); $("page").replaceChildren(); $("me").textContent = $("mode").textContent = ""; done("");
  $("page").hidden = $("menu").hidden = $("signout").hidden = true; $("signin").hidden = false; $("password").value = ""; $($("user").value ? "password" : "user").focus();
}

// A correct password opens a session. The password itself is not kept.
async function signIn(username, password) {
  let r;
  try { r = await fetch("/api/v1/login", { method: "POST", cache: "no-store", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, password }) }); }
  catch { throw new Error("Can't reach the server. Check that it is running, then try again."); }
  const got = await r.json().catch(() => ({}));
  if (r.status === 429) throw new Error(`Too many wrong tries. Try again in ${r.headers.get("Retry-After") || 60} seconds.`);
  if (r.status === 401 && String(got.detail).startsWith("your")) throw new Error("Your login has expired. Ask whoever runs the platform for a new one.");
  if (!r.ok) throw new Error(r.status === 401 ? "Wrong username or password." : `The server returned an error (${r.status}).`);
  return got.token;
}
const goodbye = token => token && fetch("/api/v1/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => {});
async function enter() {
  const mine = session;
  try {
    const who = await call("/api/v1/me");
    if (mine !== session) return;
    me = who; $("me").textContent = visible(`${me.name}, ${me.title}`);
    $("mode").textContent = me.mode === "standalone" ? "Standalone, sample data" : "Connected to Red and Blue";
    $("signin").hidden = true; $("page").hidden = $("menu").hidden = $("signout").hidden = false;
    problem(""); show();
  } catch (e) { problem(e.message); }
}
const can = right => !right || me.rights.includes(right);

// A page is built completely before it replaces the old one, and a slow answer never overwrites a newer page.
async function show() {
  if (!me) return;
  const [asked, ...rest] = location.hash.slice(1).split("/"), id = PAGES[asked] && can(PAGES[asked][2]) ? asked : "overview", mine = ++drawing;
  const link = (to, text, on) => h("a", { href: `#${to}`, ...(on && { "aria-current": on }) }, text);
  $("menu").replaceChildren(...Object.entries(GROUPS).map(([g, pages]) => [g, pages.filter(p => can(PAGES[p][2]))]).filter(([, pages]) => pages.length).map(([g, pages]) =>
    h("div", { className: "group" }, pages[0] === "overview" ? "" : h("span", null, g), pages.map(p => link(p, PAGES[p][0], p === id && "page")))));
  document.title = `${PAGES[id][0]} | LEDGEX`;
  try {
    const body = await PAGES[id][1](id === asked ? decodeURIComponent(rest.join("/")) : "");
    if (mine === drawing) { $("page").replaceChildren(...body); $("page").dataset.page = id; built = print(body); settle(); countUp($("page")); appear($("page")); problem(""); }
  } catch (e) { if (mine === drawing || !me) { if (me) $("page").replaceChildren(); problem(e.message); } }
}

// Numbers count up when they appear or change. The text that stays is always the exact number.
const counted = {};
function countUp(root) {
  for (const b of root.querySelectorAll("[data-n]")) {
    const n = Number(b.dataset.n), from = counted[b.dataset.k] ?? 0, start = performance.now();
    counted[b.dataset.k] = n;
    if (from === n || matchMedia("(prefers-reduced-motion: reduce)").matches) continue;
    const step = now => { const t = Math.min(1, (now - start) / 900); b.textContent = String(Math.round(from + (n - from) * (1 - (1 - t) ** 3))); if (t < 1 && b.isConnected) requestAnimationFrame(step); else b.textContent = String(n); };
    requestAnimationFrame(step);
  }
}
const appear = el => { el.classList.remove("enter"); void el.offsetWidth; el.classList.add("enter"); setTimeout(() => el.classList.remove("enter"), 1400); };
const icon = name => h("i", { className: `ico i-${name}`, "aria-hidden": "true" });
const figure = (key, v) => h("b", typeof v === "number" ? { "data-n": String(v), "data-k": key } : null, String(v));
// A bar whose parts are as wide as their share. Parts with nothing in them are named but take no room.
const spectrum = (title, parts) => { const all = parts.reduce((n, p) => n + p[1], 0);
  return h("section", { className: "spectrum" }, h("h3", null, title), h("div", { className: "band", "aria-hidden": "true" }, all ? parts.filter(p => p[1]).map(([, n, look]) => h("i", { className: look, style: `flex-grow:${n}` })) : h("i", { className: "empty" })),
    h("ul", null, parts.map(([name, n, look]) => h("li", { className: `${look}${n ? "" : " zero"}` }, h("strong", null, String(n)), h("span", null, name))))); };

// ---- live view. The open page is asked for again every few seconds and redrawn only if something changed. ----
let built = "", asking = false;
const LIVE = ["overview", "risks", "evidence", "findings", "incidents", "reviews"];
const print = body => body.map(x => x?.outerHTML || "").join("");
// Replaces only the cards that changed, and lights them up for a moment.
function swap(old, now) {
  if (now.isEqualNode(old)) return;
  if (["tiles", "front"].includes(now.className) && old.children.length === now.children.length) { const cards = [...old.children]; [...now.children].forEach((x, n) => swap(cards[n], x)); return; }
  now.classList.add("changed"); now.addEventListener("animationend", e => { if (e.target === now) now.classList.remove("changed"); }); old.replaceWith(now);
}
async function again() {
  const page = $("page"), id = page.dataset.page, mine = drawing;
  const busy = () => document.hidden || $("editor").open || document.querySelector("dialog[open], #page details[open]") || page.contains(document.activeElement) && document.activeElement.matches("input, textarea, select") || !getSelection().isCollapsed;
  if (!me || asking || !LIVE.includes(id) || busy()) return;
  asking = true;
  try {
    const body = await PAGES[id][1](""), now = print(body);
    if (mine !== drawing || !me || now === built || busy()) return;
    const old = [...page.children], focus = document.activeElement?.closest("#page a, #page button"), at = focus && [...page.querySelectorAll("a, button")].indexOf(focus);
    if (old.length === body.length) body.forEach((x, n) => swap(old[n], x));
    else page.replaceChildren(...body);
    if (at != null && at >= 0) page.querySelectorAll("a, button")[at]?.focus({ preventScroll: true });
    built = now; settle(); countUp(page);
  } catch { /* the next try tells the same story, and a page change reports it */ } finally { asking = false; }
}
setInterval(again, 4000);

// Tables G-5 and I-2 of NIST SP 800-30: rows are the likelihood, columns the impact, both from very low to very high.
const HEAT = [[1, 1, 1, 2, 2], [1, 2, 2, 2, 3], [1, 2, 3, 3, 4], [1, 2, 3, 4, 5], [1, 2, 3, 4, 5]], WORDS = ["Very low", "Low", "Moderate", "High", "Very high"];
let spots = {};      // where every risk stood when the map was drawn last, so that a risk that changed is seen to move
const spot = r => [WORDS.findIndex(w => w.toLowerCase() === String(r.scores["nist-800-30"].residual.likelihood).toLowerCase()), Math.max(...Object.values(r.impact)) - 1];
function heatMap(v) {
  const cell = (l, i) => h("div", { className: `cell h${HEAT[l][i]}`, "data-cell": `${l}-${i}` }, v.risks.filter(r => spot(r).join("-") === `${l}-${i}`).map(r => h("a", { className: `dot${r.evidence.some(e => e.counts && e.state === "exposed") ? " exposed" : ""}`, href: "#risks", "data-risk": r.risk_id, title: `${r.risk_id}: ${r.scenario}` }, r.risk_id.replace("RISK-", "R"))));
  return h("section", { className: "heat" }, h("h3", null, "Risk map, now"),
    h("div", { className: "grid" }, [4, 3, 2, 1, 0].flatMap(l => [h("span", { className: "row" }, WORDS[l]), ...[0, 1, 2, 3, 4].map(i => cell(l, i))]), h("span"), WORDS.map(w => h("span", { className: "col" }, w))),
    soft("Up: likelihood. Right: impact. On the scale of NIST SP 800-30. A risk moves when Red's proof counts, and again when the repair is confirmed."));
}
function settle() {
  const dots = [...document.querySelectorAll("[data-risk]")];
  if (!dots.length) return;
  const now = Object.fromEntries(dots.map(d => [d.dataset.risk, d.parentElement.dataset.cell]));
  if (!matchMedia("(prefers-reduced-motion: reduce)").matches) for (const d of dots) {
    const before = spots[d.dataset.risk], from = before && before !== now[d.dataset.risk] && document.querySelector(`[data-cell="${before}"]`);
    if (!from) continue;
    const a = from.getBoundingClientRect(), b = d.getBoundingClientRect();
    d.classList.add("moving");
    d.animate([{ transform: `translate(${a.x + a.width / 2 - b.x - b.width / 2}px, ${a.y + a.height / 2 - b.y - b.height / 2}px) scale(1.5)` }, { transform: "none" }], { duration: 1800, easing: "cubic-bezier(.3,0,.2,1)" }).onfinish = () => setTimeout(() => d.classList.remove("moving"), 3000);
  }
  spots = now;
}

const uncontained = x => x.incident.containment_status !== "contained";
async function overview() {
  const [work, b, t, v, assets, findings, incidents, log] = await Promise.all([call("/api/v1/work"), call("/api/v1/breaches"), call("/api/v1/treatments"), call("/api/v1/risks"), call("/api/v1/assets"), call("/api/v1/findings"), call("/api/v1/incidents"), can("read_activity") ? call("/api/v1/activity?limit=5") : null]);
  const LOOK = { risks: ["rich g1", "alert"], treatment: ["rich g2", "sign"], breaches: ["rich g3", "clock"], assets: ["c1", "box"], findings: ["c2", "bug"], incidents: ["c3", "shield"] };
  const tile = (to, name, n, note) => h("a", { className: `tile ${LOOK[to][0]}`, href: `#${to}` }, icon(LOOK[to][1]), h("span", null, name), figure(to, n), h("span", { className: "soft" }, note));
  const now = r => r.scores[v.method.method].residual.level, calm = v.risks.filter(r => now(r) < 4).length, share = v.risks.length ? Math.round(100 * calm / v.risks.length) : 100;
  const open = incidents.filter(uncontained).length, top = assets.filter(a => a.criticality_tier === 1);
  return [
    h("header", { className: "hero" }, h("div", null, h("p", { className: "live" }, me.title), h("h2", null, `Hello, ${me.name}`), h("p", null, `${me.duty}.`),
      work.length ? h("a", { className: "go", href: `#${work[0].to}` }, work[0].text, icon("arrow")) : null),
      h("div", { className: "ring", role: "img", "aria-label": `${calm} of ${v.risks.length} risks are below High`, style: `--share:${share}%` }, h("b", null, `${calm}/${v.risks.length}`), h("span", null, "risks below High"))),
    h("div", { className: "tiles" },
      tile("risks", "High risks now", v.risks.filter(r => r.scores[v.method.method].residual.level >= 4).length, `Of ${v.risks.length}, scored with ${v.methods[v.method.method].name}`),
      tile("treatment", "Waiting for the CISO", t.waiting, `${plural(t.risks.filter(r => !r.plan).length, "risk")} without a decision`),
      tile("breaches", "Legal deadlines running", b.breaches.flatMap(x => x.closed ? [] : x.steps).filter(s => s.kind === "law" && ["open", "late"].includes(s.state)).length, b.ask.length ? `${plural(b.ask.length, "incident")} still to be judged` : "No incident waits to be judged"),
      tile("assets", "Assets", assets.length, `${top.length} in tier 1, the most critical`),
      tile("findings", "Verified Red findings", findings.length, findings.length ? `On ${plural(new Set(findings.map(f => f.finding.target_asset)).size, "asset")}` : "None received yet"),
      tile("incidents", "Blue incidents", incidents.length, !incidents.length ? "None received yet" : open ? `${open} not contained` : "All contained")),
    spectrum("Risks by level, now", [["Very high", 5, "s5"], ["High", 4, "s4"], ["Moderate", 3, "s3"], ["Low", 2, "s2"], ["Very low", 1, "s1"]].map(([name, l, look]) => [name, v.risks.filter(r => now(r) === l).length, look])),
    h("div", { className: "front" }, heatMap(v), h("section", { className: "mine" }, h("h3", null, me.role === "auditor" ? "Worth checking" : "Waiting for you"), work.length ? h("ul", { className: "work" }, work.map(w => h("li", null, h("a", { href: `#${w.to}` }, h("span", null, w.text), icon("arrow"))))) : soft("Nothing."))),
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

// Regulations: the list, one document with its proposals, and the dialogs in which a person decides.
let only = "all";
const cite = c => `${c.document} ${c.number}${c.pages.length ? `, page${c.pages.length > 1 ? "s" : ""} ${c.pages.join(" and ")}` : ""}`;
const docLink = c => h("a", { href: `#regulations/${encodeURIComponent(c.document_id)}` }, cite(c));
const said = c => h("blockquote", null, c.text);

async function regulationsPage(id) {
  if (id) return documentPage(id);
  const [rows, q] = await Promise.all([call("/api/v1/documents"), call("/api/v1/quality")]), real = q.real.duties;
  return [
    h("div", { className: "top" }, h("h2", null, "Regulations"), can("add_documents") ? h("button", { type: "button", id: "add", className: "primary", onclick: uploader }, "Add regulation") : null),
    soft("Choose a document to see its requirements next to the matching ones in all the others, our gaps, and possible conflicts."),
    h("section", null, h("div", { className: "scroll" }, h("table", null,
      h("thead", null, h("tr", null, ["Document", "Text", "Parts", "Edition"].map(t => h("th", { scope: "col" }, t)))),
      h("tbody", null, rows.map(d => h("tr", null, h("td", null, h("a", { href: `#regulations/${encodeURIComponent(d.document_id)}` }, d.name), h("span", { className: "soft block" }, d.note)), h("td", null, badge(TEXT[d.kind])), h("td", null, String(d.parts)),
        h("td", null, d.edition, d.kind === "uploaded" ? h("span", { className: "soft block" }, `${d.document_id}, added by ${d.added_by} on ${d.added_at.slice(0, 10)}`) : null))))))),
    h("section", null, h("h3", null, "How far to trust the proposals"),
      h("p", null, `Fixed rules make the proposals. On a real United States regulation they had never seen, they found ${real.right} of ${real.expected} duties, but only ${real.right} of their ${real.proposed} suggestions were right. A person must therefore check each one.`),
      h("p", null, `The hosted model Qwen can read as a second reader${me.second_reader ? "" : ", but it is switched off here"}. In the same test, ${q.real.with_second_reader.both_agree.right} of the ${q.real.with_second_reader.both_agree.proposed} duties both readers found were right. Together they found ${q.real.with_second_reader.either.right} of ${real.expected}.`),
      soft("The expected answers were written by Claude and still need checking by the team.")),
  ];
}

function dialog(title, body, action, send) {
  $("asset").replaceChildren(h("h2", { id: "editor-title" }, title), ...body, h("p", { id: "wrong", className: "bad", role: "alert" }),
    h("div", { className: "buttons" }, h("button", { className: "primary", id: "save" }, action), h("button", { type: "button", onclick: () => $("editor").close() }, "Cancel")));
  $("asset").onsubmit = async e => {
    e.preventDefault(); $("wrong").textContent = ""; $("save").disabled = true;
    try { const text = await send(); $("editor").close(); await show(); if (me) done(text); }
    catch (x) { if (!me) problem(x.message); else $("wrong").textContent = x.fields?.length ? `${x.fields[0].loc.at(-1)}: ${x.fields[0].msg}.` : x.message; }
    finally { if ($("save")) $("save").disabled = false; }
  };
  $("editor").showModal();
}
const reasonBox = hint => [h("label", { htmlFor: "why" }, "Reason", h("span", { className: "soft" }, ` ${hint}`)), h("textarea", { id: "why", rows: 3, maxLength: 1000 })];
function reason() { const text = $("why").value.trim(); if (text.length < 5) { $("why").focus(); throw new Error("Write a short reason."); } return text; }

function uploader() {
  dialog("Add regulation", [
    soft(`A PDF with real text, or a plain text file, in English, up to 10 MB. Use only published or invented texts. The file is read on this server.${me.second_reader ? "" : " It is sent nowhere else."}`),
    h("label", { htmlFor: "file" }, "File"), h("input", { id: "file", type: "file", accept: ".pdf,.txt" }),
    h("label", { htmlFor: "name" }, "Name"), h("input", { id: "name", autocomplete: "off", maxLength: 160 }),
    h("label", { htmlFor: "short" }, "Short ID", h("span", { className: "soft" }, " Letters, digits and hyphens, such as CB-RULE-7")), h("input", { id: "short", autocomplete: "off", maxLength: 40 }),
    me.second_reader ? h("label", { className: "choice" }, h("input", { type: "checkbox", id: "second" }), h("span", null, `Also ask ${me.second_reader.model}. This sends the text out of this computer, to ${me.second_reader.host}`)) : null].filter(Boolean), "Add and read", async () => {
    const second = $("second")?.checked, file = $("file").files[0], name = $("name").value.trim(), id = $("short").value.trim();
    if (!file) throw new Error("Choose a file.");
    if (file.size > 10e6) throw new Error("The file is larger than 10 MB.");
    if (name.length < 3) throw new Error("Give the regulation a name.");
    if (!/^[A-Za-z0-9][A-Za-z0-9-]{1,39}$/.test(id)) throw new Error("The short ID needs 2 to 40 letters, digits or hyphens.");
    const got = await call(`/api/v1/documents?${new URLSearchParams({ document_id: id, name })}`, new Blob([file]), { method: "POST" });
    only = "all"; location.hash = `#regulations/${encodeURIComponent(id)}`;
    if (second) try { await call(secondPath(id), null, { method: "POST" }); } catch (e) { return `${name} was added, but the second reader did not start. ${e.message}`; }
    return `${name} was added: ${plural(got.parts, "part")} on ${plural(got.pages, "page")}. Check that no part is missing.`;
  });
}

const secondPath = id => `/api/v1/documents/${encodeURIComponent(id)}/second-reading`;
function askSecond(d) {
  const s = d.second_reader;
  dialog(`Send this text to ${s.model}?`, [h("p", null, `${plural(s.left, "part")} of ${d.name} will be sent to ${s.host}, outside this computer. Continue only if the text is published or invented.`), soft("It runs in the background and can take a few minutes. Your name is kept in the activity log.")], "Send", async () => {
    await call(secondPath(d.document_id), null, { method: "POST" }); return "";
  });
}
function secondReader(d) {
  const s = d.second_reader, line = h("p", { role: "status", id: "second-state" });
  const tell = x => { line.textContent = x.running ? `Qwen is reading: ${x.parts - x.left} of ${x.parts} parts done.` : x.read ? `Second reader: Qwen read ${x.read} of ${x.parts} parts.${x.left && x.problem ? ` It stopped because ${x.problem}.` : ""}` : x.problem ? `Qwen read nothing: ${x.problem}.` : "Only the rules have read this document."; };
  const follow = async () => {
    if (!line.isConnected || !me) return;
    try { const x = await call(secondPath(d.document_id)); if (!line.isConnected) return; tell(x); if (!x.running) return show(); } catch { /* the next try may work */ }
    setTimeout(follow, 2000);
  };
  tell(s); if (s.running) setTimeout(follow, 1500);
  return h("div", { className: "badges" }, line, s.on && s.left && !s.running && can("add_documents") ? h("button", { type: "button", onclick: () => askSecond(d) }, s.read ? "Ask Qwen about the rest" : "Ask Qwen") : null);
}

const FILTERS = { all: ["All parts", () => true], conflicts: ["With a possible conflict", c => c.conflicts.length], unread: ["Obligation not recognised", c => c.state === "not_understood"], weak: ["Duty found by one reader only", c => c.duties.some(x => x.by === "rules" || x.by === "ai")], open: ["Links not reviewed", c => c.links.some(x => !x.decision)],
  gaps: ["Missing or partial in our controls", c => c.gaps.some(g => g.state !== "covered")], specific: ["Framework-specific", c => c.specific], broken: ["Control contradicted by Red", c => c.trace.controls.some(x => x.broken_by.length)] };
async function documentPage(id) {
  const [d, duties] = await Promise.all([call(`/api/v1/documents/${encodeURIComponent(id)}`), call("/api/v1/duties")]), t = d.totals, list = h("div", { id: "parts" }), count = h("p", { className: "soft", role: "status" });
  const fill = () => { const rows = d.clauses.filter(FILTERS[only][1]); count.textContent = `Showing ${rows.length} of ${plural(d.clauses.length, "part")}.`; list.replaceChildren(...rows.map(c => part(d, c, duties))); };
  const tile = (key, name, n, note) => h("button", { type: "button", className: "tile", onclick: () => { only = key; $("only").value = key; fill(); $("only").scrollIntoView({ block: "center" }); } }, h("span", null, name), h("b", null, String(n)), h("span", { className: "soft" }, note));
  const page = [
    h("div", { className: "top" }, h("h2", null, d.name), h("div", { className: "badges" }, badge(TEXT[d.kind]), h("button", { type: "button", onclick: () => save_report(d) }, "Download report"))),
    soft(`${d.edition}. ${d.note}`), secondReader(d),
    h("div", { className: "tiles" }, tile("conflicts", "Possible conflicts", t.conflicts, `${t.conflicts_open} waiting for a decision`), tile("open", "Links to other documents", t.links, `${t.strong ? `${t.strong} on duties both readers found, ` : ""}${t.reviewed} reviewed by a person`),
      tile("gaps", "Duties we lack", t.gaps.missing, `${t.gaps.partial} more partly claimed, ${t.gaps.covered} claimed`), tile("unread", "Not recognised", t.not_understood, "Obligations a person must read"),
      tile("specific", "Framework-specific", t.specific, "No match in another document"), tile("broken", "Contradicted by Red", t.broken, "A verified attack beat our control")),
    h("div", null, h("label", { htmlFor: "only" }, "Show"), h("select", { id: "only", onchange: e => { only = e.target.value; fill(); } }, Object.entries(FILTERS).map(([k, [name]]) => h("option", { value: k, selected: k === only }, name))), count), list];
  fill();
  return page;
}

async function save_report(d) {
  try {
    const url = URL.createObjectURL(await call(`/api/v1/documents/${encodeURIComponent(d.document_id)}/report`, null, { method: "GET", as: "blob" }));
    h("a", { href: url, download: `mapping-report-${d.document_id}.html` }).click(); setTimeout(() => URL.revokeObjectURL(url), 10000);
    done("The report was downloaded.");
  } catch (e) { problem(e.message); }
}

const decision = (x, names) => x.decision ? h("p", null, badge(names[x.decision.decided]), ` ${x.decision.who}, ${x.decision.at.slice(0, 10)}: ${x.decision.reason}`, x.decision.proposal_changed ? h("span", { className: "warn" }, " The proposal has changed since.") : null) : null;
function part(d, c, duties) {
  const self = { document: d.name, document_id: d.document_id, ...c }, review = can("review_mappings");
  return h("section", null,
    h("div", { className: "top" }, h("h3", null, `${c.number}${c.title ? `: ${c.title}` : ""}`), h("span", { className: "soft" }, c.pages.length ? cite(c).split(", ")[1] : "")),
    said(c),
    c.state === "not_understood" ? h("p", { className: "warn" }, "This states an obligation that no reader recognised. Read it, then set its duty or record that none of the listed duties fits.") : c.state === "no_duty" ?  soft(c.read_by ? "None of the listed duties fits." : "No duty found.")
      : c.duties.some(x => x.by) ? h("ul", { className: "plain" }, c.duties.map(x => h("li", null, badge(FOUND[x.by]), ` ${x.label}${x.forbidden ? " (forbidden)" : ""}${x.limits.length ? ` (${[...new Set(x.limits)].join(", ")})` : ""}`, x.by === "ai" ? h("span", { className: "soft" }, ` “${x.quote}”`) : null)))
      : h("p", null, "Asks to: ", c.duties.map(x => `${x.label}${x.forbidden ? " (forbidden)" : ""}${x.limits.length ? ` (${x.limits.filter((l, i, all) => all.indexOf(l) === i).join(", ")})` : ""}`).join("; "), "."),
    c.read_by ? soft(`Reading corrected by ${c.read_by.who}: ${c.read_by.reason}`) : null,
    review ? h("div", { className: "buttons" }, h("button", { type: "button", onclick: () => rereader(self, duties) }, "Correct reading"), h("button", { type: "button", onclick: () => adder(self) }, "Add a link")) : null,
    c.conflicts.map(x => h("div", { className: "conflict" }, h("div", { className: "top" }, h("h3", null, `Possible conflict with ${cite(x.to)}`), x.decision ? null : badge(["Waiting for a person", "warn"])),
      x.proposal ? h("p", null, x.proposal.case) : soft("The rules no longer find this conflict."),
      h("div", { className: "two" }, h("div", null, h("strong", null, cite(self)), said(c)), h("div", null, h("strong", null, docLink(x.to)), " ", x.to.document_kind === "summary" ? badge(TEXT.summary) : null, said(x.to))),
      x.ways_out.length ? h("details", null, h("summary", null, `Exceptions to check (${x.ways_out.length})`), h("ul", null, x.ways_out.map(w => h("li", null, `${w.where}: “${w.words}”`)))) : soft("No exception was found in either text."),
      decision(x, VERDICT), can("decide_conflicts") ? h("button", { type: "button", onclick: () => decider("conflict", self, x) }, x.decision ? "Decide again" : "Decide") : null)),
    c.links.length ? h("details", { className: "group" }, h("summary", null, `${plural(c.links.length, "link")} to other documents, ${c.links.filter(x => x.decision).length} reviewed`), c.links.map(x => link(self, x, review))) : null,
    c.specific ? soft("Framework-specific: no other loaded document has a matching requirement.") : null,
    c.gaps.length ? h("details", { className: "group" }, h("summary", null, `Our controls: ${["covered", "partial", "missing"].map(s => [c.gaps.filter(g => g.state === s).length, COVER[s][0].toLowerCase()]).filter(([n]) => n).map(x => x.join(" ")).join(", ")}`),
      h("ul", { className: "plain" }, c.gaps.map(g => h("li", null, badge(COVER[g.state]), ` ${g.duty}. ${g.why}`))), c.trace.controls.map(x => chain(x, c.trace.policies))) : null);
}
const PAPER = { NOT_WRITTEN: ["Not written yet", ""], WAITING: ["Waits for the CISO", "warn"], VALID: ["Approved", "good"], OUTDATED: ["Outdated", "bad"], REVIEW_DUE: ["Review is due", "warn"] };
const chain = (x, papers) => h("ol", { className: "chain" }, [["Control", `${x.id} ${x.name}`], ...(papers ? [["Policy, standard, procedure", papers.length ? papers.map(p => h("a", { href: `#policies/${p.id}`, className: "block" }, `${p.name}: ${PAPER[p.state][0].toLowerCase()}`)) : "None"]] : []), ["Evidence", x.broken_by.length ? x.broken_by.map(b => `Contradicted: Red proved ${b.cwe_id} on ${b.asset}. Blue: ${b.blue.map(i => (RESIDUAL[i.residual] || i.residual).toLowerCase()).join(", ") || "no incident"}`).join("; ") : "Nothing shows that it works", x.broken_by.length ? "bad" : "soft"],
  ["Risk", Object.entries(x.risk_names).map(([k, v]) => `${k}: ${v}`).join(" ") || "None linked"]].map(([k, v, tone]) => h("li", null, h("span", { className: "soft" }, k), h("span", { className: tone || "" }, v))));
const link = (self, x, review) => h("details", { className: "link" }, h("summary", null, x.proposal ? `${RELATION[(x.decision || {}).decided || x.proposal.relation][0]}: ` : "Added by a person: ", cite(x.to), " ", x.decision ? badge(["Reviewed", "good"]) : badge(SUPPORT[x.proposal?.support] || ["Proposed", ""])),
  h("p", null, x.to.title ? `${x.to.title}. ` : "", docLink({ ...x.to, pages: [] }), " ", badge(TEXT[x.to.document_kind])), said(x.to),
  x.proposal ? [h("strong", null, `Why the rules say ${RELATION[x.proposal.relation][0].toLowerCase()}`), h("ul", null, x.proposal.reasons.map(t => h("li", null, t))), h("ul", null, x.proposal.quotes.map(q => h("li", { className: "soft" }, `To ${q.duty}: “${q.here}” and “${q.there}”`)))] : null,
  decision(x, RELATION), review ? h("button", { type: "button", onclick: () => decider("mapping", self, x) }, x.decision ? "Decide again" : "Decide") : null);

const place = c => ({ document_id: c.document_id, number: c.number });
function decider(kind, self, x) {
  const names = kind === "mapping" ? RELATION : VERDICT, start = x.decision?.decided || x.proposal?.relation;
  dialog(kind === "mapping" ? "How are these related?" : "Is this a real conflict?", [
    h("div", { className: "two" }, [self, x.to].map(c => h("div", null, h("strong", null, cite(c)), " ", c.document_kind === "summary" ? badge(TEXT.summary) : null, said(c)))),
    kind === "conflict" && x.proposal ? h("p", null, x.proposal.case) : null,
    h("fieldset", null, h("legend", null, "Your decision"), Object.entries(names).map(([k, [name]]) => h("label", { className: "choice" }, h("input", { type: "radio", name: "decided", value: k, checked: kind === "mapping" && k === start }), name))),
    ...reasonBox(kind === "mapping" ? "Kept with your name" : "Say how the company will handle it. Ask a lawyer first if it is real")].filter(Boolean), "Save decision", async () => {
    const decided = document.querySelector("input[name=decided]:checked")?.value;
    if (!decided) throw new Error("Choose an answer.");
    await call("/api/v1/decisions", { kind, a: place(self), b: place(x.to), decided, reason: reason(), seen: x.decision?.n || 0 });
    return "Your decision was saved.";
  });
}
function rereader(self, duties) {
  const has = new Set(self.duties.map(x => x.key));
  dialog(`What does ${self.number} ask for?`, [said(self), h("fieldset", { className: "duties" }, h("legend", null, "Duties"), Object.entries(duties).map(([k, name]) => h("label", { className: "choice" }, h("input", { type: "checkbox", name: "duty", value: k, checked: has.has(k) }), name))),
    ...reasonBox("Kept with your name")], "Save reading", async () => {
    await call(`/api/v1/documents/${encodeURIComponent(self.document_id)}/reading`, { number: self.number, duties: [...document.querySelectorAll("input[name=duty]:checked")].map(x => x.value), reason: reason(), seen: self.read_by?.n || 0 });
    return `${self.number} was updated, and its links and gaps were worked out again.`;
  });
}
function adder(self) {
  const found = h("div", { id: "found", role: "status" }), box = h("input", { id: "look", type: "search", autocomplete: "off", maxLength: 200 });
  let turn = 0;
  box.oninput = async () => {
    const mine = ++turn, text = box.value.trim();
    if (text.length < 2) return found.replaceChildren();
    try {
      const rows = (await call(`/api/v1/clauses?find=${encodeURIComponent(text)}`)).clauses.filter(c => c.document_id !== self.document_id);
      if (mine === turn) found.replaceChildren(...rows.length ? rows.map(c => { const old = self.links.find(x => x.to.document_id === c.document_id && x.to.number === c.number);
        return h("button", { type: "button", className: "row", onclick: () => { $("editor").close(); decider("mapping", self, old || { to: c }); } }, h("strong", null, cite(c)), h("span", { className: "soft" }, c.text.slice(0, 180))); }) : [soft("Nothing matches.")]);
    } catch (e) { if (mine === turn) $("wrong").textContent = e.message; }
  };
  dialog(`Link ${self.number} to another requirement`, [said(self), h("label", { htmlFor: "look" }, "Search every document"), box, found], "Close", async () => "");
}

// Questions in everyday words. The nearest requirements appear at once.
const drafted = async (path, box, show) => {
  const mine = session;
  try { await call(path, {}, { method: "POST" }); } catch (e) { return box.replaceChildren(h("p", { className: "bad" }, e.message)); }
  box.replaceChildren(soft("The local AI is working. On a small computer this takes up to a few minutes. Nothing leaves this computer."));
  for (;;) {
    await new Promise(r => setTimeout(r, 1500));
    if (mine !== session || !box.isConnected) return;
    let d; try { d = await call("/api/v1/ai/draft"); } catch (e) { return box.replaceChildren(h("p", { className: "bad" }, e.message)); }
    if (d?.running) continue;
    return box.replaceChildren(...!d || d.problem ? [h("p", { className: "bad" }, d?.problem || "The draft was lost. Ask again.")] : show(d.result, d.model));
  }
};
const source = c => h("li", null, h("a", { href: `#regulations/${encodeURIComponent(c.document_id)}` }, cite(c)), h("div", null, c.text), c.document_kind === "summary" ? h("span", { className: "soft" }, "Own summary, not the official text") : null);
function askPage() {
  const box = h("input", { id: "question", type: "search", maxLength: 300, autocomplete: "off" }), found = h("div", { id: "answers", role: "status" });
  const go = async e => {
    e.preventDefault(); const text = box.value.trim(); if (text.length < 5) return box.focus();
    try {
      const r = await call(`/api/v1/clauses?find=${encodeURIComponent(text)}`);
      found.replaceChildren(h("section", null, h("h3", null, "Nearest requirements"), r.close ? null : h("p", { className: "warn" }, "No loaded requirement is close to this question."), soft(r.how === "meaning" ? "Ordered by likeness of meaning. The nearest one is not always an answer." : "Ordered by shared words, because the local AI is off or still reading the documents. Try again in a moment."), r.clauses.length ? h("ol", { className: "sources" }, r.clauses.slice(0, 5).map(source)) : soft("Nothing matches.")));
    } catch (err) { problem(err.message); }
  };
  return [h("h2", null, "Ask the regulations"), soft("Ask in your own words. The platform looks through every loaded document, also the ones you added."), h("form", { className: "ask", onsubmit: go }, h("label", { htmlFor: "question" }, "Question"), box, h("button", { className: "primary" }, "Search")), found];
}

async function controlsPage() {
  const [rows, t] = await Promise.all([call("/api/v1/controls"), call("/api/v1/treatments")]), allowed = id => t.exceptions.filter(x => x.control_id === id && x.state === "APPROVED").map(x => `${x.asset_id} until ${x.until}`).join(", ");
  return [h("h2", null, "Controls"), soft("What the invented company says it does. A control is only a claim until evidence supports it. A verified Red finding on the same asset and weakness contradicts it."),
    ...rows.map(c => h("section", null, h("div", { className: "top" }, h("h3", null, `${c.id}: ${c.name}`), badge(c.broken_by.length ? ["Contradicted by Red", "bad"] : ["Not proven", "warn"])), h("p", null, c.text),
      facts([["Owner", c.owner], ["Assets", c.assets.join(", ")], ["Read as", c.duties.join("; ") || "No duty the rules recognise"], ["Weaknesses it should stop", c.cwes.join(", ") || "None listed"], ["Signed exceptions", allowed(c.id) || "None"]]), chain(c)))];
}

// Risks: three scores per risk, the evidence behind them, and the dialogs in which a person changes something.
const TONE = ["", "good", "good", "warn", "bad", "bad"], SCALE = ["1 Very low", "2 Low", "3 Moderate", "4 High", "5 Very high"];
const STATE = { exposed: ["Still open", "bad"], contained: ["Contained for now", "warn"], fixed: ["Fixed and retested", "good"] };
const STAGE = { before: "Before the attack", inherent: "Inherent, after Red's proof", residual: "Residual, now" };
async function risksPage() {
  const [v, assets, t] = await Promise.all([call("/api/v1/risks"), call("/api/v1/assets"), call("/api/v1/treatments")]), m = v.method.method, plan = id => t.risks.find(x => x.risk_id === id)?.plan, name = id => assets.find(a => a.asset_id === id)?.name || id;
  const level = (r, stage, method = m) => badge([v.levels[r.scores[method][stage].level - 1], TONE[r.scores[method][stage].level]]);
  const count = stage => v.risks.filter(r => r.scores[m][stage].level >= 4).length;
  return [
    h("div", { className: "top" }, h("h2", null, "Risks"), h("div", { className: "buttons flat" }, can("choose_method") ? [h("button", { type: "button", onclick: () => weightsDialog(v) }, "Change weights"), h("button", { type: "button", onclick: () => methodDialog(v) }, "Change method")] : null, can("edit_risks") ? h("button", { type: "button", className: "primary", onclick: () => riskDialog(v, assets) }, "Add risk") : null)),
    soft("When Red proves an attack, the likelihood rises at once, and with most methods the level too. They fall only when Blue confirms that the attack was stopped or the weakness fixed. A control that only exists on paper lowers nothing."),
    h("div", { className: "tiles" }, Object.entries(STAGE).map(([k, title]) => h("div", { className: "tile" }, h("span", null, title), h("b", null, String(count(k))), h("span", { className: "soft" }, `of ${plural(v.risks.length, "risk")} are High or Very high`)))),
    h("section", null, h("h3", null, `Scored with ${v.methods[m].name}`), h("p", null, v.methods[m].about), h("details", null, h("summary", null, "Weights and scales"), h("ul", null, v.methods[m].weights.map(t => h("li", null, t)))),
      soft(`Chosen by ${v.method.who} on ${v.method.at.slice(0, 10)}: ${v.method.reason}`), v.weights.at ? soft(`Weights changed by ${v.weights.who} on ${v.weights.at.slice(0, 10)}: ${v.weights.reason}`) : null),
    ...v.risks.map(r => h("section", { id: r.risk_id },
      h("div", { className: "top" }, h("h3", null, `${r.risk_id}: ${r.scenario}`), can("edit_risks") ? h("button", { type: "button", "aria-label": `Edit ${r.risk_id}`, onclick: () => riskDialog(v, assets, r) }, "Edit") : null),
      h("p", null, r.consequence), h("div", { className: "stages" }, Object.entries(STAGE).map(([k, title]) => h("div", null, h("span", { className: "soft" }, title), level(r, k), h("span", { className: "soft block" }, `Likelihood: ${r.scores[m][k].likelihood}`)))),
      facts([["Asset", name(r.asset_id)], ["Owner", r.owner], ["Threat type (STRIDE)", r.stride.map(s => v.stride[s]).join(", ")], ["Controls on paper", Object.entries(r.control_names).map(([k, t]) => `${k} ${t}`).join(", ") || "None"], ["Treatment", plan(r.risk_id) ? h("a", { href: "#treatment" }, `${t.strategies[plan(r.risk_id).kind]}: ${PLAN[plan(r.risk_id).state][0]}`) : "Not decided"]]),
      r.evidence.length ? [h("h3", null, "Evidence"), r.evidence.map(e => h("div", { className: "proof" }, h("div", { className: "badges" }, badge(e.counts ? STATE[e.state] : ["Left out", ""]), h("strong", null, `Red proved ${e.cwe_id}`), h("span", { className: "soft" }, `${when(e.verified_at)}, finding ${e.finding_id.slice(-4)}`)),
        h("ul", null, e.why.map(t => h("li", null, t))), e.decision ? soft(`${e.decision.who}, ${e.decision.at.slice(0, 10)}: ${e.decision.reason}`) : soft("Linked because the asset and the weakness type match. No person has checked the link."),
        can("edit_risks") ? h("button", { type: "button", onclick: () => evidenceDialog(r, e) }, "Decide") : null))] : soft("No verified Red finding matches this risk."),
      h("details", { className: "group" }, h("summary", null, "How the scores were worked out"), h("div", { className: "scroll" }, h("table", null, h("thead", null, h("tr", null, ["Method", "Before", "Inherent", "Now"].map(t => h("th", { scope: "col" }, t)))),
          h("tbody", null, Object.entries(v.methods).map(([id, x]) => h("tr", null, h("td", null, h("strong", null, `${x.name}${id === m ? " (in use)" : ""}`)), Object.keys(STAGE).map(k => h("td", null, level(r, k, id), h("div", { className: "soft" }, `Likelihood: ${r.scores[id][k].likelihood}`)))))))),
        Object.entries(v.methods).sort(([a], [b]) => (b === m) - (a === m)).map(([id, x]) => h("details", { className: "link", open: id === m }, h("summary", null, `${x.name}, step by step`), h("div", { className: "scroll" }, h("table", null, h("tbody", null, Object.entries(STAGE).map(([k, title]) =>
        h("tr", null, h("td", null, h("strong", null, title), level(r, k, id)), h("td", null, r.scores[id][k].steps.map(t => h("div", null, t))))))))))),
      h("details", { className: "group" }, h("summary", null, "History"), h("ol", { className: "log" }, r.history.filter(x => x.method === m).map(x => h("li", null, h("span", { className: "soft" }, when(x.at)), h("div", null, h("strong", null, x.cause), `: inherent ${v.levels[x.inherent.level - 1]} (${x.inherent.score}), residual ${v.levels[x.residual.level - 1]} (${x.residual.score})`))))))),
  ];
}
const pick = (id, options, chosen) => h("select", { id }, options.map(([value, text]) => h("option", { value, selected: value === chosen }, text)));
const ticks = (name, options, chosen) => h("fieldset", { className: "ticks" }, h("legend", null, name), Object.entries(options).map(([k, text]) => h("label", { className: "choice" }, h("input", { type: "checkbox", name, value: k, checked: chosen.includes(k) }), text)));
const ticked = name => [...document.querySelectorAll(`input[name="${name}"]:checked`)].map(x => x.value);
function riskDialog(v, assets, r, start = {}) {
  const old = r || { scenario: "", consequence: "", owner: "", cwes: [], stride: [], controls: [], contained_by: [], tried: 3, succeeds: 3, impact: {}, ...start };
  const box = (id, title, hint, area) => h("div", { className: area ? "wide" : "" }, h("label", { htmlFor: `r-${id}` }, title, hint ? h("span", { className: "soft" }, ` ${hint}`) : null), h(area ? "textarea" : "input", { id: `r-${id}`, value: [].concat(old[id]).join(", "), autocomplete: "off", ...(area && { rows: 2 }) }));
  const scale = (id, title, value) => h("div", null, h("label", { htmlFor: `r-${id}` }, title), pick(`r-${id}`, SCALE.map((t, i) => [String(i + 1), t]), String(value || 3)));
  dialog(r ? `Edit ${r.risk_id}` : "Add risk", [h("div", { className: "fields" },
    h("div", null, h("label", { htmlFor: "r-asset" }, "Asset"), r ? h("p", null, assets.find(a => a.asset_id === r.asset_id)?.name || r.asset_id) : pick("r-asset", assets.map(a => [a.asset_id, a.name]), old.asset_id)), box("owner", "Owner", "A role, not a person's name"),
    box("scenario", "What can happen", "", true), box("consequence", "What it does to the business", "", true),
    scale("tried", "How likely someone tries", old.tried), scale("succeeds", "How likely it succeeds", old.succeeds), Object.entries(v.areas).map(([k, t]) => scale(k, `Impact: ${t.toLowerCase()}`, old.impact[k])),
    box("cwes", "Weakness types", "Such as CWE-862. A verified Red finding of these types raises the risk", true)),
    ticks("Threat type (STRIDE)", v.stride, old.stride), ticks("Blue actions that stop this attack", v.actions, old.contained_by), ticks("Controls on paper", Object.fromEntries(Object.entries(v.controls).map(([k, t]) => [k, `${k} ${t}`])), old.controls), ...reasonBox("Kept in the activity log")], r ? "Save changes" : "Add risk", async () => {
    const text = id => $(`r-${id}`).value.trim(), body = { asset_id: r ? r.asset_id : $("r-asset").value, scenario: text("scenario"), consequence: text("consequence"), owner: text("owner"), cwes: text("cwes").split(/[\s,]+/).filter(Boolean).map(c => c.toUpperCase()),
      tried: Number(text("tried")), succeeds: Number(text("succeeds")), impact: Object.fromEntries(Object.keys(v.areas).map(k => [k, Number(text(k))])), stride: ticked("Threat type (STRIDE)"), contained_by: ticked("Blue actions that stop this attack"), controls: ticked("Controls on paper") };
    if (body.scenario.length < 10 || body.consequence.length < 10) throw new Error("Describe what can happen and what it does to the business.");
    if (body.owner.length < 2) throw new Error("Name the owner's role.");
    if (!body.stride.length) throw new Error("Choose at least one threat type.");
    const bad = body.cwes.find(c => !/^CWE-[1-9]\d{0,5}$/.test(c)); if (bad) throw new Error(`${bad} is not a weakness type. Write it like CWE-862.`);
    const got = await call(`/api/v1/risks${r ? `/${r.risk_id}` : ""}`, { ...body, version: r ? r.version : 0, reason: reason() }, { method: r ? "PUT" : "POST" });
    if (!r) location.hash = "#risks"; return `${got.risk_id} was saved and scored.`;
  });
}
function evidenceDialog(r, e) {
  const choices = { counts: "It counts for this risk", does_not_count: "It does not belong to this risk", ...(e.fix_waiting && { fix_confirmed: "Someone other than the repairer retested the fix, and the attack no longer works" }) };
  dialog(`What does this finding mean for ${r.risk_id}?`, [h("p", null, r.scenario), h("p", null, `Red proved ${e.cwe_id} on the same asset.`), h("ul", null, e.why.map(t => h("li", null, t))),
    h("fieldset", null, h("legend", null, "Your decision"), Object.entries(choices).map(([k, t]) => h("label", { className: "choice" }, h("input", { type: "radio", name: "decided", value: k, checked: e.decision?.decided === k }), t))), ...reasonBox("Say what you checked. Kept with your name")], "Save decision", async () => {
    const decided = document.querySelector("input[name=decided]:checked")?.value; if (!decided) throw new Error("Choose an answer.");
    await call(`/api/v1/risks/${r.risk_id}/evidence`, { finding_id: e.finding_id, decided, reason: reason(), seen: e.decision?.n || 0 }); return `${r.risk_id} was scored again.`;
  });
}
function weightsDialog(v) {
  const w = v.weights.content, box = (group, k, title, max) => field(`w-${group}-${k}`, title, "", h("input", { type: "number", min: max === 4 ? 1 : 0, max, value: w[group][k] })), group = (g, title, names, max) => h("fieldset", null, h("legend", null, title), h("div", { className: "fields" }, Object.entries(names).map(([k, t]) => box(g, k, t, max))));
  dialog("Change the weights", [soft("They belong to ISO/IEC 27005 and OCTAVE Allegro. The other methods use published tables. Every score is worked out again at once, and a signature lapses if its risk now scores higher."),
    group("likelihood", "ISO/IEC 27005: likelihood, in percent (together 100)", { tried: "Someone tries", succeeds: "The attempt succeeds" }, 100), group("impact", "ISO/IEC 27005: impact, in percent (together 100)", v.areas, 100), group("ranks", "OCTAVE Allegro: rank from 1 to 4 (4 counts most)", v.areas, 4), ...reasonBox("Kept with your name")], "Save weights", async () => {
    const read = g => Object.fromEntries(Object.keys(w[g]).map(k => [k, Number($(`w-${g}-${k}`).value)])); await call("/api/v1/risk-weights", { likelihood: read("likelihood"), impact: read("impact"), ranks: read("ranks"), reason: reason(), seen: v.weights.n }); return "The weights were changed, and every risk was scored again."; });
}
function methodDialog(v) {
  dialog("Choose the scoring method", [soft("Every risk is always scored with every method. This decides which one the company uses."), h("fieldset", null, h("legend", null, "Method"), Object.entries(v.methods).map(([k, x]) => h("label", { className: "choice" }, h("input", { type: "radio", name: "method", value: k, checked: k === v.method.method }), h("span", null, h("strong", null, x.name), h("span", { className: "soft block" }, x.about))))), ...reasonBox("Kept with your name")], "Use this method", async () => {
    await call("/api/v1/risk-method", { method: document.querySelector("input[name=method]:checked").value, reason: reason(), seen: v.method.n }); return "The method was changed.";
  });
}

// What is decided about each risk, exceptions to controls, and the CISO's signature. A plan lowers no score.
const PLAN = { PENDING_CISO_APPROVAL: ["Waiting for the CISO", "warn"], APPROVED: ["Signed", "good"], REJECTED: ["Rejected", "bad"], EXPIRED: ["Expired", "bad"], LAPSED: ["Signature lapsed", "bad"], ENDED: ["Ended", ""], IN_PROGRESS: ["In progress", ""], OVERDUE: ["Overdue", "bad"], DONE: ["Carried out", "good"] };
const STRATEGY = { mitigate: ["Make the attack harder or the damage smaller", "What will be done"], transfer: ["An insurer or a supplier carries part of it. Legal duties stay with the company", "Who takes which part, and what stays with us"], avoid: ["Stop the activity that causes it", "What will be stopped or changed"], accept: ["Live with it until a date. Locked until a CISO signs", "Why the company can bear this risk"] };
const euro = n => `€${n.toLocaleString("en-US")}`;
async function treatmentPage() {
  const v = await call("/api/v1/treatments"), may = can("edit_risks"), signs = can("sign_decisions"), level = n => badge([v.levels[n - 1], TONE[n]]);
  const past = p => p.decisions.map(d => h("li", null, `${d.who} ${({ approved: "signed", rejected: "rejected", ended: "ended", done: "reported as carried out" })[d.decided]} on ${when(d.at)}: ${d.reason}`, h("div", { className: "soft" }, `Fingerprint of what was shown: ${d.mark.slice(0, 16)}`)));
  const act = (p, d, text, primary) => h("button", { type: "button", className: primary ? "primary" : "", "aria-label": `${text}: ${p.subject}`, onclick: () => verdictDialog(v, p, d) }, text);
  const acts = p => { const b = [];
    if (p.state === "PENDING_CISO_APPROVAL" && signs) { if (p.who === me.name) b.push(soft("You proposed this, so another CISO must decide.")); else b.push(act(p, "approved", "Sign", true), act(p, "rejected", "Reject")); }
    if (["APPROVED", "LAPSED"].includes(p.state) && signs) b.push(act(p, "ended", "End it"));
    if (["IN_PROGRESS", "OVERDUE"].includes(p.state) && may) b.push(act(p, "done", "Report as carried out"));
    return b.length ? h("div", { className: "buttons" }, b) : null; };
  const card = p => h("div", { className: "proof" }, h("div", { className: "badges" }, badge(PLAN[p.state]), h("strong", null, p.kind === "exception" ? "Exception" : v.strategies[p.kind]), h("span", { className: "soft" }, `Proposed by ${p.who}, ${when(p.at)}`)),
    h("p", null, p.how), p.instead ? h("p", null, h("strong", null, "Instead: "), p.instead) : null, p.partner ? soft(`Through ${p.partner}`) : null,
    p.safeguards?.length ? h("ul", null, p.safeguards.map(s => h("li", null, `${v.safeguards[s].name}, ${euro(v.safeguards[s].cost)}`))) : null,
    p.expected && p.state !== "DONE" ? h("p", null, "Expected if it works: ", level(p.expected[v.method.id])) : null, h("p", { className: p.state === "LAPSED" || p.state === "EXPIRED" || p.state === "OVERDUE" ? "bad" : "soft" }, p.why), p.decisions.length ? h("ul", null, past(p)) : null, acts(p));
  return [h("h2", null, "Treatment"), soft("What the company decides about each risk. Accepting a risk or making an exception counts only after a CISO signs it, and never for longer than a year. A plan lowers no score: only evidence does."),
    h("div", { className: "tiles" }, [["Waiting for the CISO", v.waiting], ["No decision yet", v.risks.filter(r => !r.plan).length], ["Need a new decision", v.risks.filter(r => r.plan && ["REJECTED", "EXPIRED", "LAPSED", "ENDED", "OVERDUE"].includes(r.plan.state)).length]].map(([t, n]) => h("div", { className: "tile" }, h("span", null, t), h("b", null, String(n))))),
    ...v.risks.map(r => h("section", { id: `t-${r.risk_id}` }, h("div", { className: "top" }, h("h3", null, `${r.risk_id}: ${r.scenario}`), may ? h("button", { type: "button", "aria-label": `${r.plan ? "Change" : "Decide"} the treatment of ${r.risk_id}`, onclick: () => planDialog(v, r) }, r.plan ? "Change" : "Decide") : null),
      h("div", { className: "badges" }, h("span", { className: "soft" }, "Residual risk now"), level(r.level), h("span", { className: "soft" }, `Owner: ${r.owner}`)), r.plan ? card(r.plan) : soft("Nothing is decided yet."),
      r.earlier.length ? h("details", { className: "group" }, h("summary", null, plural(r.earlier.length, "earlier plan")), r.earlier.map(p => h("div", { className: "proof" }, h("strong", null, v.strategies[p.kind]), soft(`Proposed by ${p.who}, ${when(p.at)}. Replaced by a newer plan.`), h("p", null, p.how), h("ul", null, past(p))))) : null)),
    h("section", null, h("div", { className: "top" }, h("h3", null, "Exceptions to controls"), may ? h("button", { type: "button", onclick: () => exceptionDialog(v) }, "Propose exception") : null), soft("A control that may be left out on one asset for a limited time, and what protects the asset instead."),
      v.exceptions.length ? v.exceptions.map(p => h("div", null, h("h3", null, `${p.control_id} ${v.controls[p.control_id].name}, on ${p.asset_id}`), card(p))) : soft("None."))];
}
const field = (id, title, hint, el) => h("div", null, h("label", { htmlFor: id }, title, hint ? h("span", { className: "soft" }, ` ${hint}`) : null), Object.assign(el, { id }));
const long = (id, title, hint = "") => field(id, title, hint, h("textarea", { rows: 3, maxLength: 1000 }));
const later = days => new Date(Date.now() + days * 864e5).toISOString().slice(0, 10);
const written = (id, what) => { const t = $(id).value.trim(); if (t.length < 10) { $(id).focus(); throw new Error(`Write a full sentence: ${what.charAt(0).toLowerCase()}${what.slice(1)}.`); } return t; };
const until = () => { if (!$("p-until").value) { $("p-until").focus(); throw new Error("Choose a date."); } return $("p-until").value; };
function planDialog(v, r, start = {}) {
  const mine = Object.fromEntries(r.safeguards.map(s => [s, `${v.safeguards[s].name}, ${euro(v.safeguards[s].cost)}`]));
  const buy = h("div", null, r.safeguards.length ? ticks("Safeguards", mine, start.safeguards || []) : soft("The list has no safeguard for this risk. Describe the measure above.")), partner = field("p-partner", "Who takes it", "", pick("", [["insurance", "Cyber insurance"], ["outsourcing", "A supplier"]], "insurance"));
  const turn = () => { const k = document.querySelector("input[name=strategy]:checked").value; buy.hidden = k !== "mitigate"; partner.hidden = k !== "transfer"; document.querySelector("label[for=p-how]").textContent = STRATEGY[k][1]; document.querySelector("label[for=p-until]").textContent = k === "accept" ? "Accepted until, at most one year" : "Done by"; $("p-until").max = later(k === "accept" ? 365 : 1095); $("save").textContent = k === "accept" ? "Send to the CISO" : "Save plan"; };
  dialog(`Treatment of ${r.risk_id}`, [h("p", null, r.scenario), r.plan ? soft(`This replaces the current plan (${v.strategies[r.plan.kind]}), including any signature.`) : null, h("fieldset", { onchange: turn }, h("legend", null, "Strategy"), Object.entries(v.strategies).map(([k, name]) => h("label", { className: "choice" }, h("input", { type: "radio", name: "strategy", value: k, checked: k === "mitigate" }), h("span", null, h("strong", null, name), h("span", { className: "soft block" }, STRATEGY[k][0]))))),
    long("p-how", "What will be done"), buy, partner, field("p-until", "Done by", "", h("input", { type: "date", min: later(1), value: later(90) }))].filter(Boolean), "Save plan", async () => {
    const strategy = document.querySelector("input[name=strategy]:checked").value, got = await call(`/api/v1/risks/${r.risk_id}/treatment`, { strategy, how: written("p-how", STRATEGY[strategy][1]), until: until(), safeguards: strategy === "mitigate" ? ticked("Safeguards") : [], partner: strategy === "transfer" ? $("p-partner").value : null, seen: r.plan?.n || 0 }, { method: "POST" });
    location.hash = "#treatment"; return got.state === "PENDING_CISO_APPROVAL" ? `${r.risk_id} waits for the CISO. Until then it is not accepted.` : `The plan for ${r.risk_id} was saved.`; });
  turn();
}
function exceptionDialog(v) {
  const pairs = Object.entries(v.controls).flatMap(([k, c]) => c.assets.map(a => [`${k}|${a}`, `${k} ${c.name}, on ${a}`]));
  dialog("Propose an exception", [soft("It does not count until a CISO signs it."), field("p-pair", "Control and asset", "", pick("", pairs)), long("p-how", "Why the control cannot be followed"), long("p-instead", "What protects the asset instead"), field("p-until", "Until", "At most one year", h("input", { type: "date", min: later(1), max: later(365), value: later(90) }))], "Send to the CISO", async () => {
    const [control_id, asset_id] = $("p-pair").value.split("|"); await call("/api/v1/exceptions", { control_id, asset_id, how: written("p-how", "Say why"), instead: written("p-instead", "Say what protects it"), until: until() }, { method: "POST" }); return "The exception waits for the CISO."; });
}
function verdictDialog(v, p, decided) {
  const [title, action, said] = { approved: ["Sign", "Sign with my name", "was signed"], rejected: ["Reject", "Reject", "was rejected"], ended: ["End", "End it", "was ended"], done: ["Report as carried out", "Save", "was reported as carried out. The score did not change"] }[decided], r = v.risks.find(x => x.risk_id === p.subject);
  dialog(`${title}: ${p.subject}`, [h("p", null, r ? r.scenario : `${p.control_id}: ${v.controls[p.control_id].text}`), facts([["Decision", p.kind === "exception" ? "Exception" : v.strategies[p.kind]], ["Proposed by", p.who], [p.kind === "accept" || p.kind === "exception" ? "Counts until" : "Done by", p.until], ...(r ? [["Residual risk now", v.levels[r.level - 1]], ["Owner", r.owner]] : [])]), h("blockquote", null, p.how, p.instead ? `\n\nInstead: ${p.instead}` : ""),
    decided === "approved" ? soft(r ? "Your signature covers the risk as shown here. It lapses if the risk is edited or gets worse." : "Your signature covers this text and this date only.") : null, ...reasonBox(decided === "done" ? "What was done, and where that can be checked" : "Kept with your name")].filter(Boolean), action, async () => {
    await call(`/api/v1/proposals/${p.n}/decision`, { decided, reason: reason(), mark: p.mark }); return `${p.subject} ${said}.`; });
}

let money = 60000;
async function budgetPage() {
  const [p, v] = await Promise.all([call(`/api/v1/portfolio?budget=${money}`), call("/api/v1/treatments")]), risk = id => v.risks.find(r => r.risk_id === id);
  const planned = id => { const x = risk(id)?.plan; return x && x.kind === "mitigate" ? PLAN[x.state][0] : null; };
  return [h("h2", null, "Budget"), soft("Which safeguards lower the risks most for the money. This is advice: it changes no plan and no score."),
    h("section", null, asked("money", "Budget for one year, in euros", money, "Find the best choice", n => { money = n; show(); })),
    h("div", { className: "tiles" }, [["Costs", euro(p.cost), `${euro(p.left)} left of ${euro(p.budget)}`], ["Risk falls by", `${p.gain} points`, `From ${p.now} to ${(p.now - p.gain).toFixed(1)}, all risks together`], ["For each €1,000", p.per_thousand == null ? "–" : `${p.per_thousand} points`, "Average of this choice"]].map(([t, n, s]) => h("div", { className: "tile" }, h("span", null, t), h("b", null, n), h("span", { className: "soft" }, s)))),
    h("section", null, h("h3", null, "Best choice"), p.chosen.length ? table(["Safeguard", "Cost", "Helps with"], p.chosen.map(s => [h("strong", null, `${s.id} ${s.name}`), euro(s.cost), s.risks.map(id => h("div", { className: "badges" }, id, planned(id) ? badge([`Plan: ${planned(id)}`, ""]) : null, can("edit_risks") && risk(id) && !planned(id) ? h("button", { type: "button", "aria-label": `Plan ${s.id} for ${id}`, onclick: () => planDialog(v, risk(id), { safeguards: p.chosen.filter(c => c.risks.includes(id)).map(c => c.id) }) }, "Plan") : null))])) : soft("Nothing useful fits this budget."),
      p.next ? soft(`The next better choice needs ${euro(p.next.budget)} and lowers the risk by ${p.next.gain} points.`) : soft("More money would not lower the risks further.")),
    p.risks.length ? h("section", null, h("h3", null, "What it does to each risk"), table(["Risk", "Points now", "Points after", "Through"], p.risks.map(r => [h("strong", null, `${r.risk_id}: ${r.scenario}`), String(r.before), String(r.after), r.by.join(", ")]))) : null,
    p.not_chosen.length || p.have.length ? h("section", null, h("h3", null, "Not chosen"), p.not_chosen.length ? table(["Safeguard", "Cost"], p.not_chosen.map(s => [`${s.id} ${s.name}`, euro(s.cost)])) : null, p.have.length ? soft(`Already carried out: ${p.have.join(", ")}`) : null) : null,
    h("section", null, h("h3", null, "How this is worked out"), h("ul", null, p.about.map(t => h("li", null, t))))].filter(Boolean);
}

// Recovery targets, recovery sites and supplier contracts.
const table = (head, rows) => h("div", { className: "scroll" }, h("table", null, h("thead", null, h("tr", null, head.map(t => h("th", { scope: "col" }, t)))), h("tbody", null, rows.map(r => h("tr", null, r.map(c => h("td", null, c)))))));
const asked = (id, title, value, action, send) => { const input = h("input", { id, type: "number", min: 0, max: 1e9, step: 1000, value: value == null ? "" : String(value) });
  return h("form", { className: "ask", onsubmit: e => { e.preventDefault(); const n = Number(input.value); if (input.value === "" && id === "sites") return send(null); if (!input.value || !Number.isInteger(n) || n < 0 || n > 1e9) return problem("Write the budget as a whole number of euros."); send(n); } }, h("label", { htmlFor: id }, title), h("div", { className: "badges" }, input, h("button", { className: "primary" }, action))); };
let siteMoney = null;
async function continuityPage() {
  const v = await call(`/api/v1/continuity${siteMoney == null ? "" : `?budget=${siteMoney}`}`), may = can("edit_continuity"), unset = v.assets.filter(a => !a.targets).length, failing = v.assets.filter(a => a.result && !a.result.passed).length;
  return [h("h2", null, "Recovery"), soft("How fast each system must be back, and how much data it may lose. The platform refuses targets that take longer than the longest downtime the business can bear."),
    h("div", { className: "tiles" }, [["Data loss too high", failing, "Backups lose more than the business can bear"], ["Without targets", unset, `Of ${plural(v.assets.length, "asset")}`], ["Sites cost", euro(v.needed), "Per year, the cheapest that are fast enough"]].map(([t, n, s]) => h("div", { className: "tile" }, h("span", null, t), h("b", null, String(n)), h("span", { className: "soft" }, s)))),
    h("section", null, h("h3", null, "Recovery targets"), table(["Asset", "Running again (RTO)", "Work caught up (WRT)", "Longest downtime (MTD)", "Data the backups lose", "Most data loss (RPO)", ...(may ? ["Change"] : [])], v.assets.map(a => [
      [h("strong", null, a.name), tier(a.criticality_tier), a.waits_for.map(w => h("div", { className: "warn soft" }, `Needs ${w.name}, which may take ${minutes(w.minutes)}`))],
      ...(a.targets ? [minutes(a.targets.rto_minutes), minutes(a.targets.wrt_minutes)] : ["Not set", "Not set"]), minutes(a.mtd_minutes), a.targets ? [minutes(a.targets.data_loss_minutes), h("div", null, badge(a.result.recovery_point.passed ? ["Within limit", "good"] : ["Too much", "bad"]))] : "Not set", minutes(a.rpo_minutes),
      ...(may ? [h("button", { type: "button", "aria-label": `Edit the recovery targets of ${a.name}`, onclick: () => recoveryDialog(a) }, a.targets ? "Edit" : "Set")] : [])])),
      soft("The rule: RTO + WRT must fit into the MTD. Data loss is checked separately, because a system can be back in time and still have lost too much.")),
    h("section", null, h("h3", null, "Where to resume work"), asked("sites", "Budget for one year, in euros. Empty means no limit", siteMoney, "Recommend", n => { siteMoney = n; show(); }),
      v.budget != null ? soft(`${euro(v.spent)} of ${euro(v.budget)} is used, for the most critical systems first. All of them would need ${euro(v.needed)}.`) : null,
      table(["Asset", "Ready within", "Recommended site", "Why not a cheaper one"], v.assets.map(a => [h("strong", null, a.name), minutes(a.left), a.site ? [h("strong", null, `${a.site.name}, ${euro(a.site.cost)}`), h("span", { className: "soft" }, a.site.about), a.paid ? null : h("div", { className: "bad" }, "Beyond the budget. Accept the risk, or change the limits")] : "No site is fast enough", h("details", null, h("summary", null, plural(a.passed_over.length, "reason")), h("ul", null, a.passed_over.map(t => h("li", null, t))))])),
      h("details", { className: "group" }, h("summary", null, "The five kinds of site"), table(["Site", "Ready after", "Cost per year"], v.sites.map(s => [[h("strong", null, s.name), h("span", { className: "soft" }, s.about)], minutes(s.ready_minutes), euro(s.cost)])), soft("Times and costs are invented. Real offers must replace them. One site may serve several systems, which costs less than this sum.")))];
}
function recoveryDialog(a) {
  const box = (id, title, hint, v) => field(id, title, hint, h("input", { inputMode: "numeric", autocomplete: "off", value: v == null ? "" : String(v) }));
  dialog(`Recovery targets of ${a.name}`, [soft(`The business can bear ${a.mtd_minutes} minutes of downtime and ${a.rpo_minutes} minutes of lost data.`), box("v-rto", "Until the system runs again", "In minutes (RTO)", a.targets?.rto_minutes), box("v-wrt", "Until the work is caught up", "In minutes (WRT)", a.targets?.wrt_minutes), box("v-loss", "Data the backups can lose today", "In minutes. Describe what is, not what you wish", a.targets?.data_loss_minutes), ...reasonBox("Kept in the activity log")], "Save targets", async () => {
    const n = id => { const t = $(id).value.trim(); if (!/^\d{1,7}$/.test(t)) { $(id).focus(); throw new Error("Write whole numbers of minutes."); } return Number(t); };
    await call(`/api/v1/continuity/${a.asset_id}`, { rto_minutes: n("v-rto"), wrt_minutes: n("v-wrt"), data_loss_minutes: n("v-loss"), version: a.targets?.version || 0, reason: reason() }); return `The targets of ${a.name} were saved.`; });
}
const REMARK = { unenforceable: ["Cannot be enforced", "bad"], vague: ["Vague", "warn"], too_weak: ["Too weak for us", "bad"], missing: ["Missing", "warn"], fits: ["Fits", "good"] };
async function contractsPage() {
  const rows = await call("/api/v1/contracts");
  return [h("div", { className: "top" }, h("h2", null, "Contracts"), can("edit_continuity") ? h("button", { type: "button", className: "primary", onclick: contractDialog }, "Add contract") : null),
    soft("Fixed rules look for promises that nobody could enforce, and compare the numbers with what the asset can bear. They miss unusual wording, and tables can confuse them. Each remark is a question for a lawyer, not a verdict."),
    ...rows.map(c => { const bad = c.findings.filter(f => f.kind !== "fits").length; return h("section", null, h("div", { className: "badges" }, h("h3", null, c.name), badge(bad ? [plural(bad, "remark"), "warn"] : ["No remark", "good"]), h("span", { className: "soft" }, `For ${c.asset}. Added by ${c.who}, ${plural(c.parts, "part")}`)),
      h("details", { className: "group", open: c === rows[0] }, h("summary", null, "What the rules found"), c.findings.map(f => h("div", { className: "proof" }, h("div", { className: "badges" }, badge(REMARK[f.kind]), f.clause ? h("strong", null, /^\d/.test(f.clause) ? `Clause ${f.clause}` : f.clause) : null), f.quote ? h("blockquote", null, f.quote) : null, h("p", null, f.why), f.better ? soft(`Better: ${f.better}`) : null)))); })];
}
async function contractDialog() {
  const assets = await call("/api/v1/assets");
  dialog("Add contract", [soft("A PDF with real text, or a plain text file, in English, up to 10 MB. Use only published or invented contracts. The file is read on this server and sent nowhere else."), field("c-file", "File", "", h("input", { type: "file", accept: ".pdf,.txt" })), field("c-name", "Supplier", "", h("input", { autocomplete: "off", maxLength: 160 })), field("c-asset", "Asset it serves", "", pick("", assets.map(a => [a.asset_id, a.name])))], "Add and check", async () => {
    const file = $("c-file").files[0], name = $("c-name").value.trim(); if (!file) throw new Error("Choose a file."); if (name.length < 3) throw new Error("Name the supplier.");
    const got = await call(`/api/v1/contracts?name=${encodeURIComponent(name)}&asset_id=${encodeURIComponent($("c-asset").value)}`, new Blob([file]), { method: "POST" }); return `The contract was read: ${plural(got.parts, "part")}.`; });
}

// Data breaches: the clocks run on this page, corrected by the server's time.
const DUE = { done: ["Done in time", "good"], done_late: ["Done late", "bad"], open: ["Open", "warn"], late: ["Late", "bad"], waiting: ["Waits for the step before", ""], not_needed: ["Not needed", ""] };
const PEOPLE = { unknown: "Not judged yet", unlikely: "Unlikely", risk: "Some risk", high: "High risk" };
let skew = 0;
const span = ms => { const s = Math.floor(Math.abs(ms) / 1000), d = Math.floor(s / 86400), two = n => String(n).padStart(2, "0"); return `${d ? `${plural(d, "day")} ` : ""}${two(Math.floor(s / 3600) % 24)}:${two(Math.floor(s / 60) % 60)}:${two(s % 60)}`; };
const ticking = due => { const el = h("span", { className: "clock" }); el.dataset.due = due; tick(el); return el; };
function tick(el) { const left = Date.parse(el.dataset.due) - Date.now() - skew; el.textContent = left >= 0 ? `${span(left)} left` : `${span(left)} late`; el.classList.toggle("bad", left < 0); }
setInterval(() => document.querySelectorAll(".clock").forEach(tick), 500);
async function breachesPage() {
  const v = await call("/api/v1/breaches"), may = can("edit_continuity"); skew = Date.parse(v.now) - Date.now();
  const row = (b, s) => [[h("strong", null, s.name), h("span", { className: "soft" }, [s.source, s.note].filter(Boolean).join(". "))], [s.by.join(" and "), h("div", { className: "soft" }, `${s.answers} answers for it`)],
    [badge(DUE[s.state]), s.due ? h("div", null, s.at_once ? "At once" : when(s.due)) : null, ["open", "late"].includes(s.state) ? ticking(s.due) : null], [s.record ? [h("div", null, `${when(s.record.done_at)}, ${s.record.who}`), h("div", { className: "soft" }, s.record.note)] : null, may && !b.closed && (s.state !== "not_needed" || s.record) ? h("button", { type: "button", "aria-label": `${s.record ? "Correct" : "Done"}: ${s.name}`, onclick: () => stepDialog(b, s) }, s.record ? "Correct" : "Done") : null]];
  return [h("div", { className: "top" }, h("h2", null, "Data breaches"), may ? h("button", { type: "button", onclick: () => breachDialog(v) }, "Open a case") : null), soft("Legal clocks start when the company knows that personal data may be affected. A person decides that. The platform counts, and keeps who did what."),
    ...v.ask.map(i => h("section", null, h("div", { className: "badges" }, badge(["To be judged", "warn"]), h("h3", null, `${i.summary} on ${i.asset}`)), h("p", null, `Was personal data affected? This asset falls under ${i.laws.map(l => v.laws[l]).join(" and ")}.`), soft(`Blue detected it at ${when(i.detected_at)}. If personal data was affected, the legal clock may already be running.`), may ? h("button", { type: "button", className: "primary", "aria-label": `Decide about ${i.summary}`, onclick: () => breachDialog(v, i) }, "Decide") : null)),
    ...v.breaches.map(b => h("section", { id: b.breach_id }, h("div", { className: "top" }, h("div", { className: "badges" }, h("h3", null, `${b.breach_id}: ${b.asset}`), badge(!b.personal_data ? ["No personal data", ""] : b.closed ? ["Closed", "good"] : ["Open", "warn"])), may ? h("button", { type: "button", "aria-label": `Change ${b.breach_id}`, onclick: () => breachDialog(v, null, b) }, "Change") : null),
      h("p", null, b.summary), facts([["The company knew", when(b.aware_at)], ["Laws", b.laws.map(l => v.laws[l]).join(", ") || "None"], ["Risk to people", PEOPLE[b.risk]], ["National security", b.national_security ? "Involved" : "Not involved"]]),
      b.steps.length ? [h("h3", null, "Legal reports"), table(["What", "Who", "When", "Record"], b.steps.filter(s => s.kind === "law").map(s => row(b, s))), h("h3", null, "Incident team"), table(["What", "Who", "When", "Record"], b.steps.filter(s => s.kind === "task").map(s => row(b, s)))] : null,
      h("details", { className: "group" }, h("summary", null, "Versions of this case"), h("ol", { className: "log" }, b.history.map(x => h("li", null, h("span", { className: "soft" }, when(x.at)), h("div", null, h("strong", null, x.who), `: ${x.reason}`))))))),
    v.ask.length || v.breaches.length ? null : h("section", null, h("p", null, "No case is open.")),
    h("section", null, h("h3", null, "Who does what"), table(["Task", ...Object.values(v.roles)], v.tasks.map(t => [h("strong", null, t.name), ...Object.keys(v.roles).map(r => t.raci[r] || "")])), soft("R does it, A answers for it, C is asked, I is told."))].filter(Boolean);
}
const local = iso => { const d = iso ? new Date(iso) : new Date(Date.now() + skew); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16); };
const moment = id => { const t = $(id).value; if (!t) { $(id).focus(); throw new Error("Choose a date and time."); } return new Date(t).toISOString().slice(0, 19) + "Z"; };
async function breachDialog(v, i, b) {
  const assets = b || i ? [] : await call("/api/v1/assets"), radio = (name, title, options, chosen) => h("fieldset", null, h("legend", null, title), Object.entries(options).map(([k, t]) => h("label", { className: "choice" }, h("input", { type: "radio", name, value: k, checked: k === chosen }), t))), got = name => document.querySelector(`input[name="${name}"]:checked`)?.value;
  dialog(b ? `Change ${b.breach_id}` : "A possible data breach", [i ? h("p", null, i.summary) : null, i || b ? null : field("b-asset", "Asset", "", pick("", assets.map(a => [a.asset_id, a.name]))),
    radio("personal", "Is personal data affected, or could it be?", { yes: "Yes, or it cannot be excluded", no: "No" }, b ? (b.personal_data ? "yes" : "no") : null), field("b-aware", "When did the company know?", "Your local time. The law counts from here", h("input", { type: "datetime-local", value: local(b?.aware_at || i?.detected_at) })),
    ticks("Laws that apply", v.laws, b?.laws || i?.laws || []), radio("people", "Risk to the people affected", PEOPLE, b?.risk || "unknown"), h("label", { className: "choice" }, h("input", { type: "checkbox", id: "b-national", checked: !!b?.national_security }), "National security is involved"),
    long("b-summary", "What happened"), b ? h("label", { className: "choice" }, h("input", { type: "checkbox", id: "b-closed", checked: b.closed }), "The case is finished") : null, ...reasonBox("Why you decide this. Kept with your name")].filter(Boolean), b ? "Save changes" : "Save", async () => {
    if (!got("personal")) throw new Error("Say whether personal data is affected."); const personal = got("personal") === "yes";
    const r = await call(`/api/v1/breaches${b ? `/${b.breach_id}` : ""}`, { asset_id: b?.asset_id || i?.asset_id || $("b-asset").value, incident_id: b ? b.incident_id : i?.incident_id || null, aware_at: moment("b-aware"), laws: ticked("Laws that apply"), risk: got("people"), national_security: $("b-national").checked, personal_data: personal, summary: written("b-summary", "What happened"), closed: !!$("b-closed")?.checked, version: b?.version || 0, reason: reason() }, { method: b ? "PUT" : "POST" });
    return personal ? `${r.breach_id} was saved. The clocks are running.` : `${r.breach_id} was saved as no breach of personal data.`; });
  if (b) $("b-summary").value = b.summary;
}
function stepDialog(b, s) {
  dialog(s.name, [soft(s.note), field("s-at", "Done at", "Your local time", h("input", { type: "datetime-local", value: local(s.record?.done_at) })), s.record ? h("label", { className: "choice" }, h("input", { type: "checkbox", id: "s-undo" }), "This was recorded by mistake and is not done") : null, ...reasonBox("What was done, such as the number of the report")].filter(Boolean), "Save", async () => {
    await call(`/api/v1/breaches/${b.breach_id}/steps`, { step: s.id, done_at: $("s-undo")?.checked ? null : moment("s-at"), note: reason(), seen: s.seen }); return "The step was recorded."; });
}

async function reviewsPage() {
  const rows = await call("/api/v1/reviews"), may = can("edit_continuity"), signs = can("sign_decisions");
  const met = m => badge(m.met == null ? ["Not measured", "warn"] : m.met ? ["Met", "good"] : ["Missed", "bad"]);
  const save = async x => { try { const blob = await call(`/api/v1/reviews/${x.incident_id}/report`, null, { as: "blob" }), a = h("a", { href: URL.createObjectURL(blob), download: `review-${x.incident_id.slice(-4)}.html` }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); } catch (e) { problem(e.message); } };
  return [h("h2", null, "After-action reviews"), soft("The platform drafts the facts and what should change. A person adds the cause and the lessons, and a CISO approves."),
    ...(rows.length ? rows.map(x => { const r = x.review, f = x.facts, yes = new Set(r?.accepted); return h("section", { id: `r-${x.incident_id}` }, h("div", { className: "top" }, h("div", { className: "badges" }, h("h3", null, `${f.summary} on ${f.asset}`), badge(!r ? ["Draft", "warn"] : r.approval ? ["Approved", "good"] : ["Waits for the CISO", "warn"]), x.outdated ? badge(["Facts changed since", "bad"]) : null),
      h("div", { className: "buttons flat" }, h("button", { type: "button", onclick: () => save(x) }, "Download"), may ? h("button", { type: "button", onclick: () => reviewDialog(x) }, r ? "Write again" : "Write review") : null, signs && r && !r.approval && r.who !== me.name ? h("button", { type: "button", className: "primary", onclick: () => approveDialog(x) }, "Approve") : null)),
      table(["Measure", "Took", "Allowed", "Result"], f.measures.map(m => [h("strong", null, m.name), seconds(m.seconds), [minutes(m.limit), h("div", { className: "soft" }, m.source)], met(m)])),
      r ? [h("h3", null, "Cause"), h("p", null, r.cause), h("h3", null, "Lessons"), h("p", null, r.lessons), soft(`Written by ${r.who}, ${when(r.at)}.${r.approval ? ` Approved by ${r.approval.who}: ${r.approval.reason}` : ""}${x.earlier ? ` ${plural(x.earlier, "earlier version")} kept.` : ""}`)] : null,
      h("h3", null, "What should change"), f.advice.length ? h("ul", null, f.advice.map(a => h("li", null, a.text, r ? badge(yes.has(a.id) ? ["Accepted", "good"] : ["Not accepted", ""]) : null, h("div", { className: "soft" }, `${a.why} Owner: ${a.owner}`)))) : h("p", null, "Nothing."),
      h("details", { className: "group" }, h("summary", null, "Timeline"), h("ol", { className: "log" }, f.timeline.map(t => h("li", null, h("span", { className: "soft" }, when(t.at)), h("div", null, t.what)))))); }) : [none("incidents")])];
}
function reviewDialog(x) {
  const f = x.facts, r = x.review;
  dialog(`Review: ${f.summary}`, [long("w-cause", "Cause", "Why it could happen"), long("w-lessons", "Lessons", "What went well and what did not"), f.advice.length ? h("fieldset", null, h("legend", null, "Recommendations to accept"), f.advice.map(a => h("label", { className: "choice" }, h("input", { type: "checkbox", name: "advice", value: a.id, checked: !r || r.accepted.includes(a.id) }), h("span", null, a.text, h("span", { className: "soft block" }, a.why))))) : null].filter(Boolean), "Save for approval", async () => {
    await call(`/api/v1/reviews/${x.incident_id}`, { cause: written("w-cause", "The cause"), lessons: written("w-lessons", "The lessons"), accepted: ticked("advice"), basis: x.basis, seen: r?.n || 0 }); return "The review waits for the CISO."; });
  if (r) { $("w-cause").value = r.cause; $("w-lessons").value = r.lessons; }
}
function approveDialog(x) {
  dialog("Approve this review", [h("p", null, `Written by ${x.review.who}.`), h("blockquote", null, `Cause: ${x.review.cause}\n\nLessons: ${x.review.lessons}`), x.outdated ? h("p", { className: "warn" }, "The facts have changed since it was written. You may prefer a new version.") : null, ...reasonBox("Kept with your name")].filter(Boolean), "Approve with my name", async () => {
    await call(`/api/v1/reviews/${x.incident_id}/approval`, { reason: reason(), mark: x.review.mark }); return "The review was approved."; });
}

// Internal documents on three levels, and the register of AI models.
const download = async (path, name) => { try { const a = h("a", { href: URL.createObjectURL(await call(path, null, { as: "blob" })), download: name }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); } catch (e) { problem(e.message); } };
async function policiesPage(id) {
  const v = await call("/api/v1/policies"), t = v.topics.find(x => x.id === id);
  if (t) return policyPage(t);
  return [h("h2", null, "Policies"), soft("Internal documents on three levels: an executive policy, a control standard and a step-by-step procedure. The platform drafts them from the loaded requirements, an analyst checks the words, and a CISO approves."),
    h("section", null, table(["Document", "State", "Requirements behind it", "Owner"], v.topics.map(x => [[h("a", { href: `#policies/${x.id}` }, h("strong", null, x.name)), h("span", { className: "soft" }, x.aim)], [badge(PAPER[x.state]), x.broken.length ? h("div", { className: "bad" }, `Contradicted by Red: ${x.broken.join(", ")}`) : null], plural(new Set(x.draft.standard.flatMap(s => s.sources.map(c => c.label))).size, "clause"), x.owner])))];
}
function policyPage(t) {
  const p = t.version, lines = p ? p.lines : t.draft, say = x => [p?.words[x.id] ?? x.text, p?.words[x.id] ? h("span", { className: "soft" }, " (reworded by a person)") : null];
  const cite = x => h("details", null, h("summary", null, plural(x.sources.length, "clause")), h("ul", null, x.sources.map(s => h("li", null, h("a", { href: `#regulations/${encodeURIComponent(s.document_id)}` }, s.label), s.kind === "summary" ? h("span", { className: "soft" }, " own summary") : null))));
  const may = can("review_mappings"), signs = can("sign_decisions") && p && !p.approval && p.who !== me.name && !t.changed.length;
  return [h("a", { href: "#policies" }, "All policies"), h("div", { className: "top" }, h("div", { className: "badges" }, h("h2", null, t.name), badge(PAPER[t.state])), h("div", { className: "buttons flat" }, h("button", { type: "button", onclick: () => download(`/api/v1/policies/${t.id}/report`, `policy-${t.id}.html`) }, "Download"), may ? h("button", { type: "button", className: signs ? "" : "primary", onclick: () => policyDialog(t) }, p ? "Write again" : "Write") : null, signs ? h("button", { type: "button", className: "primary", onclick: () => policyApproval(t) }, "Approve") : null)),
    soft(!p ? "This is a draft. It becomes a company document when someone writes and approves it." : `Written by ${p.who}, ${when(p.at)}. ${p.approval ? `Approved by ${p.approval.who}: ${p.approval.reason}. Review it by ${t.review_due}.` : `Not approved yet.${t.valid ? ` The version approved by ${t.valid.who} on ${t.valid.at.slice(0, 10)} still counts.` : ""}`}`),
    t.changed.length ? h("section", null, h("h3", { className: "bad" }, "The reasons have changed since it was written"), h("ul", null, t.changed.map(x => h("li", null, x)))) : null,
    t.broken.length || t.exceptions.length ? h("section", null, h("h3", null, "In practice"), h("ul", null, t.broken.map(c => h("li", { className: "bad" }, `${c} is contradicted by a verified Red finding.`)), t.exceptions.map(x => h("li", null, `${x.control_id} may be left out on ${x.asset_id} until ${x.until}.`)))) : null,
    h("section", null, h("h3", null, "1. Executive policy"), h("p", null, t.aim), h("ul", null, lines.policy.map(x => h("li", null, say(x), cite(x))))),
    h("section", null, h("h3", null, "2. Control standard"), table(["Requirement", "Strictest time in the clauses", "Our controls", "Because of"], lines.standard.map(x => [h("strong", null, say(x)), x.limits.length ? x.limits.map(l => h("div", null, l.words, h("div", { className: "soft" }, l.source))) : "None given", x.controls.join(", ") || h("span", { className: "warn" }, "No control"), cite(x)])),
      lines.asked.length ? [h("h3", null, "Asked for by after-action reviews"), h("ul", null, lines.asked.map(a => h("li", null, a.text, h("div", { className: "soft" }, a.why))))] : null),
    h("section", null, h("h3", null, "3. Operating procedure"), table(["Who", "What", "Proof"], lines.procedure.map((x, i) => [h("strong", null, x.who), [`${i + 1}. `, say(x), h("div", { className: "soft" }, `To ${x.duty}`)], x.proof])))].filter(Boolean);
}
function policyDialog(t) {
  const lines = ["policy", "standard", "procedure"].flatMap(k => t.draft[k]), old = t.version?.words || {};
  dialog(`Write: ${t.name}`, [soft("Change the words where they do not fit. The citations stay, and changed sentences are marked. Times inside a sentence are our own proposals; the strictest time of the clauses is shown beside it."), h("div", { id: "lines" }, [["policy", "Executive policy"], ["standard", "Control standard"], ["procedure", "Operating procedure"]].map(([k, title]) => [h("h3", null, title), t.draft[k].map(x => h("textarea", { rows: 2, maxLength: 1000, value: old[x.id] ?? x.text, name: x.id, "aria-label": x.text }))])), ...reasonBox("Kept with your name")], "Save for approval", async () => {
    const words = {}; for (const el of document.querySelectorAll("#lines textarea")) { const v = el.value.trim(); if (v.length < 5) { el.focus(); throw new Error("A sentence is empty."); } if (v !== lines.find(x => x.id === el.name).text) words[el.name] = v; }
    await call(`/api/v1/policies/${t.id}`, { words, basis: t.basis, seen: t.version?.n || 0, reason: reason() }); return `${t.name} waits for the CISO.`; });
}
function policyApproval(t) {
  const n = Object.keys(t.version.words).length;
  dialog(`Approve: ${t.name}`, [h("p", null, `Written by ${t.version.who}. ${n ? `${plural(n, "sentence")} differ from the draft:` : "No sentence differs from the draft."}`), n ? h("ul", null, Object.values(t.version.words).map(x => h("li", null, x))) : null, ...reasonBox("Kept with your name")].filter(Boolean), "Approve with my name", async () => {
    await call(`/api/v1/policies/${t.id}/approval`, { reason: reason(), mark: t.version.mark }); return `${t.name} was approved for one year.`; });
}

const USE = { NOT_APPROVED: ["Not approved", "warn"], APPROVED: ["Approved for use", "good"], STOPPED: ["Must not be used", "bad"], EXPIRED: ["Approval expired", "bad"] };
const MET = { yes: "good", no: "bad", unknown: "warn", not_needed: "" };
async function modelsPage() {
  const v = await call("/api/v1/models"), may = can("edit_risks"), signs = can("sign_decisions");
  return [h("div", { className: "top" }, h("h2", null, "AI models"), may ? h("button", { type: "button", className: "primary", onclick: () => modelDialog(v) }, "Add model") : null), soft("Which AI models Red, Blue, this platform and the company use, and whether they follow ISO/IEC 42001, GDPR and Egypt's data protection law. The answers are statements by people, not proof."),
    h("div", { className: "tiles" }, [["Models", v.models.length, `${v.models.filter(m => m.state === "APPROVED").length} approved for use`], ["Open points", v.models.reduce((n, m) => n + m.counts.no, 0), "Must be answered or accepted"], ["Not known", v.models.reduce((n, m) => n + m.counts.unknown, 0), "Someone has to ask"]].map(([t, n, s]) => h("div", { className: "tile" }, h("span", null, t), h("b", null, String(n)), h("span", { className: "soft" }, s)))),
    ...v.models.map(m => h("section", { id: m.model_id }, h("div", { className: "top" }, h("div", { className: "badges" }, h("h3", null, `${m.model_id}: ${m.name}`), badge([m.team, ""]), badge(USE[m.state])), h("div", { className: "buttons flat" }, may ? h("button", { type: "button", "aria-label": `Edit ${m.model_id}`, onclick: () => modelDialog(v, m) }, "Edit") : null, signs && !m.approval ? h("button", { type: "button", "aria-label": `Decide about ${m.model_id}`, onclick: () => modelApproval(m) }, "Decide about use") : null)),
      h("p", null, m.purpose), facts([["Kind", m.kind], ["Owner", m.owner], ["Runs", v.runs[m.runs]], ["Personal data", v.personal[m.personal_data]], ["Acts", v.acts[m.acts]]]),
      m.approval ? soft(`${m.approval.who}, ${m.approval.at.slice(0, 10)}: ${m.approval.reason}${m.approval.until ? `. Until ${m.approval.until}` : ""}`) : null, m.broken.length ? h("ul", null, m.broken.map(t => h("li", { className: "bad" }, t))) : null,
      h("details", { className: "group" }, h("summary", null, `${m.counts.yes} met, ${m.counts.no} open, ${m.counts.unknown} not known`), table(["Question", "Answer", "Why"], Object.entries(v.questions).map(([k, q]) => [[h("strong", null, q.text), h("span", { className: "soft" }, q.source)], m.doubts[k] ? [badge(["Open", "bad"]), h("div", { className: "bad" }, m.doubts[k])] : badge([v.states[m.answers[k].state], MET[m.answers[k].state]]), m.answers[k].why])), soft(`Source: ${m.source}. Version ${m.version} by ${m.who}, ${when(m.at)}`))))];
}
function modelDialog(v, m) {
  const box = (id, title, hint = "") => field(`m-${id}`, title, hint, h("input", { autocomplete: "off", value: m?.[id] || "" })), choice = (id, title, options) => field(`m-${id}`, title, "", pick("", Object.entries(options), m?.[id] || "unknown"));
  dialog(m ? `Edit ${m.model_id}` : "Add AI model", [m?.approval ? soft("Saving a change ends the present decision about its use.") : null, h("div", { className: "fields" }, box("name", "Name"), field("m-team", "Used by", "", pick("", v.teams.map(t => [t, t]), m?.team || "Company")), box("kind", "Kind", "Such as a language model with its name"), box("owner", "Owner", "A role"), choice("runs", "Where it runs", v.runs), choice("personal_data", "Personal data", v.personal), choice("acts", "What it may do", v.acts), field("m-language", "Reads or writes language", "", pick("", [["yes", "Yes"], ["no", "No"], ["unknown", "Not known"]], m?.language == null ? "unknown" : m.language ? "yes" : "no"))), long("m-purpose", "Purpose"),
    h("fieldset", null, h("legend", null, "Questions"), Object.entries(v.questions).map(([k, q]) => h("div", { className: "proof" }, h("label", { htmlFor: `a-${k}` }, q.text, h("span", { className: "soft" }, ` ${q.source}`)), pick(`a-${k}`, Object.entries(v.states), m?.answers[k].state || "unknown"), h("input", { id: `w-${k}`, "aria-label": `Why: ${q.text}`, maxLength: 600, autocomplete: "off", value: m?.answers[k].why || "Not answered yet." })))), box("source", "Where the answers come from"), ...reasonBox("Kept in the activity log")].filter(Boolean), "Save", async () => {
    const t = id => $(`m-${id}`).value.trim(); for (const id of ["name", "kind", "owner", "source"]) if (t(id).length < 3) { $(`m-${id}`).focus(); throw new Error("Fill in every field."); }
    const answers = {}; for (const k of Object.keys(v.questions)) { const why = $(`w-${k}`).value.trim(); if (why.length < 5) { $(`w-${k}`).focus(); throw new Error("Give a reason for each answer."); } answers[k] = { state: $(`a-${k}`).value, why }; }
    const got = await call(`/api/v1/models${m ? `/${m.model_id}` : ""}`, { name: t("name"), team: t("team"), kind: t("kind"), owner: t("owner"), runs: t("runs"), personal_data: t("personal_data"), acts: t("acts"), language: { yes: true, no: false, unknown: null }[t("language")], purpose: written("m-purpose", "What it is for"), answers, source: t("source"), version: m?.version || 0, reason: reason() }, { method: m ? "PUT" : "POST" }); return `${got.model_id} was saved.`; });
  if (m) $("m-purpose").value = m.purpose;
}
function modelApproval(m) {
  const own = m.who === me.name, unknown = m.counts.unknown;
  dialog(`May ${m.name} be used?`, [h("p", null, `${m.counts.no} points are open and ${unknown} are not known.`), unknown ? soft("It cannot be approved while answers are not known.") : own ? soft("You wrote this entry, so another CISO must approve it.") : null, h("fieldset", null, h("legend", null, "Decision"), [["approved", "It may be used, with its open points"], ["stopped", "It must not be used"]].map(([k, t]) => h("label", { className: "choice" }, h("input", { type: "radio", name: "use", value: k, disabled: k === "approved" && (own || unknown > 0) }), t))), field("p-until", "Until", "At most one year", h("input", { type: "date", min: later(1), max: later(365), value: later(180) })), ...reasonBox("Kept with your name")].filter(Boolean), "Save decision", async () => {
    const decided = document.querySelector("input[name=use]:checked")?.value; if (!decided) throw new Error("Choose an answer.");
    await call(`/api/v1/models/${m.model_id}/approval`, { decided, until: decided === "approved" ? until() : null, reason: reason(), seen: m.n }); return "The decision was saved."; });
}

function threatDraft(x, a, v, assets) {
  const box = h("div"), name = id => a.names[id] || id;
  dialog(`Drafted threats: ${x.name}`, [soft("The local AI suggests threats that come through a dependency. They are ideas, not findings. Take over only what makes sense."), box], "Close", async () => "");
  drafted(`/api/v1/ai/threats/${encodeURIComponent(x.asset_id)}`, box, (r, model) => [...r.threats.map(t => h("div", { className: "proof" }, h("strong", null, a.stride[t.stride]), h("span", { className: "soft" }, ` through ${name(t.through)}`), h("p", null, t.text), h("button", { type: "button", onclick: () => { $("editor").close(); riskDialog(v, assets, null, { asset_id: x.asset_id, scenario: t.text, stride: [t.stride] }); } }, "Add as risk"))), soft(`${r.threats.length ? "" : "No usable threat came back. "}Drafted by ${model} on this computer.${r.refused ? ` ${r.refused} refused by the checks.` : ""}`)]);
}
function needsDialog(x, a) {
  const now = {}, letters = ["A", "B", "C"]; let used = 0; x.needs.forEach(g => { const k = g.length === 1 ? "yes" : letters[used++]; g.forEach(n => now[n] = k); });
  const options = [["", "Not needed"], ["yes", "Needed"], ...letters.map(l => [l, `Group ${l}: one of them is enough`])];
  dialog(`What ${x.name} needs`, [soft("If a needed system stops, this one stops too. In a group, it stops only when all of the group have stopped."), h("div", { className: "fields" }, Object.entries(a.names).filter(([id]) => id !== x.asset_id).map(([id, t]) => field(`n-${id}`, t, "", pick("", options, now[id] || "")))), h("label", { className: "choice" }, h("input", { type: "checkbox", id: "n-outside", checked: x.outside === true }), "It can be reached from outside the company"), ...reasonBox("Kept in the activity log")], "Save", async () => {
    const got = {}; for (const id of Object.keys(a.names)) { const k = $(`n-${id}`)?.value; if (k) (got[k] ||= []).push(id); }
    await call(`/api/v1/architecture/${encodeURIComponent(x.asset_id)}`, { outside: $("n-outside").checked, needs: [...(got.yes || []).map(id => [id]), ...letters.filter(l => got[l]).map(l => got[l])], reason: reason(), seen: x.recorded }); return `What ${x.name} needs was saved.`; });
}
async function architecturePage() {
  const [a, v, assets] = await Promise.all([call("/api/v1/architecture"), call("/api/v1/risks"), call("/api/v1/assets")]), name = id => a.names[id] || id, by = id => a.assets.find(x => x.asset_id === id);
  const threat = (x, t) => h("tr", null, h("td", null, h("strong", null, a.stride[t.stride])), h("td", null, t.text), h("td", null, t.proven_by.length ? badge(["Proven by Red", "bad"]) : null, t.risks.length ? h("div", null, `In the register: ${t.risks.join(", ")}`) : h("div", { className: "warn" }, "No risk recorded"),
    !t.risks.length && can("edit_risks") ? h("button", { type: "button", "aria-label": `Add risk: ${t.text}`, onclick: () => riskDialog(v, assets, null, { asset_id: x.asset_id, scenario: t.text, stride: [t.stride] }) }, "Add risk") : null));
  return [h("h2", null, "Dependencies"), soft("Which systems need which, what stops when one fails, and what can go wrong with each. Fixed rules work this out from the recorded dependencies. The local AI can draft more threats."),
    h("section", null, h("h3", null, "Single points of failure"), h("div", { className: "scroll" }, h("table", null, h("thead", null, h("tr", null, ["If this stops", "These stop too", "Must be back within"].map(t => h("th", { scope: "col" }, t)))),
      h("tbody", null, a.single_points.map(by).map(x => h("tr", null, h("td", null, h("strong", null, x.name), tier(x.tier)), h("td", null, x.stops.map(name).join(", ")), h("td", { className: "keep" }, minutes(x.tightest_mtd))))))),
      soft("The time is the shortest allowed downtime among the systems that stop with it.")),
    ...a.assets.map(x => h("section", { id: `needs-${x.asset_id}` }, h("div", { className: "top" }, h("div", { className: "badges" }, h("h3", null, x.name), tier(x.tier), x.outside ? badge(["Reached from outside", "warn"]) : null), can("edit_risks") ? h("div", { className: "buttons flat" }, me.local_ai && x.needs.length ? h("button", { type: "button", "aria-label": `Draft threats for ${x.name}`, onclick: () => threatDraft(x, a, v, assets) }, "Draft threats") : null, h("button", { type: "button", "aria-label": `Edit what ${x.name} needs`, onclick: () => needsDialog(x, a) }, "Edit")) : null),
      h("p", null, !x.recorded ? "Its dependencies are not recorded yet." : x.needs.length ? `Needs ${x.needs.map(g => g.map(name).join(" or ")).join(", and ")}.` : "Needs no other system."),
      h("details", { className: "group" }, h("summary", null, `${plural(x.threats.length, "threat")}, ${x.threats.filter(t => !t.risks.length).length} without a recorded risk`), h("div", { className: "scroll" }, h("table", null, h("tbody", null, x.threats.map(t => threat(x, t))))))))];
}

async function findingsPage() {
  const [rows, assets] = await Promise.all([call("/api/v1/findings"), call("/api/v1/assets")]), name = id => assets.find(a => a.asset_id === id)?.name || id;
  return [h("h2", null, "Red findings"), soft("Weaknesses that Red proved and someone else verified. Unverified findings are refused."),
    ...(rows.length ? rows.map(({ finding: f, reviewed, received_at, format, incidents, technique }) => h("section", { id: `f-${f.finding_id}` },
      h("h3", null, `${f.cwe_id} on ${name(f.target_asset)}`), h("div", { className: "badges" }, badge(["Verified", "good"]), h("span", null, plural(f.chain_steps.length, "step")), h("span", { className: "soft" }, `Received ${when(received_at)} as ${format}`)),
      facts([["Threat type (STRIDE)", f.stride_category.replaceAll("_", " ")], ["Attack technique", f.mitre_technique_id || "None matched"], ["Severity (CVSS)", f.cvss_vector], ["Verified", when(f.verified_poc.verified_at)], ["Finding ID", f.finding_id], ["Exercise", f.exercise_run_id], ["Blue incidents", incidents.join(", ") || "None linked"]]),
      reviewed.length ? null : soft("Weakness type, threat type and severity are Red's own statement. The verifier did not check them."),
      helps(technique, name(f.target_asset)),
      h("h3", null, "How the attack went"), h("ol", null, f.chain_steps.map(s => h("li", null, s.observation, h("div", { className: "soft" }, `${when(s.observed_at)} on ${name(s.asset_id)}. Proof: ${s.evidence_refs.join(", ")}`)))),
      h("h3", null, "How it was verified"), h("p", null, f.verified_poc.method))) : [none("findings")])];
}

// MITRE's list says what helps in general. It is no proof that a control failed.
const helps = (t, asset) => !t ? null : [h("h3", null, `Controls against ${t.id}${t.name ? ` ${t.name}` : ""}`),
  !t.name ? soft("MITRE's list has no control for this technique.") : [
    t.controls.length ? h("ul", null, t.controls.map(c => h("li", null, `NIST SP 800-53 ${c.number} ${c.title}`))) : soft("None of the NIST controls kept here."),
    h("p", null, t.ours.length ? `Our own controls on ${asset} with such a duty: ${t.ours.map(c => `${c.id} ${c.name}`).join(", ")}.` : `None of our own controls on ${asset} has such a duty.`),
    soft(`The link comes from MITRE's Mappings Explorer${t.used === t.id ? "" : `, for the wider technique ${t.used}`}${t.others ? `, which names ${plural(t.others, "more control")} not kept here` : ""}. It shows what helps, not which control failed.`)]];

const STATED = { open: ["No proof yet", "warn"], waiting: ["Waits for a CISO", "warn"], proven: ["Proven", "good"] };
// Blue's own statements next to what is proven. Nothing here is counted until its evidence is confirmed.
const blueSays = (b, v, titled = true) => [titled && (b.claims.length || b.remarks.length) ? h("h3", null, "What Blue also says") : null, b.remarks.length ? h("ul", null, b.remarks.map(t => h("li", null, t))) : null,
  ...b.claims.map(c => h("div", { className: "badges" }, badge(STATED[c.state]), h("span", null, c.text), c.state === "open" && can("add_evidence") ? h("button", { type: "button", "aria-label": `Add evidence: ${c.text}`, onclick: () => evidenceForm(v, c.suggest) }, "Add evidence") : null)),
  h("details", null, h("summary", null, "Blue's message"), facts([["Asset", b.said.target_asset], ["Actions", b.said.containment_action], ["State", spoken(b.said.residual_status)], ["Carried out", b.said.execution_mode], ["Detected", b.said.detected_at_utc], ["Seconds to detect", b.said.mttd_sec], ["Seconds to contain", b.said.mttc_sec], ["Seconds to recover", b.said.mttr_sec]].map(([k, x]) => [k, x == null ? "Not given" : String(x)])))];

const PROVED = { waiting: ["Waits for a CISO", "warn"], confirmed: ["Counts", "good"], refused: ["Refused", "bad"], withdrawn: ["Withdrawn", "bad"] };
const PART = { exercise_run_id: ["Exercise ID", ""], target_asset: ["Asset", ""], observed_at: ["Seen at", "UTC, such as 2026-12-23T12:03:30Z"], finding_id: ["Finding ID", ""], step: ["Step of the finding", "A number"], action_id: ["Action ID", ""],
  action_type: ["Action", "", ["revoke_grant", "block_ip", "isolate_host", "disable_user", "other"]], executed_at: ["Action ran at", "UTC, before it was seen to work"], impact: ["Impact", "", ["low", "medium", "high"]], protected_scope: ["Touches protected systems", "", ["yes", "no"]],
  producer: ["Source of the event", ""], event_id: ["Event ID", ""], access_outcome: ["The request was", "", ["returned", "denied"]], requesting_merchant_id: ["Merchant who asked", "merchant-..."], report_owner_merchant_id: ["Merchant who owns the report", "merchant-..."], log_sha256: ["SHA-256 of the log", ""] };
const spoken = v => v === true ? "Yes" : v === false ? "No" : typeof v === "string" && /^[a-z]+_[a-z_]+$/.test(v) ? v.replaceAll("_", " ") : typeof v === "object" ? value(v) : String(v);
async function evidencePage() {
  const [v, heard] = await Promise.all([call("/api/v1/evidence"), call("/api/v1/blue")]), open = Object.entries(heard).flatMap(([id, b]) => b.claims.filter(c => c.state === "open").map(c => [id, b, c])), shown = c => Object.entries(c).filter(([k]) => !["kind", "outcome"].includes(k)).map(([k, x]) => k === "supports" ? ["Supports", x.map(s => `finding ${s.finding_id}, step ${s.step}`).join("; ")] : [(PART[k] || [k.replaceAll("_", " ")])[0], spoken(x)]);
  return [h("div", { className: "top" }, h("h2", null, "Evidence"), can("add_evidence") ? h("button", { type: "button", className: "primary", onclick: () => evidenceForm(v) }, "Add evidence") : null),
    soft("A claim by Red or Blue is accepted only if evidence supports it. One person enters a record and a CISO checks it. After that, the message can be sent again."),
    me.mode === "standalone" ? soft("The sample messages rest on a file of sample evidence, which is not listed here.") : null,
    open.length ? h("section", null, h("h3", null, "What Blue says without proof"), soft("These times and actions count only once evidence is confirmed. The incident is then updated by itself."), open.map(([id, b, c]) => h("div", { className: "badges" }, h("span", null, `${c.text}, on ${b.said.target_asset}`), h("span", { className: "soft" }, `Incident ${id.slice(0, 8)}`),
      can("add_evidence") ? h("button", { type: "button", "aria-label": `Add evidence: ${c.text}, incident ${id}`, onclick: () => evidenceForm(v, c.suggest) }, "Add evidence") : null))) : null,
    v.refused.length ? h("section", null, h("h3", null, "Messages refused for lack of proof"), h("ul", null, v.refused.map(r => h("li", null, h("span", { className: "soft" }, `${when(r.at)}, ${r.who}: `), r.detail)))) : null,
    ...(v.records.length ? v.records.map(r => h("section", { id: `e-${r.ref}` }, h("h3", null, v.kinds[r.content.kind].text), h("div", { className: "badges" }, badge(PROVED[r.state]), r.content.outcome === "confirmed" ? null : badge(["Speaks against the claim", "bad"]), h("span", { className: "soft" }, r.ref)),
      h("p", null, r.note), soft(`Entered by ${r.who}, ${when(r.at)}`), r.verdict ? h("p", null, `${r.verdict.who}, ${r.verdict.at.slice(0, 10)}: ${r.verdict.reason}`) : null, h("details", null, h("summary", null, "Details"), facts(shown(r.content))),
      can("sign_decisions") && r.who !== me.name && ["waiting", "confirmed"].includes(r.state) ? h("div", { className: "buttons" }, (r.state === "waiting" ? [["confirmed", "Confirm"], ["refused", "Refuse"]] : [["withdrawn", "Withdraw"]]).map(([k, t]) => h("button", { type: "button", onclick: () => evidenceVerdict(r, k, t) }, t))) : null))
      : [h("section", null, h("p", null, "Nobody has entered evidence yet."))])].filter(Boolean);
}
function evidenceVerdict(r, decided, title) {
  dialog(`${title}: ${r.ref}`, [h("p", null, r.note), soft(decided === "withdrawn" ? "Messages accepted earlier stay accepted. New ones can no longer rest on this record." : decided === "confirmed" ? "Compare it with the source first. After this, claims can rest on it." : "It will support nothing. A corrected record needs a new reference."), ...reasonBox("Kept with your name")], title, async () => {
    await call(`/api/v1/evidence/${encodeURIComponent(r.ref)}/decision`, { decided, reason: reason(), seen: r.verdict?.n || 0 }); return `${r.ref} was ${decided}.`; });
}
function evidenceForm(v, start = {}) {
  const boxes = h("div", { className: "fields" }), whole = h("div", null, field("e-finding", "The finding that was checked", "The JSON text exactly as Red sends it", h("textarea", { rows: 6, spellcheck: false })), h("label", { className: "choice" }, h("input", { type: "checkbox", id: "e-class" }), h("span", null, "Weakness type, threat type, technique and severity were checked too")));
  const input = k => { const [title, hint, options] = PART[k]; return field(`e-${k}`, title, `${hint}${v.kinds[$("e-kind").value].may.includes(k) ? `${hint ? ". " : ""}If known` : ""}`, k === "target_asset" ? pick("", [["", "Choose"], ...v.assets.map(a => [a, a])]) : options ? pick("", [["", v.kinds[$("e-kind").value].may.includes(k) ? "Not known" : "Choose"], ...options.map(o => [o, spoken(o)])]) : h("input", { autocomplete: "off", maxLength: 200 })); };
  const wantedParts = () => { const k = v.kinds[$("e-kind").value]; return $("e-kind").value === "finding_verification" ? [] : ["exercise_run_id", "target_asset", "observed_at", ...k.needs, ...k.may]; };
  const turn = () => { whole.hidden = $("e-kind").value !== "finding_verification"; boxes.replaceChildren(...wantedParts().map(input)); };
  dialog("Add evidence", [field("e-kind", "What it shows", "", h("select", { onchange: turn }, Object.entries(v.kinds).map(([k, x]) => h("option", { value: k }, x.text)))), field("e-ref", "Reference", "As the message names it, such as evidence:retest-12", h("input", { autocomplete: "off", maxLength: 109, value: "evidence:" })),
    field("e-outcome", "Result", "", pick("", [["confirmed", "It supports the claim"], ["not_confirmed", "It speaks against the claim"]])), boxes, whole, long("e-note", "How do you know", "What was looked at, where, and by whom. Invented data only")], "Save", async () => {
    const kind = $("e-kind").value, sent = { ref: $("e-ref").value.trim(), kind, outcome: $("e-outcome").value };
    if (!/^evidence:[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(sent.ref)) { $("e-ref").focus(); throw new Error("The reference is evidence: and then letters, digits, dots or hyphens."); }
    if (kind === "finding_verification") { try { sent.finding = JSON.parse($("e-finding").value); } catch { $("e-finding").focus(); throw new Error("That is not the JSON text of a finding."); } sent.classification = $("e-class").checked; }
    for (const k of wantedParts()) { const x = $(`e-${k}`).value.trim(); if (x) sent[k] = k === "step" ? Number(x) : k === "protected_scope" ? x === "yes" : x; else if (!v.kinds[kind].may.includes(k)) { $(`e-${k}`).focus(); throw new Error(`Fill in: ${PART[k][0]}.`); } }
    sent.note = written("e-note", "How do you know");
    await call("/api/v1/evidence", sent, { method: "POST" }); return `${sent.ref} waits for a CISO. Until then nothing rests on it.`; });
  if (start.kind) $("e-kind").value = start.kind;
  turn();
  for (const [k, x] of Object.entries(start)) if ($(`e-${k}`)) $(`e-${k}`).value = x;
  if (start.kind) $("e-note").before(soft("The fields hold what Blue says. Compare them with the source and correct them."));
}

async function incidentsPage() {
  const [rows, assets, heard, v] = await Promise.all([call("/api/v1/incidents"), call("/api/v1/assets"), call("/api/v1/blue"), call("/api/v1/evidence")]), name = id => assets.find(a => a.asset_id === id)?.name || id;
  return [h("h2", null, "Blue incidents"), soft("The latest version of each incident. A claim without proof, such as a containment nobody confirmed, is refused."),
    ...Object.entries(heard).filter(([, b]) => b.state !== "passed_on").map(([id, b]) => h("section", null, h("h3", null, "A message from Blue waits"), h("div", { className: "badges" }, badge(b.state === "held" ? ["On hold", "warn"] : ["Refused", "bad"]), h("span", { className: "soft" }, `Incident ${id}, received ${when(b.received_at)}`)), blueSays(b, v, false))),
    ...(rows.length ? rows.map(({ incident: i, received_at, links, technique, outside_exercise }) => h("section", { id: `i-${i.incident_id}` },
      h("h3", null, `${i.xai.summary} on ${name(i.target_asset)}`), h("div", { className: "badges" }, badge(CONTAINMENT[i.containment_status] || [i.containment_status, ""]), h("span", { className: "soft" }, `Version ${i.revision}, received ${when(received_at)}`)),
      facts([["Time to detect", seconds(i.mttd_sec)], ["Time to contain", seconds(i.mttc_sec)], ["Time to recover", seconds(i.mttr_sec)], ["What Blue sees now", RESIDUAL[i.residual_status] || i.residual_status], ["Detected", when(i.timeline.detected_at)], ["Attack technique", i.mitre_technique_id || "None matched"], ["Confidence", i.xai.confidence ?? "Not given"], ["Incident ID", i.incident_id], ["Exercise", outside_exercise ? "None named" : i.exercise_run_id]]),
      heard[i.incident_id]?.state === "passed_on" ? blueSays(heard[i.incident_id], v) : null,
      helps(technique, name(i.target_asset)),
      h("h3", null, "Why Blue raised it"), h("ul", null, i.xai.indicators.map(t => h("li", null, t))), h("p", null, i.xai.decision_rationale), soft(`Proof: ${i.xai.evidence_refs.join(", ")}`),
      i.containment_action ? [h("h3", null, i.containment_status === "pending_approval" ? "What Blue wants to do" : "What Blue did"), h("p", null, i.containment_action.intent), soft(i.containment_action.approval_ref ? `Approved: ${i.containment_action.approval_ref}` : "No approval recorded")] : null,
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
    h("section", null, h("h3", null, "Safety"), h("p", null, log.backup ? `Last backup: ${when(log.backup.at)}, ${log.backup.name}` : "There is no backup yet."),
      log.refused.length ? h("details", null, h("summary", null, `Refused access, ${plural(log.refused.reduce((n, r) => n + r.count, 0), "attempt")}`), table(["Last try", "Who", "Why", "In that hour"], log.refused.map(r => [when(r.last_at), r.who, r.reason, String(r.count)]))) : soft("No refused sign-ins.")),
    h("section", null, h("label", { htmlFor: "find" }, "Search"), h("input", { id: "find", type: "search", autocomplete: "off", maxLength: 200, value: find, oninput: e => { find = e.target.value; again(); } }), list)];
}

const reveal = on => { $("password").type = on ? "text" : "password"; $("reveal").textContent = on ? "Hide" : "Show"; $("reveal").setAttribute("aria-pressed", on); };
$("reveal").onclick = () => { reveal($("password").type === "password"); $("password").focus(); };
$("signin").querySelector("form").addEventListener("submit", e => {
  e.preventDefault();
  const button = $("signin").querySelector(".primary"), mine = ++session;
  button.disabled = true; reveal(false); problem("");
  signIn($("user").value, $("password").value).then(token => { if (mine !== session) return; store.token = token; $("password").value = ""; return enter(); })
    .catch(e => { problem(e.message); $("password").select(); }).finally(() => { button.disabled = false; });
});
$("signout").addEventListener("click", () => { goodbye(store.token); $("user").value = ""; signOut(); problem(""); });
addEventListener("hashchange", () => { done(""); show(); });
if (store.token) enter(); else signOut();

// Inside the integrated stack (purple-Ledger) Blue and GRC have these two fixed addresses, and the page links to the other systems.
if (location.hostname === "127.0.0.1" && ["8421", "8429"].includes(location.port)) {
  const to = (port, text, name, role) => h("a", { href: `http://127.0.0.1:${port}/`, className: name, ...(location.port === String(port) && { "aria-current": "true" }) }, text, role && h("small", null, role));
  document.body.prepend(h("nav", { className: "suite", "aria-label": "Systems" }, to(8400, "Command Center", ""), to(8787, "ARTEX", "red", "Red"), to(8421, "VIGEX", "blue", "Blue"), to(8429, "LEDGEX", "grc", "GRC")));
  document.body.classList.add("connected");
}
