// Plays the whole demo in a real browser and checks every result. Started by demo/run.sh, which also makes the video and the screenshots.
import { execFileSync, spawn } from "node:child_process";
import { readFileSync, writeFileSync, writeFile } from "node:fs";
const [,, url, out, shots, analyst, ciso, admin] = process.argv, sleep = ms => new Promise(r => setTimeout(r, ms)), FAST = process.env.FAST === "1";
const browser = spawn("chromium", ["--headless=new", "--remote-debugging-port=9378", `--user-data-dir=${out}/profile`, "--no-first-run", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
let page; for (let i = 0; i < 80 && !page; i++) { await sleep(200); try { page = (await (await fetch("http://127.0.0.1:9378/json")).json()).find(t => t.type === "page"); } catch { /* not up yet */ } }
const ws = new WebSocket(page.webSocketDebuggerUrl); await new Promise(r => ws.onopen = r);
let n = 0; const wait = new Map(), errors = [], frames = [], lines = [];
const cmd = (method, params = {}) => new Promise(r => { wait.set(++n, r); ws.send(JSON.stringify({ id: n, method, params })); });
ws.onmessage = m => {
  const d = JSON.parse(m.data);
  if (d.id) return wait.get(d.id)(d.result ?? d.error);
  if (d.method === "Page.screencastFrame") { const name = `${String(frames.length).padStart(6, "0")}.jpg`; cmd("Page.screencastFrameAck", { sessionId: d.params.sessionId }); frames.push([name, d.params.metadata.timestamp]); writeFile(`${out}/frames/${name}`, Buffer.from(d.params.data, "base64"), () => {}); }      // ack and write asynchronously so the live-animating page cannot starve CDP evaluate calls
  if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description);
};
const js = async e => { const r = await cmd("Runtime.evaluate", { expression: e, awaitPromise: true, returnByValue: true }); if (r.exceptionDetails) throw new Error(`${r.exceptionDetails.exception?.description}\nin ${e}`); return r.result?.value; };
const until = async (e, seconds = 10) => { for (const end = Date.now() + seconds * 1000; Date.now() < end;) { if (await js(e).catch(() => false) === true) return; await sleep(80); } throw new Error(`never became true: ${e}`); };
const q = JSON.stringify, el = id => `document.getElementById(${q(id)})`;
const has = (text, root = "#page") => until(`document.querySelector(${q(root)}).textContent.includes(${q(text)})`);
const set = (id, v) => js(`${el(id)}.value=${q(v)}`), save = () => js(`${el("save")}.click()`), done = t => until(`${el("done")}.textContent.includes(${q(t)})`);
const press = async (text, root = "#page") => { const f = `[...document.querySelectorAll(${q(`${root} button`)})].find(b=>b.textContent===${q(text)}||b.getAttribute("aria-label")===${q(text)})`; await until(`!!${f}`, 15); await js(`${f}.click()`); };      // wait for the button before clicking, so a live re-render cannot race the click
const go = async (to, ready = "h2") => { await js(`location.hash="overview"`); await until(`${el("page")}.dataset.page==="overview"`, 20); await js(`location.hash=${q(to)}`); await until(`${el("page")}.dataset.page===${q(to.split("/")[0])}&&!!document.querySelector(${q(`#page ${ready}`)})`, 20); await js("scrollTo(0,0)"); };
const USER = { [analyst]: "dana.reed", [ciso]: "sam.hill", [admin]: "alex.stone" };
const signin = async t => { await set("user", USER[t]); await set("password", t); await js(`document.querySelector("#signin .primary").click()`); await until(`!${el("menu")}.hidden&&${el("page")}.dataset.page==="overview"`); await js(`for(let i=1;i<100000;i++)clearInterval(i)`); };      // stop the 4s live-refresh so it cannot rewrite the DOM mid-action (the demo re-navigates explicitly)
const swap = async t => { await js(`${el("signout")}.click();location.hash="overview"`); await signin(t); };
const show = async sel => { await js(`document.querySelector(${q(sel)}).scrollIntoView({block:"start",behavior:"smooth"})`); await sleep(FAST ? 50 : 700); };
const shot = async (name, sel, most = 900) => {      // a picture of one element, for the report
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1000, height: 800, deviceScaleFactor: 2, mobile: false }); await sleep(150);
  const b = await js(`(()=>{const r=${sel.startsWith("document") ? sel : `document.querySelector(${q(sel)})`}.getBoundingClientRect();return {x:r.x+scrollX,y:r.y+scrollY,width:r.width,height:r.height}})()`);
  const r = await cmd("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip: { ...b, height: Math.min(b.height, most), scale: 1 } }); writeFileSync(`${shots}/${name}.png`, Buffer.from(r.data, "base64"));
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });
};
const send = stage => execFileSync(".venv/bin/python", ["-m", "grc.load_mock", stage, url]);
const say = async text => { const line = [Date.now() / 1000, text]; lines.push(line); console.log("-", text); await sleep(FAST ? 50 : 1600 + text.split(" ").length * 330); line.push(Date.now() / 1000); };
const level = (risk, stage) => js(`fetch("/api/v1/risks",{headers:{Authorization:"Bearer "+${q(analyst)}}}).then(r=>r.json()).then(v=>v.risks.find(r=>r.risk_id===${q(risk)}).scores["nist-800-30"][${q(stage)}].level)`);
const equal = (got, want, what) => { if (got !== want) throw new Error(`${what}: expected ${want}, got ${got}`); };
let failed = null;
try {
  for (const d of ["Runtime", "Page", "DOM"]) await cmd(`${d}.enable`);
  await cmd("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });
  const { frameTree } = await cmd("Page.getFrameTree"), card = body => cmd("Page.setDocumentContent", { frameId: frameTree.frame.id, html: `<!DOCTYPE html><body style="margin:0;height:720px;display:grid;place-content:center;justify-items:center;background:#fff;font:22px Noto Sans,sans-serif;color:#18212a">${body}` });
  if (!FAST) await cmd("Page.startScreencast", { format: "jpeg", quality: 82, everyNthFrame: 3, maxWidth: 1280, maxHeight: 800 });
  await card(`<h1 style="font-size:32px;margin:0 0 14px">LEDGEX, the GRC platform of CNC 419</h1><div style="width:1040px">${readFileSync("docs/architecture.svg", "utf8")}</div>`);
  await say("The platform joins rules, risks and resilience in one place. Red sends proven attacks, Blue sends incidents, and both read our asset profiles.");
  await say("Everything here is invented: the company, the people, the attack and the money.");
  await cmd("Page.navigate", { url }); await until(`!!${el("signin")}&&!${el("signin")}.hidden`); await signin(analyst);
  await say("An analyst signs in and sees first what waits for them."); await go("assets"); await say("Ten assets have a tier, a longest downtime and a most data loss. Red and Blue read these profiles from our interface.");

  await go("regulations", "#add"); await say("Seven frameworks are loaded, among them ISO 27001, ISO 42001, PCI DSS, GDPR, NIST and Egypt's data protection law."); await press("Add regulation");
  const { root } = await cmd("DOM.getDocument"), { nodeId } = await cmd("DOM.querySelector", { nodeId: root.nodeId, selector: "#file" }); await cmd("DOM.setFileInputFiles", { nodeId, files: [`${process.cwd()}/data/samples/payment-data-regulation.pdf`] });
  await set("name", "Payment Data Regulation"); await set("short", "PAY-REG"); await say("Now we upload a new regulation as a PDF."); await save(); await until(`document.querySelectorAll("#parts > section").length===17`, 30);
  await say("It is split into 17 parts with article and page. Each part is mapped to the other frameworks at once."); await show("#parts > section"); await js(`document.querySelectorAll("#parts > section:nth-of-type(-n+3) details").forEach(d=>d.open=true)`); await say("Each link gives its reasons: the shared duty, the scope and the time, with exact quotes. A person confirms or rejects it."); await shot("mapping", "#parts > section:nth-of-type(2)", 640);
  await js(`${el("only")}.value="conflicts";${el("only")}.dispatchEvent(new Event("change"))`); await until(`!!document.querySelector(".conflict")`); await js(`document.querySelectorAll("#parts details").forEach(d=>d.open=true)`); await show(".conflict"); await say("One rule says keep the data, another says delete it. The platform shows both texts and takes no side."); await shot("conflict", ".conflict");
  await swap(ciso); await js(`location.hash="regulations/PAY-REG"`); await until(`document.querySelectorAll(".conflict > button").length>0`); await js(`document.querySelector(".conflict > button").click()`); await js(`document.querySelector("input[value=real]").click()`); await set("why", "Keep the log, but replace the merchant name after 30 days"); await say("Only the CISO decides, with a reason that is kept."); await save(); await done("decision was saved");

  await swap(analyst); await go("ask"); await until(`fetch("/api/v1/clauses?find=backup",{headers:{Authorization:"Bearer "+${q(analyst)}}}).then(r=>r.json()).then(r=>r.how==="meaning")`, 90); await set("question", "For how many months do we store security logs?"); await js(`document.querySelector(".ask button").click()`); await has("10.5.1");
  await say("The search works by meaning. We ask about storing logs for months, and it finds the PCI DSS rule on retaining audit logs. The model runs on this computer."); await shot("ask", "#answers section", 330);

  await go("risks", "section"); equal(await level("RISK-006", "residual"), 3, "RISK-006 at the start"); await say("The risk register scores each risk with six methods. The CISO chooses one and may change its weights."); await show("#RISK-006"); await say("This risk is Moderate, before any attack.");
  send("attack"); await go("risks", "section"); equal(await level("RISK-006", "residual"), 4, "RISK-006 after the attack"); await show("#RISK-006"); await say("Red now proves an attack on the merchant portal. The risk rises to High at once."); await shot("risk-attack", "#RISK-006");
  send("containment"); await go("risks", "section"); equal(await level("RISK-006", "residual"), 3, "RISK-006 after containment"); equal(await level("RISK-001", "residual"), 4, "RISK-001 after containment"); await show("#RISK-006"); await say("Blue revokes the grant and confirms it. This risk falls again."); await shot("risk-contained", "#RISK-006");
  await show("#RISK-001"); await say("The other risk stays High, because revoking one grant does not repair the portal. Only evidence lowers a score.");

  await go("breaches", "section"); await press("Decide"); await js(`document.querySelector("input[name=personal][value=yes]").click();document.querySelector("input[name=people][value=high]").click()`); await set("b-aware", await js(`new Date(Date.now()-864e5-new Date().getTimezoneOffset()*6e4).toISOString().slice(0,16)`)); await set("b-summary", "A merchant saw the report of another merchant"); await set("why", "The logs show one foreign report"); await save(); await done("clocks are running"); await js("scrollTo(0,0)");
  await say("An analyst decides that personal data was involved. The legal clock starts: Egypt's law gives 72 hours. A GDPR case has the same limit. Each team role gets its tasks."); await shot("breach", "#page section", 560);

  await go("treatment", "section"); await js(`[...document.querySelectorAll("#t-RISK-006 button")].find(b=>b.textContent==="Decide").click()`); await js(`document.querySelector("input[value=accept]").click()`); await set("p-how", "Few connectors use it, and we watch them"); await say("A risk can be mitigated, transferred, avoided or accepted. The analyst proposes to accept this one."); await save(); await done("waits for the CISO"); await show("#t-RISK-006"); await say("It is locked until a CISO signs. The analyst cannot sign."); await shot("pending", "#t-RISK-006");
  await swap(ciso); await go("treatment", "section"); await js(`[...document.querySelectorAll("#t-RISK-006 button")].find(b=>b.textContent==="Sign").click()`); await set("why", "Agreed with the owner until spring"); await say("The CISO signs with a reason. If the risk rises later, the signature lapses."); await save(); await done("was signed");
  await go("budget", "section"); await set("money", "60000"); await js(`document.querySelector(".ask button").click()`); await until(`document.querySelector(".tile").textContent.includes("60,000")`); await say("For a budget of 60,000 euros the platform tries every combination of safeguards and names the best one."); await shot("budget", "document.evaluate(\"//section[h3[starts-with(., 'Best choice')]]\", document, null, 9).singleNodeValue");

  await swap(analyst); await go("continuity", "section"); await press("Edit the recovery targets of Payment API"); await set("v-rto", "25"); await set("why", "Slower machines"); await save(); await until(`${el("wrong")}.textContent.includes("exceeds MTD")`); await say("Recovery time plus work recovery time must fit into the longest downtime. A target that breaks this is refused."); await shot("rto", "#editor"); await js(`${el("editor")}.close()`);
  await js(`[...document.querySelectorAll("#page tr, #page section")].find(x=>x.textContent.includes("Reconciliation database")).scrollIntoView({block:"center"})`); await say("Data loss is judged separately. The reconciliation database is back in time, but it would lose too much data.");
  await go("contracts", "section"); await js(`document.querySelectorAll("#page details").forEach(d=>d.open=true)`); await js(`[...document.querySelectorAll("#page section")].find(x=>[...x.querySelectorAll(".badge")].some(b=>/^\\d+ remarks$/.test(b.textContent))).scrollIntoView({block:"start"})`); await say("The contract check quotes vague and unenforceable promises of a supplier, and suggests what to ask for.");

  send("fix"); await go("reviews", "section"); await press("Write review"); await set("w-cause", "The portal trusted the grant alone"); await set("w-lessons", "Blue was fast. The ownership check was missing"); await js(`document.querySelectorAll("#editor input[type=checkbox]").forEach(c=>{if(!c.checked)c.click()})`); await say("After the incident the platform drafts a review from measured times. A person adds the cause and the lessons."); await save(); await done("waits for the CISO");
  await swap(ciso); await go("reviews", "section"); await press("Approve"); await set("why", "Clear and complete"); await save(); await done("was approved"); await js("scrollTo(0,0)"); await say("The CISO approves it."); await shot("review", "#page section");
  await swap(analyst); await js(`location.hash="policies/access"`); await has("Asked for by after-action reviews"); await js(`[...document.querySelectorAll("#page h3")].find(x=>x.textContent.startsWith("2.")).scrollIntoView({block:"start"})`); await say("Its advice flows into the access policy: an executive policy, a control standard and a step-by-step procedure, each tied to its legal sources."); await shot("policy", "document.evaluate(\"//section[h3[starts-with(., '2. Control')]]\", document, null, 9).singleNodeValue");
  await go("models", "section"); await say("The register of AI models covers Red, Blue and our own. What nobody has told us, such as everything about Red's model, is shown as not known.");

  await swap(admin); await go("activity"); await has("intact").catch(() => null); await say("Every step is in the activity log. Each entry seals the one before it, so a later change shows."); equal(await js(`fetch("/api/v1/activity",{headers:{Authorization:"Bearer "+${q(admin)}}}).then(r=>r.json()).then(r=>r.intact)`), true, "the log is intact");
  await say("The platform works alone today. Connecting the real Red and Blue systems is the next step."); equal(errors.length, 0, `errors on the page ${errors}`);
} catch (e) { failed = e; } finally {
  if (!FAST) await cmd("Page.stopScreencast"); const end = Date.now() / 1000; ws.close(); browser.kill();
  if (!failed && !FAST) {
    writeFileSync(`${out}/frames/list.txt`, "ffconcat version 1.0\n" + frames.map(([f, t], i) => `file ${f}\nduration ${Math.max(.001, (frames[i + 1]?.[1] ?? end) - t).toFixed(3)}`).join("\n") + `\nfile ${frames.at(-1)[0]}\n`);
    writeFileSync(`${out}/seconds`, String((end - frames[0][1]).toFixed(1)));
    const start = frames[0][1], time = s => new Date(Math.max(0, s - start) * 1000).toISOString().slice(11, 23).replace(".", ",");
    writeFileSync(`${out}/captions.srt`, lines.map(([t, text, stop], i) => `${i + 1}\n${time(t)} --> ${time(stop)}\n${text}\n`).join("\n"));
  }
}
if (failed) { console.error("FAILED:", failed.message); process.exit(1); }
console.log(`The demo passed: ${lines.length} scenes.`);
