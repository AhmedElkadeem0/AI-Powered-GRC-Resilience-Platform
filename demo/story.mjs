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
  await say("El platform beyegma3 el rules, el risks w el resilience fe makan wa7ed. Red beyeb3at proven attacks, Blue beyeb3at incidents, w el etnein beye2rou el asset profiles bta3etna.");
  await say("Kol haga hena matkhayyala: el company, el nas, el attack w el filoos.");
  await cmd("Page.navigate", { url }); await until(`!!${el("signin")}&&!${el("signin")}.hidden`); await signin(analyst);
  await say("El analyst beyadkhol w byeshoof el awel elly mestaniyah."); await go("assets"); await say("3ashara assets leeha tier, w a2sa downtime, w a2sa data loss. Red w Blue beye2rou el profiles di men el interface bta3na.");

  await go("regulations", "#add"); await say("Sab3a frameworks mat7ammela, menhom ISO 27001, ISO 42001, PCI DSS, GDPR, NIST w qanoon 7emayet el bayanat el masry."); await press("Add regulation");
  const { root } = await cmd("DOM.getDocument"), { nodeId } = await cmd("DOM.querySelector", { nodeId: root.nodeId, selector: "#file" }); await cmd("DOM.setFileInputFiles", { nodeId, files: [`${process.cwd()}/data/samples/payment-data-regulation.pdf`] });
  await set("name", "Payment Data Regulation"); await set("short", "PAY-REG"); await say("Delwa2ty bnerfa3 regulation gedeed ka PDF."); await save(); await until(`document.querySelectorAll("#parts > section").length===17`, 30);
  await say("Et2assem le 17 part b article w page. Kol part byetrabat b el frameworks el tanya fe nafs el wa2t."); await show("#parts > section"); await js(`document.querySelectorAll("#parts > section:nth-of-type(-n+3) details").forEach(d=>d.open=true)`); await say("Kol link beyedy el asbab bta3to: el shared duty, el scope w el time, b quotes bel zabt. W fi person beye2akked aw beyerfod."); await shot("mapping", "#parts > section:nth-of-type(2)", 640);
  await js(`${el("only")}.value="conflicts";${el("only")}.dispatchEvent(new Event("change"))`); await until(`!!document.querySelector(".conflict")`); await js(`document.querySelectorAll("#parts details").forEach(d=>d.open=true)`); await show(".conflict"); await say("Qa3da bte2ool e7tefez bel data, w qa3da tanya bte2ool emse7ha. El platform btewarry el nassein w mabtakhodsh saff 7ad."); await shot("conflict", ".conflict");
  await swap(ciso); await js(`location.hash="regulations/PAY-REG"`); await until(`document.querySelectorAll(".conflict > button").length>0`); await js(`document.querySelector(".conflict > button").click()`); await js(`document.querySelector("input[value=real]").click()`); await set("why", "Keep the log, but replace the merchant name after 30 days"); await say("El CISO bas elly beye2arrar, b sabab byetkhazzen."); await save(); await done("decision was saved");

  await swap(analyst); await go("ask"); await until(`fetch("/api/v1/clauses?find=backup",{headers:{Authorization:"Bearer "+${q(analyst)}}}).then(r=>r.json()).then(r=>r.how==="meaning")`, 90); await set("question", "For how many months do we store security logs?"); await js(`document.querySelector(".ask button").click()`); await has("10.5.1");
  await say("El search beyeshtaghal bel ma3na. Besa2al 3an storing logs le shohoor, w beyelaqy el PCI DSS rule el khasa b retaining audit logs. El model beyeshtaghal 3al el computer da."); await shot("ask", "#answers section", 330);

  await go("risks", "section"); equal(await level("RISK-006", "residual"), 3, "RISK-006 at the start"); await say("El risk register beyedy score le kol risk b 6 methods. El CISO beyekhtar wa7da w ye2dar yghayyar el weights."); await show("#RISK-006"); await say("El risk da Moderate, 2abl ay attack.");
  send("attack"); await go("risks", "section"); equal(await level("RISK-006", "residual"), 4, "RISK-006 after the attack"); await show("#RISK-006"); await say("Red delwa2ty beyethbet attack 3ala el merchant portal. El risk beyetla3 High 3ala tool."); await shot("risk-attack", "#RISK-006");
  send("containment"); await go("risks", "section"); equal(await level("RISK-006", "residual"), 3, "RISK-006 after containment"); equal(await level("RISK-001", "residual"), 4, "RISK-001 after containment"); await show("#RISK-006"); await say("Blue beyelghy el grant w beye2akkedo. El risk da beyenzel tany."); await shot("risk-contained", "#RISK-006");
  await show("#RISK-001"); await say("El risk el tany fadel High, 3ashan elghaa grant wa7ed mabye7'7allahsh el portal. El evidence bas elly beywatty el score.");

  await go("breaches", "section"); await press("Decide"); await js(`document.querySelector("input[name=personal][value=yes]").click();document.querySelector("input[name=people][value=high]").click()`); await set("b-aware", await js(`new Date(Date.now()-864e5-new Date().getTimezoneOffset()*6e4).toISOString().slice(0,16)`)); await set("b-summary", "A merchant saw the report of another merchant"); await set("why", "The logs show one foreign report"); await save(); await done("clocks are running"); await js("scrollTo(0,0)");
  await say("El analyst beye2arrar en fi personal data etmasset. El legal clock beyebtedy: qanoon masr beyedy 72 sa3a. W case GDPR leeha nafs el 7ad. Kol role fe el team beyakhod el tasks bta3to."); await shot("breach", "#page section", 560);

  await go("treatment", "section"); await js(`[...document.querySelectorAll("#t-RISK-006 button")].find(b=>b.textContent==="Decide").click()`); await js(`document.querySelector("input[value=accept]").click()`); await set("p-how", "Few connectors use it, and we watch them"); await say("El risk momken yetmitigate, yettransfer, yetavoid aw yet-accept. El analyst beye2tare7 enno ne-accept da."); await save(); await done("waits for the CISO"); await show("#t-RISK-006"); await say("Me2fool le7ad ma el CISO yemdy. El analyst maye2darsh yemdy."); await shot("pending", "#t-RISK-006");
  await swap(ciso); await go("treatment", "section"); await js(`[...document.querySelectorAll("#t-RISK-006 button")].find(b=>b.textContent==="Sign").click()`); await set("why", "Agreed with the owner until spring"); await say("El CISO byemdy b sabab. Law el risk tele3 High ba3deen, el signature btesqot."); await save(); await done("was signed");
  await go("budget", "section"); await set("money", "60000"); await js(`document.querySelector(".ask button").click()`); await until(`document.querySelector(".tile").textContent.includes("60,000")`); await say("B budget 60,000 euro el platform btegarrab kol combination men el safeguards w btesammy el a7san wa7da."); await shot("budget", "document.evaluate(\"//section[h3[starts-with(., 'Best choice')]]\", document, null, 9).singleNodeValue");

  await swap(analyst); await go("continuity", "section"); await press("Edit the recovery targets of Payment API"); await set("v-rto", "25"); await set("why", "Slower machines"); await save(); await until(`${el("wrong")}.textContent.includes("exceeds MTD")`); await say("El recovery time zayed el work recovery time lazem yod5olo gowa a2sa downtime. Ay target beyeksar el qa3da di byetrfed."); await shot("rto", "#editor"); await js(`${el("editor")}.close()`);
  await js(`[...document.querySelectorAll("#page tr, #page section")].find(x=>x.textContent.includes("Reconciliation database")).scrollIntoView({block:"center"})`); await say("El data loss byetqaas lewa7do. El reconciliation database raga3 fe el wa2t, bas haykhsar data keteer awy.");
  await go("contracts", "section"); await js(`document.querySelectorAll("#page details").forEach(d=>d.open=true)`); await js(`[...document.querySelectorAll("#page section")].find(x=>[...x.querySelectorAll(".badge")].some(b=>/^\\d+ remarks$/.test(b.textContent))).scrollIntoView({block:"start"})`); await say("El contract check beye2tebes el wo3ood el ghamda w elly maynfa3sh tetnaffez men el supplier, w beye2tare7 teTlob eh.");

  send("fix"); await go("reviews", "section"); await press("Write review"); await set("w-cause", "The portal trusted the grant alone"); await set("w-lessons", "Blue was fast. The ownership check was missing"); await js(`document.querySelectorAll("#editor input[type=checkbox]").forEach(c=>{if(!c.checked)c.click()})`); await say("Ba3d el incident el platform beyektob review men el measured times. W fi person beyedeef el root cause w el lessons."); await save(); await done("waits for the CISO");
  await swap(ciso); await go("reviews", "section"); await press("Approve"); await set("why", "Clear and complete"); await save(); await done("was approved"); await js("scrollTo(0,0)"); await say("El CISO beye3tamedha."); await shot("review", "#page section");
  await swap(analyst); await js(`location.hash="policies/access"`); await has("Asked for by after-action reviews"); await js(`[...document.querySelectorAll("#page h3")].find(x=>x.textContent.startsWith("2.")).scrollIntoView({block:"start"})`); await say("El nasee7a bta3etha bterou7 le el access policy: executive policy, control standard w procedure step-by-step, kol wa7ed marbot b el legal sources bta3to."); await shot("policy", "document.evaluate(\"//section[h3[starts-with(., '2. Control')]]\", document, null, 9).singleNodeValue");
  await go("models", "section"); await say("El register beta3 el AI models beyeghatty Red, Blue w bta3na e7na. Elly ma7adsh 2alhoolna, zay kol 7aga 3an el model bta3 Red, byetwarry enno not known.");

  await swap(admin); await go("activity"); await has("intact").catch(() => null); await say("Kol step mawgood fe el activity log. Kol entry beye2fel elly ablo, 3ashan ay taghyeer ba3deen yebaan."); equal(await js(`fetch("/api/v1/activity",{headers:{Authorization:"Bearer "+${q(admin)}}}).then(r=>r.json()).then(r=>r.intact)`), true, "the log is intact");
  await say("El platform beyeshtaghal lewa7do el naharda. Rabt el Red w Blue el 7a2ee2yeen da el step el gay."); equal(errors.length, 0, `errors on the page ${errors}`);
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
