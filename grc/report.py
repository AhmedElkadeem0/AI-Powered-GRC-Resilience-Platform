"""The mapping report as one HTML file that opens anywhere, prints well and loads nothing from outside."""
from html import escape as e

from .team import now

RELATION = {"equivalent": "Equivalent", "overlapping": "Overlapping", "partial": "Partially overlapping", "unrelated": "Not related"}
KIND = {"official": "official text", "summary": "own summary, not official text", "uploaded": "uploaded file"}
COVER = {"covered": "Claimed", "partial": "Partly claimed", "missing": "Missing"}
FOUND = {"both": " [both readers]", "rules": " [rules only, check]", "ai": " [Qwen only, check]"}
BLUE = {"unknown": "not known", "exposure_observed": "still exposed", "containment_observed": "containment confirmed", "remediation_observed": "fix confirmed"}
PAPER = {"NOT_WRITTEN": "not written yet", "WAITING": "waits for approval", "VALID": "approved", "OUTDATED": "outdated", "REVIEW_DUE": "review is due"}
CONFLICT = {"real": "A real conflict", "not_real": "Not a conflict"}
STYLE = """body{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:32px auto;padding:0 20px;color:#18212a}h1{font-size:24px}h2{font-size:18px;margin-top:32px;border-top:1px solid #ccd3da;padding-top:16px}
h3{font-size:15px;margin-bottom:4px}blockquote{margin:6px 0;padding:4px 12px;border-left:3px solid #8a97a3}table{border-collapse:collapse;width:100%}td,th{text-align:left;vertical-align:top;border-bottom:1px solid #ccd3da;padding:6px 10px 6px 0}
.link{margin:12px 0 12px 16px;break-inside:avoid}small,.soft{color:#53616e}.open{color:#7d5200;font-weight:600}.alert{color:#a8201a;font-weight:600}*{overflow-wrap:anywhere}"""


def cite(c):
    pages = c["pages"]
    page = f", page {pages[0]}" if len(pages) == 1 else f", pages {pages[0]} to {pages[-1]}" if pages else ""
    return e(f"{c['document']} {c['number']}{page}" + (f" ({KIND[c['document_kind']]})" if c["document_kind"] == "summary" else ""))


def decided(x, names, waiting):
    d = x["decision"]
    if not d:
        return f'<span class="open">{waiting}</span>'
    return f"<strong>{names[d['decided']]}</strong>, decided by {e(d['who'])} on {e(d['at'][:10])}: {e(d['reason'])}" + (" <span class=open>The proposal has changed since this decision.</span>" if d["proposal_changed"] else "")


def link(x):
    p = x["proposal"]
    out = [f"<div class=link><h3>{RELATION[p['relation']] if p else 'Added by a person'}: {cite(x['to'])}</h3>", f"<blockquote>{e(x['to']['text'][:700])}</blockquote>"]
    if p:
        out.append("<ul>" + "".join(f"<li>{e(r)}</li>" for r in p["reasons"]) + "</ul>")
    return "".join(out) + f"<p>{decided(x, RELATION, "Proposed" + {"both": " on duties that both readers found", "one": " on a duty that only one reader found"}.get((p or {}).get("support"), " by rules") + ". No person has reviewed it.")}</p></div>"


def clash(c, x):
    p = x["proposal"]
    body = f"<p>{e(p['case'])}</p><p>{'The texts state this directly.' if p['certain'] else 'This depends on an assumption stated above.'}</p>" if p else "<p>The rules no longer find this conflict.</p>"
    exits = "".join(f"<li>{e(w['where'])}: “{e(w['words'])}”</li>" for w in x["ways_out"])
    return (f"<div class=link><h3 class=alert>Possible conflict{': ' + e(p['kind']) if p else ''}</h3>{body}<table><tr><th>{cite(c)}</th><th>{cite(x['to'])}</th></tr><tr><td>{e(c['text'][:900])}</td><td>{e(x['to']['text'][:900])}</td></tr></table>"
            + (f"<p>Exceptions to check:</p><ul>{exits}</ul>" if exits else "<p>No exception was found in either text.</p>") + f"<p>{decided(x, CONFLICT, 'Waiting for a decision by a person.')}</p></div>")


def requirement(c):
    out = [f"<h2>{cite(c)}{': ' + e(c['title']) if c['title'] else ''}</h2><blockquote>{e(c['text'])}</blockquote>"]
    if c["state"] == "not_understood":
        out.append("<p class=open>This states an obligation that the rules do not recognise. A person must read it.</p>")
    elif c["state"] == "no_duty":
        out.append("<p>No duty found.</p>")
    else:
        who = f"corrected by {e(c['read_by']['who'])}" if c["read_by"] else "read by rules"
        out.append(f"<p>Duties ({who}): {e('; '.join(d['label'] + (' (forbidden)' if d['forbidden'] else '') + FOUND.get(d['by'], '') for d in c['duties']))}.</p>")
    out += [clash(c, x) for x in c["conflicts"]] + [link(x) for x in c["links"]]
    if c["specific"]:
        out.append("<p><strong>Framework-specific:</strong> no other loaded document has a matching requirement.</p>")
    if c["gaps"]:
        out.append("<h3>Our controls</h3><table><tr><th>Duty</th><th>State</th><th>Why</th></tr>" + "".join(f"<tr><td>{e(g['duty'])}</td><td>{COVER[g['state']]}</td><td>{e(g['why'])}</td></tr>" for g in c["gaps"]) + "</table>")
    papers = e("; ".join(f"{p['name']} ({PAPER[p['state']]})" for p in c["trace"]["policies"]) or "none")
    for x in c["trace"]["controls"]:
        proof = "; ".join(f"contradicted by verified finding {e(b['finding_id'])} ({e(b['cwe_id'])} on {e(b['asset'])}), Blue: {e(', '.join(BLUE.get(i['residual'], i['residual']) for i in b['blue']) or 'no incident')}" for b in x["broken_by"]) or "no evidence that it works"
        risks = "; ".join(f"{e(k)}: {e(v)}" for k, v in x["risk_names"].items()) or "no risk linked"
        out.append(f"<p>{e(x['id'])} {e(x['name'])} → policy, standard and procedure: {papers} → evidence: <span class={'alert' if x['broken_by'] else 'soft'}>{proof}</span> → risk: {risks}</p>")
    return "".join(out)


def build(d, who):
    t = d["totals"]
    rows = [("Parts read", t["parts"]), ("Parts with a recognised duty", t["with_duties"]), ("Obligations the rules do not recognise", t["not_understood"]), ("Links to other documents", t["links"]), ("Links reviewed by a person", t["reviewed"]),
            ("Framework-specific requirements", t["specific"]), ("Possible conflicts", t["conflicts"]), ("Conflicts waiting for a decision", t["conflicts_open"]),
            ("Duties claimed / partly claimed / missing in our controls", f"{t['gaps']['covered']} / {t['gaps']['partial']} / {t['gaps']['missing']}"), ("Requirements whose control a verified finding contradicts", t["broken"])]
    return (f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width'><title>Mapping report: {e(d['name'])}</title><style>{STYLE}</style></head><body>"
            f"<h1>Mapping report: {e(d['name'])}</h1><p>{e(d['document_id'])}, {KIND[d['kind']]}. {e(d['edition'])}. {e(d['note'])}</p>" + (f"<p>SHA-256 of the file: <small>{e(d['file_hash'])}</small></p>" if d["file_hash"] else "")
            + f"<p>Made {e(now())} by {e(who)}. All company data is invented.</p><p><strong>How to read this.</strong> Links, gaps and conflicts are proposed by fixed rules that recognise duties by their wording. The rules miss some duties and propose some wrong ones. {'The hosted model ' + e(d['second_reader']['model'] or 'Qwen') + ' also read ' + str(d['second_reader']['read']) + ' of ' + str(d['second_reader']['parts']) + ' parts. ' if d['second_reader']['read'] else ''}Only what a named person decided counts. “Claimed” means that a control says it does this, not that it was proven. This is not legal advice.</p>"
            + "<table>" + "".join(f"<tr><th>{k}</th><td>{v}</td></tr>" for k, v in rows) + "</table>" + "".join(map(requirement, d["clauses"])) + "</body></html>")
