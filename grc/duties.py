"""Works out what a requirement asks for, and compares two requirements by that, not by how alike the words are.

A requirement becomes: its duties (what must be done), its scope (to whom or what) and its limits (how fast, how long, how
often). Every part keeps the exact words it came from, so a person can check it. The word lists below are the whole method;
nothing is learned or hidden. The result is a proposal: only a person can confirm it.
"""
import re

# duty: (what it means, the words that show it). Order matters only for display.
DUTIES = {
    "identify_users": ("identify and authenticate users", r"authenticat\w+(?! records)|uniquely identif\w+|unique (?:user )?id\w*|verify the identity|secure sign-in|(?:confirm|verif|establish|prove|check)\w*\b[^.;]{0,60}\bidentit(?:y|ies)|proves? who they are|user credentials|(?:individual|unique|separate|own) (?:user )?(?:account|login|credentials)"),
    "mfa": ("use multi-factor sign-in", r"(?:multi|two)-?\s?factor|second factor|at least two (?:independent )?(?:proofs|factors)|two-step (?:verification|authentication|sign-in)|one-time (?:code|password)"),
    "limit_access": ("limit access to those who need it", r"least privilege|need[- ]to[- ]know|\b(?:limit|restrict|control|enforce|authori[sz])\w*\b[^.;]{0,50}\baccess\b(?! control polic)|access\b[^.;]{0,50}\b(?:limited|restricted|only (?:to|by|for))\b|only [^.;]{0,40}\bmay (?:access|see|read)\b|\b(?:seen|viewed|accessed|opened|used|read)\b {0,1}(?:only )?by (?:only )?(?:those|employees|staff|persons|people|authori[sz]ed)|only (?:to )?(?:authori[sz]ed|approved) (?:users|persons|people|staff|personnel|individuals|employees)|access (?:controls?|rights|privileges|permissions)\b(?! polic)|(?:whose|as their) (?:job|work|role|duties) requires?|(?:prevent|block|deny)\w*\b[^.;]{0,30}\bunauthori[sz]ed access"),
    "log_events": ("record events in logs", r"event logging|event logs?|logs? (?:must |shall )?record|audit records (?:shall |for [^.;]{0,60} shall |must )?(?:contain|establish)|\brecord(?:ing)?\b(?! of)[^.;]{0,40}\b(?:events|access|activit)\w*|\blog(?:ging)?\b(?! tools)[^.;]{0,30}\b(?:events|access|activit)\w*|logs that record|audit trails?|(?:activit\w+|actions|events|access)\b[^.;]{0,60}\b(?:written|recorded|logged|captured|entered)\b|(?:journal|log)\w* of (?:all |every |user |the )?(?:activit|access|event|action)\w*|record and examine activity"),
    "review_logs": ("review the logs", r"(?:review|analy[sz]e|inspect)\w*\b[^.;]{0,40}\b(?:logs?|audit records?)\b|\blogs?\b[^.;]{0,130}\b(?:reviewed|analysed|analyzed|inspected)\b|(?:monitor|examine|check)\w*\b[^.;]{0,30}\b(?:logs?|activity|audit trails?)\b"),
    "protect_logs": ("protect the logs from change", r"protect\w* (?:audit|log)\w*|logs?\b[^.;]{0,130}\bprotected\b|tamper-?\s?(?:proof|evident|resistant)|(?:logs?|journals?|audit trails?|records)\b[^.;]{0,60}\b(?:cannot|must not|shall not|may not) be (?:changed|altered|modified|edited)"),
    "keep": ("keep records for a set time", r"(?<!not be )(?<!is )\bretain(?:ed)?\b(?! for a lawful)|\b(?:keep|kept|preserve[ds]?|store[ds]?)\b[^.;]{0,90}\b(?:for (?:at least|a period|no less|not less|a minimum|no more|\w+ (?:days|months|years))|(?:days|months|years)\b)|\b(?:held|maintain(?:ed)?|archiv\w+|remain available|retention period of)\b[^.;]{0,60}\b(?:days|months|years)\b"),
    "limit_keeping": ("keep data no longer than needed", r"no longer than (?:is )?necessary|kept to a minimum|past its retention period|(?:not|never) (?:be )?(?:kept|held|stored|retained)\b[^.;]{0,30}\b(?:longer|beyond|after)\b|no longer (?:needed|required)\b|data retention policy"),
    "erase": ("erase data", r"\b(?:eras\w+|delet\w+|destroy\w*|sanitiz\w+|sanitis\w+)\b|\b(?:remov|purg|wip)\w*\b[^.;]{0,50}\b(?:data|information|records)\b|dispos(?:e|al)\b[^.;]{0,50}\b(?:data|information|media|records)\b|\banonymi[sz]\w+"),
    "tell_authority": ("report a breach or incident to the authority", None),
    "tell_people": ("tell the affected people about a breach", None),
    "tell_other": ("notify someone of something other than a breach", None),
    "encrypt": ("encrypt data", r"encrypt\w*|cryptograph\w*|pseudonymi[sz]\w*|made unreadable|cipher\w*|\bunreadable\b|\bhash(?:ed|ing)\b"),
    "protect_general": ("protect confidentiality, integrity or availability", r"protect\w*\b[^.;]{0,40}\b(?:confidentiality|integrity|availability)|confidentiality, integrity|appropriate security|prevent hacking|(?:safeguard|secur|protect)\w*\b[^.;]{0,60}\b(?:against|from)\b[^.;]{0,60}\b(?:unauthori[sz]ed|loss|theft|threats|alteration|misuse)\b|(?:information|data) security program(?:me)?|security (?:and confidentiality|measures)"),
    "backup": ("make backup copies", r"(?:conduct|make|take|keep|create|maintain)\w*\b[^.;]{0,20}\bback-?\s?ups?\b|back-?up copies|(?:exact |spare |second )cop(?:y|ies) of|data backup|\bback up\b|\bbacked up\b"),
    "restore": ("restore service after a disruption", r"\brestor\w+|recovery and reconstitution|resume (?:service|operations)|back in (?:service|operation)|\b(?:recover|resum)\w*\b[^.;]{0,50}\b(?:services?|operations?|systems?|data|payments?)\b|(?:disaster|business) (?:recovery|continuity|resumption)"),
    "test_recovery": ("test the recovery plan or backups", r"test\w*\b[^.;]{0,50}\b(?:contingency|continuity|recovery|back-?ups?|readiness)\b|\b(?:backup|continuity|recovery|readiness|software and systems)\b[^.;]{0,60}\btested\b|(?:rehears|exercis|practi[sc]|drill|try out)\w*\b[^.;]{0,60}\b(?:recovery|continuity|contingency|back-?ups?)\b"),
    "test_security": ("test that security works", r"penetration test\w*|security testing|test\w*\b[^.;]{0,60}\bsecurity\b(?! incident)|testing, assessing and evaluating|simulated attacks?|\bpen(?:etration)?[- ]?tests?\b|red team\w*|test\w*\b[^.;]{0,60}\b(?:safeguards|defen[cs]es|controls)\b"),
    "scan": ("look for technical weaknesses", r"vulnerabilit\w+ (?:monitoring|scan\w*)|scan\w*\b[^.;]{0,20}\bvulnerabilit\w+|technical vulnerabilities must be identified|vulnerability assessments?|(?:look|check|search)\w* for\b[^.;]{0,30}\b(?:weakness|vulnerabilit|flaw)\w*"),
    "patch": ("fix known weaknesses", r"\bpatch\w*|flaw remediation|correct system flaws|remediate\b[^.;]{0,30}\bvulnerabilit\w+|suitable fixes|security updates?|software and firmware updates|(?:security|critical) (?:fix(?:es)?|updates?)|(?:fix|repair|correct|remed)\w*\b[^.;]{0,30}\b(?:weakness|flaw|vulnerabilit|security hole)\w*"),
    "assess_risk": ("assess the risks", r"(?:conduct|carry out|perform|make)\w*\b[^.;]{0,20}\brisk assessments?\b|assess\w*\b[^.;]{0,20}\brisks?\b|threat sources|predisposing conditions|risk assessment results|risk (?:assessment|analysis|evaluation)|(?:identif|evaluat|analy[sz])\w*\b[^.;]{0,50}\brisks?\b"),
    "watch_risk": ("keep watching the risks", r"ongoing monitoring of the risk|threat intelligence|information about security threats"),
    "assess_impact": ("assess the impact on people", r"(?:assess\w*|evaluat\w*)\b[^.;]{0,30}\b(?:impact|effects?)\b[^.;]{0,100}\b(?:people|society|personal data|persons|customers|individuals)\b|impact assessments?"),
    "train": ("train staff", r"\btraining\b[^.;]{0,60}\b(?:staff|employees|users|personnel|job)\b|\b(?:staff|employees|personnel)\b[^.;]{0,60}\b(?:training|trained|taught)\b|(?:awareness|security|privacy)[^.;]{0,20}\b(?:training|course|lesson|instruction|education)\b|\b(?:train|teach|educat)\w*\b[^.;]{0,30}\b(?:staff|employees|users|personnel|workforce)\b"),
    "handle_incidents": ("be ready to handle incidents", r"incident (?:handling|response)|handling security incidents|respond to (?:security )?incidents|incident (?:management|plan)|(?:respond|react)\w* to\b[^.;]{0,40}\b(?:incidents?|security events?|attacks?|breach\w*)|security event\b[^.;]{0,30}\bplan"),
    "suppliers": ("control suppliers", r"(?:providers|provider|supplier\w*|service providers|third part\w+|outsourc\w+)\b[^.;]{0,80}\b(?:comply|contract\w*|agreement\w*|managed|guarantee\w*|requirements|clearly)\b|(?:agreements?|contracts?|guarantees|risks|shared)\b[^.;]{0,60}\b(?:providers?|suppliers?'?)\b|only processors|(?:oversee|assess|check|vet|monitor)\w*\b[^.;]{0,30}\b(?:service providers?|suppliers?|vendors?|contractors?|business associates?)|(?:vendors?|contractors?|business associates?)\b[^.;]{0,80}\b(?:contract\w*|agreement\w*|assurances?|safeguard\w*)\b"),
    "minimise": ("collect and use only the data that is needed", r"limited to what is necessary|only (?:the )?(?:personal )?data (?:which|that) (?:are|is) (?:necessary|needed)|data minimi[sz]ation|no more (?:personal )?data than|minimum necessary|only (?:collect|ask for)\b[^.;]{0,40}\b(?:need|necessary)\w*|only what (?:is|they|it) needs?"),
    "purpose": ("have a clear purpose for the data", r"specific(?:, [a-z]+)? purposes?\b(?! of the processing)|clear purpose"),
    "consent": ("have consent", r"\bconsent\b|\bpermission of the (?:person|individual|customer|data subject)|(?:has|have) agreed to the (?:use|processing)"),
    "correct": ("correct wrong data", r"right to correct|\brectif\w+|correct (?:wrong|inaccurate) (?:personal )?data|(?:correct|fix|amend|update)\w*\b[^.;]{0,30}\b(?:wrong|inaccura\w+|incorrect|incomplete)\b[^.;]{0,20}\b(?:data|information|details|records)?"),
    "portability": ("give people their data to take elsewhere", r"machine-readable|transmit those data|portab\w+|(?:copy|export) of (?:their|his|her|the) (?:own )?(?:personal )?data\b[^.;]{0,60}\b(?:another|other|move|format)"),
    "keep_local": ("keep data inside the country", r"(?:not|never|nor)\b[^.;]{0,60}\b(?:transfer\w*|stor\w+|shar\w+|leave)\b[^.;]{0,60}\b(?:abroad|outside|foreign)|remain\w*\b[^.;]{0,30}\b(?:in|inside|within)\b[^.;]{0,20}\b(?:country|egypt|territory|republic)|restrict the location|(?:not|never)\b[^.;]{0,60}\bsent (?:to|out)\b[^.;]{0,30}\b(?:countr(?:y|ies)|abroad)|(?:stay|kept|held|hosted|stored|located|processed) (?:only )?(?:in|inside|within) (?:the )?(?:country|egypt|national|territory)"),
    "transfer_rules": ("send data abroad only under conditions", r"transfer\w*\b[^.;]{0,140}\b(?:third country|abroad|other countries|outside)\b"),
    "copy_abroad": ("keep a copy in another country", r"(?:copy|copies|replica\w*|backup)\b[^.;]{0,80}\b(?:in another country|outside the country|abroad|in a different country)"),
    "officer": ("appoint a data protection officer", r"data protection officer"),
    "processing_records": ("keep a record of how personal data is used", r"record of processing|record of (?:the|all) personal data|register of (?:personal data|processing)"),
    "human_control": ("keep a person in control of automated decisions", r"human (?:oversight|review|intervention)|solely on automated|reviewed by a (?:person|human)|a person (?:must|shall) (?:review|approve|confirm)|(?:human|person|employee)\b[^.;]{0,30}\b(?:look at|review|check|reconsider|decide)\w*\b[^.;]{0,30}\bdecisions?|(?:software|algorithm|computer|system) alone"),
    "ai_register": ("keep a register of AI systems", r"(?:record|register|inventory|list) of (?:its |all |the )?(?:AI|artificial intelligence|automated)\b"),
    "test_ai": ("test and watch AI systems", r"AI systems must be tested|(?:test\w*|validat\w*)\b[^.;]{0,50}\b(?:model|AI system|algorithm)s?\b|(?:models?|AI systems?)\b[^.;]{0,50}\b(?:tested|validated)\b|bias test\w*|test\w*\b[^.;]{0,30}\bfor (?:bias|accuracy)"),
    "ai_data": ("control the data used for AI", r"data used (?:for|to train) (?:AI|the model|artificial)|training data\b"),
}
PATTERNS = {key: re.compile(pattern, re.I) for key, (_, pattern) in DUTIES.items() if pattern}
LABEL = {key: label for key, (label, _) in DUTIES.items()}

SCOPES = {
    "sensitive": ("sensitive personal data", r"sensitive personal|special categories|children"),
    "personal": ("personal data", r"personal data|personally identifiable|data subjects?|personal information|(?:customer|patient|seller)s?.? (?:data|information)|protected health information|bank details|identif(?:y|ies) (?:a|the) (?:person|customer)"),
    "card": ("payment card data", r"card(?:holder)? (?:data|numbers?)"),
    "logs": ("logs", r"audit (?:records?|logs?|trails?|information|log\b)|event logs?|security logs?|\blogs\b"),
    "backups": ("backups", r"back-?ups?\b"),
    "privileged": ("privileged accounts", r"privileged|administrat(?:or|ive)"),
    "outsiders": ("people outside the organisation", r"non-organizational users|merchants?\b|customers?\b"),
    "staff": ("staff", r"(?<!non-)organizational users|employees?\b|\bstaff\b|personnel|workforce"),
    "ai": ("AI systems", r"\bAI\b|artificial intelligence|automated (?:decision|processing)|\bmodels?\b"),
    "suppliers": ("suppliers", r"suppliers?\b|service providers?\b|providers of|processors?\b|third part(?:y|ies)|outsourc|vendors?\b|business associates?"),
}
SCOPES = {key: (label, re.compile(pattern, re.I)) for key, (label, pattern) in SCOPES.items()}
# A scope that a duty always implies says nothing about a difference.
IMPLIED = {"log_events": {"logs"}, "review_logs": {"logs"}, "protect_logs": {"logs"}, "backup": {"backups"}, "test_recovery": {"backups"}, "suppliers": {"suppliers", "outsiders"},
           "train": {"staff"}, "ai_register": {"ai"}, "test_ai": {"ai"}, "ai_data": {"ai"}, "human_control": {"ai"}, "tell_people": {"outsiders", "personal"}, "officer": {"personal", "suppliers"},
           "processing_records": {"personal"}, "portability": {"personal", "outsiders"}, "correct": {"personal"}, "consent": {"personal", "outsiders"}, "minimise": {"personal"}, "purpose": {"personal"}}

BREACH = re.compile(r"breach\w*|incidents?|intrusion|infringement|leak\w*|stolen|security events?|notification events?|hack\w*", re.I)
TELL = re.compile(r"\b(?:notif\w+|report(?:s|ed|ing)?|inform(?:s|ed|ing)?|communicate[sd]?|tell|told|alert(?:ed)?|disclose[ds]?|warn(?:ed)?)\b", re.I)
AUTHORITY = re.compile(r"\b(?:supervis\w+(?: authority)?|authorit(?:y|ies)|regulator|center|centre|commission|central bank|agency|supervisor|ministry|superintendent|secretary)\b", re.I)
PEOPLE = re.compile(r"\b(?:data subjects?|affected (?:people|persons|customers|individuals|merchants)|customers?|merchants?|individuals concerned|(?:affected|each|those) (?:individuals?|sellers?|users?|members?|persons?|patients?))\b", re.I)
OBLIGES = re.compile(r"\b(?:shall|must|(?:is|are) (?:required|obliged) to|may not|(?:is|are) prohibited|ha(?:s|ve) the right|only if)\b", re.I)
FORBIDS = re.compile(r"\b(?:shall|must|may|should) not\b|\bprohibited from\b|\bmay never\b", re.I)
EXEMPTS = re.compile(r"\b(?:unless|except(?:ion)?s?|shall not apply|does not apply|without prejudice|where (?:the|another) law (?:requires|allows))\b", re.I)

WORDS = {w: n for n, w in enumerate("one two three four five six seven eight nine ten eleven twelve".split(), 1)} | {"fourteen": 14, "thirty": 30, "sixty": 60, "ninety": 90}
HOURS = {"hour": 1, "day": 24, "week": 168, "month": 730, "year": 8760}
AMOUNT = rf"(?P<n>\d+|{'|'.join(WORDS)})\s*(?:\(\d+\)\s*)?(?:\w+\s)?(?P<unit>hour|day|week|month|year)s?"
LONG = re.compile(rf"(?:no less than|not less than|at least|minimum of|no fewer than)\s+(?:a period of )?{AMOUNT}", re.I)
SHORT = re.compile(rf"(?:within|no(?:t)? (?:later|more|longer) than|not exceeding|up to|maximum of)\s+{AMOUNT}", re.I)
PLAIN = re.compile(rf"\bfor (?:a period of )?{AMOUNT}", re.I)
OFTEN = re.compile(rf"\bevery\s+(?:{AMOUNT}|(?P<one>hour|day|week|month|quarter|year)\b)|\b(?P<word>daily|weekly|monthly|quarterly|annually|yearly)\b|\b(?:once|twice)? ?(?:a|per|each) (?P<per>day|week|month|quarter|year)\b", re.I)
AT_ONCE = re.compile(r"without undue delay|immediately|promptly|without delay", re.I)
RATE = {"daily": 24, "weekly": 168, "monthly": 730, "quarterly": 2190, "annually": 8760, "yearly": 8760, "quarter": 2190} | HOURS


def plain(text):
    """The same text, equally long, with the punctuation inside [Assignment: ...] blanks removed so that they do not cut a sentence."""
    return re.sub(r"\[(?:Assignment|Selection)[^\]]*\]", lambda m: re.sub(r"[.;:]", ",", m[0]), text)


def sentences(text):
    """(start, end) of each sentence or list item."""
    start, spans = 0, []
    for m in re.finditer(r"(?<=[a-z)\]’\d]{2}[.;:])\s+", text):
        spans.append((start, m.start()))
        start = m.end()
    return [s for s in spans + [(start, len(text))] if s[1] > s[0]]


def limits(sentence):
    """What a sentence says about time: at least so long, within so long, or every so often."""
    found, taken = [], []

    def add(kind, hours, m):
        if not any(m.start() < e and s < m.end() for s, e in taken):
            taken.append(m.span())
            found.append({"kind": kind, "hours": hours, "words": m[0].strip(), "at": m.start()})

    def amount(m):
        return (int(m["n"]) if m["n"].isdigit() else WORDS[m["n"].lower()]) * HOURS[m["unit"].lower()]
    for m in OFTEN.finditer(sentence):
        add("every", amount(m) if m["n"] else RATE[(m["one"] or m["word"] or m["per"]).lower()], m)
    for pattern, kind in ((LONG, "at_least"), (SHORT, "within"), (PLAIN, "at_least")):
        for m in pattern.finditer(sentence):
            add(kind, amount(m), m)
    for m in AT_ONCE.finditer(sentence):
        add("within", 0, m)
    return found


def quote(sentence, start, end, longest=230):
    """The exact words around a match, cut at word ends."""
    if len(sentence) <= longest:
        return sentence
    a = max(0, min(start - 70, len(sentence) - longest))
    b = min(len(sentence), a + longest)
    if a:
        a = sentence.index(" ", a) + 1
    if b < len(sentence):
        b = sentence.rindex(" ", a, b)
    return sentence[a:b]


def content(text):
    """The words that carry meaning, without endings."""
    words = {re.sub(r"(?:ation|ing|ed|es|s|e)$", "", w) for w in re.findall(r"[a-z]{4,}", text.lower())}
    return words - set("shall must that this with from their they have been into such which when where each every other than them organization organisation".split())


def understand(text):
    duties, original, text = {}, text, plain(text)

    def add(key, sentence, start, end, negated=False):
        hits.append((key, start))
        if key not in duties:
            exact = original[a:b]       # a, b: the sentence being read below
            duties[key] = {"quote": quote(exact, start, end), "forbidden": negated, "limits": []}
    for a, b in sentences(text):
        s, hits = text[a:b], []
        no = FORBIDS.search(s)
        for key, pattern in PATTERNS.items():
            m = pattern.search(s)
            if m and key == "erase" and re.search(r"unauthori[sz]ed[^.;]*$", s[:m.start()], re.I):
                continue        # "protect from unauthorized deletion" is not a duty to delete
            if m:
                # "must not be kept longer than needed" or "must not leave the country" is the duty itself, not its opposite
                add(key, s, *m.span(), bool(no and no.start() < m.start() and key in ("erase", "keep", "copy_abroad", "encrypt")))
        if m := TELL.search(s):
            if BREACH.search(s):
                main = re.split(r"\bafter [^.;]{0,60}\b(?:was|were|is|has been) (?:notified|told|informed)", s)[0]        # "after the Center was notified" is not the duty itself
                told = [k for k, who in (("tell_authority", AUTHORITY), ("tell_people", PEOPLE)) if who.search(main)]
                if told == ["tell_authority", "tell_people"] and re.search(r"breach\w* of (?:customer|merchant)", s, re.I) and not re.search(rf"{TELL.pattern}[^.;]{{0,40}}{PEOPLE.pattern}", s, re.I):
                    told = ["tell_authority"]
                for key in told:
                    no = FORBIDS.search(s)
                    add(key, s, *m.span(), bool(no and no.start() < m.start()))
            elif OBLIGES.search(s) and AUTHORITY.search(s):
                add("tell_other", s, *m.span())
        for x in limits(s):     # a time belongs to the last duty named before it, or to every duty when it comes first
            at = x.pop("at")
            nearest = max((start for _, start in hits if start <= at), default=None)
            for key in {k for k, start in hits if start == nearest or nearest is None}:
                if x not in duties[key]["limits"]:
                    duties[key]["limits"].append(x)
    if "mfa" in duties:
        duties.setdefault("identify_users", duties["mfa"])      # signing in with two factors is also signing in
    if "keep_local" in duties:
        duties.pop("transfer_rules", None)
    scopes = {key for key, (_, pattern) in SCOPES.items() if pattern.search(text)}
    if "sensitive" in scopes:
        scopes.discard("personal")
    ways_out = [quote(original[a:b], *m.span()) for a, b in sentences(text) if (m := EXEMPTS.search(text[a:b]))]
    return {"words": content(text), "duties": duties, "scopes": sorted(scopes), "obliges": bool(OBLIGES.search(text) or duties), "ways_out": ways_out}


def listing(items):
    items = list(items)
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}" if items else "nothing"


def scope_names(keys):
    return listing(SCOPES[k][0] for k in keys) if keys else "everything, with no special scope"


def times(found):
    return listing(dict.fromkeys(f"“{x['words']}”" for x in found)) if found else "no time limit"


def stricter(a, b):
    """Which of two limit lists asks for more: 1 the first, -1 the second, 0 the same or not comparable."""
    for kind, more in (("at_least", 1), ("within", -1), ("every", -1)):
        x, y = [l["hours"] for l in a if l["kind"] == kind], [l["hours"] for l in b if l["kind"] == kind]
        if x and y:
            x, y = (max(x), max(y)) if more == 1 else (min(x), min(y))
            if x != y:
                return more if x > y else -more
    return 0


def compare(new, known, here="This text", there="The other text"):
    """The proposed relation between two understood requirements, with the reasons. None if they share no duty."""
    a, b = new["duties"], known["duties"]
    shared = [k for k in DUTIES if k in a and k in b and a[k]["forbidden"] == b[k]["forbidden"]]
    if not shared:
        return None
    only_a, only_b = [k for k in a if k not in shared], [k for k in b if k not in shared]
    implied = set().union(*(IMPLIED.get(k, set()) for k in shared))
    scope_a, scope_b = [s for s in new["scopes"] if s not in implied], [s for s in known["scopes"] if s not in implied]
    reasons, differs = [f"Both ask the organisation to {listing(LABEL[k] for k in shared)}."], []
    if scope_a != scope_b:
        differs.append(f"The scope differs. {here}: {scope_names(scope_a)}. {there}: {scope_names(scope_b)}.")
    for k in shared:
        x, y = a[k]["limits"], b[k]["limits"]
        if sorted((l["kind"], l["hours"]) for l in x) != sorted((l["kind"], l["hours"]) for l in y):
            who = {1: f" {here} is stricter.", -1: f" {there} is stricter.", 0: ""}[stricter(x, y)]
            differs.append(f"The time to {LABEL[k]} differs. {here}: {times(x)}. {there}: {times(y)}.{who}")
    if only_a:
        differs.append(f"Only {here[0].lower() + here[1:] if here.startswith('This') else here} asks to {listing(LABEL[k] for k in only_a)}.")
    if only_b:
        differs.append(f"Only {there[0].lower() + there[1:] if there.startswith('The') else there} asks to {listing(LABEL[k] for k in only_b)}.")
    if not only_a and not only_b and not differs:
        x, y = new["words"], known["words"]
        if min(len(x & y) / (len(x) or 1), len(x & y) / (len(y) or 1)) < 0.6:
            differs.append("No difference in duty, scope or time was found, but much of the remaining wording differs. Read both before calling them equivalent.")
    relation = "partial" if only_a or only_b else "overlapping" if differs else "equivalent"
    return {"relation": relation, "shared": shared, "reasons": reasons + differs or reasons,
            "quotes": [{"duty": LABEL[k], "here": a[k]["quote"], "there": b[k]["quote"]} for k in shared],
            "closeness": round(len(shared) / len({*a, *b}) + (0.2 if scope_a == scope_b else 0.1 if {*scope_a} & {*scope_b} else 0), 3)}


def conflict(a, b, here, there):
    """A case in which meeting one requirement breaks the other, worked out step by step, or None. Try both orders."""
    x, y = a["duties"], b["duties"]

    def result(kind, certain, case, one, two):
        return {"kind": kind, "certain": certain, "case": case, "here": x[one]["quote"], "there": y[two]["quote"]}
    keep = x.get("keep")
    if keep and not keep["forbidden"]:
        least = max((l["hours"] for l in keep["limits"] if l["kind"] == "at_least"), default=None)
        if least and "erase" in y and not y["erase"]["forbidden"] and {"personal", "sensitive"} & {*b["scopes"]}:
            most = min((l["hours"] for l in y["erase"]["limits"] if l["kind"] == "within"), default=None)
            named = {"personal", "sensitive"} & {*a["scopes"]} or "outsiders" in a["scopes"]
            if most is None or most < least:
                stated = f"within the time it gives ({times([l for l in y['erase']['limits'] if l['kind'] == 'within'])})" if most is not None else "without naming a time limit"
                who = "The records to be kept identify people." if named else "This assumes the records to be kept identify people, which the text does not say."
                return result("Keep or erase", bool(named and most is not None),
                              f"{who} A person asks for erasure soon after a record is made. {there} asks for their data to be erased {stated}. {here} asks for the record to be kept ({times([l for l in keep['limits'] if l['kind'] == 'at_least'])}). For that record both cannot be met.", "keep", "erase")
        if least and "keep" in y:
            most = min((l["hours"] for l in y["keep"]["limits"] if l["kind"] == "within"), default=None)
            if most is not None and most < least and ({*a["scopes"]} & {*b["scopes"]}):
                return result("Two keeping times", True, f"{here} asks to keep records longer than {there} allows.", "keep", "keep")
    if "keep_local" in x and "copy_abroad" in y and not y["copy_abroad"]["forbidden"]:
        return result("Stay in the country or copy abroad", True, f"{here} asks for the data to stay in the country. {there} asks for a copy in another country. If both cover the same data, both cannot be met.", "keep_local", "copy_abroad")
    if "keep_local" in x and "portability" in y:
        return result("Stay in the country or move on request", False, f"A person asks for their data to be sent to a provider in another country. {there} gives them that right. {here} asks for the data to stay in the country, or for a licence first.", "keep_local", "portability")
    for k in x:
        if k in y and x[k]["forbidden"] and not y[k]["forbidden"]:
            return result("Forbidden or required", True, f"{here} forbids what {there} requires: to {LABEL[k]}.", k, k)
    return None


def gap(need, controls):
    """What a requirement asks that our controls do not say they do. `controls` is a list of (id, understood, name)."""
    rows = []
    for key, duty in need["duties"].items():
        if duty["forbidden"]:
            continue
        having = [(i, u, name) for i, u, name in controls if key in u["duties"] and not u["duties"][key]["forbidden"]]
        if not having:
            rows.append({"duty": LABEL[key], "state": "missing", "controls": [], "why": "No control says it does this."})
            continue
        implied, best = IMPLIED.get(key, set()), None
        for i, u, name in having:
            wanted, offered, problems = {*need["scopes"]} - implied, {*u["scopes"]} - implied, []
            if offered and not offered >= wanted | (offered if not wanted else set()) or offered and not wanted:
                problems.append(f"it covers only {scope_names(sorted(offered))}")
            here, there = duty["limits"], u["duties"][key]["limits"]
            if here and not there:
                problems.append(f"it states no time, but {times(here)} is required")
            elif stricter(here, there) == 1:
                problems.append(f"it says {times(there)}, but {times(here)} is required")
            if best is None or len(problems) < len(best[1]):
                best = (i, problems, name)
        rows.append({"duty": LABEL[key], "state": "partial" if best[1] else "covered", "controls": [i for i, *_ in having],
                     "why": f"{best[2]} ({best[0]}) comes closest, but {listing(best[1])}." if best[1] else f"{best[2]} ({best[0]}) says it does this."})
    return rows
