# Design decisions

**Simple parts.** One FastAPI service, one SQLite file, and a screen of three plain files, like Blue. The proposal named PostgreSQL, ChromaDB and Streamlit. One small synthetic company does not need a database server, and fewer parts are easier to run and defend. The report must state this change.

**Team code is copied, not edited.** The files in `team/` carry checksums, and their own tests run in `check.sh`. Only `grc/team.py` imports them. The rules for accepting findings and incidents are therefore exactly the ones the team tested, and later team versions can be compared.

**Standalone and integrated.** In standalone mode, sample evidence vouches for sample messages. In integrated mode it is switched off, so it can never support a real report. The samples travel through the same HTTP endpoints that Red and Blue will use.

**Evidence needs two people.** A claim by Red or Blue rests on evidence records, by the team's unchanged rules. An analyst enters a record and a CISO confirms it. Records are never edited. A wrong one is withdrawn, but messages accepted earlier stay. For an independent check of a finding, the platform computes the fingerprints itself and refuses a record that could not support the message. Records entered in standalone mode never count in integrated mode.

**Blue is translated, not trusted.** Blue's own record has no version number, no proof, and mostly simulated actions. The translator adds what follows from the record and lists the rest as claims without proof. It never turns an open claim into another statement. The result passes the team's receiver unchanged, and Blue's message is kept as it came. An incident outside any exercise gets a run ID made from its own ID, because the format demands one; the screen says "None named". Findings are linked by Blue's own rule: same exercise and same asset.

**Blue's token is part of its address.** Blue sends no login header, but its web library turns a name and password in the address into one. So Blue needs a setting and no new code. The address then holds a secret, and an error message at Blue's start can show it.

**Backups.** The copy is made with SQLite's own backup, so the platform can keep running, and it is checked before it counts: complete, ours, and with an intact log. A restore first saves what it replaces, then swaps the content in one step. Logins stay as they are today, because an old copy would let stopped people in again.

**Logins end after 90 days.** Older logins got 90 days from the update. Refused attempts are counted per hour, and only the first of each kind reaches the log, so nobody can fill it. What was tried is never stored.

**Controls against a technique.** The links between ATT&CK techniques and NIST controls come from MITRE's [Mappings Explorer](https://github.com/center-for-threat-informed-defense/mappings-explorer) (© 2024 MITRE, Apache-2.0), reduced to numbers and names. They show what helps in general. The platform never concludes from them that a control failed.

**An outside check of our links.** `grc/evaluate_against.py` compares our links with those of CISO Assistant at commit `d7aaaf1840a790ff628b23633b6c5740229d412e`. Its files are under AGPL-3.0, so they are not copied into this project. Download the three files named in the script from `backend/library/libraries/` to a folder elsewhere and run `python3 -m grc.evaluate_against FOLDER`.

**Logins.** People sign in with a username and password; scripts use a token. The name in the log comes from the login, never from the request. A password is stored as a salted scrypt hash, which is slow on purpose because people choose guessable ones. A correct one opens a session for 12 hours, kept in memory. Five wrong tries block that name for a minute, so somebody could keep a person out by guessing on purpose; the short wait limits this. For a token a fast fingerprint is enough, because it is 32 random bytes. Names are never reused, so an old entry cannot point to a new person. Red and Blue have service tokens that work only on their own endpoint and open no screen.

**Roles list only rights that exist.** Later steps add rights, such as signing a risk acceptance, together with the feature.

**Mapping by duty, not by similar words.** Each requirement is reduced to duties, scope and times, and two requirements are compared on those. Word patterns recognise the duties, so every proposal can be explained and repeated, but unfamiliar wording is missed. The SRS forbids relying only on similarity or keyword overlap. That is why every link shows the compared parts and exact quotes, and counts only after a person decides.

**Two readers instead of one.** Word rules and a language model make different mistakes. A duty both find is shown as strong, and a duty only one finds as something to check. A relation rests on the duties both found, when there are any. The model only names duties from a fixed list. Code refuses any other label and any quote that is not in the text, and computes the relations, gaps and conflicts itself. A person's reading replaces both.

**Nothing leaves this computer by itself.** The second reader is off by default. When it is on, an analyst must ask for each document, sees where the text goes, and is named in the log. Each part is sent once. If the model fails, the rules still work alone.

**Proposals are computed, decisions are stored.** A proposal is worked out again on each view. A decision keeps the proposal the person saw, their reason and their name, and is never overwritten. If the proposal later changes, the screen says so.

**Conflicts go to the CISO.** The platform describes one case in which both rules cannot be met, shows both citations and possible exceptions, and never chooses.

**Uploaded files are untrusted.** They are read in a separate process with limits on memory and time, and nothing is sent outside.

**Three scores per risk.** Before the attack, inherent (with what Red proved) and residual (after what Blue confirmed). A verified finding sets "how likely it succeeds" to the top, because it did succeed. Confirmed containment returns it to the starting value, and a confirmed fix puts it one step lower. The worst open finding decides.

**Raising is automatic, lowering needs proof.** A control on paper lowers nothing. A containment counts only if its action is listed for that risk, was confirmed, and came after Red's proof. This keeps the team's rule that revoking one grant does not repair RISK-001. A fix also needs a person who confirms an independent retest.

**Methods are plug-ins.** A method is one function that gets the same facts and returns a level with its steps in words. All methods are always calculated, so they can be compared. ISO/IEC 27005 prescribes no formula. Ours counts the worst impact area for half, because a plain average made "nobody can sign in" look moderate.

**Four methods needed converted scales.** We ask two questions about likelihood and four about impact, each from 1 to 5. OCTAVE Allegro, CRAMM, MEHARI and EBIOS use other scales, so we convert, and each method lists its conversions on the Risks page. The team should check them.

| Method | Taken from the source | Our own choice |
|---|---|---|
| OCTAVE Allegro | Rank times impact, four pools, the example matrix ([CMU/SEI-2007-TR-012](https://insights.sei.cmu.edu/documents/786/2007_005_001_14885.pdf)) | The ranking of four areas, and score limits scaled from 45 to 30 |
| CRAMM | The matrix of 1 to 7, from a paper ([El Fray 2012, table 1](https://dl.ifip.org/db/conf/cisim/cisim2012/Fray12.pdf)) because we did not find the tool's own manual. An older version with 1 to 5 also exists | Asset value is twice the worst impact |
| MEHARI 2010 | Likelihood and seriousness grids ([CLUSIF](https://clusif.fr/wp-content/uploads/2015/10/mehari-2010-principles-specifications.pdf)) | No deterrence is assumed |
| EBIOS Risk Manager | Severity G1 to G4, likelihood V1 to V4, one step more for a determined attacker ([ANSSI](https://messervices.cyber.gouv.fr/documents-guides/anssi-guide-ebios_risk_manager-en-v1.0.pdf)) | The final grid, which ANSSI leaves to each organisation |

**Methods may disagree.** CRAMM and MEHARI look mostly at the worst impact, so they already call most sample risks High before an attack. CRAMM calls all eight High. Red's proof then raises their likelihood but often not their level. The Risks page therefore shows the likelihood beside each level.

**A signature covers what the CISO saw.** An acceptance or exception stays in PENDING_CISO_APPROVAL until a CISO signs with a reason. Nobody signs their own proposal, and the database refuses it too. The signature stores a SHA-256 fingerprint of the proposal and of the risk as shown. It lapses when the end date passes, when the risk is edited, or when any of the six methods scores it higher. A lapsed signature does not come back when the score falls again. The SRS also allows the risk owner to sign. Here only the CISO may, because owners are roles without a login.

**A plan lowers no score.** Otherwise writing a plan would make a risk look smaller. A mitigation reported as carried out changes nothing by itself: evidence does, or a person who rates the risk again.

**The budget search tries everything.** The team's optimizer adds benefits up, which counts twice when two safeguards do the same job. With 12 safeguards there are 4,096 combinations, so each one is scored as a whole. The tests compare it with the team's optimizer where nothing overlaps, and with brute force where it does. Benefits are counted in ISO/IEC 27005 points, because the other methods have too few steps.

**RTO + WRT <= MTD is refused, data loss is shown.** Targets are a promise, so a promise that breaks the limit is not saved. How much data the backups lose is a fact, so it is saved and marked as failed. The team's validator judges both, unchanged, and the database refuses the first one again.

**Recovery sites.** The five kinds follow NIST SP 800-34 Rev. 1, section 3.4.3, which gives no hours or prices. Ours are invented. The cheapest site that is ready within MTD minus WRT is recommended. A shared site is not offered for tiers 1 and 2. A budget is spent on the most critical systems first.

**Contracts are read by fixed rules.** Each remark quotes the clause, so a person can judge it. The rules were corrected after a first trial on published contracts, so the numbers in STATUS.md are not from unseen texts.

**A person starts the legal clock.** Blue's incident format does not say whether personal data is involved, and the law counts from the moment the company knows. GDPR Art. 33(1): 72 hours. Egypt's Law 151 of 2020, Art. 7: 72 hours, at once for national security, then three working days for the people affected ([English translation](https://eg.andersen.com/wp-content/uploads/2026/02/Law-No.-151-of-2020.pdf), not the official Arabic text). GDPR Art. 34 names no hours, so the platform shows "at once" and does not invent a number. This is not legal advice.

**The search uses a small local model.** Two embedding models were compared on 16 questions. `all-minilm` (45 MB) did as well as the six times larger `nomic-embed-text` and was much faster. Mixing in shared words made the results worse, so words count only for exact citations and when the model is away. Vectors are kept in SQLite and compared one by one, which is enough for some thousand requirements.

**The local language model does not explain requirements.** We tried it with `llama3.2` (3B). With several requirements at once it answered from the wrong one. Asked for a verdict it said "no" to "Do we need to practise restoring systems?". Asked only to reword single requirements, 7 of 13 sentences were faithful, as judged by Claude. The others added people or conditions. So the platform shows the requirements themselves. The model only drafts ideas for threats, where a person judges each one and a wrong idea costs little.

**Policies are put together, not written by an AI.** Each duty has one prepared policy sentence, one standard and a few steps. A duty appears only when a loaded clause asks for it, so every sentence can name its clauses. The strictest time comes from the clauses. Times inside the prepared sentences, such as a yearly exercise, are our own proposals.

**An outdated policy says why.** A saved document keeps the reasons it was written from. When a new regulation, a stricter time, another control or an approved review changes them, the document is marked and lists the changes. The approved version counts until a new one is approved.

**The AI register shows what is not known.** Answers are statements by people. Rules refuse an answer that contradicts the entry, for example "not needed" for hidden instructions when the model reads language. A model with unknown answers cannot be approved. Blue's incidents are compared with its claim that a person approves every containment on tier 1 and 2 assets.

**Reviews are drafted, not decided.** Rules compute the facts and recommendations, and each one names its reason. A time that Blue did not measure is never called met. A review keeps the facts its author saw, and says so when they have changed.

**Activity log.** A change to an asset or login and its entry are saved in one transaction. Each entry carries the hash of the one before it, and the database refuses to change or delete entries.

**Assets.** An editor must send the version they saw, so two people cannot silently overwrite each other. Every change needs a reason. Two assets cannot share an address, because Blue identifies machines by address. Owners are roles, not people. Owner and purpose are not published to Red and Blue, because the contract does not list them.

**Screen.** Text from Red and Blue is inserted only as text, and the page may contact only its own server.
