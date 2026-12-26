# Status against the SRS

| Step | Feature | State |
|---|---|---|
| 1 Base | M01-01 asset registry | Done: 10 invented assets, with owners and tiers 1 to 4 |
| | M01-02 asset profiles (API-01) | Done |
| | M01-04 findings (API-03) | Done with one sample finding, as JSON and SARIF. Shows which NIST controls help against its ATT&CK technique |
| | M01-05 incidents (API-04) | Done with one sample incident in two versions. Evidence can be entered on the screen: an analyst writes it, a CISO checks it |
| | M01-06 roles and log | Done for GRC: four roles with their own rights, their own list of waiting work on the first page, and a log. Logins end after 90 days, refused sign-ins are counted. Red and Blue have their own screens. Owners of assets and risks are roles without a login |
| | M01-03 exercise tags (API-02) | Exercise IDs are stored and shown. GRC does not issue them |
| 2 Regulations and mapping | M08-01 frameworks | Done with selected requirements: 97 from 7 frameworks. NIST and GDPR are exact text. ISO, PCI DSS and PDPL are own summaries that a person must check |
| | M08-02 PDF upload | Done: articles, numbered and lettered paragraphs, with page numbers. Uploads are mapped at once and join the search. With the local AI on, the search works by meaning with a vector for each requirement. Without it, it compares words |
| | M09-01 relation types | Done: four types, many-to-many, between any two documents |
| | M09-02 mapping reasons | Done: shared duty, scope and time with exact quotes, then a decision by a person |
| | M09-03 gaps and drift | Done: compared with 12 invented controls. A verified Red finding contradicts a control |
| | M09-04 traceability | Done: requirement, control, policy with standard and procedure, evidence, risk. Evidence is what Red proved against a control and what Blue then saw. Nothing proves that a control works |
| | E03-01 conflicts | Done: both citations side by side, exceptions in the same article, decided by the CISO |
| 3 Risk | M10-01 methods | Done: NIST SP 800-30, ISO/IEC 27005, OCTAVE Allegro, CRAMM, MEHARI and EBIOS, side by side with their weights. The CISO can change the weights of ISO/IEC 27005 and OCTAVE Allegro; the other four use published tables or our own fixed grid. The last four use converted scales, see DECISIONS.md |
| | M10-02 STRIDE and single points of failure | Done: fixed rules for single points of failure and STRIDE, dependencies edited on the screen, and an optional local AI that drafts threats coming through a dependency. The quality of its drafts was not measured |
| | M10-03 Red raises inherent risk | Done, at the moment the finding is accepted |
| | M10-04 Blue lowers residual risk | Done, with before and after for each risk, and a history |
| 4 Treatment | M11-01 four strategies | Done for every risk: mitigate, transfer, avoid, accept, with a due date and earlier plans kept |
| | M11-02 budget optimizer | Done: tries every combination, counts overlap, follows the live register. Costs and effects are invented |
| | M11-03 CISO sign-off | Done for risk acceptance and control exceptions: locked in PENDING_CISO_APPROVAL until a second person, a CISO, signs with a reason. The signature is a login plus a fingerprint, not a cryptographic key |
| 5 Continuity | M12-01 recovery times | Done: RTO + WRT within MTD is refused otherwise, also by the database and when an asset is edited. Data loss is judged separately |
| | M12-02 sites and SLA audit | Done: five kinds of site by time and budget, and a contract audit by fixed rules. On five published cloud contracts it read the promised availability correctly in two, wrongly in two and not at all in one, mostly because of credit tables |
| | M12-03 breach clock and team roles | Done: GDPR and Egypt PDPL deadlines, team tasks, live countdown. Egyptian public holidays are not known to it |
| | M12-04 after-action reviews | Done: measured times against targets, drafted recommendations, cause and lessons by a person, approval by a CISO |
| 6 Policies | M08-03 policy tiers | Done: nine topics, each with policy, standard and procedure. Drafted by fixed rules from prepared sentences, with the clauses behind them and the strictest time. A person rewords, a CISO approves for a year, and a changed requirement marks the document as outdated |
| | M08-04 AI model register | Done: eight models of Blue, Red, GRC and the company, eleven questions each. What nobody has told us, such as everything about Red's model, is shown as not known |
| 7 Final proof | Full demo | Done: a script plays 30 scenes in a real browser on a fresh database and checks each result |
| | Report | Draft. The team must fill in who did what, and check the figures and Claude's expected answers |
| | Video | Done with captions, without a voice. The course asks for narration: a team member can read `demo/captions.srt` aloud |

All seven areas work alone. The real Red system is not connected yet.

## Connection to the real Blue system

Blue's own messages are accepted and translated ([grc/blue.py](../grc/blue.py)). Blue was not changed. Tried on 2026-12-26 with Blue's committed version `72a9b38`: it read the ten assets from GRC, and its five incidents arrived, one of them from the outbox after GRC could not be reached.

| Blue says | GRC records |
|---|---|
| Attack, techniques, asset, confidence, reasons, time of detection | At once |
| Waiting for approval | At once |
| Time to detect, contained, recovered | Only after an analyst enters evidence and a CISO confirms it |
| A simulated action | Never as contained. The incident says that it was only simulated |

Not tried: a real block on the lab machine, reported by Blue and proven in GRC. The tests play this with an edited message.

## Measured quality of the search

Run `GRC_OLLAMA=http://127.0.0.1:11434 .venv/bin/python -m grc.evaluate_search`. Claude wrote the 32 questions in everyday words before the search existed. Half of them chose the settings, the other half measured them.

| Search, on the 16 measuring questions | Right requirement first | Among the first five |
|---|---|---|
| Shared words | 2 | 6 |
| By meaning (`all-minilm`) | 10 | 13 |

It noticed all four questions that no requirement answers, but two of those four helped to choose the limit. It also wrongly said "nothing is close" for one of the 16.

## Measured quality of the mapping

Run `python3 -m grc.evaluate_mapping`. Claude wrote the expected answers, so the team must check them.

| Text | Role | Result |
|---|---|---|
| FTC Safeguards Rule 314.4, a real United States regulation | Unseen: the word lists were frozen first | 56 of 56 parts split correctly. 28 of 31 duties found. 28 of 64 suggestions right |
| Marketplace notice, invented | Unseen at first | **First run: 3 of 38 links.** The word lists were then widened, so its present score is flattering |
| Payment data regulation, invented | Used to build the rules | Flattering |

## Our links between frameworks against an outside source

[CISO Assistant](https://github.com/intuitem/ciso-assistant-community), an open-source GRC platform, publishes links between frameworks. This is the only check of our mapping whose expected answers were not written by Claude.

| Frameworks | Possible pairs | Their links | Our links | In both |
|---|---|---|---|---|
| NIST SP 800-53 to ISO/IEC 27001 | 330 | 15 | 22 | 14 |
| PCI DSS to ISO/IEC 27001 | 225 | 13 | 15 | 10 |

- The first row is their direct list. Three of our 25 NIST controls are not in it and are left out.
- The second row is weaker evidence. They have no direct list, so two requirements count as linked when both point to the same control of the Secure Controls Framework.
- A link that only we have is not always wrong. IA-2 and A.8.5 are both about signing in, but their list sends IA-2 to A.5.16, which we do not hold. A person has to judge the 13 such links.
- ISO and PCI DSS are our own summaries, written by Claude, so their wording can help or hurt the result.
- Nothing was adjusted after this comparison.

The command prints every difference. How to get their files is in [DECISIONS.md](DECISIONS.md).

## The second reader on the FTC text

The same FTC text with the hosted model Qwen3.8-27B as a second reader, recorded on 2026-12-26 in `data/second-reading.json`:

| Reader | Duties found, of 31 | Suggestions right |
|---|---|---|
| Rules alone | 28 | 28 of 64 |
| Qwen alone | 28 | 28 of 41 |
| Both agree | 25 | 25 of 27 |
| Either one | 31 | 31 of 78 |

This is one text. The prompt tells the model that items which only list a document's contents have no duty, as the expected answers do, which probably helps it.

The rules' result on the marketplace notice shows their weakness: a duty in unfamiliar words is missed. Relation types and conflicts have not been measured on a real unseen text. After the test on the FTC rule, only the way times are assigned to duties changed, not the word lists.

## Known limits

- **The AI is optional and hosted.** Qwen reads only when a person asks, and the text leaves this computer. A small local model (llama3.2, 3B) was tried and was too often wrong. The provider limits the request rate, so a long regulation takes minutes.
- **A missed duty is not always visible.** A part is marked "not recognised" only if no duty at all was found in it.
- **The AI register relies on what people say.** It checks answers for contradictions, not for truth.
- **Policies are prepared sentences.** They fit the invented company. A duty that the rules miss in a regulation is also missing in the policy.
- **Every risk number is a draft.** The likelihoods, impacts, ISO 27005 weights and bands, and dependencies were chosen by Claude for the invented company. The team must check them.
- **Findings are linked to risks by asset and weakness type.** That can link too much, so a person can leave a finding out. A finding that matches no risk raises none; the Dependencies page shows threats without a risk.
- **"Independent retest" is a person's word.** The messages do not say who repaired and who retested, so the platform records who confirmed it.
- **Only English text PDFs.** Scans and Arabic are refused. Tables, footnotes and unusual numbering may be split wrongly. The uploaded file is not kept, only its text and SHA-256.
- The gap check reads what a control says, not what it does. The controls beyond the first five are drafts.

- **Blue's times rest on people.** Blue sends no proof, so every time to detect, contain or recover needs a confirmed record. Blue could send its audit entries as proof in a later version.
- **An outbox file does not say when a message was written.** Its messages are taken only for incidents that GRC does not know yet.
- **Several actions by Blue become one**, of the kind "other" if they differ, because the agreed format has room for one.
- **Blue in Docker cannot reach GRC**, which listens on this machine only. Run Blue without Docker for the connection.
- **Evidence is what people write.** Claims such as "contained" need a confirmed evidence record. The platform checks its form, its times and that two people agreed, not whether it is true. The samples rest on a file.
- **The asset profile needs no login**, because the course contract names none. The service listens on this machine only. Do not open it to a network as it is.
- **The activity log shows edits, but not everything.** Someone with the database file can remove the newest entries or rebuild the whole log. A report and its log entry are saved one after the other, so a crash between them can lose the entry, not the report. Refused sign-ins are logged once an hour for each reason, with a count beside the log. The number of tries is not limited.
- Assets cannot be deleted. The database and its backups are not encrypted. The daily copy lies on the same disk and is made only when the platform starts, so copy some to another machine.
- Findings and incidents pages show the newest 200.
