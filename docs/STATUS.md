# Status against the SRS

"Part exists" means there is tested code in `team/`, but the platform does not use it yet.

| Step | Feature | State |
|---|---|---|
| 1 Base | M01-01 asset registry | Done: 10 invented assets, with owners and tiers 1 to 4 |
| | M01-02 asset profiles (API-01) | Done |
| | M01-04 findings (API-03) | Done with one sample finding, as JSON and SARIF |
| | M01-05 incidents (API-04) | Done with one sample incident in two versions |
| | M01-06 roles and log | Partial: four GRC roles and a log. Roles differ little until later steps add their work |
| | M01-03 exercise tags (API-02) | Exercise IDs are stored and shown. GRC does not issue them |
| 2 Regulations and mapping | M08-01 frameworks | Part exists: excerpts from NIST SP 800-53 and GDPR, 5 frameworks missing |
| | M08-02 PDF upload | Part exists: reads numbered clauses from text PDFs, on the command line |
| | M09-01 relation types, M09-04 traceability | Not started |
| | M09-02 mapping reasons | Part exists: AI trial for one control, and a register for human review |
| | M09-03 gaps, E03-01 conflicts | Part exists: unmatched clauses, and one conflict written by hand |
| 3 Risk | M10-01 methods, M10-02 STRIDE and single points of failure | Not started |
| | M10-03, M10-04 live scores | Part exists: for one invented test risk |
| 4 Treatment | M11-01 four strategies, M11-03 CISO sign-off | Not started |
| | M11-02 budget optimizer | Part exists |
| 5 Continuity | M12-01 recovery times | Part exists |
| | M12-02 sites and SLA, M12-03 breach clock, M12-04 after-action reviews | Not started |
| 6 Policies | M08-03 policy tiers, M08-04 AI model register | Not started |
| 7 Final proof | Full demo, report, video | Not started |

Integration with the real Red and Blue systems is paused until all seven areas work alone.

## Known limits

- **Blue's current message format is refused.** GRC expects the team's agreed format. A translator is needed when integration resumes.
- **Proof comes from a file.** Claims such as "contained" need a reviewed evidence record. In standalone mode these are samples; there is no way yet to add evidence through the platform.
- **The asset profile needs no login**, because the course contract names none. The service listens on this machine only. Do not open it to a network as it is.
- **The activity log shows edits, but not everything.** Someone with the database file can remove the newest entries or rebuild the whole log. A report and its log entry are saved one after the other, so a crash between them can lose the entry, not the report. Failed sign-ins, messages without a valid token, and messages over 1 MB are not logged.
- Assets cannot be deleted. Tokens do not expire. The database is not encrypted and has no backup.
- Findings and incidents pages show the newest 200.
