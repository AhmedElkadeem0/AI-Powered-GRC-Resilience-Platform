# GRC platform: CNC 419 governance, risk and compliance

Standalone platform for the CNC 419 capstone. It keeps the company's assets, receives reports from the Red and Blue teams, and records who did what.
Every company, person and figure in it is invented. Never load real data.

**Steps 1 and 2 of 7 are built:** the base, and regulations with mapping. Risk scores, treatment, continuity and policies are not built yet. [docs/STATUS.md](docs/STATUS.md) lists every SRS feature and its state.

## Run

```sh
./run.sh setup                                       # makes .env with random tokens and installs the packages
.venv/bin/python -m grc.people add "Dana Reed" admin # makes a login and shows its token once. Use an invented name
./run.sh                                             # http://127.0.0.1:8419
./run.sh samples                                     # in another terminal: send the sample Red and Blue messages
./check.sh                                           # every test, in parallel
```

Try the main demo: sign in as an `analyst`, open Regulations, choose "Add regulation" and pick a file from `data/samples/`. Then sign in as a `ciso` to decide the conflicts.

### Optional: Qwen as a second reader

Off by default. When it is on, an analyst can ask the hosted Qwen model to read a regulation too. **This sends the text to that server, so use only published or invented text.** To switch it on, fill in `QWEN_BASE_URL`, `QWEN_MODEL` and `QWEN_API_KEY` in `.env`, set `GRC_AI=qwen`, and restart. An `.env` made before this feature needs those four lines added.

With Docker, after `./run.sh setup`:

```sh
docker compose up --build -d
docker compose exec grc python -m grc.people add "Dana Reed" admin
docker compose exec grc python -m grc.load_mock
```

Docker keeps its own data, so logins made without Docker do not work there.

| Role | May do now |
|---|---|
| `admin` | Read everything, change assets, read the activity log |
| `analyst` | Read, add regulations, correct how they were read, review links |
| `ciso` | Read, review links, decide conflicts, read the activity log. Signing risk decisions comes in step 4 |
| `auditor` | Read everything, change nothing |

## Endpoints

| Endpoint | Who | Purpose |
|---|---|---|
| `GET /api/v1/assets/profile` | Anyone on this machine | API-01: asset profiles for Red and Blue |
| `POST /api/v1/findings` | Red's token | API-03: a verified finding, as JSON or SARIF 2.1.0 |
| `POST /api/v1/incidents` | Blue's token | API-04: one version of an incident |
| `GET /api/v1/findings`, `/incidents`, `/assets`, `/me` | Anyone signed in | What the screen shows |
| `PUT /api/v1/assets/{id}` | `admin` | Add or change an asset |
| `GET /api/v1/documents`, `/documents/{id}`, `/documents/{id}/report` | Anyone signed in | Regulations, their full analysis, and the report as one HTML file |
| `POST /api/v1/documents?document_id=&name=` | `analyst` | Add a PDF or text file. The file is the body |
| `POST /api/v1/documents/{id}/second-reading` | `analyst` | Send the parts not read yet to Qwen. `GET` shows the progress |
| `PUT /api/v1/documents/{id}/reading` | `analyst`, `ciso` | Correct which duties a requirement has |
| `PUT /api/v1/decisions` | `analyst`, `ciso`. Conflicts: `ciso` only | Confirm, change or reject a proposal |
| `GET /api/v1/clauses?find=`, `/controls`, `/duties`, `/quality` | Anyone signed in | Search, our controls, the list of duties, measured quality |
| `GET /api/v1/activity` | `admin`, `ciso`, `auditor` | The activity log |
| `GET /health` | Anyone on this machine | Is it running |

The exact message formats are in [team/shared/schemas/](team/shared/schemas/) and explained in [team/docs/integration-contracts.md](team/docs/integration-contracts.md).

## Folders

| Folder | Contents |
|---|---|
| `grc/` | The platform: login, assets, intake of reports, activity log, screen |
| `team/` | Tested parts copied unchanged from the team repository. See [team/SOURCE.md](team/SOURCE.md) |
| `data/` | The invented company and its controls, seven frameworks, sample regulations and messages, and the expected answers for measuring |
| `tests/` | Tests of the platform |
| `docs/` | [Status](docs/STATUS.md) and [design decisions](docs/DECISIONS.md) |
