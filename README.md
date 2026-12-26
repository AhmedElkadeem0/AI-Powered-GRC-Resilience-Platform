# LEDGEX, the GRC platform: CNC 419 governance, risk and compliance

Standalone platform for the CNC 419 capstone. It keeps the company's assets, receives reports from the Red and Blue teams, and records who did what.
Every company, person and figure in it is invented. Never load real data.

**The standalone platform is complete.** The real Blue system can be connected, see below. Red is the next step. [docs/STATUS.md](docs/STATUS.md) lists every SRS feature, its state and its limits.

![Architecture](docs/architecture.svg)

It needs Python 3.12 or newer, or Docker. The report is in [report/](report/), and the demo video in [demo/](demo/).

## Run

```sh
./run.sh setup                                       # makes .env with random tokens and installs the packages
.venv/bin/python -m grc.people add "Dana Reed" admin # makes a login. The token it shows is for scripts. Use an invented name
.venv/bin/python -m grc.people password "Dana Reed"  # the password for the screen. The username is dana.reed
./run.sh                                             # http://127.0.0.1:8419
./run.sh samples                                     # in another terminal: send the sample Red and Blue messages
./check.sh                                           # every test, in parallel
```

### Demo

```sh
FAST=1 demo/run.sh     # plays 30 scenes in a browser and checks each result, about 20 seconds
demo/run.sh            # the same in real time: makes demo/demo.mp4, its captions and the report's pictures
.venv/bin/python report/build.py     # builds the report
```

It uses its own temporary database, and needs Chromium, Node 22, FFmpeg and Ollama with `all-minilm`.

Try the main demo by hand: sign in as an `analyst`, open Regulations, choose "Add regulation" and pick a file from `data/samples/`. Then sign in as a `ciso` to decide the conflicts.

Try the risk demo step by step, with the Risks page open. Reload it after each command:

```sh
./run.sh samples attack        # Red proves an attack: RISK-001 and RISK-006 rise
./run.sh samples containment   # Blue stops it: only RISK-006 falls, because revoking one grant does not repair the portal
./run.sh samples fix           # Blue reports a repair: nothing falls until an analyst or the CISO confirms an independent retest
```

### Optional: local AI for search and threat ideas

Off by default. It needs [Ollama](https://ollama.com) on this computer, and no text leaves it. Run `ollama pull all-minilm` (45 MB) and `ollama pull llama3.2` (2 GB), set `GRC_OLLAMA=http://127.0.0.1:11434` in `.env`, and restart. From Docker use `http://host.docker.internal:11434`; Ollama must then listen on Docker's network too, which it does not do by default.

### Optional: Qwen as a second reader

Off by default. When it is on, an analyst can ask the hosted Qwen model to read a regulation too. **This sends the text to that server, so use only published or invented text.** To switch it on, fill in `QWEN_BASE_URL`, `QWEN_MODEL` and `QWEN_API_KEY` in `.env`, set `GRC_AI=qwen`, and restart. An `.env` made before this feature needs those four lines added.

With Docker, after `./run.sh setup`:

```sh
docker compose up --build -d
docker compose exec grc python -m grc.people add "Dana Reed" admin
docker compose exec grc python -m grc.load_mock
```

Docker keeps its own data, so logins made without Docker do not work there.

### Connect the real Blue system

1. In this project's `.env`, set `GRC_MODE=integrated`, so that sample evidence counts for nothing, and start the platform. Use a fresh database (`GRC_DB=out/integrated.db`) if samples were loaded.
2. In Blue's `.env`, set `GRC_URL=http://blue:TOKEN@127.0.0.1:8419/blue`, where `TOKEN` is `GRC_BLUE_TOKEN` from this project's `.env`. The address is then a secret.
3. Start Blue without Docker. It reads the assets from GRC and sends each incident.

Blue never repeats a message that failed. Bring in its outbox like this:

```sh
set -a; . ./.env; set +a
.venv/bin/python -m grc.blue ~/blue-soc-411/out/outbox.jsonl
```

### Backups and logins

```sh
.venv/bin/python -m grc.backup make            # a copy now; the platform may keep running
.venv/bin/python -m grc.backup list
.venv/bin/python -m grc.backup restore FILE    # keeps what it replaces; restart afterwards
.venv/bin/python -m grc.people renew "Dana Reed"   # a login ends after 90 days
```

The platform also makes a copy when it starts, at most once a day, in `out/backups/`. That is the same disk, so keep some copies elsewhere.

| Role | May do now |
|---|---|
| `admin` | Read everything, change assets, read the activity log |
| `analyst` | Read, add regulations, correct how they were read, review links, keep the risk register, plan treatments, propose exceptions, set recovery targets, add contracts, run breach cases, write reviews and policies, keep the AI register, enter evidence |
| `ciso` | Read, check evidence, review links, decide conflicts, keep the risk register, choose the scoring method, read the activity log, sign risk acceptances, exceptions, reviews, policies and AI models that someone else wrote, and everything about continuity that an analyst may do |
| `auditor` | Read everything, change nothing |

## Endpoints

| Endpoint | Who | Purpose |
|---|---|---|
| `GET /api/v1/assets/profile` | Anyone on this machine | API-01: asset profiles for Red and Blue |
| `POST /api/v1/findings` | Red's token | API-03: a verified finding, as JSON or SARIF 2.1.0 |
| `POST /api/v1/incidents` | Blue's token | API-04: one version of an incident |
| `POST /blue/api/v1/incidents` | Blue's token as the password | The real Blue system, in its own format |
| `POST /api/v1/login` | Anyone | `{"username": "dana.reed", "password": "..."}` opens a session for 12 hours. Five wrong tries block the name for a minute |
| `POST /api/v1/logout` | Anyone signed in | End the session |
| `GET /api/v1/blue` | Anyone signed in | Blue's own statements, and which of them are proven |
| `GET /api/v1/findings`, `/incidents`, `/assets`, `/me` | Anyone signed in | What the screen shows |
| `PUT /api/v1/assets/{id}` | `admin` | Add or change an asset |
| `GET /api/v1/documents`, `/documents/{id}`, `/documents/{id}/report` | Anyone signed in | Regulations, their full analysis, and the report as one HTML file |
| `POST /api/v1/documents?document_id=&name=` | `analyst` | Add a PDF or text file. The file is the body |
| `POST /api/v1/documents/{id}/second-reading` | `analyst` | Send the parts not read yet to Qwen. `GET` shows the progress |
| `PUT /api/v1/documents/{id}/reading` | `analyst`, `ciso` | Correct which duties a requirement has |
| `PUT /api/v1/decisions` | `analyst`, `ciso`. Conflicts: `ciso` only | Confirm, change or reject a proposal |
| `GET /api/v1/work` | Anyone signed in | What waits for this person |
| `GET /api/v1/clauses?find=`, `/controls`, `/duties`, `/quality` | Anyone signed in | Search, our controls, the list of duties, measured quality |
| `GET /api/v1/risks`, `/architecture` | Anyone signed in | The register with live scores, and dependencies with threats |
| `POST /api/v1/risks`, `PUT /risks/{id}`, `PUT /risks/{id}/evidence` | `analyst`, `ciso` | Add or change a risk, decide what a finding means for it |
| `PUT /api/v1/risk-method`, `/risk-weights` | `ciso` | Choose the scoring method, change the weights |
| `PUT /api/v1/architecture/{asset}` | `analyst`, `ciso` | Change what a system needs |
| `POST /api/v1/ai/threats/{asset}` | `analyst`, `ciso` | Ask the local AI for threats. `GET /api/v1/ai/draft` shows them |
| `GET /api/v1/treatments`, `/portfolio?budget=` | Anyone signed in | Plans, signatures and exceptions, and the best safeguards for a budget |
| `POST /api/v1/risks/{id}/treatment`, `/exceptions` | `analyst`, `ciso` | Decide about a risk, propose an exception to a control |
| `PUT /api/v1/proposals/{n}/decision` | Sign, reject, end: `ciso`. Carried out: `analyst`, `ciso` | Close a proposal |
| `GET /api/v1/continuity?budget=`, `/contracts`, `/breaches`, `/reviews`, `/reviews/{id}/report` | Anyone signed in | Recovery targets and sites, contract remarks, breach clocks, after-action reviews |
| `PUT /api/v1/continuity/{asset}`, `POST /contracts?name=&asset_id=`, `POST /breaches`, `PUT /breaches/{id}`, `/breaches/{id}/steps`, `/reviews/{incident}` | `analyst`, `ciso` | Change them |
| `PUT /api/v1/reviews/{incident}/approval` | `ciso` | Approve a review that someone else wrote |
| `GET /api/v1/policies`, `/policies/{topic}/report`, `/models` | Anyone signed in | Internal documents, one of them as an HTML file, and the AI register |
| `PUT /api/v1/policies/{topic}`, `POST /models`, `PUT /models/{id}` | `analyst`, `ciso` | Write a document, add or change a model |
| `PUT /api/v1/policies/{topic}/approval`, `/models/{id}/approval` | `ciso` | Approve what someone else wrote |
| `GET /api/v1/evidence` | Anyone signed in | Evidence records, and messages refused for lack of proof |
| `POST /api/v1/evidence`, `PUT /evidence/{ref}/decision` | Enter: `analyst`. Confirm, refuse, withdraw: `ciso` | Evidence that claims by Red and Blue rest on |
| `GET /api/v1/activity` | `admin`, `ciso`, `auditor` | The activity log, refused access and the last backup |
| `GET /health` | Anyone on this machine | Is it running |

The exact message formats are in [team/shared/schemas/](team/shared/schemas/) and explained in [team/docs/integration-contracts.md](team/docs/integration-contracts.md).

## Folders

| Folder | Contents |
|---|---|
| `grc/` | The platform: login, assets, intake of reports, activity log, screen |
| `team/` | Tested parts copied unchanged from the team repository. See [team/SOURCE.md](team/SOURCE.md) |
| `data/` | The invented company and its controls, risks and dependencies, seven frameworks, sample regulations and messages, and the expected answers for measuring |
| `tests/` | Tests of the platform |
| `demo/` | The demo as a script that checks itself, the video and its captions |
| `report/` | The course report and the script that builds it |
| `docs/` | [Status](docs/STATUS.md) and [design decisions](docs/DECISIONS.md) |
