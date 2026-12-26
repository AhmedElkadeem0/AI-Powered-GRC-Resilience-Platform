# GRC platform: CNC 419 governance, risk and compliance

Standalone platform for the CNC 419 capstone. It keeps the company's assets, receives reports from the Red and Blue teams, and records who did what.
Every company, person and figure in it is invented. Never load real data.

**This is step 1 of 7, the base.** Regulations, risk scores, treatment, continuity and policies are not built into the platform yet. [docs/STATUS.md](docs/STATUS.md) lists every SRS feature and its state.

## Run

```sh
./run.sh setup                                       # makes .env with random tokens and installs the packages
.venv/bin/python -m grc.people add "Dana Reed" admin # makes a login and shows its token once. Use an invented name
./run.sh                                             # http://127.0.0.1:8419
./run.sh samples                                     # in another terminal: send the sample Red and Blue messages
./check.sh                                           # every test, in parallel
```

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
| `analyst` | Read assets, findings and incidents |
| `ciso` | The same, and read the activity log. Signing decisions comes in step 4 |
| `auditor` | Read everything, change nothing |

## Endpoints

| Endpoint | Who | Purpose |
|---|---|---|
| `GET /api/v1/assets/profile` | Anyone on this machine | API-01: asset profiles for Red and Blue |
| `POST /api/v1/findings` | Red's token | API-03: a verified finding, as JSON or SARIF 2.1.0 |
| `POST /api/v1/incidents` | Blue's token | API-04: one version of an incident |
| `GET /api/v1/findings`, `/incidents`, `/assets`, `/me` | Anyone signed in | What the screen shows |
| `PUT /api/v1/assets/{id}` | `admin` | Add or change an asset |
| `GET /api/v1/activity` | `admin`, `ciso`, `auditor` | The activity log |
| `GET /health` | Anyone on this machine | Is it running |

The exact message formats are in [team/shared/schemas/](team/shared/schemas/) and explained in [team/docs/integration-contracts.md](team/docs/integration-contracts.md).

## Folders

| Folder | Contents |
|---|---|
| `grc/` | The platform: login, assets, intake of reports, activity log, screen |
| `team/` | Tested parts copied unchanged from the team repository. See [team/SOURCE.md](team/SOURCE.md) |
| `data/` | The invented company, and sample messages from Red and Blue |
| `tests/` | Tests of the platform |
| `docs/` | [Status](docs/STATUS.md) and [design decisions](docs/DECISIONS.md) |
