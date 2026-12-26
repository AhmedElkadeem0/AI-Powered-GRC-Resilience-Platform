"""The only door to the code copied from the team repository (see team/SOURCE.md). Those files are kept unchanged."""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEAM = ROOT / "team"
sys.path.insert(0, str(TEAM / "grc"))      # they import each other by bare name

from findings import SARIF, FindingValidators, read_findings  # noqa: E402,F401
from incident_service import (FINDING_ROUTE, MAX_BODY, POLICY, ROUTE, ROUTES, SCHEMA, TABLES, IncidentReports,  # noqa: E402,F401
                              IncidentServer, check_record, read_policy)
from records import Rejection, check_schema, conflict, invalid, make_validator, now, parse, require  # noqa: E402,F401

PROFILE_SCHEMA = TEAM / "shared/schemas/asset-profiles.v2.json"
