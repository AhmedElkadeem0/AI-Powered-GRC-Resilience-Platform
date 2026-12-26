"""Checks shared by the API-03 and API-04 routes."""
import json
import re
import uuid
from datetime import datetime, timezone
from http import HTTPStatus

from jsonschema import FormatChecker
from jsonschema.exceptions import best_match
from jsonschema.validators import validator_for


MERCHANT = re.compile("merchant-[a-z0-9]+(-[a-z0-9]+)*")
# Who asked for a report, and who owns it according to the reviewed record.
PARTIES = ("requesting_merchant_id", "report_owner_merchant_id")


class Rejection(Exception):
    """A request that must not change any state."""

    def __init__(self, status, error, detail):
        super().__init__(detail)
        self.status, self.error, self.detail = status, error, detail


def require(condition, status, error, detail):
    if not condition:
        raise Rejection(status, error, detail)


def invalid(condition, error, detail):
    require(condition, HTTPStatus.UNPROCESSABLE_ENTITY, error, detail)


def conflict(condition, error, detail):
    require(condition, HTTPStatus.CONFLICT, error, detail)


def timestamp(value):
    return datetime.fromisoformat(value) if value else None


def now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def parse(body):
    """Read strict JSON. Whole numbers compare equal however they are written."""
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("Repeated object key")
        return dict(pairs)

    def number(text):
        value = float(text)
        if value in (float("inf"), float("-inf")):
            raise ValueError("Number out of range")
        return int(value) if value.is_integer() else value

    def constant(text):
        raise ValueError(f"{text} is not JSON")

    try:
        return json.loads(body.decode("utf-8"), object_pairs_hook=unique,
                          parse_float=number, parse_constant=constant)
    except (ValueError, RecursionError):
        raise Rejection(HTTPStatus.UNPROCESSABLE_ENTITY, "malformed_json",
                        "Send one UTF-8 JSON object with unique keys and finite numbers") from None


def normalize(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"))


def source_incident_id(producer, event_id):
    """Return the one incident ID that belongs to a source event. An event ID is unique within its producer."""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, normalize({"producer": producer, "event_id": event_id})))


def shows_exposure(item):
    """Check that an assessed event record shows a report returned to a merchant that does not own it."""
    parties = [item.get(key) for key in PARTIES]
    return (item.get("access_outcome") == "returned" and parties[0] != parties[1]
            and all(isinstance(party, str) and MERCHANT.fullmatch(party) for party in parties))


def make_validator(path):
    formats = FormatChecker()
    if not {"date-time", "uri", "uri-reference"} <= set(formats.checkers):
        raise RuntimeError("Install grc/requirements.txt, formats cannot be checked")
    schema = json.loads(path.read_text(encoding="utf-8"))
    return validator_for(schema)(schema, format_checker=formats)


def check_schema(record, validator, error="invalid_record"):
    problem = best_match(validator.iter_errors(record))
    if problem:
        # Submitted values stay out of the response.
        rule = problem.schema.get("description") or f"Fails the {problem.validator} rule"
        raise Rejection(HTTPStatus.UNPROCESSABLE_ENTITY, error, f"{problem.json_path}: {rule}")
