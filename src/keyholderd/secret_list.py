from __future__ import annotations

import json
import logging
from typing import Any, Callable
from urllib.parse import parse_qs

from .audit import write_audit_event
from .bitwarden import BwsResolver
from .grafana_import import _canonical_uuid, _no_duplicate_keys
from .policy import listable_projects, secret_projects
from .worker import run_forked

LOG = logging.getLogger(__name__)

ROUTE = "/v1/secrets"
EVENT = "secrets_listed"
OPERATION_TIMEOUT_SECONDS = 30.0
MAX_WORKER_REPLY_BYTES = 1024 * 1024
MAX_KEY_CHARS = 256

ERRORS: dict[str, tuple[int, str]] = {
    "invalid_request": (400, "invalid request: only a single ?project=ALIAS filter is accepted"),
    "not_authorized": (403, "not authorized to list that project"),
    "audit_unavailable": (503, "audit log unavailable"),
    "auth_failed": (502, "bitwarden authentication failed"),
    "project_unavailable": (502, "project is not accessible to the read machine account"),
    "project_mismatch": (502, "project does not match policy"),
    "lookup_failed": (502, "bitwarden listing failed"),
    "too_many": (502, "project has too many secrets to list"),
    "timeout": (504, "bitwarden listing timed out"),
    "worker_failed": (502, "bitwarden listing failed"),
}
_WORKER_CODES = {"auth_failed", "project_unavailable", "project_mismatch", "lookup_failed", "too_many"}

# Test hooks. The resolver reads the main daemon's read token (BWS_ACCESS_TOKEN_FILE).
RESOLVER_FACTORY: Callable[[dict[str, Any]], BwsResolver] = lambda config: BwsResolver()
LAUNCHER: Callable[[Callable[[], dict[str, Any]], float, int], tuple[str, bytes]] = run_forked


class SecretListError(RuntimeError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code if code in ERRORS else "worker_failed"


def parse_query(query: str) -> str | None:
    """``None`` for all allowed projects, else the requested alias (not yet authorized)."""
    parsed: dict[str, list[str]] = {}
    try:
        parsed = parse_qs(query, keep_blank_values=True, strict_parsing=bool(query), max_num_fields=4)
    except ValueError:
        raise SecretListError("invalid_request") from None
    if set(parsed) - {"project"} or len(parsed.get("project", [])) > 1:
        raise SecretListError("invalid_request")
    return parsed["project"][0] if "project" in parsed else None


def _worker_payload(config: dict[str, Any], project_ids: list[str]) -> dict[str, Any]:
    """Runs in the forked worker: id/key only, or a fixed code."""
    try:
        listed = RESOLVER_FACTORY(config).list_secret_names(project_ids)
        return {"ok": True, "projects": {pid: [{"id": n.id, "key": n.key} for n in names] for pid, names in listed.items()}}
    except BaseException as exc:  # noqa: BLE001 - only a fixed code survives
        code = getattr(exc, "code", None)
        return {"ok": False, "code": code if code in _WORKER_CODES else "worker_failed"}


def decode_reply(raw: bytes, project_ids: list[str]) -> dict[str, list[dict[str, str]]]:
    data: Any = None
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys)
    except ValueError:
        data = None
    if isinstance(data, dict) and data.get("ok") is False and set(data) == {"ok", "code"}:
        code = data["code"]
        raise SecretListError(code if isinstance(code, str) and code in _WORKER_CODES else "worker_failed")
    projects = data.get("projects") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("ok") is not True or set(data) != {"ok", "projects"} or not isinstance(projects, dict) or set(projects) != set(project_ids):
        raise SecretListError("worker_failed")
    for names in projects.values():
        if not isinstance(names, list) or not all(
            isinstance(n, dict) and set(n) == {"id", "key"} and _canonical_uuid(n["id"])
            and isinstance(n["key"], str) and len(n["key"]) <= MAX_KEY_CHARS and n["key"].isprintable()
            for n in names
        ):
            raise SecretListError("worker_failed")
    return projects


def _event(caller: str, outcome: str, projects: list[str], **extra: Any) -> dict[str, Any]:
    # Only policy-known aliases/IDs and counts: never raw caller query text, keys, or values.
    event = {"event": EVENT, "caller": caller, "grant": "", "provider": "bws", "ttl_seconds": 0, "lease_id": "", "outcome": outcome, "projects": projects}
    event.update(extra)
    return event


def _failure(code: str) -> tuple[int, dict[str, Any]]:
    status, message = ERRORS[code]
    return status, {"error": message}


def _audit_best_effort(path: str, event: dict[str, Any]) -> None:
    try:
        write_audit_event(path, event)
    except Exception:
        LOG.error("audit write failed for %s", EVENT)


def handle(config: dict[str, Any], audit_path: str, caller: str, query: str) -> tuple[int, dict[str, Any]]:
    """List secret names (never values) for the caller's allowed project aliases. Never raises."""
    known = secret_projects(config)
    try:
        requested = parse_query(query)
    except SecretListError as exc:
        _audit_best_effort(audit_path, _event(caller, "denied", [], reason=exc.code))
        return _failure(exc.code)
    allowed = listable_projects(config, caller)
    if requested is not None and requested not in allowed:
        # An unknown alias is caller text: record only that it was unknown.
        _audit_best_effort(audit_path, _event(caller, "denied", [requested] if requested in known else [], reason="not_authorized"))
        return _failure("not_authorized")
    targets = [requested] if requested is not None else allowed
    if not targets:
        _audit_best_effort(audit_path, _event(caller, "listed", [], count=0))
        return 200, {"secrets": []}
    project_ids = list(dict.fromkeys(known[alias] for alias in targets))
    try:
        outcome, raw = LAUNCHER(lambda: _worker_payload(config, project_ids), OPERATION_TIMEOUT_SECONDS, MAX_WORKER_REPLY_BYTES)
        if outcome != "ok":
            raise SecretListError("timeout" if outcome == "timeout" else "worker_failed")
        listed = decode_reply(raw, project_ids)
    except SecretListError as exc:
        _audit_best_effort(audit_path, _event(caller, "failed", targets, reason=exc.code))
        return _failure(exc.code)
    except Exception:
        LOG.error("secret listing failed unexpectedly")
        _audit_best_effort(audit_path, _event(caller, "failed", targets, reason="worker_failed"))
        return _failure("worker_failed")
    secrets = [
        {"id": n["id"], "key": n["key"], "project": alias, "project_id": known[alias]}
        for alias in targets for n in listed[known[alias]]
    ]
    try:
        write_audit_event(audit_path, _event(caller, "listed", targets, count=len(secrets)))
    except Exception:
        LOG.error("audit write failed for %s", EVENT)
        return _failure("audit_unavailable")
    return 200, {"secrets": secrets}
