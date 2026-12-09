from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import yaml


class PolicyError(ValueError):
    """Raised when policy validation or authorization fails."""


def load_policy(path: str) -> dict[str, Any]:
    data = yaml.safe_load(Path(path).read_text())
    if not isinstance(data, dict):
        raise PolicyError("policy must be a mapping")
    if data.get("version") != 1:
        raise PolicyError("policy version 1 is required")
    if "callers" not in data or not isinstance(data["callers"], dict):
        raise PolicyError("policy callers mapping is required")
    return data


def _caller(policy: dict[str, Any], uid_name: str) -> dict[str, Any] | None:
    for caller in policy.get("callers", {}).values():
        if isinstance(caller, dict) and caller.get("uid_name") == uid_name:
            return caller
    return None


def grants_for_caller(policy: dict[str, Any], uid_name: str, profile: str) -> list[dict[str, Any]]:
    caller = _caller(policy, uid_name)
    if caller is None:
        return []
    prof = caller.get("profiles", {}).get(profile)
    if not isinstance(prof, dict):
        return []
    return list(prof.get("grants", []))


def _profile_list(policy: dict[str, Any], uid_name: str, profile: str, field: str) -> list[Any]:
    caller = _caller(policy, uid_name)
    if caller is None:
        return []
    prof = caller.get("profiles", {}).get(profile)
    if not isinstance(prof, dict) or not isinstance(prof.get(field), list):
        return []
    return list(prof[field])


def operations_for_caller(policy: dict[str, Any], uid_name: str, profile: str) -> list[Any]:
    return _profile_list(policy, uid_name, profile, "operations")


def secret_creates_for_caller(policy: dict[str, Any], uid_name: str, profile: str) -> list[Any]:
    # Separate from ``grants`` so issue/run can never reach a create-only entry.
    return _profile_list(policy, uid_name, profile, "secret_creates")


def get_grant(policy: dict[str, Any], uid_name: str, profile: str, grant_name: str) -> dict[str, Any]:
    for grant in grants_for_caller(policy, uid_name, profile):
        if grant.get("name") == grant_name:
            return grant
    raise PolicyError(f"grant {grant_name!r} is not available for caller {uid_name!r} profile {profile!r}")


def validate_ttl(grant: dict[str, Any], requested_ttl: int | None) -> int:
    default = int(grant.get("ttl_seconds", 300))
    max_ttl = int(grant.get("max_ttl_seconds", default))
    ttl = default if requested_ttl is None else int(requested_ttl)
    if ttl <= 0:
        raise PolicyError("ttl_seconds must be positive")
    if ttl > max_ttl:
        raise PolicyError(f"requested ttl {ttl}s exceeds max {max_ttl}s")
    return ttl


def canonical_uuid(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(uuid.UUID(value)) == value and value != "00000000-0000-0000-0000-000000000000"
    except ValueError:
        return False


def secret_projects(policy: dict[str, Any]) -> dict[str, str]:
    """Top-level ``projects`` map of alias -> Bitwarden project UUID; invalid entries are ignored."""
    raw = policy.get("projects")
    if not isinstance(raw, dict):
        return {}
    return {alias: pid for alias, pid in raw.items() if isinstance(alias, str) and alias and canonical_uuid(pid)}


def listable_projects(policy: dict[str, Any], uid_name: str) -> list[str]:
    """Project aliases the caller may enumerate key names in (default deny)."""
    caller = _caller(policy, uid_name)
    raw = caller.get("list_secrets") if caller else None
    if not isinstance(raw, list):
        return []
    known = secret_projects(policy)
    out: list[str] = []
    for alias in raw:
        if isinstance(alias, str) and alias in known and alias not in out:
            out.append(alias)
    return out


def protected_projects(policy: dict[str, Any]) -> set[str]:
    """Projects writes must never target: the read project plus any declared ``protected_projects``.

    ``key:`` grant refs resolve inside ``bitwarden.project_id``; the project of a
    UUID ref is not in policy, so operators list it under ``protected_projects``.
    """
    out: set[str] = set()
    bw = policy.get("bitwarden")
    if isinstance(bw, dict) and isinstance(bw.get("project_id"), str):
        out.add(bw["project_id"].lower())
    raw = policy.get("protected_projects")
    if isinstance(raw, list):
        out.update(p.lower() for p in raw if isinstance(p, str))
    return out
