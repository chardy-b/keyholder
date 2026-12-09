from __future__ import annotations

import fnmatch
import re
import uuid
from dataclasses import dataclass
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


def operations_for_caller(policy: dict[str, Any], uid_name: str, profile: str) -> list[Any]:
    caller = _caller(policy, uid_name)
    if caller is None:
        return []
    prof = caller.get("profiles", {}).get(profile)
    if not isinstance(prof, dict) or not isinstance(prof.get("operations"), list):
        return []
    return list(prof["operations"])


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


SECRET_WRITE_MODES = ("create_only", "create_or_update")


@dataclass(frozen=True)
class SecretWriteRule:
    project: str
    key_pattern: str
    mode: str


def _canonical_uuid(value: object) -> bool:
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
    return {alias: pid for alias, pid in raw.items() if isinstance(alias, str) and alias and _canonical_uuid(pid)}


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


def key_matches(pattern: str, key: str) -> bool:
    """``^…`` patterns are anchored regexes (full match); anything else is a case-sensitive glob."""
    if pattern.startswith("^"):
        try:
            return re.fullmatch(pattern, key) is not None
        except re.error:
            return False
    return fnmatch.fnmatchcase(key, pattern)


def secret_write_rule(policy: dict[str, Any], uid_name: str, project: str, key: str) -> SecretWriteRule | None:
    """First valid ``write_secrets`` rule of the caller matching project and key, or None (default deny)."""
    caller = _caller(policy, uid_name)
    raw = caller.get("write_secrets") if caller else None
    if not isinstance(raw, list) or project not in secret_projects(policy):
        return None
    for rule in raw:
        if not isinstance(rule, dict) or set(rule) - {"project", "key", "mode"}:
            continue
        pattern, mode = rule.get("key"), rule.get("mode", "create_only")
        if rule.get("project") != project or not isinstance(pattern, str) or not pattern or mode not in SECRET_WRITE_MODES:
            continue
        if key_matches(pattern, key):
            return SecretWriteRule(project, pattern, mode)
    return None
