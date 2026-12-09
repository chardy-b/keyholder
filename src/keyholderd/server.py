from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import socket
import socketserver
import subprocess
import grp
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import grafana_import
from .audit import write_audit_event
from .bitwarden import BitwardenImportError, BwsResolver
from .leases import LeaseStore
from .peercred import get_peercred, uid_to_name
from .policy import PolicyError, get_grant, grants_for_caller, listable_projects, load_policy, secret_projects, secret_write_rule, validate_ttl
from .providers.aws_sts import AwsStsProvider
from .providers.fake import FakeProvider
from .providers.github_app import GitHubAppProvider
from .providers.google_oauth import GoogleOAuthProvider
from .providers.local_proxy import LocalProxyProvider

from .proxy import ProxyHTTPServer

LOG = logging.getLogger(__name__)

PROVIDERS = {"fake": FakeProvider(), "github_app": GitHubAppProvider(), "aws_sts": AwsStsProvider(), "google_oauth": GoogleOAuthProvider(), "local_proxy": LocalProxyProvider()}


class ServerError(RuntimeError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def configure_logging(level: str = "INFO") -> None:
    logging.basicConfig(level=getattr(logging, level.upper()), format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')


def _audit_paths(config: dict[str, Any]) -> tuple[str, str]:
    paths = config.get("paths", {})
    return paths.get("leases_db", "/var/lib/keyholder/leases.db"), paths.get("audit_log", "/var/log/keyholder/audit.jsonl")


def _resolver(config: dict[str, Any]) -> BwsResolver:
    bw = config.get("bitwarden", {})
    return BwsResolver(project_id=bw.get("project_id"), cache_seconds=int(bw.get("cache_seconds", 0)), write_access_token_file=bw.get("write_access_token_file"))


# Test hook: swap the resolver used by the secrets routes.
SECRETS_RESOLVER = _resolver

SECRET_KEY_RE = re.compile(r"[A-Z][A-Z0-9_]{0,127}")
MAX_SECRET_VALUE_BYTES = 16 * 1024
MAX_SECRET_BODY_BYTES = 64 * 1024
SECRET_BODY_READ_SECONDS = 5.0
SECRET_NOTE = "Written by keyholder secrets put"
SECRET_WRITE_ERRORS: dict[str, tuple[int, str]] = {
    "invalid_request": (400, "invalid request: expected JSON {project, key, value} within the size limit"),
    "invalid_key": (400, "key must match ^[A-Z][A-Z0-9_]{0,127}$"),
    "invalid_value": (400, "value must be non-empty UTF-8 text of at most 16 KiB"),
    "not_authorized": (403, "not authorized to write that key in that project"),
    "exists": (409, "secret already exists and the matching rule is create_only"),
    "duplicate_records": (409, "multiple secrets with that key exist in the project; refusing to continue"),
    "write_unconfigured": (503, "secret writes are not configured (no Bitwarden write token)"),
    "audit_unavailable": (503, "audit log unavailable; no action taken"),
    "auth_failed": (502, "bitwarden authentication failed"),
    "project_unavailable": (502, "destination project is not accessible"),
    "project_mismatch": (502, "destination project does not match policy"),
    "lookup_failed": (502, "bitwarden lookup failed"),
    "write_failed": (502, "write outcome could not be verified; check before retrying"),
    "internal_error": (500, "internal error"),
}


def _secrets_event(event: str, caller: str, **extra: Any) -> dict[str, Any]:
    out = {"event": event, "caller": caller, "grant": "", "provider": "bws", "ttl_seconds": 0, "lease_id": ""}
    out.update(extra)
    return out


def handle_list_secrets(config: dict[str, Any], caller: str, project: str | None = None) -> dict[str, Any]:
    _lease_db, audit = _audit_paths(config)
    allowed = listable_projects(config, caller)
    if project is not None and project not in allowed:
        write_audit_event(audit, _secrets_event("secrets_listed", caller, project=project, outcome="denied", count=0))
        raise ServerError("not authorized to list that project", 403)
    targets = [project] if project is not None else allowed
    if not targets:
        return {"secrets": []}
    projects = secret_projects(config)
    resolver = SECRETS_RESOLVER(config)
    listed: list[dict[str, str]] = []
    for alias in targets:
        try:
            names = resolver.list_secret_names(projects[alias])
        except BitwardenImportError:
            write_audit_event(audit, _secrets_event("secrets_listed", caller, project=alias, project_id=projects[alias], outcome="failed", count=0))
            raise ServerError("bitwarden secret listing failed", 502) from None
        listed.extend({"id": n.id, "key": n.key, "project": alias, "project_id": projects[alias]} for n in names)
        write_audit_event(audit, _secrets_event("secrets_listed", caller, project=alias, project_id=projects[alias], outcome="listed", count=len(names)))
    return {"secrets": listed}


def _parse_secret_write(raw: bytes | None) -> tuple[str, str, str]:
    """Strict body schema. Raises KeyError-free fixed codes; never echoes input."""
    data: Any = None
    if raw is not None and len(raw) <= MAX_SECRET_BODY_BYTES:
        try:
            data = json.loads(raw.decode("utf-8"))
        except ValueError:  # includes UnicodeDecodeError; nothing from it is kept
            data = None
    if not isinstance(data, dict) or set(data) != {"project", "key", "value"} or not all(isinstance(data[k], str) for k in data):
        raise BitwardenImportError("invalid_request")
    if not SECRET_KEY_RE.fullmatch(data["key"]):
        raise BitwardenImportError("invalid_key")
    size: int | None = None
    try:
        size = len(data["value"].encode("utf-8"))
    except UnicodeEncodeError:  # lone surrogates from JSON escapes
        size = None
    if not size or size > MAX_SECRET_VALUE_BYTES:
        raise BitwardenImportError("invalid_value")
    return data["project"], data["key"], data["value"]


def handle_write_secret(config: dict[str, Any], caller: str, raw: bytes | None) -> tuple[int, dict[str, Any]]:
    """Write-only deposit. Never raises; responses and audit carry no value."""
    _lease_db, audit = _audit_paths(config)
    project = key = ""
    code: str | None = None
    try:
        try:
            project, key, value = _parse_secret_write(raw)
        except BitwardenImportError as exc:
            code = exc.code
        if code is None:
            rule = secret_write_rule(config, caller, project, key)
            if rule is None:
                code = "not_authorized"
        if code is not None:
            _audit_best_effort(audit, _secrets_event("secret_write_denied", caller, project=project[:64], key_name=key, reason=code))
            return _secret_failure(code)
        project_id = secret_projects(config)[project]
        try:
            write_audit_event(audit, _secrets_event("secret_write_attempt", caller, project=project, project_id=project_id, key_name=key, mode=rule.mode), durable=True)
        except Exception:
            LOG.error("attempt audit write failed; secret write not started")
            return _secret_failure("audit_unavailable")
        written = None
        try:
            written = SECRETS_RESOLVER(config).write_secret(project_id=project_id, key=key, value=value, allow_update=rule.mode == "create_or_update", note=SECRET_NOTE)
        except BitwardenImportError as exc:
            code = exc.code if exc.code in SECRET_WRITE_ERRORS else "internal_error"
        except Exception:
            code = "internal_error"
        value = ""
        if written is None:
            _audit_best_effort(audit, _secrets_event("secret_write_failed", caller, project=project, project_id=project_id, key_name=key, reason=code or "internal_error"))
            return _secret_failure(code or "internal_error")
        _audit_best_effort(audit, _secrets_event("secret_written", caller, project=project, project_id=project_id, key_name=key, secret_id=written.id, action=written.action))
        return 200, {"id": written.id, "key": written.key, "project": project, "action": written.action}
    except Exception:
        LOG.error("secret write failed unexpectedly")
        return _secret_failure("internal_error")


def _secret_failure(code: str) -> tuple[int, dict[str, Any]]:
    status, message = SECRET_WRITE_ERRORS.get(code, SECRET_WRITE_ERRORS["internal_error"])
    return status, {"error": message}


def _audit_best_effort(path: str, event: dict[str, Any]) -> None:
    try:
        write_audit_event(path, event)
    except Exception:
        LOG.error("audit write failed for %s", event.get("event"))


def handle_grants(config: dict[str, Any], caller: str, profile: str = "default") -> dict[str, Any]:
    grants = grants_for_caller(config, caller, profile)
    lease_db, audit = _audit_paths(config)
    write_audit_event(audit, {"event":"grants", "caller":caller, "profile":profile, "grant":"*", "provider":"policy", "ttl_seconds":0, "lease_id":"", "reason":"list grants"})
    return {"grants":[{"name":g["name"], "provider":g["provider"], "max_ttl_seconds":g.get("max_ttl_seconds", g.get("ttl_seconds", 0)), "default_ttl_seconds":g.get("ttl_seconds", 0)} for g in grants]}


def _issue_credential(config: dict[str, Any], caller: str, profile: str, grant_name: str, ttl_seconds: int | None, reason: str) -> tuple[Any, Any, int]:
    if not reason:
        raise ServerError("reason is required", 400)
    grant = get_grant(config, caller, profile, grant_name)
    ttl = validate_ttl(grant, ttl_seconds)
    provider = PROVIDERS.get(grant["provider"])
    if provider is None:
        raise ServerError(f"unknown provider {grant['provider']!r}", 500)
    if isinstance(provider, GoogleOAuthProvider):
        try:
            provider.validate(grant)
            provider.validate_secret_refs(grant.get("bitwarden_refs"))
        except ValueError as exc:
            raise ServerError(str(exc), 400) from exc
    if isinstance(provider, LocalProxyProvider):
        provider.validate_grant(grant)
    secrets = _resolver(config).resolve_refs(grant.get("bitwarden_refs", {}))
    if isinstance(provider, LocalProxyProvider):
        provider.validate(grant, secrets)
    cred = provider.issue(grant, secrets, ttl)
    lease_db, audit = _audit_paths(config)
    lease = LeaseStore(lease_db).create_lease(caller, profile, grant_name, cred.provider, ttl, reason)
    if isinstance(provider, LocalProxyProvider):
        provider.activate(
            cred,
            lease.lease_id,
            grant,
            secrets,
            caller=caller,
            profile=profile,
            grant_name=grant_name,
        )

    write_audit_event(audit, {"event":"issue", "caller":caller, "profile":profile, "grant":grant_name, "provider":cred.provider, "ttl_seconds":ttl, "lease_id":lease.lease_id, "reason":reason, "scope_summary":cred.scope_summary})
    return cred, lease, ttl


def handle_issue(config: dict[str, Any], caller: str, request: dict[str, Any]) -> dict[str, Any]:
    cred, lease, _ttl = _issue_credential(config, caller, request.get("profile", "default"), request["grant"], request.get("ttl_seconds"), request.get("reason", ""))
    return {"token_type":cred.token_type, "access_token":cred.display_token, "expires_at":cred.expires_at.isoformat(), "lease_id":lease.lease_id, "provider":cred.provider, "scope_summary":cred.scope_summary}


def handle_run(config: dict[str, Any], caller: str, request: dict[str, Any]) -> dict[str, Any]:
    command = request.get("command")
    if not isinstance(command, list) or not command or not all(isinstance(x, str) for x in command):
        raise ServerError("command must be a non-empty string array", 400)
    cred, lease, ttl = _issue_credential(config, caller, request.get("profile", "default"), request["grant"], request.get("ttl_seconds"), request.get("reason", ""))
    env_var = request.get("env_var")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ.get("HOME", "/tmp"), "LANG": "C.UTF-8"}
    env.update(cred.env)
    if env_var and len(cred.env) == 1:
        env[env_var] = next(iter(cred.env.values()))
    completed = subprocess.run(command, capture_output=True, text=True, env=env, timeout=int(request.get("timeout_seconds", min(ttl, 300))))
    lease_db, audit = _audit_paths(config)
    write_audit_event(audit, {"event":"run", "caller":caller, "profile":request.get("profile", "default"), "grant":request["grant"], "provider":cred.provider, "ttl_seconds":ttl, "lease_id":lease.lease_id, "reason":request.get("reason", ""), "exit_code":completed.returncode})
    return {"exit_code":completed.returncode, "stdout":completed.stdout, "stderr":completed.stderr, "lease_id":lease.lease_id, "expires_at":cred.expires_at.isoformat()}


def handle_revoke(config: dict[str, Any], caller: str, request: dict[str, Any]) -> dict[str, Any]:
    lease_db, audit = _audit_paths(config)
    store = LeaseStore(lease_db)
    lease = store.get_lease(request["lease_id"])
    if lease.caller_user != caller:
        raise ServerError("lease does not belong to caller", 403)
    store.revoke(lease.lease_id)
    provider = PROVIDERS.get(lease.provider)
    if isinstance(provider, LocalProxyProvider):
        provider.store.revoke_lease(lease.lease_id)

    write_audit_event(audit, {"event":"revoke", "caller":caller, "grant":"", "provider":"", "ttl_seconds":0, "lease_id":request["lease_id"], "reason":request.get("reason", "")})
    return {"revoked": True, "lease_id": request["lease_id"]}


def handle_grafana(config: dict[str, Any], caller: str, operation: str, raw_body: bytes | None) -> tuple[int, dict[str, Any]]:
    _lease_db, audit = _audit_paths(config)
    return grafana_import.handle(config, audit, caller, operation, raw_body)


class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True
    def __init__(self, socket_path: str, config: dict[str, Any]):
        self.config = config
        try: os.unlink(socket_path)
        except FileNotFoundError: pass
        super().__init__(socket_path, KeyholderHandler)


def proxy_listener_enabled(config: dict[str, Any]) -> bool:
    return config.get("proxy", {}).get("enabled") is True


def create_proxy_server(config: dict[str, Any]) -> ProxyHTTPServer:
    proxy_config = config.get("proxy", {})
    host = str(proxy_config.get("host", "127.0.0.1"))
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError as exc:
        raise ServerError("proxy host must be an explicit loopback IP address", 500) from exc
    if not is_loopback:
        raise ServerError("proxy host must be loopback", 500)
    provider = PROVIDERS["local_proxy"]
    if not isinstance(provider, LocalProxyProvider):
        raise ServerError("local_proxy provider is unavailable", 500)
    _lease_db, audit_path = _audit_paths(config)
    return ProxyHTTPServer(
        (host, int(proxy_config.get("port", 8787))),
        store=provider.store,
        audit_path=audit_path,
        max_body_bytes=int(proxy_config.get("max_body_bytes", 8 * 1024 * 1024)),
        max_response_bytes=int(proxy_config.get("max_response_bytes", 8 * 1024 * 1024)),
        max_workers=int(proxy_config.get("max_workers", 16)),
        request_timeout_seconds=float(proxy_config.get("request_timeout_seconds", 15)),
        upstream_timeout_seconds=float(proxy_config.get("upstream_timeout_seconds", 30)),
    )


class KeyholderHandler(BaseHTTPRequestHandler):
    server: UnixHTTPServer
    def log_message(self, format: str, *args: Any) -> None:
        LOG.info(format, *args)

    def _caller(self) -> str:
        _pid, uid, _gid = get_peercred(self.connection)  # type: ignore[arg-type]
        return uid_to_name(uid)

    def _json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        return json.loads(self.rfile.read(length) or b"{}")

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        data = json.dumps(payload).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)

    def do_GET(self) -> None:
        try:
            url = urlsplit(self.path)
            if self.path.startswith("/v1/grants"):
                self._send(200, handle_grants(self.server.config, self._caller()))
            elif url.path == "/v1/secrets":
                query = parse_qs(url.query, keep_blank_values=True)
                if set(query) - {"project"} or len(query.get("project", [])) > 1:
                    raise ServerError("only a single ?project= filter is accepted", 400)
                project = query["project"][0] if "project" in query else None
                self._send(200, handle_list_secrets(self.server.config, self._caller(), project))
            else: self._send(404, {"error":"not found"})
        except Exception as exc:
            self._send(getattr(exc, "status", 500), {"error": str(exc)})

    def _read_grafana_body(self) -> bytes | None:
        return self._read_bounded_body(grafana_import.MAX_BODY_BYTES, grafana_import.BODY_READ_SECONDS)

    def _read_bounded_body(self, max_bytes: int, read_seconds: float) -> bytes | None:
        """Strictly framed, deadline-bounded body read; None means reject (never echoed)."""
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1:
            return None
        if lengths and not re.fullmatch(r"[0-9]{1,5}", lengths[0].strip()):
            return None
        length = int(lengths[0]) if lengths else 0
        if length > max_bytes:
            return None
        deadline = time.monotonic() + read_seconds
        body = b""
        try:
            while len(body) < length:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                self.connection.settimeout(remaining)
                chunk = self.rfile.read1(length - len(body))
                if not chunk:
                    return None
                body += chunk
        except OSError:
            return None
        finally:
            try:
                self.connection.settimeout(read_seconds)
            except OSError:
                pass
        return body

    def _grafana(self, operation: str) -> None:
        # Fixed-operation routes never go through the generic JSON/error path:
        # every failure is audited and returned as a fixed message.
        try:
            caller = self._caller()
        except Exception:
            LOG.error("peer credential lookup failed")
            self.close_connection = True
            self._send(500, {"error": "internal error"})
            return
        raw = self._read_grafana_body()
        if raw is None:
            self.close_connection = True  # unread or partial body: do not reuse the connection
        status, payload = handle_grafana(self.server.config, caller, operation, raw)
        self._send(status, payload)

    def _write_secret(self) -> None:
        # Own path, like the Grafana routes: fixed errors only, the body (which
        # holds the value) is never logged or echoed, and oversize bodies are
        # rejected from Content-Length before anything is buffered.
        try:
            caller = self._caller()
        except Exception:
            LOG.error("peer credential lookup failed")
            self.close_connection = True
            self._send(500, {"error": "internal error"})
            return
        raw = self._read_bounded_body(MAX_SECRET_BODY_BYTES, SECRET_BODY_READ_SECONDS)
        if raw is None:
            self.close_connection = True
        status, payload = handle_write_secret(self.server.config, caller, raw)
        self._send(status, payload)

    def do_POST(self) -> None:
        if self.path == "/v1/secrets":
            self._write_secret()
            return
        if self.path in grafana_import.ROUTES:
            self._grafana(grafana_import.ROUTES[self.path])
            return
        try:
            body = self._json_body(); caller = self._caller()
            if self.path == "/v1/issue": payload = handle_issue(self.server.config, caller, body)
            elif self.path == "/v1/run": payload = handle_run(self.server.config, caller, body)
            elif self.path == "/v1/revoke": payload = handle_revoke(self.server.config, caller, body)
            else: self._send(404, {"error":"not found"}); return
            self._send(200, payload)
        except (PolicyError, ServerError, KeyError) as exc:
            self._send(getattr(exc, "status", 403), {"error": str(exc)})
        except Exception as exc:
            LOG.exception("request failed")
            self._send(500, {"error": str(exc)})


def serve(config_path: str, socket_path: str, socket_group: str | None = None) -> None:
    config = load_policy(config_path)
    proxy_server = create_proxy_server(config) if proxy_listener_enabled(config) else None
    proxy_thread = None
    if proxy_server is not None:
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, name="keyholder-proxy", daemon=True)
        proxy_thread.start()
    try:
        with UnixHTTPServer(socket_path, config) as server:
            if socket_group:
                gid = grp.getgrnam(socket_group).gr_gid
                os.chown(socket_path, -1, gid)
            os.chmod(socket_path, 0o660)
            LOG.info("keyholderd listening on %s", socket_path)
            if proxy_server is not None:
                LOG.info(
                    "keyholder proxy listening on http://%s:%s",
                    proxy_server.server_address[0],
                    proxy_server.server_address[1],
                )
            server.serve_forever()
    finally:
        if proxy_server is not None:
            proxy_server.shutdown()
            proxy_server.server_close()
        if proxy_thread is not None:
            proxy_thread.join(timeout=5)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default="/etc/keyholder/policy.yaml")
    parser.add_argument("--socket", default="/run/keyholder/keyholder.sock")
    parser.add_argument("--socket-group", default=None)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args(argv)
    configure_logging(args.log_level)
    serve(args.config, args.socket, args.socket_group)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
