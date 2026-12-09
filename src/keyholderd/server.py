from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import pwd
import re
import socket
import socketserver
import sys
import grp
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable
from urllib.parse import urlsplit

from . import grafana_import, secret_create, secret_list
from .audit import write_audit_event
from .bitwarden import BwsResolver
from .leases import LeaseStore
from .peercred import get_peercred, uid_to_name
from .policy import PolicyError, get_grant, grants_for_caller, load_policy, validate_ttl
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
    return BwsResolver(project_id=bw.get("project_id"), cache_seconds=int(bw.get("cache_seconds", 0)))


def handle_grants(config: dict[str, Any], caller: str, profile: str = "default") -> dict[str, Any]:
    grants = grants_for_caller(config, caller, profile)
    lease_db, audit = _audit_paths(config)
    write_audit_event(audit, {"event":"grants", "caller":caller, "profile":profile, "grant":"*", "provider":"policy", "ttl_seconds":0, "lease_id":"", "reason":"list grants"})
    return {"grants":[{"name":g["name"], "provider":g["provider"], "max_ttl_seconds":g.get("max_ttl_seconds", g.get("ttl_seconds", 0)), "default_ttl_seconds":g.get("ttl_seconds", 0)} for g in grants]}


def _issue_credential(config: dict[str, Any], caller: str, profile: str, grant_name: str, ttl_seconds: int | None, reason: str, via: str = "issue") -> tuple[Any, Any, int]:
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

    write_audit_event(audit, {"event":"issue", "caller":caller, "profile":profile, "grant":grant_name, "provider":cred.provider, "ttl_seconds":ttl, "lease_id":lease.lease_id, "reason":reason, "scope_summary":cred.scope_summary, "via":via})
    return cred, lease, ttl


def handle_issue(config: dict[str, Any], caller: str, request: dict[str, Any]) -> dict[str, Any]:
    # `keyholder run` asks for the provider's env mapping and execs the command
    # itself, as the caller; the daemon never runs caller-supplied commands.
    client_run = request.get("client_run") is True
    cred, lease, _ttl = _issue_credential(config, caller, request.get("profile", "default"), request["grant"], request.get("ttl_seconds"), request.get("reason", ""), via="cli-run" if client_run else "issue")
    out = {"token_type":cred.token_type, "access_token":cred.display_token, "expires_at":cred.expires_at.isoformat(), "lease_id":lease.lease_id, "provider":cred.provider, "scope_summary":cred.scope_summary}
    if client_run:
        out["env"] = dict(cred.env)
    return out


RUN_GONE_MESSAGE = "POST /v1/run was removed: keyholderd no longer executes commands. Upgrade the keyholder CLI; `keyholder run` now executes the command locally as the caller."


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


def handle_list_secrets(config: dict[str, Any], caller: str, query: str) -> tuple[int, dict[str, Any]]:
    _lease_db, audit = _audit_paths(config)
    return secret_list.handle(config, audit, caller, query)


def handle_secret_create(config: dict[str, Any], caller: str, raw_body: bytes | None) -> tuple[int, dict[str, Any]]:
    _lease_db, audit = _audit_paths(config)
    return secret_create.handle(config, audit, caller, raw_body)


class UnixHTTPServer(socketserver.UnixStreamServer):
    allow_reuse_address = True
    def __init__(self, socket_path: str, config: dict[str, Any], *, secret_writer_only: bool = False):
        self.config = config
        self.secret_writer_only = secret_writer_only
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
        path = getattr(self, "path", "")
        # Never log the create route or caller-supplied listing query text.
        if not self.server.secret_writer_only and path != secret_create.ROUTE and not path.startswith(secret_list.ROUTE):
            LOG.info(format, *args)

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        if self.server.secret_writer_only:
            self.close_connection = True
            self._send(code, {"error": "invalid request"})
        else:
            super().send_error(code, message, explain)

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
        if self.server.secret_writer_only:
            self.close_connection = True
            self._send(404, {"error": "not found"})
            return
        url = urlsplit(self.path)
        if url.path == secret_list.ROUTE:
            try:
                caller = self._caller()
            except Exception:
                LOG.error("peer credential lookup failed")
                self._send(500, {"error": "internal error"})
                return
            self._send(*handle_list_secrets(self.server.config, caller, url.query))
            return
        try:
            if self.path.startswith("/v1/grants"):
                self._send(200, handle_grants(self.server.config, self._caller()))
            else: self._send(404, {"error":"not found"})
        except Exception as exc:
            self._send(getattr(exc, "status", 500), {"error": str(exc)})

    def _read_strict_body(self, max_bytes: int, seconds: float) -> bytes | None:
        """Strictly framed, total-deadline-bounded body read; None means reject (never echoed)."""
        lengths = self.headers.get_all("Content-Length") or []
        if self.headers.get_all("Transfer-Encoding") or len(lengths) > 1:
            return None
        if lengths and not re.fullmatch(r"[0-9]{1,6}", lengths[0].strip()):
            return None
        length = int(lengths[0]) if lengths else 0
        if length > max_bytes:
            return None
        deadline = time.monotonic() + seconds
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
                self.connection.settimeout(seconds)
            except OSError:
                pass
        return body

    def _fixed_route(self, handler: Callable[[str, bytes | None], tuple[int, dict[str, Any]]], max_bytes: int, seconds: float) -> None:
        # Fixed-operation routes never go through the generic JSON/error path:
        # every failure is audited and returned as a fixed message.
        try:
            caller = self._caller()
        except Exception:
            LOG.error("peer credential lookup failed")
            self.close_connection = True
            self._send(500, {"error": "internal error"})
            return
        raw = self._read_strict_body(max_bytes, seconds)
        if raw is None:
            self.close_connection = True  # unread or partial body: do not reuse the connection
        status, payload = handler(caller, raw)
        self._send(status, payload)

    def do_POST(self) -> None:
        if self.server.secret_writer_only:
            if self.path == secret_create.ROUTE:
                self._fixed_route(lambda caller, raw: handle_secret_create(self.server.config, caller, raw), secret_create.MAX_BODY_BYTES, secret_create.BODY_READ_SECONDS)
            else:
                self.close_connection = True
                self._send(404, {"error": "not found"})
            return
        if self.path == secret_create.ROUTE:
            self.close_connection = True
            self._send(404, {"error": "not found"})
            return
        if self.path in grafana_import.ROUTES:
            operation = grafana_import.ROUTES[self.path]
            self._fixed_route(lambda caller, raw: handle_grafana(self.server.config, caller, operation, raw), grafana_import.MAX_BODY_BYTES, grafana_import.BODY_READ_SECONDS)
            return
        if self.path == "/v1/run":
            # Refused before parsing the body or resolving any secret.
            self.close_connection = True
            self._send(410, {"error": RUN_GONE_MESSAGE})
            return
        try:
            body = self._json_body(); caller = self._caller()
            if self.path == "/v1/issue": payload = handle_issue(self.server.config, caller, body)
            elif self.path == "/v1/revoke": payload = handle_revoke(self.server.config, caller, body)
            else: self._send(404, {"error":"not found"}); return
            self._send(200, payload)
        except (PolicyError, ServerError, KeyError) as exc:
            self._send(getattr(exc, "status", 403), {"error": str(exc)})
        except Exception as exc:
            LOG.exception("request failed")
            self._send(500, {"error": str(exc)})


def serve(config_path: str, socket_path: str, socket_group: str | None = None, *, secret_writer_only: bool = False) -> None:
    if secret_writer_only and (os.getuid() == 0 or pwd.getpwuid(os.getuid()).pw_name == "keyholder"):
        raise ServerError("secret writer requires a dedicated non-root user, not keyholder", 500)
    config = load_policy(config_path)
    if secret_writer_only:
        secret_create.validate_writer_policy(config)
    proxy_server = create_proxy_server(config) if not secret_writer_only and proxy_listener_enabled(config) else None
    proxy_thread = None
    if proxy_server is not None:
        proxy_thread = threading.Thread(target=proxy_server.serve_forever, name="keyholder-proxy", daemon=True)
        proxy_thread.start()
    try:
        with UnixHTTPServer(socket_path, config, secret_writer_only=secret_writer_only) as server:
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
    parser.add_argument("--config", default=None)
    parser.add_argument("--socket", default=None)
    parser.add_argument("--socket-group", default=None)
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument("--secret-writer-only", action="store_true", help="exclusive create-secret service; requires a separate OS identity and policy")
    parser.add_argument("--check-config", action="store_true", help="with --secret-writer-only: validate the writer policy (and --main-config) and exit")
    parser.add_argument("--main-config", default=None, help="main daemon policy whose read project the writer must never target")
    args = parser.parse_args(argv)
    configure_logging(args.log_level)
    service = "keyholder-secret-writer" if args.secret_writer_only else "keyholder"
    if args.check_config:
        if not args.secret_writer_only:
            parser.error("--check-config requires --secret-writer-only")
        try:
            secret_create.validate_writer_policy(load_policy(args.config or f"/etc/{service}/policy.yaml"), load_policy(args.main_config) if args.main_config else None)
        except Exception as exc:
            print(f"keyholderd: writer policy rejected: {exc}", file=sys.stderr)
            return 1
        print("keyholderd: writer policy ok")
        return 0
    serve(args.config or f"/etc/{service}/policy.yaml", args.socket or f"/run/{service}/keyholder.sock", args.socket_group, secret_writer_only=args.secret_writer_only)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
