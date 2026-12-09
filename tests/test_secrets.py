import io
import json
import logging
import os
import threading
import uuid
from datetime import UTC, datetime

import bitwarden_sdk
import pytest
from bitwarden_sdk.schemas import (
    AccessTokenLoginResponse,
    ProjectResponse,
    ResponseForAccessTokenLoginResponse,
    ResponseForProjectResponse,
    ResponseForSecretIdentifiersResponse,
    ResponseForSecretResponse,
    SecretIdentifierResponse,
    SecretIdentifiersResponse,
    SecretResponse,
)

from keyholderd import cli, server
from keyholderd.bitwarden import BitwardenImportError, BwsResolver
from keyholderd.policy import key_matches, listable_projects, secret_projects, secret_write_rule

ORG = "11111111-1111-4111-8111-111111111111"
INTAKE = "22222222-2222-4222-8222-222222222222"
APP = "33333333-3333-4333-8333-333333333333"
VALUE = "VALUE-must-never-leak-7f3a"
NOW = datetime(2026, 1, 1, tzinfo=UTC)


def policy(tmp_path, **caller):
    return {
        "version": 1,
        "paths": {"leases_db": str(tmp_path / "leases.db"), "audit_log": str(tmp_path / "audit.jsonl")},
        "projects": {"intake": INTAKE, "app": APP, "broken": "not-a-uuid"},
        "callers": {"svc": {"uid_name": "svc", **caller}, "other": {"uid_name": "other"}},
    }


def audit_text(tmp_path):
    path = tmp_path / "audit.jsonl"
    return path.read_text() if path.exists() else ""


# --- policy -----------------------------------------------------------------


def test_projects_and_list_permission_default_deny(tmp_path):
    cfg = policy(tmp_path, list_secrets=["intake", "broken", "unknown", "intake"])
    assert secret_projects(cfg) == {"intake": INTAKE, "app": APP}
    assert listable_projects(cfg, "svc") == ["intake"]
    assert listable_projects(cfg, "other") == []
    assert listable_projects(cfg, "nobody") == []


def test_write_rules_glob_regex_mode_and_default_deny(tmp_path):
    cfg = policy(tmp_path, write_secrets=[
        {"project": "intake", "key": "CLAUDE_*"},
        {"project": "intake", "key": "^OPENAI_[A-Z]+$", "mode": "create_or_update"},
        {"project": "app", "key": "*", "mode": "bogus"},
    ])
    claude, openai = secret_write_rule(cfg, "svc", "intake", "CLAUDE_KEY"), secret_write_rule(cfg, "svc", "intake", "OPENAI_KEY")
    assert claude is not None and claude.mode == "create_only"
    assert openai is not None and openai.mode == "create_or_update"
    assert secret_write_rule(cfg, "svc", "intake", "OPENAI_KEY_2") is None
    assert secret_write_rule(cfg, "svc", "app", "ANY") is None  # invalid mode is ignored, not defaulted
    assert secret_write_rule(cfg, "other", "intake", "CLAUDE_KEY") is None
    assert not key_matches("^(", "X")


# --- listing ----------------------------------------------------------------


def bws_list_runner(calls, stdout=None, returncode=0):
    entries = [
        {"id": "44444444-4444-4444-8444-444444444444", "key": "B_KEY", "value": VALUE, "note": VALUE, "projectId": INTAKE, "organizationId": ORG},
        {"id": "55555555-5555-4555-8555-555555555555", "key": "A_KEY", "value": VALUE + "2", "projectId": INTAKE},
        {"id": "66666666-6666-4666-8666-666666666666", "key": "OTHER", "value": VALUE, "projectId": APP},
        {"id": "bad", "key": "X", "value": VALUE},
    ]

    def runner(cmd, **kwargs):
        calls.append(cmd)
        return type("R", (), {"returncode": returncode, "stdout": stdout if stdout is not None else json.dumps(entries), "stderr": VALUE})()

    return runner


def test_resolver_strips_values_from_bws_list():
    calls = []
    names = BwsResolver(runner=bws_list_runner(calls)).list_secret_names(INTAKE)
    assert calls == [["bws", "secret", "list", INTAKE, "--output", "json"]]
    assert [(n.key, n.id) for n in names] == [("A_KEY", "55555555-5555-4555-8555-555555555555"), ("B_KEY", "44444444-4444-4444-8444-444444444444")]
    assert VALUE not in repr(names)


@pytest.mark.parametrize("stdout,code", [(f"not json {VALUE}", 0), ("[]", 1), (json.dumps({"value": VALUE}), 0)])
def test_resolver_list_failures_carry_no_value(stdout, code):
    with pytest.raises(BitwardenImportError) as err:
        BwsResolver(runner=bws_list_runner([], stdout, code)).list_secret_names(INTAKE)
    assert err.value.code == "list_failed"
    assert err.value.__context__ is None and err.value.__cause__ is None
    assert VALUE not in str(err.value)


def test_list_route_returns_names_and_audit_without_values(tmp_path, monkeypatch, caplog):
    cfg = policy(tmp_path, list_secrets=["intake"])
    monkeypatch.setattr(server, "SECRETS_RESOLVER", lambda config: BwsResolver(runner=bws_list_runner([])))
    with caplog.at_level(logging.DEBUG):
        out = server.handle_list_secrets(cfg, "svc")
        assert server.handle_list_secrets(cfg, "svc", "intake") == out
    assert [s["key"] for s in out["secrets"]] == ["A_KEY", "B_KEY"]
    assert all(set(s) == {"id", "key", "project", "project_id"} and s["project"] == "intake" for s in out["secrets"])
    events = [json.loads(line) for line in audit_text(tmp_path).splitlines()]
    assert events[0]["event"] == "secrets_listed" and events[0]["count"] == 2 and events[0]["caller"] == "svc"
    for text in (json.dumps(out), audit_text(tmp_path), caplog.text):
        assert VALUE not in text


def test_list_route_denies_unpermitted_project_and_unknown_caller(tmp_path, monkeypatch):
    cfg = policy(tmp_path, list_secrets=["intake"])
    monkeypatch.setattr(server, "SECRETS_RESOLVER", lambda config: pytest.fail("resolver must not be used"))
    with pytest.raises(server.ServerError) as err:
        server.handle_list_secrets(cfg, "svc", "app")
    assert err.value.status == 403
    assert server.handle_list_secrets(cfg, "other") == {"secrets": []}
    assert '"outcome":"denied"' in audit_text(tmp_path)


# --- write ------------------------------------------------------------------


def secret_model(secret_id, key, value, project=INTAKE):
    return SecretResponse(NOW, uuid.UUID(secret_id), key, "", uuid.UUID(ORG), NOW, value, uuid.UUID(project))


class FakeSdk:
    """Speaks the real SDK JSON protocol in place of the native client."""

    def __init__(self, existing=(), fail=()):
        self.secrets = {str(s.id): s for s in existing}
        self.fail = set(fail)
        self.commands = []
        self.tokens: list[str] = []
        self.write_token = ""

    def run_command(self, command_json):
        command = json.loads(command_json)
        self.commands.append(command)
        (area, body), = command.items()
        if area == "loginAccessToken":
            return json.dumps(ResponseForAccessTokenLoginResponse(True, AccessTokenLoginResponse(True, False, False)).to_dict())
        (name, args), = body.items()
        if name in self.fail:
            return json.dumps({"success": False, "errorMessage": f"boom {args}"})
        if area == "projects" and name == "get":
            return json.dumps(ResponseForProjectResponse(True, ProjectResponse(NOW, uuid.UUID(args["id"]), "intake", uuid.UUID(ORG), NOW)).to_dict())
        if area == "secrets" and name == "list":
            items = [SecretIdentifierResponse(s.id, s.key, s.organization_id, [s.project_id]) for s in self.secrets.values()]
            return json.dumps(ResponseForSecretIdentifiersResponse(True, SecretIdentifiersResponse(items)).to_dict())
        if area == "secrets" and name in ("create", "update"):
            secret_id = args.get("id", "77777777-7777-4777-8777-777777777777")
            self.secrets[secret_id] = secret_model(secret_id, args["key"], args["value"], args["projectIds"][0])
            return json.dumps(ResponseForSecretResponse(True, self.secrets[secret_id]).to_dict())
        raise AssertionError(f"unexpected command {command}")

    def writes(self):
        return [c["secrets"] for c in self.commands if set(c.get("secrets", {})) & {"create", "update"}]


@pytest.fixture
def sdk(tmp_path, monkeypatch):
    fake = FakeSdk()
    tokens = fake.tokens
    write_token = tmp_path / "write-token"
    write_token.write_text("0.write-token:abc\n")
    read_token = tmp_path / "read-token"
    read_token.write_text("0.read-token:abc\n")
    monkeypatch.setenv("BWS_ACCESS_TOKEN_FILE", str(read_token))
    monkeypatch.delenv("BWS_WRITE_ACCESS_TOKEN_FILE", raising=False)

    def login(token):
        tokens.append(token)
        client = bitwarden_sdk.BitwardenClient.__new__(bitwarden_sdk.BitwardenClient)
        client.inner = fake
        return client

    def factory(config):
        token_file = config.get("bitwarden", {}).get("write_access_token_file")
        return BwsResolver(write_access_token_file=token_file, sdk_login=login)

    monkeypatch.setattr(server, "SECRETS_RESOLVER", factory)
    fake.write_token = str(write_token)
    return fake


def write_cfg(tmp_path, sdk, mode="create_only"):
    cfg = policy(tmp_path, write_secrets=[{"project": "intake", "key": "CLAUDE_*", "mode": mode}])
    cfg["bitwarden"] = {"write_access_token_file": sdk.write_token}
    return cfg


def body(**kw):
    data = {"project": "intake", "key": "CLAUDE_API_KEY", "value": VALUE}
    data.update(kw)
    return json.dumps(data).encode()


def assert_no_value(tmp_path, *texts):
    for text in (audit_text(tmp_path), *texts):
        assert VALUE not in text


def test_create_only_creates_with_write_token_and_returns_metadata_only(tmp_path, sdk, caplog):
    with caplog.at_level(logging.DEBUG):
        status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", body())
    assert status == 200
    assert out == {"id": "77777777-7777-4777-8777-777777777777", "key": "CLAUDE_API_KEY", "project": "intake", "action": "created"}
    (write,) = sdk.writes()
    assert write["create"]["value"] == VALUE and write["create"]["projectIds"] == [INTAKE]
    assert sdk.tokens == ["0.write-token:abc"]
    events = [json.loads(line)["event"] for line in audit_text(tmp_path).splitlines()]
    assert events == ["secret_write_attempt", "secret_written"]
    written = json.loads(audit_text(tmp_path).splitlines()[-1])
    assert written["key_name"] == "CLAUDE_API_KEY" and written["secret_id"] == out["id"] and written["action"] == "created"
    assert_no_value(tmp_path, json.dumps(out), caplog.text)


def test_create_only_refuses_existing_key(tmp_path, sdk):
    sdk.secrets["88888888-8888-4888-8888-888888888888"] = secret_model("88888888-8888-4888-8888-888888888888", "CLAUDE_API_KEY", "old")
    status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", body())
    assert status == 409 and sdk.writes() == []
    assert sdk.secrets["88888888-8888-4888-8888-888888888888"].value == "old"
    assert '"secret_write_failed"' in audit_text(tmp_path)


def test_create_or_update_edits_existing_id(tmp_path, sdk):
    existing = "88888888-8888-4888-8888-888888888888"
    sdk.secrets[existing] = secret_model(existing, "CLAUDE_API_KEY", "old")
    status, out = server.handle_write_secret(write_cfg(tmp_path, sdk, "create_or_update"), "svc", body())
    assert status == 200 and out["id"] == existing and out["action"] == "updated"
    (write,) = sdk.writes()
    assert write["update"]["id"] == existing
    assert_no_value(tmp_path, json.dumps(out))


def test_missing_write_token_is_503_and_never_uses_read_token(tmp_path, sdk):
    cfg = write_cfg(tmp_path, sdk)
    cfg["bitwarden"] = {}
    status, out = server.handle_write_secret(cfg, "svc", body())
    assert status == 503 and "not configured" in out["error"]
    assert sdk.tokens == [] and sdk.commands == []


@pytest.mark.parametrize("caller,raw", [
    ("other", body()),
    ("svc", body(key="OTHER_KEY")),
    ("svc", body(project="app")),
    ("svc", body(project="nope")),
])
def test_unauthorized_writes_are_denied_before_bitwarden(tmp_path, sdk, caller, raw):
    status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), caller, raw)
    assert status == 403 and sdk.commands == []
    assert '"secret_write_denied"' in audit_text(tmp_path)
    assert_no_value(tmp_path, json.dumps(out))


@pytest.mark.parametrize("raw,code", [
    (None, 400),
    (b"not json " + VALUE.encode(), 400),
    (b"\xff" + VALUE.encode(), 400),
    (json.dumps({"project": "intake", "key": "CLAUDE_X", "value": VALUE, "extra": 1}).encode(), 400),
    (json.dumps({"project": "intake", "key": "CLAUDE_X", "value": 5}).encode(), 400),
    (body(key="claude_lower"), 400),
    (body(key="CLAUDE-DASH"), 400),
    (body(key="C" * 129), 400),
    (body(value=""), 400),
    (body(value="x" * (16 * 1024 + 1)), 400),
    (b'{"project":"intake","key":"CLAUDE_X","value":"\\ud800"}', 400),
])
def test_invalid_requests_rejected_without_echo(tmp_path, sdk, raw, code):
    status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", raw)
    assert status == code and sdk.commands == []
    assert_no_value(tmp_path, json.dumps(out))


def test_value_at_size_limit_is_accepted(tmp_path, sdk):
    status, _ = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", body(value="é" * (8 * 1024)))
    assert status == 200


def test_sdk_failure_echoing_value_does_not_leak(tmp_path, sdk, caplog):
    sdk.fail = {"create"}
    with caplog.at_level(logging.DEBUG):
        status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", body())
    assert status == 502
    assert_no_value(tmp_path, json.dumps(out), caplog.text)


def test_no_route_returns_a_secret_value(tmp_path, sdk, monkeypatch):
    status, out = server.handle_write_secret(write_cfg(tmp_path, sdk), "svc", body())
    assert set(out) == {"id", "key", "project", "action"}


# --- over the socket + CLI --------------------------------------------------


@pytest.fixture
def live(tmp_path, sdk, monkeypatch):
    me = os.environ.get("USER", "hermes")
    cfg = write_cfg(tmp_path, sdk)
    cfg["callers"]["me"] = {"uid_name": me, "list_secrets": ["intake"], "write_secrets": [{"project": "intake", "key": "CLAUDE_*"}]}
    sock = str(tmp_path / "k.sock")
    httpd = server.UnixHTTPServer(sock, cfg)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield sock
    httpd.shutdown(); httpd.server_close()


class FakeStdin:
    def __init__(self, data, tty=False):
        self.buffer = io.BytesIO(data)
        self.tty = tty

    def isatty(self):
        return self.tty


def test_cli_put_reads_stdin_and_prints_metadata(live, sdk, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(VALUE.encode() + b"\n"))
    assert cli.main(["--socket", live, "secrets", "put", "CLAUDE_API_KEY", "--project", "intake"]) == 0
    out = capsys.readouterr()
    assert json.loads(out.out)["action"] == "created"
    assert VALUE not in out.out + out.err
    assert sdk.writes()[0]["create"]["value"] == VALUE  # trailing newline stripped


def test_cli_put_uses_hidden_prompt_on_tty(monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: VALUE)
    assert cli.read_secret_value(FakeStdin(b"", tty=True)) == VALUE


def test_cli_put_rejects_value_as_argument_without_echo(live, sdk, capsys):
    assert cli.main(["--socket", live, "secrets", "put", "CLAUDE_API_KEY", VALUE, "--project", "intake"]) == 2
    out = capsys.readouterr()
    assert VALUE not in out.out + out.err and sdk.commands == []


def test_cli_list_over_socket(live, monkeypatch, capsys):
    monkeypatch.setattr(server, "SECRETS_RESOLVER", lambda config: BwsResolver(runner=bws_list_runner([])))
    assert cli.main(["--socket", live, "secrets", "list", "--project", "intake", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert [s["key"] for s in listed] == ["A_KEY", "B_KEY"]
    assert cli.main(["--socket", live, "secrets", "list", "--project", "app"]) == 2
    assert "not authorized" in capsys.readouterr().err


def test_oversized_body_rejected_from_content_length(live, sdk):
    conn = cli.UnixHTTPConnection(live)
    conn.putrequest("POST", "/v1/secrets")
    conn.putheader("Content-Length", str(10 * 1024 * 1024))
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 400 and sdk.commands == []


def test_get_with_value_query_param_is_rejected(live):
    with pytest.raises(RuntimeError, match="single"):
        cli.request(live, "GET", "/v1/secrets?value=x")
