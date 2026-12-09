from __future__ import annotations

import io
import json
import logging
import os
import pwd
import subprocess
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace

import bitwarden_sdk
import pytest
import yaml

from keyholderd import cli, secret_create as sc, secret_list as sl, server
from keyholderd.bitwarden import BwsResolver
from keyholderd.policy import PolicyError
from test_bitwarden_import import FakeBitwardenInner, ORG, OTHER_PROJECT, PROJECT, create_commands, secret_model
from test_grafana_import_e2e import post, raw_exchange
from test_secret_create import KEY, READ_PROJECT, REASON, VALUE, env  # noqa: F401 - env is a fixture

ROOT = Path(__file__).resolve().parents[1]
ME = pwd.getpwuid(os.getuid()).pw_name
LISTED_VALUE = "listed-value-must-never-appear"


# --- listing (main daemon) --------------------------------------------------


def list_policy(tmp_path, *, allowed=("intake",)):
    return {
        "version": 1,
        "bitwarden": {"project_id": READ_PROJECT},
        "projects": {"intake": PROJECT, "other": OTHER_PROJECT},
        "paths": {"audit_log": str(tmp_path / "audit.jsonl"), "leases_db": str(tmp_path / "leases.db")},
        "callers": {"me": {"uid_name": ME, "list_secrets": list(allowed), "profiles": {"default": {"grants": [{"name": "fake", "provider": "fake", "ttl_seconds": 30}]}}}},
    }


def fake_inner():
    secrets = {
        "55555555-5555-4555-8555-555555555555": secret_model("55555555-5555-4555-8555-555555555555", key="HERMES_B", value=LISTED_VALUE),
        "66666666-6666-4666-8666-000000000001": secret_model("66666666-6666-4666-8666-000000000001", key="HERMES_A", value=LISTED_VALUE),
        "77777777-7777-4777-8777-777777777777": secret_model("77777777-7777-4777-8777-777777777777", key="ELSEWHERE", value=LISTED_VALUE, project=OTHER_PROJECT),
    }
    return FakeBitwardenInner(secrets=secrets)


def sdk_resolver(inner):
    client = bitwarden_sdk.BitwardenClient.__new__(bitwarden_sdk.BitwardenClient)
    client.inner = inner
    return BwsResolver(sdk_login=lambda token: client)


@pytest.fixture
def main_env(tmp_path, monkeypatch):
    cfg = list_policy(tmp_path)
    token = tmp_path / "read-token"
    token.write_text("synthetic-read-token")
    monkeypatch.setenv("BWS_ACCESS_TOKEN_FILE", str(token))
    monkeypatch.delenv("CREDENTIALS_DIRECTORY", raising=False)  # no writer credential at all
    inner = fake_inner()
    monkeypatch.setattr(sl, "RESOLVER_FACTORY", lambda config: sdk_resolver(inner))
    monkeypatch.setattr(sl, "LAUNCHER", lambda fn, timeout, limit: ("ok", json.dumps(fn()).encode()))
    with tempfile.TemporaryDirectory(prefix="kh") as directory:
        sock = str(Path(directory) / "s")
        httpd = server.UnixHTTPServer(sock, cfg)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            yield SimpleNamespace(sock=sock, cfg=cfg, inner=inner, audit=tmp_path / "audit.jsonl")
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=3)


def test_resolver_lists_names_from_sdk_identifiers_without_values(tmp_path):
    inner = fake_inner()
    resolver = sdk_resolver(inner)
    (tmp_path / "t").write_text("synthetic-read-token")
    resolver.access_token_file = str(tmp_path / "t")
    names = resolver.list_secret_names([PROJECT])
    assert [(n.key, n.id) for n in names[PROJECT]] == [("HERMES_A", "66666666-6666-4666-8666-000000000001"), ("HERMES_B", "55555555-5555-4555-8555-555555555555")]
    assert not any("get" in c.get("secrets", {}) for c in inner.commands)
    assert LISTED_VALUE not in repr(names)


def test_list_endpoint_and_cli_return_names_only(main_env, capsys, caplog):
    with caplog.at_level(logging.DEBUG):
        data = cli.request(main_env.sock, "GET", "/v1/secrets")
        assert cli.main(["--socket", main_env.sock, "secrets", "list", "--project", "intake", "--json"]) == 0
        assert cli.main(["--socket", main_env.sock, "secrets", "list"]) == 0
    assert [s["key"] for s in data["secrets"]] == ["HERMES_A", "HERMES_B"]
    assert all(set(s) == {"id", "key", "project", "project_id"} and s["project"] == "intake" for s in data["secrets"])
    out = capsys.readouterr().out
    assert json.loads(out.splitlines()[0])[0]["key"] == "HERMES_A" and "HERMES_B" in out
    events = [json.loads(line) for line in main_env.audit.read_text().splitlines()]
    assert {(e["event"], e["outcome"], tuple(e["projects"]), e["count"]) for e in events} == {("secrets_listed", "listed", ("intake",), 2)}
    for text in (json.dumps(data), out, main_env.audit.read_text(), caplog.text):
        assert LISTED_VALUE not in text and "synthetic-read-token" not in text
    assert not any("get" in c.get("secrets", {}) for c in main_env.inner.commands)


def test_list_default_deny_and_unknown_alias_not_logged(main_env, caplog):
    raw_alias = "attacker-supplied-alias"
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(RuntimeError, match="not authorized"):
            cli.request(main_env.sock, "GET", f"/v1/secrets?project={raw_alias}")
        with pytest.raises(RuntimeError, match="not authorized"):
            cli.request(main_env.sock, "GET", "/v1/secrets?project=other")  # known but not allowed
        with pytest.raises(RuntimeError, match="invalid request"):
            cli.request(main_env.sock, "GET", "/v1/secrets?project=intake&project=other")
        with pytest.raises(RuntimeError, match="invalid request"):
            cli.request(main_env.sock, "GET", f"/v1/secrets?{raw_alias}=1")
    audit = main_env.audit.read_text()
    assert raw_alias not in audit + caplog.text
    events = [json.loads(line) for line in audit.splitlines()]
    assert [e["projects"] for e in events[:2]] == [[], ["other"]]
    assert not main_env.inner.commands
    main_env.cfg["callers"]["me"]["list_secrets"] = []
    assert cli.request(main_env.sock, "GET", "/v1/secrets") == {"secrets": []}
    del main_env.cfg["callers"]["me"]["list_secrets"]
    assert cli.request(main_env.sock, "GET", "/v1/secrets") == {"secrets": []}
    assert not main_env.inner.commands


def test_list_runs_in_real_forked_worker_and_failures_are_fixed(main_env, monkeypatch):
    monkeypatch.setattr(sl, "LAUNCHER", sl.run_forked)
    assert [s["key"] for s in cli.request(main_env.sock, "GET", "/v1/secrets")["secrets"]] == ["HERMES_A", "HERMES_B"]
    main_env.inner.fail = {"list"}
    with pytest.raises(RuntimeError, match="^bitwarden listing failed$"):
        cli.request(main_env.sock, "GET", "/v1/secrets")
    monkeypatch.setattr(sl, "LAUNCHER", lambda *args: ("timeout", b""))
    with pytest.raises(RuntimeError, match="timed out"):
        cli.request(main_env.sock, "GET", "/v1/secrets")


@pytest.mark.parametrize("reply", [
    {"ok": True, "projects": {PROJECT: [{"id": "x", "key": "K"}]}},
    {"ok": True, "projects": {PROJECT: [{"id": "55555555-5555-4555-8555-555555555555", "key": "K", "value": LISTED_VALUE}]}},
    {"ok": True, "projects": {}},
    {"ok": False, "code": LISTED_VALUE},
])
def test_unsafe_list_worker_replies_rejected(main_env, monkeypatch, reply):
    monkeypatch.setattr(sl, "LAUNCHER", lambda *args: ("ok", json.dumps(reply).encode()))
    with pytest.raises(RuntimeError) as info:
        cli.request(main_env.sock, "GET", "/v1/secrets")
    assert LISTED_VALUE not in str(info.value) + main_env.audit.read_text()


def test_main_daemon_starts_without_writer_credential_and_hides_create(main_env, tmp_path, monkeypatch):
    assert "CREDENTIALS_DIRECTORY" not in os.environ
    assert cli.request(main_env.sock, "GET", "/v1/grants")["grants"][0]["name"] == "fake"
    body = json.dumps({"grant": "g", "key": KEY, "value": VALUE, "reason": REASON}).encode()
    status, response, _ = raw_exchange(main_env.sock, post(f"Content-Length: {len(body)}\r\n", sc.ROUTE), body)
    assert (status, response) == (404, {"error": "not found"})
    # The main daemon never applies writer-policy validation (no protected_projects needed).
    started = []
    class TestServer:
        def __init__(self, socket_path, config, **kwargs): started.append(kwargs)
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def serve_forever(self): pass
    monkeypatch.setattr(server, "load_policy", lambda path: list_policy(tmp_path))
    monkeypatch.setattr(server, "UnixHTTPServer", TestServer)
    monkeypatch.setattr(server.os, "chmod", lambda *args: None)
    server.serve("synthetic", "synthetic-socket")
    assert started == [{"secret_writer_only": False}]
    assert "bws-create" not in (ROOT / "packaging/keyholder.service").read_text()


# --- writes: secrets put (writer service) ------------------------------------


class FakeStdin:
    def __init__(self, data: bytes, tty: bool = False):
        self.buffer = io.BytesIO(data)
        self._tty = tty

    def isatty(self):
        return self._tty


def put_argv(sock, key=KEY, *extra):
    return ["--socket", sock, "secrets", "put", key, "--grant", "hermes-generated", "--reason", REASON, *extra]


def test_put_from_stdin_creates_and_prints_metadata_only(env, monkeypatch, capsys, caplog):
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(VALUE.encode() + b"\n"))
    with caplog.at_level(logging.DEBUG):
        assert cli.main(put_argv(env.sock)) == 0
    output = capsys.readouterr()
    assert json.loads(output.out) == {"id": "44444444-4444-4444-8444-444444444444", "key": KEY}
    (create,) = create_commands(env.inner)
    assert create["secrets"]["create"]["value"] == VALUE and create["secrets"]["create"]["projectIds"] == [PROJECT]
    assert not any(set(c.get("secrets", {})) & {"get", "update", "delete"} for c in env.inner.commands)
    for text in (output.out, output.err, env.audit.read_text(), caplog.text):
        assert VALUE not in text and REASON not in text
    assert "value_hash" not in env.audit.read_text() and "sha256" not in env.audit.read_text()


def test_put_from_hidden_prompt(env, monkeypatch, capsys):
    prompts = []
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(b"", tty=True))
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: prompts.append(prompt) or VALUE)
    assert cli.main(put_argv(env.sock)) == 0
    assert prompts and "hidden" in prompts[0]
    assert VALUE not in capsys.readouterr().out
    assert create_commands(env.inner)[0]["secrets"]["create"]["value"] == VALUE


@pytest.mark.parametrize("data,message", [
    (b"a\x00b", "contains NUL"),
    (b"x" * (16 * 1024 + 1), "exceeds 16384"),
    (b"", "empty"),
    (b"\n", "empty"),
    (b"\xff", "not valid UTF-8"),
])
def test_put_rejects_bad_values_before_sending(env, monkeypatch, capsys, data, message):
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(data))
    assert cli.main(put_argv(env.sock)) == 2
    output = capsys.readouterr()
    assert output.out == "" and message in output.err
    assert not env.inner.commands and not env.audit.exists()


def test_put_accepts_exactly_16_kib(env, monkeypatch, capsys):
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(b"y" * (16 * 1024) + b"\n"))
    assert cli.main(put_argv(env.sock)) == 0
    assert len(create_commands(env.inner)[0]["secrets"]["create"]["value"]) == 16 * 1024
    capsys.readouterr()


@pytest.mark.parametrize("arguments", [
    ["secrets", "put", KEY, VALUE, "--grant", "hermes-generated", "--reason", REASON],
    ["secrets", "put", KEY, "--value", VALUE, "--grant", "hermes-generated", "--reason", REASON],
    ["secrets", "put", KEY, "--grant", "hermes-generated", "--reason", REASON, f"--value={VALUE}"],
    ["--other", "secrets", "put", KEY, VALUE],
    ["secrets", "put", VALUE.upper(), "--grant", "g"],
])
def test_put_never_accepts_or_echoes_argv_values(arguments, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_post_create", lambda *a: pytest.fail("sent"))
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(b"unused"))
    assert cli.main(arguments) == 2
    output = capsys.readouterr()
    assert output.out == "" and VALUE not in output.err and VALUE.upper() not in output.err and "secrets put" in output.err


def test_put_duplicate_key_is_409_and_existing_value_untouched(env, monkeypatch, capsys):
    existing = secret_model("55555555-5555-4555-8555-555555555555", key=KEY, value="pre-existing-synthetic")
    env.inner.secrets[str(existing.id)] = existing
    body = json.dumps({"grant": "hermes-generated", "key": KEY, "value": VALUE, "reason": REASON}).encode()
    status, raw = cli._post_create(env.sock, body)
    assert status == 409 and "already exists" in json.loads(raw)["error"]
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(VALUE.encode()))
    assert cli.main(put_argv(env.sock)) == 2
    assert "already exists" in capsys.readouterr().err
    assert not create_commands(env.inner)
    assert env.inner.secrets[str(existing.id)].value == "pre-existing-synthetic"


# --- read-project guard -------------------------------------------------------


def test_write_to_read_project_refused_per_request(env, monkeypatch, capsys):
    env.cfg["callers"]["me"]["profiles"]["default"]["secret_creates"][0]["project_id"] = READ_PROJECT
    monkeypatch.setattr(cli.sys, "stdin", FakeStdin(VALUE.encode()))
    assert cli.main(put_argv(env.sock)) == 2
    assert "protected read project" in capsys.readouterr().err
    env.cfg["bitwarden"] = {"project_id": PROJECT}  # read project via bitwarden.project_id too
    env.cfg["callers"]["me"]["profiles"]["default"]["secret_creates"][0]["project_id"] = PROJECT
    status, raw = cli._post_create(env.sock, json.dumps({"grant": "hermes-generated", "key": KEY, "value": VALUE, "reason": REASON}).encode())
    assert status == 503 and "protected" in json.loads(raw)["error"]
    del env.cfg["protected_projects"]
    status, raw = cli._post_create(env.sock, json.dumps({"grant": "hermes-generated", "key": KEY, "value": VALUE, "reason": REASON}).encode())
    assert status == 503 and "not configured" in json.loads(raw)["error"]
    assert not env.inner.commands
    assert VALUE not in env.audit.read_text()


def writer_cfg(project=PROJECT, **top):
    cfg = {"version": 1, "protected_projects": [READ_PROJECT], "paths": {"audit_log": "/var/log/keyholder-secret-writer/audit.jsonl"}, "callers": {"h": {"uid_name": "hermes", "profiles": {"default": {"secret_creates": [
        {"name": "hermes-generated", "project_id": project, "key_prefix": "HERMES_"}]}}}}}
    cfg.update(top)
    return cfg


@pytest.mark.parametrize("cfg,main,match", [
    (writer_cfg(READ_PROJECT), None, "protected read project"),
    (writer_cfg(READ_PROJECT.upper()), None, "protected read project|invalid"),
    (writer_cfg(PROJECT, bitwarden={"project_id": PROJECT}), None, "protected read project"),
    (writer_cfg(PROJECT), {"version": 1, "callers": {}, "bitwarden": {"project_id": PROJECT}}, "protected read project"),
    (writer_cfg(PROJECT, protected_projects=[]), None, "protected_projects"),
    ({"version": 1, "callers": {}}, None, "protected_projects"),
    (writer_cfg(PROJECT, protected_projects=["not-a-uuid"]), None, "protected_projects"),
    (writer_cfg(PROJECT, paths={}), None, "audit_log"),
    (writer_cfg(PROJECT, paths={"audit_log": "/var/log/keyholder/audit.jsonl"}), None, "audit_log"),
    (writer_cfg(PROJECT, paths={"audit_log": "/var/log/keyholder-secret-writer/../keyholder/a.jsonl"}), None, "audit_log"),
])
def test_writer_policy_load_guard(cfg, main, match):
    with pytest.raises(PolicyError, match=match):
        sc.validate_writer_policy(cfg, main)


def test_writer_policy_load_guard_rejects_keyholder_and_bad_entries():
    cfg = writer_cfg()
    cfg["callers"]["h"]["uid_name"] = "keyholder"
    with pytest.raises(PolicyError, match="keyholder or root"):
        sc.validate_writer_policy(cfg)
    cfg = writer_cfg()
    cfg["callers"]["h"]["profiles"]["default"]["secret_creates"][0]["key_prefix"] = ".*"
    with pytest.raises(PolicyError, match="invalid"):
        sc.validate_writer_policy(cfg)
    sc.validate_writer_policy(writer_cfg(), {"version": 1, "callers": {}, "bitwarden": {"project_id": READ_PROJECT}})


def test_writer_refuses_to_start_on_read_project_target(tmp_path, monkeypatch):
    monkeypatch.setattr(server.os, "getuid", lambda: 12345)
    monkeypatch.setattr(server.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="keyholder-secret-writer"))
    monkeypatch.setattr(server, "load_policy", lambda path: writer_cfg(READ_PROJECT))
    monkeypatch.setattr(server, "UnixHTTPServer", lambda *a, **k: pytest.fail("started"))
    with pytest.raises(PolicyError, match="protected"):
        server.serve("synthetic", "synthetic-socket", secret_writer_only=True)


def test_check_config_cli(tmp_path, capsys):
    writer, main = tmp_path / "w.yaml", tmp_path / "m.yaml"
    writer.write_text(yaml.safe_dump(writer_cfg()))
    main.write_text(yaml.safe_dump({"version": 1, "callers": {}, "bitwarden": {"project_id": READ_PROJECT}}))
    args = ["--secret-writer-only", "--check-config", "--config", str(writer), "--main-config", str(main)]
    assert server.main(args) == 0
    main.write_text(yaml.safe_dump({"version": 1, "callers": {}, "bitwarden": {"project_id": PROJECT}}))
    assert server.main(args) == 1
    assert "protected read project" in capsys.readouterr().err


# --- install.sh opt-in pattern -----------------------------------------------


def run_install_functions(tmp_path, script_body, *, cred=False, unit=False, check_ok=True, stdin=b""):
    """Source install.sh without running main; stub every privileged command."""
    calls = tmp_path / "calls"
    etc = tmp_path / "etc"
    etc.mkdir(exist_ok=True)
    if cred:
        (etc / "bws-create-access-token.cred").write_text("encrypted")
    if unit:
        (etc / "writer.service").write_text("[Unit]")
    source = (ROOT / "packaging/install.sh").read_text().rsplit('main "$@"', 1)[0]
    harness = f"""
set -euo pipefail
{source}
rec() {{ printf '%s\\n' "$*" >> {calls}; }}
install() {{ rec install "$@"; }}
systemctl() {{ rec systemctl "$@"; }}
systemd-sysusers() {{ rec systemd-sysusers "$@"; }}
systemd-creds() {{ rec systemd-creds "$@"; if [ "${{3:-}}" = "-" ]; then rec "stdin=$(cat)"; fi; : > "${{@: -1}}"; }}
chown() {{ rec chown "$@"; }}
chmod() {{ rec chmod "$@"; }}
/usr/local/bin/keyholderd() {{ rec keyholderd "$@"; return {0 if check_ok else 1}; }}
WRITER_DIR={etc}
WRITER_CRED={etc}/bws-create-access-token.cred
WRITER_POLICY={etc}/policy.yaml
WRITER_UNIT={etc}/writer.service
{script_body}
echo "ENABLED=$WRITER_ENABLED"
"""
    result = subprocess.run(["bash", "-c", harness, "install.sh"], input=stdin, capture_output=True, timeout=20)
    return result, (calls.read_text() if calls.exists() else ""), etc


def test_install_without_writer_cred_leaves_main_untouched_and_removes_stale_unit(tmp_path):
    result, calls, _ = run_install_functions(tmp_path, "install_secret_writer; start_secret_writer")
    assert result.returncode == 0 and b"ENABLED=0" in result.stdout and calls == ""
    result, calls, etc = run_install_functions(tmp_path, "install_secret_writer; start_secret_writer", unit=True)
    assert result.returncode == 0 and b"removed stale keyholder-secret-writer.service" in result.stdout
    assert "systemctl disable --now keyholder-secret-writer.service" in calls and not (etc / "writer.service").exists()
    assert "keyholder.service" not in calls.replace("keyholder-secret-writer.service", "")


def test_install_writer_token_from_stdin_creates_unit_and_checks_policy(tmp_path):
    body = 'SECRET_WRITER_TOKEN_FILE=-; install_secret_writer; WRITER_FRESH_POLICY=0; start_secret_writer'
    result, calls, etc = run_install_functions(tmp_path, body, stdin=b"synthetic-writer-token")
    assert result.returncode == 0, result.stderr
    assert "systemd-creds encrypt --name=bws-create-access-token - " in calls
    assert "stdin=synthetic-writer-token" in calls  # piped to systemd-creds, never argv
    assert f"chmod 0600 {etc}/bws-create-access-token.cred" in calls and f"chown root:root {etc}/bws-create-access-token.cred" in calls
    assert "--check-config" in calls and "--main-config /etc/keyholder/policy.yaml" in calls
    assert "systemctl restart keyholder-secret-writer.service" in calls
    assert b"synthetic-writer-token" not in result.stdout + result.stderr
    assert "keyholder.service" not in calls.replace("keyholder-secret-writer.service", "")


def test_install_rejected_writer_policy_does_not_abort_or_start(tmp_path):
    result, calls, _ = run_install_functions(tmp_path, "install_secret_writer; start_secret_writer; echo CONTINUED", cred=True, check_ok=False)
    assert result.returncode == 0 and b"CONTINUED" in result.stdout and b"ENABLED=0" in result.stdout
    assert "restart keyholder-secret-writer" not in calls
    # A previously running writer must not keep serving under a rejected policy.
    assert "systemctl disable --now keyholder-secret-writer.service" in calls


def test_install_removes_stale_main_write_dropin_statically():
    script = (ROOT / "packaging/install.sh").read_text()
    assert "keyholder.service.d/bws-write-token.conf" in script
    main_body = script.split("main() {", 1)[1]
    assert main_body.index("remove_main_write_dropins") < main_body.index("start_service")
    # Writer install failures must not block the main service restart.
    assert main_body.index("start_service") < main_body.index("install_secret_writer")
    assert "--secret-writer-token-file" in script
