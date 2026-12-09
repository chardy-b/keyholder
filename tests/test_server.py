import json
import os
import sys
from keyholderd import server


def config(tmp_path):
    return {"version":1, "paths":{"leases_db":str(tmp_path/"leases.db"), "audit_log":str(tmp_path/"audit.jsonl")}, "callers":{"hermes":{"uid_name":"hermes", "profiles":{"default":{"grants":[{"name":"fake", "provider":"fake", "ttl_seconds":30, "max_ttl_seconds":60, "bitwarden_refs":{}}]}}}}}


def test_unknown_caller_denied(tmp_path):
    assert server.handle_grants(config(tmp_path), "nobody")["grants"] == []


def test_known_caller_can_list_grants(tmp_path):
    grants = server.handle_grants(config(tmp_path), "hermes")["grants"]
    assert grants == [{"name":"fake", "provider":"fake", "max_ttl_seconds":60, "default_ttl_seconds":30}]


def test_issue_creates_lease_and_audit(tmp_path):
    out = server.handle_issue(config(tmp_path), "hermes", {"grant":"fake", "ttl_seconds":30, "reason":"test", "profile":"default"})
    assert out["access_token"] == "fake-temporary-token"
    assert out["lease_id"].startswith("lease_")
    assert (tmp_path/"leases.db").exists()
    assert "fake-temporary-token" not in (tmp_path/"audit.jsonl").read_text()


def test_plain_issue_omits_env_mapping(tmp_path):
    out = server.handle_issue(config(tmp_path), "hermes", {"grant":"fake", "ttl_seconds":30, "reason":"test"})
    assert "env" not in out
    assert json.loads((tmp_path/"audit.jsonl").read_text())["via"] == "issue"


def test_client_run_issue_returns_env_mapping_and_audits_path(tmp_path):
    out = server.handle_issue(config(tmp_path), "hermes", {"grant":"fake", "ttl_seconds":30, "reason":"test", "client_run":True})
    assert out["env"] == {"FAKE_TOKEN":"fake-temporary-token"}
    audit = (tmp_path/"audit.jsonl").read_text()
    assert json.loads(audit)["via"] == "cli-run"
    assert "fake-temporary-token" not in audit


def test_server_has_no_command_execution_path():
    assert not hasattr(server, "handle_run")
    assert not hasattr(server, "subprocess")


def test_post_v1_run_is_gone_and_never_spawns(tmp_path, monkeypatch):
    import subprocess
    import threading
    from keyholderd import cli

    def forbidden(*a, **k):
        raise AssertionError("daemon must not spawn or issue for /v1/run")
    for name in ("Popen", "run", "call", "check_call", "check_output"):
        monkeypatch.setattr(subprocess, name, forbidden)
    for name in ("execvpe", "execv", "execve", "execvp", "system", "posix_spawn", "posix_spawnp", "fork"):
        monkeypatch.setattr(os, name, forbidden, raising=False)
    monkeypatch.setattr(server, "_issue_credential", forbidden)
    cfg = config(tmp_path)
    cfg["callers"]["hermes"]["uid_name"] = os.environ.get("USER", "hermes")
    sock = str(tmp_path/"k.sock")
    httpd = server.UnixHTTPServer(sock, cfg)
    t = threading.Thread(target=httpd.serve_forever, daemon=True); t.start()
    marker = tmp_path/"pwned"
    try:
        conn = cli.UnixHTTPConnection(sock)
        body = json.dumps({"grant":"fake", "env_var":"FAKE_TOKEN", "reason":"x", "command":["touch", str(marker)]})
        conn.request("POST", "/v1/run", body=body, headers={"Content-Type":"application/json"})
        resp = conn.getresponse()
        assert resp.status == 410
        assert "Upgrade the keyholder CLI" in json.loads(resp.read())["error"]
    finally:
        httpd.shutdown(); httpd.server_close()
    assert not marker.exists()
    assert not (tmp_path/"leases.db").exists()
    assert not (tmp_path/"audit.jsonl").exists()


def test_ttl_above_max_fails(tmp_path):
    try:
        server.handle_issue(config(tmp_path), "hermes", {"grant":"fake", "ttl_seconds":61, "reason":"test"})
    except Exception as exc:
        assert "exceeds max" in str(exc)
    else:
        raise AssertionError("expected failure")
