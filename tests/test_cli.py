import json
import os

import pytest

from keyholderd import cli


def test_keyholder_grants(monkeypatch, capsys):
    monkeypatch.setattr(cli, "request", lambda *a, **k: {"grants":[{"name":"fake", "provider":"fake", "max_ttl_seconds":60}]})
    assert cli.main(["grants"]) == 0
    assert "fake" in capsys.readouterr().out


def test_keyholder_issue_json(monkeypatch, capsys):
    monkeypatch.setattr(cli, "request", lambda *a, **k: {"access_token":"tok", "lease_id":"l1"})
    assert cli.main(["issue", "fake", "--ttl", "30", "--reason", "test", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["lease_id"] == "l1"


class ExecCalled(BaseException):  # escapes main()'s error handler, like a real exec
    pass


def _capture_exec(monkeypatch, issued):
    seen = {}
    def fake_request(sock, method, path, payload=None):
        seen["request"] = (method, path, payload)
        return issued
    def fake_exec(file, argv, env):
        seen["exec"] = (file, list(argv), dict(env))
        raise ExecCalled()
    monkeypatch.setattr(cli, "request", fake_request)
    monkeypatch.setattr(cli.os, "execvpe", fake_exec)
    return seen


def test_keyholder_run_issues_then_execs_locally(monkeypatch, capsys):
    monkeypatch.setenv("KEEP_ME", "1")
    seen = _capture_exec(monkeypatch, {"access_token":"tok-123", "env":{"GITHUB_TOKEN":"tok-123"}, "lease_id":"l1"})
    with pytest.raises(ExecCalled):
        cli.main(["run", "gh", "--env", "GH_TOKEN", "--ttl", "30", "--reason", "test", "--", "echo", "hi"])
    method, path, payload = seen["request"]
    assert (method, path) == ("POST", "/v1/issue")
    assert payload == {"grant":"gh", "ttl_seconds":30, "reason":"test", "profile":"default", "client_run":True}
    file, argv, env = seen["exec"]
    assert (file, argv) == ("echo", ["echo", "hi"])
    assert env["GH_TOKEN"] == "tok-123" and env["GITHUB_TOKEN"] == "tok-123"
    assert env["KEEP_ME"] == "1"
    assert "GH_TOKEN" not in os.environ and "GITHUB_TOKEN" not in os.environ
    assert all("tok-123" not in a for a in argv)
    out = capsys.readouterr()
    assert "tok-123" not in out.out + out.err


def test_keyholder_run_multi_field_credential_keeps_provider_names(monkeypatch):
    aws = {"AWS_ACCESS_KEY_ID":"AKIA", "AWS_SECRET_ACCESS_KEY":"s", "AWS_SESSION_TOKEN":"t"}
    seen = _capture_exec(monkeypatch, {"access_token":None, "env":aws})
    with pytest.raises(ExecCalled):
        cli.main(["run", "aws", "--env", "IGNORED", "--reason", "r", "--", "aws", "sts", "get-caller-identity"])
    env = seen["exec"][2]
    assert {k: env[k] for k in aws} == aws
    assert "IGNORED" not in env


def test_keyholder_run_missing_command_returns_127(monkeypatch, capsys):
    monkeypatch.setattr(cli, "request", lambda *a, **k: {"env":{"FAKE_TOKEN":"tok-123"}})
    assert cli.main(["run", "fake", "--env", "FAKE_TOKEN", "--reason", "r", "--", "/nonexistent/keyholder-test-cmd"]) == 127
    err = capsys.readouterr().err
    assert "cannot execute" in err and "tok-123" not in err


def test_keyholder_run_rejects_bad_env_name(monkeypatch):
    monkeypatch.setattr(cli, "request", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not issue")))
    assert cli.main(["run", "fake", "--env", "A=B", "--reason", "r", "--", "true"]) == 2


def test_cli_refuses_without_reason():
    assert cli.main(["issue", "fake", "--ttl", "30"]) != 0
