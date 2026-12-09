# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `GET /v1/secrets[?project=ALIAS]` / `keyholder secrets list [--project ALIAS] [--json]`
  in the main daemon: key names and IDs only for project aliases in a top-level
  `projects:` map that the caller lists under `list_secrets` (default deny).
  Uses the Bitwarden SDK's value-free secret identifiers in a killable forked
  worker with a 30 s deadline; audited as `secrets_listed` with policy-known
  aliases only (never raw `?project=` text).
- Isolated, opt-in, create-only secret writer (`keyholder-secret-writer.service`,
  own user/policy/socket/credential, `keyholderd --secret-writer-only`):
  `keyholder create-secret ... -- GENERATOR` (value from a local generator) and
  `keyholder secrets put KEY --grant NAME --reason TEXT` (value from stdin or a
  hidden prompt, never argv). Values: non-empty UTF-8, no NUL, at most 16 KiB.
  Existing keys are refused (409) without fetching their value; readback
  confirms id/key/project from value-free identifiers. Audit events carry no
  key, value, value hash, or reason.
- Writer policy guard: required `protected_projects`; writes into the main read
  project (`bitwarden.project_id`) or any protected project are refused at
  policy load, by `keyholderd --secret-writer-only --check-config
  --main-config /etc/keyholder/policy.yaml`, and per request.
- `install.sh --secret-writer-token-file PATH|-` installs the writer only when
  its credential exists; removes a stale writer unit when it does not, and
  always removes any `keyholder.service.d/bws-write-token.conf` drop-in.

- Fixed-purpose Grafana credential import: `POST /v1/grafana-projects` and
  `POST /v1/grafana-import` (CLI `keyholder grafana-projects` / `grafana-import`).
  Copies one existing source password into Bitwarden Secrets Manager through the
  official `bitwarden-sdk==2.1.0`, create-only and idempotent, authorized by a
  new per-profile `operations` policy list that is separate from `grants`. See
  [`docs/grafana-secret-import.md`](docs/grafana-secret-import.md).
- A loopback-only HTTP forwarding listener for `local_proxy` grants. It
  validates short-lived capability tokens, enforces exact method and route
  allowlists, substitutes the real upstream bearer key on the wire, strips
  hop-by-hop and caller authorization headers, disables redirects, limits
  request body size, and records secret-free proxy audit events.
- In-memory capability lifecycle management tied to lease expiry and explicit
  revocation, including periodic removal of expired upstream key material.
- Top-level `proxy` policy settings for loopback host, port, and body-size cap;
  response-size cap, bounded workers, and request timeout; per-grant
  `upstream_base_url`, `allowed_methods`, and `allowed_routes`. The listener is
  compatibility-safe and starts only when `proxy.enabled: true` is configured.

### Security

- **The daemon no longer executes caller-supplied commands.** `POST /v1/run`
  spawned the caller's argv inside `keyholder.service` as the `keyholder` user,
  so any caller holding any grant could read the Bitwarden machine-account
  token (`/run/credentials/keyholder.service/bws-access-token`), other provider
  material, the lease database, and the audit log. `POST /v1/run` now returns
  `410 Gone` without parsing the body, issuing, or spawning anything.
  `keyholder run` keeps its interface but issues through `POST /v1/issue`
  (`client_run: true` returns the provider's env mapping) and `exec`s the
  command locally as the caller, with the credential only in the child's
  environment; exit status and signals are the command's own. Issue audit
  events now carry `via: "issue"` or `via: "cli-run"`.
  **After deploying, rotate the BWS machine-account access token** because it
  was reachable by every grantee on hosts running an older daemon: revoke the
  old token in Bitwarden, then replace the credential with
  `systemd-creds encrypt --name=bws-access-token NEWFILE /etc/keyholder/bws-access-token.cred`
  and `systemctl restart keyholder.service`. Re-running `install.sh` does not
  replace an existing `.cred`. Treat secrets the read machine account can reach
  as exposed and rotate them after the new daemon is live. Older CLIs
  calling `/v1/run` get a 410 telling them to upgrade.
- Lease revocation now verifies that the requesting Unix caller owns the
  lease before changing it.
- Proxy upstreams require HTTPS unless a grant explicitly opts into insecure
  HTTP for controlled local testing; non-HTTP schemes are rejected.
- Ambiguous request framing, transfer encoding, duplicate headers, unsafe
  request targets, `Connection`-nominated headers, and oversized upstream
  responses are rejected. Authorization/dispatch is synchronized with
  revocation, and audit-attempt records are written before outbound dispatch.
- Insecure HTTP requires an exact boolean opt-in; grant methods, routes, and
  upstream ports are validated before lease creation. Per-capability in-flight
  tracking prevents a slow upstream from blocking unrelated capabilities, and
  absolute downstream/upstream deadlines bound trickling connections. The
  upstream operation runs in a short-lived worker process so deadline expiry
  terminates credential-bearing I/O rather than merely timing out the caller.

## [0.2.0] - 2026-07-20

### Added

- `packaging/keyholder.sysusers.conf` — declarative user/group creation via
  `systemd-sysusers`, replacing manual `groupadd`/`useradd` steps.
- `packaging/install.sh` — one idempotent install/upgrade script covering
  preflight checks, users/groups, config directory, BWS credential
  encryption, venv install, unit + policy install, and service start. Never
  overwrites an existing `policy.yaml` or `bws-access-token.cred`.
- `keyholder doctor` — end-to-end host self-diagnosis: systemd version, `bws`
  on `PATH`, service state, socket permissions, group membership (configured
  vs. active session), policy and credential presence, and a live
  `GET /v1/grants` round trip. Exits non-zero if any check fails.

### Changed

- README Installation section collapses to a 3-command quickstart
  (`git clone`, `sudo packaging/install.sh`, `keyholder doctor`); the
  original manual steps remain in a collapsed reference section.
- CLAUDE.md deployment notes point at `install.sh` as the canonical
  reinstall/upgrade path.

### Documentation

- Added "Upgrading" and "Replicating to another machine" sections to the
  README, and a note on installing a tagged release via
  `pip install git+<url>@vX.Y.Z`.

## [0.1.0] - 2026-07-20

### Added

- Unix-socket HTTP daemon (`keyholderd`) authenticating callers via
  `SO_PEERCRED` and authorizing requests against a YAML policy.
- `keyholder` CLI (`grants`, `issue`, `run`, `revoke`) speaking the same
  protocol over the Unix socket.
- Providers: `github_app` (GitHub App installation tokens, tested
  end-to-end), `aws_sts` (AWS STS session credentials), `local_proxy`
  (opaque capability tokens, consumer pending), and `fake` (test-only).
- SQLite-backed lease store and JSONL audit log with hard-blocking of
  secret-like field names at write time.
- Bitwarden Secrets Manager integration (`bws` CLI) for resolving
  long-lived provider material.
- systemd service unit with `LoadCredentialEncrypted=` and hardening
  (`ProtectSystem=strict`, `NoNewPrivileges`, `RestrictAddressFamilies`, …).
- End-to-end deployment fixes enabling the daemon to run as a real
  systemd service on a live host.
