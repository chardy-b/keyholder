# Isolated, opt-in secret creation

Two create-only client forms talk to the isolated writer socket:

```sh
# 1. Generator: the value never exists outside the generator and this request.
keyholder create-secret --grant hermes-generated --key HERMES_EXAMPLE \
  --reason 'Provision example' -- openssl rand -hex 32

# 2. Supplied value: hidden prompt on a TTY, otherwise stdin. Never argv.
keyholder secrets put HERMES_EXAMPLE --grant hermes-generated --reason 'Provision example'
keyholder secrets put HERMES_EXAMPLE --grant hermes-generated --reason 'Provision example' < private-file
```

`secrets put` reads at most 16 KiB (plus one trailing LF, removed unless
`--raw`). Stray positional arguments or unknown options (for example a value
mistakenly typed on the command line) are a fixed usage error that never echoes
them. Same value rules and output as below.

Reading key names (never values) is separate and lives in the main daemon:
`keyholder secrets list [--project ALIAS]`, authorized by `list_secrets` in
`/etc/keyholder/policy.yaml`. The writer has no listing route.

The CLI runs the trusted generator **locally as the caller**, without a shell.
It discards stdin/stderr, privately captures stdout in memory, and terminates
the generator process group on overflow or a fixed 10-second total deadline.
No request is sent unless the generator exits successfully. The hard stdout
limit is 16384 bytes **before** removing exactly one final LF (unless `--raw`).
The resulting value must be nonempty UTF-8 without NUL. CR, other whitespace,
and embedded newlines are preserved. This is a text-secret interface, not a
binary-file uploader. The generator must not leak by its own side effects.

The value is sent only in the body of an authenticated local Unix-socket
request, never in arguments, environment, files, audit, or terminal output.
Do not use shell substitution, secret literals in generator arguments, or
secrets in `--reason`. The free-form reason is validated but deliberately
**not persisted**, including in the Bitwarden note (which is constant).
Output is only JSON `{ "id": "<new UUID>", "key": "HERMES_EXAMPLE" }` or a
fixed error; raw responses and exception details are never printed.
No automatic retry or deletion is performed after ambiguous writes.

## Why a separate service is mandatory

The ordinary daemon holds the read credential and serves every grantee. It no
longer executes caller commands (`keyholder run` execs client-side as the
caller), but any future bug, debug path or co-hosted helper under the
`keyholder` UID would expose whatever that service can read. Keeping the write
credential out of it limits a compromise to one capability.
**Never add a write credential or writer drop-in to `keyholder.service`.**

The maintained [writer unit](../packaging/keyholder-secret-writer.service) runs
as its own user **and primary group**, `keyholder-secret-writer`, with a distinct
credential directory, root-managed policy, socket and audit directory. Its
`--secret-writer-only` mode dispatches only `POST /v1/create-secret`: no grants,
issue, run, revoke or Grafana operations, and no proxy listener even if policy
accidentally enables one. Writer startup refuses root or the `keyholder` user.
The normal daemon does not expose create-secret. Do not co-host other command
execution under the writer UID or grant the main daemon membership in the
writer group. `keyholder` peer requests are always denied, even if a policy
entry mistakenly includes them.

`keyholder-clients` only permits reaching the socket; it does **not** authorize
creation. Each request still uses kernel `SO_PEERCRED` username → configured
profile → named `secret_creates` entry. These entries are separate from ordinary
`grants`, so they cannot be issued or run. The daemon fixes project and uppercase
key prefix in policy; it accepts no project, credential or command from a client.

The create CLI defaults to `/run/keyholder-secret-writer/keyholder.sock`, not the
main socket and not ambient `KEYHOLDER_SOCKET`. An explicit global
`--socket PATH` before `create-secret` is the only override. Only point it to an
operator-controlled writer socket: it receives the generated value.

## Never write into the read project

The writer policy must declare `protected_projects`: the main daemon's
`bitwarden.project_id` plus the project of every UUID-referenced grant secret
(e.g. the one holding the GitHub App key). The writer refuses to start if the list
is missing, or if any `secret_creates` entry targets a protected project (or the
writer policy's own `bitwarden.project_id`); each request re-checks. The unit's
root `ExecStartPre=+` runs `keyholderd --secret-writer-only --check-config
--main-config /etc/keyholder/policy.yaml` on every start, adding the live main
policy's read and protected projects, so a later main-policy change fails closed.
`install.sh` runs the same check and stops/disables the writer if it fails. The
writer policy must also set `paths.audit_log` outside `/var/log/keyholder`.

This is defense in depth. The real boundary is in Bitwarden: **the writer's
machine account must have no access at all to the read project(s)**, only
read/write to the dedicated intake project. Grants should keep reading from the
read project; promote an intake secret by having the operator move/reference it.

## Installation with install.sh (recommended)

```sh
set -o pipefail
systemd-ask-password 'Writer machine-account token:' | \
  sudo packaging/install.sh --secret-writer-token-file -
```

This installs the writer sysusers fragment, `/etc/keyholder-secret-writer/`
(root:keyholder-secret-writer 0750), encrypts the token (root:root 0600), installs
the example writer policy only if none exists, installs the unit, and validates the
policy. A freshly installed example policy is not started: edit it (real intake
project, `protected_projects`), then `sudo systemctl enable --now
keyholder-secret-writer.service`. Later `sudo packaging/install.sh` runs keep the
writer updated while its credential exists; without the credential they remove a
stale writer unit. `keyholder.service` is never given a write credential, and a
rejected writer policy does not block the main service install.

## Manual operator installation

Reference commands equivalent to what `install.sh` does. Install
the updated Python package into the existing root-managed `/opt/keyholder/venv`
and entry points first (see README); do not start either service merely to test
this feature. The pinned Bitwarden SDK is used in-memory, not the `bws` CLI.

1. Review and install the separate sysusers file, then create only its identity:

   ```sh
   sudo install -m 0644 packaging/keyholder-secret-writer.sysusers.conf /etc/sysusers.d/
   sudo systemd-sysusers /etc/sysusers.d/keyholder-secret-writer.sysusers.conf
   sudo install -d -o root -g keyholder-secret-writer -m 0750 /etc/keyholder-secret-writer
   sudo install -o root -g keyholder-secret-writer -m 0640 \
     packaging/secret-writer.policy.example.yaml /etc/keyholder-secret-writer/policy.yaml
   ```

2. Edit the separate policy: replace the synthetic UUIDs (including
   `protected_projects`), select the smallest dedicated project, and keep the
   narrow prefix.
   The example contains no real IDs or credentials. Do not authorize `keyholder`.
   The caller also needs membership in `keyholder-clients` (new login required).

3. Provision a **separate project-scoped Bitwarden machine account** with
   **read/write** permission for that destination only, and **no access** to the
   main daemon's read project. Bitwarden privilege is
   not truly create-only: the account can read/write the project. Create-only
   behavior is a service-specific policy boundary; compromising this writer UID
   or credential compromises that project. Do not reuse the normal read token.
   Encrypt it interactively without printing it or creating a plaintext file:

   ```sh
   set -o pipefail
   systemd-ask-password 'Writer machine-account token:' | \
     sudo systemd-creds encrypt --name=bws-create-access-token - \
       /etc/keyholder-secret-writer/bws-create-access-token.cred
   sudo chown root:root /etc/keyholder-secret-writer/bws-create-access-token.cred
   sudo chmod 0600 /etc/keyholder-secret-writer/bws-create-access-token.cred
   ```

   The writer reads only `CREDENTIALS_DIRECTORY/bws-create-access-token`. Missing
   credentials fail closed; no fallback to `bws-access-token`,
   `BWS_ACCESS_TOKEN_FILE`, or an ambient access token. Systemd supplies the
   credential under this **separate service's** private credential directory.
   Never loosen its permissions or share that directory with the main daemon.

4. Install the unit for deliberate operator activation (not auto-enabled):

   ```sh
   sudo install -m 0644 packaging/keyholder-secret-writer.service /etc/systemd/system/
   sudo systemctl daemon-reload
   # Only after independent permission/policy review and authorization:
   sudo systemctl start keyholder-secret-writer.service
   ```

   The writer owns `/run/keyholder-secret-writer` and
   `/var/log/keyholder-secret-writer` (audit directory mode 0750, files 0600).
   Socket mode 0660, group `keyholder-clients`; the writer needs that supplementary
   group to chgrp its socket. Verify the regular daemon cannot read the writer's
   policy, credential or audit files and has no writer-group membership.
   No live credential or Bitwarden test is required for the synthetic test suite.

## Create-only behavior and limits

The daemon rejects existing exact keys in the destination before fetching their
values: even an identical value conflicts, so there is no equality oracle.
It never updates/deletes. A successful create is confirmed against the SDK's
value-free secret identifiers (id, key, project) before returning `{id, key}`;
the value is never fetched back. Pre-create
lookup/auth/policy failures say nothing was written. A create/readback failure,
worker loss or timeout says the secret **may exist**; check through an approved
operator workflow before retrying. Do not assume timeout means cancellation.

A durable metadata-only attempt audit is required before write. Outcomes record
fixed reason codes and policy metadata, never the input key, value or free-form
reason. The SDK runs in a short-lived, output-suppressed worker, killed/reaped at
a 60-second total deadline; IPC replies are bounded and strictly validated.
The daemon reads at most 102400 JSON body bytes in 5 seconds, rejects duplicate
fields, unknown fields and ambiguous HTTP framing. The Unix server serializes
requests, plus a create lock. This is **not an atomic global uniqueness guarantee**:
Bitwarden has no key uniqueness constraint; external writers or another service
instance can race the list/create. Use a dedicated project and a single writer
instance. A post-write audit failure can leave only the durable attempt record.

This prevents accidental transcript/log exposure, not inspection by root,
ptrace-capable processes, or processes sharing the caller/writer UID. Python
strings are not securely erased. Trusted generators and the CLI must run in an
appropriately protected caller environment; the unit disables core dumps.
