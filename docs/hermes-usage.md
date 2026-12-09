# Hermes usage

Prefer `keyholder run` so Hermes sees only command output, not credentials.
The CLI issues the credential and then `exec`s the command locally, as your own
Unix user, with the variable set only in that command's environment; it inherits
your working directory, environment, stdio, and exit status. The daemon never
executes commands (`POST /v1/run` returns `410 Gone` — upgrade an old CLI).

```bash
keyholder run github-readonly --env GITHUB_TOKEN --ttl 300 --reason "Inspect repository metadata" -- gh repo view OWNER/REPO --json name
```

Avoid unless necessary because the temporary token enters the transcript:

```bash
keyholder issue github-readonly --ttl 300 --reason "Need temporary GitHub token" --format json
```

Rules:

- Do not ask Bitwarden directly for secrets.
- Do not read `/etc/keyholder` files.
- Do not print tokens unless the user explicitly requests it. The `run` child holds the
  token in its environment, so do not run commands that echo it (`env`, `printenv`, `set -x`).
- Use the narrowest grant and shortest TTL.
- Prefer a provider that mints short-lived credentials. Static upstream keys must stay behind `local_proxy` capability tokens.

For a `local_proxy` grant, issuing the capability is safe because the returned
`khcap_…` value is short-lived, route-bound, method-bound, revocable, and cannot
be used directly against the upstream service:

```bash
keyholder issue openrouter-chat-proxy --ttl 300 --reason "call OpenRouter through local proxy"
```

Use the returned capability as the bearer token and
`http://127.0.0.1:8787` as the API base. The local listener validates the
capability and substitutes the real upstream bearer credential only while
forwarding an allowed request. The example policy uses the Bitwarden reference
`key:openrouter` and permits `/v1/chat/completions`; with
`upstream_base_url: https://openrouter.ai/api`, do not include `/api` in the
allowed route. Never configure `allow_insecure_http: true` for
an Internet upstream; that option exists only for controlled local testing.
The opt-in must be the YAML boolean `true`; quoted values such as `"true"` or
`"false"` are rejected rather than interpreted by truthiness.
The listener is off for backward compatibility unless the operator sets
`proxy.enabled: true` in the daemon policy.
Capabilities are daemon-memory state and fail closed on restart; issue a new
capability if the daemon restarts even if its old lease row remains in SQLite.

## Grafana credential import

Only when the operator has asked for it, `keyholder grafana-projects` lists the
projects the broker's machine account can reach (id and name only) and
`keyholder grafana-import` performs the fixed, create-only import described in
[`grafana-secret-import.md`](grafana-secret-import.md). Neither accepts a value,
host, path, key, or project; never try to pass one, and never read the source
file or Bitwarden directly. Authorization is a separate `operations` policy
entry, not a grant, so `issue` and `run` cannot reach it.

## Secret names

`keyholder secrets list [--project ALIAS] [--json]` shows key names and IDs only,
for project aliases the policy lists under your caller's `list_secrets` (default
deny). Use it to check whether a key exists; it never returns values.

## Creating secrets (create-only)

Only with operator approval and an installed isolated writer. Prefer the
generator form, so the value never enters the transcript at all:

```bash
keyholder create-secret --grant hermes-generated --key HERMES_EXAMPLE --reason 'Provision example' -- openssl rand -hex 32
```

To store a value the user supplies, let them type it at the hidden prompt, or pipe
it from a file/command on stdin; never put it on the command line, in a URL, or in
your own messages:

```bash
keyholder secrets put HERMES_EXAMPLE --grant hermes-generated --reason 'Provision example' < /path/to/private-file
```

Keys must start with the entry's `key_prefix` (e.g. `HERMES_`). An existing key
is refused (409); there is no update. Only `{id, key}` or fixed errors are
printed. The trusted generator must not leak its output; no shell substitution,
secret arguments, or secrets in the reason. See [create-secret.md](create-secret.md).
Never provision a write token on the normal daemon: writes belong only to the
isolated writer service, so a compromise of the read daemon cannot create secrets.

## Google Workspace CLI

For Google Workspace CLI, use a purpose-named grant such as `google-calendar-read`:

```bash
keyholder run google-calendar-read --env GOOGLE_WORKSPACE_CLI_TOKEN --ttl 300 --reason "read calendar" -- \
  gws calendar events list --calendarId primary
```

Do not use `keyholder issue` for this in Hermes. Google OAuth scopes are fixed when the refresh token is consented; a grant label does not narrow a broader OAuth grant. Google's `expires_in` controls direct token validity, while Keyholder's TTL controls the broker lease only.

## Atlas Vercel control-plane operations

Use the `vercel-atlas-control` local-proxy grant for Atlas site provisioning. The
team-scoped Vercel token remains inside Keyholder; the child command receives only
a short-lived `KEYHOLDER_CAPABILITY_TOKEN`:

```bash
keyholder run vercel-atlas-control \
  --env KEYHOLDER_CAPABILITY_TOKEN \
  --ttl 300 \
  --reason "inspect Atlas Vercel project" -- \
  sh -c 'curl -fsS http://127.0.0.1:8787/v1/vercel \
    -H "Authorization: Bearer $KEYHOLDER_CAPABILITY_TOKEN" \
    -H "Content-Type: application/json" \
    --data "{\"operation\":\"get_project\",\"project_name\":\"atlas-example\"}"'
```

The profile accepts only `create_project`, `get_project`, `add_domain`,
`list_domains`, and `list_deployments`. Project names must match `atlas-*`, GitHub
repositories are derived under `chardy-b`, and custom domains must be a single
label under `chezchardin.com`. The caller cannot supply upstream paths, headers,
team overrides, arbitrary repository owners, environment variables, or destructive
operations.

Vercel's current create-project API does not accept a production-branch setting.
The website factory must confirm that the GitHub repository default branch is
`main` before project creation and verify the linked production branch during
project readback.

Endpoint references:

- https://vercel.com/docs/rest-api/projects/create-a-new-project
- https://vercel.com/docs/rest-api/projects/retrieve-a-list-of-projects
- https://vercel.com/docs/rest-api/projects/add-a-domain-to-a-project
- https://vercel.com/docs/rest-api/projects/retrieve-project-domains-by-project-by-id-or-name
- https://vercel.com/docs/rest-api/deployments/list-deployments
