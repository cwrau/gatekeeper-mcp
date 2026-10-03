# gatekeeper-mcp

A host-side MCP server that lets a sandboxed coding agent commit, push, open pull/merge requests and merge them without ever holding a credential. The host keeps the git identity, the signing key and the `gh`/`glab` logins: author and committer always come from the host user's global (or `includeIf`) git config, and a repository-local `user.*` is ignored. Every action is checked against a tiered policy and written to an audit log. Dangerous actions wait until a human approves them out of band, and a merge also needs an approving review from someone other than the author and the host user.

Gatekeeper can also proxy the host's existing MCP servers (stdio, http and sse), so the sandbox never holds their credentials. Their tool calls go through the same policy, approval and audit as the git tools (see [Upstream MCP servers](#upstream-mcp-servers)).

One static Go binary. Three listeners: MCP over streamable HTTP for the sandbox, a loopback-only approval page, and an admin API on a unix socket used by the CLI.

## Tools and default tiers

Tiers: 0 runs and is logged, 1 runs, is logged and sends an info notification, 2 waits for human approval, deny refuses. The first matching rule wins. Profile rules are checked before global rules, and anything no rule matches is denied. With `examples/gatekeeper.yaml`:

| Tool | Tier |
|---|---|
| `git_commit` (staged changes, signed on the host) | 0 |
| `git_fetch` (allowlisted remote, into `refs/remotes/<remote>/`) | 0 |
| `git_push` force, or to a protected branch | 2 |
| `git_push` to an upstream on a host where the policy lists a fork remote | 2 |
| `git_push` to a fork, or to an upstream on a host without a fork entry | 1 |
| `pr_create`, `pr_comment` | 1 |
| `pr_merge` | 2, and only after the four-eyes check passed |

A push sends the commit that the branch pointed to when the request was checked, and a forced push uses a lease on the remote tip that was shown. Both are re-checked after approval. If anything changed, the push is refused with "state changed since approval was granted". `pr_merge` pins the PR head commit in the same way. Remotes are named by the agent, but git always gets the remote's validated URL, never the name. A remote must match an allowlisted `host` and `path` in the policy.

These tools are served at `/mcp`. Registered upstream MCP servers are served at `/mcp/<name>`, and their calls are tiered by the `mcp:` policy section instead of `rules`.

## Integration contract

An integrator, for example a sandbox manager plugin, must:

1. Register each sandbox session: `gatekeeper session register -label NAME -map /workspace=/home/me/proj [-map ...] [-expires 24h]`. The JSON on stdout holds the session `id` and its `token`. The token is shown exactly once, and the server stores only its SHA-256. Host paths are resolved through symlinks at registration time. They must be existing directories, must not be `/`, and must neither be nor contain the directories that hold the admin socket, the state database (`state_db`), the legacy `sessions_path`, the audit log or the config file, nor the host user's `~/.gitconfig`, `~/.ssh` or the `git`, `gh` and `glab-cli` config directories. They also must not equal, contain or lie inside the stdio upstream working directory `<state dir>/upstream` (`<state dir>` is the directory of `state_db`). That check is a guard rail, not a complete list (see step 4). A linked worktree needs both the worktree and the main repository mapped, because its common git dir lives in the main repository.
2. Register upstream MCP servers (optional): `gatekeeper upstream set SESSION < definitions.json`. The input is a JSON object of name to standard MCP server entry, or an `mcpServers` document. It replaces the session's whole set and is idempotent, so call it on every launch and resume. The server stores the definitions in its state database. Each upstream is then served at `<listen.mcp>/mcp/<name>` with the same bearer token. Tool names and schemas are the upstream's own.
3. Inject the token into the sandbox and configure the MCP client to send `Authorization: Bearer <token>` to `listen.mcp` and to each `listen.mcp/mcp/<name>`. Every request is authenticated. A request that carries an `Origin` header is refused (403).
4. Mount every mapped repository live and read-write, so the sandbox's `.git` is the same set of files as the host checkout. Never expose any of these to the sandbox read-write (and the credentials not at all): the gatekeeper config file and its directory, `~/.gitconfig`, `~/.config/git`, `~/.ssh`, `~/.config/gh`, `~/.config/glab-cli`, any other credential store (gpg, password managers, cloud CLIs), `$HOME` itself, the admin socket's directory and the state directories, or any ancestor of them. That includes the state database (`state_db`), its directory with the `-wal` and `-shm` files, and `<state dir>/upstream`: the database holds upstream secrets in plain form. Stdio upstreams run on the host with their secrets in the environment, so a sandbox must not be able to write any directory they execute code from either: the `upstreams.path` directories (the example below includes `~/.local/bin`) and the package-manager caches and global install locations that the upstream commands use (`~/.npm/_npx`, `~/.cache/uv`, global `node_modules`, pipx and venv directories). Whatever a sandbox can write there runs on the host the next time an upstream starts. The integrator, for example the AoE plugin, must keep these out of its mounts. A sandbox that can write the host's git, ssh or forge config, or the gatekeeper's policy, gets host code execution or credentials.
5. Revoke the session when the sandbox goes away: `gatekeeper session revoke ID`. Revocation cancels the session's pending approvals, deletes its upstream definitions and stops its upstream connections. A later tier 0 or 1 call of the session is refused at decision time, and a tier 2 request that is still in flight is refused before it can ask for approval and again before an approved action runs. An action that is already running is not canceled; it runs to completion (bounded by 10 minutes).

A tier 2 call blocks until it is decided or `approval.timeout` (default 10 minutes) passes. Set the MCP client's tool-call timeout above that, for example `MCP_TOOL_TIMEOUT=900000` (milliseconds) for Claude Code.

## Approvals

For a tier 2 action the server runs `notify_command`. The command gets no arguments from the request. The data is passed in the environment: `GATEKEEPER_KIND` (`approval`, `info` or `alert`), `GATEKEEPER_APPROVAL_ID`, `GATEKEEPER_SUMMARY` (sanitized and truncated), `GATEKEEPER_TIER` and `GATEKEEPER_URL` (approvals only). The rest of the server's environment is passed through as well. Approve in either of two ways:

- Approval page: `GATEKEEPER_URL` is `<approval.base_url>/a/<uuid>`. The URL works once and expires with the approval. `GET` shows the complete action, with every invisible, bidi or control character rendered as a visible marker such as `⟦U+202E⟧`. Only `POST` decides. Unknown, used and expired URLs return the same 404.
- Admin CLI: `gatekeeper pending` lists every pending action in full. `gatekeeper approve ID` and `gatekeeper deny ID` first print the complete pending action to stderr, then ask `Approve? [y/N]` (or `Deny? [y/N]`). The prompt needs both stdin and stderr to be terminals (checked with the `TCGETS` ioctl on Linux; elsewhere any character device counts); otherwise they refuse unless `-yes` is given. The answer is at most 16 bytes. All CLI output is pretty-printed JSON. Untrusted invisible and bidi characters appear as `\u` escapes.

The admin socket defaults to `-socket`, then `$GATEKEEPER_SOCKET`, then `$XDG_RUNTIME_DIR/gatekeeper/admin.sock`. It is never a relative path.

A tier 1 action sends an `info` notification after it ran. Detected repository tampering revokes the session, cancels its pending approvals and sends one `alert` notification (no approval id) naming the revoked session.

At most 8 approval notifications run at once. Beyond that a notification is dropped and logged; the approval stays pending and `gatekeeper pending` still lists it.

## Upstream MCP servers

Gatekeeper can connect to MCP servers on the host and offer their tools to a session, so the credentials those servers need stay on the host. Every call goes through the same gate as the git tools: a decision from the `mcp:` policy section, an audit record and, at tier 2, human approval.

### Registration

```
gatekeeper upstream set [-socket S] [-f FILE] SESSION
gatekeeper upstream list [-socket S] SESSION
```

`upstream set` reads a JSON object of name to definition from stdin or `FILE` (at most 64 KiB) and prints the resulting list in the same shape as `upstream list`. A document of the form `{"mcpServers": {...}}` is accepted too, but only as the sole top-level key. The input replaces the session's whole set atomically, so repeating it changes nothing. `{}` clears the set. `null` and non-objects are refused. Invalid input never changes the stored set. A session has at most 64 upstreams, and names match `[a-z0-9][a-z0-9_-]{0,63}`. If a key appears twice in the JSON, the last one wins; the stored canonical form is what runs.

A definition is either a stdio server or a remote one:

```json
{
  "home-assistant": {
    "command": "/home/me/.local/bin/ha-mcp",
    "args": ["--stdio"],
    "env": {"HASS_TOKEN": "..."}
  },
  "docs": {
    "type": "http",
    "url": "https://mcp.example.com/mcp",
    "headers": {"Authorization": "Bearer ..."}
  }
}
```

stdio takes `command`, `args` and `env` (`type` is optional). `http` and `sse` take `type`, `url` and `headers`. Mixing the two shapes is refused. The only accepted types are `stdio`, `http` and `sse`; `streamable-http` is refused. Unknown fields are rejected too, for example `cwd`, `timeout` or `disabled`. OAuth-authenticated remote servers cannot be registered, because only static headers are supported.

Limits per definition:

- `command`: at most 4096 bytes. `args`: at most 256 entries of at most 8 KiB each.
- `env`: at most 256 entries. Names match `[A-Za-z_][A-Za-z0-9_]*`, values are at most 8 KiB.
- `url`: at most 4096 bytes and an absolute http(s) URL. `headers`: at most 64 entries, values at most 8 KiB and without control characters other than tab, and without DEL (0x7F).

`upstream list` prints each upstream's name, type and a 12-character hex fingerprint of its definition. No command, URL, header or env value appears in the CLI output, the admin API, the audit log or gatekeeper's log lines. The values do exist in the database in plain form (see Configuration) and, for a running stdio upstream, in its `/proc/<pid>/environ` and `cmdline`, which processes of the same user can read.

Registering a stdio upstream is code execution as the host user. The admin socket is the only way to register one.

### Endpoints

Each registered upstream is served at `<listen.mcp>/mcp/<name>` with the same bearer token as `/mcp`. `/mcp` keeps serving the git and forge tools. An invalid name, an unknown upstream, an upstream of another session and `/mcp/<name>/extra` all give the same plain 404, after the Origin (403), bearer (401), method (405) and body size (413) checks.

Tool names and input schemas are the upstream's own. Tools whose names do not match `[A-Za-z0-9_.-]{1,128}`, or whose input schema is not an object, are skipped. Only tools are forwarded. Resources, prompts, sampling, elicitation and notifications are not. The endpoint is a stateless, POST-only server, so nothing is ever pushed to the agent. A `tools/list_changed` notification from the upstream only marks gatekeeper's cached tool list stale, and a changed list shows up on a later request. An unreachable upstream gives an empty tool list, not an error.

Failures that originate in the upstream reach the agent as fixed texts: `upstream unavailable`, `upstream capacity reached` and `upstream rejected the call: code N`. Upstream-provided error text is not forwarded. The agent can also see `upstream call aborted: <context error>`, `result is larger than 4 MiB`, `result could not be encoded`, and the refusal texts of the gate and the policy, for example the `mcp:` rule reasons that name the server and the rule index.

Tool results, tool descriptions and annotations are the upstream's own and are passed on unmodified: gatekeeper does not filter prompt-injection content in them.

### Policy

```yaml
mcp:
  home-assistant:
    default: 2             # optional, 2 if absent
    rules:
      - tool: ha_get_*
        tier: 0
      - tool: ha_call_service
        args:
          domain: [light, switch]
        tier: 1
      - tool: ha_restart
        tier: deny
```

- The first matching rule wins. `tool` and the `args` patterns are globs: `*` matches any run of characters (including `/`, newline, comma and every other separator, so `light.*` matches `light.x\nlock.door`) and `?` matches one character. A pattern is printable ASCII without `[`, `]` and `\`, and it cannot be empty.
- `args` maps a top-level argument name to a list of patterns. A rule matches when the tool matches and every named argument is present and matches one of its patterns.
- A string argument is compared by its decoded text, a boolean as `true` or `false`, and a number by its exact decimal value, so `1e3`, `1000.0` and `1000` are the same, and the string `"1000"` matches the same patterns as the number. Objects, arrays and null are not scalars: a rule that names such an argument does not match, and neither does a rule that names an argument the call lacks. A deny rule keyed on an object, array or null argument can therefore never match.
- A call with a top-level key that differs from a policy argument name only in case or Unicode folding is denied outright, and no rule is tried.
- A call that no rule matches runs at the server's `default`, tier 2 if unset. A registered upstream without an `mcp:` entry runs everything at tier 2. An `mcp:` entry for a name nobody registered is allowed.
- Tiers are the plain scalars `deny`, `0`, `1` and `2`. A malformed rule or glob is a config load error. There are no per-profile overrides for `mcp:`.
- A tool that an unconditional rule (one without `args`) or the default sets to `deny` is left out of `tools/list`. That only hides the tool. The decision on every call is authoritative, so a rule with `args` can still allow a call to a hidden tool.
- A rule keyed on an argument name sees only the exact spelling, and a call that uses a case-folded spelling is denied outright. An upstream that maps other spellings onto the same parameter, such as `dryRun` for `dry_run` or `-` and `_` folding, can skip a conditional deny rule. It can also defeat an allow rule: if the upstream folds `-` and `_` and the last value wins, `{"dry_run":"true","dry-run":"false"}` runs with `dry_run` false after an allow rule matched `dry_run=true`. For dangerous tools, prefer `default: deny` with explicit allow rules, and an upstream that rejects unknown or duplicate spellings of a parameter.

### Approval and audit

The human sees the server name, the tool name and the complete arguments as indented JSON, sanitized like all approval text. Arguments whose indented form is over 16 KiB are refused, never truncated. A result over 4 MiB is refused too, but only after the call has already run: at tier 2 the human approved a call whose result is then discarded. What runs is what was approved: the same content is shown (as indented JSON), hashed for the audit (as a sorted-key re-encoding) and sent to the upstream (the original bytes).

The arguments must be one JSON object. A call is refused before any decision if it has any of these problems, because gatekeeper and the upstream could otherwise read the arguments differently:

- `null`, a non-object or trailing data, invalid UTF-8, or more than 256 top-level keys.
- Duplicate top-level keys, including keys that differ only in case or Unicode folding.
- A top-level key with a control character (tab included), U+007F or U+FFFD. A top-level string value with a control character other than tab, newline and carriage return, or with U+007F or U+FFFD.
- A top-level number literal over 64 bytes or with an exponent above 400.

The value and number checks apply to top-level scalars only. Strings and numbers inside nested objects and arrays are passed on as they are, and the `mcp:` rules cannot match them.

The tier 1 info notification shows only `mcp:<server>/<tool>` and the argument names. The tier 2 approval notification summary includes the argument text, truncated, like the git tools do. The full text is on the approval page and in `gatekeeper pending`.

Audit records of a proxied call have the tool `mcp:<server>/<tool>` and the facts `server`, `tool`, `arg_names` and `args_sha256`, the SHA-256 of the arguments with sorted keys. They never contain argument values or upstream secrets.

### Process model

- A stdio upstream is started lazily, once per session, as the host user. Its working directory is `<state dir>/upstream/<session id>/`, where `<state dir>` is the directory of `state_db`. Both levels are mode 0700 (an existing directory is tightened to 0700 too) and the per-session directory is created on the first start. Each session gets its own, so state an upstream writes relative to its working directory (memory files, browser profiles, `.npmrc`, `node_modules`) never reaches another session. The directory is deleted when the session is revoked, expires or is swept as inactive, but kept while the session lives, across idle stops and `upstream set`. Its environment is only `HOME`, `USER`, `LANG` (`C.UTF-8` if gatekeeper has none) and `PATH` plus the definition's `env`; nothing else is inherited. `upstreams.path` is both the `PATH` it gets and where a bare command name is searched, so use absolute directories. Relative entries are skipped. It defaults to gatekeeper's own `PATH`.
- Connections are dropped, and on Linux the stdio process group is killed, on revoke, detected tampering, expiry and shutdown. An idle stdio upstream is stopped after `upstreams.idle_timeout`. It loses its state and starts again on the next call. A revoked or expired session can no longer create or use upstream connections.
- When `upstream set` replaces a session's set, the upstreams that were removed (including by `{}`) or whose definition changed are stopped right after the response, in the background, and their stdio process groups are killed. Unchanged upstreams keep their connection and their process. A request that read the old set just before the replacement can still start the old upstream again; it then stops at the idle timeout, or when the session ends.
- At most `upstreams.max_processes` stdio processes run at once; more calls fail with `upstream capacity reached`. Connecting times out after 30 s. A failing upstream is retried with exponential backoff from 500 ms up to 30 s.
- http and sse upstreams connect from gatekeeper, so a URL that only the host can reach works from inside the sandbox. The stored headers go only to the definition URL's own scheme and host:port. An SSE `endpoint` event that names another origin is refused, and a default port written out explicitly counts as a different origin. Redirects are not followed. `HTTP_PROXY` and `HTTPS_PROXY` from gatekeeper's environment are honored, so such a proxy sees the headers of plain http upstreams.
- A stdio server runs with the host user's `HOME` and full access to the host. Gatekeeper does not confine it. A server that takes file paths (a filesystem MCP, for example) sees host paths, not container paths, and the agent can pass it any host path, unless the server itself or an `mcp:` `args` rule restricts that. Keep such servers inside the sandbox instead.

### Configuration

```yaml
sessions_path: /home/me/.local/state/gatekeeper/sessions.json
state_db: /home/me/.local/state/gatekeeper/gatekeeper.db   # optional
upstreams:                                                  # all optional
  idle_timeout: 30m
  max_processes: 32
  path: /home/me/.local/bin:/usr/bin
```

- `state_db` holds the sessions and the upstream definitions in one SQLite database. It defaults to `gatekeeper.db` next to `sessions_path`. Tokens are stored as their SHA-256 only. The upstream definitions, including their secrets, are stored in plain form. This is gatekeeper's first at-rest store of secrets: the database, its directory, the `-wal` and `-shm` files and `<state dir>/upstream` must never be visible to a sandbox. The database file is created with mode 0600, in a 0700 directory if gatekeeper creates it; an existing directory keeps its mode. Revoking a session deletes its upstreams in the same transaction. An expired session is refused at once by the token lookup, but its row and its upstreams are deleted by the sweep that runs once a minute.
- `sessions_path` is only the one-time import source. At startup, if the import was not done before and the file exists, its sessions are imported in one transaction and the file is renamed to `<sessions_path>.imported`. It is never deleted. The transaction also records the import in the database (the `legacy_imported` row in `meta`), and a recorded import is never repeated: a leftover file, for example after a failed rename, is ignored and cannot bring back a revoked session. A failed rename of a leftover file only logs a warning. A malformed file, or an entry without `id`, `token_hash` or `path_map`, aborts startup with an error and changes nothing.
- `upstreams.idle_timeout` (default 30m; `0s` never stops idle upstreams), `upstreams.max_processes` (default 32, 1 to 1024) and `upstreams.path` (default: gatekeeper's own `PATH`; absolute, clean directories separated by `:`). Changing any of them needs a restart.

## Deployment

Copy `examples/gatekeeper.yaml`, adjust it, and run the server as the host user, the one who owns the git, `gh` and `glab` credentials. A systemd user unit ships in `contrib/systemd/gatekeeper-mcp.service`. Put the built binary at `~/.local/bin/gatekeeper` and install the unit with `systemctl --user link contrib/systemd/gatekeeper-mcp.service`:

```ini
[Unit]
Description=gatekeeper-mcp host-side MCP action server

[Service]
ExecStart=%h/.local/bin/gatekeeper serve
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
```

The unit deliberately has no `[Install]` section. Wiring it into boot (a `WantedBy=`, or a `Wants=` from one of your targets) is your choice.

- `listen.mcp` must be reachable from the sandbox network, for example the docker bridge address. `listen.approval` must be a loopback address. `localhost` is bound as `127.0.0.1` and never resolved. Route the approval path to it through a reverse proxy or tunnel. The sandbox can reach that public hostname too, so the UUID in the URL is the only barrier. Put access control in front of the route; Cloudflare Access is the recommended option.
- With rootless podman and pasta the sandbox only reaches the host through `host.containers.internal`, which lands on the host's LAN address, never on loopback. `contrib/systemd/gatekeeper-mcp-proxy.socket` covers that without hardcoding an address: it listens on port 8787 on every interface and forwards through `localhost-proxy@8790.service` (systemd-socket-proxyd to `127.0.0.2:8790`), so set `listen.mcp: 127.0.0.2:8790`. The bearer token is then the only barrier on the network, so keep session expiries short. Point the sandbox at `http://host.containers.internal:8787/mcp`.
- If you set `approval.client_ip_header` (for example `CF-Connecting-IP`), the proxy must overwrite that header, otherwise a client can pick its own rate-limit key. Behind a tunnel without the header, every client shares the proxy's address and one client can use up the page's rate limit (`approval.rate_limit` requests per minute per client) for everyone.
- `audit_path`, `sessions_path`, `state_db` and `listen.admin_socket` must be absolute and clean. Missing directories are created with mode 0700. An existing audit or socket directory must not be accessible to group or others, and the socket directory must be owned by the server's user. The audit log and the state database are mode 0600. Sessions and upstream definitions live in the state database (see [Configuration](#configuration)); `sessions_path` is only read once, to import an old session file.
- The server sets its own HTTP timeouts. The MCP listener has no write timeout, because a call can wait for approval. Header read timeout is 10 s and idle timeout 60 s. The approval page has 10 s header, 15 s read, 30 s write and 60 s idle timeouts. Nothing logs requests or headers.
- `SIGHUP` reloads the config file. Rules, remotes, profiles, `repo_config_allow` and the `mcp:` policy section (the proxy reads the policy on every call) apply to the next call. Listener addresses, the state paths (including `state_db`), `notify_command`, the `approval` settings, the `limits` and the `upstreams` settings need a restart; the server logs which of them changed. An invalid file keeps the running config.
- `SIGINT`/`SIGTERM` shut down: the listeners stop accepting, waiting approvals are canceled, running actions get a 10 s grace period and are then canceled, in-flight handlers and notifiers are awaited (bounded), then the upstream pool closes, then the audit log, and the session database last. The admin socket is removed. A shutdown takes up to about 17 s (10 s grace period, 2 s margin, 5 s wait for handlers), plus up to 30 s more if the upstream pool has to wait for an upstream that is still connecting (the connect limit).
- At startup and then hourly, stale per-call shadow git directories older than one hour are removed.

## Rate limits

Each session has two token buckets, both configured under `limits:`:

- `tool_calls_per_minute` (default 120, at most 6000; burst min(30, rate)) charges every tool call before its input is checked, so rejected calls count too.
- `tier2_requests_per_minute` (default 6, at most 600; burst min(3, rate)) charges every tier 2 request that would ask a human. A tier 2 push or merge first checks this limit and the pending cap, without charging, before it runs any git, `ls-remote` or forge lookup.

`0` or an unset key means the default. Changing a limit needs a restart. A refused call gets the generic error `rate limit exceeded; slow down` and an audit record with decision `rate-limited`. Only the first refusal per session and limit within a minute is written; it carries the number of refusals skipped since the previous record as the fact `suppressed`. The per-session pending cap (3) also counts the session's approvals that were denied, timed out or canceled within the last minute, so a cancel-and-retry loop cannot keep notifying the human. Limiter state of a revoked or long idle session is dropped.

## Security notes

- The sandbox controls everything in the mounted repository. Host git never runs against the repository's own git dir. Each call gets a private shadow `GIT_DIR` with a config generated from a few verified values, hooks disabled (`core.hooksPath=/dev/null`), a scrubbed environment, `GIT_CONFIG_NOSYSTEM=1`, and only the https and ssh transports. Repo-local config is checked against a fail-closed allowlist. `repo_config_allow` extends the allowlist, but the hard denylist cannot be overridden. The defaults include tool metadata such as `remote.*.gh-resolved` and `branch.*.vscode-merge-base`. `core.hooksPath` is accepted and ignored, because hook managers (pre-commit, husky, lefthook) set it and it can never take effect on the host. Hooks, `info/attributes`, `config.worktree` and repo-defined filters never take effect on the host.
- Hooks never run on the host. Run pre-commit and similar checks inside the sandbox before calling `git_commit`.
- The shadow directories live in `<parent of the mapped root>/.gatekeeper-shadow`. That keeps them in the same tree as the repository, so the host's `includeIf "gitdir:..."` identity and signing rules still apply. The directory must be writable by the host user and must not be inside any session's mapped root, or calls for that root are refused. Map the repository directory itself, not its parent.
- Approval facts are bounded. Titles over 256 characters and texts or facts over 16 KiB are rejected rather than truncated, so the approver always sees everything.
- Errors and git output returned to the agent have every host path under a mapped root (or `~`) rewritten to its container path, and every other absolute path replaced by `<host path>`. A path token ends at whitespace, so the part after a space of an unmapped host path that contains spaces can still reach the agent. Audit records keep host paths. The audit log (JSON Lines) never contains tokens or approval URLs. Every action is recorded in two phases: a `decision` record before it runs, and if that record cannot be written the action is refused; then a `result` record afterwards.
- Tier 2 approvals are capped at 3 pending per session and 20 overall. Approvals of a session that were denied, timed out or canceled within the last minute count against its cap.
- Audit growth: a fact value longer than 512 bytes is stored in the audit log as its first 256 bytes (cut back to a character boundary) followed by `…[N bytes, sha256:<hex>]` of the whole value. Approval pages, `gatekeeper pending` and the approval hash always use the full text. With the rate limits this bounds what one session can add to the log per minute: at most `tool_calls_per_minute` calls, each with records of a few KB. The log is never rotated by the server: rotate it externally with copy and truncate, because the server keeps the file open.
- `git_fetch` uses the host's credentials, so it gives the sandbox read access to every repository that matches an allowlisted `host` and `path` glob, not only to the repositories it was given. Keep the globs narrow.

## Residual risks

- GitHub comment and PR text can trigger third-party bot commands, for example `@dependabot merge`. This is not blocked. GitLab quick actions are blocked: any line starting with `/` is refused.
- Any process running as the same uid that can reach the admin socket has full admin rights: it can register sessions and approve actions. Never mount the socket's directory or any ancestor into a sandbox. Root (uid 0) is rejected by the socket's peer check, so run the CLI as the host user. Only the socket's own directory is checked for ownership and mode. Directories above it are not.
- Repository swaps during commit and fetch are detected, not prevented. Identity is checked right before git starts and again after it exits. A detected change revokes the session. A symlink swap that exists only while git runs is missed, and can make host git commit or fetch in another repository the host user can reach. That never gives code execution or credential access, because git only sees the generated shadow config with hooks disabled. Pushes are bound to a commit id read through `os.Root` beneath the mapped root, so content from another repository can only be pushed if that repository already contains the approved commit.
- Fork over-denial: `fork_exists` is derived from the policy, never from the repository. An upstream push counts as having a fork whenever the policy lists any `role: fork` remote on the same host, whether or not this repository has one. With the example rules, every upstream push to github.com is therefore tier 2. A policy that maps `fork_exists: true` to `deny` denies all of them. Put a more specific rule earlier if you need something else.
- The default protected branches are only `main` and `master`. Setting `protected_branches` on a remote replaces that default instead of extending it.
- GitLab MR creation supports same-project branches only. GitLab's API does not tie approvals to a commit, so four-eyes merges on GitLab require the project setting `reset_approvals_on_push`. Without it the merge is denied. `pr_merge` approval facts do not include the PR's base branch or title, so the policy cannot tier merges by target branch.
- Repositories with `objects/info/alternates` (clones made with `--shared` or `--reference`), symlinked refs or objects, or the reftable ref format are refused. Shallow repositories may fail to push or fetch, and reflogs are not written.
- Filter drivers from the host's global git config (for example git-lfs) still run when the work tree's `.gitattributes` names them. Repo-defined filters and `info/attributes` stay inert.
- The approval page's UUID is the only barrier on a public tunnel. Put access control in front of it.
- Remote hosts are matched by name, as plain strings. IP literals and numeric host forms are not normalized, so allowlist hosts by name. IPv6 remote hosts are not supported.
- A non-default port is part of the host. Write it in the policy as `host: gitlab.example.com:2222`. Default ports (22 for ssh, 443 for https) are dropped. Ports with leading zeros never match, which fails closed.
- The MCP listener has no rate limit for failed authentication. Tokens are 256-bit random values. Limit connections with a firewall or connection cap if the listener is exposed beyond the sandbox bridge.
- After approval, an action runs to completion even if the agent disconnects, bounded by 10 minutes. The result is then only in the audit log. Shutting down during a remote merge can record `failed` for a merge that did land. Killing the process mid-action leaves a `decision` record without a `result`. The audit log is not fsynced.
- For a tier 2 force push, the remote tip is looked up with the host's credentials (`git ls-remote`, read only) before the human decides, and a tier 2 merge reads the PR's reviews from the forge. Both happen only when the tier 2 rate limit and the pending cap would let the request through.
- `notify_command` gets the server's full environment. On timeout or shutdown only its direct child process is killed; processes it started can outlive the server.
- Every revoked session id stays in the approval manager's revoked set for the lifetime of the process (one short string per revoked session).
