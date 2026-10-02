# gatekeeper-mcp

A host-side MCP server that lets a sandboxed coding agent commit, push, open pull/merge requests and merge them without ever holding a credential. The host keeps the git identity, the signing key and the `gh`/`glab` logins: author and committer always come from the host user's global (or `includeIf`) git config, and a repository-local `user.*` is ignored. Every action is checked against a tiered policy and written to an audit log. Dangerous actions wait until a human approves them out of band, and a merge also needs an approving review from someone other than the author and the host user.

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

## Integration contract

An integrator, for example a sandbox manager plugin, must:

1. Register each sandbox session: `gatekeeper session register -label NAME -map /workspace=/home/me/proj [-map ...] [-expires 24h]`. The JSON on stdout holds the session `id` and its `token`. The token is shown exactly once, and the server stores only its SHA-256. Host paths are resolved through symlinks at registration time. They must be existing directories, must not be `/`, and must neither be nor contain the directories that hold the admin socket, the session store, the audit log or the config file, nor the host user's `~/.gitconfig`, `~/.ssh` or the `git`, `gh` and `glab-cli` config directories. That check is a guard rail, not a complete list (see step 3). A linked worktree needs both the worktree and the main repository mapped, because its common git dir lives in the main repository.
2. Inject the token into the sandbox and configure the MCP client to send `Authorization: Bearer <token>` to `listen.mcp`. Every request is authenticated. A request that carries an `Origin` header is refused (403).
3. Mount every mapped repository live and read-write, so the sandbox's `.git` is the same set of files as the host checkout. Never expose any of these to the sandbox read-write (and the credentials not at all): the gatekeeper config file and its directory, `~/.gitconfig`, `~/.config/git`, `~/.ssh`, `~/.config/gh`, `~/.config/glab-cli`, any other credential store (gpg, password managers, cloud CLIs), `$HOME` itself, the admin socket's directory and the state directories, or any ancestor of them. A sandbox that can write the host's git, ssh or forge config, or the gatekeeper's policy, gets host code execution or credentials.
4. Revoke the session when the sandbox goes away: `gatekeeper session revoke ID`. Revocation cancels the session's pending approvals. A later tier 0 or 1 call of the session is refused at decision time, and a tier 2 request that is still in flight is refused before it can ask for approval and again before an approved action runs. An action that is already running is not canceled; it runs to completion (bounded by 10 minutes).

A tier 2 call blocks until it is decided or `approval.timeout` (default 10 minutes) passes. Set the MCP client's tool-call timeout above that, for example `MCP_TOOL_TIMEOUT=900000` (milliseconds) for Claude Code.

## Approvals

For a tier 2 action the server runs `notify_command`. The command gets no arguments from the request. The data is passed in the environment: `GATEKEEPER_KIND` (`approval`, `info` or `alert`), `GATEKEEPER_APPROVAL_ID`, `GATEKEEPER_SUMMARY` (sanitized and truncated), `GATEKEEPER_TIER` and `GATEKEEPER_URL` (approvals only). The rest of the server's environment is passed through as well. Approve in either of two ways:

- Approval page: `GATEKEEPER_URL` is `<approval.base_url>/a/<uuid>`. The URL works once and expires with the approval. `GET` shows the complete action, with every invisible, bidi or control character rendered as a visible marker such as `⟦U+202E⟧`. Only `POST` decides. Unknown, used and expired URLs return the same 404.
- Admin CLI: `gatekeeper pending` lists every pending action in full. `gatekeeper approve ID` and `gatekeeper deny ID` first print the complete pending action to stderr, then ask `Approve? [y/N]` (or `Deny? [y/N]`). The prompt needs both stdin and stderr to be terminals (checked with the `TCGETS` ioctl on Linux; elsewhere any character device counts); otherwise they refuse unless `-yes` is given. The answer is at most 16 bytes. All CLI output is pretty-printed JSON. Untrusted invisible and bidi characters appear as `\u` escapes.

The admin socket defaults to `-socket`, then `$GATEKEEPER_SOCKET`, then `$XDG_RUNTIME_DIR/gatekeeper/admin.sock`. It is never a relative path.

A tier 1 action sends an `info` notification after it ran. Detected repository tampering revokes the session, cancels its pending approvals and sends one `alert` notification (no approval id) naming the revoked session.

At most 8 approval notifications run at once. Beyond that a notification is dropped and logged; the approval stays pending and `gatekeeper pending` still lists it.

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
- `audit_path`, `sessions_path` and `listen.admin_socket` must be absolute and clean. Missing directories are created with mode 0700. An existing audit or socket directory must not be accessible to group or others, and the socket directory must be owned by the server's user. The audit log and session store files are mode 0600.
- The server sets its own HTTP timeouts. The MCP listener has no write timeout, because a call can wait for approval. Header read timeout is 10 s and idle timeout 60 s. The approval page has 10 s header, 15 s read, 30 s write and 60 s idle timeouts. Nothing logs requests or headers.
- `SIGHUP` reloads the config file. Rules, remotes, profiles and `repo_config_allow` apply to the next call. Listener addresses, the state paths, `notify_command`, the `approval` settings and the `limits` need a restart; the server logs which of them changed. An invalid file keeps the running config.
- `SIGINT`/`SIGTERM` shut down: the listeners stop accepting, waiting approvals are canceled, running actions get a 10 s grace period and are then canceled, in-flight handlers and notifiers are awaited (bounded), the audit log is closed last and the admin socket is removed. A shutdown can take up to about 25 s.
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
