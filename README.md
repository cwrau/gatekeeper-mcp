# gatekeeper-mcp

A host-side MCP server that lets a sandboxed coding agent commit, push, open pull/merge requests and merge them without ever holding a credential. The host keeps the git identity, the signing key and the `gh`/`glab` logins: author and committer always come from the host user's global (or `includeIf`) git config, and a repository-local `user.*` is ignored. Every action is checked against a tiered policy and written to an audit log. Dangerous actions wait until a human approves them out of band, and a merge also needs an approving review from someone other than the author and the host user.

Gatekeeper can also proxy the host's existing MCP servers (stdio, http and sse), so the sandbox never holds their credentials. Their tool calls go through the same policy, approval and audit as the git tools (see [Upstream MCP servers](#upstream-mcp-servers)).

One static Go binary. Three listeners: MCP over streamable HTTP for the sandbox, a loopback-only approval page, and an admin API on a unix socket used by the CLI.

## Tools and default tiers

Tiers: 0 runs and is logged, 1 runs, is logged and sends an info notification, 2 waits for human approval, deny refuses. The first matching rule wins, and a git or PR call that no rule matches is denied (`default: deny`). There is no separate allowlist: a rule that names a repository is both the permission and the tier (see [Policy](#policy)). With `examples/gatekeeper.yaml`:

| Tool | Tier |
|---|---|
| `git_commit` (staged changes, signed on the host) | 0 |
| `git_fetch` (a repository a rule names, into `refs/remotes/<remote>/`) | 0 |
| `git_push` force, or to a protected branch | 2 |
| `git_push` to an upstream repository when the authenticated forge login owns a fork of it | 2 |
| `git_push` to our own namespace, or to an upstream without a fork of ours | 1 |
| `pr_create`, `pr_comment` | 1 |
| `pr_merge` | 2, and only after the four-eyes check passed |
| any call to a repository no rule names | deny |

A push sends the commit that the branch pointed to when the request was checked, and a forced push uses a lease on the remote tip that was shown. Both are re-checked after approval. If anything changed, the push is refused with "state changed since approval was granted". `pr_merge` pins the PR head commit in the same way. Remotes are named by the agent, but git always gets the remote's validated URL, never the name. Whether that destination is allowed is decided by the rules, on facts the forge reports about the repository behind the URL.

These tools are served at `/mcp`. Registered upstream MCP servers are served at `/mcp/<name>`, and their calls are tiered by the same `rules`, under the tool name `mcp:<server>/<tool>`.

## Integration contract

An integrator, for example a sandbox manager plugin, must:

1. Register each sandbox session: `gatekeeper session register -label NAME -map /workspace=/home/me/proj [-map ...] [-expires 24h]`. The JSON on stdout holds the session `id` and its `token`. The token is shown exactly once, and the server stores only its SHA-256. Host paths are resolved through symlinks at registration time. They must be existing directories, must not be `/`, and must neither be nor contain the directories that hold the admin socket, the state database (`state_db`), the legacy `sessions_path`, the audit log or the config file, nor the host user's `~/.gitconfig`, `~/.ssh` or the `git`, `gh` and `glab-cli` config directories, nor (with `git_hooks: host`) the directories the host's git hooks run from (see [Git hooks](#git-hooks)). They also must not equal, contain or lie inside the stdio upstream working directory `<state dir>/upstream` (`<state dir>` is the directory of `state_db`). That check is a guard rail, not a complete list (see step 4). A linked worktree needs both the worktree and the main repository mapped, because its common git dir lives in the main repository.
2. Register upstream MCP servers (optional): `gatekeeper upstream set SESSION < definitions.json`. The input is a JSON object of name to standard MCP server entry, or an `mcpServers` document. It replaces the session's whole set and is idempotent, so call it on every launch and resume. The server stores the definitions in its state database. Each upstream is then served at `<listen.mcp>/mcp/<name>` with the same bearer token. Tool names and schemas are the upstream's own.
3. Inject the token into the sandbox and configure the MCP client to send `Authorization: Bearer <token>` to `listen.mcp` and to each `listen.mcp/mcp/<name>`. Every request is authenticated. A request that carries an `Origin` header is refused (403).
4. Mount every mapped repository live and read-write, so the sandbox's `.git` is the same set of files as the host checkout. Never expose any of these to the sandbox read-write (and the credentials not at all): the gatekeeper config file and its directory, `~/.gitconfig`, `~/.config/git`, the directory that the host's global `core.hooksPath` points to and the directory of each global or system `hook.*.command` executable (see [Git hooks](#git-hooks)), `~/.ssh`, `~/.config/gh`, `~/.config/glab-cli`, any other credential store (gpg, password managers, cloud CLIs), `$HOME` itself, the admin socket's directory and the state directories, or any ancestor of them. That includes the state database (`state_db`), its directory with the `-wal` and `-shm` files, and `<state dir>/upstream`: the database holds upstream secrets in plain form. Stdio upstreams run on the host with their secrets in the environment, so a sandbox must not be able to write any directory they execute code from either: the `upstreams.path` directories (the example below includes `~/.local/bin`) and the package-manager caches and global install locations that the upstream commands use (`~/.npm/_npx`, `~/.cache/uv`, global `node_modules`, pipx and venv directories). Whatever a sandbox can write there runs on the host the next time an upstream starts. The integrator, for example the AoE plugin, must keep these out of its mounts. A sandbox that can write the host's git, ssh or forge config, or the gatekeeper's policy, gets host code execution or credentials.
5. Revoke the session when the sandbox goes away: `gatekeeper session revoke ID`. Revocation cancels the session's pending approvals, deletes its upstream definitions and stops its upstream connections. A later tier 0 or 1 call of the session is refused at decision time, and a tier 2 request that is still in flight is refused before it can ask for approval and again before an approved action runs. An action that is already running is not canceled; it runs to completion (bounded by 10 minutes).

A tier 2 call blocks until it is decided or `approval.timeout` (default 10 minutes) passes. Set the MCP client's tool-call timeout above that, for example `MCP_TOOL_TIMEOUT=900000` (milliseconds) for Claude Code.

## Approvals

For a tier 2 action the server runs `notify_command`. The command gets no arguments from the request. The data is passed in the environment: `GATEKEEPER_KIND` (`approval`, `info` or `alert`), `GATEKEEPER_APPROVAL_ID`, `GATEKEEPER_SUMMARY` (sanitized and truncated), `GATEKEEPER_TIER` and `GATEKEEPER_URL` (approvals only). The rest of the server's environment is passed through as well. Approve in either of two ways:

- Approval page: `GATEKEEPER_URL` is `<approval.base_url>/a/<uuid>`. The URL works once and expires with the approval. `GET` shows the complete action, with every invisible, bidi or control character rendered as a visible marker such as `⟦U+202E⟧`. Only `POST` decides. Unknown, used and expired URLs return the same 404.
- Admin CLI: `gatekeeper pending` lists every pending action in full. `gatekeeper approve ID` and `gatekeeper deny ID` first print the complete pending action to stderr, then ask `Approve? [y/N]` (or `Deny? [y/N]`). The prompt needs both stdin and stderr to be terminals (checked with the `TCGETS` ioctl on Linux; elsewhere any character device counts); otherwise they refuse unless `-yes` is given. The answer is at most 16 bytes. All CLI output is pretty-printed JSON. Untrusted invisible and bidi characters appear as `\u` escapes.

`GATEKEEPER_URL` can point somewhere else than the approval page. Set `approval.notify_url_template` to a URL with these placeholders:

- `{id}`: the approval id, the same value as `GATEKEEPER_APPROVAL_ID`.
- `{secret}`: the one-time page secret, so the template can still link the approval page.
- `{base}`: `approval.base_url` without a trailing slash.

```yaml
approval:
  base_url: https://gate.example.com
  notify_url_template: https://agent.example.com/plugins/gatekeeper/approvals/{id}
```

Unset, it is `{base}/a/{secret}`. The values are path-escaped. The config is rejected unless the result is an absolute http(s) URL with no whitespace or control characters and no unknown placeholder; `{id}` and `{secret}` must come after the host. A template without `{secret}` does not carry the page capability: the page it points to has to authenticate the user itself (for example behind AoE's login), because anyone who knows the id could open it. A template with `{secret}` is as sensitive as the default URL and is redacted from notifier errors in the same way. Changing the key needs a restart, like `approval.base_url`.

The admin socket defaults to `-socket`, then `$GATEKEEPER_SOCKET`, then `$XDG_RUNTIME_DIR/gatekeeper/admin.sock`. It is never a relative path.

A tier 1 action sends an `info` notification after it ran. Detected repository tampering revokes the session, cancels its pending approvals and sends one `alert` notification (no approval id) naming the revoked session.

At most 8 approval notifications run at once. Beyond that a notification is dropped and logged; the approval stays pending and `gatekeeper pending` still lists it.

### Admin API for approvals

A UI can show and decide pending approvals through the admin socket, with the same peer check as every other admin route. A tier 2 approval is `{id, session_id, session_label, tool, facts, tier, rule, requested_at, expires_at}`. `session_label` is the session's label at request time, so an entry of a revoked session still maps back to its owner, and `rule` is the name of the policy rule that required the approval.

- `GET /pending` lists the pending approvals.
- `GET /pending/events` is a Server-Sent Events stream. Its first event is `snapshot`, `{"reset": false, "pending": [...]}`, the full list, so there is no race between a fetch and the stream. Then `pending` (a new approval: the entry plus `at`, an RFC 3339 time) and `decided` (`{id, session_id, outcome, channel, reason?, at}`; `outcome` is `approved`, `denied`, `timeout` or `canceled`; `channel` is `session-revoked` for a revoked session and empty for a timeout or a call that was canceled by its caller; `reason` is the denial reason, if one was given). Data is one line of compact JSON. Event ids are numbers that only go up and start at the process start time in milliseconds, so an id from an earlier process never resumes (only a host clock that went back across a restart by more than the old process's event count could make one alias).
- To resume, reconnect with the `Last-Event-ID` header or `?since=<id>` (the header wins). The server keeps the last 256 events. If the id is older than that, from another process or ahead of the server, it sends a fresh `snapshot` with `reset: true` and the client replaces everything it knows. A bad id is a 400.
- An idle stream gets a `: keepalive` comment every 15 s. Every write has a 10 s deadline, and a stream that falls more than 64 events behind is closed (the approvals and the gate never wait for a client); the client reconnects and resumes. At most 16 streams are open at once, more get a 503. The server-wide write timeout does not apply to a stream, so a client must not use an overall request timeout.
- `POST /pending/ID/approve` and `POST /pending/ID/deny` take an optional JSON body (`Content-Type: application/json`, unknown fields refused): `channel` names who decided in the audit log and in the `decided` event. It must be `ext:` followed by 1 to 48 of `a-z`, `0-9`, `.`, `_` and `-` (not starting with a symbol), for example `ext:aoe-ui`, so nothing can pose as `approval-page`, `session-revoked` or `admin-cli`. `reason` (deny only, at most 200 characters, valid UTF-8) has every control, bidi and other non-printable character replaced by a space and the ends trimmed. The agent then gets `approval denied: <reason>`, and the audit record of the denial carries it as `error`. Without a body, or with an empty one, the channel is `admin-cli` and the agent gets `approval denied`, as before.

## Policy

One rule list decides every tool: the git and PR tools and the proxied MCP tools. There is no `remotes` block and no separate allowlist: a rule that names a repository is both the permission to touch it and its tier, and a call that no rule matches gets `default`. Copy `examples/gatekeeper.yaml` as a starting point. A config without `version: 2` is refused with an explanation, so an old file fails at load (and a `SIGHUP` reload keeps the running config).

```yaml
version: 2
default: deny              # tier of a git or PR call no rule matches (default: deny)
mcp_default: 2             # tier of a proxied MCP call no rule matches (default: 2)
four_eyes: true            # pr_merge needs an approval from a third person (default: true)
protected_fallback: [main, master]   # see "Failure semantics"
rules:
  - name: own repositories     # optional, shown in audit and approvals; "rule N" if absent
    tier: 1                    # deny | 0 | 1 | 2 (plain scalars)
    match:
      tools:                   # tool-name regex -> conditions; any entry matching is enough
        git_push:
          args:
            force: false
          facts:
            repo: 'github\.com/example-org/[^/]+'
            protected: false       # named positively, so an unknown value denies
  - name: merge without four eyes on the scratch repo
    tier: 2
    four_eyes: false           # only allowed on a rule that can match pr_merge
    match:
      tools:
        pr_merge:
          facts:
            repo: github\.com/example-org/scratch
```

- `version: 2` is required. `default` and `mcp_default` take `deny`, `0`, `1` or `2`. `four_eyes` is the default for `pr_merge`; a rule's own `four_eyes` overrides it, and the key is refused on a rule that no `pr_merge` tool pattern can match. `protected_fallback` is a list of branch-name globs. Unknown keys, duplicate keys and rules without a `tier` or without a `match.tools` entry are load errors.
- Rules are tried in order and the first match wins. A rule matches when any entry of `match.tools` matches. An entry matches when its tool-name pattern matches the tool name and every `args` and `facts` condition matches (AND). Tool names are `git_commit`, `git_fetch`, `git_push`, `pr_create`, `pr_comment`, `pr_merge` and, for a proxied call, `mcp:<server>/<tool>`.
- Every pattern is an RE2 regular expression compiled as `(?s)^(?:pattern)$`: it must match the whole value, `.` also matches a newline, there is no backtracking, and patterns are case-sensitive. A pattern is at most 512 bytes and a list at most 32 entries. A list of patterns means OR. A plain `true`, `false` or integer in YAML is taken literally (`force: true`); any other regular expression must be a string, and floats and null are refused. Write regular expressions in single quotes so that `\.` survives YAML.
- `args` conditions look at what the agent sent. They are not trusted: the agent chooses them. They see the top-level arguments of the call as text: strings raw, booleans as `true`/`false`, numbers as their exact decimal value (`1e3` and `1000.0` are `1000`). A missing argument, an object, an array or null never matches. The git tools' arguments are `repo_path`, `remote`, `branch` and `force` (`git_push`), `repo_path` and `remote` (`git_fetch`), `repo_path` and `message` (`git_commit`), `base`, `head`, `title`, `body` and `draft` (`pr_create`), `number` and `body` (`pr_comment`), and `number` and `method` (`pr_merge`). Proxied calls have the upstream's own argument names. `git_commit` has no gathered facts at all: every fact except `profile` and `session_host` (including `host`) is unknown for it, so a rule with a `facts` condition other than those two never matches `git_commit`.
- `facts` conditions look at what gatekeeper gathered itself from the forge with its own credentials. They are trusted: the agent cannot influence them, except by choosing which repository it points at. A rule that names a fact only for a call that has it can match: proxied MCP calls have no repository, so every fact except `profile` and `session_host` is unknown for them.

### Facts

| Fact | Meaning |
|---|---|
| `host` | Host of the remote URL, with a non-default port (`git.example.com:2222`). Needs no forge call. |
| `repo` | Canonical `host/owner/name` as the forge reports it, with renames and redirects resolved (not the URL the agent used). On GitLab the owner is the full namespace path, so a project in a subgroup has more than three segments. |
| `owner`, `forge` | Owner as the forge reports it, and `github` or `gitlab`. |
| `is_fork`, `parent` | The repository is a fork, and of which `host/owner/name`. |
| `own_fork` | The repository is a fork owned by the authenticated login on that host. A fork of someone else's, owned by them, is `false`. |
| `has_own_fork` | The authenticated login on that host owns a fork of this repository. |
| `protected` | The target branch is protected: the pushed branch for `git_push`, the base branch for `pr_create`. A branch whose name matches `protected_fallback` (default `main` and `master`) is always protected; any other branch is protected when the forge's branch API says so (GitHub rulesets are not queried), and unknown when that lookup fails. Unknown for tools without a branch. |
| `default_branch`, `archived` | As named. |
| `profile` | The session's `-profile`, empty if it has none. Always known. |
| `session_host` | The remote host the session belongs to (`gatekeeper host add NAME`), empty for a local session. Always known, for git tools and for proxied `mcp:` tools alike: a rule `mcp:home-assistant/.*` with `facts: {session_host: example-host}` matches only calls of that host's sessions. Not the forge `host` fact. |

"Ours" means only the login that `gh` or `glab` is authenticated as on that host. Facts are gathered lazily, only when a rule being evaluated needs them, so `git_commit` and rules without facts never call the forge. A result is cached per repository (and branch) for 5 minutes (the login comes inside these repository facts), and the forge detection per host for an hour. A failed repository or branch lookup is remembered as failed for 60 seconds, so repeating it does not call the forge again. Uncached forge lookups share a budget of 60 per minute (bursts up to 20); a lookup over the budget fails, so its facts are unknown. This keeps an agent that names ever new remote URLs from using up the host's API quota. A `SIGHUP` reload clears the cache.

Because `repo` is the forge's canonical name, patterns are matched in the case the forge reports (`github.com/Example-Org/Repo` is not `github.com/example-org/repo`), not the case of the URL in the checkout. Check the spelling with `policy test -live`.

### Failure semantics

- Rules that name `repo` or any other forge-gathered fact need `gh` or `glab` and the network. Gathering uses the host's logins, so a host where neither CLI is authenticated can never match such a rule. That is the credential floor, and no rule can widen it.
- A fact that cannot be gathered (API error, timeout, missing login, rate limit) is unknown. A rule that needs it never matches, not even for a condition like `has_own_fork: false`. The call falls through to the later rules and finally to `default: deny`. This includes `git_fetch`: with the forge unreachable a fetch that is allowed by a `repo` rule is denied.
- `protected` is known without the forge only for a branch name that matches `protected_fallback` (default `main` and `master`; `path.Match` globs): it is always protected. For any other branch a failed lookup (API error, exhausted lookup budget, a remembered failure) leaves `protected` unknown, never `false`.
- So a rule that relies on a fact must name it positively to fail closed. A rule that allows a push only when the branch is unprotected must say `protected: false`; a rule that omits `protected` and comes after a `protected: true` rule still matches when the protection is unknown. The example's lower-tier push rules name `protected: false`. Load rejects an invalid `protected_fallback` pattern; the fail-closed handling (an invalid pattern counts the branch as protected) only applies to configs built in Go.
- `pr_create`, `pr_comment` and `pr_merge` evaluate the policy first. Evaluating a rule that names a gathered fact queries the forge (forge detection by probing `gh` and `glab`, github.com being GitHub, then the API), even if the call ends up denied. On a host with no login those facts are unknown, so such a rule never matches and the call gets the default deny. Only when the deciding rule needs no forge-gathered fact (it names only `host`, `args`, `protected` for a branch in `protected_fallback`, or nothing) and the host has no login does the tool give a "rejected" forge-detection error instead. Once the decision is deny, no forge client call (create, comment, merge, reviews) is made.
- A proxied call whose argument name differs only in case from any argument name that a rule uses (including the git-rule names such as `force` and `branch`) is denied before any rule is tried, because an upstream could read `Force` as `force`. For the same reason Load refuses two rule argument names that differ only in case.
- Because a rule names the destination, a broad rule widens reach: a tier 0 rule with `repo: '.*'` allows every repository that `gh` or `glab` can reach, and `git_fetch` then reads all of them with the host's credentials. Keep `repo` patterns narrow and keep `default: deny`.

### Approvals and audit

A tier 2 approval (page, `gatekeeper pending` and the notification) shows `policy.rule`, the name of the deciding rule, `policy.tier`, its tier, and one `policy.fact.<name>` per fact that rule consulted. After the approval the facts are gathered again with the cache bypassed and the call is evaluated again. If the rule, its tier or a fact changed, the action is refused with "state changed since approval was granted". Audit records of git and PR calls carry `rule` and `policy_facts`, and `policy_unknown` lists the facts a candidate rule needed but that could not be gathered (the server also logs a warning naming the repository and the forge error). A call decided by a default carries `default` or `mcp_default` as its rule.

### Remote hosts

A remote host is a machine whose agent sessions are not mapped to local directories. `gatekeeper host add NAME` (`NAME` matches `[a-z0-9][a-z0-9-]{0,31}`) prints a one-shot enrollment token as JSON, once; only its SHA-256 is stored. The host enrolls its public key with that token, which works exactly once. `gatekeeper host list` shows name, `enabled`, `enrolled`, `created_at` and `last_seen`, never a key or token. `gatekeeper host revoke [-yes] NAME` asks for confirmation like `approve`, disables the host for good, and revokes all its sessions at once: pending approvals are canceled and the revoke hook runs for each session. A revoked name stays taken and a host is never re-enabled; add a new name instead. Admin routes: `POST /hosts` with `{"name": ...}`, `GET /hosts`, `DELETE /hosts/NAME`, and `DELETE /hosts/NAME/scratch` (`gatekeeper host prune NAME`, see the storage quotas below). A remote session has no path map and no MCP token, so it is never usable on the MCP listener. Rules match it with `facts: {session_host: example-host}`; use `session_host: '()'` for local sessions only.

#### Host listener (`listen.hosts`)

With `listen.hosts` set (loopback only, for example `127.0.0.1:8789`, meant to sit behind a tunnel), gatekeeper serves the `/remote/v1` API for enrolled hosts. Without it nothing is bound. Restart needed to change it. Every route except `POST /remote/v1/enroll` and `GET /remote/v1/server-key` needs a signed request (ed25519 over method, path and query, time, a nonce and the body hash); every authentication failure gets the same `401` answer, the cause is only logged at debug level. A revoked host fails at once and its running calls are canceled. A host only sees its own sessions, calls and uploads; a foreign id answers like an unknown one.

- Enroll is rate limited per source address and per (source address, host name). The per-address bucket is charged first; the per-(address, host name) bucket is charged only when the token check failed (a malformed request does not lock a name out, three wrong tokens from one address do for a while, and that address cannot starve a legitimate host enrolling from another one). Without `approval.client_ip_header` (the header that carries the client address behind a tunnel) all tunnel traffic shares one source address and so one address bucket and one failure bucket per host name: gatekeeper logs a warning at startup when `listen.hosts` is set and `approval.client_ip_header` is empty. Set it when the tunnel adds one (and make the proxy overwrite it, see the approval page notes).
- Per-host rate limits (state kept per host name, so creating and deleting sessions never resets them; a refused request answers `429` with a fixed text and counts nothing else): authenticated requests 600 per minute (burst 60); session creates 6 per minute (burst 3) and at most 200 per UTC day (persisted in `scratch.db`); upload creates 30 per minute (burst 10); call submissions `remote_hosts.<name>.calls_per_minute` (default 120, burst 30); uploaded bytes per UTC day `max_upload_mib_per_day` (default 2048, persisted, counted per chunk, answers `daily upload limit reached`). They are checked in the host listener before the call reaches the gate. Tier 2 requests of host sessions are additionally limited in the gate per host (`tier2_per_minute`, default 12 per minute, burst 6) and the approvals waiting for a human, plus those denied, timed out or canceled in the last minute, are capped per host (`max_pending`, default 6), both on top of the per-session limits. `git_commit` calls count against the per-session running-call cap like the other calls (at most 4 per session).
- `POST /sessions` registers a session labelled `<host>/<label>`. The optional `expires_in_seconds` is capped at `remote_hosts.<name>.session_ttl` (default 24 h, at most 720 h) and the answer carries the real `expires_at`. The session profile comes from `remote_hosts.<name>.profile` (default empty), never from the request. At most `max_sessions` (default 32) live sessions per host; a further one answers `429`. `DELETE /sessions/{id}` revokes one of the host's own sessions.
- `POST /calls` starts a call, `GET /calls/{id}?wait=N` long-polls (`N` is capped at 45 s, at most 16 long polls per host at once). At most 8 calls per host run at once; results are kept 10 minutes, and at most 32 MiB of stored output (`stdout`, `stderr`, commit objects, MCP results) per host: beyond that the oldest finished results are dropped early (the poller then gets `404`), running calls never. The answer to `POST /calls` carries `deadline_seconds`, the approval timeout plus 2 minutes, which the host uses as its overall wait (12 minutes if absent). A call keeps running when the poller disconnects. Implemented tools: `git_commit`, `pr_create`, `pr_comment`, `pr_merge` and `mcp:<server>/<tool>` (see below); any other tool ends as `failed` with `not supported on remote hosts yet`. A call that was canceled says why (`the session was revoked` or `the main gatekeeper is shutting down`).
- Git objects arrive as a bundle: `POST /repos/{repo_id}/uploads`, then `PUT /uploads/{id}/chunks/{n}` (at most 64 MiB each), then `POST /uploads/{id}/commit` with the chunk count and the SHA-256 of the whole bundle. The bundle is checked and imported into the host's scratch repository (see below); a failed upload never leaves a ref behind, but the objects of a rejected or partly imported bundle can stay in the scratch repository until it is pruned. At most 8 uploads per host are open at once, an upload expires after 30 minutes, and leftovers are removed at startup (only the `<host>/<32 hex>` directories under `<state dir>/hostlink/uploads`; nothing else is touched). `GET /repos/{repo_id}/have` lists the commits the scratch repository already holds. The optional query parameter `repo_url` (URL-escaped, valid UTF-8 without control characters, at most 4096 bytes; the host strips any user name or password before sending, and main first requires a non-empty `repo_url` to parse as a supported remote URL (`https`, `ssh` or scp-style; anything else is refused with `repo_url is not a supported remote URL`), then refuses any user name or password on `http` and `https`, and on `ssh` a user name longer than 32 characters or one not matching `[A-Za-z_][A-Za-z0-9_.-]*` (so a password or most tokens, but not a short token made of those characters); an accepted `ssh` user name is stripped before auditing) on both selects the scratch directory exactly like the commit does; the upload remembers it. A `git_commit` must name the `upload_id` of its upload (a call without one is refused with `400`) and carry the same `repo_id` and `repo_url`, or it is refused. The id is single use: the call that is accepted consumes it (a call refused as busy keeps it), a second commit with the same id answers `422`, and the bundle's SHA-256 is written to the audit facts as `bundle_sha256`. A host may hold at most `max_repos` (default 256) scratch repositories; a further one answers `429`. A repository whose URL matches no `scratch_rules` entry while the host has no `scratch_dir` is refused at once (`422`, `no identity is configured for this repository`).
- `git_commit` for a host session: gatekeeper computes the diff of the uploaded tree against the base itself, stores it gzip-compressed under `<state dir>/diffs/<host>/<sha256>.patch.gz` (mode 0600; a call whose diff cannot be stored in full, is over `max_diff_kib` or would take the host's diff directory over `max_diff_store_mib` is refused, and nothing is ever deleted to make room), decides by policy (`session_host` is a fact; a call the policy denies, or whose session is no longer active, is refused before any diff is computed or stored, and a tier 2 call that the per-host or per-session tier 2 limits would refuse is refused before the diff too), records the decision with `diff_sha256` and `diff_stat` in the audit log, and only then makes the commit in the scratch repository through the same `git commit` path local sessions use (`git_hooks`, identity from the scratch location, signing). The commit must have the requested tree, parent and message (subject and body, after git's usual whitespace cleanup), else it is not returned or recorded; a `commit-msg` or `prepare-commit-msg` hook that rewrites the message makes the call fail with an explicit error. The signed commit is returned to the host. Errors the host sees are fixed texts (`repository not available`, `could not store the upload`, `could not compute the diff`, `could not create the commit`, `host storage quota exceeded`, `no identity is configured for this repository`); the detail (git stderr, paths) goes to the log and the audit record only. Only with `git_hooks: inherit` for the host, the first 1 KiB of a failing hook's stderr (control characters removed, host paths scrubbed) is appended to `could not create the commit`.
- The host may send repository config keys with the commit (`config`, at most 64 keys, 256 bytes per key, 4 KiB per value). They are checked like the keys of a local repository (default allowlist plus `repo_config_allow`, hard denylist always wins) and only custom sections such as `pushrules.*` reach the shadow config where host hooks read them with `git config --local`. The key names (not the values) are part of the approval facts as `config_keys` and of the audit record.
- Large request bodies (chunk uploads) are held in memory while they are read: at most 4 are in flight at once and at most 2 per host. Streaming chunks to disk instead is not implemented yet.
- Storage quotas per host. The scratch repositories of a host (all of its `scratch_dir` and `scratch_rules` directories, measured by walking them, cached for a few seconds and re-measured before a refusal) may take at most `max_scratch_mib` (default 2048, at most 65536). Before an import or a new scratch repository would go over that, gatekeeper evicts the host's idle scratch repositories, least recently used first (a repository not used for 60 seconds, not locked and not held by a running commit; scratch repositories are caches, the `signed_commits` records stay and the host re-uploads what it needs); if that does not make room the request is refused with `507` `host storage quota exceeded`. Usage counts every file and directory at its allocated blocks, at least 4 KiB each, so many small files or empty directories cost what they cost on disk. After an import the host is measured again; a tree whose files alone would take more than half of the budget is not checked out (`the change is too large to record and sign`), a tree with more than 100000 entries (files and directories) is refused with `host storage quota exceeded`, and before the checkout the estimated size of the work tree must fit into the budget (idle repositories are evicted for it like for an import), else the call is refused with the same text before anything is written. The work tree is removed again once the commit is done (also after a failure), so an idle scratch repository takes only its object store. The diff store of a host (`<state dir>/diffs/<host>`) may take at most `max_diff_store_mib` (default 512, at most 65536); a commit whose diff would go over is refused with `host storage quota exceeded`. Diffs are audit evidence and no gatekeeper command deletes them: to clear a full store, archive the files under `<state dir>/diffs/<host>/` first and delete them by hand afterwards. The uploaded bytes per UTC day are capped by `max_upload_mib_per_day` (default 2048, at most 65536, see above). `gatekeeper host prune NAME` (admin route `DELETE /hosts/NAME/scratch`) deletes the host's scratch repositories on demand (the `signed_commits` table and the diffs stay; repositories that are busy at that moment are kept and counted as `busy` in the JSON answer `{"name", "removed", "busy"}`).
- A remote commit runs the host's commit hooks only when you opt in twice: global `git_hooks: host` and `remote_hosts.<name>.git_hooks: inherit` for that host (the per-host default is `none`, since a host hook sees a checkout of content chosen by the remote agent). The same dispatcher warning as for local sessions applies, see [Git hooks](#git-hooks): with `inherit`, a host `pre-commit` or `commit-msg` hook must never execute repository content (the pre-commit framework, husky, `.githooks`, `make`, formatters with repo config would run code written on the remote machine as the host user on this machine). With `none` a global `post-commit`, `reference-transaction` or other `hook.*` for an event gatekeeper does not skip still runs with the scratch work tree as its working directory.
- `repo_url` is chosen by the host's agent (it is the repository's `origin`). It selects the scratch directory, and with it the git identity and signing key the host's `includeIf "gitdir:"` rules attach to that directory, and it is a policy argument. A remote commit needs an identity binding: it is refused (`no identity is configured for this repository`) when no `scratch_rules` entry matches the URL and the host has no explicit `scratch_dir`; there is no implicit default directory any more (an empty URL uses `scratch_dir`, and is refused without one). Rules match the whole `host/path` key (an alternation like `a|ab` matches either as a whole). The residual trust: the host picks among the rules configured for it, through the repository URL, so a broad rule that maps to a privileged identity lets that host's agent pick that identity. Keep rules narrow and put privileged identities at tier 2. A URL that cannot be parsed is refused.
- Policy rules for remote calls: a `git_commit` of a remote session has the arguments `message`, `branch` and `repo_url` and no `repo_path`, so a rule written for local repositories on `repo_path` never matches a remote call and the call falls to the default tier. Write rules for remote hosts on `session_host`, on the repository URL facts or on `mcp_default`.
- Residual risks that remain after these limits: a compromised host key still gets signed commits (silently at tier 0, with a human approval at tier 2) within the rate limits above, with content and message of its choosing, under the identity of the rule its `repo_url` selects; the scratch quota and eviction bound the disk the host can use, not the CPU and the time of the git processes a bundle import or a diff costs (bounded by the memory limit, the import timeout and the per-host concurrency caps); the daily and per-minute counters are per host name, so revoking a host and adding a new name resets them; the upload directory (`<state dir>/hostlink/uploads`) holds at most 8 open uploads of up to `max_upload_mib` each per host for at most 30 minutes, bounded in total by the daily upload limit.
- `POST /sessions` also takes `upstreams`, a list of names from the host's catalog (see [Upstreams for remote hosts](#upstreams-for-remote-hosts)); a name the host's catalog does not hold answers `422` `unknown upstream` without naming anything and registers nothing. `GET /sessions/{id}/upstreams` lists the session's upstreams (`name`, `type`), `GET /sessions/{id}/upstreams/{name}/tools` lists the tools of one, filtered like a local `tools/list`: tools a policy rule hides unconditionally, tools with invalid names (only `[A-Za-z0-9_.-]`, at most 128) and tools without an object input schema are left out; an unreachable upstream answers `502` `upstream unavailable`. A foreign, revoked or unknown session and an upstream the session does not hold all answer the same `404`.
- `pr_create`, `pr_comment` and `pr_merge` carry the remote URL of the repository in `repo_url` (valid UTF-8 without control characters, at most 4096 bytes, then parsed like a local remote URL: https or ssh, no `-` prefix, no `%`, `?`, `#`, no local paths) and `repo_path` and `remote` for display only. They run through the same checks, policy, forge facts, four-eyes rule and verification as the local tools; the approval and audit facts show `repo` (the display path), `url`, and `session_host`. No repository data crosses. The PR URL (create) is returned in `stdout`.
- `mcp:<server>/<tool>` calls the upstream `<server>` of the session (`<server>` is a valid upstream name, `<tool>` is `[A-Za-z0-9_.-]{1,128}`) with the call's `args` object as its arguments, through exactly the code local `/mcp/<name>` calls use: duplicate or case-colliding keys, control characters, invalid UTF-8, `null`, more than 16 KiB of arguments and results over 4 MiB are refused or fail the same way, and the policy, tiers, approvals and audit are the same. The MCP `CallToolResult` goes unmodified into `output.result`; a result with `isError` is still `done`, a refusal by the gate or the policy is `failed` with the gate's text. At most 4 MCP and PR calls of one session run at once (a further one answers `429`); revoking the session cancels them.

#### `remote_hosts` and `listen.hosts` configuration

```yaml
listen:
  hosts: 127.0.0.1:8789
remote_hosts:
  example-host:
    scratch_dir: /home/me/work/.gatekeeper-remote
    scratch_rules:
      - match: 'github\.com/example-org/.*'
        dir: /home/me/projects/.gatekeeper-remote
    max_upload_mib: 256
    max_diff_kib: 4096
    profile: remote
    session_ttl: 24h
    max_sessions: 32
    max_repos: 256
    max_processes: 8
    max_scratch_mib: 2048
    max_diff_store_mib: 512
    max_upload_mib_per_day: 2048
    calls_per_minute: 120
    tier2_per_minute: 12
    max_pending: 6
    git_hooks: none
```

- `remote_hosts.<name>` describes limits only; the identity comes from `gatekeeper host add`. A host without an entry gets the defaults and no scratch directory, so its remote commits are refused unless a `scratch_rules` entry matches (see below).
- Scratch repositories live in `<dir>/<host>/<repo_id>`. `dir` is the first `scratch_rules` entry whose `match` (RE2, compiled as `^(?:match)$`, so it must match the whole `host/path` of the repository URL the host sends) fits, else `scratch_dir`; with neither the repository is refused (`no identity is configured for this repository`). The location picks the git identity and signing key through the host's `includeIf "gitdir:"` rules. A scratch directory must be absolute and clean, must not be the state directory or one of its parents, and must not overlap a session root of a local session (checked at every commit, with the roots of all local sessions at that moment). The scratch directories (configured and rule ones), `<state dir>/hostlink` (uploads) and `<state dir>/diffs` are refused as session roots at registration, nothing inside them may be mapped, and this follows SIGHUP reloads.
- `git_hooks` (`none`, the default, or `inherit`) is applied on top of the global `git_hooks`: `none` stops host hooks for this host's commits even when the global setting is `host`; `inherit` is the explicit opt-in that follows the global setting (hooks run only when the global `git_hooks` is `host` too). A host hook that runs for a remote host must never execute repository content, see above. There is no way to enable hooks for a host that the global setting disables.
- `max_upload_mib` (default 256, at most 4096), `max_diff_kib` (default 4096, at most 65536), `session_ttl` (default 24h, at most 720h), `max_sessions` (default 32, at most 1024), `max_repos` (default 256, at most 65536), `max_processes` (stdio upstream processes the host's sessions may run together, default 8, at most 256; all remote hosts together never take the last quarter of `upstreams.max_processes`, which stays for local sessions) and the scratch rules apply to the next call after a SIGHUP reload. `listen.hosts` needs a restart.
- Quota and rate keys (all apply to the next call after a SIGHUP reload; 0 or unset means the default): `max_scratch_mib` (default 2048, at most 65536), `max_diff_store_mib` (default 512, at most 65536), `max_upload_mib_per_day` (default 2048, at most 65536), `calls_per_minute` (default 120, at most 6000), `tier2_per_minute` (default 12, at most 600) and `max_pending` (default 6, at most 20, the gate's global pending cap; one host never holds more than half of that cap, 10, whatever its setting). What they do is described under [Host listener](#host-listener-listenhosts) above.

#### Upstreams for remote hosts

Each remote host has a catalog of upstream MCP servers that lives only on the main gatekeeper. `gatekeeper host upstreams set [-f FILE] NAME` replaces the whole catalog (JSON on stdin or in `FILE`, either a bare `{"name": {...}}` object or an `{"mcpServers": {...}}` document, at most 64 KiB and 64 entries, the same definitions and validation as `gatekeeper upstream set`; `{}` clears it) and prints the resulting list. `gatekeeper host upstreams list NAME` prints it again. Output carries only name, type and a 12-hex fingerprint of the definition, never a value. Admin routes: `PUT /hosts/NAME/upstreams` and `GET /hosts/NAME/upstreams`. Setting a catalog for a revoked host is refused; revoking a host drops its catalog and the upstream copies of its sessions.

- Secrets (env values, headers, URLs with credentials) stay on the main gatekeeper. A remote host only names catalog entries when it registers a session (at most 64 names, each must exist in the catalog of that host, else the registration is refused); it never sends or receives a definition.
- A session copies the named definitions when it is registered. Replacing the catalog afterwards refreshes every live session of that host to the requested names that still exist: changed definitions are picked up, removed entries disappear, and the upstream pool stops what changed. A name that is missing from the catalog for a while is attached again when it comes back.
- stdio upstreams run on the main machine as the gatekeeper user. Putting one in a host's catalog is code execution on the main machine, so only the admin socket can do it; a remote host cannot add or change an entry.
- Proxied calls of host sessions go through the same policy, tiers, approvals and audit as local ones. `session_host` is a known fact for `mcp:` rules, see [Facts](#facts).

#### Response authentication

The main gatekeeper has an ed25519 server key, generated on first use and kept only in its session db. `gatekeeper host add NAME` prints `server_key_sha256` (the lowercase hex SHA-256 of the 32-byte public key) next to the token; `gatekeeper host server-key` prints it again. Compare it out of band: `gatekeeper remote enroll ... -server-key-sha256 HEX` is mandatory. Enrollment has two steps, so a mistyped fingerprint or a wrong key never burns the one-shot token. Step 1 is `GET /remote/v1/server-key?nonce=<32 lowercase hex>` (unauthenticated, rate limited per client address like enroll, never touches a token or a host): it answers `200` with `{"server_key": "<base64 public key>"}` and an `X-Gk-Resp-Sig` header holding the base64 ed25519 signature, made with the server key, over `gks1\n` + nonce + `\n` + hex SHA-256 of the body. The remote host checks the fingerprint against `-server-key-sha256` and the signature (the fresh nonce means an answer recorded for another request is refused), and only then sends step 2, `POST /remote/v1/enroll` with the token and its public key. The enrollment answer (`{"server_key": ...}`, `X-Gk-Resp-Sig` as for every other response, below) is verified with the pinned key, and the identity file (with `server_key` and `server_key_sha256`) is written only after that. Nothing is left behind on a refusal, and a man in the middle can no longer impersonate the main gatekeeper afterwards. Residual: the token itself travels in clear text to whoever terminates TLS (a tunnel provider, for example); such a party can still enroll its own key with a token it saw. Pinning protects the remote host against a fake main gatekeeper, not the token against the party that carries it, so treat the token as a secret of the channel you hand it over on.

Every response of an authenticated route, error statuses included, carries `X-Gk-Resp-Sig`: the base64 ed25519 signature over `gkr1\n` + host + `\n` + request nonce + `\n` + method + `\n` + request URI + `\n` + status + `\n` + hex SHA-256 of the body (host and nonce are the request's `X-Gk-Host` and `X-Gk-Nonce`, so a response cannot be replayed for another request). Only the generic `401` of a failed authentication is unsigned. The remote host verifies the signature before it uses any byte of a response: a missing, forged or mismatched signature gives the fixed error `main gatekeeper response could not be verified`, is never retried and never carries server content to the agent. Only an unsigned `502`, `503`, `504`, `524` or `530` (the tunnel, not the main gatekeeper) is retried.

A signed commit object from the main gatekeeper must carry a `gpgsig` header or the remote host refuses it. `gatekeeper remote serve -verify-gnupghome DIR` (a `GNUPGHOME` holding the user's public key) or `-verify-ssh-signers FILE` (an allowed signers file) additionally runs `git verify-commit` before the branch moves; a failing verification refuses the adoption. Without either option only the presence of a signature is checked, so a host that does not verify cannot tell a genuine signature from a forged one.

#### Walk-through: a remote machine

1. On the main gatekeeper: `gatekeeper host add example-host` prints the one-shot token and `server_key_sha256`, the fingerprint of the server key (copy both to the remote machine over a channel you trust; `gatekeeper host server-key` prints the fingerprint again). Add `listen.hosts` and a `remote_hosts.example-host` entry to the config and restart (or reload for the entry), and put the listener behind your tunnel.
2. On the remote machine: `gatekeeper remote enroll -url https://gatekeeper.example.test -token TOKEN -host example-host -server-key-sha256 FINGERPRINT` first fetches the server key and refuses unless it has exactly that fingerprint and a valid signature (the token is not sent before that), then creates an ed25519 key and the identity file in the proxy state dir (`-state-dir`, else `$XDG_STATE_HOME/gatekeeper-remote`, else `~/.local/state/gatekeeper-remote`, mode 0700) and enrolls its public key. `-url` must be https (http only for a loopback host); redirects are never followed.
3. `gatekeeper remote session register -label lab -map /workspace=/home/me/proj [-expires 8h]` registers a session on the main gatekeeper and a local one. The lifetime is the shorter of `-expires` and the main gatekeeper's `session_ttl` for this host (the default when `-expires` is absent); the real `expires_at` is printed. The output holds the MCP token once. `remote session list` and `remote session revoke ID` manage them.
4. `gatekeeper remote serve -listen 127.0.0.1:8790 [-repo-config-allow 'pushrules.*' ...]` serves an MCP endpoint with the `git_commit` tool on loopback. `-repo-config-allow` (repeatable) names custom repository config keys that are sent along with the commit; without it a repository with custom config keys is refused. Shutdown waits up to 30 s for a running commit.
5. Agent config: point the agent's MCP server at `http://127.0.0.1:8790/` with the header `Authorization: Bearer TOKEN`, like a local gatekeeper session. A `git_commit` bundles the staged tree, uploads only the objects the main gatekeeper lacks, waits for the decision and adopts the signed commit on the branch.

### Testing a policy

```
gatekeeper policy test [-config FILE] -tool T [-profile P] [-session-host H] [-arg k=v ...] [-fact k=v ...] [-live URL [-branch B]]
gatekeeper policy list [-config FILE]
```

`policy test` evaluates one call against the config file and prints the tier, the winning rule and the facts it used, without running anything. `-fact` supplies a fact by hand, and a fact you do not give is unknown. `-live URL` gathers the real facts of a remote URL from the forge instead (with `-branch` for `protected`), which needs `gh` or `glab`, the network and the host's logins. `-tool` can be `mcp:<server>/<tool>`. For `pr_merge` it also prints the effective `four_eyes`.

```
$ gatekeeper policy test -tool git_push -arg force=false -fact repo=github.com/example-org/example-repo
tier 1  rule "own repositories"
matched own repositories
  fact repo = github.com/example-org/example-repo

$ gatekeeper policy test -tool git_push -arg force=false -fact repo=github.com/other/x
tier deny  rule "default"
no policy rule matches git_push; default
```

`policy list` prints, per rule, the tier and for each tool pattern which of the built-in tools it matches, so a pattern like `git_.*` that grows to cover a new tool is visible. It lists built-in tools only: proxied `mcp:<server>/<tool>` names are not listed.

## Upstream MCP servers

Gatekeeper can connect to MCP servers on the host and offer their tools to a session, so the credentials those servers need stay on the host. Every call goes through the same gate as the git tools: a decision from the policy rules (see [Policy](#policy)), an audit record and, at tier 2, human approval.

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

Failures that originate in the upstream reach the agent as fixed texts: `upstream unavailable`, `upstream capacity reached` and `upstream rejected the call: code N`. Upstream-provided error text is not forwarded. The agent can also see `upstream call aborted: <context error>`, `result is larger than 4 MiB`, `result could not be encoded`, and the refusal texts of the gate and the policy, for example the rule reasons, which name the deciding rule.

Tool results, tool descriptions and annotations are the upstream's own and are passed on unmodified: gatekeeper does not filter prompt-injection content in them.

### Policy for proxied tools

Proxied calls are decided by the same `rules` (see [Policy](#policy)), under the tool name `mcp:<server>/<tool>`, with `mcp_default` (tier 2 if unset) for a call no rule matches:

```yaml
mcp_default: 2
rules:
  - name: home assistant reads
    tier: 0
    match:
      tools:
        'mcp:home-assistant/ha_(get|list)_.*': {}
  - name: home assistant lights
    tier: 1
    match:
      tools:
        'mcp:home-assistant/ha_call_service':
          args:
            domain: [light, switch]
  - name: never restart
    tier: deny
    match:
      tools:
        'mcp:home-assistant/ha_restart': {}
```

- A rule matches only the arguments it names: every named argument must be present and match one of its patterns. Objects, arrays and null are not scalars, so a rule that names such an argument does not match. A deny rule keyed on an object, array or null argument can therefore never match.
- A registered upstream that no rule names runs everything at `mcp_default`.
- A tool that an unconditional entry (one without `args` or `facts`) or `mcp_default` sets to `deny` is left out of `tools/list`. That only hides the tool. The decision on every call is authoritative, so a rule with `args` can still allow a call to a hidden tool.
- A rule keyed on an argument name sees only the exact spelling, and a call that uses a case-folded spelling is denied outright. An upstream that maps other spellings onto the same parameter, such as `dryRun` for `dry_run` or `-` and `_` folding, can skip a conditional deny rule. It can also defeat an allow rule: if the upstream folds `-` and `_` and the last value wins, `{"dry_run":"true","dry-run":"false"}` runs with `dry_run` false after an allow rule matched `dry_run=true`. For dangerous tools, prefer `mcp_default: deny` with explicit allow rules, and an upstream that rejects unknown or duplicate spellings of a parameter.

### Approval and audit

The human sees the server name, the tool name and the complete arguments as indented JSON, sanitized like all approval text. Arguments whose indented form is over 16 KiB are refused, never truncated. A result over 4 MiB is refused too, but only after the call has already run: at tier 2 the human approved a call whose result is then discarded. What runs is what was approved: the same content is shown (as indented JSON), hashed for the audit (as a sorted-key re-encoding) and sent to the upstream (the original bytes).

The arguments must be one JSON object. A call is refused before any decision if it has any of these problems, because gatekeeper and the upstream could otherwise read the arguments differently:

- `null`, a non-object or trailing data, invalid UTF-8, or more than 256 top-level keys.
- Duplicate top-level keys, including keys that differ only in case or Unicode folding.
- A top-level key with a control character (tab included), U+007F or U+FFFD. A top-level string value with a control character other than tab, newline and carriage return, or with U+007F or U+FFFD.
- A top-level number literal over 64 bytes or with an exponent above 400.

The value and number checks apply to top-level scalars only. Strings and numbers inside nested objects and arrays are passed on as they are, and rules cannot match them.

The tier 1 info notification shows only `mcp:<server>/<tool>` and the argument names. The tier 2 approval notification summary includes the argument text, truncated, like the git tools do. The full text is on the approval page and in `gatekeeper pending`.

Audit records of a proxied call have the tool `mcp:<server>/<tool>` and the facts `server`, `tool`, `arg_names` and `args_sha256`, the SHA-256 of the arguments with sorted keys. They never contain argument values or upstream secrets.

### Process model

- A stdio upstream is started lazily, once per session, as the host user. Its working directory is `<state dir>/upstream/<session id>/`, where `<state dir>` is the directory of `state_db`. Both levels are mode 0700 (an existing directory is tightened to 0700 too) and the per-session directory is created on the first start. Each session gets its own, so state an upstream writes relative to its working directory (memory files, browser profiles, `.npmrc`, `node_modules`) never reaches another session. The directory is deleted when the session is revoked, expires or is swept as inactive, but kept while the session lives, across idle stops and `upstream set`. Its environment is only `HOME`, `USER`, `LANG` (`C.UTF-8` if gatekeeper has none) and `PATH` plus the definition's `env`; nothing else is inherited. `upstreams.path` is both the `PATH` it gets and where a bare command name is searched, so use absolute directories. Relative entries are skipped. It defaults to gatekeeper's own `PATH`.
- Connections are dropped, and on Linux the stdio process group is killed, on revoke, detected tampering, expiry and shutdown. An idle stdio upstream is stopped after `upstreams.idle_timeout`. It loses its state and starts again on the next call. A revoked or expired session can no longer create or use upstream connections.
- When `upstream set` replaces a session's set, the upstreams that were removed (including by `{}`) or whose definition changed are stopped right after the response, in the background, and their stdio process groups are killed. Unchanged upstreams keep their connection and their process. A request that read the old set just before the replacement can still start the old upstream again; it then stops at the idle timeout, or when the session ends.
- At most `upstreams.max_processes` stdio processes run at once; more calls fail with `upstream capacity reached`. Connecting times out after 30 s. A failing upstream is retried with exponential backoff from 500 ms up to 30 s.
- http and sse upstreams connect from gatekeeper, so a URL that only the host can reach works from inside the sandbox. The stored headers go only to the definition URL's own scheme and host:port. An SSE `endpoint` event that names another origin is refused, and a default port written out explicitly counts as a different origin. Redirects are not followed. `HTTP_PROXY` and `HTTPS_PROXY` from gatekeeper's environment are honored, so such a proxy sees the headers of plain http upstreams.
- A stdio server runs with the host user's `HOME` and full access to the host. Gatekeeper does not confine it. A server that takes file paths (a filesystem MCP, for example) sees host paths, not container paths, and the agent can pass it any host path, unless the server itself or an `args` rule on its `mcp:<server>/<tool>` name restricts that. Keep such servers inside the sandbox instead.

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
- `git_hooks` (`none` or `host`, default `none`) decides whether `git_commit` and `git_push` run the host user's own git hooks. `host` is an explicit opt-in and has a security warning: read [Git hooks](#git-hooks) first. It applies to the next call; no restart or SIGHUP is needed for a change of the host's git config either, because that config is read on every commit and push.
- `repo_config_allow` (list of case-insensitive globs, default empty) allows more repo-local git config keys than the built-in allowlist; the hard denylist (`hook.*`, `credential.*`, `alias.*`, ...) always wins. A key that the allowlist lets through and that no generated shadow value covers is also copied into the call's shadow config while host hooks are active, so a hook can read it with `git config --local --get`. Only custom sections are copied (for example `pushrules.*`): a pattern whose section (the part before the first dot) is empty or contains a wildcard (`*`, `p*.x`) copies nothing, and keys in any git-defined section (`user`, `author`, `committer`, `core`, `push`, `fetch`, `tag`, `lfs`, `remote`, `branch`, `hook`, `credential`, ... the full list is `copyReservedSections` in `internal/gitsafe`) are never copied, whatever the globs say. A key written without `=` stays a boolean true. At most 64 keys of at most 256 bytes (key) and 4 KiB (value) each are copied; more is refused (the hook may enforce a rule in the missing key, so it is never dropped silently). Values are passed to `git config` as arguments, never formatted into config text.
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
- `SIGHUP` reloads the config file. The rules, `default`, `mcp_default`, `four_eyes`, `protected_fallback`, `repo_config_allow` and `git_hooks` (the proxy reads the policy on every call) apply to the next call, and the reload clears the gathered-facts cache. Listener addresses, the state paths (including `state_db`), `notify_command`, the `approval` settings, the `limits` and the `upstreams` settings need a restart; the server logs which of them changed. An invalid file keeps the running config.
- `SIGINT`/`SIGTERM` shut down: the listeners stop accepting, waiting approvals are canceled, running actions get a 10 s grace period and are then canceled, in-flight handlers and notifiers are awaited (bounded), then the upstream pool closes, then the audit log, and the session database last. The admin socket is removed. A shutdown takes up to about 17 s (10 s grace period, 2 s margin, 5 s wait for handlers), plus up to 30 s more if the upstream pool has to wait for an upstream that is still connecting (the connect limit).
- At startup and then hourly, stale per-call shadow git directories older than one hour are removed.

## Rate limits

Each session has two token buckets, both configured under `limits:`:

- `tool_calls_per_minute` (default 120, at most 6000; burst min(30, rate)) charges every tool call before its input is checked, so rejected calls count too.
- `tier2_requests_per_minute` (default 6, at most 600; burst min(3, rate)) charges every tier 2 request that would ask a human. A tier 2 push or merge first checks this limit and the pending cap, without charging, before it runs any git, `ls-remote` or forge lookup.

`0` or an unset key means the default. Changing a limit needs a restart. A refused call gets the generic error `rate limit exceeded; slow down` and an audit record with decision `rate-limited`. Only the first refusal per session and limit within a minute is written; it carries the number of refusals skipped since the previous record as the fact `suppressed`. The per-session pending cap (3) also counts the session's approvals that were denied, timed out or canceled within the last minute, so a cancel-and-retry loop cannot keep notifying the human. Limiter state of a revoked or long idle session is dropped.

## Git hooks

`git_hooks` is `none` (the default) or `host`.

### Git hooks: what must not be in a host hook

**Do not enable `git_hooks: host` with a hook that dispatches to anything in the repository.** git runs a hook with the work tree as its working directory (git forces that; gatekeeper cannot give a hook a neutral one), and the work tree and the staged content are written by the sandbox. A host hook that hands over to anything repo-local runs sandbox-controlled code as the host user, with the hook environment below. That includes the pre-commit framework and `.pre-commit-config.yaml`, husky, `.githooks`, lefthook, `./scripts/...`, `make`, and linters or formatters that read repo config or plugins. Gatekeeper cannot make a dispatching hook safe. A host hook must be self-contained (read the pushed refs from stdin and decide), and it must treat its arguments as data: `pre-push` gets the remote name and URL as `$1` and `$2` (the URL is validated by gatekeeper, but the sandbox influences which remote is pushed to). Use `git_hooks: none` for dispatcher setups; run those checks inside the sandbox instead.

### `git_hooks: none` (default)

Gatekeeper adds no hook: git gets `core.hooksPath=/dev/null` and, for commit and push, `--no-verify`, and the host's hook config is not read for hooks. That is not "no hook can run". The git that executes the operation still reads the host user's global config natively (identity, signing and URL rewrites need it), so:

- a global `hook.*` for an event other than pre-commit, commit-msg and pre-push (`post-commit`, `reference-transaction`, `post-checkout`, ...) can still run on commit, fetch and push, in both modes;
- a hook defined in a global `includeIf` is seen by git but not by gatekeeper's discovery, so it runs unchecked, with `--no-verify` still set when gatekeeper found nothing else.

### `git_hooks: host` (explicit opt-in)

`git_commit` and `git_push` honour the hooks of the host user's own **global and system** git config, and never anything the repository controls. This is what lets a global hook such as a push-rules check (`hook.<name>.event = pre-push`, `hook.<name>.command = ~/.config/git/hooks/push-rules`) keep working through gatekeeper.

- Gatekeeper reads the global and system config in a neutral directory (includes followed, the repository's config out of scope; `includeIf` conditions are evaluated there, so a hook defined only in a conditional include is not seen, see above). If `core.hooksPath` is set there and is not `/dev/null`, git gets it instead of `/dev/null`. The host's `hook.*` entries of hooks that can run (enabled, with an event and a command) are copied verbatim into the generated shadow config (names, order and values unchanged; commands are not rewritten, git runs them with `sh -c`, and `~` expands from the `HOME` gatekeeper gives git). A `hook.<name>` subsection is a hook definition when it has a `command` or `event` key, whatever its name (git itself refuses an event name such as `pre-push` as a friendly name; gatekeeper still validates it as a hook, so a bad command there is refused). Only keys of a validated, runnable hook are copied, plus the known event-level settings (`hook.jobs`, `hook.<event>.enabled`, `hook.<event>.jobs`) when at least one hook can run; any other key is never copied free-standing. Disabled hooks (`hook.<name>.enabled = false`), hooks without event or command, and event-level settings alone are inert: not copied, not checked, and they do not drop `--no-verify`. Config-based hooks need git 2.54 or newer; the hooks directory works with any git. A hook that is in both the real global config and the shadow runs exactly once.
- `--no-verify` is dropped exactly when a hooks directory or at least one runnable `hook.*` is in effect, so `pre-push`, `pre-commit` and `commit-msg` run. A failing hook fails the tool call with its output (bounded to 64 KiB and scrubbed of host paths like all git output); the push or commit does not happen.
- A hook runs with git's environment: `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `SSH_AUTH_SOCK`, `GNUPGHOME`, `GPG_TTY`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `DBUS_SESSION_BUS_ADDRESS`, `DISPLAY`, `WAYLAND_DISPLAY`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and the `GIT_DIR` (the shadow), `GIT_WORK_TREE` and `GIT_INDEX_FILE` git sets. Tokens and other variables of gatekeeper's environment never reach it. In the hook, `git config --local` reads the shadow config (see `repo_config_allow` above). Hook stdin is what git computes: for `pre-push` the pushed commit id and `refs/heads/<branch>` lines.
- With hooks active, `git_push` runs git by remote **name** (`git push <name> <sha>:refs/heads/<branch>`), because a standard pre-push hook expects `$1` to be the remote name and `$2` the URL, and uses `refs/remotes/<name>/*` to find the new commits (with a URL as `$1` it treats the whole history as new). The name resolves only to a generated `remote.<name>.url` in the shadow config that holds the URL gatekeeper verified, so the push goes to exactly that URL. The generated remote has no fetch refspec (git therefore never updates tracking refs, which would be host writes into the sandbox-shared repository), no `pushurl`, `push`, `mirror` or proxy keys. If the host's own global or system config defines any `remote.<name>.*` for the pushed remote, the push fails closed. The host's `url.<x>.insteadOf` and `pushInsteadOf` rewrites still apply to the verified URL, exactly as without hooks. Without active hooks the push keeps the explicit URL form.
- With a hook active, git runs in its own process group, which is killed as a whole when the call's context ends, and a commit or push is capped at 10 minutes, so a hung hook cannot hold the per-repository lock forever.
- The hook is host code, so the sandbox must not be able to reach it. Registering a session (`-map`) refuses any path that equals, contains or lies inside the hooks directory, the resolved directory of each hook file in it, or the directory of the executable of a runnable hook command. The check runs at every registration and a host hook setup that cannot be read or understood refuses the registration (with a 5 s limit on the read).
- A runnable hook command must be exactly one token: a plain absolute (or `~/`) path with **no arguments** (`/abs/x --flag`, `/abs/x relative/path` and `/abs/python3 /abs/script` all fail closed; put what the hook needs inside the hook program). No quoting in the path, no `$`, backtick, `;`, `|`, `&`, `<`, `>`, `(`, `)` or line break anywhere, no env prefix (`FOO=1 ...`), no `PATH` lookup, and the executable (resolved basename, case-insensitive, also with a version suffix such as `python3.12`) must not be an interpreter, wrapper or dispatcher: `env`, `exec`, `command`, `builtin`, `eval`, `sh`, `bash`, `dash`, `zsh`, `ksh`, `csh`, `tcsh`, `fish`, `busybox`, `make`, `xargs`, `nohup`, `nice`, `timeout`, `time`, the privilege wrappers, `python`, `python2`, `python3`, `pypy`, `perl`, `ruby`, `node`, `nodejs`, `deno`, `bun`, `php`, `lua`, `luajit`, `awk`, `gawk`, `mawk`, `tclsh`, `wish`, `git`, `java`, `jshell`, `osascript`, `Rscript`, `pwsh`, `powershell` (the exact list is `interpreters` in `internal/gitexec/hooks.go`). Anything else fails closed. The user's own `~/.config/git/hooks/push-rules` shape (one path, no arguments) passes.
- At call time commits and pushes fail closed, before git starts, when: the hooks directory is relative, missing, a symlink loop, writable by group or other or owned by another user; a hook file in the hooks directory under a githooks(5) name, or a command's executable, is writable by group or other, owned by someone but you or root, or resolves to an interpreter; the hooks directory, such a file or an executable (lexically, or through any symlink component or the final resolution) lies inside any mapped session root, or the hooks directory above one; or any ancestor directory of the hooks directory or of a resolved executable or hook file, up to `/`, is owned by someone but you or root or writable by group or other (a sticky directory such as `/tmp` is accepted). That last rule means a home directory with mode 0775 refuses everything under it; fix the mode.

## Security notes

- The sandbox controls everything in the mounted repository. Host git never runs against the repository's own git dir. Each call gets a private shadow `GIT_DIR` with a config generated from a few verified values, hooks disabled by default (`core.hooksPath=/dev/null`, `--no-verify`; see [Git hooks](#git-hooks)), a scrubbed environment, `GIT_CONFIG_NOSYSTEM=1`, and only the https and ssh transports. Repo-local config is checked against a fail-closed allowlist. `repo_config_allow` extends the allowlist, but the hard denylist cannot be overridden. The defaults include tool metadata such as `remote.*.gh-resolved` and `branch.*.vscode-merge-base`. `core.hooksPath` is accepted and ignored, because hook managers (pre-commit, husky, lefthook) set it and it can never take effect on the host. The repository's hooks, `info/attributes`, `config.worktree` and repo-defined filters never take effect on the host.
- Repository-controlled hooks are never handed to git. Run pre-commit and similar checks inside the sandbox before calling `git_commit`. With the default `git_hooks: none` gatekeeper adds no hook, but real git still reads the host's global config natively, so a global `hook.*` for another event (`post-commit`, `reference-transaction`, ...) can still run and a hook in a global `includeIf` runs unchecked. With `git_hooks: host` the host user's own global and system hooks run on commit and push, after the checks in [Git hooks](#git-hooks); a host hook that dispatches to anything in the repository runs sandbox-controlled code as the host user, see the warning there.
- The shadow directories live in `<parent of the mapped root>/.gatekeeper-shadow`. That keeps them in the same tree as the repository, so the host's `includeIf "gitdir:..."` identity and signing rules still apply. The directory must be writable by the host user and must not be inside any session's mapped root, or calls for that root are refused. Map the repository directory itself, not its parent.
- Approval facts are bounded. Titles over 256 characters and texts or facts over 16 KiB are rejected rather than truncated, so the approver always sees everything.
- Errors and git output returned to the agent have every host path under a mapped root (or `~`) rewritten to its container path, and every other absolute path replaced by `<host path>`. A path token ends at whitespace, so the part after a space of an unmapped host path that contains spaces can still reach the agent. Audit records keep host paths. The audit log (JSON Lines) never contains tokens or approval URLs. Every action is recorded in two phases: a `decision` record before it runs, and if that record cannot be written the action is refused; then a `result` record afterwards.
- Tier 2 approvals are capped at 3 pending per session and 20 overall. Approvals of a session that were denied, timed out or canceled within the last minute count against its cap.
- Audit growth: a fact value longer than 512 bytes is stored in the audit log as its first 256 bytes (cut back to a character boundary) followed by `…[N bytes, sha256:<hex>]` of the whole value. Approval pages, `gatekeeper pending` and the approval hash always use the full text. With the rate limits this bounds what one session can add to the log per minute: at most `tool_calls_per_minute` calls, each with records of a few KB. The log is never rotated by the server: rotate it externally with copy and truncate, because the server keeps the file open.
- `git_fetch` uses the host's credentials, so it gives the sandbox read access to every repository that a `git_fetch` rule's `repo` pattern matches, not only to the repositories it was given. Keep the patterns narrow.

## Residual risks

- GitHub comment and PR text can trigger third-party bot commands, for example `@dependabot merge`. This is not blocked. GitLab quick actions are blocked: any line starting with `/` is refused.
- Any process running as the same uid that can reach the admin socket has full admin rights: it can register sessions and approve actions. Never mount the socket's directory or any ancestor into a sandbox. Root (uid 0) is rejected by the socket's peer check, so run the CLI as the host user. Only the socket's own directory is checked for ownership and mode. Directories above it are not.
- Repository swaps during commit and fetch are detected, not prevented. Identity is checked right before git starts and again after it exits. A detected change revokes the session. A symlink swap that exists only while git runs is missed, and can make host git commit or fetch in another repository the host user can reach. That never gives code execution or credential access, because git only sees the generated shadow config and gets no hook from the repository; the hooks that can run are the host user's own (see [Git hooks](#git-hooks)). Pushes are bound to a commit id read through `os.Root` beneath the mapped root, so content from another repository can only be pushed if that repository already contains the approved commit.
- Fail closed on the forge: rules that name `repo` (or any other gathered fact) need `gh` or `glab` and the network. With the forge unreachable, or no login on the host, they never match and the call falls through to `default: deny`, `git_fetch` included. That is intended, but it means a forge outage stops pushes and fetches too (see [Failure semantics](#failure-semantics)).
- Branch protection is `protected_fallback` (default `main` and `master`, always protected) plus the forge's branch API. GitHub rulesets are not queried. When the API cannot answer, `protected` is unknown for branches outside `protected_fallback`, so a push that a rule allows only with `protected: false` is denied until the forge answers again.
- GitLab MR creation supports same-project branches only. GitLab's API does not tie approvals to a commit, so four-eyes merges on GitLab require the project setting `reset_approvals_on_push`. Without it the merge is denied. `pr_merge` approval facts do not include the PR's base branch or title, so the policy cannot tier merges by target branch.
- Repositories with `objects/info/alternates` (clones made with `--shared` or `--reference`), symlinked refs or objects, or the reftable ref format are refused. Shallow repositories may fail to push or fetch, and reflogs are not written.
- Filter drivers from the host's global git config (for example git-lfs) still run when the work tree's `.gitattributes` names them. Repo-defined filters and `info/attributes` stay inert.
- The approval page's UUID is the only barrier on a public tunnel. Put access control in front of it.
- Remote hosts are taken by name, as plain strings. IP literals and numeric host forms are not normalized, so address forges by name in `host` and `repo` patterns. IPv6 remote hosts are not supported.
- A non-default port is part of the host. Write it in the policy as `host: 'gitlab\.example\.com:2222'`. Default ports (22 for ssh, 443 for https) are dropped. Ports with leading zeros never match, which fails closed.
- The MCP listener has no rate limit for failed authentication. Tokens are 256-bit random values. Limit connections with a firewall or connection cap if the listener is exposed beyond the sandbox bridge.
- After approval, an action runs to completion even if the agent disconnects, bounded by 10 minutes. The result is then only in the audit log. Shutting down during a remote merge can record `failed` for a merge that did land. Killing the process mid-action leaves a `decision` record without a `result`. The audit log is not fsynced.
- For a tier 2 force push, the remote tip is looked up with the host's credentials (`git ls-remote`, read only) before the human decides, and a tier 2 merge reads the PR's reviews from the forge. Both happen only when the tier 2 rate limit and the pending cap would let the request through.
- `notify_command` gets the server's full environment. On timeout or shutdown only its direct child process is killed; processes it started can outlive the server.
- Every revoked session id stays in the approval manager's revoked set for the lifetime of the process (one short string per revoked session).
- Replacing a session's upstream set records the valid definitions in the pool before the old process is stopped in the background. A call that looked up the new definition in the few milliseconds between the store write and that record is refused once with `upstream changed` and succeeds on retry. Stored remote call results are bounded per host (32 MiB) but a running call's result is only counted once it finishes, so a host can briefly hold up to 8 running results (4 MiB each) on top. On `mcp:` calls from remote hosts, main turns the JSON escapes `<`, `>` and `&` inside strings into `<`, `>` and `&`, so a client that deliberately sends those escapes sees the unescaped text in the approval page.
