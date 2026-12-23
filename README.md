# gatekeeper-mcp

A host-side MCP server that lets a sandboxed coding agent commit, push, open pull/merge requests and merge them without ever holding a credential. The host keeps the git identity, the signing key and the `gh`/`glab` logins: author and committer always come from the host user's global (or `includeIf`) git config, and a repository-local `user.*` is ignored. Every action is checked against a tiered policy and written to an audit log. Dangerous actions wait until a human approves them out of band, and a merge also needs an approving review from someone other than the author and the host user.

Gatekeeper can also proxy the host's existing MCP servers (stdio, http and sse), so the sandbox never holds their credentials. Their tool calls go through the same policy, approval and audit as the git tools (see [Upstream MCP servers](#upstream-mcp-servers)).

One static Go binary. Three listeners: MCP over streamable HTTP for the sandbox, a loopback-only web listener (one-time approval links, passkey login, approval pages) meant to be published through a tunnel on its own hostname, and an admin API on a unix socket used by the CLI.

## Architecture

```text
sandbox agent --MCP/HTTP (bearer token)--> gatekeeper --> policy (rules, forge facts) --> tier 0/1: run + audit
                                                                                     \-> tier 2: notify, wait for a human
host user: git identity, signing key, gh/glab logins, upstream MCP servers  (never enter the sandbox)
```

The sandbox only sends requests. Gatekeeper decides on the host from the policy and from facts it gathers itself from the forge, never from what the agent claims, and writes every decision to an append-only audit log.

## Quick start

```sh
go install github.com/cwrau/gatekeeper-mcp/cmd/gatekeeper@latest
mkdir -p ~/.config/gatekeeper
cp examples/gatekeeper.yaml ~/.config/gatekeeper/config.yaml   # adjust listen addresses, paths and rules
gatekeeper serve
gatekeeper session register -label demo -map /workspace=/path/to/checkout
```

The last command prints the session `id` and a bearer token, shown once. Point the sandbox's MCP client at `listen.mcp` with `Authorization: Bearer <token>`. Details: [Integration contract](#integration-contract) and [Deployment](#deployment). From a checkout, `go-task ci` runs vet, gofmt, golangci-lint (pinned in `tools/go.mod`), the race tests and the build.

The config is one YAML file. A minimal shape (placeholders, see `examples/gatekeeper.yaml` for the full commented one):

```yaml
version: 2
listen:
  mcp: 127.0.0.1:8787
  web: 127.0.0.1:8788
  admin_socket: /run/user/1000/gatekeeper/admin.sock
web:
  origin: https://gate.example.com
approval:
  timeout: 10m
  client_ip_header: CF-Connecting-IP
audit_path: /home/me/.local/state/gatekeeper/audit.jsonl
sessions_path: /home/me/.local/state/gatekeeper/sessions.json
notify_command:
  - my-notifier
default: deny
mcp_default: 2
rules:
  - name: local commits
    tier: 0
    match:
      tools:
        git_commit: {}
  - name: pushes to our namespace
    tier: 1
    match:
      tools:
        git_push:
          facts:
            repo: 'github\.com/example-user/[^/]+'
            protected: false
```

## Screenshots

A tier 2 action waits until a human decides on the web listener's approval page (the secret link shown here, or `/p/<id>` after a passkey login, which shows the same content). Both pages below come from a scratch instance with a fake forge and placeholder data.

A push to a protected branch, with the facts the policy used and the rule that required approval:

![Approval page for a git_push to a protected branch](docs/screenshots/approval-git-push.png)

A merge that passed the four-eyes check (a reviewer other than the author approved), pinned to the head commit that was reviewed:

![Approval page for a pr_merge](docs/screenshots/approval-pr-merge.png)

## Remote hosts in short

A machine without a local checkout (a remote AoE host, a VM) can use the same policy and approvals. It runs `gatekeeper remote serve` locally, which gives its agents a local MCP endpoint and forwards calls over a signed connection to the main gatekeeper. The main gatekeeper stays the only place that holds credentials and signs commits. The remote machine enrolls once with a one-shot token and a pinned server key fingerprint, git objects travel as verified bundles into a scratch repository, and per-host limits cap sessions, uploads and pending approvals. See [Remote hosts](#remote-hosts) for the protocol and limits.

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

1. Register each sandbox session: `gatekeeper session register -label NAME -map /workspace=/home/me/proj [-map ...] [-expires 24h]` (admin API `POST /sessions {label, profile?, sandboxed?, path_map, expires_in?}`; add `-sandboxed=false`, `sandboxed: false`, only for an agent that runs outside a sandbox, see [Sessions outside a sandbox](#sessions-outside-a-sandbox)). `gatekeeper session list` shows each session's `sandboxed`. The JSON on stdout holds the session `id` and its `token`. The token is shown exactly once, and the server stores only its SHA-256. Host paths are resolved through symlinks at registration time. They must be existing directories, must not be `/`, and must neither be nor contain the directories that hold the admin socket, the state database (`state_db`), the legacy `sessions_path`, the audit log or the config file, nor the host user's `~/.gitconfig`, `~/.ssh` or the `git`, `gh` and `glab-cli` config directories, nor (with `git_hooks: host`) the directories the host's git hooks run from (see [Git hooks](#git-hooks)), nor (with `git_https: true`) the directories of `gh` and `glab` (see [Pushes over https](#pushes-over-https-git_https)). They also must not equal, contain or lie inside the stdio upstream working directory `<state dir>/upstream` (`<state dir>` is the directory of `state_db`). That check is a guard rail, not a complete list (see step 4). A linked worktree needs both the worktree and the main repository mapped, because its common git dir lives in the main repository.
2. Register upstream MCP servers (optional): `gatekeeper upstream set SESSION < definitions.json`. The input is a JSON object of name to standard MCP server entry, or an `mcpServers` document. It replaces the session's whole set and is idempotent, so call it on every launch and resume. The server stores the definitions in its state database. Each upstream is then served at `<listen.mcp>/mcp/<name>` with the same bearer token. Tool names and schemas are the upstream's own.
3. Inject the token into the sandbox and configure the MCP client to send `Authorization: Bearer <token>` to `listen.mcp` and to each `listen.mcp/mcp/<name>`. Every request is authenticated. A request that carries an `Origin` header is refused (403).
4. Mount every mapped repository live and read-write, so the sandbox's `.git` is the same set of files as the host checkout. Never expose any of these to the sandbox read-write (and the credentials not at all): the gatekeeper config file and its directory, `~/.gitconfig`, `~/.config/git`, the directory that the host's global `core.hooksPath` points to and the directory of each global or system `hook.*.command` executable (see [Git hooks](#git-hooks)), `~/.ssh`, `~/.config/gh`, `~/.config/glab-cli`, any other credential store (gpg, password managers, cloud CLIs), `$HOME` itself, the admin socket's directory and the state directories, or any ancestor of them. That includes the state database (`state_db`), its directory with the `-wal` and `-shm` files, and `<state dir>/upstream`: the database holds upstream secrets in plain form. Stdio upstreams run on the host with their secrets in the environment, so a sandbox must not be able to write any directory they execute code from either: the `upstreams.path` directories (the example below includes `~/.local/bin`) and the package-manager caches and global install locations that the upstream commands use (`~/.npm/_npx`, `~/.cache/uv`, global `node_modules`, pipx and venv directories). Whatever a sandbox can write there runs on the host the next time an upstream starts. The integrator, for example the AoE plugin, must keep these out of its mounts. A sandbox that can write the host's git, ssh or forge config, or the gatekeeper's policy, gets host code execution or credentials.
5. Revoke the session when the sandbox goes away: `gatekeeper session revoke ID`. Revocation cancels the session's pending approvals, deletes its upstream definitions and stops its upstream connections. A later tier 0 or 1 call of the session is refused at decision time, and a tier 2 request that is still in flight is refused before it can ask for approval and again before an approved action runs. An action that is already running is not canceled; it runs to completion (bounded by 10 minutes).

A tier 2 call blocks until it is decided or `approval.timeout` (default 10 minutes) passes. Set the MCP client's tool-call timeout above that, for example `MCP_TOOL_TIMEOUT=900000` (milliseconds) for Claude Code.

## Approvals

For a tier 2 action the server runs `notify_command`. The command gets no arguments from the request. The data is passed in the environment: `GATEKEEPER_KIND` (`approval`, `info`, `alert` or `action`), `GATEKEEPER_APPROVAL_ID` (empty for `action`), `GATEKEEPER_ACTION` and `GATEKEEPER_ACTION_ID` (`action` only, else empty), `GATEKEEPER_SUMMARY` (sanitized and truncated), `GATEKEEPER_TIER` and `GATEKEEPER_URL` (approvals and actions). The rest of the server's environment is passed through as well.

Approvals are decided only on the web listener (`listen.web`), in one of three ways. The admin socket and the CLI cannot decide.

- Secret link: `GATEKEEPER_URL` is `<web.origin>/a/<uuid>` (or `<approval.base_url>/a/<uuid>` without `web.origin`). It needs no login, works once and expires with the approval. `GET` shows the complete action, with every invisible, bidi or control character rendered as a visible marker such as `⟦U+202E⟧`. Only `POST` decides, and only with an `Origin` header naming the host the page was served on. Unknown, used and expired links return the same 404. A secret link answers on any `Host`, including the loopback address, so with the tunnel down it still works at the laptop as `http://<listen.web>/a/<uuid>`. Whoever reads the notification can use the link, once: route notifications only to places you trust with that.
- Approval page behind a passkey login: `<web.origin>/p/<id>` shows the same content and decides with a login (see [Web login with passkeys](#web-login-with-passkeys)). `<web.origin>/` lists every pending approval; it does not update itself (no event stream through the tunnel, which may buffer streams), reload it to see new ones. The audit channel of such a decision is `web:<passkey name>`. A denial can carry a reason (at most 200 characters; control, bidi and other non-printable characters become spaces), which the agent then gets as `approval denied: <reason>`.
- The phone app: an enrolled [device](#devices-the-gatekeeper-app) with a confirm key lists the pending approvals with the same content as the page (tool, session and its label, tier, rule, every fact with its length; invisible, bidi and control characters as visible `⟨U+XXXX⟩` markers) and decides one after the phone's biometric or screen-lock check for that single decision. The audit channel is `device:<name>`. While at least one enrolled, not revoked device has a push endpoint and a confirm key, a new approval does not run `notify_command` (so no secret link goes out); the devices get their push wake-up instead. If no device with a confirm key fetched the queue with that approval within a minute (the push got lost, the phone is off), `notify_command` runs for it after all, with the secret link. Without such a device `notify_command` runs right away as before. Every refused device decision is audited as `device_approval` `refused` with the reason.

`gatekeeper pending` prints `{"approvals": [...], "actions": [...]}`, read-only: every pending approval in full, each with its `url` (`<web.origin>/p/<id>`, only with `web.origin`), and every open [human action](#human-actions) as in `GET /actions`. All CLI output is pretty-printed JSON; untrusted invisible and bidi characters appear as `\u` escapes.

`GATEKEEPER_URL` can point somewhere else than the secret link. Set `approval.notify_url_template` to a URL with these placeholders:

- `{id}`: the approval id, the same value as `GATEKEEPER_APPROVAL_ID`.
- `{secret}`: the one-time link secret.
- `{base}`: `web.origin`, or `approval.base_url` when `web.origin` is not set, without a trailing slash.

```yaml
approval:
  notify_url_template: '{base}/p/{id}'
```

Unset, it is `{base}/a/{secret}`. The values are path-escaped. The config is rejected unless the result is an absolute http(s) URL with no whitespace or control characters and no unknown placeholder; `{id}` and `{secret}` must come after the host. A template without `{secret}` does not carry the link capability: the page it points to has to authenticate the user itself, as `/p/<id>` does. A template with `{secret}` is as sensitive as the default URL and is redacted from notifier errors in the same way. Changing the key needs a restart.

The admin socket defaults to `-socket`, then `$GATEKEEPER_SOCKET`, then `$XDG_RUNTIME_DIR/gatekeeper/admin.sock`. It is never a relative path.

A tier 1 action sends an `info` notification after it ran. Detected repository tampering revokes the session, cancels its pending approvals and sends one `alert` notification (no approval id) naming the revoked session.

At most 8 approval notifications run at once. Beyond that a notification is dropped and logged; the approval stays pending, and `gatekeeper pending` and the inbox still list it.

### Human actions

A human action is something only the user can do that is not a policy decision, for example a login or plugging in the OpenPGP card. Kinds: `oauth_login`, `oauth_client_doc`, `browser_login`, `device_code`, `card_missing`, `pin_needed`, `phone_sign` and `pin_unlock` (the two `oauth_*` kinds are described in [OAuth login](#oauth-login)). The call that hit the condition fails at once with the action's summary plus `; the user was notified` and is retried later; nothing waits for the human.

- Notification: `GATEKEEPER_KIND=action`, `GATEKEEPER_ACTION=<kind>`, `GATEKEEPER_ACTION_ID=<id>`, `GATEKEEPER_SUMMARY` and `GATEKEEPER_URL=<web.origin>/act/<id>` (empty without `web.origin`). The summary is a fixed text per kind, for example `kubectl-oidc_login needs a browser login at login.example.com`; its only variable parts are a name (letters, digits and `._-@+/`, at most 64 characters) and a bare DNS host name. So it can never carry a URL, a query, an OAuth `state` or `code`, a device user code or a token. The URL is a login-protected page and holds no secret.
- Phone app instead of `notify_command`: while at least one enrolled, not revoked [device](#devices) has a push endpoint, `browser_login`, `device_code`, `phone_sign` and `pin_unlock` actions do not run `notify_command`; the device gets its push wake-up and the app shows the notification itself. Without such a device, and for all other kinds, `notify_command` runs as before (approvals follow their own rule, see [Approvals](#approvals)). The app lists every open action and opens `<web.origin>/act/<id>` in the phone browser for the kinds it does not handle itself. The browser relay's audit record says which one was used (`notified: device`, `notified: notify_command`, absent for a quiet action).
- One open action per deduplication key (for example one per issuer and client), so an agent that retries in a loop causes one notification, not one per call. A new action for a key whose last notified action would still be open (it was replaced, or its tool exited and started again) is quiet: it gets its own id and is listed, but sends no notification and no phone push, only a silent phone queue refresh. The next notification for that key comes once the notified action's lifetime is over, or right away after an action for that key was done or canceled. An action closes when it is done, canceled, replaced by a newer one for the same key, its tool exited, or expired: after 10 minutes, `phone_sign` and `pin_unlock` after 5 minutes, at most 1 hour. At most 64 are open at once and at most 8 action notifications run at once (beyond that a notification is dropped and logged; the action stays open and listed). Actions live in memory: a restart forgets them.
- `<web.origin>/act/<id>` (passkey login) shows an open action; `<web.origin>/` lists them under "Actions needed". A closed id (remembered for an hour, the last 256) redirects to the open action of the same key if there is one, so a link from a notification follows a tool that started its login again; otherwise it gets a "no longer waiting" page with the reason (410). Unknown and expired ids get that page with 404.

### Browser login relay

Off unless `browser_relay.origins` is set. It is for local tools that open a browser for a login and then wait on a loopback callback (`http://localhost:<port>/?code=...&state=...`), for example `kubectl oidc-login` (kubelogin) under an MCP server. Instead of a browser, such a tool runs the capture helper `gatekeeper-browser-open`. The helper hands the URL to gatekeeper, which:

- checks the URL and, if it passes, raises a `browser_login` (or `device_code`) [human action](#human-actions), keeps a queue item for the phone app and pushes to the enrolled [devices](#devices-the-gatekeeper-app);
- opens the URL in the machine's own browser only when the phone cannot take over: the URL did not pass the checks, the phone could not finish the login (a `redirect_uri` without an owner process), no phone was reached (no device with a push endpoint, or every push failed, which can take 10 s to show), or nobody opened the login in the app within 2 minutes. A phone counts as reached when its push server accepted the push; gatekeeper cannot tell whether the phone itself is on. After the 2 minutes the login stays in the app too, and whoever finishes first wins. A quiet repeat of a login (see [Human actions](#human-actions)) sends no push and follows the last one: it opens locally if that failed or no device can be pushed to any more, and it keeps the clock of the first login nobody opened, so a tool that retries every minute still reaches the laptop. Local opens go through `browser_relay.local_opener` (default `xdg-open`), run in gatekeeper's environment (which therefore needs the desktop's `DISPLAY` or `WAYLAND_DISPLAY`, for a systemd user unit for example through `systemctl --user import-environment`). An open because the phone did not take over is audited as `opened_locally` with the reason.

The helper is the gatekeeper binary under another name: `ln -s gatekeeper ~/.local/bin/gatekeeper-browser-open`. It connects to `$GATEKEEPER_BROWSER_SOCKET`, else `$XDG_RUNTIME_DIR/gatekeeper/browser.sock` (gatekeeper's `browser_relay.socket`, default `browser.sock` next to `listen.admin_socket`; a 0600 socket in a 0700 directory that only accepts the same uid). It acts for agents only (see [Settings for agent sessions](#settings-for-agent-sessions)) and for programs with the environment override below; for everyone else it starts the normal browser. If gatekeeper is not reachable or does not take the URL, the helper starts `GATEKEEPER_BROWSER_REAL`, else `xdg-open`, on the saved display (`GATEKEEPER_BROWSER_DISPLAY`, `GATEKEEPER_BROWSER_WAYLAND_DISPLAY`, `GATEKEEPER_BROWSER_DESKTOP`), else on the current one, and exits 1 when there is none; the tool then reports that it could not open a browser (kubelogin prints the URL).

What gatekeeper checks (anything that fails is opened locally only and audited, without a notification):

- Only `http` and `https` URLs are taken at all.
- The owner is the first ancestor of the helper whose name is not `xdg-open`, a shell (`sh`, `bash`, `dash`) or a command wrapper (`timeout`, `flock`, `env`, `nice`, `ionice`, `nohup`, `setsid`, `stdbuf`), so `timeout 60 kubectl oidc-login ...` still names kubelogin; the chain must not reach the user manager (`systemd`), pid 1 or gatekeeper itself, and the owner must share gatekeeper's network namespace. Its name (the basename of its executable) goes into the summary, for example `kubectl-oidc_login needs a browser login at login.example.com`.
- A loopback start URL (`http://localhost|127.0.0.1|[::1]:<port>/...`, what kubelogin opens) is only fetched when that port is a listening socket of the owner process (matched through `/proc/<pid>/net/tcp{,6}` and `/proc/<pid>/fd`). Gatekeeper sends one GET to the address the owner listens on, never through a proxy and without following redirects (5 s), and takes the `Location` of the redirect as the login URL.
- The login URL must be absolute https, at most 4 KiB, ASCII without spaces or control characters, without user info, and its origin must be listed in `browser_relay.origins`.
- With a `redirect_uri` (relay mode) it needs `response_type=code`, `client_id`, `state`, `code_challenge` and `code_challenge_method=S256`, each exactly once, and the `redirect_uri` must be `http` on `localhost`, `127.0.0.1` or `[::1]` with an explicit port that is a listening socket of the owner. A login without PKCE S256 is refused; there is no switch to allow it.
- Without a `redirect_uri` (a device-code verification URL) the URL is "open only": a `device_code` action whose page shows the URL as a link, because the tool polls the issuer itself.
- A URL with a `redirect_uri` but no owner process (a detached opener) is "open only" too, a `browser_login` action named `unknown-tool` with nothing to relay.

The captured URL carries `state`, the PKCE challenge or a device `user_code`, so it never goes into a notification, the audit log or the inbox; only the login-protected `/act/<id>` page of a `device_code` action shows it. Deduplication: one action per issuer origin and client id (`device:<origin>` for device codes), and a newer capture replaces the older one. The action closes when the owner process exits (pidfd): as `done` when a callback was relayed to it, else as `exited` (gatekeeper cannot tell a login finished in the machine's own browser from one the tool gave up on). It expires after 10 minutes (600 s). Give the tool at least that long: kubelogin `--authentication-timeout-sec=600`, and any `timeout` wrapper around it longer still.

Away from the machine the login is finished in the gatekeeper app on an enrolled phone ([devices](#devices-the-gatekeeper-app)): the app catches the issuer's redirect on the phone's own `localhost:<port>` and sends it to gatekeeper, which delivers it to the waiting tool. Without an enrolled device the notification only tells the user that a login waits, and the login can only be finished at the machine (device codes from any device). The relayed callback is delivered like this:

- The callback must be `http` on a loopback host with the stored port and path, carry the stored `state` exactly once and a `code` or `error`, and be at most 4 KiB. A mismatch is refused and does not use up the item.
- An item is used once: the first matching callback claims it under a lock, a second one gets "already relayed". An expired item is refused, and expiry and delivery cannot both win.
- At delivery the port must still be a listening socket of the same owner process (pid and start time). Then gatekeeper sends exactly one GET to it (no proxy, no redirects, 10 s, body discarded) and returns the tool's status. So a callback can only ever reach the tool that asked, never another loopback service.

#### Devices: the gatekeeper app

A device is an enrolled instance of the gatekeeper Android app (`android/`). It holds an ECDSA P-256 key that never leaves the phone's keystore, and talks to gatekeeper over `/device/v1/*` on the web listener's public host (`web.origin`; other hosts get the uniform 404).

- Enrollment is only possible from a terminal on the gatekeeper machine: `gatekeeper device add NAME` (stdin and stderr must be terminals) prints a QR code and the same data as JSON: `{v, origin, name, token, server_key_sha256}`. It also prints that JSON as a typed code, `gk1:` followed by its unpadded base64url, for the app's "enter code" field when the camera can't be used (for example `adb shell input text` from the gatekeeper machine). The token is one-shot, valid 10 minutes and dies after 5 wrong tries. The app fetches `GET /device/v1/server-key?nonce=<32 hex>` (signed for the nonce with the server key, the same scheme as remote hosts), compares the key's SHA-256 with the scanned one, creates its key and sends `POST /device/v1/enroll` `{name, token, public_key, confirm_key?, push?}`, signed with the new key (proof of possession). `public_key` and `confirm_key` are base64 X.509 SubjectPublicKeyInfo (DER) of P-256 keys; `confirm_key` is an optional second key, bound to the phone's biometric unlock, that the app uses to accept a [signature on the phone](#signing-on-the-phone); a device enrolled without it cannot sign there. A key can be enrolled once, ever (also after a revoke). At most 8 devices and 4 pending enrollments.
- `gatekeeper device list` shows each device with the SHA-256 of its key, the push host and the last use. `gatekeeper device revoke [-yes] NAME` waits for the device's running requests (at most a relay's 10 s), ends its open queue polls and refuses everything of it from then on; the name can be enrolled again with a new key.
- Every request after the enrollment is signed: headers `X-Gk-Device` (name), `X-Gk-Time` (unix seconds), `X-Gk-Nonce` (32 lowercase hex), `X-Gk-Content-Sha256` (hex SHA-256 of the body, also for an empty body) and `X-Gk-Signature`, the base64 DER ECDSA signature (SHA-256) over `"gkd1\n" + device + "\n" + method + "\n" + request URI + "\n" + time + "\n" + nonce + "\n" + body hash`. The time must be within 60 s of gatekeeper's clock and not before its start, and a nonce is accepted once (replay protection). Every answer to a signed request carries `X-Gk-Resp-Sig`, the base64 ed25519 signature of the server key over `"gkdr1\n" + device + "\n" + nonce + "\n" + method + "\n" + request URI + "\n" + status + "\n" + body hash`; the app checks it before using the answer. Refusals before the signature check (401, 400, 413, 404) are not signed.
- Limits: the web listener's per-client limit, plus 120 signed requests per device and minute, 20 per client and minute on the unsigned routes, 2 open queue polls per device, bodies at most 8 KiB.
- Push wake-up: the app may register a [UnifiedPush](https://unifiedpush.org/) endpoint at enrollment or later (`POST /device/v1/push` `{endpoint, p256dh, auth}`, the Web Push keys in base64url). When a browser login, a phone signing request or an approval routed to the devices is queued, gatekeeper posts `{"v":1,"wake":"queue"}` to it, encrypted for the app (RFC 8291, `aes128gcm`), so the push server sees nothing but ciphertext. The endpoint must be https and must not resolve to a loopback, link-local or unspecified address; redirects are not followed. A wake-up that comes while a push to the same device is still being sent is sent again right after it. When the push server answers `404` or `410` (the endpoint is gone, for example the app or its distributor was removed), gatekeeper drops the stored endpoint (audited as `device_push` `endpoint_gone`), so logins go to `notify_command` again until the app registers a new one. While the app is open it long-polls the queue; in the background it depends on the push, so a push the push service loses means no notification for that login (`notify_command` does not run for it either, see [Human actions](#human-actions), but the login opens on the machine after 2 minutes); the login is still listed when the app is opened.
- Audit: `phase: device` records for enrollments, refusals, revokes, push updates and relays (`channel: device:<name>`), never the callback's code or state.
- Building the app: `go-task android` runs the unit tests, the debug build (`de.cwrau.gatekeeper.debug`) and lint inside `android/shell.nix`. `go-task android-release` builds the signed release APK (`android/app/build/outputs/apk/release/app-release.apk`) and verifies its signature. The signing key never comes from the repo: Gradle reads the PKCS12 keystore from `GK_ANDROID_KEYSTORE` and its password from the file in `GK_ANDROID_KEYSTORE_PASSWORD_FILE` (key alias `gatekeeper`, same password for store and key); the task defaults them to `~/.local/state/gatekeeper/android/release.keystore` and `release.keystore.password` next to it. Without them the release build is unsigned. Back the keystore and its password up together: Android installs an update only when it is signed with the same key, so without them the app has to be uninstalled and the phone enrolled again.

#### Device API contract for the phone app

- `GET /device/v1/queue[?wait=N&seen=VERSION]` returns `{"version": "<32 hex>", "browser_logins": [<item>...]}`. With `wait` (1 to 60 seconds) and the `version` of the last answer as `seen`, the call returns as soon as the queue differs from that version, or after `wait` seconds. Each item:

  ```json
  {
    "id": "0123456789ab",
    "kind": "browser_login",
    "tool": "kubectl-oidc_login",
    "origin_host": "login.example.com",
    "login_url": "https://login.example.com/auth?...",
    "relay": true,
    "callback_port": 18000,
    "callback_path": "/",
    "state": "...",
    "expires_at": "2026-12-16T10:00:00Z"
  }
  ```

  `kind` is `browser_login` or `device_code`. With `relay: false` (device codes and logins without an owner) the app only opens `login_url`; `callback_port`, `callback_path` and `state` are absent.
- For `relay: true` the app binds `127.0.0.1:<callback_port>` and `[::1]:<callback_port>` (both, `SO_REUSEADDR`; at least one must succeed, else it shows "port busy" and does not open the login), opens `login_url` in a Custom Tab, accepts exactly one GET on `callback_path` whose `state` equals the item's (anything else gets 404 and the app keeps waiting), and stops at `expires_at`.
- `POST /device/v1/login/<id>/opened` with `{}` tells gatekeeper that the user opened this login on the phone, so it is not opened on the machine after 2 minutes. Fetching the queue does not count. Returns `{"status": "opened"}`, 404 for an unknown id, 410 when it expired. The app sends it when it opens `login_url` and goes on if it fails.
- `POST /device/v1/relay/<id>` with `{"callback_url": "http://localhost:18000/?code=...&state=..."}` returns `{"status": <tool's HTTP status>}` with 200, or an error: 404 unknown id, 409 not relayable or already relayed, 410 expired or the tool no longer waits ("the login is no longer waiting, start it again"), 422 callback does not match.
- The queue answer also has `"signing": [{"id", "created_at", "expires_at", "repo", "waiting"}...]`, the open [phone signing](#signing-on-the-phone) requests; `waiting` is true while a commit waits for its signature.
- `GET /device/v1/sign/<id>` returns the request: `id`, `created_at`, `expires_at`, `signed_at` (unix seconds for the signature's creation time), `repo`, `session`, `host`, `keys` (`[{fingerprint, public_key}]`, the raw ed25519 key in base64), `entries` (the batch: `{tree, parents: [{sha} | {entry}], author, message, changes}`, a parent signed meanwhile shows its `sha`; `changes` is `{files: [{path, added, removed, binary}], file_count, added, removed, truncated}` against the first parent, at most 100 files listed while `file_count` and the line totals count all of them, `truncated` when git's output was cut and the counts are a lower bound; for a `git_commit` in a mapped repository, whose objects the sandbox can write, the list is made from copies of the changed objects whose content git hashed again, so a swapped object fails the signature instead of showing a wrong list), `start` (index of the first entry), `current` (`{index, payload}`, the commit object to sign in base64, absent between commits), `accepted`, `signed`, `device` (the device that accepted it; others get 409) and `card_names` (serial number to name, absent when none is set).
- `POST /device/v1/sign/<id>` with `{"index", "key": "<fingerprint>", "signature": "<64 bytes base64>", "card_counter"}` answers the current commit. The signature is over SHA-512 of the payload plus the hashed part gpg would build (issuer fingerprint and `signed_at`). The first answer must be signed with the confirm key (403 otherwise); later answers of the accepted batch may use the device key. Errors: 404 unknown or closed, 409 other device or not the current index, 422 unknown key or bad signature.
- `POST /device/v1/sign/<id>/refuse` with `{"reason"}` (at most 200 bytes) ends the request; the commit fails with the reason.
- The queue answer also has `"approvals": [{"id", "tool", "session", "session_label", "rule", "tier", "requested_at", "expires_at", "facts": [{"key", "value"}], "hash"}...]` (facts sorted by key, `hash` is the SHA-256 description hash of tool and facts) and `"actions": [{"id", "kind", "summary", "expires_at"}...]`, the open [human actions](#human-actions). A change of either wakes a long poll.
- `POST /device/v1/approvals/<id>/approve` or `/deny` with `{"hash", "reason"?}` decides an approval like the approval page does. It must be signed with the confirm key (403 otherwise), `hash` must be the hash the app showed (409 when the approval's content differs), `reason` is only allowed for a denial (at most 200 characters, cleaned like the page's). Errors: 404 unknown, decided or expired.

#### The environment override for MCP servers

A tool reaches the helper only through its environment. These settings make `xdg-open` (also Node `open`'s bundled copy), Python's and Rust's `webbrowser`, and `gh` call the helper, whether or not the machine has a desktop:

| Variable | Value |
|---|---|
| `BROWSER` | path of `gatekeeper-browser-open` |
| `XDG_CURRENT_DESKTOP` | `X-Generic` (generic mode in xdg-utils 1.2.1, so no `gio open`/`kde-open`) |
| `XDG_UTILS_OVERRIDE_DE` | `generic` (the same for newer xdg-utils) |
| `DISPLAY`, `WAYLAND_DISPLAY` | removed (without a display generic `xdg-open` goes straight to `BROWSER`) |
| `GATEKEEPER_BROWSER_DISPLAY`, `GATEKEEPER_BROWSER_WAYLAND_DISPLAY`, `GATEKEEPER_BROWSER_DESKTOP` | optional: the original values, for the helper's fallback when gatekeeper is down |
| `GATEKEEPER_BROWSER_SOCKET` | optional: the socket, when it is not `$XDG_RUNTIME_DIR/gatekeeper/browser.sock` |

- stdio upstreams gatekeeper runs: nothing to do. With the relay on, gatekeeper adds `BROWSER` (`browser_relay.helper`, default `gatekeeper-browser-open` next to the gatekeeper binary), `XDG_CURRENT_DESKTOP`, `XDG_UTILS_OVERRIDE_DE` and `GATEKEEPER_BROWSER_SOCKET` to their environment, which has no display anyway. A definition's `env` may not set `BROWSER`, `XDG_CURRENT_DESKTOP`, `XDG_UTILS_OVERRIDE_DE` or any `GATEKEEPER_BROWSER_*` variable; such a definition is refused at registration.
- MCP servers that run on their own (a daemon gatekeeper reaches over http, or one an agent client starts itself): set the variables in that server's environment. For a systemd user unit, link `contrib/systemd/gatekeeper-browser.conf` into the unit's drop-in directory (`~/.config/systemd/user/<unit>.service.d/`); drop-in directories match unit-name prefixes, so each unit needs its own link. For a server an agent client starts, put them in that server's `env` in the client's MCP config. Other process managers: the same variables in their syntax.
- Agent sessions: nothing in the session's own environment. See [Settings for agent sessions](#settings-for-agent-sessions).
- Leave out servers that drive a browser as their job (browser automation) and servers in containers (they reach neither the socket nor the host's loopback). A bridge in front of a server (for example `mcp-proxy`) must pass its environment to the child.
- A server without the override behaves as before. A tool that opens a browser some other way (an absolute browser path, `gio open` directly, the desktop portal over D-Bus) is not captured, and without a display it may no longer open a browser at all: check each server's login path before adding the override.

#### Settings for agent sessions

Browser logins, SSH logins and plain commits of an agent session, and of the jobs it starts, can go through gatekeeper while your own terminals and services keep working as before. The settings are made once for your user. The helpers decide on each call who is calling:

- An agent is a process in an Agent of Empires session or job (its systemd unit name carries the session id: `background-aoe-…-<id>.slice`, `aoe-session-<id>-….scope`, `agent-<id>-….service`), or one with a non-empty `AOE_SESSION_ID`, `AOE_ARTIFACT_DIR` or `CLAUDECODE` in its environment.
- `GATEKEEPER_AGENT=1` in the environment makes any program count as an agent (for an MCP server's unit, say), `GATEKEEPER_AGENT=0` as your own.
- Everything else counts as your own. A terminal opened inside a session counts as the session. The check prevents accidental dialogs; it is no defence against a program running as you.

Replace `/home/me/.local/bin` with the directory the gatekeeper binary and its links are in. Install the binary and the links first: a `gpg.program` or `BROWSER` that does not exist breaks signing and links everywhere.

**SSH**, at the very top of `~/.ssh/config`, so that it wins over later `IdentityAgent` lines:

```
Match exec "/home/me/.local/bin/gatekeeper ssh-route 2>/dev/null"
    IdentityAgent /run/user/%i/gatekeeper/ssh-agent.sock
Match all
```

`gatekeeper ssh-route` succeeds only for an agent and only when the [agent socket](#ssh-logins-with-the-card) answers. With gatekeeper stopped, or the binary gone, ssh uses your normal `SSH_AUTH_SOCK`. Do not set `SSH_AUTH_SOCK` to gatekeeper's socket for the whole user: your own ssh would then fail while gatekeeper is down. Programs with their own SSH implementation do not read this file and keep the normal agent.

**Commits**, in `~/.config/git/config`:

```
[gpg]
    program = /home/me/.local/bin/gatekeeper-sign-helper
```

For your own git the helper replaces itself with the `gpg` on `PATH`, same arguments and environment. It does not need a running gatekeeper. For an agent see [Plain commits in agent sessions](#plain-commits-in-agent-sessions).

**Browser logins**, in a file in `~/.config/environment.d/` (applies from the next login on), with your own browser command as the second value:

```
BROWSER=/home/me/.local/bin/gatekeeper-browser-open
GATEKEEPER_BROWSER_REAL=firefox
```

On a machine with a desktop `xdg-open`, and what calls it, such as kubelogin, asks the desktop's defaults before `BROWSER`. Copy `contrib/applications/gatekeeper-browser-open.desktop` to `~/.local/share/applications/`, with the whole path in `Exec=`, and set in `~/.config/mimeapps.list`:

```
[Default Applications]
x-scheme-handler/http=gatekeeper-browser-open.desktop
x-scheme-handler/https=gatekeeper-browser-open.desktop
```

An agent's `http(s)` URL goes to gatekeeper. Anything else an agent opens, everything you open, and an agent's URL while gatekeeper is down start `GATEKEEPER_BROWSER_REAL`. Without it the helper starts `xdg-open`, which with these defaults leads back to the helper, so it refuses. Leave `DISPLAY` and `WAYLAND_DISPLAY` alone: sessions can still open windows. Gatekeeper's own `local_opener` needs `GATEKEEPER_BROWSER_REAL` too; a service started after the next login has it.

### Card and PIN for commit signing

When a signing key lives on an OpenPGP card, a commit can fail because the card is not plugged in or its PIN is not cached. Gatekeeper turns that into a `card_missing` or `pin_needed` [human action](#human-actions) instead of leaving a PIN dialog waiting on an empty desk.

- Every signing git run (`git_commit`, a remote host's commit, re-signing at a remote push) gets `PINENTRY_USER_DATA=gatekeeper:<handle>`, a random one-time handle for that run. gpg passes it through gpg-agent to the pinentry.
- The pinentry wrapper is the gatekeeper binary under another name: `ln -s gatekeeper ~/.local/bin/gatekeeper-pinentry` (or `gatekeeper pinentry`), set as `pinentry-program` in `~/.gnupg/gpg-agent.conf`, then `gpgconf --reload gpg-agent`. For any caller without a gatekeeper handle (your own gpg, ssh with the card, a `PINENTRY_USER_DATA` of your own) it uses the real pinentry: `$GATEKEEPER_PINENTRY` (absolute path) if gpg-agent's environment has it, else `pinentry` on `PATH`, never itself. While gatekeeper's socket is reachable it sits between gpg-agent and that pinentry and passes everything through, so that a card PIN can be [asked for on the phone at the same time](#card-pin-for-your-own-terminal); without the socket (gatekeeper not running) it execs the real pinentry unchanged. For a gatekeeper run it never opens a dialog: it asks gatekeeper over `$GATEKEEPER_PINENTRY_SOCKET`, else `$XDG_RUNTIME_DIR/gatekeeper/pinentry.sock` (`pinentry.sock` next to `listen.admin_socket`; 0600, same uid only on both ends), and answers cancel unless gatekeeper holds a PIN for that handle. Gatekeeper only hands a PIN to the handle it was registered for, once, for the card serial named in the prompt, within 60 seconds; only the [PIN unlock from the phone](#pin-unlock-from-the-phone) registers one. If the socket is not reachable the wrapper cancels.
- After a failed signing run gatekeeper looks at what the wrapper saw for its handle: gpg-agent's "insert the card" prompt means `card_missing`, a PIN prompt means `pin_needed`. A failure without a prompt (a hook, a missing key) stays a plain failure. The call fails with the action's summary, for example `the OpenPGP card needs its PIN; the user was notified`. Both kinds share one deduplication key.
- Without the wrapper (before it is set up, or removed) a missing PIN shows the normal pinentry on the laptop display. For openpgp signing (`gpg.format` unset or `openpgp`) gatekeeper points `gpg.openpgp.program` of its own signing runs at `gatekeeper-sign-helper` (link it like the others: `ln -s gatekeeper ~/.local/bin/gatekeeper-sign-helper`, found next to the binary or on `PATH`). The helper runs your configured program (`gpg.openpgp.program`, else `gpg.program`, else `gpg`) with the same arguments and stops it after 60 seconds, which then counts as `pin_needed`. Hooks are not bounded by it. Without the link gatekeeper logs a warning at start and gpg runs unbounded; ssh and x509 signing are never touched.
- `gatekeeper card unlock` at the laptop makes one signature of a fixed payload with your normal pinentry, which fills the card's PIN cache. It signs with the connected card's signing key; with several cards connected, name the key with `-key FPR`.

#### Plain commits in agent sessions

An agent that runs `git commit` itself (also `git commit --amend`, a rebase or cherry-pick that re-signs, anything that signs a commit through gpg), not through `git_commit`, just works, like ssh. With `gpg.program` set to `gatekeeper-sign-helper` in your git config (see [Settings for agent sessions](#settings-for-agent-sessions)) the helper never lets a PIN dialog open on the laptop:

- For an agent the helper first runs the `gpg` on `PATH` with `--pinentry-mode=cancel`. While the card is plugged in and its PIN is cached (gpg-agent keeps it up to 10 minutes after the last use, at most 2 hours), the commit is signed at once, with nothing shown anywhere.
- Otherwise the helper asks gatekeeper for a signing run of its own (the same one-time handle `git_commit` uses, held for as long as the helper runs, at most 4 at once) and runs gpg again with it. From there it is the flow of [Signing on the phone](#signing-on-the-phone) and [PIN unlock from the phone](#pin-unlock-from-the-phone): a card in the phone signs the commit there, a card at the laptop with a locked PIN gets a `pin_unlock` request, the app shows it once, and after the PIN was entered on the phone the commit is signed. The wait is `signing.phone_timeout` (default 5 minutes, as for ssh); then the commit fails.
- A signed tag (`git tag -s`) takes the same way. The app shows the tag name, the tagged object (type and id), the tagger and the message, and checks that the tag gpg signs is exactly the one listed (a tag with other headers than object, type, tag and tagger is refused). A tag is always a request of its own, never part of a batch. An app older than this feature cannot show a tag: it marks the request as blocked and the commit fails when the request times out, so update the app first (for both phone signing and PIN unlock).
- The app shows the commit as for `git_commit` (author, message, parents, tree) with the caller (`aoe session <id>`, or the unit name of a job) as session and the directory git ran in as repository, but no list of changed files: gatekeeper does not look into a repository the agent controls, so the app says that no changes are listed.
- A service (a systemd `.service` unit of an agent, such as a job) is asked for the PIN once; if that goes unanswered, fails or is refused, it fails at once for an hour, then asks again. A PIN entered on the phone clears that. A plain agent session is asked again every time.
- The commit fails with a message naming the reason and `No PIN dialog was opened on the laptop.` if `signing.card_keys` does not list the card or no device can take the request, another PIN request for that card is waiting (try again once it is answered), the commit is larger than 64 KiB or has headers the phone does not show, gatekeeper is not running or its pinentry socket is not reachable, or `gatekeeper-pinentry` is not the `pinentry-program` in `gpg-agent.conf` of the agent's `GNUPGHOME` (without it gpg would open its dialog on the laptop, so the helper does not try).
- Checking signatures (`git log --show-signature`, `git verify-commit`) is passed through unchanged. Only openpgp signing is covered.
- A repository's own `gpg.program`, or a `-c gpg.program=...`, replaces the setting; this is a guard against accidental dialogs, not a defence.
- Compared with `git_commit` a plain commit is not reviewed by gatekeeper's policy and audit log of the tool call (it is not a tool call), and the phone approves exactly what gpg is asked to sign without the verified file list. The PIN request itself is audited as `pin_unlock` like any other. Its `requested` record names the calling session (`caller`) and the directory (`repo`), with `kind` `tag` for a signed tag (the app's request `kind` stays `commit`); the entry in the list of open [user actions](#human-actions) is named after the last part of that directory (characters outside `A-Za-z0-9._@+-` become `-`). Host sessions are tier 0 anyway: anything running as you on the laptop can use the unlocked card.
- Your own commits are not changed: the helper hands over to `gpg`, which opens its PIN dialog. Gatekeeper's own signing runs use `gpg` when they find the helper configured as `gpg.program`.

#### Signing on the phone

Off unless `signing.card_keys` is set. When the card is not at the laptop but plugged into the phone, a commit can be signed there instead of failing with `card_missing`:

```yaml
signing:
  card_keys:                    # signing (sub)key fingerprints of your cards, at most 8
    - 0123456789ABCDEF0123456789ABCDEF01234567
  card_names:                   # optional: serial number and the name the app shows for that card
    12345678: work card
  phone_timeout: 5m             # default 5m, 30s to 9m
```

- It applies when the helper runs gpg as git does (`--status-fd=2 -bsau <key>`), gpg fails after asking for the card (not for the PIN, and not on the 60 s bound), the key git asked for resolves to one of `card_keys`, the commit is at most 40 KiB and at least one device can be woken by push. Everything else fails as before.
- Gatekeeper raises a `phone_sign` human action, wakes the app and waits up to `phone_timeout`. The app shows the commit (repo, session, parents, author, message and the changed files with their added and removed lines), and after the user accepts with the phone's biometric unlock it checks that the plugged card's signing key is one of the request's keys, asks for the card PIN and signs. Gatekeeper accepts only an EdDSA signature over the exact commit, built for the listed key and the request's `signed_at`, then has gpg verify it (`VALIDSIG` by a key in `card_keys`) before handing it to git as gpg's own output. A refusal, a wrong signature, a timeout or a revoke fails the commit with that reason.
- A remote push that re-signs several commits sends them as one batch: the user reviews the whole list once and enters the PIN once, then each commit is signed only if it matches the next entry exactly (same tree, author and message, and its parent is the commit just signed). Anything else ends the batch.
- At most 2 open requests, 50 commits per batch. Each request is audited when it is raised (`requested`, with `kind` `commit` or `tag`, the calling session `caller` and the directory or repository `repo`) and when it is answered. The card's signature counter is audited with each signature (`phase: device`, `tool: phone_sign`). Re-signs of a remote push count against `max_signatures_per_day` as usual.
- `card_keys` (40 hex digits, spaces allowed), `card_names` (names of 1 to 32 characters) and `phone_timeout` apply to the next request. The app shows name, serial number and key above the PIN field; without a name only the serial number and key.
- The app needs Android 11 or newer (for the biometric-bound confirm key) and a USB OpenPGP card with an Ed25519 signing key. A device enrolled with an older app version has no confirm key: remove it and enroll it again. The app refuses a card with fewer than 2 PIN tries left, a commit with headers it does not show (for example `encoding` or `mergetag`), a batch commit whose committer name or email differs from the first commit's (the app shows that committer once, above the list), and any commit that does not parse strictly; sign those at the laptop.

#### PIN unlock from the phone

When the card is plugged into the laptop but its PIN is not cached, the PIN can be typed on the phone instead of failing with `pin_needed`. It uses the same `signing.card_keys` and `phone_timeout`.

- It applies when gpg failed after a PIN prompt for a card serial, the key git asked for resolves to one of `card_keys`, the card scdaemon reports is that card (`SCD GETATTR SERIALNO`) and has at least 2 PIN tries left (`SCD GETATTR CHV-STATUS` via `gpg-connect-agent`; read again before the PIN goes to gpg, and after the attempt for the result), at least one device with a confirm key can be woken by push, fewer than 2 PIN requests wait, and no other request for that card is waiting or delivered. Otherwise `pin_needed` is raised as before.
- Gatekeeper raises a `pin_unlock` human action and wakes the app. The app shows the gatekeeper origin and host, repo and session, the card serial, key fingerprint and tries left, the commits (as for signing on the phone; the commit gpg signs must match the first one listed) and this warning: the card at the laptop stays unlocked for up to 10 minutes after its last use, at most 2 hours; until then gatekeeper signs further commits without asking again (decision D7 in `design.md`), they do not show up in the app, and any program running as the user on the laptop can use the card too (signing, decryption, SSH login).
- After the phone's biometric or screen-lock check the app seals the PIN with HPKE (RFC 9180 base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305) to gatekeeper's PIN key, an X25519 key kept in the state database. The plaintext is the PIN's UTF-8 bytes zero-padded to 128 bytes, so the length does not show; the HPKE `info` is `gatekeeper pin v1` followed by these fields, each with a 2-byte big-endian length: request id, card serial, key fingerprint (40 upper-case hex digits), the request's `content_sha256` (32 raw bytes), device name, `expires_at` in UTC as RFC 3339 with seconds. The AAD is empty. `content_sha256` is SHA-256 over `gatekeeper pin content v1`, a NUL byte and the JSON of `{repo, session, host, start, entries, payload}`. A PIN sealed for another request, device, card or expiry does not open, and such an answer ends the request.
- Gatekeeper opens it, hands the PIN to the pinentry wrapper for a new one-time handle (once, for that card serial, within 60 seconds) and the helper runs gpg once more with that handle. The helper reports whether gpg signed and whether the card refused the PIN (`SC_OP_FAILURE 2`); the request then shows `unlocked`, `wrong_pin` with the tries left, or `failed`, for 2 minutes. A refusal, a timeout or a wrong PIN fails the commit.
- Device API: the queue answer has `"pin_unlocks": [{"id", "kind", "target", "created_at", "expires_at", "repo", "state"}...]` (`kind` is `commit`, `ssh`, see [SSH logins](#ssh-logins-with-the-card), or `terminal`, see [your own terminal](#card-pin-for-your-own-terminal); `target` is `user@host` of an SSH login, the program of a terminal request) and `"pin_key"` (base64 of the raw 32-byte public key; also in the enrollment answer). `GET /device/v1/pin/<id>` returns `id`, `created_at`, `expires_at`, `repo`, `session`, `host`, `serial`, `fingerprint`, `tries_left`, `start`, `entries`, `payload`, `content_sha256` (hex), `state` (`waiting`, `delivered`, `unlocked`, `wrong_pin`, `failed`, `closed`), `tries_after`, `pin_used` (with a result: whether gpg-agent really asked for the PIN and got it), `device` and `card_name` (absent when the card has none). `POST /device/v1/pin/<id>` with `{"enc", "ciphertext"}` (base64, 32 and 144 bytes) must be signed with the confirm key (403 otherwise); the first device that answers or refuses owns the request (409 for others). Errors: 404 unknown or finished, 409 already answered, 422 the seal did not open. `POST /device/v1/pin/<id>/refuse` with `{"reason"}` ends it. Audited as `phase: device`, `tool: pin_unlock`.
- `gatekeeper device rotate-pin-key [-yes]` (asks on a terminal without `-yes`) replaces the PIN key; requests sealed to the old key fail, the app picks the new key up with its next queue fetch.

#### Saving a card PIN in the app

Typing the PIN is the default. With "Remember this PIN" ticked (off by default, needs Android 11 and an enrolled fingerprint or other strong biometric), the app saves the PIN of that card for both ways, signing with the card in the phone and unlocking the card at the laptop.

- A PIN is saved only after the card accepted it. It is encrypted with a key of its own per card in the Android Keystore; that key needs a strong biometric for every single use (the screen lock code is not enough) and Android destroys it when a fingerprint is added. The app excludes its data from backups and device transfer.
- A request answered with a saved PIN takes two touches, and each prompt says what it is for: "Touch 1 of 2" opens the saved PIN, "Touch 2 of 2" confirms the request. One prompt can only release one key operation, and the confirmation is what gatekeeper checks. The app never starts this by itself. A typed PIN takes one touch, the confirmation.
- When the card refuses a saved PIN, the app deletes it at once and never tries it again. It waits for the result even when its screen is closed. If the result of a use never arrives (no connection, the app was stopped), the app deletes the saved PIN too, so a wrong one cannot cost a second try.
- A PIN is not saved when the card did not check it, for example because the card was unlocked at the laptop in the meantime. This needs a gatekeeper that sends `pin_used`; with an older one, PINs for the laptop card are not saved, and using a saved one there deletes it.
- A saved PIN is bound to the serial number of its card. If another card is plugged into the phone, it is not tried.
- "Forget the saved PIN" is on the request screen and, for every saved card, on the app's main screen. Forgetting the enrollment deletes all saved PINs. After changing a card's PIN, type the new one and tick the box again.

#### Card PIN for your own terminal

When gpg-agent asks you for the card PIN because of something you run yourself (ssh through gpg-agent's ssh socket, `git commit -S`, `git tag -s`, plain `gpg`), the dialog opens on the laptop as always and the app gets a `pin_unlock` request at the same moment. The first answer wins and the other one is withdrawn: a PIN typed on the laptop, or cancelling its dialog, removes the request from the phone; a PIN sent from the phone closes the dialog. Refusing on the phone, or letting the request time out, leaves the laptop dialog open. Only one of the two PINs ever reaches the card, so there are still three tries in total; after a wrong one, run the command again.

- Needs gpg-agent's `pinentry-program` to be the [pinentry wrapper](#card-and-pin-for-commit-signing), `signing.card_keys`, a reachable device with a confirm key and at least 2 tries left. Otherwise there is only the laptop dialog, without delay.
- Only the card's user PIN, and only while gpg-agent words its prompt in English: passphrases, the admin PIN, PUK and PIN changes stay on the laptop, as do the "insert the card" prompts. A card in the phone does not sign terminal commits.
- Agents never get a dialog on the laptop: when gpg-agent names an agent as the program that needs the card (an agent running `gpg` or `ssh` against gpg-agent itself), the pinentry wrapper cancels its PIN, passphrase and "insert the card" prompts. This needs gatekeeper to be running; without it the wrapper is replaced by the real pinentry. `GATEKEEPER_AGENT=0` marks a process as yours.
- A [saved PIN](#saving-a-card-pin-in-the-app) can answer these requests, but the app does not offer to remember a PIN typed for one: whether the card accepted it is only inferred from its PIN counter.
- The app shows the program, its command line and directory and what started it, all read by gatekeeper from the process gpg-agent names. Only `gpg`, `gpg2`, `gpgsm` and `ssh` are asked for, and only when the pinentry was started by the running gpg-agent of gatekeeper's own `GNUPGHOME`. It cannot show what is signed. This includes programs on a host you reach with `ssh -A`, shown as your local `ssh`.
- Audited as `pin_unlock` with `kind: terminal`, `program`, `caller` and `repo` (the directory), never the command line. The result (`unlocked` or `wrong_pin`) is read from the card's PIN counter shortly after. It is `failed` when the counter cannot tell: another prompt for the card came in meanwhile, or a card with more than three tries is used for the first time since gatekeeper started. The app then deletes a saved PIN it used.
- `GET /device/v1/pin/<id>` has `kind: terminal`, a `terminal` object `{program, command, directory, caller}`, no entries, an empty `payload` and `fingerprint`, and a `content_sha256` over `gatekeeper pin terminal v1`, a NUL byte and the JSON of that object. An app older than this feature cannot show it; the laptop dialog works regardless.

#### SSH logins with the card

gpg-agent can also serve the card's authentication key to ssh. When the PIN is not cached, it opens its dialog on the laptop, whoever started the ssh. With `signing.card_keys` set, gatekeeper offers a second agent socket, `ssh-agent.sock` next to `listen.admin_socket` (0600, same uid only), for programs that run while nobody sits at the laptop: agent sessions and background services. Agent sessions and their jobs reach it through one block in your ssh config, see [Settings for agent sessions](#settings-for-agent-sessions). Point a background service at it with `SSH_AUTH_SOCK=%t/gatekeeper/ssh-agent.sock` in its unit; while gatekeeper is down its logins with the card fail without a dialog. Everything else works as before, and a program that is neither an agent nor a service gets the normal dialog on the laptop even on this socket.

- The socket passes "list keys" and "sign" on to the agent in gatekeeper's own `SSH_AUTH_SOCK` at start; everything else (adding or removing keys, locking) is refused. Without such an agent, or when it points back at this socket, the socket is off and a warning is logged. The socket is created when gatekeeper starts, so setting `card_keys` for the first time needs a restart; clearing them stops the phone requests at once, and the socket goes away with the next restart. At most 32 connections per caller and 128 in total are open at once, and a connection that sends nothing for 15 minutes is closed.
- Each signature request is tagged with a one-time handle through gpg-agent's `ssh-env@gnupg.org` extension (in gpg-agent 2.4.9). The [pinentry wrapper](#card-and-pin-for-commit-signing), which must be set up, then cancels at once instead of opening a dialog, so your own PIN prompts are never blocked by a waiting phone. With an agent that does not know the extension, the requests of agent sessions, services and forwarded connections are refused.
- If the card needs its PIN, the phone is asked as for a commit: same sealing, same checks (at least 2 tries left, one open request per card, at least one reachable device with a confirm key), waiting up to `signing.phone_timeout`. The app shows the user and server of the login, the server's key, and what started it. Then the signature is tried again with the PIN. Logins that wait for the same card share one request.
- The request stays open when ssh gives up first (a server closes unfinished logins, OpenSSH after 120 s by default): the PIN still unlocks the card and the next try works.
- The server name comes from the host key ssh binds to the agent connection (`session-bind@openssh.com`, its signature is checked) and the matching names in `known_hosts`; hashed entries cannot be shown. Without a binding for this login the app says "an unknown server". What started it is read from the process's systemd unit: an aoe session, else the service or scope name. Both tell you what is going on; they are not a defence against a program running as you.
- A service (a process in a systemd `.service` that does not belong to an aoe session) asks once: after a request that did not unlock the card (timeout, refusal, wrong PIN, or a PIN that could not be used) it fails without asking for an hour, or until one of its logins works again because the card was unlocked. Instances of one template (`sync@a`, `sync@b`) count as one service, and so do all transient `run-….service` units that systemd named. It never opens a dialog. An agent is asked on every attempt.
- An agent session or a service never gets the laptop's dialog. If the phone cannot be asked (no reachable device, too few tries, or a signature that is no SSH login), it fails and raises `pin_needed`: a session every time, a service once an hour. A missing card raises `card_missing`.
- Requests that came in through agent forwarding, or on a connection whose host binding could not be verified, never ask for the PIN and never raise an action; they only work while the card is unlocked. Signatures that are not an SSH login (`ssh-keygen -Y sign`) are not asked for on the phone.
- An SSH unlock also unlocks commit signing on the card, unless the card wants the PIN for each signature; a commit unlock does not cover SSH.
- Audited as `phase: device`, `tool: ssh_agent`; the PIN request itself as `tool: pin_unlock`. The request's `GET /device/v1/pin/<id>` has `kind: ssh`, an `ssh` object `{user, host, host_key, key, caller}`, no entries, an empty `payload`, the SSH key's `SHA256:` fingerprint as `fingerprint`, and a `content_sha256` over `gatekeeper pin ssh v1`, a NUL byte and the JSON of `{user, host, host_key, key, caller}`.

### Web login with passkeys

The web listener serves the login and the approval pages only on the host of `web.origin`. Any other `Host` header, the loopback address included, gets the same 404 as an unknown path; only `GET /healthz` and the secret links `/a/<uuid>` answer on every host. No route trusts the source address, so a local process that talks to the loopback port directly gets what an anonymous internet client gets.

```yaml
listen:
  web: 127.0.0.1:8788
web:
  origin: https://gate.example.com
  session_idle: 15m
  session_max: 1h
approval:
  client_ip_header: CF-Connecting-IP
```

- `web.origin` is `https://HOST[:PORT]` with a DNS name; its host is the WebAuthn relying party ID. It is required with `listen.web` and needs `approval.client_ip_header`. `listen.approval` is the old name of `listen.web`: it still works, then `web.origin` is optional and without it only the secret links answer.
- Passkeys are enrolled only from a terminal on the gatekeeper machine: `gatekeeper web enroll NAME` (stdin and stderr must be terminals, there is no `-yes`) prints a one-time link `<web.origin>/enroll/<secret>`, valid 10 minutes and for at most 5 attempts. Open it on the device that holds the passkey (a security key, or a phone's passkey manager) and create the passkey. User verification (PIN or biometric) is required, attestation is not requested, and an already enrolled authenticator is excluded. There is no way to add a passkey from a logged-in web session. `gatekeeper web list` shows name, credential id, AAGUID and the authenticator's name for common security keys and passkey managers, `backup_eligible` and `backup_state` (true for a synced passkey that lives in a cloud account, for example a password manager's) and the last use. `gatekeeper web revoke NAME` (terminal only) deletes the passkey and ends its web sessions. Enroll at least two, for example a security key and a phone.
- Login at `/login` asks for any enrolled passkey with user verification required. The challenge is single use and valid 2 minutes. A signature counter that goes back (when either value is non-zero) refuses the login and is logged as a possible clone.
- The session cookie `__Host-gk_web` is `Secure`, `HttpOnly`, `SameSite=Strict` and `Path=/`, a random 256-bit value of which the server keeps only the SHA-256, in memory: a restart logs everyone out. A session ends after `web.session_idle` without a request (default 15 minutes) and `web.session_max` after the login (default 1 hour, at most 8 hours). There is no second passkey prompt for a tier 2 decision; a valid session is enough. A browser does not send a `SameSite=Strict` cookie on a navigation from another site (a link tapped in a notification app or opened from another web app). So a `GET` of `/`, `/p/<id>` or `/act/<id>` without a valid session whose `Sec-Fetch-Site` is `cross-site` or `same-site` gets a small page that reloads the same path from the same origin, where the cookie is sent; without a session there, it goes to the login. That second request is `same-origin`, so it is never bounced again.
- Every state-changing request is a `POST` that must carry `Origin: <web.origin>` exactly. Decisions and logout also need the session's CSRF token from the page. Login and enrollment ceremonies are JSON `POST`s.
- Limits: every request except `/healthz` and the secret links counts against `approval.rate_limit` per client per minute (the secret links have their own budget of the same size); the login and enrollment ceremonies additionally against 10 per client per minute. The client is `approval.client_ip_header`, which the tunnel must set and overwrite. Form bodies are capped at 4 KiB, ceremony bodies at 64 KiB. At most 16 web sessions, 64 login ceremonies and 4 enrollment links exist at once.
- Pages are served with `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin` (a form POST then carries the real `Origin`; with `no-referrer` browsers send `Origin: null`), a `Content-Security-Policy` that allows no script except `/static/webauthn.js` on the login and enrollment pages, and HSTS.

### Agent of Empires sessions

A request that comes from an [Agent of Empires](https://github.com/agent-of-empires/agent-of-empires) (aoe) session is shown with the session's title and a link to it, in the app and on the approval page:

```yaml
aoe:
  origin: https://aoe.example.com   # optional; the links are <origin>/session/<id>, without it there is no link
```

- A request belongs to an aoe session when its gatekeeper session is labelled `aoe:<id>` (`<id>` is 16 lowercase hex characters) or when an SSH login was started inside one. Sessions of remote hosts carry the host in their label and are never linked.
- The titles come from a tool that knows them (an aoe plugin) through the admin API: `PUT /aoe/titles` with `{"<id>": "<title>"}` replaces all known titles, at most 1000 in a body of up to 64 KiB, and answers `{"titles": <count>}`. Send it when the plugin starts and whenever a session is created, renamed or removed. A session without a title is shown by its id.
- A title is untrusted text: characters that do not print are removed, runs of whitespace become one space, and it is cut to 128 characters. It is shown next to the session and never decides anything.
- Device API: the entries of `approvals`, `GET /device/v1/sign/<id>` and `GET /device/v1/pin/<id>` have `"aoe_session": {"id", "title"?, "url"?}` when the request belongs to one. It is not part of the approval's `hash` or of a PIN request's `content_sha256`.

### Admin API for approvals

A UI can show pending approvals through the admin socket, with the same peer check as every other admin route. It cannot decide them. A tier 2 approval is `{id, session_id, session_label, tool, facts, tier, rule, requested_at, expires_at, url?}`. `session_label` is the session's label at request time, so an entry of a revoked session still maps back to its owner, `rule` is the name of the policy rule that required the approval, and `url` is `<web.origin>/p/<id>`, the login-protected page that decides it (absent without `web.origin`). It never carries the secret link.

- `GET /pending` lists the pending approvals.
- `GET /actions` lists the open human actions, each `{id, kind, summary, created_at, expires_at, url?}`; `url` is `<web.origin>/act/<id>` (absent without `web.origin`).
- `GET /pending/events` is a Server-Sent Events stream. Its first event is `snapshot`, `{"reset": false, "pending": [...], "actions": [...]}`, the full lists, so there is no race between a fetch and the stream. Then `pending` (a new approval: the entry plus `at`, an RFC 3339 time) and `decided` (`{id, session_id, outcome, channel, reason?, at}`; `outcome` is `approved`, `denied`, `timeout` or `canceled`; `channel` is `approval-page` for a secret link, `web:<passkey name>` for the approval page, `session-revoked` for a revoked session and empty for a timeout or a call that was canceled by its caller; `reason` is the denial reason, if one was given). Human actions come as `action` (a new action: the entry plus `at`) and `action_done` (`{id, kind, outcome, at}`; `outcome` is `done`, `canceled`, `replaced`, `exited` or `expired`). Data is one line of compact JSON. Event ids are numbers that only go up and start at the process start time in milliseconds, so an id from an earlier process never resumes (only a host clock that went back across a restart by more than the old process's event count could make one alias).
- To resume, reconnect with the `Last-Event-ID` header or `?since=<id>` (the header wins). The server keeps the last 256 events. If the id is older than that, from another process or ahead of the server, it sends a fresh `snapshot` with `reset: true` and the client replaces everything it knows. A bad id is a 400.
- An idle stream gets a `: keepalive` comment every 15 s. Every write has a 10 s deadline, and a stream that falls more than 64 events behind is closed (the approvals and the gate never wait for a client); the client reconnects and resumes. At most 16 streams are open at once, more get a 503. The server-wide write timeout does not apply to a stream, so a client must not use an overall request timeout.
- `POST /web/enrollments` (`{"name": NAME}`), `GET /web/credentials` and `DELETE /web/credentials/NAME` back `gatekeeper web enroll|list|revoke`.
- `POST /device-enrollments` (`{"name": NAME}`), `GET /devices` and `DELETE /devices/NAME` back `gatekeeper device add|list|revoke`.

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
- `args` conditions look at what the agent sent. They are not trusted: the agent chooses them. They see the top-level arguments of the call as text: strings raw, booleans as `true`/`false`, numbers as their exact decimal value (`1e3` and `1000.0` are `1000`). A missing argument, an object, an array or null never matches. The git tools' arguments are `repo_path`, `remote`, `branch` and `force` (`git_push`), `repo_path` and `remote` (`git_fetch`), `repo_path` and `message` (`git_commit`), `base`, `head`, `title`, `body` and `draft` (`pr_create`), `number` and `body` (`pr_comment`), and `number` and `method` (`pr_merge`). Proxied calls have the upstream's own argument names. `git_commit` has no gathered facts at all: every fact except `profile`, `session_host` and `sandboxed` (including `host`) is unknown for it, so a rule with a `facts` condition other than those three never matches `git_commit`.
- `facts` conditions look at what gatekeeper gathered itself from the forge with its own credentials. They are trusted: the agent cannot influence them, except by choosing which repository it points at. A rule that names a fact only for a call that has it can match: proxied MCP calls have no repository, so every fact except `profile`, `session_host` and `sandboxed` is unknown for them.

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
| `sandboxed` | `true` for a session that runs in a sandbox, `false` for one registered with `sandboxed: false` (see [Sessions outside a sandbox](#sessions-outside-a-sandbox)). Set once at registration through the admin socket, never by the session. A registration without the field, every CLI registration without `-sandboxed=false` and every remote host's session is `true`. Always known, for git tools and for proxied `mcp:` tools alike. |

"Ours" means only the login that `gh` or `glab` is authenticated as on that host. Facts are gathered lazily, only when a rule being evaluated needs them, so `git_commit` and rules without facts never call the forge. A result is cached per repository (and branch) for 5 minutes (the login comes inside these repository facts), and the forge detection per host for an hour. A failed repository or branch lookup is remembered as failed for 60 seconds, so repeating it does not call the forge again. Uncached forge lookups share a budget of 60 per minute (bursts up to 20); a lookup over the budget fails, so its facts are unknown. This keeps an agent that names ever new remote URLs from using up the host's API quota. A `SIGHUP` reload clears the cache.

Because `repo` is the forge's canonical name, patterns are matched in the case the forge reports (`github.com/Example-Org/Repo` is not `github.com/example-org/repo`), not the case of the URL in the checkout. Check the spelling with `policy test -live`.

### Sessions outside a sandbox

An agent that runs directly on the host (not in a container) can still be a gatekeeper session, for its proxied MCP servers, the audit and per-session revocation. Its registration sets `sandboxed: false` in the admin socket's `POST /sessions` (`gatekeeper session register -sandboxed=false`). Without the field a session is `sandboxed: true`, so CLI registrations and older clients never count as host sessions by accident. A remote host's admin socket and the remote host link refuse the field: a remote session is always `sandboxed: true`.

Such an agent already has the user's full access to the machine, so gatekeeper's tiers protect nothing for it. To let these sessions run everything without approval while every call is still audited, put this rule first:

```yaml
rules:
  - name: host sessions, everything
    tier: 0
    four_eyes: false
    match:
      tools:
        '.*':
          facts:
            sandboxed: false
            session_host: '()'
  # the other rules follow and decide only for sandboxed sessions
```

- `sandboxed: false` is a plain YAML boolean and is matched literally. A session registered without the field never matches it.
- `session_host: '()'` matches only local sessions (an empty pattern is refused, `'()'` matches the empty value). It is a second guard: a remote host's session never matches, even if it were ever registered with `sandboxed: false`.
- `four_eyes: false` is needed because `'.*'` also matches `pr_merge`, whose four-eyes check is on by default.
- `'.*'` covers the git tools and every `mcp:<server>/<tool>`.

`gatekeeper policy test -tool pr_merge -sandboxed=false` shows the rule matching. Each of these sessions starts its own copy of every stdio upstream it uses, so count them in `upstreams.max_processes`.

### Failure semantics

- Rules that name `repo` or any other forge-gathered fact need `gh` or `glab` and the network. Gathering uses the host's logins, so a host where neither CLI is authenticated can never match such a rule. That is the credential floor, and no rule can widen it.
- A fact that cannot be gathered (API error, timeout, missing login, rate limit) is unknown. A rule that needs it never matches, not even for a condition like `has_own_fork: false`. The call falls through to the later rules and finally to `default: deny`. This includes `git_fetch`: with the forge unreachable a fetch that is allowed by a `repo` rule is denied.
- `protected` is known without the forge only for a branch name that matches `protected_fallback` (default `main` and `master`; `path.Match` globs): it is always protected. For any other branch a failed lookup (API error, exhausted lookup budget, a remembered failure) leaves `protected` unknown, never `false`.
- So a rule that relies on a fact must name it positively to fail closed. A rule that allows a push only when the branch is unprotected must say `protected: false`; a rule that omits `protected` and comes after a `protected: true` rule still matches when the protection is unknown. The example's lower-tier push rules name `protected: false`. Load rejects an invalid `protected_fallback` pattern; the fail-closed handling (an invalid pattern counts the branch as protected) only applies to configs built in Go.
- `pr_create`, `pr_comment` and `pr_merge` evaluate the policy first. Evaluating a rule that names a gathered fact queries the forge (forge detection by probing `gh` and `glab`, github.com being GitHub, then the API), even if the call ends up denied. On a host with no login those facts are unknown, so such a rule never matches and the call gets the default deny. Only when the deciding rule needs no forge-gathered fact (it names only `host`, `args`, `protected` for a branch in `protected_fallback`, or nothing) and the host has no login does the tool give a "rejected" forge-detection error instead. Once the decision is deny, no forge client call (create, comment, merge, reviews) is made.
- A proxied call whose argument name differs only in case from any argument name that a rule uses (including the git-rule names such as `force` and `branch`) is denied before any rule is tried, because an upstream could read `Force` as `force`. For the same reason Load refuses two rule argument names that differ only in case.
- Because a rule names the destination, a broad rule widens reach: a tier 0 rule with `repo: '.*'` allows every repository that `gh` or `glab` can reach, and `git_fetch` then reads all of them with the host's credentials. Keep `repo` patterns narrow and keep `default: deny`.

### Approvals and audit

A tier 2 approval (page, `gatekeeper pending` and the notification) shows `policy.rule`, the name of the deciding rule, `policy.tier`, its tier, and one `policy.fact.<name>` per fact that rule consulted. After the approval the facts are gathered again with the cache bypassed and the call is evaluated again. If the rule, its tier or a fact changed, the action is refused with "state changed since approval was granted". Audit records of git and PR calls carry `rule` and `policy_facts`, and `policy_unknown` lists the facts a candidate rule needed but that could not be gathered (the server also logs a warning naming the repository and the forge error). A call decided by a default carries `default` or `mcp_default` as its rule. Every record of a session's call (decision, result, rejection, rate limit, tamper alert) carries the session's `sandboxed`.

### Remote hosts

A remote host is a machine whose agent sessions are not mapped to local directories. `gatekeeper host add NAME` (`NAME` matches `[a-z0-9][a-z0-9-]{0,31}`) prints a one-shot enrollment token as JSON, once; only its SHA-256 is stored. The host enrolls its public key with that token, which works exactly once. `gatekeeper host list` shows name, `enabled`, `enrolled`, `created_at` and `last_seen`, never a key or token. `gatekeeper host revoke [-yes] NAME` asks for confirmation like `approve`, disables the host for good, and revokes all its sessions at once: pending approvals are canceled and the revoke hook runs for each session. A revoked name stays taken and a host is never re-enabled; add a new name instead. Admin routes: `POST /hosts` with `{"name": ...}`, `GET /hosts`, `DELETE /hosts/NAME`, and `DELETE /hosts/NAME/scratch` (`gatekeeper host prune NAME`, see the storage quotas below). A remote session has no path map and no MCP token, so it is never usable on the MCP listener. Rules match it with `facts: {session_host: example-host}`; use `session_host: '()'` for local sessions only.

#### Host listener (`listen.hosts`)

With `listen.hosts` set (loopback only, for example `127.0.0.1:8789`, meant to sit behind a tunnel), gatekeeper serves the `/remote/v1` API for enrolled hosts. Without it nothing is bound. Restart needed to change it. Every route except `POST /remote/v1/enroll` and `GET /remote/v1/server-key` needs a signed request (ed25519 over method, path and query, time, a nonce and the body hash); every authentication failure gets the same `401` answer, the cause is only logged at debug level. A revoked host fails at once and its running calls are canceled. A host only sees its own sessions, calls and uploads; a foreign id answers like an unknown one.

- Enroll is rate limited per source address and per (source address, host name). The per-address bucket is charged first; the per-(address, host name) bucket is charged only when the token check failed (a malformed request does not lock a name out, three wrong tokens from one address do for a while, and that address cannot starve a legitimate host enrolling from another one). Without `approval.client_ip_header` (the header that carries the client address behind a tunnel) all tunnel traffic shares one source address and so one address bucket and one failure bucket per host name: gatekeeper logs a warning at startup when `listen.hosts` is set and `approval.client_ip_header` is empty. Set it when the tunnel adds one (and make the proxy overwrite it, see the approval page notes).
- Per-host rate limits (state kept per host name, so creating and deleting sessions never resets them; a refused request answers `429` with a fixed text and counts nothing else): authenticated requests 600 per minute (burst 60); session creates 6 per minute (burst 3) and at most 200 per UTC day (persisted in `scratch.db`); upload creates 30 per minute (burst 10); call submissions `remote_hosts.<name>.calls_per_minute` (default 120, burst 30); uploaded bytes per UTC day `max_upload_mib_per_day` (default 2048, persisted, counted per chunk, answers `daily upload limit reached`). They are checked in the host listener before the call reaches the gate. Tier 2 requests of host sessions are additionally limited in the gate per host (`tier2_per_minute`, default 12 per minute, burst 6) and the approvals waiting for a human, plus those denied, timed out or canceled in the last minute, are capped per host (`max_pending`, default 6), both on top of the per-session limits. `git_commit` calls count against the per-session running-call cap like the other calls (at most 4 per session).
- `POST /sessions` registers a session labelled `<host>/<label>`. The optional `expires_in_seconds` is capped at `remote_hosts.<name>.session_ttl` (default 24 h, at most 720 h) and the answer carries the real `expires_at`. The session profile comes from `remote_hosts.<name>.profile` (default empty), never from the request. A remote host's session is always `sandboxed: true`; a request with a `sandboxed` field is refused. At most `max_sessions` (default 32) live sessions per host; a further one answers `429`. `DELETE /sessions/{id}` revokes one of the host's own sessions.
- `POST /calls` starts a call, `GET /calls/{id}?wait=N` long-polls (`N` is capped at 45 s, at most 16 long polls per host at once). At most 8 calls per host run at once; results are kept 10 minutes, and at most 32 MiB of stored output (`stdout`, `stderr`, commit objects, MCP results) per host: beyond that the oldest finished results are dropped early (the poller then gets `404`), running calls never. The answer to `POST /calls` carries `deadline_seconds`, the approval timeout plus 2 minutes, which the host uses as its overall wait (12 minutes if absent). A call keeps running when the poller disconnects. Implemented tools: `git_commit`, `git_push`, `git_fetch`, `pr_create`, `pr_comment`, `pr_merge` and `mcp:<server>/<tool>` (see below); any other tool ends as `failed` with `not supported on remote hosts yet`. A call that was canceled says why (`the session was revoked` or `the main gatekeeper is shutting down`).
- Git objects arrive as a bundle: `POST /repos/{repo_id}/uploads`, then `PUT /uploads/{id}/chunks/{n}` (at most 64 MiB each), then `POST /uploads/{id}/commit` with the chunk count and the SHA-256 of the whole bundle. The bundle is checked and imported into the host's scratch repository (see below); a failed upload never leaves a ref behind, but the objects of a rejected or partly imported bundle can stay in the scratch repository until it is pruned. At most 8 uploads per host are open at once, an upload expires after 30 minutes, and leftovers are removed at startup (only the `<host>/<32 hex>` directories under `<state dir>/hostlink/uploads`; nothing else is touched). `GET /repos/{repo_id}/have` lists the commits the scratch repository already holds. The optional query parameter `repo_url` (URL-escaped, valid UTF-8 without control characters, at most 4096 bytes; the host strips any user name or password before sending, and main first requires a non-empty `repo_url` to parse as a supported remote URL (`https`, `ssh` or scp-style; anything else is refused with `repo_url is not a supported remote URL`), then refuses any user name or password on `http` and `https`, and on `ssh` a user name longer than 32 characters or one not matching `[A-Za-z_][A-Za-z0-9_.-]*` (so a password or most tokens, but not a short token made of those characters); an accepted `ssh` user name is stripped before auditing) on both selects the scratch directory exactly like the commit does; the upload remembers it. A `git_commit` must name the `upload_id` of its upload (a call without one is refused with `400`) and carry the same `repo_id` and `repo_url`, or it is refused. The id is single use: the call that is accepted consumes it (a call refused as busy keeps it), a second commit with the same id answers `422`, and the bundle's SHA-256 is written to the audit facts as `bundle_sha256`. A host may hold at most `max_repos` (default 256) scratch repositories; a further one answers `429`. A repository whose URL matches no `scratch_rules` entry while the host has no `scratch_dir` is refused at once (`422`, `no identity is configured for this repository`).
- `git_commit` for a host session: gatekeeper computes the diff of the uploaded tree against the base itself, stores it gzip-compressed under `<state dir>/diffs/<host>/<sha256>.patch.gz` (mode 0600; a call whose diff cannot be stored in full, is over `max_diff_kib` or would take the host's diff directory over `max_diff_store_mib` is refused, and nothing is ever deleted to make room), decides by policy (`session_host` is a fact; a call the policy denies, or whose session is no longer active, is refused before any diff is computed or stored, and a tier 2 call that the per-host or per-session tier 2 limits would refuse is refused before the diff too), records the decision with `diff_sha256` and `diff_stat` in the audit log, and only then makes the commit in the scratch repository through the same `git commit` path local sessions use (`git_hooks`, identity from the scratch location, signing). The commit must have the requested tree, parent and message (subject and body, after git's usual whitespace cleanup), else it is not returned or recorded; a `commit-msg` or `prepare-commit-msg` hook that rewrites the message makes the call fail with an explicit error. The signed commit is returned to the host. Errors the host sees are fixed texts (`repository not available`, `could not store the upload`, `could not compute the diff`, `could not create the commit`, `host storage quota exceeded`, `no identity is configured for this repository`); the detail (git stderr, paths) goes to the log and the audit record only. Only with `git_hooks: inherit` for the host, the first 1 KiB of a failing hook's stderr (control characters removed, host paths scrubbed) is appended to `could not create the commit`.
- The host may send repository config keys with the commit (`config`, at most 64 keys, 256 bytes per key, 4 KiB per value). They are checked like the keys of a local repository (default allowlist plus `repo_config_allow`, hard denylist always wins) and only custom sections such as `pushrules.*` reach the shadow config where host hooks read them with `git config --local`. The key names (not the values) are part of the approval facts as `config_keys` and of the audit record.
- Large request bodies (chunk uploads) are held in memory while they are read: at most 4 are in flight at once and at most 2 per host. Streaming chunks to disk instead is not implemented yet.
- Storage quotas per host. The scratch repositories of a host (all of its `scratch_dir` and `scratch_rules` directories, measured by walking them, cached for a few seconds and re-measured before a refusal) may take at most `max_scratch_mib` (default 2048, at most 65536). Before an import or a new scratch repository would go over that, gatekeeper evicts the host's idle scratch repositories, least recently used first (a repository not used for 60 seconds, not locked and not held by a running commit; scratch repositories are caches, the `signed_commits` records stay and the host re-uploads what it needs); if that does not make room the request is refused with `507` `host storage quota exceeded`. Usage counts every file and directory at its allocated blocks, at least 4 KiB each, so many small files or empty directories cost what they cost on disk. After an import the host is measured again; a tree whose files alone would take more than half of the budget is not checked out (`the change is too large to record and sign`), a tree with more than 100000 entries (files and directories) is refused with `host storage quota exceeded`, and before the checkout the estimated size of the work tree must fit into the budget (idle repositories are evicted for it like for an import), else the call is refused with the same text before anything is written. The work tree is removed again once the commit is done (also after a failure), so an idle scratch repository takes only its object store. A push never checks anything out, so those tree limits (half of the budget, 100000 entries) apply to a commit only; the size of a pushed change is bounded by the diff caps. Every network fetch of a host (each of the up to two fetches of a push, for the pushed and the default branch, and the fetch of `git_fetch`) first makes room for a headroom of 25 % of `max_scratch_mib` (evicting idle repositories like above, else `host storage quota exceeded`) and runs git under `prlimit` with a file size limit (`--fsize`) of that same 25 % and the address space limit (`--as`) a bundle import has (with `prlimit` missing the call fails closed like an import does). Received objects are kept in one pack (`fetch.unpackLimit=1`, `transfer.unpackLimit=1`), so the file size limit applies to the pack as a whole, and a fetch that needs a larger pack fails. They are checked like an upload bundle (`transfer.fsckObjects` and the same `fetch.fsck.*=error` list), so a remote whose fetched history fails that check, for example a zero-padded date or file mode, cannot be fetched or pushed to. A failed fetch has its new temporary object files removed. After every fetch the host is measured again and, when it is over budget, the tracking refs of that remote name are dropped and the call is refused with `host storage quota exceeded`. The one-pack storage and the object check do not cover the dumb HTTP protocol (see the residual risks below). A `git_fetch` bundle may hold up to 1000 branches; an upload bundle at most 64 refs. The diff store of a host (`<state dir>/diffs/<host>`) may take at most `max_diff_store_mib` (default 512, at most 65536); a commit whose diff would go over is refused with `host storage quota exceeded`. Diffs are audit evidence and no gatekeeper command deletes them: to clear a full store, archive the files under `<state dir>/diffs/<host>/` first and delete them by hand afterwards. The uploaded bytes per UTC day are capped by `max_upload_mib_per_day` (default 2048, at most 65536, see above). `gatekeeper host prune NAME` (admin route `DELETE /hosts/NAME/scratch`) deletes the host's scratch repositories on demand (the `signed_commits` table and the diffs stay; repositories that are busy at that moment are kept and counted as `busy` in the JSON answer `{"name", "removed", "busy"}`).
- A remote push always runs the global `pre-push` hook of this machine (`hook.<name>.event = pre-push`, or `core.hooksPath/pre-push`), whatever `git_hooks` says: a push of a remote host is refused with `the push failed or was rejected by the remote` (audited as `no pre-push hook is configured on the main gatekeeper host`) when there is none, and the host has no way to switch it off. A remote commit runs the host's commit hooks only when you opt in twice: global `git_hooks: host` and `remote_hosts.<name>.git_hooks: inherit` for that host (the per-host default is `none`, since a host hook sees a checkout of content chosen by the remote agent). The same dispatcher warning as for local sessions applies, see [Git hooks](#git-hooks): with `inherit`, a host `pre-commit` or `commit-msg` hook must never execute repository content (the pre-commit framework, husky, `.githooks`, `make`, formatters with repo config would run code written on the remote machine as the host user on this machine). With `none` a global `post-commit`, `reference-transaction` or other `hook.*` for an event gatekeeper does not skip still runs with the scratch work tree as its working directory.
- `repo_url` is chosen by the host's agent (it is the repository's `origin`). It selects the scratch directory, and with it the git identity and signing key the host's `includeIf "gitdir:"` rules attach to that directory, and it is a policy argument. A remote commit needs an identity binding: it is refused (`no identity is configured for this repository`) when no `scratch_rules` entry matches the URL and the host has no explicit `scratch_dir`; there is no implicit default directory any more (an empty URL uses `scratch_dir`, and is refused without one). Rules match the whole `host/path` key (an alternation like `a|ab` matches either as a whole). The residual trust: the host picks among the rules configured for it, through the repository URL, so a broad rule that maps to a privileged identity lets that host's agent pick that identity. Keep rules narrow and put privileged identities at tier 2. A URL that cannot be parsed is refused.
- `git_push` and `git_fetch` for a host session. The host uploads the commits main does not have as a bundle (same upload routes as the commit; `upload_id` is optional for a push: without it the tip must already be a commit of the scratch repository that is reachable from a known tip, for example right after the `git_commit` that made it, else the call is refused with `tip is not available: upload it first`; with it, it is validated like for a commit, consumed, and its `bundle_sha256` is audited), then calls `git_push` with `repo_id`, `repo_url`, `remote` (a remote name), `branch`, `tip` and `force`. Main applies the same policy as a local push (`session_host` is a fact too, the forge facts `repo`, `owner`, `protected`, `own_fork` and the rest work unchanged; force and protected branches are tier 2 by the usual rules) and decides before it does any work: a denied call or an inactive session never causes a fetch, a plan, a diff or a stored file. For an allowed call it fetches the remote branch and the repository's default branch (from the forge facts, else from `git ls-remote --symref <url> HEAD`) into tracking refs `refs/remotes/<remote>/...` of the scratch repository (a missing branch is a new branch; the fetch is subject to the fetch limits described under the storage quotas), plans the commits between those tips and the pushed tip, and re-signs every commit of that range that is neither recorded as signed for this host and repository nor reachable from the tracking tips, plus every descendant of a re-signed commit (its parent changes). The re-signed copy has the same tree, message and author (name, email and date) as the original; only the committer is the configured identity and the signature is new, made by the same path as a commit (`commit-tree`, no hook runs). At most `remote_hosts.<name>.max_resign` commits (default and hard maximum 50) are re-created per push, more is refused with `too many commits to re-sign in one push`, and at most 1000 commits may be in the range. A commit that would have to be re-created but that `commit-tree` would refuse (message over 32 KiB or not valid UTF-8, an author name or email with control characters, angle brackets or characters git strips, an empty author name, an author zone of `-0000`, an `encoding` header) refuses the whole push before the approval with `a commit cannot be re-signed (<sha7>)`; the text names the commit and never its content. The diff of every re-created commit (against its first parent, a root commit against the empty tree, a merge against its first parent) is stored in the diff store before the decision, with the same caps as for a commit (`max_diff_kib` per diff and for all of them together, `max_diff_store_mib`; over it the whole push is refused with `the change is too large to record and sign`). The approval and audit facts are `session_host`, `repo_id`, `repo_url`, `remote`, `url`, `branch`, `tip`, `force`, `remote_tip` (`(does not exist)` for a new branch), `new_commits`, `resign_count`, `commits` (at most 50 lines `sha7 subject`, control and format characters replaced), `authors` (the distinct authors `name <email>` of the re-created commits, which keep the author the host chose under the new signature; control and format characters replaced, at most 10 lines, then `... and N more`), `diff_stat`, `resign_diffs_sha256` (hash over the per-commit diff hashes) and `bundle_sha256`; the result record adds `resigned` (`old7->new7,...`) and `new_tip`. After an approval the remote tip and the tip are checked again and a change is `state changed since approval was granted`. Then main re-signs, verifies every created commit against its original (tree, parents, author, message; else nothing is pushed), pushes the final tip from the scratch repository by remote name (a force push uses a lease on the remote tip that was approved), with the scratch work tree removed first, and sets the tracking ref. The global pre-push hook of this machine always runs for the push (see above); it finds the real remote state in `refs/remotes/<remote>/...`: a scratch repository records which URL each remote name tracks and deletes every `refs/remotes/<remote>/*` ref when the same name is used with another URL, and a push deletes the tracking refs of the pushed branch and of the default branch before it fetches them, so a branch the remote no longer has leaves no stale ref and the range is always planned against what this very call fetched from this very URL. The result carries the new tip and the re-signed commit objects (old id, new id, object) in parent-first order; the host verifies them and moves its branch from the old to the new tip with a compare-and-swap. If the push fails after the re-signing the re-signed commits stay recorded as signed (harmless) and the host keeps its branch. The error the host sees is `the push failed or was rejected by the remote`, plus the first 1 KiB of a failing pre-push hook's stderr (nothing when the remote answered); the git output goes to the log and the audit record only.
- `git_fetch` for a host session runs the same fetch as a local `git_fetch` (policy: `session_host` is a fact, the tool is `git_fetch`) into the scratch repository's tracking refs, packs everything under `refs/remotes/<remote>/` that is not reachable from the `have` commits the host sent into a bundle, and registers it as a download. The fetch prunes: tracking refs of branches deleted on the remote are removed from the scratch repository (`--prune`, limited to `refs/remotes/<remote>/*`), and the call result carries `branches` (the branch names present on the remote, at most 1000) so the host removes exactly the stale `refs/remotes/<remote>/*` refs of its own repository after a successful import, also when nothing new was downloaded (a list that is empty or invalid prunes nothing; an invalid one refuses the whole result). When the call fails after the network fetch succeeded (for example more than 1000 branches, or a bundle over the size cap), all tracking refs of that remote name are removed from the scratch repository. The call result carries `download` (`id`, `size`, `chunks`, `sha256`); a fetch with nothing new carries no download and the text `Already up to date.`. `DELETE /remote/v1/downloads/{download_id}` (authenticated, signed answer) releases a download at once: files and slot are freed, the host sends it after every fetch (import done or failed), the owner check is uniform (`404` for unknown, foreign or already released ids, so a repeat is harmless) and a failing delete never fails the fetch. A download whose chunks have all been served once is delivered: it no longer counts toward the 4-download cap and its files are removed after a 2 minute grace for chunk retries; the byte budget counts only files still on disk. `GET /remote/v1/downloads/{download_id}/chunks/{n}` (authenticated, at most 64 MiB per chunk, repeatable) answers the chunk with `Content-Length`, the header `X-Gk-Content-Sha256` (the lowercase SHA-256 of the chunk) and the response signature over that hash, both set before the body, so the host verifies each chunk while it streams it to disk and the whole file against `sha256`. Unknown, foreign, expired and out-of-range ids all answer the same `404`. A download is capped by `max_upload_mib`, lives at most 30 minutes, at most 4 undelivered downloads and 1 GiB are held per host, the files live under `<state dir>/hostlink/downloads/<host>` (0600, removed when the session is revoked, when they expire and at startup), and the bytes served per UTC day are capped by `max_download_mib_per_day` (default 2048, at most 65536, persisted, counted per chunk served, answers `daily download limit reached`). `git_push` and `git_fetch` count against the per-session running-call cap like the other calls and need an identity binding like a commit (`no identity is configured for this repository`).
- Residual risks of push and fetch: a compromised host still chooses what it pushes, within the policy and approvals; a commit the host uploaded that is unsigned is re-signed under the configured identity after the approval of the diffs main recorded, so the approver sees exactly what receives the signature; a `git_fetch` of a remote with several branches keeps a tracking ref for each of them, but a push only trusts the refs of the pushed and the default branch it has just fetched; a fetch writes into the scratch repository before the storage quota is measured again, so it can take the host over `max_scratch_mib` until then. The operating system's file size limit applies to each file (a pack, its index and its reverse index, each at most 25 % of `max_scratch_mib`), so a watchdog adds the sizes of the temporary files of one fetch every 200 ms and stops the fetch (`the fetch result is too large`) once their sum passes 25 % of `max_scratch_mib`; a fetch can still overshoot by what git writes between two checks. Besides these files a fetch writes `FETCH_HEAD` (one line per fetched branch) and one small ref file per fetched branch, and the number of branches is not capped before the fetch. The 25 % headroom of a fetch and the size of an upload are set aside for the host while they run, so parallel fetches and uploads of one host cannot together be admitted beyond `max_scratch_mib`. A fetch that leaves the host over budget is refused and its tracking refs are dropped (the fetched objects stay until the repository is evicted or pruned). Scratch repositories run with garbage collection off, so each import and fetch leaves one more pack until the repository is evicted or pruned (disk use only). Scratch repositories are always created with SHA-1 object ids: a remote that uses SHA-256 object ids is refused instead of fetched.

Every git command that talks to a forge runs with `http.lowSpeedLimit=1000` and `http.lowSpeedTime=60` (a connection below 1000 bytes/s for 60 s is dropped), the preparation of a push (reading the remote tips and the boundary fetches) has an overall limit of 5 minutes, and a call waits for the per-repository lock only as long as its own deadline allows (`the repository is busy, try again later`); a stalled or dripping forge connection therefore cannot hold the repository of a host forever. The `ssh` transport has no such low-speed limit: it is bounded by the 5-minute preparation limit and the 10-minute run limit only.

Signing volume is limited by time, not only per call: `max_signatures_per_day` (default 500, at most 100000) is the number of commits main signs for one host in a rolling 24 hours (counted from the signed-commit records, checked before the approval and again before each signature). A push that would pass it is refused with `the signature budget of this host is used up for now` and nothing is signed. Each re-signed commit is recorded and added to the `resigned` audit fact as soon as it is created and checked, so a push that fails half-way still leaves the commits it did sign in the records; a signature that was created but failed the check against its original is audited as `unrecorded_signature` and is never marked as signed. A signature is reserved against the budget in the same step that checks it (concurrent pushes of one host cannot overshoot) and counted when recorded. The pre-push hook runs after the signing, because it must see the signed commits, so a push the hook rejects has still used its signatures; they are recorded, never returned to the host, and count against the budget.

Pre-push rules and authors. A re-signed commit keeps the author the host chose, and a pre-push hook that lints only commits of the user's own email identities (as `push-rules` does) would skip such commits. So before the real push gatekeeper runs the pre-push hook once more for every distinct author email of the pushed range (`git hook run pre-push`, same remote name and URL, no network), with that email as the repository's `user.email`; a hook that checks "my" commits therefore checks all of them (at most 8 distinct authors per push, more is refused with `too many different authors in the pushed range` before the approval). What a hook decides by topology cannot see the host's repository: the scratch repository has exactly the one generated remote and none of the host's `branch.*` or other `remote.*` entries, so rules such as "never push to origin when a fork remote exists" or "branch tracks the default branch" never fire for a remote push; enforce those with policy (`remote`, `branch` and `repo` facts). A host cannot learn from a failed push which text or line triggered a rule: the host sees only `rejected by the push rules: <rule ids>` (rule ids of the form `ERROR <id>` the hook prints, without where, what or line; the blocked-name rule is never named, and a hook that prints no such line gives no text), the hook's full stderr goes to the audit record. A failed push still tells the host that something was rejected, which is one bit per attempt, so after 5 pushes of one host rejected by the push rules within 15 minutes further pushes of that host are refused (`too many pushes were rejected by the push rules, try again later`, before any work) until old rejections age out. A hook that skips commits by their subject would let the host choose what is not read: push-rules skips a subject of the form `Merge ... into '...'` (a server-side merge), so a push containing a commit with such a subject (compared after joining the lines of the first paragraph, case-insensitively) or with an empty author email is refused before the approval and signing (`a commit message cannot be pushed through a remote host`, `a commit has an author email that cannot be checked`). The per-author hook runs together get 5 minutes, so the repository lock is not held for one hook timeout per author; the real push keeps the 10 minute limit. A rejected push still leaves its re-signed commits recorded as signed (the hook has to see them signed), they count against the signature budget and are never returned to the host.

A fetch's size watchdog sums the temporary pack files of the repository, so an upload being imported into the same repository at the same time can count towards the fetch (it may be cancelled as too large); only the same host can cause that.

The diffs of a push are written to the diff store before the decision (the approver is shown their hash). A push that ends without having created any signature (refused, denied, failed while preparing or after the approval but before the first signature) removes the diff files it newly created, unless another call uses the same diff or signed with it; the audit record keeps the hash and the stat of what was shown. Diffs of signed commits are never removed, so the store of a host can only be filled by commits that really were signed. A tier 2 push fetches from the forge with your credentials before you approve: the policy already allows that URL, but the approval does not show the fetched objects, which stay in the scratch repository. Downloads belong to the host, not to one session: any session of the same host can read the result of another session's fetch. A server that answers with the dumb HTTP protocol (plain files over `https`) is outside these limits: git then downloads any number of loose object and pack files, with only each single file limited in size, and does not run the object check on them.
- Policy rules for remote calls: a `git_push` or `git_fetch` of a remote session has the arguments `repo_path` (display only), `remote` and `branch`, `force` and the forge facts of its URL, so the rules written for local pushes apply to it. A `git_commit` of a remote session has the arguments `message`, `branch` and `repo_url` and no `repo_path`, so a rule written for local repositories on `repo_path` never matches a remote call and the call falls to the default tier. Write rules for remote hosts on `session_host`, on the repository URL facts or on `mcp_default`.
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
    max_download_mib_per_day: 2048
    max_resign: 50
    max_signatures_per_day: 500
    calls_per_minute: 120
    tier2_per_minute: 12
    max_pending: 6
    git_hooks: none
    push_config:
      pushrules.branchTypes: 'feat|fix|docs'
```

- `remote_hosts.<name>` describes limits only; the identity comes from `gatekeeper host add`. A host without an entry gets the defaults and no scratch directory, so its remote commits are refused unless a `scratch_rules` entry matches (see below).
- Scratch repositories live in `<dir>/<host>/<repo_id>`. `dir` is the first `scratch_rules` entry whose `match` (RE2, compiled as `^(?:match)$`, so it must match the whole `host/path` of the repository URL the host sends) fits, else `scratch_dir`; with neither the repository is refused (`no identity is configured for this repository`). The location picks the git identity and signing key through the host's `includeIf "gitdir:"` rules. A scratch directory must be absolute and clean, must not be the state directory or one of its parents, and must not overlap a session root of a local session (checked at every commit, with the roots of all local sessions at that moment). The scratch directories (configured and rule ones), `<state dir>/hostlink` (uploads) and `<state dir>/diffs` are refused as session roots at registration, nothing inside them may be mapped, and this follows SIGHUP reloads.
- `git_hooks` (`none`, the default, or `inherit`) is applied on top of the global `git_hooks` for this host's commits only: `none` stops host hooks for its commits even when the global setting is `host`; `inherit` is the explicit opt-in that follows the global setting (commit hooks run only when the global `git_hooks` is `host` too). It does not touch pushes: the global pre-push hook always runs for them. A host hook that runs for a remote host must never execute repository content, see above.
- `push_config` (a map, optional) is git config the pre-push hook reads for this host's pushes, for example `pushrules.allowDefaultPush: 'true'` for a host that may push the default branch. Keys must be plain variables of a custom section (`pushrules.<name>`, not a git-defined section, no subsection); at most 32 keys. It is the only source of such settings besides your own global git config, which git reads natively: custom-section keys a host sends in its call config (`repo_config_allow`, for example `pushrules.skip`) are dropped for a push and never reach the hook, so a host cannot skip or loosen a rule. For a hook, `$1` is the remote name and `$2` the real remote URL, so rules for forks and origin work. When the hook fails, the host sees `the push failed or was rejected by the remote: ` plus the hook's own stderr lines (at most 1 KiB, nothing when the forge answered, never git's or the forge's output).
- `max_upload_mib` (default 256, at most 4096), `max_diff_kib` (default 4096, at most 65536), `session_ttl` (default 24h, at most 720h), `max_sessions` (default 32, at most 1024), `max_repos` (default 256, at most 65536), `max_processes` (stdio upstream processes the host's sessions may run together, default 8, at most 256; all remote hosts together never take the last quarter of `upstreams.max_processes`, which stays for local sessions) and the scratch rules apply to the next call after a SIGHUP reload. `listen.hosts` needs a restart.
- Quota and rate keys (all apply to the next call after a SIGHUP reload; 0 or unset means the default): `max_scratch_mib` (default 2048, at most 65536), `max_diff_store_mib` (default 512, at most 65536), `max_upload_mib_per_day` (default 2048, at most 65536), `max_download_mib_per_day` (default 2048, at most 65536), `max_resign` (default and maximum 50), `max_signatures_per_day` (default 500, at most 100000), `calls_per_minute` (default 120, at most 6000), `tier2_per_minute` (default 12, at most 600) and `max_pending` (default 6, at most 20, the gate's global pending cap; one host never holds more than half of that cap, 10, whatever its setting). What they do is described under [Host listener](#host-listener-listenhosts) above.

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
   `remote serve` also serves the same operations on a local admin socket for tools that register sessions themselves (an AoE plugin): `-admin-socket PATH` (absolute; default `$XDG_RUNTIME_DIR/gatekeeper-remote/admin.sock`; without that variable and without the flag there is no admin socket). The directory is created 0700 (an existing one must be yours and 0700), the socket is 0600, a lock file next to it keeps a second instance out, and a connection from another uid is closed. JSON in and out, errors as `{"error": "..."}`, bodies up to 64 KiB, unknown fields refused: `POST /sessions {label, path_map: [{container, host}], expires_in?, upstreams?: [names]}` answers 201 `{id, token, expires_at, upstreams}` and does what `remote session register` does (`expires_in` is a Go duration up to 720h, `expires_at` is the real end, the shorter of the request and the main gatekeeper's `session_ttl`; there is no `profile` and no `sandboxed`, that is main-side policy (a remote session is always `sandboxed: true`); the token is only in this answer); `GET /sessions` answers `[{id, label}]` (no token, no hash); `DELETE /sessions/{id}` answers 204 (404 when unknown) and revokes on the main gatekeeper too; `PUT /sessions/{id}/upstreams {names: [...]}` replaces the set and answers 204 (an unknown name is 422 `unknown upstream`, nothing changes). The main gatekeeper takes upstreams only when a host session is created, so this PUT creates a new main session with the new set and the remaining lifetime and then revokes the old one: the local id and token stay, calls in flight on the old main session end, and it uses one of the host's session creations (per-minute and daily limits). `GET /upstreams` (the host's catalog) is not offered: the main gatekeeper lists a catalog only per session.
4. `gatekeeper remote serve -listen 127.0.0.1:8790 [-admin-socket PATH] [-repo-config-allow 'pushrules.*' ...] [-max-download-mib N] [-require-mem-limit] [-verify-gnupghome DIR | -verify-ssh-signers FILE]` serves an MCP endpoint on loopback with the tools `git_commit`, `git_push`, `git_fetch`, `pr_create`, `pr_comment` and `pr_merge`, plus the MCP servers the main gatekeeper proxies for the host. `-repo-config-allow` (repeatable) names custom repository config keys that are sent along with a commit or push; without it a repository with custom config keys is refused. `-max-download-mib` (default 256, 1 to 65536) is the largest fetch download this proxy accepts from the main gatekeeper; a bigger one is refused before it is stored. `-require-mem-limit` (default off) makes the import of fetched objects fail closed when `prlimit` is not installed instead of running git without a memory limit. A `git_push` and a `git_fetch` of one session run one at a time per kind (a second one answers `another push of this session is still in progress` or `another fetch of this session is still in progress`). Shutdown waits up to 30 s for a running call.
5. Agent config: point the agent's MCP server at `http://127.0.0.1:8790/` with the header `Authorization: Bearer TOKEN`, like a local gatekeeper session. A `git_commit` bundles the staged tree, uploads only the objects the main gatekeeper lacks, waits for the decision and adopts the signed commit on the branch.

### Testing a policy

```
gatekeeper policy test [-config FILE] -tool T [-profile P] [-session-host H] [-sandboxed=false] [-arg k=v ...] [-fact k=v ...] [-live URL [-branch B]]
gatekeeper policy list [-config FILE]
```

`policy test` evaluates one call against the config file and prints the tier, the winning rule and the facts it used, without running anything. `-fact` supplies a fact by hand, and a fact you do not give is unknown. `-profile`, `-session-host` and `-sandboxed` set the session facts (default: no profile, a local session, `sandboxed: true`). `-live URL` gathers the real facts of a remote URL from the forge instead (with `-branch` for `protected`), which needs `gh` or `glab`, the network and the host's logins. `-tool` can be `mcp:<server>/<tool>`. For `pr_merge` it also prints the effective `four_eyes`.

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

stdio takes `command`, `args` and `env` (`type` is optional). `http` and `sse` take `type`, `url`, `headers`, `auth` and `oauth` (see [OAuth login](#oauth-login)). Mixing the two shapes is refused. The only accepted types are `stdio`, `http` and `sse`; `streamable-http` is refused. Unknown fields are rejected too, for example `cwd`, `timeout` or `disabled`.

Limits per definition:

- `command`: at most 4096 bytes. `args`: at most 256 entries of at most 8 KiB each.
- `env`: at most 256 entries. Names match `[A-Za-z_][A-Za-z0-9_]*`, values are at most 8 KiB.
- `url`: at most 4096 bytes and an absolute http(s) URL. `headers`: at most 64 entries, values at most 8 KiB and without control characters other than tab, and without DEL (0x7F).

`upstream list` prints each upstream's name, type and a 12-character hex fingerprint of its definition. No command, URL, header or env value appears in the CLI output, the admin API, the audit log or gatekeeper's log lines. The values do exist in the database in plain form (see Configuration) and, for a running stdio upstream, in its `/proc/<pid>/environ` and `cmdline`, which processes of the same user can read.

Registering a stdio upstream is code execution as the host user. The admin socket is the only way to register one.

### Endpoints

Each registered upstream is served at `<listen.mcp>/mcp/<name>` with the same bearer token as `/mcp`. `/mcp` keeps serving the git and forge tools. An invalid name, an unknown upstream, an upstream of another session and `/mcp/<name>/extra` all give the same plain 404, after the Origin (403), bearer (401), method (405) and body size (413) checks.

Tool names and input schemas are the upstream's own. Tools whose names do not match `[A-Za-z0-9_.-]{1,128}`, or whose input schema is not an object, are skipped. Only tools are forwarded. Resources, prompts, sampling, elicitation and notifications are not. The endpoint is a stateless, POST-only server. It always advertises the `tools` capability with `listChanged`, even while the upstream has no tools, and sends `notifications/tools/list_changed` on a client's open `subscriptions/listen` stream (MCP 2026-07-28; Claude Code opens one and then reloads the tool list) when the upstream sends `tools/list_changed`, when the OAuth login of the upstream's URL finishes, and when the tool list cached for that URL changes. The notification carries no data. Clients on earlier protocol versions get no notifications and see a changed list on their next `tools/list`. Upstreams reached through a remote host's gatekeeper do not send these notifications yet. An unreachable upstream gives an empty tool list, not an error. An upstream that waits for its OAuth login lists its last known tool list (see [OAuth login](#oauth-login)).

Failures that originate in the upstream reach the agent as fixed texts: `upstream unavailable`, `upstream capacity reached`, `upstream rejected the call: code N` and, for OAuth upstreams, the login texts of [OAuth login](#oauth-login). Upstream-provided error text is not forwarded. One message read from an upstream (a result or a tool list, on any transport) is cut off past 4 MiB plus 64 KiB for the JSON-RPC envelope: the call fails with the size text below and is audited with it, the connection is dropped and redialed on the next call, and no reconnect backoff starts, since a large answer is no outage. The agent can also see `upstream call aborted: <context error>`, `result of <server>/<tool> is larger than 4 MiB`, `result could not be encoded`, and the refusal texts of the gate and the policy, for example the rule reasons, which name the deciding rule.

Tool results, tool descriptions and annotations are the upstream's own and are passed on unmodified: gatekeeper does not filter prompt-injection content in them. Annotations such as `readOnlyHint` are the upstream's claims: the policy never uses them, so a tool the upstream calls read-only is decided like any other.

### OAuth login

Gatekeeper is the OAuth client of remote upstreams that need a login, following the MCP authorization spec: the tokens stay in gatekeeper, the agent and the sandbox never see them. It needs `web.origin`, because the login server sends the browser back to `<web.origin>/oauth/callback` and fetches gatekeeper's client document from `<web.origin>/oauth/client.json`. Without `web.origin` an OAuth upstream stays `upstream unavailable`.

```json
{
  "docs": {
    "type": "http",
    "url": "https://mcp.example.com/mcp"
  },
  "tracker": {
    "type": "http",
    "url": "https://mcp.tracker.example.com/mcp",
    "auth": "oauth",
    "oauth": {
      "client_id": "registered-by-hand",
      "client_secret": "...",
      "scope": "read write"
    }
  }
}
```

- `auth`: `auto` (default) logs in when the upstream answers 401 with a `Bearer` challenge; `oauth` needs a login before the first request; `none` never logs in. OAuth needs an `https` URL. A static `Authorization` header turns `auto` off, and together with `auth: oauth` it is refused.
- `oauth`: optional. `client_id` (with `client_secret` for a confidential client) is a client registered by hand at the login server; it always wins. Without it gatekeeper uses its client document (`client_id` is `<web.origin>/oauth/client.json`, a public client) when the login server supports client ID metadata documents and sends the `iss` parameter in its answers (RFC 9207), and dynamic client registration otherwise. The `iss` condition stops a mix-up attack: the client document's `client_id` and callback are the same at every login server, so without `iss` a hostile upstream's login server could hand the browser to another login server and receive that server's code; such a login is refused at the callback (registered once per login server, stored in `state_db`). A login server that supports neither needs a `client_id`. `scope` overrides the scope request; by default it is the challenge's `scope`, else the resource's `scopes_supported`.
- Discovery: the 401 challenge's `resource_metadata`, else `/.well-known/oauth-protected-resource` (path form, then root). The metadata must name the upstream URL as its resource and an https login server. The login server's metadata (RFC 8414, then OpenID discovery) must name the same issuer, support PKCE with `S256` and use https endpoints.
- The login: right after a session registers its upstreams, gatekeeper lists the tools of every `http`/`sse` upstream that may use OAuth in the background, so a needed login shows up before the first call. A call to the upstream fails at once with `upstream <name> needs a login; the user was notified`, and an `oauth_login` [human action](#human-actions) is raised (one per upstream URL). Its page `<web.origin>/act/<id>` has a "Log in" button (passkey login, CSRF token, `Origin` check). It answers with a link to the login server and sets the cookie `__Host-gk_oauth` (`SameSite=Lax`, 10 minutes) that binds the answer to this browser. The authorization request carries PKCE (`S256`), a random `state` and the `resource` parameter. `/oauth/callback` accepts the answer once, only with that cookie, checks `iss` when present (and requires it when the server advertises it or the login uses the client document), exchanges the code and closes the action. Its page shows the granted scope (and the requested one when they differ) and sets `Referrer-Policy: no-referrer`. After the login, connected clients are told that the tool list changed (see [Endpoints](#endpoints)) and reload it; retry the call then. A client that does not listen for that has to reconnect the MCP server to see tools it listed as empty.
- Tokens: one login per upstream URL, shared by every session that registers that URL, stored in `state_db` in plain form like the upstream definitions. The access token is refreshed when it has less than 60 seconds left or the upstream answers 401, one refresh at a time per upstream. If the upstream answers 401 to the fresh token too, the login is dropped and `oauth_login` is raised again. A rotated refresh token is stored before the new access token is used; if storing fails, the call fails. The login server's granted scope is stored next to the requested one, because the two can differ.
- A refresh the login server refuses with `invalid_grant` drops the login and raises `oauth_login` again. With the client document as client, gatekeeper's `client.json` must be reachable from the internet at every refresh, because login servers fetch it then too. If a refresh is refused for another reason and gatekeeper's own `<web.origin>/oauth/client.json` does not answer through the public hostname either, the login is kept and the call fails with `the login server of upstream <name> could not fetch gatekeeper's client document: is <host> reachable from the internet?; the user was notified` (human action `oauth_client_doc`); the next refresh after the hostname is back works without a new login. A login server that cannot be reached gives an error, not a new login.
- While a login is pending, the upstream lists its last tool list (kept per URL in `state_db`), so the agent still sees the tools; the calls fail with the login text.
- `gatekeeper oauth list` shows the stored logins (resource, issuer, client, granted and requested scope, refreshable, expiry), never a token. `gatekeeper oauth revoke URL` (terminal only) revokes the refresh and the access token at the login server, if it has a revocation endpoint, and forgets the login either way; `revoked_at_server` says whether the server confirmed. Every finished or failed login writes an audit record (`phase: oauth_login`, `tool: mcp:<name>`, the issuer, client ID, granted and requested scope, `decision: done|failed`) without tokens, codes or state.
- Not supported: the device authorization grant, and a login whose browser cannot reach `web.origin`.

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
browser_relay:                                              # optional, off without origins
  origins:
    - https://login.example.com
  local_opener:                                             # default: xdg-open
    - xdg-open
  socket: /run/user/1000/gatekeeper/browser.sock            # default: browser.sock next to listen.admin_socket
  helper: /home/me/.local/bin/gatekeeper-browser-open       # default: next to the gatekeeper binary
```

- `browser_relay` turns on the [browser login relay](#browser-login-relay). `origins` are the issuers whose login pages may become notifications, written `https://host[:port]` (no path); a default port is dropped. `local_opener` is the command (argv, the URL is appended) that opens a captured URL in the machine's own browser, run with gatekeeper's environment minus `BROWSER`. `helper` is the `BROWSER` value given to stdio upstreams; by default it is `gatekeeper-browser-open` in the directory gatekeeper was started from (its unresolved `argv[0]`, else the first one on `PATH`, else next to the resolved binary), and with the relay on gatekeeper refuses to start when that file is missing or not executable. Without `origins` the other keys are refused. `origins` and `local_opener` apply to the next capture; turning the relay on or off, `socket` and `helper` need a restart.

- `state_db` holds the sessions, the upstream definitions and the OAuth logins of upstreams in one SQLite database. It defaults to `gatekeeper.db` next to `sessions_path`. Tokens are stored as their SHA-256 only. The upstream definitions, including their secrets, and the OAuth access and refresh tokens are stored in plain form. This is gatekeeper's first at-rest store of secrets: the database, its directory, the `-wal` and `-shm` files and `<state dir>/upstream` must never be visible to a sandbox. The database file is created with mode 0600, in a 0700 directory if gatekeeper creates it; an existing directory keeps its mode. Revoking a session deletes its upstreams in the same transaction. An expired session is refused at once by the token lookup, but its row and its upstreams are deleted by the sweep that runs once a minute.
- `sessions_path` is only the one-time import source. At startup, if the import was not done before and the file exists, its sessions are imported in one transaction and the file is renamed to `<sessions_path>.imported`. It is never deleted. The transaction also records the import in the database (the `legacy_imported` row in `meta`), and a recorded import is never repeated: a leftover file, for example after a failed rename, is ignored and cannot bring back a revoked session. A failed rename of a leftover file only logs a warning. A malformed file, or an entry without `id`, `token_hash` or `path_map`, aborts startup with an error and changes nothing.
- `git_hooks` (`none` or `host`, default `none`) decides whether `git_commit` and `git_push` run the host user's own git hooks. `host` is an explicit opt-in and has a security warning: read [Git hooks](#git-hooks) first. It applies to the next call; no restart or SIGHUP is needed for a change of the host's git config either, because that config is read on every commit and push.
- `git_https` (`true` or `false`, default `false`) moves pushes and fetches of every host `gh` or `glab` is logged in to from ssh to https with that CLI's login, see [Pushes over https](#pushes-over-https-git_https). It applies to the next call.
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

Next to the binary, link the helpers it is also run as: `gatekeeper-sign-helper` (bounds gpg in signing runs) and `gatekeeper-pinentry` (the pinentry wrapper, used only once set in gpg-agent.conf); see [Card and PIN for commit signing](#card-and-pin-for-commit-signing).

The unit deliberately has no `[Install]` section. Wiring it into boot (a `WantedBy=`, or a `Wants=` from one of your targets) is your choice.

- `listen.mcp` must be reachable from the sandbox network, for example the docker bridge address. `listen.web` must be a loopback address. `localhost` is bound as `127.0.0.1` and never resolved. Publish it through a tunnel or reverse proxy on its own hostname, the host of `web.origin`, which forwards the original `Host` header (the default of `cloudflared`). The listener is built to be reachable from the internet directly, without an access proxy in front: everything but the secret links, the passkey ceremonies and the two OAuth endpoints (the public client document and the callback, which only works with the flow cookie of a login started behind the passkey login) needs a login, unknown paths and hosts get a uniform 404, and requests are rate limited and size capped (see [Web login with passkeys](#web-login-with-passkeys)). The sandbox can reach that hostname too; it gets what any anonymous client gets.
- With rootless podman and pasta the sandbox only reaches the host through `host.containers.internal`, which lands on the host's LAN address, never on loopback. `contrib/systemd/gatekeeper-mcp-proxy.socket` covers that without hardcoding an address: it listens on port 8787 on every interface and forwards through `localhost-proxy@8790.service` (systemd-socket-proxyd to `127.0.0.2:8790`), so set `listen.mcp: 127.0.0.2:8790`. The bearer token is then the only barrier on the network, so keep session expiries short. Point the sandbox at `http://host.containers.internal:8787/mcp`.
- `approval.client_ip_header` is required with `web.origin`. Behind a Cloudflare tunnel use `CF-Connecting-IP`: Cloudflare's edge refuses a request that brings its own value of it. `X-Forwarded-For` (the client's value is kept and the real address appended), `True-Client-IP`, `Forwarded` and `X-Forwarded-Host` pass through from the client and are refused by the config validation. Another proxy must overwrite whatever header is configured, otherwise a client can pick its own rate-limit key. A request without it falls back to the proxy's address, which all such requests then share. The rate limits only key on it; no route trusts it for access.
- `audit_path`, `sessions_path`, `state_db` and `listen.admin_socket` must be absolute and clean. Missing directories are created with mode 0700. An existing audit or socket directory must not be accessible to group or others, and the socket directory must be owned by the server's user. The audit log and the state database are mode 0600. Sessions and upstream definitions live in the state database (see [Configuration](#configuration)); `sessions_path` is only read once, to import an old session file.
- The server sets its own HTTP timeouts. The MCP listener has no write timeout, because a call can wait for approval. Header read timeout is 10 s and idle timeout 60 s. The web listener has 10 s header, 15 s read, 30 s write and 60 s idle timeouts. Nothing logs requests or headers.
- `SIGHUP` reloads the config file. The rules, `default`, `mcp_default`, `four_eyes`, `protected_fallback`, `repo_config_allow`, `git_hooks`, `git_https` and `signing` (the proxy reads the policy on every call) apply to the next call, and the reload clears the gathered-facts cache. Listener addresses, the state paths (including `state_db`), `notify_command`, the `approval` and `web` settings, the `limits` and the `upstreams` settings, and turning `browser_relay` on or off or changing its `socket` or `helper`, need a restart; the server logs which of them changed. An invalid file keeps the running config.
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
- A hook runs with git's environment: `PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `SSH_AUTH_SOCK` (not for a push routed by `git_https`), `GNUPGHOME`, `GPG_TTY`, `XDG_RUNTIME_DIR`, `XDG_CONFIG_HOME`, `DBUS_SESSION_BUS_ADDRESS`, `DISPLAY`, `WAYLAND_DISPLAY`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` and the `GIT_DIR` (the shadow), `GIT_WORK_TREE` and `GIT_INDEX_FILE` git sets. Tokens and other variables of gatekeeper's environment never reach it. In the hook, `git config --local` reads the shadow config (see `repo_config_allow` above). Hook stdin is what git computes: for `pre-push` the pushed commit id and `refs/heads/<branch>` lines.
- With hooks active, `git_push` runs git by remote **name** (`git push <name> <sha>:refs/heads/<branch>`), because a standard pre-push hook expects `$1` to be the remote name and `$2` the URL, and uses `refs/remotes/<name>/*` to find the new commits (with a URL as `$1` it treats the whole history as new). The name resolves only to a generated `remote.<name>.url` in the shadow config that holds the URL gatekeeper verified, so the push goes to exactly that URL. The generated remote has no fetch refspec (git therefore never updates tracking refs, which would be host writes into the sandbox-shared repository), no `pushurl`, `push`, `mirror` or proxy keys. If the host's own global or system config defines any `remote.<name>.*` for the pushed remote, the push fails closed. The host's `url.<x>.insteadOf` and `pushInsteadOf` rewrites still apply to the verified URL, exactly as without hooks. For a host routed by `git_https` the generated URL and `$2` are the https form (see [Pushes over https](#pushes-over-https-git_https)). Without active hooks the push keeps the explicit URL form.
- With a hook active, git runs in its own process group, which is killed as a whole when the call's context ends, and a commit or push is capped at 10 minutes, so a hung hook cannot hold the per-repository lock forever.
- The hook is host code, so the sandbox must not be able to reach it. Registering a session (`-map`) refuses any path that equals, contains or lies inside the hooks directory, the resolved directory of each hook file in it, or the directory of the executable of a runnable hook command. The check runs at every registration and a host hook setup that cannot be read or understood refuses the registration (with a 5 s limit on the read).
- A runnable hook command must be exactly one token: a plain absolute (or `~/`) path with **no arguments** (`/abs/x --flag`, `/abs/x relative/path` and `/abs/python3 /abs/script` all fail closed; put what the hook needs inside the hook program). No quoting in the path, no `$`, backtick, `;`, `|`, `&`, `<`, `>`, `(`, `)` or line break anywhere, no env prefix (`FOO=1 ...`), no `PATH` lookup, and the executable (resolved basename, case-insensitive, also with a version suffix such as `python3.12`) must not be an interpreter, wrapper or dispatcher: `env`, `exec`, `command`, `builtin`, `eval`, `sh`, `bash`, `dash`, `zsh`, `ksh`, `csh`, `tcsh`, `fish`, `busybox`, `make`, `xargs`, `nohup`, `nice`, `timeout`, `time`, the privilege wrappers, `python`, `python2`, `python3`, `pypy`, `perl`, `ruby`, `node`, `nodejs`, `deno`, `bun`, `php`, `lua`, `luajit`, `awk`, `gawk`, `mawk`, `tclsh`, `wish`, `git`, `java`, `jshell`, `osascript`, `Rscript`, `pwsh`, `powershell` (the exact list is `interpreters` in `internal/gitexec/hooks.go`). Anything else fails closed. The user's own `~/.config/git/hooks/push-rules` shape (one path, no arguments) passes.
- At call time commits and pushes fail closed, before git starts, when: the hooks directory is relative, missing, a symlink loop, writable by group or other or owned by another user; a hook file in the hooks directory under a githooks(5) name, or a command's executable, is writable by group or other, owned by someone but you or root, or resolves to an interpreter; the hooks directory, such a file or an executable (lexically, or through any symlink component or the final resolution) lies inside any mapped session root, or the hooks directory above one; or any ancestor directory of the hooks directory or of a resolved executable or hook file, up to `/`, is owned by someone but you or root or writable by group or other (a sticky directory such as `/tmp` is accepted). That last rule means a home directory with mode 0775 refuses everything under it; fix the mode.

## Pushes over https (`git_https`)

By default gatekeeper's git uses whatever transport the remote URL names, so a `git@github.com:...` remote pushes over ssh with the host's ssh agent (for example a card's authentication key through gpg-agent). `git_https: true` (default `false`) moves every host the forge CLIs are logged in to onto https with that CLI's login:

```yaml
git_https: true
```

The CLI is chosen per remote host by the same forge detection the PR tools use (`github.com` is GitHub without a probe; any other host is the first of `gh auth status --hostname <host>` and `glab auth status --hostname <host>` that succeeds; a hit is cached for an hour, a miss for 60 s). The detection only ever sees the host of the remote URL the policy already decided on, with the port dropped. For every `git_push`, `git_fetch` and their `ls-remote` lookups, local and remote-host alike, once the policy allows the call:

- gh is logged in to the host: https with gh. glab is logged in to it: https with glab.
- Neither is logged in, meaning both CLIs ran and printed their own "not logged in" message for exactly that host (`You are not logged into any accounts on <host>`, `<host> has not been authenticated with glab`): the call keeps the old transport, ssh or https as the URL says, with no change.
- Anything else is a failed detection and the call is refused with `git_https is on, but the forge of this remote could not be determined; try again later`: a timeout or cancellation, a missing CLI, an API error (an expired token, an unreachable forge), an unexpected message, or the forge lookup budget being used up (the detection now draws from the same budget as the repository lookups, 60 per minute, burst 20). An outage or a broken login never quietly falls back to ssh. Re-login with the CLI to fix an expired token.
- The detection runs when the call is allowed (a push checks it before asking for approval) and again right before git pushes or fetches, so a login that changed while an approval waited is honoured.

For a routed host:

- The URL is rewritten to `https://<host>/<path>` before git sees it (scp-style `git@host:path`, `ssh://[user@]host[:22]/path` and https URLs; the path keeps its case, a user name is dropped). Policy and facts are unchanged: they are computed from the URL the agent's repository names, and `host` and `repo` are the same for both forms. A URL of a routed host with a non-default port (ssh other than 22, https other than 443) is refused rather than sent over ssh.
- The call's shadow config resets the credential helper list and names the forge CLI as the only helper for that host:

  ```
  [credential]
  	helper =
  [credential "https://github.com"]
  	helper =
  	helper = !/usr/bin/gh auth git-credential
  ```

  The empty `helper =` drops every helper git collected from the host's global config so far, so a global `credential.helper = store` (plain-text `~/.git-credentials`) is neither asked nor written. The CLI is looked up in gatekeeper's `PATH` on every call; a missing CLI, one installed under a path with characters other than letters, digits and `/._+-`, or one that fails the checks a host hook executable gets (not inside a mapped session root, no symlink into one, owned by you or root and not writable by group or other, the same for every ancestor directory) fails the call before git starts. The CLI runs as the host user with its token, so with `git_https: true` registering a session refuses to map the directories of `gh` and `glab` (as found in `PATH` and resolved), like the hook directories. gh keeps its token in the keyring (needs `DBUS_SESSION_BUS_ADDRESS`, which git gets) or its config file; glab likewise. The token needs push rights (`repo` for gh, `write_repository` for glab) and, for pushes that touch `.github/workflows/`, gh's `workflow` scope.
- git gets `-c protocol.ssh.allow=never` and no `SSH_AUTH_SOCK`. The host's own `url.<x>.insteadOf` and `pushInsteadOf` rules still apply to the https URL; one that points back to ssh makes the call fail instead of reaching the ssh agent.
- A host hook (`git_hooks: host`, and always for remote-host pushes) sees the https URL as `$2` and runs without `SSH_AUTH_SOCK`.
- A failing helper (CLI logged out, token without push rights) fails the push like a rejected push today; the forge's answer is in git's stderr.
- git's curl still reads the host user's `~/.netrc`: a `machine <host>` entry there is used before any helper is asked. Keep forge credentials out of `~/.netrc` if only the CLI's token should be used.

With `git_https: false`, or for a host no CLI is logged in to, nothing changes. The user's own interactive git outside gatekeeper is not touched.

## Security notes

- The sandbox controls everything in the mounted repository. Host git never runs against the repository's own git dir. Each call gets a private shadow `GIT_DIR` with a config generated from a few verified values, hooks disabled by default (`core.hooksPath=/dev/null`, `--no-verify`; see [Git hooks](#git-hooks)), a scrubbed environment, `GIT_CONFIG_NOSYSTEM=1`, and only the https and ssh transports (only https for a host routed by `git_https`). Repo-local config is checked against a fail-closed allowlist. `repo_config_allow` extends the allowlist, but the hard denylist cannot be overridden. The defaults include tool metadata such as `remote.*.gh-resolved` and `branch.*.vscode-merge-base`. `core.hooksPath` is accepted and ignored, because hook managers (pre-commit, husky, lefthook) set it and it can never take effect on the host. The repository's hooks, `info/attributes`, `config.worktree` and repo-defined filters never take effect on the host.
- Repository-controlled hooks are never handed to git. Run pre-commit and similar checks inside the sandbox before calling `git_commit`. With the default `git_hooks: none` gatekeeper adds no hook, but real git still reads the host's global config natively, so a global `hook.*` for another event (`post-commit`, `reference-transaction`, ...) can still run and a hook in a global `includeIf` runs unchecked. With `git_hooks: host` the host user's own global and system hooks run on commit and push, after the checks in [Git hooks](#git-hooks); a host hook that dispatches to anything in the repository runs sandbox-controlled code as the host user, see the warning there.
- The shadow directories live in `<parent of the mapped root>/.gatekeeper-shadow`. That keeps them in the same tree as the repository, so the host's `includeIf "gitdir:..."` identity and signing rules still apply. The directory must be writable by the host user and must not be inside any session's mapped root, or calls for that root are refused. Map the repository directory itself, not its parent.
- Approval facts are bounded. Titles over 256 characters and texts or facts over 16 KiB are rejected rather than truncated, so the approver always sees everything.
- Errors and git output returned to the agent have every host path under a mapped root (or `~`) rewritten to its container path, and every other absolute path replaced by `<host path>`. A path token ends at whitespace, so the part after a space of an unmapped host path that contains spaces can still reach the agent. Audit records keep host paths. The audit log (JSON Lines) never contains tokens or approval URLs. Every action is recorded in two phases: a `decision` record before it runs, and if that record cannot be written the action is refused; then a `result` record afterwards.
- Tier 2 approvals are capped at 3 pending per session and 20 overall. Approvals of a session that were denied, timed out or canceled within the last minute count against its cap.
- Audit growth: a fact value longer than 512 bytes is stored in the audit log as its first 256 bytes (cut back to a character boundary) followed by `…[N bytes, sha256:<hex>]` of the whole value. Approval pages, `gatekeeper pending` and the approval hash always use the full text. With the rate limits this bounds what one session can add to the log per minute: at most `tool_calls_per_minute` calls, each with records of a few KB. The log is never rotated by the server: rotate it externally with copy and truncate, because the server keeps the file open.
- `git_fetch` uses the host's credentials, so it gives the sandbox read access to every repository that a `git_fetch` rule's `repo` pattern matches, not only to the repositories it was given. Keep the patterns narrow.

## Residual risks

- GitHub comment and PR text can trigger third-party bot commands, for example `@dependabot merge`. This is not blocked. GitLab quick actions are blocked: any line starting with `/` is refused.
- Any process running as the same uid that can reach the admin socket has full admin rights: it can register sessions and create passkey enrollment links. It cannot decide an approval through the socket, but with an enrollment link it can register a software passkey of its own and log in, and it can edit the config anyway; the socket is not a boundary against malicious code running as the host user. Never mount the socket's directory or any ancestor into a sandbox. Root (uid 0) is rejected by the socket's peer check, so run the CLI as the host user. Only the socket's own directory is checked for ownership and mode. Directories above it are not.
- Repository swaps during commit and fetch are detected, not prevented. Identity is checked right before git starts and again after it exits. A detected change revokes the session. A symlink swap that exists only while git runs is missed, and can make host git commit or fetch in another repository the host user can reach. That never gives code execution or credential access, because git only sees the generated shadow config and gets no hook from the repository; the hooks that can run are the host user's own (see [Git hooks](#git-hooks)). Pushes are bound to a commit id read through `os.Root` beneath the mapped root, so content from another repository can only be pushed if that repository already contains the approved commit.
- Fail closed on the forge: rules that name `repo` (or any other gathered fact) need `gh` or `glab` and the network. With the forge unreachable, or no login on the host, they never match and the call falls through to `default: deny`, `git_fetch` included. That is intended, but it means a forge outage stops pushes and fetches too (see [Failure semantics](#failure-semantics)).
- Branch protection is `protected_fallback` (default `main` and `master`, always protected) plus the forge's branch API. GitHub rulesets are not queried. When the API cannot answer, `protected` is unknown for branches outside `protected_fallback`, so a push that a rule allows only with `protected: false` is denied until the forge answers again.
- GitLab MR creation supports same-project branches only. GitLab's API does not tie approvals to a commit, so four-eyes merges on GitLab require the project setting `reset_approvals_on_push`. Without it the merge is denied. `pr_merge` approval facts do not include the PR's base branch or title, so the policy cannot tier merges by target branch.
- Repositories with `objects/info/alternates` (clones made with `--shared` or `--reference`), symlinked refs or objects, or the reftable ref format are refused. Shallow repositories may fail to push or fetch, and reflogs are not written.
- Filter drivers from the host's global git config (for example git-lfs) still run when the work tree's `.gitattributes` names them. Repo-defined filters and `info/attributes` stay inert.
- A secret link is a bearer capability: whoever reads the notification (for example the operator of a public notification service, or anyone who knows the topic) can decide the approval once, until it expires. A web session cookie is one too, for its lifetime: whoever can read the traffic behind the TLS terminator (the tunnel provider) can reuse it until it ends, and can decide tier 2 approvals with it. With the tunnel down there is no decision path away from the machine: tier 2 calls time out as denials; at the machine the secret links still work on the loopback address.
- Remote hosts are taken by name, as plain strings. IP literals and numeric host forms are not normalized, so address forges by name in `host` and `repo` patterns. IPv6 remote hosts are not supported.
- A non-default port is part of the host. Write it in the policy as `host: 'gitlab\.example\.com:2222'`. Default ports (22 for ssh, 443 for https) are dropped. Ports with leading zeros never match, which fails closed.
- The MCP listener has no rate limit for failed authentication. Tokens are 256-bit random values. Limit connections with a firewall or connection cap if the listener is exposed beyond the sandbox bridge.
- After approval, an action runs to completion even if the agent disconnects, bounded by 10 minutes. The result is then only in the audit log. Shutting down during a remote merge can record `failed` for a merge that did land. Killing the process mid-action leaves a `decision` record without a `result`. The audit log is not fsynced.
- For a tier 2 force push, the remote tip is looked up with the host's credentials (`git ls-remote`, read only) before the human decides, and a tier 2 merge reads the PR's reviews from the forge. Both happen only when the tier 2 rate limit and the pending cap would let the request through.
- Browser login relay: any process of the same uid can feed the capture socket. It can only make gatekeeper notify for an allow-listed issuer (which would log the user in to the real issuer) and open URLs in the machine's browser, which it could do itself. Process names are chosen by the process, so the tool name in a summary is a hint, not proof. Gatekeeper takes the helper's ancestry and the port owner from `/proc` while the helper waits for the answer; a process that exits and whose pid is reused in between is caught by the start-time check. Linux only.
- `notify_command` gets the server's full environment. On timeout or shutdown only its direct child process is killed; processes it started can outlive the server.
- Every revoked session id stays in the approval manager's revoked set for the lifetime of the process (one short string per revoked session).
- Replacing a session's upstream set records the valid definitions in the pool before the old process is stopped in the background. A call that looked up the new definition in the few milliseconds between the store write and that record is refused once with `upstream changed` and succeeds on retry. Stored remote call results are bounded per host (32 MiB) but a running call's result is only counted once it finishes, so a host can briefly hold up to 8 running results (4 MiB each) on top. On `mcp:` calls from remote hosts, main turns the JSON escapes `<`, `>` and `&` inside strings into `<`, `>` and `&`, so a client that deliberately sends those escapes sees the unescaped text in the approval page.
