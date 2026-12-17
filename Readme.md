# Autho

Autho is a local-first secret manager for humans and coding agents, rebuilt on Bun.

## Install

```bash
bun install -g autho
```

Or download a standalone binary for macOS, Linux or Windows from [GitHub Releases](https://github.com/niradler/autho/releases), or run the web UI in [Docker](#docker).

## What Ships In This Release

- Password, note, and OTP secrets (configurable algorithm and digits)
- Terminal UI via `autho` with no arguments: search, reveal, copy, mouse selection, command palette (Linux, macOS, Windows)
- Passkey and hardware security key unlock (WebAuthn PRF / FIDO2 hmac-secret)
- One Settings page in the TUI for paths, unlock methods, timeouts and agent defaults
- Master password change without re-encrypting secrets
- Secret CRUD from the Bun CLI
- OTP code generation (RFC 6238 TOTP)
- File encryption and decryption (with `--force` overwrite guard)
- Folder encryption and decryption (with path traversal protection)
- Legacy JSON import
- Project secret mappings
- `env render`, `env sync`, and `exec`
- Short-lived secret leases with audit and revoke
- Secret linking: keep a login's OTP, recovery codes or keys together under one primary secret
- Groups: put each secret in at most one group (`homelab`, `work`) and list, filter or jump to it from the CLI, TUI, web UI and command palette
- Vault seal: edits made to the SQLite file outside autho are detected and block agent access
- Local daemon unlock flow for repeated agent tasks
- Local-only web UI with everything the CLI and TUI can do: secrets, links, groups, OTP, leases, audit, settings, passkeys. It also runs alongside the TUI while the TUI is open
- Native OS secret store integration (macOS Keychain, Linux Secret Service, Windows Credential Manager)

## Security Model

- Master password derives a key-encryption key via **scrypt** (N=2^17, r=8, p=1, OWASP minimum)
- Each vault gets a random 256-bit root key
- Secret payloads and file artifacts use **AES-256-GCM** envelope encryption with per-secret DEKs
- Daemon bearer token comparison uses **timing-safe equality**
- Web session cookies set **HttpOnly**, **SameSite=Strict**, and **Secure** flags
- File and folder decrypt operations include **overwrite guards** (require `--force`)
- Folder decryption validates paths against **directory traversal**
- SQLite vault files are hardened to `0600` permissions
- Local daemon auth tokens use OS secret storage when available (falls back to file)
- Master password can be saved to OS secret store via setup wizard (`autho init`) — no repeated prompts
- PIN is a local machine gate stored in the OS keychain — it does not travel with the vault file and provides no cryptographic protection of vault data
- Passkeys and security keys wrap the root key with a key derived (HKDF-SHA256) from the authenticator's PRF output; the PRF value is never stored, and user verification (biometric or PIN) is required
- Copied secrets are cleared from the clipboard after 30 seconds, only if the clipboard still holds them — also after the TUI exits
- Audit events record access patterns without storing secret values
- Each audit event records where it happened (`cli`, `tui`, `web`, `daemon`) and the lease it went through, if any. Failed unlocks are logged with the method used, never the input. Events older than `auditRetentionDays` (default 90, `0` keeps them forever) are deleted on unlock
- The vault is **sealed**: an HMAC (keyed from the root key) covers secrets, groups, links, leases and settings. Any change made without the key stops `env`, `exec` and lease reads until `autho vault reseal`; revoking a lease always works
- `env` and `exec` inject an OTP secret's current code, never its seed
- Runtime state defaults to `~/.autho` and can be isolated with `AUTHO_HOME`

Current at-rest boundary for this release:

- Secret payloads, wrapped keys, and encrypted artifacts are encrypted at rest
- SQLite metadata such as names, types, timestamps, leases, and audit rows is not fully encrypted at rest (it is sealed against edits, except audit rows)
- Swapping in an older copy of the whole vault file is caught using the newest seal autho has seen, kept in the OS keychain; with `AUTHO_DISABLE_OS_SECRETS=1` or no keychain, it goes unnoticed
- If the OS secret store is unavailable, the daemon token falls back to the local state file
- Set `AUTHO_DISABLE_OS_SECRETS=1` to opt out of all OS secret store usage

## Requirements

- Bun `1.3.10` or newer
- Windows, macOS, or Linux

## Quick Start

```bash
bun install
bun run hooks:install
bun run autho -- init --password "correct horse battery staple"
```

The setup wizard will guide you through optional security features — save your master password to the OS keychain, set a local PIN, or enable TOTP. After saving to the keychain, all commands unlock silently without prompting.

To opt out of OS secret store usage: `AUTHO_DISABLE_OS_SECRETS=1`

By default, Autho stores runtime state in `~/.autho`. For tests, CI, or isolated environments you can override that with `AUTHO_HOME`.

Run the interactive prompt:

```bash
bun run autho
```

Add and read a secret:

```bash
bun run autho -- secrets add --password "correct horse battery staple" --name github --type password --value ghp_example --username octocat --url https://github.com
bun run autho -- secrets get --password "correct horse battery staple" --ref github --json
```

Generate an OTP code:

```bash
bun run autho -- otp code --password "correct horse battery staple" --ref my-otp --json
```

Encrypt and decrypt a file:

```bash
bun run autho -- file encrypt --password "correct horse battery staple" --input ./secret.txt
bun run autho -- file decrypt --password "correct horse battery staple" --input ./secret.txt.autho
```

Create a project mapping and render env vars:

```bash
bun run autho -- project init --map OPENAI_API_KEY=openai --map GITHUB_TOKEN=github --force
bun run autho -- env render --password "correct horse battery staple" --project-file ./.autho/project.json --json
```

Run a command with injected env vars:

```bash
bun run autho -- exec --password "correct horse battery staple" --project-file ./.autho/project.json -- bun -e "console.log(process.env.GITHUB_TOKEN)"
```

Start the daemon:

```bash
bun run daemon
```

Start the local web UI on its own:

```bash
autho web serve            # http://localhost:8061
```

While the TUI is open it also serves the web UI at `http://localhost:<webPort>` (shown in Settings → Agents & services). The browser unlocks on its own; the server stops when you quit the TUI. If the port is already taken, the TUI just skips it. Turn it off with `autho config set webWithTui false`.

## Docker

The image runs the web UI. It holds only the autho binary: no vault, keys or config. Your vault lives in the `/data` volume, and the OS keychain is off.

```bash
# create the vault (prompts for a master password)
docker run --rm -it -v autho-data:/data niradler/autho init

# serve the web UI on http://localhost:8061
docker run -d --name autho -p 127.0.0.1:8061:8061 -v autho-data:/data niradler/autho
```

- Publish the port on `127.0.0.1` only. The server answers only requests addressed to `localhost`, so it refuses LAN names and IPs anyway, and the vault should not be reachable from the network.
- To use another host port, tell the server which one: `-p 127.0.0.1:9000:8061 -e AUTHO_WEB_PUBLIC_PORT=9000`.
- Any CLI command works too: `docker run --rm -it -v autho-data:/data niradler/autho secrets list`.
- Back up the `autho-data` volume; it is your vault.

## Terminal UI

Run `autho` with no arguments to open the TUI.

| Key | Action |
| --- | --- |
| `/` | Search secrets |
| `↑↓` `PgUp/PgDn` `Home/End` | Move |
| `enter` | Open the selected secret; in the detail view, copy its value |
| `s` / `space` | Reveal or hide the value |
| `c` | Copy the password, note or current OTP code |
| `u` | Copy the username |
| `w` / `o` | Copy / open the URL |
| `n` / `e` / `d` | New / edit / delete (`a` in the delete prompt also deletes linked secrets) |
| `l` | Link or unlink secrets under the selected one |
| `t` | Show and copy the linked OTP's code |
| `1`–`6` | Switch tab: Vault, Groups, Leases, Audit, Integrity, Settings |
| `q` | Quit |
| `ctrl+k` / `?` | Command palette: every action on the current screen, plus jump to any secret |
| `ctrl+l` | Lock now |
| `ctrl+c` | Copy the mouse selection or focused value; press again to quit |
| `ctrl+p` | (unlock screen) Unlock with a passkey or security key |

- Drag with the mouse to select any text, including a revealed value, then press `ctrl+c` to copy it.
- Copying works without extra setup on Windows (`clip`/PowerShell), macOS (`pbcopy`), Wayland (`wl-copy`) and X11 (`xclip`/`xsel`), and falls back to OSC 52 over SSH.
- Password inputs are always masked; `ctrl+r` shows what you typed.
- When editing a secret, `ctrl+r` loads the stored value so you can see and change it; leaving the field empty keeps it.

- A value revealed in the editor hides again after the reveal timeout, when you leave the field, or when the palette opens.
- A secret's linked secrets show on its page; the palette has "Go to" for each one.

## Groups

A group is a named folder for secrets, such as `homelab` or `work`. Each secret is in at most one group. Group names are unique, ignoring case.

```bash
autho groups create homelab
autho secrets add --name proxmox --type password --value ... --group homelab
autho secrets edit --ref nas --group homelab      # move a secret; --no-group takes it out
autho secrets list --group homelab
autho groups list                                 # names and secret counts
autho groups rename homelab lab
autho groups rm lab --yes                         # its secrets become ungrouped, none are deleted
```

`--group` must name an existing group. Groups are created in the Groups tab or with `groups create`, never from the secret form.

- In the TUI, tab `2` lists the groups with their counts, plus `(ungrouped)`. `n` creates a group, `a` adds secrets to it (a searchable list; `enter` adds or removes one, and a secret from another group moves), `e` renames it and `x` deletes it after a confirm. `enter` opens the Vault filtered to the group. The web UI's Groups screen has the same keys. To move a single secret, edit it and pick the group.
- `ctrl+k`, then type a group's name, also opens the Vault filtered to it. While the Vault is filtered, `esc` clears the search first and then the group.
- A group's list shows only the secrets in it. Linked secrets in other groups stay one step away, on the secret's page.
- The web UI has the same Groups screen (key `2`) and palette entries, a group picker in the secret form, and an × on the Vault title to clear the filter.
- Groups are covered by the vault seal: a group added, renamed or moved outside autho shows up in `autho vault verify`. Creating, renaming and deleting a group, and moving a secret, are audited.

## Settings

Press `5` in the TUI (or pick Settings in the palette) for one page with everything configurable:

| Section | What you can do |
| --- | --- |
| Storage | See and copy the vault, config, project and daemon paths; point autho at another vault folder |
| Security | Change the master password, remember it in the OS keychain, set a PIN, turn two-factor codes on or off, add or remove passkeys and security keys, create or revoke the recovery file |
| Behaviour | Reveal timeout, clipboard clear, auto-lock, generated password length and symbols, mouse |
| Agents & services | Default lease TTL, save lease keys in the OS keyring (off by default), daemon session TTL, web UI port, web UI with the TUI (and its address), audit retention |
| About | Version, runtime, OS secret store |

Security changes ask for the master password (and two-factor code) once per visit; the handle is dropped when you leave Settings. Changing the vault folder only changes the setting — move `vault.db` yourself, then restart autho.

The same settings work from the CLI and are saved in `config.json` (`autho config path`):

```bash
autho config show                     # every setting, its value and where it comes from
autho config set revealSeconds 60
autho config unset revealSeconds      # back to the default
autho password change                 # prompts; or --new-password / AUTHO_NEW_MASTER_PASSWORD
```

Environment variables still win over `config.json`: `AUTHO_TUI_REVEAL_SECONDS`, `AUTHO_CLIPBOARD_CLEAR_SECONDS`, `AUTHO_TUI_LOCK_SECONDS` (`0` disables a timer), `AUTHO_AUDIT_RETENTION_DAYS`. `autho config show` names the variable when one is in effect.

## Passkeys And Security Keys

Unlock with Touch ID, Windows Hello, a phone passkey, or a FIDO2 key such as a YubiKey:

```bash
autho passkey add --label yubikey     # opens a one-time page on http://localhost
autho secrets list --passkey          # any command: unlock with the passkey
autho passkey list
autho passkey remove yubikey
```

How it works: WebAuthn runs on a single-use localhost page (random token, Host/Origin checks, strict CSP). The authenticator's PRF extension (hmac-secret) returns a 32-byte value that only it can produce. Autho derives a key from it and wraps the vault root key, the same way the recovery token does. Your master password keeps working.

Notes:

- A passkey unlock replaces the password, PIN and TOTP prompts, because the authenticator already required a biometric or PIN.
- PRF support is needed: recent Chrome or Edge (Windows Hello included), Safari 18+ on macOS, and most FIDO2 security keys. Unsupported setups get a clear error, and nothing is saved.
- Credentials are bound to `localhost` and to this vault; a passkey must be added on each vault separately.

## Build And Release

Build Bun bundles:

```bash
bun run build
```

Build standalone compiled binaries:

```bash
bun run build:compile
```

Run the full quality gate:

```bash
bun run check
```

### npm Publish

The CLI is published as `autho` on npm. To publish a new version:

```bash
bun run build:cli
cd apps/cli && npm publish
```

The package includes the CLI bundle in `dist/autho.js`, `README.md` and npm package
metadata. The bundle also embeds the local web UI; native TUI dependencies install
separately for your platform.

## Upgrading

If you already have a vault from a previous version, just update and run any command:

```bash
bun install -g autho@latest
autho secrets list --password "..."
```

The setup wizard will offer to save your master password to the OS keychain. After that, all commands unlock silently.

A vault from before the vault seal is sealed the first time it is unlocked with the master password, typed or saved in the keychain (passkey and recovery-file unlocks don't seal it). Until then `env`, `exec` and leases refuse to run; `autho vault verify` shows the state.

See [MIGRATION.md](./MIGRATION.md) for full details and legacy import instructions.

## Testing

The Bun end-to-end suite covers the main user flows from real process boundaries:

- vault init and status
- prompt mode create and list
- secret CRUD
- OTP generation
- project mapping, env render or sync, and exec
- lease create and revoke
- audit inspection
- legacy JSON import
- file and folder crypto
- daemon-backed unlock and exec
- local web unlock and secret APIs

Unit and UI tests cover the TUI (masking, reveal, copy, ctrl+c, mouse selection, palette, passkey unlock), clipboard backends, passkey key wrapping, and the passkey ceremony server.

Run it with:

```bash
bun test
```

## Repo Layout

- `apps/cli`: Bun CLI
- `apps/daemon`: local daemon
- `apps/web`: local Bun web UI
- `packages/core`: domain and vault logic
- `packages/crypto`: KDF and encryption helpers
- `packages/storage`: SQLite access and migrations
- `tests/e2e`: process-level user-flow tests

## Agent Usage

Give an agent a **lease key**, not vault unlock credentials. A lease key authenticates
only the approved secrets until its deadline. Keep the local daemon running:

In these examples, `GITHUB_SECRET_REF` and `OPENAI_SECRET_REF` are environment
variables containing your vault entry names or IDs. They are references, never
the credential values themselves.

```bash
# Human: start the daemon in a separate terminal
autho daemon serve

# Human: approve these exact secrets for 15 minutes using normal vault authentication
autho lease create --key --name build-agent --secret "$GITHUB_SECRET_REF" --secret "$OPENAI_SECRET_REF" --ttl 900 --json

# Agent: receive the returned leaseKey through a secure environment reference
# AUTHO_LEASE_KEY is supplied by your launcher, not pasted into shell history
autho exec --map GITHUB_TOKEN=github --map OPENAI_KEY=openai -- node build.js
autho secrets get --ref github --json

# Human: revoke before the deadline
autho lease revoke --lease <id>
```

Issuing a key is the human approval step. Keys permit `secrets get`, `otp code`,
`env render`, `exec`, and `lease show`. Agent commands skip master-password prompts
and saved-master-password lookup, never fall back to a full vault unlock, and cannot
create leases or use daemon administration. An optional `--lease <id>` checks that
the key belongs to the expected lease. Keys are never accepted in argv; use
`AUTHO_LEASE_KEY`, `--lease-key-file <private-file>`, or the keyring flow below.

### Save Lease Keys In This Device's Keyring

The **Save lease keys** setting is under **Agents & services** in the TUI/web UI,
or can be changed with the CLI. It is off by default and applies to newly issued keys:

```bash
# Human
autho config set saveLeaseKeys true
autho lease create --key --secret "$GITHUB_SECRET_REF" --ttl 900 --json
# Returns id, expiry and keyStored: true; the key itself is not printed

# Agent: retrieve only this lease's credential from the OS keyring
autho exec --lease-keyring <lease-id> --map GITHUB_TOKEN=github -- node build.js
autho lease show --lease-keyring <lease-id> --json

# Stop saving future keys; existing grants still expire or can be revoked
autho config set saveLeaseKeys false
```

Only the lease key is saved in the `autho.lease` keyring service. Its cleanup index
contains lease IDs and deadlines, never credentials. If saving fails, issuance fails
and a newly created lease is revoked; there is no plaintext-file fallback. The daemon
checks every request against the current lease, its original deadline and approved
secret IDs, plus the vault integrity seal. Expiry or revocation denies further reads
immediately; the daemon removes saved keys on its next sweep (normally within a
second). If the keyring is unavailable it retries. Expired keys are also cleaned on
the next daemon start or when an agent next retrieves an expired key. Restarting the daemon invalidates all its issued keys and
cleans up saved keys; the human must issue new ones.

New `lease create --key` grants include only the named secrets. To issue or replace a
key for a lease created earlier through the CLI, TUI or web UI:

```bash
autho lease key --lease <id> --json
```

This keeps the original deadline and snapshots the currently covered secrets,
including existing links. Replacement invalidates the previous key. Linking more
secrets later never widens an issued key; unlinking removes access immediately.
Use `lease show` with the agent credential to inspect its current coverage.

**Boundary:** values already delivered to an agent or child process cannot be recalled.
Expiry does not stop an already running command or invalidate the token at its provider.
`exec` runs locally in the agent's process, not inside the daemon, and omits the lease
key and master-password environment variable from the child environment. Programs
can still load their own `.env` files. These credentials are an API boundary, not an
OS sandbox: a process with access to the human's keyring/admin credentials or daemon
memory can bypass it. Isolate untrusted agents from those resources. Provider-side
temporary credentials or a service-specific proxy are needed to enforce expiry on
external use without handing out the underlying secret.

### Proxy-only access for agents

Use a proxy grant when a tool needs to call an API without reading the provider
token. Start `autho daemon serve` as the owner. Choose a trusted HTTPS operation
and a password secret containing its API token. Capture the output privately.
The result includes the lease `id` and a short-lived `leaseKey`.

```bash
autho proxy create --secret github --url https://api.github.com/user \
  --method GET --auth bearer --ttl 300 --json
```

Choose `bearer` for Authorization or one of `x-api-key`, `api-key` and
`x-goog-api-key` for a raw header. For private PKI add `--ca-file ca.pem`.
For upstream mTLS add `--client-cert-file client-chain.pem --client-key-file client.key`.
Use matching PEM files and an unencrypted private key readable only by the owner.
The owner CLI sends the PEM data to the local daemon at issuance. The grant lives
in memory until expiration, revocation or restart. Reissue to rotate certificates.
Server certificate and hostname verification stay enabled.

Deliver only the proxy key through `AUTHO_LEASE_KEY` or a protected
`--lease-key-file`. Keep the vault, daemon admin state, owner keyring and PEM
files outside the agent's reach. The agent needs the public daemon endpoint
file (`<state-file>.endpoint.json`) and loopback connectivity.

```bash
# Agent, with AUTHO_LEASE_KEY supplied securely
autho proxy request
autho proxy exec -- curl -sS https://api.github.com/user

# For a separately approved POST operation
printf '%s' '{"message":"hello"}' | autho proxy request --stdin

# Owner
autho audit list --lease <id>
autho lease revoke --lease <id>
```

- `proxy request` returns JSON with `status`, `data` and `requestId`. Check
  the upstream status. Error bodies and response headers are withheld.
- `proxy exec` needs OpenSSL 1.1.1+ on PATH. It starts an authenticated loopback
  HTTP/1.1 proxy for one child, sets uppercase and lowercase HTTP_PROXY and
  HTTPS_PROXY, and clears bypass lists. The child receives a temporary proxy
  password and a public, host-specific certificate. Trust is scoped to the
  child via NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, REQUESTS_CA_BUNDLE and
  CURL_CA_BUNDLE. With Windows Schannel curl, pass `--cacert` using the child's
  CURL_CA_BUNDLE path. Never disable verification or install a system CA.
- Clients must support authenticated proxy URLs and the supplied certificate.
  HTTPS CONNECT terminates locally for the approved host. Plain HTTP to the
  matching URL travels in cleartext on loopback and is upgraded to HTTPS
  upstream. Prefer HTTPS. Other proxy destinations are denied. Tools that
  ignore proxy settings can still make direct calls without Autho credentials.
- Both modes pin the exact method, path and query. Use only non-secret URLs.
  The agent controls the POST JSON object. Incoming headers are discarded.
  Requests must fit the daemon's 128 KiB envelope. Successful responses are
  JSON up to 1 MiB or HTTP 204. No redirects, streaming or arbitrary tunnels.
- Approve only trusted endpoints whose **entire operation** is safe to delegate.
  Avoid debug, echo, arbitrary forwarding and credential-issuing APIs. Autho
  blocks literal token echoes, but a service can transform or disclose credentials
  or return sensitive data. Revocation cannot undo a request already dispatched.
  Run untrusted agents under separate OS permissions. Proxying is not a sandbox.

### Existing Owner-Authenticated Leases

The original `lease create` (without `--key`) and `exec --lease <id>` flows remain
available for the vault owner and still require vault authentication. These leases
cover linked secrets live. They are not standalone agent credentials:

```bash
# After saving to OS keychain via `autho init` — no env var needed
autho lease create --secret github --secret openai --ttl 300 --json
autho exec --lease <id> --map GITHUB_TOKEN=github --map OPENAI_KEY=openai -- node build.js
autho lease revoke --lease <id>
```

A lease also covers the secrets linked to its secrets, read live: link a new OTP to `github`
mid-task and the agent can read it right away; unlink it and access stops. Use `--no-links` to
lease only the named secrets, and `lease show` to see what a lease can read now.

```bash
autho link github github-otp              # show github-otp on github's page
autho secrets get --ref github --links
autho lease show --lease <id>
autho unlink github github-otp
autho secrets rm --ref github --with-linked   # also delete linked secrets no other secret links to
```

The audit log shows what was read, changed, injected and by which interface:

```bash
autho audit list --source web             # only what the web UI did
autho audit list --lease <id-or-name>     # everything done through a lease
autho audit list --secret github          # reads, edits, leases and env/exec runs that used github
autho audit list --type secret. --limit 200
```

If the vault file is edited outside autho, `env`, `exec` and writes stop with an error:

```bash
autho vault verify            # what changed (exit code 2 when tampered)
autho vault reseal            # undo the changes, revoke all leases, re-sign
autho vault reseal --accept   # the change was yours: re-sign as is
```

`reseal` puts renamed, edited or deleted rows back from the copies the seal signed, and drops rows that were added. If the seal's own list of rows was edited too, it only drops added or changed links and leases and lists the rest for you to check. Copies are kept from the first write after upgrading.

If the OS secret store is unavailable (headless CI, Docker), fall back to the env var:

```bash
export AUTHO_MASTER_PASSWORD="..."
```

Store arbitrary named secrets in the OS secret store directly:

```bash
autho os-secrets set --name my-token --value ghp_xxx
autho os-secrets get --name my-token
autho os-secrets delete --name my-token
```

## Current Scope

This release is intended to be stable for local-first Bun usage and parity with the legacy vault workflows. Planned future work includes richer agent policy management and a fuller dashboard.
