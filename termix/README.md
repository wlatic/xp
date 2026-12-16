# xp with Termix sync and remote SSH fallback

Manage hosts and credentials on the Termix website, then type `xp` in Ghostty on Linux. For a directly reachable host, `xp` opens one OpenSSH session using the saved Termix credential. If the laptop cannot reach the host, `xp` opens the session through the remote Termix server in the same terminal. Neither route needs the Termix desktop app running.

If you used an earlier version with Mosh, run the updater once on your laptop. The launcher no longer checks for Mosh or installs packages on either machine. Existing Mosh installations can stay in place. Enable Tmux Monitor for hosts where you want persistent sessions.

Setup downloads an initial copy of your hosts and credentials. A user timer refreshes it daily; `xp` also attempts a refresh before connecting. Refresh has a five-second total deadline. If the server is unavailable, the last complete encrypted copy remains usable. `xp --offline` skips the server entirely.

Direct SSH still requires a route from your computer to the target. The remote Termix route requires the remote service, its home tunnel, and a Termix CLI login to be available.

## Resume work after a network drop

On each Linux server where you want persistence, install tmux once and enable
**Tmux Monitor** for its SSH entry in Termix. Leave **Auto-Tmux** off to avoid
a second session picker. The next inventory refresh picks up the change.
The first time you connect to a new host through Termix, verify its host key
in the web terminal. The 1.0.x CLI cannot handle that first-use prompt.

| Command | What opens |
|---|---|
| `xp docker` | The `xp` session for that server and Unix account, created if needed |
| `xp docker --new` | A separate session with a generated name printed on screen |
| `xp docker --session deploy` | The session named `deploy`, created if needed |
| `xp docker --no-reconnect` | The same session with automatic retries off |
| `xp docker --plain` | An ordinary login without the xp tmux wrapper |
| `xp docker --via-termix` | The same session through Termix, useful on overlapping private networks |

To keep work running, press **Ctrl+B**, release, then press **D** (the default
tmux binding). To end the shell, type `exit`. Neither action triggers a retry.
To resume from the browser, sign in on a trusted device, open **Tmux Monitor**,
select the same server and account, then attach to **xp** or your named session.
A regular web terminal also works. Run `tmux new-session -A -s xp` there.
Anyone with access to the same server account can share its tmux sessions.

When the SSH or Termix client reports a lost connection during a session,
xp retries the same route and exact name, with waits of 2, 4, 8, 16, 30 and
30 seconds. Ctrl+C during the wait cancels. A retry only attaches to an
existing session. It never replays your commands. Authentication failures,
expired CLI logins and problems before tmux starts can require manual action.
If the CLI is still waiting for a dead connection, you can reopen xp in another
terminal. Reopen the same session manually after a longer outage or switching
networks. The server must still be running and keep the tmux process alive.
A reboot or killing the session ends the running programs.

Hosts without Tmux Monitor, including old cached records, use ordinary SSH
unless you explicitly request a session. Missing tmux or an existing tmux
environment keeps the first connection in the shell. No packages are installed
at login. Use `--direct --plain` for emergency direct access.

## Remote command-line access

For Termix 2.9.1 and 26.12.1, enable SSH Terminal and Tmux Monitor on the
server. Termix 26.12.1 also needs the **Sync** plugin enabled to refresh
the encrypted host cache.
Both CLI 1.0.2 and 1.4.0 resumed a running tmux session after a connection
drop in testing on Termix 26.12.1. Keep your current CLI login if it works.

For a fresh installation with a Termix password, use your own server URL.

```bash
npm install -g @termix-ssh/cli@1.4.0 && termix login --url https://termix.homenet.house
```

On Termix 2.7.1 use `@termix-ssh/cli@1.0.2`. CLI 1.4.0's `--sso` flag
cannot read the provider list returned by Termix 2.9.1 and 26.12.1. If you
sign in through Authentik and your CLI session expires, you can still use the
Termix web terminal to resume your tmux session. The CLI requires a session
login for interactive SSH. An API key alone can sync the inventory.

The login uses your Termix account. Verify keyring storage on your system, as
the CLI may store its token in its local config if keyring support is missing. The
CLI session expires periodically and may ask you to sign in again. This is a
separate login from `xp`'s API key. No desktop app or background CLI service is
needed. When `xp` finds that the laptop cannot reach the chosen target directly,
it matches that exact host in Termix and runs `termix ssh` through the remote
server; the shell appears in the current Ghostty tab. The remote server then
uses the existing home tunnel. It will refuse ambiguous host matches.

Use `xp --via-termix` to force a server-side session, or `xp --direct` to force
your laptop's OpenSSH (including any configured `ProxyJump`) without checking direct reachability.
`xp --offline` also forces direct SSH because it skips contacting Termix. The server-side
session uses Termix's saved host credential and host-key record; it does not
copy or expose that credential to the laptop. If the remote server or home
tunnel is down while you are away, cached host details alone cannot reach a
private home address.

## Install

Requires Linux, Python 3.10+, Python's `venv`/pip support, OpenSSH, and an unlocked Secret Service keyring such as GNOME Keyring. Node.js/npm and the official Termix CLI are only needed for remote terminal sessions through the server. The installer uses a private virtual environment for its Python dependencies. It requires no root privileges and does not modify your shell startup files.

1. In Termix, create an API key for your account. Keep it ready for the hidden setup prompt. Termix API keys currently grant access to your account's data; the app does not offer a read-only sync scope.
2. From this directory run:

   ```bash
   python3 install.py --setup --activate
   ```

3. Enter your Termix HTTPS website URL and API key when prompted.
4. Ensure `~/.local/bin` appears before other command directories on your PATH, then run:

   ```bash
   hash -r
   type -a xp
   xp --offline --check
   xp --offline
   ```

The installer verifies the initial encrypted copy before replacing a user-local `xp`. It preserves an existing file or symlink under a timestamped `xp.before-termix-*` name and prints its location. An existing `xp` elsewhere stays untouched. A shell alias or function named `xp` can still take precedence; `type -a xp` reveals that.

To try it without changing `xp`, omit `--activate` and use `xp-termix`. To skip the daily timer, add `--no-timer`.

## Update an existing installation

From the new release's `termix/` directory, run:

```bash
python3 install.py --activate
hash -r
```

This keeps your existing keyring credentials and encrypted cache. It checks the local copy before activating the updated command; you do not need `--setup` again.

The interactive picker now shows the folders from Termix as a hierarchy, with one continuous set of host numbers:

```text
Personal
  Docker
      1) Build server  admin@192.0.2.10:22
  Proxmox
      2) Hypervisor  root@192.0.2.20:22
Work
  Docker
      3) Deployment server  deploy@198.51.100.10:22
```

Filters search host names, addresses, usernames, folders and tags. Each term prefers all case-insensitive literal matches; fuzzy matching is used only when that term has no literal match. Multiple terms use AND matching regardless of their order. This lets `xp ai` select an AI host without unrelated subsequence matches in migration tags. Matching hosts stay grouped under their folder headings; their order within each folder follows match quality. A single matching host still connects immediately.

## Commands

```bash
xp                         # refresh, show picker, connect in the current terminal
xp prox root               # AND fuzzy filters; one match connects immediately
xp --offline               # connect using only the local copy
xp --list                  # safe JSON metadata; no passwords or private keys
xp --all --list            # include disabled/unsupported hosts and reasons
xp --sync                  # require a successful refresh, then exit
xp --check                 # refresh/status check; no SSH connection
xp --offline --check       # inspect the local copy without any server request
xp --setup                 # configure/reconfigure URL and key, requiring an initial copy
```

A failed automatic refresh prints a short notice and uses the previous copy. An explicit `--sync` fails instead of reporting stale data as refreshed. New or changed credentials only become available offline after a successful refresh. Successful sync also applies removals made on the website. Interrupted, malformed, incomplete, or overlapping refreshes preserve the previous usable copy.

The picker hides hosts with SSH explicitly disabled or missing credentials. The web terminal button and old "Needs credentials" names or tags do not control native SSH eligibility. It supports direct SSH with saved passwords and private keys, including encrypted keys with saved or interactively entered passphrases. Saved credential usernames follow Termix's host override rules.

OpenSSH verifies server host keys normally. The first connection asks you to verify/accept the host fingerprint; changed host keys are rejected. Existing OpenSSH `known_hosts` is used. SSH configuration from your normal OpenSSH files still applies. The wrapper selects the exported host, port, username and saved authentication explicitly.

Your normal remote shell startup files and commands such as `ai` continue to work. XPipe-only prompt customization, injected init scripts and temporary starship installations are not copied or executed. Termix desktop session recordings, Docker/Proxmox consoles, file-manager actions, shared-host overrides, SSH certificates, Warpgate/Vault/OPKSSH, SOCKS, jump hosts, forced keyboard-interactive authentication and port knocking are outside this adapter's scope. Unsupported transports/authentication are marked unavailable rather than silently bypassed.

## Optional primary and standby servers

After updating with `python3 termix/install.py --activate`, existing users can set
an ordered server pair without repeating setup or entering another API key:

```sh
xp --servers https://termix-primary.example.com https://termix-standby.example.com
```

This requires the standby to be a verified full-data clone of the primary, including
the existing API key and owner identity. It is not for two unrelated Termix accounts.
The primary must be reachable for this configuration step; the standby can remain
cold. The command verifies a complete primary inventory and authenticated account,
compares the previous account when known/reachable, then changes only the server
configuration. The original encryption identity, keyring entries and cached data
remain intact. Installation and endpoint changes are performed by you locally.

Every normal `xp` invocation then tries the primary, the standby, and finally its
existing encrypted cache. Both network attempts share a five-second total deadline:
the primary receives up to 3.5 seconds, and the standby receives the remaining time.
Every response must come from the same server and pass account and snapshot
validation before a cache update. This includes each page of the sync feed.
Slow requests cannot delay the deadline or write data later. Account identity is
checked even for an empty inventory. A failed, partial or unauthorized response
cannot overwrite the cache. `--offline` skips both servers and
`--sync` reports failure when neither provides a usable refresh.

The standby gate must attach identical `X-Termix-Snapshot-Time` and
`X-Termix-Snapshot-SHA256` headers to its account and inventory responses. Missing,
inconsistent or implausibly future snapshot metadata is rejected. An older standby
snapshot never replaces a newer client cache: ordinary connections keep that newer
copy, while explicit `--sync` reports the stale snapshot instead of claiming success.
Existing single-server configurations continue working without these headers.

## Daily sync and local security

```bash
systemctl --user status xp-termix-sync.timer
systemctl --user start xp-termix-sync.service
journalctl --user -u xp-termix-sync.service --since today
```

The daily timer uses `OnCalendar=daily`, a short randomized delay, and `Persistent=true` for missed runs. It runs in your user session and needs your keyring unlocked. A locked keyring or unavailable server causes that run to fail without deleting the cache. It does not create a permanent background app or enable systemd lingering.

API credentials and the encryption master key are stored in Linux Secret Service. There is no plaintext keyring fallback. Host snapshots use AES-256-GCM authenticated encryption in owner-only files under `$XDG_DATA_HOME/xp-termix` (normally `~/.local/share/xp-termix`). The URL and a random account identifier live under `$XDG_CONFIG_HOME/xp-termix`; they contain no secrets. Private SSH keys are held in a Linux memory file during a connection, and passwords/passphrases reach OpenSSH through a protected local askpass socket. Secrets are not written to command arguments, environment variables or plaintext cache files.

The Linux keyring must remain available even when the central server is offline. Test `xp --offline` in a fresh terminal with Termix desktop fully quit and the central server temporarily unreachable before relying on this fallback.

## Roll back

Disable the timer:

```bash
systemctl --user disable --now xp-termix-sync.timer
```

Restore the timestamped `xp.before-termix-*` file reported by the installer to `~/.local/bin/xp`. If no user-local `xp` existed before, remove only the newly installed `~/.local/bin/xp` and let the original PATH command take precedence. Run `hash -r` and `type -a xp` afterward. The original XPipe application and its data are untouched.

## Implementation and verification

The adapter reads `/users/me`, `/host/db/host` and `/sync/v2/changes`. It checks
the sync account and host list, follows all pages, resolves saved credentials by
sync ID and reads plugin settings for tmux. Older servers use `/sync/hosts` and
`/sync/sshCredentials`. A nonblocking lock keeps concurrent updates from replacing
one another. Sync uses the saved API key and sends only GET requests. Direct
SSH uses the encrypted cache.

Tested on Termix 2.7.1, 2.9.1 and 26.12.1-full. Run the tests from this directory.

```bash
python3 -m unittest discover -s . -p 'test_*.py'
```

An isolated actual Termix backend and SSH server were used to verify API-key data access after backend restart, saved-password SSH, encrypted-private-key SSH and continued SSH from an encrypted cache after the backend stopped. Separate-process Secret Service save/load and unknown/changed SSH host-key handling were also verified in the isolated environment. The final installation, desktop keyring unlock behavior, daily timer and network reachability still require verification on your own Linux computer.

### Update an existing Linux installation

Run this in a local Linux terminal. This updates only xp and checks sync.
It preserves the installed Termix CLI and its login.

```bash
bash -o pipefail -c 'curl -fsSL https://raw.githubusercontent.com/wlatic/xp/feat/termix-offline/termix/update.sh | bash' && xp --sync
```

The updater downloads the current `feat/termix-offline` source into a temporary
directory and runs the same installer with `--activate`. Saved credentials,
configuration and the encrypted host cache are preserved. To select an immutable
release, download the script and run `XP_REVISION=<full-commit> bash update.sh`.
