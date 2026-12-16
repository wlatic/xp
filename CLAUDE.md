# xp

The root `xp` is the original XPipe launcher. The `termix/` adapter is the Linux
Termix-backed launcher, installed with `python3 termix/install.py --activate`.
Updating preserves keyring credentials and the encrypted cache.

## Transport

Use one native OpenSSH session for reachable hosts. Do not probe for optional
transports or install packages during a connection. Keep `--direct` and
`--offline` on OpenSSH without a reachability check. For unreachable hosts
or `--via-termix`, use the official Termix CLI. Keep normal SSH host key checks.
Keep passwords off command lines and out of the environment. Private keys
remain in memfd and askpass uses a protected local socket.

## Persistent sessions

Use the Termix Tmux Monitor flag for per-host opt-in, default session `xp`.
Keep the web Auto-Tmux option separate. Read both legacy host fields and the
tmux-monitor and ssh-terminal plugin settings. Termix 2.7.1 uses CLI 1.0.x.
CLI 1.4.0 requires a working session for SSH. Its SSO discovery fails on
2.9.1 and 26.12.1. Use a single interactive
`--command` to create or attach. A closed WebSocket can report status zero.
Test abrupt loss and deliberate exit separately. Retry only an established
session on the same route with an exact name. Never replay input, run package
installs, replace a missing session on retry, or alter tmux defaults.

## Inventory

Termix 2.9.1 and newer use the paginated Sync v2 API. On 26.12.1 the Sync
plugin must be enabled. Keep the legacy 2.7.1 table fallback, owner and
standby snapshot checks, and five-second deadline. Only promote a complete
authenticated inventory to the encrypted cache.

## Verification

Run `python3 -m unittest discover -s termix -p 'test_*.py'` from repository root.
Cover saved credentials, SSH exit status, remote routing and the updater.
Follow `termix/README.md` for installation and deployment limitations.

## Updating

`termix/update.sh` downloads the feature branch (or `XP_REVISION` immutable ref)
and invokes `install.py --activate` without setup or sudo, cleaning temporary
files on success or failure. Keep existing credentials/cache intact.
