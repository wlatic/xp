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

## Verification

Run `python3 -m unittest discover -s termix -p 'test_*.py'` from repository root.
Cover saved credentials, SSH exit status, remote routing and the updater.
Follow `termix/README.md` for installation and deployment limitations.

## Updating

`termix/update.sh` downloads the feature branch (or `XP_REVISION` immutable ref)
and invokes `install.py --activate` without setup or sudo, cleaning temporary
files on success or failure. Keep existing credentials/cache intact.
