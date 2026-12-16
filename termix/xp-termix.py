#!/usr/bin/env python3
"""Native SSH picker with an encrypted, one-way Termix cache. No desktop app required."""
import argparse
import base64
from datetime import datetime, timezone
import math
import getpass
import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import queue
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import tty
import time
import urllib.error
import urllib.parse
import urllib.request

SERVICE = 'xp-termix'
MAX_BYTES = 16 * 1024 * 1024
CASCADE_TIMEOUT = 5.0


class Error(Exception):
    pass


def paths():
    config = Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / SERVICE
    data = Path(os.environ.get('XDG_DATA_HOME', Path.home() / '.local' / 'share')) / SERVICE
    return config, data


def private_dir(path):
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise Error('Private configuration directory must be owned by you and not a symlink.')
    path.chmod(0o700)


def atomic_write(path, payload):
    private_dir(path.parent)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.pending-')
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def keyring_backend():
    try:
        from keyring.backends.SecretService import Keyring
        backend = Keyring()
        if backend.priority <= 0:
            raise ValueError()
        return backend
    except Exception:
        raise Error('An unlocked Linux Secret Service keyring is required (GNOME Keyring or compatible). No plaintext fallback is used.') from None


def read_config():
    try:
        cfg = json.loads((paths()[0] / 'config.json').read_text())
        validate_url(cfg['url'])
        if not isinstance(cfg['account'], str) or not re.fullmatch('[a-f0-9]{32}', cfg['account']):
            raise ValueError()
        if 'servers' in cfg:
            validate_servers(cfg['servers'])
        if 'servers' in cfg or 'owner_id' in cfg:
            if not isinstance(cfg.get('owner_id'), str) or not cfg['owner_id']:
                raise ValueError()
        return cfg
    except (OSError, ValueError, KeyError, TypeError):
        raise Error('Run xp-termix --setup first.') from None


def load_secrets(cfg):
    try:
        value = keyring_backend().get_password(SERVICE, cfg['account'])
        stored = json.loads(value or '')
        key = base64.b64decode(stored['cache_key'], validate=True)
        if len(key) != 32 or not isinstance(stored['api_key'], str) or not stored['api_key']:
            raise ValueError()
        return stored['api_key'], key
    except Error:
        raise
    except Exception:
        raise Error('Cannot unlock the xp Termix credentials in your Linux keyring. Unlock it, or rerun --setup.') from None


def validate_url(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise Error('Use an HTTPS Termix base URL without credentials, query or fragment.')
    return url.rstrip('/')


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Error('Termix redirected the export request; check the configured base URL.')


def resolve_rows(hosts, credentials):
    by_id = {}
    for credential in credentials:
        if not isinstance(credential, dict) or not isinstance(credential.get('syncId'), str) or not credential['syncId'] or credential['syncId'] in by_id:
            raise Error('Invalid or duplicate credential sync ID; existing cache preserved.')
        by_id[credential['syncId']] = credential
    resolved = []
    seen = set()
    for row in hosts:
        if not isinstance(row, dict) or not isinstance(row.get('syncId'), str) or not row['syncId'] or row['syncId'] in seen:
            raise Error('Invalid or duplicate host sync ID; existing cache preserved.')
        seen.add(row['syncId'])
        host = dict(row)
        if host.get('authType') == 'credential':
            reference = host.get('credentialSyncId')
            if reference:
                if reference not in by_id:
                    raise Error('A saved credential is missing from sync; existing cache preserved.')
                credential = by_id[reference]
                # Same username/password precedence as Termix credential-username.ts.
                if not host.get('overrideCredentialUsername') and not (host.get('username') or '').strip():
                    host['username'] = credential.get('username')
                if not (host.get('password') or '').strip():
                    host['password'] = credential.get('password')
                host['key'] = credential.get('key') or credential.get('privateKey')
                host['keyPassword'] = credential.get('keyPassword')
                host['certPublicKey'] = host.get('certPublicKey') or credential.get('certPublicKey')
                host['credentialAuthType'] = credential.get('authType')
        resolved.append(host)
    return normalize_hosts({'hosts': resolved})


def validate_servers(servers):
    if not isinstance(servers, list) or len(servers) != 2 or any(not isinstance(url, str) for url in servers):
        raise Error('Configure exactly two HTTPS server origins: primary then standby.')
    urls = [validate_url(url) for url in servers]
    if len(set(urls)) != 2 or any(urllib.parse.urlsplit(url).path not in ('', '/') for url in urls):
        raise Error('Primary and standby must be distinct HTTPS origins without URL paths.')
    return urls


def request_json(url, api_key, path, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise Error('Server attempt timed out.')
    request = urllib.request.Request(url + path, headers={'Authorization': 'Bearer ' + api_key, 'Accept': 'application/json'})
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(request, timeout=remaining) as response:
        raw = response.read(MAX_BYTES + 1)
        headers = {name.lower(): value for name, value in response.headers.items()}
    if len(raw) > MAX_BYTES:
        raise Error('Termix response exceeds the supported size.')
    return json.loads(raw), headers


def bounded_result(work, timeout):
    results = queue.Queue(maxsize=1)
    def run():
        try:
            results.put((work(), None))
        except Error as exc:
            results.put((None, exc))
        except Exception:
            results.put((None, Error('Termix server unavailable or returned invalid data.')))
    threading.Thread(target=run, daemon=True).start()
    try:
        result, error = results.get(timeout=max(0, timeout))
    except queue.Empty:
        raise Error('Termix server attempt timed out.') from None
    if error:
        raise error
    return result


def response_owner(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get('userId'), str) or not payload['userId']:
        raise Error('Termix did not identify the authenticated account.')
    return payload['userId']


def standby_generation(headers, now):
    stamp = headers.get('x-termix-snapshot-time')
    digest = headers.get('x-termix-snapshot-sha256')
    try:
        parsed = datetime.fromisoformat(stamp.replace('Z', '+00:00'))
        if parsed.tzinfo is None or not re.fullmatch('[a-f0-9]{64}', digest or ''):
            raise ValueError()
        value = parsed.timestamp()
        if not math.isfinite(value) or value <= 0 or value > now + 30:
            raise ValueError()
    except (AttributeError, TypeError, ValueError, OverflowError):
        raise Error('Standby lacks a valid verified snapshot time and hash.') from None
    return value, digest


def sync_path(cursor):
    return f'/sync/v2/changes?cursor={cursor}&types=accountProfile,hosts,sshCredentials'


def read_parallel(read, paths, deadline):
    # Workers share one origin and deadline. Only the caller can promote data.
    results = queue.Queue(maxsize=len(paths))
    def worker(path):
        try:
            results.put((path, read(path), None))
        except Exception as exc:
            results.put((path, None, exc))
    for path in paths:
        threading.Thread(target=worker, args=(path,), daemon=True).start()
    responses = {}
    for _ in paths:
        try:
            path, response, error = results.get(timeout=max(0, deadline-time.monotonic()))
        except queue.Empty:
            raise Error('Termix server attempt timed out.') from None
        if error:
            raise error
        responses[path] = response
    return [responses[path] for path in paths]


def sync_v2(first, inventory, owner, read):
    # Termix holds one current record (or tombstone) per sync ID. Rebuild
    # from zero on every refresh so an interrupted page never becomes a cache.
    tables = {'accountProfile': {}, 'hosts': {}, 'sshCredentials': {}}
    cursor, page, size = 0, first, 0
    seen = set()
    while True:
        if (not isinstance(page, dict) or not isinstance(page.get('changes'), list)
                or type(page.get('hasMore')) is not bool or type(page.get('nextCursor')) is not int):
            raise Error('Incomplete Termix sync page.')
        size += len(json.dumps(page, ensure_ascii=False).encode())
        if size > MAX_BYTES:
            raise Error('Termix sync exceeds the supported size.')
        last = cursor
        for change in page['changes']:
            if (not isinstance(change, dict) or change.get('entityType') not in tables
                    or not isinstance(change.get('syncId'), str) or not change['syncId']
                    or type(change.get('seq')) is not int or change['seq'] <= last
                    or type(change.get('deleted')) is not bool):
                raise Error('Invalid Termix sync record.')
            last = change['seq']
            table, uid, row = tables[change['entityType']], change['syncId'], change.get('row')
            identity = (change['entityType'], uid)
            if identity in seen:
                raise Error('Termix inventory changed during sync.')
            seen.add(identity)
            if change['deleted']:
                if row is not None:
                    raise Error('Invalid Termix deletion.')
                continue
            if (not isinstance(row, dict) or row.get('syncId') != uid
                    or row.get('userId', owner) != owner or row.get('secretWithheld')):
                raise Error('Missing, withheld or mismatched Termix data.')
            table[uid] = row
        if last != page['nextCursor'] or (page['hasMore'] and last == cursor):
            raise Error('Invalid Termix sync cursor.')
        if not page['hasMore']:
            break
        cursor = last
        page = read(sync_path(cursor))

    profiles = list(tables['accountProfile'].values())
    if len(profiles) != 1 or profiles[0].get('remoteUserId') != owner:
        raise Error('Termix sync account identity differs from the authenticated account.')

    # A server can skip a row that failed to serialize. Compare the full
    # owner inventory and secret-presence flags before replacing a good cache.
    if not isinstance(inventory, list):
        raise Error('Missing Termix host inventory.')
    expected = {}
    for item in inventory:
        if not isinstance(item, dict):
            raise Error('Invalid Termix host inventory.')
        if item.get('isShared') or item.get('localOnly'):
            continue
        uid = item.get('syncId')
        if item.get('userId') != owner or item.get('ownerId', owner) != owner or uid in expected:
            raise Error('Invalid Termix inventory identity.')
        expected[uid] = item
    if expected.keys() != tables['hosts'].keys():
        raise Error('Termix sync omitted hosts or the inventory changed.')
    hosts = resolve_rows(tables['hosts'].values(), tables['sshCredentials'].values())
    for uid, host in zip(tables['hosts'], hosts, strict=True):
        if expected[uid].get('credentialId') and not tables['hosts'][uid].get('credentialSyncId'):
            raise Error('Termix omitted a saved credential reference.')
        for flag, field in [('hasKey', 'key'), ('hasKeyPassword', 'keyPassword'), ('hasPassword', 'password')]:
            if expected[uid].get(flag) and not host[field]:
                raise Error('Termix withheld a saved credential. Previous cache preserved.')
    return hosts


def download_candidate(url, api_key, owner_id, *, standby=False, timeout=5):
    deadline, started = time.monotonic() + timeout, time.time()
    def fetch():
        def request(path):
            try:
                return request_json(url, api_key, path, deadline)
            except urllib.error.HTTPError as exc:
                if path == sync_path(0) and exc.code == 404:
                    return None  # Termix 2.7 has only the two legacy tables.
                if path in ('/sync/hosts', '/sync/sshCredentials') and exc.code == 404:
                    raise Error('Termix sync unavailable. Check that the Sync plugin is enabled.') from None
                raise Error(f'Termix refresh failed (HTTP {exc.code}).') from None

        me, first, inventory = read_parallel(request, ('/users/me', sync_path(0), '/host/db/host'), deadline)
        owner = response_owner(me[0])
        if owner_id and owner != owner_id:
            raise Error('Termix account identity differs from the configured primary.')
        generation = standby_generation(me[1], started) if standby else None
        def payload(response):
            data, headers = response
            if standby and standby_generation(headers, started) != generation:
                raise Error('Standby changed snapshot during refresh; previous cache preserved.')
            return data

        if first is not None:
            hosts = sync_v2(payload(first), payload(inventory), owner, lambda path: payload(request(path)))
        else:
            rows = []
            for data in read_parallel(lambda path: payload(request(path)), ('/sync/hosts', '/sync/sshCredentials'), deadline):
                if not isinstance(data, dict) or not isinstance(data.get('rows'), list):
                    raise Error('Incomplete Termix inventory; previous cache preserved.')
                if any(not isinstance(row, dict) or row.get('userId') != owner for row in data['rows']):
                    raise Error('Termix inventory contains a different account identity.')
                rows.append(data['rows'])
            hosts = resolve_rows(*rows)
        metadata = {'source': url, 'data_time': generation[0] if standby else started, 'owner_id': owner}
        if standby:
            metadata['snapshot_sha256'] = generation[1]
        return hosts, metadata
    return bounded_result(fetch, timeout)


def download_servers(cfg, api_key, cached):
    deadline = time.monotonic() + CASCADE_TIMEOUT
    errors = []
    for index, url in enumerate(cfg['servers']):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        budget = min(CASCADE_TIMEOUT * 0.7, remaining) if index == 0 else remaining
        try:
            hosts, metadata = download_candidate(url, api_key, cfg['owner_id'], standby=index > 0, timeout=budget)
            previous_time = cached.get('data_time', cached['updated_at']) if cached else 0
            if index > 0 and metadata['data_time'] < previous_time:
                raise Error('Standby snapshot is older than the existing encrypted cache.')
            return hosts, metadata
        except Error as exc:
            errors.append(str(exc))
    raise Error(errors[-1] if errors else 'Termix refresh exceeded the five-second total deadline.')


def configure_servers(cfg, api_key, servers):
    urls = validate_servers(servers)
    expected = cfg.get('owner_id')
    if not expected and cfg['url'] != urls[0]:
        deadline = time.monotonic() + 2.5
        try:
            expected = bounded_result(lambda: response_owner(request_json(cfg['url'], api_key, '/users/me', deadline)[0]), 2.5)
        except Error:
            pass  # Explicit user-selected URLs permit first trust if old source is down.
    _, metadata = download_candidate(urls[0], api_key, expected, timeout=CASCADE_TIMEOUT)
    updated = dict(cfg, servers=urls, owner_id=metadata['owner_id'])
    # Keep legacy url/AAD, account, keyring and encrypted cache byte-for-byte.
    atomic_write(paths()[0] / 'config.json', json.dumps(updated).encode())
    print('Server order saved: primary, standby, then encrypted cache. Credentials and cached data preserved.')


def clean(value):
    return ''.join(c if c.isprintable() else ' ' for c in str(value or ''))


def nonempty_config(value):
    if isinstance(value, str):
        try:
            return bool(json.loads(value))
        except ValueError:
            return bool(value)
    return bool(value)


def normalize_hosts(payload):
    if not isinstance(payload, dict) or not isinstance(payload.get('hosts'), list):
        raise Error('Unexpected Termix export; existing cache preserved.')
    hosts = []
    for row in payload['hosts']:
        if not isinstance(row, dict):
            raise Error('Invalid Termix host record; existing cache preserved.')
        # Stable sync references have been resolved inline. Preserve only fields needed
        # for direct SSH, not arbitrary remote snippets or terminal configuration.
        host = {field: row.get(field) for field in ('name', 'ip', 'port', 'username', 'folder', 'tags', 'authType', 'password', 'key', 'keyPassword')}
        # Use the same opt-in as the web monitor. A stale cache stays plain.
        plugins = row.get('pluginSettings') or {}
        if not isinstance(plugins, dict) or any(not isinstance(plugins.get(name, {}), dict)
                                                for name in ('tmux-monitor', 'ssh-terminal', 'warpgate', 'vault')):
            raise Error('Invalid Termix plugin settings.')
        monitor = plugins.get('tmux-monitor', {})
        host['tmux'] = monitor.get('enableTmuxMonitor', row.get('enableTmuxMonitor')) in (True, 1)
        terminal = plugins.get('ssh-terminal', row.get('terminalConfig'))
        if isinstance(terminal, str):
            try:
                terminal = json.loads(terminal)
            except ValueError:
                terminal = None
        host['auto_tmux'] = isinstance(terminal, dict) and terminal.get('autoTmux') is True
        for field in ('password', 'key', 'keyPassword'):
            if host[field] is not None and not isinstance(host[field], str):
                raise Error('Invalid credential in Termix export; existing cache preserved.')
        for field in ('ip', 'username', 'authType'):
            if host[field] is not None and not isinstance(host[field], str):
                raise Error('Invalid connection field; existing cache preserved.')
        host['name'] = clean(host['name']) or 'Unnamed host'
        host['folder'] = clean(host['folder']) or 'Uncategorized'
        tags = host['tags'] or []
        host['tags'] = [clean(t) for t in (tags.split(',') if isinstance(tags, str) else tags)] if isinstance(tags, (list, str)) else []
        host['port'] = host['port'] or 22
        if type(host['port']) is not int or not 1 <= host['port'] <= 65535:
            raise Error('Invalid SSH port; existing cache preserved.')
        reason = ''
        ip, user = host['ip'], host['username']
        if row.get('connectionType', 'ssh') != 'ssh':
            reason = 'Not SSH'
        elif row.get('enableSsh') is False:
            reason = 'SSH disabled'
        elif not isinstance(ip, str) or not re.fullmatch(r'[A-Za-z0-9._:%-]+', ip) or ip.startswith('-') or ip == '0.0.0.0':
            reason = 'Missing or unsupported address'
        elif not isinstance(user, str) or not re.fullmatch(r'[A-Za-z0-9._@-]+', user) or user.startswith('-'):
            reason = 'Missing or unsupported username'
        elif nonempty_config(row.get('portKnockSequence')):
            reason = 'Port knocking unsupported'
        elif nonempty_config(row.get('jumpHosts')) or row.get('useSocks5') or nonempty_config(row.get('socks5ProxyChain')):
            reason = 'Jump hosts / SOCKS require separate configuration'
        elif (row.get('useWarpgate') or plugins.get('warpgate', {}).get('useWarpgate')
              or row.get('certPublicKey') or row.get('vaultProfileId') or row.get('vaultProfileSyncId')
              or plugins.get('vault', {}).get('vaultProfileId') or plugins.get('vault', {}).get('vaultProfileSyncId')
              or row.get('credentialAuthType') not in (None, 'password', 'key')):
            reason = 'Certificate, gateway or dynamic authentication unsupported'
        elif row.get('forceKeyboardInteractive') in (True, 'true'):
            reason = 'Forced keyboard-interactive authentication unsupported'
        elif host['authType'] not in ('password', 'key', 'credential'):
            reason = 'Unsupported authentication method'
        elif not host['key'] and not host['password']:
            reason = 'Needs credentials'
        host['unavailable_reason'] = reason
        hosts.append(host)
    return hosts


def save_cache(cfg, key, hosts, metadata=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    snapshot = {'version': 1, 'updated_at': time.time(), 'hosts': hosts}
    if metadata:
        snapshot.update(metadata)
    nonce = secrets.token_bytes(12)
    payload = json.dumps(snapshot).encode()
    sealed = nonce + AESGCM(key).encrypt(nonce, payload, cfg['url'].encode())
    atomic_write(paths()[1] / (cfg['account'] + '.enc'), sealed)
    return snapshot


def read_cache(cfg, key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        sealed = (paths()[1] / (cfg['account'] + '.enc')).read_bytes()
    except FileNotFoundError:
        return None
    try:
        decoded = AESGCM(key).decrypt(sealed[:12], sealed[12:], cfg['url'].encode())
        snapshot = json.loads(decoded)
        if snapshot['version'] != 1 or not isinstance(snapshot['hosts'], list) or not isinstance(snapshot['updated_at'], (int, float)):
            raise ValueError()
        if 'data_time' in snapshot and (not isinstance(snapshot['data_time'], (int, float)) or not math.isfinite(snapshot['data_time'])):
            raise ValueError()
        return snapshot
    except Exception:
        raise Error('Encrypted cache cannot be verified. Run --sync to replace it from the server.') from None


def setup():
    cfg_dir, _ = paths()
    existing = None
    try:
        existing = read_config()
    except Error:
        pass
    default = existing['url'] if existing else ''
    entered = input(f'Termix HTTPS URL{f" [{default}]" if default else ""}: ').strip()
    url = validate_url(entered or default)
    api_key = getpass.getpass('Termix API key (hidden): ').strip()
    if not api_key.startswith('tmx_'):
        raise Error('Expected a Termix API key beginning tmx_.')
    hosts, metadata = download_candidate(url, api_key, None)
    cfg = {'url': url, 'account': secrets.token_hex(16), 'owner_id': metadata['owner_id']}
    key = secrets.token_bytes(32)
    try:
        keyring_backend().set_password(SERVICE, cfg['account'], json.dumps({'api_key': api_key, 'cache_key': base64.b64encode(key).decode()}))
    except Error:
        raise
    except Exception:
        raise Error('Could not save credentials in the Linux Secret Service keyring.') from None
    # Save config last so a failed initial fetch/keyring write cannot replace an
    # existing setup. Previous keyring entries remain recoverable if reconfigured.
    save_cache(cfg, key, hosts, metadata)
    atomic_write(cfg_dir / 'config.json', json.dumps(cfg).encode())
    print(f'Setup complete: {len(hosts)} hosts cached with encryption. No SSH connection opened.')


def inventory(cfg, api_key, key, *, offline=False, force=False):
    private_dir(paths()[1])
    lockpath = paths()[1] / (cfg['account'] + '.lock')
    fd = os.open(lockpath, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            cached = read_cache(cfg, key)
            if force or not cached:
                raise Error('Another refresh is already running; try again shortly.') from None
            print('xp: Refresh already running; using the previous encrypted cache.', file=sys.stderr)
            return cached
        return _inventory(cfg, api_key, key, offline=offline, force=force)
    finally:
        os.close(fd)


def _inventory(cfg, api_key, key, *, offline=False, force=False):
    try:
        cached = read_cache(cfg, key)
    except Error:
        if not force:
            raise
        cached = None
    if not offline:  # User preference: attempt refresh before every connection.
        try:
            if cfg.get('servers'):
                hosts, metadata = download_servers(cfg, api_key, cached)
            else:
                owner = cfg.get('owner_id') or (cached or {}).get('owner_id')
                hosts, metadata = download_candidate(cfg['url'], api_key, owner)
            return save_cache(cfg, key, hosts, metadata)
        except (Error, OSError) as exc:
            if force or not cached:
                if isinstance(exc, OSError):
                    raise Error('Could not save the refreshed cache; previous copy preserved.') from None
                raise
            age = max(0, int(time.time() - cached['updated_at']))
            print(f'xp: Termix refresh failed; using encrypted cache ({age}s old).', file=sys.stderr)
    if not cached:
        raise Error('No offline cache yet. Run --setup or --sync while Termix is reachable.')
    return cached


def score(pattern, text):
    pattern, text = pattern.casefold(), text.casefold()
    if pattern in text:
        return 100 + len(pattern) + (50 if text.startswith(pattern) else 0)
    cursor = 0
    for char in text:
        if cursor < len(pattern) and char == pattern[cursor]:
            cursor += 1
    return len(pattern) if cursor == len(pattern) else 0


def select(hosts, filters):
    searchable = [(host, f"{host['name']} {host['username']}@{host['ip']} {host['folder']} {' '.join(host['tags'])}".casefold()) for host in hosts]
    terms = [term.casefold() for term in filters]
    # Determine each term's mode against the same original candidates, so AND
    # filters are order-independent and literal matches never lose to a score.
    literal = [any(term in text for _, text in searchable) for term in terms]
    matched = []
    for host, text in searchable:
        scores = [score(term, text) if not prefer_literal or term in text else 0
                  for term, prefer_literal in zip(terms, literal)]
        if all(scores):
            matched.append((sum(scores), host))
    return [h for _, h in sorted(matched, key=lambda pair: (-pair[0], pair[1]['folder'].casefold(), pair[1]['name'].casefold()))]


def display_menu(hosts):
    """Render folder hierarchy and return hosts in exactly the numbered order."""
    tree = {'hosts': [], 'children': {}}
    for host in hosts:
        node = tree
        folder = clean(host['folder']) or 'Uncategorized'
        for segment in folder.split(' / '):
            label = segment.strip() or 'Uncategorized'
            node = node['children'].setdefault(label, {'hosts': [], 'children': {}})
        node['hosts'].append(host)
    ordered = []

    def render(node, depth):
        for host in node['hosts']:
            ordered.append(host)
            note = ' [' + clean(host['unavailable_reason']) + ']' if host['unavailable_reason'] else ''
            print(f"{'  ' * depth}{len(ordered):>3}) {clean(host['name'])}  {clean(host['username'])}@{clean(host['ip'])}:{host['port']}{note}")
        for label in sorted(node['children'], key=lambda value: (value.casefold(), value)):
            print(f"{'  ' * depth}{label}")
            render(node['children'][label], depth + 1)

    render(tree, 0)
    return ordered


def public_host(host):
    return {k: host[k] for k in ('name', 'ip', 'port', 'username', 'folder', 'tags', 'authType', 'unavailable_reason')}


def askpass():
    # Called by OpenSSH; communicate only through a protected Unix socket.
    prompt = sys.argv[2] if len(sys.argv) > 2 else ''
    if os.environ.get('SSH_ASKPASS_PROMPT') == 'confirm' or 'are you sure you want to continue connecting' in prompt.lower():
        try:
            with open('/dev/tty', 'w') as tty:
                tty.write(prompt + ' ')
                tty.flush()
            with open('/dev/tty', 'r') as tty:
                answer = tty.readline().strip()
            print(answer if answer in ('yes', 'no') else 'no')
        except OSError:
            print('no')
        return 0
    kind = 'keyPassword' if 'passphrase' in prompt.lower() else 'password' if 'password' in prompt.lower() else 'unsupported'
    client = socket.socket(socket.AF_UNIX)
    try:
        client.connect(os.environ['XP_ASKPASS_SOCKET'])
        client.sendall(kind.encode())
        chunks = []
        while chunk := client.recv(4096):
            chunks.append(chunk)
        value = b''.join(chunks).decode()
        if not value and kind == 'keyPassword':
            value = getpass.getpass('SSH key passphrase: ')
        sys.stdout.write(value + '\n')
    finally:
        client.close()
    return 0


def direct_tcp_available(host, timeout=0.7):
    """Choose laptop SSH only when its network can reach this exact endpoint."""
    try:
        with socket.create_connection((host['ip'], host['port']), timeout=timeout):
            return True
    except OSError:
        return False


def termix_host_id(host, termix_url):
    binary = shutil.which('termix')
    if not binary:
        raise Error('This server is not directly reachable. Install the Termix CLI and sign in once to use the remote SSH route.')
    env = os.environ.copy()
    # Termix's API keys can read host metadata but cannot open terminal
    # WebSockets. Force the CLI to use its own normal user login/keyring.
    env.pop('TERMIX_API_KEY', None)
    env.pop('TERMIX_TOKEN', None)
    env['TERMIX_URL'] = termix_url
    try:
        result = subprocess.run([binary, '--json', 'hosts'], env=env, text=True,
                                capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise Error('Could not query remote Termix hosts. Check that the Termix CLI is signed in and the remote server is reachable.') from None
    if result.returncode:
        raise Error('Could not query remote Termix hosts. Run `termix login --url ' + termix_url + '` and try again.')
    try:
        payload = json.loads(result.stdout)
        rows = payload['hosts'] if isinstance(payload, dict) else payload
        matches = [row for row in rows if isinstance(row, dict)
                   and str(row.get('ip', '')) == host['ip']
                   and row.get('username') == host['username']
                   and (row.get('port') or 22) == host['port']
                   and row.get('connectionType', 'ssh') == 'ssh']
    except (ValueError, KeyError, TypeError):
        raise Error('Remote Termix CLI returned an unrecognized host list.') from None
    if len(matches) != 1 or not re.fullmatch(r'[0-9]+', str(matches[0].get('id', ''))):
        raise Error('Could not uniquely match this saved host in remote Termix; refusing to connect to a different entry.')
    return str(matches[0]['id'])


class SessionInterrupted(Exception):
    """The transport ended between entry to tmux and a normal exit."""


def validate_session_name(name):
    if not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_-]{0,47}', name):
        raise Error('Session names must be 1–48 letters, digits, hyphens or underscores and cannot start with a hyphen.')
    return name


def session_command(name, resume, remote):
    # Termix runs --command in a login shell. Use one line so no commands
    # can end up as input to an attached pane.
    validate_session_name(name)
    action = f'attach-session -t ={name}' if resume else f'new-session -A -s {name}'
    # Split the messages across printf arguments. The echoed command itself
    # must never count as the shell starting or ending a session.
    nonce = secrets.token_hex(4)
    start = f'xp: opening tmux {name} [{nonce}]'
    end = f'xp: left tmux {name} [{nonce}]'
    plain = ':' if remote else 'exec "${SHELL:-/bin/sh}" -l'
    fallback = 'exit 1' if resume else plain
    command = (
        'if [ -z "$TMUX" ] && command -v tmux >/dev/null 2>&1; then '
        f"printf 'xp: opening tmux %s [{nonce}]\\n' {name}; "
        f"tmux -u {action}; rc=$?; printf 'xp: left tmux %s [{nonce}]\\n' {name}; "
        f'if [ "$rc" = 0 ]; then exit 0; fi; '
        f"echo 'xp: tmux failed.'; {fallback}; "
        f"else echo 'xp: tmux unavailable or already inside tmux.'; {fallback}; fi"
    )
    return command, start.encode(), end.encode()


def run_terminal(argv, env, name, resume, *, remote):
    if not name:
        return subprocess.call(argv, env=env)
    command, start, end = session_command(name, resume, remote)
    argv = argv + (['--command', command] if remote else [command])
    # The Termix CLI reports status 0 even on WebSocket loss. Watch only
    # output, never input. Both clients require a real tty for resizing.
    out = sys.stdout.fileno()
    stdin = sys.stdin.fileno()
    original = termios.tcgetattr(stdin)
    master, slave = os.openpty()
    previous = signal.getsignal(signal.SIGWINCH)
    active = False
    tail = b''

    def resize(*_):
        size = fcntl.ioctl(out, termios.TIOCGWINSZ, bytes(8))
        fcntl.ioctl(master, termios.TIOCSWINSZ, size)

    try:
        tty.setraw(slave)
        resize()
        signal.signal(signal.SIGWINCH, resize)
        with subprocess.Popen(argv, env=env, stdout=slave) as process:
            os.close(slave)
            slave = None
            try:
                while True:
                    try:
                        chunk = os.read(master, 65536)
                    except OSError as exc:
                        if exc.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    data = tail + chunk
                    if start in data:
                        active = True
                    if end in data:
                        active = False
                    tail = data[-max(len(start), len(end)):]
                    sys.stdout.buffer.write(chunk)
                    sys.stdout.buffer.flush()
                status = process.wait()
            except BaseException:
                process.terminate()
                raise
    finally:
        signal.signal(signal.SIGWINCH, previous)
        os.close(master)
        if slave is not None:
            os.close(slave)
        # A killed CLI can leave the laptop in raw mode during backoff.
        try:
            termios.tcsetattr(stdin, termios.TCSANOW, original)
        except termios.error:
            pass  # The terminal itself closed.
    if active and status in ((0, 1, 255) if remote else (255,)):
        raise SessionInterrupted()
    return status


def connect_via_termix(host, termix_url, name=None, resume=False):
    binary = shutil.which('termix')
    if not binary:
        raise Error('Install the Termix CLI compatible with your server and sign in to use the remote SSH route.')
    if name and host.get('auto_tmux'):
        raise Error('Disable Auto-Tmux for this host in Termix. Keep Tmux Monitor enabled, or use --plain.')
    host_id = termix_host_id(host, termix_url)
    env = os.environ.copy()
    env.pop('TERMIX_API_KEY', None)
    env.pop('TERMIX_TOKEN', None)
    env['TERMIX_URL'] = termix_url
    print('Opening SSH through Termix…', file=sys.stderr)
    return run_terminal([binary, 'ssh', host_id], env, name, resume, remote=True)


def connect(host, *, termix_url, via_termix=False, direct_only=False,
            name=None, reconnect=True):
    remote = via_termix or (not direct_only and not direct_tcp_available(host))
    # Don't switch networks or credentials automatically after a drop.
    for delay in (0, 2, 4, 8, 16, 30, 30):
        if delay:
            print(f'xp: connection lost. Retrying {name} in {delay}s (Ctrl+C cancels).', file=sys.stderr)
            time.sleep(delay)
            if remote:
                origin = urllib.parse.urlsplit(termix_url)
                if not direct_tcp_available({'ip': origin.hostname, 'port': origin.port or 443}, timeout=3):
                    continue
            elif not direct_only and not direct_tcp_available(host, timeout=3):
                continue
        try:
            if remote:
                return connect_via_termix(host, termix_url, name, resume=bool(delay))
            return connect_native(host, name, resume=bool(delay))
        except SessionInterrupted:
            if not reconnect:
                return 255
    raise Error(f'Connection unavailable. Reopen your host with --session {name} when online.')


def connect_native(host, name=None, resume=False):
    if host['unavailable_reason']:
        raise Error(host['unavailable_reason'])
    binary = shutil.which('ssh')
    if not binary:
        raise Error('OpenSSH client is required.')
    env = os.environ.copy()
    argv = [binary, '-o', 'StrictHostKeyChecking=ask', '-o', 'ConnectTimeout=10', '-o', 'NumberOfPasswordPrompts=1', '-o', 'ControlMaster=no', '-o', 'ControlPath=none']
    keyfd = None
    with tempfile.TemporaryDirectory(prefix='xp-askpass-') as folder:
        endpoint = str(Path(folder) / 'secret.sock')
        server = socket.socket(socket.AF_UNIX)
        server.bind(endpoint)
        os.chmod(endpoint, 0o600)
        server.listen(1)
        server.settimeout(0.2)
        stopped = threading.Event()

        def serve():
            while not stopped.is_set():
                try:
                    client, _ = server.accept()
                except socket.timeout:
                    continue
                except OSError:
                    return
                with client:
                    client.settimeout(2)
                    _, uid, _ = struct.unpack('3i', client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid != os.getuid():
                        continue
                    try:
                        kind = client.recv(64).decode()
                        value = host.get(kind) if kind in ('password', 'keyPassword') else None
                        client.sendall((value or '').encode())
                    except (OSError, UnicodeError):
                        pass

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        # The helper has no secret contents; its interpreter path is shell-quoted.
        helper = Path(folder) / 'askpass'
        helper.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' ' + shlex.quote(str(Path(__file__).resolve())) + ' --askpass "$@"\n')
        helper.chmod(0o700)
        env.update(SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE='force', DISPLAY=env.get('DISPLAY') or ':0', XP_ASKPASS_SOCKET=endpoint)
        try:
            if host['key']:
                if not hasattr(os, 'memfd_create'):
                    raise Error('Private-key login requires Linux memfd support.')
                keyfd = os.memfd_create('xp-ssh-key', os.MFD_CLOEXEC)
                os.fchmod(keyfd, 0o600)
                os.write(keyfd, (host['key'].rstrip() + '\n').encode())
                argv += ['-o', 'IdentitiesOnly=yes', '-o', 'PreferredAuthentications=publickey', '-i', f'/proc/{os.getpid()}/fd/{keyfd}']
            else:
                argv += ['-o', 'PubkeyAuthentication=no', '-o', 'PreferredAuthentications=password,keyboard-interactive']
            if name:
                # Older remote terminfo databases may not include Ghostty.
                if env.get('TERM') == 'xterm-ghostty':
                    env['TERM'] = 'xterm-256color'
                argv += ['-tt', '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3']
            argv += ['-p', str(host['port']), '-l', host['username'], '--', host['ip']]
            return run_terminal(argv, env, name, resume, remote=False)
        finally:
            if keyfd is not None:
                os.close(keyfd)
            stopped.set()
            server.close()
            thread.join(timeout=3)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('filters', nargs='*')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--setup', action='store_true')
    group.add_argument('--servers', nargs=2, metavar=('PRIMARY', 'STANDBY'), help='Update HTTPS server order without replacing credentials or cache')
    group.add_argument('--sync', action='store_true', help='Refresh encrypted local cache and exit')
    group.add_argument('--offline', action='store_true', help='Use cache without contacting Termix')
    group.add_argument('--via-termix', action='store_true', help='Open the selected shell through remote Termix')
    group.add_argument('--direct', action='store_true', help='Force laptop OpenSSH, including configured SSH proxies')
    sessions = parser.add_mutually_exclusive_group()
    sessions.add_argument('--new', action='store_true', help='Open a separate named tmux session')
    sessions.add_argument('--session', metavar='NAME', help='Open or resume a named tmux session')
    sessions.add_argument('--plain', action='store_true', help='Open an ordinary shell without xp tmux or retries')
    parser.add_argument('--no-reconnect', action='store_true', help='Keep tmux but disable automatic retries')
    parser.add_argument('--list', action='store_true', help='Safe JSON inventory, no secrets')
    parser.add_argument('--all', action='store_true', help='Include disabled/unsupported hosts')
    parser.add_argument('--check', action='store_true', help='Show cache status without SSH login')
    args = parser.parse_args(argv)
    if args.setup:
        setup()
        return 0
    cfg = read_config()
    api_key, key = load_secrets(cfg)
    if args.via_termix and args.offline:
        raise Error('--via-termix cannot be combined with --offline.')
    if args.servers:
        configure_servers(cfg, api_key, args.servers)
        return 0
    snapshot = inventory(cfg, api_key, key, offline=args.offline, force=args.sync)
    hosts = snapshot['hosts']
    if args.check or args.sync:
        eligible = sum(not h['unavailable_reason'] for h in hosts)
        age = max(0, int(time.time() - snapshot['updated_at']))
        print(f'{len(hosts)} cached hosts; {eligible} eligible for direct SSH; cache age {age}s. No SSH connection opened.')
        return 0
    hosts = select([h for h in hosts if args.all or not h['unavailable_reason']], args.filters)
    if args.list:
        print(json.dumps([public_host(h) for h in hosts], indent=2))
        return 0
    if not hosts:
        raise Error('No matching SSH hosts. Use --all --list to inspect incomplete or unsupported entries.')
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise Error('Run interactive xp in Ghostty, or use --list for scripts.')
    if len(hosts) == 1:
        chosen = hosts[0]
    else:
        hosts = display_menu(hosts)
        answer = input('Host number (q or Enter to cancel): ').strip()
        if not answer or answer.lower() == 'q':
            return 0
        if not answer.isdecimal() or not 1 <= int(answer) <= len(hosts):
            raise Error('Invalid host number.')
        chosen = hosts[int(answer)-1]
    termix_url = cfg.get('servers', [cfg['url']])[0]
    name = validate_session_name(args.session) if args.session is not None else None
    if args.new:
        name = 'xp-' + secrets.token_hex(4)
    elif not name and chosen.get('tmux') and not args.plain:
        name = 'xp'
    if name:
        print(f'xp: session {name} (resume with --session {name})', file=sys.stderr)
    return connect(chosen, termix_url=termix_url, name=name, reconnect=not args.no_reconnect,
                   via_termix=args.via_termix,
                   direct_only=args.direct or args.offline)


if __name__ == '__main__':
    try:
        sys.exit(askpass() if len(sys.argv) > 1 and sys.argv[1] == '--askpass' else main())
    except Error as error:
        print('xp: ' + str(error), file=sys.stderr)
        sys.exit(1)
    except OSError:
        print('xp: Local file, keyring or SSH operation failed. Check local permissions and available disk space.', file=sys.stderr)
        sys.exit(1)
    except ImportError:
        print('xp: Required Python dependencies are missing; run the installer.', file=sys.stderr)
        sys.exit(1)
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
