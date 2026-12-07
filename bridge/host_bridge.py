#!/usr/bin/env python3
"""Experimental Codex exec-server adapter. All command and file I/O goes to Guest.
Requires Python 3.10+, paramiko, websockets. No host subprocess execution.
"""
import argparse
import base64
import getpass
import json
import os
import posixpath
import re
import shlex
import stat
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

MAX_BYTES = 8 * 1024 * 1024


def b64(data):
    return base64.b64encode(data).decode('ascii')


def uri(path):
    if not path.startswith('/'):
        raise ValueError('Guest path must be absolute')
    return 'file://' + quote(path, safe='/')


def guest_path(value, windows_home=None):
    if not isinstance(value, str):
        raise ValueError('Expected Guest file URI')
    u = urlsplit(value)
    path = unquote(u.path, errors='strict')
    if (u.scheme != 'file' or u.netloc or u.query or u.fragment
            or not path.startswith('/') or '\x00' in path
            or '\\' in path):
        raise ValueError('Only Guest POSIX file URIs are accepted')
    if re.match(r'^/[A-Za-z]:', path):
        # Opt-in compatibility for the Windows TUI's /home/tc cwd conversion.
        # Never resolve a host path; only accept the verified guest-home alias.
        alias = '/C:' + windows_home if windows_home else None
        if alias and path[:3].upper() == '/C:':
            normalized_drive = '/C:' + path[3:]
            if (normalized_drive == alias or normalized_drive.startswith(alias + '/')) and '..' not in normalized_drive.split('/'):
                target = normalized_drive[3:]
                print('GUEST HOME ALIAS:', repr(path), '->', repr(target), flush=True)
                return target
        raise ValueError('Only Guest POSIX file URIs are accepted; rejected drive path: ' + repr(path[:300]))
    return path


def check_policy(p):
    # Never silently widen a Codex sandbox. VM-only unrestricted mode must be explicit.
    s = p.get('sandbox')
    if s is not None and s.get('permissions', {}).get('type') != 'disabled':
        raise ValueError('P0 cannot implement this sandbox policy; use dedicated VM only')
    if p.get('enforceManagedNetwork') or p.get('managedNetwork') or p.get('networkProxy'):
        raise ValueError('Managed network policy is unsupported')
    if p.get('shellSnapshot'):
        raise ValueError('Shell snapshot is unsupported')


def remote_command(p, base_env, windows_home=None):
    check_policy(p)
    argv = p['argv']
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and '\x00' not in x for x in argv):
        raise ValueError('Invalid argv')
    if p.get('arg0') not in (None, argv[0], posixpath.basename(argv[0])):
        raise ValueError('Custom argv0 unsupported')
    cwd = guest_path(p['cwd'], windows_home)
    # Preserve actual Guest identity and PATH. Do not send Host environment/secrets.
    env = dict(base_env)
    for k, v in p.get('env', {}).items():
        if (k in ('LANG', 'LANGUAGE', 'TERM', 'COLORTERM', 'NO_COLOR', 'TZ') or re.fullmatch(r'LC_[A-Z_]+', k)) and isinstance(v, str) and '\x00' not in v:
            env[k] = v
    return 'cd ' + shlex.quote(cwd) + ' && exec env -i ' + shlex.join([f'{k}={v}' for k, v in env.items()] + argv)


class Session:
    def __init__(self, ws, ssh, info, env, windows_home=None):
        self.ws, self.ssh, self.info, self.env = ws, ssh, info, env
        self.windows_home = windows_home
        self.session_id = str(uuid.uuid4())
        self.procs = {}
        self.handles = {}
        self.send_lock = threading.Lock()
        self.closed = False
        self.sftp = ssh.open_sftp()

    def send(self, msg):
        with self.send_lock:
            if not self.closed:
                self.ws.send(json.dumps(msg, ensure_ascii=True, separators=(',', ':')))

    def notify(self, method, params):
        self.send({'method': method, 'params': params})

    def cleanup(self):
        self.closed = True
        for p in self.procs.values():
            p['channel'].close()
        for f in self.handles.values():
            f.close()
        self.sftp.close()

    def dispatch(self, method, p):
        if method == 'initialize':
            if p.get('resumeSessionId'):
                raise ValueError('Session resume is not implemented')
            return {'sessionId': self.session_id, 'environmentInfo': self.info}, None
        if method == 'environment/info':
            return self.info, None
        if method == 'environment/status':
            if not self.ssh.get_transport().is_active():
                raise RuntimeError('Guest transport disconnected')
            return {'status': 'ready'}, None
        if method.startswith('process/'):
            return self.process(method, p)
        if method.startswith('fs/'):
            check_policy(p)
            return self.fs(method, p), None
        raise NotImplementedError(method)

    def process(self, method, p):
        pid = p['processId']
        if method == 'process/start':
            if pid in self.procs:
                raise ValueError('Duplicate processId')
            cmd = remote_command(p, self.env, self.windows_home)
            ch = self.ssh.get_transport().open_session(timeout=10)
            tty = bool(p.get('tty'))
            try:
                if tty:
                    ch.get_pty(term='xterm', width=120, height=35)
                ch.exec_command(cmd)
                if not tty and not p.get('pipeStdin'):
                    ch.shutdown_write()
            except Exception:
                ch.close()
                raise
            state = {'channel': ch, 'tty': tty, 'pipe': bool(p.get('pipeStdin')),
                     'cv': threading.Condition(), 'chunks': [], 'seq': 0,
                     'size': 0, 'exit': None, 'closed': False, 'failure': None}
            self.procs[pid] = state
            # Send the start response before any output notifications.
            def start_reader():
                threading.Thread(target=self.collect, args=(pid, state), daemon=True).start()
            return {'processId': pid, 'sandboxType': 'none'}, start_reader
        state = self.procs.get(pid)
        if state is None:
            if method == 'process/terminate':
                return {'running': False}, None
            if method == 'process/write':
                return {'status': 'unknownProcess'}, None
            raise ValueError('Unknown processId')
        ch = state['channel']
        if method == 'process/write':
            if state['closed'] or not (state['tty'] or state['pipe']):
                return {'status': 'stdinClosed'}, None
            ch.sendall(base64.b64decode(p['chunk'], validate=True))
            return {'status': 'accepted'}, None
        if method == 'process/signal':
            if p.get('signal') != 'interrupt' or not state['tty']:
                raise ValueError('P0 only supports interrupt for PTY processes')
            ch.sendall(b'\x03')
            return {}, None
        if method == 'process/terminate':
            if state['closed']:
                return {'running': False}, None
            # Termination of arbitrary detached descendants is not guaranteed by SSH.
            ch.close()
            return {'running': True}, None
        if method == 'process/read':
            after = p.get('afterSeq') or 0
            wait = min(max(p.get('waitMs') or 0, 0), 10000) / 1000
            budget = min(max(p.get('maxBytes') or MAX_BYTES, 1), MAX_BYTES)
            with state['cv']:
                state['cv'].wait_for(lambda: state['seq'] > after or state['closed'], timeout=wait)
                chunks, used = [], 0
                for item in state['chunks']:
                    if item['seq'] <= after:
                        continue
                    n = len(item['chunk']) * 3 // 4
                    if chunks and used+n > budget:
                        break
                    chunks.append(item)
                    used += n
                return {'chunks': chunks, 'nextSeq': chunks[-1]['seq'] if chunks else state['seq'],
                        'exited': state['exit'] is not None, 'exitCode': state['exit'],
                        'closed': state['closed'], 'failure': state['failure'], 'sandboxDenied': False}, None
        raise NotImplementedError(method)

    def collect(self, pid, state):
        ch = state['channel']
        try:
            while not self.closed:
                found = False
                for ready, read, stream in [(ch.recv_ready, ch.recv, 'pty' if state['tty'] else 'stdout'),
                                             (ch.recv_stderr_ready, ch.recv_stderr, 'stderr')]:
                    if ready():
                        data = read(16384)
                        if not data:
                            continue
                        found = True
                        with state['cv']:
                            state['size'] += len(data)
                            if state['size'] > MAX_BYTES:
                                raise RuntimeError('P0 process output limit exceeded')
                            state['seq'] += 1
                            item = {'seq': state['seq'], 'stream': stream, 'chunk': b64(data)}
                            state['chunks'].append(item)
                            state['cv'].notify_all()
                        self.notify('process/output', {'processId': pid, **item})
                if (ch.exit_status_ready() or ch.closed) and not ch.recv_ready() and not ch.recv_stderr_ready():
                    break
                if not found:
                    time.sleep(0.025)
            code = ch.recv_exit_status() if ch.exit_status_ready() else -1
            if code < 0:
                state['failure'] = 'Guest channel closed without exit status'
        except Exception as e:
            code = -1
            state['failure'] = str(e)
            ch.close()
        try:
            with state['cv']:
                state['exit'] = code
                state['seq'] += 1
                seq = state['seq']
                state['cv'].notify_all()
            self.notify('process/exited', {'processId': pid, 'seq': seq, 'exitCode': code, 'sandboxDenied': False})
        finally:
            with state['cv']:
                state['seq'] += 1
                seq = state['seq']
                state['closed'] = True
                state['cv'].notify_all()
            ch.close()
            try:
                self.notify('process/closed', {'processId': pid, 'seq': seq})
            except Exception:
                pass

    def fs(self, method, p):
        s = self.sftp
        path = guest_path(p['path'], self.windows_home) if 'path' in p else None
        if method == 'fs/getMetadata':
            a = s.lstat(path) if p.get('followSymlinks') is False else s.stat(path)
            return {'isDirectory': stat.S_ISDIR(a.st_mode), 'isFile': stat.S_ISREG(a.st_mode),
                    'isSymlink': stat.S_ISLNK(a.st_mode), 'size': a.st_size or 0,
                    'createdAtMs': 0, 'modifiedAtMs': int((a.st_mtime or 0)*1000)}
        if method == 'fs/canonicalize':
            return {'path': uri(s.normalize(path))}
        if method == 'fs/readDirectory':
            return {'entries': [{'fileName': a.filename, 'isDirectory': stat.S_ISDIR(a.st_mode),
                                 'isFile': stat.S_ISREG(a.st_mode)} for a in s.listdir_attr(path)]}
        if method == 'fs/readFile':
            if p.get('followSymlinks') is False and stat.S_ISLNK(s.lstat(path).st_mode):
                raise ValueError('Symlink read denied')
            with s.open(path, 'rb') as f:
                data = f.read(MAX_BYTES+1)
            if len(data) > MAX_BYTES:
                raise ValueError('File exceeds P0 read limit')
            return {'dataBase64': b64(data)}
        if method == 'fs/open':
            if p.get('mode', 'read') != 'read':
                raise ValueError('Streaming file writes unsupported')
            h = p['handleId']
            if h in self.handles:
                raise ValueError('Duplicate handleId')
            self.handles[h] = s.open(path, 'rb')
            return {'handleId': h}
        if method == 'fs/readBlock':
            f = self.handles[p['handleId']]
            n = int(p['len'])
            if not 0 <= n <= MAX_BYTES:
                raise ValueError('Invalid read size')
            f.seek(int(p['offset']))
            data = f.read(n)
            return {'chunk': b64(data), 'eof': len(data) < n}
        if method == 'fs/close':
            self.handles.pop(p['handleId']).close()
            return {}
        if method == 'fs/writeFile':
            data = base64.b64decode(p['dataBase64'], validate=True)
            if len(data) > MAX_BYTES:
                raise ValueError('File exceeds P0 write limit')
            if p.get('followSymlinks') is False:
                try:
                    a = s.lstat(path)
                except FileNotFoundError:
                    pass
                else:
                    if stat.S_ISLNK(a.st_mode):
                        raise ValueError('Symlink write denied')
            with s.open(path, 'wb') as f:
                f.write(data)
            return {}
        if method == 'fs/createDirectory':
            if not p.get('recursive'):
                s.mkdir(path)
            else:
                cur = '/'
                for part in path.split('/'):
                    if not part:
                        continue
                    cur = posixpath.join(cur, part)
                    try:
                        a = s.stat(cur)
                        if not stat.S_ISDIR(a.st_mode):
                            raise ValueError('Not a directory: '+cur)
                    except FileNotFoundError:
                        s.mkdir(cur)
            return {}
        if method == 'fs/walk':
            o = p['options']; entries = []; errors = []; truncated = False
            queue = deque([(path, 0)]); seen = set(); scanned = 0; dirs = 0
            while queue:
                current, depth = queue.popleft()
                if dirs >= min(o['maxDirectories'], 1000):
                    truncated = True; break
                try:
                    canonical = s.normalize(current)
                    if canonical in seen:
                        continue
                    seen.add(canonical); dirs += 1
                    for a in s.listdir_attr(current):
                        if scanned >= min(o['maxEntries'], 10000):
                            truncated = True; break
                        scanned += 1
                        child = posixpath.join(current, a.filename)
                        mode = a.st_mode
                        if stat.S_ISLNK(mode) and o.get('followDirectorySymlinks'):
                            try: mode = s.stat(child).st_mode
                            except OSError: continue
                        if stat.S_ISDIR(mode):
                            entries.append({'path': uri(child), 'kind': 'directory'})
                            if depth < o['maxDepth'] and not (o.get('pruneHiddenDirectories') and a.filename.startswith('.')):
                                queue.append((child, depth+1))
                        elif stat.S_ISREG(mode):
                            entries.append({'path': uri(child), 'kind': 'file'})
                    if truncated: break
                except OSError as e:
                    errors.append({'path': uri(current), 'message': str(e)})
            return {'entries': entries, 'errors': errors, 'truncated': truncated}
        raise NotImplementedError(method)

    def run(self):
        try:
            for raw in self.ws:
                req = json.loads(raw)
                method = req.get('method', '')
                if 'id' not in req:
                    if method != 'initialized':
                        self.send({'id': -1, 'error': {'code': -32600, 'message': 'Unsupported notification'}})
                    continue
                print('RPC', method, flush=True)
                try:
                    result, callback = self.dispatch(method, req.get('params') or {})
                    self.send({'id': req['id'], 'result': result})
                    if callback: callback()
                except Exception as e:
                    print('RPC ERROR', method, type(e).__name__, str(e), flush=True)
                    code = -32600 if isinstance(e, NotImplementedError) else -32602 if isinstance(e, (ValueError, KeyError)) else -32603
                    self.send({'id': req['id'], 'error': {'code': code, 'message': str(e)}})
        finally:
            self.cleanup()


def main():
    import paramiko
    from websockets.sync.server import serve
    ap = argparse.ArgumentParser()
    ap.add_argument('--ssh-port', type=int, default=2222)
    ap.add_argument('--port', type=int, default=8765)
    ap.add_argument('--user', default='tc')
    ap.add_argument('--key', type=Path)
    ap.add_argument('--known-hosts', type=Path, default=Path.home()/'.ssh'/'known_hosts')
    ap.add_argument('--windows-home-alias', action='store_true', help='Allow the verified Guest home under the C: drive alias; never access Host files')
    args = ap.parse_args()
    ssh = paramiko.SSHClient()
    ssh.load_host_keys(str(args.known_hosts))
    ssh.set_missing_host_key_policy(paramiko.RejectPolicy())
    auth = {'key_filename': str(args.key)} if args.key else {'password': getpass.getpass('Guest SSH password: ')}
    ssh.connect('127.0.0.1', port=args.ssh_port, username=args.user, allow_agent=False, look_for_keys=False, timeout=10, **auth)
    try:
        stdin, stdout, stderr = ssh.exec_command("printf '%s\\n' \"$HOME\" \"$SHELL\" \"$PATH\" \"$USER\" \"$(pwd)\" \"$(uname -s)\" \"$(uname -m)\"", timeout=10)
        fields = stdout.read().decode().splitlines()
        if stdout.channel.recv_exit_status() or len(fields) != 7:
            raise RuntimeError('Guest environment probe failed')
        home, shell, path, user, cwd, osname, machine = fields
        if osname != 'Linux' or machine not in ('i386', 'i486', 'i586', 'i686') or not shell.startswith('/'):
            raise RuntimeError('Unexpected Guest OS / architecture / shell; refuse to start')
        env = {'HOME': home, 'SHELL': shell, 'PATH': path, 'USER': user or args.user, 'LOGNAME': user or args.user, 'TERM': 'xterm'}
        info = {'shell': {'name': posixpath.basename(shell), 'path': shell}, 'executorVersion': '0.0.0',
                'cwd': uri(cwd), 'userHomeDir': uri(home), 'platformOs': osname.lower(),
                'temporaryDirectories': [uri('/tmp')], 'tempDir': uri('/tmp'), 'capabilities': {}}
        with ssh.open_sftp() as s:
            s.stat(cwd)
        windows_home = home if args.windows_home_alias else None
        if windows_home and (not windows_home.startswith('/home/') or posixpath.normpath(windows_home) != windows_home):
            raise RuntimeError('Unexpected Guest home; refusing Windows alias')
        if windows_home:
            print('HOME ALIAS ENABLED: C:' + windows_home + ' -> ' + windows_home, flush=True)
        print('GUEST VERIFIED:', osname, machine, shell, cwd, flush=True)
        def handler(ws):
            try:
                Session(ws, ssh, info, env, windows_home).run()
            except Exception as e:
                print('Connection ended:', type(e).__name__, str(e), flush=True)
        with serve(handler, '127.0.0.1', args.port, origins=[None], max_size=16*1024*1024, compression=None) as server:
            print(f'READY ws://127.0.0.1:{args.port}', flush=True)
            server.serve_forever()
    finally:
        ssh.close()


if __name__ == '__main__':
    main()
