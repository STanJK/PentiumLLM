#!/usr/bin/env python3
"""Wire-level smoke test against the real Guest bridge, before launching Codex."""
import argparse
import base64
import json
import time
from websockets.sync.client import connect


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--windows-home-alias', action='store_true')
    args = parser.parse_args()
    with connect('ws://127.0.0.1:8765', open_timeout=10) as ws:
        def rpc(id, method, params):
            ws.send(json.dumps({'id': id, 'method': method, 'params': params}))
            while True:
                r = json.loads(ws.recv(timeout=30))
                if r.get('id') == id:
                    if 'error' in r:
                        raise RuntimeError(r['error'])
                    return r['result']
        info = rpc(1, 'initialize', {'clientName': 'wire-smoke-test'})['environmentInfo']
        print(json.dumps(info, indent=2))
        assert info['platformOs'] == 'linux'
        assert info['cwd'].startswith('file:///')
        ws.send(json.dumps({'method': 'initialized', 'params': {}}))
        md = rpc(2, 'fs/getMetadata', {'path': 'file:///proc/cpuinfo'})
        print('metadata:', md)
        cpu = rpc(3, 'fs/readFile', {'path': 'file:///proc/cpuinfo'})
        cpu = base64.b64decode(cpu['dataBase64']).decode()
        assert 'Pentium III' in cpu and ' sse ' in cpu + ' '
        flags = next(line for line in cpu.splitlines() if line.startswith('flags')).split(':', 1)[1].split()
        assert 'sse2' not in flags
        print('Guest CPU:', next(line for line in cpu.splitlines() if line.startswith('model name')))
        cwd = info['cwd']
        if args.windows_home_alias:
            assert cwd.startswith('file:///home/')
            cwd = 'file:///C:' + cwd[len('file://'):]
            assert rpc(6, 'fs/getMetadata', {'path': cwd})['isDirectory']
            print('PASS: home alias metadata')
        rpc(4, 'process/start', {'processId': 'probe-1', 'argv': [info['shell']['path'], '-c', 'uname -m; uname -s; free -m; pwd'],
                                'cwd': cwd, 'env': {}, 'tty': False, 'pipeStdin': False, 'arg0': None})
        out = bytearray()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            r = json.loads(ws.recv(timeout=30))
            p = r.get('params', {})
            if p.get('processId') != 'probe-1': continue
            if r.get('method') == 'process/output': out.extend(base64.b64decode(p['chunk']))
            if r.get('method') == 'process/exited':
                assert p['exitCode'] == 0, p
                break
        else: raise TimeoutError('No process exit event')
        report = out.decode(errors='replace')
        print(report)
        assert 'i686' in report and 'Linux' in report
        from urllib.parse import unquote
        assert unquote(info['cwd'][len('file://'):]) in report
        try:
            rpc(5, 'fs/readFile', {'path': 'file:///C:/Windows/win.ini'})
        except RuntimeError:
            print('PASS: Windows path rejected')
        else: raise AssertionError('Windows path unexpectedly accepted')
        print('WIRE_SMOKE_PASS')

if __name__ == '__main__': main()
