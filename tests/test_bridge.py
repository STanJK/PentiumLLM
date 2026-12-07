import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'bridge'))
from host_bridge import guest_path, uri, remote_command, check_policy

class BridgeTests(unittest.TestCase):
    def test_guest_uri(self):
        self.assertEqual(guest_path(uri('/home/tc/a b#中文')), '/home/tc/a b#中文')
        for p in ('C:\\Users\\x','file:///C:/Users/x','file://host/home/tc','file:///home/tc%00x'):
            with self.subTest(p=p), self.assertRaises(ValueError): guest_path(p)
    def test_windows_home_alias(self):
        home = '/home/tc'
        for value, expected in (
            ('file:///C:/home/tc', home),
            ('file:///c%3A/home/tc/a%20b', home + '/a b'),
            ('file:///home/tc/a', home + '/a'),
        ):
            with self.subTest(value=value):
                self.assertEqual(guest_path(value, home), expected)
        for value in (
            'file:///C:/Windows/win.ini', 'file:///D:/home/tc',
            'file:///C:/home/tc2', 'file:///C:/home/tc/../root',
            'file:///C:/home/tc/%2e%2e/root',
            'file://host/C:/home/tc', 'file:///C:/home/tc%00',
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                guest_path(value, home)
        with self.assertRaises(ValueError):
            guest_path('file:///C:/home/tc')
        p = {'cwd': 'file:///C:/home/tc', 'argv': ['/bin/sh','-c','pwd'], 'env': {}}
        self.assertTrue(remote_command(p, {'HOME':home}, home).startswith('cd /home/tc && '))
    def test_quote_and_host_env(self):
        p = {'cwd':'file:///home/tc', 'argv':['/bin/sh','-c',"printf '%s' '$HOME'"], 'env':{'OPENAI_API_KEY':'secret','PATH':'C:\\Windows','LANG':'C'}}
        cmd = remote_command(p, {'PATH':'/bin:/usr/bin','HOME':'/home/tc'})
        self.assertNotIn('secret',cmd)
        self.assertNotIn('Windows',cmd)
        self.assertIn('PATH=/bin:/usr/bin',cmd)
        self.assertIn('LANG=C',cmd)
    def test_policy(self):
        check_policy({'sandbox':{'permissions':{'type':'disabled'}}})
        for p in ({'sandbox':{'permissions':{'type':'managed'}}},{'enforceManagedNetwork':True},{'shellSnapshot':{'scopeId':'x'}}):
            with self.subTest(p=p), self.assertRaises(ValueError): check_policy(p)

if __name__ == '__main__': unittest.main()
