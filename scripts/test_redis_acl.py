"""Checks the shared Redis ACL policy on a disposable server.

The server listens only on a Unix socket in a temporary directory, so production Redis is never contacted.
It uses the local `redis-server`, or the image in REDIS_TEST_IMAGE without a network.

    python3 -m unittest scripts/test_redis_acl.py
"""

import hashlib
import os
import secrets
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

POLICY = Path(__file__).resolve().parent.parent / 'ops/systemd/shared-host/redis/users.acl.template'
IMAGE = os.environ.get('REDIS_TEST_IMAGE')
APPS = {
    'app_micumarket': ['micumarket:key', ':1:key', 'asgi:group:key', 'micu:ws:key'],
    'app_video': ['video:key'],
    'app_blog': ['blog:key'],
}


class RedisError(Exception):
    pass


class Client:
    def __init__(self, path, user=None, password=None):
        self.socket = socket.socket(socket.AF_UNIX)
        self.socket.settimeout(10)
        try:
            self.socket.connect(str(path))
        except OSError:
            self.socket.close()
            raise
        self.reader = self.socket.makefile('rb')
        if user:
            self('AUTH', user, password)

    def __call__(self, *parts):
        encoded = [str(part).encode() for part in parts]
        self.socket.sendall(b'*%d\r\n' % len(encoded) + b''.join(b'$%d\r\n%s\r\n' % (len(p), p) for p in encoded))
        return self.read()

    def read(self):
        line = self.reader.readline()
        if not line:
            raise ConnectionError('Redis closed the connection')
        kind, value = line[:1], line[1:-2]
        if kind == b'-':
            raise RedisError(value.decode())
        if kind == b':':
            return int(value)
        if kind == b'$':
            return None if value == b'-1' else self.reader.read(int(value) + 2)[:-2].decode()
        if kind == b'*':
            return None if value == b'-1' else [self.read_item() for _ in range(int(value))]
        return value.decode()

    def read_item(self):
        """An error inside EXEC is a value: the other commands of the transaction still ran."""
        try:
            return self.read()
        except RedisError as error:
            return error

    def close(self):
        self.reader.close()
        self.socket.close()


class RedisAclTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.directory = Path(scratch.name)
        self.path = self.directory / 'redis.sock'
        self.passwords = {}
        policy = POLICY.read_text()
        for line in policy.splitlines():
            if ' #HASH ' in line:
                self.passwords[line.split()[1]] = secrets.token_hex(24)
        for user, password in self.passwords.items():
            digest = hashlib.sha256(password.encode()).hexdigest()
            policy = policy.replace(f'user {user} on sanitize-payload #HASH ', f'user {user} on sanitize-payload #{digest} ')
        self.assertNotIn('#HASH', policy)
        (self.directory / 'users.acl').write_text(policy)
        (self.directory / 'redis.conf').write_text(
            f'port 0\nunixsocket {self.path}\ndir {self.directory}\naclfile {self.directory}/users.acl\nsave ""\n')
        self.server = None
        self.addCleanup(self.stop)
        self.start()

    def start(self):
        command = ['redis-server', f'{self.directory}/redis.conf']
        if IMAGE:
            command = ['docker', 'run', '--rm', '--init', '--network', 'none', '--user', f'{os.getuid()}:{os.getgid()}',
                       '--volume', f'{self.directory}:{self.directory}', '--entrypoint', 'redis-server', IMAGE, command[1]]
        with (self.directory / 'log').open('a') as log:
            self.server = subprocess.Popen(command, stdout=log, stderr=log)
        for _ in range(300):
            try:
                Client(self.path).close()
                return
            except OSError:
                if self.server.poll() is not None:
                    break
                time.sleep(0.1)
        self.fail('Redis did not start:\n' + (self.directory / 'log').read_text())

    def stop(self):
        if self.server and self.server.poll() is None:
            self.server.terminate()
            self.server.wait(timeout=30)
        self.path.unlink(missing_ok=True)

    def connect(self, user=None, password=None):
        client = Client(self.path, user, password or self.passwords.get(user))
        self.addCleanup(client.close)
        return client

    def refused(self, client, *command, code='NOPERM'):
        with self.assertRaises(RedisError, msg=' '.join(map(str, command))) as caught:
            client(*command)
        self.assertTrue(str(caught.exception).startswith(code), caught.exception)

    def test_nothing_works_without_valid_credentials(self):
        client = self.connect()
        for command in (['PING'], ['GET', 'video:key'], ['INFO'], ['CONFIG', 'GET', '*'], ['ACL', 'WHOAMI']):
            self.refused(client, *command, code='NOAUTH')
        for credentials in (['default', ''], ['default', 'guess'], ['app_video', 'guess'], ['app_video', ''],
                            ['nobody', 'guess'], ['app_video', self.passwords['app_blog']], ['guess']):
            self.refused(client, 'AUTH', *credentials, code='WRONGPASS')
        self.refused(client, 'PING', code='NOAUTH')

    def test_each_application_can_do_its_work(self):
        for user, keys in APPS.items():
            client = self.connect(user)
            for key in keys:
                self.assertEqual(client('SETEX', key, 60, 'value') if user == 'app_blog'
                                 else client('SET', key, 'value', 'EX', 60), 'OK')
                self.assertEqual(client('EXISTS', key), 1)
                self.assertEqual(client('DEL', key), 1)
        blog = self.connect('app_blog')
        self.assertEqual([blog('SADD', 'blog:online', 'a'), blog('SCARD', 'blog:online'), blog('SREM', 'blog:online', 'a')], [1, 1, 1])
        for user, key in (('app_micumarket', ':1:hits'), ('app_video', 'video:hits')):
            client = self.connect(user)
            self.assertEqual([client('MULTI'), client('INCRBY', key, 2), client('EXPIRE', key, 60), client('EXEC')],
                             ['OK', 'QUEUED', 'QUEUED', [2, 1]])
            script = "redis.call('ZADD', KEYS[1], 1, 'x'); return redis.call('ZCARD', KEYS[1])"
            self.assertEqual(client('EVAL', script, 1, key + ':channel'), 1)
            self.assertEqual(client('BZPOPMIN', key + ':channel', 1)[1], 'x')

    def test_an_application_cannot_reach_the_keys_of_another(self):
        admin = self.connect('ops_admin')
        for keys in APPS.values():
            for key in keys:
                admin('SET', key, 'secret')
        admin('SET', 'unassigned', 'secret')
        for user, own in APPS.items():
            client = self.connect(user)
            foreign = [key for keys in APPS.values() if keys is not own for key in keys] + ['unassigned']
            for key in foreign:
                self.refused(client, 'DEL', key)
                self.refused(client, 'EXISTS', key)
                if user == 'app_blog':
                    self.refused(client, 'SETEX', key, 60, 'changed')
                    self.refused(client, 'SADD', key, 'changed')
                    continue
                self.refused(client, 'GET', key)
                self.refused(client, 'SET', key, 'changed')
                self.refused(client, 'MGET', own[0], key)
                self.refused(client, 'EVAL', 'return 1', 1, key)
                with self.assertRaisesRegex(RedisError, 'No permissions to access a key'):
                    client('EVAL', f"return redis.call('GET', '{key}')", 0)
                client('MULTI')
                self.refused(client, 'GET', key)
                self.refused(client, 'EXEC', code='EXECABORT')
        for key in [key for keys in APPS.values() for key in keys] + ['unassigned']:
            self.assertEqual(admin('GET', key), 'secret')

    def test_applications_have_no_channels(self):
        for user, keys in APPS.items():
            client = self.connect(user)
            for channel in ('any', keys[0], '__keyspace@0__:*'):
                for command in (['PUBLISH', channel, 'x'], ['SPUBLISH', channel, 'x'], ['SUBSCRIBE', channel],
                                ['PSUBSCRIBE', channel], ['SSUBSCRIBE', channel]):
                    self.refused(client, *command)
            self.refused(client, 'PUBSUB', 'CHANNELS')

    def test_applications_cannot_administer_the_server(self):
        commands = ['CONFIG GET *', 'CONFIG SET maxmemory 1', 'ACL LIST', 'ACL SETUSER app_video allkeys', 'ACL LOAD',
                    'FLUSHALL', 'FLUSHDB', 'KEYS *', 'SCAN 0', 'RANDOMKEY', 'DBSIZE', 'SAVE', 'BGSAVE', 'SHUTDOWN NOSAVE',
                    'REPLICAOF 127.0.0.1 1', 'MODULE LIST', 'FUNCTION LIST', 'SCRIPT FLUSH', 'OBJECT FREQ k', 'MONITOR',
                    'CLIENT LIST', 'CLIENT KILL TYPE normal', 'INFO', 'SLOWLOG GET', 'LATENCY LATEST', 'MIGRATE h 1 k 0 1',
                    'SWAPDB 0 1']
        for user in APPS:
            client = self.connect(user)
            for command in commands:
                self.refused(client, *command.split())
            self.refused(client, 'DEBUG', 'SLEEP', 0, code='')
            self.assertEqual(client('PING'), 'PONG')

    def test_a_dropped_connection_has_to_authenticate_again(self):
        client = self.connect('app_video')
        identifier = client('CLIENT', 'ID')
        self.assertEqual(self.connect('ops_admin')('CLIENT', 'KILL', 'ID', identifier), 1)
        with self.assertRaises(ConnectionError):
            client('PING')
        again = self.connect()
        self.refused(again, 'GET', 'video:key', code='NOAUTH')
        self.assertEqual(again('AUTH', 'app_video', self.passwords['app_video']), 'OK')
        self.refused(again, 'GET', 'blog:key')

    def test_the_policy_survives_a_restart(self):
        admin = self.connect('ops_admin')
        before = admin('ACL', 'LIST')
        admin('ACL', 'SETUSER', 'app_video', 'allkeys')
        self.assertIsNone(self.connect('app_video')('GET', 'blog:key'))
        self.stop()
        self.start()
        self.assertEqual(self.connect('ops_admin')('ACL', 'LIST'), before)
        self.refused(self.connect(), 'PING', code='NOAUTH')
        self.refused(self.connect('app_video'), 'GET', 'blog:key')


if __name__ == '__main__':
    unittest.main()
