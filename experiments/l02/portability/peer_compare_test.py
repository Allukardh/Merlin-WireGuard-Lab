"""Offline peer comparison only; no configuration generation or network access."""
import base64
import ipaddress
import re
import unittest
from dataclasses import dataclass
from pathlib import Path
import sys


@dataclass(frozen=True, repr=False)
class Peer:
    endpoint: tuple
    public_key: bytes
    allowed: frozenset
    address: frozenset
    dns: frozenset
    keepalive: int


def read_peer(text):
    sections = {}
    current = None
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        if line in ('[Interface]', '[Peer]'):
            current = line
            if current in sections:
                raise ValueError('duplicate section')
            sections[current] = {}
            continue
        if current is None or '=' not in line:
            raise ValueError('invalid syntax')
        name, value = map(str.strip, line.split('=', 1))
        if name in sections[current]:
            raise ValueError('duplicate field')
        sections[current][name] = value
    i, p = sections.get('[Interface]', {}), sections.get('[Peer]', {})
    if set(i) != {'PrivateKey', 'Address', 'DNS'} or set(p) != {'PublicKey', 'Endpoint', 'AllowedIPs', 'PersistentKeepalive'}:
        raise ValueError('unsupported shape')
    # PrivateKey is deliberately not used or returned by this peer comparison.
    key = base64.b64decode(p['PublicKey'], validate=True)
    if len(key) != 32 or not any(key) or base64.b64encode(key).decode() != p['PublicKey']:
        raise ValueError('invalid peer key')
    match = re.fullmatch(r'(?:\[([^\]]+)\]|([^:]+)):([0-9]+)', p['Endpoint'])
    if not match:
        raise ValueError('invalid endpoint')
    ip = ipaddress.ip_address(match[1] or match[2])
    port = int(match[3])
    if (ip.version != (6 if match[1] else 4) or not 1 <= port <= 65535
            or ip.is_unspecified or ip.is_multicast or getattr(ip, 'scope_id', None)):
        raise ValueError('invalid endpoint')
    items = lambda v, parse: frozenset(parse(x.strip()) for x in v.split(','))
    keepalive = int(p['PersistentKeepalive'])
    if not 0 <= keepalive <= 65535:
        raise ValueError('invalid keepalive')
    return Peer((ip, port), key, items(p['AllowedIPs'], ipaddress.ip_network),
                items(i['Address'], ipaddress.ip_interface), items(i['DNS'], ipaddress.ip_address), keepalive)


def compare(a, b):
    if (a.allowed, a.address, a.dns, a.keepalive) != (b.allowed, b.address, b.dns, b.keepalive):
        return 'local-profile-differs'
    if a.endpoint == b.endpoint:
        return 'same-ingress-peer' if a.public_key == b.public_key else 'same-ingress-different-peer'
    return 'different-ingress-same-peer' if a.public_key == b.public_key else 'different-ingress-different-peer'


KEY = base64.b64encode(bytes(range(1, 33))).decode()
FIXTURE = f'''[Interface] # synthetic
PrivateKey = synthetic-unused
Address = 10.2.0.2/32, 2001:db8::2/128
DNS = 10.2.0.1, 2001:db8::1
[Peer]
PublicKey = {KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 192.0.2.1:51820
PersistentKeepalive = 25
'''


class PeerTest(unittest.TestCase):
    def test_relations(self):
        a = read_peer(FIXTURE)
        other = base64.b64encode(bytes(range(2, 34))).decode()
        for text, want in [
            (FIXTURE + '# different name\n', 'same-ingress-peer'),
            (FIXTURE.replace(KEY, other), 'same-ingress-different-peer'),
            (FIXTURE.replace('192.0.2.1', '192.0.2.2'), 'different-ingress-same-peer'),
            (FIXTURE.replace('192.0.2.1', '192.0.2.2').replace(KEY, other), 'different-ingress-different-peer'),
            (FIXTURE.replace('192.0.2.1', '[2001:db8::8]'), 'different-ingress-same-peer'),
            (FIXTURE.replace('10.2.0.1', '10.2.0.3'), 'local-profile-differs'),
            (FIXTURE.replace(', ::/0', ''), 'local-profile-differs'),
            (FIXTURE.replace('25\n', '15\n'), 'local-profile-differs'),
        ]:
            with self.subTest(want=want):
                self.assertEqual(compare(a, read_peer(text)), want)

    def test_reject(self):
        for text in [FIXTURE + '[Peer]\n', FIXTURE + 'Endpoint = 192.0.2.2:51820\n',
                     FIXTURE.replace(KEY, 'invalid'), FIXTURE.replace('51820', '65536'),
                     FIXTURE.replace('192.0.2.1', '0.0.0.0'),
                     FIXTURE.replace('192.0.2.1', '[fe80::1%eth0]'),
                     FIXTURE + 'PresharedKey = fixture\n', FIXTURE.replace('192.0.2.1', 'example.invalid')]:
            with self.subTest():
                with self.assertRaises(ValueError):
                    read_peer(text)


if __name__ == '__main__':
    if len(sys.argv) == 3 and sys.argv[1] == '--inspect-shape':
        try:
            p = read_peer(Path(sys.argv[2]).read_text(encoding='utf-8'))
            print('Shape=recognized EndpointFamily=IPv%d DualStackAllowed=%s' % (
                p.endpoint[0].version, {ipaddress.ip_network('0.0.0.0/0'), ipaddress.ip_network('::/0')} == p.allowed))
        except Exception:
            print('STOP: unsupported shape')
            sys.exit(1)
    else:
        unittest.main()
