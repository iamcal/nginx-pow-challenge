#!/usr/bin/env python3
"""End-to-end check of an nginx-pow-challenge install, acting like a browser.

Fetches the always-on test page, solves the proof of work, calls verify, and checks that a
pass cookie comes back and that tampered requests are refused.

usage: solve.py https://example.com [--prefix /__pow_challenge] [--resolve IP] [--insecure]
"""
import argparse, hashlib, http.client, json, re, socket, ssl, sys, time, urllib.parse

p = argparse.ArgumentParser()
p.add_argument('base', help='site URL, e.g. https://example.com')
p.add_argument('--prefix', default='/__pow_challenge')
p.add_argument('--resolve', help='connect to this IP instead of resolving the host')
p.add_argument('--insecure', action='store_true', help="don't verify the TLS certificate (local tests)")
a = p.parse_args()
u = urllib.parse.urlparse(a.base)
host, port = u.hostname, u.port or 443
ctx = ssl.create_default_context()
if a.insecure:
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE


def get(path, cookie=None):
    c = http.client.HTTPSConnection(host, port, context=ctx, timeout=20)
    if a.resolve:
        c._create_connection = lambda addr, timeout, src: socket.create_connection((a.resolve, port), timeout, src)
    h = {'User-Agent': 'nginx-pow-challenge-test/1.0'}
    if cookie:
        h['Cookie'] = cookie
    c.request('GET', path, headers=h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode('utf-8', 'replace')


def lead(d):
    n = 0
    for x in d:
        if x == 0:
            n += 8
            continue
        return n + 8 - x.bit_length()
    return n


def check(name, cond, detail=''):
    print(('PASS ' if cond else 'FAIL ') + name + (f'  ({detail})' if detail else ''))
    return cond


ok = True
s, h, body = get(a.prefix + '/test?r=/somewhere')
ok &= check('test page served', s == 200 and 'Checking your browser' in body, f'status {s}')
c = json.loads(re.search(r'var c=("[^"]+")', body).group(1))
sig = json.loads(re.search(r',s=("[0-9a-f]+")', body).group(1))
bits = int(re.search(r',b=(\d+)', body).group(1))
back = json.loads(re.search(r'back=("[^"]*")', body).group(1))
ok &= check('return path kept', back == '/somewhere', back)

t, n = time.time(), 0
while lead(hashlib.sha256(f'{c}:{n}'.encode()).digest()) < bits:
    n += 1
print(f'     solved {bits} bits: nonce {n}, {time.time() - t:.2f}s in Python')

q = lambda **kw: a.prefix + '/verify?' + urllib.parse.urlencode(kw)
s, h, _ = get(q(c=c, s=sig, n=n, r=back))
cookie = h.get('Set-Cookie', '')
ok &= check('verify accepts the solution', s == 302 and h.get('Location', '').endswith('/somewhere'), f'{s} {h.get("Location")}')
ok &= check('pass cookie set', '=' in cookie and 'HttpOnly' in cookie and 'Secure' in cookie, cookie.split(';')[0][:20] + '...')

s, h, _ = get(q(c=c, s='0' * 64, n=n, r='/'))
ok &= check('bad signature refused', s == 403, f'status {s}')
s, h, _ = get(q(c=c, s=sig, n=n + 1 if lead(hashlib.sha256(f'{c}:{n + 1}'.encode()).digest()) < bits else n + 2, r='/'))
ok &= check('wrong nonce refused', s == 403, f'status {s}')
s, h, _ = get(q(c=c, s=sig, n=n, r='//evil.example/'))
ok &= check('off-site redirect blocked', s == 302 and not h.get('Location', '').startswith('//') and 'evil' not in h.get('Location', ''), h.get('Location', ''))
sys.exit(0 if ok else 1)
