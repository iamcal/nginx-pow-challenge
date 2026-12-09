# nginx-pow-challenge

Force visitors' browsers to perform a proof-of-work challenge when they trip a rate limit.

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/challenge-dark.png">
  <img src="docs/challenge-light.png" width="760" alt="The challenge page: &quot;Checking your browser…&quot; with a progress bar and &quot;The site is busy right now, so we're making sure you're a person. This takes a second or two, and you'll continue automatically.&quot;">
</picture>
</p>

It's built to combat traffic floods that per-IP limits can't stop: thousands of addresses (residential
proxies, botnets, cloud ranges) making one or two requests each. Put those requests in a shared
bucket, and when it overflows, real browsers solve the check once and get through. The flood has
to do the work for every request.

Normally nobody sees anything. When one of your `limit_req` zones refuses a page load, the
visitor gets a small "Checking your browser…" page instead of a bare `429`. Their browser spends
about a second finding a SHA-256 proof of work, gets a signed pass cookie, and carries on to the
page they asked for. Requests with a valid pass can then skip whichever limits you choose.

- **One file** of [njs](https://nginx.org/en/docs/njs/) (nginx's built-in JavaScript), about 200
  lines. No extra daemon, no database, no compiling: Debian and Ubuntu package the module as
  `libnginx-mod-http-js`.
- **Stateless.** Challenges and passes are HMAC-SHA256 signed and bound to the client's network
  (its /24 or IPv6 /48 by default). Nothing is stored on the server.
- **Only when needed.** It's wired in through `error_page 429`, so it costs nothing until a limit
  trips, and it can't make things worse for clients that can't run JavaScript: they get the
  same refusal they would have got anyway.

Inspired by [Anubis](https://github.com/TecharoHQ/anubis), which challenges every new visitor;
this does the same kind of check, but only for traffic over your limits, and inside nginx.


## What a visitor sees

A plain page, light or dark to match their system:

> **Checking your browser…**
> *(progress bar)*
> The site is busy right now, so we're making sure you're a person. This takes a second or two,
> and you'll continue automatically.

At the default difficulty (16 bits, about 65,000 SHA-256 hashes on average) that's typically
well under a second on a desktop and a second or two on a phone. Then it redirects back to the
page they asked for, and they won't see it again until the pass expires (24 hours by default) or
they change networks. Without JavaScript the page says so and asks them to try again later.

`<prefix>/test` always shows the page, whatever the limits or cookies, so you can see it for
yourself: `https://your.site/__pow_challenge/test?r=/somewhere`.

## How it works

1. A `limit_req` zone refuses a request. `error_page 429 = @pow_challenge` hands it to
   `pow.page`.
2. For a `GET`/`HEAD` without a valid pass, `pow.page` returns the challenge page with status
   429. The challenge is `<unix time>-<random>`, signed with HMAC over the challenge and the
   client's network. (Other methods, and clients that already have a pass but are still over a
   limit, get a plain 429.)
3. The page's JavaScript uses WebCrypto to find a nonce `n` where `SHA-256(challenge + ":" + n)`
   starts with `$pow_bits` zero bits. It then loads `<prefix>/verify?c=…&s=…&n=…&r=<page>`.
4. `pow.verify` checks the signature, the network, the age (10 minutes at most) and the work.
   It then sets the pass cookie `<expiry>-<HMAC(expiry, network)>` (`HttpOnly; Secure;
   SameSite=Lax`) and redirects to the original page. Only same-site paths are allowed.
5. `js_set $pow_ok pow.ok` is `1` on any request with a valid pass. Use it in `map`s to leave
   pass-holders out of the limits you choose.

## Install

```sh
apt install libnginx-mod-http-js             # Debian/Ubuntu; elsewhere, see nginx.org/en/docs/njs/install.html
mkdir -p /etc/nginx/pow-challenge
cp pow-challenge.js /etc/nginx/pow-challenge/
( umask 077; printf 'js_var $pow_secret %s;\n' "$(openssl rand -hex 32)" > /etc/nginx/pow-secret.conf )
```

Then adapt [`example/nginx.conf`](example/nginx.conf), run `nginx -t`, and reload. The pieces
are:

```nginx
js_path /etc/nginx/pow-challenge/;
js_import pow from pow-challenge.js;
include /etc/nginx/pow-secret.conf;          # js_var $pow_secret ...; (root-only file)
js_var $pow_served;                          # for logging
js_set $pow_ok pow.ok;

map $remote_addr $pow_net {                  # what a pass is bound to: /24, IPv6 /48
	~^(?<n4>\d+\.\d+\.\d+)\.\d+$            $n4;
	~^(?<n6>[0-9a-f]+:[0-9a-f]+:[0-9a-f]+): $n6;
	default                                 $remote_addr;
}

map $pow_ok $pow_busy_key { "" busy; default ""; }      # pass-holders aren't counted
limit_req_zone $binary_remote_addr zone=per_ip:10m    rate=3r/s;
limit_req_zone $pow_busy_key       zone=busy:1m       rate=10r/s;
limit_req_zone $binary_remote_addr zone=pow_verify:5m rate=1r/s;

server {
	location = /__pow_challenge/verify { limit_req zone=pow_verify burst=10 nodelay; js_content pow.verify; }
	location = /__pow_challenge/test   { limit_req zone=pow_verify burst=10 nodelay; js_content pow.test; }
	location @pow_challenge            { js_content pow.page; }

	location / {
		error_page 429 = @pow_challenge;
		limit_req zone=per_ip burst=40 nodelay;
		limit_req zone=busy   burst=50 nodelay;
		proxy_pass http://backend;
	}
}
```

## Settings

| Variable | Default | |
|---|---|---|
| `$pow_secret` | (required) | HMAC key, at least 32 characters. Changing it invalidates every pass; visitors just get challenged again. |
| `$pow_net` | client address | What a pass is bound to. A /24 lets phones keep their pass as their address changes within a range. |
| `$pow_bits` | `16` | Difficulty. Each +1 doubles the average work. |
| `$pow_prefix` | `/__pow_challenge` | Where `verify` and `test` live. The `location`s must match. |
| `$pow_cookie` | `pow_pass` | Pass cookie name. |
| `$pow_hours` | `24` | Pass lifetime. |
| `$pow_served` | | Set by the script for your logs: `1` (page shown), `passed`, `fail:<reason>`. |

Log `$pow_ok` and `$pow_served` to see it working, e.g.
`log_format pow '... limit=$limit_req_status pass=$pow_ok pow=$pow_served';`.

## Choosing what to exempt

The design that works well is two kinds of limit:

- **Per client** (per IP, per /24): applies to everyone, pass or not. A bot that solves one
  challenge still can't flood from one address.
- **Shared buckets** keyed on something a flood has in common, with pass-holders left out (key
  `""` when `$pow_ok` is `1`). Examples: all anonymous visitors to an expensive section (a
  forum, search), a whole cloud provider's ASN, or one exact user agent + referer seen from
  thousands of addresses. When a shared bucket overflows, everyone in it is challenged, and real
  browsers get through.

Leave search-engine crawlers, uptime monitors, feeds and APIs out of the challenged limits (or
out of the limits entirely). They can't run JavaScript.

## Gotchas

- `limit_req` runs in nginx's preaccess phase, so it never sees requests answered by `return` or
  `rewrite ... redirect` (rewrite phase, earlier). Limits only apply to locations that reach a
  content handler such as `proxy_pass`, `fastcgi_pass` or `js_content`.
- nginx can't change the key of an existing `limit_req_zone` on reload ("uses the X key while
  previously it used the Y key"). The reload fails and the old config keeps running. Give the
  zone a new name instead.
- Keep `$pow_secret` out of logs and out of files the worker user can read; `js_var` in a
  root-only include does that.
- The pass is a bearer token for its network: anyone on the same /24 who copies the cookie can
  use it until it expires. That's the trade-off for letting mobile users keep their pass.
- Proof of work raises the cost of a flood; it doesn't make one impossible. A determined
  attacker with real browsers can solve challenges. Keep the per-client limits in place, and
  raise `$pow_bits` if you see many passes from one network.

## Testing

```sh
test/run-local.sh                       # throwaway nginx on 127.0.0.1:18443 (no root), runs everything below
test/solve.py https://your.site         # against a real install: test page, solve, verify, tampering
```

`solve.py` acts like a browser. It checks that the test page appears, that a correct solution
gets a pass cookie and the right redirect, and that a bad signature, a wrong nonce and an
off-site redirect are all refused.

## Requirements

nginx with njs 0.7 or later (for `js_var`, ES modules and `crypto.createHmac`). Tested with nginx
1.28 and njs 0.9.4 on Ubuntu 26.04. Visitors need a browser with WebCrypto (`crypto.subtle`),
which means any browser from the last several years, over HTTPS.

## Licence

MIT. See [LICENSE](LICENSE).
