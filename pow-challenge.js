// nginx-pow-challenge: a proof-of-work browser check for nginx, shown only when a rate limit trips.
// MIT licence; see README.md and LICENSE.
//
// Runs in nginx's own JavaScript module (njs). When a limit_req zone refuses a page load, the
// browser gets a small page (status 429) whose JavaScript finds a nonce such that
// SHA-256(challenge + ":" + nonce) starts with $pow_bits zero bits, then calls the verify
// endpoint, which sets a signed pass cookie and redirects back. Requests carrying a valid pass
// ($pow_ok = "1") can then be left out of whichever limits you choose.
//
// Stateless: nothing is stored on the server. Challenges and passes are HMAC-SHA256 signed with
// $pow_secret and bound to the client's network ($pow_net, e.g. its /24).
//
// Variables (declare with js_var / js_set / map, see example/nginx.conf):
//   $pow_secret   required  HMAC key (keep it out of logs and world-readable files)
//   $pow_net      required  the client's network key, e.g. "203.0.113" for a /24
//   $pow_bits     optional  difficulty in leading zero bits (default 16, ~65k hashes)
//   $pow_prefix   optional  URL prefix for the endpoints (default /__pow_challenge)
//   $pow_cookie   optional  pass cookie name (default pow_pass)
//   $pow_hours    optional  pass lifetime in hours (default 24)
//   $pow_served   optional  set by this script for logging: 1, passed, fail:<reason>
//
// Exports: ok (js_set $pow_ok), page (the error_page location), verify, test.

import cr from 'crypto';

const CHALLENGE_SECONDS = 600;

function v(r, name, dflt) {
	let x;
	try { x = r.variables[name]; } catch (e) { x = undefined; }
	return (x === undefined || x === null || x === '') ? dflt : x;
}

function secret(r) {
	const s = v(r, 'pow_secret', '');
	if (s.length < 32) throw new Error('pow-challenge: $pow_secret is missing or shorter than 32 characters');
	return s;
}

function hmac(r, s) {
	return cr.createHmac('sha256', secret(r)).update(s).digest('hex');
}

function same(a, b) {
	if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
	let d = 0;
	for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
	return d === 0;
}

function net(r) { return v(r, 'pow_net', r.variables.remote_addr); }
function prefix(r) { return v(r, 'pow_prefix', '/__pow_challenge'); }
function cookieName(r) { return v(r, 'pow_cookie', 'pow_pass'); }
function now() { return Math.floor(Date.now() / 1000); }

function bits(r) {
	const b = parseInt(v(r, 'pow_bits', '16'), 10);
	return b > 0 && b < 32 ? b : 16;
}

function passSeconds(r) {
	const h = parseInt(v(r, 'pow_hours', '24'), 10);
	return (h > 0 && h <= 24 * 30 ? h : 24) * 3600;
}

function mark(r, value) {
	try { r.variables.pow_served = value; } catch (e) { /* $pow_served not declared: fine */ }
}

function zeroBits(hex) {
	let n = 0;
	for (let i = 0; i < hex.length; i++) {
		const x = parseInt(hex[i], 16);
		if (x === 0) { n += 4; continue; }
		return n + (x < 2 ? 3 : x < 4 ? 2 : x < 8 ? 1 : 0);
	}
	return n;
}

// same-site paths only: "/..." but not "//host" or "/\host"
function safePath(p) {
	return typeof p === 'string' && /^\/(?![\/\\])[^\s]*$/.test(p) ? p : '/';
}

// js_set $pow_ok: "1" if the request carries a valid, unexpired pass for this network
function ok(r) {
	const c = r.variables['cookie_' + cookieName(r)];
	if (!c) return '';
	const i = c.indexOf('-');
	if (i < 1) return '';
	const exp = c.slice(0, i);
	if (!/^\d{10}$/.test(exp) || parseInt(exp, 10) < now()) return '';
	return same(hmac(r, 'pass|' + exp + '|' + net(r)), c.slice(i + 1)) ? '1' : '';
}

function html(r, c, s, back) {
	const j = JSON.stringify;
	const verifyUrl = prefix(r) + '/verify';
	return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>Just a moment…</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;max-width:34em;margin:18vh auto;padding:0 1.2em;color:#333;text-align:center;line-height:1.5}
h1{font-size:1.4em;font-weight:600}
.bar{height:4px;background:#eee;border-radius:2px;overflow:hidden;margin:1.5em auto;max-width:16em}
.bar div{height:100%;width:30%;background:#4a7;animation:m 1.2s infinite ease-in-out}
@keyframes m{0%{margin-left:-30%}100%{margin-left:100%}}
small{color:#888}
@media (prefers-color-scheme:dark){body{background:#181818;color:#ddd}.bar{background:#333}}
</style></head><body>
<h1>Checking your browser…</h1>
<div class="bar"><div></div></div>
<p id="m">The site is busy right now, so we're making sure you're a person. This takes a second or two, and you'll continue automatically.</p>
<noscript><p><b>Please enable JavaScript to continue</b>, or try again in a few minutes.</p></noscript>
<small>You won't see this again for a while.</small>
<script>
(async function(){
var c=${j(c)},s=${j(s)},b=${j(bits(r))},back=${j(back)},u=${j(verifyUrl)},e=new TextEncoder();
function lz(a){var n=0;for(var k=0;k<a.length;k++){if(a[k]===0){n+=8;continue}return n+Math.clz32(a[k])-24}return n}
try{
for(var i=0;;i++){
var h=new Uint8Array(await crypto.subtle.digest('SHA-256',e.encode(c+':'+i)));
if(lz(h)>=b){location.replace(u+'?c='+encodeURIComponent(c)+'&s='+s+'&n='+i+'&r='+encodeURIComponent(back));return}
}
}catch(x){document.getElementById('m').textContent='Your browser could not complete the check. Please try again in a few minutes.'}
})();
</script>
</body></html>
`;
}

function serve(r, status, back) {
	const c = now() + '-' + r.variables.request_id;
	const s = hmac(r, 'chal|' + c + '|' + net(r));
	mark(r, '1');
	r.headersOut['Content-Type'] = 'text/html; charset=utf-8';
	r.headersOut['Cache-Control'] = 'no-store';
	r.return(status, html(r, c, s, back));
}

// error_page 429 = @pow_challenge: a rate limit refused this request.
// Only page loads (GET/HEAD) are challenged. A client that already has a valid pass and is still
// over a limit (one you don't exempt pass-holders from) gets a plain 429.
function page(r) {
	if ((r.method !== 'GET' && r.method !== 'HEAD') || ok(r) === '1') {
		r.headersOut['Retry-After'] = '10';
		r.headersOut['Content-Type'] = 'text/plain; charset=utf-8';
		r.return(429, 'Too many requests. Please slow down and try again in a few seconds.\n');
		return;
	}
	serve(r, 429, r.variables.request_uri);
}

// <prefix>/test[?r=/path]: always shows the challenge (status 200), whatever the limits and
// cookies, then verifies for real and goes to r (default /). For trying it out.
function test(r) {
	serve(r, 200, safePath(r.args.r));
}

// <prefix>/verify?c=&s=&n=&r=
function verify(r) {
	const a = r.args;
	const c = typeof a.c === 'string' ? a.c : '';
	const s = typeof a.s === 'string' ? a.s : '';
	const n = typeof a.n === 'string' ? a.n : '';
	const fail = function(why) {
		mark(r, 'fail:' + why);
		r.headersOut['Content-Type'] = 'text/plain; charset=utf-8';
		r.headersOut['Cache-Control'] = 'no-store';
		r.return(403, 'The browser check failed. Please go back and reload the page.\n');
	};
	const m = /^(\d{10})-[0-9a-f]{32}$/.exec(c);
	if (!m) return fail('format');
	const age = now() - parseInt(m[1], 10);
	if (age < 0 || age > CHALLENGE_SECONDS) return fail('expired');
	if (!same(hmac(r, 'chal|' + c + '|' + net(r)), s)) return fail('signature');
	if (!/^\d{1,12}$/.test(n)) return fail('nonce');
	if (zeroBits(cr.createHash('sha256').update(c + ':' + n).digest('hex')) < bits(r)) return fail('work');
	const secs = passSeconds(r);
	const exp = now() + secs;
	r.headersOut['Set-Cookie'] = cookieName(r) + '=' + exp + '-' + hmac(r, 'pass|' + exp + '|' + net(r)) +
		'; Path=/; Max-Age=' + secs + '; Secure; HttpOnly; SameSite=Lax';
	r.headersOut['Cache-Control'] = 'no-store';
	mark(r, 'passed');
	r.return(302, safePath(a.r));
}

export default { ok, page, verify, test };
