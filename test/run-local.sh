#!/bin/bash
# Run pow-challenge.js in a throwaway nginx (no root needed) on https://127.0.0.1:18443 with the
# example limits, then run solve.py against it and hammer the limits to see the challenge appear.
# Needs nginx with the njs module (Debian/Ubuntu: libnginx-mod-http-js) and openssl.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'kill $(cat $T/nginx.pid 2>/dev/null) 2>/dev/null; rm -rf $T' EXIT
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost \
	-keyout $T/key.pem -out $T/cert.pem 2>/dev/null
printf 'js_var $pow_secret %s;\n' "$(openssl rand -hex 32)" > $T/secret.conf
MOD=$(ls /usr/lib/nginx/modules/ngx_http_js_module.so /usr/lib64/nginx/modules/ngx_http_js_module.so 2>/dev/null | head -1 || true)
[ -n "$MOD" ] || { echo "ngx_http_js_module.so not found (install libnginx-mod-http-js)"; exit 1; }
cat > $T/nginx.conf <<CONF
load_module $MOD;
pid $T/nginx.pid;
error_log $T/error.log notice;
events {}
http {
	access_log $T/access.log;
	client_body_temp_path $T; proxy_temp_path $T; fastcgi_temp_path $T; uwsgi_temp_path $T; scgi_temp_path $T;
	js_path $PWD/;
	js_import pow from pow-challenge.js;
	include $T/secret.conf;
	js_var \$pow_bits 16;
	js_var \$pow_served;
	js_set \$pow_ok pow.ok;
	map \$remote_addr \$pow_net { ~^(?<n4>\d+\.\d+\.\d+)\.\d+\$ \$n4; default \$remote_addr; }
	map \$pow_ok \$pow_busy_key { "" busy; default ""; }
	limit_req_zone \$pow_busy_key zone=busy:1m rate=1r/s;
	limit_req_zone \$binary_remote_addr zone=pow_verify:1m rate=1r/s;
	limit_req_status 429;
	log_format pow '\$remote_addr "\$request" \$status limit=\$limit_req_status pass=\$pow_ok pow=\$pow_served';
	server {
		listen 127.0.0.1:18443 ssl;
		ssl_certificate $T/cert.pem; ssl_certificate_key $T/key.pem;
		access_log $T/access.log pow;
		location = /__pow_challenge/verify { limit_req zone=pow_verify burst=10 nodelay; js_content pow.verify; }
		location = /__pow_challenge/test { limit_req zone=pow_verify burst=10 nodelay; js_content pow.test; }
		location @pow_challenge { js_content pow.page; }
		# (proxied to a stub backend: "return" would run before limit_req and bypass it)
		location / { error_page 429 = @pow_challenge; limit_req zone=busy burst=5 nodelay; proxy_set_header X-Pass \$pow_ok; proxy_pass http://127.0.0.1:18080; }
	}
	server {
		listen 127.0.0.1:18080;
		access_log off;
		location / { return 200 "page \$uri pass=\$http_x_pass\n"; }
	}
}
CONF
nginx -t -q -c $T/nginx.conf -p $T 2>&1 | grep -v "could not open error log" || true
nginx -c $T/nginx.conf -p $T 2>&1 | grep -v "could not open error log" || true
sleep 1
echo "== solve.py"
python3 test/solve.py https://localhost:18443 --resolve 127.0.0.1 --insecure
echo "== 20 page loads at once with no pass (shared bucket: 1 r/s, burst 5)"
for i in $(seq 20); do curl -sk -o /dev/null -w "%{http_code} " https://127.0.0.1:18443/p$i & done; wait; echo
curl -sk https://127.0.0.1:18443/after | grep -q "Checking your browser" && echo "PASS over the limit: challenge page" || { echo "FAIL no challenge page"; exit 1; }
echo "== same, with a pass from solve.py's flow"
CK=$(python3 - <<PY
import hashlib,json,re,ssl,urllib.request,urllib.parse
ctx=ssl._create_unverified_context()
b=urllib.request.urlopen('https://127.0.0.1:18443/__pow_challenge/test',context=ctx).read().decode()
c=json.loads(re.search(r'var c=("[^"]+")',b).group(1)); s=json.loads(re.search(r',s=("[0-9a-f]+")',b).group(1)); bits=int(re.search(r',b=(\d+)',b).group(1))
def lead(d):
    n=0
    for x in d:
        if x==0: n+=8; continue
        return n+8-x.bit_length()
    return n
n=0
while lead(hashlib.sha256(f'{c}:{n}'.encode()).digest())<bits: n+=1
class NR(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a): return None
op=urllib.request.build_opener(NR,urllib.request.HTTPSHandler(context=ctx))
try: op.open('https://127.0.0.1:18443/__pow_challenge/verify?'+urllib.parse.urlencode(dict(c=c,s=s,n=n,r='/')))
except urllib.error.HTTPError as e: print(e.headers['Set-Cookie'].split(';')[0])
PY
)
for i in $(seq 20); do curl -sk -o /dev/null -w "%{http_code} " -H "Cookie: $CK" https://127.0.0.1:18443/q$i & done; wait; echo
curl -sk -H "Cookie: $CK" https://127.0.0.1:18443/x | grep -q "pass=1" && echo "PASS with a pass: not limited" || { echo "FAIL pass not honoured"; exit 1; }
echo "== log (last 4)"; tail -4 $T/access.log
