#!/bin/sh
#
# Syslog over TCP and TLS, caught by receivers that check the framing.
#
# Every receiver takes connections on a port of its own, cuts the stream
# into records by the framing it expects (octet counting, RFC 6587 3.4.1,
# or a line feed after each record) and writes one line per event:
#
#     CONN <n> <commonName of the client certificate, if any>
#     MSG <n> <record>
#     BAD <n> <what broke the framing>
#     PARTIAL <n> <bytes left over when the connection closed>
#     HANDSHAKE-FAIL <n> <reason>
#
# A receiver in mode "tlsslow" has a small receive buffer and reads 4 KB at
# a time with a pause, so that the socket fills up and nginx has to wait
# with data half written.
#
# usage: ci/stream.sh <nginx binary>
#
# Set SYSLOG_LOAD_MODULE to the path of ngx_http_syslog5424_module.so to
# test a loadable build.  Needs curl, openssl and python3.

set -eu

NGINX=${1:?path to the nginx binary missing}
WORK=${CI_WORK:-$(cd "$(dirname "$0")/.." && pwd)/ci-work}/stream
BASE=${SYSLOG_STREAM_PORT:-18560}

HTTP=$BASE
TCP=$((BASE + 1))       # octet counting
LF=$((BASE + 2))        # a line feed after each record
TLS=$((BASE + 3))       # TLS, server certificate for "localhost"
MTLS=$((BASE + 4))      # TLS, a client certificate is required
LATE=$((BASE + 5))      # the receiver comes up after the first line
RESTART=$((BASE + 6))   # the receiver goes away and comes back
FULL=$((BASE + 7))      # nobody there until the buffer has run full
TLSIP=$((BASE + 8))     # TLS, server certificate for the address 127.0.0.1
BURST=$((BASE + 9))     # TLS, a receiver that reads slowly

for tool in curl openssl python3; do
	command -v "$tool" > /dev/null || { echo "$tool is needed" >&2; exit 2; }
done

rm -rf "$WORK"
mkdir -p "$WORK/conf" "$WORK/logs" "$WORK/pki" "$WORK/out"

fail=0
note() {
	echo "  $1" >&2
	fail=1
}

# --- certificates: one CA, a server certificate, a client certificate

pki=$WORK/pki
openssl req -x509 -newkey rsa:2048 -nodes -days 2 \
	-subj /CN=syslog5424-test-ca \
	-keyout "$pki/ca.key" -out "$pki/ca.pem" 2> /dev/null

issue() {
	openssl req -newkey rsa:2048 -nodes -subj "/CN=$2" \
		-keyout "$pki/$1.key" -out "$pki/$1.csr" 2> /dev/null
	printf '%s\n' "$3" > "$pki/$1.ext"
	openssl x509 -req -days 2 -in "$pki/$1.csr" \
		-CA "$pki/ca.pem" -CAkey "$pki/ca.key" -CAcreateserial \
		-extfile "$pki/$1.ext" -out "$pki/$1.pem" 2> /dev/null
}

issue server localhost 'subjectAltName=DNS:localhost'
issue serverip 127.0.0.1 'subjectAltName=IP:127.0.0.1'
issue client nginx-client 'extendedKeyUsage=clientAuth'

# --- the receiver

cat > "$WORK/receiver.py" <<'PY'
import socket, ssl, sys, threading, time

mode, port, out, framing = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
pki = sys.argv[5:]

lock = threading.Lock()
log = open(out, 'a')

def emit(line):
    with lock:
        log.write(line + '\n')
        log.flush()

slow = mode == 'tlsslow'
ctx = None
if mode in ('tls', 'tlsslow'):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki[0], pki[1])
    if len(pki) > 2:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(pki[2])

def handle(c, n):
    peer = ''
    if ctx:
        try:
            c = ctx.wrap_socket(c, server_side=True)
        except Exception as e:
            emit('HANDSHAKE-FAIL %d %s' % (n, e.__class__.__name__))
            c.close()
            return
        cert = c.getpeercert()
        if cert:
            peer = dict(x[0] for x in cert['subject']).get('commonName', '')
    emit('CONN %d %s' % (n, peer))
    buf = b''
    while True:
        try:
            data = c.recv(4096 if slow else 65536)
        except Exception:
            break
        if slow:
            time.sleep(0.01)
        if not data:
            break
        buf += data
        while buf:
            if framing == 'octet':
                sp = buf.find(b' ')
                if sp < 0:
                    break
                head = buf[:sp]
                if not head.isdigit() or head.startswith(b'0'):
                    emit('BAD %d %r' % (n, buf[:40]))
                    buf = b''
                    break
                size = int(head)
                if len(buf) < sp + 1 + size:
                    break
                msg, buf = buf[sp + 1:sp + 1 + size], buf[sp + 1 + size:]
            else:
                nl = buf.find(b'\n')
                if nl < 0:
                    break
                msg, buf = buf[:nl], buf[nl + 1:]
            emit('MSG %d %s' % (n, msg.decode('latin-1')))
    if buf:
        emit('PARTIAL %d %d' % (n, len(buf)))
    c.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if slow:
    # inherited by the accepted socket: the window stays small
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
srv.bind(('127.0.0.1', port))
srv.listen(16)

n = 0
while True:
    c, _ = srv.accept()
    n += 1
    threading.Thread(target=handle, args=(c, n), daemon=True).start()
PY

pids=
receive() {
	# receive <name> <mode> <port> <framing> [pki files]
	name=$1
	shift
	python3 "$WORK/receiver.py" "$@" > /dev/null 2>&1 < /dev/null &
	pids="$pids $!"
	echo "$!" > "$WORK/out/$name.pid"
}

load=
[ -n "${SYSLOG_LOAD_MODULE:-}" ] && load="load_module $SYSLOG_LOAD_MODULE;"

cat > "$WORK/conf/nginx.conf" <<CONF
$load
daemon on;
master_process on;
worker_processes 1;
pid $WORK/logs/nginx.pid;
error_log $WORK/logs/error.log info;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $WORK/tmp;
    log_format burst '\$arg_n';

    server {
        listen 127.0.0.1:$HTTP;

        location /tcp {
            syslog5424 syslog:server=127.0.0.1:$TCP,tag=streamtest
                       transport=tcp
                       'sd=[probe@32473 ua="\$http_user_agent"]'
                       'message=tcp \$arg_n \$http_x_probe';
            return 200 "x";
        }

        location /lf {
            syslog5424 syslog:server=127.0.0.1:$LF transport=tcp framing=lf
                       'message=lf \$arg_n';
            return 200 "x";
        }

        location /tls {
            syslog5424 syslog:server=127.0.0.1:$TLS transport=tls
                       tls_trusted_certificate=$pki/ca.pem tls_name=localhost
                       'message=tls \$arg_n';
            return 200 "x";
        }

        location /wrongname {
            # no tls_name: 127.0.0.1 is checked, the certificate is for
            # localhost only
            syslog5424 syslog:server=127.0.0.1:$TLS transport=tls
                       tls_trusted_certificate=$pki/ca.pem
                       'message=wrongname';
            return 200 "x";
        }

        location /tlsip {
            # an address and no tls_name: checked against the iPAddress
            # entry of the certificate
            syslog5424 syslog:server=127.0.0.1:$TLSIP transport=tls
                       tls_trusted_certificate=$pki/ca.pem
                       'message=tlsip \$arg_n';
            return 200 "x";
        }

        location /burst {
            # one line per request that nginx served, to tell a line sent
            # twice from a request made twice
            access_log $WORK/logs/burst.log burst;
            syslog5424 syslog:server=127.0.0.1:$BURST transport=tls
                       tls_trusted_certificate=$pki/ca.pem tls_name=localhost
                       'message=burst \$arg_n \$http_x_probe';
            return 200 "x";
        }

        location /mtls {
            syslog5424 syslog:server=127.0.0.1:$MTLS transport=tls
                       tls_trusted_certificate=$pki/ca.pem tls_name=localhost
                       tls_certificate=$pki/client.pem
                       tls_certificate_key=$pki/client.key
                       'message=mtls';
            return 200 "x";
        }

        location /nocert {
            syslog5424 syslog:server=127.0.0.1:$MTLS transport=tls
                       tls_trusted_certificate=$pki/ca.pem tls_name=localhost
                       'message=nocert';
            return 200 "x";
        }

        location /late {
            syslog5424 syslog:server=127.0.0.1:$LATE transport=tcp
                       'message=late \$arg_n';
            return 200 "x";
        }

        location /restart {
            syslog5424 syslog:server=127.0.0.1:$RESTART transport=tcp
                       'message=restart \$arg_n';
            return 200 "x";
        }

        location /full {
            syslog5424 syslog:server=127.0.0.1:$FULL transport=tcp buffer=4k
                       'message=full \$arg_n \$http_x_probe';
            return 200 "x";
        }

        location /defaultport {
            # no port written: TLS goes to 6514
            syslog5424 syslog:server=127.0.0.1 transport=tls tls_verify=off
                       message=defaultport;
            return 200 "x";
        }
    }
}
CONF

cleanup() {
	# runs from an EXIT trap under set -e, where a failing line would
	# abort the function and become the exit status of the script
	if [ -f "$WORK/logs/nginx.pid" ]; then
		kill -QUIT "$(cat "$WORK/logs/nginx.pid")" 2>/dev/null || true
	fi
	for p in $pids; do
		kill "$p" 2>/dev/null || true
	done
	sleep 1
}
trap cleanup EXIT INT TERM

out=$WORK/out

receive tcp plain "$TCP" "$out/tcp.txt" octet
receive lf plain "$LF" "$out/lf.txt" lf
receive tls tls "$TLS" "$out/tls.txt" octet "$pki/server.pem" "$pki/server.key"
receive tlsip tls "$TLSIP" "$out/tlsip.txt" octet \
	"$pki/serverip.pem" "$pki/serverip.key"
receive burst tlsslow "$BURST" "$out/burst.txt" octet \
	"$pki/server.pem" "$pki/server.key"
receive mtls tls "$MTLS" "$out/mtls.txt" octet \
	"$pki/server.pem" "$pki/server.key" "$pki/ca.pem"
receive restart1 plain "$RESTART" "$out/restart1.txt" octet
sleep 1

"$NGINX" -p "$WORK" -c "$WORK/conf/nginx.conf"
sleep 1

get() {
	curl -s -o /dev/null "$@" || note "curl $* failed"
}

get -H 'User-Agent: ua"]x' -H "$(printf 'X-Probe: a\tb')" \
	"http://127.0.0.1:$HTTP/tcp?n=1"
get "http://127.0.0.1:$HTTP/tcp?n=2"
get "http://127.0.0.1:$HTTP/lf?n=1"
get "http://127.0.0.1:$HTTP/lf?n=2"
get "http://127.0.0.1:$HTTP/tls?n=1"
get "http://127.0.0.1:$HTTP/tls?n=2"
get "http://127.0.0.1:$HTTP/wrongname"
get "http://127.0.0.1:$HTTP/tlsip?n=1"
get "http://127.0.0.1:$HTTP/mtls"
get "http://127.0.0.1:$HTTP/nocert"
get "http://127.0.0.1:$HTTP/restart?n=1"
get "http://127.0.0.1:$HTTP/late?n=1"
get "http://127.0.0.1:$HTTP/late?n=2"
get "http://127.0.0.1:$HTTP/defaultport"

# 1000 bytes of message against a buffer of 4k: three lines fit, the
# others have to be dropped and counted
big=$(awk 'BEGIN{while(i++<1000)printf "B"}')
i=0
while [ $i -lt 10 ]; do
	i=$((i + 1))
	get -H "X-Probe: $big" "http://127.0.0.1:$HTTP/full?n=$i"
done

# 1000 lines of almost 2 KB at once against a receiver that reads slowly
# and the default buffer of 64k: writes that have to wait, records cut
# across writes, a buffer that moves its contents and runs full
huge=$(awk 'BEGIN{while(i++<1900)printf "C"}')
curl -s -Z --parallel-max 32 -H "X-Probe: $huge" \
	"http://127.0.0.1:$HTTP/burst?n=[1-1000]" > /dev/null ||
	note "the parallel requests to /burst failed"

sleep 1

# the receiver of /restart goes away and a new one takes the port
gone=$(cat "$WORK/out/restart1.pid")
kill "$gone"
wait "$gone" 2>/dev/null || true
sleep 1
receive restart2 plain "$RESTART" "$out/restart2.txt" octet
receive late plain "$LATE" "$out/late.txt" octet
receive full plain "$FULL" "$out/full.txt" octet
sleep 1
get "http://127.0.0.1:$HTTP/restart?n=2"
get "http://127.0.0.1:$HTTP/restart?n=3"

# a new connection is tried after 1 s, 2 s, 4 s: the receivers that
# came up late are reached within that
sleep 6

show() {
	echo "  -- $1"
	sed 's/^/     /' "$out/$1.txt" 2>/dev/null || true
}

msgs() {
	grep -c "^MSG .* $2" "$out/$1.txt" 2>/dev/null || true
}

echo "== octet counting over TCP"
show tcp
[ "$(msgs tcp 'tcp [12]')" -eq 2 ] || note "expected two records over TCP"
grep -q '^BAD\|^PARTIAL' "$out/tcp.txt" && note "the octet counting is broken"
[ "$(grep -c '^CONN' "$out/tcp.txt")" -eq 1 ] ||
	note "two lines took more than one connection"
grep -qE '^MSG 1 <190>1 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}[+-][0-9]{2}:[0-9]{2} [^ ]+ streamtest [0-9]+ - \[probe@32473 ua="ua\\"\\]x"\] tcp 1 a\\x09b$' "$out/tcp.txt" ||
	note "the TCP record does not match the grammar, or was not escaped"

echo "== a line feed after each record"
show lf
[ "$(msgs lf 'lf [12]$')" -eq 2 ] || note "expected two records framed by LF"
grep -qE '^MSG 1 <190>1 .* - - lf 1$' "$out/lf.txt" ||
	note "the LF record does not match the grammar"

echo "== TLS"
show tls
[ "$(msgs tls 'tls [12]$')" -eq 2 ] || note "expected two records over TLS"
grep -q 'wrongname' "$out/tls.txt" &&
	note "a server whose certificate does not match got the line"
grep -q 'certificate does not match "127.0.0.1"' "$WORK/logs/error.log" ||
	note "no error log line for the name that did not match"

echo "== TLS to an address, checked against the address in the certificate"
show tlsip
[ "$(msgs tlsip 'tlsip 1$')" -eq 1 ] ||
	note "a certificate for 127.0.0.1 was not accepted for 127.0.0.1"

echo "== TLS under back pressure"
# the receiver reads slowly: wait until it has had everything, at most 60 s
i=0
while :; do
	n=$(msgs burst 'burst [0-9]* C')
	dropped=$(grep "syslog5424 dropped [0-9]* lines.*127.0.0.1:$BURST" \
		"$WORK/logs/error.log" | grep -o "dropped [0-9]*" |
		awk -v total=0 '{total += $2} END {print total}')
	[ "$((n + dropped))" -ge 1000 ] && break
	[ $i -ge 60 ] && break
	sleep 1
	i=$((i + 1))
done
served=$(grep -c . "$WORK/logs/burst.log" || true)
# one snapshot for both counts, the receiver may still be writing
grep 'burst [0-9]* C' "$out/burst.txt" | awk '{print $(NF-1)}' > "$WORK/burst.n" || true
n=$(grep -c . "$WORK/burst.n" || true)
uniq=$(sort -u "$WORK/burst.n" | wc -l)
echo "  $served requests served, $n lines arrived, $dropped dropped and counted"
[ "$((n + dropped))" -eq "$served" ] ||
	note "arrived and dropped do not add up to the $served requests served"
[ "$served" -eq 1000 ] || note "nginx served $served requests, not 1000"
if [ "$uniq" -ne "$n" ]; then
	note "a line arrived twice"
	sort "$WORK/burst.n" | uniq -d | head -5 | sed 's/^/    twice: /' >&2
	sort "$WORK/logs/burst.log" | uniq -d | head -5 |
		sed 's/^/    requested twice: /' >&2
fi
grep -q '^BAD\|^PARTIAL' "$out/burst.txt" && note "the framing broke under back pressure"
[ "$(grep -c '^CONN' "$out/burst.txt")" -eq 1 ] ||
	note "the connection was given up under back pressure"

echo "== TLS with a client certificate"
show mtls
grep -q '^CONN [0-9]* nginx-client$' "$out/mtls.txt" ||
	note "the client certificate was not presented"
[ "$(msgs mtls 'mtls$')" -eq 1 ] || note "the line with a client certificate is missing"
grep -q 'nocert' "$out/mtls.txt" &&
	note "a connection without client certificate got through"

echo "== the receiver comes up late"
show late
[ "$(msgs late 'late [12]$')" -eq 2 ] ||
	note "the lines written before the receiver was up did not arrive"

echo "== the receiver restarts"
show restart1
show restart2
[ "$(msgs restart1 'restart 1$')" -eq 1 ] || note "the first line is missing"
[ "$(msgs restart2 'restart [23]$')" -eq 2 ] ||
	note "after the restart the lines did not reach the new receiver"

echo "== the buffer runs full"
show full | cut -c1-60
n=$(msgs full 'full [0-9]* B')
echo "  $n of 10 lines kept"
[ "$n" -ge 1 ] && [ "$n" -le 4 ] || note "expected one to four lines, got $n"
grep -q 'buffer is full, dropping lines' "$WORK/logs/error.log" ||
	note "no warning when the buffer ran full"
grep -q "syslog5424 dropped $((10 - n)) lines" "$WORK/logs/error.log" ||
	note "the number of dropped lines is not reported, or is wrong"

echo "== TLS without a port goes to 6514"
if grep -q 'syslog server: 127.0.0.1:6514' "$WORK/logs/error.log"; then
	echo "  ok"
else
	note "the default port for TLS is not 6514"
fi

echo "== a worker with pending attempts does not hold up the shutdown"
master=$(cat "$WORK/logs/nginx.pid")
kill -QUIT "$master"
i=0
while kill -0 "$master" 2>/dev/null && [ $i -lt 50 ]; do
	sleep 0.2
	i=$((i + 1))
done
if kill -0 "$master" 2>/dev/null; then
	note "nginx still runs 10 s after QUIT"
else
	echo "  gone after $((i * 2 / 10)) s"
fi
rm -f "$WORK/logs/nginx.pid"

echo "== error log"
# One crit is expected: the receiver of /nocert refuses the connection for
# want of a client certificate, and OpenSSL's reason for that is not among
# those nginx logs at a lower level.  proxy_ssl logs the same.
grep -E '\[(alert|emerg|crit)\]' "$WORK/logs/error.log" |
	grep -v 'alert certificate required' > "$WORK/severe.txt" || true
if [ -s "$WORK/severe.txt" ]; then
	note "alert, crit or emerg in the error log"
	head -5 "$WORK/severe.txt" >&2
else
	echo "  clean"
fi

[ "$fail" -eq 0 ] || { echo "ci/stream.sh: failed" >&2; exit 1; }
echo "ci/stream.sh: ok"
