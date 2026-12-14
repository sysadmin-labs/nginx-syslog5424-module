# nginx-syslog5424-module

[![Build&Test][build-test-badge]][build-test-link]
[![Syslog][syslog-badge]][syslog-link]
[![FreeBSD][freebsd-badge]][freebsd-link]
[![A/UBSan][sanitizers-badge]][sanitizers-link]
[![Valgrind][valgrind-badge]][valgrind-link]
[![Reload][reload-badge]][reload-link]
[![CodeQL][codeql-badge]][codeql-link]
[![Lint][lint-badge]][lint-link]

[build-test-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/build-test.yml/badge.svg
[build-test-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/build-test.yml
[syslog-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/syslog.yml/badge.svg
[syslog-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/syslog.yml
[freebsd-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/freebsd.yml/badge.svg
[freebsd-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/freebsd.yml
[sanitizers-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/sanitizers.yml/badge.svg
[sanitizers-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/sanitizers.yml
[valgrind-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/valgrind.yml/badge.svg
[valgrind-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/valgrind.yml
[reload-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/reload.yml/badge.svg
[reload-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/reload.yml
[codeql-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/codeql.yml/badge.svg
[codeql-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/codeql.yml
[lint-badge]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/lint.yml/badge.svg
[lint-link]: https://github.com/sysadmin-labs/nginx-syslog5424-module/actions/workflows/lint.yml

Access logging to a syslog server in the RFC 5424 format of 2009 instead of
the BSD format of RFC 3164 that nginx speaks.

nginx logs to syslog in the old format only: a priority, a month, a day, a
clock without a year, a hostname and a tag.  RFC 5424 adds what a current
collector expects, a version, an RFC 3339 timestamp with time zone, an
explicit process id, a message id and structured data.

The line goes out over UDP, as nginx sends its own, or over TCP (RFC 6587)
or TLS (RFC 5425) with certificate checking and client certificates.

## Synopsis

```nginx
http {
    server {
        location / {
            syslog5424 syslog:server=10.0.0.5:514,facility=local1,severity=notice,tag=shop
                       msgid=access
                       'sd=[request@32473 status="$status" bytes="$body_bytes_sent"]'
                       'message=$remote_addr "$request" $http_referer';
        }

        location /health {
            syslog5424 off;
        }

        location /api {
            syslog5424 syslog:server=logs.example.org,tag=api
                       transport=tls
                       tls_trusted_certificate=/etc/ssl/syslog-ca.pem
                       'message=$remote_addr "$request" $status';
        }
    }
}
```

A line on the wire then reads

```
<141>1 2026-10-19T20:17:38+00:00 shopfront shop 19079 access [request@32473 status="200" bytes="612"] 192.0.2.7 "GET / HTTP/1.1" -
```

## Directives

### `syslog5424`

**syntax:** `syslog5424 syslog:server=<address>[,facility=][,severity=][,tag=][,nohostname] [msgid=<value>] [sd=<value>] message=<value> [transport=udp|tcp|tls] [framing=octet|lf] [buffer=<size>] [tls_...]`
**syntax:** `syslog5424 off`
**context:** `http`, `server`, `location`, `if in location`

The first parameter is the destination and is parsed by nginx itself, so
`server=`, `facility=`, `severity=`, `tag=` and `nohostname` mean what they
mean in `access_log` and `error_log`.  The tag becomes the RFC 5424
APP-NAME, and `nohostname` sends the NIL value in place of the hostname.

`msgid=`, `sd=` and `message=` take variables.  `message=` is required,
`msgid=` and `sd=` default to the NIL value `-`.  A hostname, tag or `msgid`
that is not printable ASCII without spaces, or longer than RFC 5424 allows
for that field (255, 48 and 32 octets), is replaced by `-`, since a value
containing a space would shift every field behind it.

Several targets may be configured in one place; each is sent its own
datagram.  `syslog5424 off` silences the targets inherited from an enclosing
block; a block that names a target of its own is not silenced by an `off`
further out, and `off` next to a target in the same block is a configuration
error.

A parameter whose value contains a space has to be quoted as a whole, the
way nginx quotes: `'message=$remote_addr $status'`, not
`message='$remote_addr $status'`.

**Client bytes.** A variable carries whatever the client sent, so the value
of a variable is escaped and the text around it is not.  In `sd=` the module
knows which is which: the element, its brackets, names and quotes are taken
as written, and every variable inside it is escaped the way RFC 5424 section
6.3.3 asks for, `"` as `\"`, `]` as `\]` and `\` as `\\`.  Control
characters are written as `\xHH` in both `sd=` and `message=`, so a line
feed from a request cannot end the record and have the bytes behind it read
as a second, forged entry.

**Length.** A line is cut at 2048 bytes, the size RFC 5424 section 6.1 asks
a receiver to accept.  Structured data that does not fit is sent as the NIL
value rather than cut in half; a message is cut at the end.

## TCP and TLS

`transport=` picks the way the line travels:

| Value | Sent by | Default port |
|---|---|---|
| `udp` (default) | nginx's own syslog code, one datagram per line | 514 |
| `tcp` | this module, RFC 6587 | 514 |
| `tls` | this module, RFC 5425, TLS 1.2 or 1.3 | 6514 |

The default port applies when `server=` names none.  Over TCP and TLS
every worker keeps one connection per target and opens it with the first
line.  Sending never blocks a request: a line goes into a buffer and from
there onto the socket as far as the socket takes it.

| Parameter | Default | Meaning |
|---|---|---|
| `framing=octet` or `framing=lf` | `octet` | `octet` puts the length and a space in front of each record (RFC 6587 3.4.1), which RFC 5425 requires for TLS.  `lf` ends each record with a line feed, for receivers that read lines.  A line feed cannot occur inside a record, control characters are escaped. |
| `buffer=<size>` | `64k` | Per worker and target, from `4k` to `1g`.  Holds the lines while the receiver is out of reach.  When it is full, new lines are dropped; the first drop and, once the receiver takes lines again, the number dropped are written to the error log. |
| `tls_verify=on` or `off` | `on` | Check the chain and the name of the server certificate.  A line is sent only over a connection that passed. |
| `tls_trusted_certificate=<file>` | | The CA certificates the chain is checked against, required with `tls_verify=on`. |
| `tls_name=<name>` | host in `server=` | The name checked against the certificate and sent as SNI.  An address is checked against the IP address entries of the certificate and not sent as SNI, so `server=` with an address needs `tls_name=` only when the certificate names a host. |
| `tls_certificate=<file>`, `tls_certificate_key=<file>` | | A client certificate, for receivers that authenticate their senders. |

When the connection breaks, the module connects again after a pause that
starts at one second and doubles up to 30 seconds while attempts fail; a
record that went out only in part is sent again whole.  A worker that shuts
down, on reload as well, does not wait for the receiver: it hands the socket
what it takes at once, and the error log says how many bytes were left.  The same destination in two `syslog5424` directives
means two connections; written once at `http` or `server` level, it is
inherited and shared.

A connection is a connection like any other to nginx and counts against
`worker_connections`.  Under TLS 1.3 a receiver refuses a missing or wrong
client certificate only after the handshake has ended, so the lines written
in that moment are lost; the error log says why.

## Limitations

* No RELP, no second receiver to fall back on.
* No UTF-8 byte order mark in front of the message.
* No `error_log` in the new format: the error log belongs to nginx and is
  out of reach of a module.

On FreeBSD, `syslogd` starts with `-s` by default and binds no UDP socket,
so a destination on the local machine needs `syslogd_flags` without it, or
a collector that listens itself.

## Building

```sh
./configure --add-module=/path/to/nginx-syslog5424-module
```

or as a loadable module

```sh
./configure --add-dynamic-module=/path/to/nginx-syslog5424-module
```

with `load_module modules/ngx_http_syslog5424_module.so;` in the main
context.

## Testing

```sh
ci/build.sh 1.30.5 /tmp/nginx-test
TEST_NGINX_BINARY=/tmp/nginx-test/sbin/nginx prove -r t/
ci/syslog.sh /tmp/nginx-test/sbin/nginx
ci/stream.sh /tmp/nginx-test/sbin/nginx
ci/reload.sh /tmp/nginx-test/sbin/nginx
```

`ci/syslog.sh` binds a UDP port, drives a few requests through nginx and
matches every field of every datagram against the grammar.  `ci/stream.sh`
does the same over TCP and TLS with receivers in Python that check the
framing byte by byte, a certificate that does not match, a client
certificate, a receiver that comes up late, one that restarts and a buffer
that runs full.  It needs `curl`, `openssl` and `python3`.  `ci/build.sh`
builds with SSL; `CI_NO_SSL=1` builds without it.

## License

BSD 2-Clause, see [LICENSE](LICENSE).
