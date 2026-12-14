# Changelog

## v0.1.1 (2026-12-14)

### Added

- `transport=tcp` and `transport=tls`: the line goes out over TCP
  (RFC 6587) or TLS (RFC 5425) instead of UDP.  Every worker keeps one
  connection per target, opened with the first line; a request never waits
  for the receiver.
- `framing=octet` (the default, RFC 6587 3.4.1 and RFC 5425) or
  `framing=lf`.
- `buffer=` (default `64k`) holds the lines while the receiver is out of
  reach.  When it is full, new lines are dropped and the number dropped is
  written to the error log.  A broken connection is retried after 1 s,
  doubling up to 30 s; a record that went out only in part is sent again
  whole.
- `tls_verify=` (default `on`), `tls_trusted_certificate=`, `tls_name=`,
  `tls_certificate=` and `tls_certificate_key=`.  TLS 1.2 or 1.3; without a
  port in `server=`, TLS goes to 6514.  A server given as an address is
  checked against the IP address entries of its certificate.
- A worker that shuts down does not wait for the receiver; what the socket
  did not take is reported in the error log.
- Without `transport=`, or with `transport=udp`, nothing changes.  An nginx
  built without SSL refuses `transport=tls`.
- CI builds nginx with SSL, and once without it.  `ci/stream.sh` checks
  TCP and TLS against receivers that check the framing byte by byte, come
  up late, restart, refuse a certificate or read slowly; it runs in the
  Syslog, A/UBSan and FreeBSD workflows.

### Fixed

- CI: the Test::Nginx cache is now keyed by the Perl build, not just by
  the runner OS.  When the hosted image moved to Ubuntu 26.04 the cached
  `~/perl5` tree was restored against a new interpreter and every test
  file died before its first assertion with `loadable library and perl
  binaries are mismatched`, taking Build & Test, A/UBSan and Valgrind
  down together.

## v0.1.0 (2026-10-20)

- First release: `syslog5424` sends an access line in RFC 5424 format,
  with version, RFC 3339 timestamp, hostname, app name, process id,
  message id and structured data.
- The destination is parsed by nginx's own syslog code, so `server=`,
  `facility=`, `severity=` and `tag=` mean what they mean in `access_log`.
- `msgid=`, `sd=` and `message=` take variables.  A `msgid` that is not
  printable ASCII without spaces is replaced by the NIL value.
- The value of a variable is escaped, the text around it is not: in `sd=`
  the element is taken as written and every variable inside it is escaped as
  RFC 5424 section 6.3.3 asks, so a client cannot leave the element it was
  put in.  Control characters are written as `\xHH`, so a client cannot end
  the record early and append a line of its own making.
- A line is cut at 2048 bytes; structured data that does not fit is sent as
  the NIL value instead of being cut in half.
- `nohostname` sends the NIL value in place of the hostname, and so does a
  hostname, tag or message id that is not printable ASCII or longer than
  RFC 5424 allows for that field.
- `syslog5424 off` silences an inherited target, combining it with a target
  in the same block is a configuration error rather than a directive without
  effect, and a block with a target of its own is not silenced by an `off`
  further out.
- Without a target anywhere in the configuration the module adds no handler
  to the log phase.
