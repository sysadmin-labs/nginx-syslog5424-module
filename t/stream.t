use Test::Nginx::Socket 'no_plan';

# transport=tcp and the parameters that go with it.  Port 18597 has nobody
# listening; the blocks with a receiver use Test::Nginx's embedded server.

run_tests();

__DATA__

=== TEST 1: an unknown transport is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=sctp message=x;
        return 200 ok;
    }
--- must_die
--- error_log
invalid transport "sctp"



=== TEST 2: framing= over UDP is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 framing=lf message=x;
        return 200 ok;
    }
--- must_die
--- error_log
need "transport=tcp" or "transport=tls"



=== TEST 3: buffer= over UDP is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=udp buffer=8k
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
need "transport=tcp" or "transport=tls"



=== TEST 4: an unknown framing is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=tcp framing=crlf
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
invalid framing "crlf"



=== TEST 5: a buffer below 4k is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=tcp buffer=1k
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
"buffer=" must be at least 4k



=== TEST 6: a buffer size that is not a size is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=tcp buffer=lots
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
invalid buffer size "lots"



=== TEST 7: a TLS parameter without transport=tls is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=tcp
                   tls_name=logs.example.org message=x;
        return 200 ok;
    }
--- must_die
--- error_log
"tls_name=logs.example.org" needs "transport=tls"



=== TEST 8: nobody listening: the request is served, the line is kept
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18597 transport=tcp message=kept;
        return 200 ok;
    }
--- request
GET /t
--- response_body chomp
ok
--- error_log eval
qr/syslog5424 keeps \d+ bytes, next attempt in 1000ms .*syslog server: 127\.0\.0\.1:18597/
--- no_error_log
[alert]



=== TEST 9: octet counting
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18596 transport=tcp
                   'message=hello $status';
        return 200 ok;
    }
--- tcp_listen: 18596
--- tcp_query_auto_timeout: 1
--- tcp_reply:
--- tcp_query eval
qr/^\d+ <190>1 \S+ \S+ nginx \d+ - - hello 200$/
--- request
GET /t
--- response_body chomp
ok
--- no_error_log
[alert]
[error]



=== TEST 10: a line feed after the record
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18596 transport=tcp framing=lf
                   'message=hello $status';
        return 200 ok;
    }
--- tcp_listen: 18596
--- tcp_query_auto_timeout: 1
--- tcp_reply:
--- tcp_query eval
qr/^<190>1 \S+ \S+ nginx \d+ - - hello 200\n\z/
--- request
GET /t
--- response_body chomp
ok
--- no_error_log
[alert]
[error]
