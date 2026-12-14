use Test::Nginx::Socket;

# transport=tls.  The certificates below exist for this suite only: a CA
# and a client certificate it issued, both on P-256.

my $ssl = `$Test::Nginx::Util::NginxBinary -V 2>&1` =~ /built with \S*SSL/i;

plan(skip_all => 'nginx is built without SSL') unless $ssl;
plan('no_plan');

$ENV{TEST_NGINX_HTML_DIR} ||= html_dir();

run_tests();

__DATA__

=== TEST 1: certificate checking without a CA is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls message=x;
        return 200 ok;
    }
--- must_die
--- error_log
needs "tls_trusted_certificate=", or "tls_verify=off"



=== TEST 2: tls_verify takes on or off
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls
                   tls_verify=maybe message=x;
        return 200 ok;
    }
--- must_die
--- error_log
invalid value "tls_verify=maybe", it must be "on" or "off"



=== TEST 3: a client certificate needs its key
--- user_files
>>> client.pem
-----BEGIN CERTIFICATE-----
MIIBjzCCATWgAwIBAgIUSBazgo/kk+DCexbc+pP2cpMgdcUwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSc3lzbG9nNTQyNC10ZXN0LWNhMCAXDTI2MTIxNDEwMzUzMloY
DzIxMjYxMTIwMTAzNTMyWjAXMRUwEwYDVQQDDAxuZ2lueC1jbGllbnQwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATLsL77iqFhE6rwUzCQvo/x/k9V99WLwJvS6/QZ
q7wWSHMT81f2Wcv4vs8Tx9mKBjKtZum/cleWuc6hsDPzdTHPo1cwVTATBgNVHSUE
DDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUz7RKI5xg3HBNxkrMyJT0x0Ez7N8wHwYD
VR0jBBgwFoAUya/i2JFHYRDbl553JVXViJLjVuowCgYIKoZIzj0EAwIDSAAwRQIg
RYFejvfmRlpECAFtkeoALOoRpufmOgYRAvB2hS/GCQECIQDiN8A817G5FOcJRiiD
yG5hNYt+3cUaKP0MBc7vodKHRg==
-----END CERTIFICATE-----
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls tls_verify=off
                   tls_certificate=$TEST_NGINX_HTML_DIR/client.pem message=x;
        return 200 ok;
    }
--- must_die
--- error_log
"tls_certificate=" and "tls_certificate_key=" go together



=== TEST 4: a unix socket has no name to check the certificate against
--- user_files
>>> ca.pem
-----BEGIN CERTIFICATE-----
MIIBkTCCATegAwIBAgIUXzHFjZ9LA7pNXCxOnycwTvKQ8s4wCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSc3lzbG9nNTQyNC10ZXN0LWNhMCAXDTI2MTIxNDEwMzUzMloY
DzIxMjYxMTIwMTAzNTMyWjAdMRswGQYDVQQDDBJzeXNsb2c1NDI0LXRlc3QtY2Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATcz6oVJSacN1rPmYxp+nxAYboZtvyX
wxaVgiYQEbr03jYsYkIeZTyuRlx8Fgu6mHa1v/XCk5OkAVf8Pc3Ml7H7o1MwUTAd
BgNVHQ4EFgQUya/i2JFHYRDbl553JVXViJLjVuowHwYDVR0jBBgwFoAUya/i2JFH
YRDbl553JVXViJLjVuowDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBF
AiEAjh4WzpM5CbfKTdTVhYwSFJJqeioMVwDbONdsPmaja1MCIEBcVZ7KY4t/guSz
KayueviI0wK15jLpNWl1MkrDmMgi
-----END CERTIFICATE-----
--- config
    location = /t {
        syslog5424 syslog:server=unix:/tmp/syslog5424-none.sock transport=tls
                   tls_trusted_certificate=$TEST_NGINX_HTML_DIR/ca.pem
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
"tls_name=" is needed to check the certificate



=== TEST 5: a CA file that does not exist is refused
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls
                   tls_trusted_certificate=$TEST_NGINX_HTML_DIR/none.pem
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
none.pem



=== TEST 6: CA, name and client certificate: loads and serves
--- user_files
>>> ca.pem
-----BEGIN CERTIFICATE-----
MIIBkTCCATegAwIBAgIUXzHFjZ9LA7pNXCxOnycwTvKQ8s4wCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSc3lzbG9nNTQyNC10ZXN0LWNhMCAXDTI2MTIxNDEwMzUzMloY
DzIxMjYxMTIwMTAzNTMyWjAdMRswGQYDVQQDDBJzeXNsb2c1NDI0LXRlc3QtY2Ew
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATcz6oVJSacN1rPmYxp+nxAYboZtvyX
wxaVgiYQEbr03jYsYkIeZTyuRlx8Fgu6mHa1v/XCk5OkAVf8Pc3Ml7H7o1MwUTAd
BgNVHQ4EFgQUya/i2JFHYRDbl553JVXViJLjVuowHwYDVR0jBBgwFoAUya/i2JFH
YRDbl553JVXViJLjVuowDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBF
AiEAjh4WzpM5CbfKTdTVhYwSFJJqeioMVwDbONdsPmaja1MCIEBcVZ7KY4t/guSz
KayueviI0wK15jLpNWl1MkrDmMgi
-----END CERTIFICATE-----
>>> client.pem
-----BEGIN CERTIFICATE-----
MIIBjzCCATWgAwIBAgIUSBazgo/kk+DCexbc+pP2cpMgdcUwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSc3lzbG9nNTQyNC10ZXN0LWNhMCAXDTI2MTIxNDEwMzUzMloY
DzIxMjYxMTIwMTAzNTMyWjAXMRUwEwYDVQQDDAxuZ2lueC1jbGllbnQwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAATLsL77iqFhE6rwUzCQvo/x/k9V99WLwJvS6/QZ
q7wWSHMT81f2Wcv4vs8Tx9mKBjKtZum/cleWuc6hsDPzdTHPo1cwVTATBgNVHSUE
DDAKBggrBgEFBQcDAjAdBgNVHQ4EFgQUz7RKI5xg3HBNxkrMyJT0x0Ez7N8wHwYD
VR0jBBgwFoAUya/i2JFHYRDbl553JVXViJLjVuowCgYIKoZIzj0EAwIDSAAwRQIg
RYFejvfmRlpECAFtkeoALOoRpufmOgYRAvB2hS/GCQECIQDiN8A817G5FOcJRiiD
yG5hNYt+3cUaKP0MBc7vodKHRg==
-----END CERTIFICATE-----
>>> client.key
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoV9LXhpBe655KOin
ufNZflklNk5ZTiK+g0vd2wBnjQ2hRANCAATLsL77iqFhE6rwUzCQvo/x/k9V99WL
wJvS6/QZq7wWSHMT81f2Wcv4vs8Tx9mKBjKtZum/cleWuc6hsDPzdTHP
-----END PRIVATE KEY-----
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls
                   tls_trusted_certificate=$TEST_NGINX_HTML_DIR/ca.pem
                   tls_name=logs.example.org
                   tls_certificate=$TEST_NGINX_HTML_DIR/client.pem
                   tls_certificate_key=$TEST_NGINX_HTML_DIR/client.key
                   message=x;
        return 200 ok;
    }
--- request
GET /t
--- response_body chomp
ok
--- error_log eval
qr/syslog5424 keeps \d+ bytes, next attempt in 1000ms .*syslog server: 127\.0\.0\.1:18595/
--- no_error_log
[alert]



=== TEST 7: a receiver that does not speak TLS: the handshake fails, the line is kept
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18594 transport=tls tls_verify=off
                   message=x;
        return 200 ok;
    }
--- tcp_listen: 18594
--- tcp_reply: not a TLS server
--- request
GET /t
--- response_body chomp
ok
--- wait: 1
--- error_log eval
qr/syslog5424 keeps \d+ bytes, next attempt in 1000ms .*syslog server: 127\.0\.0\.1:18594/
--- no_error_log
[alert]
