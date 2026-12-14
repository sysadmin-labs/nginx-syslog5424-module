use Test::Nginx::Socket;

# An nginx built without SSL refuses transport=tls instead of sending in
# the clear.

my $ssl = `$Test::Nginx::Util::NginxBinary -V 2>&1` =~ /built with \S*SSL/i;

plan(skip_all => 'nginx is built with SSL') if $ssl;
plan('no_plan');

run_tests();

__DATA__

=== TEST 1: transport=tls needs SSL
--- config
    location = /t {
        syslog5424 syslog:server=127.0.0.1:18595 transport=tls tls_verify=off
                   message=x;
        return 200 ok;
    }
--- must_die
--- error_log
"transport=tls" needs nginx built with SSL support
