/*
 * Copyright (c) 2026, Jochen Neumeister <joneum@FreeBSD.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY DAMAGES WHATSOEVER ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE.
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <ngx_syslog.h>


/*
 * RFC 5424 section 6.1: a receiver has to accept 480 octets and should
 * accept 2048.  Everything beyond that is cut off here rather than handed
 * to the kernel, which is what nginx does with its own syslog lines.
 */
#define NGX_HTTP_SYSLOG5424_MAX_LINE  2048

/* the field lengths of RFC 5424 section 6.2 */
#define NGX_HTTP_SYSLOG5424_MAX_HOST  255
#define NGX_HTTP_SYSLOG5424_MAX_APP   48
#define NGX_HTTP_SYSLOG5424_MAX_MSGID 32

/*
 * TCP and TLS: how long a connect or a handshake may take, how long a write
 * may stall before the connection is given up, and the bounds of the pause
 * between two attempts to reach the receiver.
 */
#define NGX_HTTP_SYSLOG5424_CONNECT_TIMEOUT  10000
#define NGX_HTTP_SYSLOG5424_SEND_TIMEOUT     30000
#define NGX_HTTP_SYSLOG5424_RETRY_MIN        1000
#define NGX_HTTP_SYSLOG5424_RETRY_MAX        30000

#define NGX_HTTP_SYSLOG5424_BUFFER           65536
#define NGX_HTTP_SYSLOG5424_BUFFER_MIN       4096
#define NGX_HTTP_SYSLOG5424_BUFFER_MAX       (1024 * 1024 * 1024)

/* RFC 6587 section 3.4: octet counting, or a line feed after each record */
#define NGX_HTTP_SYSLOG5424_FRAMING_OCTET    0
#define NGX_HTTP_SYSLOG5424_FRAMING_LF       1


/*
 * A piece of the sd= parameter: either text the configuration wrote, which
 * carries the structure of the element, or one variable, whose value is
 * escaped before it goes in.  Both have to be told apart, because the
 * characters that carry meaning inside structured data are exactly the ones
 * a client would use to break out of it.
 */
typedef struct {
    ngx_str_t                  literal;
    ngx_http_complex_value_t  *value;
} ngx_http_syslog5424_part_t;


/*
 * A target that sends over TCP or TLS.  The first block is set when the
 * configuration is read; the rest belongs to the worker and stays zero
 * until the worker logs its first line to this target.
 */
typedef struct {
    ngx_uint_t                 framing;
    size_t                     size;      /* buffer= */
    ngx_addr_t                *addr;
    ngx_str_t                  name;      /* address and port, for the log */

#if (NGX_SSL)
    ngx_ssl_t                 *ssl;       /* NULL for plain TCP */
    ngx_str_t                  ssl_name;  /* checked against the certificate */
    u_char                    *sni;       /* NULL for an address literal */
    u_char                    *ip;        /* an address literal, checked
                                             against the iPAddress names */
    ngx_flag_t                 verify;
#endif

    /*
     * The buffer: [start, head) is free, [head, pos) the part of the first
     * record that went out on a connection still open, [pos, last) waits.
     * When a connection breaks, pos goes back to head, so that a record
     * cut in half is sent again whole on the next connection.
     */
    u_char                    *start;
    u_char                    *head;
    u_char                    *pos;
    u_char                    *last;
    u_char                    *end;

    ngx_peer_connection_t      pc;
    ngx_event_t                retry;
    ngx_log_t                  log;
    ngx_msec_t                 backoff;
    ngx_uint_t                 dropped;

    unsigned                   init:1;
    unsigned                   failed:1;  /* no memory for the buffer */
    unsigned                   ready:1;   /* connected, handshake done */
} ngx_http_syslog5424_stream_t;


typedef struct {
    ngx_syslog_peer_t             *peer;     /* destination, nginx's parser */
    ngx_http_syslog5424_stream_t  *stream;   /* NULL: UDP, nginx sends */
    ngx_http_complex_value_t      *msgid;    /* MSGID, "-" when absent */
    ngx_array_t                   *sd;       /* of ..._part_t */
    ngx_http_complex_value_t      *message;  /* MSG, may be empty */
} ngx_http_syslog5424_target_t;


typedef struct {
    ngx_array_t  *targets;                /* of ngx_http_syslog5424_target_t */
    ngx_flag_t    off;
} ngx_http_syslog5424_conf_t;


typedef struct {
    ngx_flag_t    used;                   /* a target exists somewhere */
    ngx_array_t  *streams;                /* of ..._stream_t * */
} ngx_http_syslog5424_main_conf_t;


static ngx_int_t ngx_http_syslog5424_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_syslog5424_compile_sd(ngx_conf_t *cf,
    ngx_http_syslog5424_target_t *target, ngx_str_t *text);
static void *ngx_http_syslog5424_create_main_conf(ngx_conf_t *cf);
static void *ngx_http_syslog5424_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_syslog5424_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_syslog5424(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_syslog5424_init(ngx_conf_t *cf);
static void ngx_http_syslog5424_exit_process(ngx_cycle_t *cycle);

static void ngx_http_syslog5424_stream_send(ngx_http_syslog5424_stream_t *s,
    u_char *line, size_t len);
static ngx_int_t ngx_http_syslog5424_stream_init(
    ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_stream_connect(
    ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_connect_handler(ngx_event_t *ev);
static void ngx_http_syslog5424_connected(ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_ready(ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_flush(ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_write_handler(ngx_event_t *wev);
static void ngx_http_syslog5424_read_handler(ngx_event_t *rev);
static void ngx_http_syslog5424_retry_handler(ngx_event_t *ev);
static void ngx_http_syslog5424_lost(ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_close(ngx_http_syslog5424_stream_t *s);
static u_char *ngx_http_syslog5424_log_error(ngx_log_t *log, u_char *buf,
    size_t len);
#if (NGX_SSL)
static void ngx_http_syslog5424_ssl_init(ngx_http_syslog5424_stream_t *s);
static void ngx_http_syslog5424_ssl_handshake(ngx_connection_t *c);
static ngx_int_t ngx_http_syslog5424_check_name(
    ngx_http_syslog5424_stream_t *s, ngx_connection_t *c);
#endif
static char *ngx_http_syslog5424_stream_conf(ngx_conf_t *cf,
    ngx_http_syslog5424_target_t *target, ngx_str_t *transport,
    ngx_str_t *framing, ngx_str_t *buffer, ngx_str_t *tls);


static ngx_command_t  ngx_http_syslog5424_commands[] = {

    { ngx_string("syslog5424"),
      NGX_HTTP_MAIN_CONF|NGX_HTTP_SRV_CONF|NGX_HTTP_LOC_CONF|NGX_HTTP_LIF_CONF
          |NGX_CONF_1MORE,
      ngx_http_syslog5424,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_syslog5424_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_syslog5424_init,              /* postconfiguration */

    ngx_http_syslog5424_create_main_conf,  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_syslog5424_create_loc_conf,   /* create location configuration */
    ngx_http_syslog5424_merge_loc_conf     /* merge location configuration */
};


ngx_module_t  ngx_http_syslog5424_module = {
    NGX_MODULE_V1,
    &ngx_http_syslog5424_module_ctx,       /* module context */
    ngx_http_syslog5424_commands,          /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    ngx_http_syslog5424_exit_process,      /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_str_t  ngx_http_syslog5424_nil = ngx_string("-");


/* the order is the index into tls[] in ngx_http_syslog5424() */
static ngx_str_t  ngx_http_syslog5424_tls_params[] = {
    ngx_string("tls_verify="),
    ngx_string("tls_trusted_certificate="),
    ngx_string("tls_name="),
    ngx_string("tls_certificate="),
    ngx_string("tls_certificate_key="),
    ngx_null_string
};

#define NGX_HTTP_SYSLOG5424_TLS_VERIFY   0
#define NGX_HTTP_SYSLOG5424_TLS_TRUSTED  1
#define NGX_HTTP_SYSLOG5424_TLS_NAME     2
#define NGX_HTTP_SYSLOG5424_TLS_CERT     3
#define NGX_HTTP_SYSLOG5424_TLS_KEY      4


/*
 * RFC 5424 requires HOSTNAME, APP-NAME and MSGID to be printable ASCII
 * without spaces, and gives each of them a length of its own (section 6.2).
 * A value breaking either rule would shift every field behind it, so it is
 * replaced by the NIL value.
 */
static ngx_int_t
ngx_http_syslog5424_printable(ngx_str_t *s, size_t max)
{
    size_t  i;

    if (s->len == 0 || s->len > max) {
        return 0;
    }

    for (i = 0; i < s->len; i++) {
        if (s->data[i] < 33 || s->data[i] > 126) {
            return 0;
        }
    }

    return 1;
}


/*
 * Everything that reaches SD and MSG comes from a variable, so it carries
 * whatever the client sent.  A line feed in there ends the record for every
 * receiver that reads datagrams line by line, and the bytes behind it are
 * then a second, forged entry with a priority and a hostname of the
 * client's choosing.  Control characters and the backslash are written as
 * \xHH, the way nginx writes them in an access log.
 */
static size_t
ngx_http_syslog5424_escaped_len(ngx_str_t *s, ngx_uint_t structured)
{
    size_t  i, n;
    u_char  ch;

    n = 0;

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];

        if (ch < 0x20 || ch == 0x7f) {
            n += 3;                        /* \xHH */
            continue;
        }

        if (structured) {
            if (ch == '"' || ch == ']' || ch == '\\') {
                n += 1;                    /* the escapes of RFC 5424 6.3.3 */
            }

        } else if (ch == '\\') {
            n += 3;
        }
    }

    return s->len + n;
}


static u_char *
ngx_http_syslog5424_escape(u_char *dst, u_char *last, ngx_str_t *s,
    ngx_uint_t structured)
{
    static u_char   hex[] = "0123456789ABCDEF";

    size_t          i;
    u_char          ch;

    for (i = 0; i < s->len; i++) {
        ch = s->data[i];

        if (ch < 0x20 || ch == 0x7f || (!structured && ch == '\\')) {

            if (last - dst < 4) {
                break;
            }

            *dst++ = '\\';
            *dst++ = 'x';
            *dst++ = hex[ch >> 4];
            *dst++ = hex[ch & 0x0f];
            continue;
        }

        if (structured && (ch == '"' || ch == ']' || ch == '\\')) {

            if (last - dst < 2) {
                break;
            }

            *dst++ = '\\';
            *dst++ = ch;
            continue;
        }

        if (dst == last) {
            break;
        }

        *dst++ = ch;
    }

    return dst;
}


/*
 * Put the pieces of sd= together: text as it stands, every variable escaped.
 */
static ngx_int_t
ngx_http_syslog5424_eval_sd(ngx_http_request_t *r, ngx_array_t *parts,
    ngx_str_t *sd)
{
    size_t                       len;
    u_char                      *p, *last;
    ngx_str_t                   *values;
    ngx_uint_t                   i;
    ngx_http_syslog5424_part_t  *part;

    part = parts->elts;

    values = ngx_pcalloc(r->pool, parts->nelts * sizeof(ngx_str_t));
    if (values == NULL) {
        return NGX_ERROR;
    }

    len = 0;

    for (i = 0; i < parts->nelts; i++) {

        if (part[i].value == NULL) {
            len += part[i].literal.len;
            continue;
        }

        if (ngx_http_complex_value(r, part[i].value, &values[i]) != NGX_OK) {
            return NGX_ERROR;
        }

        len += ngx_http_syslog5424_escaped_len(&values[i], 1);
    }

    sd->data = ngx_pnalloc(r->pool, len);
    if (sd->data == NULL) {
        return NGX_ERROR;
    }

    p = sd->data;
    last = sd->data + len;

    for (i = 0; i < parts->nelts; i++) {

        if (part[i].value == NULL) {
            p = ngx_cpymem(p, part[i].literal.data, part[i].literal.len);
            continue;
        }

        p = ngx_http_syslog5424_escape(p, last, &values[i], 1);
    }

    sd->len = p - sd->data;

    return NGX_OK;
}


static ngx_int_t
ngx_http_syslog5424_handler(ngx_http_request_t *r)
{
    size_t                         len;
    u_char                        *line, *p, *last;
    ngx_str_t                      msgid, sd, msg, host, tag;
    ngx_uint_t                     i, pri;
    ngx_http_syslog5424_conf_t    *scf;
    ngx_http_syslog5424_target_t  *target;

    scf = ngx_http_get_module_loc_conf(r, ngx_http_syslog5424_module);

    if (scf->off || scf->targets == NULL) {
        return NGX_OK;
    }

    target = scf->targets->elts;

    for (i = 0; i < scf->targets->nelts; i++) {

        msgid = ngx_http_syslog5424_nil;
        sd = ngx_http_syslog5424_nil;
        ngx_str_null(&msg);

        if (target[i].msgid) {
            if (ngx_http_complex_value(r, target[i].msgid, &msgid) != NGX_OK) {
                continue;
            }

            if (!ngx_http_syslog5424_printable(&msgid,
                                               NGX_HTTP_SYSLOG5424_MAX_MSGID))
            {
                msgid = ngx_http_syslog5424_nil;
            }
        }

        if (target[i].sd) {
            if (ngx_http_syslog5424_eval_sd(r, target[i].sd, &sd) != NGX_OK) {
                continue;
            }

            if (sd.len == 0) {
                sd = ngx_http_syslog5424_nil;
            }
        }

        if (target[i].message) {
            if (ngx_http_complex_value(r, target[i].message, &msg) != NGX_OK) {
                continue;
            }
        }

        /* "nohostname" is nginx's own parameter and means a NIL HOSTNAME */
        host = target[i].peer->nohostname
                   ? ngx_http_syslog5424_nil : *target[i].peer->hostname;

        if (!ngx_http_syslog5424_printable(&host,
                                           NGX_HTTP_SYSLOG5424_MAX_HOST))
        {
            host = ngx_http_syslog5424_nil;
        }

        tag = target[i].peer->tag;

        if (!ngx_http_syslog5424_printable(&tag,
                                           NGX_HTTP_SYSLOG5424_MAX_APP))
        {
            tag = ngx_http_syslog5424_nil;
        }

        /*
         * <PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
         *
         * The timestamp is the cached one behind $time_iso8601, so the
         * line costs no call to the clock.
         */
        len = sizeof("<255>1 ") - 1
              + ngx_cached_http_log_iso8601.len + 1
              + host.len + 1
              + tag.len + 1
              + NGX_INT_T_LEN + 1
              + msgid.len + 1
              + sd.len + 1
              + ngx_http_syslog5424_escaped_len(&msg, 0);

        if (len > NGX_HTTP_SYSLOG5424_MAX_LINE) {
            len = NGX_HTTP_SYSLOG5424_MAX_LINE;
        }

        line = ngx_pnalloc(r->pool, len);
        if (line == NULL) {
            return NGX_OK;
        }

        last = line + len;

        pri = target[i].peer->facility * 8 + target[i].peer->severity;

        p = ngx_snprintf(line, len, "<%ui>1 %V %V %V %P %V ",
                         pri,
                         &ngx_cached_http_log_iso8601,
                         &host,
                         &tag,
                         ngx_pid,
                         &msgid);

        /*
         * A structured data element cut in half is not structured data
         * any more, so an SD that does not fit goes out as NIL and the
         * message behind it keeps the room.
         */
        if (sd.len > (size_t) (last - p)) {
            sd = ngx_http_syslog5424_nil;
        }

        if (sd.len <= (size_t) (last - p)) {
            p = ngx_cpymem(p, sd.data, sd.len);
        }

        if (msg.len && last - p > 1) {
            *p++ = ' ';
            p = ngx_http_syslog5424_escape(p, last, &msg, 0);
        }

        if (target[i].stream) {
            ngx_http_syslog5424_stream_send(target[i].stream, line, p - line);

        } else {
            (void) ngx_syslog_send(target[i].peer, line, p - line);
        }
    }

    return NGX_OK;
}


/*
 * TCP and TLS.  Every worker holds one connection per target and opens it
 * when the first line for that target comes along.  A line goes into the
 * buffer and out from there as far as the socket takes it, so a request
 * never waits for the receiver.  While the receiver is out of reach, lines
 * stay in the buffer; when that is full, new lines are dropped and counted.
 */
static void
ngx_http_syslog5424_stream_send(ngx_http_syslog5424_stream_t *s, u_char *line,
    size_t len)
{
    size_t   need, n;
    u_char   prefix[NGX_SIZE_T_LEN + 1], *p;

    if (s->failed) {
        return;
    }

    if (!s->init && ngx_http_syslog5424_stream_init(s) != NGX_OK) {
        s->failed = 1;
        return;
    }

    p = prefix;

    if (s->framing == NGX_HTTP_SYSLOG5424_FRAMING_OCTET) {
        p = ngx_sprintf(prefix, "%uz ", len);
    }

    need = (p - prefix) + len
           + (s->framing == NGX_HTTP_SYSLOG5424_FRAMING_LF ? 1 : 0);

    if ((size_t) (s->end - s->last) < need && s->head > s->start) {
        n = s->last - s->head;
        ngx_memmove(s->start, s->head, n);
        s->pos -= s->head - s->start;
        s->last = s->start + n;
        s->head = s->start;
    }

    if ((size_t) (s->end - s->last) < need) {
        if (s->dropped++ == 0) {
            ngx_log_error(NGX_LOG_WARN, &s->log, 0,
                          "syslog5424 buffer is full, dropping lines");
        }

        return;
    }

    s->last = ngx_cpymem(s->last, prefix, p - prefix);
    s->last = ngx_cpymem(s->last, line, len);

    if (s->framing == NGX_HTTP_SYSLOG5424_FRAMING_LF) {
        *s->last++ = '\n';
    }

    if (s->ready) {
        if (s->pc.connection->write->ready) {
            ngx_http_syslog5424_flush(s);
        }

        return;
    }

    if (s->pc.connection == NULL && !s->retry.timer_set) {
        ngx_http_syslog5424_stream_connect(s);
    }
}


static ngx_int_t
ngx_http_syslog5424_stream_init(ngx_http_syslog5424_stream_t *s)
{
    s->start = ngx_alloc(s->size, ngx_cycle->log);
    if (s->start == NULL) {
        return NGX_ERROR;
    }

    s->head = s->start;
    s->pos = s->start;
    s->last = s->start;
    s->end = s->start + s->size;

    s->log = *ngx_cycle->log;
    s->log.handler = ngx_http_syslog5424_log_error;
    s->log.data = s;
    s->log.action = NULL;

    s->pc.sockaddr = s->addr->sockaddr;
    s->pc.socklen = s->addr->socklen;
    s->pc.name = &s->name;
    s->pc.get = ngx_event_get_peer;
    s->pc.log = &s->log;
    s->pc.log_error = NGX_ERROR_ERR;

    s->retry.handler = ngx_http_syslog5424_retry_handler;
    s->retry.data = s;
    s->retry.log = &s->log;
    s->retry.cancelable = 1;

    s->init = 1;

    return NGX_OK;
}


static void
ngx_http_syslog5424_stream_connect(ngx_http_syslog5424_stream_t *s)
{
    ngx_int_t          rc;
    ngx_connection_t  *c;

    s->log.action = "connecting to syslog server";

    s->pc.connection = NULL;
    s->pc.tries = 1;

    rc = ngx_event_connect_peer(&s->pc);

    if (rc == NGX_ERROR || rc == NGX_BUSY || rc == NGX_DECLINED) {
        /* the connection, if there was one, is closed already */
        ngx_http_syslog5424_lost(s);
        return;
    }

    c = s->pc.connection;
    c->data = s;

    /*
     * No timer of this connection holds up a worker that shuts down:
     * logging must not delay a reload, and what the socket has not taken
     * by then is reported at exit.
     */
    c->read->cancelable = 1;
    c->write->cancelable = 1;

    c->pool = ngx_create_pool(512, &s->log);
    if (c->pool == NULL) {
        ngx_http_syslog5424_lost(s);
        return;
    }

    c->read->handler = ngx_http_syslog5424_connect_handler;
    c->write->handler = ngx_http_syslog5424_connect_handler;

    if (rc == NGX_AGAIN) {
        ngx_add_timer(c->write, NGX_HTTP_SYSLOG5424_CONNECT_TIMEOUT);
        return;
    }

    ngx_http_syslog5424_connected(s);
}


static void
ngx_http_syslog5424_connect_handler(ngx_event_t *ev)
{
    int                            err;
    socklen_t                      len;
    ngx_connection_t              *c;
    ngx_http_syslog5424_stream_t  *s;

    c = ev->data;
    s = c->data;

    if (c->close) {
        ngx_http_syslog5424_close(s);
        return;
    }

    if (ev->timedout) {
        ngx_log_error(NGX_LOG_ERR, c->log, NGX_ETIMEDOUT,
                      "connect() timed out");
        ngx_http_syslog5424_lost(s);
        return;
    }

#if (NGX_HAVE_KQUEUE)

    if (ngx_event_flags & NGX_USE_KQUEUE_EVENT) {
        if (c->write->pending_eof || c->read->pending_eof) {
            err = c->write->pending_eof ? c->write->kq_errno
                                        : c->read->kq_errno;

            (void) ngx_connection_error(c, err,
                                    "kevent() reported that connect() failed");
            ngx_http_syslog5424_lost(s);
            return;
        }

    } else
#endif
    {
        err = 0;
        len = sizeof(int);

        if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, (void *) &err, &len)
            == -1)
        {
            err = ngx_socket_errno;
        }

        if (err) {
            (void) ngx_connection_error(c, err, "connect() failed");
            ngx_http_syslog5424_lost(s);
            return;
        }
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    ngx_http_syslog5424_connected(s);
}


static void
ngx_http_syslog5424_connected(ngx_http_syslog5424_stream_t *s)
{
#if (NGX_SSL)

    if (s->ssl) {
        ngx_http_syslog5424_ssl_init(s);
        return;
    }

#endif

    ngx_http_syslog5424_ready(s);
}


#if (NGX_SSL)

static void
ngx_http_syslog5424_ssl_init(ngx_http_syslog5424_stream_t *s)
{
    ngx_int_t          rc;
    ngx_connection_t  *c;

    c = s->pc.connection;

    if (ngx_ssl_create_connection(s->ssl, c, NGX_SSL_CLIENT) != NGX_OK) {
        ngx_http_syslog5424_lost(s);
        return;
    }

#ifdef SSL_CTRL_SET_TLSEXT_HOSTNAME

    if (s->sni
        && SSL_set_tlsext_host_name(c->ssl->connection, (char *) s->sni) == 0)
    {
        ngx_ssl_error(NGX_LOG_ERR, c->log, 0,
                      "SSL_set_tlsext_host_name(\"%s\") failed", s->sni);
        ngx_http_syslog5424_lost(s);
        return;
    }

#endif

    s->log.action = "SSL handshaking to syslog server";

    rc = ngx_ssl_handshake(c);

    if (rc == NGX_AGAIN) {
        if (!c->write->timer_set) {
            ngx_add_timer(c->write, NGX_HTTP_SYSLOG5424_CONNECT_TIMEOUT);
        }

        c->ssl->handler = ngx_http_syslog5424_ssl_handshake;
        return;
    }

    ngx_http_syslog5424_ssl_handshake(c);
}


/*
 * ngx_ssl_check_host() looks at DNS names only.  A server given as an
 * address, with no tls_name=, is checked against the iPAddress entries of
 * its certificate instead.
 */
static ngx_int_t
ngx_http_syslog5424_check_name(ngx_http_syslog5424_stream_t *s,
    ngx_connection_t *c)
{
#ifdef X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT
    int    rc;
    X509  *cert;

    if (s->ip) {
        cert = SSL_get_peer_certificate(c->ssl->connection);
        if (cert == NULL) {
            return NGX_ERROR;
        }

        rc = X509_check_ip_asc(cert, (char *) s->ip, 0);

        X509_free(cert);

        return rc == 1 ? NGX_OK : NGX_ERROR;
    }
#endif

    return ngx_ssl_check_host(c, &s->ssl_name);
}


static void
ngx_http_syslog5424_ssl_handshake(ngx_connection_t *c)
{
    long                           rc;
    ngx_http_syslog5424_stream_t  *s;

    s = c->data;

    if (!c->ssl->handshaked) {
        if (c->write->timedout || c->read->timedout) {
            ngx_log_error(NGX_LOG_ERR, c->log, NGX_ETIMEDOUT,
                          "SSL handshake timed out");
        }

        ngx_http_syslog5424_lost(s);
        return;
    }

    if (s->verify) {
        rc = SSL_get_verify_result(c->ssl->connection);

        if (rc != X509_V_OK) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
                          "syslog server SSL certificate verify error: "
                          "(%l:%s)", rc, X509_verify_cert_error_string(rc));
            ngx_http_syslog5424_lost(s);
            return;
        }

        if (ngx_http_syslog5424_check_name(s, c) != NGX_OK) {
            ngx_log_error(NGX_LOG_ERR, c->log, 0,
                          "syslog server SSL certificate does not match "
                          "\"%V\"", &s->ssl_name);
            ngx_http_syslog5424_lost(s);
            return;
        }
    }

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    ngx_http_syslog5424_ready(s);
}

#endif


static void
ngx_http_syslog5424_ready(ngx_http_syslog5424_stream_t *s)
{
    ngx_connection_t  *c;

    c = s->pc.connection;

    s->ready = 1;
    s->log.action = "sending to syslog server";

    c->read->handler = ngx_http_syslog5424_read_handler;
    c->write->handler = ngx_http_syslog5424_write_handler;

    if (ngx_handle_read_event(c->read, 0) != NGX_OK) {
        ngx_http_syslog5424_lost(s);
        return;
    }

    ngx_http_syslog5424_flush(s);
}


/*
 * After a write, head moves over every record that went out whole, so that
 * it always stands at the start of a record.
 */
static void
ngx_http_syslog5424_advance(ngx_http_syslog5424_stream_t *s)
{
    size_t   n;
    u_char  *p;

    while (s->head < s->pos) {
        p = s->head;

        if (s->framing == NGX_HTTP_SYSLOG5424_FRAMING_OCTET) {
            n = 0;

            while (*p != ' ') {
                n = n * 10 + (*p++ - '0');
            }

            p += 1 + n;

        } else {
            p = ngx_strlchr(p, s->last, '\n') + 1;
        }

        if (p > s->pos) {
            break;
        }

        s->head = p;
    }
}


static void
ngx_http_syslog5424_flush(ngx_http_syslog5424_stream_t *s)
{
    ssize_t            n;
    ngx_uint_t         sent;
    ngx_connection_t  *c;

    c = s->pc.connection;
    sent = 0;

    while (s->pos < s->last) {

        n = c->send(c, s->pos, s->last - s->pos);

        if (n > 0) {
            s->pos += n;
            sent = 1;
            continue;
        }

        if (n == NGX_AGAIN) {
            ngx_http_syslog5424_advance(s);

            if (sent || !c->write->timer_set) {
                ngx_add_timer(c->write, NGX_HTTP_SYSLOG5424_SEND_TIMEOUT);
            }

            if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
                ngx_http_syslog5424_lost(s);
            }

            if (sent) {
                s->backoff = 0;
            }

            return;
        }

        ngx_http_syslog5424_lost(s);
        return;
    }

    s->head = s->start;
    s->pos = s->start;
    s->last = s->start;
    s->backoff = 0;

    if (c->write->timer_set) {
        ngx_del_timer(c->write);
    }

    if (s->dropped) {
        ngx_log_error(NGX_LOG_WARN, &s->log, 0,
                      "syslog5424 dropped %ui lines while the buffer was full",
                      s->dropped);
        s->dropped = 0;
    }

    if (ngx_handle_write_event(c->write, 0) != NGX_OK) {
        ngx_http_syslog5424_lost(s);
    }
}


static void
ngx_http_syslog5424_write_handler(ngx_event_t *wev)
{
    ngx_connection_t              *c;
    ngx_http_syslog5424_stream_t  *s;

    c = wev->data;
    s = c->data;

    if (wev->timedout) {
        ngx_log_error(NGX_LOG_ERR, c->log, NGX_ETIMEDOUT, "send() timed out");
        c->timedout = 1;
        ngx_http_syslog5424_lost(s);
        return;
    }

    ngx_http_syslog5424_flush(s);
}


/*
 * A syslog receiver does not answer.  Reading is how a closed connection
 * shows up while there is nothing to send; whatever arrives is dropped.
 */
static void
ngx_http_syslog5424_read_handler(ngx_event_t *rev)
{
    u_char                         buf[256];
    ssize_t                        n;
    ngx_connection_t              *c;
    ngx_http_syslog5424_stream_t  *s;

    c = rev->data;
    s = c->data;

    if (c->close) {
        /* worker_shutdown_timeout: no further attempt */
        ngx_http_syslog5424_close(s);
        return;
    }

    for ( ;; ) {
        n = c->recv(c, buf, sizeof(buf));

        if (n == NGX_AGAIN) {
            if (ngx_handle_read_event(rev, 0) != NGX_OK) {
                ngx_http_syslog5424_lost(s);
            }

            return;
        }

        if (n == 0) {
            ngx_log_error(NGX_LOG_WARN, c->log, 0,
                          "syslog server closed the connection");
            ngx_http_syslog5424_lost(s);
            return;
        }

        if (n == NGX_ERROR) {
            ngx_http_syslog5424_lost(s);
            return;
        }
    }
}


static void
ngx_http_syslog5424_retry_handler(ngx_event_t *ev)
{
    ngx_http_syslog5424_stream_t  *s;

    s = ev->data;

    if (s->pc.connection == NULL && s->head < s->last) {
        ngx_http_syslog5424_stream_connect(s);
    }
}


/*
 * The connection is gone.  What it had not taken whole goes out again on
 * the next one, after a pause that doubles with every failure in a row.
 * Without anything waiting, the next line opens the connection.
 */
static void
ngx_http_syslog5424_lost(ngx_http_syslog5424_stream_t *s)
{
    if (s->pc.connection) {
        s->pc.connection->error = 1;
        ngx_http_syslog5424_close(s);
    }

    /* the records that went out whole before the error stay sent */
    ngx_http_syslog5424_advance(s);
    s->pos = s->head;

    if (s->head == s->last) {
        return;
    }

    if (s->backoff == 0) {
        s->backoff = NGX_HTTP_SYSLOG5424_RETRY_MIN;

    } else {
        s->backoff = ngx_min(s->backoff * 2, NGX_HTTP_SYSLOG5424_RETRY_MAX);
    }

    ngx_log_error(NGX_LOG_INFO, &s->log, 0,
                  "syslog5424 keeps %uz bytes, next attempt in %Mms",
                  (size_t) (s->last - s->head), s->backoff);

    ngx_add_timer(&s->retry, s->backoff);
}


static void
ngx_http_syslog5424_close(ngx_http_syslog5424_stream_t *s)
{
    ngx_pool_t        *pool;
    ngx_connection_t  *c;

    c = s->pc.connection;

    if (c == NULL) {
        return;
    }

#if (NGX_SSL)

    if (c->ssl) {
        c->ssl->no_wait_shutdown = 1;

        if (ngx_ssl_shutdown(c) == NGX_AGAIN) {
            /* no waiting for the socket: give up the close_notify */
            c->error = 1;
            (void) ngx_ssl_shutdown(c);
        }
    }

#endif

    pool = c->pool;

    ngx_close_connection(c);

    if (pool) {
        ngx_destroy_pool(pool);
    }

    s->pc.connection = NULL;
    s->ready = 0;
}


static u_char *
ngx_http_syslog5424_log_error(ngx_log_t *log, u_char *buf, size_t len)
{
    u_char                        *p;
    ngx_http_syslog5424_stream_t  *s;

    s = log->data;
    p = buf;

    if (log->action) {
        p = ngx_snprintf(p, len, " while %s", log->action);
        len -= p - buf;
    }

    return ngx_snprintf(p, len, ", syslog server: %V", &s->name);
}


/*
 * A worker on its way out sends what the socket takes at once and closes
 * the connection.  A pending attempt to reconnect does not hold it up.
 */
static void
ngx_http_syslog5424_exit_process(ngx_cycle_t *cycle)
{
    ssize_t                           n;
    ngx_uint_t                        i;
    ngx_connection_t                 *c;
    ngx_http_syslog5424_stream_t    **streams, *s;
    ngx_http_syslog5424_main_conf_t  *smcf;

    smcf = ngx_http_cycle_get_module_main_conf(cycle,
                                               ngx_http_syslog5424_module);

    if (smcf == NULL || smcf->streams == NULL) {
        return;
    }

    streams = smcf->streams->elts;

    for (i = 0; i < smcf->streams->nelts; i++) {
        s = streams[i];

        if (!s->init) {
            continue;
        }

        c = s->pc.connection;

        if (s->ready && s->pos < s->last && c->write->ready) {
            n = c->send(c, s->pos, s->last - s->pos);

            if (n > 0) {
                s->pos += n;
            }
        }

        if (s->pos < s->last || s->dropped) {
            ngx_log_error(NGX_LOG_WARN, &s->log, 0,
                          "syslog5424 exits with %uz bytes unsent and "
                          "%ui lines dropped",
                          (size_t) (s->last - s->pos), s->dropped);
        }

        ngx_http_syslog5424_close(s);

        if (s->retry.timer_set) {
            ngx_del_timer(&s->retry);
        }

        ngx_free(s->start);
        s->init = 0;
    }
}


static void *
ngx_http_syslog5424_create_main_conf(ngx_conf_t *cf)
{
    return ngx_pcalloc(cf->pool, sizeof(ngx_http_syslog5424_main_conf_t));
}


static void *
ngx_http_syslog5424_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_syslog5424_conf_t  *conf;

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_syslog5424_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->off = NGX_CONF_UNSET;

    return conf;
}


static char *
ngx_http_syslog5424_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_syslog5424_conf_t  *prev = parent;
    ngx_http_syslog5424_conf_t  *conf = child;

    /*
     * A block with a target of its own is not silenced by an "off" further
     * out; it said what it wants.  Inheriting the flag there would drop the
     * target without a word.
     */
    if (conf->targets == NULL) {
        ngx_conf_merge_value(conf->off, prev->off, 0);

        if (!conf->off) {
            conf->targets = prev->targets;
        }

    } else {
        conf->off = 0;
    }

    return NGX_CONF_OK;
}


/*
 * Split sd= into text and variables.  The text is the element the
 * configuration wrote, brackets, names and quotes included; a variable is
 * compiled on its own so that its value can be escaped at the point where
 * it is used.
 */
static ngx_int_t
ngx_http_syslog5424_compile_sd(ngx_conf_t *cf,
    ngx_http_syslog5424_target_t *target, ngx_str_t *text)
{
    u_char                            *p, *last, *start;
    ngx_str_t                          name;
    ngx_http_syslog5424_part_t        *part;
    ngx_http_compile_complex_value_t   ccv;

    target->sd = ngx_array_create(cf->pool, 4,
                                  sizeof(ngx_http_syslog5424_part_t));
    if (target->sd == NULL) {
        return NGX_ERROR;
    }

    p = text->data;
    last = text->data + text->len;

    while (p < last) {

        start = p;

        while (p < last && *p != '$') {
            p++;
        }

        if (p > start) {
            part = ngx_array_push(target->sd);
            if (part == NULL) {
                return NGX_ERROR;
            }

            ngx_memzero(part, sizeof(ngx_http_syslog5424_part_t));
            part->literal.data = start;
            part->literal.len = p - start;
        }

        if (p == last) {
            break;
        }

        start = p++;                        /* the '$' belongs to the name */

        if (p < last && *p == '{') {
            while (p < last && *p != '}') {
                p++;
            }

            if (p == last) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "the \"sd\" parameter has a \"${\" "
                                   "without a \"}\"");
                return NGX_ERROR;
            }

            p++;

        } else {
            while (p < last
                   && (*p == '_'
                       || (*p >= '0' && *p <= '9')
                       || (*p >= 'a' && *p <= 'z')
                       || (*p >= 'A' && *p <= 'Z')))
            {
                p++;
            }
        }

        name.data = start;
        name.len = p - start;

        part = ngx_array_push(target->sd);
        if (part == NULL) {
            return NGX_ERROR;
        }

        ngx_memzero(part, sizeof(ngx_http_syslog5424_part_t));

        if (name.len == 1) {
            part->literal = name;           /* a lone '$' is text */
            continue;
        }

        part->value = ngx_pcalloc(cf->pool, sizeof(ngx_http_complex_value_t));
        if (part->value == NULL) {
            return NGX_ERROR;
        }

        ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
        ccv.cf = cf;
        ccv.value = &name;
        ccv.complex_value = part->value;

        if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
            return NGX_ERROR;
        }
    }

    return NGX_OK;
}


static char *
ngx_http_syslog5424(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_syslog5424_conf_t *scf = conf;

    ngx_str_t                          *value, text, transport, framing,
                                        buffer, tls[5];
    ngx_uint_t                          i, j;
    ngx_http_syslog5424_main_conf_t    *smcf;
    ngx_http_syslog5424_target_t       *target;
    ngx_http_syslog5424_stream_t      **streamp;
    ngx_http_compile_complex_value_t    ccv;

    value = cf->args->elts;

    if (ngx_strcmp(value[1].data, "off") == 0) {
        if (cf->args->nelts != 2) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"off\" takes no further parameters");
            return NGX_CONF_ERROR;
        }

        if (scf->targets != NULL) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"syslog5424 off\" and a target cannot be "
                               "used in the same block");
            return NGX_CONF_ERROR;
        }

        scf->off = 1;

        return NGX_CONF_OK;
    }

    if (scf->off == 1) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"syslog5424 off\" and a target cannot be used "
                           "in the same block");
        return NGX_CONF_ERROR;
    }

    if (ngx_strncmp(value[1].data, "syslog:", 7) != 0) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "the first parameter has to be a syslog "
                           "destination, as in "
                           "\"syslog:server=127.0.0.1:514\"");
        return NGX_CONF_ERROR;
    }

    if (scf->targets == NULL) {
        scf->targets = ngx_array_create(cf->pool, 1,
                                      sizeof(ngx_http_syslog5424_target_t));
        if (scf->targets == NULL) {
            return NGX_CONF_ERROR;
        }
    }

    target = ngx_array_push(scf->targets);
    if (target == NULL) {
        return NGX_CONF_ERROR;
    }

    ngx_memzero(target, sizeof(ngx_http_syslog5424_target_t));

    target->peer = ngx_pcalloc(cf->pool, sizeof(ngx_syslog_peer_t));
    if (target->peer == NULL) {
        return NGX_CONF_ERROR;
    }

    /*
     * The destination is parsed by ngx_syslog_process_conf(), so
     * "syslog:server=...", facility, severity and tag mean what they mean
     * in access_log, and the socket is handled by the same code.  The tag
     * is the RFC 5424 APP-NAME.
     */
    if (ngx_syslog_process_conf(cf, target->peer) != NGX_CONF_OK) {
        return NGX_CONF_ERROR;
    }

    ngx_str_null(&transport);
    ngx_str_null(&framing);
    ngx_str_null(&buffer);
    ngx_memzero(tls, sizeof(tls));

    for (i = 2; i < cf->args->nelts; i++) {

        ngx_memzero(&ccv, sizeof(ngx_http_compile_complex_value_t));
        ccv.cf = cf;

        if (ngx_strncmp(value[i].data, "transport=", 10) == 0) {
            transport.len = value[i].len - 10;
            transport.data = value[i].data + 10;
            continue;
        }

        if (ngx_strncmp(value[i].data, "framing=", 8) == 0) {
            framing.len = value[i].len - 8;
            framing.data = value[i].data + 8;
            continue;
        }

        if (ngx_strncmp(value[i].data, "buffer=", 7) == 0) {
            buffer.len = value[i].len - 7;
            buffer.data = value[i].data + 7;
            continue;
        }

        for (j = 0; ngx_http_syslog5424_tls_params[j].len; j++) {
            if (value[i].len >= ngx_http_syslog5424_tls_params[j].len
                && ngx_strncmp(value[i].data,
                               ngx_http_syslog5424_tls_params[j].data,
                               ngx_http_syslog5424_tls_params[j].len)
                   == 0)
            {
                break;
            }
        }

        if (ngx_http_syslog5424_tls_params[j].len) {
            tls[j] = value[i];
            continue;
        }

        if (ngx_strncmp(value[i].data, "msgid=", 6) == 0) {
            ccv.value = ngx_palloc(cf->pool, sizeof(ngx_str_t));
            if (ccv.value == NULL) {
                return NGX_CONF_ERROR;
            }

            ccv.value->len = value[i].len - 6;
            ccv.value->data = value[i].data + 6;

            target->msgid = ngx_pcalloc(cf->pool,
                                        sizeof(ngx_http_complex_value_t));
            if (target->msgid == NULL) {
                return NGX_CONF_ERROR;
            }

            ccv.complex_value = target->msgid;

            if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "sd=", 3) == 0) {
            text.len = value[i].len - 3;
            text.data = value[i].data + 3;

            if (ngx_http_syslog5424_compile_sd(cf, target, &text) != NGX_OK) {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        if (ngx_strncmp(value[i].data, "message=", 8) == 0) {
            ccv.value = ngx_palloc(cf->pool, sizeof(ngx_str_t));
            if (ccv.value == NULL) {
                return NGX_CONF_ERROR;
            }

            ccv.value->len = value[i].len - 8;
            ccv.value->data = value[i].data + 8;

            target->message = ngx_pcalloc(cf->pool,
                                          sizeof(ngx_http_complex_value_t));
            if (target->message == NULL) {
                return NGX_CONF_ERROR;
            }

            ccv.complex_value = target->message;

            if (ngx_http_compile_complex_value(&ccv) != NGX_OK) {
                return NGX_CONF_ERROR;
            }

            continue;
        }

        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid parameter \"%V\"", &value[i]);
        return NGX_CONF_ERROR;
    }

    if (target->message == NULL) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"%V\" must have a \"message\" parameter",
                           &cmd->name);
        return NGX_CONF_ERROR;
    }

    if (ngx_http_syslog5424_stream_conf(cf, target, &transport, &framing,
                                        &buffer, tls)
        != NGX_CONF_OK)
    {
        return NGX_CONF_ERROR;
    }

    smcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_syslog5424_module);
    smcf->used = 1;

    if (target->stream) {
        if (smcf->streams == NULL) {
            smcf->streams = ngx_array_create(cf->pool, 2,
                                     sizeof(ngx_http_syslog5424_stream_t *));
            if (smcf->streams == NULL) {
                return NGX_CONF_ERROR;
            }
        }

        streamp = ngx_array_push(smcf->streams);
        if (streamp == NULL) {
            return NGX_CONF_ERROR;
        }

        *streamp = target->stream;
    }

    return NGX_CONF_OK;
}


/*
 * transport=, framing=, buffer= and the tls_ parameters.  Without
 * transport=, or with transport=udp, nothing changes: nginx's own code
 * sends the datagram.
 */
static char *
ngx_http_syslog5424_stream_conf(ngx_conf_t *cf,
    ngx_http_syslog5424_target_t *target, ngx_str_t *transport,
    ngx_str_t *framing, ngx_str_t *buffer, ngx_str_t *tls)
{
    u_char                        *p, *last, *start;
    ssize_t                        size;
    ngx_url_t                      u;
    ngx_str_t                     *value, server;
    ngx_uint_t                     i, secure;
    ngx_addr_t                    *addr;
    ngx_http_syslog5424_stream_t  *s;
#if (NGX_SSL)
    ngx_str_t                      arg[5], name;
    ngx_pool_cleanup_t            *cln;
#endif

    value = cf->args->elts;

    if (transport->len == 0
        || (transport->len == 3
            && ngx_strncmp(transport->data, "udp", 3) == 0))
    {
        if (framing->len || buffer->len) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"framing=\" and \"buffer=\" need "
                               "\"transport=tcp\" or \"transport=tls\"");
            return NGX_CONF_ERROR;
        }

        secure = 0;

    } else if (transport->len == 3
               && ngx_strncmp(transport->data, "tcp", 3) == 0)
    {
        secure = 0;

    } else if (transport->len == 3
               && ngx_strncmp(transport->data, "tls", 3) == 0)
    {
        secure = 1;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid transport \"%V\", it must be \"udp\", "
                           "\"tcp\" or \"tls\"", transport);
        return NGX_CONF_ERROR;
    }

    if (!secure) {
        for (i = 0; ngx_http_syslog5424_tls_params[i].len; i++) {
            if (tls[i].len) {
                ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                                   "\"%V\" needs \"transport=tls\"", &tls[i]);
                return NGX_CONF_ERROR;
            }
        }
    }

    if (transport->len == 0 || transport->data[0] == 'u') {
        return NGX_CONF_OK;
    }

#if !(NGX_SSL)

    if (secure) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"transport=tls\" needs nginx built with SSL "
                           "support");
        return NGX_CONF_ERROR;
    }

#endif

    s = ngx_pcalloc(cf->pool, sizeof(ngx_http_syslog5424_stream_t));
    if (s == NULL) {
        return NGX_CONF_ERROR;
    }

    target->stream = s;

    if (framing->len == 0
        || (framing->len == 5 && ngx_strncmp(framing->data, "octet", 5) == 0))
    {
        s->framing = NGX_HTTP_SYSLOG5424_FRAMING_OCTET;

    } else if (framing->len == 2 && ngx_strncmp(framing->data, "lf", 2) == 0) {
        s->framing = NGX_HTTP_SYSLOG5424_FRAMING_LF;

    } else {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "invalid framing \"%V\", it must be \"octet\" "
                           "or \"lf\"", framing);
        return NGX_CONF_ERROR;
    }

    s->size = NGX_HTTP_SYSLOG5424_BUFFER;

    if (buffer->len) {
        size = ngx_parse_size(buffer);

        if (size == NGX_ERROR) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid buffer size \"%V\"", buffer);
            return NGX_CONF_ERROR;
        }

        if (size < NGX_HTTP_SYSLOG5424_BUFFER_MIN
            || size > NGX_HTTP_SYSLOG5424_BUFFER_MAX)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"buffer=\" must be at least 4k and at "
                               "most 1g");
            return NGX_CONF_ERROR;
        }

        s->size = size;
    }

    addr = &target->peer->server;
    s->addr = addr;

    /*
     * nginx fills in 514 when server= has no port, and that is the port
     * of syslog over UDP and TCP.  Over TLS it is 6514 (RFC 5425), so the
     * address is looked at again to see whether a port was written.
     * ngx_syslog_process_conf() has put a NUL over every comma by now.
     */
    ngx_str_null(&server);

    p = value[1].data + 7;
    last = value[1].data + value[1].len;

    while (p < last) {
        start = p;

        while (p < last && *p != ',' && *p != '\0') {
            p++;
        }

        if (p - start > 7 && ngx_strncmp(start, "server=", 7) == 0) {
            server.data = start + 7;
            server.len = p - server.data;
        }

        p++;
    }

    ngx_memzero(&u, sizeof(ngx_url_t));

    u.url = server;
    u.default_port = 514;
    u.no_resolve = 1;

    if (ngx_parse_url(cf->pool, &u) != NGX_OK) {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "cannot read the syslog server \"%V\"", &server);
        return NGX_CONF_ERROR;
    }

    if (secure && u.no_port) {
        ngx_inet_set_port(addr->sockaddr, 6514);
    }

    s->name.data = ngx_pnalloc(cf->pool, NGX_SOCKADDR_STRLEN);
    if (s->name.data == NULL) {
        return NGX_CONF_ERROR;
    }

    s->name.len = ngx_sock_ntop(addr->sockaddr, addr->socklen, s->name.data,
                                NGX_SOCKADDR_STRLEN, 1);

#if (NGX_SSL)

    if (!secure) {
        return NGX_CONF_OK;
    }

    for (i = 0; ngx_http_syslog5424_tls_params[i].len; i++) {
        arg[i].len = tls[i].len ? tls[i].len
                                  - ngx_http_syslog5424_tls_params[i].len
                                : 0;
        arg[i].data = tls[i].data + ngx_http_syslog5424_tls_params[i].len;
    }

    s->verify = 1;

    if (tls[NGX_HTTP_SYSLOG5424_TLS_VERIFY].len) {
        if (arg[0].len == 3 && ngx_strncmp(arg[0].data, "off", 3) == 0) {
            s->verify = 0;

        } else if (arg[0].len != 2 || ngx_strncmp(arg[0].data, "on", 2) != 0)
        {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "invalid value \"%V\", it must be \"on\" "
                               "or \"off\"", &tls[0]);
            return NGX_CONF_ERROR;
        }
    }

    s->ssl_name = arg[NGX_HTTP_SYSLOG5424_TLS_NAME];

    if (s->ssl_name.len == 0 && addr->sockaddr->sa_family != AF_UNIX) {
        s->ssl_name = u.host;
    }

    if (s->verify) {
        if (arg[NGX_HTTP_SYSLOG5424_TLS_TRUSTED].len == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"transport=tls\" needs "
                               "\"tls_trusted_certificate=\", "
                               "or \"tls_verify=off\"");
            return NGX_CONF_ERROR;
        }

        if (s->ssl_name.len == 0) {
            ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                               "\"tls_name=\" is needed to check the "
                               "certificate of \"%V\"", &s->name);
            return NGX_CONF_ERROR;
        }
    }

    if ((arg[NGX_HTTP_SYSLOG5424_TLS_CERT].len == 0)
        != (arg[NGX_HTTP_SYSLOG5424_TLS_KEY].len == 0))
    {
        ngx_conf_log_error(NGX_LOG_EMERG, cf, 0,
                           "\"tls_certificate=\" and "
                           "\"tls_certificate_key=\" go together");
        return NGX_CONF_ERROR;
    }

    if (s->ssl_name.len
        && (s->ssl_name.data[0] == '['
            || ngx_inet_addr(s->ssl_name.data, s->ssl_name.len)
               != INADDR_NONE))
    {
        /* an address, IPv6 without its brackets */
        name = s->ssl_name;

        if (name.data[0] == '[') {
            name.data++;
            name.len -= 2;
        }

        s->ip = ngx_pnalloc(cf->pool, name.len + 1);
        if (s->ip == NULL) {
            return NGX_CONF_ERROR;
        }

        (void) ngx_cpystrn(s->ip, name.data, name.len + 1);
    }

    /* RFC 6066 has no server name for an address literal */
    if (s->ssl_name.len
        && s->ssl_name.data[0] != '['
        && ngx_inet_addr(s->ssl_name.data, s->ssl_name.len) == INADDR_NONE)
    {
        s->sni = ngx_pnalloc(cf->pool, s->ssl_name.len + 1);
        if (s->sni == NULL) {
            return NGX_CONF_ERROR;
        }

        (void) ngx_cpystrn(s->sni, s->ssl_name.data, s->ssl_name.len + 1);
    }

    s->ssl = ngx_pcalloc(cf->pool, sizeof(ngx_ssl_t));
    if (s->ssl == NULL) {
        return NGX_CONF_ERROR;
    }

    s->ssl->log = cf->log;

    /* RFC 9662: TLS 1.2 at the least */
    if (ngx_ssl_create(s->ssl, NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3, NULL)
        != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        ngx_ssl_cleanup_ctx(s->ssl);
        return NGX_CONF_ERROR;
    }

    cln->handler = ngx_ssl_cleanup_ctx;
    cln->data = s->ssl;

    /*
     * nginx leaves SSL_write() to write everything or nothing.  Lines keep
     * coming while a write waits, so "everything" may never be reached:
     * a write here returns as soon as a record has gone out, and when it
     * has to wait, it is repeated from wherever the data stands by then,
     * since new lines may make the buffer move its contents to the front.
     */
    SSL_CTX_set_mode(s->ssl->ctx, SSL_MODE_ENABLE_PARTIAL_WRITE
                                  |SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (arg[NGX_HTTP_SYSLOG5424_TLS_CERT].len
        && ngx_ssl_certificate(cf, s->ssl, &arg[NGX_HTTP_SYSLOG5424_TLS_CERT],
                               &arg[NGX_HTTP_SYSLOG5424_TLS_KEY], NULL)
           != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

    if (s->verify
        && ngx_ssl_trusted_certificate(cf, s->ssl,
                                       &arg[NGX_HTTP_SYSLOG5424_TLS_TRUSTED],
                                       9)
           != NGX_OK)
    {
        return NGX_CONF_ERROR;
    }

#endif

    return NGX_CONF_OK;
}


static ngx_int_t
ngx_http_syslog5424_init(ngx_conf_t *cf)
{
    ngx_http_handler_pt              *h;
    ngx_http_core_main_conf_t        *cmcf;
    ngx_http_syslog5424_main_conf_t  *smcf;

    smcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_syslog5424_module);

    /* no target anywhere, so no handler in the log phase of every request */
    if (!smcf->used) {
        return NGX_OK;
    }

    cmcf = ngx_http_conf_get_module_main_conf(cf, ngx_http_core_module);

    h = ngx_array_push(&cmcf->phases[NGX_HTTP_LOG_PHASE].handlers);
    if (h == NULL) {
        return NGX_ERROR;
    }

    *h = ngx_http_syslog5424_handler;

    return NGX_OK;
}
