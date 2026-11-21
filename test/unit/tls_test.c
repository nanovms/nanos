#include "../test_utils.h"
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include <kernel.h>
#include <lwip.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ssl.h>

/*
 * Regression test for the tls_close() reentrancy: when the application
 * applies its shutdown (apply(app_out, 0)) synchronously from the TCP close
 * notification, the nested tls_close() frees the TLS connection while the
 * outer tls_close() frame is still using it. The tracking heap poisons freed
 * blocks, so the use-after-free access in the outer frame faults through a
 * poisoned closure.
 */

#define TLS_TEST_POISON 0xAA
#define TLS_TEST_MAX_RECORDS 64

struct tls_test_record {
    u64 addr;
    u64 size;
    int frees;
};

static struct tls_test_tracking {
    struct heap h;
    heap parent;
    struct tls_test_record records[TLS_TEST_MAX_RECORDS];
    int count;
} tracker;

static u64 tls_test_tracking_alloc(heap h, bytes size)
{
    struct tls_test_tracking *t = (struct tls_test_tracking *)h;
    u64 a = t->parent->alloc(t->parent, size);
    test_assert(a != INVALID_PHYSICAL);
    test_assert(t->count < TLS_TEST_MAX_RECORDS);
    t->records[t->count].addr = a;
    t->records[t->count].size = size;
    t->records[t->count].frees = 0;
    t->count++;
    return a;
}

static void tls_test_tracking_dealloc(heap h, u64 x, bytes size)
{
    struct tls_test_tracking *t = (struct tls_test_tracking *)h;
    for (int i = t->count - 1; i >= 0; i--) {
        if (t->records[i].addr == x) {
            t->records[i].frees++;
            test_assert(t->records[i].frees <= 1);
            runtime_memset(pointer_from_u64(x), TLS_TEST_POISON, size);
            break;
        }
    }
    t->parent->dealloc(t->parent, x, size);
}

heap tls_test_tracking_heap(void)
{
    return &tracker.h;
}

static int tls_test_free_count(u64 addr)
{
    for (int i = tracker.count - 1; i >= 0; i--) {
        if (tracker.records[i].addr == addr)
            return tracker.records[i].frees;
    }
    return 0;
}

/* mbedtls stubs: fake crypto, real lifecycle. */
static int tls_test_handshake_calls;
static int tls_test_close_notify_calls;
static int tls_test_ssl_free_calls;
static void *tls_test_conn;

void mbedtls_ssl_config_init(mbedtls_ssl_config *conf)
{
    (void)conf;
}

int mbedtls_ssl_config_defaults(mbedtls_ssl_config *conf, int endpoint,
                                int transport, int preset)
{
    (void)conf;
    (void)endpoint;
    (void)transport;
    (void)preset;
    return 0;
}

void mbedtls_ssl_conf_authmode(mbedtls_ssl_config *conf, int authmode)
{
    (void)conf;
    (void)authmode;
}

void mbedtls_ssl_conf_rng(mbedtls_ssl_config *conf,
                          int (*f_rng)(void *, unsigned char *, size_t),
                          void *p_rng)
{
    (void)conf;
    (void)f_rng;
    (void)p_rng;
}

void mbedtls_ssl_conf_ca_chain(mbedtls_ssl_config *conf,
                               mbedtls_x509_crt *ca_chain, void *pk_ctx)
{
    (void)conf;
    (void)ca_chain;
    (void)pk_ctx;
}

void mbedtls_x509_crt_init(mbedtls_x509_crt *crt)
{
    (void)crt;
}

int mbedtls_x509_crt_parse(mbedtls_x509_crt *chain, const unsigned char *buf,
                           size_t buflen)
{
    (void)chain;
    (void)buf;
    (void)buflen;
    return 0;
}

void mbedtls_ssl_init(mbedtls_ssl_context *ssl)
{
    (void)ssl;
}

int mbedtls_ssl_setup(mbedtls_ssl_context *ssl, const mbedtls_ssl_config *conf)
{
    (void)ssl;
    (void)conf;
    return 0;
}

void mbedtls_ssl_free(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    tls_test_ssl_free_calls++;
}

void mbedtls_ssl_set_bio(mbedtls_ssl_context *ssl, void *p_bio,
                         int (*f_send)(void *, const unsigned char *, size_t),
                         int (*f_recv)(void *, unsigned char *, size_t),
                         int (*f_recv_timeout)(void *, unsigned char *, size_t,
                                               unsigned int))
{
    (void)ssl;
    (void)f_send;
    (void)f_recv;
    (void)f_recv_timeout;
    tls_test_conn = p_bio;
}

int mbedtls_ssl_handshake(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    tls_test_handshake_calls++;
    return 0;
}

int mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len)
{
    (void)ssl;
    (void)buf;
    (void)len;
    return MBEDTLS_ERR_SSL_WANT_READ;
}

int mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf,
                      size_t len)
{
    (void)ssl;
    (void)buf;
    return len;
}

int mbedtls_ssl_close_notify(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    tls_test_close_notify_calls++;
    return 0;
}

void mbedtls_ctr_drbg_init(mbedtls_ctr_drbg_context *ctx)
{
    (void)ctx;
}

int mbedtls_ctr_drbg_seed(mbedtls_ctr_drbg_context *ctx,
                          int (*f_entropy)(void *, unsigned char *, size_t,
                                           size_t *),
                          void *p_entropy, const unsigned char *custom,
                          size_t custom_len)
{
    (void)ctx;
    (void)f_entropy;
    (void)p_entropy;
    (void)custom;
    (void)custom_len;
    return 0;
}

int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *output, size_t len)
{
    (void)p_rng;
    (void)output;
    (void)len;
    return 0;
}

void mbedtls_entropy_init(mbedtls_entropy_context *ctx)
{
    (void)ctx;
}

int mbedtls_entropy_func(void *data, unsigned char *output, size_t len,
                         size_t *olen)
{
    (void)data;
    (void)output;
    (void)len;
    if (olen)
        *olen = 0;
    return 0;
}

/* Host libc's gmtime_r takes a signed time_t; the klib passes the nanos type. */
#define gmtime_r(t, tm) gmtime_r((const time_t *)(t), tm)

/* Fake direct layer: capture the connection handler. */
static connection_handler tls_test_direct_ch;
static closure_struct(buffer_handler, tls_test_direct_out);

closure_func_basic(buffer_handler, status, tls_test_direct_out_func, buffer b)
{
    (void)b;
    return STATUS_OK;
}

status direct_connect(heap h, ip_addr_t *addr, u16 port, connection_handler ch)
{
    (void)h;
    (void)addr;
    (void)port;
    tls_test_direct_ch = ch;
    return STATUS_OK;
}

/* Fake application: applies its shutdown synchronously from the close
 * notification, which re-enters the TLS klib close path. */
static buffer_handler tls_test_app_out;
static closure_struct(connection_handler, tls_test_app_ch);
static closure_struct(input_buffer_handler, tls_test_app_in);

closure_func_basic(connection_handler, input_buffer_handler, tls_test_app_ch_func,
                   buffer_handler out)
{
    tls_test_app_out = out;
    return (input_buffer_handler)&tls_test_app_in;
}

closure_func_basic(input_buffer_handler, boolean, tls_test_app_in_func, buffer b)
{
    if (b)
        return false;
    apply(tls_test_app_out, 0);
    return true;
}

static void tls_test_segv(int sig)
{
    (void)sig;
    fprintf(stderr,
            "tls test: use-after-free: closure applied through freed TLS connection\n");
    _exit(1);
}

#include "../../klib/mbedtls.c"

int main(int argc, char **argv)
{
    (void)argc;
    (void)argv;

    signal(SIGSEGV, tls_test_segv);

    heap parent = init_process_runtime();
    test_assert(parent != INVALID_ADDRESS);
    tracker.parent = parent;
    tracker.h.alloc = tls_test_tracking_alloc;
    tracker.h.dealloc = tls_test_tracking_dealloc;
    tracker.h.pagesize = parent->pagesize;

    init_closure_func(&tls_test_direct_out, buffer_handler, tls_test_direct_out_func);
    init_closure_func(&tls_test_app_ch, connection_handler, tls_test_app_ch_func);
    init_closure_func(&tls_test_app_in, input_buffer_handler, tls_test_app_in_func);

    test_assert(init(0) == KLIB_INIT_OK);

    /* Scenario 1: TCP close notification (reentrant app shutdown). */
    ip_addr_t addr = {0};
    test_assert(tls_connect(&addr, 443, (connection_handler)&tls_test_app_ch) == 0);
    input_buffer_handler in = apply(tls_test_direct_ch, (buffer_handler)&tls_test_direct_out);
    test_assert(in != INVALID_ADDRESS);
    void *conn = tls_test_conn;
    test_assert(conn != 0);
    buffer data = little_stack_buffer(16);
    test_assert(apply(in, data) == false);
    test_assert(apply(in, 0) == true);
    test_assert(tls_test_free_count(u64_from_pointer(conn)) == 1);
    test_assert(tls_test_ssl_free_calls == 1);
    test_assert(tls_test_close_notify_calls == 1);

    /* Scenario 2: app-initiated shutdown, then TCP close notification. */
    tls_test_conn = 0;
    tls_test_ssl_free_calls = tls_test_close_notify_calls = 0;
    test_assert(tls_connect(&addr, 443, (connection_handler)&tls_test_app_ch) == 0);
    in = apply(tls_test_direct_ch, (buffer_handler)&tls_test_direct_out);
    test_assert(in != INVALID_ADDRESS);
    conn = tls_test_conn;
    test_assert(conn != 0);
    test_assert(apply(in, data) == false);
    apply(tls_test_app_out, 0);
    test_assert(tls_test_free_count(u64_from_pointer(conn)) == 0);
    test_assert(apply(in, 0) == true);
    test_assert(tls_test_free_count(u64_from_pointer(conn)) == 1);

    return 0;
}
