#ifndef _TLS_TEST_FAKE_MBEDTLS_SSL_H_
#define _TLS_TEST_FAKE_MBEDTLS_SSL_H_

#define MBEDTLS_ERR_SSL_CONN_EOF          -0x7280
#define MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY -0x7880
#define MBEDTLS_ERR_SSL_ALLOC_FAILED      -0x7F00
#define MBEDTLS_ERR_SSL_WANT_READ         -0x6900
#define MBEDTLS_ERR_SSL_WANT_WRITE        -0x6880

#define MBEDTLS_SSL_MAX_HOST_NAME_LEN     255

typedef long mbedtls_time_t;

#define MBEDTLS_SSL_TRANSPORT_STREAM      0
#define MBEDTLS_SSL_IS_CLIENT             0
#define MBEDTLS_SSL_VERIFY_NONE           0
#define MBEDTLS_SSL_VERIFY_REQUIRED       2
#define MBEDTLS_SSL_PRESET_DEFAULT        0

typedef struct mbedtls_x509_crt {
    int dummy;
} mbedtls_x509_crt;

typedef struct mbedtls_ssl_context {
    sstring hostname;
} mbedtls_ssl_context;

typedef struct mbedtls_ssl_config {
    int dummy;
} mbedtls_ssl_config;

void mbedtls_ssl_config_init(mbedtls_ssl_config *conf);
int mbedtls_ssl_config_defaults(mbedtls_ssl_config *conf, int endpoint,
                                int transport, int preset);
void mbedtls_ssl_conf_authmode(mbedtls_ssl_config *conf, int authmode);
void mbedtls_ssl_conf_rng(mbedtls_ssl_config *conf,
                          int (*f_rng)(void *, unsigned char *, size_t),
                          void *p_rng);
void mbedtls_ssl_conf_ca_chain(mbedtls_ssl_config *conf,
                               mbedtls_x509_crt *ca_chain, void *pk_ctx);
void mbedtls_x509_crt_init(mbedtls_x509_crt *crt);
int mbedtls_x509_crt_parse(mbedtls_x509_crt *chain, const unsigned char *buf,
                           size_t buflen);
void mbedtls_ssl_init(mbedtls_ssl_context *ssl);
int mbedtls_ssl_setup(mbedtls_ssl_context *ssl, const mbedtls_ssl_config *conf);
void mbedtls_ssl_free(mbedtls_ssl_context *ssl);
void mbedtls_ssl_set_bio(mbedtls_ssl_context *ssl, void *p_bio,
                         int (*f_send)(void *, const unsigned char *, size_t),
                         int (*f_recv)(void *, unsigned char *, size_t),
                         int (*f_recv_timeout)(void *, unsigned char *, size_t,
                                               unsigned int));
int mbedtls_ssl_handshake(mbedtls_ssl_context *ssl);
int mbedtls_ssl_read(mbedtls_ssl_context *ssl, unsigned char *buf, size_t len);
int mbedtls_ssl_write(mbedtls_ssl_context *ssl, const unsigned char *buf,
                      size_t len);
int mbedtls_ssl_close_notify(mbedtls_ssl_context *ssl);

void *mbedtls_calloc(size_t n, size_t s);
void mbedtls_free(void *ptr);

#endif
