#ifndef _TLS_TEST_FAKE_MBEDTLS_ENTROPY_H_
#define _TLS_TEST_FAKE_MBEDTLS_ENTROPY_H_

typedef struct mbedtls_entropy_context {
    int dummy;
} mbedtls_entropy_context;

void mbedtls_entropy_init(mbedtls_entropy_context *ctx);
int mbedtls_entropy_func(void *data, unsigned char *output, size_t len,
                         size_t *olen);

#endif
