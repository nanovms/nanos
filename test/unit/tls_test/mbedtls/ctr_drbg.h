#ifndef _TLS_TEST_FAKE_MBEDTLS_CTR_DRBG_H_
#define _TLS_TEST_FAKE_MBEDTLS_CTR_DRBG_H_

typedef struct mbedtls_ctr_drbg_context {
    int dummy;
} mbedtls_ctr_drbg_context;

void mbedtls_ctr_drbg_init(mbedtls_ctr_drbg_context *ctx);
int mbedtls_ctr_drbg_seed(mbedtls_ctr_drbg_context *ctx,
                          int (*f_entropy)(void *, unsigned char *, size_t,
                                           size_t *),
                          void *p_entropy, const unsigned char *custom,
                          size_t custom_len);
int mbedtls_ctr_drbg_random(void *p_rng, unsigned char *output, size_t len);

#endif
