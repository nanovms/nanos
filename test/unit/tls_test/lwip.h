#ifndef _TLS_TEST_LWIP_H_
#define _TLS_TEST_LWIP_H_

typedef struct ip_addr {
    u32 addr;
} ip_addr_t;

status direct_connect(heap h, ip_addr_t *addr, u16 port, connection_handler ch);

#endif
