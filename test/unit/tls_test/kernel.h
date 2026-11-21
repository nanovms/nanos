#ifndef _TLS_TEST_KERNEL_H_
#define _TLS_TEST_KERNEL_H_

#include <runtime.h>
#include "../../klib/klib.h"

heap tls_test_tracking_heap(void);

#define heap_malloc tls_test_tracking_heap

#endif
