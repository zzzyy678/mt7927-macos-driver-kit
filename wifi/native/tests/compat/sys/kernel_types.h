// SPDX-License-Identifier: ISC
#pragma once

#ifdef KERNEL
#error "This header is for host-side tests only"
#endif

// The PHY test imports the Core API declarations without running kernel code.
struct mbuf;
typedef struct mbuf *mbuf_t;
