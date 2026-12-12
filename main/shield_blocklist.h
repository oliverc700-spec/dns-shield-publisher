#pragma once
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Exact rule or a descendant at a DNS label boundary. Accepts an optional root dot. */
bool shield_blocked(const char *lowercase_domain);
size_t shield_blocklist_count(void);
bool shield_blocklist_ready(void);

#ifdef __cplusplus
}
#endif
