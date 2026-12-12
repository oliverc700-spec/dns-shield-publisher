#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *mutes, *anchor_offsets, *group_offsets, *alphabet, *anchors, *encoded;
    uint32_t count, muted, letters, anchors_len, encoded_len;
} shield_delta_t;

/* The validated bytes remain memory-mapped until removal. Activation and all
 * lookups share one application thread. Validation can run on the updater task. */
const uint8_t *shield_baseline_sha256(void);
#ifdef SHIELD_EXTERNAL_BASE
const uint8_t *shield_factory_hash(void);
size_t shield_factory_size(void);
bool shield_factory_set(const uint8_t *data, size_t size);
#endif
bool shield_delta_validate(const uint8_t *payload, size_t size, shield_delta_t *out);
void shield_delta_activate(const shield_delta_t *delta);

#ifdef __cplusplus
}
#endif
