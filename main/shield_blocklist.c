#include "shield_blocklist.h"
#include "shield_delta.h"

#include <stdint.h>
#include <string.h>

#include "generated/blocklist.inc"

enum { MAX_DOMAIN = 253, DIRECT_SYMBOLS = 14 };

static shield_delta_t active;

const uint8_t *shield_baseline_sha256(void) { return baseline_sha256; }

static uint32_t little32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void shield_delta_activate(const shield_delta_t *d) {
    if (d) active = *d;
    else memset(&active, 0, sizeof(active));
}

#ifdef SHIELD_EXTERNAL_BASE
static shield_delta_t factory;
bool shield_blocklist_ready(void) { return factory.count == RULE_COUNT; }
const uint8_t *shield_factory_hash(void) { return factory_sha256; }
size_t shield_factory_size(void) { return FACTORY_LENGTH; }
#else
bool shield_blocklist_ready(void) { return true; }
#endif

size_t shield_blocklist_count(void) {
    return shield_blocklist_ready() ? RULE_COUNT - active.muted + active.count : 0;
}

/* A reversed key ends with a label separator, including for an apex query. */
static bool query_key(const char *name, char key[MAX_DOMAIN + 2]) {
    if (!name) return false;
    size_t length = 0;
    while (length <= MAX_DOMAIN + 1 && name[length]) ++length;
    if (length && name[length - 1] == '.') --length;
    if (!length || length > MAX_DOMAIN) return false;

    size_t label_size = 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char c = (unsigned char)name[length - 1 - i];
        if (c == '.') {
            if (!label_size) return false;
            label_size = 0;
        } else {
            if (++label_size > 63) return false;
        }
        key[i] = (char)((c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c);
    }
    key[length] = '.';
    key[length + 1] = '\0';
    return label_size != 0;
}

static unsigned read_nibble(const uint8_t *data, size_t *cursor) {
    size_t pos = (*cursor)++;
    unsigned byte = data[pos / 2];
    return (pos & 1U) ? (byte & 15U) : (byte >> 4);
}

static size_t anchor_pos(const shield_delta_t *d, size_t group) {
#ifndef SHIELD_EXTERNAL_BASE
    if (!d) return anchor_offsets[group];
#endif
    return little32(d->anchor_offsets + 4 * group);
}

static int32_t lookup(const char *key, const shield_delta_t *d) {
#ifdef SHIELD_EXTERNAL_BASE
    if (!d) d = &factory;
    const uint32_t count = d->count;
    const uint8_t *names = d->anchors, *data = d->encoded, *letters = d->alphabet;
#else
    const uint32_t count = d ? d->count : RULE_COUNT;
    const uint8_t *names = d ? d->anchors : anchors;
    const uint8_t *data = d ? d->encoded : encoded;
    const uint8_t *letters = d ? d->alphabet : alphabet;
#endif
    size_t lo = 0, hi = (count + GROUP_SIZE - 1) / GROUP_SIZE;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp((const char *)names + anchor_pos(d, mid), key) <= 0) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return -1;
    size_t group = lo - 1;
#ifdef SHIELD_EXTERNAL_BASE
    size_t cursor = 2U * little32(d->group_offsets + 4 * group);
#else
    size_t cursor = 2U * (d ? little32(d->group_offsets + 4 * group) : group_offsets[group]);
#endif
    const char *anchor = (const char *)names + anchor_pos(d, group);
    char rule[MAX_DOMAIN + 2];
    size_t length = strlen(anchor);
    memcpy(rule, anchor, length);
    size_t limit = count - group * GROUP_SIZE;
    if (limit > GROUP_SIZE) limit = GROUP_SIZE;
    for (size_t i = 0; i < limit; ++i) {
        if (i) {
            length = read_nibble(data, &cursor);
            if (length == 15) {
                unsigned high = read_nibble(data, &cursor);
                length = high * 16U + read_nibble(data, &cursor);
            }
            for (;;) {
                unsigned code = read_nibble(data, &cursor);
                if (code >= DIRECT_SYMBOLS)
                    code = DIRECT_SYMBOLS + (code - DIRECT_SYMBOLS) * 16U + read_nibble(data, &cursor);
                unsigned char c = letters[code];
                if (!c) break;
                rule[length++] = (char)c;
            }
        }
        int order = strncmp(key, rule, length);
        if (order <= 0) return order ? -1 : (int32_t)(group * GROUP_SIZE + i);
    }
    return -1;
}

bool shield_blocked(const char *name) {
    char key[MAX_DOMAIN + 2];
    if (!query_key(name, key)) return false;
    if (active.count && lookup(key, &active) >= 0) return true;
    int32_t i = lookup(key, NULL);
    return i >= 0 && (!active.mutes || !(active.mutes[(unsigned)i / 8] & (1U << (i % 8))));
}

// Validate all offsets and the entire compressed stream before publishing it.
// This is the only path from an externally supplied table into the fast matcher.
static bool valid_key(const char *key, size_t len) {
    if (len < 4 || len > MAX_DOMAIN + 1 || key[len - 1] != '.') return false;
    size_t label = 0, labels = 0;
    for (size_t i = 0; i < len; ++i) {
        const char c = key[i];
        if (c == '.') {
            if (!label || key[i - 1] == '-') return false;
            label = 0;
            ++labels;
        } else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (c == '-' && label))) return false;
            if (++label > 63) return false;
        }
    }
    return labels >= 2;
}

static bool validate_keys(const shield_delta_t *d) {
    char previous[MAX_DOMAIN + 2] = "", key[MAX_DOMAIN + 2];
    size_t anchor = 0, cursor = 0, length = 0;
    const size_t end = 2U * d->encoded_len;
    for (size_t i = 0; i < d->count; ++i) {
        if (i % GROUP_SIZE == 0) {
            const size_t group = i / GROUP_SIZE;
            if (cursor & 1U) {
                if (read_nibble(d->encoded, &cursor) != 0) return false;
            }
            if (anchor_pos(d, group) != anchor || little32(d->group_offsets + 4 * group) != cursor / 2 ||
                anchor >= d->anchors_len) return false;
            const uint8_t *start = d->anchors + anchor;
            const uint8_t *zero = memchr(start, 0, d->anchors_len - anchor);
            if (!zero || (size_t)(zero - start) > MAX_DOMAIN + 1) return false;
            length = (size_t)(zero - start);
            memcpy(key, start, length);
            anchor += length + 1;
        } else {
            if (cursor >= end) return false;
            size_t shared = read_nibble(d->encoded, &cursor);
            if (shared == 15) {
                if (end - cursor < 2) return false;
                unsigned high = read_nibble(d->encoded, &cursor);
                shared = 16U * high + read_nibble(d->encoded, &cursor);
            }
            if (shared > length) return false;
            length = shared;
            for (;;) {
                if (cursor >= end) return false;
                unsigned code = read_nibble(d->encoded, &cursor);
                if (code >= DIRECT_SYMBOLS) {
                    if (cursor >= end) return false;
                    code = DIRECT_SYMBOLS + 16U * (code - DIRECT_SYMBOLS) + read_nibble(d->encoded, &cursor);
                }
                if (code >= d->letters) return false;
                uint8_t c = d->alphabet[code];
                if (!c) break;
                if (length >= MAX_DOMAIN + 1) return false;
                key[length++] = (char)c;
            }
        }
        key[length] = 0;
        if (!valid_key(key, length) || (i && (strcmp(previous, key) >= 0 ||
            !strncmp(previous, key, strlen(previous))))) return false;
        memcpy(previous, key, length + 1);
    }
    if (cursor & 1U && read_nibble(d->encoded, &cursor) != 0) return false;
    return cursor == end && anchor == d->anchors_len;
}

static bool parse_table(const uint8_t *p, size_t size, bool is_factory, shield_delta_t *out) {
    const size_t map_size = is_factory ? 0 : (RULE_COUNT + 7) / 8;
    if (!p || !out || size < 20 + map_size || size > 0x1e0000) return false;
    shield_delta_t d = {0};
    d.count = little32(p);
    d.muted = little32(p + 4);
    d.letters = little32(p + 8);
    d.anchors_len = little32(p + 12);
    d.encoded_len = little32(p + 16);
    if (is_factory && (d.count != RULE_COUNT || d.muted)) return false;
    if (d.count > size * 2 || d.muted > RULE_COUNT || d.letters > DIRECT_SYMBOLS + 32 ||
        d.anchors_len > size || d.encoded_len > size || (d.muted == RULE_COUNT && !d.count)) return false;
    size_t groups = (d.count + GROUP_SIZE - 1) / GROUP_SIZE;
    if (20 + map_size + 8 * groups + d.letters + d.anchors_len + d.encoded_len != size) return false;
    d.mutes = p + 20;
    d.anchor_offsets = d.mutes + map_size;
    d.group_offsets = d.anchor_offsets + 4 * groups;
    d.alphabet = d.group_offsets + 4 * groups;
    d.anchors = d.alphabet + d.letters;
    d.encoded = d.anchors + d.anchors_len;
    unsigned muted = 0;
    for (size_t i = 0; i < map_size; ++i) muted += (unsigned)__builtin_popcount(d.mutes[i]);
    const unsigned last_mask = 255U >> ((8U - RULE_COUNT % 8U) % 8U);
    if (muted != d.muted || (map_size && (d.mutes[map_size - 1] & ~last_mask))) return false;
    if (!validate_keys(&d)) return false;
    *out = d;
    return true;
}

bool shield_delta_validate(const uint8_t *p, size_t size, shield_delta_t *out) {
    return parse_table(p, size, false, out);
}

#ifdef SHIELD_EXTERNAL_BASE
bool shield_factory_set(const uint8_t *p, size_t size) {
    memset(&factory, 0, sizeof(factory));
    return p && size == FACTORY_LENGTH && parse_table(p, size, true, &factory);
}
#endif
