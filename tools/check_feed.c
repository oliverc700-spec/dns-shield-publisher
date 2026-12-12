/* Exercise the production decoder, reported count, and matching semantics before signing. */
#include "shield_blocklist.h"
#include "shield_delta.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    FILE *payload = fopen(argv[1], "rb"), *rules = fopen(argv[2], "r");
    if (!payload || !rules) return 2;
    const size_t cap = 0xf0000 - 4096;
    uint8_t *buf = malloc(cap + 1);
    if (!buf) return 2;
    size_t n = fread(buf, 1, cap + 1, payload);
    shield_delta_t delta;
    if (ferror(payload) || !n || n > cap || !shield_delta_validate(buf, n, &delta)) return 1;
    shield_delta_activate(&delta);
    const char *allow[] = {"example.com", "github.com", "time.cloudflare.com", "pool.ntp.org",
                           "oliverc700-spec.github.io", "dns-shield.local"};
    for (size_t i = 0; i < sizeof(allow) / sizeof(allow[0]); i++)
        if (shield_blocked(allow[i])) return 1;
    if (!shield_blocked("pagead2.googlesyndication.com")) return 1;
    char name[256], previous[256] = "";
    size_t count = 0;
    while (fgets(name, sizeof(name), rules)) {
        size_t len = strlen(name);
        if (len < 2 || name[len - 1] != '\n') return 1;
        name[len - 1] = 0;
        if (strcmp(previous, name) >= 0 || !shield_blocked(name)) return 1;
        strcpy(previous, name);
        count++;
    }
    if (ferror(rules) || count != shield_blocklist_count()) return 1;
    free(buf);
    fclose(payload);
    fclose(rules);
    fprintf(stderr, "Production decoder checked %zu rules and %zu payload bytes\n", count, n);
    return 0;
}
