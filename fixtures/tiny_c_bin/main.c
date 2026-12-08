#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const char *FIXTURE_MAGIC = "RECAST_FIXTURE_MAGIC_V1";
static const char *CROWN_ALGO_NAME = "RECAST_CROWN_ALGO";

uint32_t crown_checksum(const uint8_t *data, size_t len) {
    uint32_t acc = 0x5A3C9617u;
    for (size_t i = 0; i < len; ++i) {
        acc = ((acc << 5) | (acc >> 27)) ^ (uint32_t)data[i];
        acc ^= 0xA5u;
    }
    return acc;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--info") == 0) {
        printf("%s %s\n", FIXTURE_MAGIC, CROWN_ALGO_NAME);
        return 0;
    }
    const char *input = argc >= 2 ? argv[1] : FIXTURE_MAGIC;
    uint32_t sum = crown_checksum((const uint8_t *)input, strlen(input));
    printf("magic=%s algo=%s checksum=0x%08x\n", FIXTURE_MAGIC, CROWN_ALGO_NAME, sum);
    return 0;
}
