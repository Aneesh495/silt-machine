/* Auditable C17 bootstrap checker for .sltx executables (stage provenance verification). */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t read_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint16_t read_u16(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t crc32_ieee(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = -(crc & 1u);
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <program.sltx>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 3;
    }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 20) {
        fclose(f);
        fprintf(stderr, "truncated sltx (<20 bytes)\n");
        return 4;
    }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return 5;
    }
    fclose(f);

    if (memcmp(buf, "SLTX", 4) != 0) {
        free(buf);
        fprintf(stderr, "bad magic\n");
        return 6;
    }
    uint16_t fmt_maj = read_u16(buf + 4);
    uint16_t fmt_min = read_u16(buf + 6);
    uint16_t isa_maj = read_u16(buf + 8);
    uint16_t isa_min = read_u16(buf + 10);
    uint32_t expected_crc = read_u32(buf + 12);
    uint32_t payload_len = read_u32(buf + 16);
    if ((long)(20 + payload_len) != sz) {
        free(buf);
        fprintf(stderr, "payload length mismatch\n");
        return 7;
    }
    uint32_t actual_crc = crc32_ieee(buf + 20, payload_len);
    if (actual_crc != expected_crc) {
        free(buf);
        fprintf(stderr, "CRC32 mismatch: expected 0x%08x, got 0x%08x\n", expected_crc, actual_crc);
        return 8;
    }
    uint32_t features = read_u32(buf + 20);
    uint32_t text_len = read_u32(buf + 32);
    printf("SLTX OK: fmt=%u.%u isa=%u.%u features=0x%x text_bytes=%u crc=0x%08x\n",
           fmt_maj, fmt_min, isa_maj, isa_min, features, text_len, actual_crc);
    free(buf);
    return 0;
}
