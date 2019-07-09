#include "silt_runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/*
 * Native ARM64 in-process execution benchmark runner for C17 ABI blobs.
 * Avoids OS fork/exec overhead when measuring lowered machine code execution latency.
 */
static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <blob.bin> [iters]\n", argv[0]);
        return 2;
    }
    int iters = (argc >= 3) ? atoi(argv[2]) : 200;
    if (iters < 1) iters = 1;

    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 3;
    }
    uint32_t hdr[4];
    if (fread(hdr, sizeof(uint32_t), 4, f) != 4) {
        fclose(f);
        return 4;
    }
    uint8_t *code = (uint8_t *)malloc(hdr[0] + 1);
    uint8_t *ro = (uint8_t *)malloc(hdr[1] + 1);
    uint8_t *da = (uint8_t *)malloc(hdr[2] + 1);
    if (hdr[0] && fread(code, 1, hdr[0], f) != hdr[0]) { fclose(f); return 5; }
    if (hdr[1] && fread(ro, 1, hdr[1], f) != hdr[1]) { fclose(f); return 5; }
    if (hdr[2] && fread(da, 1, hdr[2], f) != hdr[2]) { fclose(f); return 5; }
    fclose(f);

    int64_t res = 0;
    int trapped = 0;
    uint64_t tcode = 0;
    uint8_t out_buf[4096];
    size_t out_len = sizeof(out_buf);

    /* Warmup execution */
    if (silt_exec_a64_blob(code, hdr[0], ro, hdr[1], da, hdr[2], hdr[3],
                           &res, &trapped, &tcode, out_buf, &out_len) != 0) {
        free(code); free(ro); free(da);
        return 10;
    }

    double t0 = now_ms();
    for (int i = 0; i < iters; i++) {
        out_len = sizeof(out_buf);
        if (silt_exec_a64_blob(code, hdr[0], ro, hdr[1], da, hdr[2], hdr[3],
                               &res, &trapped, &tcode, out_buf, &out_len) != 0) {
            free(code); free(ro); free(da);
            return 11;
        }
    }
    double elapsed_ms = now_ms() - t0;

    printf("{\"iters\":%d,\"total_ms\":%.3f,\"per_run_us\":%.2f,\"rc\":%lld,\"trapped\":%d}\n",
           iters, elapsed_ms, (elapsed_ms * 1000.0) / (double)iters, (long long)res, trapped);

    free(code);
    free(ro);
    free(da);
    return 0;
}
