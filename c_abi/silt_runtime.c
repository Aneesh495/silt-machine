#include "silt_runtime.h"

#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__APPLE__) && defined(__aarch64__)
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#endif

#if defined(__aarch64__) || defined(__arm64__)
static jmp_buf g_trap_jmp;
static volatile uint64_t g_trap_code = 0;
static uint8_t *g_stdout_buf = NULL;
static size_t *g_stdout_len = NULL;
static size_t g_stdout_cap = 0;

static void silt_c_trap_handler(uint64_t code) {
    g_trap_code = code;
    longjmp(g_trap_jmp, 1);
}
#endif

const uint8_t *silt_cap_read_ptr(uint64_t tagged_cap, uint64_t needed_bytes) {
    if ((tagged_cap & SILT_CAP_TAG_MASK) != SILT_CAP_TAG_VAL) {
        return NULL;
    }
    const SiltCapDesc *desc = (const SiltCapDesc *)(uintptr_t)(tagged_cap & SILT_CAP_PTR_MASK);
    const uint32_t *live_gen = (const uint32_t *)(uintptr_t)desc->region_hdr_ptr;
    if (!live_gen || *live_gen != desc->expected_gen) {
        return NULL;
    }
    if ((desc->perms & 1u) == 0) {
        return NULL;
    }
    uint64_t needed_bits = needed_bytes * 8ULL;
    if (desc->bit_offset < desc->base_bit) {
        return NULL;
    }
    if (desc->bit_offset + needed_bits > desc->base_bit + desc->len_bits) {
        return NULL;
    }
    return (const uint8_t *)(uintptr_t)(desc->host_base + (desc->bit_offset >> 3));
}

uint8_t *silt_cap_write_ptr(uint64_t tagged_cap, uint64_t needed_bytes) {
    if ((tagged_cap & SILT_CAP_TAG_MASK) != SILT_CAP_TAG_VAL) {
        return NULL;
    }
    const SiltCapDesc *desc = (const SiltCapDesc *)(uintptr_t)(tagged_cap & SILT_CAP_PTR_MASK);
    const uint32_t *live_gen = (const uint32_t *)(uintptr_t)desc->region_hdr_ptr;
    if (!live_gen || *live_gen != desc->expected_gen) {
        return NULL;
    }
    if ((desc->perms & 2u) == 0) {
        return NULL;
    }
    uint64_t needed_bits = needed_bytes * 8ULL;
    if (desc->bit_offset < desc->base_bit) {
        return NULL;
    }
    if (desc->bit_offset + needed_bits > desc->base_bit + desc->len_bits) {
        return NULL;
    }
    return (uint8_t *)(uintptr_t)(desc->host_base + (desc->bit_offset >> 3));
}

uint64_t silt_make_cap(SiltNativeCtx *ctx, void *host_buf, uint64_t bit_offset, uint64_t len_bits, uint32_t perms) {
    if (!ctx || ctx->cap_cur + sizeof(SiltCapDesc) > ctx->cap_end) {
        return 0;
    }
    SiltCapDesc *desc = (SiltCapDesc *)(uintptr_t)ctx->cap_cur;
    ctx->cap_cur += sizeof(SiltCapDesc);
    desc->host_base = (uint64_t)(uintptr_t)host_buf;
    desc->bit_offset = bit_offset;
    desc->base_bit = 0;
    desc->len_bits = len_bits;
    desc->perms = perms;
    desc->expected_gen = 1;
    desc->region_hdr_ptr = (uint64_t)(uintptr_t)&ctx->static_hdr_gen;
    return SILT_CAP_TAG_VAL | ((uint64_t)(uintptr_t)desc & SILT_CAP_PTR_MASK);
}

#if defined(__aarch64__) || defined(__arm64__)
static uint64_t silt_c_hostcall_handler(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t id) {
    if (id == 0) {
        g_trap_code = 0;
        longjmp(g_trap_jmp, 2);
    }
    if (id == 1) {
        int fd = (int)(int64_t)a0;
        uint64_t len = a2;
        const uint8_t *ptr = silt_cap_read_ptr(a1, len);
        if (!ptr) {
            silt_c_trap_handler(12);
        }
        if (fd == 1 && g_stdout_buf && g_stdout_len) {
            size_t avail = g_stdout_cap - *g_stdout_len;
            size_t copy = len < avail ? (size_t)len : avail;
            memcpy(g_stdout_buf + *g_stdout_len, ptr, copy);
            *g_stdout_len += copy;
            return (uint64_t)copy;
        }
        ssize_t w = write(fd, ptr, (size_t)len);
        return w < 0 ? 0 : (uint64_t)w;
    }
    if (id == 6) {
        return 0;
    }
    if (id == 8) {
        return a0;
    }
    silt_c_trap_handler(14);
    return 0;
}
#endif

int silt_exec_a64_blob_ext(
    const uint8_t *code, size_t code_len,
    const uint8_t *rodata, size_t rodata_len,
    const uint8_t *data, size_t data_len,
    size_t bss_len,
    uint64_t argc,
    const uint64_t *argv_vals,
    silt_c_ext_fn ext_cb,
    int64_t *out_result,
    int *out_trapped,
    uint64_t *out_trap_code,
    uint8_t *out_stdout,
    size_t *inout_stdout_len
) {
#if !defined(__aarch64__) && !defined(__arm64__)
    (void)code; (void)code_len; (void)rodata; (void)rodata_len;
    (void)data; (void)data_len; (void)bss_len;
    (void)argc; (void)argv_vals; (void)ext_cb;
    (void)out_result; (void)out_trapped; (void)out_trap_code;
    (void)out_stdout; (void)inout_stdout_len;
    return -1;
#else
    int mmap_flags = MAP_ANON | MAP_PRIVATE;
#if defined(__APPLE__)
    mmap_flags |= MAP_JIT;
#endif
    volatile size_t alloc_code = (code_len + 4095) & ~(size_t)4095;
    if (alloc_code == 0) alloc_code = 4096;
    void * volatile exec_mem = mmap(NULL, alloc_code, PROT_READ | PROT_WRITE | PROT_EXEC, mmap_flags, -1, 0);
    if (exec_mem == MAP_FAILED) {
        return -2;
    }
#if defined(__APPLE__)
    pthread_jit_write_protect_np(0);
#endif
    memcpy(exec_mem, code, code_len);
#if defined(__APPLE__)
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(exec_mem, code_len);
#else
    __builtin___clear_cache((char *)exec_mem, (char *)exec_mem + code_len);
#endif

    size_t ro_alloc = rodata_len + 16;
    uint8_t * volatile ro_buf = (uint8_t *)calloc(1, ro_alloc);
    if (rodata_len > 0 && rodata) memcpy(ro_buf, rodata, rodata_len);

    size_t rw_alloc = data_len + bss_len + 16;
    uint8_t * volatile rw_buf = (uint8_t *)calloc(1, rw_alloc);
    if (data_len > 0 && data) memcpy(rw_buf, data, data_len);

    size_t cap_pool_sz = 1024 * 1024;
    size_t heap_meta_sz = 128 * 1024;
    size_t heap_arena_sz = 4 * 1024 * 1024;
    uint8_t * volatile cap_pool = (uint8_t *)calloc(1, cap_pool_sz);
    uint8_t * volatile heap_meta = (uint8_t *)calloc(1, heap_meta_sz);
    uint8_t * volatile heap_arena = (uint8_t *)calloc(1, heap_arena_sz);

    SiltNativeCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cap_cur = (uint64_t)(uintptr_t)cap_pool;
    ctx.cap_end = ctx.cap_cur + cap_pool_sz;
    ctx.heap_cur = (uint64_t)(uintptr_t)heap_arena;
    ctx.heap_end = ctx.heap_cur + heap_arena_sz;
    ctx.heap_meta_cur = (uint64_t)(uintptr_t)heap_meta;
    ctx.argc = argc;
    ctx.argv = (uint64_t)(uintptr_t)argv_vals;
    ctx.rodata_ptr = (uint64_t)(uintptr_t)ro_buf;
    ctx.rodata_len_bits = (uint64_t)rodata_len * 8ULL;
    ctx.data_ptr = (uint64_t)(uintptr_t)rw_buf;
    ctx.data_len_bits = (uint64_t)(data_len + bss_len) * 8ULL;
    ctx.text_ptr = (uint64_t)(uintptr_t)exec_mem;
    ctx.text_len_bits = (uint64_t)code_len * 8ULL;
    ctx.host_cb = (uint64_t)(uintptr_t)&silt_c_hostcall_handler;
    ctx.trap_cb = (uint64_t)(uintptr_t)&silt_c_trap_handler;
    ctx.static_hdr_gen = 1;
    ctx.c_ext_cb = (uint64_t)(uintptr_t)ext_cb;

    g_stdout_buf = out_stdout;
    g_stdout_len = inout_stdout_len;
    g_stdout_cap = inout_stdout_len ? *inout_stdout_len : 0;
    if (inout_stdout_len) *inout_stdout_len = 0;

    *out_trapped = 0;
    *out_trap_code = 0;
    int j = setjmp(g_trap_jmp);
    if (j == 0) {
        silt_entry_fn fn = (silt_entry_fn)(uintptr_t)exec_mem;
        *out_result = fn(&ctx);
    } else if (j == 1) {
        *out_trapped = 1;
        *out_trap_code = g_trap_code;
        *out_result = 0;
    } else {
        *out_trapped = 0;
        *out_result = 0;
    }

    g_stdout_buf = NULL;
    g_stdout_len = NULL;
    free((void *)(uintptr_t)cap_pool);
    free((void *)(uintptr_t)heap_meta);
    free((void *)(uintptr_t)heap_arena);
    free((void *)(uintptr_t)rw_buf);
    free((void *)(uintptr_t)ro_buf);
    munmap((void *)(uintptr_t)exec_mem, alloc_code);
    return 0;
#endif
}

int silt_exec_a64_blob(
    const uint8_t *code, size_t code_len,
    const uint8_t *rodata, size_t rodata_len,
    const uint8_t *data, size_t data_len,
    size_t bss_len,
    int64_t *out_result,
    int *out_trapped,
    uint64_t *out_trap_code,
    uint8_t *out_stdout,
    size_t *inout_stdout_len
) {
    return silt_exec_a64_blob_ext(
        code, code_len, rodata, rodata_len, data, data_len, bss_len,
        0, NULL, NULL, out_result, out_trapped, out_trap_code, out_stdout, inout_stdout_len
    );
}

#ifdef SILT_C_ABI_MAIN
/* Standalone C17 AAPCS64 interoperability harness reading raw binary sections from a file */
int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: %s <blob.bin>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 3;
    uint32_t hdr[4];
    if (fread(hdr, sizeof(uint32_t), 4, f) != 4) { fclose(f); return 4; }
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
    uint8_t stdout_buf[65536];
    size_t stdout_len = sizeof(stdout_buf);

    int rc = silt_exec_a64_blob(
        code, hdr[0], ro, hdr[1], da, hdr[2], hdr[3],
        &res, &trapped, &tcode, stdout_buf, &stdout_len
    );
    free(code); free(ro); free(da);
    if (rc != 0) return 10;
    if (trapped) {
        printf("TRAP:%llu\n", (unsigned long long)tcode);
        return 0;
    }
    printf("OK:%lld\n", (long long)res);
    if (stdout_len > 0) {
        printf("STDOUT:");
        fwrite(stdout_buf, 1, stdout_len, stdout);
        printf("\n");
    }
    return 0;
}
#endif
