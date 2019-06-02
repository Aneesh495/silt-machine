#ifndef SILT_RUNTIME_H
#define SILT_RUNTIME_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SILT_CAP_TAG_MASK 0xFF00000000000000ULL
#define SILT_CAP_TAG_VAL  0x5A00000000000000ULL
#define SILT_CAP_PTR_MASK 0x00FFFFFFFFFFFFFFULL

typedef struct SiltCapDesc {
    uint64_t host_base;
    uint64_t bit_offset;
    uint64_t base_bit;
    uint64_t len_bits;
    uint32_t perms;
    uint32_t expected_gen;
    uint64_t region_hdr_ptr;
} SiltCapDesc;

typedef struct SiltNativeCtx {
    uint64_t spill_r25;
    uint64_t spill_r26;
    uint64_t spill_r27;
    uint64_t cap_cur;
    uint64_t cap_end;
    uint64_t heap_cur;
    uint64_t heap_end;
    uint64_t argc;
    uint64_t argv;
    uint64_t rodata_ptr;
    uint64_t rodata_len_bits;
    uint64_t data_ptr;
    uint64_t data_len_bits;
    uint64_t text_ptr;
    uint64_t text_len_bits;
    uint64_t host_cb;
    uint64_t trap_cb;
    uint32_t static_hdr_gen;
    uint32_t static_hdr_pad;
    uint64_t heap_meta_cur;
    uint64_t entry_sp;
    uint64_t frame_hdr;
    uint64_t c_ext_cb;
    uint64_t spill_r8;
} SiltNativeCtx;

typedef int64_t (*silt_entry_fn)(SiltNativeCtx *ctx);
typedef uint64_t (*silt_c_ext_fn)(uint64_t a0, uint64_t a1, uint64_t a2, uint64_t ctx_ptr);

/* Unpacks a Silt capability handle and returns host byte pointer if valid and readable. */
const uint8_t *silt_cap_read_ptr(uint64_t tagged_cap, uint64_t needed_bytes);

/* Unpacks a Silt capability handle and returns mutable host pointer if valid and writable. */
uint8_t *silt_cap_write_ptr(uint64_t tagged_cap, uint64_t needed_bytes);

/* Constructs a tagged 0x5A capability descriptor over a C host buffer inside ctx->cap_cur..cap_end. */
uint64_t silt_make_cap(SiltNativeCtx *ctx, void *host_buf, uint64_t bit_offset, uint64_t len_bits, uint32_t perms);

/* Registers an external C17 callback invocable from Silt and executes the JITted blob. */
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
);

/* Runs a raw lowered A64 binary blob via AAPCS64 C ABI on AArch64 hosts. */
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
);

#ifdef __cplusplus
}
#endif

#endif
