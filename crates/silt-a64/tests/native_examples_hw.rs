//! Hardware execution parity tests: lowers real examples and stdlib to AArch64 (`DarwinCAbi`),
//! runs them on physical ARM64 silicon via `c_abi/silt_runtime.c`, and asserts exact stdout and exit code parity
//! against both `ReferenceVm` and `OptimizedVm`.

#![cfg(target_arch = "aarch64")]

use silt_a64::{lower_executable, NativeTarget};
use silt_asm::{assemble_and_link_single, assemble_source};
use silt_obj::{link_objects, SiltExecutable, SiltObject};
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason};
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn compile_examples_files(rel_paths: &[&str]) -> SiltExecutable {
    let root = repo_root();
    if rel_paths.len() == 1 {
        let p = root.join(rel_paths[0]);
        let src = std::fs::read_to_string(&p).expect("read example");
        return assemble_and_link_single("hw_ex", rel_paths[0], &src, "_start")
            .unwrap_or_else(|e| panic!("assemble {}: {e}", rel_paths[0]));
    }
    let mut objs: Vec<SiltObject> = Vec::new();
    for rel in rel_paths {
        let p = root.join(rel);
        let src = std::fs::read_to_string(&p).expect("read module");
        let m = assemble_source(rel, rel, &src)
            .unwrap_or_else(|e| panic!("assemble {rel}: {e}"));
        objs.push(m.object);
    }
    link_objects(&objs, "_start").expect("link modules")
}

#[test]
fn hardware_arm64_matches_ref_and_opt_vm_across_examples_and_stdlib() {
    let root = repo_root();
    let runtime_c = root.join("c_abi/silt_runtime.c");
    let pid = std::process::id();
    let harness_bin = std::env::temp_dir().join(format!("silt_hw_ex_harness_{pid}"));

    let cc = Command::new("cc")
        .args(["-std=c17", "-O2", "-DSILT_C_ABI_MAIN", "-o"])
        .arg(&harness_bin)
        .arg(&runtime_c)
        .output()
        .expect("invoke cc");
    assert!(
        cc.status.success(),
        "C17 compile error: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let suites: &[(&str, &[&str])] = &[
        ("01_cross_byte_parser", &["examples/01_cross_byte_parser.silt"]),
        ("02_bitpack_image_codec", &["examples/02_bitpack_image_codec.silt"]),
        ("03_numeric_kernel", &["examples/03_numeric_kernel.silt"]),
        ("04_debugger_target", &["examples/04_debugger_target.silt"]),
        ("06_universal_bf_vm", &["examples/06_universal_bf_vm.silt"]),
        ("07_minsky_reduction", &["examples/07_minsky_reduction.silt"]),
        (
            "08_multi_module",
            &[
                "examples/08_multi_module_lib.silt",
                "examples/08_multi_module_main.silt",
            ],
        ),
        ("09_c_abi_interop", &["examples/09_c_abi_interop.silt"]),
        ("10_huffman_bitstream", &["examples/10_huffman_bitstream.silt"]),
        ("11_varint_leb128_codec", &["examples/11_varint_leb128_codec.silt"]),
        ("12_allocator_stress", &["examples/12_allocator_stress.silt"]),
        ("13_sha256_nist_verify", &["examples/13_sha256_nist_verify.silt"]),
        ("14_bitfield_btree_index", &["examples/14_bitfield_btree_index.silt"]),
        ("15_elf64_inspector", &["examples/15_elf64_inspector.silt"]),
        ("16_lz77_bit_compressor", &["examples/16_lz77_bit_compressor.silt"]),
        ("17_crc32_and_base64_bitstream", &["examples/17_crc32_and_base64_bitstream.silt"]),
        (
            "stdlib_full",
            &[
                "stdlib/alloc.silt",
                "stdlib/bitbuf.silt",
                "stdlib/bytebuf.silt",
                "stdlib/crypto_bit.silt",
                "stdlib/intops.silt",
                "stdlib/io.silt",
                "stdlib/map.silt",
                "stdlib/parse.silt",
                "stdlib/test_stdlib.silt",
                "stdlib/utf8.silt",
            ],
        ),
    ];

    for (name, paths) in suites {
        let exe = compile_examples_files(paths);
        let mut rvm = ReferenceVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 5_000_000).unwrap();
        let mut ovm = OptimizedVm::from_executable(&exe, HostPolicy::default(), vec![], vec![], 5_000_000).unwrap();
        let ro = rvm.run();
        let oo = ovm.run();
        assert_eq!(ro.stop, oo.stop, "{name}: ref vs opt stop mismatch");
        assert_eq!(ro.stdout, oo.stdout, "{name}: ref vs opt stdout mismatch");

        let lowered = lower_executable(&exe, NativeTarget::DarwinCAbi)
            .unwrap_or_else(|e| panic!("lower {name}: {e}"));
        let blob_path = std::env::temp_dir().join(format!("silt_hw_{name}_{pid}.blob"));
        let mut blob = Vec::new();
        blob.extend_from_slice(&(lowered.a64_code.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.rodata.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.data.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.bss_bytes as u32).to_le_bytes());
        blob.extend_from_slice(&lowered.a64_code);
        blob.extend_from_slice(&lowered.rodata);
        blob.extend_from_slice(&lowered.data);
        std::fs::write(&blob_path, &blob).unwrap();

        let out = Command::new(&harness_bin).arg(&blob_path).output().unwrap();
        let _ = std::fs::remove_file(&blob_path);
        assert!(
            out.status.success(),
            "{name}: hardware harness failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hw_stdout = String::from_utf8_lossy(&out.stdout);
        match ro.stop {
            StopReason::Halted(code) => {
                assert!(
                    hw_stdout.contains(&format!("OK:{code}\n")),
                    "{name}: expected OK:{code}, got:\n{hw_stdout}"
                );
                if !ro.stdout.is_empty() {
                    let expected_out = String::from_utf8_lossy(&ro.stdout);
                    assert!(
                        hw_stdout.contains(&format!("STDOUT:{expected_out}")),
                        "{name}: expected STDOUT:{expected_out}, got:\n{hw_stdout}"
                    );
                }
            }
            other => panic!("{name}: unexpected stop {other:?}"),
        }
    }

    let _ = std::fs::remove_file(&harness_bin);
    let _ = Path::new(".");
}
