//! Unified `silt` toolchain CLI: assemble, link, disasm, run, debug, native, verify, profile, size.

use silt_a64::{
    compile_to_elf64_exec, compile_to_elf64_reloc, lower_executable, verify_elf64_bytes,
    NativeTarget,
};
use silt_asm::{assemble_source, disassemble_bits, disassemble_executable, format_listing};
use silt_dbg::{explore_code_size, profile_executable, Debugger};
use silt_obj::{
    link_objects, sha256_hex, verify_executable_bytes, SiltExecutable, SiltObject,
};
use silt_verify::{
    run_differential_suite, run_fuzz_campaign, verify_evidence_bundle, DiffConfig, FuzzConfig,
};
use silt_vm::{HostPolicy, OptimizedVm, ReferenceVm, StopReason, DEFAULT_FUEL};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    match dispatch(sub, rest) {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("silt error: {e}");
            ExitCode::from(1)
        }
    }
}

fn print_usage() {
    println!(
        "silt 0.1.0 - Silt-1 bit-addressed systems language toolchain

Usage:
  silt assemble <inputs.silt...> -o <out> [--entry _start] [--obj] [--listing <file>]
  silt link <inputs.slto...> -o <out.sltx> [--entry _start]
  silt disasm <input.sltx> [--bits] [-o <out.silt>]
  silt run <input.sltx> [--engine ref|opt] [--fuel N] [--allow-fs <dir>] [-- <args...>]
  silt debug <input.sltx> [--script <cmds.txt>] [--fuel N] [-- <args...>]
  silt native <input.sltx> -o <out.elf> [--reloc] [--darwin-blob]
  silt verify <input.sltx|input.elf>
  silt diff [--instructions N] [--programs N] [--native N] [--seed S]
  silt fuzz [--iterations N] [--seed S] [--out <dir>]
  silt verify-bundle <evidence_dir>
  silt profile <input.sltx> [-- <args...>]
  silt size <input.sltx>
  silt doctor"
    );
}

fn dispatch(sub: &str, args: &[String]) -> Result<i64, String> {
    match sub {
        "assemble" => cmd_assemble(args),
        "link" => cmd_link(args),
        "disasm" => cmd_disasm(args),
        "run" => cmd_run(args),
        "debug" => cmd_debug(args),
        "native" => cmd_native(args),
        "verify" => cmd_verify(args),
        "diff" => cmd_diff(args),
        "fuzz" => cmd_fuzz(args),
        "verify-bundle" => cmd_verify_bundle(args),
        "profile" => cmd_profile(args),
        "size" => cmd_size(args),
        "doctor" => cmd_doctor(),
        other => Err(format!("unknown subcommand `{other}`")),
    }
}

fn cmd_assemble(args: &[String]) -> Result<i64, String> {
    let mut inputs = Vec::new();
    let mut output: Option<String> = None;
    let mut entry = String::from("_start");
    let mut obj_only = false;
    let mut listing_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" => {
                i += 1;
                output = Some(args.get(i).ok_or("missing path after -o")?.clone());
            }
            "--entry" => {
                i += 1;
                entry = args.get(i).ok_or("missing symbol after --entry")?.clone();
            }
            "--obj" => obj_only = true,
            "--listing" => {
                i += 1;
                listing_path = Some(args.get(i).ok_or("missing path after --listing")?.clone());
            }
            p => inputs.push(p.to_string()),
        }
        i += 1;
    }

    if inputs.is_empty() {
        return Err("assemble requires at least one .silt input".into());
    }
    let out_path = output.ok_or("assemble requires -o <output>")?;

    let mut objs = Vec::with_capacity(inputs.len());
    let mut all_listing = String::new();
    for path in &inputs {
        let src = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let asm = assemble_source(path, path, &src).map_err(|e| e.to_string())?;
        if listing_path.is_some() {
            all_listing.push_str(&format!("; Module {path}\n"));
            all_listing.push_str(&format_listing(&asm.listing));
        }
        objs.push(asm.object);
    }

    if let Some(lp) = listing_path {
        std::fs::write(&lp, all_listing).map_err(|e| format!("write listing {lp}: {e}"))?;
    }

    if obj_only {
        if objs.len() != 1 {
            return Err("--obj supports a single input module".into());
        }
        let bytes = objs[0].to_bytes();
        std::fs::write(&out_path, &bytes).map_err(|e| format!("write {out_path}: {e}"))?;
        return Ok(0);
    }

    let exe = link_objects(&objs, &entry).map_err(|e| e.to_string())?;
    let bytes = exe.to_bytes();
    std::fs::write(&out_path, &bytes).map_err(|e| format!("write {out_path}: {e}"))?;
    Ok(0)
}

fn cmd_link(args: &[String]) -> Result<i64, String> {
    let mut inputs = Vec::new();
    let mut output: Option<String> = None;
    let mut entry = String::from("_start");

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" => {
                i += 1;
                output = Some(args.get(i).ok_or("missing path after -o")?.clone());
            }
            "--entry" => {
                i += 1;
                entry = args.get(i).ok_or("missing symbol after --entry")?.clone();
            }
            p => inputs.push(p.to_string()),
        }
        i += 1;
    }

    let out_path = output.ok_or("link requires -o <output>")?;
    let mut objs = Vec::with_capacity(inputs.len());
    for path in &inputs {
        let raw = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        objs.push(SiltObject::from_bytes(&raw).map_err(|e| format!("{path}: {e}"))?);
    }
    let exe = link_objects(&objs, &entry).map_err(|e| e.to_string())?;
    std::fs::write(&out_path, exe.to_bytes()).map_err(|e| format!("write {out_path}: {e}"))?;
    Ok(0)
}

fn cmd_disasm(args: &[String]) -> Result<i64, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut bits = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bits" => bits = true,
            "-o" => {
                i += 1;
                output = Some(args.get(i).ok_or("missing path after -o")?.clone());
            }
            p => input = Some(p.to_string()),
        }
        i += 1;
    }

    let in_path = input.ok_or("disasm requires <input.sltx>")?;
    let raw = std::fs::read(&in_path).map_err(|e| format!("read {in_path}: {e}"))?;
    let exe = SiltExecutable::from_bytes(&raw).map_err(|e| e.to_string())?;
    let text = if bits {
        disassemble_bits(&exe.text, 0).map_err(|e| e.to_string())?
    } else {
        disassemble_executable(&exe).map_err(|e| e.to_string())?
    };

    if let Some(op) = output {
        std::fs::write(&op, text).map_err(|e| format!("write {op}: {e}"))?;
    } else {
        print!("{text}");
    }
    Ok(0)
}

fn load_or_assemble(path: &str) -> Result<SiltExecutable, String> {
    if path.ends_with(".silt") {
        let src = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let asm = assemble_source(path, path, &src).map_err(|e| e.to_string())?;
        link_objects(&[asm.object], "_start").map_err(|e| e.to_string())
    } else {
        let raw = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
        let (exe, _) = verify_executable_bytes(&raw).map_err(|e| e.to_string())?;
        Ok(exe)
    }
}

fn cmd_run(args: &[String]) -> Result<i64, String> {
    let mut input: Option<String> = None;
    let mut engine = String::from("opt");
    let mut fuel = DEFAULT_FUEL;
    let mut allow_fs: Option<PathBuf> = None;
    let mut prog_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--engine" => {
                i += 1;
                engine = args.get(i).ok_or("missing engine")?.clone();
            }
            "--fuel" => {
                i += 1;
                fuel = args
                    .get(i)
                    .ok_or("missing fuel")?
                    .parse()
                    .map_err(|_| "invalid fuel value")?;
            }
            "--allow-fs" => {
                i += 1;
                allow_fs = Some(PathBuf::from(args.get(i).ok_or("missing dir after --allow-fs")?));
            }
            "--" => {
                prog_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            p if input.is_none() => input = Some(p.to_string()),
            other => prog_args.push(other.to_string()),
        }
        i += 1;
    }

    let in_path = input.ok_or("run requires <input.sltx|.silt>")?;
    let exe = load_or_assemble(&in_path)?;

    let mut full_args = vec![in_path];
    full_args.extend(prog_args);

    let policy = HostPolicy {
        allow_fs: allow_fs.is_some(),
        allowed_dir: allow_fs,
        deterministic_clock: true,
        max_output_bytes: 64 * 1024 * 1024,
    };

    let mut stdin_buf = Vec::new();
    if !atty_stdin() {
        let _ = io::stdin().read_to_end(&mut stdin_buf);
    }

    let outcome = match engine.as_str() {
        "ref" => {
            let mut vm = ReferenceVm::from_executable(&exe, policy, full_args, stdin_buf, fuel)
                .map_err(|e| e.to_string())?;
            vm.run()
        }
        "opt" => {
            let mut vm = OptimizedVm::from_executable(&exe, policy, full_args, stdin_buf, fuel)
                .map_err(|e| e.to_string())?;
            vm.run()
        }
        other => return Err(format!("unknown engine `{other}` (expected ref or opt)")),
    };

    let _ = io::stdout().write_all(&outcome.stdout);
    let _ = io::stderr().write_all(&outcome.stderr);

    match outcome.stop {
        StopReason::Halted(code) => Ok(code),
        StopReason::Trap(trap) => Err(format!("VM trapped at PC=0x{:x} after {} steps: {trap}", outcome.final_pc, outcome.steps)),
        other => Err(format!("unexpected stop: {other:?}")),
    }
}

fn atty_stdin() -> bool {
    #[cfg(unix)]
    {
        extern "C" {
            fn isatty(fd: i32) -> i32;
        }
        unsafe { isatty(0) != 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn cmd_debug(args: &[String]) -> Result<i64, String> {
    let mut input: Option<String> = None;
    let mut script: Option<String> = None;
    let mut fuel = DEFAULT_FUEL;
    let mut allow_fs: Option<PathBuf> = None;
    let mut prog_args = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--script" => {
                i += 1;
                script = Some(args.get(i).ok_or("missing path after --script")?.clone());
            }
            "--fuel" => {
                i += 1;
                fuel = args.get(i).ok_or("missing fuel")?.parse().map_err(|_| "invalid fuel")?;
            }
            "--allow-fs" => {
                i += 1;
                allow_fs = Some(PathBuf::from(args.get(i).ok_or("missing dir after --allow-fs")?));
            }
            "--" => {
                prog_args.extend(args[i + 1..].iter().cloned());
                break;
            }
            p if input.is_none() => input = Some(p.to_string()),
            other => prog_args.push(other.to_string()),
        }
        i += 1;
    }

    let in_path = input.ok_or("debug requires <input.sltx|.silt>")?;
    let exe = load_or_assemble(&in_path)?;
    let mut full_args = vec![in_path];
    full_args.extend(prog_args);
    let policy = HostPolicy {
        allow_fs: allow_fs.is_some(),
        allowed_dir: allow_fs,
        deterministic_clock: true,
        max_output_bytes: 64 * 1024 * 1024,
    };
    let mut dbg = Debugger::new(exe, policy, full_args, vec![], fuel)?;

    if let Some(sp) = script {
        let s = std::fs::read_to_string(&sp).map_err(|e| format!("read {sp}: {e}"))?;
        let cmds: Vec<&str> = s.lines().collect();
        print!("{}", dbg.run_script(&cmds));
    } else {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut r = stdin.lock();
        let mut w = stdout.lock();
        dbg.run_repl(&mut r, &mut w);
    }
    Ok(0)
}

fn cmd_native(args: &[String]) -> Result<i64, String> {
    let mut input: Option<String> = None;
    let mut output: Option<String> = None;
    let mut reloc = false;
    let mut darwin_blob = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-o" => {
                i += 1;
                output = Some(args.get(i).ok_or("missing path after -o")?.clone());
            }
            "--reloc" => reloc = true,
            "--darwin-blob" => darwin_blob = true,
            p => input = Some(p.to_string()),
        }
        i += 1;
    }
    if reloc && darwin_blob {
        return Err("--reloc and --darwin-blob are mutually exclusive".into());
    }
    let in_path = input.ok_or("native requires <input.sltx|.silt>")?;
    let out_path = output.ok_or("native requires -o <output>")?;
    let exe = load_or_assemble(&in_path)?;

    if darwin_blob {
        let lowered = lower_executable(&exe, NativeTarget::DarwinCAbi)?;
        let mut blob = Vec::new();
        blob.extend_from_slice(&(lowered.a64_code.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.rodata.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.data.len() as u32).to_le_bytes());
        blob.extend_from_slice(&(lowered.bss_bytes as u32).to_le_bytes());
        blob.extend_from_slice(&lowered.a64_code);
        blob.extend_from_slice(&lowered.rodata);
        blob.extend_from_slice(&lowered.data);
        std::fs::write(&out_path, &blob).map_err(|e| format!("write {out_path}: {e}"))?;
        return Ok(0);
    }

    let elf = if reloc {
        compile_to_elf64_reloc(&exe)?
    } else {
        compile_to_elf64_exec(&exe)?
    };
    verify_elf64_bytes(&elf)?;
    std::fs::write(&out_path, &elf).map_err(|e| format!("write {out_path}: {e}"))?;
    #[cfg(unix)]
    if !reloc {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&out_path, std::fs::Permissions::from_mode(0o755));
    }
    Ok(0)
}

fn cmd_verify(args: &[String]) -> Result<i64, String> {
    let path = args.first().ok_or("verify requires <input.sltx|input.elf>")?;
    let raw = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if raw.starts_with(b"\x7fELF") {
        verify_elf64_bytes(&raw)?;
        println!("ELF64 OK: {} ({} bytes, sha256={})", path, raw.len(), sha256_hex(&raw));
        return Ok(0);
    }
    let (exe, rep) = verify_executable_bytes(&raw).map_err(|e| e.to_string())?;
    println!(
        "SLTX OK: {} (insns={}, code={}B, rodata={}B, data={}B, bss={}B, sha256={})",
        path,
        rep.instruction_count,
        rep.code_bytes,
        rep.rodata_bytes,
        rep.data_bytes,
        rep.bss_bytes,
        sha256_hex(&exe.to_bytes())
    );
    Ok(0)
}

fn cmd_profile(args: &[String]) -> Result<i64, String> {
    let path = args.first().ok_or("profile requires <input.sltx|.silt>")?;
    let exe = load_or_assemble(path)?;
    let p_args: Vec<String> = args.iter().cloned().collect();
    let rep = profile_executable(&exe, p_args)?;
    println!("Stop: {:?}, Total steps: {}", rep.stop, rep.total_steps);
    println!("Instruction families:");
    for (fam, cnt) in &rep.family_counts {
        println!("  {fam:<12} {cnt}");
    }
    println!("Hot PCs:");
    for (pc, cnt, mnem) in &rep.hot_pcs {
        println!("  0x{pc:06x}  {cnt:>8}x  {mnem}");
    }
    Ok(0)
}

fn cmd_size(args: &[String]) -> Result<i64, String> {
    let path = args.first().ok_or("size requires <input.sltx|.silt>")?;
    let exe = load_or_assemble(path)?;
    let sb = explore_code_size(&exe)?;
    println!(
        "Code size breakdown for {path}:
  Total instructions : {} (W16={}, W32={}, W48={}, W64={})
  Silt .text bytes   : {} B
  Fixed-32b baseline : {} B
  Mixed-width saving : {} B ({:.1}%)
  .rodata / .data    : {} B / {} B",
        sb.total_instructions,
        sb.w16_count,
        sb.w32_count,
        sb.w48_count,
        sb.w64_count,
        sb.silt_text_bytes,
        sb.fixed32_baseline_bytes,
        sb.savings_bytes,
        sb.savings_pct,
        sb.rodata_bytes,
        sb.data_bytes
    );
    Ok(0)
}

fn cmd_doctor() -> Result<i64, String> {
    println!("silt-cli 0.1.0");
    println!("host: {} / {}", std::env::consts::OS, std::env::consts::ARCH);
    println!("silt_isa: {} v{}.{}", silt_isa::ISA_NAME, silt_isa::ISA_VERSION_MAJOR, silt_isa::ISA_VERSION_MINOR);
    Ok(0)
}

fn cmd_diff(args: &[String]) -> Result<i64, String> {
    let mut cfg = DiffConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--instructions" => {
                i += 1;
                cfg.instructions = args.get(i).ok_or("missing count after --instructions")?.parse().map_err(|_| "invalid count")?;
            }
            "--programs" => {
                i += 1;
                cfg.programs = args.get(i).ok_or("missing count after --programs")?.parse().map_err(|_| "invalid count")?;
            }
            "--native" => {
                i += 1;
                cfg.native_checks = args.get(i).ok_or("missing count after --native")?.parse().map_err(|_| "invalid count")?;
            }
            "--seed" => {
                i += 1;
                cfg.seed = args.get(i).ok_or("missing seed")?.parse().map_err(|_| "invalid seed")?;
            }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }
    let rep = run_differential_suite(&cfg);
    println!(
        "DIFF REPORT: insns={} progs={} native={} (available={}) mismatches={}",
        rep.instructions_checked,
        rep.programs_checked,
        rep.native_programs_checked,
        rep.native_available,
        rep.mismatches.len()
    );
    if !rep.mismatches.is_empty() {
        for m in &rep.mismatches {
            eprintln!("  MISMATCH: {m}");
        }
        return Ok(1);
    }
    Ok(0)
}

fn cmd_fuzz(args: &[String]) -> Result<i64, String> {
    let mut cfg = FuzzConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--iterations" => {
                i += 1;
                cfg.iterations = args.get(i).ok_or("missing count")?.parse().map_err(|_| "invalid count")?;
            }
            "--seed" => {
                i += 1;
                cfg.seed = args.get(i).ok_or("missing seed")?.parse().map_err(|_| "invalid seed")?;
            }
            "--out" => {
                i += 1;
                cfg.artifact_dir = PathBuf::from(args.get(i).ok_or("missing dir after --out")?);
            }
            other => return Err(format!("unknown flag `{other}`")),
        }
        i += 1;
    }
    let rep = run_fuzz_campaign(&cfg)?;
    println!(
        "FUZZ REPORT: iterations={} opcodes_discovered={} asm_valid={} container_rejects={} retained_seeds={} panics={} failures={}",
        rep.iterations,
        rep.decode_corpus_hits,
        rep.asm_valid_programs,
        rep.container_rejections,
        rep.retained_seeds,
        rep.panic_count,
        rep.failures.len()
    );
    if rep.panic_count > 0 || !rep.failures.is_empty() {
        for f in &rep.failures {
            eprintln!("  FAIL: {f}");
        }
        return Ok(1);
    }
    Ok(0)
}

fn cmd_verify_bundle(args: &[String]) -> Result<i64, String> {
    let ev_dir = args.first().ok_or("verify-bundle requires <evidence_dir>")?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let rep = verify_evidence_bundle(std::path::Path::new(ev_dir), &exe)?;
    println!(
        "VERIFY-BUNDLE: dir={} required_files={} manifest_entries={} neg_controls={}",
        rep.evidence_dir,
        rep.required_files_present,
        rep.manifest_entries_checked,
        rep.negative_controls.len()
    );
    for nr in &rep.negative_controls {
        println!(
            "  [{}] {}: {}",
            if nr.passed { "PASS" } else { "FAIL" },
            nr.name,
            nr.detail
        );
    }
    if !rep.all_passed {
        for e in &rep.errors {
            eprintln!("  ERROR: {e}");
        }
        return Ok(1);
    }
    println!("VERIFY-BUNDLE PASSED");
    Ok(0)
}
