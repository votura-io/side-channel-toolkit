//! `ct-asmcheck`: checks the compiled functions of a file for conditional branches, memory
//! addresses and divisions that depend on secrets (`side_channel_toolkit::asmcheck`).

use std::process::ExitCode;

use side_channel_toolkit::asmcheck::{self, Function};

const USAGE: &str = "\
usage: ct-asmcheck FILE [--clean PREFIX]... [--leaky PREFIX]... [--states N]

Checks functions of FILE, an object file, an executable or a library with x86-64 or AArch64 code
in ELF, Mach-O or the PE and COFF of Windows, or 32-bit Arm (A32, Thumb) or RISC-V (RV32, RV64)
code in ELF, for conditional branches, memory addresses and divisions that depend on secrets.
Every function whose name starts with a --clean prefix must have no finding, and every function
whose name starts with a --leaky prefix must have one at least. A checked function reads its
secrets from memory through public pointers: the documentation of side_channel_toolkit::asmcheck
gives the rules. --states sets the most states that the analysis keeps apart at the head of a
block (4096), and 16 times that in a function: more for loops in loops, at the cost of memory.

Exit status: 0 if every function is as expected, 1 if not, 2 if FILE cannot be checked.";

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn print_findings(function: &Function) {
    for f in &function.findings {
        println!(
            "        {:#010x}  {:<44}  {}",
            f.address, f.instruction, f.kind
        );
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (mut file, mut clean, mut leaky) = (None, Vec::new(), Vec::new());
    let mut options = asmcheck::Options::default();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--clean" | "--leaky" => {
                let Some(prefix) = args.next() else {
                    return usage();
                };
                if arg == "--clean" {
                    clean.push(prefix);
                } else {
                    leaky.push(prefix);
                }
            }
            "--states" => {
                let Some(n) = args.next().and_then(|n| n.parse().ok()) else {
                    return usage();
                };
                options.states = n;
            }
            "-h" | "--help" => {
                println!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            _ if file.is_none() && !arg.starts_with('-') => file = Some(arg),
            _ => return usage(),
        }
    }
    let Some(file) = file else {
        return usage();
    };
    if clean.is_empty() && leaky.is_empty() {
        return usage();
    }
    let data = match std::fs::read(&file) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("ct-asmcheck: {file}: {e}");
            return ExitCode::from(2);
        }
    };
    let starts =
        |prefixes: &[String], name: &str| prefixes.iter().any(|p| name.starts_with(p.as_str()));
    let matches = |prefixes: &[String], f: &Function| {
        starts(prefixes, &f.name) || starts(prefixes, &f.demangled)
    };
    let select = |name: &str| starts(&clean, name) || starts(&leaky, name);
    let functions = match asmcheck::check_object_with(&data, select, &options) {
        Ok(functions) => functions,
        Err(e) => {
            eprintln!("ct-asmcheck: {file}: {e}");
            return ExitCode::from(2);
        }
    };

    let mut failed = 0;
    for prefix in clean.iter().chain(&leaky) {
        if !functions
            .iter()
            .any(|f| matches(std::slice::from_ref(prefix), f))
        {
            println!("FAIL  no function starts with {prefix}");
            failed += 1;
        }
    }
    let (mut clean_count, mut leaky_count) = (0, 0);
    for function in &functions {
        let n = function.findings.len();
        // A function that matches both kinds of prefix counts as leaky, the narrower intent.
        let name = &function.demangled;
        if matches(&leaky, function) {
            leaky_count += 1;
            if n == 0 {
                println!("FAIL  leaky  {name}: no finding");
                failed += 1;
            } else {
                println!(
                    "ok    leaky  {name}: {n} finding{}",
                    if n == 1 { "" } else { "s" }
                );
                print_findings(function);
            }
        } else {
            clean_count += 1;
            if n == 0 {
                println!("ok    clean  {name}");
            } else {
                println!(
                    "FAIL  clean  {name}: {n} finding{}",
                    if n == 1 { "" } else { "s" }
                );
                print_findings(function);
                failed += 1;
            }
        }
    }
    if failed == 0 {
        println!(
            "ct-asmcheck: {clean_count} clean and {leaky_count} leaky functions, all as expected"
        );
        ExitCode::SUCCESS
    } else {
        println!(
            "ct-asmcheck: {failed} failures among {clean_count} clean and {leaky_count} leaky functions"
        );
        ExitCode::from(1)
    }
}
