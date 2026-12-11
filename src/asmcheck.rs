//! A static check of compiled code: the conditional branches, memory addresses and divisions that
//! depend on secrets, in the machine code of chosen functions (feature `asmcheck`).
//!
//! Memcheck checks the paths that a run takes. This checker reads every path of the code that a
//! release build contains, and finds what the compiler made of code with or without the primitives
//! of [`ct`](crate::ct): a branch on a secret, a load or store at an address that depends on one, as
//! when LLVM turns a mask selection into a conditional move between two addresses and a load from
//! the one selected, or a division of secrets, whose time depends on its operands on most
//! processors.
//!
//! # What counts as secret
//!
//! The checker follows secrets through the registers, the flags and the stack of a function, on
//! every path, to a fixed point. A checked function takes public pointers as its arguments and reads
//! its secrets through them: every value that it loads from memory is secret, except what it loads
//! from its own stack, which is what it stored there, and constant data addressed relative to the
//! program counter. Write the functions to check in that shape:
//!
//! ```
//! use side_channel_toolkit::ct::Mask;
//!
//! #[unsafe(no_mangle)]
//! pub extern "C" fn probe_reduce(input: &[u32; 2], output: &mut u32) {
//!     let (a, q) = (input[0], input[1]);
//!     *output = Mask::ge(a, q).select(a.wrapping_sub(q), a);
//! }
//! ```
//!
//! Build them into a library or an executable that keeps their symbols, a `cdylib` for example, and
//! run the binary `ct-asmcheck` of this crate on it, or call [`check_object`]:
//!
//! ```text
//! cargo install side-channel-toolkit --features asmcheck --bin ct-asmcheck
//! ct-asmcheck target/release/libprobes.so --clean probe_
//! ```
//!
//! # Findings
//!
//! - a conditional branch on a secret ([`Kind::Branch`]),
//! - a load, store or prefetch at an address that depends on a secret ([`Kind::Address`]),
//! - a division with a secret operand ([`Kind::Division`]): `div` and `idiv` on x86-64, `udiv` and
//!   `sdiv` on AArch64 and 32-bit Arm, `div`, `divu`, `rem`, `remu` and their 32-bit forms on
//!   RISC-V,
//! - an indirect jump, whose targets the checker cannot follow ([`Kind::IndirectJump`]),
//! - a call into code that the checker does not follow ([`Kind::Call`]): outside the file, or
//!   through a pointer whose value the file does not give,
//! - bytes that do not decode as an instruction ([`Kind::Undecodable`]).
//!
//! On 32-bit Arm an instruction runs or not on the flags when it lies in an `IT` block of Thumb or
//! has a condition in A32. On secret flags it is a branch if it is a memory access, a branch or a
//! return, whose running or not shows in time, and a selection otherwise, whose result is secret.
//!
//! # Limits
//!
//! - [`check_code`] stays within the bytes it gets. [`check_object`] follows calls into the
//!   functions of the file, direct ones and those through the global offset table of a shared
//!   library, where x86-64 Linux calls a function of another crate, to a depth of 16. On 32-bit
//!   Arm and RISC-V it follows direct calls (`bl`, `blx`, `jal`, and the `auipc` and `jalr` of a
//!   far call) but not those through a procedure linkage table.
//! - It tracks the stack through the stack and frame pointers, and memory elsewhere as secret as a
//!   whole: a function that loads a pointer and follows it reads at a secret address in its eyes.
//! - It knows nothing of declassification: a branch on a value revealed on purpose is a finding.
//! - It reads x86-64 and AArch64 code in ELF and Mach-O files, and 32-bit Arm (A32 and Thumb) and
//!   RISC-V (RV32 and RV64 with C, M, A, F, D, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkx and Zicond) code in
//!   ELF files. On 32-bit Arm the registers of the floating-point and vector unit count as one,
//!   secret or not, and on RISC-V the vector extension does not decode.
//! - Like Memcheck, it sees no instruction whose time depends on its operands other than division,
//!   and no effect of the microarchitecture such as a prefetcher. A function without findings is
//!   evidence about that build, not a proof about others.

use std::collections::BTreeMap;
use std::fmt;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use object::{Object, ObjectSection, ObjectSymbol, ObjectSymbolTable, SymbolKind};

mod aarch64;
mod arm;
mod riscv;
mod x86_64;

/// The instruction sets that the checker reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Arch {
    /// x86-64.
    X86_64,
    /// AArch64 (A64).
    Aarch64,
    /// 32-bit Arm in the A32 instruction set.
    Arm,
    /// 32-bit Arm in the T32 instruction set, Thumb and Thumb-2.
    Thumb,
    /// RISC-V with 32-bit registers.
    Riscv32,
    /// RISC-V with 64-bit registers.
    Riscv64,
}

/// What an instruction may reveal (module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// A conditional branch on a secret.
    Branch,
    /// A load, store or prefetch at an address that depends on a secret.
    Address,
    /// A division with a secret operand.
    Division,
    /// An indirect jump, whose targets the checker cannot follow.
    IndirectJump,
    /// A call, into code that the checker does not follow.
    Call,
    /// Bytes that do not decode as an instruction.
    Undecodable,
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Kind::Branch => "conditional branch on a secret",
            Kind::Address => "memory access at a secret address",
            Kind::Division => "division with a secret operand",
            Kind::IndirectJump => "indirect jump, not followed",
            Kind::Call => "call, not followed",
            Kind::Undecodable => "bytes that do not decode",
        })
    }
}

/// An instruction that may reveal a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Its address, as the file gives it.
    pub address: u64,
    /// The instruction, disassembled.
    pub instruction: String,
    /// What it may reveal.
    pub kind: Kind,
}

/// A checked function and its findings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Its symbol, without the underscore that Mach-O puts in front.
    pub name: String,
    /// Its symbol demangled, without the hash of a Rust symbol: the symbol itself where it is not
    /// mangled.
    pub demangled: String,
    /// Its address, as the file gives it.
    pub address: u64,
    /// Its size in bytes.
    pub size: u64,
    /// Its findings, by address.
    pub findings: Vec<Finding>,
}

/// A function of the file that an analysis follows a call into.
struct Callee<'a> {
    name: &'a str,
    code: &'a [u8],
    address: u64,
}

/// What a function reveals, with the functions that it calls, and whether it may return a secret.
#[derive(Clone, Default)]
struct Summary {
    findings: Vec<Finding>,
    returns_secret: bool,
}

/// A file that the checker cannot read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// The functions of a file: (section, address) to their names and code.
type Functions<'a> = BTreeMap<(usize, u64), (&'a Vec<String>, &'a [u8])>;

/// `symbol` demangled, without the hash of a Rust symbol.
fn demangle(symbol: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(symbol))
}

/// The findings in `code`, the machine code of one function that starts at `address` (module docs).
/// Its calls are findings, since nothing here says what they call.
pub fn check_code(arch: Arch, code: &[u8], address: u64) -> Vec<Finding> {
    check_with(arch, code, address, &|_| None, &|_| None)
}

fn check_with<'a>(
    arch: Arch,
    code: &[u8],
    address: u64,
    resolve: &dyn Fn(u64) -> Option<Callee<'a>>,
    pointer: &dyn Fn(u64) -> Option<u64>,
) -> Vec<Finding> {
    let mut findings = match arch {
        Arch::X86_64 => {
            x86_64::analyze(
                code,
                address,
                &mut x86_64::Calls::new(resolve, pointer),
                &x86_64::Entry::default(),
            )
            .findings
        }
        Arch::Aarch64 => {
            aarch64::analyze(
                code,
                address,
                &mut aarch64::Calls::new(resolve),
                &aarch64::Entry::default(),
            )
            .findings
        }
        Arch::Riscv32 | Arch::Riscv64 => {
            let rv64 = arch == Arch::Riscv64;
            riscv::analyze(
                code,
                address,
                rv64,
                &mut riscv::Calls::new(resolve, rv64),
                &riscv::Entry::default(),
            )
            .findings
        }
        Arch::Arm | Arch::Thumb => {
            arm::analyze(
                code,
                address,
                arch == Arch::Thumb,
                &mut arm::Calls::new(resolve),
                &arm::Entry::default(),
            )
            .findings
        }
    };
    findings.sort_by_key(|f| (f.address, f.kind));
    findings.dedup();
    findings
}

/// Checks the functions of an object file, an executable or a library whose symbol or demangled
/// name `select` accepts, in the order of their symbols.
///
/// A function is a symbol of code. ELF gives its size, and in Mach-O, which does not, a function
/// ends where the next symbol of its section begins. In an executable or a library, the analysis
/// follows a direct call or a tail call into another function of the file: it analyzes the callee
/// with the argument registers that hold a secret at the call, adds the callee's findings to the
/// caller's, and takes the callee's results as secret if it may return one. In an object file, whose
/// calls wait for relocations, a call is a finding, as is a call that the analysis cannot follow:
/// an indirect one, one out of the file, or one too deep or recursive.
pub fn check_object(
    data: &[u8],
    mut select: impl FnMut(&str) -> bool,
) -> Result<Vec<Function>, Error> {
    let file = object::File::parse(data)
        .map_err(|e| Error(format!("not a file that the checker reads: {e}")))?;
    let arch = match file.architecture() {
        object::Architecture::X86_64 => Arch::X86_64,
        object::Architecture::Aarch64 => Arch::Aarch64,
        object::Architecture::Arm => Arch::Arm,
        object::Architecture::Riscv32 => Arch::Riscv32,
        object::Architecture::Riscv64 => Arch::Riscv64,
        other => return Err(Error(format!("the checker does not read {other:?} code"))),
    };
    // On 32-bit Arm the lowest bit of a function's address says that it is Thumb code, which
    // starts at the address without it.
    let arm = arch == Arch::Arm;
    let mut thumb: BTreeMap<(usize, u64), bool> = BTreeMap::new();
    let macho = file.format() == object::BinaryFormat::MachO;

    // (section, address) to the names and the size of the symbols there.
    let mut symbols: BTreeMap<(usize, u64), (Vec<String>, u64)> = BTreeMap::new();
    for symbol in file.symbols().chain(file.dynamic_symbols()) {
        if symbol.kind() != SymbolKind::Text || symbol.is_undefined() {
            continue;
        }
        let (Some(section), Ok(name)) = (symbol.section_index(), symbol.name()) else {
            continue;
        };
        let name = if macho {
            name.strip_prefix('_').unwrap_or(name)
        } else {
            name
        };
        if name.is_empty() {
            continue;
        }
        let address = if arm {
            thumb.insert(
                (section.0, symbol.address() & !1),
                symbol.address() & 1 == 1,
            );
            symbol.address() & !1
        } else {
            symbol.address()
        };
        let entry = symbols.entry((section.0, address)).or_default();
        if !entry.0.iter().any(|n| n == name) {
            entry.0.push(name.to_string());
        }
        entry.1 = entry.1.max(symbol.size());
    }

    // Each function's code: (section, address) to its names and bytes.
    let mut code: Functions<'_> = BTreeMap::new();
    let keys: Vec<(usize, u64)> = symbols.keys().copied().collect();
    for (i, &(section_index, address)) in keys.iter().enumerate() {
        let (names, size) = &symbols[&(section_index, address)];
        let section = file
            .section_by_index(object::SectionIndex(section_index))
            .map_err(|e| Error(format!("the section of {}: {e}", names[0])))?;
        let Ok(data) = section.data() else { continue };
        let section_end = section.address() + data.len() as u64;
        let size = if *size > 0 && !macho {
            *size
        } else {
            let next = keys
                .get(i + 1)
                .filter(|k| k.0 == section_index)
                .map_or(section_end, |k| k.1);
            next.saturating_sub(address)
        };
        let start = address.checked_sub(section.address()).map(|s| s as usize);
        if let Some(bytes) = start.and_then(|s| data.get(s..s.checked_add(size as usize)?)) {
            code.insert((section_index, address), (names, bytes));
        }
    }

    // Calls are followed by address in a linked file, where addresses are unique.
    let linked = file.kind() != object::ObjectKind::Relocatable;
    let by_address: BTreeMap<u64, (&str, &[u8])> = if linked {
        code.iter()
            .map(|(&(_, address), &(names, bytes))| (address, (names[0].as_str(), bytes)))
            .collect()
    } else {
        BTreeMap::new()
    };
    let resolve = |target: u64| {
        by_address.get(&target).map(|&(name, code)| Callee {
            name,
            code,
            address: target,
        })
    };

    // The pointers that the dynamic loader writes into a linked file, such as the global offset
    // table of a shared library, through which x86-64 Linux calls a function of another crate:
    // the address of each slot and the function it will hold, where the file says.
    let mut pointers: BTreeMap<u64, u64> = BTreeMap::new();
    if linked {
        for (slot, relocation) in file.dynamic_relocations().into_iter().flatten() {
            let object::RelocationFlags::Elf { r_type } = relocation.flags() else {
                continue;
            };
            let target = match r_type {
                object::elf::R_X86_64_RELATIVE => Some(relocation.addend() as u64),
                object::elf::R_X86_64_GLOB_DAT
                | object::elf::R_X86_64_JUMP_SLOT
                | object::elf::R_X86_64_64 => match relocation.target() {
                    object::RelocationTarget::Symbol(index) => file
                        .dynamic_symbol_table()
                        .and_then(|table| table.symbol_by_index(index).ok())
                        .filter(|symbol| !symbol.is_undefined())
                        .map(|symbol| symbol.address().wrapping_add(relocation.addend() as u64)),
                    _ => None,
                },
                _ => None,
            };
            if let Some(target) = target {
                pointers.insert(slot, target);
            }
        }
    }
    let pointer = |slot: u64| pointers.get(&slot).copied();

    let mut functions = Vec::new();
    for (&(section, address), &(names, bytes)) in &code {
        let chosen: Vec<(&String, String)> = names
            .iter()
            .map(|n| (n, demangle(n)))
            .filter(|(n, d)| select(n) || select(d))
            .collect();
        if chosen.is_empty() {
            continue;
        }
        let arch = match thumb.get(&(section, address)) {
            Some(true) => Arch::Thumb,
            _ => arch,
        };
        let findings = check_with(arch, bytes, address, &resolve, &pointer);
        for (name, demangled) in chosen {
            functions.push(Function {
                name: name.clone(),
                demangled,
                address,
                size: bytes.len() as u64,
                findings: findings.clone(),
            });
        }
    }
    functions.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(functions)
}
