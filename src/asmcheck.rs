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
//! In an object file, a call of a helper that the compiler's runtime provides is no finding: the
//! checker knows by name what the products, shifts, divisions, fills and copies of
//! compiler-builtins do (`__aeabi_lmul`, `__aeabi_uidiv`, `memset`, `__aeabi_memclr4`, `memcpy`
//! and their kin), and reports the division of a secret, a shift by a secret amount, and a fill
//! or a copy at a secret address or of a secret length. In a library or an executable, so is a
//! call of `memcpy`, `memmove`, `memset` or `bzero` of the C library through a stub of Mach-O, an
//! entry of the procedure linkage table of x86-64 or AArch64 ELF, or a slot of the global offset
//! table, by the name of the import. A fill or a copy of a length that the checker knows, up to
//! 4 KiB, writes exactly its bytes on the stack, with the secrets and the addresses that it copies.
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
//!   far call) but not those through a procedure linkage table. In an object file it follows a
//!   call that a relocation names into a function of the file, as the linker would link it. Of the
//!   calls into other files of a library or an executable it knows the helpers above only.
//! - It tracks the stack byte by byte through every register that holds an address on it, the stack
//!   pointer, the frame pointer, an address computed from them or spilled and loaded back, and
//!   memory elsewhere as secret as a whole: a function that loads a pointer to memory away from the
//!   stack and follows it reads at a secret address in its eyes. An address on the stack plus an
//!   index takes the places that the values of the index give, where the checker knows them: it
//!   follows small sets of values of registers and spilled words, constants and the counters of
//!   loops with constant bounds, narrowed at the branches that test them, also after the register
//!   compared changes, and in their copies made by `mov` (`mv` on RISC-V), up to 128 values. It
//!   keeps the passes of a loop apart, up to 4,096 states at the head of a block, by their exact
//!   addresses on the stack and the values of their counters, so that an address stepped with a
//!   counter stays exact, and two exact addresses compare as their offsets do, so that a loop that
//!   steps a pointer to the end of its array stops there. With more states at a head, as in a loop
//!   in a loop, they no longer stay apart by the registers and words that take the most values
//!   there, those of one of the two loops, whose passes then join: an address of several, up to
//!   256 places, compared with an exact one keeps those that let the branch go each way, and so
//!   does a counter of several values compared with a bound of one, so that the joined loop still
//!   ends at its bound. Which registers and words go is a choice that keeps the probes clean, the
//!   drawing of a shuffled order of 128 among them, not a rule: a head with too many states may
//!   lose what its loop needed. With more than 65,536 states in a function, every head keeps one.
//!   An address plus an index of unknown value may point anywhere
//!   on the stack: a secret stored there makes the whole stack secret, a cause of false findings in
//!   loops over arrays on the stack that it cannot bound. A call that gets exact addresses on the
//!   stack, the checker follows with those addresses moved to a region of their own, which holds
//!   what the caller knows of its stack, and places again what the callee wrote there: the bytes
//!   that it wrote, secret or not, and the addresses that it left. A call that it does not follow,
//!   that gets an address not known exactly, or whose callee writes above its frame at a place not
//!   known exactly, may write from the lowest address that it gets up and through the addresses
//!   that the stack holds. A function that aligns its stack pointer down, as `and rsp, -32` does on
//!   x86-64, `and sp, x9, #-32` on AArch64, `bfc`, `bic` or a shift right and back left on 32-bit
//!   Arm and `andi sp, sp, -32` on RISC-V, keeps the words that it addresses from it apart, and
//!   what the checker knew of the stack before may lie up to 31 bytes higher.
//! - It assumes that a function writes no stack object out of its bounds: no store through a
//!   computed address reaches the words where the function saved a register that it restores, its
//!   return address among them, so that a return is no branch on a secret.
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
mod blocks;
mod riscv;
mod stack;
mod values;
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
#[non_exhaustive]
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
#[non_exhaustive]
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

/// What a function reveals, with the functions that it calls, whether it may return a secret, and
/// what it leaves on the stack above its frame.
#[derive(Clone, Default)]
struct Summary {
    /// The findings by address and kind, one of each however many states of the analysis reach
    /// the instruction and however many paths of calls lead to it: the first that it meets.
    findings: BTreeMap<(u64, Kind), Finding>,
    returns_secret: bool,
    /// The stack at its returns, joined, which its callers place again
    /// ([`stack::Stack::call_with`]).
    exit: Option<stack::Stack>,
    /// Whether it may leave by a way that the analysis does not follow, an indirect jump, so that
    /// the stack at its returns does not say all that it wrote.
    unplaced: bool,
}

impl Summary {
    /// Joins the stack at a return.
    fn exit(&mut self, stack: &stack::Stack) {
        match &mut self.exit {
            Some(s) => s.join(stack),
            None => self.exit = Some(stack.clone()),
        }
    }

    /// The stack at its returns, for a caller to place again, if it says all that it wrote.
    fn effect(&self) -> Option<&stack::Stack> {
        if self.unplaced {
            None
        } else {
            self.exit.as_ref()
        }
    }

    /// Adds a finding of `kind` at `address`, with the instruction that `text` gives, unless the
    /// summary has one.
    fn add(&mut self, address: u64, kind: Kind, text: impl FnOnce() -> String) {
        self.findings
            .entry((address, kind))
            .or_insert_with(|| Finding {
                address,
                instruction: text(),
                kind,
            });
    }

    /// Adds the findings of a callee that the summary does not have.
    fn inherit(&mut self, findings: Vec<Finding>) {
        for f in findings {
            self.findings.entry((f.address, f.kind)).or_insert(f);
        }
    }
}

/// A function of the compiler's runtime that an object file calls without its code, which the
/// checker knows by name: what it reveals of its arguments, and what it does to memory. The
/// products, shifts and fills are those of compiler-builtins, which `rustc` links: their time
/// depends on no operand but the shift amount (read for 0.1.11 in its sources).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Helper {
    /// A product (`__aeabi_lmul`, `__muldi3`, `__multi3`), of constant time.
    Product,
    /// A shift by an amount in the third argument register (`__aeabi_llsl`, `__ashldi3`), whose
    /// time depends on that amount.
    Shift,
    /// A division or a remainder, whose time depends on its operands.
    Division,
    /// A fill of `len` bytes at `dst` with the byte in `fill`, or zeros (`memset`,
    /// `__aeabi_memclr`), by argument register.
    Fill {
        dst: usize,
        len: usize,
        fill: Option<usize>,
    },
    /// A copy of `len` bytes from `src` to `dst` (`memcpy`, `memmove`), by argument register.
    Copy { dst: usize, src: usize, len: usize },
}

impl Helper {
    /// The helper of the runtime called `name`, if the checker knows it.
    fn named(name: &str) -> Option<Helper> {
        Some(match name {
            "__aeabi_lmul" | "__muldi3" | "__multi3" => Helper::Product,
            "__aeabi_llsl" | "__aeabi_llsr" | "__aeabi_lasr" | "__ashldi3" | "__lshrdi3"
            | "__ashrdi3" | "__ashlti3" | "__lshrti3" | "__ashrti3" => Helper::Shift,
            "__aeabi_uidiv" | "__aeabi_uidivmod" | "__aeabi_idiv" | "__aeabi_idivmod"
            | "__aeabi_uldivmod" | "__aeabi_ldivmod" | "__udivsi3" | "__divsi3" | "__umodsi3"
            | "__modsi3" | "__udivmodsi4" | "__divmodsi4" | "__udivdi3" | "__divdi3"
            | "__umoddi3" | "__moddi3" | "__udivmoddi4" | "__divmoddi4" | "__udivti3"
            | "__divti3" | "__umodti3" | "__modti3" | "__udivmodti4" => Helper::Division,
            "memset" => Helper::Fill {
                dst: 0,
                len: 2,
                fill: Some(1),
            },
            "__aeabi_memset" | "__aeabi_memset4" | "__aeabi_memset8" => Helper::Fill {
                dst: 0,
                len: 1,
                fill: Some(2),
            },
            "__aeabi_memclr" | "__aeabi_memclr4" | "__aeabi_memclr8" | "bzero" | "__bzero" => {
                Helper::Fill {
                    dst: 0,
                    len: 1,
                    fill: None,
                }
            }
            "memcpy" | "memmove" | "__aeabi_memcpy" | "__aeabi_memcpy4" | "__aeabi_memcpy8"
            | "__aeabi_memmove" | "__aeabi_memmove4" | "__aeabi_memmove8" => Helper::Copy {
                dst: 0,
                src: 1,
                len: 2,
            },
            _ => return None,
        })
    }

    /// What a call reveals when `secret` says which of its first four argument registers hold
    /// a secret: a shift amount or a length as a branch, an address as one, an operand of a
    /// division as a division.
    fn findings(self, secret: &dyn Fn(usize) -> bool) -> Vec<Kind> {
        let mut found = Vec::new();
        match self {
            Helper::Product => {}
            Helper::Shift => {
                if secret(2) {
                    found.push(Kind::Branch);
                }
            }
            Helper::Division => {
                if (0..4).any(secret) {
                    found.push(Kind::Division);
                }
            }
            Helper::Fill { dst, len, .. } => {
                if secret(dst) {
                    found.push(Kind::Address);
                }
                if secret(len) {
                    found.push(Kind::Branch);
                }
            }
            Helper::Copy { dst, src, len } => {
                if secret(dst) || secret(src) {
                    found.push(Kind::Address);
                }
                if secret(len) {
                    found.push(Kind::Branch);
                }
            }
        }
        found
    }
}

/// What the relocation of an object file at a call names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Site {
    /// A helper of the compiler's runtime that the checker knows by name.
    Helper(Helper),
    /// A function of the file, at the address that the analysis gives it, Thumb code if the flag
    /// says so (32-bit Arm).
    Function(u64, bool),
    /// A function that the file does not have.
    Outside,
}

impl Site {
    /// The helper that the site names, if one.
    fn helper(self) -> Option<Helper> {
        match self {
            Site::Helper(h) => Some(h),
            _ => None,
        }
    }
}

/// The relocation of an object file at a call at `pc` to `target`: at the call itself (Arm,
/// AArch64), at the `auipc` that its target names (RISC-V), or at the field after the opcode
/// (x86-64). `None` for a call without one.
type Helpers<'a> = dyn Fn(u64, u64) -> Option<Site> + 'a;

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
    check_with(arch, code, address, &|_| None, &|_| None, &|_, _| None)
}

fn check_with<'a>(
    arch: Arch,
    code: &[u8],
    address: u64,
    resolve: &dyn Fn(u64) -> Option<Callee<'a>>,
    pointer: &dyn Fn(u64) -> Option<u64>,
    helper: &Helpers<'_>,
) -> Vec<Finding> {
    let findings = match arch {
        Arch::X86_64 => {
            x86_64::analyze(
                code,
                address,
                &mut x86_64::Calls::new(resolve, pointer, helper),
                &x86_64::Entry::default(),
            )
            .findings
        }
        Arch::Aarch64 => {
            aarch64::analyze(
                code,
                address,
                &mut aarch64::Calls::new(resolve, helper),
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
                &mut riscv::Calls::new(resolve, rv64, helper),
                &riscv::Entry::default(),
            )
            .findings
        }
        Arch::Arm | Arch::Thumb => {
            arm::analyze(
                code,
                address,
                arch == Arch::Thumb,
                &mut arm::Calls::new(resolve, helper),
                &arm::Entry::default(),
            )
            .findings
        }
    };
    findings.into_values().collect()
}

/// Checks the functions of an object file, an executable or a library whose symbol or demangled
/// name `select` accepts, in the order of their symbols.
///
/// A function is a symbol of code. ELF gives its size, and in Mach-O, which does not, a function
/// ends where the next symbol of its section begins. The analysis follows a direct call or a tail
/// call into another function of the file, in an object file the one that the relocation of the
/// call names: it analyzes the callee with the argument registers that hold a secret at the call
/// and what the caller knows of the stack that it passes, adds the callee's findings to the
/// caller's, takes the callee's results as secret if it may return one, and places what the
/// callee wrote on the caller's stack (module docs). A call that the analysis cannot follow is a
/// finding: an indirect one, one out of the file that is no helper of the runtime, or one too deep
/// or recursive.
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

    // Calls are followed by address. In a linked file addresses are unique. In an object file
    // each section starts at 0, so the analysis gives each section a base of its own, the index
    // of the section above bit 32, and the address of a function there is its base plus its
    // offset in the section.
    let linked = file.kind() != object::ObjectKind::Relocatable;
    let base = |section: usize| if linked { 0 } else { (section as u64) << 32 };
    let by_address: BTreeMap<u64, (&str, &[u8])> = code
        .iter()
        .map(|(&(section, address), &(names, bytes))| {
            (base(section) + address, (names[0].as_str(), bytes))
        })
        .collect();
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
    // The helpers of the runtime that a linked file calls through the dynamic linker: at a stub
    // of Mach-O or an entry of an ELF procedure linkage table, which a direct call names, or
    // through a slot of a global offset table, which x86-64 calls through, and whose own address
    // then stands for the helper.
    let mut linked_helpers: BTreeMap<u64, Helper> = BTreeMap::new();
    if linked {
        for (address, name) in imports(&file, data) {
            if let Some(h) = Helper::named(&name) {
                linked_helpers.insert(address, h);
                pointers.entry(address).or_insert(address);
            }
        }
    }
    let pointer = |slot: u64| pointers.get(&slot).copied();

    // The functions that an object file calls by relocation, by the address of the relocation
    // that names them in the analysis: a helper of the runtime, a function of the file, which
    // the analysis follows there, or one out of the file.
    let mut sites: BTreeMap<u64, Site> = BTreeMap::new();
    if !linked {
        for section in file.sections() {
            for (offset, relocation) in section.relocations() {
                let object::RelocationTarget::Symbol(index) = relocation.target() else {
                    continue;
                };
                let Ok(symbol) = file.symbol_by_index(index) else {
                    continue;
                };
                let Ok(name) = symbol.name() else { continue };
                let name = if macho {
                    name.strip_prefix('_').unwrap_or(name)
                } else {
                    name
                };
                let site = if let Some(helper) = Helper::named(name) {
                    Site::Helper(helper)
                } else {
                    let address = if arm {
                        symbol.address() & !1
                    } else {
                        symbol.address()
                    };
                    match symbol.section_index() {
                        Some(s) if !symbol.is_undefined() && code.contains_key(&(s.0, address)) => {
                            let thumb = thumb.get(&(s.0, address)).copied().unwrap_or(false);
                            Site::Function(base(s.0) + address, thumb)
                        }
                        _ => Site::Outside,
                    }
                };
                sites.insert(base(section.index().0) + offset, site);
            }
        }
    }
    for (&address, &h) in &linked_helpers {
        sites.insert(address, Site::Helper(h));
    }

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
        let helper = |pc: u64, target: u64| {
            [pc, pc + 1, target]
                .iter()
                .find_map(|&at| sites.get(&at).copied())
        };
        let mut findings = check_with(
            arch,
            bytes,
            base(section) + address,
            &resolve,
            &pointer,
            &helper,
        );
        // In an object file, the addresses within the sections, as a disassembler gives them.
        if !linked {
            for f in &mut findings {
                f.address &= u64::from(u32::MAX);
            }
        }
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

/// The functions of other files that a linked file calls through the dynamic linker, by the
/// address that its code names for each, with the name of its symbol: the stubs and the slots of
/// symbol pointers of Mach-O, which its indirect symbols name, and in ELF the slots of the global
/// offset table that its dynamic relocations name and the entries of the procedure linkage table
/// of x86-64 and AArch64 that jump through one of those.
fn imports(file: &object::File<'_>, data: &[u8]) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    match file.format() {
        object::BinaryFormat::MachO if file.is_64() => {
            use object::read::macho::{MachOFile64, Section as _};
            let Ok(macho) = MachOFile64::<object::Endianness>::parse(data) else {
                return found;
            };
            let endian = macho.endian();
            let mut indirect = &[][..];
            if let Ok(mut commands) = macho.macho_load_commands() {
                while let Ok(Some(command)) = commands.next() {
                    if let Ok(Some(dysymtab)) = command.dysymtab() {
                        indirect = dysymtab.indirect_symbols(endian, data).unwrap_or(&[]);
                    }
                }
            }
            for section in macho.sections() {
                let header = section.macho_section();
                let typ = header.flags(endian).typ();
                // The size of each entry: a stub, or a pointer.
                let size = if typ == object::macho::S_SYMBOL_STUBS {
                    u64::from(header.reserved2(endian))
                } else if typ == object::macho::S_NON_LAZY_SYMBOL_POINTERS
                    || typ == object::macho::S_LAZY_SYMBOL_POINTERS
                {
                    8
                } else {
                    continue;
                };
                if size == 0 {
                    continue;
                }
                let first = header.reserved1(endian) as usize;
                for i in 0..section.size() / size {
                    let Some(entry) = indirect.get(first + i as usize) else {
                        break;
                    };
                    let Some(index) = entry.get(endian).index() else {
                        continue;
                    };
                    let symbol = macho.symbol_by_index(object::SymbolIndex(index as usize));
                    if let Ok(name) = symbol.as_ref().map(|s| s.name()) {
                        let Ok(name) = name else { continue };
                        let name = name.strip_prefix('_').unwrap_or(name);
                        found.push((section.address() + i * size, name.to_string()));
                    }
                }
            }
        }
        object::BinaryFormat::Elf => {
            let arch = file.architecture();
            // The slots that the dynamic linker fills with a function of another file.
            let mut slots: BTreeMap<u64, String> = BTreeMap::new();
            for (slot, relocation) in file.dynamic_relocations().into_iter().flatten() {
                let object::RelocationFlags::Elf { r_type } = relocation.flags() else {
                    continue;
                };
                let filled = match arch {
                    object::Architecture::X86_64 => matches!(
                        r_type,
                        object::elf::R_X86_64_GLOB_DAT | object::elf::R_X86_64_JUMP_SLOT
                    ),
                    object::Architecture::Aarch64 => matches!(
                        r_type,
                        object::elf::R_AARCH64_GLOB_DAT | object::elf::R_AARCH64_JUMP_SLOT
                    ),
                    _ => false,
                };
                let object::RelocationTarget::Symbol(index) = relocation.target() else {
                    continue;
                };
                let symbol = file
                    .dynamic_symbol_table()
                    .and_then(|table| table.symbol_by_index(index).ok())
                    .filter(|symbol| symbol.is_undefined());
                if let (true, Some(Ok(name))) = (filled, symbol.as_ref().map(|s| s.name())) {
                    slots.insert(slot, name.to_string());
                }
            }
            // The entries of the procedure linkage table that jump through one of them.
            for section in file.sections() {
                let (Ok(name), Ok(bytes)) = (section.name(), section.data()) else {
                    continue;
                };
                let start = section.address();
                match (arch, name) {
                    // `jmp [rip + slot]`, at the start of an entry of 16 bytes, or after the
                    // `endbr64` and the prefix `bnd` of .plt.sec, or of 8 bytes in .plt.got.
                    (object::Architecture::X86_64, ".plt" | ".plt.sec" | ".plt.got") => {
                        let entry = if name == ".plt.got" { 8 } else { 16 };
                        for k in 0..bytes.len().saturating_sub(5) {
                            if bytes[k] != 0xff || bytes[k + 1] != 0x25 {
                                continue;
                            }
                            let disp = i32::from_le_bytes([
                                bytes[k + 2],
                                bytes[k + 3],
                                bytes[k + 4],
                                bytes[k + 5],
                            ]);
                            let slot = (start + k as u64 + 6).wrapping_add(disp as i64 as u64);
                            if let Some(name) = slots.get(&slot) {
                                let at = start + (k as u64 / entry) * entry;
                                found.push((at, name.clone()));
                            }
                        }
                    }
                    // `adrp x16, page` and `ldr x17, [x16, offset]` at the start of each entry
                    // of 16 bytes.
                    (object::Architecture::Aarch64, ".plt") => {
                        for k in (0..bytes.len().saturating_sub(7)).step_by(16) {
                            let word = |o: usize| {
                                u32::from_le_bytes([
                                    bytes[o],
                                    bytes[o + 1],
                                    bytes[o + 2],
                                    bytes[o + 3],
                                ])
                            };
                            let (adrp, ldr) = (word(k), word(k + 4));
                            if adrp & 0x9f00_0000 != 0x9000_0000 || ldr & 0xffc0_0000 != 0xf940_0000
                            {
                                continue;
                            }
                            let pc = start + k as u64;
                            let imm = (((adrp >> 5) & 0x7_ffff) << 2) | ((adrp >> 29) & 3);
                            let imm = (i64::from(imm) << 43) >> 31;
                            let page = (pc & !0xfff).wrapping_add(imm as u64);
                            let slot = page + u64::from((ldr >> 10) & 0xfff) * 8;
                            if let Some(name) = slots.get(&slot) {
                                found.push((pc, name.clone()));
                            }
                        }
                    }
                    _ => {}
                }
            }
            found.extend(slots);
        }
        _ => {}
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_has_one_finding_of_a_kind_at_an_address() {
        // Every state of the analysis that reaches an instruction finds it again, and so does
        // every path of calls that leads to it: the first finding stays.
        let mut summary = Summary::default();
        summary.add(0x10, Kind::Address, || "mov rax,[rcx]".into());
        summary.add(0x10, Kind::Address, || unreachable!("formatted again"));
        summary.inherit(Vec::from([
            Finding {
                address: 0x10,
                instruction: "mov rax,[rcx] (in g)".into(),
                kind: Kind::Address,
            },
            Finding {
                address: 0x20,
                instruction: "jne 0x30 (in g)".into(),
                kind: Kind::Branch,
            },
        ]));
        summary.inherit(Vec::from([Finding {
            address: 0x20,
            instruction: "jne 0x30 (in g) (in h)".into(),
            kind: Kind::Branch,
        }]));
        let findings: Vec<(u64, String)> = summary
            .findings
            .into_values()
            .map(|f| (f.address, f.instruction))
            .collect();
        assert_eq!(
            findings,
            [
                (0x10, "mov rax,[rcx]".into()),
                (0x20, "jne 0x30 (in g)".into())
            ]
        );
    }

    /// A fill of the runtime over a word whose value the analysis knew: the word holds another
    /// value then, so a branch on it may go either way. Up to 0.2.4 the analysis of x86-64 kept the
    /// old value, and the branch on the secret behind it went unseen.
    #[test]
    fn x86_a_fill_forgets_the_value_of_the_words_that_it_writes() {
        let code = [
            0x53, // 0: push rbx
            0x48, 0x83, 0xec, 0x20, // 1: sub rsp, 0x20
            0x48, 0x89, 0xfb, // 5: mov rbx, rdi
            0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, // 8: mov qword ptr [rsp], 0x0
            0x48, 0x89, 0xe7, // 10: mov rdi, rsp
            0xbe, 0x01, 0x00, 0x00, 0x00, // 13: mov esi, 0x1
            0xba, 0x08, 0x00, 0x00, 0x00, // 18: mov edx, 0x8
            0xe8, 0x00, 0x00, 0x00, 0x00, // 1d: call memset
            0x48, 0x83, 0x3c, 0x24, 0x00, // 22: cmp qword ptr [rsp], 0x0
            0x74, 0x09, // 27: je 0x32
            0x48, 0x8b, 0x03, // 29: mov rax, qword ptr [rbx]
            0x48, 0x85, 0xc0, // 2c: test rax, rax
            0x74, 0x01, // 2f: je 0x32
            0x90, // 31: nop
            0x48, 0x83, 0xc4, 0x20, // 32: add rsp, 0x20
            0x5b, // 36: pop rbx
            0xc3, // 37: ret
        ];
        let memset = |at: u64, _: u64| {
            (at == 0x1d)
                .then(|| Helper::named("memset"))
                .flatten()
                .map(Site::Helper)
        };
        let found: Vec<(u64, Kind)> =
            check_with(Arch::X86_64, &code, 0, &|_| None, &|_| None, &memset)
                .iter()
                .map(|f| (f.address, f.kind))
                .collect();
        assert_eq!(found, [(0x2f, Kind::Branch)]);
    }
}
