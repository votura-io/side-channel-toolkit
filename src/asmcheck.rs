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
//! entry of the procedure linkage table of ELF, a slot of the global offset table, or a slot of the
//! import address table of a Windows image or a thunk that jumps through one, by the name of the
//! import. A fill or a copy of a length that the checker knows, up to 4 KiB, writes exactly its
//! bytes on the stack, with the secrets and the addresses that it copies. So is a call of the probe
//! of the stack of Windows (`__chkstk`), which a function with a frame larger than a page makes
//! first, and which keeps the size that it gets for the subtraction from the stack pointer.
//!
//! A call of a function that does not return ends the path: a panic or an abort of the standard
//! library (`core::panicking` and the failures of slice indexing, `unwrap` and `expect`, of an
//! allocation and of a capacity, `std::process::abort`), so that what follows the call in the code
//! is on no path through it, and the bounds checks of safe code cost the checker nothing.
//!
//! # Declassification
//!
//! In a build with `--cfg side_channel_toolkit_asmcheck`, [`ctgrind::declassify`],
//! [`ctgrind::public`] and [`ctgrind::secret`] call a mark of their own, which does nothing at run
//! time and which the checker reads: the bytes that the mark names become public, or secret, where
//! they lie on the stack at an address that the checker knows. A value revealed on purpose, such
//! as the verdict of a comparison of a tag, is then public after `ctgrind::declassify`, and a
//! branch on it no finding. In other builds, or for bytes away from the stack, the mark is missing
//! or changes nothing, and such a branch is a finding. The checker knows the mark by its name,
//! which `ctgrind` exports on Windows and Apple's systems, so that a file that names only its
//! exports, a library of MSVC or one stripped of its local symbols, names it too (0.2.7). An ELF
//! file stripped of its symbols names no mark, since there the mark is not exported (an exported
//! function is called through the global offset table, by a register), and a declassified value
//! stays secret there.
//!
//! [`ctgrind::declassify`]: crate::ctgrind::declassify
//! [`ctgrind::public`]: crate::ctgrind::public
//! [`ctgrind::secret`]: crate::ctgrind::secret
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
//!   far call). A call through a procedure linkage table on AArch64, 32-bit Arm and RISC-V reaches
//!   a helper above, or is a finding, also where the function lies in the file. In an object file
//!   it follows a call that a relocation names into a function of the file, as the linker would
//!   link it. Of the calls into other files of a library or an executable it knows the helpers
//!   above only. In a Windows image, whose functions an image of MSVC names only in its exports,
//!   the functions are those that it exports and those of its table of exceptions (`.pdata`),
//!   which bounds each function that calls another, named by their addresses where nothing else
//!   names them, and a call into code that none of them starts takes the code up to the next.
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
//!   Both bounds grow with [`Options::states`] (`--states` of `ct-asmcheck`), at the cost of time
//!   and memory: on 32-bit Arm the drawing of a shuffled order of 128 in a library needs 16,384.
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
//! - It reads x86-64 and AArch64 code in ELF and Mach-O files and in the PE and COFF files of
//!   Windows, and 32-bit Arm (A32 and Thumb) and RISC-V (RV32 and RV64 with C, M, A, F, D, V, Zba,
//!   Zbb, Zbc, Zbs, Zbkb, Zbkx and Zicond) code in ELF files. It takes x86-64 code in a PE or COFF
//!   file to follow the calling convention of Windows, and AArch64 code that of Arm on every
//!   system. On 32-bit Arm the
//!   registers of the floating-point and vector unit are secret or not by halves of 4 bytes, and on
//!   RISC-V the vector registers each as a whole, written by groups as `vsetvli` sets them (LMUL),
//!   and all of a group secret where one element is.
//! - Like Memcheck, it sees no instruction whose time depends on its operands other than division,
//!   and no effect of the microarchitecture such as a prefetcher. A function without findings is
//!   evidence about that build, not a proof about others.

use std::collections::BTreeMap;
use std::fmt;
use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use object::{Object, ObjectSection, ObjectSegment, ObjectSymbol, ObjectSymbolTable, SymbolKind};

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
    /// x86-64, under the System V calling convention of Linux and macOS.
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
    /// x86-64 under the Windows x64 calling convention: arguments in rcx, rdx, r8 and r9, and rdi
    /// and rsi kept by a callee. Last, so that the variants of 0.2.5 keep their discriminants.
    X86_64Windows,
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
    /// Whether it never returns: a panic ([`diverges`]), which the analysis does not follow.
    diverges: bool,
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
    /// A probe of the stack of Windows (`__chkstk`, `___chkstk_ms`), which touches the pages that a
    /// large frame takes and keeps every register but r10 and r11 on x86-64, and x16 and x17 on
    /// AArch64: the size that it gets stays for the subtraction from the stack pointer after it.
    Probe,
    /// A mark of `ctgrind` in a build with `--cfg side_channel_toolkit_asmcheck`
    /// (`ctgrind::asmcheck_mark`, exported as `side_channel_toolkit_asmcheck_mark_` and the major
    /// and minor version since 0.2.7): the `len` bytes at `address` are public if `public` holds 1,
    /// and secret otherwise, by argument register.
    Mark {
        address: usize,
        len: usize,
        public: usize,
    },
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
            "__chkstk" | "___chkstk_ms" | "__chkstk_ms" => Helper::Probe,
            _ if name.starts_with("side_channel_toolkit_asmcheck_mark_")
                || demangle(name) == "side_channel_toolkit::ctgrind::asmcheck_mark" =>
            {
                Helper::Mark {
                    address: 0,
                    len: 1,
                    public: 2,
                }
            }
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
            Helper::Mark { .. } | Helper::Probe => {}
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
    /// A function that never returns, a panic ([`diverges`]): the path ends at the call.
    Diverges,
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

/// Whether the function of `symbol` never returns, a panic of core, std or alloc: the analysis
/// does not follow it, and the path that calls it ends there. What a panic does, such as formatting
/// its message, follows a branch that the analysis checks where the caller takes it, a finding if
/// it depends on a secret. Up to 0.2.5 the analysis followed a panic into the code of std that
/// prints it, whose branches on what it loads were findings of every function that could panic,
/// such as `assert_eq!` on lengths in a function that the compiler did not inline.
fn diverges(symbol: &str) -> bool {
    let name = demangle(symbol);
    let name = name.as_str();
    name.starts_with("core::panicking::")
        || name.starts_with("std::panicking::begin_panic")
        || name.starts_with("std::panicking::rust_panic_with_hook")
        || name.starts_with("core::cell::panic_already_")
        || (name.starts_with("core::slice::index::") && name.ends_with("_fail"))
        || matches!(
            name,
            "core::option::unwrap_failed"
                | "core::option::expect_failed"
                | "core::result::unwrap_failed"
                | "core::str::slice_error_fail"
                | "alloc::alloc::handle_alloc_error"
                | "alloc::raw_vec::handle_error"
                | "alloc::raw_vec::capacity_overflow"
                | "std::process::abort"
                | "rust_begin_unwind"
        )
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
        Arch::X86_64 | Arch::X86_64Windows => {
            let abi = if arch == Arch::X86_64 {
                x86_64::SYSTEM_V
            } else {
                x86_64::WINDOWS
            };
            x86_64::analyze(
                code,
                address,
                &mut x86_64::Calls::new(resolve, pointer, helper, abi),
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
pub fn check_object(data: &[u8], select: impl FnMut(&str) -> bool) -> Result<Vec<Function>, Error> {
    check_object_with(data, select, &Options::default())
}

/// How [`check_object_with`] analyzes.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The most states that the analysis keeps apart at one head of a block, 4,096 by default,
    /// and 16 times that in a whole function (module docs, Limits). A loop in a loop whose passes
    /// the default joins may need more, at the cost of memory: 16,384 let the drawing of a shuffled
    /// order of 128 stay clean in the probe libraries of 32-bit Arm Linux (0.2.6), and took 3.9 GB
    /// for the probes of the shuffles on RV32, where the default takes 0.7 GB.
    pub states: usize,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            states: blocks::MAX_STATES,
        }
    }
}

/// [`check_object`] with `options`.
pub fn check_object_with(
    data: &[u8],
    select: impl FnMut(&str) -> bool,
    options: &Options,
) -> Result<Vec<Function>, Error> {
    blocks::with_states(options.states, || check_object_in(data, select))
}

fn check_object_in(
    data: &[u8],
    mut select: impl FnMut(&str) -> bool,
) -> Result<Vec<Function>, Error> {
    let file = object::File::parse(data)
        .map_err(|e| Error(format!("not a file that the checker reads: {e}")))?;
    let windows = matches!(
        file.format(),
        object::BinaryFormat::Pe | object::BinaryFormat::Coff
    );
    let arch = match file.architecture() {
        object::Architecture::X86_64 if windows => Arch::X86_64Windows,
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

    // In a Windows image: the functions that it exports, which an image of MSVC names only there,
    // and those of its table of exceptions, which bounds every function that is no leaf, named by
    // their addresses where nothing else names them, so that a call of one finds its code.
    if file.format() == object::BinaryFormat::Pe {
        let text = |address: u64| {
            file.sections()
                .find(|s| {
                    s.kind() == object::SectionKind::Text
                        && (s.address()..s.address() + s.size()).contains(&address)
                })
                .map(|s| s.index().0)
        };
        for export in file.exports().into_iter().flatten().flatten() {
            let (object::NameOrOrdinal::Name(name), object::ExportTarget::Address { address }) =
                (export.name(), export.target())
            else {
                continue;
            };
            let (Ok(name), Some(section)) = (core::str::from_utf8(name), text(address)) else {
                continue;
            };
            let entry = symbols.entry((section, address)).or_default();
            if !entry.0.iter().any(|n| n == name) {
                entry.0.push(name.to_string());
            }
        }
        for (begin, end) in runtime_functions(&file, arch) {
            let Some(section) = text(begin) else { continue };
            let entry = symbols
                .entry((section, begin))
                .or_insert_with(|| (std::vec![format!("<function at {begin:#x}>")], 0));
            entry.1 = entry.1.max(end - begin);
        }
    }

    // In an ELF file: the functions of its descriptions of frames for unwinding (`.eh_frame`), which
    // a strip of its symbols keeps, from their first byte to their end, named by their addresses
    // where no symbol names them, so that a call of one finds its code (0.2.7). Not on 32-bit Arm,
    // whose table (`.ARM.exidx`) gives no length, and whose mapping symbols, which tell A32 from
    // Thumb, a strip removes.
    if file.format() == object::BinaryFormat::Elf && !arm {
        for (begin, end) in frame_functions(&file) {
            let section = file.sections().find(|s| {
                s.kind() == object::SectionKind::Text
                    && (s.address()..s.address() + s.size()).contains(&begin)
            });
            let Some(section) = section else { continue };
            let entry = symbols
                .entry((section.index().0, begin))
                .or_insert_with(|| (std::vec![format!("<function at {begin:#x}>")], 0));
            entry.1 = entry.1.max(end - begin);
        }
    }

    // In a Mach-O file: the functions that its load command `LC_FUNCTION_STARTS` lists, which a
    // strip of its local symbols keeps, named by their addresses where no symbol names them, so
    // that a call of one finds its code. Up to 0.2.6 such a call was not followed, a finding.
    if macho {
        for begin in function_starts(&file) {
            let section = file.sections().find(|s| {
                s.kind() == object::SectionKind::Text
                    && (s.address()..s.address() + s.size()).contains(&begin)
            });
            let Some(section) = section else { continue };
            symbols
                .entry((section.index().0, begin))
                .or_insert_with(|| (std::vec![format!("<function at {begin:#x}>")], 0));
        }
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
    // In a linked file, a call into code that no symbol, export, entry of the table of exceptions
    // or description of frames names, as a leaf of a Windows image may be, or a naked function of
    // a stripped ELF file, which has no description of its frame: its code up to the next function
    // that one does (ELF and Mach-O since 0.2.7).
    let image_text: Vec<(u64, &[u8])> = if linked {
        file.sections()
            .filter(|s| s.kind() == object::SectionKind::Text)
            .filter_map(|s| Some((s.address(), s.data().ok()?)))
            .collect()
    } else {
        Vec::new()
    };
    let resolve = |target: u64| {
        if let Some(&(name, code)) = by_address.get(&target) {
            return Some(Callee {
                name,
                code,
                address: target,
            });
        }
        let &(start, data) = image_text
            .iter()
            .find(|&&(start, data)| (start..start + data.len() as u64).contains(&target))?;
        let end = by_address
            .range(target..)
            .next()
            .map_or(start + data.len() as u64, |(&next, _)| next)
            .min(start + data.len() as u64);
        let code = data.get((target - start) as usize..(end - start) as usize)?;
        Some(Callee {
            name: "<a function that the image does not name>",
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
        if file.format() == object::BinaryFormat::Pe {
            for (address, h) in windows_thunks(&file, arch, &linked_helpers, &by_address) {
                linked_helpers.insert(address, h);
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
                } else if diverges(name) {
                    Site::Diverges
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
    // The marks of `ctgrind` in a linked file: a function of the file, whose calls the analysis
    // takes as marks rather than following them.
    if linked {
        for (&address, &(name, _)) in &by_address {
            if let Some(h @ Helper::Mark { .. }) = Helper::named(name) {
                sites.insert(address, Site::Helper(h));
            }
        }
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
/// that jump through one of those, on x86-64, AArch64, 32-bit Arm and RISC-V.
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
        object::BinaryFormat::Pe if file.is_64() => {
            // The slots of the import address table, each with the name of its function.
            use object::read::pe::{Import, PeFile64};
            let Ok(pe) = PeFile64::parse(data) else {
                return found;
            };
            let Ok(Some(table)) = pe.import_table() else {
                return found;
            };
            let base = pe.relative_address_base();
            let Ok(mut descriptors) = table.descriptors() else {
                return found;
            };
            while let Ok(Some(d)) = descriptors.next() {
                let first = d.first_thunk.get(object::LittleEndian);
                let names = match d.original_first_thunk.get(object::LittleEndian) {
                    0 => first,
                    original => original,
                };
                let Ok(mut thunks) = table.thunks(names) else {
                    continue;
                };
                let mut slot = base + u64::from(first);
                while let Ok(Some(thunk)) = thunks.next::<object::pe::ImageNtHeaders64>() {
                    if let Ok(Import::Name(_, name)) =
                        table.import::<object::pe::ImageNtHeaders64>(thunk)
                        && let Ok(name) = core::str::from_utf8(name)
                    {
                        found.push((slot, name.to_string()));
                    }
                    slot += 8;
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
                    object::Architecture::Arm => matches!(
                        r_type,
                        object::elf::R_ARM_GLOB_DAT | object::elf::R_ARM_JUMP_SLOT
                    ),
                    // RISC-V fills a slot of the global offset table with the address of a
                    // function by a plain relocation of a word.
                    object::Architecture::Riscv32 | object::Architecture::Riscv64 => matches!(
                        r_type,
                        object::elf::R_RISCV_JUMP_SLOT
                            | object::elf::R_RISCV_32
                            | object::elf::R_RISCV_64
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
                    (object::Architecture::Arm, ".plt") => {
                        found.extend(arm_plt(start, bytes, &slots));
                    }
                    (object::Architecture::Riscv32 | object::Architecture::Riscv64, ".plt") => {
                        found.extend(riscv_plt(start, bytes, &slots, file.is_64()));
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

/// The functions that the descriptions of frames of an ELF file (`.eh_frame`) cover, from their
/// first byte to their end: each description (FDE) gives the first byte in the encoding that its
/// common entry (CIE) names after `R` in its augmentation, and the length in the same format. The
/// encodings that compilers write are read, absolute or relative to the place of the value, of 4
/// or 8 bytes. A description of another encoding, or one whose common entry did not come first, is
/// left out.
fn frame_functions(file: &object::File<'_>) -> Vec<(u64, u64)> {
    let Some(section) = file.section_by_name(".eh_frame") else {
        return Vec::new();
    };
    let Ok(data) = section.data() else {
        return Vec::new();
    };
    let (base, little, wide) = (section.address(), file.is_little_endian(), file.is_64());
    let u32_at = |o: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(o..o + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        })
    };
    let u64_at = |o: usize| -> Option<u64> {
        let b: [u8; 8] = data.get(o..o + 8)?.try_into().ok()?;
        Some(if little {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        })
    };
    let uleb = |o: &mut usize| -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let byte = *data.get(*o)?;
            *o += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    };
    // A value of `encoding` at `o`, and the offset after it. Absolute (0x00) or relative to the
    // place of the value (0x10), of the native size (0x00), 4 bytes (0x03, 0x0b) or 8 (0x04, 0x0c).
    let encoded = |encoding: u8, o: usize, relative: bool| -> Option<(u64, usize)> {
        let (value, size) = match encoding & 0x0f {
            0x00 if wide => (u64_at(o)?, 8),
            0x00 => (u64::from(u32_at(o)?), 4),
            0x03 => (u64::from(u32_at(o)?), 4),
            0x0b => (i64::from(u32_at(o)? as i32) as u64, 4),
            0x04 | 0x0c => (u64_at(o)?, 8),
            _ => return None,
        };
        let value = match (encoding & 0x70, relative) {
            (0x00, _) | (_, false) => value,
            (0x10, true) => (base + o as u64).wrapping_add(value),
            _ => return None,
        };
        Some((value, o + size))
    };
    let mut cies: BTreeMap<usize, u8> = BTreeMap::new();
    let mut functions = Vec::new();
    let mut o = 0;
    while let Some(length) = u32_at(o) {
        // A zero length ends the table, and an extended length of 64 bits is left out.
        if length == 0 || length == u32::MAX {
            break;
        }
        let (id_at, end) = (o + 4, o + 4 + length as usize);
        if end > data.len() {
            break;
        }
        let Some(id) = u32_at(id_at) else { break };
        if id == 0 {
            // A common entry: version, augmentation, alignments, return register, and after `z`
            // the length of the augmentation data, in which `R` names the encoding.
            if end < id_at + 6 {
                o = end;
                continue;
            }
            let mut p = id_at + 5;
            let augmentation_end = data[p..end].iter().position(|&b| b == 0).map(|n| p + n);
            let Some(augmentation_end) = augmentation_end else {
                o = end;
                continue;
            };
            let augmentation = &data[p..augmentation_end];
            p = augmentation_end + 1;
            let mut encoding = 0x00;
            let parsed = (|| -> Option<()> {
                uleb(&mut p)?;
                uleb(&mut p)?;
                if data[id_at + 4] == 1 {
                    p += 1;
                } else {
                    uleb(&mut p)?;
                }
                if augmentation.first() == Some(&b'z') {
                    uleb(&mut p)?;
                    for &c in &augmentation[1..] {
                        match c {
                            b'R' => {
                                encoding = *data.get(p)?;
                                p += 1;
                            }
                            b'P' => {
                                let personality = *data.get(p)?;
                                p = encoded(personality, p + 1, false)?.1;
                            }
                            b'L' => p += 1,
                            b'S' | b'B' => {}
                            _ => return None,
                        }
                    }
                }
                Some(())
            })();
            // Known by where it starts, its length, which is what a description points back to.
            if parsed.is_some() {
                cies.insert(o, encoding);
            }
        } else if let Some(&encoding) = id_at.checked_sub(id as usize).and_then(|c| cies.get(&c)) {
            // A description, whose second word is how far back from it its common entry starts:
            // the first byte, then the length in the same format, absolute.
            if let Some((begin, p)) = encoded(encoding, id_at + 4, true)
                && let Some((length, _)) = encoded(encoding & 0x0f, p, false)
                && length > 0
            {
                functions.push((begin, begin + length));
            }
        }
        o = end;
    }
    functions
}

/// The first bytes of the functions that a Mach-O file lists in its load command
/// `LC_FUNCTION_STARTS`, every function, leaves too, as offsets from its segment `__TEXT`.
fn function_starts(file: &object::File<'_>) -> Vec<u64> {
    fn of<'data, Mach: object::read::macho::MachHeader, R: object::ReadRef<'data>>(
        file: &object::read::macho::MachOFile<'data, Mach, R>,
    ) -> Vec<u64> {
        let text = file
            .segments()
            .find(|s| s.name() == Ok(Some("__TEXT")))
            .map(|s| s.address());
        let (Some(text), Ok(mut commands)) = (text, file.macho_load_commands()) else {
            return Vec::new();
        };
        let mut starts = Vec::new();
        while let Ok(Some(command)) = commands.next() {
            let Ok(object::read::macho::LoadCommandVariant::LinkeditData(data)) = command.variant()
            else {
                continue;
            };
            let Ok(mut iter) = data.function_starts(file.endian(), file.data(), text) else {
                continue;
            };
            while let Ok(Some(start)) = iter.next() {
                starts.push(start);
            }
        }
        starts
    }
    match file {
        object::File::MachO32(file) => of(file),
        object::File::MachO64(file) => of(file),
        _ => Vec::new(),
    }
}

/// The functions of the table of exceptions of a Windows image (`.pdata`), from their first byte to
/// their end: entries of 12 bytes on x86-64, a start, an end and unwinding data, and of 8 on
/// AArch64, a start and either a length in words packed with the unwinding data or the address of
/// a record (`.xdata`) whose first word gives it.
fn runtime_functions(file: &object::File<'_>, arch: Arch) -> Vec<(u64, u64)> {
    let Some(pdata) = file.section_by_name(".pdata") else {
        return Vec::new();
    };
    let Ok(bytes) = pdata.data() else {
        return Vec::new();
    };
    let base = file.relative_address_base();
    let word = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    // A word of the image at a relative address.
    let at = |rva: u32| -> Option<u32> {
        let address = base + u64::from(rva);
        file.sections().find_map(|s| {
            let offset = address.checked_sub(s.address())?;
            let data = s.data().ok()?;
            let o = usize::try_from(offset).ok()?;
            data.get(o..o + 4).map(word)
        })
    };
    match arch {
        Arch::X86_64Windows => bytes
            .as_chunks::<12>()
            .0
            .iter()
            .map(|e| {
                (
                    base + u64::from(word(&e[0..4])),
                    base + u64::from(word(&e[4..8])),
                )
            })
            .filter(|(begin, end)| begin < end)
            .collect(),
        Arch::Aarch64 => bytes
            .as_chunks::<8>()
            .0
            .iter()
            .filter_map(|e| {
                let (begin, unwind) = (word(&e[0..4]), word(&e[4..8]));
                let words = match unwind & 3 {
                    1 | 2 => (unwind >> 2) & 0x7ff,
                    0 => at(unwind)? & 0x3_ffff,
                    _ => return None,
                };
                let begin = base + u64::from(begin);
                (words > 0).then_some((begin, begin + 4 * u64::from(words)))
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// The helpers that a Windows image calls by code of its own: the thunks that jump through a slot
/// of the import address table of a helper (`jmp qword ptr [rip + slot]` on x86-64, `adrp x16`,
/// `ldr x16` and `br x16` on AArch64), which a call of a function that the compiler did not take
/// as imported reaches, and the probe of the stack that a function with a large frame calls first:
/// in an image of MSVC, which names no function but its exports, by the code that calls it, `mov
/// eax, size`, the call and `sub rsp, rax` on x86-64, and `mov x15, size`, the call and `sub sp,
/// sp, x15, uxtx #4` on AArch64.
fn windows_thunks(
    file: &object::File<'_>,
    arch: Arch,
    slots: &BTreeMap<u64, Helper>,
    functions: &BTreeMap<u64, (&str, &[u8])>,
) -> Vec<(u64, Helper)> {
    let mut found = Vec::new();
    for section in file.sections() {
        if section.kind() != object::SectionKind::Text {
            continue;
        }
        let Ok(bytes) = section.data() else { continue };
        let start = section.address();
        let word =
            |k: usize| u32::from_le_bytes([bytes[k], bytes[k + 1], bytes[k + 2], bytes[k + 3]]);
        match arch {
            Arch::X86_64Windows => {
                for k in 0..bytes.len().saturating_sub(5) {
                    if bytes[k] != 0xff || bytes[k + 1] != 0x25 {
                        continue;
                    }
                    let disp = word(k + 2) as i32;
                    let slot = (start + k as u64 + 6).wrapping_add(disp as i64 as u64);
                    if let Some(&h) = slots.get(&slot) {
                        found.push((start + k as u64, h));
                    }
                }
            }
            Arch::Aarch64 => {
                for k in (0..bytes.len().saturating_sub(11)).step_by(4) {
                    let (adrp, ldr, br) = (word(k), word(k + 4), word(k + 8));
                    if adrp & 0x9f00_001f != 0x9000_0010
                        || ldr & 0xffc0_03ff != 0xf940_0210
                        || br != 0xd61f_0200
                    {
                        continue;
                    }
                    let pc = start + k as u64;
                    let imm = (((adrp >> 5) & 0x7_ffff) << 2) | ((adrp >> 29) & 3);
                    let imm = (i64::from(imm) << 43) >> 31;
                    let page = (pc & !0xfff).wrapping_add(imm as u64);
                    let slot = page + u64::from((ldr >> 10) & 0xfff) * 8;
                    if let Some(&h) = slots.get(&slot) {
                        found.push((pc, h));
                    }
                }
            }
            _ => {}
        }
    }
    // In the prologue, after the pushes of the registers that the function keeps.
    for (&address, &(_, code)) in functions {
        let prologue = &code[..code.len().min(64)];
        let target = match arch {
            Arch::X86_64Windows => (0..prologue.len().saturating_sub(12)).find_map(|k| {
                let c = &prologue[k..];
                (c[0] == 0xb8 && c[5] == 0xe8 && c[10..13] == [0x48, 0x29, 0xc4]).then(|| {
                    let rel = i32::from_le_bytes([c[6], c[7], c[8], c[9]]);
                    (address + k as u64 + 10).wrapping_add(rel as i64 as u64)
                })
            }),
            Arch::Aarch64 => (0..prologue.len().saturating_sub(11))
                .step_by(4)
                .find_map(|k| {
                    let w = |o: usize| {
                        u32::from_le_bytes([
                            prologue[k + o],
                            prologue[k + o + 1],
                            prologue[k + o + 2],
                            prologue[k + o + 3],
                        ])
                    };
                    let (mov, bl, sub) = (w(0), w(4), w(8));
                    (mov & 0xffe0_001f == 0xd280_000f
                        && bl >> 26 == 0b10_0101
                        && sub == 0xcb2f_73ff)
                        .then(|| {
                            let imm = ((bl & 0x3ff_ffff) as i64) << 38 >> 36;
                            (address + k as u64 + 4).wrapping_add(imm as u64)
                        })
                }),
            _ => None,
        };
        let Some(target) = target else { continue };
        found.push((target, Helper::Probe));
    }
    found
}

/// The entries of a procedure linkage table of RISC-V that jump through one of `slots`, with the
/// names of their functions: `auipc t3, hi` and then `ld t3, lo(t3)`, or `lw` on RV32, at the start
/// of each entry of 16 bytes, after a header of 32. Addresses of RV32 wrap at 32 bits.
fn riscv_plt(
    start: u64,
    bytes: &[u8],
    slots: &BTreeMap<u64, String>,
    is_64: bool,
) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    for k in (0..bytes.len().saturating_sub(7)).step_by(4) {
        let word =
            |o: usize| u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]);
        let (auipc, load) = (word(k), word(k + 4));
        // auipc t3 (x28), then lw or ld t3, imm(t3)
        if auipc & 0xfff != 0xe17 || load & 0x000f_efff != 0x000e_2e03 {
            continue;
        }
        let pc = start + k as u64;
        let high = i64::from((auipc & 0xffff_f000) as i32);
        let low = i64::from((load as i32) >> 20);
        let mut slot = pc.wrapping_add(high.wrapping_add(low) as u64);
        if !is_64 {
            slot &= 0xffff_ffff;
        }
        if let Some(name) = slots.get(&slot) {
            found.push((pc, name.clone()));
        }
    }
    found
}

/// The entries of a procedure linkage table of 32-bit Arm that jump through one of `slots`, with
/// the names of their functions: A32 entries that build the address of the slot in ip from the pc,
/// by two or three `add` of rotated immediates as GNU ld writes them or by `movw`, `movt` and `add
/// ip, ip, pc` as LLD does, and load the pc from it, and the Thumb stubs `bx pc` and `nop` that GNU
/// ld puts before an entry that Thumb code calls.
fn arm_plt(start: u64, bytes: &[u8], slots: &BTreeMap<u64, String>) -> Vec<(u64, String)> {
    let mut found = Vec::new();
    let mut ip: Option<(u64, u64)> = None;
    let mut stub = None;
    let mut k = 0;
    while k + 4 <= bytes.len() {
        let at = start + k as u64;
        let half = u16::from_le_bytes([bytes[k], bytes[k + 1]]);
        // `bx pc` and `nop`, a Thumb stub that goes on to the A32 entry after it
        if half == 0x4778 && k + 4 <= bytes.len() {
            stub = Some(at);
            k += 4;
            continue;
        }
        let w = u32::from_le_bytes([bytes[k], bytes[k + 1], bytes[k + 2], bytes[k + 3]]);
        let rotated = (w & 0xff).rotate_right(2 * ((w >> 8) & 15)) as u64;
        let imm16 = ((w >> 4) & 0xf000 | (w & 0xfff)) as u64;
        let pc = at + 8;
        ip = match w & 0xffff_f000 {
            // add ip, pc, #imm: the start of an entry
            0xe28f_c000 => Some((at, pc.wrapping_add(rotated))),
            // add ip, ip, #imm
            0xe28c_c000 => ip.map(|(s, v)| (s, v.wrapping_add(rotated))),
            // ldr pc, [ip, #imm]!
            0xe5bc_f000 => {
                if let Some((s, v)) = ip {
                    let slot = v.wrapping_add(u64::from(w & 0xfff));
                    if let Some(name) = slots.get(&slot) {
                        found.push((s, name.clone()));
                        found.extend(stub.map(|t| (t, name.clone())));
                    }
                }
                stub = None;
                None
            }
            _ => match w & 0xfff0_f000 {
                // movw ip, #imm16: the start of an entry
                0xe300_c000 => Some((at, imm16)),
                // movt ip, #imm16
                0xe340_c000 => ip.map(|(s, v)| (s, (v & 0xffff) | imm16 << 16)),
                _ if w == 0xe08c_c00f => ip.map(|(s, v)| (s, v.wrapping_add(pc) & 0xffff_ffff)),
                // ldr pc, [ip]
                _ if w == 0xe59c_f000 => {
                    if let Some((s, v)) = ip
                        && let Some(name) = slots.get(&v)
                    {
                        found.push((s, name.clone()));
                        found.extend(stub.map(|t| (t, name.clone())));
                    }
                    stub = None;
                    None
                }
                _ => ip,
            },
        };
        k += 4;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The words of `instructions` in little-endian bytes.
    fn words(instructions: &[u32]) -> Vec<u8> {
        instructions.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn the_entries_of_an_arm_plt_name_their_functions() {
        let slots = BTreeMap::from([
            (0x1_112b, "memcpy".to_string()),
            (0x2_0040, "memset".to_string()),
        ]);
        // GNU ld: `add ip, pc, #0, 12`, `add ip, ip, #0x10000` and `ldr pc, [ip, #0x123]!`, an entry
        // at 0x1000 whose slot is 0x1008 + 0x10000 + 0x123. Then the Thumb stub `bx pc` and `nop`
        // of the next entry, and LLD's `movw ip, #0x0040`, `movt ip, #2`, `add ip, ip, pc` and `ldr
        // pc, [ip]`, whose slot is 0x20040 plus the pc of the `add`, which it then holds, so
        // 0x2_0040 less it.
        let mut bytes = words(&[0xe28f_c600, 0xe28c_ca10, 0xe5bc_f123]);
        bytes.extend([0x78, 0x47, 0xc0, 0x46]);
        let add = 0x1000 + bytes.len() as u64 + 8;
        let offset = (0x2_0040 - (add + 8)) as u32;
        bytes.extend(words(&[
            0xe300_c000 | (offset & 0xf000) << 4 | offset & 0xfff,
            0xe340_c000 | (offset >> 28) << 16 | (offset >> 16) & 0xfff,
            0xe08c_c00f,
            0xe59c_f000,
        ]));
        let found = arm_plt(0x1000, &bytes, &slots);
        assert_eq!(
            found,
            [
                (0x1000, "memcpy".to_string()),
                (0x1010, "memset".to_string()),
                (0x100c, "memset".to_string()),
            ]
        );
    }

    #[test]
    fn the_entries_of_a_risc_v_plt_name_their_functions() {
        // auipc t3, 0x2 and ld t3, 0x10(t3) at 0x1020: the slot is 0x1020 + 0x2000 + 0x10, and
        // on RV32 lw t3, -0x10(t3) at 0x80000000 with auipc t3, 0x80000 wraps to 0xfffffff0.
        let slots = BTreeMap::from([(0x3030, "memcpy".to_string())]);
        let mut bytes = std::vec![0; 32];
        bytes.extend(words(&[0x0000_2e17, 0x010e_3e03, 0x000e_0367, 0x0000_0013]));
        assert_eq!(
            riscv_plt(0x1000, &bytes, &slots, true),
            [(0x1020, "memcpy".to_string())]
        );
        let slots = BTreeMap::from([(0xffff_fff0, "memset".to_string())]);
        let bytes = words(&[0x8000_0e17, 0xff0e_2e03, 0x000e_0367, 0x0000_0013]);
        assert_eq!(
            riscv_plt(0x8000_0000, &bytes, &slots, false),
            [(0x8000_0000, "memset".to_string())]
        );
    }

    /// A function that loads a secret, panics on a public condition and then branches on the
    /// secret, and a callee at 0x2000 that branches on a secret too: called by the name of a panic,
    /// the callee is not followed and the path ends at the call, so neither branch is a finding,
    /// while under another name both are. On x86-64, AArch64 and RISC-V 64.
    #[test]
    fn a_call_of_a_panic_ends_the_path() {
        let x86 = (
            Arch::X86_64,
            std::vec![
                0x48, 0x8b, 0x07, // 1000: mov rax, qword ptr [rdi]
                0x48, 0x39, 0xf2, // 1003: cmp rdx, rsi
                0x75, 0x01, // 1006: jne 0x1009
                0xc3, // 1008: ret
                0xe8, 0xf2, 0x0f, 0x00, 0x00, // 1009: call 0x2000
                0x48, 0x85, 0xc0, // 100e: test rax, rax
                0x74, 0x01, // 1011: je 0x1014
                0x90, // 1013: nop
                0xc3, // 1014: ret
            ],
            std::vec![0x48, 0x8b, 0x07, 0x48, 0x85, 0xc0, 0x74, 0x01, 0x90, 0xc3],
            [0x1011, 0x2006],
        );
        let a64 = (
            Arch::Aarch64,
            words(&[
                0xf940_0008, // 1000: ldr x8, [x0]
                0xeb02_003f, // 1004: cmp x1, x2
                0x5400_0041, // 1008: b.ne 0x1010
                0xd65f_03c0, // 100c: ret
                0x9400_03fc, // 1010: bl 0x2000
                0xf100_011f, // 1014: cmp x8, #0
                0x5400_0040, // 1018: b.eq 0x1020
                0xd503_201f, // 101c: nop
                0xd65f_03c0, // 1020: ret
            ]),
            words(&[
                0xf940_0008,
                0xf100_011f,
                0x5400_0040,
                0xd503_201f,
                0xd65f_03c0,
            ]),
            [0x1018, 0x2008],
        );
        let rv64 = (
            Arch::Riscv64,
            words(&[
                0x0005_3283, // 1000: ld t0, 0(a0)
                0x00c5_9463, // 1004: bne a1, a2, 0x100c
                0x0000_8067, // 1008: ret
                0x7f50_00ef, // 100c: jal ra, 0x2000
                0x0002_8463, // 1010: beqz t0, 0x1018
                0x0000_0013, // 1014: nop
                0x0000_8067, // 1018: ret
            ]),
            words(&[0x0005_3283, 0x0002_8463, 0x0000_0013, 0x0000_8067]),
            [0x1010, 0x2004],
        );
        for (arch, code, callee, branches) in [x86, a64, rv64] {
            for (name, expected) in [
                ("_ZN4core9panicking5panic17h0123456789abcdefE", Vec::new()),
                (
                    "_ZN6helper17h0123456789abcdefE",
                    branches.iter().map(|&a| (a, Kind::Branch)).collect(),
                ),
            ] {
                let resolve = |target: u64| {
                    (target == 0x2000).then(|| Callee {
                        name,
                        code: &callee,
                        address: 0x2000,
                    })
                };
                let mut found: Vec<(u64, Kind)> =
                    check_with(arch, &code, 0x1000, &resolve, &|_| None, &|_, _| None)
                        .iter()
                        .map(|f| (f.address, f.kind))
                        .collect();
                found.sort();
                assert_eq!(found, expected, "{arch:?} {name}");
            }
        }
    }

    /// The mark is known by the name that `ctgrind` exports it under since 0.2.7, built from this
    /// crate's version as `ctgrind` builds it, and from other versions, and by the mangled name of
    /// 0.2.6, and a name that only starts like it is no mark.
    #[test]
    fn the_mark_is_known_by_its_exported_name() {
        let is_mark = |name: &str| matches!(Helper::named(name), Some(Helper::Mark { .. }));
        assert!(is_mark(concat!(
            "side_channel_toolkit_asmcheck_mark_",
            env!("CARGO_PKG_VERSION_MAJOR"),
            "_",
            env!("CARGO_PKG_VERSION_MINOR")
        )));
        assert!(is_mark("side_channel_toolkit_asmcheck_mark_1_0"));
        assert!(is_mark(
            "_ZN20side_channel_toolkit7ctgrind13asmcheck_mark17h0123456789abcdefE"
        ));
        assert!(!is_mark("side_channel_toolkit_asmcheck_marker"));
    }

    /// A `udf` of 32-bit Arm traps: the path ends there, in A32, where yaxpeax-arm decodes no
    /// `udf`, and in Thumb, so that a branch after it on a secret is no finding, and the trap
    /// itself no undecodable bytes (0.2.7: the checks of `fault::arm::eq_slices` skip a `udf`).
    #[test]
    fn a_udf_of_arm_ends_the_path() {
        let words: [u32; 6] = [
            0xe5d0_1000, // 0: ldrb r1, [r0]
            0xe351_0000, // 4: cmp r1, #0
            0xe7f0_00f0, // 8: udf #0
            0x0a00_0000, // c: beq 0x14
            0xe1a0_0000, // 10: mov r0, r0
            0xe12f_ff1e, // 14: bx lr
        ];
        let a32: std::vec::Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let thumb = [
            0x01, 0x78, // 0: ldrb r1, [r0]
            0x00, 0x29, // 2: cmp r1, #0
            0x00, 0xde, // 4: udf #0
            0x00, 0xd0, // 6: beq 0xa
            0x00, 0xbf, // 8: nop
            0x70, 0x47, // a: bx lr
        ];
        for (arch, code) in [(Arch::Arm, &a32[..]), (Arch::Thumb, &thumb[..])] {
            let found: std::vec::Vec<Kind> =
                check_with(arch, code, 0, &|_| None, &|_| None, &|_, _| None)
                    .iter()
                    .map(|f| f.kind)
                    .collect();
            assert_eq!(found, [], "{arch:?}");
        }
    }

    /// The same on Windows, whose convention passes `public` in r8, where LLVM writes its low
    /// byte alone, `mov r8b, 1`, over the third argument: the mark reads that byte (0.2.7).
    #[test]
    fn a_mark_of_ctgrind_reads_its_flag_in_the_low_byte() {
        let code = |byte: [u8; 3], public: u8| {
            let mut code = std::vec![0x48, 0x83, 0xec, 0x08]; // 0: sub rsp, 0x8
            code.extend(byte); // 4: mov al, byte ptr [rcx], or mov al, 0x5 with a nop
            code.extend([
                0x88, 0x04, 0x24, // 7: mov byte ptr [rsp], al
                0x48, 0x8d, 0x0c, 0x24, // a: lea rcx, [rsp]
                0xba, 0x01, 0x00, 0x00, 0x00, // e: mov edx, 0x1
                0x41, 0xb0, public, // 13: mov r8b, public
                0xe8, 0x00, 0x00, 0x00, 0x00, // 16: call the mark
                0x80, 0x3c, 0x24, 0x00, // 1b: cmp byte ptr [rsp], 0x0
                0x74, 0x01, // 1f: je 0x22
                0x90, // 21: nop
                0x48, 0x83, 0xc4, 0x08, // 22: add rsp, 0x8
                0xc3, // 26: ret
            ]);
            code
        };
        let mark = |at: u64, _: u64| {
            (at == 0x16)
                .then(|| Helper::named("side_channel_toolkit_asmcheck_mark_0_2"))
                .flatten()
                .map(Site::Helper)
        };
        let run = |code: &[u8]| -> Vec<(u64, Kind)> {
            check_with(Arch::X86_64Windows, code, 0, &|_| None, &|_| None, &mark)
                .iter()
                .map(|f| (f.address, f.kind))
                .collect()
        };
        let secret_byte = [0x8a, 0x01, 0x90];
        let constant = [0xb0, 0x05, 0x90];
        assert_eq!(run(&code(secret_byte, 1)), []);
        assert_eq!(run(&code(constant, 0)), [(0x1f, Kind::Branch)]);
    }

    /// The marks of `ctgrind` in a build with `--cfg side_channel_toolkit_asmcheck`: a byte of
    /// the secret declassified on the stack, then compared, is no finding, and a constant marked
    /// secret there is one. Without the mark, a call of a function that the analysis does not know.
    #[test]
    fn a_mark_of_ctgrind_declassifies_or_makes_secret() {
        let code = |byte: [u8; 3], public: u8| {
            let mut code = std::vec![0x48, 0x83, 0xec, 0x08]; // 0: sub rsp, 0x8
            code.extend(byte); // 4: mov al, byte ptr [rdi], or mov al, 0x5 with a nop
            code.extend([
                0x88, 0x04, 0x24, // 7: mov byte ptr [rsp], al
                0x48, 0x89, 0xe7, // a: mov rdi, rsp
                0xbe, 0x01, 0x00, 0x00, 0x00, // d: mov esi, 0x1
                0xba, public, 0x00, 0x00, 0x00, // 12: mov edx, public
                0xe8, 0x00, 0x00, 0x00, 0x00, // 17: call the mark
                0x80, 0x3c, 0x24, 0x00, // 1c: cmp byte ptr [rsp], 0x0
                0x74, 0x01, // 20: je 0x23
                0x90, // 22: nop
                0x48, 0x83, 0xc4, 0x08, // 23: add rsp, 0x8
                0xc3, // 27: ret
            ]);
            code
        };
        let mark = |at: u64, _: u64| {
            (at == 0x17)
                .then(|| {
                    Helper::named(
                        "_ZN20side_channel_toolkit7ctgrind13asmcheck_mark17h0123456789abcdefE",
                    )
                })
                .flatten()
                .map(Site::Helper)
        };
        let run = |code: &[u8], helper: &Helpers<'_>| -> Vec<(u64, Kind)> {
            check_with(Arch::X86_64, code, 0, &|_| None, &|_| None, helper)
                .iter()
                .map(|f| (f.address, f.kind))
                .collect()
        };
        let secret_byte = [0x8a, 0x07, 0x90];
        let constant = [0xb0, 0x05, 0x90];
        assert_eq!(run(&code(secret_byte, 1), &mark), []);
        assert_eq!(run(&code(constant, 1), &mark), []);
        assert_eq!(run(&code(constant, 0), &mark), [(0x20, Kind::Branch)]);
        assert_eq!(
            run(&code(secret_byte, 1), &|_, _| None),
            [(0x17, Kind::Call), (0x20, Kind::Branch)]
        );
    }

    /// The probe of the stack of Windows, which a frame larger than a page calls with its size in
    /// rax before it subtracts rax from rsp: known as a probe, the size stays and the frame stays
    /// exact, so that a public word of it stays public beside a secret one. Without, a call that
    /// the analysis does not follow, after which neither the argument nor the frame is known.
    /// Under the Windows convention on x86-64: the first argument in rcx.
    #[test]
    fn a_probe_of_the_stack_of_windows_keeps_the_size() {
        let code = [
            0x53, // 0: push rbx
            0xb8, 0x00, 0x20, 0x00, 0x00, // 1: mov eax, 0x2000
            0xe8, 0x00, 0x00, 0x00, 0x00, // 6: call the probe
            0x48, 0x29, 0xc4, // b: sub rsp, rax
            0x8a, 0x01, // e: mov al, byte ptr [rcx]
            0x88, 0x04, 0x24, // 10: mov byte ptr [rsp], al
            0x48, 0xc7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00,
            0x00, // 13: mov qword ptr [rsp + 8], 0
            0x48, 0x83, 0x7c, 0x24, 0x08, 0x00, // 1c: cmp qword ptr [rsp + 8], 0
            0x74, 0x01, // 22: je 0x25
            0x90, // 24: nop
            0x48, 0x81, 0xc4, 0x00, 0x20, 0x00, 0x00, // 25: add rsp, 0x2000
            0x5b, // 2c: pop rbx
            0xc3, // 2d: ret
        ];
        let probe = |at: u64, _: u64| (at == 6).then_some(Site::Helper(Helper::Probe));
        let found = |helper: &Helpers<'_>| -> Vec<(u64, Kind)> {
            check_with(Arch::X86_64Windows, &code, 0, &|_| None, &|_| None, helper)
                .iter()
                .map(|f| (f.address, f.kind))
                .collect()
        };
        assert_eq!(found(&probe), []);
        assert_eq!(
            found(&|_, _| None),
            [
                (0x6, Kind::Call),
                (0xe, Kind::Address),
                (0x22, Kind::Branch)
            ]
        );
        assert_eq!(Helper::named("___chkstk_ms"), Some(Helper::Probe));

        // On AArch64: the size in units of 16 bytes in x15, and `sub sp, sp, x15, uxtx #4`.
        let words: [u32; 13] = [
            0xa9bf_7bfd, // 0: stp x29, x30, [sp, #-16]!
            0xd280_400f, // 4: mov x15, #0x200
            0x9400_0000, // 8: bl the probe
            0xcb2f_73ff, // c: sub sp, sp, x15, uxtx #4
            0x3940_0008, // 10: ldrb w8, [x0]
            0x3900_03e8, // 14: strb w8, [sp]
            0xf900_07ff, // 18: str xzr, [sp, #8]
            0xf940_07e9, // 1c: ldr x9, [sp, #8]
            0xb400_0049, // 20: cbz x9, 0x28
            0xd503_201f, // 24: nop
            0x9140_0bff, // 28: add sp, sp, #0x2, lsl #12
            0xa8c1_7bfd, // 2c: ldp x29, x30, [sp], #16
            0xd65f_03c0, // 30: ret
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let probe = |at: u64, _: u64| (at == 8).then_some(Site::Helper(Helper::Probe));
        let found = |helper: &Helpers<'_>| -> Vec<(u64, Kind)> {
            check_with(Arch::Aarch64, &code, 0, &|_| None, &|_| None, helper)
                .iter()
                .map(|f| (f.address, f.kind))
                .collect()
        };
        assert_eq!(found(&probe), []);
        assert_eq!(
            found(&|_, _| None),
            [
                (0x8, Kind::Call),
                (0x10, Kind::Address),
                (0x20, Kind::Branch)
            ]
        );
    }

    #[test]
    fn a_panic_diverges() {
        for name in [
            "_ZN4core9panicking5panic17h0123456789abcdefE",
            "_RNvNtCsiK91Hj7JRZu_4core9panicking13assert_failed",
            "_ZN4core6option13unwrap_failed17h0123456789abcdefE",
            "_ZN4core5slice5index24slice_end_index_len_fail17h0123456789abcdefE",
        ] {
            assert!(diverges(name), "{name}");
        }
        for name in [
            "_ZN3std9panicking3try17h0123456789abcdefE",
            "_ZN4core5slice5index5index17h0123456789abcdefE",
            "memcpy",
        ] {
            assert!(!diverges(name), "{name}");
        }
    }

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
