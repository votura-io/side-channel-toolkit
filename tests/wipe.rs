//! The wiping of `wipe`: every byte of every length and alignment and nothing around it, the
//! whole allocation of a vector, the drops of `Scratch` and `Secret` and what `SecretVec` leaves
//! behind, which go back to the allocator as zeros with the feature `zeroize` and untouched
//! without it, and the stack that functions leave and `wipe_stack` overwrites.

#![cfg(feature = "std")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    sync::{
        Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};

use side_channel_toolkit::wipe::{self, Bytes, ENABLED, Scratch, Secret, SecretVec};

/// The system allocator, which notes whether the block at [`WATCH`] is all zeros when it is
/// freed.
struct Inspect;

/// The address of the block to inspect, or 0.
static WATCH: AtomicUsize = AtomicUsize::new(0);
/// What the inspection found: [`UNSEEN`], [`ZERO`] or [`NONZERO`].
static FOUND: AtomicU8 = AtomicU8::new(UNSEEN);
/// One inspection at a time, since the tests run on several threads.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
const UNSEEN: u8 = 0;
const ZERO: u8 = 1;
const NONZERO: u8 = 2;
const OFF: u8 = 3;

thread_local! {
    /// What the inspection of every block that this thread frees found, or [`OFF`].
    static EVERY: Cell<u8> = const { Cell::new(OFF) };
}

/// Whether `len` bytes at `ptr` are all zero.
///
/// # Safety
/// The bytes are allocated and initialized.
unsafe fn all_zero(ptr: *const u8, len: usize) -> bool {
    // SAFETY: the caller's promise.
    unsafe { core::slice::from_raw_parts(ptr, len) }
        .iter()
        .all(|&b| b == 0)
}

// SAFETY: every call goes to the system allocator unchanged, and `dealloc` only reads the block
// that it is given before it frees it.
unsafe impl GlobalAlloc for Inspect {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promises, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let every = EVERY.try_with(Cell::get).unwrap_or(OFF);
        if ptr as usize == WATCH.load(Ordering::SeqCst) || every != OFF {
            // SAFETY: the block is still allocated and `layout.size()` bytes long, and the tests
            // watch only blocks whose bytes are all initialized.
            let found = if unsafe { all_zero(ptr, layout.size()) } {
                ZERO
            } else {
                NONZERO
            };
            if every == OFF {
                let _ = FOUND.compare_exchange(UNSEEN, found, Ordering::SeqCst, Ordering::SeqCst);
            } else if every != NONZERO {
                EVERY.with(|e| e.set(found));
            }
        }
        // SAFETY: the caller's promises, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Inspect = Inspect;

/// Drops `value`, whose heap block starts at `block`, and tells whether the block was all zeros
/// when it went back to the allocator.
fn zero_when_freed<T>(value: T, block: *const u8) -> bool {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    FOUND.store(UNSEEN, Ordering::SeqCst);
    WATCH.store(block as usize, Ordering::SeqCst);
    drop(value);
    WATCH.store(0, Ordering::SeqCst);
    match FOUND.load(Ordering::SeqCst) {
        ZERO => true,
        NONZERO => false,
        _ => panic!("the block was not freed"),
    }
}

/// Runs `f` and tells whether every block that this thread freed meanwhile was all zeros, or
/// `None` if it freed none. The blocks must be initialized in full: a vector that grows only when
/// it is full.
fn freed_as_zeros(f: impl FnOnce()) -> Option<bool> {
    EVERY.with(|e| e.set(UNSEEN));
    f();
    match EVERY.with(|e| e.replace(OFF)) {
        ZERO => Some(true),
        NONZERO => Some(false),
        _ => None,
    }
}

/// Every byte of every length and alignment is zero after a wipe, and nothing around it moves.
#[test]
fn wipe_clears_every_byte_and_no_other() {
    let mut buffer = [0xa5u8; 64];
    for start in 0..9 {
        for len in 0..40 {
            buffer.fill(0xa5);
            wipe::wipe(&mut buffer[start..start + len]);
            for (i, &b) in buffer.iter().enumerate() {
                let inside = (start..start + len).contains(&i);
                assert_eq!(b, if inside { 0 } else { 0xa5 }, "{start} {len} {i}");
            }
        }
    }
}

/// The same for buffers of the size that `memset` writes with its widest stores.
#[test]
fn wipe_clears_large_buffers() {
    let mut buffer = vec![0xa5u8; 200_000];
    for (start, len) in [(0, 167_936), (3, 167_936), (5, 199_990), (1, 65_537)] {
        buffer.fill(0xa5);
        wipe::wipe(&mut buffer[start..start + len]);
        assert!(buffer[..start].iter().all(|&b| b == 0xa5), "{start} {len}");
        assert!(
            buffer[start..start + len].iter().all(|&b| b == 0),
            "{start} {len}"
        );
        assert!(
            buffer[start + len..].iter().all(|&b| b == 0xa5),
            "{start} {len}"
        );
    }
}

/// Not a check: prints how long a wipe takes, against the volatile writes of eight bytes that
/// `wipe` made up to 0.2.2 and the volatile writes of one element at a time with which `zeroize`
/// wipes the arrays and vectors that a `Secret` holds, the median of 30 rounds at an unaligned
/// start. `cargo test --release --test wipe -- --ignored --nocapture wipe_speed`
#[test]
#[ignore]
fn wipe_speed() {
    /// What `zeroize` does to the elements of an array or a vector.
    #[inline(never)]
    fn per_element(bytes: &mut [u8]) {
        zeroize::Zeroize::zeroize(&mut bytes.iter_mut());
    }
    /// The fill of 0.2.2.
    #[inline(never)]
    fn volatile(bytes: &mut [u8]) {
        let (ptr, len) = (bytes.as_mut_ptr(), bytes.len());
        let head = ptr.align_offset(8).min(len);
        let words = (len - head) / 8;
        // SAFETY: every write stays in the slice, and the words are aligned, from `head` on.
        unsafe {
            for i in 0..head {
                ptr.add(i).write_volatile(0);
            }
            let middle = ptr.add(head).cast::<u64>();
            for i in 0..words {
                middle.add(i).write_volatile(0);
            }
            for i in head + 8 * words..len {
                ptr.add(i).write_volatile(0);
            }
        }
        std::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
    fn median(mut ns: Vec<f64>) -> f64 {
        ns.sort_by(f64::total_cmp);
        ns[ns.len() / 2]
    }
    println!(
        "{:>9} {:>12} {:>12} {:>12}",
        "bytes", "0.2.2 ns", "wipe ns", "zeroize ns"
    );
    for len in [32, 256, 4096, 52_224, 84_992, 167_936, 1 << 20] {
        let mut buffer = vec![0xa5u8; len + 3];
        let reps = (4_000_000 / len).clamp(20, 100_000);
        let (mut old, mut new, mut each) = (Vec::new(), Vec::new(), Vec::new());
        for round in 0..31 {
            let start = std::time::Instant::now();
            for _ in 0..reps {
                volatile(std::hint::black_box(&mut buffer[3..]));
            }
            let a = start.elapsed().as_nanos() as f64 / reps as f64;
            let start = std::time::Instant::now();
            for _ in 0..reps {
                wipe::wipe(std::hint::black_box(&mut buffer[3..]));
            }
            let b = start.elapsed().as_nanos() as f64 / reps as f64;
            let start = std::time::Instant::now();
            for _ in 0..reps {
                per_element(std::hint::black_box(&mut buffer[3..]));
            }
            let c = start.elapsed().as_nanos() as f64 / reps as f64;
            if round > 0 {
                old.push(a);
                new.push(b);
                each.push(c);
            }
        }
        println!(
            "{len:>9} {:>12.1} {:>12.1} {:>12.1}",
            median(old),
            median(new),
            median(each)
        );
    }
    // Wipes of a size that the caller knows, as of a key in an array, which the compiler can
    // turn into a few stores where the wipe is inlined into its caller.
    let mut keys = [[0xa5u8; 32]; 64];
    let mut each = Vec::new();
    for round in 0..31 {
        let start = std::time::Instant::now();
        for _ in 0..20_000 {
            for key in keys.iter_mut() {
                wipe::wipe(std::hint::black_box(key));
            }
        }
        if round > 0 {
            each.push(start.elapsed().as_nanos() as f64 / (20_000.0 * 64.0));
        }
    }
    println!("wipe of a [u8; 32]: {:.2} ns", median(each));
}

/// A wiped vector is empty, and its allocation, spare capacity included, is zero.
#[test]
fn wipe_vec_clears_the_allocation() {
    let mut v: Vec<u32> = Vec::with_capacity(37);
    v.extend(1..=20);
    let (ptr, capacity) = (v.as_ptr(), v.capacity());
    wipe::wipe_vec(&mut v);
    assert!(v.is_empty());
    assert_eq!((v.as_ptr(), v.capacity()), (ptr, capacity));
    // SAFETY: the allocation is still `capacity` elements, now written with zeros.
    let all = unsafe { core::slice::from_raw_parts(ptr, capacity) };
    assert!(all.iter().all(|&x| x == 0));
}

/// A `Scratch` buffer goes back to the allocator as zeros with the feature `zeroize`, and as it
/// was without it.
#[test]
fn scratch_is_wiped_on_drop_with_the_feature() {
    let mut scratch = Scratch::zeroed(100);
    scratch.fill(0xa5);
    let block = scratch.as_ptr();
    assert_eq!(zero_when_freed(scratch, block), ENABLED);
}

/// So does the vector inside a `Secret`.
#[test]
fn secret_is_wiped_on_drop_with_the_feature() {
    let v = vec![0xa5u8; 64];
    assert_eq!(
        v.len(),
        v.capacity(),
        "every byte of the block is initialized"
    );
    let block = v.as_ptr();
    assert_eq!(zero_when_freed(Secret::new(v), block), ENABLED);
}

/// So does a `Bytes` inside a `Secret`, which `wipe` wipes and not `zeroize` one byte at a time.
#[test]
fn secret_bytes_are_wiped_on_drop_with_the_feature() {
    let secret = Box::new(Secret::new(Bytes([0xa5u8; 64])));
    let block = (&**secret as *const Bytes<64>).cast::<u8>();
    assert_eq!(zero_when_freed(secret, block), ENABLED);
}

/// A `Bytes` derefs to its array, starts as zeros and does not print its value.
#[test]
fn bytes_deref_and_hide_their_value() {
    let mut key = Secret::new(Bytes::from([7u8; 4]));
    key[0] = 1;
    assert_eq!(**key, [1, 7, 7, 7]);
    assert_eq!(format!("{:?}", *key), "Bytes<4>(<redacted>)");
    let mut bytes = Bytes::<4>::default();
    assert_eq!(*bytes, [0; 4]);
    bytes[2] = 9;
    zeroize::Zeroize::zeroize(&mut bytes);
    assert_eq!(*bytes, [0; 4]);
}

/// A `SecretVec` wipes the allocations that it moves out of, the places of the values that it
/// drops, and its allocation when it is dropped, with the feature `zeroize`.
#[test]
fn secret_vec_wipes_what_it_leaves() {
    const PAINT: u32 = 0xa5a5_a5a5;
    let mut v = SecretVec::with_capacity(4);
    v.extend_from_slice(&[PAINT; 4]);
    assert_eq!(freed_as_zeros(|| v.push(1)), Some(ENABLED));
    assert_eq!(*v, [PAINT, PAINT, PAINT, PAINT, 1]);
    let grown = freed_as_zeros(|| {
        for i in 0..1000 {
            v.push(i | 0x8000_0000);
        }
    });
    assert_eq!(grown, Some(ENABLED));
    assert_eq!(v.len(), 1005);
    assert_eq!(v[1004], 999 | 0x8000_0000);

    // The places past the length, which held values, are zero with the feature and as they were
    // without it.
    let spare = |v: &SecretVec<u32>, from: usize, to: usize| -> Vec<u32> {
        // SAFETY: the places are inside the allocation and were written.
        unsafe { core::slice::from_raw_parts(v.as_ptr().add(from), to - from) }.to_vec()
    };
    let wiped = |values: Vec<u32>| values.iter().all(|&x| (x == 0) == ENABLED);
    v.truncate(900);
    assert!(wiped(spare(&v, 900, 1005)));
    assert_eq!(v.pop(), Some(894 | 0x8000_0000));
    assert!(wiped(spare(&v, 899, 900)));
    v.resize(500, 0);
    assert!(wiped(spare(&v, 500, 899)));
    v.resize(510, 7);
    assert_eq!(
        &v[495..],
        [
            490 | 0x8000_0000,
            491 | 0x8000_0000,
            492 | 0x8000_0000,
            493 | 0x8000_0000,
            494 | 0x8000_0000,
            7,
            7,
            7,
            7,
            7,
            7,
            7,
            7,
            7,
            7
        ]
    );
    v.clear();
    assert!(v.is_empty());
    assert!(wiped(spare(&v, 0, 510)));
    assert_eq!(format!("{v:?}"), "SecretVec(0 values)");

    let mut full = SecretVec::with_capacity(16);
    full.extend_from_slice(&[PAINT; 16]);
    assert_eq!(full.capacity(), 16);
    let block = full.as_ptr().cast::<u8>();
    assert_eq!(zero_when_freed(full, block), ENABLED);
}

/// Values written into the spare capacity of a `SecretVec` and taken in with `set_len` become its
/// values, in the same allocation, and a shorter `set_len` wipes the places past it as `truncate`
/// does.
#[test]
fn secret_vec_fills_its_spare_capacity() {
    let mut v = SecretVec::<u32>::with_capacity(8);
    let block = v.as_ptr();
    for (place, i) in v.spare_capacity_mut()[..8].iter_mut().zip(0u32..) {
        place.write(0x8000_0000 | i);
    }
    // SAFETY: the first eight places past the length were just written.
    unsafe { v.set_len(8) };
    assert_eq!(v.as_ptr(), block, "the same allocation");
    assert_eq!(v.len(), 8);
    assert_eq!(v[7], 0x8000_0007);

    // SAFETY: a shorter length needs nothing written.
    unsafe { v.set_len(3) };
    assert_eq!(*v, [0x8000_0000, 0x8000_0001, 0x8000_0002]);
    // The places past the length, which held values, are zero with the feature and as they were
    // without it.
    let spare: Vec<u32> = v.spare_capacity_mut()[..5]
        .iter()
        // SAFETY: each place held a value, wiped or not, so its bytes are initialized.
        .map(|place| unsafe { place.assume_init_read() })
        .collect();
    let expected = |i: u32| if ENABLED { 0 } else { 0x8000_0000 | i };
    assert!(
        spare.iter().zip(3u32..).all(|(&x, i)| x == expected(i)),
        "{spare:x?}"
    );
}

/// The twin of `SecretVec`: a `Vec` that grows hands its old allocation back as it was, which the
/// inspection must see.
#[test]
fn a_growing_vec_leaves_its_values_behind() {
    let mut v = Vec::with_capacity(4);
    v.extend_from_slice(&[0xa5a5_a5a5u32; 4]);
    assert_eq!(freed_as_zeros(|| v.push(1)), Some(false));
}

/// A `Secret` derefs to its value and does not print it.
#[test]
fn secret_derefs_and_hides_its_value() {
    let mut key = Secret::new([7u8; 4]);
    key[0] = 1;
    assert_eq!(*key, [1, 7, 7, 7]);
    assert_eq!(format!("{key:?}"), "Secret(<redacted>)");
}

/// The stack wipes run, and return to their caller.
#[test]
fn stack_wipes_return() {
    wipe::wipe_stack::<4096>();
    wipe::wipe_stack_after::<4096>();
}

/// A secret that [`leave_on_stack`] copies to the deepest bytes of its frame.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
static SECRET: [u8; 32] = *b"\x9e\x37\x79\xb9\x7f\x4a\x7c\x15\xf3\x9c\xc0\x60\x5c\xed\xc8\x34\
\x10\x82\x27\x6b\xf3\xa2\x72\x37\x0c\xd4\xe7\x3c\x2c\x65\x13\x5a";

/// Copies `secret` to the start of a local array of `L` bytes, the deepest part of its frame,
/// and returns without wiping it.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(never)]
fn leave_on_stack<const L: usize>(secret: &[u8; 32]) -> u8 {
    let mut frame = [0u8; L];
    frame[..32].copy_from_slice(secret);
    core::hint::black_box(&mut frame);
    frame.iter().fold(0, |acc, &b| acc ^ b)
}

/// The measured depth of a function's stack is its frame, and almost nothing for no function.
/// The margins allow for unoptimized code, which on s390x adds more than a kilobyte of frames
/// with their register save areas.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[test]
fn stack_depth_measures_frames() {
    let nothing = wipe::stack_depth::<65536>(|| {});
    assert!(nothing < 1024, "{nothing}");
    let small = wipe::stack_depth::<65536>(|| {
        core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    });
    assert!((2048..2048 + 2048).contains(&small), "{small}");
    let large = wipe::stack_depth::<65536>(|| {
        core::hint::black_box(leave_on_stack::<20000>(&SECRET));
    });
    assert!((20000..20000 + 2048).contains(&large), "{large}");
    // A frame deeper than the area fills it.
    let capped = wipe::stack_depth::<4096>(|| {
        core::hint::black_box(leave_on_stack::<8192>(&SECRET));
    });
    assert_eq!(capped, 4096);
}

/// A secret that a function left on the stack is found there, a wipe of the stack deep enough
/// removes it, and a wipe too shallow does not.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[test]
fn stack_wipes_remove_what_functions_leave() {
    let depth = wipe::stack_depth::<65536>(|| {
        core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    });
    core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    let found = wipe::find_on_stack::<8192>(&SECRET);
    assert!(
        found.is_some_and(|d| d > 1024 && d <= depth),
        "{found:?}, depth {depth}"
    );

    core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    wipe::wipe_stack::<64>();
    assert_eq!(wipe::find_on_stack::<8192>(&SECRET), found);

    core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    wipe::wipe_stack::<4096>();
    assert_eq!(wipe::find_on_stack::<8192>(&SECRET), None);

    core::hint::black_box(leave_on_stack::<2048>(&SECRET));
    wipe::wipe_stack_after::<4096>();
    let after = wipe::find_on_stack::<8192>(&SECRET);
    assert_eq!(after, if ENABLED { None } else { found });
}

/// The XOR of `bytes`, in a function of its own, so that the bytes are in memory when it is called
/// and the compiler can see that it keeps no pointer to them.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(never)]
fn xor_of(bytes: &[u8; 64]) -> u8 {
    bytes.iter().fold(0, |acc, &b| acc ^ b)
}

/// Holds `secret` in a local array, uses it, and wipes the array with `wipe::wipe` before it
/// returns: writes to an array that nothing reads again and whose address no other code holds,
/// which a compiler that sees them may drop. An array whose address escaped, to `black_box` for
/// one, would not do: the compiler fence of `wipe` keeps the writes to it on its own.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(never)]
fn wipe_before_return(secret: &[u8; 32]) -> u8 {
    let secret = core::hint::black_box(secret);
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(secret);
    key[32..].copy_from_slice(secret);
    let x = xor_of(&key);
    wipe::wipe(&mut key);
    x
}

/// The leaky twin of [`wipe_before_return`]: the same with plain writes, which an optimizing
/// compiler drops.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(never)]
fn zero_before_return(secret: &[u8; 32]) -> u8 {
    let secret = core::hint::black_box(secret);
    let mut key = [0u8; 64];
    key[..32].copy_from_slice(secret);
    key[32..].copy_from_slice(secret);
    let x = xor_of(&key);
    key.fill(0);
    x
}

/// The compiler keeps the writes of `wipe` where it drops plain ones: before a return, to an array
/// that nothing reads again. Only a build that inlines the writes of `wipe` into the function
/// that holds the array can drop them, so CI runs this test on stable in release with fat LTO.
/// There it fails if neither the assembly block nor the compiler fence follows the writes, and
/// either of the two keeps them, on rustc 1.100. The twin must leave its key behind, which shows
/// that the build is one that drops such writes: Rust 1.85 keeps even plain writes here.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[test]
#[ignore]
fn the_compiler_keeps_the_writes_of_wipe() {
    assert_eq!(
        wipe::find_on_stack::<8192>(&SECRET),
        None,
        "a key before the test"
    );
    core::hint::black_box(wipe_before_return(&SECRET));
    assert_eq!(
        wipe::find_on_stack::<8192>(&SECRET),
        None,
        "`wipe` left the key on the stack"
    );
    core::hint::black_box(zero_before_return(&SECRET));
    assert!(
        wipe::find_on_stack::<8192>(&SECRET).is_some(),
        "the compiler kept the plain writes too, so this build cannot show a dropped wipe: run the \
         test on stable in release with fat LTO"
    );
}

/// A `Locked` buffer starts as zeros, holds what is written to it, does not print it, and refuses
/// a length that does not fit.
#[cfg(all(feature = "lock", any(unix, windows)))]
#[test]
fn locked_holds_bytes() {
    let mut locked = wipe::Locked::zeroed(10_000).expect("10,000 bytes locked");
    assert!(locked.iter().all(|&b| b == 0));
    locked.fill(0xa5);
    assert!(locked.iter().all(|&b| b == 0xa5));
    assert_eq!(format!("{locked:?}"), "Locked(10000 bytes)");
    let empty = wipe::Locked::zeroed(0).expect("nothing to lock");
    assert!(empty.is_empty());
    empty.wipe_on_fork().expect("nothing to wipe");
    let too_long = wipe::Locked::zeroed(usize::MAX).expect_err("no room");
    assert_eq!(too_long.kind(), std::io::ErrorKind::OutOfMemory);
}

/// Under `ulimit -l 0`, as CI runs it on Linux, the operating system refuses to lock, and
/// `Locked::zeroed` reports it rather than hand out memory that is not locked.
#[cfg(all(feature = "lock", unix))]
#[test]
#[ignore = "needs `ulimit -l 0` and no privilege to lock memory"]
fn locked_reports_a_refusal() {
    let refused = wipe::Locked::zeroed(4096).expect_err("no memory may be locked");
    let kind = refused.kind();
    assert!(
        matches!(
            kind,
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::OutOfMemory
        ),
        "{refused}"
    );
}

/// The forks and the count of locked kilobytes take turns. A child shares the pages of its
/// parent until one of them writes, and `/proc/self/smaps` counts a shared page in `Locked` by
/// the parent's share of it, so while one child lives, four locked pages show 8 kB.
#[cfg(all(
    feature = "lock",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
static FORKS: Mutex<()> = Mutex::new(());

/// On Linux the pages of a `Locked` buffer are locked and left out of core dumps, as
/// `/proc/self/smaps` shows, and those of a vector are neither.
#[cfg(all(
    feature = "lock",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn locked_pages_are_locked_and_left_out_of_core_dumps() {
    let _turn = FORKS.lock().unwrap_or_else(|e| e.into_inner());
    let locked = wipe::Locked::zeroed(3 * 4096 + 1).expect("four pages locked");
    let (kb, flags) = smaps(locked.as_ptr() as usize);
    assert!(kb * 1024 >= locked.len(), "{kb} kB locked");
    assert!(
        flags.iter().any(|f| f == "lo") && flags.iter().any(|f| f == "dd"),
        "{flags:?}"
    );

    let plain = vec![1u8; 4 << 20];
    let (kb, flags) = smaps(plain.as_ptr() as usize);
    assert_eq!(kb, 0);
    assert!(!flags.iter().any(|f| f == "lo" || f == "dd"), "{flags:?}");
}

/// After `wipe_on_fork`, a child forked from this process reads zeros where the parent keeps its
/// bytes, and Linux marks the mapping (`wf` in `/proc/self/smaps`). Without it the child reads the
/// bytes, which shows that the test tells the two apart.
#[cfg(all(
    feature = "lock",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn locked_wipe_on_fork_gives_a_child_zeros() {
    let mut wiped = wipe::Locked::zeroed(4096 + 1).expect("two pages locked");
    wiped.wipe_on_fork().expect("Linux 4.14 or later");
    wiped.fill(0xa5);
    let mut kept = wipe::Locked::zeroed(4096 + 1).expect("two pages locked");
    kept.fill(0xa5);

    let (_, flags) = smaps(wiped.as_ptr() as usize);
    assert!(flags.iter().any(|f| f == "wf"), "{flags:?}");
    let (_, flags) = smaps(kept.as_ptr() as usize);
    assert!(!flags.iter().any(|f| f == "wf"), "{flags:?}");

    assert_eq!(read_in_a_child(&wiped), 0, "the child reads zeros");
    assert_eq!(read_in_a_child(&kept), 1, "the child reads the bytes");
    assert!(
        wiped.iter().all(|&b| b == 0xa5),
        "the parent keeps its bytes"
    );
}

/// What a child forked from this process reads in `bytes`, as its exit status: 0 for zeros, 1 for
/// 0xa5 throughout and 2 for anything else.
#[cfg(all(
    feature = "lock",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn read_in_a_child(bytes: &[u8]) -> i32 {
    let _turn = FORKS.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: the child only reads memory and calls `_exit`, which a child may do after the fork
    // of a process with other threads, and the parent waits for it.
    unsafe {
        let pid = libc::fork();
        assert!(pid >= 0, "fork: {}", std::io::Error::last_os_error());
        if pid == 0 {
            let status = if bytes.iter().all(|&b| b == 0) {
                0
            } else if bytes.iter().all(|&b| b == 0xa5) {
                1
            } else {
                2
            };
            libc::_exit(status);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
        assert!(libc::WIFEXITED(status), "status {status:#x}");
        libc::WEXITSTATUS(status)
    }
}

/// Elsewhere `wipe_on_fork` says that it cannot, and on Windows, which has no fork, it has
/// nothing to do.
#[cfg(all(
    feature = "lock",
    any(
        windows,
        all(unix, not(any(target_os = "linux", target_os = "android")))
    )
))]
#[test]
fn locked_wipe_on_fork_elsewhere() {
    let locked = wipe::Locked::zeroed(1).expect("a byte locked");
    let result = locked.wipe_on_fork();
    if cfg!(windows) {
        result.expect("nothing to do");
    } else {
        let refused = result.expect_err("no way to wipe a child's copy");
        assert_eq!(refused.kind(), std::io::ErrorKind::Unsupported);
    }
}

/// The kilobytes locked and the flags of the mapping that holds `address`, from
/// `/proc/self/smaps`.
#[cfg(all(
    feature = "lock",
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn smaps(address: usize) -> (usize, Vec<String>) {
    let text = std::fs::read_to_string("/proc/self/smaps").expect("/proc/self/smaps");
    let (mut inside, mut kb) = (false, None);
    for line in text.lines() {
        // A mapping starts with its range, `start-end`, in hexadecimal.
        let first = line.split_whitespace().next().unwrap_or("");
        if let Some((start, end)) = first.split_once('-') {
            if let (Ok(start), Ok(end)) = (
                usize::from_str_radix(start, 16),
                usize::from_str_radix(end, 16),
            ) {
                inside = (start..end).contains(&address);
                continue;
            }
        }
        if !inside {
            continue;
        }
        if let Some(rest) = line.strip_prefix("Locked:") {
            kb = rest.trim().trim_end_matches("kB").trim().parse().ok();
        }
        if let Some(rest) = line.strip_prefix("VmFlags:") {
            let flags = rest.split_whitespace().map(String::from).collect();
            return (kb.expect("a Locked line before VmFlags"), flags);
        }
    }
    panic!("no mapping holds {address:#x}");
}
