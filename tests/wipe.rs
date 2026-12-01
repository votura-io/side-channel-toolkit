//! The wiping of `wipe`: every byte of every length and alignment and nothing around it, the
//! whole allocation of a vector, and the drops of `Scratch` and `Secret`, which hand their memory
//! back to the allocator as zeros with the feature `zeroize` and untouched without it.

#![cfg(feature = "std")]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};

use side_channel_toolkit::wipe::{self, ENABLED, Scratch, Secret};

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

// SAFETY: every call goes to the system allocator unchanged, and `dealloc` only reads the block
// that it is given before it frees it.
unsafe impl GlobalAlloc for Inspect {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller's promises, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr as usize == WATCH.load(Ordering::SeqCst) {
            // SAFETY: the block is still allocated and `layout.size()` bytes long, and the tests
            // watch only blocks whose bytes are all initialized.
            let bytes = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            let found = if bytes.iter().all(|&b| b == 0) {
                ZERO
            } else {
                NONZERO
            };
            let _ = FOUND.compare_exchange(UNSEEN, found, Ordering::SeqCst, Ordering::SeqCst);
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
