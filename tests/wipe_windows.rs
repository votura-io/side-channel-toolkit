//! On Windows, `wipe::Locked` leaves its bytes out of the reports of Windows Error Reporting: each
//! buffer holds a place among the blocks that it leaves out while the buffer lives,
//! `Locked::zeroed` fails when no place is left, and the drop gives the place back. A test binary
//! of its own, since it fills the places of the whole process.

#![cfg(all(windows, feature = "lock"))]

use core::ffi::c_void;

use side_channel_toolkit::wipe::Locked;

// The functions of werapi.h, as Microsoft documents them.
#[link(name = "kernel32")]
unsafe extern "system" {
    fn WerRegisterExcludedMemoryBlock(address: *const c_void, size: u32) -> i32;
    fn WerUnregisterExcludedMemoryBlock(address: *const c_void) -> i32;
}

/// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`, the answer when no place is left.
const FULL: i32 = 0x8007_007a_u32 as i32;

/// `ERROR_INSUFFICIENT_BUFFER`.
const ERROR_INSUFFICIENT_BUFFER: i32 = 122;

/// Leaves out the byte of `blocks` at `index`.
fn register(blocks: &[u8], index: usize) -> i32 {
    // SAFETY: a byte of a live vector, which Windows Error Reporting only notes.
    unsafe { WerRegisterExcludedMemoryBlock(blocks[index..].as_ptr().cast(), 1) }
}

/// Ends the exclusion of the byte of `blocks` at `index`.
fn unregister(blocks: &[u8], index: usize) -> i32 {
    // SAFETY: a byte of a live vector, which Windows Error Reporting only forgets.
    unsafe { WerUnregisterExcludedMemoryBlock(blocks[index..].as_ptr().cast()) }
}

#[test]
fn locked_holds_a_place_among_the_excluded_blocks() {
    // Take every place with single bytes of a vector, until Windows refuses.
    let blocks = vec![0u8; 4096];
    let mut taken = 0;
    loop {
        match register(&blocks, taken) {
            0 => taken += 1,
            FULL => break,
            other => panic!("WerRegisterExcludedMemoryBlock: {other:#x}"),
        }
        assert!(taken < blocks.len(), "no limit on the blocks left out");
    }

    // With no place left, a buffer cannot be left out, and `zeroed` says so.
    let refused = Locked::zeroed(1).expect_err("no place left");
    assert_eq!(
        refused.raw_os_error(),
        Some(ERROR_INSUFFICIENT_BUFFER),
        "{refused}"
    );

    // With one place free, a buffer takes it, and its drop gives it back.
    taken -= 1;
    assert_eq!(unregister(&blocks, taken), 0);
    let locked = Locked::zeroed(1).expect("one place free");
    assert_eq!(register(&blocks, taken), FULL, "the buffer holds the place");
    drop(locked);
    assert_eq!(register(&blocks, taken), 0, "the drop gave the place back");
    taken += 1;

    for index in 0..taken {
        assert_eq!(unregister(&blocks, index), 0);
    }
}
