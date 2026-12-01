//! Wiping secrets from memory.
//!
//! [`wipe`] overwrites a byte slice with zeros by volatile writes, of eight bytes where the slice
//! is aligned and of single bytes at its ends, followed by a compiler fence, so that the compiler
//! neither removes the writes nor moves them after a later access. With the feature `alloc`,
//! [`wipe_vec`] does the same to the whole allocation of a vector of plain values, spare capacity
//! included, and [`Scratch`] is a byte buffer wiped this way when it is dropped. [`Secret`] wraps
//! any value that `zeroize` can wipe and wipes it when it is dropped. [`wipe_stack`] overwrites
//! the stack below its caller's frame, where the frames of the functions that the caller called
//! kept their locals: copies of secrets that no type owns, such as the key schedule of a cipher
//! or a hash state moved between frames (libsodium's `sodium_stackzero` does the same).
//!
//! The functions wipe whenever they are called. What wipes by itself, the drops of [`Scratch`]
//! and [`Secret`] and the calls of [`wipe_stack_after`], does so only with the feature `zeroize`,
//! on by default ([`ENABLED`]), so that a build can trade it for speed.
//!
//! Wiping is best effort. The compiler may copy a secret into registers and stack slots that no
//! wiped object owns, a vector that grows leaves its old buffer to the allocator unwiped, and
//! nothing here reaches the copies that the operating system makes, such as pages swapped to disk
//! or a core dump.

use core::{
    ops::{Deref, DerefMut},
    sync::atomic::{Ordering, compiler_fence},
};

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};
use zeroize::Zeroize;

/// Whether secrets are wiped by themselves: on drop and after an operation (the feature
/// `zeroize`).
pub const ENABLED: bool = cfg!(feature = "zeroize");

/// Overwrites `len` bytes from `ptr` with zeros (module docs).
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes.
unsafe fn wipe_raw(ptr: *mut u8, len: usize) {
    let head = ptr.align_offset(8).min(len);
    let words = (len - head) / 8;
    // SAFETY: every write stays in the `len` bytes from `ptr` (the caller's promise), and the
    // words are aligned, from `head` on.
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
    compiler_fence(Ordering::SeqCst);
}

/// Overwrites `bytes` with zeros (module docs).
#[inline]
pub fn wipe(bytes: &mut [u8]) {
    // SAFETY: the slice is valid for writes of its length.
    unsafe { wipe_raw(bytes.as_mut_ptr(), bytes.len()) }
}

/// Overwrites the whole allocation of `v` with zeros, spare capacity included, and empties it, so
/// that no element is read as a value again (`T: Copy`: nothing to drop, and zero bytes need not
/// be a valid `T`).
#[cfg(feature = "alloc")]
pub fn wipe_vec<T: Copy>(v: &mut Vec<T>) {
    v.clear();
    let bytes = v.capacity() * core::mem::size_of::<T>();
    // SAFETY: the allocation holds `capacity` elements, valid for writes, and none is read again
    // before it is written (the length is 0).
    unsafe { wipe_raw(v.as_mut_ptr().cast::<u8>(), bytes) }
}

/// A byte buffer of fixed length, wiped over its whole allocation when it is dropped ([`wipe`],
/// with the feature `zeroize`).
#[cfg(feature = "alloc")]
pub struct Scratch(Vec<u8>);

#[cfg(feature = "alloc")]
impl Scratch {
    /// `n` zero bytes.
    pub fn zeroed(n: usize) -> Self {
        Self(vec![0; n])
    }

    /// Takes over `bytes`, to wipe them on drop.
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

// `#[inline]`: callers use a buffer in their inner loops, across the crate boundary, where a
// function that is neither generic nor inline is not inlined without LTO. A call there cost 8 %
// of UOV's signing.
#[cfg(feature = "alloc")]
impl Deref for Scratch {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(feature = "alloc")]
impl DerefMut for Scratch {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[cfg(feature = "alloc")]
impl Drop for Scratch {
    fn drop(&mut self) {
        if ENABLED {
            wipe_vec(&mut self.0);
        }
    }
}

#[cfg(feature = "alloc")]
impl core::fmt::Debug for Scratch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Scratch({} bytes)", self.0.len())
    }
}

/// A value wiped by its own `Zeroize` when it is dropped, with the feature `zeroize`
/// ([`ENABLED`]): `zeroize::Zeroizing`, but for the feature.
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps `value`.
    pub fn new(value: T) -> Self {
        Self(value)
    }
}

impl<T: Zeroize> Deref for Secret<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> DerefMut for Secret<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut T {
        &mut self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        if ENABLED {
            self.0.zeroize();
        }
    }
}

impl<T: Zeroize> core::fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// [`wipe_stack`], after an operation on secrets, where secrets are wiped by themselves
/// ([`ENABLED`]).
#[inline]
pub fn wipe_stack_after<const N: usize>() {
    if ENABLED {
        wipe_stack::<N>();
    }
}

/// Overwrites `N` bytes of the stack below the caller's frame with zeros (module docs). It runs
/// after the computation whose frames it overwrites, from a caller that sits above them, and `N`
/// is at most what the stack has room for.
#[inline(never)]
pub fn wipe_stack<const N: usize>() {
    let mut area = [0u8; N];
    wipe(&mut area);
    core::hint::black_box(&area);
}
