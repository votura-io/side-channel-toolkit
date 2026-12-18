//! Wiping secrets from memory.
//!
//! [`wipe`] overwrites a byte slice with zeros and hands its address to an empty block of inline
//! assembly, which the compiler must take as reading the bytes, and a compiler fence follows, so
//! that the compiler neither removes the writes nor moves them after a later access. The writes
//! are those of `memset`, as wide as the platform's `memset` makes them: a wipe of 164 KB takes
//! about 1 µs on an Apple M4 and 1.9 µs on an AMD EPYC Milan, where the volatile writes of eight
//! bytes that the crate made up to 0.2.2 took about 5 µs and 3.7 µs (the ignored test
//! `wipe_speed`). Where the crate has no inline assembly, on targets other than x86, x86-64,
//! 32-bit Arm, AArch64, RISC-V, LoongArch and s390x, and in builds for Miri or MemorySanitizer, it
//! still writes volatile, eight bytes at a time where the slice is aligned.
//!
//! With the feature `alloc`, [`wipe_vec`] does the same to the whole allocation of a vector of
//! plain values, spare capacity included, [`Scratch`] is a byte buffer wiped this way when it is
//! dropped, and [`SecretVec`] is a vector of plain values that also wipes the allocation it moves
//! out of when it grows and the values it drops when it shrinks. [`Secret`] wraps any value that
//! `zeroize` can wipe and wipes it when it is dropped, and a [`Bytes`] in it is wiped as [`wipe`]
//! does, not one byte at a time as `zeroize` wipes an array. With the feature `lock`, [`Locked`] is
//! a byte buffer in pages of its own that the operating system keeps out of swap, on Linux out of
//! core dumps and, if asked, out of forked children, and on Windows out of the reports of Windows
//! Error Reporting.
//!
//! [`wipe_stack`] overwrites the stack below its caller's frame, where the frames of the functions
//! that the caller called kept their locals: copies of secrets that no type owns, such as the key
//! schedule of a cipher or a hash state moved between frames (libsodium's `sodium_stackzero` does
//! the same). It writes with stores of its own, not with `memset`, since a call would leave a frame
//! below the bytes that the wipe overwrites: one `rep stosb` on x86 and x86-64, pairs of words on
//! AArch64 and volatile writes elsewhere. [`stack_depth`] measures how deep a computation writes,
//! by painting the stack, so that a test can hold the wipe to a measured depth, and
//! [`find_on_stack`] looks for a secret that a computation left there.
//!
//! The functions wipe whenever they are called. What wipes by itself, the drops of [`Scratch`],
//! [`SecretVec`], [`Secret`] and [`Locked`], what a [`SecretVec`] leaves when it grows or shrinks,
//! and the calls of [`wipe_stack_after`], does so only with the feature `zeroize`, on by default
//! ([`ENABLED`]), so that a build can trade it for speed.
//!
//! Wiping is best effort. The compiler may copy a secret into registers and stack slots that no
//! wiped object owns, a `Vec` that grows leaves its old allocation to the allocator unwiped (a
//! [`SecretVec`] does not), and nothing but [`Locked`] keeps the operating system from copying
//! memory, into pages swapped to disk or a core dump.
//!
//! ```
//! use side_channel_toolkit::wipe::{self, Secret};
//!
//! #[inline(never)]
//! fn derive(seed: &[u8; 32]) -> u8 {
//!     let mut state = Secret::new(*seed);
//!     state[0] ^= 0x5a;
//!     state.iter().fold(0, |acc, &b| acc ^ b)
//!     // `state` is wiped here, when it is dropped.
//! }
//!
//! let mut seed = [7u8; 32];
//! assert_eq!(derive(&seed), 0x5a);
//! wipe::wipe(&mut seed);
//! assert_eq!(seed, [0; 32]);
//!
//! // How deep `derive` writes, measured, and a wipe that covers it with room to spare.
//! # #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
//! assert!(wipe::stack_depth::<65536>(|| { core::hint::black_box(derive(&[1; 32])); }) < 2048);
//! core::hint::black_box(derive(&[1; 32]));
//! wipe::wipe_stack_after::<4096>();
//! ```

use core::{
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
    sync::atomic::{Ordering, compiler_fence},
};

use crate::barrier;

#[cfg(feature = "alloc")]
use alloc::{vec, vec::Vec};

#[cfg(all(feature = "lock", any(unix, windows)))]
mod locked;
#[cfg(all(feature = "lock", any(unix, windows)))]
pub use locked::Locked;
use zeroize::Zeroize;

/// Whether secrets are wiped by themselves: on drop and after an operation (the feature
/// `zeroize`).
pub const ENABLED: bool = cfg!(feature = "zeroize");

/// Overwrites `len` bytes from `ptr` with zeros (module docs).
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes.
#[inline]
unsafe fn wipe_raw(ptr: *mut u8, len: usize) {
    // SAFETY: the caller's promise, passed on.
    unsafe { fill_raw(ptr, len, 0) }
}

/// Writes `byte` into `len` bytes from `ptr`, followed by a compiler fence (module docs). Where
/// the crate has inline assembly, by `write_bytes`, which the compiler makes a call of `memset` or
/// a few stores of a known small length, followed by [`barrier::written`]. Elsewhere by
/// [`fill_volatile`].
///
/// Inlined, so that a wipe of a length that the caller knows, such as of a key in an array, can
/// become a few stores in the caller: the block that follows the writes keeps them there too.
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes.
#[inline]
unsafe fn fill_raw(ptr: *mut u8, len: usize, byte: u8) {
    if barrier::KEEPS_WRITES {
        // SAFETY: the `len` bytes from `ptr` are valid for writes (the caller's promise).
        unsafe { ptr.write_bytes(byte, len) };
        barrier::written(ptr);
        compiler_fence(Ordering::SeqCst);
    } else {
        // SAFETY: the caller's promise, passed on.
        unsafe { fill_volatile(ptr, len, byte, u64::from_ne_bytes([byte; 8])) };
    }
}

/// Writes `byte` into `len` bytes from `ptr` by volatile writes, of `word`, which holds `byte` in
/// each of its bytes, where the bytes are aligned to its size, and of single bytes at their ends,
/// followed by a compiler fence. Inlined always: optimized code makes no call here, so that
/// [`stack_area`], which uses it where it has no assembly, leaves no frame below its area.
///
/// # Safety
/// `ptr` is valid for writes of `len` bytes.
#[inline(always)]
unsafe fn fill_volatile<W: Copy>(ptr: *mut u8, len: usize, byte: u8, word: W) {
    let size = size_of::<W>();
    let head = ptr.align_offset(size).min(len);
    let words = (len - head) / size;
    // SAFETY: every write stays in the `len` bytes from `ptr` (the caller's promise), and the
    // words are aligned to their size, from `head` on, which is at least their alignment.
    unsafe {
        for i in 0..head {
            ptr.add(i).write_volatile(byte);
        }
        let middle = ptr.add(head).cast::<W>();
        for i in 0..words {
            middle.add(i).write_volatile(word);
        }
        for i in head + size * words..len {
            ptr.add(i).write_volatile(byte);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// `byte` in each byte of a word, a constant for the constant bytes of [`wipe_stack`] and
/// [`stack_depth`], so that [`stack_area`] multiplies nothing, which a target without a
/// multiplication of its size does by a call: a `u64` from a byte that it was passed made
/// Cortex-M0 call `__aeabi_lmul`.
const fn word_of(byte: u8) -> usize {
    usize::from_ne_bytes([byte; size_of::<usize>()])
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

// `#[inline]` on the constructors too: without it a caller in another crate calls `zeroed`, whose
// frame then lies under the allocator's, and in mayo's signing on the M4 that made the deepest
// point of the stack 128 to 176 bytes deeper than a `Vec` made in place.
#[cfg(feature = "alloc")]
impl Scratch {
    /// `n` zero bytes.
    #[inline]
    pub fn zeroed(n: usize) -> Self {
        Self(vec![0; n])
    }

    /// Takes over `bytes`, to wipe them on drop.
    #[inline]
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

/// A vector of plain values that wipes the memory it leaves behind, with the feature `zeroize`
/// ([`ENABLED`]): when it grows, the allocation it moves out of, when it shrinks, the elements it
/// drops, and when it is dropped, its whole allocation, spare capacity included, by the writes of
/// [`wipe_vec`]. A `Vec` that grows hands its old allocation to the allocator as it was, and so
/// does a `Secret<Vec<T>>` or a wrapper that derefs to `Vec`, so `SecretVec` derefs to a slice
/// instead, and every method that can grow it allocates anew, copies, and wipes the old
/// allocation before it frees it. `T: Copy`, as for [`wipe_vec`]: an element needs no drop, and
/// zero bytes need not be a valid `T`, since a wiped element is never read again.
///
/// ```
/// use side_channel_toolkit::wipe::SecretVec;
///
/// let mut shares = SecretVec::with_capacity(2);
/// for share in [3u64, 5, 7] {
///     // The third push moves to a larger allocation and wipes the first one.
///     shares.push(share);
/// }
/// assert_eq!(*shares, [3, 5, 7]);
/// shares.truncate(1);
/// assert_eq!(*shares, [3]);
/// ```
#[cfg(feature = "alloc")]
pub struct SecretVec<T: Copy>(Vec<T>);

#[cfg(feature = "alloc")]
impl<T: Copy> SecretVec<T> {
    /// An empty vector, which allocates nothing until it grows.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// An empty vector with room for `capacity` values, so that it grows only beyond them.
    pub fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    /// Takes over `values`, to wipe them from now on. The allocations that `values` left behind
    /// before, if it grew, are out of reach.
    pub fn from_vec(values: Vec<T>) -> Self {
        Self(values)
    }

    /// How many values it has room for without moving.
    pub fn capacity(&self) -> usize {
        self.0.capacity()
    }

    /// Makes room for `additional` more values: if the allocation is too small, moves to one of
    /// at least twice the capacity and wipes the old one.
    ///
    /// # Panics
    /// If the capacity overflows `usize`, or on the conditions of `Vec::with_capacity`.
    pub fn reserve(&mut self, additional: usize) {
        let needed = self
            .0
            .len()
            .checked_add(additional)
            .expect("capacity overflow");
        if needed <= self.0.capacity() {
            return;
        }
        // At least twice the capacity, and no less than a `Vec` starts with, so that pushes
        // move and wipe a logarithmic number of times.
        let least = match core::mem::size_of::<T>() {
            1 => 8,
            2..=1024 => 4,
            _ => 1,
        };
        let capacity = needed.max(self.0.capacity().saturating_mul(2)).max(least);
        let mut grown = Vec::with_capacity(capacity);
        grown.extend_from_slice(&self.0);
        let mut old = core::mem::replace(&mut self.0, grown);
        if ENABLED {
            wipe_vec(&mut old);
        }
    }

    /// Appends `value`.
    pub fn push(&mut self, value: T) {
        self.reserve(1);
        self.0.push(value);
    }

    /// Appends `values`.
    pub fn extend_from_slice(&mut self, values: &[T]) {
        self.reserve(values.len());
        self.0.extend_from_slice(values);
    }

    /// Removes the last value, wipes its place, and returns it.
    pub fn pop(&mut self) -> Option<T> {
        let value = self.0.pop()?;
        self.wipe_spare(self.0.len() + 1);
        Some(value)
    }

    /// Makes it `len` values long, by copies of `value` at the end or by [`Self::truncate`].
    pub fn resize(&mut self, len: usize, value: T) {
        let old = self.0.len();
        if len > old {
            self.reserve(len - old);
        }
        self.0.resize(len, value);
        self.wipe_spare(old);
    }

    /// Keeps the first `len` values and wipes the places of the rest.
    pub fn truncate(&mut self, len: usize) {
        let old = self.0.len();
        self.0.truncate(len);
        self.wipe_spare(old);
    }

    /// Removes every value and wipes their places.
    pub fn clear(&mut self) {
        self.truncate(0);
    }

    /// The places past the length, up to the capacity, as `Vec::spare_capacity_mut`: write values
    /// there and take them in with [`Self::set_len`], to fill the vector without writing it twice.
    /// With the feature `zeroize` ([`ENABLED`]), places that held values hold zeros, and the others
    /// were never written by this vector.
    ///
    /// ```
    /// use side_channel_toolkit::wipe::SecretVec;
    ///
    /// let mut table = SecretVec::<u64>::with_capacity(4);
    /// for (place, i) in table.spare_capacity_mut()[..4].iter_mut().zip(0u64..) {
    ///     place.write(i * i);
    /// }
    /// // SAFETY: the first four places past the length were just written.
    /// unsafe { table.set_len(4) };
    /// assert_eq!(*table, [0, 1, 4, 9]);
    /// ```
    pub fn spare_capacity_mut(&mut self) -> &mut [MaybeUninit<T>] {
        self.0.spare_capacity_mut()
    }

    /// Sets the length to `len`, as `Vec::set_len`. A shorter length wipes the places of the values
    /// past it, as [`Self::truncate`] does.
    ///
    /// # Safety
    /// `len` is at most [`Self::capacity`], and the places from the length up to a longer `len`
    /// hold values written there, through [`Self::spare_capacity_mut`].
    pub unsafe fn set_len(&mut self, len: usize) {
        if len <= self.0.len() {
            self.truncate(len);
        } else {
            // SAFETY: the caller's promise.
            unsafe { self.0.set_len(len) }
        }
    }

    /// Wipes the places from the length up to `end`, which held values before.
    fn wipe_spare(&mut self, end: usize) {
        let len = self.0.len();
        if ENABLED && end > len {
            // SAFETY: the places from `len` to `end` are inside the allocation, which held values
            // there, and no value is read from them again before it is written (they are past the
            // length).
            unsafe {
                wipe_raw(
                    self.0.as_mut_ptr().add(len).cast::<u8>(),
                    (end - len) * core::mem::size_of::<T>(),
                )
            }
        }
    }
}

#[cfg(feature = "alloc")]
impl<T: Copy> Default for SecretVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "alloc")]
impl<T: Copy> Deref for SecretVec<T> {
    type Target = [T];

    #[inline]
    fn deref(&self) -> &[T] {
        &self.0
    }
}

#[cfg(feature = "alloc")]
impl<T: Copy> DerefMut for SecretVec<T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

#[cfg(feature = "alloc")]
impl<T: Copy> Drop for SecretVec<T> {
    fn drop(&mut self) {
        if ENABLED {
            wipe_vec(&mut self.0);
        }
    }
}

#[cfg(feature = "alloc")]
impl<T: Copy> core::fmt::Debug for SecretVec<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SecretVec({} values)", self.0.len())
    }
}

/// A value wiped by its own `Zeroize` when it is dropped, with the feature `zeroize`
/// ([`ENABLED`]): `zeroize::Zeroizing`, but for the feature.
///
/// It holds the value in place, so a move, such as a return from a function, may leave a copy in
/// the frame it leaves, which [`wipe_stack`] reaches and the drop does not. And it derefs to the
/// value itself: a `Secret<Vec<T>>` that grows through `DerefMut` leaves its old allocation
/// unwiped, as a `Vec` does, so a vector that grows is a [`SecretVec`].
///
/// The wipe is the value's own: `zeroize` writes the elements of an array or a vector one at a
/// time, each a volatile write, where [`wipe`] writes with `memset`. On an Apple M4, 164 KB took
/// 42 µs that way and 1.1 to 1.2 µs with [`wipe`] (the ignored test `wipe_speed`). So a large
/// buffer of plain values is better kept in a [`SecretVec`] or a [`Scratch`], whose drops wipe as
/// [`wipe`] does, a byte array in a [`Bytes`], whose `Zeroize` is [`wipe`], and a type of one's own
/// wipes as fast in a `Secret` when its `Zeroize` calls [`wipe`] on its bytes:
///
/// ```
/// use side_channel_toolkit::wipe::{self, Secret};
///
/// struct Seed([u8; 4096]);
///
/// impl zeroize::Zeroize for Seed {
///     fn zeroize(&mut self) {
///         wipe::wipe(&mut self.0);
///     }
/// }
///
/// let seed = Secret::new(Seed([7; 4096]));
/// assert_eq!(seed.0[4095], 7);
/// // The drop wipes the 4096 bytes with `memset`, not one at a time.
/// ```
pub struct Secret<T: Zeroize>(T);

/// A byte array whose `Zeroize` is [`wipe`], for a [`Secret`]: `Secret<Bytes<N>>` wipes its `N`
/// bytes with `memset` and the block that keeps the writes, where `zeroize` writes a `[u8; N]` one
/// byte at a time (see [`Secret`]).
///
/// ```
/// use side_channel_toolkit::wipe::{Bytes, Secret};
///
/// let mut key = Secret::new(Bytes([0u8; 32]));
/// key[..4].copy_from_slice(&[1, 2, 3, 4]);
/// assert_eq!(key[3], 4);
/// // The drop wipes the 32 bytes as `wipe` does.
/// ```
pub struct Bytes<const N: usize>(pub [u8; N]);

impl<const N: usize> Zeroize for Bytes<N> {
    #[inline]
    fn zeroize(&mut self) {
        wipe(&mut self.0);
    }
}

impl<const N: usize> Deref for Bytes<N> {
    type Target = [u8; N];

    #[inline]
    fn deref(&self) -> &[u8; N] {
        &self.0
    }
}

impl<const N: usize> DerefMut for Bytes<N> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8; N] {
        &mut self.0
    }
}

impl<const N: usize> From<[u8; N]> for Bytes<N> {
    fn from(bytes: [u8; N]) -> Self {
        Self(bytes)
    }
}

impl<const N: usize> Default for Bytes<N> {
    fn default() -> Self {
        Self([0; N])
    }
}

impl<const N: usize> core::fmt::Debug for Bytes<N> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bytes<{N}>(<redacted>)")
    }
}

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
#[inline(always)]
pub fn wipe_stack_after<const N: usize>() {
    if ENABLED {
        wipe_stack::<N>();
    }
}

/// Overwrites `N` bytes of the stack below the caller's frame with zeros (module docs). It runs
/// after the computation whose frames it overwrites, from a caller that sits above them, and `N`
/// is at most what the stack has room for. [`stack_depth`] measures the `N` that a computation
/// needs. In optimized code it makes no call while it writes them, so that neither a return
/// address nor what the caller kept in its registers lands below them.
#[inline(always)]
pub fn wipe_stack<const N: usize>() {
    stack_area::<N>(const { word_of(0) });
}

/// The area of [`stack_area`]: `N` bytes, and on x86 and x86-64 as many more as make it a whole
/// number of 16, at the bottom of a frame that is never a single word there. The compiler makes a
/// frame of one word with a push of a register, which would leave bytes of the caller's register
/// beside an area of fewer bytes than a word: up to 7 of `rax` on Windows x86-64, and 3 of `eax`
/// on x86 (the unit test below).
#[cfg_attr(any(target_arch = "x86", target_arch = "x86_64"), repr(C, align(16)))]
#[cfg_attr(not(any(target_arch = "x86", target_arch = "x86_64")), repr(C))]
struct Area<const N: usize>([u8; N]);

/// Writes `word`, a byte in each of its bytes ([`word_of`]), into an area of `N` bytes of the stack
/// right below the caller's frame, and returns the address of the area: one function for
/// [`wipe_stack`] and [`stack_depth`], so that the bytes that a wipe overwrites are the ones that
/// the measurement painted.
///
/// By stores of its own, not `memset`: it makes no call, so that no frame lands below the area. A
/// call there leaves a return address and saved registers below it, which hold what the caller
/// kept in its registers: 32 bytes on AArch64 in 0.2.3 and 0.2.4, where this function called the
/// fill out of line and the fill called `memset`, and 16 bytes on x86-64 macOS under Rosetta with
/// the fill inlined and `memset` called from here (the unit test below). On the architectures
/// where [`stack_depth`] runs, the fill is a block of assembly here: one `rep stosb` on x86 and
/// x86-64, two pairs of words a pass on AArch64, and on 32-bit Arm, RISC-V and s390x single bytes
/// up to an aligned address, words, then single bytes. Elsewhere, and in builds for Miri or
/// MemorySanitizer, [`fill_volatile`]. The blocks are written here, not in a function inlined
/// always, whose arguments would be locals of this frame in unoptimized code, between the
/// caller's frame and the area, which would then lie lower than a measurement expects.
#[inline(never)]
fn stack_area<const N: usize>(word: usize) -> usize {
    let mut area = MaybeUninit::<Area<N>>::uninit();
    let ptr = area.as_mut_ptr().cast::<u8>();
    // The whole area, with the bytes that make it a whole number of 16 on x86 and x86-64.
    let len = size_of::<Area<N>>();
    // SAFETY: the instruction stores the `len` bytes of the area, counting up, since Rust clears
    // the direction flag before a block of inline assembly, and sets no flag.
    #[cfg(all(target_arch = "x86_64", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "rep stosb",
            inout("rdi") ptr => _,
            inout("rcx") len => _,
            in("al") word as u8,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: as on x86-64.
    #[cfg(all(target_arch = "x86", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "rep stosb",
            inout("edi") ptr => _,
            inout("ecx") len => _,
            in("al") word as u8,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: the stores stay in the `len` bytes of the area: two pairs of words while 32 bytes or
    // more are left, then single bytes. General registers only, which every AArch64 target has.
    #[cfg(all(target_arch = "aarch64", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "cmp {n}, #32",
            "b.lo 2f",
            "1:",
            "stp {w}, {w}, [{p}]",
            "stp {w}, {w}, [{p}, #16]",
            "add {p}, {p}, #32",
            "sub {n}, {n}, #32",
            "cmp {n}, #32",
            "b.hs 1b",
            "2:",
            "cbz {n}, 4f",
            "3:",
            "strb {w:w}, [{p}], #1",
            "subs {n}, {n}, #1",
            "b.ne 3b",
            "4:",
            p = inout(reg) ptr => _,
            n = inout(reg) len => _,
            w = in(reg) word,
            options(nostack),
        );
    }
    // SAFETY: the stores stay in the `len` bytes of the area: single bytes up to an address aligned
    // to 4, words while 4 bytes or more are left, then single bytes, since Cortex-M0 faults on a
    // word at an address not aligned. Instructions that A32, Thumb-2 and Thumb-1 all have, on low
    // registers in Thumb-1, where the compiler gives no other.
    #[cfg(all(target_arch = "arm", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "1:",
            "cmp {n}, #0",
            "beq 4f",
            "lsls {t}, {p}, #30",
            "beq 2f",
            "strb {w}, [{p}]",
            "adds {p}, #1",
            "subs {n}, #1",
            "b 1b",
            "2:",
            "cmp {n}, #4",
            "blo 3f",
            "str {w}, [{p}]",
            "adds {p}, #4",
            "subs {n}, #4",
            "b 2b",
            "3:",
            "cmp {n}, #0",
            "beq 4f",
            "strb {w}, [{p}]",
            "adds {p}, #1",
            "subs {n}, #1",
            "b 3b",
            "4:",
            p = inout(reg) ptr => _,
            n = inout(reg) len => _,
            w = in(reg) word,
            t = out(reg) _,
            options(nostack),
        );
    }
    // SAFETY: as on 32-bit Arm, with words of 4 bytes, aligned, since a core may trap on a word
    // that is not.
    #[cfg(all(target_arch = "riscv32", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "1:",
            "beqz {n}, 4f",
            "andi {t}, {p}, 3",
            "beqz {t}, 2f",
            "sb {w}, 0({p})",
            "addi {p}, {p}, 1",
            "addi {n}, {n}, -1",
            "j 1b",
            "2:",
            "li {t}, 4",
            "bltu {n}, {t}, 3f",
            "sw {w}, 0({p})",
            "addi {p}, {p}, 4",
            "addi {n}, {n}, -4",
            "j 2b",
            "3:",
            "beqz {n}, 4f",
            "sb {w}, 0({p})",
            "addi {p}, {p}, 1",
            "addi {n}, {n}, -1",
            "j 3b",
            "4:",
            p = inout(reg) ptr => _,
            n = inout(reg) len => _,
            w = in(reg) word,
            t = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: as on RV32, with words of 8 bytes.
    #[cfg(all(target_arch = "riscv64", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "1:",
            "beqz {n}, 4f",
            "andi {t}, {p}, 7",
            "beqz {t}, 2f",
            "sb {w}, 0({p})",
            "addi {p}, {p}, 1",
            "addi {n}, {n}, -1",
            "j 1b",
            "2:",
            "li {t}, 8",
            "bltu {n}, {t}, 3f",
            "sd {w}, 0({p})",
            "addi {p}, {p}, 8",
            "addi {n}, {n}, -8",
            "j 2b",
            "3:",
            "beqz {n}, 4f",
            "sb {w}, 0({p})",
            "addi {p}, {p}, 1",
            "addi {n}, {n}, -1",
            "j 3b",
            "4:",
            p = inout(reg) ptr => _,
            n = inout(reg) len => _,
            w = in(reg) word,
            t = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
    // SAFETY: the stores stay in the `len` bytes of the area: words of 8 bytes while 8 or more are
    // left, then single bytes. s390x stores a word at any address. `reg_addr`: register 0 as a
    // base would mean address 0.
    #[cfg(all(target_arch = "s390x", not(any(miri, side_channel_toolkit_msan))))]
    unsafe {
        core::arch::asm!(
            "1:",
            "clgfi {n}, 8",
            "jl 2f",
            "stg {w}, 0({p})",
            "aghi {p}, 8",
            "aghi {n}, -8",
            "j 1b",
            "2:",
            "ltgr {n}, {n}",
            "je 3f",
            "stc {w}, 0({p})",
            "aghi {p}, 1",
            "aghi {n}, -1",
            "j 2b",
            "3:",
            p = inout(reg_addr) ptr => _,
            n = inout(reg) len => _,
            w = in(reg) word,
            options(nostack),
        );
    }
    #[cfg(not(all(
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x"
        ),
        not(any(miri, side_channel_toolkit_msan))
    )))]
    // SAFETY: the area is `len` bytes, valid for writes.
    unsafe {
        fill_volatile(ptr, len, word as u8, word)
    };
    ptr as usize
}

/// How many bytes of the stack below the caller's frame `f` writes, measured up to `N` bytes: the
/// `N` that [`wipe_stack`] needs after `f`, called from where `stack_depth` was called.
///
/// It paints the `N` bytes that [`wipe_stack`] would overwrite, runs `f`, and finds the deepest
/// byte that is no longer paint, twice, with two paints, and returns the larger depth. A result of
/// `N` means that `f` reached the bottom of the area and may go deeper, so measure again with a
/// larger `N`. The depth includes the frame that calls `f`, a few dozen bytes that a call from the
/// caller's own frame does not need, and it is the depth of the run measured: a branch that `f`
/// takes on other inputs, an interrupt or a signal handler may write deeper. So a test measures
/// `f` on the inputs that go deepest and checks that the depth stays below the `N` of the wipe
/// with room to spare, so that a change that deepens the stack fails the test:
///
/// ```
/// # #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))] {
/// use side_channel_toolkit::wipe;
///
/// #[inline(never)]
/// fn sign(key: &[u8; 32]) -> u8 {
///     let mut state = [0u8; 512];
///     state[..32].copy_from_slice(key);
///     core::hint::black_box(&mut state);
///     state.iter().fold(0, |acc, &b| acc ^ b)
/// }
///
/// let depth = wipe::stack_depth::<65536>(|| {
///     core::hint::black_box(sign(core::hint::black_box(&[7; 32])));
/// });
/// assert!(depth < 4096 - 512, "{depth} bytes");
/// // So `wipe::wipe_stack_after::<4096>()` after `sign` covers its frames.
/// # }
/// ```
///
/// The paint is read by inline assembly, which the compiler cannot see into, so the result is a
/// measurement that nothing in Rust's semantics guarantees. It is available on the architectures
/// where this crate's tests run it: x86, x86-64, 32-bit Arm, AArch64, RISC-V and s390x.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
pub fn stack_depth<const N: usize>(mut f: impl FnMut()) -> usize {
    let mut depth = 0;
    for paint in [0xa5, 0x5a] {
        let area = stack_area::<N>(word_of(paint));
        call(&mut f);
        // No call from here on, whose frame would overwrite the area. `f` is done, so whatever
        // differs from the paint is what it wrote.
        let mut i = 0;
        while i < N && read_byte(area + i) == paint {
            i += 1;
        }
        if N - i > depth {
            depth = N - i;
        }
    }
    depth
}

/// Calls `f` in a frame of its own, below its caller's.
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
fn call(f: &mut impl FnMut()) {
    f();
}

/// How deep below the caller's stack pointer the `N` bytes there hold `needle`, or `None`: a
/// test that a computation leaves no copy of a secret on the stack, or that [`wipe_stack`]
/// removed it. It reads the stack as the computation left it, from where the caller calls it, and
/// makes no call while it reads, and the depth is that of the occurrence nearest the caller:
///
/// ```
/// # #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))] {
/// use side_channel_toolkit::wipe;
///
/// static KEY: [u8; 16] = *b"0123456789abcdef";
///
/// #[inline(never)]
/// fn expand(key: &[u8; 16]) -> u8 {
///     let mut schedule = [*key; 8];
///     core::hint::black_box(&mut schedule);
///     schedule[7][15]
/// }
///
/// core::hint::black_box(expand(&KEY));
/// wipe::wipe_stack::<4096>();
/// assert_eq!(wipe::find_on_stack::<4096>(&KEY), None);
/// # }
/// ```
///
/// Like [`stack_depth`], it reads the stack by inline assembly, so it only reports what it finds
/// there: a `None` is evidence, not a proof. `N` is at most what the stack has room for, and an
/// empty `needle` is never found.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(always)]
pub fn find_on_stack<const N: usize>(needle: &[u8]) -> Option<usize> {
    let (start, len) = (needle.as_ptr() as usize, needle.len());
    let top = stack_pointer();
    if len == 0 || len > N {
        return None;
    }
    // No call from here on, whose frame would overwrite what is being searched.
    let mut depth = len;
    while depth <= N {
        let at = top - depth;
        let mut j = 0;
        while j < len && read_byte(at + j) == read_byte(start + j) {
            j += 1;
        }
        if j == len {
            return Some(depth);
        }
        depth += 1;
    }
    None
}

/// The byte at `address`, read by an instruction that the compiler cannot see into. Its story, in
/// the terms of Ralf Jung's "How to use storytelling to fit inline assembly into Rust"
/// (<https://www.ralfj.de/blog/2026/03/13/inline-asm.html>, which discusses painting the stack),
/// is that it returns an arbitrary byte: Rust code never reads the stack below its frames, which
/// holds no live value, and what the instruction returns is a measurement that nothing
/// guarantees, which is all that painting the stack gives.
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(always)]
fn read_byte(address: usize) -> u8 {
    let value: u32;
    // SAFETY: the address is in the stack, mapped and readable, or in `needle`, and the
    // instruction only loads a byte from it into a register.
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        core::arch::asm!("movzx {v:e}, byte ptr [{p}]", p = in(reg) address, v = lateout(reg) value,
            options(nostack, readonly, preserves_flags));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("ldrb {v:w}, [{p}]", p = in(reg) address, v = lateout(reg) value,
            options(nostack, readonly, preserves_flags));
        #[cfg(target_arch = "arm")]
        core::arch::asm!("ldrb {v}, [{p}]", p = in(reg) address, v = lateout(reg) value,
            options(nostack, readonly, preserves_flags));
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        core::arch::asm!("lbu {v}, 0({p})", p = in(reg) address, v = lateout(reg) value,
            options(nostack, readonly, preserves_flags));
        // `reg_addr`: register 0 as a base would mean address 0.
        #[cfg(target_arch = "s390x")]
        core::arch::asm!("llgc {v}, 0({p})", p = in(reg_addr) address, v = lateout(reg) value,
            options(nostack, readonly, preserves_flags));
    }
    value as u8
}

/// The stack pointer, read by an instruction whose story is that it returns an arbitrary address
/// ([`read_byte`]).
#[cfg(any(
    target_arch = "x86",
    target_arch = "x86_64",
    target_arch = "arm",
    target_arch = "aarch64",
    target_arch = "riscv32",
    target_arch = "riscv64",
    target_arch = "s390x"
))]
#[inline(always)]
fn stack_pointer() -> usize {
    let sp: usize;
    // SAFETY: the instruction only copies the stack pointer into a register.
    unsafe {
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, esp", out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
        core::arch::asm!("mov {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(any(target_arch = "riscv32", target_arch = "riscv64"))]
        core::arch::asm!("mv {}, sp", out(reg) sp, options(nomem, nostack, preserves_flags));
        #[cfg(target_arch = "s390x")]
        core::arch::asm!("lgr {}, %r15", out(reg) sp, options(nomem, nostack, preserves_flags));
    }
    sp
}

#[cfg(all(
    test,
    not(debug_assertions),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
mod tests {
    use super::{read_byte, stack_area, word_of};

    /// The bytes painted below the frame of [`written_below`].
    const PAINT: usize = 65536;

    /// Called from the frame that painted the stack below it with 0xa5, `stack_area::<N>` with
    /// 0x3c: how far below the top of the painted area its area ends, a little above it for a
    /// small frame that saves fewer registers than the one that painted, how many painted bytes
    /// below its area it wrote with data, and how many bytes of its area do not hold 0x3c. A zero
    /// is no data: a probe of the stack stores zeros where a frame larger than a page will lie,
    /// which reaches below an area that does not start at the bottom of its frame, as one of 4,095
    /// bytes on AArch64 Linux with Rust 1.95.
    #[inline(never)]
    fn written_below<const N: usize>() -> (isize, usize, usize) {
        let painted = stack_area::<PAINT>(word_of(0xa5));
        let area = stack_area::<N>(word_of(0x3c));
        // No call from here on, whose frame would write below this one.
        let (mut below, mut missed) = (0, 0);
        let mut p = painted;
        while p < area.min(painted + PAINT) {
            let b = read_byte(p);
            below += usize::from(b != 0xa5 && b != 0);
            p += 1;
        }
        let mut p = area;
        while p < area + N {
            missed += usize::from(read_byte(p) != 0x3c);
            p += 1;
        }
        let offset = (painted + PAINT) as isize - (area + N) as isize;
        (offset, below, missed)
    }

    /// The stack wipe writes every byte of its area and nothing of its own below it, such as the
    /// registers that a function it calls saves there (0.2.3 and 0.2.4 left 32 bytes there on
    /// AArch64), for lengths around those where its stores change width. Optimized builds only:
    /// unoptimized code calls functions to make volatile writes, and lays out its locals where it
    /// likes.
    #[test]
    fn the_stack_wipe_writes_its_area_and_nothing_below() {
        for (n, (offset, below, missed)) in [
            (1, written_below::<1>()),
            (15, written_below::<15>()),
            (16, written_below::<16>()),
            (31, written_below::<31>()),
            (32, written_below::<32>()),
            (33, written_below::<33>()),
            (100, written_below::<100>()),
            (4095, written_below::<4095>()),
            (4096, written_below::<4096>()),
            (24576, written_below::<24576>()),
        ] {
            // The area lies near the top of the painted one, so the bytes checked are those below.
            assert!(offset.abs() < 256, "{n} bytes: offset {offset}");
            assert_eq!(below, 0, "{n} bytes: {below} bytes written below the area");
            assert_eq!(
                missed, 0,
                "{n} bytes: {missed} bytes of the area not written"
            );
        }
    }
}
