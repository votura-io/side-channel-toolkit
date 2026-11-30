//! Arm's data-independent timing (`PSTATE.DIT`, FEAT_DIT) for the length of a computation.
//!
//! With DIT set, the Arm architecture requires the time of a sequence of data-independent-time
//! instructions not to depend on their data. Among them are the logical, arithmetic and shift
//! instructions, multiplications such as `MADD` and `UMULH`, the conditional selects, and the
//! ordinary loads and stores, whose time then does not depend on the value loaded or stored,
//! though it still depends on the address. Division is not among them, nor is every load (a
//! load from a literal, `CAS` and `SWP` are not): the reference is Arm's description of the
//! register `DIT` (DDI 0601, version 2026-09). With DIT clear, the architecture states nothing
//! about timing. On Apple's M3, setting DIT also turned off the data memory-dependent
//! prefetcher in the measurements of the GoFetch authors (USENIX Security 2024), and the load
//! value predictor of its performance cores in those of the FLOP authors (USENIX Security
//! 2025), observations of researchers and not guarantees from Apple.
//!
//! A [`DitGuard`] sets DIT where the processor has it, follows it with a speculation barrier
//! (`SB`, or `DSB NSH` and `ISB` where `SB` is missing, as Apple's guide to arm64 code
//! recommends), and restores the previous value when it is dropped, also when a panic unwinds. Guards nest. DIT is a property of the thread that
//! sets it, so a guard cannot be sent to another thread. [`WithDit`] sets it around every poll
//! of a future instead, and with the feature `rayon`, `pool` runs parallel work on threads that
//! all have it set.
//!
//! On other architectures, and on processors without FEAT_DIT, a guard does nothing, and
//! [`is_supported`] says so. Detection at run time needs the feature `std`, and the standard
//! library detects DIT on Linux, Android and Apple platforms. Without it, or elsewhere, a guard
//! sets DIT only where the target guarantees FEAT_DIT at compile time, as
//! `aarch64-apple-darwin` does, or with `-C target-feature=+dit`.
//!
//! DIT does not replace code without branches and memory accesses that depend on secrets: it
//! makes the time of the instructions above independent of their operands, not the path that
//! the code takes or the addresses that it reads.

use core::fmt;
use core::future::Future;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};

/// Sets DIT for its lifetime (module docs).
///
/// ```
/// use side_channel_toolkit::dit::{self, DitGuard};
///
/// let guard = DitGuard::new();
/// // Work on secrets here.
/// assert!(dit::is_enabled() || !dit::is_supported());
/// drop(guard);
/// ```
///
/// A guard stays on the thread that made it:
///
/// ```compile_fail,E0277
/// fn send<T: Send>(_: T) {}
/// send(side_channel_toolkit::dit::DitGuard::new());
/// ```
#[must_use = "DIT is set only while the guard lives"]
pub struct DitGuard {
    /// The register to write back on drop, or `None` when there is nothing to restore.
    #[cfg(target_arch = "aarch64")]
    previous: Option<u64>,
    /// DIT belongs to the thread that set it.
    _thread: PhantomData<*const ()>,
}

impl DitGuard {
    /// Sets DIT, if the processor has it, until the guard is dropped.
    #[inline]
    pub fn new() -> Self {
        Self {
            #[cfg(target_arch = "aarch64")]
            previous: aarch64::enable(),
            _thread: PhantomData,
        }
    }
}

impl Default for DitGuard {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DitGuard {
    #[inline]
    fn drop(&mut self) {
        #[cfg(target_arch = "aarch64")]
        if let Some(previous) = self.previous {
            // SAFETY: `previous` was read on this thread, since a guard cannot leave it, on a
            // processor with FEAT_DIT.
            unsafe { aarch64::write(previous) }
        }
    }
}

impl fmt::Debug for DitGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DitGuard")
    }
}

/// Whether the processor has DIT and this build can tell, so that a [`DitGuard`] sets it.
#[inline]
pub fn is_supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        aarch64::has_dit()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Whether DIT is set on this thread now, `false` where [`is_supported`] is.
#[inline]
pub fn is_enabled() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        aarch64::is_set()
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Runs `f` with DIT set: a [`DitGuard`] around it.
#[inline]
pub fn with_dit<T>(f: impl FnOnce() -> T) -> T {
    let _dit = DitGuard::new();
    f()
}

/// A future that sets DIT around each of its polls.
///
/// An executor may poll a future on a different thread each time. A [`DitGuard`] held across
/// an `.await` would stay on the first thread, and the compiler rejects such a future where it
/// must be `Send`. This wrapper makes a guard for each poll, on the thread that polls, so it is
/// `Send` when the future is. Work that the future hands to other tasks or threads runs without
/// it.
///
/// ```
/// use core::future::Future;
/// use core::pin::pin;
/// use core::task::{Context, Poll, Waker};
/// use side_channel_toolkit::dit::{self, WithDit};
///
/// let mut future = pin!(WithDit::new(async { dit::is_enabled() }));
/// let mut cx = Context::from_waker(Waker::noop());
/// assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(dit::is_supported()));
/// ```
#[must_use = "futures do nothing unless they are polled"]
pub struct WithDit<F> {
    future: F,
}

impl<F> WithDit<F> {
    /// Wraps `future`.
    #[inline]
    pub const fn new(future: F) -> Self {
        Self { future }
    }

    /// The wrapped future.
    #[inline]
    pub fn into_inner(self) -> F {
        self.future
    }
}

impl<F: Future> Future for WithDit<F> {
    type Output = F::Output;

    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        let _dit = DitGuard::new();
        // SAFETY: the future is pinned structurally. Nothing moves it out of a pinned wrapper
        // (`into_inner` takes the wrapper by value, which a pin allows only when `F: Unpin`),
        // the wrapper has no `Drop`, and it is `Unpin` only when `F` is.
        unsafe { self.map_unchecked_mut(|this| &mut this.future) }.poll(cx)
    }
}

impl<F> fmt::Debug for WithDit<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WithDit").finish_non_exhaustive()
    }
}

/// A builder of a rayon thread pool whose threads set DIT when they start and keep it for their
/// life (the feature `rayon`).
///
/// The builder carries a start handler that sets DIT. A later call of
/// [`rayon::ThreadPoolBuilder::start_handler`] replaces it, and the threads then run without
/// DIT.
#[cfg(feature = "rayon")]
pub fn pool_builder() -> rayon::ThreadPoolBuilder {
    // The guard is never dropped: DIT stays set until the thread ends.
    rayon::ThreadPoolBuilder::new().start_handler(|_| core::mem::forget(DitGuard::new()))
}

/// A rayon thread pool whose threads run with DIT set, built on first use (the feature `rayon`).
///
/// A computation that [`rayon::ThreadPool::install`]s it runs on one of its threads, and so do
/// the parallel iterators and joins inside it, since rayon's work stealing stays within the
/// pool. A guard is per thread, so a guard of the caller does not reach the threads of rayon's
/// global pool, and this pool takes their place for work on secrets. It has as many threads as
/// rayon's default (the variable `RAYON_NUM_THREADS`, or one per logical CPU). On a processor
/// without FEAT_DIT it is an ordinary pool.
///
/// # Panics
/// If rayon cannot start the pool's threads.
#[cfg(feature = "rayon")]
pub fn pool() -> &'static rayon::ThreadPool {
    static POOL: std::sync::OnceLock<rayon::ThreadPool> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        pool_builder()
            .thread_name(|i| std::format!("dit-worker-{i}"))
            .build()
            .expect("the threads of a rayon pool with DIT")
    })
}

#[cfg(target_arch = "aarch64")]
mod aarch64 {
    use core::arch::asm;

    /// The bit of `PSTATE.DIT` in the register `DIT`.
    const DIT_BIT: u64 = 1 << 24;

    /// FEAT_DIT, at compile time where the target guarantees it, otherwise at run time with the
    /// feature `std`.
    #[inline]
    pub(super) fn has_dit() -> bool {
        #[cfg(feature = "std")]
        {
            cfg!(target_feature = "dit") || std::arch::is_aarch64_feature_detected!("dit")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "dit")
        }
    }

    /// FEAT_SB, the same way.
    #[inline]
    fn has_sb() -> bool {
        #[cfg(feature = "std")]
        {
            cfg!(target_feature = "sb") || std::arch::is_aarch64_feature_detected!("sb")
        }
        #[cfg(not(feature = "std"))]
        {
            cfg!(target_feature = "sb")
        }
    }

    /// Sets DIT and returns the previous value of the register, to restore, or `None` when
    /// there is nothing to restore: without FEAT_DIT, or when DIT is set already (an outer
    /// guard holds it, and its barrier has run).
    #[inline]
    pub(super) fn enable() -> Option<u64> {
        if !has_dit() {
            return None;
        }
        // SAFETY: FEAT_DIT was detected above, and FEAT_SB is checked before `sb` runs.
        unsafe {
            let previous = read();
            if previous & DIT_BIT != 0 {
                return None;
            }
            set();
            if has_sb() {
                sb()
            } else {
                barrier()
            }
            Some(previous)
        }
    }

    /// Whether DIT is set, `false` without FEAT_DIT.
    #[inline]
    pub(super) fn is_set() -> bool {
        // SAFETY: FEAT_DIT was detected first.
        has_dit() && unsafe { read() } & DIT_BIT != 0
    }

    /// The register `DIT`.
    #[target_feature(enable = "dit")]
    unsafe fn read() -> u64 {
        let value: u64;
        // SAFETY: the caller checked FEAT_DIT. Reading the register has no other effect.
        unsafe { asm!("mrs {}, dit", out(reg) value, options(nomem, nostack, preserves_flags)) };
        value
    }

    /// Writes the register `DIT`, a value read before by [`read`]. Not `nomem`, so that memory
    /// accesses stay on their side of it.
    #[target_feature(enable = "dit")]
    pub(super) unsafe fn write(value: u64) {
        // SAFETY: the caller checked FEAT_DIT and passes a value of the register.
        unsafe { asm!("msr dit, {}", in(reg) value, options(nostack, preserves_flags)) };
    }

    /// Sets DIT. Not `nomem`, so that memory accesses stay on their side of it.
    #[target_feature(enable = "dit")]
    unsafe fn set() {
        // SAFETY: the caller checked FEAT_DIT.
        unsafe { asm!("msr dit, #1", options(nostack, preserves_flags)) };
    }

    /// The speculation barrier: nothing after it runs, even speculatively, before DIT is set.
    #[target_feature(enable = "sb")]
    unsafe fn sb() {
        // SAFETY: the caller checked FEAT_SB.
        unsafe { asm!("sb", options(nostack, preserves_flags)) };
    }

    /// Without FEAT_SB, the heavier barrier that takes its place.
    #[inline]
    fn barrier() {
        // SAFETY: DSB and ISB exist on every AArch64 processor.
        unsafe { asm!("dsb nsh", "isb sy", options(nostack, preserves_flags)) };
    }
}
