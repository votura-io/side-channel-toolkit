//! [`Locked`]: bytes in pages of their own, locked into memory.

use core::{
    ops::{Deref, DerefMut},
    ptr::NonNull,
};
use std::io;

use super::{ENABLED, wipe_raw};

/// A byte buffer of fixed length in pages of its own, which the operating system keeps in memory
/// and out of swap (`mlock`, `VirtualLock`), and on Linux and Android out of core dumps
/// (`MADV_DONTDUMP`). When it is dropped it is wiped while still locked, with the feature
/// `zeroize` ([`ENABLED`]), then unlocked and handed back to the operating system.
///
/// The pages are mapped for it alone (`mmap`, `VirtualAlloc`), since locks do not nest: a buffer
/// that shared a page with another would unlock it when it is dropped. Each buffer takes at least a
/// page of the memory that a process may lock, which is small by default: `RLIMIT_MEMLOCK`,
/// 8 MiB on recent Linux and 64 KiB on older kernels and in some containers, and on Windows the
/// process's minimum working set (`SetProcessWorkingSetSize`). [`Locked::zeroed`] fails when the
/// operating system refuses, rather than handing out memory that is not locked, so a caller
/// chooses what to do then.
///
/// What it does not do: the pages have no guard pages or canaries around them, since safe Rust
/// cannot overrun them, and no `mprotect` between uses, which would cost two system calls per use
/// and protect against no other thread. A process that forks keeps a copy in the child, which
/// Linux does not lock. Hibernation writes locked pages to disk. On Windows a crash dump may hold
/// the pages, since `Locked` does not yet ask Windows Error Reporting to leave them out. And the
/// bytes are only as safe as the code that copies them out, into registers, stack slots or other
/// buffers.
///
/// ```
/// use side_channel_toolkit::wipe::Locked;
///
/// let mut key = Locked::zeroed(32).expect("the operating system locks 32 bytes");
/// key.copy_from_slice(&[7; 32]);
/// assert_eq!(key[31], 7);
/// // The pages are wiped, unlocked and unmapped here, when `key` is dropped.
/// ```
pub struct Locked {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: a `Locked` owns its bytes, as a `Box<[u8]>` does, and the pages are not tied to a thread.
unsafe impl Send for Locked {}
// SAFETY: shared references give only `&[u8]`.
unsafe impl Sync for Locked {}

impl Locked {
    /// `len` zero bytes in pages of their own, locked into memory, or the error of the operating
    /// system that refused to map or lock them (`RLIMIT_MEMLOCK`, for one), or `OutOfMemory` for a
    /// length that does not fit in the address space.
    pub fn zeroed(len: usize) -> io::Result<Self> {
        if len == 0 {
            return Ok(Self {
                ptr: NonNull::dangling(),
                len,
            });
        }
        let size = os::mapped(len).ok_or(io::ErrorKind::OutOfMemory)?;
        // SAFETY: `size` is a positive multiple of the page size, at most `isize::MAX`.
        let ptr = unsafe { os::map(size) }?;
        // SAFETY: `ptr` is the mapping of `size` bytes just made, and on failure nothing else uses
        // it.
        let set_up =
            unsafe { os::lock(ptr, size).and_then(|()| os::exclude_from_dumps(ptr, size)) };
        if let Err(e) = set_up {
            // SAFETY: the mapping of `size` bytes, which nothing uses.
            unsafe {
                os::unlock(ptr, size);
                os::unmap(ptr, size);
            }
            return Err(e);
        }
        Ok(Self { ptr, len })
    }
}

impl Deref for Locked {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // SAFETY: `len` bytes from `ptr`, mapped and zeroed by the operating system or written
        // since, owned by `self` (or dangling with a length of 0).
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for Locked {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as in `deref`, and `&mut self` makes it the only reference.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        if self.len == 0 {
            return;
        }
        let size = os::mapped(self.len).expect("the size it was mapped with");
        // SAFETY: the mapping of `size` bytes that `zeroed` made, locked, which nothing uses after
        // this drop. The wipe comes before the unlock, so that no page leaves memory unwiped.
        unsafe {
            if ENABLED {
                wipe_raw(self.ptr.as_ptr(), self.len);
            }
            os::unlock(self.ptr, size);
            os::unmap(self.ptr, size);
        }
    }
}

impl core::fmt::Debug for Locked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Locked({} bytes)", self.len)
    }
}

#[cfg(unix)]
mod os {
    use core::ptr::{self, NonNull};
    use std::io;

    /// The length of the mapping for `len` bytes: whole pages, or `None` if it does not fit.
    pub(super) fn mapped(len: usize) -> Option<usize> {
        // SAFETY: `sysconf` only reads a configuration value.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page = usize::try_from(page).ok().filter(|&p| p > 0)?;
        len.checked_next_multiple_of(page)
            .filter(|&size| size <= isize::MAX as usize)
    }

    /// Maps `size` bytes of zeros, readable and writable, for this process alone.
    ///
    /// # Safety
    /// `size` is a positive multiple of the page size.
    pub(super) unsafe fn map(size: usize) -> io::Result<NonNull<u8>> {
        // SAFETY: an anonymous private mapping at an address the system chooses, which touches no
        // existing memory.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        NonNull::new(ptr.cast()).ok_or_else(|| io::Error::from(io::ErrorKind::OutOfMemory))
    }

    /// Locks the mapping into memory.
    ///
    /// # Safety
    /// `ptr` and `size` are a mapping that [`map`] made.
    pub(super) unsafe fn lock(ptr: NonNull<u8>, size: usize) -> io::Result<()> {
        // SAFETY: the caller's promise: the pages are mapped.
        match unsafe { libc::mlock(ptr.as_ptr().cast(), size) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Leaves the mapping out of core dumps, where the system can.
    ///
    /// # Safety
    /// `ptr` and `size` are a mapping that [`map`] made.
    pub(super) unsafe fn exclude_from_dumps(ptr: NonNull<u8>, size: usize) -> io::Result<()> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // SAFETY: the caller's promise: the pages are mapped, and the advice changes only what
            // a core dump holds.
            let advised = unsafe { libc::madvise(ptr.as_ptr().cast(), size, libc::MADV_DONTDUMP) };
            if advised != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let _ = (ptr, size);
        Ok(())
    }

    /// Unlocks the mapping. An error leaves nothing to undo.
    ///
    /// # Safety
    /// `ptr` and `size` are a mapping that [`map`] made.
    pub(super) unsafe fn unlock(ptr: NonNull<u8>, size: usize) {
        // SAFETY: the caller's promise: the pages are mapped.
        unsafe { libc::munlock(ptr.as_ptr().cast(), size) };
    }

    /// Unmaps the mapping.
    ///
    /// # Safety
    /// `ptr` and `size` are a mapping that [`map`] made, which nothing uses any more.
    pub(super) unsafe fn unmap(ptr: NonNull<u8>, size: usize) {
        // SAFETY: the caller's promise.
        unsafe { libc::munmap(ptr.as_ptr().cast(), size) };
    }
}

#[cfg(windows)]
mod os {
    use core::{
        ffi::c_void,
        ptr::{self, NonNull},
    };
    use std::io;

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    // The functions of memoryapi.h, as Microsoft documents them, declared here rather than through
    // a crate of bindings.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
        fn VirtualLock(address: *mut c_void, size: usize) -> i32;
        fn VirtualUnlock(address: *mut c_void, size: usize) -> i32;
    }

    /// The length to ask for `len` bytes, or `None` if it does not fit. `VirtualAlloc` rounds it up
    /// to whole pages.
    pub(super) fn mapped(len: usize) -> Option<usize> {
        // 64 KiB, the granularity of `VirtualAlloc`'s addresses, leaves room for the rounding.
        Some(len).filter(|&len| len <= isize::MAX as usize - 0x1_0000)
    }

    /// Commits `size` bytes of zeros, readable and writable, for this process alone.
    ///
    /// # Safety
    /// `size` is positive.
    pub(super) unsafe fn map(size: usize) -> io::Result<NonNull<u8>> {
        // SAFETY: a new allocation at an address the system chooses, which touches no existing
        // memory.
        let ptr = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        NonNull::new(ptr.cast()).ok_or_else(io::Error::last_os_error)
    }

    /// Locks the allocation into memory.
    ///
    /// # Safety
    /// `ptr` and `size` are an allocation that [`map`] made.
    pub(super) unsafe fn lock(ptr: NonNull<u8>, size: usize) -> io::Result<()> {
        // SAFETY: the caller's promise: the pages are committed.
        match unsafe { VirtualLock(ptr.as_ptr().cast(), size) } {
            0 => Err(io::Error::last_os_error()),
            _ => Ok(()),
        }
    }

    /// Leaves nothing out on Windows. Windows Error Reporting can leave a block out of its error
    /// reports (`WerRegisterExcludedMemoryBlock`, from Windows 10 version 1703, up to a limit of
    /// registered blocks), but its documentation does not say whether other dumps honor that, and
    /// `Locked` does not use it yet.
    ///
    /// # Safety
    /// None: it does nothing.
    pub(super) unsafe fn exclude_from_dumps(_: NonNull<u8>, _: usize) -> io::Result<()> {
        Ok(())
    }

    /// Unlocks the allocation. An error leaves nothing to undo.
    ///
    /// # Safety
    /// `ptr` and `size` are an allocation that [`map`] made.
    pub(super) unsafe fn unlock(ptr: NonNull<u8>, size: usize) {
        // SAFETY: the caller's promise: the pages are committed.
        unsafe { VirtualUnlock(ptr.as_ptr().cast(), size) };
    }

    /// Releases the allocation.
    ///
    /// # Safety
    /// `ptr` is an allocation that [`map`] made, which nothing uses any more.
    pub(super) unsafe fn unmap(ptr: NonNull<u8>, _: usize) {
        // SAFETY: the caller's promise. `MEM_RELEASE` takes a size of 0 and the base address.
        unsafe { VirtualFree(ptr.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}
