//! [`Locked`]: bytes in pages of their own, locked into memory.

use core::{
    ops::{Deref, DerefMut},
    ptr::NonNull,
};
use std::io;

use super::{ENABLED, wipe_raw};

/// A byte buffer of fixed length in pages of its own, which the operating system keeps in memory
/// and out of swap (`mlock`, `VirtualLock`), on Linux and Android out of core dumps
/// (`MADV_DONTDUMP`), and on Windows out of the reports of Windows Error Reporting
/// (`WerRegisterExcludedMemoryBlock`, from Windows 10 version 1703). When it is dropped it is wiped
/// while still locked, with the feature `zeroize` ([`ENABLED`]), then unlocked and handed back to
/// the operating system.
///
/// The pages are mapped for it alone (`mmap`, `VirtualAlloc`), since locks do not nest: a buffer
/// that shared a page with another would unlock it when it is dropped. Each buffer takes at least a
/// page of the memory that a process may lock, which is small by default: `RLIMIT_MEMLOCK`,
/// 8 MiB on recent Linux and 64 KiB on older kernels and in some containers, and on Windows the
/// process's minimum working set (`SetProcessWorkingSetSize`). Windows Error Reporting leaves out
/// at most `WER_MAX_REGISTERED_ENTRIES` blocks in a process, 512, and each buffer takes one for
/// every 2 GiB. [`Locked::zeroed`] fails when the operating system refuses any of it, rather than
/// handing out memory that is not locked or left out, so a caller chooses what to do then.
///
/// What it does not do: the pages have no guard pages or canaries around them, since safe Rust
/// cannot overrun them, and no `mprotect` between uses, which would cost two system calls per use
/// and protect against no other thread. A process that forks keeps a copy in the child, which
/// Linux does not lock, unless [`Locked::wipe_on_fork`] asked Linux to give the child zeros
/// instead. Hibernation writes locked pages to disk. On Windows, Microsoft documents the exclusion
/// for error reports only, so a dump that other software writes, a debugger or
/// `MiniDumpWriteDump`, may hold the pages, and so may any dump before Windows 10 version 1703. And
/// the bytes are only as safe as the code that copies them out, into registers, stack slots or
/// other buffers.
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
            // SAFETY: the mapping of `size` bytes, which nothing uses. A failed exclusion from
            // dumps has undone itself.
            unsafe {
                os::unlock(ptr, size);
                os::unmap(ptr, size);
            }
            return Err(e);
        }
        Ok(Self { ptr, len })
    }

    /// Asks Linux to give every process forked from this one zeros in place of these bytes
    /// (`MADV_WIPEONFORK`, from Linux 4.14), so that a child does not get a copy of the secret,
    /// as `madvise(2)` suggests for the secrets of a server that forks. This process keeps them.
    /// The child reads zeros as if they were the secret, so ask only for a secret that no child
    /// uses, and before writing it, since a fork in between copies it.
    ///
    /// It fails with the error of the kernel where it refuses (`EINVAL` before Linux 4.14), and
    /// with [`io::ErrorKind::Unsupported`] on other Unix systems. On Windows, which has no fork,
    /// it has nothing to do.
    ///
    /// ```
    /// use side_channel_toolkit::wipe::Locked;
    ///
    /// let mut key = Locked::zeroed(32).expect("the operating system locks 32 bytes");
    /// match key.wipe_on_fork() {
    ///     Ok(()) => {}
    ///     // macOS and the BSDs: a forked child would still get a copy.
    ///     Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {}
    ///     Err(e) => panic!("{e}"),
    /// }
    /// key.copy_from_slice(&[7; 32]);
    /// ```
    pub fn wipe_on_fork(&self) -> io::Result<()> {
        if self.len == 0 {
            return Ok(());
        }
        let size = os::mapped(self.len).expect("the size it was mapped with");
        // SAFETY: the mapping of `size` bytes that `zeroed` made, which `self` owns.
        unsafe { os::wipe_on_fork(self.ptr, size) }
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
        // SAFETY: the mapping of `size` bytes that `zeroed` made, locked and left out of dumps,
        // which nothing uses after this drop. The wipe comes before the unlock, so that no page
        // leaves memory unwiped, and the end of the exclusion before the unmapping, so that it
        // does not cover memory mapped there later.
        unsafe {
            if ENABLED {
                wipe_raw(self.ptr.as_ptr(), self.len);
            }
            os::end_dump_exclusion(self.ptr, size);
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

    /// Ends what [`exclude_from_dumps`] did: nothing, since the advice ends with the mapping.
    ///
    /// # Safety
    /// None: it does nothing.
    pub(super) unsafe fn end_dump_exclusion(_: NonNull<u8>, _: usize) {}

    /// Asks the kernel to give a forked child zeros in place of the mapping.
    ///
    /// # Safety
    /// `ptr` and `size` are a mapping that [`map`] made.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) unsafe fn wipe_on_fork(ptr: NonNull<u8>, size: usize) -> io::Result<()> {
        // SAFETY: the caller's promise: the pages are mapped, private and anonymous, as the
        // advice requires, and it changes only what a forked child sees.
        match unsafe { libc::madvise(ptr.as_ptr().cast(), size, libc::MADV_WIPEONFORK) } {
            0 => Ok(()),
            _ => Err(io::Error::last_os_error()),
        }
    }

    /// Refuses: on this system `Locked` has no way to wipe the mapping in a forked child.
    ///
    /// # Safety
    /// None: it does nothing.
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(super) unsafe fn wipe_on_fork(_: NonNull<u8>, _: usize) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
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
        ffi::{c_char, c_void},
        ptr::{self, NonNull},
    };
    use std::{
        io,
        sync::{Mutex, OnceLock, PoisonError},
    };

    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RELEASE: u32 = 0x8000;
    const PAGE_READWRITE: u32 = 0x04;

    // The functions of memoryapi.h and libloaderapi.h, as Microsoft documents them, declared here
    // rather than through a crate of bindings.
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualAlloc(address: *mut c_void, size: usize, kind: u32, protect: u32) -> *mut c_void;
        fn VirtualFree(address: *mut c_void, size: usize, kind: u32) -> i32;
        fn VirtualLock(address: *mut c_void, size: usize) -> i32;
        fn VirtualUnlock(address: *mut c_void, size: usize) -> i32;
        fn GetModuleHandleA(name: *const c_char) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> Option<Procedure>;
    }

    /// What `GetProcAddress` returns, `FARPROC`, before it is given its real signature.
    type Procedure = unsafe extern "system" fn() -> isize;

    /// `WerRegisterExcludedMemoryBlock` and `WerUnregisterExcludedMemoryBlock` of werapi.h, which
    /// return an `HRESULT`.
    struct Wer {
        register: unsafe extern "system" fn(address: *const c_void, size: u32) -> i32,
        unregister: unsafe extern "system" fn(address: *const c_void) -> i32,
    }

    /// The functions of Windows Error Reporting that leave a block out of its reports, looked up
    /// in kernel32.dll when first needed, or `None` on a Windows older than 10 version 1703, which
    /// lacks them. Imported the usual way, they would keep a program from starting there.
    fn wer() -> Option<&'static Wer> {
        static WER: OnceLock<Option<Wer>> = OnceLock::new();
        WER.get_or_init(|| {
            // SAFETY: kernel32.dll is loaded in every process, the names end in a NUL, and the two
            // functions have the signatures of `Wer`, as werapi.h declares them.
            unsafe {
                let module = GetModuleHandleA(c"kernel32.dll".as_ptr());
                if module.is_null() {
                    return None;
                }
                let register = GetProcAddress(module, c"WerRegisterExcludedMemoryBlock".as_ptr())?;
                let unregister =
                    GetProcAddress(module, c"WerUnregisterExcludedMemoryBlock".as_ptr())?;
                Some(Wer {
                    register: core::mem::transmute::<
                        Procedure,
                        unsafe extern "system" fn(*const c_void, u32) -> i32,
                    >(register),
                    unregister: core::mem::transmute::<
                        Procedure,
                        unsafe extern "system" fn(*const c_void) -> i32,
                    >(unregister),
                })
            }
        })
        .as_ref()
    }

    /// The most bytes left out as one block, whose size is 32 bits: 2 GiB.
    const BLOCK: usize = 1 << 31;

    /// The error of an `HRESULT`: the Windows error that it carries, if it was made from one
    /// (`HRESULT_FROM_WIN32`), so that `io::Error::kind` knows it, or else the `HRESULT` itself.
    fn hresult_error(result: i32) -> io::Error {
        let bits = result as u32;
        if bits & 0xffff_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((bits & 0xffff) as i32)
        } else {
            io::Error::from_raw_os_error(result)
        }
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

    /// Serializes the calls into Windows Error Reporting, whose documentation does not say that
    /// they may run in several threads at once.
    static WER_CALLS: Mutex<()> = Mutex::new(());

    /// Leaves the allocation out of the reports of Windows Error Reporting, in blocks of at most
    /// [`BLOCK`] bytes, where Windows can. On a failure it ends the exclusion of the blocks before.
    ///
    /// # Safety
    /// `ptr` and `size` are an allocation that [`map`] made.
    pub(super) unsafe fn exclude_from_dumps(ptr: NonNull<u8>, size: usize) -> io::Result<()> {
        let Some(wer) = wer() else {
            return Ok(());
        };
        let _calls = WER_CALLS.lock().unwrap_or_else(PoisonError::into_inner);
        let mut start = 0;
        while start < size {
            let len = (size - start).min(BLOCK);
            // SAFETY: `len` bytes from `start` lie in the allocation, by the caller's promise, and
            // Windows Error Reporting only notes them.
            let result = unsafe { (wer.register)(ptr.as_ptr().add(start).cast(), len as u32) };
            if result < 0 {
                // SAFETY: the blocks before `start`, which the loop registered.
                unsafe { unregister(wer, ptr, start) };
                return Err(hresult_error(result));
            }
            start += len;
        }
        Ok(())
    }

    /// Ends what [`exclude_from_dumps`] did for the first `size` bytes. An error leaves nothing to
    /// undo.
    ///
    /// # Safety
    /// `ptr` is an allocation that [`map`] made, at least `size` bytes long.
    pub(super) unsafe fn end_dump_exclusion(ptr: NonNull<u8>, size: usize) {
        let Some(wer) = wer() else {
            return;
        };
        let _calls = WER_CALLS.lock().unwrap_or_else(PoisonError::into_inner);
        // SAFETY: the caller's promise.
        unsafe { unregister(wer, ptr, size) };
    }

    /// Forgets the blocks of [`exclude_from_dumps`] in the first `size` bytes, with
    /// [`WER_CALLS`] held.
    ///
    /// # Safety
    /// `ptr` is an allocation that [`map`] made, at least `size` bytes long.
    unsafe fn unregister(wer: &Wer, ptr: NonNull<u8>, size: usize) {
        for start in (0..size).step_by(BLOCK) {
            // SAFETY: the start of a block in the allocation, by the caller's promise, which
            // Windows Error Reporting only forgets.
            unsafe { (wer.unregister)(ptr.as_ptr().add(start).cast()) };
        }
    }

    /// Has nothing to do: Windows has no fork.
    ///
    /// # Safety
    /// None: it does nothing.
    pub(super) unsafe fn wipe_on_fork(_: NonNull<u8>, _: usize) -> io::Result<()> {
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
