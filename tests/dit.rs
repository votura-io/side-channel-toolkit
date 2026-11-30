//! The guard, the future wrapper and the pool set DIT where the processor has it, and restore
//! the previous value.

use core::future::Future;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};

use side_channel_toolkit::dit::{self, DitGuard, WithDit};

/// DIT is set inside a guard, also a nested one, and restored after it, also after a panic.
#[test]
fn guards_set_and_restore_dit() {
    let before = dit::is_enabled();
    let inside = dit::is_supported() || before;
    {
        let _outer = DitGuard::new();
        assert_eq!(dit::is_enabled(), inside);
        {
            let _inner = DitGuard::new();
            assert_eq!(dit::is_enabled(), inside);
        }
        assert_eq!(
            dit::is_enabled(),
            inside,
            "an inner guard cleared the outer one's DIT"
        );
    }
    assert_eq!(dit::is_enabled(), before);
    assert_eq!(dit::with_dit(dit::is_enabled), inside);
    assert_eq!(dit::is_enabled(), before);
    let unwound = std::panic::catch_unwind(|| {
        let _dit = DitGuard::new();
        panic!("unwinds through the guard");
    });
    assert!(unwound.is_err());
    assert_eq!(dit::is_enabled(), before);
}

/// Where the processor has no DIT, or this build cannot tell, nothing is set.
#[test]
fn without_support_nothing_is_set() {
    if dit::is_supported() {
        return;
    }
    let _dit = DitGuard::new();
    assert!(!dit::is_enabled());
}

/// A future that records whether DIT is set at each poll, and is ready at the second.
struct Probe<'a> {
    seen: &'a mut Vec<bool>,
}

impl Future for Probe<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.seen.push(dit::is_enabled());
        if self.seen.len() < 2 {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    }
}

/// The wrapped future runs with DIT set while it is polled, and the thread is restored between
/// polls.
#[test]
fn the_future_runs_with_dit_while_polled() {
    let before = dit::is_enabled();
    let mut seen = Vec::new();
    {
        let mut future = pin!(WithDit::new(Probe { seen: &mut seen }));
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(dit::is_enabled(), before);
        assert_eq!(future.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(dit::is_enabled(), before);
    }
    assert_eq!(seen, [dit::is_supported() || before; 2]);
}

/// The wrapper is `Send` when its future is, unlike a future that holds a guard across a poll.
#[test]
fn the_wrapper_is_send_when_its_future_is() {
    fn send<T: Send>(_: &T) {}
    let future = WithDit::new(async { dit::is_enabled() });
    send(&future);
    drop(future.into_inner());
}

/// Every thread of the pool has DIT set: the installed closure and the items of a parallel
/// iterator inside it, more of them than the pool has threads. rayon's global pool does not.
#[cfg(feature = "rayon")]
#[test]
fn the_pool_runs_with_dit() {
    use rayon::prelude::*;
    if !dit::is_supported() || dit::is_enabled() {
        return;
    }
    let (outer, inner) = dit::pool().install(|| {
        let inner: Vec<bool> = (0..256)
            .into_par_iter()
            .map(|_| dit::is_enabled())
            .collect();
        (dit::is_enabled(), inner)
    });
    assert!(outer);
    assert!(inner.iter().all(|&set| set));
    let global: Vec<bool> = (0..256)
        .into_par_iter()
        .map(|_| dit::is_enabled())
        .collect();
    assert!(global.contains(&false));
}
