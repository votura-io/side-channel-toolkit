#![doc = include_str!("../README.md")]
#![no_std]

#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "asmcheck")]
pub mod asmcheck;
mod barrier;
pub mod ct;
pub mod ctgrind;
pub mod dit;
pub mod fault;
#[cfg(feature = "leakage")]
pub mod leakage;
pub mod mask;
pub mod shuffle;
pub mod spec;
#[cfg(feature = "timing")]
pub mod timing;
pub mod wipe;
pub mod zkt;
