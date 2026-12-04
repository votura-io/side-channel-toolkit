//! Tests of `zkt`. Off RISC-V there is no Zkt. On RISC-V the test reads what the processor should
//! report from `SIDE_CHANNEL_TOOLKIT_EXPECT_ZKT` (`1` or `0`), which CI sets for the CPU model it
//! gives QEMU, and otherwise only checks that the answer stays the same.

use side_channel_toolkit::zkt;

#[test]
fn zkt_is_reported_as_expected() {
    let supported = zkt::is_supported();
    assert_eq!(supported, zkt::is_supported());
    if !cfg!(any(target_arch = "riscv32", target_arch = "riscv64")) {
        assert!(!supported);
    }
    match std::env::var("SIDE_CHANNEL_TOOLKIT_EXPECT_ZKT").as_deref() {
        Ok("1") => assert!(supported, "Zkt expected"),
        Ok("0") => assert!(!supported, "no Zkt expected"),
        _ => {}
    }
}
