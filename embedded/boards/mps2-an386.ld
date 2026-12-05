/* Arm MPS2 with AN386, Cortex-M4: SSRAM1 for code, SSRAM2 for data. */
MEMORY { FLASH : ORIGIN = 0x00000000, LENGTH = 4M  RAM : ORIGIN = 0x20000000, LENGTH = 2M }
INCLUDE cortex-m.ld
