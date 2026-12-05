/* Arm MPS2 with AN505, Cortex-M33 in the secure state: the secure aliases of SSRAM1 for code and
   of SSRAM2 for data. */
MEMORY { FLASH : ORIGIN = 0x10000000, LENGTH = 4M  RAM : ORIGIN = 0x38000000, LENGTH = 2M }
INCLUDE cortex-m.ld
