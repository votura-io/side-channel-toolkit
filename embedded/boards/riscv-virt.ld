/* QEMU's virt machine, RV32, started with -bios none at the start of RAM: everything in RAM,
   which QEMU loads directly, .bss zeroed by the start routine, the stack at the end. */
ENTRY(_start);
MEMORY { RAM : ORIGIN = 0x80000000, LENGTH = 16M }
SECTIONS
{
    .text : { KEEP(*(.text.start)) *(.text .text.*) } > RAM
    .rodata : ALIGN(4) { *(.rodata .rodata.* .srodata .srodata.*) } > RAM
    .data : ALIGN(4) { *(.data .data.* .sdata .sdata.*) } > RAM
    .bss (NOLOAD) : ALIGN(4) { _sbss = .; *(.bss .bss.* .sbss .sbss.* COMMON) . = ALIGN(4); _ebss = .; } > RAM
    _stack_top = ORIGIN(RAM) + LENGTH(RAM);
}
