/* A Cortex-M image for QEMU: the vector table at the start of FLASH, .data copied from FLASH to
   RAM by the reset handler, .bss zeroed by it, the stack at the end of RAM. The board script
   includes this after defining the regions FLASH and RAM. */
ENTRY(reset);
EXTERN(VECTORS);
SECTIONS
{
    .vector_table ORIGIN(FLASH) : { KEEP(*(.vector_table)) } > FLASH
    .text : { *(.text .text.*) } > FLASH
    .rodata : ALIGN(4) { *(.rodata .rodata.*) } > FLASH
    .data : ALIGN(4) { _sdata = .; *(.data .data.*) . = ALIGN(4); _edata = .; } > RAM AT > FLASH
    _sidata = LOADADDR(.data);
    .bss (NOLOAD) : ALIGN(4) { _sbss = .; *(.bss .bss.* COMMON) . = ALIGN(4); _ebss = .; } > RAM
    _stack_top = ORIGIN(RAM) + LENGTH(RAM);
    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab.*) }
}
