/* Test image for QEMU MPS2 AN386 (Cortex-M4). No board runtime or heap. */
ENTRY(Reset)
MEMORY
{
    FLASH (rx) : ORIGIN = 0x00000000, LENGTH = 4M
    RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 1M
}
SECTIONS
{
    .vectors : {
        LONG(ORIGIN(RAM) + LENGTH(RAM))
        LONG(Reset | 1)
    } > FLASH
    .text : { *(.text .text.*) } > FLASH
    .rodata : { *(.rodata .rodata.*) } > FLASH
    .ARM.exidx : { *(.ARM.exidx .ARM.exidx.*) } > FLASH
    .data : { *(.data .data.*) } > RAM
    .bss (NOLOAD) : { *(.bss .bss.*) } > RAM
}
