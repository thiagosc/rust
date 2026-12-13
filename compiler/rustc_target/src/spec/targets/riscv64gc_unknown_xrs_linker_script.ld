/* Programs of xrs: text at USER_BASE (0x20_0000_0000), data on its own
   page, exactly two loadable segments (text+rodata, data+bss). The program
   loader of xrs maps only PT_LOAD segments.

   Thread-local storage: the TLS segment (.tdata, then .tbss) starts the
   data segment, on a page boundary, so a thread's `tp` points at its copy
   of the segment (RISC-V variant I, no TCB, local-exec). std makes each
   copy: .tdata from `__xrs_tdata_start` to `__xrs_tdata_end`, then zeros up
   to `__xrs_tls_end`, in a block aligned to 64 bytes.

   Unwinding: .eh_frame and its search table .eh_frame_hdr stay in the text
   segment. The unwinder finds them through `__executable_start`, `__etext`
   (the code), `__GNU_EH_FRAME_HDR` and `__eh_frame`. */
OUTPUT_ARCH(riscv)
ENTRY(_start)

PHDRS
{
    text PT_LOAD FLAGS(5);   /* R-X */
    data PT_LOAD FLAGS(6);   /* RW- */
    tls PT_TLS;
}

SECTIONS
{
    . = 0x2000000000;
    __executable_start = .;

    .text : {
        KEEP(*(.text.entry))
        *(.text .text.*)
    } :text
    __etext = .;

    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
        *(.gcc_except_table .gcc_except_table.*)
    } :text

    .eh_frame_hdr : {
        __GNU_EH_FRAME_HDR = .;
        *(.eh_frame_hdr)
    } :text

    .eh_frame : ALIGN(8) {
        __eh_frame = .;
        KEEP(*(.eh_frame))
        *(.eh_frame.*)
    } :text

    . = ALIGN(4096);

    __xrs_tdata_start = .;
    .tdata : {
        *(.tdata .tdata.*)
    } :data :tls
    __xrs_tdata_end = .;
    .tbss : {
        *(.tbss .tbss.*)
        *(.tcommon)
        /* .tbss takes no room in the data segment, but its addresses are
           those of the TLS segment. */
        __xrs_tls_end = .;
    } :data :tls
    ASSERT(ALIGNOF(.tdata) <= 64 && ALIGNOF(.tbss) <= 64,
           "xrs: thread-locals may not be aligned to more than 64 bytes")

    .data : {
        *(.data .data.*)
        *(.sdata .sdata.*)
        *(.got .got.*)
    } :data

    .bss : ALIGN(8) {
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /* End of the static data: the heap grows after it. */
    _end = .;

    /DISCARD/ : {
        *(.comment)
    }
}
