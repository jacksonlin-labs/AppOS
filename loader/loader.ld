ENTRY(_start)
PHDRS {
  phdr PT_PHDR PHDRS;
  text PT_LOAD FILEHDR PHDRS FLAGS(5);
  ro PT_LOAD FLAGS(4);
  data PT_LOAD FLAGS(6);
  stack PT_GNU_STACK FLAGS(6);
}
SECTIONS {
  /* Optional --defsym=__appos_base=... supports address-layout controls. */
  __image_start = DEFINED(__appos_base) ? __appos_base : 0x5a00000000;
  . = __image_start + SIZEOF_HEADERS;
  .text : { __text_start = .; *(.text .text.*) __text_end = .; } :text
  . = ALIGN(4096);
  .rodata : { *(.rodata .rodata.*) } :ro
  .cases ALIGN(8) : { __start_cases = .; KEEP(*(.cases)) __stop_cases = .; } :ro
  . = ALIGN(4096);
  .data : { *(.data .data.*) *(.got .got.*) } :data
  .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } :data
  . = ALIGN(4096);
  __image_end = .;
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
