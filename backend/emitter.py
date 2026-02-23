"""
Chimera Backend - ELF Emitter
Generates the final reconstituted ELF binary from the IR.
This is the culmination of the entire pipeline.
"""

from __future__ import annotations
import logging
import struct
from typing import Optional

from ir.binary import ChimeraBinary, ChimeraSection, ChimeraSegment
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.backend.emitter')

# ELF constants
EI_NIDENT = 16
ELFMAG = b'\x7fELF'
ELF_HEADER_SIZE = 64
PHDR_SIZE = 56
SHDR_SIZE = 64


class ElfEmitter:
    """
    Emits a complete, valid ELF binary from the Chimera IR.
    Writes the binary byte-by-byte with all headers, sections,
    and segments properly constructed.
    """

    def __init__(self):
        self._stats = {'bytes_written': 0}

    def emit(self, binary: ChimeraBinary, output_path: str,
             chimera_log: Optional[ChimeraLogger] = None) -> bool:
        """
        Emit the final ELF binary to disk.

        Returns True on success, False on failure.
        """
        logger.info(f"Emitting reconstituted binary: {output_path}")
        if chimera_log:
            chimera_log.begin_pass('elf_emission')

        try:
            output = bytearray()

            # 1. ELF Header
            elf_header = self._build_elf_header(binary)
            output.extend(elf_header)

            # 2. Program Headers
            phdrs = self._build_program_headers(binary)
            # Pad to program header offset
            while len(output) < ELF_HEADER_SIZE:
                output.append(0)
            output.extend(phdrs)

            # 3. Section content (in layout order)
            for name, section in sorted(binary.sections.items(),
                                        key=lambda x: x[1].new_offset or 0):
                if section.new_offset is None:
                    continue
                if section.sh_type == 8:  # SHT_NOBITS (.bss)
                    continue

                # Pad to section offset
                while len(output) < section.new_offset:
                    output.append(0)

                # Write section content
                content = self._get_section_content(binary, section)
                output.extend(content)

            # 4. Section Headers
            shdr_offset = binary.elf_header.new_shoff
            if shdr_offset:
                while len(output) < shdr_offset:
                    output.append(0)

                shdrs = self._build_section_headers(binary)
                output.extend(shdrs)

            # Write to file
            with open(output_path, 'wb') as f:
                f.write(output)

            self._stats['bytes_written'] = len(output)
            binary.output_path = output_path

            # Make executable
            import os
            import stat
            try:
                st = os.stat(output_path)
                os.chmod(output_path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            except Exception:
                pass

            binary.add_log('elf_emission', 'emit',
                          f"Wrote {len(output)} bytes to {output_path}",
                          self._stats.copy())

            if chimera_log:
                chimera_log.end_pass('elf_emission', self._stats.copy())

            logger.info(f"  Emission complete: {len(output)} bytes written")
            return True

        except Exception as e:
            logger.error(f"  Emission failed: {str(e)}")
            if chimera_log:
                chimera_log.log_error(f"Emission failed: {str(e)}")
                chimera_log.end_pass('elf_emission', self._stats.copy())
            return False

    def _build_elf_header(self, binary: ChimeraBinary) -> bytes:
        """Build the 64-byte ELF header."""
        hdr = binary.elf_header
        buf = bytearray(ELF_HEADER_SIZE)

        # e_ident[0..3]: Magic number
        buf[0:4] = ELFMAG
        # e_ident[4]: Class (ELFCLASS64)
        buf[4] = hdr.ei_class
        # e_ident[5]: Data encoding (ELFDATA2LSB)
        buf[5] = hdr.ei_data
        # e_ident[6]: Version (EV_CURRENT)
        buf[6] = 1
        # e_ident[7]: OS/ABI
        buf[7] = hdr.ei_osabi
        # e_ident[8..15]: Padding
        # (already zero)

        # Pack the remainder of the header
        struct.pack_into('<H', buf, 16, hdr.e_type)      # e_type
        struct.pack_into('<H', buf, 18, hdr.e_machine)    # e_machine
        struct.pack_into('<I', buf, 20, 1)                # e_version (EV_CURRENT)
        struct.pack_into('<Q', buf, 24,                   # e_entry
                        hdr.new_entry or hdr.e_entry)
        struct.pack_into('<Q', buf, 32,                   # e_phoff
                        hdr.new_phoff or ELF_HEADER_SIZE)
        struct.pack_into('<Q', buf, 40,                   # e_shoff
                        hdr.new_shoff or 0)
        struct.pack_into('<I', buf, 48, hdr.e_flags)      # e_flags
        struct.pack_into('<H', buf, 52, ELF_HEADER_SIZE)  # e_ehsize
        struct.pack_into('<H', buf, 54, PHDR_SIZE)        # e_phentsize
        struct.pack_into('<H', buf, 56, hdr.new_phnum)    # e_phnum
        struct.pack_into('<H', buf, 58, SHDR_SIZE)        # e_shentsize
        struct.pack_into('<H', buf, 60, hdr.new_shnum)    # e_shnum
        struct.pack_into('<H', buf, 62, 0)                # e_shstrndx (patched later)

        return bytes(buf)

    def _build_program_headers(self, binary: ChimeraBinary) -> bytes:
        """Build the program header table."""
        buf = bytearray()

        for seg in binary.segments:
            phdr = bytearray(PHDR_SIZE)

            struct.pack_into('<I', phdr, 0, seg.seg_type)    # p_type
            struct.pack_into('<I', phdr, 4, seg.flags)       # p_flags
            struct.pack_into('<Q', phdr, 8,                  # p_offset
                            seg.new_offset or seg.offset)
            struct.pack_into('<Q', phdr, 16,                 # p_vaddr
                            seg.new_vaddr or seg.vaddr)
            struct.pack_into('<Q', phdr, 24,                 # p_paddr
                            seg.new_vaddr or seg.paddr)
            struct.pack_into('<Q', phdr, 32,                 # p_filesz
                            seg.new_filesz if seg.new_filesz is not None else seg.filesz)
            struct.pack_into('<Q', phdr, 40,                 # p_memsz
                            seg.new_memsz if seg.new_memsz is not None else seg.memsz)
            struct.pack_into('<Q', phdr, 48, seg.alignment)  # p_align

            buf.extend(phdr)

        return bytes(buf)

    def _build_section_headers(self, binary: ChimeraBinary) -> bytes:
        """Build the section header table."""
        buf = bytearray()

        # Null section header (index 0)
        buf.extend(b'\x00' * SHDR_SIZE)

        # Build string table for section names
        strtab = bytearray(b'\x00')  # Start with null byte
        name_offsets = {}

        for name in binary.sections:
            name_offsets[name] = len(strtab)
            strtab.extend(name.encode('ascii') + b'\x00')

        # Add .shstrtab itself
        shstrtab_name = '.shstrtab'
        name_offsets[shstrtab_name] = len(strtab)
        strtab.extend(shstrtab_name.encode('ascii') + b'\x00')

        # Section headers for each section
        for name, section in binary.sections.items():
            shdr = bytearray(SHDR_SIZE)

            sh_name = name_offsets.get(name, 0)
            struct.pack_into('<I', shdr, 0, sh_name)          # sh_name
            struct.pack_into('<I', shdr, 4, section.sh_type)  # sh_type
            struct.pack_into('<Q', shdr, 8, section.flags)    # sh_flags
            struct.pack_into('<Q', shdr, 16,                  # sh_addr
                            section.new_addr if section.new_addr is not None else section.addr)
            struct.pack_into('<Q', shdr, 24,                  # sh_offset
                            section.new_offset if section.new_offset is not None else section.offset)
            struct.pack_into('<Q', shdr, 32,                  # sh_size
                            section.new_size if section.new_size is not None else section.size)
            struct.pack_into('<I', shdr, 40, section.link)    # sh_link
            struct.pack_into('<I', shdr, 44, section.info)    # sh_info
            struct.pack_into('<Q', shdr, 48, section.alignment)  # sh_addralign
            struct.pack_into('<Q', shdr, 56, section.entsize) # sh_entsize

            buf.extend(shdr)

        # .shstrtab section header
        shstrtab_shdr = bytearray(SHDR_SIZE)
        struct.pack_into('<I', shstrtab_shdr, 0, name_offsets[shstrtab_name])
        struct.pack_into('<I', shstrtab_shdr, 4, 3)   # SHT_STRTAB
        struct.pack_into('<Q', shstrtab_shdr, 8, 0)   # No flags
        struct.pack_into('<Q', shstrtab_shdr, 32, len(strtab))
        struct.pack_into('<Q', shstrtab_shdr, 48, 1)  # alignment
        buf.extend(shstrtab_shdr)

        return bytes(buf)

    def _get_section_content(self, binary: ChimeraBinary,
                              section: ChimeraSection) -> bytes:
        """
        Get the final content for a section.
        For .text, this is the reassembled function code.
        For others, it's the (possibly transformed) section data.
        """
        if section.name == '.text':
            return self._assemble_text_section(binary)
        elif section.name == '.chimera_vault':
            return section.content or b''
        else:
            return section.effective_content or b''

    def _assemble_text_section(self, binary: ChimeraBinary) -> bytes:
        """
        Assemble the .text section from all function instructions.
        Functions are emitted in address order, with each instruction's
        new_bytes (or original_bytes as fallback) concatenated.
        """
        text = bytearray()

        # Original functions in address order
        for addr in sorted(binary.functions.keys()):
            func = binary.functions[addr]
            func_bytes = self._emit_function(func)
            text.extend(func_bytes)

        # Synthetic functions
        for name, func in binary.synthetic_functions.items():
            func_bytes = self._emit_function(func)
            text.extend(func_bytes)

        return bytes(text)

    def _emit_function(self, func: ChimeraFunction) -> bytes:
        """Emit a single function's machine code."""
        buf = bytearray()

        for block in func.cfg.blocks_in_order():
            for instr in block.instructions:
                if instr.new_bytes is not None:
                    buf.extend(instr.new_bytes)
                elif instr.original_bytes:
                    buf.extend(instr.original_bytes)
                else:
                    # Should not happen - log warning
                    logger.warning(f"  No bytes for instruction {instr} "
                                  f"in {func.name}")
                    buf.extend(b'\x90')  # NOP fallback

        return bytes(buf)

    def get_stats(self) -> dict:
        return self._stats.copy()
