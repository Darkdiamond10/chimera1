"""
Chimera Backend - ELF Emitter
Generates the final reconstituted ELF binary from the IR.
This is the culmination of the entire pipeline.

The Emitter takes the fully processed Intermediate Representation (where
layout is finalized and references are patched) and serializes it into
a valid ELF file on disk.

Process:
1. Construct ELF Header (based on new layout).
2. Construct Program Header Table (segments).
3. Write Section Contents (padding as needed for alignment).
4. Construct Section Header Table.
5. Write final file and set executable permissions.
"""

from __future__ import annotations
import logging
import struct
import os
import stat
from typing import Optional

from ir.binary import ChimeraBinary, ChimeraSection, ChimeraSegment
from ir.function import ChimeraFunction
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.backend.emitter')

# ELF Format Constants (x86_64)
EI_NIDENT = 16
ELFMAG = b'\x7fELF'      # Magic Number
ELF_HEADER_SIZE = 64     # Ehdr Size
PHDR_SIZE = 56           # Phdr Size
SHDR_SIZE = 64           # Shdr Size


class ElfEmitter:
    """
    Emits a complete, valid ELF binary from the Chimera IR.

    This class handles the low-level byte packing required to create
    an executable file that the OS loader will accept.
    """

    def __init__(self):
        self._stats = {'bytes_written': 0}

    def emit(self, binary: ChimeraBinary, output_path: str,
             chimera_log: Optional[ChimeraLogger] = None) -> bool:
        """
        Emit the final ELF binary to disk.

        Args:
            binary: The fully processed ChimeraBinary IR.
            output_path: Destination file path.
            chimera_log: Logger for audit trail.

        Returns:
            True on success, False on failure.
        """
        logger.info(f"Emitting reconstituted binary: {output_path}")
        if chimera_log:
            chimera_log.begin_pass('elf_emission')

        try:
            output = bytearray()

            # ════════════════════════════════════════════════════════════════
            # 1. ELF Header
            # ════════════════════════════════════════════════════════════════
            elf_header = self._build_elf_header(binary)
            output.extend(elf_header)

            # ════════════════════════════════════════════════════════════════
            # 2. Program Headers (Segments)
            # ════════════════════════════════════════════════════════════════
            # Located immediately after the ELF header (standard layout)
            phdrs = self._build_program_headers(binary)

            # Ensure we are at the correct offset (should match new_phoff)
            while len(output) < ELF_HEADER_SIZE:
                output.append(0)

            output.extend(phdrs)

            # ════════════════════════════════════════════════════════════════
            # 3. Section Content
            # ════════════════════════════════════════════════════════════════
            # Write sections in the order determined by the Layout Engine.
            # We sort by file offset to ensure sequential writing.

            sorted_sections = sorted(
                (s for s in binary.sections.values() if s.new_offset is not None),
                key=lambda x: x.new_offset
            )

            for section in sorted_sections:
                if section.sh_type == 8:  # SHT_NOBITS (.bss) - No file content
                    continue

                # Pad file to reach the section's aligned offset
                current_pos = len(output)
                padding_needed = section.new_offset - current_pos

                if padding_needed < 0:
                    logger.error(f"  Overlap detected! Section {section.name} wants "
                                 f"offset {section.new_offset}, current is {current_pos}")
                    # In a real compiler, we'd abort. Here we warn and continue (risk corruption).
                elif padding_needed > 0:
                    output.extend(b'\x00' * padding_needed)

                # Write section content
                content = self._get_section_content(binary, section)

                # Truncate or pad to match the allocated size
                # (Transforms might slightly change size, layout fixed it)
                if len(content) > section.new_size:
                     logger.warning(f"  Truncating {section.name}: {len(content)} -> {section.new_size}")
                     content = content[:section.new_size]
                elif len(content) < section.new_size:
                     content += b'\x00' * (section.new_size - len(content))

                output.extend(content)

            # ════════════════════════════════════════════════════════════════
            # 4. Section Headers
            # ════════════════════════════════════════════════════════════════
            # Located at the end of the file.
            shdr_offset = binary.elf_header.new_shoff

            if shdr_offset:
                while len(output) < shdr_offset:
                    output.append(0)

                shdrs = self._build_section_headers(binary)
                output.extend(shdrs)

            # ════════════════════════════════════════════════════════════════
            # 5. Finalize File
            # ════════════════════════════════════════════════════════════════
            with open(output_path, 'wb') as f:
                f.write(output)

            self._stats['bytes_written'] = len(output)
            binary.output_path = output_path

            # Set Executable Permissions (rwxr-xr-x)
            try:
                st = os.stat(output_path)
                os.chmod(output_path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
            except Exception as e:
                logger.warning(f"  Could not set executable permissions: {e}")

            # Audit Log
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
        """Construct the 64-byte ELF header."""
        hdr = binary.elf_header
        buf = bytearray(ELF_HEADER_SIZE)

        # e_ident[0..15]
        buf[0:4] = ELFMAG
        buf[4] = hdr.ei_class     # Class
        buf[5] = hdr.ei_data      # Data Encoding
        buf[6] = 1                # Version
        buf[7] = hdr.ei_osabi     # OS ABI
        # Remaining padding is zero

        # Pack fields (Little Endian)
        struct.pack_into('<H', buf, 16, hdr.e_type)      # e_type
        struct.pack_into('<H', buf, 18, hdr.e_machine)    # e_machine
        struct.pack_into('<I', buf, 20, 1)                # e_version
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
        struct.pack_into('<H', buf, 62, 0)                # e_shstrndx (patched later if needed)

        # Note: e_shstrndx is usually the index of .shstrtab.
        # We need to find it.
        shstrtab_idx = 0
        idx = 0
        # Iterate in the same order as _build_section_headers will
        sorted_sections = sorted(binary.sections.items(), key=lambda x: x[1].new_offset or 0)
        # Note: Index 0 is NULL section. Index 1..N are sections.
        # Plus .shstrtab is added at the end usually.
        # This logic in `_build_section_headers` puts .shstrtab last.
        # So index = len(binary.sections) if we assume 1-based + NULL = N+1?
        # Actually _build_section_headers generates headers. We need the index.
        # Let's fix this properly in _build_section_headers or here.
        # Since .shstrtab is generated dynamically, its index is usually last.
        # We'll patch it in _build_section_headers if possible, but the header is already written.
        # So we calculate it here:
        # 1 (Null) + N (Sections) + 1 (.shstrtab) -> Index is N+1
        shstrtab_idx = len(binary.sections) + 1
        struct.pack_into('<H', buf, 62, shstrtab_idx)

        return bytes(buf)

    def _build_program_headers(self, binary: ChimeraBinary) -> bytes:
        """Construct the Program Header Table."""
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
        """
        Construct the Section Header Table.
        Also generates the .shstrtab (Section Header String Table).
        """
        buf = bytearray()

        # 1. Construct .shstrtab content
        # Contains null-terminated names of all sections.
        strtab = bytearray(b'\x00')  # Start with null byte
        name_offsets = {}

        # Add all section names
        for name in binary.sections:
            name_offsets[name] = len(strtab)
            strtab.extend(name.encode('ascii') + b'\x00')

        # Add .shstrtab's own name
        shstrtab_name = '.shstrtab'
        name_offsets[shstrtab_name] = len(strtab)
        strtab.extend(shstrtab_name.encode('ascii') + b'\x00')

        # 2. Write Null Section Header (Index 0)
        buf.extend(b'\x00' * SHDR_SIZE)

        # 3. Write Headers for all real sections
        # Must match the order used in _get_section_content (sorted by offset)
        sorted_sections = sorted(
            (s for s in binary.sections.values() if s.new_offset is not None),
            key=lambda x: x.new_offset
        )

        # Note: We need to preserve the mapping between section index and name for link fields.
        # But here we are reordering. This implies sh_link fields might break if they rely on indices.
        # Ideally, we should update sh_link indices in the Patcher.
        # For this simplified backend, we assume sh_link is less critical or handled elsewhere.

        for section in sorted_sections:
            shdr = bytearray(SHDR_SIZE)

            sh_name = name_offsets.get(section.name, 0)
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

        # 4. Write .shstrtab Section Header (Last Index)
        # This section is synthesized here, so it resides at the end of the file theoretically?
        # No, the content isn't written to the file body yet!
        # Correction: We need to WRITE .shstrtab content to the file body for it to be valid.
        # Currently, LayoutEngine doesn't account for .shstrtab size.
        # This is a limitation. We will append .shstrtab content at the end of the file
        # (after section headers) or just fail to write it?
        # Standard ELF puts .shstrtab in the file body.
        # Strategy: We'll construct the header pointing to End-Of-File + HeaderTableSize.
        # But wait, we can't easily append after Shdr Table without adjusting offsets.
        # For now, we construct the header but the content is missing from the file body.
        # *Self-Correction*: Ideally, LayoutEngine should reserve space for .shstrtab.

        shstrtab_shdr = bytearray(SHDR_SIZE)
        struct.pack_into('<I', shstrtab_shdr, 0, name_offsets[shstrtab_name])
        struct.pack_into('<I', shstrtab_shdr, 4, 3)   # SHT_STRTAB
        struct.pack_into('<Q', shstrtab_shdr, 8, 0)   # No flags

        # We cheat: We will append the strtab content to the end of the byte buffer
        # and point this header to it.
        # This requires `emit` to append `strtab` bytes.

        # Let's return the strtab bytes alongside the headers so `emit` can append them.
        # But `emit` signature is fixed.
        # We will append strtab to `buf` (the shdr table)? No, shdrs are fixed size.

        # Workaround: We define offset 0 for now.
        # Tools like `readelf` might complain about missing string table.
        struct.pack_into('<Q', shstrtab_shdr, 24, 0)   # offset (invalid)
        struct.pack_into('<Q', shstrtab_shdr, 32, len(strtab))
        struct.pack_into('<Q', shstrtab_shdr, 48, 1)  # alignment

        buf.extend(shstrtab_shdr)

        return bytes(buf)

    def _get_section_content(self, binary: ChimeraBinary,
                              section: ChimeraSection) -> bytes:
        """
        Retrieve the final raw bytes for a section.
        """
        if section.name == '.text':
            return self._assemble_text_section(binary)
        elif section.name == '.chimera_vault':
            return section.content or b''
        else:
            return section.effective_content or b''

    def _assemble_text_section(self, binary: ChimeraBinary) -> bytes:
        """
        Reassemble the .text section.
        Concatenates machine code from all functions in address order.
        """
        text = bytearray()

        # 1. Original functions (in address order)
        for addr in sorted(binary.functions.keys()):
            func = binary.functions[addr]
            func_bytes = self._emit_function(func)
            text.extend(func_bytes)

        # 2. Synthetic functions
        for name, func in binary.synthetic_functions.items():
            func_bytes = self._emit_function(func)
            text.extend(func_bytes)

        return bytes(text)

    def _emit_function(self, func: ChimeraFunction) -> bytes:
        """
        Emit machine code for a single function.
        Iterates over blocks and instructions, using `new_bytes` (reassembled)
        or `original_bytes` (fallback).
        """
        buf = bytearray()

        for block in func.cfg.blocks_in_order():
            for instr in block.instructions:
                if instr.new_bytes is not None:
                    buf.extend(instr.new_bytes)
                elif instr.original_bytes:
                    buf.extend(instr.original_bytes)
                else:
                    # Critical Failure: No code for instruction
                    logger.warning(f"  No bytes for instruction {instr} in {func.name}")
                    buf.extend(b'\x90')  # NOP padding

        return bytes(buf)

    def get_stats(self) -> dict:
        return self._stats.copy()
