"""
Chimera Backend - Layout Engine
Assigns virtual addresses and file offsets to all sections
in the reconstituted binary. Ensures proper alignment and
segment construction.
"""

from __future__ import annotations
import logging
import math
from typing import List, Dict, Optional, Tuple

from ir.binary import ChimeraBinary, ChimeraSection, ChimeraSegment
from ir.function import ChimeraFunction
from utils.asm import KeystoneAssembler

logger = logging.getLogger('chimera.backend.layout')

PAGE_SIZE = 0x1000  # 4KB pages
ELF_HEADER_SIZE = 64  # 64-byte ELF header for 64-bit
PHDR_ENTRY_SIZE = 56  # Program header entry size


def align_up(value: int, alignment: int) -> int:
    """Align value up to the nearest multiple of alignment."""
    if alignment <= 0:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


class LayoutEngine:
    """
    Assigns file offsets and virtual addresses to all sections
    and segments in the reconstituted binary.

    Layout strategy:
    1. ELF header at offset 0
    2. Program headers immediately after
    3. Executable sections (.init, .text, .plt) in a R-X segment
    4. Read-only data (.rodata) in a R-- segment
    5. Writable data (.chimera_vault, .data, .got, .dynamic) in RW- segment
    6. .bss (NOBITS) at the end of the RW segment
    7. Section headers at the end of the file
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None):
        self._asm = assembler or KeystoneAssembler()
        self._base_addr = 0x400000  # Default base virtual address for executables

    def compute_layout(self, binary: ChimeraBinary) -> None:
        """
        Compute the complete layout for the output binary.
        Assigns new offsets and addresses to all sections and functions.
        """
        logger.info("Computing binary layout")

        # Step 1: Compute transformed content sizes
        self._compute_section_sizes(binary)

        # Step 2: Order sections
        section_order = self._determine_section_order(binary)

        # Step 3: Assign file offsets and virtual addresses
        self._assign_addresses(binary, section_order)

        # Step 4: Rebuild segment table
        self._rebuild_segments(binary, section_order)

        # Step 5: Assign function addresses
        self._assign_function_addresses(binary)

        logger.info("  Layout computation complete")

    def _compute_section_sizes(self, binary: ChimeraBinary) -> None:
        """Compute the new size of each section based on transformed content."""
        # .text section: sum of all function sizes
        text_section = binary.get_text_section()
        if text_section:
            total_text_size = 0
            for func in binary.functions.values():
                func.compute_new_size()
                if func.new_size:
                    total_text_size += func.new_size
                else:
                    total_text_size += func.original_size

            # Add synthetic function sizes
            for func in binary.synthetic_functions.values():
                func.compute_new_size()
                total_text_size += func.new_size or func.original_size

            text_section.new_size = total_text_size
            logger.info(f"  .text: {text_section.size} -> {total_text_size} bytes")

        # .chimera_vault section
        vault = binary.vault_section
        if vault:
            vault.new_size = len(vault.content) if vault.content else 0
            logger.info(f"  .chimera_vault: {vault.new_size} bytes")

        # Other sections keep their original sizes unless modified
        for name, section in binary.sections.items():
            if section.new_size is None:
                if section.new_content is not None:
                    section.new_size = len(section.new_content)
                else:
                    section.new_size = section.size

    def _determine_section_order(self, binary: ChimeraBinary) -> List[str]:
        """
        Determine the order of sections in the output file.
        Groups by permission (R-X, R--, RW-) and segment.
        """
        order = []

        # R-X segment (executable)
        rx_sections = ['.init', '.plt', '.plt.got', '.text', '.fini']
        for name in rx_sections:
            if name in binary.sections:
                order.append(name)

        # R-- segment (read-only data)
        ro_sections = ['.rodata', '.eh_frame_hdr', '.eh_frame', '.note.ABI-tag',
                       '.note.gnu.build-id', '.gnu.hash', '.dynsym', '.dynstr',
                       '.gnu.version', '.gnu.version_r']
        for name in ro_sections:
            if name in binary.sections:
                order.append(name)

        # RW- segment (writable data)
        rw_sections = ['.init_array', '.fini_array', '.dynamic',
                       '.got', '.got.plt', '.chimera_vault', '.data', '.bss']
        for name in rw_sections:
            if name in binary.sections:
                order.append(name)

        # Any remaining sections not in our predefined order
        for name in binary.sections:
            if name not in order and not name.startswith('.'):
                continue
            if name not in order:
                order.append(name)

        return order

    def _assign_addresses(self, binary: ChimeraBinary,
                          section_order: List[str]) -> None:
        """Assign file offsets and virtual addresses to all sections."""
        # Determine program header count (estimated)
        num_phdrs = 6  # PT_LOAD(x2-3), PT_DYNAMIC, PT_NOTE, PT_GNU_STACK, PT_GNU_RELRO

        # File offset starts after ELF header + program headers
        current_offset = align_up(ELF_HEADER_SIZE + num_phdrs * PHDR_ENTRY_SIZE, 16)
        current_vaddr = self._base_addr + current_offset

        # Track permission transitions for segment boundaries
        last_permissions = None

        for section_name in section_order:
            section = binary.sections.get(section_name)
            if not section:
                continue

            # Determine section permissions
            permissions = self._section_permissions(section)

            # Page-align at permission boundaries
            if last_permissions is not None and permissions != last_permissions:
                current_offset = align_up(current_offset, PAGE_SIZE)
                current_vaddr = align_up(current_vaddr, PAGE_SIZE)

            # Align to section's own alignment requirement
            alignment = max(section.alignment, 1)
            if alignment > 1:
                current_offset = align_up(current_offset, alignment)
                current_vaddr = align_up(current_vaddr, alignment)

            # Assign addresses
            section.new_offset = current_offset
            section.new_addr = current_vaddr if section.is_allocatable else 0
            section.new_size = section.new_size or section.size

            logger.debug(f"  {section_name}: offset=0x{current_offset:x} "
                        f"vaddr=0x{current_vaddr:x} size=0x{section.new_size:x}")

            # Advance pointers (skip for NOBITS like .bss)
            if section.sh_type != 8:  # Not SHT_NOBITS
                current_offset += section.new_size
                current_vaddr += section.new_size
            else:
                # BSS: virtual address advances but not file offset
                current_vaddr += section.new_size

            last_permissions = permissions

        # Section headers at the end
        current_offset = align_up(current_offset, 8)
        binary.elf_header.new_shoff = current_offset
        binary.elf_header.new_shnum = len(binary.sections) + 1  # +1 for null section

        # Program headers
        binary.elf_header.new_phoff = ELF_HEADER_SIZE
        binary.elf_header.new_phnum = num_phdrs

        # Update entry point
        entry_func = binary.get_function_by_name('_start')
        if entry_func is None:
            entry_func = binary.get_function_by_name('main')
        if entry_func and entry_func.new_addr:
            binary.elf_header.new_entry = entry_func.new_addr
        else:
            # Fallback: offset from original entry relative to original .text
            text = binary.get_text_section()
            if text and text.new_addr:
                offset = binary.elf_header.e_entry - text.addr
                binary.elf_header.new_entry = text.new_addr + offset
            else:
                binary.elf_header.new_entry = binary.elf_header.e_entry

    def _rebuild_segments(self, binary: ChimeraBinary,
                          section_order: List[str]) -> None:
        """Rebuild the segment (program header) table."""
        binary.segments = []  # Clear old segments

        # Group sections by permission for PT_LOAD segments
        groups = self._group_sections_by_permission(binary, section_order)

        for perm, section_names in groups:
            if not section_names:
                continue

            first_sec = binary.sections[section_names[0]]
            last_sec = binary.sections[section_names[-1]]

            seg = ChimeraSegment(
                seg_type=1,  # PT_LOAD
                seg_type_name='PT_LOAD',
                flags=perm,
                alignment=PAGE_SIZE,
            )

            seg.new_offset = first_sec.new_offset
            seg.new_vaddr = first_sec.new_addr

            # Calculate sizes
            if last_sec.sh_type == 8:  # NOBITS
                seg.new_filesz = last_sec.new_offset - first_sec.new_offset
                seg.new_memsz = (last_sec.new_addr + last_sec.new_size) - first_sec.new_addr
            else:
                end_offset = last_sec.new_offset + last_sec.new_size
                seg.new_filesz = end_offset - first_sec.new_offset
                seg.new_memsz = seg.new_filesz

            seg.section_names = section_names
            binary.segments.append(seg)

        # Add PT_DYNAMIC segment if .dynamic section exists
        dynamic = binary.get_section('.dynamic')
        if dynamic and dynamic.new_addr:
            dyn_seg = ChimeraSegment(
                seg_type=2,  # PT_DYNAMIC
                seg_type_name='PT_DYNAMIC',
                flags=6,  # PF_R | PF_W
                alignment=8,
            )
            dyn_seg.new_offset = dynamic.new_offset
            dyn_seg.new_vaddr = dynamic.new_addr
            dyn_seg.new_filesz = dynamic.new_size
            dyn_seg.new_memsz = dynamic.new_size
            binary.segments.append(dyn_seg)

        # Add PT_GNU_STACK (non-executable stack)
        stack_seg = ChimeraSegment(
            seg_type=0x6474e551,  # PT_GNU_STACK
            seg_type_name='PT_GNU_STACK',
            flags=6,  # PF_R | PF_W (no PF_X)
            alignment=16,
        )
        binary.segments.append(stack_seg)

        binary.elf_header.new_phnum = len(binary.segments)

    def _group_sections_by_permission(self, binary: ChimeraBinary,
                                       section_order: List[str]) -> List[Tuple[int, List[str]]]:
        """Group consecutive sections with the same permissions."""
        groups = []
        current_perm = None
        current_group = []

        for name in section_order:
            sec = binary.sections.get(name)
            if not sec or not sec.is_allocatable:
                continue

            perm = self._section_permissions(sec)
            if perm != current_perm:
                if current_group:
                    groups.append((current_perm, current_group))
                current_perm = perm
                current_group = [name]
            else:
                current_group.append(name)

        if current_group:
            groups.append((current_perm, current_group))

        return groups

    def _section_permissions(self, section: ChimeraSection) -> int:
        """Get PF_* flags for a section."""
        flags = 4  # PF_R (readable)
        if section.is_writable:
            flags |= 2  # PF_W
        if section.is_executable:
            flags |= 1  # PF_X
        return flags

    def _assign_function_addresses(self, binary: ChimeraBinary) -> None:
        """
        Assign virtual addresses to all functions within .text.
        Functions are laid out sequentially in address order.
        """
        text_section = binary.get_text_section()
        if not text_section or text_section.new_addr is None:
            return

        current_addr = text_section.new_addr

        # Original functions first (in address order)
        for addr in sorted(binary.functions.keys()):
            func = binary.functions[addr]
            func.new_addr = current_addr
            func_size = func.new_size or func.original_size
            current_addr += func_size

        # Synthetic functions after
        for name, func in binary.synthetic_functions.items():
            func.new_addr = current_addr
            func_size = func.new_size or func.original_size
            current_addr += func_size

        # Log address mappings
        for func in binary.functions.values():
            logger.debug(f"  {func.name}: 0x{func.original_addr:x} -> 0x{func.new_addr:x}")
