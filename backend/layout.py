"""
Chimera Backend - Layout Engine
Assigns virtual addresses and file offsets to all sections in the reconstituted binary.

The Layout Engine is the architect of the final binary structure. It takes the
transformed Intermediate Representation (where code and data size may have changed)
and calculates where everything fits in the output ELF file.

Responsibilities:
1. Determine section order (Text -> RO Data -> RW Data).
2. Calculate new section sizes based on transformed content.
3. Assign file offsets (for disk) and virtual addresses (for memory).
4. Enforce ELF alignment constraints (page alignment for segments).
5. Rebuild the Program Header Table (segments) to map sections to memory.
"""

from __future__ import annotations
import logging
import math
from typing import List, Dict, Optional, Tuple

from ir.binary import ChimeraBinary, ChimeraSection, ChimeraSegment
from ir.function import ChimeraFunction
from utils.asm import KeystoneAssembler

logger = logging.getLogger('chimera.backend.layout')

# ELF Layout Constants
PAGE_SIZE = 0x1000       # 4KB pages (standard for x86_64 Linux)
ELF_HEADER_SIZE = 64     # Fixed size for 64-bit ELF header
PHDR_ENTRY_SIZE = 56     # Fixed size for 64-bit Program Header entry


def align_up(value: int, alignment: int) -> int:
    """
    Align a value up to the nearest multiple of alignment.
    Example: align_up(100, 16) -> 112
    """
    if alignment <= 0:
        return value
    return (value + alignment - 1) & ~(alignment - 1)


class LayoutEngine:
    """
    Assigns file offsets and virtual addresses to all sections
    and segments in the reconstituted binary.

    Layout Strategy:
    1. [R--] ELF Header (offset 0)
    2. [R--] Program Headers (immediately following ELF header)
    3. [R-X] Text Segment (Executable Code)
       - .init, .plt, .text, .fini
    4. [R--] Read-Only Data Segment
       - .rodata, .eh_frame, .dynsym
    5. [RW-] Data Segment
       - .init_array, .dynamic, .got, .data, .bss
    6. Section Headers (at end of file)
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None):
        self._asm = assembler or KeystoneAssembler()
        self._base_addr = 0x400000  # Standard base address for 64-bit non-PIE executables

    def compute_layout(self, binary: ChimeraBinary) -> None:
        """
        Execute the layout computation pipeline.

        This updates the `new_offset`, `new_addr`, and `new_size` fields
        of all sections and functions in the binary IR.
        """
        logger.info("Computing binary layout")

        # 1. Size Calculation: Determine how big everything is after transformation.
        self._compute_section_sizes(binary)

        # 2. Ordering: Decide the sequence of sections in the file.
        section_order = self._determine_section_order(binary)

        # 3. Placement: Assign specific addresses and offsets.
        self._assign_addresses(binary, section_order)

        # 4. Segmentation: Map sections to ELF segments (Program Headers).
        self._rebuild_segments(binary, section_order)

        # 5. Function Layout: Assign addresses to individual functions within .text.
        self._assign_function_addresses(binary)

        logger.info("  Layout computation complete")

    def _compute_section_sizes(self, binary: ChimeraBinary) -> None:
        """
        Compute the new size of each section based on its transformed content.

        Crucial for .text (code) which changes size due to obfuscation,
        and .chimera_vault (new section) which holds encrypted data.
        """
        # --- Handle .text Section ---
        text_section = binary.get_text_section()
        if text_section:
            total_text_size = 0

            # Sum sizes of all recovered functions
            for func in binary.functions.values():
                func.compute_new_size()
                if func.new_size:
                    total_text_size += func.new_size
                else:
                    total_text_size += func.original_size

            # Add sizes of all synthetic functions (anti-analysis, decryptors)
            for func in binary.synthetic_functions.values():
                func.compute_new_size()
                total_text_size += func.new_size or func.original_size

            # Add padding to accommodate potential instruction growth during patching
            # (e.g., if re-encoding jumps/calls results in larger instructions)
            padding = int(total_text_size * 0.1) + 64 # 10% + 64 bytes slack
            total_text_size += padding

            text_section.new_size = total_text_size
            logger.info(f"  .text resized: {text_section.size} -> {total_text_size} bytes (incl. padding)")

        # --- Handle .chimera_vault Section ---
        # This section is created by the DataProtector pass
        vault = binary.vault_section
        if vault:
            vault.new_size = len(vault.content) if vault.content else 0
            logger.info(f"  .chimera_vault size: {vault.new_size} bytes")

        # --- Handle All Other Sections ---
        for name, section in binary.sections.items():
            if section.new_size is None:
                if section.new_content is not None:
                    # If content was modified (e.g., patched GOT), use new length
                    section.new_size = len(section.new_content)
                else:
                    # Otherwise, preserve original size
                    section.new_size = section.size

    def _determine_section_order(self, binary: ChimeraBinary) -> List[str]:
        """
        Determine the order of sections in the output file.

        We group sections by permission (R-X, R--, RW-) to minimize the number
        of PT_LOAD segments required, which keeps the binary structure clean.
        """
        order = []

        # Group 1: Executable Code (R-X)
        # Includes PLT and standard code sections.
        rx_sections = ['.init', '.plt', '.plt.got', '.text', '.fini']
        for name in rx_sections:
            if name in binary.sections:
                order.append(name)

        # Group 2: Read-Only Data (R--)
        # Includes constants, unwind info, and dynamic symbol tables.
        ro_sections = ['.rodata', '.eh_frame_hdr', '.eh_frame', '.note.ABI-tag',
                       '.note.gnu.build-id', '.gnu.hash', '.dynsym', '.dynstr',
                       '.gnu.version', '.gnu.version_r']
        for name in ro_sections:
            if name in binary.sections:
                order.append(name)

        # Group 3: Writable Data (RW-)
        # Includes globals, dynamic linking tables, and our vault.
        rw_sections = ['.init_array', '.fini_array', '.dynamic',
                       '.got', '.got.plt', '.chimera_vault', '.data', '.bss']
        for name in rw_sections:
            if name in binary.sections:
                order.append(name)

        # Group 4: Catch-all
        # Any other sections not explicitly ordered above.
        for name in binary.sections:
            if name not in order and not name.startswith('.'):
                continue # Skip specialized non-standard sections if needed
            if name not in order:
                order.append(name)

        return order

    def _assign_addresses(self, binary: ChimeraBinary,
                          section_order: List[str]) -> None:
        """
        Assign file offsets and virtual addresses to all sections.

        This loop simulates the laying out of the file, advancing the
        current_offset and current_vaddr pointers.
        """
        # Estimate program header count (PT_LOAD x3 + DYNAMIC + NOTE + STACK)
        # Increased to 12 to avoid overlap if segmentation creates more entries than expected.
        num_phdrs = 12

        # Start offset: ELF Header + Program Header Table
        # We align to 16 bytes for general hygiene
        start_offset = align_up(ELF_HEADER_SIZE + num_phdrs * PHDR_ENTRY_SIZE, 16)

        current_offset = start_offset
        current_vaddr = self._base_addr + current_offset

        last_permissions = None

        for section_name in section_order:
            section = binary.sections.get(section_name)
            if not section:
                continue

            # Calculate permissions (R/W/X)
            permissions = self._section_permissions(section)

            # --- Segment Boundary Alignment ---
            # If permissions change (e.g., from R-X to R--), we start a new segment.
            # Segments must be page-aligned (0x1000) in memory.
            if last_permissions is not None and permissions != last_permissions:
                current_offset = align_up(current_offset, PAGE_SIZE)
                current_vaddr = align_up(current_vaddr, PAGE_SIZE)

            # --- Section Alignment ---
            # Respect the section's specific alignment requirement (e.g., 8 bytes for .got)
            alignment = max(section.alignment, 1)
            if alignment > 1:
                current_offset = align_up(current_offset, alignment)
                current_vaddr = align_up(current_vaddr, alignment)

            # Assign the calculated values
            section.new_offset = current_offset
            # Non-allocatable sections (like debug info) don't get a VMA
            section.new_addr = current_vaddr if section.is_allocatable else 0
            section.new_size = section.new_size or section.size

            logger.debug(f"  Placed {section_name}: offset=0x{current_offset:x} "
                        f"vaddr=0x{current_vaddr:x} size=0x{section.new_size:x}")

            # Advance pointers
            if section.sh_type != 8:  # SHT_NOBITS (.bss) occupies memory but not file space
                current_offset += section.new_size
                current_vaddr += section.new_size
            else:
                # BSS: Only advances virtual address
                current_vaddr += section.new_size

            last_permissions = permissions

        # Section Header Table placed at end of file
        current_offset = align_up(current_offset, 8)
        binary.elf_header.new_shoff = current_offset
        binary.elf_header.new_shnum = len(binary.sections) + 1  # +1 for null section (index 0)

        # Update ELF Header
        binary.elf_header.new_phoff = ELF_HEADER_SIZE
        binary.elf_header.new_phnum = num_phdrs

        # Update Entry Point
        # We try to point to the new location of _start, or fall back to main
        entry_func = binary.get_function_by_name('_start')
        if entry_func is None:
            entry_func = binary.get_function_by_name('main')

        if entry_func and entry_func.new_addr:
            binary.elf_header.new_entry = entry_func.new_addr
        else:
            # Fallback: maintain relative offset into .text
            text = binary.get_text_section()
            if text and text.new_addr:
                offset = binary.elf_header.e_entry - text.addr
                binary.elf_header.new_entry = text.new_addr + offset
            else:
                binary.elf_header.new_entry = binary.elf_header.e_entry

    def _rebuild_segments(self, binary: ChimeraBinary,
                          section_order: List[str]) -> None:
        """
        Rebuild the Program Header Table (segments).

        We scan the ordered sections and group contiguous sections with compatible
        permissions into PT_LOAD segments.
        """
        binary.segments = []  # Discard original segments

        # Group sections by permission
        groups = self._group_sections_by_permission(binary, section_order)

        for perm, section_names in groups:
            if not section_names:
                continue

            first_sec = binary.sections[section_names[0]]
            last_sec = binary.sections[section_names[-1]]

            # Create PT_LOAD segment
            seg = ChimeraSegment(
                seg_type=1,  # PT_LOAD
                seg_type_name='PT_LOAD',
                flags=perm,
                alignment=PAGE_SIZE,
            )

            seg.new_offset = first_sec.new_offset
            seg.new_vaddr = first_sec.new_addr

            # Calculate File Size and Memory Size
            if last_sec.sh_type == 8:  # NOBITS (.bss)
                # File size stops before BSS
                # Mem size includes BSS
                seg.new_filesz = last_sec.new_offset - first_sec.new_offset
                seg.new_memsz = (last_sec.new_addr + last_sec.new_size) - first_sec.new_addr
            else:
                end_offset = last_sec.new_offset + last_sec.new_size
                seg.new_filesz = end_offset - first_sec.new_offset
                seg.new_memsz = seg.new_filesz

            seg.section_names = section_names
            binary.segments.append(seg)

        # Create PT_DYNAMIC segment (required for dynamic linker)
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

        # Create PT_GNU_STACK (marks stack as non-executable)
        stack_seg = ChimeraSegment(
            seg_type=0x6474e551,  # PT_GNU_STACK
            seg_type_name='PT_GNU_STACK',
            flags=6,  # PF_R | PF_W (No Execute!)
            alignment=16,
        )
        binary.segments.append(stack_seg)

        binary.elf_header.new_phnum = len(binary.segments)

    def _group_sections_by_permission(self, binary: ChimeraBinary,
                                       section_order: List[str]) -> List[Tuple[int, List[str]]]:
        """
        Helper: iterate through ordered sections and group them when permissions match.
        Returns list of (flags, [section_names]).
        """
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
        """Derive PF_* flags from section SHF_* flags."""
        flags = 4  # PF_R (readable) - All loadable sections are readable
        if section.is_writable:
            flags |= 2  # PF_W
        if section.is_executable:
            flags |= 1  # PF_X
        return flags

    def _assign_function_addresses(self, binary: ChimeraBinary) -> None:
        """
        Assign virtual addresses to all functions within the .text section.

        The .text section is effectively a contiguous block of functions.
        We just stack them one after another.
        """
        text_section = binary.get_text_section()
        if not text_section or text_section.new_addr is None:
            return

        current_addr = text_section.new_addr

        # 1. Place Original Functions (sorted by original address)
        for addr in sorted(binary.functions.keys()):
            func = binary.functions[addr]
            func.new_addr = current_addr

            func_size = func.new_size or func.original_size
            current_addr += func_size

        # 2. Place Synthetic Functions (appended at end)
        for name, func in binary.synthetic_functions.items():
            func.new_addr = current_addr

            func_size = func.new_size or func.original_size
            current_addr += func_size

        # Log for debugging
        for func in binary.functions.values():
            logger.debug(f"  Func {func.name}: 0x{func.original_addr:x} -> 0x{func.new_addr:x}")
