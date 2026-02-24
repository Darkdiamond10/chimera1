"""
Chimera Frontend - ELF Parser
Uses LIEF to perform complete structural parsing of the input ELF binary
and populate the Chimera IR.

This module acts as the "loader" for the reconstitution engine. It reads the
raw binary from disk and decomposes it into a structured intermediate representation
that the rest of the pipeline can manipulate.

Key Responsibilities:
1. Parse ELF Header (Architecture, Entry Point).
2. Extract Program Headers (Segments) for memory layout analysis.
3. Extract Section Headers (Sections) for logical content analysis.
4. Parse Symbol Tables (.symtab, .dynsym) to identify functions.
5. Parse Relocation Tables (.rela.*) to track address dependencies.
6. Parse Dynamic Linking Info (GOT, PLT, Needed Libs).
"""

from __future__ import annotations
import logging
from typing import Optional

import lief

from ir.binary import (
    ChimeraBinary, ChimeraSegment, ChimeraSection,
    ElfHeaderInfo, DynamicInfo, GotEntry, PltEntry
)
from ir.data_ref import (
    DataReference, RelocationEntry, SymbolTable, SymbolEntry,
    RefType, RelocationType
)

logger = logging.getLogger('chimera.frontend.elf_parser')


# LIEF Segment Type Constants (Mapping to Standard ELF Types)
_SEG_TYPE_NAMES = {
    0: 'PT_NULL', 1: 'PT_LOAD', 2: 'PT_DYNAMIC', 3: 'PT_INTERP',
    4: 'PT_NOTE', 5: 'PT_SHLIB', 6: 'PT_PHDR', 7: 'PT_TLS',
    0x6474e550: 'PT_GNU_EH_FRAME', 0x6474e551: 'PT_GNU_STACK',
    0x6474e552: 'PT_GNU_RELRO', 0x6474e553: 'PT_GNU_PROPERTY',
}

# LIEF Section Type Constants
_SEC_TYPE_NAMES = {
    0: 'SHT_NULL', 1: 'SHT_PROGBITS', 2: 'SHT_SYMTAB', 3: 'SHT_STRTAB',
    4: 'SHT_RELA', 5: 'SHT_HASH', 6: 'SHT_DYNAMIC', 7: 'SHT_NOTE',
    8: 'SHT_NOBITS', 9: 'SHT_REL', 10: 'SHT_SHLIB', 11: 'SHT_DYNSYM',
    14: 'SHT_INIT_ARRAY', 15: 'SHT_FINI_ARRAY',
    0x6ffffff6: 'SHT_GNU_HASH', 0x6ffffffd: 'SHT_GNU_verdef',
    0x6ffffffe: 'SHT_GNU_verneed', 0x6fffffff: 'SHT_GNU_versym',
}


class ElfParser:
    """
    Parses an ELF binary using LIEF and populates the ChimeraBinary IR.

    This is the first stage of the pipeline. It relies on the robust parsing
    capabilities of the LIEF library to handle the complexities of the ELF format.
    """

    def __init__(self):
        self._lief_binary: Optional[lief.ELF.Binary] = None

    def parse(self, input_path: str) -> ChimeraBinary:
        """
        Parse an ELF binary and return a populated ChimeraBinary IR.

        Args:
            input_path: Path to the input ELF binary.

        Returns:
            Fully populated ChimeraBinary with all structural data.

        Raises:
            FileNotFoundError: If the input binary doesn't exist.
            ValueError: If the file is not a valid ELF binary or parsing fails.
        """
        logger.info(f"Parsing ELF binary: {input_path}")

        # LIEF does the heavy lifting of format parsing
        self._lief_binary = lief.parse(input_path)
        if self._lief_binary is None:
            raise ValueError(f"Failed to parse ELF binary: {input_path}")

        binary = ChimeraBinary(input_path=input_path)
        binary._lief_binary = self._lief_binary

        # Populate IR components
        self._parse_header(binary)
        self._parse_segments(binary)
        self._parse_sections(binary)
        self._parse_symbols(binary)
        self._parse_relocations(binary)
        self._parse_dynamic(binary)

        # Initial scan for data (strings, etc.) to aid disassembly
        self._scan_data_references(binary)

        logger.info(f"Parsing complete: {binary.total_functions()} function symbols, "
                    f"{len(binary.sections)} sections, {len(binary.segments)} segments")

        return binary

    def _parse_header(self, binary: ChimeraBinary) -> None:
        """Extract ELF header fields (Architecture, Entry Point, Type)."""
        elf = self._lief_binary
        hdr = binary.elf_header

        # LIEF enums need conversion to raw integer values for our IR
        # Updated for LIEF 0.14+ enum structure
        hdr.ei_class = 2 if elf.header.identity_class == lief.ELF.Header.CLASS.ELF64 else 1
        hdr.ei_data = 1 if elf.header.identity_data == lief.ELF.Header.ELF_DATA.LSB else 2

        # Handle potential enum wrapping in LIEF
        hdr.ei_osabi = elf.header.identity_os_abi.value if hasattr(elf.header.identity_os_abi, 'value') else int(elf.header.identity_os_abi)
        hdr.e_type = elf.header.file_type.value if hasattr(elf.header.file_type, 'value') else int(elf.header.file_type)
        hdr.e_machine = elf.header.machine_type.value if hasattr(elf.header.machine_type, 'value') else int(elf.header.machine_type)

        hdr.e_entry = elf.header.entrypoint
        hdr.e_flags = elf.header.processor_flag
        hdr.e_phentsize = elf.header.program_header_size
        hdr.e_shentsize = elf.header.section_header_size

        logger.info(f"  ELF header: type={hdr.e_type} machine=0x{hdr.e_machine:x} "
                    f"entry=0x{hdr.e_entry:x}")

    def _parse_segments(self, binary: ChimeraBinary) -> None:
        """Extract Program Header entries (Segments)."""
        for seg in self._lief_binary.segments:
            seg_type_val = seg.type.value if hasattr(seg.type, 'value') else int(seg.type)

            chimera_seg = ChimeraSegment(
                seg_type=seg_type_val,
                seg_type_name=_SEG_TYPE_NAMES.get(seg_type_val, f'0x{seg_type_val:x}'),
                flags=seg.flags.value if hasattr(seg.flags, 'value') else int(seg.flags),
                offset=seg.file_offset,
                vaddr=seg.virtual_address,
                paddr=seg.physical_address,
                filesz=seg.physical_size,
                memsz=seg.virtual_size,
                alignment=seg.alignment,
            )

            # Map sections to this segment
            for sec in seg.sections:
                chimera_seg.section_names.append(sec.name)

            binary.segments.append(chimera_seg)

        logger.info(f"  Parsed {len(binary.segments)} segments")

    def _parse_sections(self, binary: ChimeraBinary) -> None:
        """Extract Section Header entries and their content."""
        for sec in self._lief_binary.sections:
            sh_type_val = sec.type.value if hasattr(sec.type, 'value') else int(sec.type)
            flags_val = sec.flags.value if hasattr(sec.flags, 'value') else int(sec.flags) if hasattr(sec, 'flags') else 0

            chimera_sec = ChimeraSection(
                name=sec.name,
                sh_type=sh_type_val,
                sh_type_name=_SEC_TYPE_NAMES.get(sh_type_val, f'0x{sh_type_val:x}'),
                flags=flags_val,
                addr=sec.virtual_address,
                offset=sec.file_offset,
                size=sec.size,
                link=sec.link,
                info=sec.information if hasattr(sec, 'information') else 0,
                alignment=sec.alignment,
                entsize=sec.entry_size,
            )

            # Extract raw content (optimization: skip SHT_NOBITS like .bss which are empty on disk)
            if sh_type_val != 8:  # SHT_NOBITS
                try:
                    content = sec.content
                    chimera_sec.content = bytes(content)
                except Exception:
                    chimera_sec.content = b''
                    logger.warning(f"  Failed to read content for section {sec.name}")

            binary.sections[sec.name] = chimera_sec

        logger.info(f"  Parsed {len(binary.sections)} sections")

    def _parse_symbols(self, binary: ChimeraBinary) -> None:
        """
        Extract Static (.symtab) and Dynamic (.dynsym) symbols.
        Crucial for identifying function boundaries and names.
        """
        sym_table = binary.symbols

        # Static symbols (Debug/Linker symbols - stripped in production binaries)
        # LIEF 0.14+ API change: static_symbols -> symtab_symbols
        if self._lief_binary.has_section('.symtab'):
            for sym in self._lief_binary.symtab_symbols:
                entry = self._convert_symbol(sym)
                sym_table.static_symbols.append(entry)

        # Dynamic symbols (Runtime linking symbols - always present in shared objs/PIE)
        for sym in self._lief_binary.dynamic_symbols:
            entry = self._convert_symbol(sym)
            sym_table.dynamic_symbols.append(entry)

        # Build lookup indices for fast access
        sym_table.build_indices()

        func_count = len(sym_table.get_functions())
        logger.info(f"  Parsed {len(sym_table.static_symbols)} static + "
                    f"{len(sym_table.dynamic_symbols)} dynamic symbols "
                    f"({func_count} functions identified)")

    def _convert_symbol(self, sym) -> SymbolEntry:
        """Helper: Convert LIEF symbol object to Chimera SymbolEntry."""
        # Type Conversion
        sym_type = 'NOTYPE'
        if hasattr(sym, 'type'):
            type_val = sym.type
            if hasattr(type_val, 'name'):
                sym_type = type_val.name
            elif hasattr(type_val, 'value'):
                type_map = {0: 'NOTYPE', 1: 'OBJECT', 2: 'FUNC', 3: 'SECTION', 4: 'FILE'}
                sym_type = type_map.get(type_val.value, str(type_val.value))

        # Binding Conversion
        bind = 'LOCAL'
        if hasattr(sym, 'binding'):
            bind_val = sym.binding
            if hasattr(bind_val, 'name'):
                bind = bind_val.name
            elif hasattr(bind_val, 'value'):
                bind_map = {0: 'LOCAL', 1: 'GLOBAL', 2: 'WEAK'}
                bind = bind_map.get(bind_val.value, str(bind_val.value))

        # Visibility Conversion
        visibility = 'DEFAULT'
        if hasattr(sym, 'visibility'):
            vis_val = sym.visibility
            if hasattr(vis_val, 'name'):
                visibility = vis_val.name

        section_name = ''
        if hasattr(sym, 'section') and sym.section is not None:
            try:
                section_name = sym.section.name
            except Exception:
                pass

        return SymbolEntry(
            name=sym.name,
            value=sym.value,
            size=sym.size,
            sym_type=sym_type,
            bind=bind,
            visibility=visibility,
            section_index=sym.shndx if hasattr(sym, 'shndx') else 0,
            section_name=section_name,
        )

    def _parse_relocations(self, binary: ChimeraBinary) -> None:
        """
        Extract relocation entries from .rela.dyn and .rela.plt.
        These are needed to understand how the binary links to external libraries.
        """
        count = 0

        # Dynamic Relocations (Global Data)
        if hasattr(self._lief_binary, 'dynamic_relocations'):
            for rel in self._lief_binary.dynamic_relocations:
                entry = self._convert_relocation(rel, '.rela.dyn')
                binary.relocations.append(entry)
                count += 1

        # PLT Relocations (Function Stubs)
        if hasattr(self._lief_binary, 'pltgot_relocations'):
            for rel in self._lief_binary.pltgot_relocations:
                entry = self._convert_relocation(rel, '.rela.plt')
                binary.relocations.append(entry)
                count += 1

        logger.info(f"  Parsed {count} relocations")

    def _convert_relocation(self, rel, section: str) -> RelocationEntry:
        """Helper: Convert LIEF relocation to Chimera RelocationEntry."""
        rel_type_val = rel.type
        try:
            rel_type = RelocationType(rel_type_val)
        except ValueError:
            rel_type = RelocationType.OTHER

        sym_name = ''
        sym_idx = 0
        if rel.has_symbol:
            sym_name = rel.symbol.name
            # Symbol index lookup omitted for brevity, but available in LIEF

        return RelocationEntry(
            offset=rel.address,
            reloc_type=rel_type,
            symbol_name=sym_name,
            symbol_index=sym_idx,
            addend=rel.addend if hasattr(rel, 'addend') else 0,
            section=section,
        )

    def _parse_dynamic(self, binary: ChimeraBinary) -> None:
        """
        Extract dynamic linking tables and dependencies.
        Populates the GOT/PLT structures used by the Reference Patcher.
        """
        dyn = binary.dynamic

        # DT_NEEDED (Shared Libraries)
        if hasattr(self._lief_binary, 'libraries'):
            dyn.needed_libs = list(self._lief_binary.libraries)

        # Identify GOT location
        if self._lief_binary.has_section('.got') or self._lief_binary.has_section('.got.plt'):
            got_sec = (self._lief_binary.get_section('.got.plt')
                       if self._lief_binary.has_section('.got.plt')
                       else self._lief_binary.get_section('.got'))
            if got_sec:
                dyn.got_addr = got_sec.virtual_address
                logger.info(f"  GOT at 0x{dyn.got_addr:x}")

        # Identify PLT location
        if self._lief_binary.has_section('.plt'):
            plt_sec = self._lief_binary.get_section('.plt')
            if plt_sec:
                dyn.plt_addr = plt_sec.virtual_address
                logger.info(f"  PLT at 0x{dyn.plt_addr:x}")

        # Reconstruct PLT entries from relocations
        # Each .rela.plt entry corresponds to a PLT stub and a GOT slot
        for rel in binary.relocations:
            if rel.section == '.rela.plt' and rel.symbol_name:
                plt_entry = PltEntry(
                    name=rel.symbol_name,
                    got_offset=rel.offset, # For JUMP_SLOT, offset is the GOT entry address
                )
                dyn.plt_entries.append(plt_entry)

        # Parse Dynamic Array Tags (DT_*)
        for entry in self._lief_binary.dynamic_entries:
            tag = entry.tag
            tag_val = tag.value if hasattr(tag, 'value') else int(tag)

            # Map critical dynamic tags to our IR
            if tag_val == 12:   # DT_INIT
                dyn.init_addr = entry.value
            elif tag_val == 13: # DT_FINI
                dyn.fini_addr = entry.value
            elif tag_val == 25: # DT_INIT_ARRAY
                dyn.init_array_addr = entry.value
            elif tag_val == 27: # DT_INIT_ARRAYSZ
                dyn.init_array_size = entry.value
            elif tag_val == 26: # DT_FINI_ARRAY
                dyn.fini_array_addr = entry.value
            elif tag_val == 28: # DT_FINI_ARRAYSZ
                dyn.fini_array_size = entry.value

        logger.info(f"  Dynamic: {len(dyn.needed_libs)} libs, "
                    f"{len(dyn.plt_entries)} PLT entries")

    def _scan_data_references(self, binary: ChimeraBinary) -> None:
        """
        Pre-scan for data references (strings, constants) in .rodata and .data.

        This heuristic scan identifies candidates for encryption before we even
        disassemble the code. The Disassembler will link these to instructions later.
        """
        for sec_name in ('.rodata', '.data'):
            section = binary.get_section(sec_name)
            if not section or not section.content:
                continue

            content = section.content
            i = 0
            while i < len(content):
                # Heuristic: Look for printable ASCII sequences (min length 4)
                # This helps identify strings that might need protection.
                if 0x20 <= content[i] <= 0x7E:
                    start = i
                    while i < len(content) and content[i] != 0 and 0x20 <= content[i] <= 0x7E:
                        i += 1

                    if i < len(content) and content[i] == 0 and (i - start) >= 4:
                        # Found a null-terminated string
                        string_bytes = content[start:i + 1]  # Include null terminator
                        ref = DataReference(
                            target_addr=section.addr + start,
                            target_section=sec_name,
                            target_offset_in_section=start,
                            content=string_bytes,
                            content_size=len(string_bytes),
                            ref_type=RefType.STRING,
                            decoded_string=string_bytes[:-1].decode('ascii', errors='replace'),
                        )
                        binary.data_refs.append(ref)
                        i += 1
                    else:
                        i += 1
                else:
                    i += 1

        logger.info(f"  Found {len(binary.data_refs)} data references "
                    f"(strings + constants)")
