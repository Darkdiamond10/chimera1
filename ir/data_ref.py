"""
Chimera IR - Data References & Relocations
Tracks cross-references from code to data sections and relocation entries.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, List, Dict


class RefType(Enum):
    """Classification of data references."""
    STRING = auto()        # Null-terminated string in .rodata
    WIDE_STRING = auto()   # Wide (UTF-16/32) string
    POINTER = auto()       # Pointer to another address
    CONSTANT = auto()      # Numeric constant / lookup table
    JUMP_TABLE = auto()    # Switch/case jump table
    VTABLE = auto()        # C++ virtual table
    UNKNOWN = auto()


class RelocationType(Enum):
    """ELF relocation types for x86_64."""
    R_X86_64_NONE = 0
    R_X86_64_64 = 1
    R_X86_64_PC32 = 2
    R_X86_64_GOT32 = 3
    R_X86_64_PLT32 = 4
    R_X86_64_GLOB_DAT = 6
    R_X86_64_JUMP_SLOT = 7
    R_X86_64_RELATIVE = 8
    R_X86_64_GOTPCREL = 9
    R_X86_64_32 = 10
    R_X86_64_32S = 11
    R_X86_64_16 = 12
    R_X86_64_PC16 = 13
    R_X86_64_8 = 14
    R_X86_64_PC8 = 15
    R_X86_64_GOTPCRELX = 41
    R_X86_64_REX_GOTPCRELX = 42
    OTHER = 0xFF


@dataclass
class DataReference:
    """
    Represents a cross-reference from a code instruction to a data location.
    These are the lifeline between .text and .rodata/.data that we must
    preserve through transformation and encrypt for data protection.
    """
    # Source: the instruction that references this data
    source_addr: int = 0
    source_instruction_id: Optional[str] = None  # ChimeraInstruction.id

    # Target: the data being referenced
    target_addr: int = 0
    target_section: str = ''  # '.rodata', '.data', '.bss'
    target_offset_in_section: int = 0  # Offset within the section

    # Content
    content: bytes = b''
    content_size: int = 0
    ref_type: RefType = RefType.UNKNOWN
    decoded_string: Optional[str] = None  # If it's a string, the decoded value

    # Encryption state (populated by data_protect pass)
    encrypted: bool = False
    encrypted_content: Optional[bytes] = None
    encryption_iv: Optional[bytes] = None
    vault_slot_index: int = -1  # Index in .chimera_vault section
    vault_offset: int = -1      # Byte offset in .chimera_vault

    # Reassembly tracking
    new_target_addr: Optional[int] = None  # After layout assignment

    def __repr__(self) -> str:
        content_preview = ''
        if self.ref_type == RefType.STRING and self.decoded_string:
            preview = self.decoded_string[:32]
            if len(self.decoded_string) > 32:
                preview += '...'
            content_preview = f' "{preview}"'
        return (f"<DataRef 0x{self.source_addr:x} -> 0x{self.target_addr:x} "
                f"({self.target_section}){content_preview}>")


@dataclass
class RelocationEntry:
    """
    Represents an ELF relocation entry that must be preserved
    and recalculated during reassembly.
    """
    offset: int = 0           # r_offset: location to apply relocation
    reloc_type: RelocationType = RelocationType.R_X86_64_NONE
    symbol_name: str = ''     # Symbol this relocation references
    symbol_index: int = 0     # Index in symbol table
    addend: int = 0           # r_addend for RELA entries
    section: str = ''         # Which relocation section (.rela.dyn, .rela.plt)

    # Tracking for reassembly
    new_offset: Optional[int] = None
    resolved: bool = False

    def __repr__(self) -> str:
        return (f"<Reloc {self.section} @ 0x{self.offset:x} "
                f"type={self.reloc_type.name} sym={self.symbol_name} "
                f"addend={self.addend}>")


@dataclass
class SymbolEntry:
    """Represents a symbol table entry."""
    name: str = ''
    value: int = 0            # Symbol value (address for functions/data)
    size: int = 0             # Symbol size
    sym_type: str = 'NOTYPE'  # STT_FUNC, STT_OBJECT, STT_NOTYPE, etc.
    bind: str = 'LOCAL'       # STB_LOCAL, STB_GLOBAL, STB_WEAK
    visibility: str = 'DEFAULT'
    section_index: int = 0    # SHN_* index
    section_name: str = ''

    # Reassembly
    new_value: Optional[int] = None  # Updated address after layout

    @property
    def is_function(self) -> bool:
        return self.sym_type == 'FUNC'

    @property
    def is_object(self) -> bool:
        return self.sym_type == 'OBJECT'

    @property
    def is_global(self) -> bool:
        return self.bind in ('GLOBAL', 'WEAK')

    def __repr__(self) -> str:
        return f"<Sym {self.bind} {self.sym_type} {self.name} @ 0x{self.value:x} sz={self.size}>"


@dataclass
class SymbolTable:
    """
    Aggregated symbol table combining .symtab and .dynsym entries.
    Provides fast lookup by name and address.
    """
    static_symbols: List[SymbolEntry] = field(default_factory=list)
    dynamic_symbols: List[SymbolEntry] = field(default_factory=list)

    # Indices built after population
    _by_name: Dict[str, SymbolEntry] = field(default_factory=dict, repr=False)
    _by_addr: Dict[int, SymbolEntry] = field(default_factory=dict, repr=False)
    _functions: Dict[int, SymbolEntry] = field(default_factory=dict, repr=False)

    def build_indices(self) -> None:
        """Build lookup indices after all symbols are loaded."""
        self._by_name.clear()
        self._by_addr.clear()
        self._functions.clear()
        for sym in self.all_symbols:
            if sym.name:
                self._by_name[sym.name] = sym
            if sym.value != 0:
                self._by_addr[sym.value] = sym
            if sym.is_function and sym.value != 0:
                self._functions[sym.value] = sym

    @property
    def all_symbols(self) -> List[SymbolEntry]:
        return self.static_symbols + self.dynamic_symbols

    def lookup_name(self, name: str) -> Optional[SymbolEntry]:
        return self._by_name.get(name)

    def lookup_addr(self, addr: int) -> Optional[SymbolEntry]:
        return self._by_addr.get(addr)

    def get_functions(self) -> Dict[int, SymbolEntry]:
        """Get all function symbols indexed by address."""
        return dict(self._functions)

    def get_function_boundaries(self) -> List[tuple]:
        """Get sorted list of (start_addr, end_addr, name) for all functions."""
        boundaries = []
        for addr, sym in self._functions.items():
            if sym.size > 0:
                boundaries.append((addr, addr + sym.size, sym.name))
        return sorted(boundaries, key=lambda x: x[0])
