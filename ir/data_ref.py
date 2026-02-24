"""
Chimera IR - Data References & Relocations
Tracks cross-references from code to data sections and relocation entries.

This module manages the critical link between the instruction stream and
the binary's data segments. Accurate tracking of these references is
essential for:
1. Identifying strings and constants for encryption.
2. Patching RIP-relative offsets after code relocation.
3. Preserving dynamic linking information (GOT/PLT).
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, List, Dict


class RefType(Enum):
    """
    Classification of data references found in the binary.
    Used by the Data Protection pass to determine encryption strategy.
    """
    STRING = auto()        # Null-terminated ASCII string (candidate for encryption)
    WIDE_STRING = auto()   # UTF-16/32 string (candidate for encryption)
    POINTER = auto()       # Pointer to another address (needs patching)
    CONSTANT = auto()      # Numeric constant / lookup table entry
    JUMP_TABLE = auto()    # Switch/case jump table (needs careful handling)
    VTABLE = auto()        # C++ virtual table (vptr)
    UNKNOWN = auto()       # Unclassified data reference


class RelocationType(Enum):
    """
    Standard ELF relocation types for x86_64 (AMD64).
    These dictate how the dynamic linker (or our backend) resolves addresses.
    """
    R_X86_64_NONE = 0
    R_X86_64_64 = 1          # Direct 64-bit
    R_X86_64_PC32 = 2        # PC-relative 32-bit (signed)
    R_X86_64_GOT32 = 3       # 32-bit GOT entry
    R_X86_64_PLT32 = 4       # 32-bit PLT entry
    R_X86_64_COPY = 5        # Copy symbol at runtime
    R_X86_64_GLOB_DAT = 6    # Create GOT entry
    R_X86_64_JUMP_SLOT = 7   # Create PLT entry
    R_X86_64_RELATIVE = 8    # Adjust by program base
    R_X86_64_GOTPCREL = 9    # 32-bit PC-relative offset to GOT
    R_X86_64_32 = 10         # Direct 32-bit zero extended
    R_X86_64_32S = 11        # Direct 32-bit sign extended
    R_X86_64_16 = 12
    R_X86_64_PC16 = 13
    R_X86_64_8 = 14
    R_X86_64_PC8 = 15
    R_X86_64_DTPMOD64 = 16
    R_X86_64_DTPOFF64 = 17
    R_X86_64_TPOFF64 = 18
    R_X86_64_TLSGD = 19
    R_X86_64_TLSLD = 20
    R_X86_64_DTPOFF32 = 21
    R_X86_64_GOTTPOFF = 22
    R_X86_64_TPOFF32 = 23
    R_X86_64_PC64 = 24
    R_X86_64_GOTOFF64 = 25
    R_X86_64_GOTPC32 = 26
    R_X86_64_GOT64 = 27
    R_X86_64_GOTPCREL64 = 28
    R_X86_64_GOTPC64 = 29
    R_X86_64_GOTPLT64 = 30
    R_X86_64_PLTOFF64 = 31
    R_X86_64_SIZE32 = 32
    R_X86_64_SIZE64 = 33
    R_X86_64_GOTPCRELX = 41  # Load from GOT (relaxed)
    R_X86_64_REX_GOTPCRELX = 42 # Load from GOT (relaxed, REX prefix)
    OTHER = 0xFF


@dataclass
class DataReference:
    """
    Represents a cross-reference from a code instruction to a data location.

    These references are the "lifeline" between .text and .rodata/.data.
    When code moves or data is encrypted, these references must be updated
    or replaced with decryption calls.
    """
    # Source Context
    source_addr: int = 0         # Virtual address of the instruction making the reference
    source_instruction_id: Optional[str] = None  # ID of the ChimeraInstruction

    # Target Context
    target_addr: int = 0         # Virtual address of the data being referenced
    target_section: str = ''     # Name of the section containing the data (e.g., '.rodata')
    target_offset_in_section: int = 0  # Offset relative to section start

    # Data Content (Snapshot)
    content: bytes = b''         # The actual data bytes at the target
    content_size: int = 0        # Size of the data element
    ref_type: RefType = RefType.UNKNOWN # Inferred type (string, pointer, etc.)
    decoded_string: Optional[str] = None # If string, the decoded value for display

    # Encryption State (Managed by Data Protection Pass)
    encrypted: bool = False
    encrypted_content: Optional[bytes] = None
    encryption_iv: Optional[bytes] = None
    vault_slot_index: int = -1   # Index in the runtime vault table
    vault_offset: int = -1       # Byte offset within .chimera_vault

    # Reassembly Tracking
    new_target_addr: Optional[int] = None  # New virtual address after layout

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
    Represents an ELF relocation entry.

    These instruct the loader (or our backend) how to patch addresses
    that depend on the final load address or symbol resolution.
    """
    offset: int = 0           # r_offset: Location to apply the relocation
    reloc_type: RelocationType = RelocationType.R_X86_64_NONE
    symbol_name: str = ''     # Symbol referenced (if any)
    symbol_index: int = 0     # Index in the symbol table
    addend: int = 0           # r_addend: Constant addend for calculation
    section: str = ''         # Origin section (.rela.dyn, .rela.plt)

    # Reassembly State
    new_offset: Optional[int] = None # New location to apply relocation
    resolved: bool = False     # True if resolved statically by Chimera

    def __repr__(self) -> str:
        return (f"<Reloc {self.section} @ 0x{self.offset:x} "
                f"type={self.reloc_type.name} sym={self.symbol_name} "
                f"addend={self.addend}>")


@dataclass
class SymbolEntry:
    """
    Represents a symbol table entry (from .symtab or .dynsym).
    """
    name: str = ''
    value: int = 0            # Symbol value (address for funcs/objects)
    size: int = 0             # Symbol size (bytes)
    sym_type: str = 'NOTYPE'  # FUNC, OBJECT, SECTION, FILE, COMMON, TLS
    bind: str = 'LOCAL'       # LOCAL, GLOBAL, WEAK
    visibility: str = 'DEFAULT' # DEFAULT, INTERNAL, HIDDEN, PROTECTED
    section_index: int = 0    # SHN index
    section_name: str = ''    # Name of the associated section

    # Reassembly State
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
        return (f"<Sym {self.bind} {self.sym_type} {self.name} "
                f"@ 0x{self.value:x} sz={self.size}>")


@dataclass
class SymbolTable:
    """
    Aggregated symbol table combining .symtab (static) and .dynsym (dynamic).

    Provides efficient O(1) lookups by name and address to support
    function recovery and reference resolution.
    """
    static_symbols: List[SymbolEntry] = field(default_factory=list)
    dynamic_symbols: List[SymbolEntry] = field(default_factory=list)

    # Fast Lookup Indices (Populated via build_indices)
    _by_name: Dict[str, SymbolEntry] = field(default_factory=dict, repr=False)
    _by_addr: Dict[int, SymbolEntry] = field(default_factory=dict, repr=False)
    _functions: Dict[int, SymbolEntry] = field(default_factory=dict, repr=False)

    def build_indices(self) -> None:
        """
        Rebuild internal lookup indices.
        Must be called after symbols are loaded or modified.
        """
        self._by_name.clear()
        self._by_addr.clear()
        self._functions.clear()

        # Process static then dynamic (dynamic usually takes precedence for linking)
        for sym in self.all_symbols:
            if sym.name:
                self._by_name[sym.name] = sym
            if sym.value != 0:
                self._by_addr[sym.value] = sym
            if sym.is_function and sym.value != 0:
                self._functions[sym.value] = sym

    @property
    def all_symbols(self) -> List[SymbolEntry]:
        """Get flattened list of all symbols."""
        return self.static_symbols + self.dynamic_symbols

    def lookup_name(self, name: str) -> Optional[SymbolEntry]:
        """Find a symbol by name."""
        return self._by_name.get(name)

    def lookup_addr(self, addr: int) -> Optional[SymbolEntry]:
        """Find a symbol by its virtual address."""
        return self._by_addr.get(addr)

    def get_functions(self) -> Dict[int, SymbolEntry]:
        """Get all function symbols indexed by address."""
        return dict(self._functions)

    def get_function_boundaries(self) -> List[tuple]:
        """
        Get sorted list of (start_addr, end_addr, name) for all functions.
        Used by the disassembler to determine function ranges.
        """
        boundaries = []
        for addr, sym in self._functions.items():
            # Include size 0 symbols so the disassembler can infer size later
            boundaries.append((addr, addr + sym.size, sym.name))
        return sorted(boundaries, key=lambda x: x[0])
