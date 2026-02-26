"""
Chimera IR - Binary Container
Top-level representation of the entire binary being reconstituted.

This module defines the central data structures that hold the state of the
binary throughout the transformation pipeline. It serves as the "Source of Truth"
for all analysis and modification passes.

The hierarchy is:
  ChimeraBinary
  ├── ElfHeaderInfo (Global metadata)
  ├── Segments (Program Headers - memory layout)
  ├── Sections (Section Headers - logical organization)
  ├── Functions (Code and Control Flow)
  │   └── BasicBlocks
  │       └── Instructions
  ├── Symbols (Global and Local)
  ├── Relocations (Address fixups)
  └── DataReferences (Cross-references between code and data)
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any
import datetime

from ir.function import ChimeraFunction
from ir.data_ref import DataReference, RelocationEntry, SymbolTable, SymbolEntry


@dataclass
class TransformEntry:
    """
    A single entry in the transformation audit log.

    Attributes:
        pass_name: Name of the transformation pass (e.g., 'polymorph', 'cff').
        phase: Pipeline phase (e.g., 'transform', 'patch').
        description: Human-readable description of the change.
        details: structured data about the change for automated auditing.
        timestamp: ISO 8601 timestamp of when the transformation occurred.
    """
    pass_name: str = ''
    phase: str = ''
    description: str = ''
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = ''


@dataclass
class ElfHeaderInfo:
    """
    Parsed ELF header fields we need to preserve or modify.

    This class tracks the critical fields from the original ELF header and
    calculates the new values for the reconstituted binary.
    """
    # Original Header Fields
    ei_class: int = 2          # ELFCLASS64 (2) or ELFCLASS32 (1)
    ei_data: int = 1           # ELFDATA2LSB (1) or ELFDATA2MSB (2)
    ei_osabi: int = 0          # Target OS ABI (e.g., ELFOSABI_LINUX)
    e_type: int = 2            # ET_EXEC (2), ET_DYN (3)
    e_machine: int = 0x3E      # EM_X86_64 (62)
    e_entry: int = 0           # Original entry point virtual address
    e_flags: int = 0           # Processor-specific flags
    e_phentsize: int = 56      # Program header entry size (56 for 64-bit)
    e_shentsize: int = 64      # Section header entry size (64 for 64-bit)

    # Computed during reassembly (Backend Phase)
    new_entry: Optional[int] = None    # New entry point virtual address
    new_phoff: Optional[int] = None    # New program header table file offset
    new_shoff: Optional[int] = None    # New section header table file offset
    new_phnum: int = 0                 # New number of program headers
    new_shnum: int = 0                 # New number of section headers


@dataclass
class ChimeraSegment:
    """
    Represents a program header / segment in the ELF binary.
    Segments define how the binary is loaded into memory by the OS loader.

    During reconstitution, segments are rebuilt to accommodate the changes
    in section sizes and layout.
    """
    seg_type: int = 0          # PT_LOAD, PT_DYNAMIC, PT_NOTE, etc.
    seg_type_name: str = ''    # Human-readable type name
    flags: int = 0             # PF_R (4) | PF_W (2) | PF_X (1)

    # Original Layout
    offset: int = 0            # File offset
    vaddr: int = 0             # Virtual address
    paddr: int = 0             # Physical address (usually == vaddr)
    filesz: int = 0            # Size in file
    memsz: int = 0             # Size in memory (>= filesz for BSS)
    alignment: int = 0x1000    # Alignment (typically page size 4096)

    # Sections contained in this segment (mapped by name)
    section_names: List[str] = field(default_factory=list)

    # Reconstituted Layout
    new_offset: Optional[int] = None
    new_vaddr: Optional[int] = None
    new_filesz: Optional[int] = None
    new_memsz: Optional[int] = None

    @property
    def is_loadable(self) -> bool:
        """True if this segment is loaded into memory (PT_LOAD)."""
        return self.seg_type == 1

    @property
    def is_executable(self) -> bool:
        """True if the segment is executable (PF_X)."""
        return bool(self.flags & 0x1)

    @property
    def is_writable(self) -> bool:
        """True if the segment is writable (PF_W)."""
        return bool(self.flags & 0x2)

    @property
    def is_readable(self) -> bool:
        """True if the segment is readable (PF_R)."""
        return bool(self.flags & 0x4)

    def __repr__(self) -> str:
        flags_str = ''
        if self.is_readable: flags_str += 'R'
        if self.is_writable: flags_str += 'W'
        if self.is_executable: flags_str += 'X'
        return (f"<Segment {self.seg_type_name} {flags_str} "
                f"@ 0x{self.vaddr:x} filesz=0x{self.filesz:x}>")


@dataclass
class ChimeraSection:
    """
    Represents a section header / section in the ELF binary.
    Sections provide a detailed view of the binary's logical structure (code, data, symbols).

    Chimera aggressively modifies sections, potentially resizing, moving,
    and encrypting their content.
    """
    name: str = ''
    sh_type: int = 0           # SHT_PROGBITS, SHT_SYMTAB, etc.
    sh_type_name: str = ''     # Human-readable type name
    flags: int = 0             # SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR

    # Original Layout
    addr: int = 0              # Virtual address if loaded
    offset: int = 0            # File offset
    size: int = 0              # Section size
    link: int = 0              # sh_link (index of associated section)
    info: int = 0              # sh_info (extra information)
    alignment: int = 1         # sh_addralign
    entsize: int = 0           # sh_entsize (for fixed-size tables)

    # Raw content from the input binary
    content: bytes = b''

    # Reconstituted Layout
    new_content: Optional[bytes] = None  # Transformed content
    new_addr: Optional[int] = None       # New virtual address
    new_offset: Optional[int] = None     # New file offset
    new_size: Optional[int] = None       # New size

    @property
    def is_executable(self) -> bool:
        return bool(self.flags & 0x4)  # SHF_EXECINSTR

    @property
    def is_writable(self) -> bool:
        return bool(self.flags & 0x1)  # SHF_WRITE

    @property
    def is_allocatable(self) -> bool:
        return bool(self.flags & 0x2)  # SHF_ALLOC

    @property
    def effective_content(self) -> bytes:
        """
        Get the current content of the section.
        Returns the transformed content if available, otherwise the original content.
        """
        return self.new_content if self.new_content is not None else self.content

    def __repr__(self) -> str:
        flags_str = ''
        if self.is_allocatable: flags_str += 'A'
        if self.is_writable: flags_str += 'W'
        if self.is_executable: flags_str += 'X'
        return (f"<Section {self.name} [{flags_str}] "
                f"@ 0x{self.addr:x} sz=0x{self.size:x}>")


@dataclass
class GotEntry:
    """Represents a Global Offset Table (GOT) entry."""
    offset: int = 0            # Address of the GOT entry itself
    symbol_name: str = ''      # Symbol resolved by this entry
    resolved_addr: int = 0     # Address it points to (initially)
    new_offset: Optional[int] = None # New address of the GOT entry


@dataclass
class PltEntry:
    """Represents a Procedure Linkage Table (PLT) entry (stub)."""
    offset: int = 0            # Address of the PLT stub
    name: str = ''             # Function name
    got_offset: int = 0        # Address of the corresponding GOT entry
    stub_bytes: bytes = b''    # Original machine code of the stub
    new_offset: Optional[int] = None     # New address of the PLT stub
    new_stub_bytes: Optional[bytes] = None # New machine code (if patched)


@dataclass
class DynamicInfo:
    """
    Aggregated dynamic linking information.
    Parses the .dynamic section to track dependencies and runtime linkage tables.
    """
    needed_libs: List[str] = field(default_factory=list)  # DT_NEEDED
    soname: Optional[str] = None                           # DT_SONAME
    rpath: Optional[str] = None                            # DT_RPATH
    runpath: Optional[str] = None                          # DT_RUNPATH

    # GOT/PLT Structures
    got_entries: List[GotEntry] = field(default_factory=list)
    plt_entries: List[PltEntry] = field(default_factory=list)
    got_addr: int = 0
    plt_addr: int = 0

    # Initialization/Termination Functions
    init_addr: int = 0         # DT_INIT
    fini_addr: int = 0         # DT_FINI
    init_array_addr: int = 0   # DT_INIT_ARRAY
    init_array_size: int = 0   # DT_INIT_ARRAYSZ
    fini_array_addr: int = 0   # DT_FINI_ARRAY
    fini_array_size: int = 0   # DT_FINI_ARRAYSZ

    # Reconstituted Addresses
    new_got_addr: Optional[int] = None
    new_plt_addr: Optional[int] = None
    new_init_array_addr: Optional[int] = None


@dataclass
class VaultEntry:
    """
    An entry in the .chimera_vault section for encrypted data.

    The Data Protection pass moves sensitive data (strings, constants) here
    and encrypts it.
    """
    slot_index: int = 0
    original_ref: Optional[DataReference] = None
    iv: bytes = b''             # 16-byte AES IV (unique per entry)
    ciphertext: bytes = b''     # Encrypted content
    plaintext_size: int = 0     # Original size (needed for decryption padding removal)
    vault_offset: int = 0       # Offset within .chimera_vault section


@dataclass
class ChimeraBinary:
    """
    Top-level container for the entire binary being reconstituted.

    This is THE central data structure that all modules read and write.
    It encapsulates the original binary state, the intermediate representation
    of code and data, and the final reconstituted layout.
    """
    # Input/Output Metadata
    input_path: str = ''
    output_path: str = ''

    # ELF Structural Components
    elf_header: ElfHeaderInfo = field(default_factory=ElfHeaderInfo)
    segments: List[ChimeraSegment] = field(default_factory=list)
    sections: Dict[str, ChimeraSection] = field(default_factory=dict)  # name -> section

    # Code Representation (IR)
    # Primary mapping of virtual address to Function object
    functions: Dict[int, ChimeraFunction] = field(default_factory=dict)

    # Symbol & Relocation Tables
    symbols: SymbolTable = field(default_factory=SymbolTable)
    relocations: List[RelocationEntry] = field(default_factory=list)

    # Dynamic Linking Info
    dynamic: DynamicInfo = field(default_factory=DynamicInfo)

    # Data References
    # Global list of all code-to-data references (strings, constants, pointers)
    data_refs: List[DataReference] = field(default_factory=list)

    # Chimera Vault (Secure Data Storage)
    # Populated by data_protect pass to store encrypted blobs
    vault_entries: List[VaultEntry] = field(default_factory=list)
    vault_section: Optional[ChimeraSection] = None

    # Synthetic Functions (Generated by Chimera)
    # e.g., Anti-analysis checks, Decryption stubs
    synthetic_functions: Dict[str, ChimeraFunction] = field(default_factory=dict)

    # Init Array Extensions
    # Addresses of synthetic functions to be called at startup (before main)
    init_array_additions: List[int] = field(default_factory=list)

    # Audit Log
    transform_log: List[TransformEntry] = field(default_factory=list)

    # Build Configuration
    profile: Dict[str, Any] = field(default_factory=dict)

    # Raw LIEF binary object (kept for backend reference, treated as opaque)
    _lief_binary: Any = field(default=None, repr=False)

    def get_section(self, name: str) -> Optional[ChimeraSection]:
        """Retrieve a section by name."""
        return self.sections.get(name)

    def get_text_section(self) -> Optional[ChimeraSection]:
        """Helper to get the .text section."""
        return self.get_section('.text')

    def get_rodata_section(self) -> Optional[ChimeraSection]:
        """Helper to get the .rodata section."""
        return self.get_section('.rodata')

    def get_data_section(self) -> Optional[ChimeraSection]:
        """Helper to get the .data section."""
        return self.get_section('.data')

    def add_section(self, section: ChimeraSection) -> None:
        """Register a new section (e.g., .chimera_vault)."""
        self.sections[section.name] = section

    def get_function_by_name(self, name: str) -> Optional[ChimeraFunction]:
        """Find a recovered function by its symbol name."""
        for func in self.functions.values():
            if func.name == name:
                return func
        return None

    def get_function_at(self, addr: int) -> Optional[ChimeraFunction]:
        """Get the function starting at a specific virtual address."""
        return self.functions.get(addr)

    def get_function_containing(self, addr: int) -> Optional[ChimeraFunction]:
        """Find the function that contains the given address."""
        for func in self.functions.values():
            if func.original_addr <= addr < func.original_addr + func.original_size:
                return func
        return None

    def get_critical_functions(self) -> List[ChimeraFunction]:
        """Get all functions marked for heavy obfuscation (CFF, etc.)."""
        return [f for f in self.functions.values() if f.is_critical]

    def all_data_refs(self) -> List[DataReference]:
        """
        Collect all data references from the global list AND instruction-level refs.
        This provides a complete view of code-to-data dependencies.
        """
        refs = list(self.data_refs)
        for func in self.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    refs.extend(instr.data_refs)
        return refs

    def total_functions(self) -> int:
        """Total number of recovered functions."""
        return len(self.functions)

    def total_instructions(self) -> int:
        """Total number of instructions across all functions."""
        return sum(f.total_instructions for f in self.functions.values())

    def add_log(self, pass_name: str, phase: str,
                description: str, details: Optional[Dict] = None) -> None:
        """
        Add an entry to the transformation audit log.

        Args:
            pass_name: Name of the pass (e.g., 'polymorph').
            phase: Phase of the pass (e.g., 'transform').
            description: Human-readable description.
            details: Optional dictionary of technical details.
        """
        entry = TransformEntry(
            pass_name=pass_name,
            phase=phase,
            description=description,
            details=details or {},
            timestamp=datetime.datetime.utcnow().isoformat()
        )
        self.transform_log.append(entry)

    def summary(self) -> str:
        """Generate a high-level human-readable summary of the binary state."""
        lines = [
            f"=== Chimera Binary Summary ===",
            f"Input:      {self.input_path}",
            f"Type:       {'PIE/Shared' if self.elf_header.e_type == 3 else 'Executable'}",
            f"Entry:      0x{self.elf_header.e_entry:x}",
            f"Segments:   {len(self.segments)}",
            f"Sections:   {len(self.sections)}",
            f"Functions:  {self.total_functions()}",
            f"Total Inst: {self.total_instructions()}",
            f"Symbols:    {len(self.symbols.all_symbols)}",
            f"Relocations:{len(self.relocations)}",
            f"Data Refs:  {len(self.data_refs)}",
            f"Critical:   {len(self.get_critical_functions())}",
            f"Transforms: {len(self.transform_log)}",
        ]
        return '\n'.join(lines)

    def __repr__(self) -> str:
        return (f"<ChimeraBinary '{self.input_path}' "
                f"funcs={self.total_functions()} "
                f"instrs={self.total_instructions()}>")
