"""
Chimera IR - Binary Container
Top-level representation of the entire binary being reconstituted.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any

from ir.function import ChimeraFunction
from ir.data_ref import DataReference, RelocationEntry, SymbolTable, SymbolEntry


@dataclass
class TransformEntry:
    """A single entry in the transformation audit log."""
    pass_name: str = ''
    phase: str = ''
    description: str = ''
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = ''  # ISO format


@dataclass
class ElfHeaderInfo:
    """Parsed ELF header fields we need to preserve or modify."""
    ei_class: int = 2          # ELFCLASS64
    ei_data: int = 1           # ELFDATA2LSB (little-endian)
    ei_osabi: int = 0          # ELFOSABI_NONE
    e_type: int = 2            # ET_EXEC
    e_machine: int = 0x3E      # EM_X86_64
    e_entry: int = 0           # Original entry point
    e_flags: int = 0
    e_phentsize: int = 56      # Program header entry size
    e_shentsize: int = 64      # Section header entry size

    # Computed during reassembly
    new_entry: Optional[int] = None
    new_phoff: Optional[int] = None
    new_shoff: Optional[int] = None
    new_phnum: int = 0
    new_shnum: int = 0


@dataclass
class ChimeraSegment:
    """
    Represents a program header / segment in the ELF binary.
    Segments define how the binary is loaded into memory.
    """
    seg_type: int = 0          # PT_LOAD, PT_DYNAMIC, PT_NOTE, etc.
    seg_type_name: str = ''
    flags: int = 0             # PF_R | PF_W | PF_X
    offset: int = 0            # File offset
    vaddr: int = 0             # Virtual address
    paddr: int = 0             # Physical address (usually == vaddr)
    filesz: int = 0            # Size in file
    memsz: int = 0             # Size in memory (>= filesz for BSS)
    alignment: int = 0x1000    # Alignment

    # Sections contained in this segment
    section_names: List[str] = field(default_factory=list)

    # Reassembly
    new_offset: Optional[int] = None
    new_vaddr: Optional[int] = None
    new_filesz: Optional[int] = None
    new_memsz: Optional[int] = None

    @property
    def is_loadable(self) -> bool:
        return self.seg_type == 1  # PT_LOAD

    @property
    def is_executable(self) -> bool:
        return bool(self.flags & 0x1)  # PF_X

    @property
    def is_writable(self) -> bool:
        return bool(self.flags & 0x2)  # PF_W

    @property
    def is_readable(self) -> bool:
        return bool(self.flags & 0x4)  # PF_R

    def __repr__(self) -> str:
        flags_str = ''
        if self.is_readable:
            flags_str += 'R'
        if self.is_writable:
            flags_str += 'W'
        if self.is_executable:
            flags_str += 'X'
        return (f"<Segment {self.seg_type_name} {flags_str} "
                f"@ 0x{self.vaddr:x} filesz=0x{self.filesz:x}>")


@dataclass
class ChimeraSection:
    """
    Represents a section header / section in the ELF binary.
    Sections provide a detailed view of the binary's structure.
    """
    name: str = ''
    sh_type: int = 0           # SHT_PROGBITS, SHT_SYMTAB, etc.
    sh_type_name: str = ''
    flags: int = 0             # SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR
    addr: int = 0              # Virtual address if loaded
    offset: int = 0            # File offset
    size: int = 0              # Section size
    link: int = 0              # sh_link
    info: int = 0              # sh_info
    alignment: int = 1         # sh_addralign
    entsize: int = 0           # sh_entsize (for tables)

    # Raw content
    content: bytes = b''

    # Reassembly
    new_content: Optional[bytes] = None
    new_addr: Optional[int] = None
    new_offset: Optional[int] = None
    new_size: Optional[int] = None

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
        """Get the current content (new if transformed, original otherwise)."""
        return self.new_content if self.new_content is not None else self.content

    def __repr__(self) -> str:
        flags_str = ''
        if self.is_allocatable:
            flags_str += 'A'
        if self.is_writable:
            flags_str += 'W'
        if self.is_executable:
            flags_str += 'X'
        return (f"<Section {self.name} [{flags_str}] "
                f"@ 0x{self.addr:x} sz=0x{self.size:x}>")


@dataclass
class GotEntry:
    """Represents a Global Offset Table entry."""
    offset: int = 0
    symbol_name: str = ''
    resolved_addr: int = 0
    new_offset: Optional[int] = None


@dataclass
class PltEntry:
    """Represents a Procedure Linkage Table entry."""
    offset: int = 0
    name: str = ''
    got_offset: int = 0
    stub_bytes: bytes = b''
    new_offset: Optional[int] = None
    new_stub_bytes: Optional[bytes] = None


@dataclass
class DynamicInfo:
    """
    Aggregated dynamic linking information.
    """
    needed_libs: List[str] = field(default_factory=list)  # DT_NEEDED
    soname: Optional[str] = None                           # DT_SONAME
    rpath: Optional[str] = None                            # DT_RPATH
    runpath: Optional[str] = None                          # DT_RUNPATH

    # GOT/PLT
    got_entries: List[GotEntry] = field(default_factory=list)
    plt_entries: List[PltEntry] = field(default_factory=list)
    got_addr: int = 0
    plt_addr: int = 0

    # Dynamic section values
    init_addr: int = 0         # DT_INIT
    fini_addr: int = 0         # DT_FINI
    init_array_addr: int = 0   # DT_INIT_ARRAY
    init_array_size: int = 0   # DT_INIT_ARRAYSZ
    fini_array_addr: int = 0   # DT_FINI_ARRAY
    fini_array_size: int = 0   # DT_FINI_ARRAYSZ

    # Reassembly
    new_got_addr: Optional[int] = None
    new_plt_addr: Optional[int] = None
    new_init_array_addr: Optional[int] = None


@dataclass
class VaultEntry:
    """An entry in the .chimera_vault section for encrypted data."""
    slot_index: int = 0
    original_ref: Optional[DataReference] = None
    iv: bytes = b''             # 16-byte AES IV
    ciphertext: bytes = b''     # Encrypted content
    plaintext_size: int = 0     # Original size (needed for decryption padding)
    vault_offset: int = 0       # Offset within .chimera_vault section


@dataclass
class ChimeraBinary:
    """
    Top-level container for the entire binary being reconstituted.
    This is THE central data structure that all modules read and write.
    """
    # Input metadata
    input_path: str = ''
    output_path: str = ''

    # ELF structure
    elf_header: ElfHeaderInfo = field(default_factory=ElfHeaderInfo)
    segments: List[ChimeraSegment] = field(default_factory=list)
    sections: Dict[str, ChimeraSection] = field(default_factory=dict)  # name -> section

    # Code
    functions: Dict[int, ChimeraFunction] = field(default_factory=dict)  # addr -> func

    # Symbols & relocations
    symbols: SymbolTable = field(default_factory=SymbolTable)
    relocations: List[RelocationEntry] = field(default_factory=list)

    # Dynamic linking
    dynamic: DynamicInfo = field(default_factory=DynamicInfo)

    # Data references (assembled from all functions' data_refs)
    data_refs: List[DataReference] = field(default_factory=list)

    # Chimera vault (populated by data_protect pass)
    vault_entries: List[VaultEntry] = field(default_factory=list)
    vault_section: Optional[ChimeraSection] = None

    # Synthesized sections (anti-analysis, decryption stubs, etc.)
    synthetic_functions: Dict[str, ChimeraFunction] = field(default_factory=dict)
    init_array_additions: List[int] = field(default_factory=list)  # Addrs to add to .init_array

    # Transformation audit log
    transform_log: List[TransformEntry] = field(default_factory=list)

    # Build configuration
    profile: Dict[str, Any] = field(default_factory=dict)

    # Raw LIEF binary object (kept for backend reference)
    _lief_binary: Any = field(default=None, repr=False)

    def get_section(self, name: str) -> Optional[ChimeraSection]:
        """Get a section by name."""
        return self.sections.get(name)

    def get_text_section(self) -> Optional[ChimeraSection]:
        return self.get_section('.text')

    def get_rodata_section(self) -> Optional[ChimeraSection]:
        return self.get_section('.rodata')

    def get_data_section(self) -> Optional[ChimeraSection]:
        return self.get_section('.data')

    def add_section(self, section: ChimeraSection) -> None:
        """Add a new section (e.g., .chimera_vault)."""
        self.sections[section.name] = section

    def get_function_by_name(self, name: str) -> Optional[ChimeraFunction]:
        """Find a function by symbol name."""
        for func in self.functions.values():
            if func.name == name:
                return func
        return None

    def get_function_at(self, addr: int) -> Optional[ChimeraFunction]:
        """Get the function at a specific address."""
        return self.functions.get(addr)

    def get_function_containing(self, addr: int) -> Optional[ChimeraFunction]:
        """Get the function that contains a specific address."""
        for func in self.functions.values():
            if func.original_addr <= addr < func.original_addr + func.original_size:
                return func
        return None

    def get_critical_functions(self) -> List[ChimeraFunction]:
        """Get all functions marked for heavy obfuscation."""
        return [f for f in self.functions.values() if f.is_critical]

    def all_data_refs(self) -> List[DataReference]:
        """Collect all data references from all functions."""
        refs = list(self.data_refs)
        for func in self.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    refs.extend(instr.data_refs)
        return refs

    def total_functions(self) -> int:
        return len(self.functions)

    def total_instructions(self) -> int:
        return sum(f.total_instructions for f in self.functions.values())

    def add_log(self, pass_name: str, phase: str,
                description: str, details: Optional[Dict] = None) -> None:
        """Add an entry to the transformation audit log."""
        import datetime
        entry = TransformEntry(
            pass_name=pass_name,
            phase=phase,
            description=description,
            details=details or {},
            timestamp=datetime.datetime.utcnow().isoformat()
        )
        self.transform_log.append(entry)

    def summary(self) -> str:
        """Generate a human-readable summary of the binary."""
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
