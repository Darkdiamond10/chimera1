"""
Chimera IR - Instruction Representation
Low-level instruction abstraction wrapping Capstone output with semantic metadata.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Set, Optional
import uuid


class Register(Enum):
    """x86_64 general purpose and special registers."""
    # 64-bit GP
    RAX = "rax"
    RBX = "rbx"
    RCX = "rcx"
    RDX = "rdx"
    RSI = "rsi"
    RDI = "rdi"
    RBP = "rbp"
    RSP = "rsp"
    R8  = "r8"
    R9  = "r9"
    R10 = "r10"
    R11 = "r11"
    R12 = "r12"
    R13 = "r13"
    R14 = "r14"
    R15 = "r15"
    # 32-bit GP (lower halves)
    EAX = "eax"
    EBX = "ebx"
    ECX = "ecx"
    EDX = "edx"
    ESI = "esi"
    EDI = "edi"
    EBP = "ebp"
    ESP = "esp"
    R8D  = "r8d"
    R9D  = "r9d"
    R10D = "r10d"
    R11D = "r11d"
    R12D = "r12d"
    R13D = "r13d"
    R14D = "r14d"
    R15D = "r15d"
    # 16-bit
    AX = "ax"
    BX = "bx"
    CX = "cx"
    DX = "dx"
    SI = "si"
    DI = "di"
    BP = "bp"
    SP = "sp"
    # 8-bit
    AL = "al"
    BL = "bl"
    CL = "cl"
    DL = "dl"
    AH = "ah"
    BH = "bh"
    CH = "ch"
    DH = "dh"
    SIL = "sil"
    DIL = "dil"
    BPL = "bpl"
    SPL = "spl"
    R8B  = "r8b"
    R9B  = "r9b"
    R10B = "r10b"
    R11B = "r11b"
    R12B = "r12b"
    R13B = "r13b"
    R14B = "r14b"
    R15B = "r15b"
    # Special
    RIP = "rip"
    RFLAGS = "rflags"
    # Segment
    CS = "cs"
    DS = "ds"
    ES = "es"
    FS = "fs"
    GS = "gs"
    SS = "ss"
    # XMM
    XMM0 = "xmm0"
    XMM1 = "xmm1"
    XMM2 = "xmm2"
    XMM3 = "xmm3"
    XMM4 = "xmm4"
    XMM5 = "xmm5"
    XMM6 = "xmm6"
    XMM7 = "xmm7"
    XMM8 = "xmm8"
    XMM9 = "xmm9"
    XMM10 = "xmm10"
    XMM11 = "xmm11"
    XMM12 = "xmm12"
    XMM13 = "xmm13"
    XMM14 = "xmm14"
    XMM15 = "xmm15"

    UNKNOWN = "unknown"


# Map Capstone register IDs to our Register enum
# Populated at runtime by disassembler module
CAPSTONE_REG_MAP: dict = {}


# Map between register sizes (e.g., RAX -> EAX -> AX -> AL)
REGISTER_ALIASES: dict[Register, Set[Register]] = {
    Register.RAX: {Register.EAX, Register.AX, Register.AL, Register.AH},
    Register.RBX: {Register.EBX, Register.BX, Register.BL, Register.BH},
    Register.RCX: {Register.ECX, Register.CX, Register.CL, Register.CH},
    Register.RDX: {Register.EDX, Register.DX, Register.DL, Register.DH},
    Register.RSI: {Register.ESI, Register.SI, Register.SIL},
    Register.RDI: {Register.EDI, Register.DI, Register.DIL},
    Register.RBP: {Register.EBP, Register.BP, Register.BPL},
    Register.RSP: {Register.ESP, Register.SP, Register.SPL},
    Register.R8:  {Register.R8D, Register.R8B},
    Register.R9:  {Register.R9D, Register.R9B},
    Register.R10: {Register.R10D, Register.R10B},
    Register.R11: {Register.R11D, Register.R11B},
    Register.R12: {Register.R12D, Register.R12B},
    Register.R13: {Register.R13D, Register.R13B},
    Register.R14: {Register.R14D, Register.R14B},
    Register.R15: {Register.R15D, Register.R15B},
}


def get_parent_register(reg: Register) -> Register:
    """Get the 64-bit parent register for any sub-register."""
    for parent, aliases in REGISTER_ALIASES.items():
        if reg == parent or reg in aliases:
            return parent
    return reg


def get_all_aliases(reg: Register) -> Set[Register]:
    """Get all size variants of a register (including itself)."""
    parent = get_parent_register(reg)
    aliases = REGISTER_ALIASES.get(parent, set())
    return aliases | {parent}


# Registers safe to use as temporaries (caller-saved, not used for args in early slots)
SCRATCH_REGISTERS_64 = [
    Register.R10, Register.R11,  # Caller-saved, not arg registers
    Register.RAX,                # Return value, often dead
    Register.RCX, Register.RDX, # Args but often dead after use
    Register.R8, Register.R9,
]


class OperandType(Enum):
    """Type classification for instruction operands."""
    REGISTER = auto()      # Direct register: RAX, RBX, etc.
    IMMEDIATE = auto()     # Immediate value: 0x1234
    MEMORY = auto()        # Memory reference: [RAX + RBX*4 + 0x10]
    RIP_RELATIVE = auto()  # RIP-relative addressing: [RIP + disp]
    LABEL = auto()         # Branch target (resolved to address)


class SemanticTag(Enum):
    """Semantic classification of an instruction for transformation routing."""
    ARITHMETIC = auto()    # ADD, SUB, MUL, DIV, INC, DEC, NEG
    LOGIC = auto()         # AND, OR, XOR, NOT, SHL, SHR, SAR, ROL, ROR
    MOVE = auto()          # MOV, LEA, MOVZX, MOVSX, XCHG, CMOVcc
    COMPARISON = auto()    # CMP, TEST
    CONTROL = auto()       # JMP, Jcc, CALL, RET, LOOP
    STACK = auto()         # PUSH, POP
    STRING = auto()        # MOVS, CMPS, STOS, SCAS, LODS
    SYSCALL = auto()       # SYSCALL, INT 0x80
    NOP = auto()           # NOP, and equivalents
    CRYPTO = auto()        # AESENC, AESDEC, etc.
    SIMD = auto()          # SSE/AVX operations
    FLAG_MANIP = auto()    # CLC, STC, CLD, STD, LAHF, SAHF
    PRIVILEGED = auto()    # RDMSR, WRMSR, CPUID, RDTSC
    OTHER = auto()         # Anything not classified above


# Mnemonic to semantic tag mapping for fast classification
MNEMONIC_SEMANTIC_MAP: dict[str, SemanticTag] = {
    # Arithmetic
    'add': SemanticTag.ARITHMETIC, 'sub': SemanticTag.ARITHMETIC,
    'mul': SemanticTag.ARITHMETIC, 'imul': SemanticTag.ARITHMETIC,
    'div': SemanticTag.ARITHMETIC, 'idiv': SemanticTag.ARITHMETIC,
    'inc': SemanticTag.ARITHMETIC, 'dec': SemanticTag.ARITHMETIC,
    'neg': SemanticTag.ARITHMETIC, 'adc': SemanticTag.ARITHMETIC,
    'sbb': SemanticTag.ARITHMETIC,
    # Logic
    'and': SemanticTag.LOGIC, 'or': SemanticTag.LOGIC,
    'xor': SemanticTag.LOGIC, 'not': SemanticTag.LOGIC,
    'shl': SemanticTag.LOGIC, 'shr': SemanticTag.LOGIC,
    'sar': SemanticTag.LOGIC, 'sal': SemanticTag.LOGIC,
    'rol': SemanticTag.LOGIC, 'ror': SemanticTag.LOGIC,
    'rcl': SemanticTag.LOGIC, 'rcr': SemanticTag.LOGIC,
    'bsf': SemanticTag.LOGIC, 'bsr': SemanticTag.LOGIC,
    'bt': SemanticTag.LOGIC, 'bts': SemanticTag.LOGIC,
    'btr': SemanticTag.LOGIC, 'btc': SemanticTag.LOGIC,
    # Move
    'mov': SemanticTag.MOVE, 'lea': SemanticTag.MOVE,
    'movzx': SemanticTag.MOVE, 'movsx': SemanticTag.MOVE,
    'movsxd': SemanticTag.MOVE, 'xchg': SemanticTag.MOVE,
    'cmova': SemanticTag.MOVE, 'cmovae': SemanticTag.MOVE,
    'cmovb': SemanticTag.MOVE, 'cmovbe': SemanticTag.MOVE,
    'cmove': SemanticTag.MOVE, 'cmovg': SemanticTag.MOVE,
    'cmovge': SemanticTag.MOVE, 'cmovl': SemanticTag.MOVE,
    'cmovle': SemanticTag.MOVE, 'cmovne': SemanticTag.MOVE,
    'cmovs': SemanticTag.MOVE, 'cmovns': SemanticTag.MOVE,
    'cmovo': SemanticTag.MOVE, 'cmovno': SemanticTag.MOVE,
    'cmovp': SemanticTag.MOVE, 'cmovnp': SemanticTag.MOVE,
    'movabs': SemanticTag.MOVE, 'cbw': SemanticTag.MOVE,
    'cwde': SemanticTag.MOVE, 'cdqe': SemanticTag.MOVE,
    'cwd': SemanticTag.MOVE, 'cdq': SemanticTag.MOVE,
    'cqo': SemanticTag.MOVE,
    # Comparison
    'cmp': SemanticTag.COMPARISON, 'test': SemanticTag.COMPARISON,
    # Control
    'jmp': SemanticTag.CONTROL, 'je': SemanticTag.CONTROL,
    'jne': SemanticTag.CONTROL, 'jz': SemanticTag.CONTROL,
    'jnz': SemanticTag.CONTROL, 'jg': SemanticTag.CONTROL,
    'jge': SemanticTag.CONTROL, 'jl': SemanticTag.CONTROL,
    'jle': SemanticTag.CONTROL, 'ja': SemanticTag.CONTROL,
    'jae': SemanticTag.CONTROL, 'jb': SemanticTag.CONTROL,
    'jbe': SemanticTag.CONTROL, 'js': SemanticTag.CONTROL,
    'jns': SemanticTag.CONTROL, 'jo': SemanticTag.CONTROL,
    'jno': SemanticTag.CONTROL, 'jp': SemanticTag.CONTROL,
    'jnp': SemanticTag.CONTROL, 'jcxz': SemanticTag.CONTROL,
    'jecxz': SemanticTag.CONTROL, 'jrcxz': SemanticTag.CONTROL,
    'call': SemanticTag.CONTROL, 'ret': SemanticTag.CONTROL,
    'loop': SemanticTag.CONTROL, 'loope': SemanticTag.CONTROL,
    'loopne': SemanticTag.CONTROL,
    # Stack
    'push': SemanticTag.STACK, 'pop': SemanticTag.STACK,
    'pusha': SemanticTag.STACK, 'popa': SemanticTag.STACK,
    'pushf': SemanticTag.STACK, 'popf': SemanticTag.STACK,
    'pushfq': SemanticTag.STACK, 'popfq': SemanticTag.STACK,
    # String
    'movsb': SemanticTag.STRING, 'movsw': SemanticTag.STRING,
    'movsd': SemanticTag.STRING, 'movsq': SemanticTag.STRING,
    'cmpsb': SemanticTag.STRING, 'cmpsw': SemanticTag.STRING,
    'stosb': SemanticTag.STRING, 'stosw': SemanticTag.STRING,
    'stosd': SemanticTag.STRING, 'stosq': SemanticTag.STRING,
    'lodsb': SemanticTag.STRING, 'lodsw': SemanticTag.STRING,
    'lodsd': SemanticTag.STRING, 'lodsq': SemanticTag.STRING,
    'scasb': SemanticTag.STRING, 'scasw': SemanticTag.STRING,
    'rep movsb': SemanticTag.STRING,
    # Syscall
    'syscall': SemanticTag.SYSCALL, 'int': SemanticTag.SYSCALL,
    'sysenter': SemanticTag.SYSCALL,
    # NOP
    'nop': SemanticTag.NOP,
    # Flag manipulation
    'clc': SemanticTag.FLAG_MANIP, 'stc': SemanticTag.FLAG_MANIP,
    'cld': SemanticTag.FLAG_MANIP, 'std': SemanticTag.FLAG_MANIP,
    'lahf': SemanticTag.FLAG_MANIP, 'sahf': SemanticTag.FLAG_MANIP,
    # Privileged
    'cpuid': SemanticTag.PRIVILEGED, 'rdtsc': SemanticTag.PRIVILEGED,
    'rdtscp': SemanticTag.PRIVILEGED, 'rdmsr': SemanticTag.PRIVILEGED,
    'wrmsr': SemanticTag.PRIVILEGED,
}


@dataclass
class Operand:
    """Represents a single instruction operand with full detail."""
    op_type: OperandType
    # For REGISTER
    reg: Optional[Register] = None
    # For IMMEDIATE
    imm_value: Optional[int] = None
    # For MEMORY: [base + index*scale + disp]
    mem_base: Optional[Register] = None
    mem_index: Optional[Register] = None
    mem_scale: int = 1
    mem_disp: int = 0
    mem_segment: Optional[Register] = None
    # Size in bits (8, 16, 32, 64)
    size: int = 64
    # For RIP_RELATIVE, the resolved absolute target
    resolved_addr: Optional[int] = None

    def is_register(self) -> bool:
        return self.op_type == OperandType.REGISTER

    def is_immediate(self) -> bool:
        return self.op_type == OperandType.IMMEDIATE

    def is_memory(self) -> bool:
        return self.op_type in (OperandType.MEMORY, OperandType.RIP_RELATIVE)

    def registers_read(self) -> Set[Register]:
        """All registers read by this operand."""
        regs = set()
        if self.op_type == OperandType.REGISTER:
            regs.add(self.reg)
        elif self.op_type in (OperandType.MEMORY, OperandType.RIP_RELATIVE):
            if self.mem_base and self.mem_base != Register.RIP:
                regs.add(self.mem_base)
            if self.mem_index:
                regs.add(self.mem_index)
        return regs

    def registers_written(self) -> Set[Register]:
        """All registers written by this operand (only if it's the destination)."""
        if self.op_type == OperandType.REGISTER:
            return {self.reg}
        return set()

    def to_asm(self) -> str:
        """Convert operand to assembly text for Keystone encoding."""
        if self.op_type == OperandType.REGISTER:
            return self.reg.value
        elif self.op_type == OperandType.IMMEDIATE:
            if self.imm_value < 0:
                return f"-0x{abs(self.imm_value):x}"
            return f"0x{self.imm_value:x}"
        elif self.op_type in (OperandType.MEMORY, OperandType.RIP_RELATIVE):
            parts = []
            if self.mem_base:
                parts.append(self.mem_base.value)
            if self.mem_index:
                if self.mem_scale > 1:
                    parts.append(f"{self.mem_index.value}*{self.mem_scale}")
                else:
                    parts.append(self.mem_index.value)
            if self.mem_disp != 0:
                if self.mem_disp > 0:
                    parts.append(f"0x{self.mem_disp:x}")
                else:
                    parts.append(f"-0x{abs(self.mem_disp):x}")
            size_prefix = {8: 'byte', 16: 'word', 32: 'dword', 64: 'qword'}.get(self.size, 'qword')
            inner = " + ".join(parts) if parts else "0"
            return f"{size_prefix} ptr [{inner}]"
        elif self.op_type == OperandType.LABEL:
            return f"0x{self.imm_value:x}"
        return "???"


@dataclass
class ChimeraInstruction:
    """
    Core instruction representation in the Chimera IR.
    Wraps Capstone output with semantic enrichment for transformation passes.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:8])

    # Original binary data
    original_addr: int = 0
    original_bytes: bytes = b''
    original_size: int = 0

    # Disassembled representation
    mnemonic: str = ''
    op_str: str = ''           # Original operand string from Capstone
    operands: List[Operand] = field(default_factory=list)
    prefix: List[str] = field(default_factory=list)  # REP, LOCK, etc.

    # Semantic metadata
    semantic_tag: SemanticTag = SemanticTag.OTHER
    implicit_reads: Set[Register] = field(default_factory=set)
    implicit_writes: Set[Register] = field(default_factory=set)

    # Cross-references
    data_refs: list = field(default_factory=list)  # List[DataReference]
    is_rip_relative: bool = False
    rip_target: Optional[int] = None  # Resolved absolute address for RIP-relative

    # Transformation tracking
    is_transformed: bool = False
    transform_source: Optional[str] = None  # Which pass transformed this
    is_synthetic: bool = False  # True if generated by a pass (not from original)

    # For reassembly: new bytes after encoding
    new_bytes: Optional[bytes] = None
    new_addr: Optional[int] = None

    @classmethod
    def classify(cls, mnemonic: str) -> SemanticTag:
        """Classify a mnemonic into its semantic category."""
        return MNEMONIC_SEMANTIC_MAP.get(mnemonic.lower(), SemanticTag.OTHER)

    def all_registers_read(self) -> Set[Register]:
        """All registers read by this instruction (explicit + implicit)."""
        regs = set(self.implicit_reads)
        # First operand may be read (for non-MOV instructions) or written
        # For two-operand instructions, src is typically operands[1]
        for i, op in enumerate(self.operands):
            if self.mnemonic.lower() in ('mov', 'lea', 'movzx', 'movsx', 'movsxd'):
                # MOV-like: only source (operands[1:]) is read
                if i > 0:
                    regs |= op.registers_read()
                elif op.is_memory():
                    # MOV to memory: base/index registers are read
                    regs |= op.registers_read()
            else:
                regs |= op.registers_read()
        return regs

    def all_registers_written(self) -> Set[Register]:
        """All registers written by this instruction (explicit + implicit)."""
        regs = set(self.implicit_writes)
        if self.operands:
            dst = self.operands[0]
            if dst.is_register():
                regs |= dst.registers_written()
        return regs

    def to_asm(self) -> str:
        """Convert instruction back to assembly text."""
        prefix_str = ' '.join(self.prefix) + ' ' if self.prefix else ''
        if self.operands:
            ops = ', '.join(op.to_asm() for op in self.operands)
            return f"{prefix_str}{self.mnemonic} {ops}"
        return f"{prefix_str}{self.mnemonic}"

    def clone(self) -> 'ChimeraInstruction':
        """Deep clone this instruction."""
        import copy
        return copy.deepcopy(self)

    def __repr__(self) -> str:
        addr_str = f"0x{self.original_addr:x}" if self.original_addr else "synth"
        return f"<Instr {addr_str}: {self.mnemonic} {self.op_str}>"


def make_instruction(mnemonic: str, op_str: str = '',
                     operands: Optional[List[Operand]] = None,
                     is_synthetic: bool = True) -> ChimeraInstruction:
    """
    Factory function for creating synthetic instructions.
    Used by transformation passes to generate new instructions.
    """
    return ChimeraInstruction(
        mnemonic=mnemonic,
        op_str=op_str,
        operands=operands or [],
        semantic_tag=ChimeraInstruction.classify(mnemonic),
        is_synthetic=is_synthetic,
        is_transformed=True,
    )


def make_reg_operand(reg: Register, size: int = 64) -> Operand:
    """Shorthand for creating a register operand."""
    return Operand(op_type=OperandType.REGISTER, reg=reg, size=size)


def make_imm_operand(value: int, size: int = 64) -> Operand:
    """Shorthand for creating an immediate operand."""
    return Operand(op_type=OperandType.IMMEDIATE, imm_value=value, size=size)


def make_mem_operand(base: Optional[Register] = None,
                     index: Optional[Register] = None,
                     scale: int = 1, disp: int = 0,
                     size: int = 64) -> Operand:
    """Shorthand for creating a memory operand."""
    return Operand(
        op_type=OperandType.MEMORY,
        mem_base=base, mem_index=index,
        mem_scale=scale, mem_disp=disp, size=size
    )
