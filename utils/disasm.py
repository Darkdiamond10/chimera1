"""
Chimera Utils - Capstone Disassembler Wrapper
Provides structured disassembly with operand parsing for x86_64.
"""

from __future__ import annotations
from typing import List, Optional, Tuple, Set
from dataclasses import dataclass

from capstone import (
    Cs, CS_ARCH_X86, CS_MODE_64, CS_OPT_DETAIL, CS_OPT_ON,
    CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET,
    x86_const
)

from ir.instruction import (
    ChimeraInstruction, Operand, OperandType, Register,
    SemanticTag, CAPSTONE_REG_MAP
)


def _build_capstone_reg_map(md: Cs) -> dict:
    """Build mapping from Capstone register IDs to our Register enum."""
    reg_map = {}

    # Map Capstone x86 register constants to our Register enum
    capstone_to_register = {
        x86_const.X86_REG_RAX: Register.RAX, x86_const.X86_REG_RBX: Register.RBX,
        x86_const.X86_REG_RCX: Register.RCX, x86_const.X86_REG_RDX: Register.RDX,
        x86_const.X86_REG_RSI: Register.RSI, x86_const.X86_REG_RDI: Register.RDI,
        x86_const.X86_REG_RBP: Register.RBP, x86_const.X86_REG_RSP: Register.RSP,
        x86_const.X86_REG_R8: Register.R8, x86_const.X86_REG_R9: Register.R9,
        x86_const.X86_REG_R10: Register.R10, x86_const.X86_REG_R11: Register.R11,
        x86_const.X86_REG_R12: Register.R12, x86_const.X86_REG_R13: Register.R13,
        x86_const.X86_REG_R14: Register.R14, x86_const.X86_REG_R15: Register.R15,
        x86_const.X86_REG_EAX: Register.EAX, x86_const.X86_REG_EBX: Register.EBX,
        x86_const.X86_REG_ECX: Register.ECX, x86_const.X86_REG_EDX: Register.EDX,
        x86_const.X86_REG_ESI: Register.ESI, x86_const.X86_REG_EDI: Register.EDI,
        x86_const.X86_REG_EBP: Register.EBP, x86_const.X86_REG_ESP: Register.ESP,
        x86_const.X86_REG_R8D: Register.R8D, x86_const.X86_REG_R9D: Register.R9D,
        x86_const.X86_REG_R10D: Register.R10D, x86_const.X86_REG_R11D: Register.R11D,
        x86_const.X86_REG_R12D: Register.R12D, x86_const.X86_REG_R13D: Register.R13D,
        x86_const.X86_REG_R14D: Register.R14D, x86_const.X86_REG_R15D: Register.R15D,
        x86_const.X86_REG_AX: Register.AX, x86_const.X86_REG_BX: Register.BX,
        x86_const.X86_REG_CX: Register.CX, x86_const.X86_REG_DX: Register.DX,
        x86_const.X86_REG_SI: Register.SI, x86_const.X86_REG_DI: Register.DI,
        x86_const.X86_REG_BP: Register.BP, x86_const.X86_REG_SP: Register.SP,
        x86_const.X86_REG_AL: Register.AL, x86_const.X86_REG_BL: Register.BL,
        x86_const.X86_REG_CL: Register.CL, x86_const.X86_REG_DL: Register.DL,
        x86_const.X86_REG_AH: Register.AH, x86_const.X86_REG_BH: Register.BH,
        x86_const.X86_REG_CH: Register.CH, x86_const.X86_REG_DH: Register.DH,
        x86_const.X86_REG_SIL: Register.SIL, x86_const.X86_REG_DIL: Register.DIL,
        x86_const.X86_REG_BPL: Register.BPL, x86_const.X86_REG_SPL: Register.SPL,
        x86_const.X86_REG_R8B: Register.R8B, x86_const.X86_REG_R9B: Register.R9B,
        x86_const.X86_REG_R10B: Register.R10B, x86_const.X86_REG_R11B: Register.R11B,
        x86_const.X86_REG_R12B: Register.R12B, x86_const.X86_REG_R13B: Register.R13B,
        x86_const.X86_REG_R14B: Register.R14B, x86_const.X86_REG_R15B: Register.R15B,
        x86_const.X86_REG_RIP: Register.RIP,
        x86_const.X86_REG_EFLAGS: Register.RFLAGS,
        x86_const.X86_REG_CS: Register.CS, x86_const.X86_REG_DS: Register.DS,
        x86_const.X86_REG_ES: Register.ES, x86_const.X86_REG_FS: Register.FS,
        x86_const.X86_REG_GS: Register.GS, x86_const.X86_REG_SS: Register.SS,
        x86_const.X86_REG_XMM0: Register.XMM0, x86_const.X86_REG_XMM1: Register.XMM1,
        x86_const.X86_REG_XMM2: Register.XMM2, x86_const.X86_REG_XMM3: Register.XMM3,
        x86_const.X86_REG_XMM4: Register.XMM4, x86_const.X86_REG_XMM5: Register.XMM5,
        x86_const.X86_REG_XMM6: Register.XMM6, x86_const.X86_REG_XMM7: Register.XMM7,
        x86_const.X86_REG_XMM8: Register.XMM8, x86_const.X86_REG_XMM9: Register.XMM9,
        x86_const.X86_REG_XMM10: Register.XMM10, x86_const.X86_REG_XMM11: Register.XMM11,
        x86_const.X86_REG_XMM12: Register.XMM12, x86_const.X86_REG_XMM13: Register.XMM13,
        x86_const.X86_REG_XMM14: Register.XMM14, x86_const.X86_REG_XMM15: Register.XMM15,
    }
    return capstone_to_register


def _resolve_register(cs_reg_id: int, reg_map: dict) -> Register:
    """Convert Capstone register ID to our Register enum."""
    return reg_map.get(cs_reg_id, Register.UNKNOWN)


def _operand_size_from_cs(cs_op) -> int:
    """Get operand size in bits from Capstone operand."""
    return cs_op.size * 8 if hasattr(cs_op, 'size') and cs_op.size else 64


class CapstoneDisassembler:
    """
    Wrapper around Capstone disassembler for x86_64 with detailed mode.
    Converts Capstone output to ChimeraInstruction IR objects.
    """

    def __init__(self):
        self._md = Cs(CS_ARCH_X86, CS_MODE_64)
        self._md.detail = True
        self._reg_map = _build_capstone_reg_map(self._md)
        # Populate global map for other modules
        CAPSTONE_REG_MAP.update(self._reg_map)

    def disassemble(self, code: bytes, addr: int = 0,
                    count: int = 0) -> List[ChimeraInstruction]:
        """
        Disassemble raw bytes into ChimeraInstruction objects.

        Args:
            code: Raw machine code bytes
            addr: Virtual address of the first byte
            count: Max number of instructions to disassemble (0 = all)

        Returns:
            List of ChimeraInstruction objects with full operand parsing.
        """
        instructions = []

        for cs_insn in self._md.disasm(code, addr, count=count):
            instr = self._convert_instruction(cs_insn)
            instructions.append(instr)

        return instructions

    def disassemble_single(self, code: bytes, addr: int = 0) -> Optional[ChimeraInstruction]:
        """Disassemble a single instruction."""
        results = self.disassemble(code, addr, count=1)
        return results[0] if results else None

    def _convert_instruction(self, cs_insn) -> ChimeraInstruction:
        """Convert a Capstone instruction to our IR representation."""
        instr = ChimeraInstruction(
            original_addr=cs_insn.address,
            original_bytes=bytes(cs_insn.bytes),
            original_size=cs_insn.size,
            mnemonic=cs_insn.mnemonic,
            op_str=cs_insn.op_str,
            semantic_tag=ChimeraInstruction.classify(cs_insn.mnemonic),
        )

        # Parse operands
        if cs_insn.detail:
            instr.operands = self._parse_operands(cs_insn)

            # Implicit register reads/writes
            for reg_id in cs_insn.detail.regs_read:
                reg = _resolve_register(reg_id, self._reg_map)
                if reg != Register.UNKNOWN:
                    instr.implicit_reads.add(reg)

            for reg_id in cs_insn.detail.regs_write:
                reg = _resolve_register(reg_id, self._reg_map)
                if reg != Register.UNKNOWN:
                    instr.implicit_writes.add(reg)

            # Detect prefix
            if hasattr(cs_insn.detail, 'prefix') and cs_insn.detail.prefix:
                for pfx in cs_insn.detail.prefix:
                    if pfx == x86_const.X86_PREFIX_REP:
                        instr.prefix.append('rep')
                    elif pfx == x86_const.X86_PREFIX_REPNE:
                        instr.prefix.append('repne')
                    elif pfx == x86_const.X86_PREFIX_LOCK:
                        instr.prefix.append('lock')

        # Detect RIP-relative addressing
        for op in instr.operands:
            if op.op_type == OperandType.RIP_RELATIVE:
                instr.is_rip_relative = True
                instr.rip_target = op.resolved_addr
                break

        return instr

    def _parse_operands(self, cs_insn) -> List[Operand]:
        """Parse Capstone operands into our Operand IR objects."""
        operands = []

        if not hasattr(cs_insn.detail, 'operands'):
            return operands

        for cs_op in cs_insn.detail.operands:
            op = self._convert_operand(cs_op, cs_insn)
            if op:
                operands.append(op)

        return operands

    def _convert_operand(self, cs_op, cs_insn) -> Optional[Operand]:
        """Convert a single Capstone operand to our Operand IR."""
        size = _operand_size_from_cs(cs_op)

        if cs_op.type == x86_const.X86_OP_REG:
            reg = _resolve_register(cs_op.reg, self._reg_map)
            return Operand(op_type=OperandType.REGISTER, reg=reg, size=size)

        elif cs_op.type == x86_const.X86_OP_IMM:
            return Operand(op_type=OperandType.IMMEDIATE, imm_value=cs_op.imm, size=size)

        elif cs_op.type == x86_const.X86_OP_MEM:
            mem = cs_op.mem
            base_reg = _resolve_register(mem.base, self._reg_map) if mem.base else None
            index_reg = _resolve_register(mem.index, self._reg_map) if mem.index else None
            seg_reg = _resolve_register(mem.segment, self._reg_map) if hasattr(mem, 'segment') and mem.segment else None

            # Detect RIP-relative
            if base_reg == Register.RIP:
                resolved = cs_insn.address + cs_insn.size + mem.disp
                return Operand(
                    op_type=OperandType.RIP_RELATIVE,
                    mem_base=Register.RIP,
                    mem_index=index_reg,
                    mem_scale=mem.scale if mem.scale else 1,
                    mem_disp=mem.disp,
                    mem_segment=seg_reg,
                    size=size,
                    resolved_addr=resolved
                )

            return Operand(
                op_type=OperandType.MEMORY,
                mem_base=base_reg,
                mem_index=index_reg,
                mem_scale=mem.scale if mem.scale else 1,
                mem_disp=mem.disp,
                mem_segment=seg_reg,
                size=size,
            )

        return None

    def is_branch(self, cs_insn) -> bool:
        """Check if instruction is a branch (jump/call/ret)."""
        if cs_insn.detail:
            groups = cs_insn.detail.groups
            return any(g in (CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET) for g in groups)
        return False

    def is_conditional_branch(self, cs_insn) -> bool:
        """Check if instruction is a conditional branch."""
        if cs_insn.detail and CS_GRP_JUMP in cs_insn.detail.groups:
            # JMP is unconditional; all other J* are conditional
            return cs_insn.mnemonic.lower() != 'jmp'
        return False

    def get_branch_target(self, cs_insn) -> Optional[int]:
        """Extract branch target address from a jump/call instruction."""
        if cs_insn.detail:
            for op in cs_insn.detail.operands:
                if op.type == x86_const.X86_OP_IMM:
                    return op.imm
        return None

    def disassemble_raw(self, code: bytes, addr: int = 0):
        """
        Raw Capstone disassembly without IR conversion.
        Used for validation and quick inspection.
        """
        return list(self._md.disasm(code, addr))
