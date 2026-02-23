"""
Chimera Pass - Polymorphic Transformation Engine
Generative rule-based instruction substitution with liveness-aware
register allocation. Every build yields a cryptographically unique
.text section.
"""

from __future__ import annotations
import logging
import secrets
from typing import List, Optional, Set, Tuple, Callable

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock
from ir.instruction import (
    ChimeraInstruction, Operand, OperandType, Register, SemanticTag,
    make_instruction, make_reg_operand, make_imm_operand,
    SCRATCH_REGISTERS_64, get_parent_register
)
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.polymorph')


# Type alias for a transformation rule
# Input: (instruction, dead_registers) -> Optional[List[asm_strings]]
TransformRule = Callable[[ChimeraInstruction, Set[Register]], Optional[List[str]]]


class PolymorphicEngine:
    """
    Generative polymorphic transformation engine.

    For each instruction, selects from multiple functionally equivalent
    encodings using cryptographic randomness. Supports:
    - 1:1 equivalent substitutions
    - 1:N decomposition expansions (using dead registers)
    - 0:N junk insertion (delegated to junk_insert pass)

    The engine validates all transformations through the Keystone
    assembler to ensure they produce valid machine code.
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None,
                 intensity: float = 0.7):
        """
        Args:
            assembler: Keystone assembler instance (created if None)
            intensity: Probability [0.0, 1.0] of transforming each eligible
                      instruction. 1.0 = transform everything possible.
        """
        self._asm = assembler or KeystoneAssembler()
        self._intensity = max(0.0, min(1.0, intensity))
        self._rules = self._build_rule_table()
        self._stats = {'attempted': 0, 'successful': 0, 'failed': 0, 'skipped': 0}

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """
        Apply polymorphic transformations to all functions in the binary.
        """
        logger.info("Starting polymorphic transformation pass")
        if chimera_log:
            chimera_log.begin_pass('polymorphic_engine')

        for addr, func in binary.functions.items():
            if func.is_plt_stub:
                continue
            self._transform_function(func, chimera_log)

        binary.add_log('polymorphic_engine', 'transform',
                      f"Transformed {self._stats['successful']}/{self._stats['attempted']} instructions",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('polymorphic_engine', self._stats.copy())

        logger.info(f"  Polymorphic pass complete: {self._stats}")

    def _transform_function(self, func: ChimeraFunction,
                            chimera_log: Optional[ChimeraLogger] = None) -> None:
        """Apply transformations to a single function."""
        poly_count = 0

        for block in func.cfg.blocks.values():
            new_instructions = []

            for i, instr in enumerate(block.instructions):
                # Skip synthetic instructions (already transformed)
                if instr.is_synthetic:
                    new_instructions.append(instr)
                    continue

                # Skip control flow instructions (handled by CFF pass)
                if instr.semantic_tag == SemanticTag.CONTROL:
                    new_instructions.append(instr)
                    continue

                # Probabilistic skip based on intensity
                if secrets.randbelow(1000) / 1000.0 > self._intensity:
                    self._stats['skipped'] += 1
                    new_instructions.append(instr)
                    continue

                # Get dead registers at this point
                dead_regs = block.dead_registers_at(i)

                # Attempt transformation
                self._stats['attempted'] += 1
                transformed = self._try_transform(instr, dead_regs)

                if transformed:
                    # Validate each replacement instruction assembles correctly
                    valid = True
                    replacement_instrs = []
                    for asm_text in transformed:
                        encoded = self._asm.assemble(asm_text)
                        if encoded is None:
                            valid = False
                            break
                        new_instr = make_instruction(
                            mnemonic=asm_text.split()[0],
                            op_str=' '.join(asm_text.split()[1:]),
                            is_synthetic=True

                        )
                        new_instr.new_bytes = encoded
                        new_instr.transform_source = 'polymorphic_engine'
                        replacement_instrs.append(new_instr)

                    if valid:
                        new_instructions.extend(replacement_instrs)
                        self._stats['successful'] += 1
                        poly_count += 1

                        if chimera_log:
                            chimera_log.log_instruction_change(
                                instr.original_addr,
                                f"{instr.mnemonic} {instr.op_str}",
                                instr.original_bytes,
                                '; '.join(transformed),
                                b''.join(ri.new_bytes for ri in replacement_instrs),
                                rule='polymorphic_substitution'
                            )
                    else:
                        self._stats['failed'] += 1
                        new_instructions.append(instr)
                else:
                    self._stats['skipped'] += 1
                    new_instructions.append(instr)

            block.instructions = new_instructions

        if poly_count > 0:
            func.add_transform_entry('polymorphic_engine',
                                     f'Applied {poly_count} polymorphic substitutions')

    def _try_transform(self, instr: ChimeraInstruction,
                       dead_regs: Set[Register]) -> Optional[List[str]]:
        """
        Attempt to find and apply a transformation rule for this instruction.

        Returns:
            List of replacement assembly strings, or None if no rule applies.
        """
        mnemonic = instr.mnemonic.lower()

        # Get applicable rules for this mnemonic
        rules = self._rules.get(mnemonic, [])
        if not rules:
            return None

        # Shuffle rules randomly and try each
        rule_indices = list(range(len(rules)))
        secrets.SystemRandom().shuffle(rule_indices)

        for idx in rule_indices:
            rule_func = rules[idx]
            result = rule_func(instr, dead_regs)
            if result is not None:
                return result

        return None

    def _build_rule_table(self) -> dict:
        """
        Build the complete transformation rule table.
        Returns dict mapping mnemonic -> list of rule functions.
        """
        rules: dict[str, List[TransformRule]] = {}

        def add_rule(mnemonic: str, rule: TransformRule):
            rules.setdefault(mnemonic, []).append(rule)

        # ═══════════════════════════════════════════════════════════════
        # MOV rules
        # ═══════════════════════════════════════════════════════════════

        def mov_zero_to_xor(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, 0 -> XOR REG, REG"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"xor {reg}, {reg}"]
            return None

        def mov_zero_to_sub(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, 0 -> SUB REG, REG"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"sub {reg}, {reg}"]
            return None

        def mov_zero_to_and(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, 0 -> AND REG, 0"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"and {reg}, 0"]
            return None

        def mov_zero_to_imul(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, 0 -> IMUL REG, REG, 0"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"imul {reg}, {reg}, 0"]
            return None

        def mov_reg_to_lea(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG1, REG2 -> LEA REG1, [REG2]"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].size == 64 and
                    instr.operands[1].size == 64):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                return [f"lea {dst}, [{src}]"]
            return None

        def mov_reg_to_push_pop(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG1, REG2 -> PUSH REG2; POP REG1"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].size == 64 and
                    instr.operands[1].size == 64):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                return [f"push {src}", f"pop {dst}"]
            return None

        def mov_imm_decompose(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, IMM -> MOV REG, (IMM ^ MASK); XOR REG, MASK"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value is not None and
                    instr.operands[1].imm_value != 0):
                reg = instr.operands[0].reg.value
                imm = instr.operands[1].imm_value
                # Generate random mask
                mask = secrets.randbits(32) | 1  # Ensure non-zero
                masked = imm ^ mask
                return [f"mov {reg}, 0x{masked & 0xFFFFFFFF:x}",
                        f"xor {reg}, 0x{mask & 0xFFFFFFFF:x}"]
            return None

        add_rule('mov', mov_zero_to_xor)
        add_rule('mov', mov_zero_to_sub)
        add_rule('mov', mov_zero_to_and)
        add_rule('mov', mov_zero_to_imul)
        add_rule('mov', mov_reg_to_lea)
        add_rule('mov', mov_reg_to_push_pop)
        add_rule('mov', mov_imm_decompose)

        # ═══════════════════════════════════════════════════════════════
        # ADD rules
        # ═══════════════════════════════════════════════════════════════

        def add_one_to_inc(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """ADD REG, 1 -> INC REG"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 1):
                reg = instr.operands[0].reg.value
                return [f"inc {reg}"]
            return None

        def add_one_to_sub_neg(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """ADD REG, 1 -> SUB REG, -1"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 1):
                reg = instr.operands[0].reg.value
                return [f"sub {reg}, -1"]
            return None

        def add_to_lea(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """ADD REG, IMM -> LEA REG, [REG + IMM]"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[0].size == 64):
                reg = instr.operands[0].reg.value
                imm = instr.operands[1].imm_value
                if imm is not None and -2**31 <= imm < 2**31:
                    if imm >= 0:
                        return [f"lea {reg}, [{reg} + 0x{imm:x}]"]
                    else:
                        return [f"lea {reg}, [{reg} - 0x{abs(imm):x}]"]
            return None

        def add_reg_to_neg_sub(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """ADD REG1, REG2 -> decompose via NEG + SUB using scratch"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    len(dead) > 0):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                scratch = next(iter(dead)).value
                return [
                    f"mov {scratch}, {src}",
                    f"neg {scratch}",
                    f"sub {dst}, {scratch}",
                ]
            return None

        def add_reg_to_lea_sum(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """ADD REG1, REG2 -> LEA REG1, [REG1 + REG2]"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].size == 64):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                return [f"lea {dst}, [{dst} + {src}]"]
            return None

        add_rule('add', add_one_to_inc)
        add_rule('add', add_one_to_sub_neg)
        add_rule('add', add_to_lea)
        add_rule('add', add_reg_to_neg_sub)
        add_rule('add', add_reg_to_lea_sum)

        # ═══════════════════════════════════════════════════════════════
        # SUB rules
        # ═══════════════════════════════════════════════════════════════

        def sub_one_to_dec(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """SUB REG, 1 -> DEC REG"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 1):
                reg = instr.operands[0].reg.value
                return [f"dec {reg}"]
            return None

        def sub_to_add_neg(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """SUB REG, IMM -> ADD REG, -IMM"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value is not None):
                reg = instr.operands[0].reg.value
                imm = instr.operands[1].imm_value
                neg_imm = (-imm) & 0xFFFFFFFF
                return [f"add {reg}, 0x{neg_imm:x}"]
            return None

        def sub_reg_to_neg_add(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """SUB REG1, REG2 -> NEG REG2_copy; ADD REG1, REG2_copy (needs scratch)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    len(dead) > 0):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                scratch = next(iter(dead)).value
                return [
                    f"mov {scratch}, {src}",
                    f"neg {scratch}",
                    f"add {dst}, {scratch}",
                ]
            return None

        add_rule('sub', sub_one_to_dec)
        add_rule('sub', sub_to_add_neg)
        add_rule('sub', sub_reg_to_neg_add)

        # ═══════════════════════════════════════════════════════════════
        # XOR rules
        # ═══════════════════════════════════════════════════════════════

        def xor_self_to_sub(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """XOR REG, REG -> SUB REG, REG (zeroing)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg == instr.operands[1].reg):
                reg = instr.operands[0].reg.value
                return [f"sub {reg}, {reg}"]
            return None

        def xor_self_to_mov_zero(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """XOR REG, REG -> MOV REG, 0"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg == instr.operands[1].reg):
                reg = instr.operands[0].reg.value
                return [f"mov {reg}, 0"]
            return None

        def xor_reg_to_bitwise(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """XOR A, B -> (A AND NOT B) OR (NOT A AND B) using scratch registers"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg != instr.operands[1].reg and
                    len(dead) >= 2):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                dead_list = list(dead)
                t1 = dead_list[0].value
                t2 = dead_list[1].value
                return [
                    f"mov {t1}, {dst}",    # t1 = A
                    f"not {t1}",           # t1 = NOT A
                    f"and {t1}, {src}",    # t1 = NOT A AND B
                    f"mov {t2}, {src}",    # t2 = B
                    f"not {t2}",           # t2 = NOT B
                    f"and {dst}, {t2}",    # dst = A AND NOT B
                    f"or {dst}, {t1}",     # dst = (A AND NOT B) OR (NOT A AND B)
                ]
            return None

        add_rule('xor', xor_self_to_sub)
        add_rule('xor', xor_self_to_mov_zero)
        add_rule('xor', xor_reg_to_bitwise)

        # ═══════════════════════════════════════════════════════════════
        # TEST / CMP rules
        # ═══════════════════════════════════════════════════════════════

        def test_to_and(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """TEST REG, REG -> AND with scratch (preserve original value)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg == instr.operands[1].reg and
                    len(dead) > 0):
                reg = instr.operands[0].reg.value
                scratch = next(iter(dead)).value
                return [
                    f"mov {scratch}, {reg}",
                    f"and {scratch}, {reg}",
                ]
            return None

        def test_to_or(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """TEST REG, REG -> OR REG, REG (sets same flags)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg == instr.operands[1].reg):
                reg = instr.operands[0].reg.value
                return [f"or {reg}, {reg}"]
            return None

        def test_to_cmp_zero(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """TEST REG, REG -> CMP REG, 0"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].reg == instr.operands[1].reg):
                reg = instr.operands[0].reg.value
                return [f"cmp {reg}, 0"]
            return None

        add_rule('test', test_to_and)
        add_rule('test', test_to_or)
        add_rule('test', test_to_cmp_zero)

        # ═══════════════════════════════════════════════════════════════
        # INC / DEC rules
        # ═══════════════════════════════════════════════════════════════

        def inc_to_add(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """INC REG -> ADD REG, 1"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"add {reg}, 1"]
            return None

        def inc_to_sub_neg(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """INC REG -> SUB REG, -1"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"sub {reg}, -1"]
            return None

        def inc_to_lea(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """INC REG -> LEA REG, [REG + 1]"""
            if (len(instr.operands) == 1 and
                    instr.operands[0].is_register() and
                    instr.operands[0].size == 64):
                reg = instr.operands[0].reg.value
                return [f"lea {reg}, [{reg} + 1]"]
            return None

        def dec_to_sub(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """DEC REG -> SUB REG, 1"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"sub {reg}, 1"]
            return None

        def dec_to_add_neg(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """DEC REG -> ADD REG, -1"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"add {reg}, -1"]
            return None

        def dec_to_lea(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """DEC REG -> LEA REG, [REG - 1]"""
            if (len(instr.operands) == 1 and
                    instr.operands[0].is_register() and
                    instr.operands[0].size == 64):
                reg = instr.operands[0].reg.value
                return [f"lea {reg}, [{reg} - 1]"]
            return None

        add_rule('inc', inc_to_add)
        add_rule('inc', inc_to_sub_neg)
        add_rule('inc', inc_to_lea)
        add_rule('dec', dec_to_sub)
        add_rule('dec', dec_to_add_neg)
        add_rule('dec', dec_to_lea)

        # ═══════════════════════════════════════════════════════════════
        # NOP rules
        # ═══════════════════════════════════════════════════════════════

        def nop_to_lea_rsi(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOP -> LEA RSI, [RSI]"""
            return [f"lea rsi, [rsi]"]

        def nop_to_xchg_rax(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOP -> XCHG RAX, RAX"""
            return [f"xchg rax, rax"]

        def nop_to_mov_self(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOP -> MOV REG, REG (using dead register)"""
            if dead:
                reg = next(iter(dead)).value
                return [f"mov {reg}, {reg}"]
            return [f"mov rax, rax"]

        add_rule('nop', nop_to_lea_rsi)
        add_rule('nop', nop_to_xchg_rax)
        add_rule('nop', nop_to_mov_self)

        # ═══════════════════════════════════════════════════════════════
        # PUSH / POP rules
        # ═══════════════════════════════════════════════════════════════

        def push_to_sub_mov(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """PUSH REG -> SUB RSP, 8; MOV [RSP], REG"""
            if (len(instr.operands) == 1 and
                    instr.operands[0].is_register() and
                    instr.operands[0].size == 64):
                reg = instr.operands[0].reg.value
                return [f"sub rsp, 8", f"mov qword ptr [rsp], {reg}"]
            return None

        def pop_to_mov_add(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """POP REG -> MOV REG, [RSP]; ADD RSP, 8"""
            if (len(instr.operands) == 1 and
                    instr.operands[0].is_register() and
                    instr.operands[0].size == 64):
                reg = instr.operands[0].reg.value
                return [f"mov {reg}, qword ptr [rsp]", f"add rsp, 8"]
            return None

        add_rule('push', push_to_sub_mov)
        add_rule('pop', pop_to_mov_add)

        # ═══════════════════════════════════════════════════════════════
        # NOT rules
        # ═══════════════════════════════════════════════════════════════

        def not_to_xor_neg(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOT REG -> XOR REG, -1 (which is 0xFFFFFFFFFFFFFFFF for 64-bit)"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"xor {reg}, -1"]
            return None

        def not_to_neg_sub(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOT REG -> NEG REG; SUB REG, 1 (since NOT x = -x - 1)"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"neg {reg}", f"sub {reg}, 1"]
            return None

        add_rule('not', not_to_xor_neg)
        add_rule('not', not_to_neg_sub)

        # ═══════════════════════════════════════════════════════════════
        # NEG rules
        # ═══════════════════════════════════════════════════════════════

        def neg_to_not_inc(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NEG REG -> NOT REG; INC REG (since -x = ~x + 1)"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"not {reg}", f"inc {reg}"]
            return None

        def neg_to_imul(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NEG REG -> IMUL REG, REG, -1"""
            if len(instr.operands) == 1 and instr.operands[0].is_register():
                reg = instr.operands[0].reg.value
                return [f"imul {reg}, {reg}, -1"]
            return None

        add_rule('neg', neg_to_not_inc)
        add_rule('neg', neg_to_imul)

        # ═══════════════════════════════════════════════════════════════
        # MUL by constant decomposition
        # ═══════════════════════════════════════════════════════════════

        def imul_const_to_shift_add(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """IMUL REG, REG, const -> shift+add decomposition for small constants"""
            if (len(instr.operands) == 3 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[2].is_immediate() and
                    instr.operands[0].reg == instr.operands[1].reg and
                    len(dead) > 0):
                reg = instr.operands[0].reg.value
                const = instr.operands[2].imm_value
                scratch = next(iter(dead)).value

                # Decompose common multiplications
                if const == 2:
                    return [f"shl {reg}, 1"]
                elif const == 3:
                    return [f"mov {scratch}, {reg}", f"shl {reg}, 1", f"add {reg}, {scratch}"]
                elif const == 4:
                    return [f"shl {reg}, 2"]
                elif const == 5:
                    return [f"mov {scratch}, {reg}", f"shl {reg}, 2", f"add {reg}, {scratch}"]
                elif const == 7:
                    return [f"mov {scratch}, {reg}", f"shl {reg}, 3", f"sub {reg}, {scratch}"]
                elif const == 8:
                    return [f"shl {reg}, 3"]
                elif const == 9:
                    return [f"mov {scratch}, {reg}", f"shl {reg}, 3", f"add {reg}, {scratch}"]
                elif const == 10:
                    return [f"mov {scratch}, {reg}", f"shl {reg}, 3",
                            f"add {reg}, {scratch}", f"add {reg}, {scratch}"]
            return None

        add_rule('imul', imul_const_to_shift_add)

        # ═══════════════════════════════════════════════════════════════
        # AND / OR rules
        # ═══════════════════════════════════════════════════════════════

        def and_ff_to_nop(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """AND REG, -1 -> effectively NOP (reg & 0xFFFF... = reg)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == -1):
                # Replace with a semantic NOP that preserves flags behavior
                reg = instr.operands[0].reg.value
                return [f"or {reg}, 0"]  # Sets same flags
            return None

        def or_zero_to_test(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """OR REG, 0 -> TEST REG, REG (sets same flags, preserves value)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"test {reg}, {reg}"]
            return None

        add_rule('and', and_ff_to_nop)
        add_rule('or', or_zero_to_test)

        return rules

    def get_stats(self) -> dict:
        """Get transformation statistics."""
        return self._stats.copy()
