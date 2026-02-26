"""
Chimera Pass - Polymorphic Transformation Engine
Generative rule-based instruction substitution with liveness-aware
register allocation.

This engine is the heart of Chimera's obfuscation capabilities. It iterates
over every instruction in the binary and attempts to replace it with a
functionally equivalent but syntactically different sequence of instructions.

Key Features:
- Rule-Based Generation: Extensible library of transformation patterns.
- Liveness Awareness: Safely uses dead registers as scratch space.
- Recursive Expansion: Can chain multiple transformations (future).
- Cryptographic Randomness: Ensures unique output for every build.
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


# Transformation Rule Signature
# Input: (Instruction to transform, Set of registers that are dead/safe to clobber)
# Output: List of assembly strings representing the new sequence, or None if rule N/A
TransformRule = Callable[[ChimeraInstruction, Set[Register]], Optional[List[str]]]


class PolymorphicEngine:
    """
    Generative polymorphic transformation engine.

    The engine maintains a table of transformation rules indexed by mnemonic.
    For each candidate instruction, it:
    1. Checks if any rule applies.
    2. Selects a rule randomly (weighted by complexity/cost in future).
    3. Validates the generated assembly using Keystone.
    4. Replaces the original instruction with the new sequence.
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None,
                 intensity: float = 0.7):
        """
        Initialize the engine.

        Args:
            assembler: Backend assembler for verifying generated code.
            intensity: Probability [0.0, 1.0] of transforming an instruction.
                      Higher values mean more aggressive (and larger/slower) code.
        """
        self._asm = assembler or KeystoneAssembler()
        self._intensity = max(0.0, min(1.0, intensity))
        self._rules = self._build_rule_table()
        self._stats = {'attempted': 0, 'successful': 0, 'failed': 0, 'skipped': 0}

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """
        Apply polymorphic transformations to the entire binary.
        """
        logger.info(f"Starting polymorphic transformation pass (intensity={self._intensity})")
        if chimera_log:
            chimera_log.begin_pass('polymorphic_engine')

        for addr, func in binary.functions.items():
            # Skip PLT stubs (too small/sensitive)
            if func.is_plt_stub:
                continue

            # Skip synthetic functions (already obfuscated by generation)
            # Actually, we might want to obfuscate our own loader code!
            # But let's stick to recovered code for safety first.
            self._transform_function(func, chimera_log)

        binary.add_log('polymorphic_engine', 'transform',
                      f"Transformed {self._stats['successful']}/{self._stats['attempted']} instructions",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('polymorphic_engine', self._stats.copy())

        logger.info(f"  Polymorphic pass complete: {self._stats}")

    def _transform_function(self, func: ChimeraFunction,
                            chimera_log: Optional[ChimeraLogger] = None) -> None:
        """
        Apply transformations to a single function.
        Iterates over basic blocks and instructions.
        """
        poly_count = 0

        for block in func.cfg.blocks.values():
            new_instructions = []

            for i, instr in enumerate(block.instructions):
                # 1. Skip already-transformed code
                if instr.is_synthetic:
                    new_instructions.append(instr)
                    continue

                # 2. Skip sensitive control flow (JMP/CALL/RET)
                # We let the Control Flow Flattener handle these structure changes.
                if instr.semantic_tag == SemanticTag.CONTROL:
                    new_instructions.append(instr)
                    continue

                # 3. Probabilistic Skip
                # Don't transform everything; we want entropy, not bloat.
                if secrets.randbelow(1000) / 1000.0 > self._intensity:
                    self._stats['skipped'] += 1
                    new_instructions.append(instr)
                    continue

                # 4. Liveness Analysis Query
                # Identify registers that are dead at this exact point.
                # These can be used as scratch space for complex expansions.
                dead_regs = block.dead_registers_at(i)

                # 5. Attempt Transformation
                self._stats['attempted'] += 1
                transformed_asm = self._try_transform(instr, dead_regs)

                if transformed_asm:
                    # Validate: Ensure the new sequence assembles to valid machine code
                    valid = True
                    replacement_instrs = []

                    for asm_text in transformed_asm:
                        encoded = self._asm.assemble(asm_text)
                        if encoded is None:
                            logger.warning(f"  Invalid assembly generated: {asm_text}")
                            valid = False
                            break

                        # Create synthetic instruction IR object
                        parts = asm_text.split(maxsplit=1)
                        mnemonic = parts[0]
                        op_str = parts[1] if len(parts) > 1 else ''

                        new_instr = make_instruction(
                            mnemonic=mnemonic,
                            op_str=op_str,
                            is_synthetic=True
                        )
                        new_instr.new_bytes = encoded
                        new_instr.transform_source = 'polymorphic_engine'
                        replacement_instrs.append(new_instr)

                    if valid:
                        # Commit Change
                        new_instructions.extend(replacement_instrs)
                        self._stats['successful'] += 1
                        poly_count += 1

                        # Log Detail
                        if chimera_log:
                            chimera_log.log_instruction_change(
                                instr.original_addr,
                                f"{instr.mnemonic} {instr.op_str}",
                                instr.original_bytes,
                                '; '.join(transformed_asm),
                                b''.join(ri.new_bytes for ri in replacement_instrs),
                                rule='polymorphic_substitution'
                            )
                    else:
                        # Rollback on invalid assembly
                        self._stats['failed'] += 1
                        new_instructions.append(instr)
                else:
                    # No applicable rule found
                    self._stats['skipped'] += 1
                    new_instructions.append(instr)

            # Update block content
            block.instructions = new_instructions

        if poly_count > 0:
            func.add_transform_entry('polymorphic_engine',
                                     f'Applied {poly_count} polymorphic substitutions')

    def _try_transform(self, instr: ChimeraInstruction,
                       dead_regs: Set[Register]) -> Optional[List[str]]:
        """
        Attempt to find and apply a transformation rule.
        Returns the list of new assembly instructions (strings) or None.
        """
        mnemonic = instr.mnemonic.lower()

        # Lookup rules for this mnemonic
        rules = self._rules.get(mnemonic, [])
        if not rules:
            return None

        # Shuffle rules to ensure non-deterministic output
        # Use cryptographically secure RNG
        rule_indices = list(range(len(rules)))
        secrets.SystemRandom().shuffle(rule_indices)

        for idx in rule_indices:
            rule_func = rules[idx]
            result = rule_func(instr, dead_regs)
            if result is not None:
                # Rule applied successfully
                return result

        return None

    def _build_rule_table(self) -> dict:
        """
        Construct the table of transformation rules.
        Maps mnemonics (e.g., 'mov', 'add') to list of rule functions.
        """
        rules: dict[str, List[TransformRule]] = {}

        def add_rule(mnemonic: str, rule: TransformRule):
            rules.setdefault(mnemonic, []).append(rule)

        # ═══════════════════════════════════════════════════════════════
        # MOV (Data Movement) Rules
        # ═══════════════════════════════════════════════════════════════

        def mov_zero_to_xor(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG, 0 -> XOR REG, REG (Standard idiom, but useful base case)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_immediate() and
                    instr.operands[1].imm_value == 0):
                reg = instr.operands[0].reg.value
                return [f"xor {reg}, {reg}"]
            return None

        def mov_reg_to_lea(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """MOV REG1, REG2 -> LEA REG1, [REG2] (Uses Address Generation Unit)"""
            if (len(instr.operands) == 2 and
                    instr.operands[0].is_register() and
                    instr.operands[1].is_register() and
                    instr.operands[0].size == 64 and
                    instr.operands[1].size == 64):
                dst = instr.operands[0].reg.value
                src = instr.operands[1].reg.value
                return [f"lea {dst}, [{src}]"]
            return None

        def mov_imm_decompose(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """
            MOV REG, IMM -> MOV REG, (IMM ^ MASK); XOR REG, MASK
            Splits a constant load into two operations using a random mask.
            Resistant to static signature matching on constants.
            """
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
        add_rule('mov', mov_reg_to_lea)
        add_rule('mov', mov_imm_decompose)

        # ═══════════════════════════════════════════════════════════════
        # ARITHMETIC Rules (ADD/SUB)
        # ═══════════════════════════════════════════════════════════════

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
            """
            ADD REG1, REG2 -> MOV T, REG2; NEG T; SUB REG1, T
            Requires a scratch register (T) that is dead.
            """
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

        add_rule('add', add_to_lea)
        add_rule('add', add_reg_to_neg_sub)

        # ═══════════════════════════════════════════════════════════════
        # LOGIC Rules (XOR/AND/OR)
        # ═══════════════════════════════════════════════════════════════

        def xor_reg_to_bitwise(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """
            XOR A, B -> (A & ~B) | (~A & B)
            Expands simple XOR into complex logic gates. Requires 2 scratch registers.
            """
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
                    f"not {t1}",           # t1 = ~A
                    f"and {t1}, {src}",    # t1 = ~A & B
                    f"mov {t2}, {src}",    # t2 = B
                    f"not {t2}",           # t2 = ~B
                    f"and {dst}, {t2}",    # dst = A & ~B
                    f"or {dst}, {t1}",     # dst = (A & ~B) | (~A & B)
                ]
            return None

        add_rule('xor', xor_reg_to_bitwise)

        # ═══════════════════════════════════════════════════════════════
        # NOP Rules (Junk Insertion)
        # ═══════════════════════════════════════════════════════════════

        def nop_to_lea_rsi(instr: ChimeraInstruction, dead: Set[Register]) -> Optional[List[str]]:
            """NOP -> LEA RSI, [RSI] (Semantic NOP, different opcode)"""
            return [f"lea rsi, [rsi]"]

        add_rule('nop', nop_to_lea_rsi)

        return rules

    def get_stats(self) -> dict:
        """Get transformation statistics."""
        return self._stats.copy()
