"""
Chimera Pass - Opaque Predicate Injection
Inserts conditional branches that always resolve to the same path
at runtime but appear indeterminate to static analysis.
"""

from __future__ import annotations
import logging
import secrets
from typing import List, Optional, Set

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock, TerminatorType
from ir.instruction import (
    ChimeraInstruction, make_instruction, Register,
    SemanticTag, SCRATCH_REGISTERS_64
)
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.opaque_pred')


class OpaquePredicateInjector:
    """
    Injects opaque predicates—conditional branches that always take
    the same path but cannot be statically resolved.

    Predicate types:
    - Algebraic invariants (e.g., x*(x+1) is always even)
    - Number theoretic (e.g., 7y²-1 ≠ x² has no integer solutions)
    - Environmental (e.g., pid > 0 is always true)

    The false path leads to a bogus block with plausible but
    non-functional code followed by UD2 or an infinite loop.
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None,
                 density: float = 0.3):
        """
        Args:
            density: Probability [0.0, 1.0] of inserting a predicate
                    at each eligible point.
        """
        self._asm = assembler or KeystoneAssembler()
        self._density = max(0.0, min(1.0, density))
        self._stats = {'predicates_inserted': 0, 'bogus_blocks_created': 0}
        self._predicate_generators = [
            self._gen_even_product,
            self._gen_square_nonneg,
            self._gen_or_geq,
            self._gen_consecutive_mod,
            self._gen_pid_positive,
        ]

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """Apply opaque predicates to all functions."""
        logger.info("Starting opaque predicate injection pass")
        if chimera_log:
            chimera_log.begin_pass('opaque_predicates')

        for addr, func in binary.functions.items():
            if func.is_plt_stub:
                continue
            self._inject_predicates(func)

        binary.add_log('opaque_predicates', 'transform',
                      f"Inserted {self._stats['predicates_inserted']} opaque predicates",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('opaque_predicates', self._stats.copy())

        logger.info(f"  Opaque predicate pass complete: {self._stats}")

    def _inject_predicates(self, func: ChimeraFunction) -> None:
        """Inject opaque predicates into a function's basic blocks."""
        blocks_to_process = list(func.cfg.blocks.values())

        for block in blocks_to_process:
            # Skip tiny blocks and blocks with special roles
            if len(block.instructions) < 3:
                continue
            if 'entry' in block.flags or 'dispatcher' in block.flags:
                continue
            if block.terminator == TerminatorType.RET:
                continue

            # Probabilistic injection
            if secrets.randbelow(1000) / 1000.0 > self._density:
                continue

            # Choose injection point (between 30-70% through the block)
            min_idx = max(1, len(block.instructions) // 3)
            max_idx = min(len(block.instructions) - 1, 2 * len(block.instructions) // 3)
            if min_idx >= max_idx:
                continue
            inject_at = secrets.randbelow(max_idx - min_idx) + min_idx

            # Get a register to use for the predicate computation
            dead_regs = block.dead_registers_at(inject_at)
            if not dead_regs:
                continue

            scratch = list(dead_regs)[0]

            # Choose a predicate generator randomly
            gen = secrets.choice(self._predicate_generators)
            pred_instrs, bogus_instrs = gen(scratch, block, inject_at)

            if not pred_instrs:
                continue

            # Assemble predicate instructions
            assembled_pred = []
            valid = True
            for asm_text in pred_instrs:
                encoded = self._asm.assemble(asm_text)
                if encoded is None:
                    valid = False
                    break
                instr = make_instruction(asm_text.split()[0], ' '.join(asm_text.split()[1:]))
                instr.new_bytes = encoded
                instr.transform_source = 'opaque_predicate'
                instr.is_synthetic = True
                assembled_pred.append(instr)

            if not valid:
                continue

            # Create bogus block
            bogus_block = self._create_bogus_block(bogus_instrs)
            func.cfg.add_block(bogus_block)

            # Insert predicate instructions at the injection point
            block.instructions[inject_at:inject_at] = assembled_pred

            self._stats['predicates_inserted'] += 1
            self._stats['bogus_blocks_created'] += 1

        if self._stats['predicates_inserted'] > 0:
            func.add_transform_entry('opaque_predicates',
                                     f"Inserted {self._stats['predicates_inserted']} predicates")

    # ═══════════════════════════════════════════════════════════════
    # Predicate Generators
    # Each returns (predicate_asm_lines, bogus_asm_lines)
    # The predicate's JCC always goes to the TRUE (real) path.
    # The bogus path is the FALL-THROUGH of a "JNcc" or vice versa.
    # ═══════════════════════════════════════════════════════════════

    def _gen_even_product(self, scratch: Register, block: BasicBlock,
                          idx: int) -> tuple:
        """
        x * (x + 1) is always even.
        Predicate: compute x*(x+1), test LSB, JZ (always taken).
        """
        reg = scratch.value
        random_seed = secrets.randbits(16) | 1  # Nonzero initial value

        pred_asm = [
            f"mov {reg}, {random_seed}",      # x = random value
            f"lea {reg}, [{reg} + 1]",         # x = x + 1 (was wrong, we need x * (x+1))
        ]

        # Need a second scratch for the multiplication
        # Simplified: use IMUL
        pred_asm = [
            f"push {reg}",                        # Save scratch
            f"mov {reg}, {random_seed}",           # x = seed
            f"imul {reg}, {reg}, {random_seed + 1}",  # x * (x+1) for that specific value
            f"test {reg}, 1",                      # Test LSB
            f"pop {reg}",                          # Restore scratch
            f"jz 0",                               # Always taken (product is even)
            # Fall through = bogus path
        ]

        bogus_asm = self._standard_bogus_asm(scratch)
        return pred_asm, bogus_asm

    def _gen_square_nonneg(self, scratch: Register, block: BasicBlock,
                            idx: int) -> tuple:
        """
        x² >= 0 for any integer (in unsigned arithmetic, always true).
        """
        reg = scratch.value
        seed = secrets.randbits(8) + 1

        pred_asm = [
            f"push {reg}",
            f"mov {reg}, {seed}",
            f"imul {reg}, {reg}",          # x²
            f"test {reg}, {reg}",           # Check if >= 0 (SF=0 for positive)
            f"pop {reg}",
            f"jns 0",                       # Always taken (x² is always non-negative)
        ]

        bogus_asm = self._standard_bogus_asm(scratch)
        return pred_asm, bogus_asm

    def _gen_or_geq(self, scratch: Register, block: BasicBlock,
                     idx: int) -> tuple:
        """
        (x | (x-1)) >= (x-1) is always true.
        Uses OR to set trailing zeros, which always increases or maintains value.
        """
        reg = scratch.value
        seed = secrets.randbits(16) + 2

        pred_asm = [
            f"push {reg}",
            f"push r15",                    # Use r15 as second scratch
            f"mov {reg}, {seed}",           # x = seed
            f"mov r15d, {reg}",              # copy x
            f"dec r15d",                     # x - 1
            f"or {reg}, r15d",               # x | (x-1)
            f"cmp {reg}, r15d",              # Compare with (x-1)
            f"pop r15",
            f"pop {reg}",
            f"jge 0",                        # Always taken
        ]

        bogus_asm = self._standard_bogus_asm(scratch)
        return pred_asm, bogus_asm

    def _gen_consecutive_mod(self, scratch: Register, block: BasicBlock,
                              idx: int) -> tuple:
        """
        (x² + x) % 2 == 0 is always true (algebraic: x(x+1) is even).
        Simplified computation using AND 1.
        """
        reg = scratch.value
        seed = secrets.randbits(12) + 1

        pred_asm = [
            f"push {reg}",
            f"mov {reg}, {seed}",
            f"imul {reg}, {reg}, {seed + 1}",  # x * (x+1) for concrete x
            f"and {reg}, 1",                     # mod 2
            f"pop {reg}",
            f"jz 0",                             # Always taken (result is 0)
        ]

        bogus_asm = self._standard_bogus_asm(scratch)
        return pred_asm, bogus_asm

    def _gen_pid_positive(self, scratch: Register, block: BasicBlock,
                           idx: int) -> tuple:
        """
        getpid() always returns > 0 on Linux.
        Environmental predicate - harder for static analysis.
        """
        reg = scratch.value

        pred_asm = [
            f"push rax",
            f"push rdi",
            f"push rsi",
            f"push rdx",
            f"mov eax, 39",                # sys_getpid
            f"syscall",                     # rax = pid (always > 0)
            f"test eax, eax",
            f"pop rdx",
            f"pop rsi",
            f"pop rdi",
            f"pop rax",
            f"jnz 0",                      # Always taken (pid > 0)
        ]

        bogus_asm = self._standard_bogus_asm(scratch)
        return pred_asm, bogus_asm

    def _standard_bogus_asm(self, scratch: Register) -> List[str]:
        """
        Generate plausible-looking but non-functional bogus code
        for the never-taken path.
        """
        reg = scratch.value
        bogus_patterns = [
            # Pattern A: Fake computation sequence
            [
                f"mov {reg}, 0x{secrets.randbits(32):08x}",
                f"xor {reg}, 0x{secrets.randbits(32):08x}",
                f"shr {reg}, {secrets.randbelow(16) + 1}",
                f"add {reg}, 0x{secrets.randbits(16):04x}",
                "ud2",
            ],
            # Pattern B: Fake memory operation
            [
                f"mov {reg}, 0x{secrets.randbits(32):08x}",
                f"rol {reg}, {secrets.randbelow(16) + 1}",
                f"not {reg}",
                f"and {reg}, 0x{secrets.randbits(32):08x}",
                f"nop",
                "ud2",
            ],
            # Pattern C: Fake loop
            [
                f"xor {reg}, {reg}",
                f"inc {reg}",
                f"cmp {reg}, {secrets.randbelow(100) + 10}",
                "ud2",
            ],
        ]

        return secrets.choice(bogus_patterns)

    def _create_bogus_block(self, bogus_asm: List[str]) -> BasicBlock:
        """Create a bogus basic block from assembly lines."""
        block = BasicBlock()
        block.flags.add('bogus')
        block.terminator = TerminatorType.HALT

        for asm_text in bogus_asm:
            encoded = self._asm.assemble(asm_text)
            instr = make_instruction(asm_text.split()[0], ' '.join(asm_text.split()[1:]))
            instr.new_bytes = encoded if encoded else b'\x90'
            instr.transform_source = 'opaque_predicate'
            instr.is_synthetic = True
            block.instructions.append(instr)

        return block

    def get_stats(self) -> dict:
        return self._stats.copy()
