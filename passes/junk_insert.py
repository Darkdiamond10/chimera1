"""
Chimera Pass - Junk Code Insertion
Inserts semantically dead instructions to increase binary entropy,
disrupt pattern matching, and inflate analysis cost.
"""

from __future__ import annotations
import logging
import secrets
from typing import List, Optional, Set

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock
from ir.instruction import (
    ChimeraInstruction, make_instruction, Register, SemanticTag
)
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.junk_insert')


class JunkInserter:
    """
    Inserts semantically dead (junk) instructions at random points
    within basic blocks. Junk instructions are carefully crafted to:

    1. Only write to dead registers (no semantic corruption)
    2. Look plausible (not obvious NOPs)
    3. Vary widely in length and pattern
    4. Include balanced stack operations (push/pop pairs)
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None,
                 ratio: float = 0.2):
        """
        Args:
            ratio: Target ratio of junk instructions to real instructions.
                   0.2 means ~20% of final instructions will be junk.
        """
        self._asm = assembler or KeystoneAssembler()
        self._ratio = max(0.0, min(0.5, ratio))
        self._stats = {'junk_inserted': 0, 'total_junk_bytes': 0}

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """Insert junk instructions into all functions."""
        logger.info("Starting junk code insertion pass")
        if chimera_log:
            chimera_log.begin_pass('junk_insertion')

        for addr, func in binary.functions.items():
            if func.is_plt_stub:
                continue
            self._insert_junk(func)

        binary.add_log('junk_insertion', 'transform',
                      f"Inserted {self._stats['junk_inserted']} junk instructions "
                      f"({self._stats['total_junk_bytes']} bytes)",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('junk_insertion', self._stats.copy())

        logger.info(f"  Junk insertion complete: {self._stats}")

    def _insert_junk(self, func: ChimeraFunction) -> None:
        """Insert junk into a function's basic blocks."""
        for block in list(func.cfg.blocks.values()):
            if 'bogus' in block.flags or 'dispatcher' in block.flags:
                continue
            if len(block.instructions) < 2:
                continue

            # Calculate how many junk instructions to add
            target_count = max(1, int(len(block.instructions) * self._ratio))

            new_instructions = []
            inserted = 0

            for i, instr in enumerate(block.instructions):
                new_instructions.append(instr)

                # Don't insert junk after the last instruction (terminator)
                if i >= len(block.instructions) - 1:
                    continue

                # Probabilistic insertion
                if inserted >= target_count:
                    continue
                if secrets.randbelow(100) > int(self._ratio * 100 * 2):
                    continue

                # Get dead registers at this point
                dead_regs = block.dead_registers_at(i)
                if not dead_regs:
                    continue

                # Generate junk sequence
                junk = self._generate_junk(dead_regs)
                if junk:
                    for asm_text in junk:
                        encoded = self._asm.assemble(asm_text)
                        if encoded:
                            j_instr = make_instruction(
                                asm_text.split()[0],
                                ' '.join(asm_text.split()[1:])
                            )
                            j_instr.new_bytes = encoded
                            j_instr.transform_source = 'junk_insertion'
                            j_instr.is_synthetic = True
                            new_instructions.append(j_instr)
                            self._stats['junk_inserted'] += 1
                            self._stats['total_junk_bytes'] += len(encoded)
                            inserted += 1

            block.instructions = new_instructions

    def _generate_junk(self, dead_regs: Set[Register]) -> Optional[List[str]]:
        """
        Generate a junk instruction sequence using dead registers.
        Randomly selects from multiple junk patterns.
        """
        if not dead_regs:
            return None

        dead_list = list(dead_regs)
        reg = secrets.choice(dead_list)
        reg_name = reg.value

        # Pool of junk patterns (all write only to dead registers)
        patterns = [
            # Single instruction junk
            lambda: [f"mov {reg_name}, 0x{secrets.randbits(32):08x}"],
            lambda: [f"xor {reg_name}, 0x{secrets.randbits(16):04x}"],
            lambda: [f"add {reg_name}, {secrets.randbits(8)}"],
            lambda: [f"sub {reg_name}, {secrets.randbits(8)}"],
            lambda: [f"lea {reg_name}, [{reg_name} + 0x{secrets.randbits(12):x}]"],
            lambda: [f"not {reg_name}"],
            lambda: [f"neg {reg_name}"],
            lambda: [f"bswap {reg_name}"],
            lambda: [f"rol {reg_name}, {secrets.randbelow(15) + 1}"],
            lambda: [f"ror {reg_name}, {secrets.randbelow(15) + 1}"],

            # Multi-instruction junk (looks like real computation)
            lambda: [
                f"mov {reg_name}, 0x{secrets.randbits(32):08x}",
                f"xor {reg_name}, 0x{secrets.randbits(32):08x}",
            ],
            lambda: [
                f"mov {reg_name}, 0x{secrets.randbits(32):08x}",
                f"shr {reg_name}, {secrets.randbelow(16) + 1}",
                f"and {reg_name}, 0x{secrets.randbits(16):04x}",
            ],
            lambda: [
                f"mov {reg_name}, 0x{secrets.randbits(32):08x}",
                f"imul {reg_name}, {reg_name}, {secrets.randbits(8) + 1}",
                f"ror {reg_name}, {secrets.randbelow(12) + 1}",
            ],

            # Balanced stack operations (PUSH/POP pair)
            lambda: [
                f"push {reg_name}",
                f"pop {reg_name}",
            ],

            # Multi-byte NOP equivalents
            lambda: [f"lea {reg_name}, [{reg_name}]"],
            lambda: [f"xchg {reg_name}, {reg_name}"],
        ]

        # Two-register junk (if multiple dead registers available)
        if len(dead_list) >= 2:
            reg2 = secrets.choice([r for r in dead_list if r != reg])
            reg2_name = reg2.value
            patterns.extend([
                lambda: [
                    f"mov {reg_name}, {reg2_name}",
                    f"xor {reg_name}, {reg2_name}",
                ],
                lambda: [
                    f"mov {reg_name}, {reg2_name}",
                    f"add {reg_name}, {reg2_name}",
                    f"shr {reg_name}, 1",
                ],
                lambda: [
                    f"xchg {reg_name}, {reg2_name}",
                    f"xchg {reg_name}, {reg2_name}",  # Swap back to original
                ],
            ])

        # Select and execute a random pattern
        pattern = secrets.choice(patterns)
        return pattern()

    def get_stats(self) -> dict:
        return self._stats.copy()
