"""
Chimera Pass - Control Flow Flattening
Transforms a function's natural control flow into a state-machine
dispatcher, making the CFG indecipherable to static analysis.
"""

from __future__ import annotations
import logging
import secrets
from typing import List, Dict, Optional, Set

from ir.binary import ChimeraBinary
from ir.function import (
    ChimeraFunction, BasicBlock, ControlFlowGraph,
    TerminatorType, EdgeType
)
from ir.instruction import (
    ChimeraInstruction, make_instruction, make_reg_operand,
    make_imm_operand, make_mem_operand, Register, SemanticTag
)
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.cff')


class ControlFlowFlattener:
    """
    Control Flow Flattening (CFF) transformation pass.

    Converts the natural CFG of a function into a large dispatcher
    loop with a state variable. Each original basic block becomes
    a case in the dispatcher, and transitions between blocks are
    encoded as state variable updates.

    Applied only to functions marked is_critical=True.
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None):
        self._asm = assembler or KeystoneAssembler()
        self._stats = {'functions_flattened': 0, 'blocks_processed': 0}

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """Apply CFF to all critical functions."""
        logger.info("Starting control flow flattening pass")
        if chimera_log:
            chimera_log.begin_pass('cff')

        critical_funcs = binary.get_critical_functions()
        if not critical_funcs:
            logger.info("  No critical functions marked for CFF")
            if chimera_log:
                chimera_log.end_pass('cff', self._stats)
            return

        for func in critical_funcs:
            if func.is_plt_stub or len(func.cfg.blocks) < 3:
                continue  # Too small to flatten meaningfully
            self._flatten_function(func)
            self._stats['functions_flattened'] += 1

        binary.add_log('cff', 'transform',
                      f"Flattened {self._stats['functions_flattened']} functions",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('cff', self._stats.copy())

        logger.info(f"  CFF pass complete: {self._stats}")

    def _flatten_function(self, func: ChimeraFunction) -> None:
        """
        Apply CFF to a single function.

        Algorithm:
        1. Assign random state values to each block
        2. Create dispatcher block with state variable check
        3. Rewrite each block's terminator to update state and jump to dispatcher
        4. Rebuild the CFG
        """
        cfg = func.cfg
        blocks = list(cfg.blocks_in_order())

        if len(blocks) < 2:
            return

        logger.debug(f"  Flattening {func.name} ({len(blocks)} blocks)")

        # ── Step 1: Assign random state values ──────────────────────
        state_values: Dict[str, int] = {}
        used_values: Set[int] = set()

        for block in blocks:
            while True:
                state_val = secrets.randbits(32)
                if state_val not in used_values and state_val != 0:
                    break
            state_values[block.id] = state_val
            block.cff_state_value = state_val
            used_values.add(state_val)

        # Generate obfuscation key for state variable (affine cipher)
        affine_a = secrets.choice([3, 5, 7, 11, 13, 17, 19, 23, 29, 31])
        affine_b = secrets.randbits(32)

        def encode_state(raw: int) -> int:
            return ((affine_a * raw + affine_b) & 0xFFFFFFFF)

        def decode_asm(state_reg: str) -> List[str]:
            """Generate assembly to decode the state variable."""
            # Compute modular inverse of affine_a mod 2^32
            inv_a = pow(affine_a, -1, 2**32)
            return [
                f"sub {state_reg}, 0x{affine_b & 0xFFFFFFFF:x}",
                f"imul {state_reg}, {state_reg}, 0x{inv_a & 0xFFFFFFFF:x}",
            ]

        # ── Step 2: Determine stack slot for state variable ─────────
        # We'll use [RBP - frame_size - 8] or [RSP + offset] for the state var
        state_var_offset = func.stack_frame_size + 8
        func.stack_adjustment += 16  # Extra space for state var + alignment

        # Use R15 as state register (callee-saved, we'll save/restore)
        state_reg = "r14d"  # 32-bit state variable
        state_reg_64 = "r14"

        # ── Step 3: Build dispatcher block ──────────────────────────
        dispatcher = BasicBlock()
        dispatcher.flags.add('dispatcher')
        dispatcher.terminator = TerminatorType.INDIRECT_JUMP

        # Generate dispatcher: series of CMP + JE for each state
        dispatcher_asm = []
        # The dispatcher checks each encoded state value and jumps to the correct block
        # We use a CMP chain (not a jump table) for better obfuscation

        # Shuffle the comparison order randomly
        block_order = list(blocks)
        secrets.SystemRandom().shuffle(block_order)

        # Generate CMP/JE chain for each block
        # The actual jump targets will be patched during reassembly
        for block in block_order:
            encoded_val = encode_state(state_values[block.id])
            # We'll use placeholder labels that get resolved during assembly
            dispatcher_asm.extend([
                f"cmp {state_reg}, 0x{encoded_val:x}",
                # JE to block - this gets patched later
            ])

        # ── Step 4: Rewrite block terminators ───────────────────────
        for block in blocks:
            if block.terminator == TerminatorType.RET:
                # RET blocks stay as-is, don't redirect to dispatcher
                continue

            # Get the original terminator instruction
            term_instr = block.get_terminator_instruction()
            if not term_instr:
                continue

            mnemonic = term_instr.mnemonic.lower()

            if block.terminator == TerminatorType.UNCONDITIONAL_JUMP:
                # Find target block's state value
                target_id = None
                for edge in block.edges_out:
                    if edge.edge_type == EdgeType.UNCONDITIONAL:
                        target_id = edge.target_id
                        break

                if target_id and target_id in state_values:
                    encoded = encode_state(state_values[target_id])
                    # Replace JMP with state update + JMP dispatcher
                    new_instrs = self._make_state_update_instrs(
                        state_reg, encoded, 'unconditional'
                    )
                    # Remove the old terminator and add new ones
                    block.instructions = block.instructions[:-1] + new_instrs

            elif block.terminator == TerminatorType.CONDITIONAL_BRANCH:
                # Find true and false target states
                true_target = None
                false_target = None
                condition = mnemonic

                for edge in block.edges_out:
                    if edge.edge_type == EdgeType.CONDITIONAL_TRUE:
                        true_target = edge.target_id
                    elif edge.edge_type == EdgeType.CONDITIONAL_FALSE:
                        false_target = edge.target_id

                if true_target and false_target:
                    true_encoded = encode_state(state_values.get(true_target, 0))
                    false_encoded = encode_state(state_values.get(false_target, 0))

                    # Generate: CMOVcc or conditional state assignment
                    new_instrs = self._make_conditional_state_instrs(
                        state_reg, condition,
                        true_encoded, false_encoded
                    )
                    block.instructions = block.instructions[:-1] + new_instrs

            elif block.terminator == TerminatorType.FALLTHROUGH:
                # Find fallthrough target
                target_id = None
                for edge in block.edges_out:
                    target_id = edge.target_id
                    break

                if target_id and target_id in state_values:
                    encoded = encode_state(state_values[target_id])
                    new_instrs = self._make_state_update_instrs(
                        state_reg, encoded, 'fallthrough'
                    )
                    block.instructions.extend(new_instrs)

            self._stats['blocks_processed'] += 1

        # ── Step 5: Rebuild CFG ─────────────────────────────────────
        # In the flattened CFG, all non-RET blocks connect to the dispatcher,
        # and the dispatcher connects to all blocks
        new_cfg = ControlFlowGraph()
        new_cfg.add_block(dispatcher)

        for block in blocks:
            new_cfg.add_block(block)
            # Every non-RET block edges to dispatcher
            if block.terminator != TerminatorType.RET:
                new_cfg.add_edge(block.id, dispatcher.id, EdgeType.UNCONDITIONAL)
            # Dispatcher edges to every block
            new_cfg.add_edge(dispatcher.id, block.id, EdgeType.INDIRECT)

        # Entry is the dispatcher (with initial state set in prologue)
        new_cfg.entry_block_id = dispatcher.id

        # Add prologue: set initial state to entry block
        entry_block = cfg.entry_block
        if entry_block and entry_block.id in state_values:
            initial_encoded = encode_state(state_values[entry_block.id])
            prologue_instrs = self._make_state_update_instrs(
                state_reg, initial_encoded, 'prologue'
            )
            # Prepend to dispatcher
            dispatcher.instructions = prologue_instrs + dispatcher.instructions

        func.cfg = new_cfg
        func.cfg.invalidate_caches()

        func.add_transform_entry('cff', f'Flattened {len(blocks)} blocks',
                                {'state_count': len(state_values),
                                 'affine_a': affine_a,
                                 'affine_b': affine_b})

    def _make_state_update_instrs(self, state_reg: str,
                                   encoded_value: int,
                                   context: str) -> List[ChimeraInstruction]:
        """
        Generate instructions to update the state variable.
        """
        asm_text = f"mov {state_reg}, 0x{encoded_value:x}"
        encoded = self._asm.assemble(asm_text)

        instr = make_instruction('mov', f"{state_reg}, 0x{encoded_value:x}")
        instr.new_bytes = encoded if encoded else b'\x90'  # NOP fallback
        instr.transform_source = 'cff'
        instr.is_synthetic = True

        # Add a JMP back to dispatcher (placeholder - patched in reassembly)
        jmp_instr = make_instruction('jmp', 'dispatcher')
        jmp_bytes = self._asm.assemble("jmp 0")  # Placeholder near jump
        jmp_instr.new_bytes = jmp_bytes if jmp_bytes else b'\xeb\xfe'
        jmp_instr.transform_source = 'cff'
        jmp_instr.is_synthetic = True

        return [instr, jmp_instr]

    def _make_conditional_state_instrs(self, state_reg: str,
                                        condition: str,
                                        true_val: int,
                                        false_val: int) -> List[ChimeraInstruction]:
        """
        Generate instructions for conditional state transitions.
        Uses CMOVcc to avoid exposing the branch in the flattened code.
        """
        instrs = []

        # Map conditional jump to CMOV condition
        jcc_to_cmov = {
            'je': 'cmove', 'jz': 'cmove', 'jne': 'cmovne', 'jnz': 'cmovne',
            'jg': 'cmovg', 'jge': 'cmovge', 'jl': 'cmovl', 'jle': 'cmovle',
            'ja': 'cmova', 'jae': 'cmovae', 'jb': 'cmovb', 'jbe': 'cmovbe',
            'js': 'cmovs', 'jns': 'cmovns', 'jo': 'cmovo', 'jno': 'cmovno',
        }
        cmov = jcc_to_cmov.get(condition.lower(), 'cmove')

        # Default to false path
        asm_lines = [
            f"mov {state_reg}, 0x{false_val:x}",
        ]

        # Use R15D as scratch for true value
        scratch = "r15d"
        asm_lines.extend([
            f"mov {scratch}, 0x{true_val:x}",
            f"{cmov} {state_reg}, {scratch}",
        ])

        for asm_text in asm_lines:
            instr = make_instruction(asm_text.split()[0], ' '.join(asm_text.split()[1:]))
            encoded = self._asm.assemble(asm_text)
            instr.new_bytes = encoded if encoded else b'\x90'
            instr.transform_source = 'cff'
            instr.is_synthetic = True
            instrs.append(instr)

        # Jump back to dispatcher
        jmp_instr = make_instruction('jmp', 'dispatcher')
        jmp_bytes = self._asm.assemble("jmp 0")
        jmp_instr.new_bytes = jmp_bytes if jmp_bytes else b'\xeb\xfe'
        jmp_instr.transform_source = 'cff'
        jmp_instr.is_synthetic = True
        instrs.append(jmp_instr)

        return instrs

    def get_stats(self) -> dict:
        return self._stats.copy()
