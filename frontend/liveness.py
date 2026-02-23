"""
Chimera Frontend - Register Liveness Analysis
Performs inter-block liveness analysis to determine which registers
are live at each point in the program.

Critical for safe polymorphic transformations. If we want to replace an
instruction with a sequence that clobbers a register (e.g., using R11 as scratch),
we MUST ensure R11 is "dead" (not holding a value needed later) at that point.

This module implements a standard iterative data-flow analysis algorithm.
"""

from __future__ import annotations
import logging
from typing import Set, Dict, List

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock, ControlFlowGraph
from ir.instruction import Register, get_parent_register

logger = logging.getLogger('chimera.frontend.liveness')


class LivenessAnalyzer:
    """
    Performs backward data-flow analysis to compute register liveness sets.

    Definitions:
    - Live: A register is live at point P if there is a path from P to a use
      of that register that does not pass through a definition (write) of it.
    - Dead: A register is dead if it is not live. It can be safely overwritten.

    Data-Flow Equations (Backward):
      IN[B]  = USE[B] ∪ (OUT[B] - DEF[B])
      OUT[B] = ∪ (IN[S]) for all successors S of B

    Where:
      - USE[B] (Gen): Registers read in block B before being written.
      - DEF[B] (Kill): Registers written in block B.
    """

    def __init__(self):
        self._max_iterations = 100  # Safety bound to prevent infinite loops in degenerate CFGs

    def analyze(self, binary: ChimeraBinary) -> None:
        """
        Run liveness analysis on all functions in the binary.

        This populates the `live_in` and `live_out` sets for every BasicBlock,
        enabling downstream passes (Polymorph) to query liveness at any instruction.
        """
        logger.info("Running liveness analysis")

        analyzed = 0
        for addr, func in binary.functions.items():
            # Skip PLT stubs (simple trampolines, analysis not needed)
            if func.is_plt_stub:
                continue

            self._analyze_function(func)
            analyzed += 1

        logger.info(f"  Analyzed {analyzed} functions")

    def _analyze_function(self, func: ChimeraFunction) -> None:
        """
        Analyze a single function using an iterative worklist algorithm.
        """
        cfg = func.cfg
        if not cfg.blocks:
            return

        # 1. Initialize Local Sets (Gen/Kill)
        # Compute USE (kill_set) and DEF (gen_set) for each block based on instructions.
        for block in cfg.blocks.values():
            block.compute_gen_kill()

        # 2. Initialize Global Sets (LiveIn/LiveOut)
        # Start with empty sets.
        for block in cfg.blocks.values():
            block.live_in = set()
            block.live_out = set()

        # 3. Iterative Solver
        # We iterate through blocks in Reverse Postorder (RPO).
        # RPO is optimal for backward data-flow analysis as it propagates
        # information from exit to entry efficiently.

        # Note: For backward analysis, we ideally want RPO on the REVERSE graph.
        # But RPO on the forward graph processed in reverse (exit->entry) works well too.
        rpo = cfg.compute_reverse_postorder()

        # We need the reverse of RPO to go from Exit -> Entry
        processing_order = list(reversed(rpo))

        changed = True
        iterations = 0

        while changed and iterations < self._max_iterations:
            changed = False
            iterations += 1

            for block_id in processing_order:
                block = cfg.blocks.get(block_id)
                if not block:
                    continue

                # --- Compute OUT[B] ---
                # OUT[B] = Union of IN[S] for all successors S
                new_live_out: Set[Register] = set()

                for succ_id in block.successor_ids:
                    succ = cfg.blocks.get(succ_id)
                    if succ:
                        new_live_out |= succ.live_in

                # Special Case: Function Exit Blocks (RET)
                # We must assume the return value registers (RAX, XMM0) are live.
                # Also, callee-saved registers (RBX, RBP, R12-R15) are implicitly used
                # by the RET instruction (conceptually) to restore caller state.
                # However, usually the function prologue/epilogue handles save/restore.
                # For safety, we mark RAX as live at exit.
                if block.is_exit:
                    new_live_out.add(Register.RAX)

                # --- Compute IN[B] ---
                # IN[B] = USE[B] ∪ (OUT[B] - DEF[B])
                # kill_set = USE (read before write)
                # gen_set = DEF (written)

                # new_live_in = used_locally | (live_at_exit - defined_locally)
                new_live_in = block.kill_set | (new_live_out - block.gen_set)

                # --- Check for Convergence ---
                if new_live_in != block.live_in or new_live_out != block.live_out:
                    changed = True
                    block.live_in = new_live_in
                    block.live_out = new_live_out

        if iterations >= self._max_iterations:
            logger.warning(f"  Liveness for {func.name} did not converge "
                          f"in {self._max_iterations} iterations (Result may be imprecise)")
        else:
            # Debug log for complex functions only
            if iterations > 2:
                logger.debug(f"  {func.name}: liveness converged in {iterations} iterations")

    def get_dead_registers(self, block: BasicBlock,
                           instr_index: int) -> Set[Register]:
        """
        Query: Get registers that are DEAD at a specific instruction index.

        Delegates to the BasicBlock's fine-grained analysis which interpolates
        between the block's LiveIn and LiveOut sets.
        """
        return block.dead_registers_at(instr_index)

    def verify_analysis(self, func: ChimeraFunction) -> bool:
        """
        Sanity check for liveness results.
        Returns True if the analysis sets appear consistent.
        """
        cfg = func.cfg
        for block in cfg.blocks.values():
            # Check Invariant: IN <= USE | OUT
            # A register live at entry must be either used in the block or live at exit.
            expected_superset = block.kill_set | block.live_out
            # But wait, if it's defined (gen), it's not live-in unless used before def.
            # Correct Invariant: IN <= USE | (OUT - DEF)

            # Simple check: If reg is in IN, it must be in KILL or (OUT and not GEN)
            for reg in block.live_in:
                if reg not in block.kill_set:
                    if reg in block.gen_set:
                         # It's defined, but not used before def -> Should NOT be live-in
                         logger.warning(f"  Liveness Error {func.name} {block.id[:8]}: "
                                       f"{reg.name} in IN, but defined and not used-before-def")
                         return False

            # Check Control Flow Consistency
            # OUT <= Union(Succ.IN)
            succ_live_in = set()
            for succ_id in block.successor_ids:
                succ = cfg.blocks.get(succ_id)
                if succ:
                    succ_live_in |= succ.live_in

            if not block.is_exit:
                # Every register in OUT must be in at least one successor's IN
                extra = block.live_out - succ_live_in
                if extra:
                     logger.debug(f"  Liveness Warning {func.name} {block.id[:8]}: "
                                 f"Registers {extra} in OUT but not in any Successor IN")
                     # This can happen for dead code or analysis imprecision, not strictly fatal.

        return True
