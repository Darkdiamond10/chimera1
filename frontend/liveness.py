"""
Chimera Frontend - Register Liveness Analysis
Performs inter-block liveness analysis to determine which registers
are live at each point in the program. Critical for safe polymorphic
transformations that need scratch registers.
"""

from __future__ import annotations
import logging
from typing import Set, Dict

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock, ControlFlowGraph
from ir.instruction import Register, get_parent_register

logger = logging.getLogger('chimera.frontend.liveness')


class LivenessAnalyzer:
    """
    Performs iterative dataflow analysis for register liveness.

    Liveness flows backward: a register is live at a point if there
    exists a path from that point to a use of the register without
    passing through a redefinition.

    Algorithm: Iterative worklist on reverse postorder.

    Equations:
        live_in[B]  = use[B] ∪ (live_out[B] - def[B])
        live_out[B] = ∪ live_in[S] for all successors S of B
    """

    def __init__(self):
        self._max_iterations = 100  # Safety bound

    def analyze(self, binary: ChimeraBinary) -> None:
        """
        Run liveness analysis on all functions in the binary.

        Populates live_in and live_out sets on every BasicBlock.
        """
        logger.info("Running liveness analysis")

        analyzed = 0
        for addr, func in binary.functions.items():
            if func.is_plt_stub:
                continue  # Skip PLT stubs
            self._analyze_function(func)
            analyzed += 1

        logger.info(f"  Analyzed {analyzed} functions")

    def _analyze_function(self, func: ChimeraFunction) -> None:
        """Run liveness analysis on a single function."""
        cfg = func.cfg
        if not cfg.blocks:
            return

        # Step 1: Compute gen/kill sets for each block
        for block in cfg.blocks.values():
            block.compute_gen_kill()

        # Step 2: Iterative dataflow (backward analysis)
        # Start with empty live_in/live_out
        for block in cfg.blocks.values():
            block.live_in = set()
            block.live_out = set()

        # Get reverse postorder for efficient iteration
        rpo = cfg.compute_reverse_postorder()

        changed = True
        iterations = 0

        while changed and iterations < self._max_iterations:
            changed = False
            iterations += 1

            # Process blocks in reverse order (backward analysis)
            for block_id in reversed(rpo):
                block = cfg.blocks.get(block_id)
                if not block:
                    continue

                # Compute live_out = union of live_in of all successors
                new_live_out: Set[Register] = set()
                for succ_id in block.successor_ids:
                    succ = cfg.blocks.get(succ_id)
                    if succ:
                        new_live_out |= succ.live_in

                # For exit blocks (RET), mark return value registers as live
                # and callee-saved registers that were pushed in prologue
                if 'exit' in block.flags:
                    new_live_out.add(Register.RAX)  # Return value

                # Compute live_in = kill_set ∪ (live_out - gen_set)
                # where kill_set = "used before defined" and gen_set = "defined"
                new_live_in = block.kill_set | (new_live_out - block.gen_set)

                # Check for convergence
                if new_live_in != block.live_in or new_live_out != block.live_out:
                    changed = True
                    block.live_in = new_live_in
                    block.live_out = new_live_out

        if iterations >= self._max_iterations:
            logger.warning(f"  Liveness for {func.name} did not converge "
                          f"in {self._max_iterations} iterations")
        else:
            logger.debug(f"  {func.name}: liveness converged in {iterations} iterations")

    def get_dead_registers(self, block: BasicBlock,
                           instr_index: int) -> Set[Register]:
        """
        Get registers that are dead (not live) at a specific instruction
        index within a block. Delegates to BasicBlock.dead_registers_at().

        This is the primary API used by the polymorphic engine to find
        safe scratch registers for instruction expansion.
        """
        return block.dead_registers_at(instr_index)

    def verify_analysis(self, func: ChimeraFunction) -> bool:
        """
        Verify basic consistency of liveness results.
        Returns True if the analysis looks sane.
        """
        cfg = func.cfg
        for block in cfg.blocks.values():
            # live_in should be a subset of (kill_set ∪ live_out)
            expected = block.kill_set | block.live_out
            if not block.live_in.issubset(expected | block.gen_set):
                logger.warning(f"  Liveness inconsistency in {func.name} "
                              f"block {block.id[:8]}")
                return False

            # live_out should be a subset of union of successor live_ins
            succ_live_in = set()
            for succ_id in block.successor_ids:
                succ = cfg.blocks.get(succ_id)
                if succ:
                    succ_live_in |= succ.live_in
            # live_out should be subset of succ_live_in (with exit block exception)
            if 'exit' not in block.flags:
                extra = block.live_out - succ_live_in
                if extra:
                    logger.debug(f"  Extra live_out in {func.name} "
                                f"block {block.id[:8]}: {extra}")

        return True
