"""
Chimera Frontend - Function Recovery & CFG Builder
Disassembles code sections, recovers function boundaries,
and constructs control flow graphs for each function.
"""

from __future__ import annotations
import logging
from typing import Dict, List, Optional, Set, Tuple

from capstone import CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET

from ir.binary import ChimeraBinary
from ir.function import (
    ChimeraFunction, BasicBlock, ControlFlowGraph,
    TerminatorType, EdgeType, CFGEdge
)
from ir.instruction import ChimeraInstruction, SemanticTag
from ir.data_ref import DataReference, RefType
from utils.disasm import CapstoneDisassembler

logger = logging.getLogger('chimera.frontend.disassembler')


# Conditional jump mnemonics
CONDITIONAL_JUMPS = {
    'je', 'jne', 'jz', 'jnz', 'jg', 'jge', 'jl', 'jle',
    'ja', 'jae', 'jb', 'jbe', 'js', 'jns', 'jo', 'jno',
    'jp', 'jnp', 'jcxz', 'jecxz', 'jrcxz',
    'loop', 'loope', 'loopne',
}


class FunctionRecovery:
    """
    Recovers function boundaries from symbol tables and builds
    control flow graphs via disassembly.

    This is the second stage of the frontend, after ELF parsing.
    It transforms raw section bytes into structured function/block/instruction IR.
    """

    def __init__(self):
        self._disasm = CapstoneDisassembler()

    def recover(self, binary: ChimeraBinary) -> None:
        """
        Recover all functions from the binary and build their CFGs.

        Modifies binary.functions in-place with fully populated
        ChimeraFunction objects.
        """
        logger.info("Beginning function recovery and CFG construction")

        # Step 1: Get function boundaries from symbol table
        boundaries = binary.symbols.get_function_boundaries()
        if not boundaries:
            logger.warning("No function symbols found - cannot recover functions")
            return

        logger.info(f"  Found {len(boundaries)} function symbols")

        # Step 2: Get the .text section content
        text_section = binary.get_text_section()
        if not text_section or not text_section.content:
            logger.error("  No .text section found or it's empty")
            return

        text_base = text_section.addr
        text_content = text_section.content
        text_end = text_base + len(text_content)

        logger.info(f"  .text section: 0x{text_base:x} - 0x{text_end:x} "
                    f"({len(text_content)} bytes)")

        # Step 3: Recover each function
        recovered = 0
        skipped = 0

        for start_addr, end_addr, func_name in boundaries:
            # Sanity check: function must be within .text
            if start_addr < text_base or end_addr > text_end:
                logger.debug(f"  Skipping {func_name} @ 0x{start_addr:x} - outside .text")
                skipped += 1
                continue

            func_size = end_addr - start_addr
            if func_size <= 0:
                skipped += 1
                continue

            # Extract function bytes
            offset_start = start_addr - text_base
            offset_end = offset_start + func_size
            func_bytes = text_content[offset_start:offset_end]

            # Recover the function
            func = self._recover_function(
                func_name, start_addr, func_bytes, binary
            )

            if func:
                binary.functions[start_addr] = func
                recovered += 1

                # Check if this is a PLT stub
                if '.plt' in func_name or start_addr >= binary.dynamic.plt_addr:
                    plt_end = binary.dynamic.plt_addr
                    # PLT stubs are typically small
                    if func_size <= 32:
                        func.is_plt_stub = True

        logger.info(f"  Recovered {recovered} functions, skipped {skipped}")

    def _recover_function(self, name: str, start_addr: int,
                          func_bytes: bytes,
                          binary: ChimeraBinary) -> Optional[ChimeraFunction]:
        """
        Disassemble and build CFG for a single function.

        Args:
            name: Function symbol name
            start_addr: Virtual address of function start
            func_bytes: Raw bytes of the function
            binary: Parent binary (for cross-reference resolution)

        Returns:
            Populated ChimeraFunction, or None on failure.
        """
        func = ChimeraFunction(
            name=name,
            original_addr=start_addr,
            original_size=len(func_bytes),
        )

        # Disassemble all instructions in the function
        instructions = self._disasm.disassemble(func_bytes, start_addr)
        if not instructions:
            logger.warning(f"  Failed to disassemble {name} @ 0x{start_addr:x}")
            return None

        # Resolve data references for RIP-relative instructions
        self._resolve_data_refs(instructions, binary)

        # Detect frame pointer usage
        if instructions and instructions[0].mnemonic == 'push':
            if instructions[0].op_str.strip() in ('rbp', 'ebp'):
                func.has_frame_pointer = True

        # Detect stack frame size from SUB RSP, imm
        for instr in instructions[:5]:  # Check prologue
            if (instr.mnemonic == 'sub' and
                    'rsp' in instr.op_str.lower() and
                    len(instr.operands) >= 2 and
                    instr.operands[1].imm_value is not None):
                func.stack_frame_size = instr.operands[1].imm_value
                break

        # Build CFG
        cfg = self._build_cfg(instructions, start_addr, start_addr + len(func_bytes))
        func.cfg = cfg

        # Detect calls to other functions
        for instr in instructions:
            if instr.semantic_tag == SemanticTag.CONTROL and instr.mnemonic == 'call':
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    sym = binary.symbols.lookup_addr(target)
                    if sym and sym.name:
                        func.calls_to.append(sym.name)

        # Get symbol binding info
        sym_entry = binary.symbols.lookup_name(name)
        if sym_entry:
            func.bind = sym_entry.bind
            func.visibility = sym_entry.visibility

        logger.debug(f"  {name}: {len(instructions)} instrs, "
                     f"{len(cfg.blocks)} blocks, "
                     f"frame_size={func.stack_frame_size}")

        return func

    def _build_cfg(self, instructions: List[ChimeraInstruction],
                   func_start: int, func_end: int) -> ControlFlowGraph:
        """
        Build a control flow graph from a linear instruction stream.

        Algorithm:
        1. Identify block boundaries (targets of jumps, instructions after branches)
        2. Split instructions into basic blocks
        3. Connect blocks with edges based on branch/fallthrough semantics
        """
        cfg = ControlFlowGraph()

        if not instructions:
            return cfg

        # ─── Step 1: Find block boundary addresses ──────────────────────
        block_starts: Set[int] = {func_start}  # First instruction is always a block start

        for instr in instructions:
            mnemonic = instr.mnemonic.lower()

            if mnemonic in CONDITIONAL_JUMPS:
                # Target is a block start
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    if func_start <= target < func_end:
                        block_starts.add(target)
                # Instruction after the branch is also a block start (fallthrough)
                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

            elif mnemonic == 'jmp':
                # Unconditional jump: target is block start
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    if func_start <= target < func_end:
                        block_starts.add(target)
                # Instruction after unconditional jump is a block start
                # (may be reached by another branch)
                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

            elif mnemonic == 'call':
                # Instruction after call is a block start (return address)
                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

        # Sort block starts
        sorted_starts = sorted(block_starts)

        # ─── Step 2: Split into basic blocks ────────────────────────────
        addr_to_instr = {instr.original_addr: instr for instr in instructions}
        instr_addrs = [instr.original_addr for instr in instructions]

        blocks_by_addr: Dict[int, BasicBlock] = {}

        for i, block_addr in enumerate(sorted_starts):
            block = BasicBlock(original_start_addr=block_addr)

            # Find the range of instructions for this block
            if i + 1 < len(sorted_starts):
                next_block_addr = sorted_starts[i + 1]
            else:
                next_block_addr = func_end

            # Collect instructions in this block
            for instr in instructions:
                if block_addr <= instr.original_addr < next_block_addr:
                    block.instructions.append(instr)

            if not block.instructions:
                continue

            block.original_end_addr = (block.instructions[-1].original_addr +
                                       block.instructions[-1].original_size - 1)

            # Determine terminator type
            last_instr = block.instructions[-1]
            mnemonic = last_instr.mnemonic.lower()

            if mnemonic == 'ret':
                block.terminator = TerminatorType.RET
                block.flags.add('exit')
            elif mnemonic == 'jmp':
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    block.terminator = TerminatorType.UNCONDITIONAL_JUMP
                else:
                    block.terminator = TerminatorType.INDIRECT_JUMP
            elif mnemonic in CONDITIONAL_JUMPS:
                block.terminator = TerminatorType.CONDITIONAL_BRANCH
            elif mnemonic == 'call':
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    block.terminator = TerminatorType.CALL
                else:
                    block.terminator = TerminatorType.INDIRECT_CALL
            elif mnemonic == 'syscall':
                block.terminator = TerminatorType.SYSCALL
            elif mnemonic in ('ud2', 'hlt', 'int3'):
                block.terminator = TerminatorType.HALT
            else:
                block.terminator = TerminatorType.FALLTHROUGH

            blocks_by_addr[block_addr] = block
            cfg.add_block(block)

        # Mark entry block
        if func_start in blocks_by_addr:
            entry_block = blocks_by_addr[func_start]
            entry_block.flags.add('entry')
            cfg.entry_block_id = entry_block.id

        # ─── Step 3: Connect blocks with edges ─────────────────────────
        for block_addr, block in blocks_by_addr.items():
            last_instr = block.instructions[-1]
            mnemonic = last_instr.mnemonic.lower()
            next_addr = last_instr.original_addr + last_instr.original_size

            if block.terminator == TerminatorType.CONDITIONAL_BRANCH:
                # True branch: jump target
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    target = last_instr.operands[0].imm_value
                    if target in blocks_by_addr:
                        target_block = blocks_by_addr[target]
                        cfg.add_edge(block.id, target_block.id,
                                     EdgeType.CONDITIONAL_TRUE, mnemonic)

                # False branch: fallthrough
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.CONDITIONAL_FALSE)

            elif block.terminator == TerminatorType.UNCONDITIONAL_JUMP:
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    target = last_instr.operands[0].imm_value
                    if target in blocks_by_addr:
                        target_block = blocks_by_addr[target]
                        cfg.add_edge(block.id, target_block.id,
                                     EdgeType.UNCONDITIONAL)

            elif block.terminator == TerminatorType.FALLTHROUGH:
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.FALLTHROUGH)

            elif block.terminator in (TerminatorType.CALL, TerminatorType.INDIRECT_CALL):
                # After a call, execution falls through to next instruction
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.FALLTHROUGH)

            # RET, HALT, INDIRECT_JUMP: no outgoing edges within the function

        # Detect loop headers
        cfg.get_loop_headers()

        return cfg

    def _resolve_data_refs(self, instructions: List[ChimeraInstruction],
                           binary: ChimeraBinary) -> None:
        """
        Resolve RIP-relative addressing in instructions to identify
        cross-references to .rodata/.data sections.
        """
        rodata = binary.get_rodata_section()
        data = binary.get_data_section()

        for instr in instructions:
            if not instr.is_rip_relative or instr.rip_target is None:
                continue

            target = instr.rip_target

            # Check if target falls within a data section
            target_section = None
            target_sec_obj = None

            if rodata and rodata.addr <= target < rodata.addr + rodata.size:
                target_section = '.rodata'
                target_sec_obj = rodata
            elif data and data.addr <= target < data.addr + data.size:
                target_section = '.data'
                target_sec_obj = data

            if target_section and target_sec_obj:
                offset = target - target_sec_obj.addr

                # Try to determine what's at this address
                content = target_sec_obj.content
                if offset < len(content):
                    # Check if it's a string reference
                    ref_type = RefType.UNKNOWN
                    ref_content = b''
                    decoded = None

                    # Look for null-terminated string
                    end = offset
                    while end < len(content) and content[end] != 0:
                        end += 1
                    if end > offset and end < len(content):
                        candidate = content[offset:end]
                        if all(0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D) for b in candidate):
                            ref_type = RefType.STRING
                            ref_content = content[offset:end + 1]
                            decoded = candidate.decode('ascii', errors='replace')

                    if ref_type == RefType.UNKNOWN:
                        # Treat as generic data (grab up to 8 bytes for pointers/constants)
                        ref_content = content[offset:min(offset + 8, len(content))]
                        ref_type = RefType.CONSTANT

                    data_ref = DataReference(
                        source_addr=instr.original_addr,
                        source_instruction_id=instr.id,
                        target_addr=target,
                        target_section=target_section,
                        target_offset_in_section=offset,
                        content=ref_content,
                        content_size=len(ref_content),
                        ref_type=ref_type,
                        decoded_string=decoded,
                    )
                    instr.data_refs.append(data_ref)
