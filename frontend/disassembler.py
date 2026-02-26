"""
Chimera Frontend - Function Recovery & CFG Builder
Disassembles code sections, recovers function boundaries,
and constructs control flow graphs for each function.

This module bridges the gap between raw bytes and the structured IR.
It uses Capstone to disassemble instructions and then applies control-flow
analysis to build a graph of Basic Blocks.

Key Responsibilities:
1. Identify function boundaries (using symbol tables).
2. Linear disassembly of machine code.
3. Basic Block Identification (leaders/terminators).
4. Control Flow Graph (CFG) Construction.
5. Stack Frame Analysis (for local variable tracking).
6. Data Reference Resolution (linking instructions to data).
"""

from __future__ import annotations
import logging
from typing import Dict, List, Optional, Set, Tuple

# Capstone is used for raw disassembly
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


# Standard x86_64 Conditional Jump Mnemonics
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
    """

    def __init__(self):
        self._disasm = CapstoneDisassembler()

    def recover(self, binary: ChimeraBinary) -> None:
        """
        Recover all functions from the binary and build their CFGs.

        This process relies on the Symbol Table being populated by the ElfParser.
        It populates `binary.functions` with fully analyzed ChimeraFunction objects.
        """
        logger.info("Beginning function recovery and CFG construction")

        # 1. Get Function Boundaries
        # We need to know where each function starts and ends.
        # In stripped binaries, this would require complex heuristics (function prologues).
        # Currently, we rely on the symbol table.
        boundaries = binary.symbols.get_function_boundaries()
        if not boundaries:
            logger.warning("No function symbols found - cannot recover functions (is the binary stripped?)")
            return

        logger.info(f"  Found {len(boundaries)} function symbols")

        # 2. Get Raw Code Content (.text)
        text_section = binary.get_text_section()
        if not text_section or not text_section.content:
            logger.error("  No .text section found or it's empty")
            return

        text_base = text_section.addr
        text_content = text_section.content
        text_end = text_base + len(text_content)

        logger.info(f"  .text section: 0x{text_base:x} - 0x{text_end:x} "
                    f"({len(text_content)} bytes)")

        # 3. Process Each Function
        recovered = 0
        skipped = 0

        # Pre-process boundaries to fix 0-sized symbols
        # Many symbols (like _start, _init) might have size 0 in symtab.
        # We infer size by looking at the next function start.
        adjusted_boundaries = []
        for i in range(len(boundaries)):
            start, end, name = boundaries[i]

            # If size is 0, extend to next symbol or text end
            if end <= start:
                if i + 1 < len(boundaries):
                    next_start = boundaries[i+1][0]
                    # Ensure next symbol is within .text and after current
                    if next_start > start and next_start <= text_end:
                        end = next_start
                    else:
                        end = text_end # Fallback: consume rest of text? Risky.
                else:
                    end = text_end

            adjusted_boundaries.append((start, end, name))

        for start_addr, end_addr, func_name in adjusted_boundaries:
            # Boundary Sanity Check
            # Allow functions that start exactly at text_end? No.
            if start_addr < text_base or start_addr >= text_end:
                logger.debug(f"  Skipping {func_name} @ 0x{start_addr:x} - outside .text")
                skipped += 1
                continue

            # Clamp end address to text section end
            if end_addr > text_end:
                end_addr = text_end

            func_size = end_addr - start_addr
            if func_size <= 0:
                logger.debug(f"  Skipping {func_name} @ 0x{start_addr:x} - size <= 0")
                skipped += 1
                continue

            # Slice the raw bytes for this function
            offset_start = start_addr - text_base
            offset_end = offset_start + func_size
            func_bytes = text_content[offset_start:offset_end]

            # Recover and Analyze
            func = self._recover_function(
                func_name, start_addr, func_bytes, binary
            )

            if func:
                binary.functions[start_addr] = func
                recovered += 1

                # Heuristic: Identify PLT Stubs
                # These are small trampolines that jump to the GOT.
                if '.plt' in func_name or start_addr >= binary.dynamic.plt_addr:
                    # PLT stubs are typically 16 bytes (or 32 with BND prefix)
                    if func_size <= 32:
                        func.is_plt_stub = True

        logger.info(f"  Recovered {recovered} functions, skipped {skipped}")

    def _recover_function(self, name: str, start_addr: int,
                          func_bytes: bytes,
                          binary: ChimeraBinary) -> Optional[ChimeraFunction]:
        """
        Disassemble and build CFG for a single function.
        """
        func = ChimeraFunction(
            name=name,
            original_addr=start_addr,
            original_size=len(func_bytes),
        )

        # 1. Linear Disassembly
        # Disassemble the entire byte range as a stream of instructions.
        instructions = self._disasm.disassemble(func_bytes, start_addr)
        if not instructions:
            logger.warning(f"  Failed to disassemble {name} @ 0x{start_addr:x}")
            return None

        # 2. Resolve Data References
        # Identify instructions that access global data (RIP-relative).
        self._resolve_data_refs(instructions, binary)

        # 3. Stack Frame Analysis
        # Check if the function sets up a stack frame (PUSH RBP; MOV RBP, RSP).
        if instructions and instructions[0].mnemonic == 'push':
            if instructions[0].op_str.strip() in ('rbp', 'ebp'):
                func.has_frame_pointer = True

        # Heuristic: Detect stack allocation (SUB RSP, imm).
        for instr in instructions[:5]:  # Check first 5 instructions (prologue)
            if (instr.mnemonic == 'sub' and
                    'rsp' in instr.op_str.lower() and
                    len(instr.operands) >= 2 and
                    instr.operands[1].imm_value is not None):
                func.stack_frame_size = instr.operands[1].imm_value
                break

        # 4. Build Control Flow Graph (CFG)
        # Split linear instructions into connected Basic Blocks.
        cfg = self._build_cfg(instructions, start_addr, start_addr + len(func_bytes))
        func.cfg = cfg

        # 5. Call Graph Analysis
        # Track which functions are called by this one.
        for instr in instructions:
            if instr.semantic_tag == SemanticTag.CONTROL and instr.mnemonic == 'call':
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    sym = binary.symbols.lookup_addr(target)
                    if sym and sym.name:
                        func.calls_to.append(sym.name)

        # 6. Metadata (Binding/Visibility)
        sym_entry = binary.symbols.lookup_name(name)
        if sym_entry:
            func.bind = sym_entry.bind
            func.visibility = sym_entry.visibility

        return func

    def _build_cfg(self, instructions: List[ChimeraInstruction],
                   func_start: int, func_end: int) -> ControlFlowGraph:
        """
        Build a Control Flow Graph from a linear instruction stream.

        Algorithm:
        1. Identify Leaders (Block Starts):
           - Function entry point.
           - Targets of any jump/branch.
           - Instructions immediately following a jump/branch/call.
        2. Split instructions into Basic Blocks based on leaders.
        3. Create Edges between blocks based on terminator semantics.
        """
        cfg = ControlFlowGraph()

        if not instructions:
            return cfg

        # --- Step 1: Identify Block Leaders ---
        block_starts: Set[int] = {func_start}  # First instruction is always a leader

        for instr in instructions:
            mnemonic = instr.mnemonic.lower()

            # Case A: Conditional Jump
            # Target is a leader. Fallthrough is a leader.
            if mnemonic in CONDITIONAL_JUMPS:
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    # Ensure target is within this function boundaries
                    if func_start <= target < func_end:
                        block_starts.add(target)

                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

            # Case B: Unconditional Jump
            # Target is a leader. Instruction after is a leader (though unreachable sequentially).
            elif mnemonic == 'jmp':
                if instr.operands and instr.operands[0].imm_value is not None:
                    target = instr.operands[0].imm_value
                    if func_start <= target < func_end:
                        block_starts.add(target)

                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

            # Case C: Call
            # Instruction after CALL is a return point, thus a leader.
            elif mnemonic == 'call':
                next_addr = instr.original_addr + instr.original_size
                if next_addr < func_end:
                    block_starts.add(next_addr)

        # Sort leaders to process blocks in order
        sorted_starts = sorted(block_starts)

        # --- Step 2: Create Basic Blocks ---
        blocks_by_addr: Dict[int, BasicBlock] = {}

        for i, block_addr in enumerate(sorted_starts):
            block = BasicBlock(original_start_addr=block_addr)

            # Determine block range [start, end)
            if i + 1 < len(sorted_starts):
                next_block_addr = sorted_starts[i + 1]
            else:
                next_block_addr = func_end

            # Collect instructions belonging to this block
            for instr in instructions:
                if block_addr <= instr.original_addr < next_block_addr:
                    block.instructions.append(instr)

            if not block.instructions:
                continue

            block.original_end_addr = (block.instructions[-1].original_addr +
                                       block.instructions[-1].original_size - 1)

            # Determine Terminator Type (how this block exits)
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

        # Mark Entry Block
        if func_start in blocks_by_addr:
            entry_block = blocks_by_addr[func_start]
            entry_block.flags.add('entry')
            cfg.entry_block_id = entry_block.id

        # --- Step 3: Create Edges ---
        for block_addr, block in blocks_by_addr.items():
            last_instr = block.instructions[-1]
            mnemonic = last_instr.mnemonic.lower()
            # Address of the instruction immediately following the block
            next_addr = last_instr.original_addr + last_instr.original_size

            # Handle Branching Logic
            if block.terminator == TerminatorType.CONDITIONAL_BRANCH:
                # 1. Taken Branch (True)
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    target = last_instr.operands[0].imm_value
                    if target in blocks_by_addr:
                        target_block = blocks_by_addr[target]
                        cfg.add_edge(block.id, target_block.id,
                                     EdgeType.CONDITIONAL_TRUE, mnemonic)

                # 2. Not-Taken Branch (False/Fallthrough)
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.CONDITIONAL_FALSE)

            elif block.terminator == TerminatorType.UNCONDITIONAL_JUMP:
                # 1. Direct Jump
                if (last_instr.operands and
                        last_instr.operands[0].imm_value is not None):
                    target = last_instr.operands[0].imm_value
                    if target in blocks_by_addr:
                        target_block = blocks_by_addr[target]
                        cfg.add_edge(block.id, target_block.id,
                                     EdgeType.UNCONDITIONAL)

            elif block.terminator == TerminatorType.FALLTHROUGH:
                # Execution flows to next physical block
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.FALLTHROUGH)

            elif block.terminator in (TerminatorType.CALL, TerminatorType.INDIRECT_CALL):
                # Function returns (usually) to next instruction
                if next_addr in blocks_by_addr:
                    fallthrough_block = blocks_by_addr[next_addr]
                    cfg.add_edge(block.id, fallthrough_block.id,
                                 EdgeType.FALLTHROUGH)

            # RET, HALT, INDIRECT_JUMP (Switch): No static edges within function (mostly)

        # Detect Loops (Back-edges)
        cfg.get_loop_headers()

        return cfg

    def _resolve_data_refs(self, instructions: List[ChimeraInstruction],
                           binary: ChimeraBinary) -> None:
        """
        Resolve RIP-relative addressing to link instructions with data.

        Example: LEA RAX, [RIP + 0x200] -> DataReference to .rodata string
        """
        rodata = binary.get_rodata_section()
        data = binary.get_data_section()

        for instr in instructions:
            if not instr.is_rip_relative or instr.rip_target is None:
                continue

            target = instr.rip_target
            target_section = None
            target_sec_obj = None

            # Identify target section
            if rodata and rodata.addr <= target < rodata.addr + rodata.size:
                target_section = '.rodata'
                target_sec_obj = rodata
            elif data and data.addr <= target < data.addr + data.size:
                target_section = '.data'
                target_sec_obj = data

            if target_section and target_sec_obj:
                offset = target - target_sec_obj.addr
                content = target_sec_obj.content

                if offset < len(content):
                    # Check if it's a string reference
                    ref_type = RefType.UNKNOWN
                    ref_content = b''
                    decoded = None

                    # Heuristic: Scan for null-terminated string
                    end = offset
                    while end < len(content) and content[end] != 0:
                        end += 1

                    # Validate string characteristics (printable ASCII)
                    if end > offset and end < len(content):
                        candidate = content[offset:end]
                        if all(0x20 <= b <= 0x7E or b in (0x09, 0x0A, 0x0D) for b in candidate):
                            ref_type = RefType.STRING
                            ref_content = content[offset:end + 1]
                            decoded = candidate.decode('ascii', errors='replace')

                    # Fallback: Generic Data
                    if ref_type == RefType.UNKNOWN:
                        # Grab 8 bytes (pointer/qword constant)
                        ref_content = content[offset:min(offset + 8, len(content))]
                        ref_type = RefType.CONSTANT

                    # Create Reference Object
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
