"""
Chimera IR - Function Representation & Control Flow Graph
Models recovered functions, basic blocks, and their interconnections.

This module provides the core abstractions for analyzing and transforming
executable code. It decomposes linear machine code into a graph of
Basic Blocks (CFG), enabling sophisticated data-flow and control-flow
analyses.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Dict, Set, Optional, Iterator, TYPE_CHECKING
import uuid

# Use TYPE_CHECKING to avoid circular imports at runtime
if TYPE_CHECKING:
    from ir.instruction import ChimeraInstruction, Register


class TerminatorType(Enum):
    """
    Classifies how a basic block terminates (transfers control).

    This is critical for CFG construction and edge creation.
    """
    FALLTHROUGH = auto()       # Execution continues to the physically next block
    UNCONDITIONAL_JUMP = auto() # Direct JMP to a target label/address
    CONDITIONAL_BRANCH = auto() # Jcc: branches if condition met, else falls through
    CALL = auto()               # Function call (control returns after callee)
    RET = auto()                # Return from current function
    INDIRECT_JUMP = auto()      # JMP [reg] / JMP [mem] (switch tables, vtables)
    INDIRECT_CALL = auto()      # CALL [reg] / CALL [mem] (function pointers)
    SYSCALL = auto()            # Kernel system call
    HALT = auto()               # Execution stops (UD2, HLT) or is unreachable


class EdgeType(Enum):
    """
    Type of directed edge connecting basic blocks in the CFG.
    """
    FALLTHROUGH = auto()       # Natural execution flow
    UNCONDITIONAL = auto()     # Forced jump
    CONDITIONAL_TRUE = auto()  # Taken branch of a conditional jump
    CONDITIONAL_FALSE = auto() # Not-taken branch (fallthrough) of a conditional jump
    CALL = auto()              # Call edge (logic flow, not always strict control flow)
    INDIRECT = auto()          # Computed jump target (hard to analyze statically)
    EXCEPTION = auto()         # Exception handler entry (if applicable)


@dataclass
class CFGEdge:
    """
    A directed edge in the control flow graph.

    Connects a source block to a target block, carrying semantic meaning
    about the transition (e.g., condition code for branches).
    """
    source_id: str
    target_id: str
    edge_type: EdgeType
    condition: Optional[str] = None  # Assembly mnemonic (e.g., 'je', 'jne') for conditional edges

    def __repr__(self) -> str:
        cond_str = f" ({self.condition})" if self.condition else ""
        return f"<Edge {self.source_id[:6]}--{self.edge_type.name}{cond_str}-->{self.target_id[:6]}>"


@dataclass
class BasicBlock:
    """
    A maximal sequence of instructions with a single entry point
    and single exit point. The atomic unit of control flow analysis.

    Invariants:
      - Execution enters only at the first instruction.
      - Execution leaves only from the last instruction.
      - If the first instruction executes, all valid subsequent instructions
        execute (barring exceptions).
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    # Address Tracking
    original_start_addr: int = 0
    original_end_addr: int = 0     # Address of last byte of the last instruction
    new_start_addr: Optional[int] = None # Assigned by Layout Engine
    new_end_addr: Optional[int] = None   # Assigned by Layout Engine

    # Code Content
    instructions: List[ChimeraInstruction] = field(default_factory=list)

    # Graph Connectivity (Populated during CFG construction)
    successor_ids: List[str] = field(default_factory=list)
    predecessor_ids: List[str] = field(default_factory=list)
    edges_out: List[CFGEdge] = field(default_factory=list)
    edges_in: List[CFGEdge] = field(default_factory=list)

    # Control Flow Properties
    terminator: TerminatorType = TerminatorType.FALLTHROUGH

    # Analysis Metadata
    flags: Set[str] = field(default_factory=set)  # 'entry', 'exit', 'loop_header', 'visited'
    cff_state_value: Optional[int] = None          # Assigned State ID for CFF dispatcher

    # Data Flow Analysis (Liveness)
    # Used by the Polymorphic Engine to safely allocate scratch registers.
    live_in: Set[Register] = field(default_factory=set)   # Registers live on entry
    live_out: Set[Register] = field(default_factory=set)  # Registers live on exit
    gen_set: Set[Register] = field(default_factory=set)   # Registers defined (written) before use
    kill_set: Set[Register] = field(default_factory=set)  # Registers used (read) before definition

    @property
    def is_entry(self) -> bool:
        """True if this is the function's entry block."""
        return 'entry' in self.flags

    @property
    def is_exit(self) -> bool:
        """True if this block returns from the function."""
        return self.terminator == TerminatorType.RET

    @property
    def size(self) -> int:
        """
        Total size of all instructions in bytes.
        Calculates size based on new encodings if present, otherwise original.
        """
        total = 0
        for instr in self.instructions:
            if instr.new_bytes is not None:
                total += len(instr.new_bytes)
            elif instr.original_bytes:
                total += len(instr.original_bytes)
            else:
                total += instr.original_size
        return total

    @property
    def instruction_count(self) -> int:
        return len(self.instructions)

    def get_terminator_instruction(self) -> Optional[ChimeraInstruction]:
        """Get the last (terminating) instruction of this block."""
        if self.instructions:
            return self.instructions[-1]
        return None

    def compute_gen_kill(self) -> None:
        """
        Compute gen (defined) and kill (used-before-defined) sets
        for this basic block. This is the first step of liveness analysis.
        """
        self.gen_set = set()
        self.kill_set = set()

        for instr in self.instructions:
            # 1. Handle Reads (Uses)
            # If a register is read before being written in this block,
            # it is 'killed' (must be live-in).
            reads = instr.all_registers_read()
            for reg in reads:
                from ir.instruction import get_parent_register
                parent = get_parent_register(reg)
                if parent not in self.gen_set:
                    self.kill_set.add(parent)

            # 2. Handle Writes (Definitions)
            # If a register is written, it is 'generated' (defined).
            writes = instr.all_registers_written()
            for reg in writes:
                from ir.instruction import get_parent_register
                parent = get_parent_register(reg)
                self.gen_set.add(parent)

    def dead_registers_at(self, instr_index: int) -> Set[Register]:
        """
        Compute which 64-bit GP registers are dead (not live) at a specific
        instruction index within the block.

        This enables the Polymorphic Engine to identify safe scratch registers
        for expanding instructions (e.g., expanding `add` into `mov`, `neg`, `sub`).
        """
        from ir.instruction import SCRATCH_REGISTERS_64, get_parent_register

        # Start with what's live at the end of the block (live_out)
        live_now = set(self.live_out)

        # Backward scan from end of block to the instruction AFTER instr_index
        # We want the liveness state *between* instr_index and instr_index+1
        for i in range(len(self.instructions) - 1, instr_index, -1):
            inst = self.instructions[i]

            # Remove defined registers (writes kill liveness)
            for reg in inst.all_registers_written():
                live_now.discard(get_parent_register(reg))

            # Add used registers (reads birth liveness)
            for reg in inst.all_registers_read():
                live_now.add(get_parent_register(reg))

        # A scratch register is "dead" if it is NOT in the live set
        dead = set()
        for reg in SCRATCH_REGISTERS_64:
            if reg not in live_now:
                dead.add(reg)

        return dead

    def __repr__(self) -> str:
        flags_str = ','.join(self.flags) if self.flags else 'none'
        return (f"<BB {self.id[:8]} @ 0x{self.original_start_addr:x} "
                f"instrs={len(self.instructions)} term={self.terminator.name} "
                f"flags={flags_str}>")


@dataclass
class ControlFlowGraph:
    """
    Directed graph of BasicBlocks representing a function's control flow.
    Manages the topology of the function and supports traversal algorithms.
    """
    blocks: Dict[str, BasicBlock] = field(default_factory=dict)  # id -> BasicBlock
    edges: List[CFGEdge] = field(default_factory=list)
    entry_block_id: Optional[str] = None

    # Traversal Caches (Lazy-loaded)
    _block_order: List[str] = field(default_factory=list, repr=False)
    _reverse_postorder: List[str] = field(default_factory=list, repr=False)

    @property
    def entry_block(self) -> Optional[BasicBlock]:
        """Get the entry block object."""
        if self.entry_block_id:
            return self.blocks.get(self.entry_block_id)
        return None

    def add_block(self, block: BasicBlock) -> None:
        """Add a basic block to the CFG."""
        self.blocks[block.id] = block
        self._block_order.append(block.id)

    def add_edge(self, source_id: str, target_id: str,
                 edge_type: EdgeType, condition: Optional[str] = None) -> None:
        """Add a directed edge between two blocks and update adjacency lists."""
        edge = CFGEdge(source_id, target_id, edge_type, condition)
        self.edges.append(edge)

        if source_id in self.blocks:
            self.blocks[source_id].successor_ids.append(target_id)
            self.blocks[source_id].edges_out.append(edge)
        if target_id in self.blocks:
            self.blocks[target_id].predecessor_ids.append(source_id)
            self.blocks[target_id].edges_in.append(edge)

    def get_successors(self, block_id: str) -> List[BasicBlock]:
        """Get all immediate successor blocks."""
        block = self.blocks.get(block_id)
        if not block:
            return []
        return [self.blocks[sid] for sid in block.successor_ids if sid in self.blocks]

    def get_predecessors(self, block_id: str) -> List[BasicBlock]:
        """Get all immediate predecessor blocks."""
        block = self.blocks.get(block_id)
        if not block:
            return []
        return [self.blocks[pid] for pid in block.predecessor_ids if pid in self.blocks]

    def blocks_in_order(self) -> List[BasicBlock]:
        """
        Get blocks sorted by their original virtual address.
        Useful for linear disassembly output.
        """
        return sorted(self.blocks.values(), key=lambda b: b.original_start_addr)

    def compute_reverse_postorder(self) -> List[str]:
        """
        Compute Reverse Postorder (RPO) traversal of the CFG.

        RPO is efficient for data-flow analysis (like liveness) because
        it visits definitions before uses in acyclic graphs, and minimizes
        iterations in cyclic graphs (loops).
        """
        if self._reverse_postorder:
            return self._reverse_postorder

        visited = set()
        postorder = []

        def _dfs(block_id: str):
            if block_id in visited:
                return
            visited.add(block_id)
            block = self.blocks.get(block_id)
            if block:
                # Visit successors first
                for succ_id in block.successor_ids:
                    _dfs(succ_id)
                # Then add self to postorder
                postorder.append(block_id)

        if self.entry_block_id:
            _dfs(self.entry_block_id)

        # Handle unreachable blocks (dead code)
        for block_id in self.blocks:
            if block_id not in visited:
                _dfs(block_id)

        # Reverse postorder is the reverse of the postorder traversal
        self._reverse_postorder = list(reversed(postorder))
        return self._reverse_postorder

    def invalidate_caches(self) -> None:
        """Invalidate traversal caches after CFG structure modification."""
        self._block_order.clear()
        self._reverse_postorder.clear()

    def get_exit_blocks(self) -> List[BasicBlock]:
        """Get all blocks that terminate the function (RET)."""
        return [b for b in self.blocks.values()
                if b.terminator == TerminatorType.RET]

    def get_loop_headers(self) -> Set[str]:
        """
        Identify loop headers (targets of back-edges).

        Heuristic: An edge is a back-edge if the target address is
        lower than the source address (in original layout).
        """
        headers = set()
        for edge in self.edges:
            src = self.blocks.get(edge.source_id)
            tgt = self.blocks.get(edge.target_id)
            if src and tgt and tgt.original_start_addr <= src.original_start_addr:
                headers.add(edge.target_id)
                tgt.flags.add('loop_header')
        return headers

    def total_instructions(self) -> int:
        """Total instruction count across all blocks."""
        return sum(b.instruction_count for b in self.blocks.values())

    def __repr__(self) -> str:
        return (f"<CFG blocks={len(self.blocks)} edges={len(self.edges)} "
                f"entry={self.entry_block_id[:8] if self.entry_block_id else 'None'}>")


@dataclass
class ChimeraFunction:
    """
    Represents a recovered function in the Chimera IR.

    Acts as a container for the CFG and metadata needed for transformation
    passes (e.g., stack usage, calling convention, obfuscation level).
    """
    name: str = ''
    original_addr: int = 0
    original_size: int = 0
    new_addr: Optional[int] = None
    new_size: Optional[int] = None

    # Control Flow
    cfg: ControlFlowGraph = field(default_factory=ControlFlowGraph)

    # Stack Analysis
    stack_frame_size: int = 0      # Size of local stack frame detected
    stack_adjustment: int = 0      # Additional space added by obfuscation (e.g., CFF)
    calling_convention: str = 'sysv_amd64'
    has_frame_pointer: bool = False # Uses RBP/EBP as frame pointer

    # Obfuscation Directives
    is_critical: bool = False      # Trigger heavy obfuscation (CFF, aggressive poly)
    obfuscation_level: int = 1     # 0=none, 1=standard, 2=heavy, 3=maximum

    # Transformation Audit Log
    transform_log: List[dict] = field(default_factory=list)

    # Symbol & Linking Info
    bind: str = 'LOCAL'            # Binding (LOCAL, GLOBAL, WEAK)
    visibility: str = 'DEFAULT'
    is_plt_stub: bool = False      # Is this a PLT stub?
    is_init: bool = False          # Is .init / .init_array function?
    is_fini: bool = False          # Is .fini / .fini_array function?

    # Call Graph Info
    calls_to: List[str] = field(default_factory=list)     # Names of functions called by this one
    called_by: List[str] = field(default_factory=list)    # Names of functions calling this one

    @property
    def total_instructions(self) -> int:
        return self.cfg.total_instructions()

    @property
    def block_count(self) -> int:
        return len(self.cfg.blocks)

    def compute_new_size(self) -> int:
        """
        Calculate and update the total size of the function after transformation.
        Sum of all block sizes.
        """
        total = 0
        for block in self.cfg.blocks.values():
            total += block.size
        self.new_size = total
        return total

    def mark_critical(self) -> None:
        """
        Mark this function for heavy obfuscation.
        Enables Control Flow Flattening (CFF) and maximum polymorphism.
        """
        self.is_critical = True
        self.obfuscation_level = 3

    def add_transform_entry(self, pass_name: str, description: str,
                            details: Optional[dict] = None) -> None:
        """Record a transformation applied to this specific function."""
        entry = {
            'pass': pass_name,
            'description': description,
            'function': self.name,
            'original_addr': f'0x{self.original_addr:x}',
        }
        if details:
            entry['details'] = details
        self.transform_log.append(entry)

    def iter_instructions(self) -> Iterator[ChimeraInstruction]:
        """Iterate over all instructions in logical address order."""
        for block in self.cfg.blocks_in_order():
            yield from block.instructions

    def __repr__(self) -> str:
        crit = " [CRITICAL]" if self.is_critical else ""
        return (f"<Func {self.name} @ 0x{self.original_addr:x} "
                f"sz={self.original_size} blocks={self.block_count} "
                f"instrs={self.total_instructions}{crit}>")
