"""
Chimera IR - Function Representation & Control Flow Graph
Models recovered functions, basic blocks, and their interconnections.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import List, Dict, Set, Optional, Iterator
import uuid

from ir.instruction import ChimeraInstruction, Register


class TerminatorType(Enum):
    """How a basic block terminates."""
    FALLTHROUGH = auto()       # Falls into the next sequential block
    UNCONDITIONAL_JUMP = auto() # JMP target
    CONDITIONAL_BRANCH = auto() # Jcc: true_target, false_target (fallthrough)
    CALL = auto()               # CALL + fallthrough to next
    RET = auto()                # Function return
    INDIRECT_JUMP = auto()      # JMP [reg] / JMP [mem] - switch tables etc.
    INDIRECT_CALL = auto()      # CALL [reg] / CALL [mem]
    SYSCALL = auto()            # SYSCALL instruction
    HALT = auto()               # UD2, HLT, or unreachable


class EdgeType(Enum):
    """Type of edge connecting basic blocks in the CFG."""
    FALLTHROUGH = auto()
    UNCONDITIONAL = auto()
    CONDITIONAL_TRUE = auto()
    CONDITIONAL_FALSE = auto()
    CALL = auto()
    INDIRECT = auto()
    EXCEPTION = auto()


@dataclass
class CFGEdge:
    """A directed edge in the control flow graph."""
    source_id: str
    target_id: str
    edge_type: EdgeType
    condition: Optional[str] = None  # e.g., 'je', 'jne' for conditional edges

    def __repr__(self) -> str:
        return f"<Edge {self.source_id[:6]}--{self.edge_type.name}-->{self.target_id[:6]}>"


@dataclass
class BasicBlock:
    """
    A maximal sequence of instructions with a single entry point
    and single exit point. The atomic unit of control flow.
    """
    id: str = field(default_factory=lambda: str(uuid.uuid4()))

    # Address tracking
    original_start_addr: int = 0
    original_end_addr: int = 0     # Address of last byte of last instruction
    new_start_addr: Optional[int] = None
    new_end_addr: Optional[int] = None

    # Instructions
    instructions: List[ChimeraInstruction] = field(default_factory=list)

    # CFG connectivity (populated after all blocks are created)
    successor_ids: List[str] = field(default_factory=list)
    predecessor_ids: List[str] = field(default_factory=list)
    edges_out: List[CFGEdge] = field(default_factory=list)
    edges_in: List[CFGEdge] = field(default_factory=list)

    # Termination
    terminator: TerminatorType = TerminatorType.FALLTHROUGH

    # Metadata
    flags: Set[str] = field(default_factory=set)  # 'entry', 'exit', 'loop_header', etc.
    cff_state_value: Optional[int] = None          # State ID for CFF dispatcher

    # Liveness analysis results (populated by liveness pass)
    live_in: Set[Register] = field(default_factory=set)
    live_out: Set[Register] = field(default_factory=set)
    gen_set: Set[Register] = field(default_factory=set)   # Registers defined (written)
    kill_set: Set[Register] = field(default_factory=set)  # Registers used (read) before defined

    @property
    def is_entry(self) -> bool:
        return 'entry' in self.flags

    @property
    def is_exit(self) -> bool:
        return self.terminator == TerminatorType.RET

    @property
    def size(self) -> int:
        """Total size of all instructions in bytes."""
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
        for this basic block. Used by inter-block liveness analysis.
        """
        self.gen_set = set()
        self.kill_set = set()

        for instr in self.instructions:
            # Registers read by this instruction that haven't been defined yet in this block
            reads = instr.all_registers_read()
            for reg in reads:
                from ir.instruction import get_parent_register
                parent = get_parent_register(reg)
                if parent not in self.gen_set:
                    self.kill_set.add(parent)

            # Registers written by this instruction
            writes = instr.all_registers_written()
            for reg in writes:
                from ir.instruction import get_parent_register
                parent = get_parent_register(reg)
                self.gen_set.add(parent)

    def dead_registers_at(self, instr_index: int) -> Set[Register]:
        """
        Compute which 64-bit GP registers are dead (not live) at a given
        instruction index. Used by polymorphic engine to find safe scratch regs.
        """
        from ir.instruction import SCRATCH_REGISTERS_64, get_parent_register

        # Forward scan from instr_index+1 to end of block: find first use of each reg
        live_after = set(self.live_out)  # Start with what's live out of the block

        # Walk backwards from end to instr_index+1 to compute what's live at instr_index
        for i in range(len(self.instructions) - 1, instr_index, -1):
            inst = self.instructions[i]
            # Remove writes (they kill the register)
            for reg in inst.all_registers_written():
                live_after.discard(get_parent_register(reg))
            # Add reads (they make the register live)
            for reg in inst.all_registers_read():
                live_after.add(get_parent_register(reg))

        # Dead = scratch registers not in live set
        dead = set()
        for reg in SCRATCH_REGISTERS_64:
            if reg not in live_after:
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
    """
    blocks: Dict[str, BasicBlock] = field(default_factory=dict)  # id -> BasicBlock
    edges: List[CFGEdge] = field(default_factory=list)
    entry_block_id: Optional[str] = None

    # Ordered traversal caches
    _block_order: List[str] = field(default_factory=list, repr=False)
    _reverse_postorder: List[str] = field(default_factory=list, repr=False)

    @property
    def entry_block(self) -> Optional[BasicBlock]:
        if self.entry_block_id:
            return self.blocks.get(self.entry_block_id)
        return None

    def add_block(self, block: BasicBlock) -> None:
        """Add a basic block to the CFG."""
        self.blocks[block.id] = block
        self._block_order.append(block.id)

    def add_edge(self, source_id: str, target_id: str,
                 edge_type: EdgeType, condition: Optional[str] = None) -> None:
        """Add a directed edge between two blocks."""
        edge = CFGEdge(source_id, target_id, edge_type, condition)
        self.edges.append(edge)

        if source_id in self.blocks:
            self.blocks[source_id].successor_ids.append(target_id)
            self.blocks[source_id].edges_out.append(edge)
        if target_id in self.blocks:
            self.blocks[target_id].predecessor_ids.append(source_id)
            self.blocks[target_id].edges_in.append(edge)

    def get_successors(self, block_id: str) -> List[BasicBlock]:
        """Get all successor blocks of a given block."""
        block = self.blocks.get(block_id)
        if not block:
            return []
        return [self.blocks[sid] for sid in block.successor_ids if sid in self.blocks]

    def get_predecessors(self, block_id: str) -> List[BasicBlock]:
        """Get all predecessor blocks of a given block."""
        block = self.blocks.get(block_id)
        if not block:
            return []
        return [self.blocks[pid] for pid in block.predecessor_ids if pid in self.blocks]

    def blocks_in_order(self) -> List[BasicBlock]:
        """Get blocks in their original address order."""
        return sorted(self.blocks.values(), key=lambda b: b.original_start_addr)

    def compute_reverse_postorder(self) -> List[str]:
        """
        Compute reverse postorder traversal.
        Used for efficient dataflow analysis (liveness).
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
                for succ_id in block.successor_ids:
                    _dfs(succ_id)
                postorder.append(block_id)

        if self.entry_block_id:
            _dfs(self.entry_block_id)

        # Also visit any blocks not reachable from entry (dead code)
        for block_id in self.blocks:
            if block_id not in visited:
                _dfs(block_id)

        self._reverse_postorder = list(reversed(postorder))
        return self._reverse_postorder

    def invalidate_caches(self) -> None:
        """Invalidate traversal caches after CFG modification."""
        self._block_order.clear()
        self._reverse_postorder.clear()

    def get_exit_blocks(self) -> List[BasicBlock]:
        """Get all blocks that terminate with RET."""
        return [b for b in self.blocks.values()
                if b.terminator == TerminatorType.RET]

    def get_loop_headers(self) -> Set[str]:
        """
        Identify loop headers using back-edge detection.
        A back edge is an edge where the target dominates the source.
        Simplified: detect edges where target has a lower address (likely loop).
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
    Contains the CFG and metadata needed for all transformation passes.
    """
    name: str = ''
    original_addr: int = 0
    original_size: int = 0
    new_addr: Optional[int] = None
    new_size: Optional[int] = None

    # Control flow
    cfg: ControlFlowGraph = field(default_factory=ControlFlowGraph)

    # Stack frame
    stack_frame_size: int = 0
    stack_adjustment: int = 0  # Additional space added by CFF etc.
    calling_convention: str = 'sysv_amd64'
    has_frame_pointer: bool = False

    # Obfuscation directives
    is_critical: bool = False      # Apply CFF
    obfuscation_level: int = 1     # 0=none, 1=standard, 2=heavy, 3=maximum

    # Transformation log
    transform_log: List[dict] = field(default_factory=list)

    # Symbol info
    bind: str = 'LOCAL'
    visibility: str = 'DEFAULT'
    is_plt_stub: bool = False
    is_init: bool = False
    is_fini: bool = False

    # Analysis results
    calls_to: List[str] = field(default_factory=list)    # Functions this calls
    called_by: List[str] = field(default_factory=list)    # Functions that call this

    @property
    def total_instructions(self) -> int:
        return self.cfg.total_instructions()

    @property
    def block_count(self) -> int:
        return len(self.cfg.blocks)

    def compute_new_size(self) -> int:
        """Calculate the total size after transformation."""
        total = 0
        for block in self.cfg.blocks.values():
            total += block.size
        self.new_size = total
        return total

    def mark_critical(self) -> None:
        """Mark this function for heavy obfuscation (CFF + full polymorph)."""
        self.is_critical = True
        self.obfuscation_level = 3

    def add_transform_entry(self, pass_name: str, description: str,
                            details: Optional[dict] = None) -> None:
        """Record a transformation applied to this function."""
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
        """Iterate over all instructions in address order."""
        for block in self.cfg.blocks_in_order():
            yield from block.instructions

    def __repr__(self) -> str:
        crit = " [CRITICAL]" if self.is_critical else ""
        return (f"<Func {self.name} @ 0x{self.original_addr:x} "
                f"sz={self.original_size} blocks={self.block_count} "
                f"instrs={self.total_instructions}{crit}>")
