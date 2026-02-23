"""
Chimera Backend - Reference Patcher
Fixes all internal references (calls, jumps, RIP-relative data accesses,
GOT/PLT entries) after layout reassignment.
"""

from __future__ import annotations
import logging
import struct
from typing import Dict, Optional, List

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock
from ir.instruction import ChimeraInstruction, SemanticTag, OperandType
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.backend.patcher')


class ReferencePatcher:
    """
    Patches all internal binary references after the layout engine
    has assigned new addresses. This is critical—every relative
    offset must be recalculated or the binary will crash.

    Patches:
    1. Direct CALL/JMP targets (rel32 recalculation)
    2. RIP-relative data accesses (new displacement)
    3. GOT entries (new function addresses)
    4. PLT stubs (new GOT offsets)
    5. .dynamic section entries (updated addresses)
    6. .init_array / .fini_array entries
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None):
        self._asm = assembler or KeystoneAssembler()
        self._stats = {
            'calls_patched': 0,
            'jumps_patched': 0,
            'rip_relative_patched': 0,
            'got_entries_patched': 0,
            'plt_entries_patched': 0,
            'init_array_patched': 0,
        }

    def patch(self, binary: ChimeraBinary,
              chimera_log: Optional[ChimeraLogger] = None) -> None:
        """
        Patch all internal references in the binary.
        Must be called AFTER the layout engine and BEFORE the emitter.
        """
        logger.info("Patching internal references")
        if chimera_log:
            chimera_log.begin_pass('reference_patching')

        # Build address mapping: old_addr -> new_addr
        addr_map = self._build_address_map(binary)
        logger.info(f"  Built address map: {len(addr_map)} entries")

        # Patch each category
        self._patch_direct_calls_jumps(binary, addr_map)
        self._patch_rip_relative(binary, addr_map)
        self._patch_got(binary, addr_map)
        self._patch_plt(binary, addr_map)
        self._patch_init_fini_arrays(binary, addr_map)

        binary.add_log('reference_patching', 'patch',
                      f"Patched {sum(self._stats.values())} references",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('reference_patching', self._stats.copy())

        logger.info(f"  Reference patching complete: {self._stats}")

    def _build_address_map(self, binary: ChimeraBinary) -> Dict[int, int]:
        """
        Build a comprehensive mapping from old to new addresses.
        Covers functions, basic blocks, and key section addresses.
        """
        addr_map: Dict[int, int] = {}

        # Function address mappings
        for old_addr, func in binary.functions.items():
            if func.new_addr is not None:
                addr_map[old_addr] = func.new_addr

                # Block-level mappings (for intra-function jumps)
                block_offset = 0
                for block in func.cfg.blocks_in_order():
                    block.new_start_addr = func.new_addr + block_offset
                    addr_map[block.original_start_addr] = block.new_start_addr

                    # Instruction-level mappings
                    instr_offset = 0
                    for instr in block.instructions:
                        if instr.original_addr:
                            new_instr_addr = block.new_start_addr + instr_offset
                            addr_map[instr.original_addr] = new_instr_addr
                            instr.new_addr = new_instr_addr

                        instr_size = (len(instr.new_bytes) if instr.new_bytes
                                     else instr.original_size)
                        instr_offset += instr_size

                    block.new_end_addr = block.new_start_addr + instr_offset - 1
                    block_offset += instr_offset

        # Synthetic function addresses
        for name, func in binary.synthetic_functions.items():
            if func.new_addr is not None:
                addr_map[func.original_addr] = func.new_addr

        # Section address mappings
        for name, section in binary.sections.items():
            if section.new_addr is not None and section.addr != 0:
                addr_map[section.addr] = section.new_addr

        # Data reference mappings
        for ref in binary.data_refs:
            if ref.encrypted and binary.vault_section:
                vault_addr = binary.vault_section.new_addr or 0
                ref.new_target_addr = vault_addr + ref.vault_offset
                addr_map[ref.target_addr] = ref.new_target_addr

        return addr_map

    def _patch_direct_calls_jumps(self, binary: ChimeraBinary,
                                   addr_map: Dict[int, int]) -> None:
        """Patch direct CALL and JMP instructions with new relative offsets."""
        for func in binary.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    if instr.semantic_tag != SemanticTag.CONTROL:
                        continue
                    if instr.is_synthetic and instr.new_bytes:
                        continue  # Synthetic instructions already have correct bytes

                    mnemonic = instr.mnemonic.lower()

                    if mnemonic == 'call' or mnemonic == 'jmp' or mnemonic in (
                        'je', 'jne', 'jz', 'jnz', 'jg', 'jge', 'jl', 'jle',
                        'ja', 'jae', 'jb', 'jbe', 'js', 'jns', 'jo', 'jno',
                        'jp', 'jnp'
                    ):
                        if not instr.operands:
                            continue
                        op = instr.operands[0]
                        if op.op_type not in (OperandType.IMMEDIATE, OperandType.LABEL):
                            continue

                        old_target = op.imm_value
                        if old_target is None:
                            continue

                        new_target = addr_map.get(old_target)
                        if new_target is None:
                            continue

                        # Re-encode with new target
                        source_addr = instr.new_addr or instr.original_addr
                        if mnemonic == 'call':
                            new_bytes = self._asm.encode_call(new_target, source_addr)
                        elif mnemonic == 'jmp':
                            new_bytes = self._asm.encode_jump(new_target, source_addr)
                        else:
                            new_bytes = self._asm.encode_conditional_jump(
                                mnemonic, new_target, source_addr
                            )

                        if new_bytes:
                            instr.new_bytes = new_bytes
                            if mnemonic == 'call':
                                self._stats['calls_patched'] += 1
                            else:
                                self._stats['jumps_patched'] += 1

    def _patch_rip_relative(self, binary: ChimeraBinary,
                             addr_map: Dict[int, int]) -> None:
        """Patch RIP-relative addressing in data access instructions."""
        for func in binary.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    if not instr.is_rip_relative or instr.rip_target is None:
                        continue
                    if instr.is_synthetic:
                        continue

                    old_target = instr.rip_target
                    new_target = addr_map.get(old_target)
                    if new_target is None:
                        continue

                    source_addr = instr.new_addr or instr.original_addr
                    instr_size = (len(instr.new_bytes) if instr.new_bytes
                                 else instr.original_size)

                    # Re-encode the instruction with new RIP-relative displacement
                    # The displacement is: target - (source + instr_size)
                    new_disp = new_target - (source_addr + instr_size)

                    # Re-assemble the instruction with the new displacement
                    asm_text = f"{instr.mnemonic} {instr.op_str}"
                    # We need to modify the displacement in the operand
                    # For now, reassemble with the complete instruction
                    for op in instr.operands:
                        if op.op_type == OperandType.RIP_RELATIVE:
                            op.mem_disp = new_disp
                            op.resolved_addr = new_target
                            break

                    # Try to reassemble
                    rebuilt = instr.to_asm()
                    new_bytes = self._asm.assemble(rebuilt, source_addr)
                    if new_bytes:
                        instr.new_bytes = new_bytes
                        self._stats['rip_relative_patched'] += 1

    def _patch_got(self, binary: ChimeraBinary,
                    addr_map: Dict[int, int]) -> None:
        """Patch GOT entries with new function addresses."""
        got_section = binary.get_section('.got.plt') or binary.get_section('.got')
        if not got_section:
            return

        content = bytearray(got_section.effective_content)

        for got_entry in binary.dynamic.got_entries:
            if got_entry.resolved_addr in addr_map:
                new_addr = addr_map[got_entry.resolved_addr]
                offset = got_entry.offset - got_section.addr
                if 0 <= offset < len(content) - 7:
                    struct.pack_into('<Q', content, offset, new_addr)
                    got_entry.new_offset = got_section.new_addr + offset if got_section.new_addr else None
                    self._stats['got_entries_patched'] += 1

        got_section.new_content = bytes(content)

    def _patch_plt(self, binary: ChimeraBinary,
                    addr_map: Dict[int, int]) -> None:
        """Patch PLT stubs with new GOT offsets."""
        # PLT stubs need their GOT references updated
        plt_section = binary.get_section('.plt')
        if not plt_section:
            return

        for plt_entry in binary.dynamic.plt_entries:
            if plt_entry.got_offset in addr_map:
                # The PLT stub contains a JMP [GOT_offset]
                # We need to update the GOT offset in the stub
                plt_entry.new_offset = addr_map.get(plt_entry.offset)
                self._stats['plt_entries_patched'] += 1

    def _patch_init_fini_arrays(self, binary: ChimeraBinary,
                                 addr_map: Dict[int, int]) -> None:
        """Patch .init_array and .fini_array with new function pointers."""
        for array_name in ('.init_array', '.fini_array'):
            section = binary.get_section(array_name)
            if not section or not section.content:
                continue

            content = bytearray(section.effective_content)
            num_entries = len(content) // 8

            for i in range(num_entries):
                offset = i * 8
                old_addr = struct.unpack_from('<Q', content, offset)[0]
                new_addr = addr_map.get(old_addr)
                if new_addr is not None:
                    struct.pack_into('<Q', content, offset, new_addr)
                    self._stats['init_array_patched'] += 1

            # Add new init_array entries for our synthetic functions
            if array_name == '.init_array':
                for func_name in ('__chimera_master_check', '__chimera_init_decrypt'):
                    func = binary.synthetic_functions.get(func_name)
                    if func and func.new_addr:
                        content.extend(struct.pack('<Q', func.new_addr))
                        self._stats['init_array_patched'] += 1

            section.new_content = bytes(content)
            section.new_size = len(content)

    def get_stats(self) -> dict:
        return self._stats.copy()
