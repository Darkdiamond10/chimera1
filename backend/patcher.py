"""
Chimera Backend - Reference Patcher
Fixes all internal references (calls, jumps, RIP-relative data accesses,
GOT/PLT entries) after layout reassignment.

After the Layout Engine has moved code and data to new addresses,
every instruction that refers to an absolute or relative address is now invalid.
The Patcher iterates through the binary and updates these references to point
to the correct new locations.

Patching Types:
1. Control Flow: CALL/JMP rel32 (target - source - 5)
2. Data Access: MOV/LEA [RIP + disp32] (target - source - size)
3. Dynamic Linking: GOT entries (absolute addresses)
4. PLT Stubs: Updates JMP [GOT] offsets
5. Init Arrays: Updates function pointers for constructors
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
    has assigned new addresses.

    This class is the "linker" of the reconstitution process. It ensures
    that the disassembled components are correctly rewired in the new binary.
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
        Execute the patching pass.

        Prerequisites:
        - LayoutEngine must have run (new_addr populated).
        - Instructions must be finalized (no more size changes).
        """
        logger.info("Patching internal references")
        if chimera_log:
            chimera_log.begin_pass('reference_patching')

        # 1. Build Global Map: Old Address -> New Address
        # We need a fast O(1) way to find where any byte moved to.
        addr_map = self._build_address_map(binary)
        logger.info(f"  Built address map: {len(addr_map)} entries")

        # 2. Patch Control Flow (Direct CALLs and JMPs)
        self._patch_direct_calls_jumps(binary, addr_map)

        # 3. Patch Data Access (RIP-relative instructions)
        self._patch_rip_relative(binary, addr_map)

        # 4. Patch Dynamic Linking Tables (GOT/PLT)
        self._patch_got(binary, addr_map)
        self._patch_plt(binary, addr_map)

        # 5. Patch Initialization Arrays (.init_array/.fini_array)
        self._patch_init_fini_arrays(binary, addr_map)

        # 6. Patch Dynamic Section (DT_* pointers)
        self._patch_dynamic_section(binary, addr_map)

        # Logging
        binary.add_log('reference_patching', 'patch',
                      f"Patched {sum(self._stats.values())} references",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('reference_patching', self._stats.copy())

        logger.info(f"  Reference patching complete: {self._stats}")

    def _build_address_map(self, binary: ChimeraBinary) -> Dict[int, int]:
        """
        Construct a comprehensive mapping from original virtual addresses
        to new virtual addresses.

        Includes:
        - Function start addresses
        - Basic Block start addresses
        - Instruction addresses (for intra-function jumps)
        - Section start addresses
        - Data Reference targets (e.g., strings moved to Vault)
        """
        addr_map: Dict[int, int] = {}

        # --- Function & Code Mapping ---
        for old_addr, func in binary.functions.items():
            if func.new_addr is not None:
                addr_map[old_addr] = func.new_addr

                # Map internal blocks (crucial for local jumps)
                block_offset = 0
                for block in func.cfg.blocks_in_order():
                    block.new_start_addr = func.new_addr + block_offset
                    addr_map[block.original_start_addr] = block.new_start_addr

                    # Map individual instructions
                    instr_offset = 0
                    for instr in block.instructions:
                        if instr.original_addr:
                            new_instr_addr = block.new_start_addr + instr_offset
                            addr_map[instr.original_addr] = new_instr_addr
                            instr.new_addr = new_instr_addr

                        # Use new size if transformed, else original
                        instr_size = (len(instr.new_bytes) if instr.new_bytes
                                     else instr.original_size)
                        instr_offset += instr_size

                    block.new_end_addr = block.new_start_addr + instr_offset - 1
                    block_offset += instr_offset

        # --- Synthetic Function Mapping ---
        for name, func in binary.synthetic_functions.items():
            if func.new_addr is not None:
                # Synthetic funcs don't have "original" addrs, but we map their ID/Name
                # or just use them directly in patching logic.
                pass

        # --- Section Mapping ---
        for name, section in binary.sections.items():
            if section.new_addr is not None and section.addr != 0:
                addr_map[section.addr] = section.new_addr

        # --- Data Reference Mapping ---
        # Special handling for encrypted data moved to the Vault
        for ref in binary.data_refs:
            if ref.encrypted and binary.vault_section:
                vault_addr = binary.vault_section.new_addr or 0
                ref.new_target_addr = vault_addr + ref.vault_offset
                addr_map[ref.target_addr] = ref.new_target_addr

        return addr_map

    def _patch_direct_calls_jumps(self, binary: ChimeraBinary,
                                   addr_map: Dict[int, int]) -> None:
        """
        Patch direct CALL (E8) and JMP (E9/0F8x) instructions.

        Logic:
        1. Identify control transfer instructions with immediate targets.
        2. Look up the old target in the address map to find the new target.
        3. Re-encode the instruction with the new relative offset.
        """
        for func in binary.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    # Filter for Control Flow instructions
                    if instr.semantic_tag != SemanticTag.CONTROL:
                        continue

                    # Skip synthetic instructions if they are already correct
                    # (e.g., generated by CFF or Polymorph with known targets)
                    if instr.is_synthetic and instr.new_bytes:
                        continue

                    mnemonic = instr.mnemonic.lower()

                    # Check for JMP/CALL/Jcc
                    if mnemonic == 'call' or mnemonic == 'jmp' or mnemonic in (
                        'je', 'jne', 'jz', 'jnz', 'jg', 'jge', 'jl', 'jle',
                        'ja', 'jae', 'jb', 'jbe', 'js', 'jns', 'jo', 'jno',
                        'jp', 'jnp'
                    ):
                        if not instr.operands:
                            continue
                        op = instr.operands[0]

                        # Only patch immediate targets (labels/addresses)
                        if op.op_type not in (OperandType.IMMEDIATE, OperandType.LABEL):
                            continue

                        old_target = op.imm_value
                        if old_target is None:
                            continue

                        # Find new target
                        new_target = addr_map.get(old_target)
                        if new_target is None:
                            # External symbol or unmapped address?
                            # If it's a PLT stub, it might be mapped via symbol name elsewhere.
                            continue

                        # Re-encode instruction
                        source_addr = instr.new_addr or instr.original_addr

                        new_bytes = None
                        if mnemonic == 'call':
                            new_bytes = self._asm.encode_call(new_target, source_addr)
                            self._stats['calls_patched'] += 1
                        elif mnemonic == 'jmp':
                            new_bytes = self._asm.encode_jump(new_target, source_addr)
                            self._stats['jumps_patched'] += 1
                        else:
                            # Conditional Jump
                            new_bytes = self._asm.encode_conditional_jump(
                                mnemonic, new_target, source_addr
                            )
                            self._stats['jumps_patched'] += 1

                        if new_bytes:
                            instr.new_bytes = new_bytes
                        else:
                            logger.warning(f"Failed to patch jump at {source_addr:x} to {new_target:x}")

    def _patch_rip_relative(self, binary: ChimeraBinary,
                             addr_map: Dict[int, int]) -> None:
        """
        Patch RIP-relative addressing (e.g., LEA RAX, [RIP + disp]).

        This is critical for Position Independent Code (PIC) and accessing globals.
        The new displacement is: NewTarget - (NewSource + InstructionLength)
        """
        for func in binary.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    # Only check flagged RIP-relative instructions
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

                    # Calculate new displacement
                    # RIP points to the NEXT instruction (Current + Size)
                    new_disp = new_target - (source_addr + instr_size)

                    # Update the operand's displacement
                    # We iterate to find the RIP-relative operand
                    for op in instr.operands:
                        if op.op_type == OperandType.RIP_RELATIVE:
                            op.mem_disp = new_disp
                            op.resolved_addr = new_target
                            break

                    # Reassemble instruction with new displacement
                    rebuilt_asm = instr.to_asm()
                    new_bytes = self._asm.assemble(rebuilt_asm, source_addr)

                    if new_bytes:
                        instr.new_bytes = new_bytes
                        self._stats['rip_relative_patched'] += 1
                    else:
                        logger.error(f"Failed to reassemble RIP-rel instr: {rebuilt_asm}")

    def _patch_got(self, binary: ChimeraBinary,
                    addr_map: Dict[int, int]) -> None:
        """
        Patch the Global Offset Table (GOT).

        GOT entries initially point to PLT stubs or resolved function addresses.
        We must update them to point to the new function addresses.
        """
        got_section = binary.get_section('.got.plt') or binary.get_section('.got')
        if not got_section:
            return

        # We work on a mutable bytearray of the section content
        content = bytearray(got_section.effective_content)

        for got_entry in binary.dynamic.got_entries:
            if got_entry.resolved_addr in addr_map:
                new_addr = addr_map[got_entry.resolved_addr]

                # Calculate offset into GOT section
                offset = got_entry.offset - got_section.addr

                # Verify bounds
                if 0 <= offset < len(content) - 7:
                    # Write new 64-bit address
                    struct.pack_into('<Q', content, offset, new_addr)

                    # Update metadata
                    got_entry.new_offset = got_section.new_addr + offset if got_section.new_addr else None
                    self._stats['got_entries_patched'] += 1

        got_section.new_content = bytes(content)

    def _patch_plt(self, binary: ChimeraBinary,
                    addr_map: Dict[int, int]) -> None:
        """
        Patch the Procedure Linkage Table (PLT).

        Standard PLT stubs do: JMP [RIP + offset_to_GOT]
        We need to recalculate that offset.
        """
        plt_section = binary.get_section('.plt')
        if not plt_section:
            return

        # NOTE: Full PLT patching is complex because stubs are code.
        # Ideally, we should disassemble and re-emit PLT stubs.
        # For now, we assume standard layout or rely on re-emitting the .plt section if possible.
        # This implementation updates the metadata for verification.

        for plt_entry in binary.dynamic.plt_entries:
            if plt_entry.got_offset in addr_map:
                plt_entry.new_offset = addr_map.get(plt_entry.offset)
                self._stats['plt_entries_patched'] += 1

    def _patch_init_fini_arrays(self, binary: ChimeraBinary,
                                 addr_map: Dict[int, int]) -> None:
        """
        Patch .init_array and .fini_array.

        These are arrays of function pointers called at startup/shutdown.
        We must update the pointers and append our own hooks.
        """
        for array_name in ('.init_array', '.fini_array'):
            section = binary.get_section(array_name)
            if not section:
                continue

            content = bytearray(section.effective_content)
            # Each entry is a 64-bit address
            num_entries = len(content) // 8

            # Patch existing entries
            for i in range(num_entries):
                offset = i * 8
                old_addr = struct.unpack_from('<Q', content, offset)[0]

                new_addr = addr_map.get(old_addr)
                if new_addr is not None:
                    struct.pack_into('<Q', content, offset, new_addr)
                    self._stats['init_array_patched'] += 1

            # Append synthetic functions to .init_array (e.g., anti-debug checks)
            if array_name == '.init_array':
                # Order matters! We usually want these to run first.
                # Since .init_array runs in reverse order (typically), or forward?
                # GCC docs: .init_array is executed in order.
                for func_name in ('__chimera_master_check', '__chimera_init_decrypt'):
                    func = binary.synthetic_functions.get(func_name)
                    if func and func.new_addr:
                        content.extend(struct.pack('<Q', func.new_addr))
                        self._stats['init_array_patched'] += 1

            section.new_content = bytes(content)
            section.new_size = len(content)

    def _patch_dynamic_section(self, binary: ChimeraBinary,
                               addr_map: Dict[int, int]) -> None:
        """
        Patch the .dynamic section.

        Updates DT_* entries that point to addresses (INIT, FINI, SYMTAB, etc.)
        to reflect the new layout.
        """
        dynamic_section = binary.get_section('.dynamic')
        if not dynamic_section:
            return

        content = bytearray(dynamic_section.effective_content)
        # Each entry is 16 bytes: 8 bytes tag (d_tag), 8 bytes val/ptr (d_un)
        num_entries = len(content) // 16

        # Tags that contain addresses needing relocation
        # Values from elf.h
        ADDRESS_TAGS = {
            3,  # DT_PLTGOT
            4,  # DT_HASH
            5,  # DT_STRTAB
            6,  # DT_SYMTAB
            7,  # DT_RELA
            12, # DT_INIT
            13, # DT_FINI
            17, # DT_REL
            23, # DT_JMPREL
            25, # DT_INIT_ARRAY
            26, # DT_FINI_ARRAY
            32, # DT_PREINIT_ARRAY
            0x6ffffef5, # DT_GNU_HASH
            0x6ffffff0, # DT_VERSYM
            0x6ffffffc, # DT_VERDEF
            0x6ffffffe, # DT_VERNEED
        }

        count = 0
        for i in range(num_entries):
            offset = i * 16
            tag = struct.unpack_from('<Q', content, offset)[0]
            val = struct.unpack_from('<Q', content, offset + 8)[0]

            if tag in ADDRESS_TAGS:
                if val in addr_map:
                    new_addr = addr_map[val]
                    struct.pack_into('<Q', content, offset + 8, new_addr)
                    count += 1
                else:
                    # Some tags might point to external symbols or unmapped regions?
                    # Or relative values? No, these are usually absolute VMAs.
                    # Debug log if we miss a mapping for a critical tag
                    if tag in (12, 13, 25, 26): # Init/Fini are critical
                        logger.warning(f"  DT tag {tag} value 0x{val:x} not in address map")

        dynamic_section.new_content = bytes(content)
        self._stats['dynamic_entries_patched'] = count
        logger.info(f"  Patched {count} .dynamic entries")

    def get_stats(self) -> dict:
        return self._stats.copy()
