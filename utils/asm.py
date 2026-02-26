"""
Chimera Utils - Keystone Assembler Wrapper
Provides a clean interface for assembling x86_64 instructions from text.

This module abstracts the Keystone Engine, handling syntax details (Intel vs AT&T)
and providing helper methods for common encoding tasks like relative jumps/calls
and NOP sled generation.
"""

from __future__ import annotations
from typing import Optional, List, Tuple
import struct

from keystone import Ks, KS_ARCH_X86, KS_MODE_64, KsError


class KeystoneAssembler:
    """
    Wrapper around the Keystone assembler engine for x86_64.

    Used by:
    - PolymorphicEngine: To encode generated instruction sequences.
    - ReferencePatcher: To re-encode jumps/calls with new offsets.
    - Emitter: To assemble synthetic functions.
    """

    def __init__(self):
        # Initialize for x86_64
        self._ks = Ks(KS_ARCH_X86, KS_MODE_64)
        # Force Intel syntax (destination first: MOV DST, SRC)
        # Note: Keystone's syntax option constant might vary by version
        try:
            self._ks.syntax = 1  # KS_OPT_SYNTAX_INTEL
        except Exception:
            pass # Default is usually Intel anyway

    def assemble(self, asm_text: str, addr: int = 0) -> Optional[bytes]:
        """
        Assemble a single instruction or sequence to machine code.

        Args:
            asm_text: Intel-syntax assembly string (e.g., "mov rax, rbx").
            addr: Virtual address for the instruction (critical for RIP-relative encoding).

        Returns:
            Encoded bytes, or None if assembly failed.
        """
        try:
            encoding, count = self._ks.asm(asm_text, addr)
            if encoding is None or count == 0:
                return None
            return bytes(encoding)
        except KsError:
            # Caller is responsible for logging/handling errors
            return None

    def assemble_multi(self, instructions: List[str],
                       base_addr: int = 0) -> Optional[bytes]:
        """
        Assemble multiple instructions sequentially.
        Automatically updates the address for subsequent instructions.

        Args:
            instructions: List of assembly strings.
            base_addr: Starting virtual address.

        Returns:
            Concatenated machine code bytes.
        """
        result = bytearray()
        current_addr = base_addr

        for asm_text in instructions:
            encoded = self.assemble(asm_text, current_addr)
            if encoded is None:
                return None
            result.extend(encoded)
            current_addr += len(encoded)

        return bytes(result)

    def assemble_with_sizes(self, instructions: List[str],
                            base_addr: int = 0) -> Optional[List[Tuple[str, bytes, int]]]:
        """
        Assemble instructions and return detailed breakdown.

        Returns:
            List of (asm_text, encoded_bytes, size) tuples.
        """
        results = []
        current_addr = base_addr

        for asm_text in instructions:
            encoded = self.assemble(asm_text, current_addr)
            if encoded is None:
                return None
            results.append((asm_text, encoded, len(encoded)))
            current_addr += len(encoded)

        return results

    def try_assemble(self, asm_text: str, addr: int = 0) -> Tuple[Optional[bytes], Optional[str]]:
        """
        Assemble with error reporting.
        Useful for debugging invalid generated code.

        Returns:
            (encoded_bytes, None) on success.
            (None, error_message) on failure.
        """
        try:
            encoding, count = self._ks.asm(asm_text, addr)
            if encoding is None:
                return None, f"Keystone returned None for: {asm_text}"
            return bytes(encoding), None
        except KsError as e:
            return None, f"KsError for '{asm_text}': {str(e)}"

    def encode_nop_sled(self, length: int) -> bytes:
        """
        Generate a NOP sled of the specified byte length.

        Uses Intel multi-byte NOPs (0F 1F ...) instead of repeating 0x90.
        This is more efficient for the CPU (faster decoding) and stealthier
        (looks like valid instructions rather than padding).
        """
        # Table of optimal NOPs for sizes 1-9
        nops = {
            1: b'\x90',                                       # NOP
            2: b'\x66\x90',                                   # 66 NOP
            3: b'\x0f\x1f\x00',                               # NOP DWORD ptr [RAX]
            4: b'\x0f\x1f\x40\x00',                           # NOP DWORD ptr [RAX+0]
            5: b'\x0f\x1f\x44\x00\x00',                       # NOP DWORD ptr [RAX+RAX*1+0]
            6: b'\x66\x0f\x1f\x44\x00\x00',                   # 66 NOP DWORD ptr [RAX+RAX*1+0]
            7: b'\x0f\x1f\x80\x00\x00\x00\x00',               # NOP DWORD ptr [RAX+0x0]
            8: b'\x0f\x1f\x84\x00\x00\x00\x00\x00',           # NOP DWORD ptr [RAX+RAX*1+0x0]
            9: b'\x66\x0f\x1f\x84\x00\x00\x00\x00\x00',       # 66 NOP DWORD ptr [RAX+RAX*1+0x0]
        }

        result = bytearray()
        remaining = length
        while remaining > 0:
            # Use the largest NOP that fits
            nop_size = min(remaining, 9)
            result.extend(nops[nop_size])
            remaining -= nop_size

        return bytes(result)

    def encode_jump(self, target_addr: int, source_addr: int) -> Optional[bytes]:
        """
        Encode a relative JMP (E9 rel32).

        Formula: Offset = Target - (Source + 5)
        """
        offset = target_addr - (source_addr + 5)
        if -2**31 <= offset < 2**31:
            return b'\xe9' + struct.pack('<i', offset)
        return None  # Target too far

    def encode_call(self, target_addr: int, source_addr: int) -> Optional[bytes]:
        """
        Encode a relative CALL (E8 rel32).

        Formula: Offset = Target - (Source + 5)
        """
        offset = target_addr - (source_addr + 5)
        if -2**31 <= offset < 2**31:
            return b'\xe8' + struct.pack('<i', offset)
        return None

    def encode_conditional_jump(self, condition: str, target_addr: int,
                                 source_addr: int) -> Optional[bytes]:
        """
        Encode a conditional jump (0F 8x rel32).

        Args:
            condition: Mnemonic suffix (e.g., 'je', 'jne', 'jg').
        """
        # Map condition to opcode byte (0F 8x)
        cc_opcodes = {
            'jo': 0x80, 'jno': 0x81, 'jb': 0x82, 'jnb': 0x83,
            'jae': 0x83, 'je': 0x84, 'jz': 0x84, 'jne': 0x85,
            'jnz': 0x85, 'jbe': 0x86, 'ja': 0x87, 'js': 0x88,
            'jns': 0x89, 'jp': 0x8A, 'jnp': 0x8B, 'jl': 0x8C,
            'jge': 0x8D, 'jle': 0x8E, 'jg': 0x8F,
        }

        cc = cc_opcodes.get(condition.lower())
        if cc is None:
            return None

        offset = target_addr - (source_addr + 6) # Jcc rel32 is 6 bytes
        if -2**31 <= offset < 2**31:
            return bytes([0x0F, cc]) + struct.pack('<i', offset)

        return None
