"""
Chimera Utils - Keystone Assembler Wrapper
Provides a clean interface for assembling x86_64 instructions from text.
"""

from __future__ import annotations
from typing import Optional, List, Tuple
import struct

from keystone import Ks, KS_ARCH_X86, KS_MODE_64, KsError


class KeystoneAssembler:
    """
    Wrapper around the Keystone assembler engine for x86_64.
    Used by transformation passes to encode synthetic instructions
    and by the backend emitter for final assembly.
    """

    def __init__(self):
        self._ks = Ks(KS_ARCH_X86, KS_MODE_64)
        # Intel syntax
        self._ks.syntax = 1  # KS_OPT_SYNTAX_INTEL (not exposed as constant in all bindings)

    def assemble(self, asm_text: str, addr: int = 0) -> Optional[bytes]:
        """
        Assemble a single instruction or sequence to machine code.

        Args:
            asm_text: Intel-syntax x86_64 assembly (e.g., "mov rax, rbx")
            addr: Virtual address for the instruction (affects RIP-relative encoding)

        Returns:
            Assembled bytes, or None on failure.
        """
        try:
            encoding, count = self._ks.asm(asm_text, addr)
            if encoding is None:
                return None
            return bytes(encoding)
        except KsError as e:
            # Log but don't crash - caller decides how to handle
            return None

    def assemble_multi(self, instructions: List[str],
                       base_addr: int = 0) -> Optional[bytes]:
        """
        Assemble multiple instructions sequentially, computing correct
        addresses for each based on cumulative encoding sizes.

        Args:
            instructions: List of assembly instruction strings.
            base_addr: Starting virtual address.

        Returns:
            Concatenated machine code bytes, or None on failure.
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
        Assemble instructions and return each with its encoding and size.

        Returns:
            List of (asm_text, encoded_bytes, size) tuples, or None on failure.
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

        Returns:
            (encoded_bytes, None) on success, or (None, error_message) on failure.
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
        Uses multi-byte NOPs for efficiency and stealth.
        """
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
        """Encode a relative jump (JMP rel32)."""
        # Calculate relative offset: target - (source + 5)  [JMP rel32 is 5 bytes]
        offset = target_addr - (source_addr + 5)
        if -2**31 <= offset < 2**31:
            return b'\xe9' + struct.pack('<i', offset)
        return None  # Target too far for rel32

    def encode_call(self, target_addr: int, source_addr: int) -> Optional[bytes]:
        """Encode a relative call (CALL rel32)."""
        offset = target_addr - (source_addr + 5)
        if -2**31 <= offset < 2**31:
            return b'\xe8' + struct.pack('<i', offset)
        return None

    def encode_conditional_jump(self, condition: str, target_addr: int,
                                 source_addr: int) -> Optional[bytes]:
        """
        Encode a conditional jump (Jcc rel32).
        condition: 'je', 'jne', 'jg', 'jl', etc.
        """
        # Near conditional jumps are 6 bytes: 0F 8x xx xx xx xx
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
        offset = target_addr - (source_addr + 6)
        if -2**31 <= offset < 2**31:
            return bytes([0x0F, cc]) + struct.pack('<i', offset)
        return None
