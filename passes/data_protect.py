"""
Chimera Pass - Data Protection
Encrypts all string and data references with AES-256-CBC,
building the .chimera_vault section for runtime decryption.
"""

from __future__ import annotations
import logging
import os
import struct
from typing import List, Optional

from ir.binary import ChimeraBinary, ChimeraSection, VaultEntry
from ir.data_ref import DataReference, RefType
from utils.crypto import AESCipher, generate_build_key, generate_vault_entry
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.data_protect')


class DataProtector:
    """
    Encrypts data references (strings, constants) using AES-256-CBC.

    Process:
    1. Collect all data references from the IR
    2. Encrypt each with a unique IV
    3. Build the .chimera_vault section containing encrypted data
    4. Patch references to point to vault entries
    5. Generate decryption metadata for the runtime stub
    """

    def __init__(self, build_key: Optional[bytes] = None):
        """
        Args:
            build_key: AES-256 key for build-time encryption.
                      If None, a random key is generated. The runtime
                      stub must re-derive this key from environment markers.
        """
        self._key = build_key or generate_build_key()
        self._cipher = AESCipher(self._key)
        self._stats = {
            'refs_encrypted': 0,
            'total_plaintext_bytes': 0,
            'total_ciphertext_bytes': 0,
            'vault_size': 0,
        }

    @property
    def encryption_key(self) -> bytes:
        """Get the build-time encryption key (needed by key_derivation pass)."""
        return self._key

    def transform(self, binary: ChimeraBinary,
                  chimera_log: Optional[ChimeraLogger] = None) -> None:
        """Encrypt all data references and build .chimera_vault."""
        logger.info("Starting data protection pass")
        if chimera_log:
            chimera_log.begin_pass('data_protection')

        # Step 1: Collect all data references
        all_refs = self._collect_refs(binary)
        if not all_refs:
            logger.info("  No data references found to encrypt")
            if chimera_log:
                chimera_log.end_pass('data_protection', self._stats)
            return

        logger.info(f"  Found {len(all_refs)} data references to encrypt")

        # Step 2: Encrypt each reference
        vault_entries: List[VaultEntry] = []
        vault_offset = 0

        for i, ref in enumerate(all_refs):
            if not ref.content or ref.encrypted:
                continue

            # Encrypt the content
            iv, ciphertext, pt_size = generate_vault_entry(ref.content, self._key)

            # Create vault entry
            # Format in vault: [4-byte pt_size][16-byte IV][ciphertext]
            entry_header = struct.pack('<I', pt_size)
            entry_data = entry_header + iv + ciphertext
            entry_size = len(entry_data)

            vault_entry = VaultEntry(
                slot_index=i,
                original_ref=ref,
                iv=iv,
                ciphertext=ciphertext,
                plaintext_size=pt_size,
                vault_offset=vault_offset,
            )
            vault_entries.append(vault_entry)

            # Update the reference
            ref.encrypted = True
            ref.encrypted_content = ciphertext
            ref.encryption_iv = iv
            ref.vault_slot_index = i
            ref.vault_offset = vault_offset

            vault_offset += entry_size

            self._stats['refs_encrypted'] += 1
            self._stats['total_plaintext_bytes'] += pt_size
            self._stats['total_ciphertext_bytes'] += len(ciphertext)

            if chimera_log:
                content_preview = ref.decoded_string if ref.decoded_string else ref.content[:16].hex()
                chimera_log.log_data_encryption(
                    ref.target_addr, ref.target_section,
                    ref.ref_type.name, content_preview,
                    i, iv, len(ciphertext)
                )

        # Step 3: Build .chimera_vault section
        vault_content = self._build_vault_content(vault_entries)
        vault_section = ChimeraSection(
            name='.chimera_vault',
            sh_type=1,  # SHT_PROGBITS
            sh_type_name='SHT_PROGBITS',
            flags=0x3,  # SHF_WRITE | SHF_ALLOC (RW at runtime for in-place decrypt)
            size=len(vault_content),
            alignment=16,
            content=vault_content,
        )

        binary.vault_entries = vault_entries
        binary.vault_section = vault_section
        binary.add_section(vault_section)

        self._stats['vault_size'] = len(vault_content)

        # Step 4: Patch original data in sections
        self._patch_original_data(binary, all_refs)

        binary.add_log('data_protection', 'transform',
                      f"Encrypted {self._stats['refs_encrypted']} references, "
                      f"vault size: {self._stats['vault_size']} bytes",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('data_protection', self._stats.copy())

        logger.info(f"  Data protection complete: {self._stats}")

    def _collect_refs(self, binary: ChimeraBinary) -> List[DataReference]:
        """Collect all data references that should be encrypted."""
        refs = []

        # From the pre-scanned data_refs
        for ref in binary.data_refs:
            if ref.ref_type in (RefType.STRING, RefType.WIDE_STRING, RefType.CONSTANT):
                if ref.content and len(ref.content) >= 4:  # Skip tiny refs
                    refs.append(ref)

        # From instruction-level cross-references
        for func in binary.functions.values():
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    for ref in instr.data_refs:
                        if ref.ref_type in (RefType.STRING, RefType.WIDE_STRING):
                            if ref.content and len(ref.content) >= 4:
                                refs.append(ref)

        # Deduplicate by target address
        seen_addrs = set()
        unique_refs = []
        for ref in refs:
            if ref.target_addr not in seen_addrs:
                seen_addrs.add(ref.target_addr)
                unique_refs.append(ref)

        return unique_refs

    def _build_vault_content(self, entries: List[VaultEntry]) -> bytes:
        """
        Build the raw content of the .chimera_vault section.

        Layout per entry:
        [4 bytes: plaintext_size][16 bytes: IV][N bytes: ciphertext]

        Header (first 8 bytes):
        [4 bytes: magic 'CHVT'][4 bytes: entry_count]
        """
        data = bytearray()

        # Vault header
        data.extend(b'CHVT')                        # Magic
        data.extend(struct.pack('<I', len(entries))) # Entry count

        # Entry directory: array of offsets for fast lookup
        # [4 bytes: offset_from_vault_start] * entry_count
        directory_size = 4 * len(entries)
        data_offset = 8 + directory_size  # After header + directory

        offsets = []
        for entry in entries:
            offsets.append(data_offset)
            entry_size = 4 + 16 + len(entry.ciphertext)  # pt_size + IV + ciphertext
            data_offset += entry_size

        for off in offsets:
            data.extend(struct.pack('<I', off))

        # Entry data
        for entry in entries:
            data.extend(struct.pack('<I', entry.plaintext_size))
            data.extend(entry.iv)
            data.extend(entry.ciphertext)

        return bytes(data)

    def _patch_original_data(self, binary: ChimeraBinary,
                              refs: List[DataReference]) -> None:
        """
        Overwrite encrypted data in original sections with zeros or random bytes.
        The real data now lives in .chimera_vault.
        """
        for ref in refs:
            if not ref.encrypted:
                continue

            section = binary.get_section(ref.target_section)
            if not section or not section.content:
                continue

            offset = ref.target_offset_in_section
            content = bytearray(section.effective_content)

            # Overwrite with random bytes to maximize entropy
            noise = os.urandom(ref.content_size)
            end = min(offset + ref.content_size, len(content))
            content[offset:end] = noise[:end - offset]

            section.new_content = bytes(content)

    def get_stats(self) -> dict:
        return self._stats.copy()
