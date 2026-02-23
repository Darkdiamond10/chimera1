"""
Chimera Utils - Cryptographic Operations
AES-256-CBC encryption/decryption and environment-bound key derivation.
"""

from __future__ import annotations
import os
import hashlib
import struct
from typing import Tuple, List, Optional

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


class AESCipher:
    """
    AES-256-CBC cipher for encrypting data references.
    Each encryption uses a unique IV for semantic security.
    """

    BLOCK_SIZE = 16  # AES block size in bytes
    KEY_SIZE = 32    # 256 bits

    def __init__(self, key: bytes):
        """
        Initialize with a 32-byte key.
        Raises ValueError if key length is wrong.
        """
        if len(key) != self.KEY_SIZE:
            raise ValueError(f"AES-256 key must be {self.KEY_SIZE} bytes, got {len(key)}")
        self._key = key

    def encrypt(self, plaintext: bytes) -> Tuple[bytes, bytes]:
        """
        Encrypt plaintext with AES-256-CBC using a random IV.

        Returns:
            (iv, ciphertext) tuple. IV is 16 bytes, ciphertext is padded.
        """
        iv = os.urandom(self.BLOCK_SIZE)
        cipher = AES.new(self._key, AES.MODE_CBC, iv)
        padded = pad(plaintext, self.BLOCK_SIZE)
        ciphertext = cipher.encrypt(padded)
        return iv, ciphertext

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        """
        Decrypt ciphertext with AES-256-CBC.

        Returns:
            Original plaintext bytes (unpadded).
        """
        cipher = AES.new(self._key, AES.MODE_CBC, iv)
        padded = cipher.decrypt(ciphertext)
        return unpad(padded, self.BLOCK_SIZE)

    def encrypt_with_header(self, plaintext: bytes) -> bytes:
        """
        Encrypt and pack as: [4-byte plaintext_size][16-byte IV][ciphertext]
        This format is what the runtime decryption stub expects.
        """
        iv, ciphertext = self.encrypt(plaintext)
        header = struct.pack('<I', len(plaintext))
        return header + iv + ciphertext

    @classmethod
    def from_passphrase(cls, passphrase: str) -> 'AESCipher':
        """Derive a key from a passphrase using SHA-256."""
        key = hashlib.sha256(passphrase.encode('utf-8')).digest()
        return cls(key)


def derive_key_from_markers(markers: List[bytes]) -> bytes:
    """
    Derive an AES-256 key from a list of environmental marker values.
    This mimics the runtime key derivation that the decryption stub
    will perform on the target host.

    Args:
        markers: List of byte strings collected from the environment.
                 Order matters - must match runtime collection order.

    Returns:
        32-byte AES-256 key derived via SHA-256.
    """
    hasher = hashlib.sha256()
    for marker in markers:
        # Length-prefix each marker to avoid concatenation ambiguity
        hasher.update(struct.pack('<I', len(marker)))
        hasher.update(marker)
    return hasher.digest()


def generate_build_key() -> bytes:
    """
    Generate a random build-time key for offline encryption.
    The runtime stub will re-derive this key from environment markers.
    For builds where the target environment is unknown, this key
    is embedded (obfuscated) in the binary directly.
    """
    return os.urandom(32)


def generate_vault_entry(plaintext: bytes, key: bytes) -> Tuple[bytes, bytes, int]:
    """
    Encrypt a data reference for storage in .chimera_vault.

    Returns:
        (iv, ciphertext, plaintext_size) tuple.
    """
    cipher = AESCipher(key)
    iv, ciphertext = cipher.encrypt(plaintext)
    return iv, ciphertext, len(plaintext)


# ─── Assembly code generation for runtime key derivation ─────────────────────

def generate_cpuid_marker_asm(leaf: int) -> List[str]:
    """
    Generate x86_64 assembly to collect CPUID features as a key marker.
    Result is left in EAX:EBX:ECX:EDX which the caller must hash.
    """
    return [
        f"mov eax, {leaf}",     # CPUID leaf
        "xor ecx, ecx",         # Sub-leaf 0
        "cpuid",                 # EAX, EBX, ECX, EDX populated
        # Caller is responsible for pushing these to the hash buffer
    ]


def generate_file_marker_asm(path_addr: int) -> List[str]:
    """
    Generate x86_64 assembly to read a filesystem marker via open/read syscalls.
    path_addr: address of null-terminated path string in memory.
    """
    return [
        # open(path, O_RDONLY)
        f"lea rdi, [rip + 0]",  # Placeholder - patched by emitter to point to path string
        "xor esi, esi",          # O_RDONLY = 0
        "xor edx, edx",         # mode = 0
        "mov eax, 2",           # sys_open
        "syscall",
        "mov r12, rax",         # Save fd in r12

        # read(fd, buf, 64)  - read first 64 bytes as marker
        "mov rdi, r12",         # fd
        "lea rsi, [rsp - 64]",  # Buffer on stack
        "mov edx, 64",          # Read 64 bytes
        "mov eax, 0",           # sys_read
        "syscall",
        "mov r13, rax",         # Save bytes_read in r13

        # close(fd)
        "mov rdi, r12",
        "mov eax, 3",           # sys_close
        "syscall",
        # Data now at [rsp - 64], length in r13
    ]


def generate_mac_marker_asm() -> List[str]:
    """
    Generate x86_64 assembly to read MAC address via ioctl.
    Uses socket + SIOCGIFHWADDR ioctl.
    """
    return [
        # socket(AF_INET, SOCK_DGRAM, 0)
        "mov edi, 2",           # AF_INET
        "mov esi, 2",           # SOCK_DGRAM
        "xor edx, edx",        # protocol 0
        "mov eax, 41",          # sys_socket
        "syscall",
        "mov r12, rax",         # Save sockfd

        # Prepare ifreq struct on stack (40 bytes)
        # Interface name at offset 0, MAC at offset 18
        "sub rsp, 48",
        "lea rdi, [rsp]",
        # Zero out the struct
        "xor eax, eax",
        "mov ecx, 48",
        "rep stosb",

        # Copy interface name "eth0\0" (hardcoded, patched by profile)
        "lea rdi, [rsp]",
        "mov dword ptr [rdi], 0x30687465",    # "eth0"
        "mov byte ptr [rdi + 4], 0",

        # ioctl(sockfd, SIOCGIFHWADDR, &ifreq)
        "mov rdi, r12",         # sockfd
        "mov esi, 0x8927",      # SIOCGIFHWADDR
        "lea rdx, [rsp]",       # &ifreq
        "mov eax, 16",          # sys_ioctl
        "syscall",

        # MAC address is at ifreq + 18, 6 bytes
        # Leave RSP pointing to ifreq for caller to hash
    ]


def generate_sha256_stub_asm() -> List[str]:
    """
    Generate a minimal SHA-256 implementation in x86_64 assembly.
    This is the hash function used to combine markers into the AES key.
    Uses the stack for the working state - no external dependencies.

    NOTE: This is a simplified stub. In production, you'd want to
    inline a complete SHA-256 with proper padding, but that's ~400
    instructions. Here we provide the framework and note where the
    full implementation goes.
    """
    return [
        # SHA-256 initial hash values (H0..H7)
        # These are pushed to the stack as the working state
        "push rbp",
        "mov rbp, rsp",
        "sub rsp, 128",          # Working space

        # Load initial hash values
        "mov dword ptr [rbp - 4],  0x6a09e667",  # H0
        "mov dword ptr [rbp - 8],  0xbb67ae85",  # H1
        "mov dword ptr [rbp - 12], 0x3c6ef372",  # H2
        "mov dword ptr [rbp - 16], 0xa54ff53a",  # H3
        "mov dword ptr [rbp - 20], 0x510e527f",  # H4
        "mov dword ptr [rbp - 24], 0x9b05688c",  # H5
        "mov dword ptr [rbp - 28], 0x1f83d9ab",  # H6
        "mov dword ptr [rbp - 32], 0x5be0cd19",  # H7

        # RDI = pointer to input data
        # RSI = length of input data
        # After processing, 32-byte hash is at [rbp - 32]

        # === MESSAGE SCHEDULE EXPANSION (W[0..63]) ===
        # W[0..15] = message block words
        # W[i] = sigma1(W[i-2]) + W[i-7] + sigma0(W[i-15]) + W[i-16]  for i=16..63

        # === COMPRESSION LOOP (64 rounds) ===
        # For each round i:
        #   T1 = h + Sigma1(e) + Ch(e,f,g) + K[i] + W[i]
        #   T2 = Sigma0(a) + Maj(a,b,c)
        #   Rotate working variables

        # [Full SHA-256 compression implementation would go here]
        # For the build system, we pre-compute the key at build time
        # and only need the runtime stub to RE-derive it.
        # The stub here is a skeleton that gets populated by key_derivation.py

        "mov rsp, rbp",
        "pop rbp",
        "ret",
    ]
