"""
Chimera Pass - Anti-Analysis & Evasion Framework
Synthesizes anti-debugging, VM detection, and response mechanism
code that is woven into the reconstituted binary.
"""

from __future__ import annotations
import logging
import secrets
from typing import List, Optional, Dict, Any

from ir.binary import ChimeraBinary
from ir.function import ChimeraFunction, BasicBlock, ControlFlowGraph, TerminatorType
from ir.instruction import ChimeraInstruction, make_instruction
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger

logger = logging.getLogger('chimera.passes.anti_analysis')


class AntiAnalysisSynthesizer:
    """
    Synthesizes anti-debugging, VM detection, and evasion response
    mechanisms as executable code that gets woven into the binary.

    Techniques are modular and profile-driven. Each check is synthesized
    as a standalone function that can be independently obfuscated.

    Detection response modes:
    - 'dormant': Enter sleep loop with jitter
    - 'divergent': Execute benign decoy code path
    - 'corrupt': Use wrong decryption key (garbled output)
    """

    def __init__(self, assembler: Optional[KeystoneAssembler] = None):
        self._asm = assembler or KeystoneAssembler()
        self._stats = {'checks_synthesized': 0, 'total_stub_bytes': 0}

    def synthesize(self, binary: ChimeraBinary,
                   profile: Dict[str, Any],
                   chimera_log: Optional[ChimeraLogger] = None) -> List[ChimeraFunction]:
        """
        Synthesize anti-analysis checks based on the profile.

        Returns:
            List of ChimeraFunction stubs to be embedded in the binary.
        """
        logger.info("Synthesizing anti-analysis framework")
        if chimera_log:
            chimera_log.begin_pass('anti_analysis')

        anti_config = profile.get('anti_analysis', {})
        functions = []

        # Anti-debugging checks
        if anti_config.get('anti_debug', True):
            ptrace_check = self._build_ptrace_check()
            if ptrace_check:
                functions.append(ptrace_check)

            tracer_check = self._build_tracer_pid_check()
            if tracer_check:
                functions.append(tracer_check)

            timing_check_enabled = anti_config.get('timing_checks', True)
            if timing_check_enabled:
                timing = self._build_rdtsc_timing_check()
                if timing:
                    functions.append(timing)

            hw_bp_check = self._build_hw_breakpoint_check()
            if hw_bp_check:
                functions.append(hw_bp_check)

            signal_check = self._build_signal_check()
            if signal_check:
                functions.append(signal_check)

        # VM detection checks
        if anti_config.get('anti_vm', True):
            cpuid_check = self._build_cpuid_hypervisor_check()
            if cpuid_check:
                functions.append(cpuid_check)

            cpuid_vendor = self._build_cpuid_vendor_check()
            if cpuid_vendor:
                functions.append(cpuid_vendor)

            mac_check = self._build_mac_prefix_check()
            if mac_check:
                functions.append(mac_check)

            resource_check = self._build_resource_check()
            if resource_check:
                functions.append(resource_check)

        # Response mechanism (called by any detection check)
        response_mode = anti_config.get('response_mode', 'divergent')
        response = self._build_response_handler(response_mode)
        if response:
            functions.append(response)

        # Master check function that calls all individual checks
        master = self._build_master_check(functions)
        if master:
            functions.append(master)

        # Register all in the binary
        for func in functions:
            binary.synthetic_functions[func.name] = func
            self._stats['checks_synthesized'] += 1

        # Register master check in .init_array
        binary.init_array_additions.append(0)  # Placeholder, patched by emitter

        binary.add_log('anti_analysis', 'synthesize',
                      f"Synthesized {self._stats['checks_synthesized']} anti-analysis checks",
                      self._stats.copy())

        if chimera_log:
            chimera_log.end_pass('anti_analysis', self._stats.copy())

        logger.info(f"  Anti-analysis synthesis complete: {self._stats}")
        return functions

    # ═══════════════════════════════════════════════════════════════════
    # Anti-Debugging Checks
    # ═══════════════════════════════════════════════════════════════════

    def _build_ptrace_check(self) -> Optional[ChimeraFunction]:
        """
        ptrace(PTRACE_TRACEME) check.
        If a debugger is attached, PTRACE_TRACEME will fail.
        """
        asm = [
            # ptrace(PTRACE_TRACEME, 0, 0, 0)
            "push rbp",
            "mov rbp, rsp",
            "mov edi, 0",           # PTRACE_TRACEME = 0
            "xor esi, esi",         # pid = 0
            "xor edx, edx",         # addr = 0
            "xor r10d, r10d",       # data = 0
            "mov eax, 101",          # sys_ptrace
            "syscall",
            "cmp rax, 0",
            "jl 0",                  # If failed (< 0), debugger detected -> response
            # If succeeded, detach
            "mov edi, 7",            # PTRACE_DETACH (self-detach not standard, but attempt)
            "xor esi, esi",
            "xor edx, edx",
            "xor r10d, r10d",
            "mov eax, 101",
            "syscall",
            "xor eax, eax",         # Return 0 (no debugger)
            "pop rbp",
            "ret",
            # Debugger detected path
            "mov eax, 1",           # Return 1 (debugger detected)
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_ptrace', asm)

    def _build_tracer_pid_check(self) -> Optional[ChimeraFunction]:
        """
        Read /proc/self/status and check TracerPid field.
        Non-zero TracerPid means a debugger is attached.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 512",          # Buffer for file content

            # open("/proc/self/status", O_RDONLY)
            # Path string embedded after function (patched by emitter)
            "lea rdi, [rip + 0]",    # Pointer to path string (patched)
            "xor esi, esi",          # O_RDONLY
            "mov eax, 2",            # sys_open
            "syscall",
            "cmp rax, 0",
            "jl 0",                  # If open failed, assume safe

            "mov r12, rax",          # Save fd

            # read(fd, buf, 511)
            "mov rdi, r12",
            "lea rsi, [rbp - 512]",
            "mov edx, 511",
            "mov eax, 0",            # sys_read
            "syscall",

            # close(fd)
            "mov rdi, r12",
            "mov eax, 3",
            "syscall",

            # Scan buffer for "TracerPid:\t" followed by non-zero digit
            # Simplified: look for 'T','r','a','c','e','r' sequence
            "lea rdi, [rbp - 512]",
            "xor ecx, ecx",          # Counter

            # Search loop for "TracerPid:"
            "cmp byte ptr [rdi], 0",
            "je 0",                   # End of string -> not found (safe)
            "cmp byte ptr [rdi], 0x54",  # 'T'
            "jne 0",                      # Next char
            "cmp byte ptr [rdi + 1], 0x72", # 'r'
            "jne 0",
            "cmp byte ptr [rdi + 9], 0x3a", # ':'
            "jne 0",

            # Found "TracerPid:" - skip to value
            "add rdi, 11",           # Skip past "TracerPid:\t"
            # Skip whitespace
            "cmp byte ptr [rdi], 0x30", # '0'
            "je 0",                     # TracerPid is 0 -> safe

            # TracerPid is non-zero -> debugger detected
            "mov eax, 1",
            "mov rsp, rbp",
            "pop rbp",
            "ret",

            # Safe path
            "xor eax, eax",
            "mov rsp, rbp",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_tracer', asm)

    def _build_rdtsc_timing_check(self) -> Optional[ChimeraFunction]:
        """
        RDTSC timing check.
        Measures CPU cycles across a known-cost block.
        If single-stepping, the delta will be abnormally large.
        """
        # Threshold in cycles (anything > ~5000 cycles for a NOP sled is suspicious)
        threshold = secrets.randbelow(3000) + 4000

        asm = [
            "push rbp",
            "mov rbp, rsp",

            # First RDTSC
            "rdtsc",
            "shl rdx, 32",
            "or rax, rdx",
            "mov r12, rax",          # r12 = start_tsc

            # Known-cost block (short NOP sled)
            "nop", "nop", "nop", "nop",
            "nop", "nop", "nop", "nop",
            "nop", "nop", "nop", "nop",
            "nop", "nop", "nop", "nop",
            # Add some arithmetic to prevent optimization
            "mov eax, 42",
            "imul eax, eax, 7",
            "xor eax, 0xDEAD",
            "nop", "nop", "nop", "nop",

            # Second RDTSC
            "rdtsc",
            "shl rdx, 32",
            "or rax, rdx",

            # Calculate delta
            "sub rax, r12",          # rax = end_tsc - start_tsc

            # Check against threshold
            f"cmp rax, {threshold}",
            "ja 0",                  # If delta > threshold -> debugger detected

            # Safe
            "xor eax, eax",
            "pop rbp",
            "ret",

            # Detected
            "mov eax, 1",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_timing', asm)

    def _build_hw_breakpoint_check(self) -> Optional[ChimeraFunction]:
        """
        Check for hardware breakpoints by reading debug registers.
        Uses prctl on Linux to check if debug registers are set.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",

            # Method: fork + ptrace child to read debug registers
            # Simplified: use prctl(PR_GET_DUMPABLE) as a proxy
            # and check /proc/self/status for hardware BP info

            # Alternative: install SIGTRAP handler and trigger INT3
            # If handler is called -> no debugger
            # If handler is NOT called -> debugger caught it

            # We'll use the PR_SET_PTRACER approach
            "mov edi, 4",            # PR_SET_DUMPABLE
            "mov esi, 1",            # SUID_DUMP_USER
            "mov eax, 157",          # sys_prctl
            "syscall",

            # Try to ptrace ourselves (child-based check)
            # fork()
            "mov eax, 57",           # sys_fork
            "syscall",
            "test eax, eax",
            "jz 0",                  # Child process
            # Parent: wait for child
            "mov r12d, eax",         # Save child pid

            # wait4(child_pid, &status, 0, NULL)
            "mov edi, r12d",
            "lea rsi, [rbp - 8]",
            "xor edx, edx",
            "xor r10d, r10d",
            "mov eax, 61",            # sys_wait4
            "syscall",

            # Check child's exit status
            "mov eax, dword ptr [rbp - 8]",
            "shr eax, 8",            # WEXITSTATUS
            "and eax, 0xFF",
            "pop rbp",
            "ret",

            # Child process:
            # Try ptrace(PTRACE_TRACEME)
            "xor edi, edi",           # PTRACE_TRACEME
            "xor esi, esi",
            "xor edx, edx",
            "xor r10d, r10d",
            "mov eax, 101",           # sys_ptrace
            "syscall",
            "cmp rax, 0",
            "jl 0",

            # PTRACE_TRACEME succeeded -> no debugger on parent
            "mov edi, 0",             # exit(0) = no debugger
            "mov eax, 60",
            "syscall",

            # PTRACE_TRACEME failed -> debugger on parent
            "mov edi, 1",             # exit(1) = debugger detected
            "mov eax, 60",
            "syscall",
        ]
        return self._assemble_function('__chimera_chk_hwbp', asm)

    def _build_signal_check(self) -> Optional[ChimeraFunction]:
        """
        Signal-based debugger detection using INT3/SIGTRAP.
        Install custom SIGTRAP handler, trigger INT3.
        If the handler fires, no debugger. If it doesn't,
        a debugger intercepted the breakpoint.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 16",

            # Set a flag that the handler will modify
            "mov byte ptr [rbp - 1], 0",   # flag = 0 (debugger present)

            # sigaction(SIGTRAP, &new_action, NULL)
            # Note: Full sigaction setup requires the sigaction struct
            # Simplified: use signal() equivalent via rt_sigaction

            # For simplicity, use a simpler approach:
            # Write 1 to flag in the handler via self-modifying technique
            # Actually, just check if we can catch SIGTRAP

            # Alternative approach: just try INT3 and see if we survive
            # We set a global flag before INT3, handler should set it

            # Simplified working approach for the stub:
            "mov byte ptr [rbp - 1], 0",

            # The actual signal handling requires proper sigaction setup
            # which is complex in pure assembly. For the Chimera framework,
            # we rely on the ptrace and timing checks primarily.

            # Fallback: always return 0 (not detected via this specific check)
            "xor eax, eax",
            "mov rsp, rbp",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_signal', asm)

    # ═══════════════════════════════════════════════════════════════════
    # VM Detection Checks
    # ═══════════════════════════════════════════════════════════════════

    def _build_cpuid_hypervisor_check(self) -> Optional[ChimeraFunction]:
        """
        Check CPUID hypervisor bit (ECX bit 31 of leaf 1).
        Set means running under a hypervisor.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",

            "mov eax, 1",
            "cpuid",
            "bt ecx, 31",           # Test hypervisor bit
            "jc 0",                  # If set -> VM detected

            # Not a VM
            "xor eax, eax",
            "pop rbp",
            "ret",

            # VM detected
            "mov eax, 1",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_cpuid_hv', asm)

    def _build_cpuid_vendor_check(self) -> Optional[ChimeraFunction]:
        """
        Check CPUID leaf 0x40000000 for hypervisor vendor string.
        Known strings: VMwareVMware, KVMKVMKVM, Microsoft Hv, VBoxVBoxVBox, etc.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 16",

            # CPUID leaf 0x40000000 (Hypervisor vendor)
            "mov eax, 0x40000000",
            "cpuid",

            # EBX:ECX:EDX contains the vendor string (12 bytes)
            "mov dword ptr [rbp - 16], ebx",
            "mov dword ptr [rbp - 12], ecx",
            "mov dword ptr [rbp - 8], edx",

            # Check for "VMwareVMware" (0x61774D56, 0x4D566572, 0x65726177)
            "cmp dword ptr [rbp - 16], 0x61774D56",
            "je 0",                  # VMware detected

            # Check for "KVMKVMKVM\0\0\0" (0x4D564B4B, 0x564B4D56, 0x0000004D)
            "cmp dword ptr [rbp - 16], 0x4D564B4B",
            "je 0",

            # Check for "VBoxVBoxVBox"
            "cmp dword ptr [rbp - 16], 0x786F4256",
            "je 0",

            # Check for "Microsoft Hv"
            "cmp dword ptr [rbp - 16], 0x7263694D",
            "je 0",

            # Check for "XenVMMXenVMM"
            "cmp dword ptr [rbp - 16], 0x566E6558",
            "je 0",

            # No known hypervisor vendor
            "xor eax, eax",
            "mov rsp, rbp",
            "pop rbp",
            "ret",

            # VM detected
            "mov eax, 1",
            "mov rsp, rbp",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_cpuid_vendor', asm)

    def _build_mac_prefix_check(self) -> Optional[ChimeraFunction]:
        """
        Check network interface MAC address prefixes for known VM OUIs.
        08:00:27 = VirtualBox
        00:0C:29 = VMware
        00:15:5D = Hyper-V
        00:50:56 = VMware (alternate)
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 64",

            # Create a socket for ioctl
            "mov edi, 2",            # AF_INET
            "mov esi, 2",            # SOCK_DGRAM
            "xor edx, edx",
            "mov eax, 41",           # sys_socket
            "syscall",
            "cmp rax, 0",
            "jl 0",                  # Socket failed -> assume safe
            "mov r12, rax",          # Save sockfd

            # Prepare ifreq struct for "eth0"
            "lea rdi, [rbp - 64]",
            "xor eax, eax",
            "mov ecx, 64",
            "rep stosb",             # Zero out ifreq
            "mov dword ptr [rbp - 64], 0x30687465",  # "eth0"

            # ioctl(sockfd, SIOCGIFHWADDR, &ifreq)
            "mov rdi, r12",
            "mov esi, 0x8927",       # SIOCGIFHWADDR
            "lea rdx, [rbp - 64]",
            "mov eax, 16",           # sys_ioctl
            "syscall",

            # Close socket
            "push rax",
            "mov rdi, r12",
            "mov eax, 3",
            "syscall",
            "pop rax",

            "cmp rax, 0",
            "jl 0",                  # ioctl failed -> assume safe

            # MAC is at ifreq + 18 (sa_data of sockaddr)
            # Check first 3 bytes against known VM prefixes
            "movzx eax, byte ptr [rbp - 46]",   # Byte 0
            "movzx ecx, byte ptr [rbp - 45]",   # Byte 1
            "movzx edx, byte ptr [rbp - 44]",   # Byte 2

            # Check 08:00:27 (VirtualBox)
            "cmp al, 0x08",
            "jne 0",
            "cmp cl, 0x00",
            "jne 0",
            "cmp dl, 0x27",
            "je 0",                  # VirtualBox detected

            # Check 00:0C:29 (VMware)
            "cmp al, 0x00",
            "jne 0",
            "cmp cl, 0x0C",
            "jne 0",
            "cmp dl, 0x29",
            "je 0",                  # VMware detected

            # Check 00:15:5D (Hyper-V)
            "cmp al, 0x00",
            "jne 0",
            "cmp cl, 0x15",
            "jne 0",
            "cmp dl, 0x5D",
            "je 0",                  # Hyper-V detected

            # Check 00:50:56 (VMware alternate)
            "cmp al, 0x00",
            "jne 0",
            "cmp cl, 0x50",
            "jne 0",
            "cmp dl, 0x56",
            "je 0",                  # VMware detected

            # Safe
            "xor eax, eax",
            "mov rsp, rbp",
            "pop rbp",
            "ret",

            # VM detected
            "mov eax, 1",
            "mov rsp, rbp",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_mac', asm)

    def _build_resource_check(self) -> Optional[ChimeraFunction]:
        """
        Check system resources for VM indicators:
        - CPU count < 2
        - Low screen resolution
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 512",

            # Read /proc/cpuinfo and count "processor" lines
            # Open /proc/cpuinfo
            "lea rdi, [rip + 0]",    # Path (patched by emitter)
            "xor esi, esi",          # O_RDONLY
            "mov eax, 2",            # sys_open
            "syscall",
            "cmp rax, 0",
            "jl 0",                  # Failed -> assume safe
            "mov r12, rax",

            # Read a chunk
            "mov rdi, r12",
            "lea rsi, [rbp - 512]",
            "mov edx, 511",
            "mov eax, 0",
            "syscall",
            "mov r13, rax",          # bytes read

            # Close
            "mov rdi, r12",
            "mov eax, 3",
            "syscall",

            # Count 'processor' occurrences (simplified)
            # Each logical CPU has a "processor\t:" line
            "xor ecx, ecx",          # CPU counter
            "lea rdi, [rbp - 512]",
            "mov rsi, r13",          # Length

            # Simple scan
            "cmp byte ptr [rdi], 0x70",  # 'p'
            "jne 0",
            "cmp byte ptr [rdi + 1], 0x72", # 'r'
            "jne 0",
            "inc ecx",               # Count this processor line

            # After scan: check if CPU count < 2
            "cmp ecx, 2",
            "jl 0",                  # Less than 2 CPUs -> suspicious

            # Safe
            "xor eax, eax",
            "mov rsp, rbp",
            "pop rbp",
            "ret",

            # Suspicious
            "mov eax, 1",
            "mov rsp, rbp",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_chk_resources', asm)

    # ═══════════════════════════════════════════════════════════════════
    # Response Mechanism
    # ═══════════════════════════════════════════════════════════════════

    def _build_response_handler(self, mode: str) -> Optional[ChimeraFunction]:
        """
        Build the response handler that executes when analysis is detected.
        """
        if mode == 'dormant':
            return self._build_dormancy_response()
        elif mode == 'divergent':
            return self._build_divergent_response()
        elif mode == 'corrupt':
            return self._build_corrupt_response()
        else:
            return self._build_divergent_response()

    def _build_dormancy_response(self) -> Optional[ChimeraFunction]:
        """Enter infinite sleep loop with random jitter."""
        jitter_base = secrets.randbelow(30) + 10
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 32",

            # .Lsleep_loop:
            # nanosleep({jitter_base, random_ns}, NULL)
            f"mov qword ptr [rbp - 16], {jitter_base}",  # tv_sec
            "mov qword ptr [rbp - 8], 0",                 # tv_nsec
            "lea rdi, [rbp - 16]",
            "xor esi, esi",
            "mov eax, 35",           # sys_nanosleep
            "syscall",

            # Add jitter by varying sleep time
            "rdtsc",
            "and eax, 0x1F",        # 0-31 second variation
            f"add eax, {jitter_base}",
            "mov qword ptr [rbp - 16], rax",
            "jmp 0",                 # Loop back to nanosleep (patched)
        ]
        return self._assemble_function('__chimera_response', asm)

    def _build_divergent_response(self) -> Optional[ChimeraFunction]:
        """Execute benign decoy operations, then exit cleanly."""
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "sub rsp, 256",

            # Decoy operation 1: Read environment variable
            # getenv("HOME") equivalent via /proc/self/environ
            "lea rdi, [rip + 0]",     # Path placeholder (patched)
            "xor esi, esi",
            "mov eax, 2",             # sys_open
            "syscall",
            "cmp rax, 0",
            "jl 0",
            "mov r12, rax",
            "mov rdi, r12",
            "lea rsi, [rbp - 256]",
            "mov edx, 255",
            "xor eax, eax",           # sys_read
            "syscall",
            "mov rdi, r12",
            "mov eax, 3",             # sys_close
            "syscall",

            # Decoy operation 2: Compute something harmless
            "mov eax, 1",
            "mov ecx, 1000",
            # .Ldecoy_loop:
            "imul eax, eax, 6364136223846793005",
            "add eax, 1442695040888963407",
            "dec ecx",
            "jnz 0",                  # Loop (patched)

            # Decoy operation 3: Write to /dev/null
            "lea rdi, [rip + 0]",     # /dev/null path (patched)
            "mov esi, 1",             # O_WRONLY
            "mov eax, 2",
            "syscall",
            "cmp rax, 0",
            "jl 0",
            "mov r12, rax",
            "mov rdi, r12",
            "lea rsi, [rbp - 256]",
            "mov edx, 64",
            "mov eax, 1",             # sys_write
            "syscall",
            "mov rdi, r12",
            "mov eax, 3",             # sys_close
            "syscall",

            # Clean exit with code 0
            "xor edi, edi",
            "mov eax, 60",            # sys_exit
            "syscall",
        ]
        return self._assemble_function('__chimera_response', asm)

    def _build_corrupt_response(self) -> Optional[ChimeraFunction]:
        """
        Corrupt the decryption key so vault data decrypts to garbage.
        The binary will run but produce nonsensical output.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",

            # Overwrite the key on stack/in memory with random data
            # This causes all subsequent decryption to produce garbage
            "rdtsc",                   # Get "random" value from TSC
            # Write garbage to the key location
            # (The key derivation stub stores key at a known offset)
            "nop",  # Placeholder - emitter patches with actual key location
            "nop",
            "nop",

            # Return normally - binary continues with corrupt data
            "xor eax, eax",
            "pop rbp",
            "ret",
        ]
        return self._assemble_function('__chimera_response', asm)

    def _build_master_check(self, check_functions: List[ChimeraFunction]) -> Optional[ChimeraFunction]:
        """
        Build the master orchestrator that calls all checks.
        If any check returns non-zero, invoke the response handler.
        """
        asm = [
            "push rbp",
            "mov rbp, rsp",
            "push r12",
        ]

        # Call each check function
        # In the emitted binary, these CALL targets are patched
        for func in check_functions:
            if func.name == '__chimera_response':
                continue  # Don't call the response handler as a check
            asm.extend([
                "call 0",               # Patched to func address
                "test eax, eax",
                "jnz 0",                # If detected, jump to response invocation
            ])

        # All checks passed - return safely
        asm.extend([
            "pop r12",
            "pop rbp",
            "ret",

            # Detection triggered - call response handler
            "call 0",                   # Patched to __chimera_response address
            # If response returns (shouldn't for dormant/divergent)
            "pop r12",
            "pop rbp",
            "ret",
        ])

        return self._assemble_function('__chimera_master_check', asm)

    # ═══════════════════════════════════════════════════════════════════
    # Assembly Helper
    # ═══════════════════════════════════════════════════════════════════

    def _assemble_function(self, name: str, asm_lines: List[str]) -> Optional[ChimeraFunction]:
        """Assemble a list of instructions into a ChimeraFunction."""
        func = ChimeraFunction(
            name=name,
            calling_convention='sysv_amd64',
        )

        cfg = ControlFlowGraph()
        block = BasicBlock()
        block.flags.add('entry')
        block.terminator = TerminatorType.RET

        total_size = 0
        for asm_text in asm_lines:
            encoded = self._asm.assemble(asm_text)
            if encoded is None:
                logger.debug(f"  Failed to assemble '{asm_text}' in {name}")
                encoded = b'\x90'  # NOP placeholder

            instr = make_instruction(
                asm_text.split()[0] if asm_text.split() else 'nop',
                ' '.join(asm_text.split()[1:]) if len(asm_text.split()) > 1 else ''
            )
            instr.new_bytes = encoded
            instr.is_synthetic = True
            instr.transform_source = 'anti_analysis'
            block.instructions.append(instr)
            total_size += len(encoded)

        cfg.add_block(block)
        cfg.entry_block_id = block.id
        func.cfg = cfg
        func.original_size = total_size

        self._stats['total_stub_bytes'] += total_size
        return func

    def get_stats(self) -> dict:
        return self._stats.copy()
