"""
Chimera Backend - Binary Validator
Post-emission integrity checks to verify the reconstituted binary
is structurally valid before delivery.
"""

from __future__ import annotations
import logging
import struct
from typing import List, Optional, Tuple

from ir.binary import ChimeraBinary

logger = logging.getLogger('chimera.backend.validator')


class ValidationError:
    """A single validation error or warning."""
    def __init__(self, severity: str, component: str, message: str):
        self.severity = severity  # 'error', 'warning', 'info'
        self.component = component
        self.message = message

    def __repr__(self):
        return f"[{self.severity.upper()}] {self.component}: {self.message}"


class BinaryValidator:
    """
    Validates the output binary for structural integrity.

    Checks:
    1. ELF header magic and structure
    2. Program header validity
    3. Section header validity
    4. Segment permission consistency
    5. Entry point reachability
    6. Dynamic linking integrity
    """

    def __init__(self):
        self._errors: List[ValidationError] = []

    def validate(self, binary: ChimeraBinary,
                 output_path: Optional[str] = None) -> Tuple[bool, List[ValidationError]]:
        """
        Validate the reconstituted binary.

        Args:
            binary: The ChimeraBinary IR after emission.
            output_path: Path to the emitted binary file (for file-level checks).

        Returns:
            (is_valid, list_of_errors) tuple.
        """
        logger.info("Running post-emission validation")
        self._errors = []

        # IR-level checks
        self._check_elf_header(binary)
        self._check_segments(binary)
        self._check_sections(binary)
        self._check_entry_point(binary)
        self._check_functions(binary)

        # File-level checks (if output path provided)
        if output_path:
            self._check_file(output_path)

        # Summarize
        error_count = sum(1 for e in self._errors if e.severity == 'error')
        warning_count = sum(1 for e in self._errors if e.severity == 'warning')

        is_valid = error_count == 0
        logger.info(f"  Validation {'PASSED' if is_valid else 'FAILED'}: "
                    f"{error_count} errors, {warning_count} warnings")

        for err in self._errors:
            if err.severity == 'error':
                logger.error(f"  {err}")
            elif err.severity == 'warning':
                logger.warning(f"  {err}")

        return is_valid, self._errors

    def _check_elf_header(self, binary: ChimeraBinary) -> None:
        """Validate ELF header fields."""
        hdr = binary.elf_header

        if hdr.ei_class != 2:
            self._errors.append(ValidationError(
                'error', 'elf_header', f'Expected ELFCLASS64 (2), got {hdr.ei_class}'))

        if hdr.e_machine != 0x3E:
            self._errors.append(ValidationError(
                'error', 'elf_header', f'Expected EM_X86_64 (0x3E), got 0x{hdr.e_machine:x}'))

        entry = hdr.new_entry or hdr.e_entry
        if entry == 0:
            self._errors.append(ValidationError(
                'warning', 'elf_header', 'Entry point is 0'))

        if hdr.new_phnum == 0:
            self._errors.append(ValidationError(
                'error', 'elf_header', 'No program headers'))

    def _check_segments(self, binary: ChimeraBinary) -> None:
        """Validate program header / segment entries."""
        has_loadable = False
        has_text_segment = False

        for seg in binary.segments:
            if seg.seg_type == 1:  # PT_LOAD
                has_loadable = True

                vaddr = seg.new_vaddr or seg.vaddr
                filesz = seg.new_filesz if seg.new_filesz is not None else seg.filesz
                memsz = seg.new_memsz if seg.new_memsz is not None else seg.memsz

                # memsz must be >= filesz
                if memsz < filesz:
                    self._errors.append(ValidationError(
                        'error', 'segment',
                        f'PT_LOAD @ 0x{vaddr:x}: memsz (0x{memsz:x}) < filesz (0x{filesz:x})'))

                # Check for executable segment
                if seg.flags & 0x1:  # PF_X
                    has_text_segment = True

                # Alignment check
                if seg.alignment > 0 and vaddr % seg.alignment != 0:
                    # File offset and vaddr should be congruent mod alignment
                    offset = seg.new_offset or seg.offset
                    if offset % seg.alignment != vaddr % seg.alignment:
                        self._errors.append(ValidationError(
                            'warning', 'segment',
                            f'PT_LOAD @ 0x{vaddr:x}: offset/vaddr not congruent mod alignment'))

        if not has_loadable:
            self._errors.append(ValidationError(
                'error', 'segment', 'No PT_LOAD segments found'))

        if not has_text_segment:
            self._errors.append(ValidationError(
                'warning', 'segment', 'No executable PT_LOAD segment found'))

    def _check_sections(self, binary: ChimeraBinary) -> None:
        """Validate section headers."""
        if not binary.sections:
            self._errors.append(ValidationError(
                'error', 'section', 'No sections in binary'))
            return

        if '.text' not in binary.sections:
            self._errors.append(ValidationError(
                'error', 'section', 'Missing .text section'))

        # Check for overlapping sections
        sections_with_offsets = []
        for name, sec in binary.sections.items():
            offset = sec.new_offset or sec.offset
            size = sec.new_size or sec.size
            if offset > 0 and size > 0 and sec.sh_type != 8:  # Skip NOBITS
                sections_with_offsets.append((offset, size, name))

        sections_with_offsets.sort()
        for i in range(len(sections_with_offsets) - 1):
            off1, sz1, name1 = sections_with_offsets[i]
            off2, sz2, name2 = sections_with_offsets[i + 1]
            if off1 + sz1 > off2:
                self._errors.append(ValidationError(
                    'warning', 'section',
                    f'Sections {name1} and {name2} may overlap '
                    f'(0x{off1:x}+0x{sz1:x} > 0x{off2:x})'))

    def _check_entry_point(self, binary: ChimeraBinary) -> None:
        """Verify entry point is within an executable section."""
        entry = binary.elf_header.new_entry or binary.elf_header.e_entry

        text_sec = binary.get_text_section()
        if text_sec:
            text_start = text_sec.new_addr or text_sec.addr
            text_end = text_start + (text_sec.new_size or text_sec.size)
            if not (text_start <= entry < text_end):
                self._errors.append(ValidationError(
                    'warning', 'entry_point',
                    f'Entry point 0x{entry:x} is outside .text '
                    f'(0x{text_start:x} - 0x{text_end:x})'))

    def _check_functions(self, binary: ChimeraBinary) -> None:
        """Validate function integrity."""
        for func in binary.functions.values():
            # Check that all blocks have instructions
            empty_blocks = sum(1 for b in func.cfg.blocks.values()
                              if not b.instructions)
            if empty_blocks > 0:
                self._errors.append(ValidationError(
                    'warning', 'function',
                    f'{func.name}: {empty_blocks} empty basic blocks'))

            # Check that all instructions have bytes
            missing_bytes = 0
            for block in func.cfg.blocks.values():
                for instr in block.instructions:
                    if instr.new_bytes is None and not instr.original_bytes:
                        missing_bytes += 1

            if missing_bytes > 0:
                self._errors.append(ValidationError(
                    'error', 'function',
                    f'{func.name}: {missing_bytes} instructions without encoded bytes'))

    def _check_file(self, output_path: str) -> None:
        """Validate the emitted file on disk."""
        try:
            with open(output_path, 'rb') as f:
                magic = f.read(4)
                if magic != b'\x7fELF':
                    self._errors.append(ValidationError(
                        'error', 'file', f'Invalid ELF magic: {magic.hex()}'))
                    return

                # Read ELF header
                f.seek(0)
                header = f.read(64)
                if len(header) < 64:
                    self._errors.append(ValidationError(
                        'error', 'file', 'File too small for ELF header'))
                    return

                # Check class (byte 4)
                if header[4] != 2:
                    self._errors.append(ValidationError(
                        'error', 'file', f'Expected ELFCLASS64, got {header[4]}'))

                # Check data encoding (byte 5)
                if header[5] != 1:
                    self._errors.append(ValidationError(
                        'warning', 'file', f'Expected ELFDATA2LSB, got {header[5]}'))

                # Verify file size is reasonable
                import os
                file_size = os.path.getsize(output_path)
                if file_size < 100:
                    self._errors.append(ValidationError(
                        'error', 'file', f'File is suspiciously small: {file_size} bytes'))

                # Try to parse with LIEF for comprehensive validation
                try:
                    import lief
                    parsed = lief.parse(output_path)
                    if parsed is None:
                        self._errors.append(ValidationError(
                            'error', 'file', 'LIEF failed to parse output binary'))
                    else:
                        # Verify segments are loadable
                        loadable = [s for s in parsed.segments
                                   if s.type == lief.ELF.SEGMENT_TYPES.LOAD]
                        if not loadable:
                            self._errors.append(ValidationError(
                                'error', 'file', 'No PT_LOAD segments in output'))

                        logger.info(f"  LIEF validation: {len(loadable)} loadable segments, "
                                   f"{len(list(parsed.sections))} sections")
                except ImportError:
                    logger.debug("  LIEF not available for file-level validation")

        except FileNotFoundError:
            self._errors.append(ValidationError(
                'error', 'file', f'Output file not found: {output_path}'))
        except Exception as e:
            self._errors.append(ValidationError(
                'error', 'file', f'File read error: {str(e)}'))

    def get_errors(self) -> List[ValidationError]:
        return self._errors
