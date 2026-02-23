"""
Chimera Utils - JSON Transformation Logger
Builds and emits the comprehensive audit log for each reconstitution run.
"""

from __future__ import annotations
import json
import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field, asdict


@dataclass
class InstructionChange:
    """Records a single instruction transformation."""
    original_addr: str
    original_mnemonic: str
    original_bytes_hex: str
    new_mnemonic: str
    new_bytes_hex: str
    pass_name: str
    rule_applied: str = ''


@dataclass
class FunctionObfuscation:
    """Records obfuscation applied to a function."""
    function_name: str
    original_addr: str
    original_size: int
    new_size: int
    passes_applied: List[str] = field(default_factory=list)
    cff_applied: bool = False
    cff_state_count: int = 0
    opaque_predicates_inserted: int = 0
    junk_instructions_added: int = 0
    polymorphic_substitutions: int = 0


@dataclass
class DataEncryption:
    """Records data encryption details."""
    original_addr: str
    section: str
    ref_type: str
    content_preview: str
    vault_slot: int
    iv_hex: str
    ciphertext_size: int


@dataclass
class AddressMapping:
    """Maps old addresses to new addresses after reassembly."""
    symbol_name: str
    old_addr: str
    new_addr: str
    entity_type: str  # 'function', 'section', 'got_entry', 'plt_entry'


@dataclass
class ChimeraLog:
    """Complete transformation log for a single reconstitution run."""
    # Metadata
    timestamp: str = ''
    input_file: str = ''
    output_file: str = ''
    profile_used: str = ''
    chimera_version: str = '1.0.0'

    # Summary statistics
    total_functions_processed: int = 0
    total_instructions_original: int = 0
    total_instructions_after: int = 0
    total_data_refs_encrypted: int = 0
    total_anti_analysis_checks: int = 0

    # Detailed records
    instruction_changes: List[InstructionChange] = field(default_factory=list)
    function_obfuscations: List[FunctionObfuscation] = field(default_factory=list)
    data_encryptions: List[DataEncryption] = field(default_factory=list)
    address_mappings: List[AddressMapping] = field(default_factory=list)
    pass_summaries: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


class ChimeraLogger:
    """
    Builds the transformation audit log throughout the pipeline.
    Each pass calls into this logger to record its actions.
    """

    def __init__(self, input_path: str, output_path: str, profile_name: str = 'default'):
        self._log = ChimeraLog(
            timestamp=datetime.datetime.utcnow().isoformat() + 'Z',
            input_file=input_path,
            output_file=output_path,
            profile_used=profile_name,
        )
        self._current_pass: Optional[str] = None
        self._pass_start_time: Optional[datetime.datetime] = None

    def begin_pass(self, pass_name: str) -> None:
        """Mark the beginning of a transformation pass."""
        self._current_pass = pass_name
        self._pass_start_time = datetime.datetime.utcnow()

    def end_pass(self, pass_name: str, stats: Optional[Dict[str, Any]] = None) -> None:
        """Mark the end of a transformation pass with optional statistics."""
        elapsed = 0.0
        if self._pass_start_time:
            elapsed = (datetime.datetime.utcnow() - self._pass_start_time).total_seconds()

        summary = {
            'pass_name': pass_name,
            'duration_seconds': round(elapsed, 3),
            'stats': stats or {},
        }
        self._log.pass_summaries.append(summary)
        self._current_pass = None

    def log_instruction_change(self, original_addr: int, original_mnemonic: str,
                                original_bytes: bytes, new_mnemonic: str,
                                new_bytes: bytes, rule: str = '') -> None:
        """Record a single instruction transformation."""
        change = InstructionChange(
            original_addr=f'0x{original_addr:x}',
            original_mnemonic=original_mnemonic,
            original_bytes_hex=original_bytes.hex(),
            new_mnemonic=new_mnemonic,
            new_bytes_hex=new_bytes.hex(),
            pass_name=self._current_pass or 'unknown',
            rule_applied=rule,
        )
        self._log.instruction_changes.append(change)

    def log_function_obfuscation(self, func_name: str, original_addr: int,
                                  original_size: int, new_size: int,
                                  passes: List[str], cff: bool = False,
                                  cff_states: int = 0,
                                  opaque_preds: int = 0,
                                  junk_instrs: int = 0,
                                  poly_subs: int = 0) -> None:
        """Record obfuscation applied to a function."""
        obf = FunctionObfuscation(
            function_name=func_name,
            original_addr=f'0x{original_addr:x}',
            original_size=original_size,
            new_size=new_size,
            passes_applied=passes,
            cff_applied=cff,
            cff_state_count=cff_states,
            opaque_predicates_inserted=opaque_preds,
            junk_instructions_added=junk_instrs,
            polymorphic_substitutions=poly_subs,
        )
        self._log.function_obfuscations.append(obf)

    def log_data_encryption(self, original_addr: int, section: str,
                             ref_type: str, content_preview: str,
                             vault_slot: int, iv: bytes,
                             ciphertext_size: int) -> None:
        """Record a data encryption operation."""
        enc = DataEncryption(
            original_addr=f'0x{original_addr:x}',
            section=section,
            ref_type=ref_type,
            content_preview=content_preview[:64],  # Truncate for log readability
            vault_slot=vault_slot,
            iv_hex=iv.hex(),
            ciphertext_size=ciphertext_size,
        )
        self._log.data_encryptions.append(enc)

    def log_address_mapping(self, symbol_name: str, old_addr: int,
                             new_addr: int, entity_type: str) -> None:
        """Record an address mapping from old to new layout."""
        mapping = AddressMapping(
            symbol_name=symbol_name,
            old_addr=f'0x{old_addr:x}',
            new_addr=f'0x{new_addr:x}',
            entity_type=entity_type,
        )
        self._log.address_mappings.append(mapping)

    def log_error(self, message: str) -> None:
        """Record a non-fatal error."""
        self._log.errors.append(f"[{self._current_pass or 'global'}] {message}")

    def log_warning(self, message: str) -> None:
        """Record a warning."""
        self._log.warnings.append(f"[{self._current_pass or 'global'}] {message}")

    def set_summary_stats(self, functions: int, instrs_before: int,
                          instrs_after: int, data_refs: int,
                          anti_analysis: int) -> None:
        """Set the top-level summary statistics."""
        self._log.total_functions_processed = functions
        self._log.total_instructions_original = instrs_before
        self._log.total_instructions_after = instrs_after
        self._log.total_data_refs_encrypted = data_refs
        self._log.total_anti_analysis_checks = anti_analysis

    def emit_json(self, output_path: str) -> None:
        """Write the complete log to a JSON file."""
        log_dict = asdict(self._log)
        with open(output_path, 'w') as f:
            json.dump(log_dict, f, indent=2, default=str)

    def emit_dict(self) -> Dict[str, Any]:
        """Return the log as a dictionary."""
        return asdict(self._log)

    def get_log(self) -> ChimeraLog:
        """Get the raw log object."""
        return self._log
