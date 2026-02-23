#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════════════╗
║                 CHIMERA RECONSTITUTION ENGINE                     ║
║                                                                   ║
║  Binary reconstitution framework for x86_64 ELF binaries.         ║
║  Performs deep semantic deconstruction, multi-layer obfuscation,   ║
║  and pristine reassembly into forensically sterile artifacts.      ║
║                                                                   ║
║  Modules:                                                         ║
║    1. ELF Deconstruction & Reassembly Core                        ║
║    2. Polymorphic Transformation Engine                            ║
║    3. Control Flow Obfuscation Suite                               ║
║    4. Data Protection & Runtime Keying                             ║
║    5. Anti-Analysis & Evasion Framework                            ║
║                                                                   ║
╚═══════════════════════════════════════════════════════════════════╝
"""

from __future__ import annotations
import argparse
import json
import logging
import os
import sys
import time
from typing import List, Optional

# ── Ensure the project root is in sys.path ───────────────────────────
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

# ── Imports ──────────────────────────────────────────────────────────
from ir.binary import ChimeraBinary
from frontend.elf_parser import ElfParser
from frontend.disassembler import FunctionRecovery
from frontend.liveness import LivenessAnalyzer
from passes.polymorph import PolymorphicEngine
from passes.cff import ControlFlowFlattener
from passes.opaque_pred import OpaquePredicateInjector
from passes.junk_insert import JunkInserter
from passes.data_protect import DataProtector
from passes.key_derivation import KeyDerivationSynthesizer
from passes.anti_analysis import AntiAnalysisSynthesizer
from backend.layout import LayoutEngine
from backend.patcher import ReferencePatcher
from backend.emitter import ElfEmitter
from backend.validator import BinaryValidator
from utils.asm import KeystoneAssembler
from utils.logger import ChimeraLogger


# ── Banner ───────────────────────────────────────────────────────────
BANNER = r"""
   ▄████████    ▄█    █▄     ▄█    ▄▄▄▄███▄▄▄▄      ▄████████    ▄████████    ▄████████
  ███    ███   ███    ███   ███  ▄██▀▀▀███▀▀▀██▄   ███    ███   ███    ███   ███    ███
  ███    █▀    ███    ███   ███▌ ███   ███   ███   ███    █▀    ███    ███   ███    ███
  ███         ▄███▄▄▄▄███▄▄ ███▌ ███   ███   ███  ▄███▄▄▄      ▄███▄▄▄▄██▀   ███    ███
  ███        ▀▀███▀▀▀▀███▀  ███▌ ███   ███   ███ ▀▀███▀▀▀     ▀▀███▀▀▀▀▀   ▀███████████
  ███    █▄    ███    ███   ███  ███   ███   ███   ███    █▄  ▀███████████   ███    ███
  ███    ███   ███    ███   ███  ███   ███   ███   ███    ███   ███    ███   ███    ███
  ████████▀    ███    █▀    █▀    ▀█   ███   █▀    ██████████   ███    ███   ███    █▀
                                                                ███    ███
                          Binary Reconstitution Engine v1.0
                     ─────────────────────────────────────────
"""


def setup_logging(verbose: bool = False) -> None:
    """Configure logging for the pipeline."""
    level = logging.DEBUG if verbose else logging.INFO
    fmt = '%(asctime)s [%(levelname)-5s] %(name)s: %(message)s'
    logging.basicConfig(level=level, format=fmt, datefmt='%H:%M:%S')


def load_profile(profile_path: str) -> dict:
    """Load a target environment profile from JSON."""
    default_profile = {
        'key_derivation_markers': {
            'use_cpuid': True,
            'cpuid_leaves': [1, 7],
            'use_filesystem_marker': False,
            'use_mac_address': False,
        },
        'obfuscation': {
            'polymorph_intensity': 0.7,
            'cff_enabled': True,
            'cff_functions': [],
            'opaque_predicate_density': 0.3,
            'junk_insertion_ratio': 0.2,
        },
        'anti_analysis': {
            'anti_debug': True,
            'anti_vm': True,
            'timing_checks': True,
            'response_mode': 'divergent',
        },
        'data_protection': {
            'encrypt_strings': True,
            'encrypt_data': True,
            'cipher': 'AES-256-CBC',
        }
    }

    if profile_path and os.path.exists(profile_path):
        with open(profile_path, 'r') as f:
            loaded = json.load(f)
            # Deep merge
            for key in loaded:
                if key in default_profile and isinstance(default_profile[key], dict):
                    default_profile[key].update(loaded[key])
                else:
                    default_profile[key] = loaded[key]

    return default_profile


def run_pipeline(input_path: str, output_path: str,
                 profile_path: Optional[str] = None,
                 cff_functions: Optional[List[str]] = None,
                 log_path: Optional[str] = None,
                 verbose: bool = False) -> bool:
    """
    Execute the complete Chimera reconstitution pipeline.

    Returns True on success, False on failure.
    """
    start_time = time.time()
    logger = logging.getLogger('chimera')
    logger.info("=" * 60)
    logger.info("  CHIMERA RECONSTITUTION ENGINE")
    logger.info("=" * 60)
    logger.info(f"  Input:   {input_path}")
    logger.info(f"  Output:  {output_path}")
    logger.info(f"  Profile: {profile_path or 'default'}")
    logger.info("=" * 60)

    # ── Load profile ─────────────────────────────────────────────────
    profile = load_profile(profile_path)
    obf_config = profile.get('obfuscation', {})

    # ── Initialize logger ────────────────────────────────────────────
    chimera_log = ChimeraLogger(input_path, output_path,
                                 profile_path or 'default')

    # ── Initialize shared assembler ──────────────────────────────────
    assembler = KeystoneAssembler()

    # ═════════════════════════════════════════════════════════════════
    # PHASE 1: FRONTEND — Parse, Disassemble, Analyze
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 1] Frontend: ELF Deconstruction")
    logger.info("-" * 40)

    # 1a. Parse ELF structure
    parser = ElfParser()
    try:
        binary = parser.parse(input_path)
    except Exception as e:
        logger.error(f"  FATAL: Failed to parse input binary: {e}")
        return False

    binary.profile = profile

    # 1b. Recover functions and build CFGs
    recovery = FunctionRecovery()
    recovery.recover(binary)

    if not binary.functions:
        logger.error("  FATAL: No functions recovered from binary")
        return False

    # 1c. Mark critical functions for CFF
    if cff_functions:
        for func_name in cff_functions:
            func = binary.get_function_by_name(func_name)
            if func:
                func.mark_critical()
                logger.info(f"  Marked '{func_name}' as critical for CFF")
            else:
                logger.warning(f"  Function '{func_name}' not found for CFF")
    elif obf_config.get('cff_functions'):
        for func_name in obf_config['cff_functions']:
            func = binary.get_function_by_name(func_name)
            if func:
                func.mark_critical()

    # 1d. Liveness analysis
    liveness = LivenessAnalyzer()
    liveness.analyze(binary)

    logger.info(f"\n  Frontend Summary:")
    logger.info(f"  {binary.summary()}")

    # ═════════════════════════════════════════════════════════════════
    # PHASE 2: TRANSFORMATION PASSES
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 2] Transformation Pipeline")
    logger.info("-" * 40)

    # 2a. Polymorphic substitution
    poly_intensity = obf_config.get('polymorph_intensity', 0.7)
    poly_engine = PolymorphicEngine(assembler, intensity=poly_intensity)
    poly_engine.transform(binary, chimera_log)

    # 2b. Control flow flattening (critical functions only)
    if obf_config.get('cff_enabled', True):
        cff = ControlFlowFlattener(assembler)
        cff.transform(binary, chimera_log)

    # 2c. Opaque predicate injection
    pred_density = obf_config.get('opaque_predicate_density', 0.3)
    opaque = OpaquePredicateInjector(assembler, density=pred_density)
    opaque.transform(binary, chimera_log)

    # 2d. Junk code insertion
    junk_ratio = obf_config.get('junk_insertion_ratio', 0.2)
    junk = JunkInserter(assembler, ratio=junk_ratio)
    junk.transform(binary, chimera_log)

    # ═════════════════════════════════════════════════════════════════
    # PHASE 3: DATA PROTECTION
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 3] Data Protection & Runtime Keying")
    logger.info("-" * 40)

    data_config = profile.get('data_protection', {})
    if data_config.get('encrypt_strings', True):
        # 3a. Encrypt data references
        data_protector = DataProtector()
        data_protector.transform(binary, chimera_log)

        # 3b. Synthesize key derivation + decryption stub
        key_synth = KeyDerivationSynthesizer(assembler)
        decrypt_stub = key_synth.synthesize(
            binary, profile,
            data_protector.encryption_key,
            chimera_log
        )

        # 3c. Run the decryption stub through polymorphic engine
        if decrypt_stub:
            logger.info("  Running decryption stub through polymorphic engine...")
            poly_engine._transform_function(decrypt_stub, chimera_log)

    # ═════════════════════════════════════════════════════════════════
    # PHASE 4: ANTI-ANALYSIS
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 4] Anti-Analysis & Evasion Framework")
    logger.info("-" * 40)

    anti_config = profile.get('anti_analysis', {})
    if anti_config.get('anti_debug', True) or anti_config.get('anti_vm', True):
        anti = AntiAnalysisSynthesizer(assembler)
        anti_funcs = anti.synthesize(binary, profile, chimera_log)

        # Run anti-analysis stubs through polymorphic engine
        for func in anti_funcs:
            poly_engine._transform_function(func, chimera_log)

    # ═════════════════════════════════════════════════════════════════
    # PHASE 5: BACKEND — Layout, Patch, Emit
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 5] Backend: ELF Reassembly")
    logger.info("-" * 40)

    # 5a. Compute layout
    layout = LayoutEngine(assembler)
    layout.compute_layout(binary)

    # 5b. Patch references
    patcher = ReferencePatcher(assembler)
    patcher.patch(binary, chimera_log)

    # 5c. Emit binary
    emitter = ElfEmitter()
    success = emitter.emit(binary, output_path, chimera_log)

    if not success:
        logger.error("  FATAL: Binary emission failed")
        return False

    # ═════════════════════════════════════════════════════════════════
    # PHASE 6: VALIDATION
    # ═════════════════════════════════════════════════════════════════
    logger.info("\n[Phase 6] Post-Emission Validation")
    logger.info("-" * 40)

    validator = BinaryValidator()
    is_valid, errors = validator.validate(binary, output_path)

    # ═════════════════════════════════════════════════════════════════
    # FINALIZATION
    # ═════════════════════════════════════════════════════════════════
    elapsed = time.time() - start_time

    # Update log summary
    chimera_log.set_summary_stats(
        functions=binary.total_functions(),
        instrs_before=sum(f.original_size for f in binary.functions.values()),
        instrs_after=binary.total_instructions(),
        data_refs=len([r for r in binary.data_refs if r.encrypted]),
        anti_analysis=len(binary.synthetic_functions),
    )

    # Log address mappings
    for func in binary.functions.values():
        if func.new_addr:
            chimera_log.log_address_mapping(
                func.name, func.original_addr, func.new_addr, 'function'
            )

    # Emit JSON log
    if log_path:
        chimera_log.emit_json(log_path)
        logger.info(f"  Audit log written: {log_path}")

    logger.info("\n" + "=" * 60)
    logger.info("  RECONSTITUTION COMPLETE")
    logger.info("=" * 60)
    logger.info(f"  Output:     {output_path}")
    logger.info(f"  Size:       {os.path.getsize(output_path)} bytes")
    logger.info(f"  Valid:      {'YES' if is_valid else 'NO (' + str(len(errors)) + ' errors)'}")
    logger.info(f"  Functions:  {binary.total_functions()}")
    logger.info(f"  Elapsed:    {elapsed:.2f}s")
    logger.info(f"  Transforms: {len(binary.transform_log)}")
    if log_path:
        logger.info(f"  Log:        {log_path}")
    logger.info("=" * 60)

    return is_valid


def main():
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description='Chimera Reconstitution Engine - Binary obfuscation framework',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --input ./target --output ./target.sanitized.elf
  %(prog)s --input ./implant --cff-functions main,handle_c2,exfil_data
  %(prog)s --input ./payload --profile profiles/target.json --log audit.json -v
        """
    )

    parser.add_argument('--input', '-i', required=True,
                       help='Path to input x86_64 ELF binary')
    parser.add_argument('--output', '-o',
                       help='Path for output binary (default: [input].sanitized.elf)')
    parser.add_argument('--profile', '-p',
                       help='Path to target environment profile JSON')
    parser.add_argument('--cff-functions', '-c',
                       help='Comma-separated list of functions to apply CFF')
    parser.add_argument('--log', '-l',
                       help='Path for JSON audit log output')
    parser.add_argument('--verbose', '-v', action='store_true',
                       help='Enable verbose logging (debug level)')
    parser.add_argument('--no-banner', action='store_true',
                       help='Suppress the ASCII banner')

    args = parser.parse_args()

    # Setup
    setup_logging(args.verbose)

    if not args.no_banner:
        print(BANNER)

    # Validate input
    if not os.path.exists(args.input):
        print(f"[ERROR] Input file not found: {args.input}", file=sys.stderr)
        sys.exit(1)

    # Default output name
    if not args.output:
        base = os.path.splitext(os.path.basename(args.input))[0]
        output_dir = os.path.dirname(os.path.abspath(args.input))
        args.output = os.path.join(output_dir, f"{base}.sanitized.elf")

    # Default log name
    if not args.log:
        args.log = os.path.splitext(args.output)[0] + '.chimera_log.json'

    # Parse CFF functions
    cff_funcs = None
    if args.cff_functions:
        cff_funcs = [f.strip() for f in args.cff_functions.split(',')]

    # Run pipeline
    success = run_pipeline(
        input_path=args.input,
        output_path=args.output,
        profile_path=args.profile,
        cff_functions=cff_funcs,
        log_path=args.log,
        verbose=args.verbose,
    )

    sys.exit(0 if success else 1)


if __name__ == '__main__':
    main()
