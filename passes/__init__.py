"""Chimera Passes Package - Transformation Pipeline"""

from passes.polymorph import PolymorphicEngine
from passes.cff import ControlFlowFlattener
from passes.opaque_pred import OpaquePredicateInjector
from passes.junk_insert import JunkInserter
from passes.data_protect import DataProtector
from passes.key_derivation import KeyDerivationSynthesizer
from passes.anti_analysis import AntiAnalysisSynthesizer

__all__ = [
    'PolymorphicEngine', 'ControlFlowFlattener',
    'OpaquePredicateInjector', 'JunkInserter',
    'DataProtector', 'KeyDerivationSynthesizer',
    'AntiAnalysisSynthesizer',
]
