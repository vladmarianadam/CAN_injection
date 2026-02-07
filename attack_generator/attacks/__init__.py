# Attack modules
from .base_attack import BaseAttack, AttackResult
from .injection_attack import InjectionAttack
from .dos_attack import DoSAttack
from .fuzzing_attack import FuzzingAttack
from .replay_attack import ReplayAttack
from .diagnostic_attack import DiagnosticAttack
from .masquerade_attack import MasqueradeAttack

__all__ = [
    'BaseAttack', 'AttackResult',
    'InjectionAttack', 'DoSAttack', 'FuzzingAttack',
    'ReplayAttack', 'DiagnosticAttack', 'MasqueradeAttack'
]
