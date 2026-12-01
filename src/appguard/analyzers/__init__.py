"""AppGuard analyzer registry."""

from appguard.analyzers.dependencies import DependencyAnalyzer
from appguard.analyzers.secrets import SecretAnalyzer
from appguard.analyzers.static_rules import StaticRulesAnalyzer
from appguard.analyzers.surface import AttackSurfaceAnalyzer

__all__ = [
    "AttackSurfaceAnalyzer",
    "DependencyAnalyzer",
    "SecretAnalyzer",
    "StaticRulesAnalyzer",
]
