"""Find out which events a changed Sigma rule stops or starts to catch."""

from sigma_shift.compare import Change, Example, compare
from sigma_shift.rules import Rule, RuleError, read_rules

__version__ = "0.1.0"
__all__ = ["Change", "Example", "Rule", "RuleError", "compare", "read_rules"]
