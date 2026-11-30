"""Nmap NSE integration for authorized network scanning.

This package provides controlled Nmap scanning with explicit script safety
classes, scope enforcement, and evidence-backed finding correlation.

Modules:
    scripts: Curated NSE script catalog with safety classes
    parser: Nmap XML output parsing
    runner: Nmap execution with scope, timeout and output capture
    correlate: Convert NSE results into validated findings
"""

from scanner.nmap.scripts import (
    SAFE_SCRIPTS,
    INTRUSIVE_SCRIPTS,
    DANGEROUS_SCRIPTS,
    SCRIPT_CATALOG,
    ScriptSpec,
    classify_script,
    is_script_allowed,
    validate_script_list,
)

__all__ = [
    "SAFE_SCRIPTS", "INTRUSIVE_SCRIPTS", "DANGEROUS_SCRIPTS",
    "SCRIPT_CATALOG", "ScriptSpec", "classify_script",
    "is_script_allowed", "validate_script_list",
]
