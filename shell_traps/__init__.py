"""Scan shell scripts for the mistakes that don't error, they
just do something else."""

from .cli import Finding, __version__, main, scan_file, scan_text

__all__ = ["scan_text", "scan_file", "main", "Finding",
           "__version__"]
