"""Per-building-block probes: small known-answer experiments run against one OpenMinion home.

PROBE_PATHS lists the registered probes as "module:attribute" import paths (an instance, or a class
with a no-argument constructor). It is empty until probes are added; tests and callers may pass
their own paths to run_probes.
"""
from __future__ import annotations

from hallmarked.probes.base import (PROBE_STATUSES, Probe, ProbeContext, ProbeResult, load_probe,
                                    probe_path, run_probes)

PROBE_PATHS: list[str] = []

__all__ = ["PROBE_PATHS", "PROBE_STATUSES", "Probe", "ProbeContext", "ProbeResult", "load_probe",
           "probe_path", "run_probes"]
