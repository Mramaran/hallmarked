"""Which jobs may feed reputation: canary jobs and offline (echo) jobs never do."""
from __future__ import annotations


def is_canary_job(job: dict) -> bool:
    """True when job.json carries a canary marker (the key's presence is what counts)."""
    return "canary" in job


def counts_for_reputation(job: dict) -> bool:
    return not is_canary_job(job) and job.get("offline") is not True
