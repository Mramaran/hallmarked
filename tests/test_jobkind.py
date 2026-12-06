from hallmarked.jobkind import counts_for_reputation, is_canary_job


def test_canary_jobs_are_recognised_and_never_count():
    for kind in ("worker", "clean", "judge"):
        job = {"canary": kind, "offline": False}
        assert is_canary_job(job) and not counts_for_reputation(job)


def test_offline_jobs_never_count_and_real_jobs_do():
    assert not counts_for_reputation({"offline": True})
    assert not is_canary_job({"offline": True})
    assert counts_for_reputation({"offline": False})
    assert not is_canary_job({"offline": False})


def test_missing_offline_key_is_not_trusted_as_real():
    assert counts_for_reputation({"offline": False, "id": "x"})
    assert not counts_for_reputation({"canary": None})  # key present at all means canary
