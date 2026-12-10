#!/usr/bin/env python3
"""Regression tests for consumers/smda_mcrit/mcrit_wait.py.

    .venv/bin/python tests/consumers/test_mcrit_wait.py

The case behind it: an MCRIT worker OOM-killed mid-match leaves its job started with
frozen progress forever, and McritClient.awaitResult waited 2.5 days on it (win.funksec,
2026-10-20). A fake clock makes every case run instantly, with no server.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__)))), "consumers", "smda_mcrit"))
import mcrit_wait  # noqa: E402


class Job:
    def __init__(self, started=None, progress=0, result=None, failed=False):
        self.started_at, self.progress, self.result = started, progress, result
        self.finished_at = None
        self.is_terminated, self.is_failed = False, failed


class Client:
    """Serves a scripted sequence of job states, then repeats the last one."""
    def __init__(self, states):
        self.states, self.calls = states, 0
    def getJobData(self, job_id):
        job = self.states[min(self.calls, len(self.states) - 1)]
        self.calls += 1
        return job
    def getResult(self, result_id, compact=False):
        return {"result": result_id}


class Clock:
    def __init__(self): self.t = 0.0
    def now(self): return self.t
    def sleep(self, s): self.t += s


def run(states, **kw):
    clock = Clock()
    return mcrit_wait.await_job(Client(states), "j1", sleep_time=60, clock=clock.now,
                                sleep=clock.sleep, **kw)


def test_finished_job_returns_result():
    assert run([Job(), Job(started="t0", progress=5), Job(started="t0", result="r1")],
               stall=600, timeout=0) == {"result": "r1"}


def test_dead_worker_stalls_out():
    # started, progress frozen at 3: the funksec shape
    try:
        run([Job(), Job(started="t0", progress=3)], stall=600, timeout=0)
    except mcrit_wait.McritJobStalled as e:
        assert "no progress for 600s" in str(e) and "docker logs" in str(e)
    else:
        raise AssertionError("a frozen started job must raise")


def test_progress_resets_the_stall_clock():
    # 30 polls of 60 s, progress moving each time: 1800 s total, never 600 s unchanged
    states = [Job(started="t0", progress=i) for i in range(30)] + [Job(started="t0", result="r")]
    assert run(states, stall=600, timeout=0) == {"result": "r"}


def test_queued_job_never_stalls():
    # not started yet: the stall limit must not fire, however long the queue
    states = [Job() for _ in range(100)] + [Job(started="t0", result="r")]
    assert run(states, stall=600, timeout=0) == {"result": "r"}


def test_overall_timeout():
    try:
        run([Job()], stall=0, timeout=3600)
    except mcrit_wait.McritJobStalled as e:
        assert "MATCHPLATE_MCRIT_TIMEOUT" in str(e)
    else:
        raise AssertionError("timeout must raise")


def test_failed_job_raises():
    try:
        run([Job(started="t0", failed=True)], stall=600, timeout=0)
    except mcrit_wait.McritJobStalled as e:
        assert "failed" in str(e)
    else:
        raise AssertionError("a failed job must raise, not return getResult(None)")


def test_env_defaults_and_disable():
    os.environ["MATCHPLATE_MCRIT_STALL"] = "0"
    try:
        # stall disabled: a frozen job is still waited on until the timeout ends it
        try:
            run([Job(started="t0", progress=1)], timeout=7200)
        except mcrit_wait.McritJobStalled as e:
            assert "MATCHPLATE_MCRIT_TIMEOUT" in str(e)
    finally:
        del os.environ["MATCHPLATE_MCRIT_STALL"]


def test_exit_on_stall_returns_8():
    def main():
        raise mcrit_wait.McritJobStalled("x")
    assert mcrit_wait.exit_on_stall(main)() == 8


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            try:
                fn(); print("ok  ", name)
            except Exception as e:  # noqa: BLE001
                fails += 1; print("FAIL", name, repr(e))
    sys.exit(1 if fails else 0)
