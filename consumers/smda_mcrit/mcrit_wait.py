"""Wait for an MCRIT job without waiting forever.

McritClient.awaitResult polls until the job has a result, is terminated, or has failed.
A job whose worker dies mid-run is none of those. Its record keeps `started_at`, its
`progress` freezes, and the restarted worker never picks it up again. Measured on
2026-10-20 (win.funksec, run_sample.sh step 3b): MCRIT's worker was OOM-killed while
matching 139M MinHash candidates on a 31 GB host, and the client then waited 2.5 days.

guard(client) replaces client.awaitResult with await_job, which raises McritJobStalled
when either limit is hit:

  MATCHPLATE_MCRIT_STALL    seconds a started job may go without its progress, result
                            or state changing (default 7200)
  MATCHPLATE_MCRIT_TIMEOUT  seconds in total, including time queued (default 0 = none)

Either variable set to 0 disables that limit. The stall limit only runs once a worker has
started the job, so a long queue never trips it. Callers let the exception end the
process: a stalled job leaves nothing to resume.
"""
from __future__ import annotations

import os
import sys
import time

STALL_DEFAULT = 7200
TIMEOUT_DEFAULT = 0


class McritJobStalled(RuntimeError):
    pass


def _env_seconds(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


def _state(job) -> tuple:
    """Everything about a job that changes while a worker is alive."""
    return (getattr(job, "started_at", None), getattr(job, "progress", None),
            getattr(job, "result", None), getattr(job, "finished_at", None))


def await_job(client, job_id, sleep_time: float = 2, compact: bool = False,
              stall: int | None = None, timeout: int | None = None, clock=time.monotonic,
              sleep=time.sleep):
    if job_id is None:
        return None
    from mcrit.client.McritClient import (JobTerminatedError, isJobFailed,
                                          isJobFinishedTerminatedOrFailed, isJobTerminated)
    stall = _env_seconds("MATCHPLATE_MCRIT_STALL", STALL_DEFAULT) if stall is None else stall
    timeout = _env_seconds("MATCHPLATE_MCRIT_TIMEOUT", TIMEOUT_DEFAULT) if timeout is None else timeout
    start = clock()
    job = client.getJobData(job_id)
    last, changed = _state(job), start
    while not isJobFinishedTerminatedOrFailed(job):
        now = clock()
        if timeout and now - start > timeout:
            raise McritJobStalled(_message(job_id, job, f"not finished after {timeout}s "
                                           "(MATCHPLATE_MCRIT_TIMEOUT)"))
        if stall and getattr(job, "started_at", None) and now - changed > stall:
            raise McritJobStalled(_message(job_id, job, f"started, but no progress for "
                                           f"{stall}s (MATCHPLATE_MCRIT_STALL)"))
        sleep(sleep_time)
        job = client.getJobData(job_id)
        if _state(job) != last:
            last, changed = _state(job), clock()
    if isJobTerminated(job):
        raise JobTerminatedError
    if isJobFailed(job):
        raise McritJobStalled(_message(job_id, job, "failed on the MCRIT side (no attempts left)"))
    return client.getResult(job.result, compact=compact)


def _message(job_id, job, why: str) -> str:
    return (f"MCRIT job {job_id} {why}.\n"
            f"  progress={getattr(job, 'progress', '?')} started_at={getattr(job, 'started_at', '?')}\n"
            "  Most likely the MCRIT worker died mid-job, usually out of memory on a large match;\n"
            "  check the worker log for 'Killed': `docker logs matchplate-mcrit-worker` (deploy/mcrit.sh)\n"
            "  or `docker compose -f docker/compose.standalone.yml logs mcrit-worker`. The job will not resume.\n"
            "  See docs/SETUP.md, 'Memory'. Raise MATCHPLATE_MCRIT_STALL if the job was only slow.")


def guard(client):
    """Install await_job as client.awaitResult; returns the client."""
    client.awaitResult = lambda job_id, sleep_time=2, compact=False: await_job(
        client, job_id, sleep_time=sleep_time, compact=compact)
    return client


def guarded_client(server: str):
    from mcrit.client.McritClient import McritClient
    return guard(McritClient(mcrit_server=server))


def exit_on_stall(fn):
    """Decorator for a main(): turn McritJobStalled into a clear message and exit code 8."""
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except McritJobStalled as e:
            print(f"\n!! {e}", file=sys.stderr)
            return 8
    return wrapper
