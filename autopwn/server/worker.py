"""Celery workers (T6.2): they run every queued scan — from the dashboard, the
HTTP API and the agent's start_scan in a lab workspace (T9.14). The agent's
single-tool calls (network_scan, template_scan, the browser, …) run in the API
process instead, in the student's workspace work/ folder.

    autopwnai server worker            # needs AUTOPWN_SERVER_REDIS and the same database as the API

Each worker opens the server database and runs queued scans from the
"scans" queue, one at a time per process (scans are long and rate-governed).
"""
from __future__ import annotations

from functools import cache

from .settings import ServerSettings

# Tasks are acknowledged when they finish (a worker that dies hands its scan back).
# Redis re-delivers an unacknowledged task after the visibility timeout (1 h by
# default), and full scans take longer: give them 12 h. A task that still
# arrives twice is refused by jobs.run_job (it claims the scan first).
VISIBILITY_TIMEOUT = 12 * 3600


@cache
def _celery(redis_url: str):
    from celery import Celery
    app = Celery("autopwn", broker=redis_url, backend=redis_url)
    app.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json",
                    task_acks_late=True, task_reject_on_worker_lost=True, worker_prefetch_multiplier=1,
                    task_default_queue="scans", broker_connection_retry_on_startup=True,
                    broker_transport_options={"visibility_timeout": VISIBILITY_TIMEOUT},
                    result_expires=7 * 86400)

    @app.task(name="autopwn.scan", bind=True, max_retries=0)
    def scan(self, scan_id: str) -> str:
        from .jobs import run_job
        result = run_job(_context(), scan_id)
        return result.status.value if result is not None else "missing"

    @app.task(name="autopwn.retest", bind=True, max_retries=0)
    def retest(self, row_id: int, by: str) -> str:
        from .jobs import run_retest
        return run_retest(_context(), row_id, by)["verdict"]

    return app


def celery_app(settings: ServerSettings):
    if not settings.redis_url:
        raise RuntimeError("workers need Redis: set AUTOPWN_SERVER_REDIS")
    return _celery(settings.redis_url)


@cache
def _context():
    from .context import ServerContext
    return ServerContext.open(ServerSettings.from_env())


def run_worker(settings: ServerSettings, *, concurrency: int = 2) -> None:
    app = celery_app(settings)
    app.worker_main(["worker", "-Q", "scans", "-c", str(concurrency), "-n", "autopwn@%h", "--loglevel", "INFO"])
