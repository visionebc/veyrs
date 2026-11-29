"""`veyrs soar-worker`: the playbook executor loop (veyrs-soar-worker.service).

Why a unit and not only a job: the jobs timer ticks once a minute, and a
phishing triage or an approval that resumes a minute late is a minute an
analyst waits. The worker polls every `VEYRS_SOAR_WORKER_INTERVAL` seconds
(default 15), executes due runs of every tenant, and exits on SIGTERM after
the step in progress. It stands down (sleeps) while the module is off; the
unit's ExecCondition keeps it from even starting then.
"""
from __future__ import annotations

import logging
import os
import signal
import time

log = logging.getLogger("veyrs.soar.worker")
_stop = False


def _handle(signum, frame) -> None:  # noqa: ANN001
    global _stop
    _stop = True


def run_cli(args=None) -> int:  # noqa: ANN001
    from ... import modules
    from . import jobs

    interval = max(2, int(os.environ.get("VEYRS_SOAR_WORKER_INTERVAL", "15")))
    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    log.info("soar worker started (every %s s)", interval)
    while not _stop:
        started = time.monotonic()
        try:
            if modules.is_enabled("soar"):
                result = jobs.executor()
                if not result.startswith("0 advanced, 0 killed"):
                    log.info("tick: %s", result)
        except Exception:  # noqa: BLE001 - a database blip must not kill the worker
            log.exception("soar worker tick failed")
        while not _stop and time.monotonic() - started < interval:
            time.sleep(0.5)
    log.info("soar worker stopped")
    return 0
