"""Runs each activity review in a process of its own.

Reviewing means parsing whatever an agent printed and what a model answers. If that crashes or runs out of memory, only this
process ends: Hilait stays unlocked and terminals stay open. It gets one session as JSON lines through a pipe, plus the
model settings with that provider's API key. It never gets the data keys, opens no Hilait file and writes nothing to disk.

    to the process      {job}, {record}, {record}, …, {"end": true}
    from the process    {"progress": text}…, then {"result": scores or null} or {"error": text, "kind": …}
"""

from __future__ import annotations

import asyncio
import itertools
import json
import os
import subprocess
import sys
import threading
from typing import Callable, Iterable, Iterator

MEMORY_LIMIT = 768 * 1024 * 1024  # address space (Linux); a review needs far less
COMMAND = [sys.executable, "-I", "-m", "hilait.review_worker"]  # -I: load nothing from the current folder


class ReviewProcessError(ValueError):
    """The review process ended without an answer."""


# -- in Hilait ---------------------------------------------------------------------------------
async def score(job: dict, records: Iterable[dict], update: Callable[[str], None]) -> dict | None:
    """The same as review.score(), in a new process. Cancelling it ends the process."""
    loop = asyncio.get_running_loop()
    review = _Review()
    work = loop.run_in_executor(None, review.run, job, records, lambda text: loop.call_soon_threadsafe(update, text))
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        review.stop()
        work.add_done_callback(lambda done: done.cancelled() or done.exception())  # already reported as cancelled
        raise


class _Review:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.process: subprocess.Popen | None = None
        self.stopped = False
        self.problem: Exception | None = None  # reading the log failed here, in Hilait

    def stop(self) -> None:
        with self.lock:
            self.stopped = True
            if self.process and self.process.poll() is None:
                self.process.kill()

    def run(self, job: dict, records: Iterable[dict], update: Callable[[str], None]) -> dict | None:
        with self.lock:
            if self.stopped:
                raise ReviewProcessError("The review was stopped.")
            self.process = process = subprocess.Popen(
                COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        feeder = threading.Thread(target=self._feed, args=(process, job, records), daemon=True)
        feeder.start()
        answer = None
        try:
            for line in process.stdout:
                message = json.loads(line)
                if "progress" in message:
                    update(message["progress"])
                else:
                    answer = message
        except ValueError:
            answer = None  # it died in the middle of a line
        finally:
            if answer is None:
                self.stop()
            process.wait()
            feeder.join()
            for pipe in (process.stdin, process.stdout):
                try:
                    pipe.close()
                except OSError:
                    pass  # it ended before reading everything
        if self.problem:
            raise self.problem
        if answer is None:
            raise ReviewProcessError(f"The review process ended unexpectedly (code {process.returncode}). Hilait itself was not affected.")
        if "error" in answer:
            raise _exception(answer)
        return answer["result"]

    def _feed(self, process: subprocess.Popen, job: dict, records: Iterable[dict]) -> None:
        """One record at a time: the pipe holds this back until the process has read the last one."""
        items = itertools.chain([job], records, [{"end": True}])
        while True:
            try:
                item = next(items, None)
            except Exception as exc:  # the log could not be read
                self.problem = exc
                return self.stop()
            if item is None:
                return  # the pipe stays open: when Hilait dies, the process notices and ends too
            try:
                process.stdin.write(json.dumps(item).encode() + b"\n")
                process.stdin.flush()
            except OSError:
                return  # it ended, or has already answered, for example "too long"


def _exception(answer: dict) -> Exception:
    from .review import ReviewProviderError
    if answer["kind"] == "provider":
        return ReviewProviderError(answer["error"], fatal=answer["fatal"], payment=answer["payment"])
    if answer["kind"] == "missing":
        return KeyError(answer["error"])
    return ValueError(answer["error"])


# -- in the review process ---------------------------------------------------------------------
def _restrict() -> None:
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        if sys.platform == "linux":
            resource.setrlimit(resource.RLIMIT_AS, (MEMORY_LIMIT, MEMORY_LIMIT))
    except (ImportError, OSError, ValueError):
        pass
    try:  # if the whole server runs out of memory, this goes first
        with open("/proc/self/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError:
        pass


def _send(**message) -> None:
    sys.stdout.buffer.write(json.dumps(message).encode() + b"\n")
    sys.stdout.buffer.flush()


def _received() -> Iterator[dict]:
    for line in sys.stdin.buffer:
        item = json.loads(line)
        if item.get("end"):
            threading.Thread(target=_end_with_hilait, daemon=True).start()
            return
        yield item
    os._exit(1)  # Hilait ended before sending everything


def _end_with_hilait() -> None:
    # os.read, not sys.stdin: a thread waiting inside sys.stdin would block a normal exit.
    while os.read(0, 1024):
        pass
    os._exit(1)


def main() -> None:
    _restrict()
    from . import review
    try:
        items = _received()
        job = next(items)
        _send(result=asyncio.run(review.score(job, items, lambda text: _send(progress=text[-500:]))))
    except review.ReviewProviderError as exc:
        _send(error=str(exc), kind="provider", fatal=exc.fatal, payment=exc.payment)
    except KeyError as exc:
        _send(error=str(exc.args[0] if exc.args else exc), kind="missing")
    except ValueError as exc:
        _send(error=str(exc), kind="invalid")
    except MemoryError:
        _send(error="The review ran out of memory. Hilait itself was not affected.", kind="invalid")
    except Exception as exc:
        _send(error=f"The review failed unexpectedly ({type(exc).__name__}).", kind="invalid")
    sys.stdout.buffer.flush()
    os._exit(0)  # do not wait for the thread above


if __name__ == "__main__":
    main()
