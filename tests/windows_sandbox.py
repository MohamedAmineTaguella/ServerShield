"""Run in-memory tests where Windows denies asyncio's local wakeup socket."""
import asyncio
import faulthandler
import selectors
import time
import unittest


class MemorySelector(selectors.SelectSelector):
    def select(self, timeout: float | None = None) -> list:
        if self.get_map():
            raise RuntimeError("This test needs a real event loop")
        time.sleep(min(timeout or 0, 0.001))
        return []


class MemoryLoop(asyncio.SelectorEventLoop):
    def __init__(self) -> None:
        super().__init__(MemorySelector())

    def _write_to_self(self) -> None:
        # Polling replaces cross-thread wakeups on this test loop.
        return None

    def _make_self_pipe(self) -> None:
        self._ssock = self._csock = None

    def _close_self_pipe(self) -> None:
        if self._ssock or self._csock:
            raise RuntimeError("Unexpected socket on the memory loop")


class Policy(asyncio.WindowsSelectorEventLoopPolicy):
    def new_event_loop(self) -> MemoryLoop:
        return MemoryLoop()


if __name__ == "__main__":
    faulthandler.dump_traceback_later(30, exit=True)
    asyncio.set_event_loop_policy(Policy())
    suite = unittest.defaultTestLoader.discover("tests")
    raise SystemExit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
