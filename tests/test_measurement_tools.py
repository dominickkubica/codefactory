"""The measurement tools measure the code they're told to: tools/corpus.py's export_with, and phase timings."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import corpus  # noqa: E402


class ExportWithTest(unittest.TestCase):
    def test_a_folder_without_codefactory_is_refused(self):
        # `python -c` imports from the folder it runs in, ahead of PYTHONPATH: heldout.py once measured the working
        # tree instead of the commit it was given. export_with asserts which codefactory was imported.
        from corpus import export_with

        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
            done = export_with(Path(d), repo, Path(d) / "out.json", Path(d) / "out.prof", timeout=120)
            self.assertNotEqual(done.returncode, 0)
            self.assertFalse((Path(d) / "out.json").exists())

    def test_this_checkout_is_accepted(self):
        from corpus import export_with

        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "repo"
            repo.mkdir()
            (repo / "a.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            done = export_with(ROOT, repo, Path(d) / "out.json", Path(d) / "out.prof", timeout=120)
            self.assertEqual(done.returncode, 0, done.stderr[-400:])
            self.assertIn("timings", (Path(d) / "out.prof").read_text(encoding="utf-8"))


def _running(pid: int) -> bool:
    """Alive and not a zombie (a killed child whose parent died waits as one until PID 1 reaps it)."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().split()[2] != "Z"
    except OSError:
        return False


class TimeoutTest(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "process groups and /proc: Linux")
    def test_a_timeout_ends_the_children_too(self):
        # (killing only the Python process left the TypeScript analyzer's Node processes running for half an hour):
        # a Python process that starts a long-lived child of its own, like the analyzer starting Node
        import subprocess

        from corpus import kill_group

        starts_child = ("import subprocess, sys, time\n"
                        "p = subprocess.Popen(['sleep', '60'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
                        "open(sys.argv[1], 'w').write(str(p.pid))\ntime.sleep(60)\n")  # fmt: skip
        with tempfile.TemporaryDirectory() as d:
            pid_file = Path(d) / "child.pid"
            proc = subprocess.Popen([sys.executable, "-c", starts_child, str(pid_file)], start_new_session=True,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)  # fmt: skip
            for _ in range(100):
                if pid_file.exists() and pid_file.read_text().strip():
                    break
                time.sleep(0.05)
            child = int(pid_file.read_text())
            try:
                kill_group(proc)
                time.sleep(0.2)
                self.assertFalse(_running(child))
            finally:
                if _running(child):
                    os.kill(child, 9)


class TimingTest(unittest.TestCase):
    def test_phases_add_up_and_sort_slowest_first(self):
        from codefactory import timing

        timing.reset()
        with timing.phase("fast"):
            pass
        for _ in range(2):
            with timing.phase("slow"):
                time.sleep(0.01)
        got = timing.report()
        self.assertEqual(list(got), ["slow", "fast"])
        self.assertGreaterEqual(got["slow"], 0.02)
        timing.reset()


if __name__ == "__main__":
    unittest.main()


class RoomTest(unittest.TestCase):
    """A run checks for disk and memory before it starts and before each analysis, and stops at once, saying why, when
    the machine runs out: a full disk failed 47 repositories one by one in round 10's gate."""

    def test_below_the_floor_stops_the_run(self):
        with mock.patch.object(corpus, "room", return_value=(2.0, 8.0)), self.assertRaises(corpus.OutOfRoom) as e:
            corpus.ensure_room("the test")
        self.assertIn("2.0 GB free on disk", str(e.exception))
        with mock.patch.object(corpus, "room", return_value=(50.0, 8.0)):
            corpus.ensure_room("the test")  # (room enough: nothing raised)

    def test_a_failure_for_want_of_room_is_told_apart(self):
        def done(rc, err):
            return subprocess.CompletedProcess([], rc, "", err)

        self.assertTrue(corpus.out_of_room(done(1, "OSError: [Errno 28] No space left on device")))
        self.assertTrue(corpus.out_of_room(done(-9, "")))  # (the kernel's OOM killer)
        self.assertTrue(corpus.out_of_room(done(1, "FATAL ERROR: Reached heap limit ... JavaScript heap out of memory")))
        self.assertFalse(corpus.out_of_room(done(1, "SyntaxError: invalid syntax")))
        self.assertFalse(corpus.out_of_room(done(0, "No space left on device")))

    def test_a_tool_stops_with_the_reason(self):
        def main():
            raise corpus.OutOfRoom("analyzing x: 1.0 GB free on disk")

        err = io.StringIO()
        with mock.patch.object(corpus, "room", return_value=(50.0, 8.0)), contextlib.redirect_stderr(err):
            self.assertEqual(3, corpus.guarded(main))
        self.assertIn("STOPPED, out of room", err.getvalue())


class SpeedRetryTest(unittest.TestCase):
    """A repository over its budget is timed once more, warm: a cold cache after a restart passes, a real slowdown
    still fails (gymlift 18 s cold, 8.8 s warm, against 11.9 s)."""

    def run_check(self, times: list[float]) -> int:
        import speed

        runs = iter({"seconds": t, "phases": {}, "peak_mb": 100} for t in times)
        with (
            mock.patch.object(speed, "QUICK", ["r"]),
            mock.patch.object(speed, "checkout", lambda n: Path("/x")),
            mock.patch.object(speed, "local_repos", lambda: {}),
            mock.patch.object(speed, "ceiling", lambda p: 120),
            mock.patch.object(speed, "load", lambda p: {"r": {"seconds": 10.0, "phases": {}}}),
            mock.patch.object(speed, "share_memory", lambda n: None),
            mock.patch.object(speed, "time_one", lambda p: dict(next(runs))),
            mock.patch.object(speed.os, "getloadavg", lambda: (0.1, 0.1, 0.1)),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return speed.check(mock.Mock(set="quick"))

    def test_cold_then_warm_passes(self):
        self.assertEqual(self.run_check([18.0, 9.0]), 0)

    def test_slow_both_times_fails(self):
        self.assertEqual(self.run_check([18.0, 17.5]), 1)
