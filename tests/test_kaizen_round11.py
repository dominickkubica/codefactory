"""Round 11's fixes, from round 10's labels (unused code: 5 right of 12 on 1,019 locations, the largest count).

- A function named by its import path in a string is used: frappe's hooks.py registers scheduler jobs and permission
  hooks as "frappe.automation_engine.drainer.purge_queue"; Django settings, Celery and entry points ("pkg.cli:main")
  do the same.
- A Python method named `on_<event>` / `_on_<event>` is an event handler the framework calls by name (Textual's
  message pump dispatched `OptionList._on_resize` and `TabbedContent._on_tabs_tab_activated`).
"""

import unittest
from pathlib import Path
from unittest import mock

from codefactory.cli import build
from tests.test_large_repo import repo


def unused(files: dict) -> set[str]:
    return {f.target.split("::")[-1] for f in build(repo(files), cache=False).flags if f.kind == "unused"}


class DottedPathTest(unittest.TestCase):
    def test_a_function_named_by_its_import_path_is_used(self):
        files = {
            "app/automation/drainer.py": "def purge_queue():\n    return 1\n\n\ndef orphan():\n    return 2\n",
            "app/hooks.py": 'scheduler_events = {"daily": ["app.automation.drainer.purge_queue"]}\n',
            "app/cli.py": "def main():\n    return 0\n\n\ndef leftover():\n    return 3\n",
            "setup.cfg": "[options.entry_points]\nconsole_scripts =\n    app = app.cli:main\n",
            "pyproject.toml": '[project.scripts]\napp = "app.cli:main"\n',
        }
        found = unused(files)
        self.assertNotIn("purge_queue", found)
        self.assertIn("orphan", found)  # (nothing names it)
        self.assertIn("leftover", found)


class ReexportTest(unittest.TestCase):
    def test_what_a_packages_init_imports_is_its_api(self):
        files = {
            "lib/sql/expression.py": "def extract(field, expr):\n    return (field, expr)\n\n\ndef _scratch():\n    return 0\n",
            "lib/__init__.py": "from .sql.expression import extract as extract\nfrom .sql.expression import (\n    extract,\n)\n",
            "lib/other.py": "def helper_nobody_imports():\n    return 1\n",
        }  # fmt: skip
        found = unused(files)
        self.assertNotIn("extract", found)
        self.assertIn("helper_nobody_imports", found)


class CachedLookupTest(unittest.TestCase):
    def test_a_cached_function_in_a_loop_is_not_a_query_per_item(self):
        files = {
            "app/state.py": "import functools\nimport requests\nimport frappe\n\n\n@frappe.request_cache\n"
                            "def disabled_modules():\n    return requests.get('https://api.test/modules').json()\n\n\n"
                            "@functools.lru_cache(maxsize=None)\ndef settings():\n    return requests.get('https://api.test/s').json()\n\n\n"
                            "def module_row(name):\n    return requests.get('https://api.test/m/' + name).json()\n",
            "app/meta.py": "from app.state import disabled_modules, module_row, settings\n\n\n"
                           "def hidden(fields):\n    for f in fields:\n        disabled_modules()\n        settings()\n\n\n"
                           "def rows(names):\n    for n in names:\n        module_row(n)\n",
        }  # fmt: skip
        g = build(repo(files), cache=False)
        looped = {f.target.split("::")[-1] for f in g.flags if f.kind == "io_in_loop"}
        self.assertNotIn("hidden", looped)
        self.assertIn("rows", looped)  # (an uncached query helper, once per name)
        # (it still does I/O, once: other checks, untested important code among them, keep seeing that; mealie's
        # _seed_unit_keys under @cache, caught by the golden diff)
        fn = next(f for f in g.functions if f.name == "settings")
        self.assertTrue(fn.cached and fn.io)


class EventHandlerTest(unittest.TestCase):
    def test_on_event_methods_are_called_by_the_framework(self):
        files = {
            "app/widgets.py": "class Options(Widget):\n    def _on_resize(self, event):\n        self.refresh()\n\n"
                              "    def on_mount(self):\n        self.load()\n\n"
                              "    def _stale_helper(self):\n        return 1\n",
            "app/main.py": "from app.widgets import Options\n\nOptions()\n",
        }  # fmt: skip
        found = unused(files)
        self.assertNotIn("Options._on_resize", found)
        self.assertNotIn("Options.on_mount", found)
        self.assertIn("Options._stale_helper", found)


def _length(root: str, rel: str) -> dict:
    return {"n": len((Path(root) / rel).read_text())}


class WorkerStartTest(unittest.TestCase):
    """Workers start from a clean server process, not a fork of this multi-threaded one (a fork can copy a lock
    another thread holds and wait on it forever: a gate's 8.9 s analysis sat 30 minutes)."""

    def test_workers_dont_fork_a_threaded_process(self):
        import multiprocessing

        from codefactory.analyzers.parallel import pool_context

        if "forkserver" in multiprocessing.get_all_start_methods():
            self.assertEqual("forkserver", pool_context().get_start_method())

    def test_a_parallel_run_works_that_way(self):
        from codefactory.analyzers import parallel

        root = repo({f"f{i}.py": "x" * i for i in range(80)})
        items = [(f"f{i}.py", (str(root), f"f{i}.py")) for i in range(80)]
        with mock.patch.object(parallel, "workers", return_value=2):
            out = parallel.run(root, "t", items, _length, cache=False)
        self.assertEqual({f"f{i}.py": {"n": i} for i in range(1, 80)} | {"f0.py": {"n": 0}}, out)


if __name__ == "__main__":
    unittest.main()
