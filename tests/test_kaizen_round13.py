"""Test reach through registrations (round 12's wrong "no test reaches it" labels): the language or framework looks the
function up by a name or a key at run time. Each case has a look-alike that stays unreached."""

import unittest

from tests.test_kaizen_round12 import reached


class PrefixLookupTest(unittest.TestCase):
    def test_getattr_with_a_prefix_runs_the_methods_with_it(self):
        files = {  # shuup: OrderEditView.dispatch_command -> getattr(self, "handle_%s" % command)
            "app/views.py": "class EditView:\n    def dispatch(self, request):\n"
                            "        handler = getattr(self, 'handle_%s' % request.GET['command'])\n        return handler(request)\n\n"
                            "    def handle_finalize(self, request):\n        return Order.objects.create(x=1)\n\n"
                            "    def render_report(self, request):\n        return Order.objects.all()\n\n\n"
                            "class OtherView:\n    def lookup(self, cmd):\n        return getattr(self, 'do_%s' % cmd)()\n\n"
                            "    def do_purge(self):\n        return Order.objects.delete()\n",
            "tests/test_edit.py": "from app.views import EditView\n\n\ndef test_finalize():\n"
                                  "    EditView().dispatch(rf.get('/?command=finalize'))\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("EditView.handle_finalize", found)
        self.assertNotIn("EditView.render_report", found)  # (no prefix)
        self.assertNotIn("OtherView.do_purge", found)  # (the lookup itself never runs)


class SignalTest(unittest.TestCase):
    def test_a_signal_handler_runs_when_a_test_saves_its_sender(self):
        files = {  # shuup: post_save.connect(handle_manufacturer_post_save, sender=Manufacturer)
            "app/signal_handlers.py": "from django.db.models.signals import post_save\n\n\n"
                                      "def handle_manufacturer_post_save(sender, instance, **kw):\n"
                                      "    Cache.objects.filter(m=instance).delete()\n\n\n"
                                      "def handle_archive_post_save(sender, instance, **kw):\n"
                                      "    Cache.objects.filter(a=instance).delete()\n\n\n"
                                      "post_save.connect(handle_manufacturer_post_save, sender=Manufacturer)\n"
                                      "post_save.connect(handle_archive_post_save, sender=Archive)\n",
            "tests/test_filters.py": "def test_manufacturer():\n    Manufacturer.objects.create(name='x')\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("handle_manufacturer_post_save", found)
        self.assertNotIn("handle_archive_post_save", found)


class DispatchByClassTest(unittest.TestCase):
    def test_an_implementation_registered_for_a_class_runs_when_it_is_used(self):
        files = {  # alembic: @Operations.implementation_for(ops.ExecuteSQLOp) def execute_sql
            "alembic/toimpl.py": "from . import ops\n\n\n@Operations.implementation_for(ops.ExecuteSQLOp)\n"
                                 "def execute_sql(operations, operation):\n    return operations.impl.execute(operation.sqltext)\n\n\n"
                                 "@Operations.implementation_for(ops.DropTableOp)\n"
                                 "def drop_table(operations, operation):\n    return operations.impl.drop_table(operation.name)\n",
            "tests/test_op.py": "from alembic.ops import ExecuteSQLOp\n\n\ndef test_execute():\n"
                                "    op.invoke(ExecuteSQLOp('SELECT 1'))\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("execute_sql", found)
        self.assertNotIn("drop_table", found)


class ImportedByNameTest(unittest.TestCase):
    def test_a_module_a_test_imports_by_a_built_name(self):
        files = {  # typer: import_module(f"docs_src.arguments.default.{request.param}") over pytest.param names
            "docs_src/arguments/default/tutorial001.py": "app = typer.Typer()\n\n\n@app.command()\n"
                                                         "def main(name: str):\n    print(open(name).read())\n",
            "docs_src/arguments/default/tutorial002.py": "app = typer.Typer()\n\n\n@app.command()\n"
                                                         "def main(name: str):\n    print(open(name).read())\n",
            "tests/test_default.py": "import importlib\n\n\n@pytest.fixture(params=[pytest.param('tutorial001')])\n"
                                     "def mod(request):\n"
                                     "    return importlib.import_module(f'docs_src.arguments.default.{request.param}')\n\n\n"
                                     "def test_call(mod):\n    runner.invoke(mod.app)\n",
        }  # fmt: skip
        found = {fid for fid in reached_ids(files)}
        self.assertIn("docs_src/arguments/default/tutorial001.py::main", found)
        self.assertNotIn("docs_src/arguments/default/tutorial002.py::main", found)


class ConcatenatedUrlTest(unittest.TestCase):
    def test_a_url_the_test_finishes_by_concatenation(self):
        files = {  # wallabag: $this->submitAction($crawler, '/atom/item/save/' . $item->getId())
            "app/views.py": "from flask import Flask\napp = Flask(__name__)\n\n\n"
                            "@app.route('/atom/item/save/<int:id>', methods=['POST'])\n"
                            "def save_item(id):\n    return db.session.commit()\n\n\n"
                            "@app.route('/atom/item/delete/<int:id>', methods=['POST'])\n"
                            "def delete_item(id):\n    return db.session.delete(id)\n\n\n"
                            "@app.route('/api/<int:id>')\ndef api_item(id):\n    return db.session.get(id)\n",
            "tests/test_feed.py": "def test_save(client):\n    client.post('/atom/item/save/' + str(item.id))\n"
                                  "    client.get('/api/' + str(1))\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("save_item", found)
        self.assertNotIn("delete_item", found)
        self.assertNotIn("api_item", found)  # (one literal segment stands for too much)


def reached_ids(files: dict) -> set[str]:
    from codefactory.cli import build
    from codefactory.review import Review
    from tests.test_large_repo import repo

    root = repo(files)
    return set(Review(build(root, cache=False).to_dict(), root).reached)


class PooledHintsTest(unittest.TestCase):
    def test_checks_under_60_percent_right_pooled_are_hints(self):
        from codefactory.review import HINT

        for title in ("Queries or requests inside loops (N+1) in 3 places", "Privileged containers or the host's network (docker-compose)",
                      "`rm -rf` on a variable that may be empty", "Passwords written into docker-compose",
                      "Possible retain cycles: closures kept by self that capture it",
                      "Important code no test reaches (4 functions)", "Container runs as root"):  # fmt: skip
            self.assertTrue(HINT.match(title), title)
        for title in ("Shell commands built at runtime", "Personal data in unencrypted storage"):  # (round 13 pooled in)
            self.assertTrue(HINT.match(title), title)
        for title in ("Network calls without a timeout", "Copied logic in 2 groups", "Personal data written to logs",
                      "File or program operations inside loops in 2 places", "TLS certificate checks turned off",
                      "HTTP servers without timeouts (Go)"):  # fmt: skip
            self.assertFalse(HINT.match(title), title)  # (60% or better: still counted)


if __name__ == "__main__":
    unittest.main()
