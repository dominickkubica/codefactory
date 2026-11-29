"""Test reach, from the wrong "no test reaches it" labels of rounds 1-11 (55 of 112 wrong; round 11: 3 right of 12 on
1,197 locations). Each case is a way tests run code that the call graph doesn't link, and next to it a look-alike that
stays unreached.
"""

import unittest

from codefactory.analyzers.generic import available
from codefactory.cli import build
from codefactory.paths import is_test
from codefactory.review import Review
from tests.test_large_repo import repo


def reached(files: dict) -> set[str]:
    root = repo(files)
    review = Review(build(root, cache=False).to_dict(), root)
    return {fid.split("::")[-1] for fid in review.reached}


class NamedInAStringTest(unittest.TestCase):
    def test_a_function_a_test_names_in_a_string(self):
        files = {  # ckan: helpers.call_action("resource_view_list", ...)
            "ckan/logic/action/views.py": "def resource_view_list(context, data):\n    return context['session'].query(1)\n\n\n"
                                          "def resource_view_purge(context, data):\n    return context['session'].delete(1)\n",
            "ckan/tests/test_views.py": "from ckan.tests import helpers\n\n\ndef test_list():\n"
                                        "    helpers.call_action('resource_view_list', id=1)\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("resource_view_list", found)
        self.assertNotIn("resource_view_purge", found)

    @unittest.skipUnless(available(), 'needs pip install "codefactory[languages]"')
    def test_a_string_names_no_rust_function(self):
        files = {  # rv: tests/round_trip.rs load_fixture("simple_spec") names a fixture; benches has fn simple_spec
            "benches/bench_parser.rs": "fn load_fixture(name: &str) -> String {\n    std::fs::read_to_string(name).unwrap()\n}\n\n"
                                       "fn simple_spec() {\n    load_fixture(\"x\");\n}\n",
            "tests/round_trip.rs": "#[test]\nfn round_trips() {\n    let y = std::fs::read_to_string(\"simple_spec\").unwrap();\n}\n",
        }  # fmt: skip
        self.assertNotIn("simple_spec", reached(files))


@unittest.skipUnless(available(), 'needs pip install "codefactory[languages]"')
class RustInlineTestsTest(unittest.TestCase):
    def test_a_rust_test_next_to_the_code_reaches_what_it_calls(self):
        files = {  # atuin: hooks.rs #[cfg(test)] mod tests calls install_with
            "src/hooks.rs": "pub fn install_with(path: &str) -> std::io::Result<()> {\n    std::fs::write(path, \"x\")\n}\n\n"
                            "pub fn remove_all(path: &str) -> std::io::Result<()> {\n    std::fs::remove_file(path)\n}\n\n"
                            "#[cfg(test)]\nmod tests {\n    use super::*;\n\n    #[test]\n    fn installs() {\n"
                            "        install_with(\"/tmp/x\").unwrap();\n    }\n}\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("install_with", found)
        self.assertNotIn("remove_all", found)


class FixtureFoldersTest(unittest.TestCase):
    def test_codemod_fixtures_are_test_material(self):
        self.assertTrue(is_test("packages/codemods/src/codemods/v2/updateTypes/__testfixtures__/default.output.ts"))
        self.assertTrue(is_test("src/__fixtures__/user.ts"))
        self.assertFalse(is_test("src/fixtures_helper/user.ts".replace("fixtures_helper", "fixturing")))


@unittest.skipUnless(available(), 'needs pip install "codefactory[languages]"')
class LaravelNamedRouteTest(unittest.TestCase):
    def test_a_route_a_test_requests_by_name(self):
        files = {  # akaunting: $this->get(route('accounts.show', $account->id))
            "routes/admin.php": "<?php\nRoute::group(['as' => 'banking.'], function () {\n"
                                "    Route::resource('accounts', 'Banking\\\\Accounts');\n});\n"
                                "Route::get('reports/{id}', [Reports::class, 'export'])->name('reports.export');\n",
            "app/Http/Controllers/Banking/Accounts.php": "<?php\nclass Accounts {\n"
                                                        "    public function show($id) { return DB::table('accounts')->find($id); }\n"
                                                        "    public function destroy($id) { return DB::table('accounts')->delete($id); }\n}\n",
            "app/Http/Controllers/Reports.php": "<?php\nclass Reports {\n"
                                                "    public function export($id) { return DB::table('reports')->find($id); }\n}\n",
            "tests/Feature/BankingTest.php": "<?php\nclass BankingTest extends TestCase {\n"
                                              "    public function testShow() { $this->get(route('banking.accounts.show', 1)); }\n"
                                              "    public function testExport() { $this->get(route('reports.export', 1)); }\n}\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("Accounts.show", found)
        self.assertIn("Reports.export", found)
        self.assertNotIn("Accounts.destroy", found)


class ValidationHooksTest(unittest.TestCase):
    def test_a_forms_validation_hooks_run_when_it_is_used(self):
        files = {  # netbox: a test posts the form; Django runs clean_<field> on it
            "app/membership.py": "from django.forms import Form\n\n\nclass MembershipForm(Form):\n    def clean_vc_position(self):\n"
                                 "        return Device.objects.filter(pos=self.cleaned_data['p']).exists()\n",
            "app/archive.py": "from django.forms import Form\n\n\nclass ArchiveForm(Form):\n    def clean_reason(self):\n"
                              "        return Device.objects.filter(reason=1).exists()\n",
            "tests/test_views.py": "from app.membership import MembershipForm\n\n\ndef test_member():\n"
                                   "    assert MembershipForm(data={'p': 1}).is_valid()\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("MembershipForm.clean_vc_position", found)
        self.assertNotIn("ArchiveForm.clean_reason", found)

    def test_a_clean_method_outside_django_is_a_plain_method(self):
        files = {  # mealie: RecipeService.clean_recipe_dict runs only when something calls it
            "app/recipes.py": "class RecipeService:\n    def create(self):\n        return 1\n\n"
                              "    def clean_recipe_dict(self, d):\n        return self.repo.query(d)\n",
            "tests/test_views.py": "from app.recipes import RecipeService\n\n\ndef test_create():\n"
                                   "    RecipeService().create()\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("RecipeService.create", found)
        self.assertNotIn("RecipeService.clean_recipe_dict", found)


class FileNamedByPathTest(unittest.TestCase):
    def test_a_file_a_test_runs_by_its_path(self):
        files = {  # textual: snap_compare(SNAPSHOT_APPS_DIR / "merlin.py") style, by path
            "examples/merlin.py": "class MerlinApp(App):\n    def check_win(self):\n        return self.query('Switch')\n",
            "examples/other.py": "class OtherApp(App):\n    def check(self):\n        return self.query('Button')\n",
            "tests/test_snapshots.py": "def test_merlin(snap_compare):\n    assert snap_compare('examples/merlin.py')\n",
        }  # fmt: skip
        found = reached(files)
        self.assertIn("MerlinApp.check_win", found)
        self.assertNotIn("OtherApp.check", found)

    def test_importing_a_file_by_path_runs_only_what_is_called(self):
        files = {  # uptime-kuma: import Database from "../../server/database.js" ran nothing of getSize
            "server/database.js": "class Database {\n  static async getSize() { return fs.statSync('x'); }\n}\n"
                                  "module.exports = Database;\n",
            "test/backend/db.test.js": "import Database from \"../../server/database.js\";\n"
                                       "jest.mock(\"../../server/database.js\");\ntest('x', () => {});\n",
        }  # fmt: skip
        self.assertNotIn("Database.getSize", reached(files))

    def test_a_coverage_exclude_list_runs_nothing(self):
        files = {  # immich: vitest.config.mjs coverage.exclude lists 'src/services/api.service.ts'
            "src/services/api.service.ts": "export class ApiService {\n  ssr() { return readFileSync('x'); }\n}\n",
            "test/vitest.config.mjs": "export default { coverage: { exclude: ['src/services/api.service.ts'] } };\n",
            "test/other.spec.ts": "test('x', () => {});\n",
        }  # fmt: skip
        self.assertNotIn("ApiService.ssr", reached(files))


if __name__ == "__main__":
    unittest.main()
