"""Two quick fixes from the wrong labels pooled over rounds 8-12. Test reach: with a coverage report it's measured (and
counted), without one it's an estimate (a hint) that says how to make it exact. Containers as root: a scratch stage
that only carries a file out, `sudo -u` in an entrypoint, a `from` line inside a shell command, development images."""

import json
import unittest

from codefactory.audit import scan_config
from codefactory.cli import build
from codefactory.review import Review
from tests.test_large_repo import repo

APP = {
    "app/store.py": "def save(conn, x):\n    conn.execute('insert', x)\n    return x\n",
    "app/other.py": "from app.store import save\n\n\ndef a(c):\n    return save(c, 1)\n\n\ndef b(c):\n    return save(c, 2)\n",
    "tests/test_misc.py": "def test_nothing():\n    assert True\n",
}


def review(files: dict) -> Review:
    root = repo(files)
    r = Review(build(root, cache=False).to_dict(), root)
    r.run()
    return r


class TestReachCoverageTest(unittest.TestCase):
    def test_measured_by_coverage_is_counted(self):
        cov = {
            "meta": {"version": "7"},
            "files": {"app/store.py": {"executed_lines": [1]}, "app/other.py": {"executed_lines": [1]}},
        }
        r = review({**APP, "coverage.json": json.dumps(cov)})
        found = [f for f in r.findings if f.title.startswith("Important code no test ran")]
        self.assertTrue(found and "measured by coverage" in found[0].title)
        self.assertFalse(any(f.title.startswith("Important code no test") for f in r.hints))

    def test_estimated_is_a_hint_that_says_how_to_make_it_exact(self):
        r = review(APP)
        self.assertFalse(any(f.title.startswith("Important code no test") for f in r.findings))
        hint = next(f for f in r.hints if f.title.startswith("Important code no test reaches"))
        self.assertIn("pytest --cov --cov-report=json", hint.impact)

    def test_coverage_of_other_files_leaves_it_an_estimate(self):
        cov = {"meta": {"version": "7"}, "files": {"app/other.py": {"executed_lines": [1]}}}
        r = review({**APP, "coverage.json": json.dumps(cov)})
        self.assertFalse(any(f.title.startswith("Important code no test ran") for f in r.findings))


def root_hits(files: dict) -> list[str]:
    return sorted(e.file for e in scan_config(repo(files))["docker_root"].hits)


class ContainerRootTest(unittest.TestCase):
    def test_a_scratch_stage_that_runs_nothing(self):
        files = {  # lapce: the last stage only holds a .deb to export
            "pkg/Dockerfile": "FROM rust:1 AS build\nRUN cargo build\nFROM scratch\nCOPY --from=build /out/app.deb /\n",
            "run/Dockerfile": "FROM rust:1 AS build\nRUN cargo build\nFROM scratch\nCOPY --from=build /app /app\n"
                              "ENTRYPOINT [\"/app\"]\n",
        }  # fmt: skip
        self.assertEqual(root_hits(files), ["run/Dockerfile"])  # (a scratch image with an entrypoint runs it, as root)

    def test_sudo_dash_u_in_the_entrypoint_drops_root(self):
        files = {  # consul: docker-entrypoint.sh ends `sudo -u consul "$@"`
            "Dockerfile": "FROM ruby:3.4\nCOPY docker-entrypoint.sh /\nENTRYPOINT [\"/docker-entrypoint.sh\"]\n",
            "docker-entrypoint.sh": "#!/bin/sh\nset -e\nexec sudo -u consul \"$@\"\n",
            "worker/Dockerfile": "FROM ruby:3.4\nCOPY start.sh /\nENTRYPOINT [\"/start.sh\"]\n",
            "worker/start.sh": "#!/bin/sh\nsudo apt-get update\nexec \"$@\"\n",
        }  # fmt: skip
        self.assertEqual(root_hits(files), ["worker/Dockerfile"])

    def test_a_from_line_inside_a_shell_command_is_not_an_instruction(self):
        files = {  # shuup: an echo'd Python script whose line reads `from django.db import IntegrityError`
            "Dockerfile": "FROM python:3.12\nRUN echo \"import os\\n\\\n"
                          "from django.db import IntegrityError\\n\" > /fix.py\nCMD [\"python\"]\n",
        }  # fmt: skip
        hits = scan_config(repo(files))["docker_root"].hits
        self.assertEqual([(e.file, e.line) for e in hits], [("Dockerfile", 1)])  # (the real FROM, not line 3)
        self.assertIn("python:3.12", hits[0].text)

    def test_development_image_folders(self):
        files = {
            ".dev/dockerfile": "FROM php:8.4-apache\n",
            "docker/develop/plucky/Dockerfile": "FROM ubuntu:plucky\nRUN apt-get install -y gcc\nCMD tail -f /dev/null\n",
            # (photoprism: develop/jammy-slim is the base of the shipped image, with an entrypoint: still flagged)
            "docker/develop/jammy-slim/Dockerfile": 'FROM ubuntu:jammy\nENTRYPOINT ["/init"]\n',
            ".docker/cross/aarch64.Dockerfile": "FROM ubuntu:22.04\n",
            "support/docker/gitpod/Dockerfile": "FROM gitpod/workspace-postgres\n",
            "docker/Dockerfile": "FROM node:22\n",  # (the shipped one is still flagged)
        }
        self.assertEqual(root_hits(files), ["docker/Dockerfile", "docker/develop/jammy-slim/Dockerfile"])


class SecurityDisclaimerTest(unittest.TestCase):
    """Security hints don't lower the grade, and the summary says they're there (asked for after round 13)."""

    def test_security_hints_get_a_disclaimer_beside_the_grade(self):
        r = review({**APP, "app/config.py": 'API_KEY = "Zq8vT2mXr9LpW4kNc7Hb"\n'})
        self.assertTrue(any(h.area == "Security" for h in r.hints))
        summary = r.markdown().split("## 2.", 1)[0]
        self.assertIn("Not in this grade:", summary)
        self.assertIn("credentials committed in source", summary)

    def test_no_security_hints_no_disclaimer(self):
        r = review(APP)
        self.assertFalse(any(h.area == "Security" for h in r.hints))
        self.assertNotIn("Not in this grade", r.markdown())


if __name__ == "__main__":
    unittest.main()
