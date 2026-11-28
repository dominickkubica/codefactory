# Contributing

Thanks for helping. This page covers setting up, the standards a change has to meet, and where things live. The
[design document](docs/DESIGN.md) explains how codefactory works and how to add a language or a check.

## Setting up

```bash
git clone https://github.com/dominickkubica/codefactory
cd codefactory
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
npm install -g typescript                          # so the TypeScript tests run
pip install tree-sitter tree-sitter-language-pack  # so the Go/Java/Ruby tests run
pip install ruff
```

## Before every push

```bash
python tools/gate.py          # golden diff, right findings kept, speed budgets, then tools/check.py
python tools/gate.py --skip-ci  # the first two only, for a quick loop while working
python tools/gate.py --corpus "labeled:Unused code|Queries or requests"  # a graph check changed: whole-repo analysis
```

The default steps compare source-text checks file by file. A change to a graph check (loops, unused or untested code,
import loops) also needs `--corpus`: every repository with labels for those checks is analyzed with the last release
and with the working tree, and no location labeled right may disappear.

`tools/check.py`, its last step, runs what CI runs, in parallel, in about a minute: lint and formatting with the pinned ruff, the tests on Python
3.11 and 3.13 each without the optional language pack and with it, and `codefactory check .`. It skips a Python this
machine doesn't have. Most failed pushes were a configuration nobody ran locally: a test that passed with the language
pack installed and failed without it.

CI also tests on Windows, which `tools/check.py` can't. Push changes to a branch and merge once CI is green there; a
version bump on `main` publishes. These are what have broken on Windows before:

- **Paths:** compare paths after `.resolve()` on both sides. Windows temp folders have short (`RUNNER~1`) and long
  names for the same place.
- **File times:** a file's ctime is its creation time, not its last change, and the clock ticks coarsely, so two quick
  writes can share a modification time. Tests that need "changed since" patch `codefactory.paths.racy` instead of
  sleeping.
- **Shell tools:** no `sort -V`, `grep` or `sed` in tests. Use Python, or skip on Windows with the reason.
- **Text:** open files with `encoding="utf-8"`. Windows' default encoding isn't UTF-8.

## The public-repository corpus

`python tools/corpus.py run` clones and reviews every repository in `tools/corpus/repos.txt` (shallow, in parallel,
under `~/.cache/codefactory-corpus`) and records each outcome in `tools/corpus/results.json`; `python tools/corpus.py
report` rewrites `docs/CORPUS.md`. After a change to a check, run it, look at every Critical and High finding that
changed, fix false positives generically with a regression test (`tests/test_large_repo.py`), and record what you
decided in `tools/corpus/triage.json` (`clean`, `fixed` or `open`, with a note). To grow the corpus, add repositories
to `repos.txt` and run with `--new`.

### Precision

`tools/corpus/labels.json` holds reported locations from the corpus, each labeled right or wrong by reading the code,
with the reason (the rubric is in `docs/ACCURACY.md`). After a change to a check, re-run the corpus and then
`python tools/precision.py score`: per check, the precision of what's still reported, the wrong locations the change
removed and the right ones it lost. A lost right one is a regression unless the reason says otherwise.
`python tools/precision.py report` rewrites the table in `docs/ACCURACY.md`. For a new check or new repositories,
`python tools/precision.py sample` adds unlabeled locations, `batch OUT.md` writes them with the code around each for
a reviewer, and `merge FILE.json` takes the labels back.

The labels only cover the locations someone sampled. `python tools/golden.py diff` re-analyzes a fixed set of
repositories at pinned commits (seven corpus ones, plus any local ones added with `golden.py pin NAME PATH`) and lists
every location added, removed, or moved between finding and hint since the snapshot. A removal fails the diff until
`golden.py accept --why "..."` records why it's right to lose; the reasons stay in `tools/golden/reasons.jsonl`. Run it
before pushing a change to a check: it turns "did this help here and hurt elsewhere" into a check.

If a change alters findings on purpose, `tests/test_golden.py` fails: run
`CODEFACTORY_UPDATE_GOLDEN=1 python -m unittest tests.test_golden` and check the diff in `tests/golden/` before
committing it. An unexpected line there is a bug caught early.

## Cardinal rules

These hold for every change, by a person or an agent. Each one is here because breaking it once let something
through.

1. **`python tools/gate.py` passes before anything reaches `main`:** the golden diff, every right finding the last
   release reports still reported, then `tools/check.py`. Work in progress goes to a branch, never to `main`.
2. **Test the test.** A new gate, check or verification script is run once against a planted failure and must fail.
   (`tools/gate.py` first compared the working tree with itself: `python -c` imports from the current folder.)
3. **A rule states a fact about a language, protocol, framework or file format,** never a repository's name, path or
   habit: "a method named `eval` is defined, not called", not "teable's formula folder". It has to match the same
   mistake in at least two repositories, or be a documented fact of the language.
4. **Fix from the labeled rounds; measure on held-out ones.** A held-out round's repositories are frozen before its
   fixes start and aren't read while making them (`tools/heldout.py`). The before/after on them is the number that
   counts; the tuned rounds only show the patterns are gone.
5. **Every fix comes with at least a test pair:** at least one false case it removes and one true look-alike that
   must stay reported (more where the fix covers several shapes or languages).
   When a gate catches a right finding a fix dropped, that case becomes a test too.
6. **Labels are blind and final.** Whoever labels doesn't know which version reported a location or what the fixes
   were, and a label isn't changed after the score is seen. A disagreement about the rubric is settled in
   `docs/ACCURACY.md` before the next round, not by relabeling this one.
7. **Measure on frozen code.** Nothing under `codefactory/` changes while a corpus or held-out run is going: a run
   that mixes two versions measures neither. Restart it instead.
8. **A refactor proves it changes nothing:** identical output on the whole corpus (not only the tests) before it ships.
9. **One logical change per commit, and every commit stands alone:** whatever a file imports goes in the same commit,
   and nothing half-written by a running job (`results.json` mid-run) is committed.
10. **Nothing from a private repository lands here.** Local golden repositories (`golden.py pin`) keep their
    snapshots in the gitignored `tools/golden/local/`; findings from them are described, never pasted.
11. **Slow is a bug, and a timeout is an outage.** A run that times out reports nothing, so it silently drops out of
    every measurement; one was noted and passed over for weeks while two repositories ran a machine out of memory on
    compiled bundles. Every phase is timed (`CODEFACTORY_TIMINGS=1`; `tools/speed.py`); a timeout or a run over its
    budget is investigated and fixed before other work, and the gate fails on a speed regression.
    The machine's limits are part of this: corpus tools check disk and memory before they start and before each
    analysis and stop at once, saying why, when either runs low (a full disk failed 47 repositories one by one
    before); a long run is watched to its end (`tools/watch.py`), not checked on when someone asks.

## Standards

- **No new runtime dependencies.** codefactory installs anywhere Python 3.11 does; keep it that way.
- **Every check has tests both ways:** a fixture where it should fire, and a look-alike where it shouldn't.
- **A false positive gets a regression test before its fix.** Most of codefactory's accuracy came from fixing what it
  got wrong on real codebases.
- **Prefer missing a problem to inventing one** for anything that suggests deleting or rewriting code, and label
  findings that are hints as hints.
- **Every finding points at a `file:line`** and says what to do about it, in plain words.
- **User-facing errors are one line** that says what went wrong and how to fix it; no tracebacks unless `--debug`.
- **Document thresholds** you add or change in `docs/DESIGN.md`, with why that value.
- Code style: ruff's defaults with a 130-character line; type hints on public functions; docstrings that say what
  and why, not how.

## Where things live

| Path | What |
|---|---|
| `codefactory/analyzers/` | Python (`python_parse.py` per file, `python.py` linking), TypeScript (`ts_helper.js`), every other language (`treewalk.py`, `generic.py`), the parallel per-file runner (`parallel.py`) |
| `codefactory/flags.py`, `similar.py`, `efficiency.py` | Checks on the graph |
| `codefactory/checks.py`, `intent.py`, `review.py` | Source-text and repository checks; the review |
| `codefactory/coverage.py`, `accept.py` | Measured coverage; `codefactory accept` |
| `codefactory/timing.py`, `warm.py` | Where a run's time goes, phase by phase; the review's work that needs no graph, started while the type checker runs |
| `codefactory/plan.py`, `brief.py`, `sarif.py`, `trace.py`, `sqlgraph.py` | Outputs |
| `codefactory/viewer/` | The HTML map: `template.html`, `factory.css`, `factory.js` |
| `tests/fixtures/shop`, `tsapp`, `polyglot` | Small Python, TypeScript and Go/Java/Ruby apps with planted problems |
| `docs/` | Usage guide, design document, screenshots |

## Releasing

1. Update `version` in `pyproject.toml` and `__version__` in `codefactory/__init__.py` (a test checks they match).
2. Add a section to `CHANGELOG.md` (`## 1.2.3 · date`): the release notes are taken from it.
3. Push to `main`. That's all: when `main`'s version has no tag yet, [release.yml](.github/workflows/release.yml)
   tags the commit and releases it. (Pushing a tag yourself, or publishing a release on the website, still works.)

It then checks the tag matches the version, runs the tests, builds the
wheel and sdist reproducibly, writes the SBOM, attests provenance and the SBOM, creates the GitHub release with
`SHA256SUMS`, and moves the major tag (`v0`) to it. With the repository variable `PYPI_PUBLISH` set to `true` and a
[trusted publisher](https://docs.pypi.org/trusted-publishers/) configured on PyPI (project `codefactory-cli`,
workflow `release.yml`, environment `pypi`), it also publishes to PyPI as `codefactory-cli` (`codefactory` there is
an unrelated project; the repository keeps the name so git installs and installed hooks keep working); no token is stored anywhere. See [SECURITY.md](SECURITY.md) for how
users verify a release.
