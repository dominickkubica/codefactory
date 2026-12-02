"""Speed budgets: how long a cold run takes on a fixed set of repositories, phase by phase, and a check that fails when
one gets slower.

    python tools/speed.py check [--set quick|full]     run each repository cold, one at a time; fail on a regression
    python tools/speed.py baseline [--set quick|full]  record the current times as the baseline (on an idle machine)

A repository fails the check when its run is more than 30% (and 3 s) slower than the baseline, when any phase over 2 s
is more than 50% (and 2 s) slower, or when it passes its ceiling (CEILING, more for a repository with more than
PER_CEILING of source; whatever the baseline says). The
baseline lives in `tools/speed/baseline.json`; local repositories (gymlift, options-scanner) are timed when present,
with their timings kept in the gitignored `tools/speed/local.json`. Runs are cold (no analysis cache) and sequential,
so a number means the same thing every time; a busy machine makes every run slower, so the check reports the load
average it ran under.

This exists because timeouts were noted and passed over for weeks (CONTRIBUTING.md, rule 11): a run that times out
reports nothing at all, and a slow phase hides until it costs hours.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from corpus import checkout, guarded, kill_group, share_memory  # noqa: E402

HERE = ROOT / "tools" / "speed"
BASELINE = HERE / "baseline.json"
LOCAL_BASELINE = HERE / "local.json"
CEILING = 120.0  # seconds: no repository up to PER_CEILING of source may take longer, cold, on one core's worth of jobs
PER_CEILING = 70 * 1024 * 1024  # bytes of source per CEILING: a larger one gets proportionally more (twenty, 134 MB: 230 s)
CODE = (".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".rb", ".php", ".cs", ".swift",
        ".scala", ".ex", ".exs", ".dart", ".vue", ".svelte", ".c", ".cc", ".cpp", ".h", ".hpp")  # fmt: skip


def ceiling(path: Path) -> float:
    """The most seconds a cold run may take: CEILING, or more for a repository with more than PER_CEILING of source
    (files over 1 MB left out, as every analyzer leaves them out)."""
    skip = {".git", "node_modules", "dist", "build", "vendor", ".venv", "venv", "coverage", "target"}
    size = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames[:] = [d for d in dirnames if d not in skip and not d.startswith(".")]
        for name in filenames:
            if name.endswith(CODE):
                try:
                    n = os.path.getsize(os.path.join(dirpath, name))
                except OSError:
                    continue
                size += n if n <= 1_000_000 else 0
    return max(CEILING, CEILING * size / PER_CEILING)


# (quick: under a minute in all, run by tools/gate.py; full: the slow cases too, run before a release and after a
# speed change)
QUICK = ["shadcn-ui/taxonomy", "fastapi/full-stack-fastapi-template", "filebrowser/filebrowser", "maybe-finance/maybe"]
FULL = QUICK + ["mealie-recipes/mealie", "excalidraw/excalidraw", "dani-garcia/vaultwarden", "django/django",
                "invoiceninja/invoiceninja", "teableio/teable"]  # fmt: skip
# one cold analysis: no cache read or written (the graph's, nor the per-file ones in .codefactory/: the source checks'
# hit theirs whenever codefactory's code hadn't changed since the last run, 1.5 s instead of 10 on teable), timings
# and peak memory out
RUN = """
import json, resource, sys, time
from pathlib import Path
import codefactory.paths
codefactory.paths._cache_dir = lambda root: None
from codefactory.cli import load_graph
from codefactory.export import audit
from codefactory.timing import report
start = time.perf_counter()
doc, review = audit(load_graph(Path(sys.argv[1]), cache=False, review=True), Path(sys.argv[1]).resolve())
seconds = time.perf_counter() - start
peak = max(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
print(json.dumps({"seconds": round(seconds, 1), "phases": report(), "peak_mb": peak // 1024}))
"""


def local_repos() -> dict[str, Path]:
    """The local repositories pinned for golden snapshots (tools/golden/local.txt), when this machine has them."""
    out = {}
    pinned = ROOT / "tools" / "golden" / "local.txt"
    if pinned.exists():
        for line in pinned.read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) == 3 and Path(parts[1]).is_dir():
                out[parts[0]] = Path(parts[1])
    return out


def time_one(path: Path) -> dict:
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    with tempfile.TemporaryDirectory() as empty:  # (from an empty folder: `python -c` imports from where it runs)
        # (its own process group: a timeout ends the Node analyzer and the worker pool too, not just Python)
        limit = ceiling(path) * 3
        proc = subprocess.Popen([sys.executable, "-c", RUN, str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, env=env, cwd=empty, start_new_session=os.name != "nt")  # fmt: skip
        try:
            stdout, stderr = proc.communicate(timeout=limit)
        except subprocess.TimeoutExpired:
            kill_group(proc)
            return {"seconds": limit, "phases": {}, "peak_mb": 0, "error": "timeout"}
        done = subprocess.CompletedProcess(proc.args, proc.returncode, stdout, stderr)
    if done.returncode != 0:
        return {"seconds": 0, "phases": {}, "peak_mb": 0, "error": done.stderr[-300:]}
    return json.loads(done.stdout.strip().splitlines()[-1])


def measure(names: list[str]) -> dict[str, dict]:
    share_memory(1)
    out = {}
    targets = {n: checkout(n) for n in names} | local_repos()
    for name, path in targets.items():
        out[name] = time_one(path)
        r = out[name]
        r["ceiling"] = round(ceiling(path))
        top = ", ".join(f"{k} {v:.1f}" for k, v in list(r["phases"].items())[:3] if k != "build")
        error = f"  ** {r['error'][:60]}" if "error" in r else ""
        print(f"{name:40} {r['seconds']:6.1f} s  {r['peak_mb']:5} MB  {top}{error}", flush=True)
    return out


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _over(r: dict, b: dict | None) -> list[str]:
    """Why a timed run is over its budget (nothing if it isn't): an error, its ceiling, the baseline, a phase."""
    why = []
    if "error" in r:
        why.append(r["error"][:80])
    if r["seconds"] > r.get("ceiling", CEILING):
        why.append(f"{r['seconds']:.0f} s, over its {r.get('ceiling', CEILING):.0f} s ceiling")
    if b and r["seconds"] > max(b["seconds"] * 1.3, b["seconds"] + 3):
        why.append(f"{r['seconds']:.1f} s against {b['seconds']:.1f} s")
    for phase_name, sec in r["phases"].items():
        was = (b or {}).get("phases", {}).get(phase_name)
        if was is not None and was > 2 and sec > max(was * 1.5, was + 2):
            why.append(f"{phase_name} {sec:.1f} s against {was:.1f} s")
    return why


def check(args) -> int:
    names = QUICK if args.set == "quick" else FULL
    base = load(BASELINE) | load(LOCAL_BASELINE)
    print(f"load average {os.getloadavg()[0]:.1f} on {os.cpu_count()} cores")
    now = measure(names)
    targets = {n: checkout(n) for n in names} | local_repos()
    failed = []
    for name, r in now.items():
        why = _over(r, base.get(name))
        if why and "error" not in r:
            # (once more, warm: a fresh machine reads git history and the sources cold. gymlift 18 s and options-scanner
            # 21 s in a gate run just after the container restarted, 8.8 s and 5.1 s right after. A real slowdown is
            # slow both times; the faster run is the one judged)
            again = time_one(targets[name])
            again["ceiling"] = r.get("ceiling", CEILING)
            print(f"      {name}: {r['seconds']:.1f} s, then {again['seconds']:.1f} s warm", flush=True)
            if "error" not in again and again["seconds"] < r["seconds"]:
                now[name] = r = again
                why = _over(r, base.get(name))
        if why:
            failed.append(f"{name}: {'; '.join(why)}")
    # (a busy machine slows every run: then over-budget is a warning; busy within the last 5 minutes too, which a gate's
    # golden diff right before leaves behind: gymlift 19 s and options-scanner 17 s just after it, 9.5 s and 5.1 s idle)
    busy = max(os.getloadavg()[:2])
    strict = busy < (os.cpu_count() or 1) * 0.75
    for line in failed:
        print(("FAIL  " if strict else "WARN  ") + line)
    if failed and not strict:
        print(f"      (load average {busy:.1f}: re-run on an idle machine before reading these as regressions)")
    print("ok    speed: every repository within budget" if not failed else f"{len(failed)} over budget")
    return 1 if failed and strict else 0


def baseline(args) -> int:
    names = QUICK if args.set == "quick" else FULL
    print(f"load average {os.getloadavg()[0]:.1f} on {os.cpu_count()} cores (record on an idle machine)")
    now = measure(names)
    local = {n: now.pop(n) for n in list(now) if n in local_repos()}
    HERE.mkdir(exist_ok=True)
    for path, data in ((BASELINE, now), (LOCAL_BASELINE, local)):
        merged = load(path) | data
        path.write_text(json.dumps(dict(sorted(merged.items())), indent=1) + "\n", encoding="utf-8")
    print(f"baseline: {len(now)} corpus and {len(local)} local repositories recorded")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("check", "baseline"):
        s = sub.add_parser(name)
        s.add_argument("--set", choices=("quick", "full"), default="quick")
    args = p.parse_args(argv)
    return {"check": check, "baseline": baseline}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(guarded(main))
