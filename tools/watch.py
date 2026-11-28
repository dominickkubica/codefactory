"""Watch a long run until it ends: `python tools/watch.py LOG PID [PATTERN]`.

Prints a line (one event each, for a monitor to relay) when the log gains a line matching PATTERN (by default the
gate's and heldout's step results), when free disk or available memory drops below its floor, and once more when
the process with PID ends, with the log's last lines. Exits when the process does. A long run used to finish or
fail unnoticed until someone asked whether it was done; a disk filling up was only seen in the failures it caused.
"""

from __future__ import annotations

import os
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from corpus import MIN_DISK_GB, MIN_MEM_GB, room  # noqa: E402

DEFAULT = r"^(?:ok|FAIL|WARN|STOPPED)\b|failed on|Traceback|No space|out of memory|: (?:timeout|crash)"


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def main(argv: list[str]) -> int:
    log, pid = Path(argv[1]), int(argv[2])
    pattern = re.compile(argv[3] if len(argv) > 3 else DEFAULT)
    seen, warned = 0, False
    while True:
        running = alive(pid)
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines() if log.exists() else []
        for line in lines[seen:]:
            if pattern.search(line):
                print(line[:300], flush=True)
        seen = len(lines)
        disk, mem = room()
        low = disk < MIN_DISK_GB * 1.25 or mem < MIN_MEM_GB
        if low and not warned:
            print(f"LOW ROOM: {disk:.1f} GB disk free, {mem:.1f} GB memory available", flush=True)
        warned = low
        if not running:
            print(f"ENDED (pid {pid}); last lines: " + " | ".join(ln.strip() for ln in lines[-3:])[:400], flush=True)
            return 0
        time.sleep(10)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
