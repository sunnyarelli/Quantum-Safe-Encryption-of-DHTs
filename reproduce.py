"""Reproduce every number, table and figure in the evaluation.

    python code/reproduce.py

Runs the test suite, the native benchmarks, the storage simulation, the Monte
Carlo harvest validation and the figure generator, writing results to code/bench/.
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent          # code/
REPO = ROOT.parent                               # repository root
PY = sys.executable
ENV = {**os.environ, "PYTHONPATH": str(ROOT), "PYTHONIOENCODING": "utf-8"}

STEPS = [
    ("tests", [PY, "-m", "pytest", "-q"], None),
    ("operation costs", [PY, "bench/acdht_bench.py"], "bench/acdht-ops.md"),
    ("storage simulation", [PY, "-m", "acdht.sim"], "bench/acdht-storage.md"),
    ("design-review countermeasures", [PY, "bench/design_bench.py"], "bench/design-fixes.md"),
    ("harvest model validation", [PY, "-m", "acdht.harvest_mc"], "bench/harvest-mc.md"),
    ("fork detection simulation", [PY, "-m", "acdht.fork_sim"], "bench/fork-sim.md"),
    # captures come from transport-probe/run.sh (Rust, run separately); this step decodes them
    ("handshake capture analysis", [PY, "transport-probe/analyse.py",
                                    *map(str, sorted((ROOT / "transport-probe" / "captures").glob("*.txt")))],
     "bench/transport-probe.md"),
    ("planner sensitivity", [PY, "bench/planner_sensitivity.py"], "bench/planner-sensitivity.md"),
    ("figures and drawings", [PY, str(REPO / "papers" / "figures" / "make_figures.py")], "bench/figures.md"),
    # slow steps (about 25 minutes, 2.5 hours, 50 minutes and 75 minutes): run with --full
    ("fork detection, 100 members x 100 runs", [PY, "-m", "acdht.fork_sim", "--large"], "bench/fork-sim-large.md", "full"),
    ("multi-process testbed", [PY, "-m", "testbed.sweep", "20"], "bench/testbed.md", "full"),
    ("testbed: lenient against strict quorum reads", [PY, "-m", "testbed.sweep", "--lenient", "20"],
     "bench/testbed-lenient.md", "full"),
    ("testbed: harsh network with a 60 s limit", [PY, "-m", "testbed.sweep", "--only=harsh", "--duration=60", "20"],
     "bench/testbed-harsh-60s.md", "full"),
    ("paper structure check", [PY, str(REPO / "papers" / "check_tex.py")], None),
    ("paper numbers check", [PY, str(REPO / "papers" / "check_numbers.py")], None),
]


def main() -> int:
    full = "--full" in sys.argv
    for name, cmd, out, *flags in STEPS:
        if "full" in flags and not full:
            print(f"== {name} (skipped; use --full)")
            continue
        print(f"== {name}", flush=True)
        res = subprocess.run(cmd, cwd=ROOT, env=ENV, capture_output=True, text=True, encoding="utf-8")
        print(res.stdout[-2000:])
        if res.returncode != 0:
            print(res.stderr[-2000:], file=sys.stderr)
            return res.returncode
        if out:
            (ROOT / out).write_text(res.stdout, encoding="utf-8")
    print("all steps completed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
