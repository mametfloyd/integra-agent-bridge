"""Create a fresh synthetic fixture; no network, worker processes, or AI."""
import hashlib
import importlib.util
import sys
from pathlib import Path

FIXTURES = tuple((f"10000000-0000-4000-8000-{i:012d}", state) for i, state in enumerate(("ACCEPTED", "RUNNING", "SUCCEEDED", "FAILED"), 1))


def seed(path):
    spec = importlib.util.spec_from_file_location("job_store", Path(__file__).with_name("job_store.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    store = module.JobStore.initialize(path)
    for i, (job, state) in enumerate(FIXTURES, 1):
        store.admit(f"20000000-0000-4000-8000-{i:012d}", job)
        if state != "ACCEPTED":
            store.transition(job, 1, "RUNNING")
        if state in ("SUCCEEDED", "FAILED"):
            store.transition(job, 2, state, hashlib.sha256(("synthetic:" + state).encode()).hexdigest())
    return store


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(64)
    seed(Path(sys.argv[1]))
