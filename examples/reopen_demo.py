#!/usr/bin/env python3
"""Show that a restart is not a new individual.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Creates an individual in a temporary directory, reopens it three times, and prints what
changed and what did not. Nothing here is a test; it exists so the property can be seen
rather than read about.

    python examples/reopen_demo.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from di_runtime.enums import TerminationClass
from di_runtime.runtime import DigitalIndividualRuntime


def main() -> int:
    workspace = Path(tempfile.mkdtemp(prefix="di-reopen-demo-"))
    state_dir = workspace / "state"

    print(f"state directory: {state_dir}\n")

    with DigitalIndividualRuntime(state_dir) as runtime:
        snapshot = runtime.initialize(habitat_id="demo-host")["snapshot"]
        runtime.stop(TerminationClass.CLEAN)

    root_id = snapshot["identity_root"]["identity_root_id"]
    continuation_id = snapshot["continuation"]["continuation_id"]
    lineage_id = snapshot["lineage"]["lineage_id"]

    print("genesis")
    print(f"  identity_root_id  {root_id}")
    print(f"  continuation_id   {continuation_id}")
    print(f"  lineage_id        {lineage_id}")
    print(f"  runtime_epoch     {snapshot['runtime_epoch']['runtime_epoch']}")
    print()

    for _ in range(3):
        with DigitalIndividualRuntime(state_dir) as runtime:
            snapshot = runtime.boot()["snapshot"]
            head = snapshot["continuity_head"]
            print(
                f"reopen  epoch {head['runtime_epoch']}  "
                f"generation {head['lease_generation']}  "
                f"seq {head['last_logical_sequence']}  "
                f"state_head {head['state_head'][:16]}..."
            )
            assert snapshot["identity_root"]["identity_root_id"] == root_id
            assert snapshot["continuation"]["continuation_id"] == continuation_id
            assert snapshot["lineage"]["lineage_id"] == lineage_id
            runtime.stop(TerminationClass.CLEAN)

    print()
    with DigitalIndividualRuntime(state_dir) as runtime:
        report = runtime.verify(deep=True)
        print(f"ledger events      {report['ledger']['event_count']}")
        print(f"chain verified     {report['ledger']['verified']}")
        print(f"rebuild matches    {report['rebuild']['matches_stored']}")

    print("\nThe identity, continuation and lineage never changed.")
    print("Only the runtime epoch and the lease generation advanced.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
