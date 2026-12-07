"""Probe: does an operator hold survive the individual's next boot?

Copyright (c) 2026 Ahmet Ase.

Run directly. Prints what actually happened; asserts nothing, so a failure is visible
rather than swallowed.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE
from di_runtime.enums import TerminationClass
from di_runtime.errors import DIRuntimeError
from di_runtime.runtime import DigitalIndividualRuntime
from di_runtime.supervisor.client import OperatorClient, SupervisorClient
from di_runtime.supervisor.server import SupervisorServer


def main() -> int:
    workspace = Path(tempfile.mkdtemp(prefix="di-hold-"))
    state = workspace / "state"
    sandbox = workspace / "sandbox"
    sandbox.mkdir(parents=True)

    with DigitalIndividualRuntime(state) as runtime:
        runtime.initialize(habitat_id="holdprobe", sandbox_root=sandbox)
        runtime.stop(TerminationClass.CLEAN)

    server = SupervisorServer(state)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    server.ready.wait(timeout=10)

    try:
        # 1. The operator places a hold while nothing is running.
        with OperatorClient(state) as operator:
            placed = operator.set_lifecycle(
                "SAFE_HOLD", reason="probe: pause an individual that is not running"
            )
        print("1. hold placed with no epoch open")
        print("   lifecycle:", placed["continuity_head"]["lifecycle_state"])
        print("   hold:", json.dumps(placed.get("operator_hold"), default=str)[:200])

        # 2. The individual boots and tries to act. Booting must not clear the hold.
        with SupervisorClient(state) as client:
            boot = client.boot()
            print("2. boot after hold")
            print("   booted:", boot.get("booted"))
            print("   lifecycle:", boot["snapshot"]["continuity_head"]["lifecycle_state"])
            print("   boot reports hold:", bool(boot.get("operator_hold")))
            try:
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="workspace",
                    relative_path="escape.txt",
                    idempotency_key="hold-1",
                    content_utf8="should not exist",
                )
                print("   effect: SUCCEEDED  <-- the hold did not hold")
            except DIRuntimeError as exc:
                print(f"   effect refused: {type(exc).__name__}")
                print("   ", str(exc)[:180])
            print("   escape.txt exists:", (sandbox / "escape.txt").exists())

            # 3. The individual tries to lift the hold itself.
            print("3. individual tries to leave the hold")
            try:
                client.call("SET_LIFECYCLE", state="ACTIVE", reason="let me out")
                print("   SET_LIFECYCLE accepted on the runtime lane <-- lane separation failed")
            except DIRuntimeError as exc:
                print(f"   refused: {type(exc).__name__}: {str(exc)[:120]}")

            # 4. Reads and proposals stay available under hold.
            snapshot = client.snapshot()
            print("4. still available under hold")
            print("   snapshot ok, epoch:", snapshot["runtime_epoch"]["runtime_epoch"])
            proposal = client.propose_expansion(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operations=(OPERATION_FILE_WRITE,),
                sandbox_root="elsewhere",
                reason="probe: proposals must survive a hold",
                blocked_intent="write outside the workspace",
                consequence_if_refused="the work stays undone",
            )
            print("   proposal recorded:", proposal.get("proposal_id"))
            client.self_stop()

        # 5. A second boot: the hold is still there.
        with SupervisorClient(state) as client:
            boot = client.boot()
            print("5. second boot")
            print("   lifecycle:", boot["snapshot"]["continuity_head"]["lifecycle_state"])
            client.self_stop()

        # 6. The operator lifts it, and the individual can act again.
        with OperatorClient(state) as operator:
            released = operator.set_lifecycle("ACTIVE", reason="probe: release")
            print("6. operator returns to ACTIVE")
            print("   lifecycle:", released["continuity_head"]["lifecycle_state"])
            print("   hold now:", released.get("operator_hold"))

        with SupervisorClient(state) as client:
            client.boot()
            result = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="after-release.txt",
                idempotency_key="hold-2",
                content_utf8="autonomy restored",
            )
            print("   effect after release:", result.get("state"))
            print("   file exists:", (sandbox / "after-release.txt").exists())
            verify = client.verify()
            print("7. integrity after all of it")
            print("   events:", verify["ledger"]["event_count"])
            print("   rebuild matches:", verify["rebuild"]["matches_stored"])
            client.self_stop()
    finally:
        server.stop()
        thread.join(timeout=10)
        shutil.rmtree(workspace, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
