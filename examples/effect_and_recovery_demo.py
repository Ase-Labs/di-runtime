#!/usr/bin/env python3
"""Show a brokered effect, a crash in the worst place, and what recovery says.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

    python examples/effect_and_recovery_demo.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from di_runtime.effects.broker import EffectRequest
from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE
from di_runtime.effects.providers import FAULT_AFTER_EFFECT_BEFORE_EVIDENCE, InjectedFault
from di_runtime.enums import TerminationClass
from di_runtime.runtime import DigitalIndividualRuntime


def write(runtime, path: str, content: bytes, key: str, fault: str | None = None):
    return runtime.execute_effect(
        EffectRequest(
            capability_id=CAPABILITY_LOCAL_FILESYSTEM,
            operation=OPERATION_FILE_WRITE,
            sandbox_root="workspace",
            relative_path=path,
            idempotency_key=key,
            content=content,
        ),
        fault_injection=fault,
    )


def main() -> int:
    workspace = Path(tempfile.mkdtemp(prefix="di-effect-demo-"))
    state_dir = workspace / "state"
    sandbox = workspace / "sandbox"
    sandbox.mkdir()

    with DigitalIndividualRuntime(state_dir) as runtime:
        runtime.initialize(habitat_id="demo-host", sandbox_root=sandbox)
        runtime.stop(TerminationClass.CLEAN)

    print("1. a normal brokered effect\n")
    with DigitalIndividualRuntime(state_dir) as runtime:
        runtime.boot()
        result = write(runtime, "notes/hello.txt", b"a real consequence", "demo-1")
        for entry in result["journal"]:
            print(f"   {entry['ordinal']}. {entry['state']}")
        print(f"\n   outcome: {result['recovery_class']}")
        print(f"   on disk: {(sandbox / 'notes/hello.txt').read_text()}\n")
        runtime.stop(TerminationClass.CLEAN)

    print("2. a crash after the world changed but before evidence was recorded\n")
    runtime = DigitalIndividualRuntime(state_dir)
    runtime.boot()
    try:
        write(runtime, "crashed.txt", b"this really landed", "demo-2",
              fault=FAULT_AFTER_EFFECT_BEFORE_EVIDENCE)
    except InjectedFault as fault:
        print(f"   simulated crash at: {fault}")
    runtime.close()

    print(f"   the file exists:    {(sandbox / 'crashed.txt').exists()}")
    print("   but nothing recorded that it does.\n")

    print("3. what the next boot makes of it\n")
    with DigitalIndividualRuntime(state_dir) as runtime:
        result = runtime.boot(force=True)
        print(f"   recovery verdict:  {result['recovery']['verdict']}")
        print(f"   lifecycle state:   {result['snapshot']['continuity_head']['lifecycle_state']}")
        for finding in result["recovery"]["findings"]:
            print(f"   finding:           {finding['kind']} / {finding.get('recovery_class')}")

        pending = runtime.classify_pending()
        action_id = pending[0]["action_id"]
        print(f"\n   refusing to repeat it under the same key:")
        try:
            write(runtime, "crashed.txt", b"this really landed", "demo-2")
        except Exception as exc:
            print(f"     {type(exc).__name__}")

        print(f"\n   reconciling explicitly:")
        reconciled = runtime.reconcile_effect(action_id)
        print(f"     {reconciled['recovery_class']}")
        print(f"     pending afterwards: {runtime.classify_pending()}")
        runtime.stop(TerminationClass.CLEAN)

    print("\nAn unknown outcome was never guessed at and never retried.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
