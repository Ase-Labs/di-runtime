"""One live embodiment per continuation, enforced by the kernel rather than by agreement.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Writer fencing makes concurrent writes to *one state directory* safe. It cannot see two
state directories that both believe they are the same continuation — a restored backup
started next to the original, a fork activated while the parent still runs, a habitat
migration performed twice. Each produces two processes that would each answer "I am
continuation X", with neither ledger containing the other's events, and no later
reconciliation is possible: two biographies have diverged under one identity.

That was a bookkeeping problem while the runtime had no cognition. From 0.2.0 it stops
being one, which is why this had to close before the freeze rather than after it.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.enums import TerminationClass
from di_runtime.errors import ContinuationLockError
from di_runtime.identity.activation import ActivationClaim, current_holder
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase

SRC = str(Path(__file__).resolve().parents[2] / "src")


class ActivationRegistryTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        # A private registry per test, so tests cannot collide with each other or with a
        # real individual on the developer's machine.
        self._registry = tempfile.mkdtemp(prefix="di-registry-")
        self._previous = os.environ.get("DI_RUNTIME_ACTIVATION_DIR")
        os.environ["DI_RUNTIME_ACTIVATION_DIR"] = self._registry
        self.genesis()

    def tearDown(self) -> None:
        if self._previous is None:
            os.environ.pop("DI_RUNTIME_ACTIVATION_DIR", None)
        else:
            os.environ["DI_RUNTIME_ACTIVATION_DIR"] = self._previous
        shutil.rmtree(self._registry, ignore_errors=True)
        super().tearDown()

    # -- the split-brain case ---------------------------------------------------

    def test_a_restored_copy_cannot_run_beside_the_original(self) -> None:
        copy = self.base / "restored"
        shutil.copytree(self.state_dir, copy)

        original = DigitalIndividualRuntime(self.state_dir)
        self.assertTrue(original.boot()["booted"])
        try:
            second = DigitalIndividualRuntime(copy)
            with self.assertRaises(ContinuationLockError) as ctx:
                second.boot()
            second.close()
            message = str(ctx.exception)
            self.assertIn("already live on this host", message)
            self.assertIn(str(os.getpid()), message)
            # The refusal explains the sanctioned alternative rather than only refusing.
            self.assertIn("fork", message)
        finally:
            original.stop(TerminationClass.CLEAN)
            original.close()

    def test_the_claim_is_released_when_the_original_stops(self) -> None:
        copy = self.base / "restored"
        shutil.copytree(self.state_dir, copy)

        original = DigitalIndividualRuntime(self.state_dir)
        original.boot()
        original.stop(TerminationClass.CLEAN)
        original.close()

        second = DigitalIndividualRuntime(copy)
        self.assertTrue(second.boot()["booted"])
        second.stop(TerminationClass.CLEAN)
        second.close()

    def test_a_crashed_holder_does_not_lock_its_own_individual_out_forever(self) -> None:
        """The interesting failure is a crash, not a polite shutdown."""

        code = (
            "import sys\n"
            f"sys.path.insert(0, {SRC!r})\n"
            "from di_runtime.runtime import DigitalIndividualRuntime\n"
            f"r = DigitalIndividualRuntime({str(self.state_dir)!r})\n"
            "r.boot()\n"
            "print('claimed', flush=True)\n"
            "import os; os._exit(9)\n"  # no cleanup whatsoever
        )
        completed = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=120,
            env={**os.environ, "DI_RUNTIME_ACTIVATION_DIR": self._registry},
        )
        self.assertIn("claimed", completed.stdout)
        self.assertEqual(completed.returncode, 9)

        # The kernel released the lock when the process died, so the individual comes back.
        again = DigitalIndividualRuntime(self.state_dir)
        self.assertTrue(again.boot(force=True)["booted"])
        again.stop(TerminationClass.CLEAN)
        again.close()

    def test_a_second_process_is_refused_while_the_first_lives(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        try:
            code = (
                "import sys, json\n"
                f"sys.path.insert(0, {SRC!r})\n"
                "from di_runtime.runtime import DigitalIndividualRuntime\n"
                "from di_runtime.errors import ContinuationLockError\n"
                f"r = DigitalIndividualRuntime({str(self.state_dir)!r})\n"
                "try:\n"
                "    r.boot()\n"
                "    print(json.dumps({'refused': False}))\n"
                "except ContinuationLockError as exc:\n"
                "    print(json.dumps({'refused': True, 'message': str(exc)[:120]}))\n"
            )
            completed = subprocess.run(
                [sys.executable, "-c", code],
                capture_output=True,
                text=True,
                timeout=120,
                env={**os.environ, "DI_RUNTIME_ACTIVATION_DIR": self._registry},
            )
            self.assertIn('"refused": true', completed.stdout.lower())
        finally:
            runtime.stop(TerminationClass.CLEAN)
            runtime.close()

    # -- what the claim reports -------------------------------------------------

    def test_boot_reports_the_claim_and_names_the_registry_scope(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        result = runtime.boot()
        activation = result["activation"]
        self.assertTrue(activation["claimed"])
        self.assertEqual(activation["pid"], os.getpid())
        self.assertIn(activation["scope"], ("HOST_WIDE", "USER_OR_SESSION_SCOPED"))
        # The limit is stated rather than implied.
        self.assertIn("Per host", activation["limits"])
        runtime.stop(TerminationClass.CLEAN)
        runtime.close()

    def test_the_holder_is_readable_without_taking_the_lock(self) -> None:
        runtime = DigitalIndividualRuntime(self.state_dir)
        runtime.boot()
        try:
            holder = current_holder(runtime.continuation_id)
            self.assertTrue(holder["held"])
            self.assertEqual(holder["holder"]["pid"], os.getpid())
        finally:
            runtime.stop(TerminationClass.CLEAN)
            runtime.close()

    def test_disabling_the_claim_is_possible_and_says_so(self) -> None:
        """The switch exists for the fencing tests; it must never be silent."""

        runtime = DigitalIndividualRuntime(self.state_dir, claim_activation=False)
        activation = runtime.boot()["activation"]
        self.assertFalse(activation["claimed"])
        self.assertIn("nothing establishes", activation["reason"])
        runtime.stop(TerminationClass.CLEAN)
        runtime.close()

    def test_two_different_continuations_do_not_block_each_other(self) -> None:
        other_state = self.base / "other"
        other_sandbox = self.base / "other-sandbox"
        other_sandbox.mkdir()
        with DigitalIndividualRuntime(other_state) as runtime:
            runtime.initialize(habitat_id="other", sandbox_root=other_sandbox)
            runtime.stop(TerminationClass.CLEAN)

        a = DigitalIndividualRuntime(self.state_dir)
        b = DigitalIndividualRuntime(other_state)
        try:
            self.assertTrue(a.boot()["booted"])
            self.assertTrue(b.boot()["booted"])
        finally:
            a.stop(TerminationClass.CLEAN); a.close()
            b.stop(TerminationClass.CLEAN); b.close()

    def test_the_claim_object_reports_its_own_mechanism(self) -> None:
        claim = ActivationClaim("probe-continuation", state_dir=self.state_dir)
        described = claim.describe()
        self.assertIn(described["mechanism"], ("fcntl.flock", "msvcrt.locking"))
        self.assertTrue(described["released_on_process_exit"])
        self.assertFalse(described["held"])


if __name__ == "__main__":
    unittest.main()
