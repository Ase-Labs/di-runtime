"""Credential binding, attestation and capability policy.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

Covers the master plan's requirement that a runtime credential becomes invalid after
epoch replacement, lease-generation replacement, revocation, expiry or an incompatible
habitat change, and that nothing is permitted implicitly by the capability policy.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.authority.credentials import RuntimeCredential, SCOPE_EFFECT_REQUEST
from di_runtime.canonical import canonical_text
from di_runtime.enums import TerminationClass
from di_runtime.errors import (
    AuthorizationDeniedError,
    CredentialExpiredError,
    CredentialInvalidError,
    CredentialRevokedError,
)
from di_runtime.effects.policy import (
    CAPABILITY_LOCAL_FILESYSTEM,
    OPERATION_FILE_WRITE,
    default_policy_document,
    parse_policy,
)
from di_runtime.runtime import DigitalIndividualRuntime
from support import RuntimeTestCase


class CredentialTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_a_freshly_issued_credential_verifies(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            report = runtime.credentials.verify(
                runtime.credential, expect_continuation_id=runtime.continuation_id
            )
            self.assertTrue(report["verified"])
            self.assertIn(SCOPE_EFFECT_REQUEST, report["scope"])
            runtime.stop(TerminationClass.CLEAN)

    def test_a_forged_signature_is_rejected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            forged = RuntimeCredential(body=dict(runtime.credential.body), tag="0" * 64)
            with self.assertRaises(CredentialInvalidError):
                runtime.credentials.verify(forged)
            runtime.stop(TerminationClass.CLEAN)

    def test_a_modified_body_is_rejected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            tampered = RuntimeCredential(
                body={**runtime.credential.body, "lease_generation": 999},
                tag=runtime.credential.tag,
            )
            with self.assertRaises(CredentialInvalidError):
                runtime.credentials.verify(tampered)
            runtime.stop(TerminationClass.CLEAN)

    def test_an_expired_credential_is_rejected(self) -> None:
        """Expiry is tested by letting a real short-lived credential lapse.

        The expiry lives inside the signed body, so it cannot be faked without also
        breaking the signature and the recorded body hash. Issuing a one second
        credential and waiting is the only way to isolate expiry as the cause.
        """

        import time

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            snapshot = runtime.snapshot()
            short = runtime.credentials.issue(
                write_context=runtime.write_context(),
                continuation_id=runtime.continuation_id,
                identity_root_id=snapshot["identity_root"]["identity_root_id"],
                runtime_epoch=snapshot["runtime_epoch"]["runtime_epoch"],
                lease_generation=runtime.identity.lease.lease_generation,
                habitat_incarnation_id=snapshot["habitat_incarnation"][
                    "habitat_incarnation_id"
                ],
                seconds=1,
            )
            self.assertTrue(runtime.credentials.verify(short)["verified"])
            time.sleep(1.2)
            with self.assertRaises(CredentialExpiredError):
                runtime.credentials.verify(short)
            runtime.close()

    def test_a_credential_from_a_previous_generation_is_superseded(self) -> None:
        first = DigitalIndividualRuntime(self.state_dir)
        first.boot()
        old_credential = first.credential
        first.close()

        with DigitalIndividualRuntime(self.state_dir) as second:
            second.boot(force=True)
            with self.assertRaises(CredentialRevokedError):
                second.credentials.verify(old_credential)
            second.stop(TerminationClass.CLEAN)

    def test_an_explicitly_revoked_credential_is_rejected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            credential = runtime.credential
            runtime.credentials.revoke(
                write_context=runtime.write_context(),
                credential_ids=[credential.credential_id],
                reason="test revocation",
            )
            with self.assertRaises(CredentialRevokedError):
                runtime.credentials.verify(credential)
            runtime.stop(TerminationClass.CLEAN)

    def test_a_credential_for_another_continuation_is_rejected(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(CredentialInvalidError):
                runtime.credentials.verify(
                    runtime.credential, expect_continuation_id="some-other-continuation"
                )
            runtime.stop(TerminationClass.CLEAN)

    def test_a_scope_the_credential_does_not_carry_is_refused(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            body = dict(runtime.credential.body)
            body["scope"] = ["STATE_READ"]
            narrowed = RuntimeCredential(body=body, tag=runtime.credentials._sign(body))
            # The narrowed credential is unknown to the store because its body hash
            # differs from what was recorded at issue time.
            with self.assertRaises(CredentialInvalidError):
                runtime.credentials.verify(narrowed, required_scope=SCOPE_EFFECT_REQUEST)
            runtime.stop(TerminationClass.CLEAN)

    def test_the_signing_key_is_never_stored_in_the_database(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            secret = (self.state_dir / "protected" / "root_secret.key").read_bytes()
            runtime.stop(TerminationClass.CLEAN)

        database = (self.state_dir / "continuity.sqlite3").read_bytes()
        self.assertNotIn(secret, database)
        self.assertEqual(
            0,
            len(
                [
                    row
                    for row in database.split(b"\x00")
                    if secret and secret in row
                ]
            ),
        )


class AttestationTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_the_first_observation_is_recorded_as_such(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertEqual(
                result["attestation"]["verdict"], "ACCEPTED_FIRST_OBSERVATION"
            )
            runtime.stop(TerminationClass.CLEAN)

    def test_an_unchanged_build_is_recognised_across_epochs(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            result = runtime.boot()
            self.assertEqual(result["attestation"]["verdict"], "ACCEPTED_UNCHANGED")
            runtime.stop(TerminationClass.CLEAN)

    def test_strict_policy_refuses_a_changed_code_fingerprint(self) -> None:
        """The running code differs from the last accepted build, so the lease is refused.

        The change is made where a real one would be -- in what the fingerprint function
        observes about the source tree -- rather than by editing the recorded row. That
        matters now: a directly edited projection row is caught earlier, by the integrity
        preflight, and would test the wrong mechanism.
        """

        from unittest import mock

        from di_runtime.authority import credentials as credentials_module
        from di_runtime.enums import AttestationPolicy
        from di_runtime.errors import AttestationError

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.attestation.set_policy(AttestationPolicy.STRICT_CODE_MATCH)
            runtime.stop(TerminationClass.CLEAN)

        altered = {"module_count": 1, "digest": "f" * 64, "modules": []}
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            with mock.patch.object(
                credentials_module, "code_fingerprint", return_value=altered
            ):
                with self.assertRaises(AttestationError) as ctx:
                    runtime.boot()
            self.assertIn("STRICT_CODE_MATCH", str(ctx.exception))

    def test_an_edited_attestation_row_is_caught_by_the_preflight(self) -> None:
        """Rewriting the recorded fingerprint is tampering, and boot refuses to proceed.

        In 0.1.6 boot took the lease and opened an epoch before anything verified the
        projection, so an edited row was only noticed later, if at all. Now nothing is
        written until the history verifies.
        """

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.stop(TerminationClass.CLEAN)
            before = runtime.ledger.event_count(runtime.continuation_id)

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.store.conn.execute(
                "UPDATE runtime_attestations SET code_fingerprint=?", ("f" * 64,)
            )
            runtime.store.conn.commit()
            result = runtime.boot()
            self.assertFalse(result["booted"])
            self.assertEqual(result["integrity_preflight"]["failure"], "PROJECTION")
            self.assertIsNone(runtime.credential)
            self.assertEqual(runtime.ledger.event_count(runtime.continuation_id), before)


class CapabilityPolicyTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_nothing_is_permitted_without_an_active_policy(self) -> None:
        self.state_dir_without_policy = None
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            runtime.store.conn.execute("UPDATE capability_policies SET active=0")
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(runtime, path="denied.txt", content=b"x", key="d1")
            self.assertIn("denied", str(ctx.exception).lower())
            runtime.close()

    def test_a_path_escaping_the_sandbox_is_denied(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            for escape in ("../escape.txt", "a/../../escape.txt", "./../x"):
                with self.assertRaises(AuthorizationDeniedError):
                    self.write_effect(runtime, path=escape, content=b"x", key=f"k-{escape}")
            self.assertFalse((self.sandbox.parent / "escape.txt").exists())
            runtime.stop(TerminationClass.CLEAN)

    def test_an_absolute_path_is_denied(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            with self.assertRaises(AuthorizationDeniedError):
                self.write_effect(runtime, path="/etc/passwd", content=b"x", key="abs")
            runtime.stop(TerminationClass.CLEAN)

    def _install_envelope(self, runtime, **overrides) -> None:
        """Put a narrowed envelope in force, with operator authority.

        The enforced policy is derived from the operator's envelope in 0.1.7, so a test
        that wants a narrower policy has to narrow the envelope. That is the point: the
        individual has no way to hand itself a policy document, so neither does a test
        pretending to be one.
        """

        from di_runtime.authority.root_policy import default_root_envelope_document
        from di_runtime.enums import Principal

        document = default_root_envelope_document(
            continuation_id=runtime.continuation_id, sandbox_root=self.sandbox
        )
        document["grants"][0].update(overrides)
        runtime.install_envelope(document=document, installed_by=Principal.OPERATOR_CONTROL)

    def test_an_operation_outside_the_grant_is_denied(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self._install_envelope(runtime, operations=["FILE_DELETE"])
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(runtime, path="a.txt", content=b"x", key="k1")
            self.assertIn("FILE_WRITE", str(ctx.exception))
            runtime.stop(TerminationClass.CLEAN)

    def test_a_payload_above_the_byte_limit_is_denied(self) -> None:
        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            self._install_envelope(runtime, max_bytes=4)
            with self.assertRaises(AuthorizationDeniedError) as ctx:
                self.write_effect(runtime, path="a.txt", content=b"too long", key="k1")
            self.assertIn("bytes", str(ctx.exception))
            runtime.stop(TerminationClass.CLEAN)

    def test_a_policy_for_another_continuation_is_refused(self) -> None:
        document = default_policy_document(
            continuation_id="not-this-individual", sandbox_root=self.sandbox
        )
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            parse_policy(document, continuation_id="this-individual")
        self.assertIn("never shared implicitly", str(ctx.exception))

    def test_a_policy_naming_an_unimplemented_capability_is_refused(self) -> None:
        document = default_policy_document(
            continuation_id="c", sandbox_root=self.sandbox
        )
        document["rules"][0]["capability_id"] = "capability.process.execute"
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            parse_policy(document, continuation_id="c")
        self.assertIn("later milestones", str(ctx.exception))

    def test_a_policy_permitting_network_is_refused(self) -> None:
        document = default_policy_document(
            continuation_id="c", sandbox_root=self.sandbox
        )
        document["network"] = {"default": "ALLOW"}
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            parse_policy(document, continuation_id="c")
        self.assertIn("DENY", str(ctx.exception))

    def test_an_unknown_policy_schema_version_is_refused(self) -> None:
        document = default_policy_document(
            continuation_id="c", sandbox_root=self.sandbox
        )
        document["policy_schema_version"] = 99
        with self.assertRaises(AuthorizationDeniedError) as ctx:
            parse_policy(document, continuation_id="c")
        self.assertIn("99", str(ctx.exception))

    def test_loading_a_policy_is_recorded_in_the_ledger(self) -> None:
        from di_runtime.ledger.events import EventType

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            runtime.boot()
            events = runtime.ledger.read_events(runtime.continuation_id)
            loaded = [
                event
                for event in events
                if event.event_type == EventType.CAPABILITY_POLICY_LOADED
            ]
            self.assertTrue(loaded)
            self.assertEqual(loaded[0].payload["network_default"], "DENY")
            runtime.stop(TerminationClass.CLEAN)


if __name__ == "__main__":
    unittest.main()
