"""Trusted supervisor: two lanes, and the runtime reaching protected state only through them.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

These tests exercise the real transport of the host platform, not a stub. On POSIX that
is the Unix domain socket. The Windows named pipe implementation shares the protocol and
the server, but the platform-specific ctypes layer is only exercised when these tests run
on Windows; the build report states plainly where that has and has not happened.

The 0.1.7 shape is two endpoints. What the individual does for itself arrives on the
runtime lane; what a person does to it arrives on the operator lane, signed. Several
tests below exist only to show that the second lane is genuinely a different endpoint
rather than a flag on the first.
"""

from __future__ import annotations

import socket
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime.effects.policy import CAPABILITY_LOCAL_FILESYSTEM, OPERATION_FILE_WRITE
from di_runtime.enums import Lane
from di_runtime.errors import (
    CredentialInvalidError,
    OperatorAuthenticationError,
    SupervisorProtocolError,
)
from di_runtime.supervisor.client import OperatorClient, SupervisorClient
from di_runtime.supervisor.protocol import Op, PROTOCOL_VERSION, build_request, encode_frame
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase


@unittest.skipUnless(
    hasattr(socket, "AF_UNIX") or sys.platform == "win32",
    "No transport on this platform can restrict which local account connects.",
)
class SupervisorTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15), "The supervisor never became ready.")

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def operator(self) -> OperatorClient:
        return OperatorClient(self.state_dir)

    # -- protocol ---------------------------------------------------------------

    def test_ping_answers_before_any_credential_exists(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            result = client.ping()
        self.assertTrue(result["pong"])
        self.assertEqual(result["lane"], Lane.RUNTIME.value)

    def test_a_protected_operation_without_a_credential_is_refused(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            with self.assertRaises(CredentialInvalidError) as ctx:
                client.snapshot()
        self.assertIn("requires a runtime credential", str(ctx.exception))

    def test_an_unknown_operation_is_refused(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            with self.assertRaises(SupervisorProtocolError):
                client.call("DROP_EVERYTHING")

    def test_a_frame_with_the_wrong_protocol_version_is_refused(self) -> None:
        connection = self.server.runtime_transport.connect(timeout=10)
        try:
            frame = build_request(op=Op.PING, request_id="r1")
            frame["protocol"] = "SOMETHING-ELSE"
            connection._write_all(encode_frame(frame))
            response = connection.receive()
        finally:
            connection.close()
        self.assertFalse(response["ok"])
        self.assertIn(PROTOCOL_VERSION, response["error"]["message"])

    # -- boot and effects ----------------------------------------------------------

    def test_boot_returns_a_credential_that_later_calls_require(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            boot = client.boot()
            self.assertIn("credential", boot)
            self.assertIsNotNone(client.credential)
            snapshot = client.snapshot()
            self.assertEqual(
                snapshot["continuation"]["continuation_id"],
                boot["snapshot"]["continuation"]["continuation_id"],
            )
        with self.operator() as operator:
            operator.shutdown()

    def test_the_server_clamps_the_lease_and_credential_it_will_issue(self) -> None:
        """A caller may ask for less than the ceiling; it may not ask for more."""

        with SupervisorClient(self.state_dir) as client:
            boot = client.boot(lease_seconds=86_400, credential_seconds=86_400)
            limits = boot["server_side_limits"]
            self.assertEqual(limits["max_lease_seconds"], 900)
            self.assertEqual(limits["max_credential_seconds"], 600)
        with self.operator() as operator:
            operator.shutdown()

    def test_an_effect_requested_over_the_boundary_really_happens(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            client.boot()
            result = client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="supervised.txt",
                idempotency_key="s1",
                content_utf8="written through the supervisor",
            )
        with self.operator() as operator:
            operator.shutdown()

        self.assertEqual(result["recovery_class"], "CONFIRMED_EFFECT")
        self.assertEqual(
            (self.sandbox / "supervised.txt").read_text(encoding="utf-8"),
            "written through the supervisor",
        )

    def test_a_denied_effect_is_refused_across_the_boundary_with_its_own_type(self) -> None:
        from di_runtime.errors import AuthorizationDeniedError

        with SupervisorClient(self.state_dir) as client:
            client.boot()
            with self.assertRaises(AuthorizationDeniedError):
                client.execute_effect(
                    capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                    operation=OPERATION_FILE_WRITE,
                    sandbox_root="workspace",
                    relative_path="../escape.txt",
                    idempotency_key="s2",
                    content_utf8="nope",
                )
        with self.operator() as operator:
            operator.shutdown()

    def test_verification_over_the_boundary_reports_a_matching_rebuild(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            client.boot()
            client.execute_effect(
                capability_id=CAPABILITY_LOCAL_FILESYSTEM,
                operation=OPERATION_FILE_WRITE,
                sandbox_root="workspace",
                relative_path="v.txt",
                idempotency_key="s3",
                content_utf8="x",
            )
            report = client.verify()
        with self.operator() as operator:
            operator.shutdown()

        self.assertTrue(report["ledger"]["verified"])
        self.assertTrue(report["rebuild"]["matches_stored"])

    def test_a_safe_shutdown_finalizes_the_epoch(self) -> None:
        with SupervisorClient(self.state_dir) as client:
            client.boot()
        with self.operator() as operator:
            result = operator.shutdown(reason="test")
        self.assertTrue(result["runtime_epoch_finalized"])
        self.assertEqual(result["operator_control"], "SAFE_SHUTDOWN")

        self.thread.join(timeout=10)
        from di_runtime.runtime import DigitalIndividualRuntime

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            history = runtime.history()
        self.assertEqual(history[-1]["termination_class"], "CLEAN")

    # -- lane separation --------------------------------------------------------------

    def test_the_two_lanes_are_different_endpoints(self) -> None:
        described = self.server.describe()["protocol_lanes"]
        self.assertNotEqual(described["runtime"]["endpoint"], described["operator"]["endpoint"])
        self.assertTrue(described["runtime"]["restricts_local_accounts"])
        self.assertTrue(described["operator"]["restricts_local_accounts"])

    def test_an_operator_operation_is_not_offered_on_the_runtime_lane(self) -> None:
        """Not "the check refuses it" -- the runtime endpoint does not carry it at all."""

        with SupervisorClient(self.state_dir) as client:
            client.boot()
            for operation, args in (
                (Op.SET_ROOT_POLICY, {"document": {}}),
                (Op.SET_LIFECYCLE, {"state": "ACTIVE", "reason": "let me out"}),
                (Op.FORCE_TAKEOVER, {}),
                (Op.REVOKE_AUTHORITY, {"reason": "mine now"}),
                (Op.DECIDE_PROPOSAL, {"proposal_id": "x", "status": "GRANTED"}),
                (Op.BACKUP_CREATE_WITH_SECRETS, {}),
            ):
                with self.assertRaises(SupervisorProtocolError, msg=operation) as ctx:
                    client.call(operation, **args)
                self.assertIn("different endpoint", str(ctx.exception))
        with self.operator() as operator:
            operator.shutdown()

    def test_the_operator_lane_answers_while_the_runtime_lane_is_held_open(self) -> None:
        """A busy runtime lane must never make the operator unreachable."""

        with SupervisorClient(self.state_dir) as client:
            client.boot()
            with self.operator() as operator:
                answer = operator.ping()
        self.assertTrue(answer["pong"])
        self.assertEqual(answer["lane"], Lane.OPERATOR.value)
        with self.operator() as operator:
            operator.shutdown()

    def test_an_unsigned_operator_request_is_refused(self) -> None:
        connection = self.server.operator_transport.connect(timeout=10)
        try:
            frame = build_request(op=Op.OPERATOR_STATUS, request_id="o1")
            connection._write_all(encode_frame(frame))
            response = connection.receive()
        finally:
            connection.close()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["type"], OperatorAuthenticationError.__name__)

    def test_an_operator_request_signed_with_the_wrong_token_is_refused(self) -> None:
        with OperatorClient(self.state_dir, token=b"\x00" * 32) as operator:
            with self.assertRaises(OperatorAuthenticationError):
                operator.status()

    def test_a_signature_does_not_transfer_to_another_operation(self) -> None:
        """The signature covers the operation, the request id and the arguments."""

        from di_runtime.authority.principals import operator_token_path, sign_operator_request

        token = operator_token_path(self.state_dir / "protected").read_bytes()
        signature = sign_operator_request(
            token, operation=Op.OPERATOR_STATUS, request_id="o2", args={}
        )
        connection = self.server.operator_transport.connect(timeout=10)
        try:
            frame = build_request(
                op=Op.REVOKE_AUTHORITY,
                request_id="o2",
                args={},
                operator_signature=signature,
            )
            connection._write_all(encode_frame(frame))
            response = connection.receive()
        finally:
            connection.close()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["type"], OperatorAuthenticationError.__name__)

    def test_the_runtime_lane_cannot_supply_an_operator_resolution(self) -> None:
        from di_runtime.errors import PrincipalViolationError

        with SupervisorClient(self.state_dir) as client:
            client.boot()
            with self.assertRaises(PrincipalViolationError) as ctx:
                client.call(
                    Op.RECONCILE_EFFECT,
                    action_id="whatever",
                    operator_resolution="it definitely worked",
                )
            self.assertIn("operator resolution", str(ctx.exception).lower())
        with self.operator() as operator:
            operator.shutdown()

    def test_every_operator_action_is_recorded(self) -> None:
        with self.operator() as operator:
            operator.set_lifecycle("MAINTENANCE", reason="recorded control")
            operator.set_lifecycle("ACTIVE", reason="released")
            operator.shutdown()
        self.thread.join(timeout=10)

        from di_runtime.runtime import DigitalIndividualRuntime

        with DigitalIndividualRuntime(self.state_dir) as runtime:
            rows = runtime.store.conn.execute(
                "SELECT operation, outcome FROM operator_actions ORDER BY recorded_at_json"
            ).fetchall()
        operations = [str(row["operation"]) for row in rows]
        self.assertIn(Op.SET_LIFECYCLE, operations)
        self.assertTrue(all(str(row["outcome"]) == "OK" for row in rows))

    @unittest.skipUnless(hasattr(socket, "AF_UNIX"), "POSIX socket permissions only")
    def test_both_socket_files_are_owner_only(self) -> None:
        import stat

        for transport in (self.server.runtime_transport, self.server.operator_transport):
            mode = Path(transport.endpoint).stat().st_mode
            self.assertFalse(mode & (stat.S_IRWXG | stat.S_IRWXO), transport.endpoint)


if __name__ == "__main__":
    unittest.main()
