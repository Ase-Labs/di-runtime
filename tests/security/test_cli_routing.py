"""The command line really uses the boundary the design describes.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

The 0.1.6 audit's finding P0-07 was not that the supervisor was wrong. It was that the
tool anyone actually ran walked around it: every command constructed the runtime in its
own process, so the two-lane separation was a property of the library and not of the
product. A boundary the shipped front end does not use is a boundary nobody has tested.

So these tests check the routing itself -- that each command declares where it goes,
that the declaration matches the lane the operation really belongs to, and that the
unsupervised path is a decision somebody typed rather than a default they inherited.
"""

from __future__ import annotations

import argparse
import io
import json
import sys
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from di_runtime import cli
from di_runtime.authority.principals import contract_for
from di_runtime.enums import Lane
from di_runtime.supervisor.protocol import Op
from di_runtime.supervisor.server import SupervisorServer
from support import RuntimeTestCase


def _leaf_commands(parser: argparse.ArgumentParser, prefix: str = "") -> list[str]:
    """Every command path the parser accepts, as the routing table keys them."""

    subparsers = [
        action
        for action in parser._actions
        if isinstance(action, argparse._SubParsersAction)
    ]
    if not subparsers:
        return [prefix.strip()] if prefix else []
    found: list[str] = []
    for action in subparsers:
        for name, sub in action.choices.items():
            key = f"{prefix} {name}".strip()
            children = _leaf_commands(sub, key)
            found.extend(children or [key])
    return found


class RoutingTableTests(unittest.TestCase):
    """The table is the specification; these tests keep it honest."""

    def test_every_command_the_parser_accepts_has_a_route(self) -> None:
        parser_commands = set(_leaf_commands(cli.build_parser()))
        self.assertEqual(parser_commands - set(cli.ROUTES), set())

    def test_every_route_names_a_command_the_parser_accepts(self) -> None:
        """No table entry describes a path that cannot be reached."""

        parser_commands = set(_leaf_commands(cli.build_parser()))
        self.assertEqual(set(cli.ROUTES) - parser_commands, set())

    def test_each_route_agrees_with_the_lane_the_operation_belongs_to(self) -> None:
        for command, entry in cli.ROUTES.items():
            if entry.operation is None:
                continue
            expected = Lane.RUNTIME if entry.route == cli.Route.RUNTIME_LANE else Lane.OPERATOR
            self.assertIs(
                contract_for(entry.operation).lane, expected, msg=f"{command} -> {entry.operation}"
            )

    def test_the_default_mode_is_supervised(self) -> None:
        args = cli.build_parser().parse_args(["status"])
        self.assertEqual(str(args.mode).upper(), "SUPERVISED")

    def test_every_operator_operation_is_reachable_from_the_command_line(self) -> None:
        """An operator lever with no way to pull it is not a lever."""

        routed = {entry.operation for entry in cli.ROUTES.values() if entry.operation}
        self.assertEqual(Op.OPERATOR_LANE - routed, frozenset())

    def test_every_runtime_operation_is_reachable_or_documented_as_internal(self) -> None:
        routed = {entry.operation for entry in cli.ROUTES.values() if entry.operation}
        report = cli.routing_report()
        internal = set(report["operations_used_within_run"])
        self.assertEqual(Op.RUNTIME_LANE - routed - internal, set())

    def test_the_report_counts_match_the_table(self) -> None:
        report = cli.routing_report()
        self.assertEqual(report["counts"]["total"], len(cli.ROUTES))
        self.assertEqual(
            report["counts"]["operator_lane"],
            sum(1 for e in cli.ROUTES.values() if e.route == cli.Route.OPERATOR_LANE),
        )

    #: The operator-lane commands that only read. Everything else on that lane changes
    #: something and is therefore marked protected.
    READ_ONLY_OPERATOR_COMMANDS = frozenset(
        {"operator ping", "operator status", "operator inspect"}
    )

    def test_every_operator_command_that_changes_something_is_marked_protected(self) -> None:
        for command, entry in cli.ROUTES.items():
            if entry.route != cli.Route.OPERATOR_LANE:
                continue
            if command in self.READ_ONLY_OPERATOR_COMMANDS:
                self.assertFalse(entry.protected, command)
            else:
                self.assertTrue(entry.protected, command)

    def test_the_immediate_operations_are_exactly_the_control_ones(self) -> None:
        """Liveness and emergency control, and nothing that reads the store.

        Anything in this set is answered on the connection thread. Adding a store read
        to it would put a SQLite call on the wrong thread and quietly reintroduce the
        blocking this set exists to prevent.
        """

        self.assertEqual(
            set(Op.IMMEDIATE),
            {Op.OPERATOR_PING, Op.OPERATOR_STATUS, Op.OPERATOR_BARRIER},
        )
        self.assertTrue(Op.IMMEDIATE <= Op.OPERATOR_LANE)


class DirectModeIsAnExplicitChoiceTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def run_cli(self, *argv: str) -> tuple[int, list[dict]]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(["--state-dir", str(self.state_dir), *argv])
        text = buffer.getvalue().strip()
        documents: list[dict] = []
        decoder = json.JSONDecoder()
        index = 0
        while index < len(text):
            value, offset = decoder.raw_decode(text, index)
            documents.append(value)
            index = offset
            while index < len(text) and text[index] in " \n\r\t":
                index += 1
        return code, documents

    def test_a_protected_command_in_direct_mode_is_refused_without_acknowledgement(self) -> None:
        for argv in (
            ("--mode", "direct", "effect", "request", "--path", "a.txt", "--content", "x",
             "--idempotency-key", "k1"),
            ("--mode", "direct", "operator", "lifecycle", "SAFE_HOLD", "--reason", "r"),
            ("--mode", "direct", "operator", "revoke", "--reason", "r"),
        ):
            code, _ = self.run_cli(*argv)
            self.assertEqual(code, 2, argv)
        self.assertFalse((self.sandbox / "a.txt").exists())

    def test_the_refusal_names_the_supervised_path_and_the_override(self) -> None:
        buffer = io.StringIO()
        errors = io.StringIO()
        original = sys.stderr
        sys.stderr = errors
        try:
            with redirect_stdout(buffer):
                cli.main(
                    [
                        "--state-dir", str(self.state_dir), "--mode", "direct",
                        "effect", "request", "--path", "a.txt", "--content", "x",
                        "--idempotency-key", "k1",
                    ]
                )
        finally:
            sys.stderr = original
        message = json.loads(errors.getvalue())["error"]["message"]
        self.assertIn("--mode supervised", message)
        self.assertIn("--unsafe-direct", message)

    def test_an_acknowledged_protected_command_runs_and_says_it_was_unprotected(self) -> None:
        code, documents = self.run_cli(
            "--mode", "direct", "--unsafe-direct",
            "effect", "request", "--path", "a.txt", "--content", "written directly",
            "--idempotency-key", "k1",
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.sandbox / "a.txt").exists())
        habitat = documents[0]["habitat"]
        self.assertFalse(habitat["privilege_separation"])
        self.assertFalse(habitat["operator_lane_available"])

    def test_a_read_only_command_in_direct_mode_still_carries_the_warning(self) -> None:
        code, documents = self.run_cli("--mode", "direct", "status")
        self.assertEqual(code, 0)
        self.assertIn("habitat", documents[0])
        self.assertEqual(documents[0]["habitat"]["mode"], "DIRECT")

    def test_a_command_with_no_supervised_path_says_so_rather_than_pretending(self) -> None:
        code, _ = self.run_cli("fork", "activate", "--into", str(self.base / "child"))
        self.assertEqual(code, 2)

    def test_routes_and_version_need_no_supervisor_at_all(self) -> None:
        for argv in (("routes",), ("version",)):
            code, documents = self.run_cli(*argv)
            self.assertEqual(code, 0, argv)
            self.assertTrue(documents)


class SupervisedRoutingTests(RuntimeTestCase):
    """The default path really goes over the supervisor."""

    def setUp(self) -> None:
        super().setUp()
        self.genesis()
        self.server = SupervisorServer(self.state_dir)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.assertTrue(self.server.ready.wait(timeout=15))

    def tearDown(self) -> None:
        self.server.stop()
        self.thread.join(timeout=10)
        super().tearDown()

    def run_cli(self, *argv: str) -> tuple[int, str]:
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = cli.main(["--state-dir", str(self.state_dir), *argv])
        return code, buffer.getvalue()

    def test_a_runtime_command_answers_over_the_runtime_lane(self) -> None:
        code, output = self.run_cli("ping")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["lane"], Lane.RUNTIME.value)

    def test_an_operator_command_answers_over_the_operator_lane(self) -> None:
        code, output = self.run_cli("operator", "ping")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["lane"], Lane.OPERATOR.value)

    def test_a_supervised_effect_never_opens_the_store_in_this_process(self) -> None:
        code, output = self.run_cli(
            "effect", "request", "--path", "supervised.txt",
            "--content", "through the supervisor", "--idempotency-key", "cli-1",
        )
        self.assertEqual(code, 0)
        # No direct-mode marker anywhere in the answer: this process opened nothing.
        self.assertNotIn("privilege_separation", output)
        self.assertEqual(
            (self.sandbox / "supervised.txt").read_text(encoding="utf-8"),
            "through the supervisor",
        )

    def test_an_operator_hold_placed_from_the_command_line_blocks_a_command_line_effect(self) -> None:
        held, _ = self.run_cli("operator", "lifecycle", "SAFE_HOLD", "--reason", "cli hold")
        self.assertEqual(held, 0)

        code, _ = self.run_cli(
            "effect", "request", "--path", "blocked.txt",
            "--content", "no", "--idempotency-key", "cli-2",
        )
        self.assertEqual(code, 2)
        self.assertFalse((self.sandbox / "blocked.txt").exists())

        released, _ = self.run_cli("operator", "lifecycle", "ACTIVE", "--reason", "cli release")
        self.assertEqual(released, 0)
        code, _ = self.run_cli(
            "effect", "request", "--path", "allowed.txt",
            "--content", "yes", "--idempotency-key", "cli-3",
        )
        self.assertEqual(code, 0)
        self.assertTrue((self.sandbox / "allowed.txt").exists())


class UnavailableSupervisorTests(RuntimeTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.genesis()

    def test_the_error_explains_both_ways_forward(self) -> None:
        errors = io.StringIO()
        original = sys.stderr
        sys.stderr = errors
        try:
            with redirect_stdout(io.StringIO()):
                code = cli.main(["--state-dir", str(self.state_dir), "status"])
        finally:
            sys.stderr = original
        self.assertEqual(code, 2)
        message = json.loads(errors.getvalue())["error"]["message"]
        self.assertIn("supervisor serve", message)
        self.assertIn("--mode direct", message)


if __name__ == "__main__":
    unittest.main()
