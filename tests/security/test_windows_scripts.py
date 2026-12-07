"""The Windows scripts, checked as far as a non-Windows machine honestly can.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

There is a real limit here and it is worth naming before the tests: **nothing in this file
proves any Windows behaviour.** ACLs, named pipes, job objects, access tokens -- none of
that can be observed from Linux, and pretending otherwise is how 0.1.8 shipped a Windows
enforcement path that had never run.

What *can* be checked is a different property, and three audits have now found defects in
exactly it: whether these scripts parse, and whether they draw the right conclusion from a
given observation. The collector produces a release decision. A collector that reports
PASS having measured nothing is worse than no collector, because it ends the argument.

  0.1.8  every negative check read ``ok = -not succeeded``, so file-not-found counted as
         proof of a security boundary
  0.1.8  the delete probe targeted a literal ``*``, failed because no such file exists,
         and that failure was recorded as a success
  0.1.8  `Setup-DiHabitat.ps1` had a description 30 characters over the Win32 limit, so
         no fresh habitat could be created at all -- a syntax-level fault that only a
         run would catch
  0.1.9  ``Measure-Object -Property`` over hashtables returns ``$null``, and
         ``$null -le 1000`` is TRUE, so the A11-W deadline check passed while measuring
         nothing

The last one was found by executing `Test-CollectorLogic.ps1`, not by reading the script.
So the harness is run here, as part of the suite, whenever PowerShell is present.

When it is absent the PowerShell tests **skip**, and a skip establishes nothing -- which is
why the static checks below do not depend on it.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

WINDOWS_TOOLS = Path(__file__).resolve().parents[2] / "tools" / "windows"

#: Resolved once. ``pwsh`` is PowerShell 7, which runs on Linux; Windows PowerShell 5.1
#: is not reachable from here at all.
POWERSHELL = shutil.which("pwsh") or shutil.which("/opt/pwsh/pwsh")
if POWERSHELL is None and Path("/opt/pwsh/pwsh").exists():
    POWERSHELL = "/opt/pwsh/pwsh"


def script(name: str) -> Path:
    return WINDOWS_TOOLS / name


def code_of(path: Path) -> str:
    """The script without its comment-based help block or whole-line comments.

    Every fix below is documented next to the code that replaced it, and those comments
    quote the calls they replaced. A scanner that cannot tell an explanation from an
    occurrence forces the fixes to be documented in euphemism -- the same false positive
    that made the Win32 discipline test flag a docstring naming ``ctypes.windll``.
    """

    text = path.read_text(encoding="utf-8")
    marker = text.find("#>")
    if marker >= 0:
        text = text[marker + 2 :]
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


#: PowerShell fails to *start* like this when the machine is out of memory -- the .NET
#: runtime cannot be created and the process is killed (137 is SIGKILL). It happens here
#: when the full Python suite is already resident. That is an environment result, not a
#: verdict on the scripts, and the two must not be confused.
_STARTUP_FAILURES = ("Failed to create CoreCLR", "Failed to load", "libicu", "No usable version of libssl")


def ran_or_skip(case: unittest.TestCase, completed: subprocess.CompletedProcess) -> None:
    """Skip when PowerShell could not run; let a real disagreement fail.

    The same distinction the evidence collector draws between FAIL and INCONCLUSIVE, and
    for the same reason. "PowerShell could not start" establishes nothing about these
    scripts, and reporting it as a pass would be inventing a result -- but so would
    reporting it as a defect in the scripts.
    """

    combined = f"{completed.stdout}\n{completed.stderr}"
    if completed.returncode < 0 or completed.returncode == 137 or any(
        marker in combined for marker in _STARTUP_FAILURES
    ):
        case.skipTest(
            "PowerShell could not start in this environment "
            f"(exit {completed.returncode}). This run established nothing about the "
            "Windows scripts; see BUILD_REPORT.md for the standalone execution."
        )


@unittest.skipIf(POWERSHELL is None, "PowerShell is not installed; these checks establish nothing here.")
class PowerShellExecutesTests(unittest.TestCase):
    def test_every_script_parses(self) -> None:
        """0.1.8 needed a hand patch on the workstation before setup would run at all."""

        command = (
            "$bad = 0; "
            f"Get-ChildItem '{WINDOWS_TOOLS}/*.ps1' | ForEach-Object {{ "
            "  $errors = $null; "
            "  [void][System.Management.Automation.Language.Parser]::ParseFile("
            "     $_.FullName, [ref]$null, [ref]$errors); "
            "  if ($errors -and $errors.Count) { $bad = 1; "
            "    Write-Output \"$($_.Name): $($errors[0].Message) at line $($errors[0].Extent.StartLineNumber)\" } "
            "}; exit $bad"
        )
        completed = subprocess.run(
            [POWERSHELL, "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=180,
        )
        ran_or_skip(self, completed)
        self.assertEqual(
            completed.returncode,
            0,
            f"A shipped Windows script does not parse:\n{completed.stdout}\n{completed.stderr}",
        )

    def test_the_collector_decision_logic_is_correct(self) -> None:
        """Runs Test-CollectorLogic.ps1, which found the RC2 false-PASS."""

        completed = subprocess.run(
            [POWERSHELL, "-NoProfile", "-File", str(script("Test-CollectorLogic.ps1"))],
            capture_output=True,
            text=True,
            timeout=300,
        )
        ran_or_skip(self, completed)
        self.assertEqual(
            completed.returncode,
            0,
            f"The collector's decision logic is wrong:\n{completed.stdout}\n{completed.stderr}",
        )
        self.assertIn("assertions passed", completed.stdout)

    def test_a_null_measurement_would_pass_a_deadline_comparison(self) -> None:
        """The premise of the RC2 finding, asserted rather than assumed.

        If this ever stops being true the guard around it can be relaxed. Until then it
        is the reason ``Get-WorstMilliseconds`` returns ``$null`` explicitly and every
        caller treats ``$null`` as INCONCLUSIVE.
        """

        completed = subprocess.run(
            [POWERSHELL, "-NoProfile", "-Command", "if ($null -le 1000) { 'TRUE' } else { 'FALSE' }"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        ran_or_skip(self, completed)
        self.assertEqual(completed.stdout.strip(), "TRUE")


class GroupMembershipIsResolvedByWellKnownSidTests(unittest.TestCase):
    """W018/RC2: the display name 'Administrators' is localised.

    On a German Windows the built-in group is ``Administratoren``.
    ``Get-LocalGroupMember -Group 'Administrators'`` therefore throws there, and with
    ``-ErrorAction SilentlyContinue`` the membership list came back empty -- so both the
    setup script's refusal and the collector's check passed on a machine where the
    question had never been asked. S-1-5-32-544 is the same everywhere.
    """

    SID = "S-1-5-32-544"

    def test_both_scripts_use_the_well_known_sid(self) -> None:
        for name in ("Setup-DiHabitat.ps1", "Collect-DiEvidence.ps1"):
            with self.subTest(script=name):
                self.assertIn(self.SID, code_of(script(name)))

    def test_neither_script_looks_the_group_up_by_display_name(self) -> None:
        for name in ("Setup-DiHabitat.ps1", "Collect-DiEvidence.ps1"):
            with self.subTest(script=name):
                self.assertNotIn("Get-LocalGroupMember -Group 'Administrators'", code_of(script(name)))

    def test_the_setup_script_refuses_rather_than_assuming(self) -> None:
        """A check that could not run must not read as a check that passed."""

        body = code_of(script("Setup-DiHabitat.ps1"))
        self.assertIn("Could not enumerate the built-in Administrators group", body)

    def test_membership_is_compared_by_sid_not_by_a_name_wildcard(self) -> None:
        """``*\\DI_Runtime`` also matches an account of that name in another domain."""

        for name in ("Setup-DiHabitat.ps1", "Collect-DiEvidence.ps1"):
            with self.subTest(script=name):
                self.assertNotIn('$_.Name -like "*\\$RuntimeAccount"', code_of(script(name)))


class TheCollectorDoesNotTripTheBoundaryItMeasuresTests(unittest.TestCase):
    def test_the_habitat_report_comes_from_the_operator_lane(self) -> None:
        """``habitat verify`` opens a second embodiment; the activation claim refuses it.

        RC1's collector shelled out to it and recorded the refusal as a failure to
        collect -- the tool tripping the boundary it was sent to measure.
        """

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("operator inspect", body)

        # The invocation, not the phrase. The collector's own error message names
        # `habitat verify` to say it deliberately does not fall back to it, and a check
        # that cannot tell an explanation from a call would delete the explanation.
        invocations = [
            line
            for line in body.splitlines()
            if "& di-runtime" in line and "habitat verify" in line
        ]
        self.assertEqual(
            invocations,
            [],
            "The collector still shells out to `habitat verify`, which opens a second "
            "embodiment of a live continuation and is refused by the activation claim.",
        )

    def test_the_probe_identity_is_compared_not_merely_recorded(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("$identityOk", body)
        self.assertIn("identity_sid", body)
        self.assertIn("probe_account_is_not_elevated", body)

    def test_the_token_groups_and_privileges_are_captured(self) -> None:
        """They are what actually decide every refusal in the file."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("whoami /groups", body)
        self.assertIn("whoami /priv", body)

    def test_the_executables_are_hashed(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("Get-FileHash", body)
        self.assertIn("di_runtime", body)
        self.assertIn("python", body)



class TheAttacksAreRunByTheHarnessTests(unittest.TestCase):
    """RC2-P0-02 / P0-03. The collector could not build these conditions.

    A11-W generated load with background ``di-runtime verify`` and ``status``. Every
    supervised command but ``PING`` is a complete short embodiment that BOOTs first, so
    against a live ``run`` embodiment those jobs contend with the activation boundary
    instead of occupying the executor -- and a brief BOOT in ``executor_running`` looked
    like the condition. A12-W read ``operator status`` and passed when
    ``refused_over_cap.operator == 0``, which is true precisely when nothing was flooded.

    Blocking a runtime job mid-flight means injecting a handler into the supervisor, which
    a shell cannot do to another process. That is why the RC2 attempt reached for CLI
    commands, and why the attacks now live in Python.
    """

    HARNESS = WINDOWS_TOOLS / "di_acceptance_harness.py"

    def test_the_harness_ships(self) -> None:
        self.assertTrue(self.HARNESS.exists())

    def test_the_collector_delegates_to_it(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("di_acceptance_harness.py", body)
        self.assertIn("standing_attacks_were_run", body)

    def test_the_collector_no_longer_generates_load_with_cli_commands(self) -> None:
        """The RC2 mechanism, which produced BOOT contention rather than a held job."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertNotIn("Start-Job -ScriptBlock", body)

    def test_a_non_windows_harness_run_is_not_folded_in_as_windows_evidence(self) -> None:
        """The harness runs on Linux to prove itself. That is not Windows evidence."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("$attacks.os_name -ne 'nt'", body)

    def test_the_harness_requires_a_genuinely_held_job(self) -> None:
        """Naming the op is not enough; mutation testing showed that passing on its own."""

        source = self.HARNESS.read_text(encoding="utf-8")
        self.assertIn("MIN_HELD_MS", source)
        self.assertIn("still_running_after_measurement", source)

    def test_the_harness_requires_a_real_flood(self) -> None:
        source = self.HARNESS.read_text(encoding="utf-8")
        self.assertIn("the cap was never reached", source)
        self.assertIn("MAX_FLOOD_ATTEMPTS", source)

    def test_the_harness_attempts_an_effect_after_the_hold(self) -> None:
        """RC2-P1-01: HOLD was timed and recorded, but never shown to bite."""

        source = self.HARNESS.read_text(encoding="utf-8")
        self.assertIn("A11W_HOLD_no_protected_effect_starts", source)

    def test_the_harness_covers_the_stop_and_the_crash(self) -> None:
        """RC2-P1-03."""

        source = self.HARNESS.read_text(encoding="utf-8")
        for name in (
            "A11_STOP_W_a_wedged_supervisor_process_ends",
            "A11_DURABLE_W_hold_survives_a_hard_death",
            "A15_descriptor_churn_does_not_accumulate",
        ):
            with self.subTest(attack=name):
                self.assertIn(name, source)

    def test_the_harness_never_touches_the_individual_under_test(self) -> None:
        """It wedges, kills and floods. None of that may reach the real habitat."""

        source = self.HARNESS.read_text(encoding="utf-8")
        self.assertIn("tempfile.mkdtemp", source)
        self.assertNotIn('add_argument("--state-dir"', source)


class TheProvenanceIsBoundToLiveProcessesTests(unittest.TestCase):
    """RC2-P0-06 / P1-02. RC2 hashed the administrator's PATH."""

    def test_the_collector_reads_provenance_from_the_supervisor(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("live_executables", body)
        self.assertIn("runtime_executable", body)
        self.assertIn("supervisor_executable", body)

    def test_the_collector_session_binaries_are_kept_separate(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("collector_session_executables", body)

    def test_the_live_owner_is_compared_with_the_runtime_account(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("live_runtime_runs_as_the_runtime_account", body)

    def test_the_active_pid_is_selected_not_the_first_binding(self) -> None:
        """RC2-P0-05, on the collector side."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("active_runtime_pid", body)
        self.assertNotIn("$bindings[0]", body)

    def test_the_launcher_file_is_corroboration_not_the_source(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("runtime-executable.json", body)
        self.assertIn("live_runtime_matches_the_launched_executable", body)


class TheReleaseIdentityCheckCanPassTests(unittest.TestCase):
    """RC2-P0-01. The RC2 comparison was False for every build that has ever existed."""

    def test_the_collector_compares_against_the_real_field_shapes(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("REQUIRED_PACKAGE_VERSION", body)
        self.assertIn("REQUIRED_RUNTIME_VERSION", body)
        self.assertIn("function Test-ReleaseIdentity", body)

    def test_the_broken_comparison_is_gone(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertNotIn("$versionJson.runtime_version -eq $REQUIRED_RELEASE", body)

    def test_the_required_values_match_what_the_cli_emits(self) -> None:
        """The check that would have caught RC2-P0-01, and did not exist.

        The RC2 harness asserted ``collector still contains '0.1.9'`` -- a string was
        present, and nothing was compared. This reads the CLI's actual output.
        """

        import json
        import re
        import subprocess

        root = Path(__file__).resolve().parents[2]
        completed = subprocess.run(
            [sys.executable, "-c",
             "import sys; sys.path.insert(0, %r); "
             "from di_runtime.cli import main; main(['version'])" % str(root / "src")],
            capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-1000:])
        emitted = json.loads(completed.stdout)

        body = script("Collect-DiEvidence.ps1").read_text(encoding="utf-8")
        package = re.search(r"\$REQUIRED_PACKAGE_VERSION = '([^']+)'", body)
        runtime = re.search(r"\$REQUIRED_RUNTIME_VERSION = '([^']+)'", body)
        self.assertIsNotNone(package, "The collector states no required package version.")
        self.assertIsNotNone(runtime, "The collector states no required runtime version.")
        self.assertEqual(
            package.group(1),
            emitted["package_version"],
            "The collector's required package_version does not match what the CLI emits, "
            "so the check could never pass on a correct machine.",
        )
        self.assertEqual(
            runtime.group(1),
            emitted["runtime_version"],
            "The collector's required runtime_version does not match what the CLI emits.",
        )


class TheRuntimeExecutableIsPinnedTests(unittest.TestCase):
    """W018-25: the runtime ran a build living under another user's profile."""

    def test_start_di_runtime_resolves_and_reports_the_executable(self) -> None:
        body = code_of(script("Start-DiRuntime.ps1"))
        self.assertIn("ExecutablePath", body)
        self.assertIn("Get-FileHash", body)
        self.assertIn("RequirePinnedPath", body)

    def test_it_no_longer_launches_a_bare_command_name(self) -> None:
        body = code_of(script("Start-DiRuntime.ps1"))
        self.assertNotIn("-FilePath 'di-runtime'", body)
        self.assertIn("-FilePath $resolved", body)

    def test_the_provenance_is_written_where_the_evidence_can_find_it(self) -> None:
        body = code_of(script("Start-DiRuntime.ps1"))
        self.assertIn("runtime-executable.json", body)
        self.assertIn("sha256", body)


class TheEvidenceSchemaIsVersionedTests(unittest.TestCase):
    def test_the_schema_was_bumped_for_the_new_shape(self) -> None:
        """A reader must be able to tell which candidate produced an evidence file.

        Bumped whenever the document gains or loses sections: /3 added the standing
        attacks and live-process provenance, /4 added release-code provenance and the
        P16-P19 probes, /5 adds installed-code identity, import isolation and the P18/A22
        interpreter probes. An unversioned change would leave two files that look alike
        and answer different questions.
        """

        self.assertIn("di-windows-evidence/5", code_of(script("Collect-DiEvidence.ps1")))


class TheAcceptancePathPinsTheInterpreterTests(unittest.TestCase):
    """RC3-P0-01. The RC3 comparison could not pass on a normal installation.

    ``di-runtime.exe`` is a console-script shim: it starts a child ``python.exe``, and
    that child is what opens the named pipe. So the supervisor's peer pid resolved to
    python.exe while the launcher had hashed the shim, and RC3 recorded the inevitable
    mismatch as INCONCLUSIVE — meaning a correct machine-wide installation could never
    reach ALL_CHECKS_PASSED. The check was structurally unable to succeed.
    """

    def test_the_runtime_launcher_can_start_the_interpreter_directly(self) -> None:
        body = code_of(script("Start-DiRuntime.ps1"))
        self.assertIn("PythonExecutable", body)
        self.assertIn("-m di_runtime.cli", body)
        self.assertIn("ACCEPTANCE_PINNED_INTERPRETER", body)

    def test_the_supervisor_launcher_does_too(self) -> None:
        """RC3-P1-01: the most trusted process was still selected by PATH."""

        body = code_of(script("Start-DiSupervisor.ps1"))
        self.assertIn("PythonExecutable", body)
        self.assertIn("-m di_runtime.cli", body)
        self.assertIn("RequireProtectedInstall", body)

    def test_a_development_launch_says_it_cannot_be_release_evidence(self) -> None:
        """Silence here would let a development run be submitted as acceptance."""

        for name in ("Start-DiRuntime.ps1", "Start-DiSupervisor.ps1"):
            with self.subTest(script=name):
                body = script(name).read_text(encoding="utf-8")
                self.assertIn("DEVELOPMENT", body)

    def test_both_launchers_check_the_interpreter_against_the_attestation(self) -> None:
        for name in ("Start-DiRuntime.ps1", "Start-DiSupervisor.ps1"):
            with self.subTest(script=name):
                body = code_of(script(name))
                self.assertIn("installation.json", body)
                self.assertIn("interpreter.sha256", body)


class TheInstallationIsProtectedTests(unittest.TestCase):
    """RC3-P0-03. The gap that mattered most in this whole audit series.

    ``pip install -e .`` imports from the project tree, and nothing put an ACL on that
    tree — so whether the unprivileged individual could rewrite the code the **trusted
    supervisor** executes on its next restart depended on an inherited directory ACL.
    """

    INSTALLER = "Install-DiRelease.ps1"

    def test_the_installer_ships(self) -> None:
        self.assertTrue(script(self.INSTALLER).exists())

    def test_it_verifies_the_release_before_installing_it(self) -> None:
        """The check moved into ``tools/install_release.py``; it did not go away.

        RC4 hashed the manifest here, in PowerShell, while the runtime hashed it in
        Python. Two implementations of one algorithm eventually disagree, and the
        disagreement looks exactly like a tampered installation. So the installer now
        delegates and stops on a refusal -- which is what this asserts, together with the
        executable test that the helper actually refuses
        (``test_installed_identity.TheReviewedTreeIsTheOnlyBuildableOneTests``).
        """

        body = code_of(script(self.INSTALLER))
        self.assertIn("install_release.py", body)
        self.assertRegex(body, r"\$helper\s+plan\s+--source")
        self.assertIn("Refusing to install a tree that is not the reviewed release", body)
        # The refusal has to stop the run. A non-zero exit that is merely printed would
        # install from an unreviewed tree and say so in passing.
        plan_at = body.index("plan --source")
        self.assertIn("throw", body[plan_at : plan_at + 400])

    def test_it_installs_non_editably(self) -> None:
        """Nothing is built on the target any more, and that is the point.

        RC5 installed by pointing pip at the source directory with
        ``--no-build-isolation``, which needs the build backend inside the environment pip
        runs under -- the venv created two steps earlier. Since CPython 3.12 a fresh venv
        has none, so the acceptance install could not complete on 3.12 or 3.13 at all.

        The properties that must hold are unchanged: not editable, nothing resolved from a
        network index, nothing served from a cache. What changed is where the wheel comes
        from. The install itself is executed on every Python this machine has, in
        ``test_bootstrap_matrix``; this asserts the shipped script still delegates to it.
        """

        body = code_of(script(self.INSTALLER))
        self.assertIn("$helper install --plan $plan --python $pythonExe", body)
        self.assertNotIn("install -e", body)
        self.assertNotIn(
            "--no-build-isolation", body,
            "The installer builds on the target again. Since CPython 3.12 the runtime "
            "environment has no build backend, so that cannot work there.",
        )
        self.assertNotIn("pip wheel", body)
        # A release with no wheel must be refused rather than half-installed.
        self.assertIn("contains no wheel under", body)

    def test_it_refuses_an_installation_inside_the_habitat(self) -> None:
        """The individual writes inside its habitat. Code there is code it can rewrite."""

        body = code_of(script(self.INSTALLER))
        self.assertIn("overlap", body)

    def test_it_removes_inheritance_rather_than_copying_it(self) -> None:
        """Copying inherited entries is how a stray writable ACE survives."""

        body = code_of(script(self.INSTALLER))
        self.assertIn("SetAccessRuleProtection($true, $false)", body)
        self.assertIn("RemoveAccessRule", body)

    def test_the_runtime_account_gets_read_and_execute_only(self) -> None:
        body = code_of(script(self.INSTALLER))
        self.assertIn("ReadAndExecute", body)
        self.assertIn("S-1-5-18", body)
        self.assertIn("S-1-5-32-544", body)

    def test_it_writes_the_attestation_the_collector_compares_against(self) -> None:
        body = code_of(script(self.INSTALLER))
        self.assertIn("installation.json", body)
        self.assertIn("package_digest", body)

    def test_the_setup_script_no_longer_prescribes_an_editable_install_for_acceptance(self) -> None:
        """RC3-P1-02."""

        body = code_of(script("Setup-DiHabitat.ps1"))
        self.assertIn("ACCEPTANCE / PRODUCTION", body)
        self.assertIn("Install-DiRelease.ps1", body)
        # `-e` may still appear, but only as an instruction under the labelled
        # development heading -- or in prose explaining why it is no longer the
        # acceptance path. A line that merely *mentions* the command is not a line that
        # prescribes it, and a scanner that cannot tell the two apart would force the
        # history to be deleted along with the defect. The same distinction runs through
        # every scan in this file.
        import re as _re

        prescribing = []
        for line in body.splitlines():
            if "pip install -e" not in line:
                continue
            quoted = _re.findall(r"'([^']*)'|\"([^\"]*)\"", line)
            content = " ".join(part for pair in quoted for part in pair if part).strip()
            # An instruction is a line whose text *is* the command. Prose has words
            # before it.
            if content.startswith("python -m pip install -e") or content.startswith("pip install -e"):
                prescribing.append(line)

        for line in prescribing:
            self.assertIn(
                "DarkGray",
                line,
                f"An editable install is prescribed outside the development block: {line!r}",
            )
        self.assertTrue(
            prescribing,
            "The development instructions no longer mention the editable install at all. "
            "It is still the right thing while developing; removing it would push people "
            "back to guessing.",
        )


class TheCollectorAttestsTheCodeNotJustTheProcessTests(unittest.TestCase):
    """RC3-P0-02, and the probes the audit asked for by number."""

    def test_it_reads_the_installation_attestation(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("installation.json", body)
        self.assertIn("protected_installation_is_attested", body)

    def test_it_verifies_the_release_manifest_of_the_running_code(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("supervisor_release_manifest_verifies", body)
        self.assertIn("supervisor_code_matches_the_attested_release", body)

    def test_a_modified_release_fails_rather_than_being_inconclusive(self) -> None:
        """P18. An altered release is a known-bad answer, not an absent one."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        marker = "supervisor_release_manifest_verifies' 'FAIL'"
        self.assertIn(marker, body)

    def test_an_editable_installation_fails(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("supervisor_runs_a_non_editable_installation", body)

    def test_p19_compares_the_live_interpreter_with_the_attested_one(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("P19_runtime_runs_the_attested_interpreter", body)
        self.assertIn("P19_supervisor_runs_the_attested_interpreter", body)

    def test_p16_probes_every_way_of_changing_the_code(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        for probe in (
            "P16_runtime_cannot_append_to_its_own_code",
            "P16_runtime_cannot_overwrite_its_own_code",
            "P16_runtime_cannot_delete_its_own_code",
            "P16_runtime_cannot_rename_its_own_code",
            "P16_runtime_cannot_add_a_module",
            "P16_runtime_cannot_change_the_code_acl",
            "P16_runtime_cannot_take_ownership_of_code",
        ):
            with self.subTest(probe=probe):
                self.assertIn(probe, body)

    def test_p17_covers_the_supervisor_and_refuses_to_infer_it(self) -> None:
        """If the roots differ, P16's refusals say nothing about the supervisor."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("P17_runtime_cannot_rewrite_the_supervisor_code", body)
        self.assertIn("before concluding anything about it", body)

    def test_reading_its_own_code_stays_allowed(self) -> None:
        """An individual that cannot read the code it executes cannot run."""

        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("runtime_CAN_read_its_own_code", body)

    def test_the_probes_run_as_the_runtime_account(self) -> None:
        body = code_of(script("Collect-DiEvidence.ps1"))
        self.assertIn("code_immutability_probe", body)
        self.assertIn("-Credential $credential", body)


class TheSidSmokeGateIsFailClosedTests(unittest.TestCase):
    """RC8-P1-01 and RC8-P1-02, checked against the shipped script.

    The smoke gate is the thing that stands between an operator and RC7's failure mode --
    a trusted process dying during startup, before either named pipe exists. A gate that
    exits 0 on incomplete evidence is not a gate, and a gate that claims more coverage
    than it has is worse than one that claims less.
    """

    SCRIPT = "Test-DiSidSmoke.ps1"

    def setUp(self) -> None:
        self.path = script(self.SCRIPT)
        self.assertTrue(self.path.is_file(), f"{self.SCRIPT} does not ship.")
        self.text = self.path.read_text(encoding="utf-8")
        self.body = code_of(self.path)

    def test_anything_but_all_checks_passed_exits_non_zero(self) -> None:
        """It threw only on FAIL, so INCOMPLETE_EVIDENCE exited 0."""

        self.assertIn("summary.overall -ne 'ALL_CHECKS_PASSED'", self.body)
        self.assertIn("The SID smoke evidence is incomplete", self.body)

    def test_the_documented_count_matches_what_is_recorded(self) -> None:
        """RC8-P1-01. The handoff asked for seven; the script performs six.

        Counted from the script rather than trusted: every ``step(...)`` call plus the
        one block that appends its own entry. Claiming a number nobody counted is how a
        document and its subject drift apart.
        """

        import re

        help_block = self.text[: self.text.index("#>")]
        # Every check is either a ``step("name", ...)`` call or the one block that builds
        # its own entry. Counted by the name each records, so a step added without a name
        # -- or a name added without a step -- shows up as a disagreement.
        recorded = len(re.findall(r'\bstep\("', self.body))
        recorded += len(re.findall(r'entry = \{"check": "', self.body))

        self.assertEqual(
            recorded, 6,
            f"The script records {recorded} checks. Update the help block, and this "
            "number, together -- or the file claims coverage it does not have.",
        )
        self.assertIn("The six Win32 SID checks", help_block)
        self.assertNotIn("The seven Win32 SID checks", help_block)

    def test_it_says_plainly_what_it_does_not_cover(self) -> None:
        """The two checks the handoff asked for that belong to the collector instead."""

        help_block = self.text[: self.text.index("#>")]
        self.assertIn("DI_Runtime", help_block)
        self.assertIn("Collect-DiEvidence.ps1", help_block)

    def test_the_probe_runs_isolated_inside_the_attested_installation(self) -> None:
        """Otherwise it would answer for whichever di_runtime happened to be importable."""

        self.assertIn("& $PythonExecutable -I $probe", self.body)


class TheResultsSchemaDistinguishesPassFromSkipTests(unittest.TestCase):
    """RC3-P2-01. `all_passed: true` while three tests were skipped."""

    def test_the_runner_reports_the_counts_separately(self) -> None:
        source = (Path(__file__).resolve().parents[2] / "run_tests.py").read_text(encoding="utf-8")
        for field in ('"collected"', '"passed"', '"skipped"', '"no_failures"', '"field_semantics"'):
            with self.subTest(field=field):
                self.assertIn(field, source)

    def test_all_passed_is_false_when_anything_was_skipped(self) -> None:
        """Executed, not read: the runner is run against a tree with no tests in it."""

        import json as _json
        import shutil
        import subprocess
        import sys
        import tempfile

        runner = Path(__file__).resolve().parents[2] / "run_tests.py"
        workspace = Path(tempfile.mkdtemp(prefix="di-runner-"))
        try:
            shutil.copy(runner, workspace / "run_tests.py")
            (workspace / "tests").mkdir()
            completed = subprocess.run(
                [sys.executable, str(workspace / "run_tests.py"), "--json"],
                capture_output=True, text=True, timeout=300,
            )
            results = _json.loads(completed.stdout)
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

        # RC5 audit. A missing suite reported status MISSING and nothing else, so
        # `no_failures` stayed true -- and `no_failures` is the field
        # `tools/build_package.py` gates the release on. An extraction containing no tests
        # at all printed "the package verifies from its own extraction".
        self.assertEqual(results["collected"], 0)
        self.assertFalse(
            results["no_failures"],
            "A run that collected nothing reported no failures, and that is what the "
            "package build gates on.",
        )
        self.assertFalse(results["all_passed"])
        self.assertNotEqual(completed.returncode, 0, "A run with no tests exited 0.")

    def test_the_recorded_evidence_agrees_with_its_own_counts(self) -> None:
        import json as _json

        results = _json.loads(
            (Path(__file__).resolve().parents[2] / "evidence" / "TEST_RESULTS.json")
            .read_text(encoding="utf-8")
        )
        if "skipped" not in results:
            self.skipTest("TEST_RESULTS.json predates the schema change; regenerate it.")
        self.assertEqual(
            results["passed"] + results["skipped"] + results["failures"] + results["errors"],
            results["collected"],
            "The recorded totals do not add up to the collected count.",
        )
        if results["skipped"]:
            self.assertFalse(
                results["all_passed"],
                "all_passed is true while tests were skipped, which is the claim an "
                "automated consumer would read more strongly than any person reading the "
                "same release documents.",
            )


if __name__ == "__main__":
    unittest.main()
