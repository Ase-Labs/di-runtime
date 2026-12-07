#!/usr/bin/env bash
# Copyright (c) 2026 Ahmet Ase.
# Licensed under the MIT License (see LICENSE).
#
# Executes the DI-RUNTIME test suites and reports each one separately.

set -euo pipefail
cd "$(dirname "$0")"
python3 run_tests.py "$@"
