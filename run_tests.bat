@echo off
REM Copyright (c) 2026 Ahmet Ase.
REM Licensed under the MIT License (see LICENSE).
REM
REM Executes the DI-RUNTIME test suites and reports each one separately.

setlocal
cd /d "%~dp0"
py -3 run_tests.py %*
endlocal
