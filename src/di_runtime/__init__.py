"""DI-RUNTIME 0.1.x - Digital Individual runtime.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).
"""

__version__ = "0.1.9"
ARCHITECTURE_VERSION = "DI-PROJECT v0.6.1"
RUNTIME_VERSION = "DI-RUNTIME 0.1.9"
MILESTONE = "Windows Named-Pipe & Independent Operator Control Closure"

#: Which candidate of 0.1.9 this is. 0.1.9 has not been accepted, so the candidate is part
#: of what identifies a build -- two candidates with the same version number are not the
#: same code, and evidence from one must not be readable as evidence from the other.
#:
#: It lives **here**, inside the package, for two reasons. The acceptance harness runs from
#: the protected installation on the workstation, where VERSION.json is not installed; and
#: a label that ships inside the package is covered by the package digest, so it cannot be
#: changed without the attestation noticing. RC6-P2-01: the harness printed an RC5 banner
#: while writing RC6 into its own evidence file, because the two were separate strings.
RELEASE_CANDIDATE = "RC9"

#: What every banner and evidence file says. One string, built once.
RELEASE_LABEL = f"{RUNTIME_VERSION} {RELEASE_CANDIDATE}"
