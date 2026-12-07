"""Compatibility shim for the DI-RUNTIME 0.1.0 package name.

Copyright (c) 2026 Ahmet Ase.
Licensed under the MIT License (see LICENSE).

DI-RUNTIME 0.1.0 shipped as ``digital_individual``. The 0.1.x family uses the
``di_runtime`` package laid out in the master plan's repository target. Scripts written
against the old name keep working through this module rather than being broken by a
rename that carries no benefit for them.

``IdentityService`` here is the 0.1.6 service, so it requires a migrated store. Opening
a schema version 1 store raises ``SchemaMigrationError`` naming the migrate command,
instead of silently reinterpreting old data.
"""

from di_runtime import ARCHITECTURE_VERSION, RUNTIME_VERSION, __version__
from di_runtime.errors import (
    ActiveRuntimeError,
    AlreadyInitializedError,
    DIRuntimeError,
    IdentityIntegrityError,
    NotInitializedError,
)
from di_runtime.identity.service import IdentityService
from di_runtime.persistence.store import ContinuityStore

__all__ = [
    "ARCHITECTURE_VERSION",
    "ActiveRuntimeError",
    "AlreadyInitializedError",
    "ContinuityStore",
    "DIRuntimeError",
    "IdentityIntegrityError",
    "IdentityService",
    "NotInitializedError",
    "RUNTIME_VERSION",
    "__version__",
]
