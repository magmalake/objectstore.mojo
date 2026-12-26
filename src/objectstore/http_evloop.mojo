"""Kept so that programs written when evloop was opt-in still compile.

The evloop transport is what `objectstore.http` uses on its own; there is
nothing to install.
"""

from .http import _use_builtin


def install() raises:
    """Selects the built-in transport, which is already the default: this only
    undoes an earlier `install_backend`."""
    _use_builtin()
