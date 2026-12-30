"""A small package used to exercise removal rules."""
import sys
from os import path

from . import legacy
from ._compat import shim
from .core import Engine, helper

if sys.version_info < (3, 12):

    def old_only():
        return 1


__all__ = ["Engine", "helper", "shim", "VERSION"]
VERSION = "1.0"
