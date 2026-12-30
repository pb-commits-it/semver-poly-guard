"""A small package used to exercise removal rules."""
import sys

from .core import Engine

__all__ = ["Engine", "VERSION", "added"]
VERSION = "1.1"


def added():
    return 8
