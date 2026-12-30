"""Typing fixtures: OLD."""
from collections.abc import Sequence
from typing import NotRequired, Protocol, TypedDict, overload


def parse(data: str | bytes) -> dict[str, int]:
    return {}


def lookup(key: str) -> str:
    return key


def scale(x: int) -> float:
    return float(x)


def items() -> Sequence[int]:
    return [1]


def take(xs: list[int]) -> None:
    return None


@overload
def get(key: str) -> str: ...
@overload
def get(key: int) -> int: ...
def get(key):
    return key


def conv(x: int | str) -> int | str:
    return x


class Options(TypedDict):
    name: str
    retries: NotRequired[int]


class Result(TypedDict):
    code: int


class Reader(Protocol):
    def read(self) -> bytes: ...


class Config:
    timeout: float = 1.0
    label: str = "x"


def opaque(x: "SomeLib") -> None:  # noqa: F821
    return None


@overload
def fetch(x: int) -> int: ...
@overload
def fetch(x: str) -> str: ...
def fetch(x):
    return x


class Settings(TypedDict):
    host: str
    port: NotRequired[int]
