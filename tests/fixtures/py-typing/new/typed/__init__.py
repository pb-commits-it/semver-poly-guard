"""Typing fixtures: NEW."""
from collections.abc import Sequence
from typing import NotRequired, Protocol, TypedDict, overload


def parse(data: str) -> dict[str, int]:
    return {}


def lookup(key: str) -> str | None:
    return key


def scale(x: float) -> float:
    return float(x)


def items() -> list[int]:
    return [1]


def take(xs: list[float]) -> None:
    return None


@overload
def get(key: str) -> str: ...
@overload
def get(key: bytes) -> bytes: ...
def get(key):
    return key


@overload
def conv(x: int) -> int: ...
@overload
def conv(x: str) -> str: ...
def conv(x):
    return x


class Options(TypedDict):
    name: str
    retries: NotRequired[int]
    timeout: float


class Result(TypedDict):
    code: NotRequired[int]


class Reader(Protocol):
    def read(self) -> bytes: ...
    def close(self) -> None: ...


class Config:
    timeout: float | None = 1.0
    label: str = "x"


def opaque(x: "OtherLib") -> None:  # noqa: F821
    return None


@overload
def fetch(x: int | str) -> object: ...
@overload
def fetch(x: int) -> int: ...
def fetch(x):
    return x


class Settings(TypedDict):
    host: str
    port: int
