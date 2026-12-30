"""Class-compatibility fixtures: OLD."""
import enum
from dataclasses import dataclass

from .base import Base, Mixin


class Color(enum.Enum):
    RED = 1
    GREEN = 2
    BLUE = 3


class Shape(Base, Mixin):
    sides = 0

    def __init__(self, name, scale=1.0):
        self.name = name
        self.scale = scale

    def area(self, precision=2):
        return 0

    @property
    def label(self):
        return self.name

    @label.setter
    def label(self, value):
        self.name = value

    @classmethod
    def unit(cls):
        return cls("unit")

    def describe(self):
        return self.name

    def __len__(self):
        return self.sides


@dataclass
class Point:
    x: float
    y: float
    z: float = 0.0


class Square(Shape):
    sides = 4


class Wrapper(dict):
    def extra(self):
        return 1


from .base import _Core


class Engine(_Core):
    pass
