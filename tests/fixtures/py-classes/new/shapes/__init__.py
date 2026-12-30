"""Class-compatibility fixtures: NEW."""
import enum
from dataclasses import dataclass

from .base import Base


class Color(enum.Enum):
    RED = 1
    BLUE = 3


class Shape(Base):
    sides = 0

    def __init__(self, name, *, scale=1.0):
        self.name = name
        self.scale = scale

    def area(self):
        return 0

    @property
    def label(self):
        return self.name

    @staticmethod
    def unit():
        return Shape("unit")

    describe = "a shape"

    def __len__(self):
        return self.sides


@dataclass
class Point:
    y: float
    x: float
    z: float = 0.0


class Square(Shape):
    sides = 4


class Wrapper(dict):
    pass


from .base import _Core


class Engine(_Core):
    pass
