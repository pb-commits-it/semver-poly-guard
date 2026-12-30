# expect: ok
# silent: typed.scale typed.items typed.conv typed.Config.label
from collections.abc import Sequence

from typed import Config, conv, items, scale

scale(1)
s: Sequence[int] = items()
v: int | str = 1 if s else "a"
r: int | str = conv(v)
label: str = Config().label
