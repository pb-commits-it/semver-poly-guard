# expect: old-ok new-error
# finding: PY-PARAM-TYPE-NARROWED typed.take
from typed import take

xs: list[int] = [1]
take(xs)
