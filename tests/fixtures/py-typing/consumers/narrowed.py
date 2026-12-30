# expect: old-ok new-error
# finding: PY-PARAM-TYPE-NARROWED typed.parse
from typed import parse

parse(b"raw")
