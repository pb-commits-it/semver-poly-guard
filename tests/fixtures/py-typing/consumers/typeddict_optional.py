# expect: old-ok new-error
# finding: PY-TYPEDDICT-KEY-NOW-OPTIONAL typed.Result.code
from typed import Result


def code(r: Result) -> int:
    return r["code"]
