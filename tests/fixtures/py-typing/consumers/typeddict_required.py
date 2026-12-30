# expect: old-ok new-error
# finding: PY-TYPEDDICT-KEY-REQUIRED-ADDED typed.Options.timeout
from typed import Options

o: Options = {"name": "a"}
