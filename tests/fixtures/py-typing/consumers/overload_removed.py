# expect: old-ok new-error
# finding: PY-OVERLOAD-NOT-ACCEPTED typed.get
from typed import get

n: int = get(1)
