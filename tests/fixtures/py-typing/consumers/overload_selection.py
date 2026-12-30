# expect: old-ok new-error
# finding: PY-RETURN-TYPE-WIDENED typed.fetch
from typed import fetch

n: int = fetch(1)
