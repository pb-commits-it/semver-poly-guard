# expect: old-ok new-error
# finding: PY-RETURN-TYPE-WIDENED typed.lookup
from typed import lookup

value: str = lookup("a")
