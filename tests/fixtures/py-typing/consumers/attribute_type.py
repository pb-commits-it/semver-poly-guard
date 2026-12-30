# expect: old-ok new-error
# finding: PY-ATTR-TYPE-CHANGED typed.Config.timeout
from typed import Config

t: float = Config().timeout
