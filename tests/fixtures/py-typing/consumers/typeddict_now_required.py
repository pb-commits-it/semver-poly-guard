# expect: old-ok new-error
# finding: PY-TYPEDDICT-KEY-NOW-REQUIRED typed.Settings.port
from typed import Settings

s: Settings = {"host": "h"}
