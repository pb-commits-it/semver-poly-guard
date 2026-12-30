# expect: old-ok new-error
# finding: PY-PROTOCOL-MEMBER-ADDED typed.Reader.close
from typed import Reader


class Mine:
    def read(self) -> bytes:
        return b""


def use(r: Reader) -> None:
    return None


use(Mine())
