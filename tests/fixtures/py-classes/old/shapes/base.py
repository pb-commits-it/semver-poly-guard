class Base:
    def ident(self):
        return id(self)


class Mixin:
    def mix(self):
        return 1


class _Core:
    def core(self):
        return 2
