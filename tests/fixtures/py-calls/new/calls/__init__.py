"""Call-compatibility fixtures: NEW."""


class Registry:
    def route(self, path):
        return lambda f: f


some_registry = Registry()


def removed_param(a):
    return a


def renamed(filename, mode="r"):
    return filename, mode


def required_added(a, b):
    return a, b


def default_removed(a, b):
    return a, b


def kw_only_now(a, *, b=1):
    return a, b


def posonly_now(name, /):
    return name


def varargs():
    return ()


def varkw(a):
    return a


def swapped(dst, src):
    return src, dst


def swapped_posonly(y, x, /):
    return x, y


def widened(a, b=None, *args, **kw):
    return a, b, args, kw


def became_sync():
    return 1


to_constant = 3


@some_registry.route("/x")
def decorated(a):
    return a


def kept_by_kwargs(a, **kw):
    return a, kw
