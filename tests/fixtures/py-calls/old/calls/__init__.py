"""Call-compatibility fixtures: OLD."""


class Registry:
    def route(self, path):
        return lambda f: f


some_registry = Registry()


def removed_param(a, b=1):
    return a, b


def renamed(path, mode="r"):
    return path, mode


def required_added(a):
    return a


def default_removed(a, b=None):
    return a, b


def kw_only_now(a, b=1):
    return a, b


def posonly_now(name):
    return name


def varargs(*args):
    return args


def varkw(a, **options):
    return a, options


def swapped(src, dst):
    return src, dst


def swapped_posonly(x, y, /):
    return x, y


def widened(a):
    return a


async def became_sync():
    return 1


def to_constant():
    return 3


@some_registry.route("/x")
def decorated(a, b):
    return a, b


def kept_by_kwargs(a, *, flag=False):
    return a, flag
