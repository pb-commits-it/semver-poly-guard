def a():
    return 6


def __getattr__(name):
    raise AttributeError(name)
