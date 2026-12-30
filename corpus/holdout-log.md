# Holdout scan log

## Conventions applied
- Release lists come from the PyPI JSON API (`https://pypi.org/pypi/<pkg>/json`) and the npm registry document (`https://registry.npmjs.org/<pkg>`).
- Version order uses PEP 440 (PyPI) / semver (npm). Pre-releases, dev releases and releases with no uploaded files are left out of the ordering; yanked releases that still have files are kept.
- "Scanned" = releases NEW that pass the version/date filters (OLD >= 1.0, same major, NEW released 2019-01-01..2026-12-01), examined in ascending order up to and including the first eligible one.
- Artifact rule: both OLD and NEW must have a py3-none-any (or py2.py3-none-any) wheel, else a cp311, else a cp312 manylinux x86_64 wheel. If either side has none of these, the release is excluded as "no qualifying wheel pair" (the change cannot be checked in the prescribed artifact).
- Only changes that can break callers count (removal, rename, narrowed/changed parameter types or signatures, changed return types). Additions, parameter-type widenings, deprecations, behaviour-only changes and dependency/Python-support drops are excluded.
- Every downloaded artifact's sha256 was computed locally and compared with the registry digest (PyPI `digests.sha256`, npm `dist.integrity`).

## PyPI

### aiohttp
Notes read: https://github.com/aio-libs/aiohttp/blob/master/CHANGES.rst (raw copy fetched from raw.githubusercontent.com).
Scanned 21 releases (3.5.2 .. 3.9.0).
- 3.5.2: notes say `Payload.size` annotation changed `Optional[float]` -> `Optional[int]` (also "Remove wildcard imports", an internal refactor); excluded: no qualifying wheel pair (3.5.1 has only cp35-cp37 wheels, 3.5.2 has no Linux wheels).
- 3.5.3, 3.5.4, 3.6.0, 3.6.1, 3.6.2, 3.6.3, 3.7.0, 3.7.1, 3.7.2, 3.7.3, 3.7.4, 3.7.4.post0, 3.8.0, 3.8.1, 3.8.2: excluded: no qualifying wheel pair (OLD or NEW lacks py3-none-any and cp311/cp312 manylinux x86_64 wheels; 3.6.0 and 3.6.2 have a py3-none-any wheel but their OLD releases 3.5.4 and 3.6.1 do not). Notes not used for these.
- 3.8.3: bugfix only (multidict bound). 3.8.2 (OLD) is a yanked release, kept in order.
- 3.8.4: bugfixes only.
- 3.8.5: security fix / feature; no API removal.
- 3.8.6: security fixes, a deprecation notice (`fallback_charset_resolver` added); no removal.
- 3.9.0: FIRST ELIGIBLE. Earlier-listed items are additions or widenings (`raise_for_status` may be a coroutine, `run_app(path=)` accepts Path) or dependency changes (async-timeout); first breaking item visible in the wheel: "Removed support for abandoned ``tokio`` event loop" (#7281) -> `aiohttp.worker.GunicornTokioWebWorker` removed. Verified in cp311 manylinux wheels: present in 3.8.6 `aiohttp/worker.py`, absent in 3.9.0.

### attrs
Notes read: https://github.com/python-attrs/attrs/blob/main/CHANGELOG.md
Scanned 1 release. (19.1.0 is excluded by the major rule: OLD 18.2.0 has a different major.)
- 19.2.0: FIRST ELIGIBLE. First "Backward-incompatible Changes" item: "Removed deprecated `Attribute` attribute `convert`" (#504). Verified in py2.py3-none-any wheels: `attr/_make.py` 19.1.0 has `def convert(self):` property on `class Attribute`; 19.2.0 has no `convert` member (and `attr.ib(convert=...)` is gone as well).

### cattrs
Notes read: https://github.com/python-attrs/cattrs/blob/main/HISTORY.md
Scanned 13 releases (1.1.0 .. 1.10.0).
- 1.1.0: drops Python 2/3.5/3.6 support and adds `cattr.gen`/`GenConverter`; no public API removed.
- 1.1.1: metadata only.
- 1.1.2: "Fix a couple type annotations" (#107/#105). Checked the wheels: `Converter.register_structure_hook` `cl: Type[T]` -> `cl: Any` (widened) and the hook callable's `Type[V]` -> `Type[T]` (correction); excluded as annotation corrections that do not remove or narrow anything for callers.
- 1.2.0: "Refactor `GenConverter.un/structure_attrs_fromdict` into `GenConverter.gen_un/structure_attrs_fromdict`". Checked: the GenConverter overrides were renamed, but `structure_attrs_fromdict`/`unstructure_attrs_asdict` still exist on GenConverter via the inherited `Converter` methods with the same signatures; excluded (no name or signature removed from the API, behaviour-only change).
- 1.3.0: performance/benchmarks; no API change.
- 1.4.0: "Flesh out Converter and GenConverter initializer type annotations"; excluded: annotations added to previously unannotated parameters, not described as a change and no runtime change.
- 1.5.0, 1.6.0: additions.
- 1.7.0: `cattr.global_converter` is now a `GenConverter` (a `Converter` subclass); excluded: behaviour change, the declared type is a subclass of the old one.
- 1.7.1: bugfix.
- 1.8.0, 1.9.0: additions/bugfixes.
- 1.10.0: FIRST ELIGIBLE. First breaking item: "Rename the `cattrs.gen.make_dict_unstructure_fn` `omit_if_default` parameter to `_cattrs_omit_if_default`". Verified in py3-none-any wheels, `cattr/gen.py` (the `cattrs` package is new in 1.10.0, so the symbol is given under `cattr`, which exists in both): 1.9.0 `omit_if_default: bool = False,`; 1.10.0 `_cattrs_omit_if_default: bool = False,`.

### celery
Notes read: https://github.com/celery/celery/blob/main/docs/history/changelog-4.3.rst, https://github.com/celery/celery/blob/main/docs/history/whatsnew-4.3.rst, https://github.com/celery/celery/blob/main/docs/history/changelog-4.4.rst, https://github.com/celery/celery/blob/main/docs/history/whatsnew-4.4.rst; `Changelog` in the 4.2.2 sdist and `Changelog.rst` in the 4.4.2 sdist (verified sha256).
Scanned 10 releases (4.2.2 .. 4.4.6).
- 4.2.2: only "Limit Kombu version to 4.3 at maximum" (sdist Changelog).
- 4.3.0: features/fixes; "The results cache is now removed" refers to the private `ResultSet._cache` (checked in the wheels); "Revamped auth Serializer" and dropped RabbitMQ 2.x / msgpack-python switch are not described as public API removals. Excluded.
- 4.3.1: vine version limit only.
- 4.4.0 (OLD 4.3.1 by version order): Python support, dependency bumps, features, fixes; whatsnew-4.4 only notes a behaviour change (chained groups). Excluded.
- 4.4.1, 4.4.2: no entries in changelog-4.4.rst, in the 4.4.2 sdist Changelog.rst, or on the GitHub releases page; excluded: no release notes found.
- 4.4.3: fixes; "remove jython check" is internal. Excluded.
- 4.4.4, 4.4.5: fixes/additions. Excluded.
- 4.4.6: FIRST ELIGIBLE. First item: "Remove autoscale force_scale methods (#6085)". Verified in py2.py3-none-any wheels: `celery/worker/autoscale.py` 4.4.5 has `def force_scale_up(self, n):` and `def force_scale_down(self, n):` on `Autoscaler`; both absent in 4.4.6 (replaced by `scale_up`/`scale_down`).

### marshmallow
Notes read: https://github.com/marshmallow-code/marshmallow/blob/dev/CHANGELOG.rst
Scanned 61 releases (2.18.0 .. 2.21.0, then 3.0.1 .. 3.23.0; 3.0.0 excluded by the major rule).
Typing rule applied here and below: annotation-only changes count when the notes name the change and the declared type of a public parameter is narrowed (or a return type changed to a non-subtype) between previously declared types; annotations added where none existed, replacing `Any`/bare generics, and widenings do not count.
- 2.18.0 .. 2.21.0 (15 releases): bugfixes, deprecation warnings (2.18.0 utils warnings, 2.19.0 `FormattedString` warning), Python 2.6/3.4 support drops. None remove or change API.
- 3.0.1 .. 3.0.5: bugfixes.
- 3.1.0: type annotations added, `py.typed` added; additions only.
- 3.1.1: restores `Number` inheritance; fix.
- 3.2.0: "Remove unnecessary ``BaseSchema`` superclass"; checked: 3.2.0 `marshmallow/schema.py` keeps `BaseSchema = Schema  # for backwards compatibility`; excluded (name still importable). Annotations added to `schema`/`validate` (from none).
- 3.2.1: `Schema.dump[s]` `obj` annotation widened to `typing.Any`; excluded.
- 3.2.2: `validate` annotations added (`error` attribute); excluded.
- 3.3.0: `Number._format_num` typing (private); deprecation of `"self"` in Nested; excluded.
- 3.4.0: "Fix typing for ``data`` param of ``Schema.load`` and ``ValidationError``"; checked: `typing.Mapping` -> `Union[Mapping[str, Any], Iterable[Mapping[str, Any]]]`, a widening (bare `Mapping` key type `Any` made `str`); excluded. "Remove useless ``_serialize`` override in ``UUID``" is private.
- 3.5.0, 3.5.1: fixes.
- 3.5.2: "Fix typing in ``class_registry``" (`get_class` return `Schema` -> `Type[Schema]`); excluded: the module docstring says "This module is treated as private API".
- 3.6.0, 3.6.1: additions/docs.
- 3.7.0: `marshmallow.pprint` deprecated only, not removed.
- 3.7.1: fix.
- 3.8.0: `AwareDateTime(default_timezone=)` `dt.timezone` -> `dt.tzinfo` (widening); excluded.
- 3.9.0: implicit `Optional` made explicit; no change in meaning. 3.9.1: fixes.
- 3.10.0: deprecation only.
- 3.11.0: additions; `fields.Method` raises `AttributeError` for missing methods (behaviour). 3.11.1: fix.
- 3.12.0: "Improve types in ``marshmallow.validate``" (annotations added to previously unannotated `value` params, returns `str` -> `Any`), "Make ``marshmallow.validate.Validator`` an abstract base class" (class becomes ABC with abstract `__call__`; not a removal/rename/signature change); excluded.
- 3.12.1: fix. 3.12.2: reverts 3.12.0 field-as-attribute access (dynamic class attributes, no fixed symbol); excluded as behaviour change.
- 3.13.0: `missing`/`default` deprecated only.
- 3.14.0: `Schema.validate` `data` hint widened to accept lists; excluded. 3.14.1: packaging fix.
- 3.15.0, 3.16.0, 3.17.0, 3.17.1, 3.19.0: additions/behaviour/annotation additions.
- 3.18.0: "Fix typing in ``Field._serialize`` signature" (underscore method); excluded as private.
- 3.20.0: `FieldABC`/`SchemaABC` made ABCs, schemas ordered by default (behaviour/class hierarchy); excluded. 3.20.1: restores `dict_cls` argument in a call (fix). 3.20.2: `Nested` hint widened; excluded.
- 3.21.0: `__version__` etc. deprecated only. 3.21.1 .. 3.21.3: fixes.
- 3.22.0: "Refactor hooks" (`SchemaMeta.resolve_hooks` return annotation changes in the wheel, but the notes do not say any API changed); excluded, see doubts.
- 3.23.0: FIRST ELIGIBLE. Only feature item: "Typing: replace "type" with specific metaclass for ``Schema`` and ``Field``." Verified in py3-none-any wheels, `marshmallow/fields.py` (`py.typed` shipped): `Nested.__init__` parameter `nested: SchemaABC | type | str | ...` in 3.22.0 becomes `nested: SchemaABC | SchemaMeta | str | ...` in 3.23.0 (also `List(cls_or_instance: Field | type)` -> `Field | type[Field]`).

### more-itertools
Notes read: https://github.com/more-itertools/more-itertools/blob/master/docs/versions.rst
Scanned 29 releases (7.1.0 .. 11.0.2; 8.0.0, 9.0.0, 10.0.0, 11.0.0 excluded by the major rule).
Additional typing rule used: stub corrections where the old annotation contradicted runtime behaviour (e.g. a wrong return type) are excluded, since no caller that was both type-correct and runtime-correct breaks.
- 7.1.0, 7.2.0: additions.
- 8.0.1: stub fix. 8.0.2: stubs added to the wheel (first wheel with `.pyi`).
- 8.1.0: fix/additions.
- 8.2.0: "The .pyi files for typing were updated" (no API named); checked the diff: corrections to match runtime (`grouper` return now tuples, `numeric_range` declared as a class) and widenings (`partition` pred Optional, `always_iterable` base_type, `seekable(maxlen=)` added); excluded.
- 8.3.0 .. 8.7.0: additions; `padnone` kept as alias in 8.7.0 (not removed).
- 8.8.0: `value_chain` hint `Iterable[Any]` -> generic; refinement from Any; excluded.
- 8.9.0: `chunked(n: int)` -> `Optional[int]` (widening); `zip_equal`/`zip_offset` overloads (refinement); excluded.
- 8.10.0: `iter_except(exception=)` widened to accept tuples; excluded.
- 8.11.0: `groupby_transform` stub replaced by overloads (old return key type was wrong); excluded as correction.
- 8.12.0 .. 8.14.0: fixes/additions.
- 9.1.0: `sliced` hint: param `Sequence[_T]` -> slicing protocol (widening), return element made more precise; excluded. `batched` deprecated only.
- 10.1.0: `consume` hint `Iterable[object]` -> `Iterable[_T]` (equivalent); excluded.
- 10.2.0: "Several typing updates" (checked: `object` -> TypeVar/Any equivalents); excluded.
- 10.3.0: `countable.items_seen` attribute added to stub; excluded.
- 10.4.0: `windowed_complete` return corrected to 3-tuples (correction), `zip_broadcast`/`zip_equal` overloads; excluded.
- 10.5.0: missing stub symbol added. 10.6.0: `sample` annotations (no stub change visible). 10.7.0: `groupby_transform` returns `Iterable` -> `Iterator` (subtype) and reducefunc callback widened; excluded. 10.8.0: `batched` return `tuple[_T]` -> `tuple[_T, ...]` (correction); excluded.
- 11.0.1: restores `pairwise` (addition).
- 11.0.2: FIRST ELIGIBLE. First item (revert of `always_iterable` hints) only widens (overloads -> `obj: object` returning `Iterator[Any]`); second item reports a removal made in 11.0.0 (`zip_equal` is already absent in 11.0.1), so not a change between 11.0.1 and 11.0.2; third item: "`running_statistics` has been moved from `more_itertools.more` to `more_itertools.recipes`". Verified in py3-none-any wheels: 11.0.1 `more_itertools/more.py` has `def running_statistics(iterable, *, maxlen=None):` (and `class Stats:`); 11.0.2 `more.py` has neither (they are in `recipes.py`). The top-level `more_itertools.running_statistics` remains.

### networkx
Notes read: https://github.com/networkx/networkx/blob/main/doc/release/release_2.5.rst
Scanned 3 releases (2.3 .. 2.5).
- 2.3: excluded: no qualifying wheel pair (2.2 and 2.3 have no wheels on PyPI). Notes not used.
- 2.4: excluded: no qualifying wheel pair (OLD 2.3 has no wheel). Notes not used.
- 2.5: FIRST ELIGIBLE. "API Changes" list, in order: `contracted_nodes` copy flag enabled (addition); partially periodic lattices allowed (widening); "return value for minimum_st_node_cut now always a set" -> first breaking item visible in the wheel. Verified in py3-none-any wheels, `networkx/algorithms/connectivity/cuts.py`: when `s` and `t` are adjacent, 2.4 has `return []`, 2.5 has `return {}` (the empty literal returned is a dict, while non-empty results are sets in both versions). The later item "removed unused has_numpy argument from create_py_random_state" is not visible: `create_py_random_state(random_state=None)` has the same signature in 2.4 and 2.5 (`has_numpy` was a local variable).

### pandas
Notes read: https://github.com/pandas-dev/pandas/tree/main/doc/source/whatsnew (files v1.5.1.rst .. v3.1.0.rst, raw copies).
Scanned 55 releases (1.0.1 .. 3.1.0; 2.0.0 and 3.0.0 excluded by the major rule).
- 1.0.1 .. 1.5.0 (29 releases): excluded: no qualifying wheel pair (no cp311/cp312 manylinux x86_64 wheel before 1.5.0, so the first pair with both sides available is 1.5.0 -> 1.5.1). Notes not used.
- 1.5.1, 1.5.2, 1.5.3: regression/bug fixes only (1.5.1 mentions a deprecation of setting `ExcelWriter.book`).
- 2.0.1, 2.0.2, 2.0.3: bug fixes only.
- 2.1.0: "Other API changes": `arrays.PandasArray` renamed `NumpyExtensionArray`, "importing PandasArray still works until the next major version". Checked: 2.1.0 `pandas/arrays/__init__.py` still serves `PandasArray` via `__getattr__` (deprecation shim); the removed class names live only under `pandas.core` (internal). Excluded (old public name still importable). Other breaking-section items are minimum-dependency bumps.
- 2.1.1 .. 2.1.4: bug fixes.
- 2.2.0: "Other API changes" are behaviour changes (hash values of nullable dtypes, `check_exact` semantics); excluded.
- 2.2.1 .. 2.2.3: fixes.
- 2.3.0: string dtype opt-in, deprecations only. 2.3.1 .. 2.3.3: fixes.
- 3.0.1 .. 3.0.6: fixes (3.0.5 rebuilt wheels).
- 3.1.0: FIRST ELIGIBLE. Earlier "Other API changes" items are behaviour changes (read-only `Index.values`, arithmetic dtype rules, new errors, tz object returned, `infer_freq` anchors, groupby precision, `select_dtypes` rules, HDF changes, numba kwargs) that are not visible as removed/renamed/re-typed symbols in the .py files. First visible item: "Removed the ``freq`` and ``freqstr`` attributes from :class:`.DatetimeArray` and :class:`.TimedeltaArray`". Verified in cp311 manylinux x86_64 wheels: 3.0.6 `pandas/core/arrays/datetimelike.py` has `def freq(self):` on `TimelikeOps` (a base of `DatetimeArray`) and `def freqstr(self) -> str | None:` on `DatetimeLikeArrayMixin`; 3.1.0 has neither property.

### pillow
Notes read: https://github.com/python-pillow/Pillow/tree/main/docs/releasenotes (9.3.0.rst, 9.4.0.rst, 9.5.0.rst, 10.0.1.rst, 10.1.0.rst).
Scanned 28 releases (5.4.0 .. 10.1.0; 6.0.0, 7.0.0, 8.0.0, 9.0.0, 10.0.0 excluded by the major rule).
- 5.4.0 .. 9.2.0 (23 releases): excluded: no qualifying wheel pair (no cp311/cp312 manylinux x86_64 wheel before 9.2.0, whose OLD 9.1.1 has none). Notes not used.
- 9.3.0: security fixes, additions, wheel changes.
- 9.4.0: security fixes, additions; "Constants" reverses a deprecation (names stay).
- 9.5.0: `PSFile` deprecated only; additions.
- 10.0.1: security wheel update only.
- 10.1.0: FIRST ELIGIBLE. First "API changes" item: "Setting image mode ... you will now receive an AttributeError". Verified in cp311 manylinux x86_64 wheels, `PIL/Image.py`: 10.0.1 `Image.__init__` assigns a plain attribute `self.mode = ""`; 10.1.0 defines `@property def mode(self): return self._mode` with no setter.

### pyparsing
Notes read: https://github.com/pyparsing/pyparsing/blob/master/CHANGES
Scanned 33 releases (2.3.1 .. 3.3.3; 3.0.0 excluded by the major rule). NO ELIGIBLE RELEASE.
- 2.3.1: "POSSIBLE API CHANGE" is a behaviour fix (tokens returned for results names on And within MatchFirst/Or); additions.
- 2.4.0: makes the 2.3.1 behaviour switchable via `__compat__`; additions.
- 2.4.1.1 (2.4.1 was deleted from PyPI; notes for 2.4.1 and 2.4.1.1 read): deprecation notes only, `expr[...]` notation added.
- 2.4.2 (includes 2.4.2a1 notes): `[...]` semantics changed (behaviour); "Removed code that treats ParserElements like iterables" -> checked: 2.4.2 adds a `__iter__` that raises, no public name removed; `__diag__` defaults (behaviour). Excluded.
- 2.4.3 .. 2.4.7: fixes/backports/additions.
- 3.0.1 .. 3.0.3: fixes; 3.0.2 reverts a 3.0.0 behaviour change.
- 3.0.4: documents a side effect of a 3.0.0 change (`ParseResults.__slots__`), not a change in 3.0.4.
- 3.0.5: `run_tests` gains a `with_line_numbers=False` parameter (addition, output change); return annotations added.
- 3.0.6, 3.0.7: additions/fixes.
- 3.0.8: "API CHANGE" is a Python version requirement; type hints added.
- 3.0.9: "Removed definitions of `OptionalType`, `DictType`, and `IterableType`"; checked: these were `typing` import aliases inside `pyparsing/core.py` (not exported); excluded as private.
- 3.1.0: `QuotedString` unquoting behaviour; `delimited_list` now wraps `DelimitedList` with the same signature (checked); `Empty` subclasses `Literal`; `validate()` deprecated only. Excluded.
- 3.1.1: `enable_packrat(cache_size_limit)` widened to accept None; fixes.
- 3.1.2: pep8 synonym wrappers re-implemented (`oneOf` etc. keep the same types; the changed helper `pyparsing.util.replaced_by_pep8` is internal and not exported); excluded.
- 3.1.3: fixes/additions (`name` setter added, `set_name(None)` accepted). 3.1.4: Python 3.6 annotation fix.
- 3.2.0: Python support drop, `typing` -> builtin generics in annotations (equivalent), annotations added, "POSSIBLE BREAKING CHANGES" are behaviour fixes (exception messages, `transform_string`, `IndexError` propagation). Excluded.
- 3.2.1: missing annotations added. 3.2.2, 3.2.3: fixes/additions. 3.2.4: `replace_with` annotation widened to Any. 3.2.5: fix.
- 3.3.0: starts emitting DeprecationWarnings for legacy names (deprecation only). 3.3.1: metadata. 3.3.2: additions. 3.3.3: internal re-implementations (behaviour), new `max` argument (addition).

### pytest
Notes read: https://github.com/pytest-dev/pytest/blob/main/doc/en/changelog.rst
Scanned 1 release (4.1.0; OLD 4.0.2).
- 4.1.0: FIRST ELIGIBLE. First "Removals" item (#2169) is a behaviour change (id-function errors now propagate); second item (#3078): "Remove legacy internal warnings system: ``config.warn``, ``Node.warn``". Verified in py2.py3-none-any wheels: 4.0.2 `_pytest/config/__init__.py` has `def warn(self, code, message, fslocation=None, nodeid=None):` on `Config`; 4.1.0 has no `Config.warn` (and `Node.warn` changes from `warn(self, _code_or_warning=None, message=None, code=None)` to `warn(self, warning)`). The class lives in `_pytest.config` (the object users receive as `config`/`request.config`; `pytest.Config` did not exist yet).

### sphinx
Not included in holdout.toml: the PyPI count reached 10 with pytest, so the procedure stops before this package. It was scanned before the count was rechecked; the scan record below is kept for transparency only.
Notes read: https://github.com/sphinx-doc/sphinx/tree/master/doc/changes (1.8.rst, 2.0.rst .. 2.4.rst, 3.0.rst .. 3.5.rst, 4.0.rst .. 4.3.rst).
Scanned 46 releases (1.8.4 .. 4.3.0; 2.0.0, 3.0.0, 4.0.0 excluded by the major rule).
- 1.8.4, 1.8.5: bug fixes. 1.8.6: dependency pin.
- 2.0.1: bug fixes.
- 2.1.0: "Incompatible changes": `Builder.build_specific()` ignores extension-less names (behaviour); `Sphinx.add_lexer()` now takes a Lexer class, "An instance of lexers are still supported" (accepted input widened, not narrowed); others are output changes. Long "Deprecated" list (deprecation only). Excluded.
- 2.1.1: autodoc output change. 2.1.2: fixes.
- 2.2.0: apidoc template files renamed to `.rst_t` (data files, not Python API); html styling. Excluded. 2.2.1: fixes. 2.2.2: parallel mode disabled on macOS (behaviour).
- 2.3.0: `literalinclude`, User-Agent, text output (behaviour). 2.3.1: fixes.
- 2.4.0: deprecations only. 2.4.1 .. 2.4.5: fixes / dependency pins.
- 3.0.1: `term` role case sensitive (behaviour). 3.0.2 .. 3.0.4: fixes.
- 3.1.0, 3.1.1, 3.1.2: behaviour/output changes (imgconverter command, napoleon output, autodoc shows wrapped signature). 3.2.x, 3.3.x: no incompatible changes listed.
- 3.4.0: autodoc output change. 3.4.x: fixes.
- 3.5.0: Underscore.js update; `html_add_permalinks` config replaced (configuration value, not Python API). 3.5.x: fixes.
- 4.0.1 .. 4.0.3, 4.1.0 .. 4.1.2, 4.2.0: behaviour/output changes only.
- 4.3.0: would be first eligible (not used). First two "Incompatible changes" are format/rendering changes; third: "the signature of ``domains.python.PyObject.get_signature_prefix`` has changed to return a list of nodes instead of a plain string" (#9672). Verified in py3-none-any wheels (`py.typed` shipped), `sphinx/domains/python.py`: 4.2.0 `def get_signature_prefix(self, sig: str) -> str:` on `PyObject`; 4.3.0 `def get_signature_prefix(self, sig: str) -> List[nodes.Node]:`.

### sqlalchemy
Not included in holdout.toml: the PyPI count reached 10 with pytest, so the procedure stops before this package. It was scanned before the count was rechecked; the scan record below is kept for transparency only.
Notes read: https://github.com/sqlalchemy/sqlalchemy/blob/main/doc/build/changelog/changelog_14.rst
Scanned 75 releases (1.2.16 .. 1.4.45; 1.3.0 is a minor bump within major 1, OLD 1.2.19 by version order).
- 1.2.16 .. 1.4.41 (71 releases): excluded: no qualifying wheel pair (no py3-none-any wheel and no cp311/cp312 manylinux x86_64 wheel before 1.4.41; 1.4.41's OLD 1.4.40 has none). Notes not used.
- 1.4.42: fixes (`Session.execute.bind_arguments` no longer mutated is a behaviour fix), warnings added.
- 1.4.43: fixes; `Result.close` ensured on all result objects (addition).
- 1.4.44: fixes and test-suite changes.
- 1.4.45: would be first eligible (not used). First API removal listed: "Removed non-functional ``merge()`` method from :class:`_asyncio.AsyncResult`" (#8952). Earlier items in the entry are bug fixes/additions. Verified in cp311 manylinux x86_64 wheels, `sqlalchemy/ext/asyncio/result.py`: 1.4.44 `class AsyncResult(AsyncCommon):` defines `def merge(self, *others):`; 1.4.45 `AsyncResult` has no `merge` (and does not inherit one: in `sqlalchemy/engine/result.py` `merge` is defined on `Result`, not on `FilterResult`/`_WithKeys`).

### tenacity
Not scanned: the PyPI stop condition (10 cases) was reached at pytest.

### tornado
Not scanned: the PyPI stop condition (10 cases) was reached at pytest.

## npm

Conventions: release lists from `https://registry.npmjs.org/<pkg>` (`versions` + `time`), prerelease versions (with a `-` suffix) left out of the ordering. Tarballs verified against `dist.integrity` (sha512) and `dist.shasum`; `old_sha256`/`new_sha256` are sha256 of the same tarball computed locally. Type files are those reachable from `package.json` `types`/`typings`/`exports` "types"; this includes the `types` field of nested `package.json` files that a package ships for subpath imports (e.g. `query/package.json`), since that is what TypeScript resolves for the subpath. The typing rules used for PyPI apply here too (narrowing/removal counts; additions, widenings, corrections of declarations that contradicted runtime behaviour, and Any/unknown refinements do not).

### @octokit/rest
Notes read: GitHub release pages https://github.com/octokit/rest.js/releases/tag/v15.18.2, v15.18.3, v16.3.1, v16.3.2.
Scanned 4 releases (15.18.2 .. 16.3.2; 16.0.0 .. 16.3.0 are before 2019 or a major bump).
- 15.18.2: tag only ("build(package): update semantic-release to latest"), no release notes; excluded. (Its tarball also lacks `index.d.ts`, which `package.json` `types` names.)
- 15.18.3: bug fix (preview Accept header).
- 16.3.1: bug fix (pagination Link header).
- 16.3.2: FIRST ELIGIBLE. Notes: "Typescript: remove callbacks from endpoint methods (#1180)". Verified in tarballs, `index.d.ts` (package.json `types`): 16.3.1 has 486 `callback?: Github.Callback<...>` parameters, the first on `oauthAuthorizations.listGrants(params: Github.OauthAuthorizationsListGrantsParams, callback?: ...)`; 16.3.2 has none (`listGrants(params?: Github.OauthAuthorizationsListGrantsParams): Promise<...>`).

### @reduxjs/toolkit
Notes read: GitHub release pages https://github.com/reduxjs/redux-toolkit/releases/tag/v1.0.4 .. v1.6.1 (one page per release; also v1.6.2 .. v1.9.7 skimmed before the rule for nested package.json types was settled, not used).
Scanned 20 releases (1.0.4 .. 1.6.1).
- 1.0.4: package rename notice; "no code changes"; no `.d.ts` lines removed.
- 1.1.0: additions (builder callback for `createReducer`), error-message fix.
- 1.2.0: types rewritten from `type` aliases to interfaces, but the notes say the release "was broken due to a missing TS type definition file"; the tarball indeed has no `.d.ts` (`types` points to the missing `dist/typings.d.ts`). Excluded: the described change cannot be compared in the artifact.
- 1.2.1: restores the missing `typings.d.ts`; OLD 1.2.0 has no types to compare; no code changes. Excluded.
- 1.2.2: `configureStore`/`getDefaultMiddleware` types now infer dispatch from the middleware actually used (correction; adds a defaulted generic); additional type re-exports. Excluded.
- 1.2.3: `ignoredPaths` option added (addition; `findNonSerializableValue` gains an optional parameter).
- 1.2.4, 1.2.5: thunk/prepare typing corrections. Excluded.
- 1.3.0: new APIs, inlined middleware, "We've updated the TS types to prevent [passing a mismatched adapter method]" and action-creator type tweaks for `strictNullChecks` (corrections against misuse); TS < 3.5 dropped. Excluded.
- 1.3.1: widening (adapter methods accept normalized objects). 1.3.2: missing export added. 1.3.3: fixes/exports. 1.3.4: `nanoid` export added. 1.3.5: `condition` option added, thunk typing fixes, `ignore` alias restored (addition). 1.3.6: fixes, `typePrefix` added.
- 1.4.0: additions; `condition` return type widened to `boolean | undefined`.
- 1.5.0: matchers added; case-reducer and `devTools.serialize` typing corrections. 1.5.1: docs/fixes.
- 1.6.0: adds RTK Query (`@reduxjs/toolkit/query`, types via `query/package.json` -> `dist/query/index.d.ts`); additions.
- 1.6.1: FIRST ELIGIBLE. Items before it are behaviour tweaks (fetchBaseQuery errors, global fetch, `Symbol.for`, warnings); then "mutations no longer track the originalArgs value in the store ... Technically, this is a breaking change (removes a store property ...)". Verified in tarballs, `dist/query/core/apiState.d.ts` (reached from `query/package.json` `types` through `Api`/selector types; `MutationSubState` is exported from that module but not re-exported by name from the subpath entry): 1.6.0 `declare type BaseMutationSubState<...> = { originalArgs?: QueryArgFrom<D>; data?: ...` ; 1.6.1 `BaseMutationSubState` has no `originalArgs`. The symbol is given with the deep import path that the package's own typings use (`@reduxjs/toolkit/dist/query/...`).

### @types/jest
Notes sources checked: tarballs (e.g. 16.0.9 contains only `index.d.ts`, `LICENSE`, `package.json`, `README.md`), https://github.com/DefinitelyTyped/DefinitelyTyped/releases (no per-package release entries; DefinitelyTyped publishes `@types/*` from repository commits without release notes or a changelog).
Scanned 118 releases (all version/date-qualified pairs, 16.0.9 .. latest). NO ELIGIBLE RELEASE: excluded every release because no release notes or changelog exist for any version, so the notes criterion cannot be met.

### @types/lodash
Notes sources checked: tarballs (e.g. 4.14.120 contains `.d.ts` files, `LICENSE`, `package.json`, `README.md` only), https://github.com/DefinitelyTyped/DefinitelyTyped/releases (no per-package entries).
Scanned 119 releases (all version/date-qualified pairs, 3.10.3 .. latest). NO ELIGIBLE RELEASE: same reason as @types/jest (no release notes exist).

### ajv
Notes read: GitHub release pages https://github.com/ajv-validator/ajv/releases/tag/v6.7.0 .. v6.12.0.
Scanned 11 releases (6.7.0 .. 6.12.0).
- 6.7.0: `useDefaults: "empty"` option (addition), meta-schema fix. (The `.d.ts` also re-types `ValidationError`/`MissingRefError` statics as `typeof` the classes, a correction not mentioned in the notes.) Excluded.
- 6.8.0: docs and security meta-schema (addition). 6.8.1: no notes on the release page (no `.d.ts` change).
- 6.9.0: `nullable` accepts any boolean (widening); custom keyword `dependencies` (addition) and stricter definition validation (behaviour). Excluded.
- 6.9.1, 6.9.2: no notes on the release pages; no `.d.ts` lines removed. Excluded.
- 6.10.0: options added.
- 6.10.1: "Fix types"; checked: `useDefaults?: boolean | 'shared'` -> `boolean | 'empty' | 'shared'` and `strictKeywords` added (widening/addition). Excluded.
- 6.10.2: behaviour fix. 6.11.0: format variants accepted (widening), docs.
- 6.12.0: FIRST ELIGIBLE. Items: hostname validation (behaviour), `keywords` option (addition), "Types fixes (@boenrobot, @MattiAstedrone)". Verified in tarballs, `lib/ajv.d.ts` (package.json `typings`): 6.11.0 `getSchema(keyRef: string): ValidateFunction;` -> 6.12.0 `getSchema(keyRef: string): ValidateFunction | undefined;` (return type widened; also `format?: string` -> `false | string`, widening).

### chart.js
Notes read: GitHub release pages https://github.com/chartjs/Chart.js/releases/tag/v3.1.0 and v3.1.1.
Scanned 10 releases (2.8.0 .. 3.1.1; 3.0.0 excluded by the major rule).
- 2.8.0, 2.9.0, 2.9.1, 2.9.2, 2.9.3, 2.9.4: excluded: the 2.x tarballs ship no `.d.ts` and `package.json` has no `types`/`typings`/`exports` (checked 2.7.3 and 2.9.4), so no change can be visible in type files. Notes not used.
- 3.0.1, 3.0.2: no declaration removed or changed in `types/` (diff of all `.d.ts` files); cannot be eligible. Notes not used.
- 3.1.0: notes list enhancements, bug fixes and one type addition (`grace`). The `.d.ts` changes `labelColors: Color[]` -> `TooltipLabelStyle[]`, but the notes do not describe that as an API type change (only "Tooltip colorbox supports configurable borderWidth ..."). Excluded.
- 3.1.1: FIRST ELIGIBLE. "Types" section, first item: "#8909 Fix tooltip positioners and scriptable signature". Verified in tarballs, `types/index.esm.d.ts` (package.json `types`): `export const Tooltip: Plugin & { readonly positioners: { [key: string]: ...` 3.1.0 `(items: readonly Element[], eventPosition: { x: number; y: number }) => { x: number; y: number };` -> 3.1.1 `(items: readonly ActiveElement[], eventPosition: { x: number; y: number }) => { x: number; y: number } | false;`. (The Scriptable change in the same item only adds a callback parameter.)

### graphql
Notes read: GitHub release page https://github.com/graphql/graphql-js/releases/tag/v14.5.8.
Scanned 18 releases (14.1.0 .. 14.5.8).
- 14.1.0 .. 14.4.2 (10 releases): excluded: tarballs ship no `.d.ts` (checked 14.0.2, 14.4.2) and `package.json` has no `types`/`typings`/`exports`. Notes not used.
- 14.5.0 .. 14.5.3: excluded: `.d.ts` files are shipped but `package.json` has no `types`/`typings`/`exports` field (TypeScript would only find `index.d.ts` through `main`), so not reachable under the stated rule (see doubts). Notes not used.
- 14.5.4: `package.json` gains `"types": "index.d.ts"`, but OLD 14.5.3 has no such field; excluded on the same ground.
- 14.5.5, 14.5.6, 14.5.7: no declaration removed or changed in any `.d.ts`; cannot be eligible. Notes not used.
- 14.5.8: FIRST ELIGIBLE. Only item: "#2195 tstypes: fix typings for 'isSpecifiedDirective'/'isSpecifiedScalarType'". Verified in tarballs, `type/directives.d.ts` (re-exported from `index.d.ts`, package.json `types`): 14.5.7 `export function isSpecifiedDirective( directive: any, ): directive is GraphQLDirective;` -> 14.5.8 `export function isSpecifiedDirective(directive: any): boolean;` (same for `isSpecifiedScalarType` in `type/scalars.d.ts`).

### mobx
Notes read: https://github.com/mobxjs/mobx/blob/mobx4and5/CHANGELOG.md (the `CHANGELOG.md` inside the 4.x tarballs stops at 4.3.1).
Scanned 1 release (4.9.0; OLD 4.8.0).
- 4.9.0: FIRST ELIGIBLE. "Features" are additions (observable sets, `observable.box` `equals` option) and a logging change; first "Fixes" item: "Improved typings for `flow`" (#1827). Verified in tarballs, `lib/api/flow.d.ts` (re-exported as `flow` from `lib/mobx.d.ts`, package.json `typings`): 4.8.0 `export declare function flow<T, U extends any[]>(generator: (...args: U) => FlowIterator<any>): (...args: U) => CancellablePromise<T>;` -> 4.9.0 `export declare function flow<R, Args extends any[]>(generator: (...args: Args) => IterableIterator<R>): (...args: Args) => CancellablePromise<FlowReturnType<R>>;` (the accepted generator type is narrowed from `FlowIterator<any>` to `IterableIterator<R>`, and the first type parameter changes meaning from the result type to the yielded/returned union).

### mongoose
Notes read: https://github.com/Automattic/mongoose/blob/master/CHANGELOG.md (raw copy).
Scanned 182 releases (4.13.18 .. 4.13.21, then 5.4.2 .. 5.13.12; 5.0.0 .. 5.4.1 are before 2019 or a major bump).
- 4.13.18 .. 5.13.6 (176 releases): excluded: `package.json` has no `types`/`typings`/`exports` field before 5.13.6 (registry metadata checked for every version; 5.11.0 .. 5.13.5 ship `index.d.ts` found by TypeScript only through `main`), and 5.13.6's OLD 5.13.5 has none, so no comparable reachable type files. Notes not used.
- 5.13.7: type items are a loosening (ModelType generic), corrections of broken declarations (`Schema#index()` fields type, `expires` type — Date was never a valid value), `IndexOptions` redefined as `extends mongodb.IndexOptions` (inherited members live in `@types/mongodb`, not in this artifact), additions (`Query#model`), and a refactor to shared Callback types. Excluded.
- 5.13.8: corrections (`this` of query helpers) and widenings/additions. Excluded.
- 5.13.9: `UpdateQuery` simplified (operators loosened with `& AnyObject`), `weights` added. Excluded.
- 5.13.10: widenings. 5.13.11: no type or API items.
- 5.13.12: FIRST ELIGIBLE. "fix(index.d.ts): backport streamlining of FilterQuery and DocumentDefinition ..." (#10617). Verified in tarballs, `index.d.ts` (package.json `types`): 5.13.11 `_FilterQuery<T>` maps `_id` to `mongodb.Condition<T[P] | string | { _id: mongodb.ObjectId }>`; 5.13.12 maps every key to `mongodb.Condition<[Extract<T[P], mongodb.ObjectId>] extends [never] ? T[P] : T[P] | string>`, so `{ _id: ObjectId }` values for `_id` are no longer accepted (`export type FilterQuery<T> = _FilterQuery<T>;`).

### pino
Notes read: GitHub release pages https://github.com/pinojs/pino/releases/tag/v7.0.2 .. v7.6.4.
Scanned 72 releases (5.10.6 .. 7.6.4; 6.0.0 and 7.0.0 excluded by the major rule).
- 5.10.6 .. 6.14.0 (55 releases): excluded: `package.json` has no `types`/`typings`/`exports` before 7.0.0 (registry metadata checked for every version) and the tarballs ship no type files reachable that way. Notes not used.
- 7.0.1: no declaration removed or changed (diff of `pino.d.ts`). Notes not used.
- 7.0.2: "Fix types for pino.multistream" and "Add transport option param to types"; checked: `StreamEntry.stream` `WriteStream` -> `DestinationStream` and `level` made optional (widening), `MultiStreamRes.streams` corrected from `WriteStream[]` to the entry objects it actually holds (correction), `multistream()` arguments widened, `transport` option added. Excluded.
- 7.0.3 .. 7.4.1: no declaration removed or changed. Notes not used.
- 7.5.0: "Typescript typings top level exports" (#1195): top-level type exports added; the namespace is renamed `P` -> `pino` with `export type { pino as P }`; some members (`BaseLogger`, `LoggerExtras`, `PrettyOptions`, ...) are no longer namespace members. The notes do not describe a removal or rename, so excluded (see doubts).
- 7.5.1: JSDOM type fix (no declaration removed).
- 7.6.0: "fix: type regression on fastify" (removes an `import type` of pino-pretty only). 7.6.1, 7.6.2: no declaration change.
- 7.6.3: "fix: missing types", pipeline option added (`TransportPipelineOptions` gains base options; `transport()` accepts pipeline options), `depthLimit`/`edgeLimit` added: widenings/additions. Excluded.
- 7.6.4: FIRST ELIGIBLE. "fix: stricter type by @climba03003 in #1297". Verified in tarballs, `pino.d.ts` (package.json `types`): 7.6.3 `type Logger = BaseLogger & LoggerExtras & Record<string, any>;` -> 7.6.4 `type Logger<Options = LoggerOptions> = BaseLogger & LoggerExtras & CustomLevelLogger<Options>;` where `CustomLevelLogger` is `Record<keyof Options["customLevels"], LogFn>` (with the optional `customLevels?` of `LoggerOptions` this adds no index signature), and `export type Logger<Options = LoggerOptions> = pino.Logger<Options>;`.

### prettier
Notes read: https://github.com/prettier/prettier/blob/main/CHANGELOG.md, and for minor releases whose CHANGELOG entry only links to the blog: https://github.com/prettier/prettier/blob/main/website/blog/2023-11-13-3.1.0.md, .../2024-01-12-3.2.0.md, .../2025-06-23-3.6.0.md (3.3.0, 3.4.0, 3.5.0, 3.7.0, 3.8.0, 3.9.0, 3.10.0 had no declaration removals/narrowings in the tarball diff, so their blog posts were not needed).
Scanned 92 releases (1.16.0 .. 3.10.1; 2.0.0 and 3.0.0 excluded by the major rule). NO ELIGIBLE RELEASE.
- 1.16.0 .. 2.8.8 (43 releases): excluded: `package.json` has no `types`/`typings`/`exports` "types" before 3.0.0 (registry metadata checked for every version). Notes not used.
- 3.0.1: type additions/fixes (estree plugin made a module, `printer.preprocess`/`getVisitorKeys` added, readonly AST arrays accepted); the other `.d.ts` line differences are reformatting. Excluded.
- 3.0.2, 3.0.3: formatting changes only; no declaration change.
- 3.1.0: the tarball's `index.d.ts` drops `CustomParser`, `parser: ... | CustomParser` and `formatAST`, but neither the CHANGELOG entry nor the 3.1 blog post mention it (API section: `URL` accepted by `resolveConfig`/`resolveConfigFile`/`getFileInfo`, a widening). Excluded: notes do not describe the removal (see doubts).
- 3.1.1: `rangeStart?: never`/`rangeEnd?: never` dropped from cursor options (widening); fixes.
- 3.2.0: "Fix `getFileInfo` and `getSupportInfo` type definitions" -> optional options parameters added, `plugins` widened to `Array<string | Plugin>`, `jsxBracketSameLine` moved to an optional property (widening). Excluded.
- 3.2.1 .. 3.5.3: reformatting or no declaration change.
- 3.6.0: `URL` accepted in `plugins`/`config` (widening), `isSupported`/`checkIgnorePragma` added; `since?: string` disappears from `SupportLanguage`/choice entries in the tarball but the notes do not mention it. Excluded (see doubts).
- 3.6.1, 3.6.2: no declaration change.
- 3.7.0: `preprocess` may return a Promise, `canAttachComment` callback gains a parameter, `printPrettierIgnored` added (additions/widenings for plugin authors). Excluded.
- 3.7.1 .. 3.8.5: reformatting; 3.8.1 adds `printers` exports to plugin type files (addition).
- 3.9.0: printer `print` callback accepts selectors and args (widening). 3.9.1 .. 3.9.10: reformatting/no change.
- 3.10.0: `util.addLeadingComment`/`addDanglingComment`/`addTrailingComment` return `true` instead of `void` (narrowed return, non-breaking). 3.10.1: no change.


### rxjs
Notes read: https://github.com/ReactiveX/rxjs/blob/6.x/CHANGELOG.md (raw copy).
Scanned 1 release (6.4.0; OLD 6.3.3). `package.json` `typings` is `./index.d.ts` in both.
- 6.4.0: FIRST ELIGIBLE. Bug-fix items before it are a behaviour fix (ajax header case) and bundle changes (no `.d.ts` change); first type item: "**combineLatest:** improve typings for combineLatest (#4470)". Verified in tarballs, `internal/observable/combineLatest.d.ts` (re-exported as `combineLatest` from `index.d.ts`): 6.3.3 `export declare function combineLatest<T, T2>(v1: ObservableInput<T>, v2: ObservableInput<T2>, scheduler?: SchedulerLike): Observable<[T, T2]>;` (and the other value-typed overloads) -> 6.4.0 `export declare function combineLatest<O1 extends ObservableInput<any>, O2 extends ObservableInput<any>>(v1: O1, v2: O2, scheduler?: SchedulerLike): Observable<[ObservedValueOf<O1>, ObservedValueOf<O2>]>;`; all overloads with value type parameters `T, T2, ...` were replaced by overloads whose type parameters are constrained to `ObservableInput<any>`, so explicit type arguments such as `combineLatest<number, string>(a, b)` no longer satisfy the constraints. (The tarball also narrows `Notification.kind` from `string` to `'N' | 'E' | 'C'`, not mentioned in the 6.4.0 notes.)

### vue
Notes read: GitHub release page https://github.com/vuejs/vue/releases/tag/v2.6.0.
Scanned 2 releases (2.5.22 .. 2.6.0). `package.json` `typings` is `types/index.d.ts` in both.
- 2.5.22: no declaration removed or changed in any `.d.ts` (diff of `types/`); cannot be eligible. Notes not used.
- 2.6.0: FIRST ELIGIBLE. "Features" are additions (the "types: add Prop to main type declaration file" item adds the `PropType` export; `PropOptions.type` becomes `PropType<T>`, the same union as before); "Important Internal Changes": nextTick (behaviour), then "scoped-slots: ensure $scopedSlots calls always return Arrays" (c7c13c2, #8056). Verified in tarballs, `types/vnode.d.ts` (reached from `types/index.d.ts` through the exported `VNodeData` and `Vue`): 2.5.22 `export type ScopedSlotChildren = ScopedSlotArrayContents | VNode | string | undefined;` (with `export interface ScopedSlotArrayContents extends Array<ScopedSlotChildren> {}`) -> 2.6.0 `export type ScopedSlotChildren = VNode[] | undefined;` (`ScopedSlotArrayContents` removed); `ScopedSlot = (props: any) => ScopedSlotChildren` is the type of both `Vue.$scopedSlots` entries and `VNodeData.scopedSlots` entries. For readers of `$scopedSlots` this only narrows a return type; the breaking side is `VNodeData.scopedSlots`, where slot functions returning a single `VNode` or a string no longer type-check (2.6.8 later reintroduces a wider `ScopedSlot` return type and a separate `NormalizedScopedSlot`).

### yargs
Not scanned: the npm count reached 10 with vue, so the procedure stops before this package.

## Summary
- PyPI: 10 cases (aiohttp, attrs, cattrs, celery, marshmallow, more-itertools, networkx, pandas, pillow, pytest). No eligible release: pyparsing. sphinx was scanned after the count was reached and is not included.
- npm: 10 cases (@octokit/rest, @reduxjs/toolkit, ajv, chart.js, graphql, mobx, mongoose, pino, rxjs, vue). No eligible release: @types/jest, @types/lodash, prettier. Not scanned (count reached): yargs.
- Total: 20 cases in holdout.toml. Every tarball and wheel used was checked against the registry digest (sha512 `dist.integrity` for npm, `digests.sha256` for PyPI) before it was used.
