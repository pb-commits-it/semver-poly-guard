# Rejected leads

One line per dropped lead or candidate, with the reason.

## PyPI

- markdown 3.3.7 -> 3.4 `markdown.util.etree`: in 3.3.7 it is only provided via a PEP 562 module `__getattr__` and a `__deprecated__` dict, not as a static top-level name; other markdown 3.4 changes were used instead.
- flask 2.2.5 -> 2.3.0 `flask.Markup` / `flask.escape`: still served by a module `__getattr__` with a DeprecationWarning in 2.3.0, so not removed.
- flask 2.2.5 -> 2.3.0 `flask.json.dumps(app=...)`: the removed keyword is absorbed by `**kwargs` in the signature; not statically clear-cut, skipped.
- numpy 1.23.5 -> 1.24.0 `np.float` / `np.int` aliases: provided only through module `__getattr__` in 1.23.5 and absent from `numpy/__init__.pyi`, so not statically visible; `numpy.histogram(normed=...)` used instead.
- numpy 1.23.5 -> 1.24.0 `np.bool8`/`np.int0` etc.: dropped from the .pyi but still present at runtime with a deprecation warning, not a removal.
- scikit-learn 1.1.3 -> 1.2.0 `CalibratedClassifierCV(base_estimator=...)`: still accepted (deprecated keyword), not a break.
- scikit-learn 1.1.3 -> 1.2.0 `sklearn/metrics/_pairwise_distances_reduction` .so: private, replaced by a package of the same name.
- matplotlib 3.8.4 -> 3.9.0 `pyplot.boxplot(labels=...)` -> `tick_labels`: old name still accepted through a rename-parameter decorator.
- werkzeug 2.0.3 -> 2.1.0 `test.Client.open(as_tuple=...)`: removed keyword is absorbed by `**kwargs` in the signature; skipped as not statically clear-cut (werkzeug already at 3 cases).
- werkzeug 2.0.3 -> 2.1.0 `Response.freeze(no_etag=...)`: valid removed parameter, not added because of the 3-per-package cap.
- scipy 1.13.1 -> 1.14.0 `scipy.interpolate.dfitpack` extension: renamed to `_dfitpack` but a `dfitpack.py` compatibility shim was added, so still importable.
- scipy 1.7.3 -> 1.8.0 `qhull`, `ckdtree`, `vode`, `lsoda`, `specfun`, `minpack2`, `mio5_utils` etc. extensions: renamed with `.py` compatibility shims, so still importable (only `sigtools` had no shim and was kept).
- pandas, pyproj, fiona, multidict, yarl, aiohttp, gevent, matplotlib (`_png`, `_ttconv`), sklearn (`_loss`, `_logistic_sigmoid` ...) disappearing `.so` files: all underscore-private module names.
- black / mypy / charset-normalizer disappearing `<hash>__mypyc` .so files: build artefacts with hashed names, not importable API.
- rapidfuzz 2.0.15 -> 2.1.0 `rapidfuzz.cpp_fuzz`, `cpp_process`, `cpp_utils` etc.: implementation modules whose public status is unclear; not included.
- sqlalchemy 1.3.24 -> 1.4.0 `sqlalchemy.cutils` extension: undocumented internal accelerator; not included.
- astropy 7.0.2 -> 7.1.0 `astropy.cosmology.flrw.scalar_inv_efuncs` extension: public status unclear; one astropy C-extension case already included.
- numpy 1.18.5 -> 1.19.0 `numpy.random._bit_generator`: private name (it went back to public `bit_generator`).
- pydantic 2.9.2 -> 2.10.0 `FieldInfo.get_default` overloads: typing-only overload change; runtime signature keeps defaults; skipped.
- pydantic 2.6.3 -> 2.6.4 `pydantic.mypy.PydanticModelField.to_var` positional insert: mypy-plugin internals; skipped, and dropped as a control.
- celery 5.2.7 -> 5.3.0 `celery.utils.text.dedent` / `celery.worker.state.task_accepted` signature changes: internal utilities; skipped.
- urllib3 2.2.1 -> 2.2.2: first picked as a control, but it changes the `HTTPResponse`/`BaseHTTPResponse` constructors, so it became two cases instead.
- markupsafe 2.0.1 -> 2.1.0: kept, but note that neither version has cp311/cp312 wheels; the cp310 manylinux x86_64 wheels were used.

## npm

- mongoose 5.10.x -> 5.11.0: 5.10.19 ships no bundled `.d.ts` (index.d.ts first appears in 5.11.0), so there is no old type surface to compare.
- mongoose 7.0.5 -> 7.1.0 `'remove'` dropped from middleware unions: `remove()` was already removed at runtime in 7.0; type catch-up only, skipped.
- mongoose 7.6.8 -> 7.6.9 `findByIdAndDelete` overload parameters made required: other overloads still accept the same calls; not a break.
- typescript 4.7 -> 4.8 node factory signature changes (decorators merged into modifiers): old signatures kept as deprecated overloads; not a break.
- typescript minor `lib.dom.d.ts` removals (e.g. `ConnectionType` in 4.8): not reachable from package.json `types` (loaded by the compiler as a default lib); skipped.
- redux 4.0.5 -> 4.1.0: only internal type restructuring (CombinedState / PreloadedState) found; no clear static break verified.
- socket.io 4.0.2 -> 4.1.0: a third generic parameter was added with a default; no break found.
- pino 8.4.2 -> 8.5.0 `pino.final` and 8.6.1 -> 8.7.0 `LoggerOptions.prettyPrint`: declarations removed for APIs already gone at runtime since 8.0; type corrections only, skipped.
- commander 10.0.0 -> 10.0.1 `Option.optionFlags`: the property never existed at runtime; type correction, skipped.
- fastify 4.3.0 -> 4.4.0 `FastifyRequest.validate` -> `validateInput`: runtime already used `validateInput`; type correction, skipped.
- graphql 16.0.1 -> 16.1.0 `dedentBlockStringValue` / `getBlockStringIndentation`: only in `language/blockString.d.ts`, not exported from the package entry.
- graphql 16.4.0 -> 16.5.0 `GraphQLErrorArgs`: not exported from the package entry.
- @reduxjs/toolkit 1.8.4 -> 1.8.5 `EnhancerOptions`: not exported from the package entry in 1.8.4.
- @reduxjs/toolkit 1.1.0 -> 1.2.0 and @playwright/test 1.37 -> 1.38: declaration files reorganised; names moved rather than removed.
- discord.js 13.2.0 -> 13.3.0 `MessageEmbedAuthor.name` / `MessageEmbedFooter.text` made required: output types; input options use `Partial<...>`, so not a break.
- discord.js 13.6.0 -> 13.7.0 `ApplicationCommandOptionChoice` and 13.3.1 -> 13.4.0 `Util.delayFor`: valid removals, not added because of the 3-per-package cap.
- @sentry/types 7.12.1 -> 7.13.0 `TransactionMetadata.source` made required: `setMetadata` takes `Partial<TransactionMetadata>`; not included.
- @types/node 18.19.44 -> 18.19.45 `process.report` made required: output property, not a break.
- webpack 5.x `NOW-REQUIRED` hits (Stats, Module, JavascriptParser ...): mostly constructor/method parameters of internal classes picked up by a rough text parser; not verified.
- ajv 8.6.2 -> 8.6.3: substantial `JSONSchemaType` changes; not verified as a clear break, and dropped as a control.
- rxjs 7.5.6 -> 7.5.7 and zod 3.22.3 -> 3.22.4: considered as controls but dropped because public declaration types changed.
- axios 1.1.3 -> 1.2.0 `AxiosRequestConfig.adapter` widened: config is mostly an input; not used (the constructor change in the same release was used).
- date-fns 2.x, @types/express 4.17.x, @types/ws 8.x, @types/yargs 17.x, @types/jest 29.x (sampled): no verified break in exported declarations.
- @aws-sdk/*, @types/react-dom, vue 3.x, zod 3.2x minors: not examined in depth.
