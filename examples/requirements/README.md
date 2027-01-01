# Checking cyclonedx-py requirements exports

The [requirements file](requirements.txt) pins the same three wheel digests as the [uv example](../uv/README.md). With cyclonedx-py 9.0.2 the [resulting CycloneDX 1.6 export](bom.json) attaches each hash to a PyPI project index URL, such as `https://pypi.org/simple/idna/`. Version 0.6.0 looked for component hashes and wheel URLs and reported three missing hashes.

Version 0.6.1 also recognizes an implicit PyPI distribution for the matching package when both higher-priority sources lack SHA-256 values. The audit still checks the exact local bytes against the digest. An index URL alone cannot identify a wheel. A source archive digest cannot verify a different wheel.

From a checkout in a fresh virtual environment, run the following.

```sh
python -m pip install '.[enrich]' 'cyclonedx-bom==9.0.2' 'cyclonedx-python-lib[validation]==11.14.0'
work="$(mktemp -d)"
python -m pip download --only-binary=:all: --no-deps --require-hashes -r examples/requirements/requirements.txt -d "$work"
cyclonedx-py requirements examples/requirements/requirements.txt --sv 1.6 --output-reproducible -o "$work/bom.json"
wheel-license-audit --enrich "$work/bom.json" "$work" > "$work/enriched.json"
python examples/uv/check_enriched.py "$work/bom.json" "$work/enriched.json"
```

The check validates the schema and confirms that only the document version and the license expression for idna changed. To test the pinned export without regenerating it, use `examples/requirements/bom.json` as the input to both final commands.
