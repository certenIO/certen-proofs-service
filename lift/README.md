# Lifted code

The outcome worker must read target chains, judge finality and write outcome tables with every validator gone. The code
for that is the validator's. It is copied here so the worker needs no validator module, process, table or disk.

- `PROVENANCE.tsv` names, for every file here, its source repository, path, commit and SHA-256. `provenance_test.go` fails
  on a file without a row, a changed byte, or a difference from the source other than the module path.
- A `copy` is the whole source file. An `extract` is whole declarations of a source file whose other parts need
  validator code.
- Do not edit a lifted file. Change the source, then run the tool at the new commit and review the diff:
  `go run ./tools/lift -iv <validator checkout> -ma <attestor checkout>`. With `-check` it only compares.
- `deps_test.go` fails when any package but `cmd/proof-service` and `pkg/server` brings in the validator module,
  CometBFT or a BLS library. `writers_test.go` pins which tables each writer changes.
- `pkg/database` and `pkg/finality/runtime` tests need PostgreSQL: set `CERTEN_TEST_DB`.
