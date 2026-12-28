# Lifted code

The outcome worker must read target chains, judge finality and write outcome tables with every validator gone. The code
for that is the validator's. It is copied here so the worker needs no validator module, process, table or disk.

- `PROVENANCE.tsv` names, for every file here, its source repository, path, commit and SHA-256. `provenance_test.go` fails
  on a file without a row, a changed byte, or a difference from the source other than the module path, except in a `changed` file (below).
- A `copy` is the whole source file. An `extract` is whole declarations of a source file whose other parts need
  validator code.
- An `owned` file is the shared schema catalog (`db/migrations/*.sql`, `db/schema.fingerprint` (PostgreSQL 15),
  `db/schema.pg16.fingerprint` (PostgreSQL 16), `db/baseline.fingerprint` (PostgreSQL 15 only)): owned by this repository since VR C14 WP3, never lifted, its bytes still pinned. Its origin
  columns name the validator file it began as, or are empty for a migration that began here. The validator's
  `db/migrations` is the copy (`cmd/schemamigrate/owner_test.go`); `owned_test.go` checks the kind and `db/OWNERS.tsv`
  (`owners_test.go`) gives every table an owner or the label `archive`.
- A `changed` file began as a copy and was changed here, because the validator's repository is retired and its code is not changed any more. `liftcheck.ChangedHere` names each with the reason, its row
  names the source as a copy's does, and a new lift leaves it alone and
  checks that its row names the true source. A further edit of such a file needs a new hash in its row and no more, so what guards it is the review of the diff.
- Do not edit a lifted file without that. If its source still lives, change the source, then run the tool at the new commit and review the diff:
  `go run ./tools/lift -iv <validator checkout> -ma <attestor checkout>`. With `-check` it only compares.
- `deps_test.go` fails when any package but `cmd/proof-service` and `pkg/server` brings in the validator module,
  CometBFT or a BLS library. `writers_test.go` pins which tables each writer changes.
- `pkg/database` and `pkg/finality/runtime` tests need PostgreSQL: set `CERTEN_TEST_DB`.
