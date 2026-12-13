## What and why

<!-- Closes #N. One or two sentences. -->

## Checklist

- [ ] Documents: a fact that is stated elsewhere is a link, not a copy (counts and statuses come from the validator and `scripts/adr_index.py`).
- [ ] **Validator rule change** (schema or semantic): the PR adds one valid object to `schema/examples/valid/` and one invalid case `schema/examples/invalid/NN-name/` that violates exactly this rule, with its `expected` file (Test Plan §2.1 rule 4). The case number is new, never reused.
- [ ] A new test carries `// Verifies: R-…` for the requirements it covers (Test Plan §3).
- [ ] `go test ./...` and `golangci-lint run` are clean (the `go` workflow runs them).
