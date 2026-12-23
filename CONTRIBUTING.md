# Contributing to Songbird

## Where help counts now

- **A configuration the validator gets wrong.** It accepts something it should reject, or the reverse. [Send it](https://github.com/songbird-fw/songbird-fw/issues/new?template=1-validator.yml); a confirmed case becomes a numbered test in [`schema/examples/invalid/`](schema/examples/invalid/).
- **Your network card.** Native XDP depends on the driver, and we can't buy every NIC. [A hardware report](https://github.com/songbird-fw/songbird-fw/issues/new?template=2-hardware.yml) is evidence for the reference platform ([ADR-0007](adr/0007-reference-platform.md)).
- **An argument against a decision.** The [decision records](adr/README.md) say what was chosen and why. If you have run into the case we missed, [say so](https://github.com/songbird-fw/songbird-fw/issues/new?template=3-decision.yml).
- **A document that is wrong or unclear.** Most of the project is still documents, so this is a real bug. [Report it](https://github.com/songbird-fw/songbird-fw/issues/new?template=4-bug.yml) or fix it in a pull request.

Do not report security problems in an issue. Write to [contact@songbird-fw.org](mailto:contact@songbird-fw.org).

## Before you write code

The order is requirements, plan, architecture, detailed design, tests, code. A feature needs an accepted requirement in the [Requirements Analysis](docs/requirements-analysis.md), and a choice that is expensive to reverse needs an ADR. Open an issue first, so you don't write code that has no requirement to land on.

Bug fixes, tests and corrections can go straight to a pull request.

New to Go? The [Go primer](docs/guides/go-primer.md) explains the language using this code.

## Build and test

You need the Go version in [`go.mod`](go.mod). These run without privileges on any system:

```bash
go test ./...
gofmt -l .              # must print nothing
golangci-lint run       # CI pins the version in .github/workflows/go.yaml
```

The eBPF and network-namespace tests need Linux 6.6 or newer and root. `test/env` checks the machine first and names what is missing:

```bash
go test -tags bpf -count=1 -exec sudo ./test/env
go test -tags bpf -count=1 -exec sudo ./bpf ./test/...
```

The compiled eBPF objects are in Git and are built with the pinned toolchain in [`bpf/toolchain/Dockerfile`](bpf/toolchain/Dockerfile). If you change `bpf/c/`, run `scripts/generate-bpf.sh` (needs Docker) and commit the result. CI runs `scripts/generate-bpf.sh --check` and fails if the committed objects do not match their sources.

To build the documentation site into `site/`:

```bash
pip install -r requirements-docs.txt
python3 scripts/build_docs.py --build
```

## Pull requests

- Branch from `main` and use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `test:`).
- A test names the requirement it proves with `// Verifies: R-…`. A new validator rule comes with one valid object and one invalid case. The pull request template has the full checklist.
- State a fact in one place and link to it from the others.
- Documents, comments and commit messages are in English.
- Someone other than the author reviews every pull request, documents included.

The complete process is in the [project plan, section 7](docs/project-plan.md#7-process-and-conventions).

## AI tools

People write and review the requirements, the architecture and the decisions. AI tools may implement what is already specified, and their output gets the same review as anyone else's ([why](https://songbird-fw.org/#ai-h)).

## License

Contributions are licensed under [AGPL-3.0](LICENSE), like the rest of the project. There is no contributor agreement to sign.
