# Songbird

Open-source network firewall appliance: FortiGate-like operational simplicity on a modern, declarative, GitOps-friendly architecture — Linux, eBPF data plane, Go control plane, YAML configuration in Git.

**Status:** milestone M2 complete (`schema`, `cmd/songbird`, `internal/{cli,config,diag,validate,compile/classify}`, `bpf/` and `test/` are implemented; no release yet). Engineering follows the order *requirements → project plan → architecture → detailed design → tests → code*; code is a consequence of the design documents below.

## Repository layout

| Path | Content |
|---|---|
| [`docs/requirements-analysis.md`](docs/requirements-analysis.md) | Requirements Analysis (RA): stakeholders, glossary, constraints, requirements with verification criteria, exclusions, traceability |
| [`docs/project-plan.md`](docs/project-plan.md) | Project Plan: release roadmap, MVP 0.1 scope, milestones, WBS, risks, process |
| [`docs/architecture/`](docs/architecture/) | Architectural design: [domain model](docs/architecture/domain-model.md), [components](docs/architecture/components.md), [reconciliation loop](docs/architecture/reconciliation.md), [eBPF data plane](docs/architecture/dataplane.md), [deployment](docs/architecture/deployment.md) |
| [`adr/`](adr/) | Architecture Decision Records (one file per decision; never deleted, only superseded) |
| [`schema/`](schema/) | Configuration schema (JSON Schema 2020-12, `config.songbird-fw.com/v1alpha1`), example configuration, negative test corpus (suite S1) |
| [`docs/legacy/`](docs/legacy/) | Superseded documents kept for reference |
| [`docs/guides/`](docs/guides/) | Guides for contributors that are not project documents, e.g. a [Go primer](docs/guides/go-primer.md) |
| [`docs/assets/brand/`](https://github.com/songbird-fw/songbird-fw/tree/main/docs/assets/brand) | Brand assets: logo SVGs, custom wordmark lockups, PNG icons, OG image, and usage notes |
| [`cmd/songbird/`](cmd/songbird/) | CLI entry point (`validate`, `fmt`) |
| [`internal/`](internal/) | Control-plane packages (`cli`, `config`, `diag`, `validate`, `compile/classify`) |
| [`bpf/`](bpf/) | eBPF data-plane C programs, `bpf2go` bindings, loader, CT sweeper, L1 BPF suites (S2–S4) |
| [`test/`](test/) | Environment preflight (`test/env`), netns helper (`test/netns`), L2 integration suites (`test/integration`, S5) |

Planned (see [project plan §10](docs/project-plan.md#10-repository-consolidation-adr-0011)): `ui/`, `image/` (and the remaining `internal/` packages for M3/M4).

## Related repositories

- [`songbird-prototypes`](https://github.com/songbird-fw/songbird-prototypes) — proofs of concept (active prototypes such as `PoC-webui-v2` and `PoC-hadron-os`, plus archived experiments; not part of the product).
- [`songbird-site`](https://github.com/songbird-fw/songbird-site) — project website.
- `songbird-requirements-analysis`, `songbird-architecture`, `songbird-yaml-schema` — imported here with full history on 2026-10-19 and archived.

## Documentation

The documentation site is built with [Zensical](https://zensical.org/) from `mkdocs.yml` and published to GitHub Pages on every push to `main`. Navigation and the ADR index are derived from the files, not maintained by hand.

```bash
pip install -r requirements-docs.txt
python3 scripts/build_docs.py --build     # output in site/
```

## Validating a configuration

```bash
go run ./cmd/songbird validate schema/examples/valid
```

`songbird fmt <src> <dst>` writes a configuration in canonical form (one object per file, ADR-0012); `songbird fmt --check <dir>` verifies it.

`go test ./...` runs the example corpus as the validator's test suite (see [`schema/README.md`](schema/README.md)).

## License

AGPL-3.0 — see [LICENSE](LICENSE).
