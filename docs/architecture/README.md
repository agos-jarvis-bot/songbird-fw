# Architecture

Architectural design of Songbird. Requirements live in [`docs/requirements-analysis.md`](../requirements-analysis.md); the configuration schema in [`schema/`](../../schema/); decision records in [`adr/`](../../adr/).

## Documents

| Document | Content |
|---|---|
| [domain-model.md](domain-model.md) | Configuration objects, relationships and constraints (`DM-NN`) |
| [components.md](components.md) | Component view, interfaces, dependency rules, requirement matrix |
| [reconciliation.md](reconciliation.md) | Reconciliation loop: desired state → validate → compile → apply → observe → status |
| [dataplane.md](dataplane.md) | eBPF Data Plane design |
| [high-lvl-architecture.md](../legacy/high-lvl-architecture.md) | First high-level sketch (superseded by `components.md`) |
| [deployment.md](deployment.md) | Deployment view for 0.1 (Debian 13 VM; Hadron image deferred to 0.3, ADR-0017) |

## Architecture Decision Records

The records are in [`adr/`](../../adr/), one file per decision. The [index](../../adr/README.md) (titles, statuses, dates, status values) is generated from the files by `scripts/adr_index.py`; new records start from the [template](https://github.com/songbird-fw/songbird-fw/blob/main/adr/0000-template.md). A record is never deleted: when a decision changes, a new ADR supersedes it and the old one gets the status *Superseded by ADR-NNNN*.

Candidate ADRs are the open issues labelled [`type/adr`](https://github.com/songbird-fw/songbird-fw/issues?q=is%3Aopen+label%3Atype%2Fadr). Two decisions are recorded in the documents that apply them instead of an ADR:

- Validation both in the API and in the Reconciler: see [components.md](components.md).
- Optimistic locking for concurrent edits: see [components.md](components.md) and R-021.5.
