# ADR-0020: In 0.1 the CLI talks to the daemon through a local HTTP API on a Unix socket

| | |
|---|---|
| Status | Accepted |
| Date | 2026-12-02 |
| Deciders | Songbird team |
| Related | R-020, R-020.1, R-020.3, R-020.6, R-021.5, R-038, R-043, R-052; C-004, C-005; ADR-0001, ADR-0012, ADR-0015; `components.md` (CLI, API Server, dependency rule 1); `detailed-design/control-plane.md` §7; issues #27, #43, #60 |

## Context

`components.md` lets the CLI depend only on the REST API, with one exception: `songbird validate`, which links the Validator and runs without an appliance (R-052).

Release 0.1 is managed only through the CLI (Project Plan §2.2): `songbird apply`, `status` and `export` must act on a running daemon (Project Plan M3). The REST API, however, comes with the Web UI (0.2), and HTTPS-only access with authentication comes in 0.3 (R-038, R-043). In 0.1 there is no REST API for the CLI to call.

Three facts constrain the answer:

- The Config Manager is the **only writer** of the local Git repository (`components.md`, optimistic locking of R-021.5).
- The daemon owns the Reconciler, the pinned maps and crash recovery (R-033.1, `reconciliation.md`).
- The same commands must keep working when the REST API exists, without a second code path.

## Options considered

| Option | Pros | Cons |
|---|---|---|
| **A. Local HTTP API on a Unix socket** | The CLI uses the same resource model and handlers the REST API will expose; the Config Manager stays the only writer; access is controlled by file permissions, no network exposure | A subset of the API is designed in M1 instead of M5 |
| **B. The CLI commits to the Git repository** | No API at all in 0.1; Git is the interface | Two writers of the repository (CLI and Config Manager), against R-021.5 and the single-writer rule; `status` needs a separate channel anyway |
| **C. The CLI applies in-process, no daemon** | Simplest to build | Discards the Reconciler, pinned maps and crash recovery: contradicts `reconciliation.md` and R-033.1 |

## Decision

1. **`songbird serve`** (the daemon) listens on the Unix socket **`/run/songbird/api.sock`**, speaking **HTTP/1.1 with JSON bodies**. Routes live under `/v1/` and use the same resource model and handlers that the REST API will serve over HTTPS from 0.2/0.3. No other listener exists in 0.1.
2. **Access control is the socket's file mode**: owner `songbird`, group `songbird-admin`, mode `0660`, set by the daemon after `bind`; the directory `/run/songbird` is `0755`. Members of `songbird-admin` and root can use it. The daemon reads the caller's uid with `SO_PEERCRED` and records it as the author of every commit it makes. There is no login on the socket: it is not reachable from the network, and R-038/R-043 govern the network-facing UI and API.
3. **0.1 routes** (detailed in `detailed-design/control-plane.md` §7): read the status, read the configuration as canonical files (export), and submit a new configuration (apply). Submitting is a commit by the Config Manager, followed by a wait for the reconciliation of that commit with a timeout (open question #27 sets the default).
4. **`songbird validate` stays local**: it links the Validator, needs no daemon and no socket (R-052, `components.md` dependency rule 1 unchanged).
5. The CLI **never writes** the Git repository, the state directory or the pinned maps directly.
6. The socket **stays after 0.3** for local administration and scripts on the appliance. When the HTTPS API exists, both listeners serve the same router; the socket keeps its file-permission model.

## Consequences

**Positive**

- One API model from 0.1 onwards: the UI of 0.2 reuses the routes and handlers written for the CLI.
- The single-writer rule and optimistic locking hold from the first release.
- No network-facing management surface in 0.1, which keeps R-038/R-043 out of the 0.1 scope as planned.

**Negative**

- Three routes of the API are designed in M1, earlier than the REST API design planned in M5. M5 extends them; it does not start from scratch.
- Access to the socket is equivalent to full administrative access: membership of `songbird-admin` must be granted like `sudo`.
- The systemd unit needs `RuntimeDirectory=songbird` with `RuntimeDirectoryMode=0755`, and the `songbird-admin` group in `SupplementaryGroups=`, so that the daemon can give the socket that group and its members can reach it.

**Documents changed**: `components.md` (the CLI row and dependency rule 1 mention the local socket for 0.1); `deployment.md` §2 and §4 (socket path, group, unit directives); `detailed-design/control-plane.md` §7, §8.
