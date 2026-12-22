# Songbird – Go primer for contributors

| | |
|---|---|
| **Document** | Guide – not a project document |
| **Audience** | Contributors who read or review Go code but have not written Go before |
| **Scope** | The Go concepts needed to read the Control Plane code and its CI. Not a language tutorial |
| **Examples from** | `cmd/songbird/main.go`, `internal/cli/cli.go`, `.github/workflows/go.yaml` (issue #61) |
| **Related** | [Control Plane detailed design](../detailed-design/control-plane.md) §3 (package layout), [ADR-0015](../../adr/0015-go-for-the-control-plane.md) (why Go) |

This guide lives in `docs/guides/`: material that helps people work on Songbird but is not part of the requirements → plan → architecture → design → tests chain. *(Note: the snippets below capture the initial PR #61 skeleton; `internal/{config,diag,validate,compile/classify}`, `bpf/` and `test/` have since been added in M1/M2.)*

---

## 1. The module and the `github.com/...` path

A Go project is a **module**. Its name is the first line of `go.mod`:

```
module github.com/songbird-fw/songbird-fw

go 1.26.0

toolchain go1.26.8
```

**The module name is not a download.** When a file contains

```go
import "github.com/songbird-fw/songbird-fw/internal/cli"
```

Go compares the start of the path with the current module name. If it matches, Go strips that prefix and looks for the rest as a local directory (here `internal/cli/`). No network access, nothing fetched from GitHub.

If an import starts with another name (for example `github.com/cilium/ebpf`, which the data-plane work will use), Go downloads that module, records its version in `go.mod` and its checksum in `go.sum`.

The name looks like a URL by convention, so that someone using the module as a library knows where to get it. For local code it is only a label.

| Line in `go.mod` | Meaning |
|---|---|
| `module …` | Module name; prefix of every internal import. |
| `go 1.26.0` | Minimum language version. |
| `toolchain go1.26.8` | Exact compiler version the project wants. CI reads it (`go-version-file: go.mod`), so the version is written in one place. |

## 2. Packages, directories and files

Every directory is a **package**. All `.go` files in a directory start with the same `package name` line. There is no file list to maintain: Go compiles the whole directory.

| Directory | Package | Role |
|---|---|---|
| `cmd/songbird/` | `main` | Entry point. Only package `main` produces an executable, and its `main()` function runs first. |
| `internal/cli/` | `cli` | Command implementations. Today: usage text and `help`. |
| `internal/…` (planned) | `validate`, `compile`, … | The components listed in the [Control Plane detailed design](../detailed-design/control-plane.md) §3. |

**`internal/` is special.** The compiler forbids other modules from importing packages below it. Songbird ships an executable, not a library, so everything under `internal/` can change without breaking anyone.

**Capitalisation sets visibility.** A name starting with an upper-case letter (`Run`, `ExitOK`) is *exported*: other packages can use it. A lower-case name (`usage`) is private to its package. There are no `public` or `private` keywords.

## 3. The code, line by line

`cmd/songbird/main.go`:

```go
package main

import (
    "os"

    "github.com/songbird-fw/songbird-fw/internal/cli"
)

func main() {
    os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
```

- `import (…)` lists the packages used. `"os"` is from the standard library; the second is the local package from §1. Go refuses to compile an unused import.
- `os.Args` is the argument list; element 0 is the program name. `[1:]` is a **slice** (a view of a sequence): from index 1 to the end, so without the program name.
- `os.Stdout` and `os.Stderr` are the normal and error output streams.
- `os.Exit(n)` ends the process with status *n*. Unix convention: 0 is success, anything else is failure.

`internal/cli/cli.go`:

```go
const (
    ExitOK    = 0
    ExitUsage = 2
)

func Run(args []string, stdout, stderr io.Writer) int {
    if len(args) == 0 {
        _, _ = io.WriteString(stderr, usage)
        return ExitUsage
    }
    switch args[0] {
    case "help", "-h", "--help":
        _, _ = io.WriteString(stdout, usage)
        return ExitOK
    default:
        _, _ = fmt.Fprintf(stderr, "songbird: unknown command %q\n\n%s", args[0], usage)
        return ExitUsage
    }
}
```

- `func Run(args []string, stdout, stderr io.Writer) int`: in Go **the type comes after the name**. Three parameters and one `int` result. `[]string` is a slice of strings.
- `io.Writer` is an **interface**: anything with a `Write` method. A terminal is one, and so is an in-memory buffer. `Run` therefore does not write to `os.Stdout` directly; it receives the destination, and a test can pass a buffer and read back what was written.
- `_, _ =`: writing functions return two values (bytes written, an error). Go forces you to handle or explicitly discard returned values; `_` means "discarded on purpose".
- `switch` needs no `break`: only the matching case runs. `%q` in `Fprintf` prints the string in quotes.
- `const` defines fixed values. Exit codes have names instead of bare numbers.

## 4. Errors, tests, formatting

### Errors are values

Go has no exceptions. A function that can fail returns the error as its last value, and the caller checks it at once:

```go
data, err := os.ReadFile(path)
if err != nil {
    return fmt.Errorf("reading %s: %w", path, err)
}
```

`%w` wraps the original error and adds context, so that callers can still recognise it with `errors.Is` and `errors.As`. The repository has no such code yet; it arrives with the validator (#63, #64). The `errorlint` linter checks that wrapping is done correctly.

### Tests

A file ending in `_test.go` holds tests. A function `TestXxx(t *testing.T)` is run by `go test`. `internal/cli/cli_test.go` uses the common **table-driven** style: a list of cases (arguments, expected exit code, expected text) run in a loop with `t.Run`, which names each case in the report. Adding a case means adding one line to the table.

### Formatting

`gofmt` enforces one style (tabs, spacing, line breaks). There are no style discussions in review: CI fails if a file is not formatted. Locally, `gofmt -l .` lists the files to fix and `gofmt -w .` fixes them.

## 5. Commands you will use

| Command | What it does |
|---|---|
| `go run ./cmd/songbird` | Compile and run without leaving a binary. |
| `go build -o songbird ./cmd/songbird` | Produce the executable. |
| `go test ./...` | Run the tests of every package (`./...` = this directory and everything below). |
| `go test -race ./...` | Same, with the race detector (unsynchronised concurrent access). |
| `go vet ./...` | Basic static checks from the compiler toolchain. |
| `gofmt -l .` | List files that are not formatted. |
| `golangci-lint run` | Run the linters configured in `.golangci.yml`. |
| `govulncheck ./...` | Look for known vulnerabilities in code that is actually *called*. |
| `go mod tidy` | Align `go.mod` and `go.sum` with the imports in use. |

## 6. The CI pipeline

`.github/workflows/go.yaml` runs on every pull request and every push to `main` (the CI-fast tier of the [Test Plan](../test-plan.md)). Steps in order:

| Step | Why |
|---|---|
| `gofmt` | Fails if any file is not formatted. |
| `golangci-lint` | Groups many checks. On top of the defaults the configuration enables `errorlint`, `misspell`, `revive`, `unconvert`, `bodyclose`, `gosec` (security) and the `goimports` formatter. |
| `go test -race` | Tests with the race detector; the coverage report goes to the job summary and to an artifact. |
| `govulncheck` | Fails only if the code reaches a known vulnerability. |

**Versions are pinned** (risk R10, tooling churn, in the [Project Plan](../project-plan.md)): Go in `go.mod`, the linter and `govulncheck` in environment variables of the workflow. **Dependabot** (`.github/dependabot.yml`) opens a weekly pull request to update Go modules and GitHub Actions; the update is a decision taken in review, not something that happens by itself.

## 7. Concepts that will appear later

They are not needed for #61 but will show up in the next Control Plane pull requests.

| Concept | In short | Where it will appear |
|---|---|---|
| Struct | A type with named fields; like a class without inheritance. Methods are declared outside the struct. | Configuration types (#62) |
| Interface | A set of methods. A type satisfies it by having those methods, without declaring it. Lets a test replace a real component with a fake. | Data-plane and network drivers |
| `defer` | Runs a call when the function returns; used to close files and release resources. | File reading, atomic apply |
| Goroutines and channels | Lightweight threads and the way they pass data. The reconciler and the watchers in the design use them. | From M3 |
| `context.Context` | Carries cancellation and deadlines through calls. | Local API, reconciler |
| Generics | Type-parametrised functions and types, used sparingly. | If needed |

## 8. Reviewing a Go pull request without writing Go

- **Is CI green?** gofmt, lint, tests and govulncheck are already a good filter.
- **Do the packages make sense?** Every new directory under `internal/` must appear in the package layout of the [Control Plane detailed design](../detailed-design/control-plane.md) §3. If not, either the code or the document is out of place.
- **Who imports whom?** The import rules in §3 of that document say which packages must not depend on which. An "upward" import is a warning sign. The automatic check (depguard) is not enabled yet.
- **Are errors handled?** Look for `_ =` and `_, _ =`: acceptable only where discarding is deliberate and obvious.
- **Is there a test for the new behaviour?** In the Test Plan, every Must requirement needs an annotated test.
- **New lines in `go.mod`?** Each one is someone else's code in the final binary: is it needed, and who maintains it?

## Glossary

| Term | Meaning |
|---|---|
| Module | A Go project with a `go.mod`; the unit of versioning and distribution. |
| Package | A directory of `.go` files sharing one `package` name. |
| Slice | A dynamic view of a sequence; `[]string` is a slice of strings. |
| Exported | A name starting with an upper-case letter, visible outside its package. |
| Toolchain | The compiler and tools version used to build the project. |
| Race condition | Two flows touching the same data without synchronisation, with an unpredictable result. |
