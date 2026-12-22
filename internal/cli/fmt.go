package cli

import (
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/songbird-fw/songbird-fw/internal/config"
	"github.com/songbird-fw/songbird-fw/internal/diag"
	"github.com/songbird-fw/songbird-fw/internal/validate"
)

const fmtUsage = "usage: songbird fmt <src> <dst>\n" +
	"       songbird fmt --check <dir>\n\n" +
	"Reads the configuration in <src> (any layout, multi-document files allowed),\n" +
	"validates it, and writes it to the empty or missing directory <dst> in the\n" +
	"canonical form of ADR-0012: one object per file, one directory per kind.\n" +
	"Comments in the input are not kept. With --check, writes nothing and exits 1\n" +
	"if <dir> is not already canonical.\n" +
	"Exit status: 0 done, 1 invalid or not canonical, 2 usage error.\n"

// fmtCommand implements `songbird fmt`: the offline half of export (R-020.1,
// R-020.7). `export` will take the tree from the API instead of a directory and
// use the same Format.
func fmtCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		_, _ = io.WriteString(stdout, fmtUsage)
		return ExitOK
	}
	check := len(args) > 0 && args[0] == "--check"
	if check {
		args = args[1:]
	}
	if (check && len(args) != 1) || (!check && len(args) != 2) {
		_, _ = io.WriteString(stderr, fmtUsage)
		return ExitUsage
	}
	src := args[0]
	if info, err := os.Stat(src); err != nil || !info.IsDir() {
		_, _ = fmt.Fprintf(stderr, "songbird fmt: %q is not a readable directory\n", src)
		return ExitUsage
	}
	dst := ""
	if !check {
		dst = args[1]
		if err := requireEmptyDir(dst); err != nil {
			_, _ = fmt.Fprintf(stderr, "songbird fmt: %v\n", err)
			return ExitUsage
		}
	}

	docs, issues, err := config.LoadDocuments(os.DirFS(src))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird fmt: reading %s: %v\n", src, err)
		return ExitUsage
	}
	tree, found, err := validate.Documents(docs)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird fmt: %v\n", err)
		return ExitInternal
	}
	issues = append(issues, found...)
	diag.Sort(issues)
	if diag.HasErrors(issues) {
		for _, is := range issues {
			_, _ = fmt.Fprintln(stdout, is)
		}
		_, _ = fmt.Fprintf(stderr, "songbird fmt: %s is not valid; nothing written. Fix the findings above (songbird validate %s)\n", src, src)
		return ExitInvalid
	}
	files, err := config.Format(tree)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "songbird fmt: %v\n", err)
		return ExitInternal
	}

	if check {
		return checkCanonical(os.DirFS(src), files, stdout)
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if !filepath.IsLocal(filepath.FromSlash(p)) {
			_, _ = fmt.Fprintf(stderr, "songbird fmt: refusing to write outside %s: %s\n", dst, p)
			return ExitInternal
		}
		full := filepath.Join(dst, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			_, _ = fmt.Fprintf(stderr, "songbird fmt: %v\n", err)
			return ExitInternal
		}
		// Configuration files are meant to be committed and read by the team.
		if err := os.WriteFile(full, files[p], 0o644); err != nil { //nolint:gosec // not secrets: secret values are ENC[...] ciphertext
			_, _ = fmt.Fprintf(stderr, "songbird fmt: %v\n", err)
			return ExitInternal
		}
	}
	_, _ = fmt.Fprintf(stdout, "%d files written to %s\n", len(files), dst)
	return ExitOK
}

// requireEmptyDir accepts a directory that does not exist yet or is empty:
// the export never overwrites or merges into an existing tree.
func requireEmptyDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case err == nil && len(entries) > 0:
		return fmt.Errorf("%q is not empty; write to a new or empty directory", dir)
	case err == nil, os.IsNotExist(err):
		return nil
	default:
		return fmt.Errorf("%q: %w", dir, err)
	}
}

// checkCanonical compares the canonical files with what is on disk and lists
// every difference. Files that are not YAML (README, .git) are not part of the
// configuration and are ignored.
func checkCanonical(fsys fs.FS, want map[string][]byte, stdout io.Writer) int {
	have := map[string][]byte{}
	_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			if d != nil && d.IsDir() && p != "." && (d.Name() == ".git" || d.Name() == ".songbird") {
				return fs.SkipDir
			}
			return nil
		}
		if ext := strings.ToLower(filepath.Ext(p)); ext == ".yaml" || ext == ".yml" {
			if b, rerr := fs.ReadFile(fsys, p); rerr == nil {
				have[p] = b
			}
		}
		return nil
	})
	var differences []string
	for p, b := range want {
		got, ok := have[p]
		switch {
		case !ok:
			differences = append(differences, p+": missing (the canonical layout has this file)")
		case !bytes.Equal(got, b):
			differences = append(differences, p+": not in canonical form")
		}
	}
	for p := range have {
		if _, ok := want[p]; !ok {
			differences = append(differences, p+": not a canonical path (the export would write the objects elsewhere)")
		}
	}
	if len(differences) == 0 {
		_, _ = fmt.Fprintf(stdout, "%d files, all canonical\n", len(want))
		return ExitOK
	}
	sort.Strings(differences)
	for _, d := range differences {
		_, _ = fmt.Fprintln(stdout, d)
	}
	_, _ = fmt.Fprintf(stdout, "%d differences: run songbird fmt <dir> <new-dir>\n", len(differences))
	return ExitInvalid
}
