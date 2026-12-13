#!/usr/bin/env python3
"""Stage the documentation sources for the Zensical / MkDocs build.

The documents are read in a fixed order (requirements -> plan -> architecture ->
decisions -> detailed design -> tests -> schema -> legacy). The site gets numbered
paths for that order; the repository keeps its own paths, so GitHub browsing and
the ADR tooling are unaffected.

Staging:
  - every file under docs/, adr/, schema/ is copied to its site path (see
    DIR_MAP / FILE_MAP below); README.md becomes index.md, LICENSE is copied;
  - Markdown links are rewritten to the site paths, so a link to a document
    keeps working after it is renamed for the site;
  - adr/README.md is regenerated and checked first (adr_index.py --check).

Navigation is derived by the builder from the staged tree (no hand-kept nav).

  scripts/build_docs.py              stage only (writes .site-src/)
  scripts/build_docs.py --build      stage, then run `zensical build`
"""
import os
import posixpath
import re
import shutil
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STAGE = os.path.join(ROOT, ".site-src")

# Directories whose site name differs from the repository name.
DIR_MAP = {
    "docs/architecture": "03-architecture",
    "docs/detailed-design": "05-detailed-design",
    "docs/legacy": "08-legacy",
    "docs/assets": "assets",
    "adr": "04-adr",
    "schema": "07-schema",
}
# Explicit site paths (reading order). Anything not listed keeps its name,
# or is placed by DIR_MAP.
FILE_MAP = {
    "README.md": "index.md",
    "LICENSE": "LICENSE",
    "docs/requirements-analysis.md": "01-requirements-analysis.md",
    "docs/project-plan.md": "02-project-plan.md",
    "docs/architecture/domain-model.md": "03-architecture/01-domain-model.md",
    "docs/architecture/components.md": "03-architecture/02-components.md",
    "docs/architecture/reconciliation.md": "03-architecture/03-reconciliation.md",
    "docs/architecture/dataplane.md": "03-architecture/04-dataplane.md",
    "docs/architecture/deployment.md": "03-architecture/05-deployment.md",
    "docs/detailed-design/control-plane.md": "05-detailed-design/01-control-plane.md",
    "docs/detailed-design/data-plane.md": "05-detailed-design/02-data-plane.md",
    "docs/test-plan.md": "06-test-plan/README.md",
    "docs/legacy/high-lvl-architecture.md": "08-legacy/01-high-lvl-architecture.md",
}
TOP_LEVEL = ["docs", "adr", "schema"]
LINK = re.compile(r"(\]\()([^)\s]+)(\))")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def run(cmd):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=ROOT, check=True)


def site_path(rel):
    """Repository path (posix, relative to ROOT) -> path inside the site."""
    if rel in FILE_MAP:
        return FILE_MAP[rel]
    best = None
    for src, dst in DIR_MAP.items():
        if rel == src or rel.startswith(src + "/"):
            if best is None or len(src) > len(best[0]):
                best = (src, dst)
    if best:
        return best[1] + rel[len(best[0]):]
    return rel


def rewrite_links(src_rel, text):
    """Point relative Markdown links at the site paths of their targets."""
    src_site_dir = posixpath.dirname(site_path(src_rel)) or "."
    src_repo_dir = posixpath.dirname(src_rel)

    def repl(m):
        target = m.group(2)
        if target.startswith(("#", "/")) or SCHEME.match(target):
            return m.group(0)
        path, sep, frag = target.partition("#")
        if not path:
            return m.group(0)
        is_dir = path.endswith("/")
        repo_target = posixpath.normpath(posixpath.join(src_repo_dir, path))
        new = posixpath.relpath(site_path(repo_target), src_site_dir)
        if is_dir and not new.endswith("/"):
            new += "/"
        if new == ".":
            new = "./"
        return m.group(1) + new + (sep + frag if sep else "") + m.group(3)

    return LINK.sub(repl, text)


def stage():
    # Refuse to publish a stale ADR index: regenerate it with adr_index.py first.
    run([sys.executable, os.path.join(ROOT, "scripts", "adr_index.py"), "--check"])
    shutil.rmtree(STAGE, ignore_errors=True)
    os.makedirs(STAGE)

    sources = ["README.md", "LICENSE"]
    for top in TOP_LEVEL:
        for dirpath, dirnames, filenames in os.walk(os.path.join(ROOT, top)):
            dirnames[:] = [d for d in dirnames if d != "__pycache__"]
            for name in filenames:
                rel = os.path.relpath(os.path.join(dirpath, name), ROOT).replace(os.sep, "/")
                sources.append(rel)

    for rel in sources:
        dst = os.path.join(STAGE, site_path(rel))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        src = os.path.join(ROOT, rel)
        if rel.endswith(".md"):
            with open(src, encoding="utf-8") as fh:
                text = rewrite_links(rel, fh.read())
            with open(dst, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            shutil.copy2(src, dst)
    print(f"staged {len(sources)} files into {STAGE}")


def main():
    stage()
    if "--build" in sys.argv[1:]:
        run(["zensical", "build", "--clean"])


if __name__ == "__main__":
    main()
