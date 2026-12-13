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
  - the first heading of every document is set to "Songbird - <title>", so
    all document titles share the same form; the menu uses the title without
    the prefix (see clean_title);
  - adr/README.md is regenerated and checked first (adr_index.py --check).

The menu is generated from the staged tree and written into .mkdocs-build.yml
together with mkdocs.yml, never by hand. Prev/next links come from the same
menu order (navigation.footer).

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
    "docs/guides": "09-guides",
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
    "docs/test-plan.md": "06-test-plan.md",
    "docs/legacy/high-lvl-architecture.md": "08-legacy/01-high-lvl-architecture.md",
}
TOP_LEVEL = ["docs", "adr", "schema"]

# Titles that cannot be derived from the heading by removing "Songbird".
TITLE_OVERRIDES = {
    "docs/legacy/high-lvl-architecture.md": "High-Level Architecture (legacy)",
}
TITLE_PREFIX = "Songbird - "

# Menu: the home page first, then every section inside one group. The section
# titles are shown without the numbers used in the site paths.
HOME_TITLE = "Songbird"
GROUP_TITLE = "Development Documentation"
SECTION_TITLES = {  # staged top-level entry (in reading order) -> menu title
    "01-requirements-analysis.md": "Requirements Analysis",
    "02-project-plan.md": "Project Plan",
    "03-architecture": "Architecture",
    "04-adr": "Decisions (ADR)",
    "05-detailed-design": "Detailed Design",
    "06-test-plan.md": "Test Plan",
    "07-schema": "Schema",
    "08-legacy": "Legacy",
    "09-guides": "Guides",
}
# Staged top-level entries that are not menu sections.
NOT_IN_MENU = {"index.md", "LICENSE", "assets", "404.html"}
BASE_CONFIG = os.path.join(ROOT, "mkdocs.yml")
BUILD_CONFIG = os.path.join(ROOT, ".mkdocs-build.yml")
LINK = re.compile(r"(\]\()([^)\s]+)(\))")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
DASH = r"[–—-]"

PAGE_TITLES = {}  # staged path -> title without prefix, filled by stage()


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


def clean_title(rel, heading):
    """Title without the 'Songbird' name: 'Songbird – X', 'X — Songbird' -> 'X'."""
    if rel in TITLE_OVERRIDES:
        return TITLE_OVERRIDES[rel]
    t = heading[2:].strip()
    t = re.sub(rf"\s*{DASH}\s*Songbird\b", "", t)
    t = re.sub(rf"^Songbird\b\s*{DASH}\s*", "", t)
    return re.sub(r"\s+", " ", t).strip()


def set_title(rel, text):
    """Replace the first level-1 heading with 'Songbird - <title>'. Returns (text, title)."""
    lines = text.split("\n")
    for i, line in enumerate(lines[:10]):
        if line.startswith("# "):
            title = clean_title(rel, line)
            lines[i] = "# " + TITLE_PREFIX + title
            return "\n".join(lines), title
    sys.exit(f"{rel}: no level-1 heading in the first lines")


def stage():
    # Refuse to publish a stale ADR index: regenerate it with adr_index.py first.
    run([sys.executable, os.path.join(ROOT, "scripts", "adr_index.py"), "--check"])
    shutil.rmtree(STAGE, ignore_errors=True)
    os.makedirs(STAGE)
    PAGE_TITLES.clear()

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
            if rel != "README.md":  # the home page keeps its own heading
                text, title = set_title(rel, text)
                PAGE_TITLES[site_path(rel)] = title
            with open(dst, "w", encoding="utf-8") as fh:
                fh.write(text)
        else:
            shutil.copy2(src, dst)
    print(f"staged {len(sources)} files into {STAGE}")


def build_nav():
    """Menu from the staged tree: home, then one group with the sections in order.

    A section that is a folder with one page is a single entry. Pages are listed
    from the staged files, so new documents appear without edits here. A staged
    top-level entry that is not in SECTION_TITLES stops the build: it would
    otherwise be missing from the menu without a warning.
    """
    unknown = sorted(
        e for e in os.listdir(STAGE) if e not in SECTION_TITLES and e not in NOT_IN_MENU
    )
    if unknown:
        sys.exit(f"not in the menu, add to SECTION_TITLES: {', '.join(unknown)}")
    sections = []
    for name, title in SECTION_TITLES.items():
        path = os.path.join(STAGE, name)
        if os.path.isdir(path):
            pages = [f for f in os.listdir(path) if f.endswith(".md") and not f.startswith("0000-")]
            pages.sort(key=lambda f: (f != "README.md", f))  # folder index first
            rels = [f"{name}/{p}" for p in pages]
            if len(rels) == 1:
                sections.append({title: rels[0]})
            else:
                sections.append({title: [{PAGE_TITLES[r]: r} for r in rels]})
        else:
            sections.append({title: name})
    return [{HOME_TITLE: "index.md"}, {GROUP_TITLE: sections}]


def write_build_config():
    """Write the build configuration: mkdocs.yml plus the generated menu."""
    import yaml  # PyYAML, listed in requirements-docs.txt

    with open(BASE_CONFIG, encoding="utf-8") as fh:
        base = fh.read()
    if re.search(r"^nav:", base, re.M):
        sys.exit("mkdocs.yml must not define nav: the menu is generated")
    menu = yaml.safe_dump({"nav": build_nav()}, allow_unicode=True, sort_keys=False)
    with open(BUILD_CONFIG, "w", encoding="utf-8") as fh:
        fh.write(base.rstrip() + "\n\n# Generated by scripts/build_docs.py; do not edit.\n" + menu)


def main():
    stage()
    write_build_config()
    if "--build" in sys.argv[1:]:
        run(["zensical", "build", "-f", BUILD_CONFIG, "--clean"])


if __name__ == "__main__":
    main()
