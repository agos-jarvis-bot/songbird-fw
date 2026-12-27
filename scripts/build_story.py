#!/usr/bin/env python3
"""Generate a self-contained interactive timeline and traceability page for Songbird.

Combines GitHub REST API data (PRs, issues, milestones) with the local git log,
ADR index (adr/README.md), and requirements table (docs/requirements-analysis.md)
into a single HTML file with zero external dependencies.

Usage:
  python3 scripts/build_story.py --output site/story/index.html
  python3 scripts/build_story.py --output /tmp/story.html --lang it
  python3 scripts/build_story.py --output /tmp/story.html --offline

Environment:
  GITHUB_TOKEN  Optional bearer token to avoid anonymous GitHub API rate limits.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

ADR_RE = re.compile(r"\bADR[- ]?(\d{4})\b", re.I)
REQ_RE = re.compile(r"\b(R-\d{3})\b")
DOC_PATH_RE = re.compile(
    r"\b(docs/[a-zA-Z0-9_./-]+\.md|adr/\d{4}-[a-zA-Z0-9_.-]+\.md|schema/README\.md)\b"
)
ISSUE_REF_RE = re.compile(r"#(\d+)")

DOC_DESCRIPTIONS = {
    "en": {
        "docs/requirements-analysis.md": "Requirements Analysis (RA): source of truth for R-001..R-NNN.",
        "docs/project-plan.md": "Project plan: milestones M0..M5, roadmap 0.1/0.2/0.3/1.0 and status.",
        "docs/test-plan.md": "Test plan: suites S0-S5, traceability matrix, CI-fast and CI-target.",
        "docs/architecture/README.md": "Architecture documentation index.",
        "docs/architecture/components.md": "System components and Control Plane / Data Plane boundaries.",
        "docs/architecture/dataplane.md": "Data Plane architecture: XDP, TC/TCX, forwarding and packet pipeline.",
        "docs/architecture/deployment.md": "Deployment model and appliance OS.",
        "docs/architecture/domain-model.md": "Domain model: Address, Zone, Interface, RuleSet, Policy, Flow.",
        "docs/architecture/reconciliation.md": "Reconciliation loop and atomic policy generation swap.",
        "docs/detailed-design/control-plane.md": "Detailed design of the Go Control Plane, CLI and Unix socket API.",
        "docs/detailed-design/data-plane.md": "Detailed design of the eBPF Data Plane: maps, conntrack, NAT, ICMP, sweeper.",
        "docs/guides/go-primer.md": "Go primer grounded in the Songbird codebase.",
        "schema/README.md": "YAML configuration schema specification and valid/invalid examples.",
        "adr/README.md": "Generated index of all Architecture Decision Records (ADRs).",
    },
    "it": {
        "docs/requirements-analysis.md": "Analisi dei requisiti (RA): fonte di verità per tutti gli ID R-001…R-NNN.",
        "docs/project-plan.md": "Piano di progetto: milestone M0…M5, roadmap 0.1/0.2/0.3/1.0 e stato.",
        "docs/test-plan.md": "Piano di test: suite S0–S5, matrice di tracciabilità e CI-fast/CI-target.",
        "docs/architecture/README.md": "Indice della documentazione di architettura.",
        "docs/architecture/components.md": "Componenti del sistema e confini tra Control Plane e Data Plane.",
        "docs/architecture/dataplane.md": "Architettura del Data Plane: XDP, TC/TCX, forwarding e pipeline pacchetti.",
        "docs/architecture/deployment.md": "Modello di deployment e appliance OS.",
        "docs/architecture/domain-model.md": "Modello di dominio: Address, Zone, Interface, RuleSet, Policy, Flow.",
        "docs/architecture/reconciliation.md": "Ciclo di riconciliazione e swap atomico delle generazioni di Policy.",
        "docs/detailed-design/control-plane.md": "Design dettagliato del Control Plane in Go, CLI e API su Unix socket.",
        "docs/detailed-design/data-plane.md": "Design dettagliato del Data Plane eBPF: mappe, conntrack, NAT, ICMP, sweeper.",
        "docs/guides/go-primer.md": "Guida introduttiva a Go basata sul codice reale di Songbird.",
        "schema/README.md": "Specifica dello schema YAML di configurazione ed esempi validi/invalidi.",
        "adr/README.md": "Indice generato di tutte le Architecture Decision Records (ADR).",
    },
}

I18N = {
    "en": {
        "html_lang": "en",
        "title": "Songbird — Story, Timeline & Traceability",
        "brand_title": "Songbird Story & Timeline",
        "updated_prefix": "updated",
        "tab_diary": "Timeline",
        "tab_story": "Guided Story",
        "tab_briefing": "Briefing",
        "tab_docs": "Docs ↔ Code",
        "tab_milestones": "Milestones",
        "banner_title": "Quick Briefing",
        "banner_desc": "Automatic summary of recent changes with links to PRs, ADR decisions, bug fixes and related documentation.",
        "banner_btn_story": "Start the story →",
        "banner_btn_brief": "Open Briefing",
        "search_ph": "Search PR, issue, commit, ADR-0022, R-060, data-plane.md, author…",
        "g_hour": "Hour",
        "g_day": "Day",
        "g_week": "Week",
        "g_month": "Month",
        "all_repos": "All repos",
        "reset": "Reset",
        "kind_lbl": "Kind:",
        "cat_lbl": "Category:",
        "chart_title": "Activity over time",
        "chart_sub": "Click a bar to jump to that period in the timeline",
        "shown_suffix": "items shown",
        "empty_chart": "No data for the current filters",
        "empty_list": "No items match these filters. Try enabling Commits or resetting search.",
        "show_more": "Show more periods",
        "remaining": "remaining",
        "period_lbl": "Summary window:",
        "p_48h": "Last 48h",
        "p_7d": "Last 7 days",
        "p_14d": "Last 14 days",
        "p_30d": "Last 30 days",
        "p_all": "All",
        "from_lbl": "From:",
        "copy_md": "📋 Copy Markdown summary",
        "copied": "Summary copied to clipboard!",
        "copy_fail": "Clipboard unavailable in this browser",
        "dtab_doc": "Docs & Schema",
        "dtab_adr": "ADRs",
        "dtab_req": "Requirements (R-XXX)",
        "docs_search_ph": "Filter docs, ADRs or requirements…",
        "docs_links": "Documentation links",
        "no_doc_links": "No explicit ADR, requirement or doc references detected.",
        "code_areas": "Code areas touched",
        "open_gh": "Open on GitHub ↗",
        "open_doc": "Open doc ↗",
        "open_adr": "Open ADR ↗",
        "open_ra": "Open RA ↗",
        "kpi_prs": "PRs songbird-fw",
        "kpi_issues": "Tracked issues",
        "kpi_commits": "Commits (non-merge)",
        "kpi_adrs": "ADR decisions",
        "kpi_linked": "Linked to docs",
        "kpi_ms": "Milestones closed",
        "cat_feature": "Feature",
        "cat_bug": "Bug & Security",
        "cat_decision": "Decision / ADR",
        "cat_test": "Test",
        "cat_ci": "CI / Infra",
        "cat_docs": "Docs / Site",
        "cat_chore": "Chore",
        "state_merged": "merged",
        "state_open": "open",
        "state_closed": "closed",
        "event_one": "item",
        "event_many": "items",
        "summary_prefix": "Summary:",
        "docs_touched": "Docs touched:",
        "filter_active": "Traceability filter active:",
        "sec_features": "Implementations",
        "sec_bugs": "Bug fixes & Security",
        "sec_adrs": "New Decisions (ADR)",
        "sec_test_ci": "Tests & CI",
        "sec_docs": "Documentation",
        "sec_next": "Next steps (Open milestones)",
        "none_period": "None in this window.",
        "ch_prev": "← Previous chapter",
        "ch_next": "Next chapter →",
        "ch_keys": "Keyboard shortcuts: ← →",
        "ch_of": "OF",
        "ch_lbl": "CHAPTER",
        "ch_prs": "Pull Requests in this chapter",
        "ch_refs": "Key documents:",
        "ms_done": "Completed",
        "ms_open": "Open",
        "ms_issues": "issues closed",
        "ms_events": "View items →",
        "refs_word": "references",
        "date_locale": "en-GB",
        "filtered_toast": "Filtered by",
        "brief_md_title": "Songbird Briefing",
    },
    "it": {
        "html_lang": "it",
        "title": "Songbird — Storia, Diario & Tracciabilità",
        "brand_title": "Songbird Story & Diario",
        "updated_prefix": "aggiornato al",
        "tab_diary": "Diario & Timeline",
        "tab_story": "Storia guidata",
        "tab_briefing": "Briefing",
        "tab_docs": "Mappa Docs ↔ Codice",
        "tab_milestones": "Milestone",
        "banner_title": "Briefing rapido",
        "banner_desc": "Riassunto automatico delle ultime modifiche al progetto, con link a PR, decisioni ADR, bug fix e documentazione collegata.",
        "banner_btn_story": "Inizia la storia →",
        "banner_btn_brief": "Apri Briefing",
        "search_ph": "Cerca PR, issue, commit, ADR-0022, R-060, data-plane.md, autore…",
        "g_hour": "Ora",
        "g_day": "Giorno",
        "g_week": "Settimana",
        "g_month": "Mese",
        "all_repos": "Tutti i repo",
        "reset": "Azzera",
        "kind_lbl": "Tipo:",
        "cat_lbl": "Categoria:",
        "chart_title": "Mappa temporale dell'attività",
        "chart_sub": "Clicca una barra per saltare al periodo corrispondente nel diario",
        "shown_suffix": "elementi mostrati",
        "empty_chart": "Nessun dato per i filtri correnti",
        "empty_list": "Nessun evento trovato con questi filtri. Prova ad attivare anche i Commit o ad azzerare la ricerca.",
        "show_more": "Mostra altri periodi",
        "remaining": "rimasti",
        "period_lbl": "Periodo di riepilogo:",
        "p_48h": "Ultime 48h",
        "p_7d": "Ultimi 7 giorni",
        "p_14d": "Ultimi 14 giorni",
        "p_30d": "Ultimi 30 giorni",
        "p_all": "Tutto",
        "from_lbl": "Da:",
        "copy_md": "📋 Copia scaletta Markdown",
        "copied": "Scaletta copiata negli appunti!",
        "copy_fail": "Copia non disponibile nel browser",
        "dtab_doc": "Documenti & Schema",
        "dtab_adr": "ADR",
        "dtab_req": "Requisiti (R-XXX)",
        "docs_search_ph": "Filtra documenti, ADR o requisiti…",
        "docs_links": "Collegamenti con la documentazione",
        "no_doc_links": "Nessun riferimento esplicito a ADR, requisiti o documenti rilevato automaticamente.",
        "code_areas": "Aree di codice toccate",
        "open_gh": "Apri su GitHub ↗",
        "open_doc": "Apri doc ↗",
        "open_adr": "Apri ADR ↗",
        "open_ra": "Apri RA ↗",
        "kpi_prs": "PR songbird-fw",
        "kpi_issues": "Issue tracciate",
        "kpi_commits": "Commit (senza merge)",
        "kpi_adrs": "Decisioni ADR",
        "kpi_linked": "Legati a docs",
        "kpi_ms": "Milestone chiuse",
        "cat_feature": "Implementazione",
        "cat_bug": "Bug & Sicurezza",
        "cat_decision": "Decisione / ADR",
        "cat_test": "Test",
        "cat_ci": "CI / Infra",
        "cat_docs": "Docs / Sito",
        "cat_chore": "Manutenzione",
        "state_merged": "unita",
        "state_open": "aperta",
        "state_closed": "chiusa",
        "event_one": "evento",
        "event_many": "eventi",
        "summary_prefix": "Riepilogo:",
        "docs_touched": "Docs toccati:",
        "filter_active": "Filtro tracciabilità attivo:",
        "sec_features": "Implementazioni",
        "sec_bugs": "Bug fix & Sicurezza",
        "sec_adrs": "Nuove Decisioni (ADR)",
        "sec_test_ci": "Test & CI",
        "sec_docs": "Documentazione",
        "sec_next": "Prossimi passi (Milestone aperte)",
        "none_period": "Nessun elemento nel periodo.",
        "ch_prev": "← Capitolo precedente",
        "ch_next": "Capitolo successivo →",
        "ch_keys": "Tasti rapidi: ← →",
        "ch_of": "DI",
        "ch_lbl": "CAPITOLO",
        "ch_prs": "Pull Request principali di questo capitolo",
        "ch_refs": "Documenti di riferimento:",
        "ms_done": "Completata",
        "ms_open": "Aperta",
        "ms_issues": "issue chiuse",
        "ms_events": "Vedi eventi →",
        "refs_word": "riferimenti",
        "date_locale": "it-IT",
        "filtered_toast": "Filtrato per",
        "brief_md_title": "Aggiornamento Songbird",
    },
}


def github_get_all(url: str, token: str | None) -> list[dict]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "songbird-story-builder",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    items: list[dict] = []
    page = 1
    while True:
        sep = "&" if "?" in url else "?"
        req = urllib.request.Request(
            f"{url}{sep}per_page=100&page={page}", headers=headers
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if not data:
            break
        items.extend(data)
        if len(data) < 100:
            break
        page += 1
    return items


def load_git_commits() -> list[dict]:
    log_raw = subprocess.check_output(
        [
            "git",
            "-C",
            str(ROOT),
            "log",
            "HEAD",
            "--date=iso-strict",
            "--pretty=format:__COMMIT__%n%H%n%P%n%an%n%aI%n%s%n%b%n__FILES__",
            "--name-only",
        ],
        text=True,
    )
    commits = []
    for block in log_raw.split("__COMMIT__\n"):
        block = block.strip()
        if not block:
            continue
        head, _, files_part = block.partition("__FILES__")
        lines = head.splitlines()
        if len(lines) < 5:
            continue
        sha, parents, author, date, subject = (
            lines[0],
            lines[1],
            lines[2],
            lines[3],
            lines[4],
        )
        body = "\n".join(lines[5:]).strip()
        files = [f.strip() for f in files_part.splitlines() if f.strip()]
        commits.append(
            {
                "sha": sha,
                "parents": parents.split(),
                "is_merge": len(parents.split()) > 1,
                "author": author,
                "date": date,
                "subject": subject,
                "body": body,
                "files": files,
            }
        )
    return commits


def parse_adrs(repo_slug: str) -> tuple[list[dict], dict[str, str]]:
    readme_path = ROOT / "adr" / "README.md"
    adrs: list[dict] = []
    file_to_id: dict[str, str] = {}
    if not readme_path.exists():
        return adrs, file_to_id
    for line in readme_path.read_text(encoding="utf-8").splitlines():
        m = re.match(
            r"\|\s*\[ADR-(\d{4})\]\(([^)]+)\)\s*\|\s*([^|]+)\|\s*([^|]+)\|\s*([^|]*)\|\s*([^|]*)\|",
            line,
        )
        if not m:
            continue
        num, fname, title, status, date, note = [g.strip() for g in m.groups()]
        aid = f"ADR-{num}"
        fpath = f"adr/{fname}"
        file_to_id[fpath] = aid
        adrs.append(
            {
                "id": aid,
                "file": fpath,
                "title": title,
                "status": status,
                "date": date,
                "note": note,
                "url": f"https://github.com/{repo_slug}/blob/main/{fpath}",
            }
        )
    return adrs, file_to_id


def parse_requirements() -> dict[str, dict]:
    ra_path = ROOT / "docs" / "requirements-analysis.md"
    reqs: dict[str, dict] = {}
    if not ra_path.exists():
        return reqs
    for line in ra_path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"\|\s*\*{0,2}(R-\d{3})\*{0,2}\s*\|(.+)\|", line)
        if not m:
            continue
        rid = m.group(1)
        cols = [re.sub(r"\*\*|`", "", c).strip() for c in m.group(2).split("|")]
        if rid in reqs or len(cols) < 4:
            continue
        desc = (
            cols[2]
            if not cols[2].startswith("T-") and len(cols[2]) > 15
            else max(
                (c for c in cols if not c.startswith("T-") and len(c) > 10),
                key=len,
                default=cols[2],
            )
        )
        if len(desc) > 200:
            desc = desc[:197] + "…"
        reqs[rid] = {"id": rid, "desc": desc, "cat": cols[0], "type": cols[1]}
    return reqs


def norm_doc(path: str) -> str | None:
    path = path.rstrip(".,;:)`\"'")
    if path.startswith("docs/assets/"):
        return None
    return path


def extract_links(
    text: str,
    files: list[str],
    valid_adrs: set[str],
    adr_file_to_id: dict[str, str],
    reqs: dict[str, dict],
    doc_descriptions: dict[str, str],
) -> tuple[list[str], list[str], list[str]]:
    found_adrs = {f"ADR-{m}" for m in ADR_RE.findall(text or "")}
    found_reqs = set(REQ_RE.findall(text or ""))
    found_docs: set[str] = set()
    for d in DOC_PATH_RE.findall(text or ""):
        nd = norm_doc(d)
        if nd:
            found_docs.add(nd)
    for f in files:
        if f in adr_file_to_id:
            found_adrs.add(adr_file_to_id[f])
        if f in doc_descriptions or (f.startswith("docs/") and f.endswith(".md")):
            if not f.startswith("docs/assets/"):
                found_docs.add(f)
        elif (
            f.startswith("adr/")
            and f.endswith(".md")
            and not f.endswith("0000-template.md")
        ):
            found_docs.add(f)
        elif f.startswith("schema/") and (f.endswith(".md") or f.endswith(".json")):
            found_docs.add("schema/README.md")
    return (
        sorted(a for a in found_adrs if a in valid_adrs),
        sorted(r for r in found_reqs if r in reqs or re.match(r"^R-\d{3}$", r)),
        sorted(found_docs),
    )


def detect_areas(files: list[str]) -> list[str]:
    areas: set[str] = set()
    for f in files:
        top = f.split("/")[0]
        if top == "internal" and "/" in f:
            parts = f.split("/")
            areas.add(f"internal/{parts[1]}")
        elif top in ("bpf", "cmd", "docs", "adr", "schema", "test", "scripts", ".github"):
            areas.add(top)
    return sorted(areas)


def classify(
    title: str,
    files: list[str],
    kind: str,
    labels: list[str],
) -> str:
    t = (title or "").lower()
    lbls = [l.lower() for l in labels]
    if any(x in lbls for x in ("bug", "fix", "security")) or re.match(
        r"^(fix|hotfix|bug)(\(|:|\s)", t
    ):
        return "bug"
    if kind == "issue" and (
        t.startswith("decide") or "adr-" in t or "proposal" in t
    ):
        return "decision"
    if re.match(r"^(docs?\(adr\)|adr[:\s(])", t) or ("supersede" in t and "adr" in t):
        return "decision"
    if (
        re.match(r"^(feat|feature)(\(|:|\s)", t)
        or t.startswith("songbird ")
        or t.startswith("enforce ")
    ):
        return "feature"
    if re.match(r"^test(\(|:|\s)", t) or "fuzz" in t or "netns" in t:
        return "test"
    if re.match(r"^ci(\(|:|\s)", t) or "workflow" in t or (
        files and all(x.startswith(".github/") for x in files)
    ):
        return "ci"
    if re.match(r"^(docs?)(\(|:|\s)", t) or (
        files and all(x.startswith(("docs/", "adr/")) or x.endswith(".md") for x in files)
    ):
        if any(x.startswith("adr/0") for x in files) and not any(
            x.startswith("docs/") for x in files
        ):
            return "decision"
        return "docs"
    if re.match(r"^(chore|refactor|build|deps|style)(\(|:|\s)", t):
        return "chore"
    if any(
        k in t
        for k in (
            "fix ",
            "bug",
            "broken",
            "drop what",
            "leak",
            "crash",
            "race",
            "fails",
            "expired",
            "spoof",
            "false source",
            "never mix",
            "do not attach",
            "full connection table",
            "sweeper",
        )
    ):
        return "bug"
    if any(k in t for k in ("decide", "decision", "proposal", "adr ", "rfc")):
        return "decision"
    if any(k in t for k in ("test", "suite", "fuzz", "verify", "benchmark")):
        return "test"
    if any(
        k in t
        for k in ("doc", "readme", "primer", "guide", "plan", "diagram", "lightbox", "site")
    ):
        return "docs"
    if any(k in t for k in ("ci ", "github action", "runner", "lint", "dependabot", "bump ")):
        return "ci"
    if any(
        k in t
        for k in (
            "implement",
            "add ",
            "support",
            "enforce",
            "validator",
            "loader",
            "compiler",
            "cli",
            "daemon",
            "api",
            "conntrack",
            "nat",
            "dnat",
            "xdp",
            "tc",
        )
    ):
        return "feature"
    return "chore"


def clean_summary(body: str, limit: int = 260) -> str:
    if not body:
        return ""
    s = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    lines: list[str] = []
    for ln in s.splitlines():
        l = ln.strip()
        if (
            not l
            or l.startswith(("```", "|", "---", "###"))
        ):
            if lines:
                break
            continue
        if l.startswith("## "):
            if lines:
                break
            continue
        if re.match(r"^[-*]\s*\[[ xX]\]", l):
            continue
        l = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", l)
        l = re.sub(r"[*`#]", "", l)
        lines.append(l)
        if sum(len(x) for x in lines) > limit:
            break
    out = " ".join(lines).strip()
    if len(out) > limit:
        out = out[: limit - 1].rsplit(" ", 1)[0] + "…"
    return out


def pr_files_from_merge(merge_sha: str | None, commit_by_sha: dict[str, dict]) -> list[str]:
    if not merge_sha or merge_sha not in commit_by_sha:
        return []
    c = commit_by_sha[merge_sha]
    if c["parents"]:
        try:
            out = subprocess.check_output(
                [
                    "git",
                    "-C",
                    str(ROOT),
                    "diff-tree",
                    "--no-commit-id",
                    "--name-only",
                    "-r",
                    c["parents"][0],
                    merge_sha,
                ],
                text=True,
            )
            return [x.strip() for x in out.splitlines() if x.strip()]
        except subprocess.CalledProcessError:
            return c.get("files", [])
    return c.get("files", [])


def build_chapters(lang: str, events: list[dict]) -> list[dict]:
    if lang == "it":
        base = [
            {
                "id": "ch-1",
                "num": "01",
                "title": "Le origini e il prototipo",
                "period": "Giugno 2026",
                "from": "2026-06-01",
                "to": "2026-06-30",
                "color": "#a78bfa",
                "narrative": "Nascono i primi mattoni di Songbird: analisi dei requisiti, prime scelte tecnologiche (Go per il Control Plane, cilium/ebpf, oggetti YAML in stile CRD) e i primi prototipi poi confluiti nel monorepo.",
                "highlights": [
                    "Prime commit storiche poi importate nel monorepo.",
                    "Scelta di Go e cilium/ebpf (ADR-0015 e ADR-0016).",
                    "Forma CRD-style per la configurazione (ADR-0018).",
                ],
                "docs": [
                    "docs/requirements-analysis.md",
                    "adr/0015-go-for-the-control-plane.md",
                    "adr/0016-cilium-ebpf-library.md",
                    "adr/0018-crd-style-configuration-objects.md",
                ],
            },
            {
                "id": "ch-2",
                "num": "02",
                "title": "Monorepo, Architettura e ADR",
                "period": "Ottobre – Novembre 2026",
                "from": "2026-10-01",
                "to": "2026-11-30",
                "color": "#3b82f6",
                "narrative": "Requisiti, architettura, schema YAML, piano di test e 18 ADR iniziali vengono riuniti nel monorepo songbird-fw. Si chiude la milestone M0 decidendo le basi del firewall.",
                "highlights": [
                    "Import monorepo e Project Plan 0.1.0-draft (PR #1).",
                    "ADR-0001…ADR-0018 scritte e indicizzate automaticamente.",
                    "Decisioni chiave RA §7: R-045, R-053 e R-054.",
                    "Milestone M0 completata.",
                ],
                "docs": [
                    "docs/project-plan.md",
                    "docs/architecture/dataplane.md",
                    "docs/architecture/domain-model.md",
                    "adr/README.md",
                    "schema/README.md",
                ],
            },
            {
                "id": "ch-3",
                "num": "03",
                "title": "Control Plane in Go e Milestone M1",
                "period": "2 – 16 Dicembre 2026",
                "from": "2026-12-01",
                "to": "2026-12-16",
                "color": "#10b981",
                "narrative": "Si definiscono la CI per i test privilegiati (ADR-0019), la local API su Unix socket (ADR-0020) e il validatore in Go. ADR-0021 supera ADR-0010: il DNAT viene valutato dopo la traduzione.",
                "highlights": [
                    "Tipi Go hand-written in internal/config/v1alpha1 e validatore CLI.",
                    "ADR-0019 e ADR-0020 accettate.",
                    "ADR-0021 supera ADR-0010 (DNAT match after translation).",
                    "Milestone M1 completata.",
                ],
                "docs": [
                    "docs/detailed-design/control-plane.md",
                    "adr/0019-ci-runner-for-privileged-tests.md",
                    "adr/0020-local-api-on-unix-socket.md",
                    "adr/0021-dnat-matched-after-translation.md",
                    "docs/guides/go-primer.md",
                ],
            },
            {
                "id": "ch-4",
                "num": "04",
                "title": "Data Plane eBPF/XDP e Milestone M2",
                "period": "19 – 23 Dicembre 2026",
                "from": "2026-12-19",
                "to": "2026-12-23",
                "color": "#f59e0b",
                "narrative": "Nascono la topologia netns per i test, il forwarding XDP/TC, il fuzzing del classificatore fino a 1.024 regole, la validazione ICMP e la conferma dell'originator per il conntrack (ADR-0022).",
                "highlights": [
                    "CI privilegiata per oggetti eBPF, regole di import e test netns.",
                    "Fuzzing del classificatore fino a 1.024 regole.",
                    "ADR-0022: i Flow entrano nella tabella principale solo dopo conferma.",
                    "Milestone M2 completata.",
                ],
                "docs": [
                    "docs/detailed-design/data-plane.md",
                    "docs/test-plan.md",
                    "adr/0022-flows-confirmed-by-their-originator.md",
                ],
            },
            {
                "id": "ch-5",
                "num": "05",
                "title": "Sprint di Hardening e Sicurezza",
                "period": "25 Dicembre 2026",
                "from": "2026-12-25",
                "to": "2026-12-25",
                "color": "#ef4444",
                "narrative": "Chiusura sistematica degli edge case di sicurezza nel Data Plane eBPF: anti-spoofing (R-060), fail-closed, isolamento delle generazioni di Policy, VLAN tag nascosti e tabella conntrack piena (ADR-0023).",
                "highlights": [
                    "R-060 anti-spoofing e comportamento fail-closed.",
                    "Mai mescolare due generazioni di Policy e riuso sicuro porte TCP.",
                    "Ricontrollo in egress e protezione VLAN offload.",
                    "ADR-0023: tabella piena non interrompe le connessioni attive.",
                ],
                "docs": [
                    "adr/0023-full-table-does-not-break-connections.md",
                    "docs/detailed-design/data-plane.md",
                    "docs/requirements-analysis.md",
                ],
            },
            {
                "id": "ch-6",
                "num": "06",
                "title": "Protocolli completi & CLI explain/diff",
                "period": "Dal 26 Dicembre 2026",
                "from": "2026-12-26",
                "to": "2099-12-31",
                "color": "#06b6d4",
                "narrative": "Enforcement per SCTP, codici ICMP e tutti i protocolli IP, più i comandi songbird explain e songbird diff per spiegare e confrontare le decisioni del firewall.",
                "highlights": [
                    "Regole SCTP, codici ICMP e ogni altro protocollo IP.",
                    "songbird explain e songbird diff nella CLI.",
                    "Prossimi passi: milestone M3, M4 e M5.",
                ],
                "docs": [
                    "docs/detailed-design/control-plane.md",
                    "docs/detailed-design/data-plane.md",
                    "docs/project-plan.md",
                ],
            },
        ]
    else:
        base = [
            {
                "id": "ch-1",
                "num": "01",
                "title": "Origins & Prototypes",
                "period": "June 2026",
                "from": "2026-06-01",
                "to": "2026-06-30",
                "color": "#a78bfa",
                "narrative": "The first building blocks of Songbird take shape: requirements analysis, core stack choices (Go control plane, cilium/ebpf, CRD-style YAML objects), and early prototypes later imported into the monorepo.",
                "highlights": [
                    "Initial historical commits later imported into the monorepo.",
                    "Go and cilium/ebpf selected (retroactively recorded in ADR-0015 and ADR-0016).",
                    "CRD-style configuration objects explored (ADR-0018).",
                ],
                "docs": [
                    "docs/requirements-analysis.md",
                    "adr/0015-go-for-the-control-plane.md",
                    "adr/0016-cilium-ebpf-library.md",
                    "adr/0018-crd-style-configuration-objects.md",
                ],
            },
            {
                "id": "ch-2",
                "num": "02",
                "title": "Monorepo, Architecture & ADRs",
                "period": "October – November 2026",
                "from": "2026-10-01",
                "to": "2026-11-30",
                "color": "#3b82f6",
                "narrative": "Requirements, architecture, YAML schema, test plan and the first 18 ADRs converge into the songbird-fw monorepo. Milestone M0 closes after locking down the core design decisions.",
                "highlights": [
                    "Monorepo import and Project Plan 0.1.0-draft (PR #1).",
                    "ADR-0001..ADR-0018 written and automatically indexed.",
                    "Key RA §7 decisions resolved: R-045, R-053 and R-054.",
                    "Milestone M0 completed.",
                ],
                "docs": [
                    "docs/project-plan.md",
                    "docs/architecture/dataplane.md",
                    "docs/architecture/domain-model.md",
                    "adr/README.md",
                    "schema/README.md",
                ],
            },
            {
                "id": "ch-3",
                "num": "03",
                "title": "Go Control Plane & Milestone M1",
                "period": "2 – 16 December 2026",
                "from": "2026-12-01",
                "to": "2026-12-16",
                "color": "#10b981",
                "narrative": "Development accelerates: privileged test CI (ADR-0019), local Unix socket API (ADR-0020), and the Go validator replacing the Python prototype. ADR-0021 supersedes ADR-0010 so DNAT matches after translation.",
                "highlights": [
                    "Hand-written Go types in internal/config/v1alpha1 and CLI validator.",
                    "ADR-0019 and ADR-0020 accepted.",
                    "ADR-0021 supersedes ADR-0010 (DNAT matched after translation).",
                    "Milestone M1 completed.",
                ],
                "docs": [
                    "docs/detailed-design/control-plane.md",
                    "adr/0019-ci-runner-for-privileged-tests.md",
                    "adr/0020-local-api-on-unix-socket.md",
                    "adr/0021-dnat-matched-after-translation.md",
                    "docs/guides/go-primer.md",
                ],
            },
            {
                "id": "ch-4",
                "num": "04",
                "title": "eBPF/XDP Data Plane & Milestone M2",
                "period": "19 – 23 December 2026",
                "from": "2026-12-19",
                "to": "2026-12-23",
                "color": "#f59e0b",
                "narrative": "The core firewall comes alive: netns test topologies, XDP/TC forwarding, classifier fuzzing up to 1,024 rules, ICMP error validation and originator-confirmed conntrack (ADR-0022).",
                "highlights": [
                    "Privileged CI checks for eBPF objects, import rules and netns suites.",
                    "Classifier fuzzing with RuleSets of up to 1,024 rules.",
                    "ADR-0022: Flows enter the main table only after originator confirmation.",
                    "Milestone M2 completed.",
                ],
                "docs": [
                    "docs/detailed-design/data-plane.md",
                    "docs/test-plan.md",
                    "adr/0022-flows-confirmed-by-their-originator.md",
                ],
            },
            {
                "id": "ch-5",
                "num": "05",
                "title": "Hardening & Security Sprint",
                "period": "25 December 2026",
                "from": "2026-12-25",
                "to": "2026-12-25",
                "color": "#ef4444",
                "narrative": "Systematic closure of edge cases in the eBPF Data Plane: anti-spoofing (R-060), fail-closed drops, policy generation isolation, TCP port reuse, VLAN offload checks and full conntrack tables (ADR-0023).",
                "highlights": [
                    "R-060 anti-spoofing and fail-closed forwarding decisions.",
                    "No mixing of policy generations and safe closed-port reuse.",
                    "Egress re-check for forwarded packets and VLAN offload guard.",
                    "ADR-0023: a full connection table does not break existing connections.",
                ],
                "docs": [
                    "adr/0023-full-table-does-not-break-connections.md",
                    "docs/detailed-design/data-plane.md",
                    "docs/requirements-analysis.md",
                ],
            },
            {
                "id": "ch-6",
                "num": "06",
                "title": "Full Protocols & explain/diff CLI",
                "period": "From 26 December 2026",
                "from": "2026-12-26",
                "to": "2099-12-31",
                "color": "#06b6d4",
                "narrative": "Full enforcement for SCTP, ICMP codes and all IP protocols, plus two CLI inspection commands: songbird explain and songbird diff.",
                "highlights": [
                    "SCTP, ICMP codes and all other IP protocols enforced.",
                    "songbird explain and songbird diff added to the CLI.",
                    "Next milestones: M3, M4 and M5.",
                ],
                "docs": [
                    "docs/detailed-design/control-plane.md",
                    "docs/detailed-design/data-plane.md",
                    "docs/project-plan.md",
                ],
            },
        ]
    return base


def build_bundle(repo_slug: str, site_repo: str | None, lang: str, offline: bool) -> dict:
    token = os.environ.get("GITHUB_TOKEN") or None
    git_commits = load_git_commits()
    commit_by_sha = {c["sha"]: c for c in git_commits}
    adrs, adr_file_to_id = parse_adrs(repo_slug)
    valid_adrs = {a["id"] for a in adrs}
    reqs = parse_requirements()
    doc_descriptions = DOC_DESCRIPTIONS[lang]

    prs: list[dict] = []
    issues: list[dict] = []
    milestones_raw: list[dict] = []
    site_prs: list[dict] = []

    if not offline:
        try:
            prs = github_get_all(
                f"https://api.github.com/repos/{repo_slug}/pulls?state=all&sort=created&direction=asc",
                token,
            )
            issues_all = github_get_all(
                f"https://api.github.com/repos/{repo_slug}/issues?state=all&sort=created&direction=asc",
                token,
            )
            issues = [i for i in issues_all if "pull_request" not in i]
            milestones_raw = github_get_all(
                f"https://api.github.com/repos/{repo_slug}/milestones?state=all",
                token,
            )
        except Exception as exc:
            print(f"warning: GitHub API fetch for {repo_slug} failed ({exc}); falling back to git log only", file=sys.stderr)
        if site_repo:
            try:
                site_prs = github_get_all(
                    f"https://api.github.com/repos/{site_repo}/pulls?state=all&sort=created&direction=asc",
                    token,
                )
            except Exception as exc:
                print(f"warning: GitHub API fetch for {site_repo} skipped ({exc})", file=sys.stderr)

    events: list[dict] = []

    for p in prs:
        msha = p.get("merge_commit_sha")
        files = pr_files_from_merge(msha, commit_by_sha) if p.get("merged_at") else []
        body = p.get("body") or ""
        title = p["title"]
        adrs_l, reqs_l, docs_l = extract_links(
            f"{title}\n{body}", files, valid_adrs, adr_file_to_id, reqs, doc_descriptions
        )
        labels = [l["name"] for l in p.get("labels", [])]
        refs = sorted({int(x) for x in ISSUE_REF_RE.findall(body) if int(x) != p["number"]})
        events.append(
            {
                "id": f"pr-{p['number']}",
                "kind": "pr",
                "repo": repo_slug.split("/")[-1],
                "num": str(p["number"]),
                "ts": p.get("merged_at") or p["created_at"],
                "author": p["user"]["login"] if p.get("user") else "unknown",
                "title": title,
                "summary": clean_summary(body),
                "url": p["html_url"],
                "state": "merged" if p.get("merged_at") else p["state"],
                "category": classify(title, files, "pr", labels),
                "milestone": p["milestone"]["title"] if p.get("milestone") else None,
                "adrs": adrs_l,
                "reqs": reqs_l,
                "docs": docs_l,
                "refs": refs,
                "files_count": len(files),
                "areas": detect_areas(files),
            }
        )

    for iss in issues:
        body = iss.get("body") or ""
        title = iss["title"]
        adrs_l, reqs_l, docs_l = extract_links(
            f"{title}\n{body}", [], valid_adrs, adr_file_to_id, reqs, doc_descriptions
        )
        labels = [l["name"] for l in iss.get("labels", [])]
        refs = sorted({int(x) for x in ISSUE_REF_RE.findall(body) if int(x) != iss["number"]})
        events.append(
            {
                "id": f"issue-{iss['number']}",
                "kind": "issue",
                "repo": repo_slug.split("/")[-1],
                "num": str(iss["number"]),
                "ts": iss.get("closed_at") or iss["created_at"],
                "author": iss["user"]["login"] if iss.get("user") else "unknown",
                "title": title,
                "summary": clean_summary(body),
                "url": iss["html_url"],
                "state": iss["state"],
                "category": classify(title, [], "issue", labels),
                "milestone": iss["milestone"]["title"] if iss.get("milestone") else None,
                "adrs": adrs_l,
                "reqs": reqs_l,
                "docs": docs_l,
                "refs": refs,
                "files_count": 0,
                "areas": [],
            }
        )

    for c in git_commits:
        if c["is_merge"]:
            continue
        short = c["sha"][:7]
        title = c["subject"]
        body = c["body"] or ""
        files = c.get("files", [])
        adrs_l, reqs_l, docs_l = extract_links(
            f"{title}\n{body}", files, valid_adrs, adr_file_to_id, reqs, doc_descriptions
        )
        events.append(
            {
                "id": f"commit-{short}",
                "kind": "commit",
                "repo": repo_slug.split("/")[-1],
                "num": short,
                "ts": c["date"],
                "author": c["author"],
                "title": title,
                "summary": clean_summary(body, 200),
                "url": f"https://github.com/{repo_slug}/commit/{c['sha']}",
                "state": "merged",
                "category": classify(title, files, "commit", []),
                "milestone": None,
                "adrs": adrs_l,
                "reqs": reqs_l,
                "docs": docs_l,
                "refs": sorted({int(x) for x in ISSUE_REF_RE.findall(f"{title}\n{body}")}),
                "files_count": len(files),
                "areas": detect_areas(files),
            }
        )

    for p in site_prs:
        body = p.get("body") or ""
        title = p["title"]
        adrs_l, reqs_l, docs_l = extract_links(
            f"{title}\n{body}", [], valid_adrs, adr_file_to_id, reqs, doc_descriptions
        )
        events.append(
            {
                "id": f"site-pr-{p['number']}",
                "kind": "pr",
                "repo": (site_repo or "songbird-site").split("/")[-1],
                "num": str(p["number"]),
                "ts": p.get("merged_at") or p["created_at"],
                "author": p["user"]["login"] if p.get("user") else "unknown",
                "title": f"[site] {title}",
                "summary": clean_summary(body),
                "url": p["html_url"],
                "state": "merged" if p.get("merged_at") else p["state"],
                "category": "docs" if any(k in title.lower() for k in ("doc", "site")) else classify(title, [], "pr", []),
                "milestone": None,
                "adrs": adrs_l,
                "reqs": reqs_l,
                "docs": docs_l,
                "refs": [],
                "files_count": 0,
                "areas": ["site"],
            }
        )

    events.sort(key=lambda e: e["ts"])
    latest_date = events[-1]["ts"][:10] if events else dt.date.today().isoformat()

    milestones = [
        {
            "title": m["title"],
            "state": m["state"],
            "open": m["open_issues"],
            "closed": m["closed_issues"],
            "description": (m.get("description") or "").strip()[:240],
            "url": m["html_url"],
        }
        for m in sorted(milestones_raw, key=lambda x: x.get("number", 0))
    ]

    all_doc_paths = set(doc_descriptions.keys())
    for e in events:
        all_doc_paths.update(e["docs"])

    docs_index = []
    for d in sorted(all_doc_paths):
        kind = "adr" if d.startswith("adr/0") else ("schema" if d.startswith("schema/") else "doc")
        aid = adr_file_to_id.get(d)
        desc = doc_descriptions.get(d, "")
        if aid:
            am = next((a for a in adrs if a["id"] == aid), None)
            if am:
                desc = f"{am['title']} ({am['status']})"
        docs_index.append(
            {
                "path": d,
                "kind": kind,
                "label": aid if aid else d.split("/")[-1].replace(".md", ""),
                "desc": desc,
                "url": f"https://github.com/{repo_slug}/blob/main/{d}",
            }
        )

    return {
        "generated_at": dt.date.today().isoformat(),
        "latest_date": latest_date,
        "repo_url": f"https://github.com/{repo_slug}",
        "events": events,
        "adrs": adrs,
        "reqs": reqs,
        "docs_index": docs_index,
        "milestones": milestones,
        "chapters": build_chapters(lang, events),
    }


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="__LANG__" data-theme="light">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>__TITLE__</title>
<style>
  :root {
    --font-sans: Roboto, ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", "Helvetica Neue", Arial, sans-serif;
    --font-mono: "Roboto Mono", ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --md-primary: #4051b5;
    --md-primary-dark: #36459a;
    --md-accent: #526cfe;
    --c-feature: #4051b5;
    --c-bug: #d32f2f;
    --c-decision: #b45309;
    --c-test: #2e7d32;
    --c-ci: #00838f;
    --c-docs: #6a1b9a;
    --c-chore: #546e7a;
    --c-accent: #526cfe;
    --c-brand: #4051b5;
  }
  [data-theme="light"] {
    --bg: #ffffff; --bg-elev: #4051b5; --bg-card: #ffffff; --bg-card-hover: #f7f8fc;
    --bg-subtle: #f5f6fa; --border: rgba(0,0,0,0.10);
    --border-strong: rgba(0,0,0,0.22); --fg: rgba(0,0,0,0.87); --fg-muted: rgba(0,0,0,0.60);
    --fg-dim: rgba(0,0,0,0.44); --shadow: 0 2px 10px rgba(0,0,0,0.08); --chip-bg: #f1f3f9;
    --header-fg: #ffffff; --header-fg-muted: rgba(255,255,255,0.78);
    --drawer-bg: #ffffff;
  }
  [data-theme="dark"] {
    --bg: #1e2129; --bg-elev: #191c24; --bg-card: #242833; --bg-card-hover: #2a2f3c;
    --bg-subtle: rgba(255,255,255,0.045); --border: rgba(255,255,255,0.10);
    --border-strong: rgba(255,255,255,0.22); --fg: rgba(255,255,255,0.88); --fg-muted: rgba(255,255,255,0.64);
    --fg-dim: rgba(255,255,255,0.46); --shadow: 0 10px 28px rgba(0,0,0,0.38); --chip-bg: rgba(255,255,255,0.06);
    --header-fg: #ffffff; --header-fg-muted: rgba(255,255,255,0.72);
    --drawer-bg: #1f232c;
    --c-feature: #7986cb;
    --c-bug: #ef5350;
    --c-decision: #f59e0b;
    --c-test: #66bb6a;
    --c-ci: #26c6da;
    --c-docs: #ba68c8;
    --c-chore: #90a4ae;
    --c-accent: #748bff;
    --c-brand: #526cfe;
  }
  * { box-sizing: border-box; }
  html, body { margin: 0; padding: 0; background: var(--bg); color: var(--fg); font-family: var(--font-sans); font-size: 14px; line-height: 1.6; -webkit-font-smoothing: antialiased; }
  a { color: var(--c-accent); text-decoration: none; }
  a:hover { text-decoration: underline; }
  button { font-family: inherit; font-size: inherit; color: inherit; cursor: pointer; border: none; background: none; }
  .topbar { position: sticky; top: 0; z-index: 40; background: var(--bg-elev); color: var(--header-fg); box-shadow: 0 1px 4px rgba(0,0,0,0.18); }
  .topbar-inner { max-width: 1220px; margin: 0 auto; padding: 10px 20px 0; display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
  .brand { display: flex; align-items: center; gap: 10px; margin-right: auto; padding-bottom: 10px; color: var(--header-fg); }
  .brand svg { width: 28px; height: 28px; flex-shrink: 0; background: #fff; border-radius: 5px; padding: 2px; }
  .brand-title { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; line-height: 1.2; }
  .brand-sub { font-size: 11px; color: var(--header-fg-muted); font-family: var(--font-mono); }
  .docs-back { font-size: 12px; color: var(--header-fg-muted); border: 1px solid rgba(255,255,255,0.28); border-radius: 4px; padding: 4px 10px; margin-bottom: 10px; text-decoration: none; white-space: nowrap; }
  .docs-back:hover { color: #fff; border-color: rgba(255,255,255,0.6); text-decoration: none; }
  .nav-tabs { width: 100%; display: flex; gap: 2px; overflow-x: auto; border-top: 1px solid rgba(255,255,255,0.12); padding-top: 0; }
  .nav-tab { padding: 10px 14px; font-size: 13px; font-weight: 500; color: var(--header-fg-muted); white-space: nowrap; border-bottom: 2px solid transparent; transition: color 0.15s, border-color 0.15s; }
  .nav-tab:hover { color: #fff; }
  .nav-tab.active { color: #fff; font-weight: 600; border-bottom-color: #fff; }
  .theme-btn { width: 32px; height: 32px; border-radius: 5px; border: 1px solid rgba(255,255,255,0.28); display: grid; place-items: center; font-size: 14px; color: var(--header-fg); margin-bottom: 10px; }
  .theme-btn:hover { background: rgba(255,255,255,0.12); }
  .container { max-width: 1220px; margin: 0 auto; padding: 22px 20px 36px; }
  .kpi-strip { display: grid; grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); gap: 10px; margin-bottom: 18px; }
  .kpi { background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 6px; padding: 11px 14px; }
  .kpi-val { font-size: 20px; font-weight: 700; letter-spacing: -0.02em; font-variant-numeric: tabular-nums; color: var(--fg); }
  .kpi-lbl { font-size: 11.5px; color: var(--fg-muted); margin-top: 1px; }
  .callout-banner { background: var(--bg-subtle); border: 1px solid var(--border); border-left: 4px solid var(--md-accent); border-radius: 4px; padding: 12px 16px; margin-bottom: 18px; display: flex; align-items: center; justify-content: space-between; gap: 14px; flex-wrap: wrap; }
  .callout-banner h3 { margin: 0 0 2px; font-size: 13.5px; font-weight: 700; }
  .callout-banner p { margin: 0; font-size: 12.5px; color: var(--fg-muted); }
  .btn-primary { background: var(--md-accent); color: #fff; font-weight: 600; font-size: 12.5px; padding: 7px 14px; border-radius: 4px; white-space: nowrap; }
  .btn-primary:hover { opacity: 0.92; }
  .btn-secondary { background: var(--bg-card); color: var(--fg); border: 1px solid var(--border-strong); font-weight: 500; font-size: 12.5px; padding: 6px 12px; border-radius: 4px; white-space: nowrap; }
  .btn-secondary:hover { border-color: var(--md-accent); color: var(--md-accent); }
  .filters { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; margin-bottom: 18px; display: flex; flex-direction: column; gap: 10px; }
  .filter-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .search-input { flex: 1 1 220px; min-width: 180px; background: var(--bg-subtle); border: 1px solid var(--border); color: var(--fg); border-radius: 4px; padding: 6px 11px; font-size: 13px; font-family: inherit; outline: none; }
  .search-input:focus { border-color: var(--md-accent); background: var(--bg-card); }
  .seg { display: inline-flex; background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 4px; padding: 2px; }
  .seg button { padding: 4px 10px; font-size: 12px; font-weight: 500; border-radius: 3px; color: var(--fg-muted); }
  .seg button.active { background: var(--c-brand); color: #fff; font-weight: 600; }
  .pill { display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px; border-radius: 4px; font-size: 11.5px; font-weight: 500; border: 1px solid var(--border); background: var(--chip-bg); color: var(--fg-muted); }
  .pill:hover { border-color: var(--border-strong); color: var(--fg); }
  .pill .dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
  .active-filter-chip { display: inline-flex; align-items: center; gap: 6px; background: rgba(82,108,254,0.12); border: 1px solid rgba(82,108,254,0.45); color: var(--fg); padding: 3px 9px; border-radius: 4px; font-size: 12px; font-family: var(--font-mono); }
  .active-filter-chip button { font-weight: 700; color: var(--md-accent); padding: 0 2px; }
  .chart-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 14px 16px; margin-bottom: 18px; }
  .chart-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; gap: 10px; flex-wrap: wrap; }
  .chart-title { font-size: 13.5px; font-weight: 700; }
  .chart-sub { font-size: 11.5px; color: var(--fg-muted); }
  .chart-scroll { overflow-x: auto; padding-bottom: 4px; }
  .chart-tooltip { position: fixed; z-index: 60; pointer-events: none; background: var(--drawer-bg); border: 1px solid var(--border-strong); border-radius: 4px; padding: 8px 10px; font-size: 11.5px; box-shadow: var(--shadow); display: none; min-width: 150px; }
  .diary-group { margin-bottom: 24px; scroll-margin-top: 108px; }
  .group-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; flex-wrap: wrap; padding-bottom: 6px; margin-bottom: 8px; border-bottom: 1px solid var(--border); }
  .group-title { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; }
  .group-count { font-size: 12px; color: var(--fg-muted); font-family: var(--font-mono); }
  .group-summary { font-size: 12.5px; color: var(--fg-muted); margin-bottom: 10px; padding: 8px 12px; border-radius: 4px; background: var(--bg-subtle); border-left: 3px solid var(--c-brand); }
  .event-list { display: flex; flex-direction: column; gap: 7px; }
  .event-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 11px 14px; cursor: pointer; transition: background 0.12s, border-color 0.12s; }
  .event-card:hover { background: var(--bg-card-hover); border-color: var(--md-accent); }
  .ev-top { display: flex; align-items: center; gap: 7px; flex-wrap: wrap; margin-bottom: 4px; }
  .badge { font-size: 10.5px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em; padding: 1px 6px; border-radius: 3px; color: #fff; }
  .badge-kind { background: var(--chip-bg); color: var(--fg-muted); border: 1px solid var(--border); font-family: var(--font-mono); font-weight: 600; }
  .ev-num { font-family: var(--font-mono); font-size: 12px; color: var(--fg-muted); font-weight: 600; }
  .ev-time { font-family: var(--font-mono); font-size: 11px; color: var(--fg-dim); margin-left: auto; }
  .ev-title { font-size: 14px; font-weight: 600; margin: 0 0 3px; line-height: 1.35; }
  .ev-summary { font-size: 12.5px; color: var(--fg-muted); margin: 0 0 7px; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
  .ev-tags { display: flex; gap: 5px; flex-wrap: wrap; align-items: center; }
  .tag-doc { font-family: var(--font-mono); font-size: 10.5px; padding: 1px 6px; border-radius: 3px; border: 1px solid var(--border); background: var(--bg-subtle); color: var(--fg-muted); }
  .tag-doc:hover { border-color: var(--md-accent); color: var(--md-accent); }
  .tag-adr { border-color: rgba(180,83,9,0.32); color: #92400e; background: rgba(245,158,11,0.08); }
  [data-theme="dark"] .tag-adr { color: #fbbf24; border-color: rgba(245,158,11,0.4); }
  .tag-req { border-color: rgba(46,125,50,0.32); color: #1b5e20; background: rgba(46,125,50,0.07); }
  [data-theme="dark"] .tag-req { color: #81c784; border-color: rgba(102,187,106,0.4); }
  .tag-file { border-color: rgba(106,27,154,0.28); color: #6a1b9a; background: rgba(106,27,154,0.06); }
  [data-theme="dark"] .tag-file { color: #ce93d8; border-color: rgba(186,104,200,0.4); }
  .state-dot { font-size: 11px; font-weight: 600; padding: 1px 6px; border-radius: 3px; }
  .state-merged { background: rgba(64,81,181,0.12); color: #36459a; }
  .state-open { background: rgba(46,125,50,0.12); color: #2e7d32; }
  .state-closed { background: rgba(84,110,122,0.12); color: var(--fg-muted); }
  [data-theme="dark"] .state-merged { color: #9fa8da; background: rgba(121,134,203,0.18); }
  [data-theme="dark"] .state-open { color: #81c784; background: rgba(102,187,106,0.18); }
  .story-stepper { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 18px; }
  .step-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 10px 12px; text-align: left; }
  .step-card:hover { border-color: var(--border-strong); }
  .step-card.active { border-color: var(--md-accent); background: var(--bg-subtle); box-shadow: 0 0 0 1px var(--md-accent) inset; }
  .step-num { font-family: var(--font-mono); font-size: 11px; font-weight: 700; }
  .step-title { font-size: 12.5px; font-weight: 700; margin-top: 2px; }
  .step-period { font-size: 11px; color: var(--fg-muted); margin-top: 2px; }
  .chapter-hero { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 20px 22px; margin-bottom: 18px; }
  .chapter-hero h2 { margin: 4px 0 6px; font-size: 22px; }
  .chapter-meta { font-family: var(--font-mono); font-size: 12px; color: var(--fg-muted); margin-bottom: 12px; }
  .chapter-narrative { font-size: 14.5px; line-height: 1.65; max-width: 820px; margin-bottom: 16px; }
  .highlights { list-style: none; padding: 0; margin: 0 0 16px; display: grid; gap: 7px; }
  .highlights li { padding: 8px 12px; border-radius: 4px; background: var(--bg-subtle); border-left: 3px solid var(--md-accent); font-size: 13px; }
  .chapter-nav { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border); flex-wrap: wrap; }
  .briefing-controls { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 12px 14px; margin-bottom: 16px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
  .briefing-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
  .brief-section { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 14px 16px; }
  .brief-section h3 { margin: 0 0 10px; font-size: 14px; display: flex; align-items: center; justify-content: space-between; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
  .brief-item { padding: 7px 0; border-bottom: 1px solid var(--border); font-size: 12.5px; cursor: pointer; }
  .brief-item:last-child { border-bottom: none; }
  .brief-item:hover .brief-item-title { color: var(--md-accent); }
  .brief-item-title { font-weight: 600; }
  .brief-item-meta { font-size: 11px; color: var(--fg-muted); font-family: var(--font-mono); margin-top: 2px; }
  .docs-grid, .ms-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(295px, 1fr)); gap: 12px; }
  .doc-card, .ms-card { background: var(--bg-card); border: 1px solid var(--border); border-radius: 6px; padding: 14px; display: flex; flex-direction: column; gap: 6px; }
  .doc-card { cursor: pointer; }
  .doc-card:hover { border-color: var(--md-accent); background: var(--bg-card-hover); }
  .doc-path { font-family: var(--font-mono); font-size: 12px; font-weight: 700; word-break: break-all; }
  .doc-desc { font-size: 12.5px; color: var(--fg-muted); }
  .doc-bar-wrap, .ms-bar { height: 6px; background: var(--bg-subtle); border-radius: 3px; overflow: hidden; margin-top: 4px; }
  .doc-bar, .ms-bar-fill { height: 100%; border-radius: 3px; }
  .doc-foot { display: flex; justify-content: space-between; align-items: center; font-size: 11px; color: var(--fg-muted); font-family: var(--font-mono); margin-top: 2px; }
  .ms-head { display: flex; justify-content: space-between; align-items: center; }
  .ms-title { font-size: 16px; font-weight: 700; }
  .drawer-backdrop { position: fixed; inset: 0; background: rgba(10,14,22,0.52); z-index: 80; display: none; }
  .drawer-backdrop.open { display: block; }
  .drawer { position: fixed; top: 0; right: 0; bottom: 0; width: min(520px, 100vw); background: var(--drawer-bg); border-left: 1px solid var(--border); z-index: 90; padding: 20px; overflow-y: auto; transform: translateX(100%); transition: transform 0.2s ease; box-shadow: var(--shadow); }
  .drawer.open { transform: translateX(0); }
  .drawer-close { float: right; width: 32px; height: 32px; border-radius: 4px; border: 1px solid var(--border); font-size: 16px; color: var(--fg-muted); }
  .drawer-close:hover { color: var(--md-accent); border-color: var(--md-accent); }
  .drawer h2 { margin: 10px 0 8px; font-size: 18px; line-height: 1.3; clear: both; }
  .drawer-section { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--border); }
  .drawer-section h4 { margin: 0 0 8px; font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--fg-muted); }
  .linked-doc-row { background: var(--bg-subtle); border: 1px solid var(--border); border-radius: 4px; padding: 9px 11px; margin-bottom: 6px; display: flex; flex-direction: column; gap: 3px; }
  .linked-doc-row-top { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; }
  .hidden { display: none !important; }
  .empty { text-align: center; padding: 36px 20px; color: var(--fg-muted); background: var(--bg-subtle); border: 1px dashed var(--border-strong); border-radius: 6px; }
  .toast { position: fixed; bottom: 20px; left: 50%; transform: translateX(-50%); background: var(--md-primary); color: #fff; padding: 8px 16px; border-radius: 4px; font-weight: 600; font-size: 12.5px; z-index: 120; box-shadow: var(--shadow); display: none; }
</style>
</head>
<body>
<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      __SONGBIRD_MARK__
      <div>
        <div class="brand-title" id="brand-title"></div>
        <div class="brand-sub" id="brand-sub"></div>
      </div>
    </div>
    <a class="docs-back" href="https://docs.songbird-fw.org/" title="Back to Songbird docs">← docs.songbird-fw.org</a>
    <button class="theme-btn" id="theme-toggle" title="Toggle theme">🌙</button>
    <nav class="nav-tabs" role="tablist">
      <button class="nav-tab active" data-view="diary" id="nav-diary"></button>
      <button class="nav-tab" data-view="story" id="nav-story"></button>
      <button class="nav-tab" data-view="briefing" id="nav-briefing"></button>
      <button class="nav-tab" data-view="docs" id="nav-docs"></button>
      <button class="nav-tab" data-view="milestones" id="nav-milestones"></button>
    </nav>
  </div>
</header>
<main class="container">
  <section class="kpi-strip" id="kpi-strip"></section>
  <section class="callout-banner" id="catchup-banner">
    <div><h3 id="banner-title"></h3><p id="banner-desc"></p></div>
    <div style="display:flex;gap:8px;flex-wrap:wrap">
      <button class="btn-secondary" onclick="switchView('story')" id="banner-btn-story"></button>
      <button class="btn-primary" onclick="switchView('briefing')" id="banner-btn-brief"></button>
    </div>
  </section>
  <section id="view-diary">
    <div class="filters">
      <div class="filter-row">
        <input type="search" id="search-input" class="search-input">
        <div class="seg" id="granularity-seg">
          <button data-gran="hour" id="g-hour"></button>
          <button data-gran="day" class="active" id="g-day"></button>
          <button data-gran="week" id="g-week"></button>
          <button data-gran="month" id="g-month"></button>
        </div>
        <select id="repo-filter" class="search-input" style="flex:0 0 auto;min-width:130px;width:auto"></select>
        <button class="btn-secondary" id="reset-filters"></button>
      </div>
      <div class="filter-row">
        <span style="font-size:11.5px;color:var(--fg-muted);font-weight:600" id="kind-lbl"></span>
        <button class="pill active" data-kind="pr">PR</button>
        <button class="pill active" data-kind="issue">Issue</button>
        <button class="pill" data-kind="commit">Commit</button>
        <span style="font-size:11.5px;color:var(--fg-muted);font-weight:600;margin-left:8px" id="cat-lbl"></span>
        <div id="cat-pills" style="display:flex;gap:5px;flex-wrap:wrap"></div>
      </div>
      <div class="filter-row hidden" id="active-doc-filter-row"></div>
    </div>
    <div class="chart-card">
      <div class="chart-header">
        <div><div class="chart-title" id="chart-title"></div><div class="chart-sub" id="chart-sub"></div></div>
        <div class="chart-sub" id="filtered-count"></div>
      </div>
      <div class="chart-scroll" id="chart-container"></div>
    </div>
    <div id="diary-container"></div>
  </section>
  <section id="view-story" class="hidden">
    <div class="story-stepper" id="story-stepper"></div>
    <div class="chapter-hero" id="chapter-hero"></div>
    <div id="chapter-events"></div>
  </section>
  <section id="view-briefing" class="hidden">
    <div class="briefing-controls">
      <span style="font-weight:700;font-size:13px" id="period-lbl"></span>
      <div class="seg" id="brief-presets"></div>
      <label style="font-size:12px;color:var(--fg-muted);display:flex;align-items:center;gap:6px">
        <span id="from-lbl"></span>
        <input type="date" id="brief-from-date" class="search-input" style="flex:0 0 auto;min-width:140px;padding:5px 8px">
      </label>
      <button class="btn-primary" id="copy-brief-md" style="margin-left:auto"></button>
    </div>
    <div id="briefing-summary-banner" class="group-summary" style="margin-bottom:16px"></div>
    <div class="briefing-grid" id="briefing-grid"></div>
  </section>
  <section id="view-docs" class="hidden">
    <div class="filters">
      <div class="filter-row">
        <div class="seg" id="docs-subtabs">
          <button data-dtab="doc" class="active" id="dtab-doc"></button>
          <button data-dtab="adr" id="dtab-adr"></button>
          <button data-dtab="req" id="dtab-req"></button>
        </div>
        <input type="search" id="docs-search" class="search-input">
      </div>
    </div>
    <div class="docs-grid" id="docs-grid"></div>
  </section>
  <section id="view-milestones" class="hidden">
    <div class="ms-grid" id="ms-grid"></div>
  </section>
</main>
<div class="drawer-backdrop" id="drawer-backdrop"></div>
<aside class="drawer" id="drawer">
  <button class="drawer-close" id="drawer-close" aria-label="Close">×</button>
  <div id="drawer-content"></div>
</aside>
<div class="chart-tooltip" id="chart-tooltip"></div>
<div class="toast" id="toast"></div>
<script id="songbird-data" type="application/json">__DATA_JSON__</script>
<script id="songbird-i18n" type="application/json">__I18N_JSON__</script>
<script>
const DATA = JSON.parse(document.getElementById('songbird-data').textContent);
const T = JSON.parse(document.getElementById('songbird-i18n').textContent);
const CAT_META = {
  feature:  { label: T.cat_feature,  color: '#4051b5' },
  bug:      { label: T.cat_bug,      color: '#d32f2f' },
  decision: { label: T.cat_decision, color: '#b45309' },
  test:     { label: T.cat_test,     color: '#2e7d32' },
  ci:       { label: T.cat_ci,       color: '#00838f' },
  docs:     { label: T.cat_docs,     color: '#6a1b9a' },
  chore:    { label: T.cat_chore,    color: '#546e7a' },
};
const ADR_MAP = Object.fromEntries(DATA.adrs.map(a => [a.id, a]));
const DOC_MAP = Object.fromEntries(DATA.docs_index.map(d => [d.path, d]));
const esc = s => String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmtDate = (iso, opts) => new Date(iso).toLocaleDateString(T.date_locale, opts || { day:'2-digit', month:'short', year:'numeric' });
const fmtTime = iso => new Date(iso).toLocaleTimeString(T.date_locale, { hour:'2-digit', minute:'2-digit' });
const shiftDays = (isoDate, delta) => { const d = new Date(isoDate + 'T12:00:00Z'); d.setUTCDate(d.getUTCDate() + delta); return d.toISOString().slice(0, 10); };

const state = {
  view: 'diary', granularity: 'day', search: '', repo: 'all',
  kinds: new Set(['pr', 'issue']), cats: new Set(Object.keys(CAT_META)),
  docFilter: null, chapterIdx: Math.max(0, DATA.chapters.length - 2),
  briefFrom: shiftDays(DATA.latest_date, -7),
  docsTab: 'doc', docsSearch: '', maxShownGroups: 60,
};

// Apply static labels
const setText = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = val; };
setText('brand-title', T.brand_title);
setText('brand-sub', `${T.updated_prefix} ${fmtDate(DATA.latest_date + 'T12:00:00')}`);
setText('nav-diary', T.tab_diary); setText('nav-story', T.tab_story);
setText('nav-briefing', T.tab_briefing); setText('nav-docs', T.tab_docs); setText('nav-milestones', T.tab_milestones);
setText('banner-title', T.banner_title); setText('banner-desc', T.banner_desc);
setText('banner-btn-story', T.banner_btn_story); setText('banner-btn-brief', T.banner_btn_brief);
document.getElementById('search-input').placeholder = T.search_ph;
document.getElementById('docs-search').placeholder = T.docs_search_ph;
setText('g-hour', T.g_hour); setText('g-day', T.g_day); setText('g-week', T.g_week); setText('g-month', T.g_month);
setText('reset-filters', T.reset); setText('kind-lbl', T.kind_lbl); setText('cat-lbl', T.cat_lbl);
setText('chart-title', T.chart_title); setText('chart-sub', T.chart_sub);
setText('period-lbl', T.period_lbl); setText('from-lbl', T.from_lbl); setText('copy-brief-md', T.copy_md);
setText('dtab-doc', T.dtab_doc); setText('dtab-adr', `${T.dtab_adr} (${DATA.adrs.length})`); setText('dtab-req', T.dtab_req);

// Dynamic repo filter options
const repos = Array.from(new Set(DATA.events.map(e => e.repo))).sort();
document.getElementById('repo-filter').innerHTML = `<option value="all">${esc(T.all_repos)}</option>` + repos.map(r => `<option value="${esc(r)}">${esc(r)}</option>`).join('');

// Dynamic briefing presets relative to latest_date
const presets = [
  [T.p_48h, shiftDays(DATA.latest_date, -2)],
  [T.p_7d, shiftDays(DATA.latest_date, -7)],
  [T.p_14d, shiftDays(DATA.latest_date, -14)],
  [T.p_30d, shiftDays(DATA.latest_date, -30)],
  [T.p_all, '2000-01-01'],
];
document.getElementById('brief-presets').innerHTML = presets.map(([lbl, d], i) => `<button data-from="${d}" class="${i===1?'active':''}">${esc(lbl)}</button>`).join('');
document.getElementById('brief-from-date').value = state.briefFrom;

function isoWeekKey(d) {
  const dt = new Date(Date.UTC(d.getFullYear(), d.getMonth(), d.getDate()));
  const dayNum = dt.getUTCDay() || 7;
  dt.setUTCDate(dt.getUTCDate() + 4 - dayNum);
  const yearStart = new Date(Date.UTC(dt.getUTCFullYear(), 0, 1));
  const wk = Math.ceil((((dt - yearStart) / 86400000) + 1) / 7);
  return `${dt.getUTCFullYear()}-W${String(wk).padStart(2,'0')}`;
}
function bucketKey(iso, gran) {
  const d = new Date(iso);
  const y = d.getFullYear(), m = String(d.getMonth()+1).padStart(2,'0'), day = String(d.getDate()).padStart(2,'0'), hr = String(d.getHours()).padStart(2,'0');
  if (gran === 'hour') return `${y}-${m}-${day}T${hr}`;
  if (gran === 'day') return `${y}-${m}-${day}`;
  if (gran === 'week') return isoWeekKey(d);
  return `${y}-${m}`;
}
function bucketLabel(key, gran) {
  if (gran === 'hour') { const [d, h] = key.split('T'); return `${fmtDate(d+'T12:00:00',{day:'2-digit',month:'short'})} · ${h}:00`; }
  if (gran === 'day') return fmtDate(key+'T12:00:00',{weekday:'short',day:'2-digit',month:'long',year:'numeric'});
  if (gran === 'week') { const [y, w] = key.split('-W'); return `W${w} · ${y}`; }
  const [y, m] = key.split('-'); return new Date(+y, +m-1, 15).toLocaleDateString(T.date_locale,{month:'long',year:'numeric'});
}
const shortBucketLabel = (k, g) => g === 'hour' ? k.slice(8).replace('T',' ') : (g === 'month' ? k : k.slice(5));
function showToast(msg) { const t = document.getElementById('toast'); t.textContent = msg; t.style.display = 'block'; clearTimeout(window._toast); window._toast = setTimeout(() => t.style.display = 'none', 2200); }

// Theme (defaults to light to match docs.songbird-fw.org)
const savedTheme = localStorage.getItem('songbird_story_theme_v2');
if (savedTheme) document.documentElement.dataset.theme = savedTheme;
document.getElementById('theme-toggle').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('songbird_story_theme_v2', next);
  document.getElementById('theme-toggle').textContent = next === 'dark' ? '☀️' : '🌙';
};
document.getElementById('theme-toggle').textContent = document.documentElement.dataset.theme === 'dark' ? '☀️' : '🌙';

function renderKPIs() {
  const prs = DATA.events.filter(e => e.kind === 'pr' && e.repo === 'songbird-fw').length;
  const sitePrs = DATA.events.filter(e => e.kind === 'pr' && e.repo !== 'songbird-fw').length;
  const issues = DATA.events.filter(e => e.kind === 'issue').length;
  const commits = DATA.events.filter(e => e.kind === 'commit').length;
  const linked = DATA.events.filter(e => e.docs.length || e.adrs.length || e.reqs.length).length;
  const closedMs = DATA.milestones.filter(m => m.state === 'closed').length;
  const pct = DATA.events.length ? Math.round((linked / DATA.events.length) * 100) : 0;
  const kpis = [
    [prs, sitePrs ? `${T.kpi_prs} (+${sitePrs} site)` : T.kpi_prs],
    [issues, T.kpi_issues],
    [commits, T.kpi_commits],
    [DATA.adrs.length, T.kpi_adrs],
    [`${pct}%`, `${T.kpi_linked} (${linked})`],
    [`${closedMs}/${DATA.milestones.length}`, T.kpi_ms],
  ];
  document.getElementById('kpi-strip').innerHTML = kpis.map(([v,l]) => `<div class="kpi"><div class="kpi-val">${esc(v)}</div><div class="kpi-lbl">${esc(l)}</div></div>`).join('');
}

function getFilteredEvents() {
  const q = state.search.trim().toLowerCase();
  return DATA.events.filter(e => {
    if (!state.kinds.has(e.kind) || !state.cats.has(e.category)) return false;
    if (state.repo !== 'all' && e.repo !== state.repo) return false;
    if (state.docFilter) {
      const f = state.docFilter;
      if (f.type === 'doc' && !e.docs.includes(f.value)) return false;
      if (f.type === 'adr' && !e.adrs.includes(f.value)) return false;
      if (f.type === 'req' && !e.reqs.includes(f.value)) return false;
      if (f.type === 'milestone' && e.milestone !== f.value) return false;
    }
    if (q) {
      const hay = [e.title, e.summary, e.num, '#'+e.num, e.author, e.milestone||'', ...e.adrs, ...e.reqs, ...e.docs, ...e.areas].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function syncKindButtons() {
  document.querySelectorAll('[data-kind]').forEach(btn => {
    const k = btn.dataset.kind, on = state.kinds.has(k);
    btn.classList.toggle('active', on);
    const col = k === 'pr' ? '59,130,246' : (k === 'issue' ? '245,158,11' : '148,163,184');
    btn.style.background = on ? `rgba(${col},0.22)` : '';
    btn.style.borderColor = on ? `rgba(${col},0.55)` : '';
    btn.style.color = on ? 'var(--fg)' : '';
  });
}
function setDocFilter(type, value, ev) {
  if (ev) ev.stopPropagation();
  state.docFilter = { type, value };
  state.kinds.add('pr'); state.kinds.add('issue'); syncKindButtons();
  switchView('diary'); closeDrawer(); showToast(`${T.filtered_toast} ${value}`);
}
window.setDocFilter = setDocFilter;
window.clearDocFilter = () => { state.docFilter = null; renderDiary(); };

function renderChart(events) {
  const container = document.getElementById('chart-container');
  document.getElementById('filtered-count').textContent = `${events.length} ${T.shown_suffix}`;
  if (!events.length) { container.innerHTML = `<div style="padding:18px;text-align:center;color:var(--fg-muted);font-size:12px">${esc(T.empty_chart)}</div>`; return; }
  const buckets = new Map();
  for (const e of events) {
    const k = bucketKey(e.ts, state.granularity);
    if (!buckets.has(k)) buckets.set(k, { key: k, total: 0, byCat: {} });
    const b = buckets.get(k); b.total++; b.byCat[e.category] = (b.byCat[e.category]||0)+1;
  }
  const keys = Array.from(buckets.keys()).sort();
  const shownKeys = state.granularity === 'hour' && keys.length > 48 ? keys.slice(-48) : keys;
  const maxTotal = Math.max(...shownKeys.map(k => buckets.get(k).total), 1);
  const barW = state.granularity === 'month' ? 42 : (state.granularity === 'week' ? 28 : 18);
  const gap = state.granularity === 'month' ? 14 : 6;
  const padL = 26, padR = 12, padT = 12, padB = 34, h = 115;
  const w = Math.max(460, padL + padR + shownKeys.length * (barW + gap));
  const catsOrder = Object.keys(CAT_META);
  const labelEvery = shownKeys.length > 28 ? Math.ceil(shownKeys.length / 14) : 1;
  let bars = '', labels = '';
  shownKeys.forEach((k, idx) => {
    const b = buckets.get(k), x = padL + idx * (barW + gap);
    let y = padT + h;
    for (const c of catsOrder) { const cnt = b.byCat[c]||0; if (!cnt) continue; const bh = Math.max(2, (cnt/maxTotal)*h); y -= bh; bars += `<rect x="${x}" y="${y.toFixed(1)}" width="${barW}" height="${bh.toFixed(1)}" rx="2" fill="${CAT_META[c].color}" opacity="0.9"/>`; }
    bars += `<rect class="bar-hit" data-key="${esc(k)}" x="${x-2}" y="${padT}" width="${barW+4}" height="${h}" fill="transparent" style="cursor:pointer"/>`;
    if (idx % labelEvery === 0 || idx === shownKeys.length - 1) labels += `<text x="${x+barW/2}" y="${padT+h+16}" text-anchor="middle" font-size="9.5" fill="var(--fg-muted)" font-family="var(--font-mono)">${esc(shortBucketLabel(k, state.granularity))}</text>`;
  });
  container.innerHTML = `<svg width="${w}" height="${padT+h+padB}" viewBox="0 0 ${w} ${padT+h+padB}"><line x1="${padL}" y1="${padT}" x2="${w-padR}" y2="${padT}" stroke="var(--border)" stroke-dasharray="3,3"/><line x1="${padL}" y1="${padT+h/2}" x2="${w-padR}" y2="${padT+h/2}" stroke="var(--border)" stroke-dasharray="3,3"/><line x1="${padL}" y1="${padT+h}" x2="${w-padR}" y2="${padT+h}" stroke="var(--border-strong)"/><text x="${padL-6}" y="${padT+4}" text-anchor="end" font-size="9.5" fill="var(--fg-dim)" font-family="var(--font-mono)">${maxTotal}</text><text x="${padL-6}" y="${padT+h+3}" text-anchor="end" font-size="9.5" fill="var(--fg-dim)" font-family="var(--font-mono)">0</text>${bars}${labels}</svg>`;
  const tip = document.getElementById('chart-tooltip');
  container.querySelectorAll('.bar-hit').forEach(el => {
    el.addEventListener('mouseenter', () => {
      const b = buckets.get(el.dataset.key);
      const rows = catsOrder.filter(c => b.byCat[c]).map(c => `<div style="display:flex;justify-content:space-between;gap:12px"><span>${CAT_META[c].label}</span><strong>${b.byCat[c]}</strong></div>`).join('');
      tip.innerHTML = `<div style="font-weight:700;margin-bottom:4px">${esc(bucketLabel(el.dataset.key, state.granularity))}</div>${rows}<div style="border-top:1px solid var(--border);margin-top:4px;padding-top:3px;display:flex;justify-content:space-between"><span>Total</span><strong>${b.total}</strong></div>`;
      tip.style.display = 'block';
    });
    el.addEventListener('mousemove', ev => { tip.style.left = Math.min(ev.clientX+12, window.innerWidth-190)+'px'; tip.style.top = (ev.clientY-20)+'px'; });
    el.addEventListener('mouseleave', () => tip.style.display = 'none');
    el.addEventListener('click', () => { const target = document.getElementById('grp-'+el.dataset.key.replace(/[^a-zA-Z0-9_-]/g,'_')); if (target) target.scrollIntoView({behavior:'smooth',block:'start'}); });
  });
}

function eventCardHTML(e) {
  const cm = CAT_META[e.category] || CAT_META.chore;
  const kindLbl = e.kind === 'pr' ? `PR #${e.num}` : (e.kind === 'issue' ? `Issue #${e.num}` : e.num);
  const sCls = e.state === 'merged' ? 'state-merged' : (e.state === 'open' ? 'state-open' : 'state-closed');
  const sLbl = e.state === 'merged' ? T.state_merged : (e.state === 'open' ? T.state_open : T.state_closed);
  const tags = [
    ...e.adrs.slice(0,3).map(a => `<button class="tag-doc tag-adr" onclick="setDocFilter('adr','${esc(a)}',event)">${esc(a)}</button>`),
    ...e.reqs.slice(0,3).map(r => `<button class="tag-doc tag-req" onclick="setDocFilter('req','${esc(r)}',event)">${esc(r)}</button>`),
    ...e.docs.filter(x => !x.startsWith('adr/0')).slice(0,2).map(d => `<button class="tag-doc tag-file" onclick="setDocFilter('doc','${esc(d)}',event)" title="${esc(d)}">${esc(d.split('/').pop())}</button>`),
  ];
  return `<article class="event-card" onclick="openDrawer('${esc(e.id)}')">
    <div class="ev-top">
      <span class="badge" style="background:${cm.color}">${esc(cm.label)}</span>
      <span class="badge badge-kind">${esc(kindLbl)}</span>
      ${e.kind !== 'commit' ? `<span class="state-dot ${sCls}">${esc(sLbl)}</span>` : ''}
      ${e.milestone ? `<span class="tag-doc" onclick="setDocFilter('milestone','${esc(e.milestone)}',event)">🏁 ${esc(e.milestone)}</span>` : ''}
      ${e.repo !== 'songbird-fw' ? `<span class="tag-doc">🌐 ${esc(e.repo)}</span>` : ''}
      <span class="ev-time">${fmtDate(e.ts,{day:'2-digit',month:'short'})} ${fmtTime(e.ts)}</span>
    </div>
    <h4 class="ev-title">${esc(e.title)}</h4>
    ${e.summary ? `<p class="ev-summary">${esc(e.summary)}</p>` : ''}
    ${tags.length ? `<div class="ev-tags">${tags.join('')}</div>` : ''}
  </article>`;
}

function summarizeGroup(items) {
  const byCat = {}, refs = new Set();
  for (const e of items) {
    byCat[e.category] = (byCat[e.category]||0)+1;
    e.adrs.slice(0,2).forEach(a => refs.add(a));
    e.reqs.slice(0,2).forEach(r => refs.add(r));
    e.docs.filter(d => !d.startsWith('adr/0')).slice(0,1).forEach(d => refs.add(d.split('/').pop()));
  }
  const parts = Object.entries(byCat).sort((a,b) => b[1]-a[1]).map(([c,n]) => `${n} ${CAT_META[c].label.toLowerCase()}`);
  const refArr = Array.from(refs).slice(0, 6);
  return `${T.summary_prefix} ${parts.join(' · ')}` + (refArr.length ? ` — ${T.docs_touched} ${refArr.join(', ')}` : '');
}

function renderDiary() {
  const row = document.getElementById('active-doc-filter-row');
  if (state.docFilter) {
    row.classList.remove('hidden');
    row.innerHTML = `<span style="font-size:11.5px;color:var(--fg-muted)">${esc(T.filter_active)}</span><span class="active-filter-chip"><strong>${esc(state.docFilter.value)}</strong><button onclick="clearDocFilter()">×</button></span>`;
  } else { row.classList.add('hidden'); row.innerHTML = ''; }
  const filtered = getFilteredEvents();
  renderChart(filtered);
  const c = document.getElementById('diary-container');
  if (!filtered.length) { c.innerHTML = `<div class="empty">${esc(T.empty_list)}</div>`; return; }
  const groups = new Map();
  for (const e of filtered) { const k = bucketKey(e.ts, state.granularity); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(e); }
  const sortedKeys = Array.from(groups.keys()).sort().reverse();
  const slice = sortedKeys.slice(0, state.maxShownGroups);
  let html = slice.map(k => {
    const items = groups.get(k).sort((a,b) => b.ts.localeCompare(a.ts));
    return `<section class="diary-group" id="grp-${k.replace(/[^a-zA-Z0-9_-]/g,'_')}">
      <div class="group-head"><div class="group-title">${esc(bucketLabel(k, state.granularity))}</div><div class="group-count">${items.length} ${items.length===1?T.event_one:T.event_many}</div></div>
      <div class="group-summary">${esc(summarizeGroup(items))}</div>
      <div class="event-list">${items.map(eventCardHTML).join('')}</div>
    </section>`;
  }).join('');
  if (sortedKeys.length > slice.length) html += `<div style="text-align:center;margin:16px 0"><button class="btn-secondary" onclick="state.maxShownGroups+=60;renderDiary()">${esc(T.show_more)} (${sortedKeys.length-slice.length} ${esc(T.remaining)})</button></div>`;
  c.innerHTML = html;
}

function renderStory() {
  document.getElementById('story-stepper').innerHTML = DATA.chapters.map((ch, i) => `
    <button class="step-card ${i===state.chapterIdx?'active':''}" onclick="state.chapterIdx=${i};renderStory()">
      <div class="step-num" style="color:${ch.color}">${esc(T.ch_lbl)} ${ch.num}</div>
      <div class="step-title">${esc(ch.title)}</div>
      <div class="step-period">${esc(ch.period)}</div>
    </button>`).join('');
  const ch = DATA.chapters[state.chapterIdx];
  const chEvents = DATA.events.filter(e => e.repo === 'songbird-fw' && e.kind === 'pr' && e.ts.slice(0,10) >= ch.from && e.ts.slice(0,10) <= ch.to).sort((a,b) => b.ts.localeCompare(a.ts));
  const docChips = ch.docs.map(d => {
    const isAdr = d.startsWith('adr/0');
    const lbl = isAdr ? 'ADR-'+d.split('/')[1].slice(0,4) : d.split('/').pop();
    return `<button class="tag-doc ${isAdr?'tag-adr':'tag-file'}" onclick="setDocFilter('${isAdr?'adr':'doc'}','${esc(isAdr?lbl:d)}',event)">📄 ${esc(lbl)}</button>`;
  }).join('');
  document.getElementById('chapter-hero').innerHTML = `
    <div style="font-family:var(--font-mono);font-size:12px;font-weight:700;color:${ch.color}">${esc(T.ch_lbl)} ${ch.num} ${esc(T.ch_of)} ${DATA.chapters.length}</div>
    <h2>${esc(ch.title)}</h2>
    <div class="chapter-meta">${esc(ch.period)} · ${chEvents.length} PR</div>
    <p class="chapter-narrative">${esc(ch.narrative)}</p>
    <ul class="highlights">${ch.highlights.map(h => `<li>${esc(h)}</li>`).join('')}</ul>
    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center"><span style="font-size:11.5px;color:var(--fg-muted);font-weight:600">${esc(T.ch_refs)}</span>${docChips}</div>
    <div class="chapter-nav">
      <button class="btn-secondary" ${state.chapterIdx===0?'disabled style="opacity:0.4"':''} onclick="if(state.chapterIdx>0){state.chapterIdx--;renderStory()}">${esc(T.ch_prev)}</button>
      <span style="font-size:11.5px;color:var(--fg-muted)">${esc(T.ch_keys)}</span>
      <button class="btn-primary" ${state.chapterIdx===DATA.chapters.length-1?'disabled style="opacity:0.4"':''} onclick="if(state.chapterIdx<DATA.chapters.length-1){state.chapterIdx++;renderStory()}">${esc(T.ch_next)}</button>
    </div>`;
  document.getElementById('chapter-events').innerHTML = `<h3 style="margin:0 0 10px;font-size:14px;color:var(--fg-muted)">${esc(T.ch_prs)} (${chEvents.length})</h3><div class="event-list">${chEvents.slice(0,25).map(eventCardHTML).join('')}</div>`;
}

function getBriefingData() {
  const from = state.briefFrom;
  const items = DATA.events.filter(e => e.repo === 'songbird-fw' && e.kind !== 'commit' && e.ts.slice(0,10) >= from).sort((a,b) => b.ts.localeCompare(a.ts));
  return {
    from, items,
    groups: {
      feature: items.filter(e => e.category === 'feature'),
      bug: items.filter(e => e.category === 'bug'),
      test_ci: items.filter(e => e.category === 'test' || e.category === 'ci'),
      docs: items.filter(e => e.category === 'docs'),
    },
    newAdrs: DATA.adrs.filter(a => a.date && a.date.slice(0,10) >= from),
    openMs: DATA.milestones.filter(m => m.state === 'open'),
  };
}
function renderBriefing() {
  const { from, items, groups, newAdrs, openMs } = getBriefingData();
  const prC = items.filter(e => e.kind === 'pr').length, isC = items.filter(e => e.kind === 'issue').length;
  document.getElementById('briefing-summary-banner').innerHTML = `<strong>${esc(from)} → ${esc(DATA.latest_date)}</strong>: <strong>${prC} PR</strong> · <strong>${isC} issue</strong> — ${groups.feature.length} ${T.cat_feature.toLowerCase()}, ${groups.bug.length} ${T.cat_bug.toLowerCase()}, ${newAdrs.length} ADR, ${groups.test_ci.length} test/CI, ${groups.docs.length} docs.`;
  const sec = (title, col, list) => `<div class="brief-section"><h3><span style="color:${col}">${esc(title)}</span><span class="ev-num">${list.length}</span></h3>${list.length ? list.map(e => `<div class="brief-item" onclick="openDrawer('${esc(e.id)}')"><div class="brief-item-title">${esc(e.title)}</div><div class="brief-item-meta">${e.kind.toUpperCase()} #${esc(e.num)} · ${fmtDate(e.ts,{day:'2-digit',month:'short'})}</div></div>`).join('') : `<div style="font-size:12px;color:var(--fg-muted)">${esc(T.none_period)}</div>`}</div>`;
  const adrSec = `<div class="brief-section"><h3><span style="color:var(--c-decision)">${esc(T.sec_adrs)}</span><span class="ev-num">${newAdrs.length}</span></h3>${newAdrs.length ? newAdrs.map(a => `<div class="brief-item" onclick="setDocFilter('adr','${esc(a.id)}',event)"><div class="brief-item-title">${esc(a.id)}: ${esc(a.title)}</div><div class="brief-item-meta">${esc(a.status)} · ${esc(a.date)}</div></div>`).join('') : `<div style="font-size:12px;color:var(--fg-muted)">${esc(T.none_period)}</div>`}</div>`;
  const msSec = `<div class="brief-section"><h3><span style="color:var(--c-ci)">${esc(T.sec_next)}</span><span class="ev-num">${openMs.length}</span></h3>${openMs.map(m => `<div class="brief-item" onclick="setDocFilter('milestone','${esc(m.title)}',event)"><div class="brief-item-title">${esc(m.title)} — ${m.open} open</div><div class="brief-item-meta">${m.closed} closed</div></div>`).join('')}</div>`;
  document.getElementById('briefing-grid').innerHTML = sec(T.sec_features,'var(--c-feature)',groups.feature) + sec(T.sec_bugs,'var(--c-bug)',groups.bug) + adrSec + sec(T.sec_test_ci,'var(--c-test)',groups.test_ci) + sec(T.sec_docs,'var(--c-docs)',groups.docs) + msSec;
}
document.getElementById('copy-brief-md').onclick = () => {
  const { from, groups, newAdrs, openMs } = getBriefingData();
  const fmt = list => list.map(e => `- **${e.kind.toUpperCase()} #${e.num}** (${e.ts.slice(0,10)}): ${e.title}`).join('\n') || '- _None_';
  const md = `# ${T.brief_md_title} (${from} → ${DATA.latest_date})\n\n## ${T.sec_features} (${groups.feature.length})\n${fmt(groups.feature)}\n\n## ${T.sec_bugs} (${groups.bug.length})\n${fmt(groups.bug)}\n\n## ${T.sec_adrs} (${newAdrs.length})\n${newAdrs.map(a => `- **${a.id}** (${a.status}): ${a.title}`).join('\n') || '- _None_'}\n\n## ${T.sec_test_ci} (${groups.test_ci.length})\n${fmt(groups.test_ci)}\n\n## ${T.sec_docs} (${groups.docs.length})\n${fmt(groups.docs)}\n\n## ${T.sec_next}\n${openMs.slice(0,4).map(m => `- **${m.title}**: ${m.open} open`).join('\n')}\n`;
  navigator.clipboard.writeText(md).then(() => showToast(T.copied)).catch(() => showToast(T.copy_fail));
};

function renderDocs() {
  const q = state.docsSearch.trim().toLowerCase(), grid = document.getElementById('docs-grid');
  if (state.docsTab === 'doc') {
    const docs = DATA.docs_index.filter(d => d.kind !== 'adr').map(d => ({...d, cnt: DATA.events.filter(e => e.docs.includes(d.path)).length})).filter(d => !q || d.path.toLowerCase().includes(q) || d.desc.toLowerCase().includes(q)).sort((a,b) => b.cnt - a.cnt);
    const max = Math.max(...docs.map(d => d.cnt), 1);
    grid.innerHTML = docs.map(d => `<div class="doc-card" onclick="setDocFilter('doc','${esc(d.path)}',event)"><div class="doc-path">📄 ${esc(d.path)}</div><div class="doc-desc">${esc(d.desc)}</div><div class="doc-bar-wrap"><div class="doc-bar" style="width:${Math.round(d.cnt/max*100)}%;background:var(--c-docs)"></div></div><div class="doc-foot"><span>${d.cnt} ${esc(T.refs_word)}</span><a href="${esc(d.url)}" target="_blank" onclick="event.stopPropagation()">GitHub ↗</a></div></div>`).join('');
  } else if (state.docsTab === 'adr') {
    const adrs = DATA.adrs.map(a => ({...a, cnt: DATA.events.filter(e => e.adrs.includes(a.id)).length})).filter(a => !q || a.id.toLowerCase().includes(q) || a.title.toLowerCase().includes(q) || a.status.toLowerCase().includes(q));
    const max = Math.max(...adrs.map(a => a.cnt), 1);
    grid.innerHTML = adrs.map(a => `<div class="doc-card" onclick="setDocFilter('adr','${esc(a.id)}',event)"><div style="display:flex;justify-content:space-between;align-items:center;gap:6px"><span class="doc-path" style="color:var(--c-decision)">${esc(a.id)}</span><span class="state-dot ${a.status.includes('Accepted')?'state-open':(a.status.includes('Superseded')?'state-closed':'state-merged')}">${esc(a.status)}</span></div><div style="font-size:13px;font-weight:600">${esc(a.title)}</div><div class="doc-desc">${esc(a.date)}</div><div class="doc-bar-wrap"><div class="doc-bar" style="width:${Math.round(a.cnt/max*100)}%;background:var(--c-decision)"></div></div><div class="doc-foot"><span>${a.cnt} ${esc(T.refs_word)}</span><a href="${esc(a.url)}" target="_blank" onclick="event.stopPropagation()">GitHub ↗</a></div></div>`).join('');
  } else {
    const reqs = Object.values(DATA.reqs).map(r => ({...r, cnt: DATA.events.filter(e => e.reqs.includes(r.id)).length})).filter(r => !q || r.id.toLowerCase().includes(q) || r.desc.toLowerCase().includes(q)).sort((a,b) => b.cnt-a.cnt || a.id.localeCompare(b.id));
    const max = Math.max(...reqs.map(r => r.cnt), 1);
    grid.innerHTML = reqs.map(r => `<div class="doc-card" onclick="setDocFilter('req','${esc(r.id)}',event)"><div class="doc-path" style="color:var(--c-test)">${esc(r.id)} <span style="font-weight:400;color:var(--fg-dim)">(${esc(r.cat)}/${esc(r.type)})</span></div><div class="doc-desc">${esc(r.desc)}</div><div class="doc-bar-wrap"><div class="doc-bar" style="width:${Math.round(r.cnt/max*100)}%;background:var(--c-test)"></div></div><div class="doc-foot"><span>${r.cnt} ${esc(T.refs_word)}</span><a href="${DATA.repo_url}/blob/main/docs/requirements-analysis.md" target="_blank" onclick="event.stopPropagation()">RA ↗</a></div></div>`).join('');
  }
}

function renderMilestones() {
  document.getElementById('ms-grid').innerHTML = DATA.milestones.map(m => {
    const tot = m.open + m.closed, pct = tot ? Math.round(m.closed/tot*100) : 0;
    return `<div class="ms-card"><div class="ms-head"><div class="ms-title">${esc(m.title)}</div><span class="state-dot ${m.state==='closed'?'state-open':'state-merged'}">${esc(m.state==='closed'?T.ms_done:T.ms_open)}</span></div><div class="doc-desc">${esc(m.description)}</div><div class="ms-bar"><div class="ms-bar-fill" style="width:${pct}%;background:${m.state==='closed'?'var(--c-test)':'var(--c-feature)'}"></div></div><div class="doc-foot"><span>${m.closed}/${tot} ${esc(T.ms_issues)} (${pct}%)</span><button style="color:var(--c-accent);font-weight:600" onclick="setDocFilter('milestone','${esc(m.title)}',event)">${esc(T.ms_events)}</button></div></div>`;
  }).join('');
}

function openDrawer(id) {
  const e = DATA.events.find(x => x.id === id); if (!e) return;
  const cm = CAT_META[e.category] || CAT_META.chore;
  const kindLbl = e.kind === 'pr' ? `Pull Request #${e.num}` : (e.kind === 'issue' ? `Issue #${e.num}` : `Commit ${e.num}`);
  const adrRows = e.adrs.map(a => { const m = ADR_MAP[a]; return `<div class="linked-doc-row"><div class="linked-doc-row-top"><button class="tag-doc tag-adr" onclick="setDocFilter('adr','${esc(a)}',event)">${esc(a)}</button>${m?`<a href="${esc(m.url)}" target="_blank" style="font-size:11.5px">${esc(T.open_adr)}</a>`:''}</div>${m?`<div style="font-size:12px"><strong>${esc(m.title)}</strong> <span style="color:var(--fg-muted)">(${esc(m.status)})</span></div>`:''}</div>`; }).join('');
  const reqRows = e.reqs.map(r => { const m = DATA.reqs[r]; return `<div class="linked-doc-row"><div class="linked-doc-row-top"><button class="tag-doc tag-req" onclick="setDocFilter('req','${esc(r)}',event)">${esc(r)}</button><a href="${DATA.repo_url}/blob/main/docs/requirements-analysis.md" target="_blank" style="font-size:11.5px">${esc(T.open_ra)}</a></div>${m?`<div style="font-size:12px;color:var(--fg-muted)">${esc(m.desc)}</div>`:''}</div>`; }).join('');
  const docRows = e.docs.filter(d => !d.startsWith('adr/0')).map(d => { const m = DOC_MAP[d]; const url = m ? m.url : `${DATA.repo_url}/blob/main/${d}`; return `<div class="linked-doc-row"><div class="linked-doc-row-top"><button class="tag-doc tag-file" onclick="setDocFilter('doc','${esc(d)}',event)">${esc(d)}</button><a href="${esc(url)}" target="_blank" style="font-size:11.5px">${esc(T.open_doc)}</a></div>${m&&m.desc?`<div style="font-size:12px;color:var(--fg-muted)">${esc(m.desc)}</div>`:''}</div>`; }).join('');
  document.getElementById('drawer-content').innerHTML = `
    <div style="display:flex;gap:6px;flex-wrap:wrap"><span class="badge" style="background:${cm.color}">${esc(cm.label)}</span><span class="badge badge-kind">${esc(kindLbl)}</span><span class="badge badge-kind">${esc(e.repo)}</span></div>
    <h2>${esc(e.title)}</h2>
    <div style="font-size:12px;color:var(--fg-muted);font-family:var(--font-mono);margin-bottom:10px">${fmtDate(e.ts,{weekday:'short',day:'2-digit',month:'long',year:'numeric'})} ${fmtTime(e.ts)} · ${esc(e.author)}${e.milestone?` · ${esc(e.milestone)}`:''}</div>
    ${e.summary?`<p style="font-size:13.5px;line-height:1.6">${esc(e.summary)}</p>`:''}
    <div style="margin-top:12px"><a class="btn-primary" href="${esc(e.url)}" target="_blank" style="text-decoration:none;display:inline-block">${esc(T.open_gh)}</a></div>
    ${e.areas&&e.areas.length?`<div class="drawer-section"><h4>${esc(T.code_areas)}</h4><div class="ev-tags">${e.areas.map(a=>`<span class="tag-doc">${esc(a)}</span>`).join('')}</div></div>`:''}
    <div class="drawer-section"><h4>${esc(T.docs_links)}</h4>${(adrRows||reqRows||docRows)||`<div style="font-size:12.5px;color:var(--fg-muted)">${esc(T.no_doc_links)}</div>`}</div>`;
  document.getElementById('drawer').classList.add('open'); document.getElementById('drawer-backdrop').classList.add('open');
}
window.openDrawer = openDrawer;
const closeDrawer = () => { document.getElementById('drawer').classList.remove('open'); document.getElementById('drawer-backdrop').classList.remove('open'); };
document.getElementById('drawer-close').onclick = closeDrawer; document.getElementById('drawer-backdrop').onclick = closeDrawer;

function switchView(v) {
  state.view = v;
  document.querySelectorAll('.nav-tab').forEach(b => b.classList.toggle('active', b.dataset.view === v));
  ['diary','story','briefing','docs','milestones'].forEach(id => document.getElementById('view-'+id).classList.toggle('hidden', id !== v));
  document.getElementById('catchup-banner').classList.toggle('hidden', v === 'briefing' || v === 'story');
  if (v === 'diary') renderDiary();
  if (v === 'story') renderStory();
  if (v === 'briefing') renderBriefing();
  if (v === 'docs') renderDocs();
  if (v === 'milestones') renderMilestones();
}
window.switchView = switchView;

document.querySelectorAll('.nav-tab').forEach(b => b.onclick = () => switchView(b.dataset.view));
document.getElementById('granularity-seg').querySelectorAll('button').forEach(b => b.onclick = () => { state.granularity = b.dataset.gran; state.maxShownGroups = 60; document.querySelectorAll('#granularity-seg button').forEach(x => x.classList.toggle('active', x===b)); renderDiary(); });
document.getElementById('search-input').oninput = e => { state.search = e.target.value; renderDiary(); };
document.getElementById('repo-filter').onchange = e => { state.repo = e.target.value; renderDiary(); };
document.querySelectorAll('[data-kind]').forEach(btn => btn.onclick = () => { const k = btn.dataset.kind; if (state.kinds.has(k)) { if (state.kinds.size>1) state.kinds.delete(k); } else state.kinds.add(k); syncKindButtons(); renderDiary(); });

const catPillsEl = document.getElementById('cat-pills');
catPillsEl.innerHTML = Object.entries(CAT_META).map(([k,m]) => `<button class="pill active" data-cat="${k}" style="background:${m.color}28;border-color:${m.color}88;color:var(--fg)"><span class="dot" style="background:${m.color}"></span>${esc(m.label)}</button>`).join('');
catPillsEl.querySelectorAll('button').forEach(btn => btn.onclick = () => {
  const c = btn.dataset.cat; if (state.cats.has(c)) { if (state.cats.size>1) state.cats.delete(c); } else state.cats.add(c);
  const on = state.cats.has(c); btn.classList.toggle('active', on);
  btn.style.background = on ? `${CAT_META[c].color}28` : ''; btn.style.borderColor = on ? `${CAT_META[c].color}88` : ''; btn.style.color = on ? 'var(--fg)' : '';
  renderDiary();
});
document.getElementById('reset-filters').onclick = () => {
  state.search = ''; state.repo = 'all'; state.docFilter = null; state.kinds = new Set(['pr','issue']); state.cats = new Set(Object.keys(CAT_META));
  document.getElementById('search-input').value = ''; document.getElementById('repo-filter').value = 'all'; syncKindButtons();
  catPillsEl.querySelectorAll('button').forEach(btn => { const c = btn.dataset.cat; btn.classList.add('active'); btn.style.background = `${CAT_META[c].color}28`; btn.style.borderColor = `${CAT_META[c].color}88`; btn.style.color = 'var(--fg)'; });
  renderDiary();
};
document.querySelectorAll('#brief-presets button').forEach(b => b.onclick = () => { state.briefFrom = b.dataset.from; document.getElementById('brief-from-date').value = state.briefFrom; document.querySelectorAll('#brief-presets button').forEach(x => x.classList.toggle('active', x===b)); renderBriefing(); });
document.getElementById('brief-from-date').onchange = e => { state.briefFrom = e.target.value; document.querySelectorAll('#brief-presets button').forEach(x => x.classList.remove('active')); renderBriefing(); };
document.querySelectorAll('#docs-subtabs button').forEach(b => b.onclick = () => { state.docsTab = b.dataset.dtab; document.querySelectorAll('#docs-subtabs button').forEach(x => x.classList.toggle('active', x===b)); renderDocs(); });
document.getElementById('docs-search').oninput = e => { state.docsSearch = e.target.value; renderDocs(); };
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeDrawer();
  if (state.view === 'story' && !e.target.matches('input,textarea,select')) {
    if (e.key === 'ArrowRight' && state.chapterIdx < DATA.chapters.length-1) { state.chapterIdx++; renderStory(); }
    if (e.key === 'ArrowLeft' && state.chapterIdx > 0) { state.chapterIdx--; renderStory(); }
  }
});
syncKindButtons(); renderKPIs(); renderDiary();
</script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default="site/story/index.html",
        help="Output HTML path (default: site/story/index.html)",
    )
    parser.add_argument(
        "--repo",
        default="songbird-fw/songbird-fw",
        help="GitHub repository slug (default: songbird-fw/songbird-fw)",
    )
    parser.add_argument(
        "--site-repo",
        default="songbird-fw/songbird-site",
        help="Optional site repo slug for cross-repo PR timeline (empty to disable)",
    )
    parser.add_argument(
        "--lang",
        choices=("en", "it"),
        default="en",
        help="UI language (default: en)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip GitHub API calls and build from local git history and docs only",
    )
    args = parser.parse_args()

    bundle = build_bundle(
        repo_slug=args.repo,
        site_repo=args.site_repo or None,
        lang=args.lang,
        offline=args.offline,
    )
    mark_path = ROOT / "docs" / "assets" / "brand" / "songbird-mark.svg"
    mark_svg = mark_path.read_text(encoding="utf-8").strip() if mark_path.exists() else ""

    data_json = json.dumps(bundle, ensure_ascii=False, separators=(",", ":")).replace(
        "</script>", "<\\/script>"
    )
    i18n_json = json.dumps(I18N[args.lang], ensure_ascii=False, separators=(",", ":"))
    html = (
        HTML_TEMPLATE.replace("__LANG__", I18N[args.lang]["html_lang"])
        .replace("__TITLE__", I18N[args.lang]["title"])
        .replace("__SONGBIRD_MARK__", mark_svg)
        .replace("__DATA_JSON__", data_json)
        .replace("__I18N_JSON__", i18n_json)
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    print(
        f"wrote {out_path} ({out_path.stat().st_size / 1024:.1f} KB, "
        f"{len(bundle['events'])} events, {len(bundle['adrs'])} ADRs, "
        f"{len(bundle['reqs'])} requirements)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
