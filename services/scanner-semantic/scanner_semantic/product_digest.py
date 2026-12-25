"""Compact product-context digest builders for Mode C (Product & Uniqueness Analyzer).

Summarizes README, directory structure, dependency manifests, and representative
UI/route excerpts under a tight character budget to stay comfortably within Groq TPM limits.
"""

from __future__ import annotations

import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path

_SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".next",
        "node_modules",
        "dist",
        "build",
        "out",
        ".venv",
        "venv",
        "__pycache__",
        ".turbo",
        "coverage",
    }
)

_BADGE_LINE_RE = re.compile(r"^\s*\[?!\[[^\]]*\]\([^)]+\)\]?(?:\([^)]+\))?\s*$")
_REPRESENTATIVE_FILE_RE = re.compile(
    r"(?:^|/)(?:page|layout|error|loading|global-error|main|app|dashboard|route)\.(?:tsx|jsx|ts|js|py)$",
    re.IGNORECASE,
)

DEFAULT_REPO_DIGEST_MAX_CHARS = 8_500
DEFAULT_URL_DIGEST_MAX_CHARS = 4_500


def _read_readme_summary(repo_root: Path, max_chars: int = 2_000) -> str:
    for name in ("README.md", "readme.md", "README.MD", "README.txt"):
        candidate = repo_root / name
        if candidate.is_file():
            try:
                raw = candidate.read_text(encoding="utf-8", errors="replace")
            except OSError:
                return ""
            cleaned_lines = [
                line.rstrip()
                for line in raw.splitlines()
                if not _BADGE_LINE_RE.match(line)
            ]
            text = "\n".join(cleaned_lines).strip()
            return text[:max_chars]
    return ""


def _build_directory_tree(repo_root: Path, *, max_depth: int = 3, max_entries: int = 80) -> str:
    entries: list[str] = []
    root_depth = len(repo_root.parts)

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        current = Path(dirpath)
        depth = len(current.parts) - root_depth
        if depth > max_depth:
            dirnames[:] = []
            continue

        rel_dir = current.relative_to(repo_root).as_posix()
        if rel_dir != ".":
            entries.append(f"{rel_dir}/")
        for filename in sorted(filenames):
            if len(entries) >= max_entries:
                break
            rel_file = filename if rel_dir == "." else f"{rel_dir}/{filename}"
            entries.append(rel_file)
        if len(entries) >= max_entries:
            entries.append("... [tree truncated]")
            break

    return "\n".join(entries)


def _summarize_manifests(repo_root: Path, max_chars: int = 1_500) -> str:
    parts: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            rel = path.relative_to(repo_root).as_posix()
            if filename == "package.json":
                try:
                    data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
                except (OSError, ValueError):
                    continue
                if not isinstance(data, dict):
                    continue
                deps = sorted((data.get("dependencies") or {}).keys())[:25]
                dev_deps = sorted((data.get("devDependencies") or {}).keys())[:15]
                scripts = sorted((data.get("scripts") or {}).keys())[:10]
                parts.append(
                    f"[{rel}] name={data.get('name', 'unnamed')} scripts={scripts} "
                    f"deps={deps} devDeps={dev_deps}"
                )
            elif filename == "requirements.txt":
                try:
                    lines = [
                        line.split("#", 1)[0].strip()
                        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
                    ]
                except OSError:
                    continue
                pkgs = [line for line in lines if line and not line.startswith("-")][:25]
                if pkgs:
                    parts.append(f"[{rel}] deps={pkgs}")
            elif filename == "pyproject.toml":
                try:
                    snippet = path.read_text(encoding="utf-8", errors="replace")[:500].strip()
                except OSError:
                    continue
                if snippet:
                    parts.append(f"[{rel}]\n{snippet}")

    joined = "\n".join(parts)
    return joined[:max_chars]


def _collect_representative_excerpts(
    repo_root: Path,
    *,
    max_files: int = 4,
    chars_per_file: int = 750,
) -> str:
    candidates: list[tuple[int, str, Path]] = []

    for dirpath, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.is_symlink():
                continue
            rel = path.relative_to(repo_root).as_posix()
            if not _REPRESENTATIVE_FILE_RE.search(rel):
                continue
            # Prioritize top-level app pages, layouts, error/loading states, and core API routes.
            lower = rel.lower()
            if lower.endswith(("page.tsx", "page.jsx", "layout.tsx")):
                priority = 1
            elif lower.endswith(("error.tsx", "loading.tsx")):
                priority = 2
            elif "/api/" in lower or lower.endswith(("route.ts", "main.py")):
                priority = 3
            else:
                priority = 4
            candidates.append((priority, rel, path))

    candidates.sort(key=lambda item: (item[0], item[1]))
    sections: list[str] = []

    for _, rel, path in candidates[:max_files]:
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        if not text:
            continue
        compact_lines = [line.rstrip() for line in text.splitlines() if line.strip() and len(line) <= 240]
        excerpt = "\n".join(compact_lines)[:chars_per_file]
        if excerpt:
            sections.append(f"--- {rel} ---\n{excerpt}")

    return "\n\n".join(sections)


def build_repo_product_digest(
    repo_root: Path,
    *,
    max_total_chars: int = DEFAULT_REPO_DIGEST_MAX_CHARS,
) -> str:
    """Build a compact repository digest covering docs, structure, manifests, and UI/route samples."""
    sections: list[str] = []

    readme = _read_readme_summary(repo_root)
    if readme:
        sections.append(f"=== README ===\n{readme}")

    tree = _build_directory_tree(repo_root)
    if tree:
        sections.append(f"=== DIRECTORY TREE ===\n{tree}")

    manifests = _summarize_manifests(repo_root)
    if manifests:
        sections.append(f"=== DEPENDENCY MANIFESTS ===\n{manifests}")

    excerpts = _collect_representative_excerpts(repo_root)
    if excerpts:
        sections.append(f"=== REPRESENTATIVE ROUTES & UI ===\n{excerpts}")

    combined = "\n\n".join(sections).strip()
    return combined[:max_total_chars]


class _HTMLProductParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._active_tag: str | None = None
        self.title: str = ""
        self.meta_description: str = ""
        self.headings: list[str] = []
        self.nav_links: list[str] = []
        self.landmarks: set[str] = set()
        self.form_count = 0
        self.button_count = 0
        self.aria_attr_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        if any(k.startswith("aria-") or k == "role" for k in attr_map):
            self.aria_attr_count += 1
        if t in {"header", "nav", "main", "footer", "aside", "section"}:
            self.landmarks.add(t)
        if t == "form":
            self.form_count += 1
        elif t == "button":
            self.button_count += 1
        elif t == "meta" and attr_map.get("name", "").lower() == "description":
            self.meta_description = attr_map.get("content", "").strip()
        elif t in {"title", "h1", "h2", "h3", "a"}:
            self._active_tag = t

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == self._active_tag:
            self._active_tag = None

    def handle_data(self, data: str) -> None:
        text = " ".join(data.split())
        if not text or not self._active_tag:
            return
        if self._active_tag == "title" and not self.title:
            self.title = text[:160]
        elif self._active_tag in {"h1", "h2", "h3"} and len(self.headings) < 12:
            self.headings.append(f"{self._active_tag}: {text[:120]}")
        elif self._active_tag == "a" and len(self.nav_links) < 15:
            self.nav_links.append(text[:60])


def build_live_url_product_digest(
    target_url: str,
    html: str,
    *,
    max_total_chars: int = DEFAULT_URL_DIGEST_MAX_CHARS,
) -> str:
    """Build a compact HTML/UX digest for Mode A live URL product & uniqueness evaluation."""
    if not html.strip():
        return ""
    parser = _HTMLProductParser()
    parser.feed(html[:150_000])

    has_nextjs = "_next/static" in html
    has_tailwind = "tailwind" in html.lower() or 'class="' in html
    signals: list[str] = [
        f"Target URL: {target_url}",
        f"Title: {parser.title or '(none)'}",
        f"Meta Description: {parser.meta_description or '(none)'}",
        f"Semantic Landmarks: {sorted(parser.landmarks)}",
        f"Interactive Elements: forms={parser.form_count}, buttons={parser.button_count}, aria_nodes={parser.aria_attr_count}",
        f"Framework Hints: nextjs={has_nextjs}, tailwind={has_tailwind}",
    ]
    if parser.headings:
        signals.append("Headings:\n- " + "\n- ".join(parser.headings))
    if parser.nav_links:
        signals.append("Navigation / Link Labels: " + ", ".join(dict.fromkeys(parser.nav_links)))

    return "\n".join(signals)[:max_total_chars]
