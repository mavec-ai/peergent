#!/usr/bin/env python3
"""Check local Markdown links in tracked Markdown files (stdlib only).

Run from anywhere inside the repository: `python3 scripts/check_links.py`.
External URLs (http/https/mailto/...) and pure in-page anchors are ignored;
relative file/directory targets, root-relative targets, and percent-encoded
paths are verified against the working tree. Fenced code blocks and inline
code spans are skipped so examples do not produce false positives.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import unquote

INLINE_LINK_RE = re.compile(r"!?\[[^\]]*\]\(\s*(<[^>]*>|[^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\s*\)")
REF_DEF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
FENCE_RE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE_RE = re.compile(r"`+[^`]*`+")


def repo_root() -> Path:
    out = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        check=False,
        capture_output=True,
        text=True,
    )
    if out.returncode == 0 and out.stdout.strip():
        return Path(out.stdout.strip())
    return Path(__file__).resolve().parent.parent


def tracked_markdown(root: Path) -> list[Path]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "*.md"],
            cwd=root,
            check=True,
            capture_output=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"check_links: failed to list tracked Markdown: {error}", file=sys.stderr)
        return []
    return sorted(root / p for p in out.stdout.decode("utf-8").split("\0") if p)


def strip_code(text: str) -> str:
    lines: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if FENCE_RE.match(line):
            in_fence = not in_fence
            lines.append("")
            continue
        if in_fence:
            lines.append("")
            continue
        lines.append(INLINE_CODE_RE.sub("", line))
    return "\n".join(lines)


def local_target(raw: str) -> str | None:
    target = raw.strip()
    if target.startswith("<") and target.endswith(">"):
        target = target[1:-1].strip()
    if not target or target.startswith("#"):
        return None
    if SCHEME_RE.match(target):
        return None
    # Strip fragment and query; check the file/directory portion.
    target = target.split("#", 1)[0].split("?", 1)[0]
    target = unquote(target)
    if not target:
        return None
    return target


def check_file(path: Path, root: Path) -> list[str]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    text = strip_code(raw)
    targets: list[tuple[int, str]] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for match in INLINE_LINK_RE.finditer(line):
            targets.append((lineno, match.group(1)))
        ref = REF_DEF_RE.match(line)
        if ref:
            targets.append((lineno, ref.group(1)))
    problems: list[str] = []
    for lineno, raw_target in targets:
        target = local_target(raw_target)
        if target is None:
            continue
        resolved = (root / target.lstrip("/")).resolve() if target.startswith("/") else (path.parent / target).resolve()
        if not resolved.exists():
            try:
                shown = resolved.relative_to(root.resolve())
            except ValueError:
                shown = resolved
            problems.append(f"{path.relative_to(root)}:{lineno}: broken local link -> {raw_target} (resolved: {shown})")
    return problems


def main() -> int:
    root = repo_root()
    files = tracked_markdown(root)
    if not files:
        print("check_links: no tracked Markdown files found", file=sys.stderr)
        return 1
    all_problems: list[str] = []
    for file in files:
        all_problems.extend(check_file(file, root))
    if all_problems:
        print(f"check_links: {len(all_problems)} broken local link(s):", file=sys.stderr)
        for problem in all_problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print(f"check_links: OK ({len(files)} tracked Markdown files, 0 broken local links)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
