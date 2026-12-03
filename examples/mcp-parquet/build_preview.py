#!/usr/bin/env python3
"""Recompute the pinned analysis, export its chart, and build an offline article."""

from __future__ import annotations

import argparse
import base64
import html
import re
import subprocess
import sys
from pathlib import Path

from markdown_it import MarkdownIt

from plot_mcp import make_chart

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ARTICLE = ROOT / "docs" / "articles" / "mcp-parquet.md"

CSS = """
:root{--ink:#192232;--muted:#687184;--blue:#275be8;--line:#e3e6ec;--paper:#fff;--page:#f5f6f8}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:var(--page);color:var(--ink);font:17px/1.8 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
a{color:#1749c6;text-underline-offset:3px;overflow-wrap:anywhere}a:hover{text-decoration-thickness:2px}
.top{max-width:1120px;margin:auto;padding:25px 32px;display:flex;justify-content:space-between;align-items:center;gap:12px;font-size:12px;font-weight:700;letter-spacing:.08em;text-transform:uppercase}
.top span{color:var(--muted)}.badge{padding:4px 11px;border:1px solid #cbd5e8;border-radius:20px;color:#31518b;white-space:nowrap}
main{max-width:1060px;margin:0 auto 50px;background:var(--paper);border:1px solid var(--line);border-radius:14px;overflow:hidden;box-shadow:0 10px 40px #1b294b06}
header{padding:60px 72px 38px;border-bottom:1px solid var(--line)}.eyebrow{margin:0 0 20px;color:var(--blue);font-size:12px;font-weight:750;letter-spacing:.1em;text-transform:uppercase}
h1{font-size:clamp(32px,4.4vw,50px);line-height:1.15;letter-spacing:-.035em;font-weight:760;margin:0 0 25px;max-width:900px}
.deck{font-size:21px;line-height:1.55;color:#4d5769;max-width:760px;margin:0 0 27px}.byline{font-size:13px;color:var(--muted);display:flex;flex-wrap:wrap;gap:9px 20px}.byline strong{color:var(--ink)}
.reading{max-width:850px;padding:35px 40px 54px;margin:auto}p{margin:0 0 22px}h2{font-size:27px;line-height:1.3;letter-spacing:-.02em;margin:46px 0 19px;scroll-margin-top:24px}h3{font-size:21px;margin:30px 0 16px}
blockquote{margin:0 0 28px;padding:14px 18px;border-left:3px solid #d59a43;background:#fff9ed;font-size:14px;color:#6a542d}blockquote p{margin:0}
pre{background:#f3f5f9;border:1px solid #e2e7ef;border-radius:9px;padding:20px 22px;overflow-x:auto;font-size:13px;line-height:1.7;margin:24px 0;color:#20304a;tab-size:4}
code{font-family:"SFMono-Regular",Consolas,"Liberation Mono",monospace;font-size:.87em;overflow-wrap:anywhere;background:#f0f3f8;padding:2px 4px;border-radius:4px}pre code{background:none;padding:0;overflow-wrap:normal;font-size:inherit}
table{border-collapse:collapse;width:100%;margin:25px 0 30px;font-size:15px;line-height:1.6}th{text-align:left;background:#f6f8fb;color:#45536a;font-size:12px;letter-spacing:.04em;text-transform:uppercase}th,td{padding:12px 14px;border-bottom:1px solid var(--line)}td:last-child{font-variant-numeric:tabular-nums;font-weight:650}img{display:block;max-width:100%;height:auto;margin:30px auto 12px}em{color:#566174}li{margin-bottom:8px}ol,ul{padding-left:25px}
.review{border-top:1px solid var(--line);background:#f8faff;padding:25px 42px;font-size:14px;color:#52617a}.review strong{color:#28456e}.foot{max-width:1060px;margin:-24px auto 35px;padding:0 25px;text-align:center;color:var(--muted);font-size:12px}
@media(max-width:680px){body{font-size:16px;line-height:1.75}.top{padding:18px 18px;font-size:10px}.top span{display:none}main{margin:0 10px 35px;border-radius:11px}header{padding:32px 24px 28px}.deck{font-size:18px}.reading{padding:28px 24px 38px}h2{font-size:24px;margin-top:36px}pre{margin-left:-8px;margin-right:-8px;padding:15px;font-size:12px}table{font-size:13px}th,td{padding:10px 8px}.review{padding:22px 24px}.byline{font-size:12px;gap:3px 14px}}
@media print{body{background:white}main{border:0;box-shadow:none;margin:0}.top,.review,.foot{display:none}header{padding-top:0}pre{white-space:pre-wrap}h2{break-after:avoid}table,figure,img{break-inside:avoid}a{color:inherit}}
"""


def render_article(article_path: Path, svg_path: Path, output: Path) -> None:
    source = article_path.read_text(encoding="utf-8")
    title_line, _, body = source.partition("\n")
    if not title_line.startswith("# "):
        raise ValueError("The article must start with one title.")
    title = title_line[2:].strip()
    # The page header supplies the author.
    body = re.sub(r"^\s*\*Sunny Raghvendra Singh · Bear Builds Honeynet\*\s*", "", body, count=1)
    rendered = MarkdownIt("commonmark", {"html": False}).enable("table").render(body)
    data_uri = "data:image/svg+xml;base64," + base64.b64encode(svg_path.read_bytes()).decode("ascii")
    rendered = rendered.replace('src="../../examples/mcp-parquet/results/mcp-activity.svg"', f'src="{data_uri}"')
    if "../../examples/" in rendered:
        raise ValueError("The preview still has an unresolved local asset.")
    document = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>{html.escape(title)} — local preview</title><style>{CSS}</style></head>
<body><div class="top"><div>Bear Builds <span>/ Field notes</span></div><div class="badge">Local preview</div></div>
<main><header><p class="eyebrow">Honeypot data · Reproducible analysis</p><h1>{html.escape(title)}</h1>
<p class="deck">A 22 KB Parquet file is enough to check the result. The important part is counting what the records actually contain.</p>
<div class="byline"><strong>Sunny Raghvendra Singh</strong><span>3 December 2026</span><span>6 minute read</span></div></header>
<article class="reading">{rendered}</article>
<aside class="review"><strong>Offline article preview.</strong> This page contains the complete article and an embedded chart. The source example verifies the pinned dataset and rebuilds the results.</aside></main>
<div class="foot">Bear Builds Honeynet · Data: CC BY 4.0 · Analysis code: MIT</div></body></html>"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(document, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, help="Existing checksum-matching Parquet file")
    parser.add_argument("--offline", action="store_true", help="Use a local file or verified cache only")
    args = parser.parse_args()
    command = [sys.executable, str(HERE / "analyze_mcp.py"), "--output-dir", str(HERE / "results")]
    if args.input is not None:
        command.extend(["--input", str(args.input.resolve())])
    if args.offline:
        command.append("--offline")
    subprocess.run(command, check=True)
    svg, png = make_chart(HERE / "results")
    preview = HERE / "preview" / "index.html"
    render_article(ARTICLE, svg, preview)
    print(f"Chart: {png}")
    print(f"Local preview: {preview}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
