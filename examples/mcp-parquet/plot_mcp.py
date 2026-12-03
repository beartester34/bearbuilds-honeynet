#!/usr/bin/env python3
"""Export a publication figure from the example's aggregate UTC daily table."""

from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

HERE = Path(__file__).resolve().parent


def make_chart(results_dir: Path) -> tuple[Path, Path]:
    summary = json.loads((results_dir / "summary.json").read_text())
    with (results_dir / "daily.csv").open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    totals = [int(r["total_records"]) for r in rows]
    rpc = [int(r["http_jsonrpc_records"]) for r in rows]
    other = [int(r["http_other_records"]) for r in rows]
    no_method = [int(r["no_http_method_records"]) for r in rows]
    if not rows or any(a + b + c != t for a, b, c, t in zip(rpc, other, no_method, totals)):
        raise ValueError("The daily categories do not reconcile to daily totals.")
    if sum(totals) != summary["record_count"] or sum(rpc) != summary["jsonrpc_request_records"]:
        raise ValueError("The daily table does not reconcile to the summary.")
    if summary["methods"]["initialize"] != summary["jsonrpc_message_count"]:
        raise ValueError("This figure labels RPC records as initialize; the methods changed.")

    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 11,
        "svg.hashsalt": "bearbuilds-mcp-parquet-v1", "svg.fonttype": "none",
        "axes.spines.top": False, "axes.spines.right": False,
    })
    ink, muted, blue, grey, amber = "#172033", "#576174", "#275be8", "#a6b2c4", "#da9740"
    fig = plt.figure(figsize=(12.8, 7.6), facecolor="#ffffff")
    ax = fig.add_axes([0.075, 0.22, 0.89, 0.45])
    fig.text(0.075, 0.945, "BEAR BUILDS HONEYNET  /  MCP RECORDS", color=muted, fontsize=10, weight="bold")
    fig.text(0.075, 0.875, "Initialization requests, no recorded tool calls", color=ink, fontsize=22, weight="bold")
    fig.text(0.075, 0.827, "One decoy · 1–28 November 2026 · all dates and counts in UTC", color=muted, fontsize=12)
    metrics = [
        (str(summary["record_count"]), "retained records", ink),
        (str(summary["methods"]["initialize"]), "initialize requests", blue),
        (str(summary["methods"]["tools/list"]), "tools/list", ink),
        (str(summary["methods"]["tools/call"]), "tools/call", ink),
    ]
    for x, (value, label, color) in zip([0.075, 0.32, 0.58, 0.79], metrics):
        fig.text(x, 0.748, value, fontsize=24, color=color, weight="bold")
        fig.text(x, 0.708, label, fontsize=10, color=muted)

    xs = list(range(len(rows)))
    ax.bar(xs, rpc, width=0.72, color=blue, label=f"Initialize records ({sum(rpc)})", zorder=3)
    ax.bar(xs, other, bottom=rpc, width=0.72, color=grey, label=f"Other records with a method ({sum(other)})", zorder=3)
    ax.bar(xs, no_method, bottom=[a+b for a,b in zip(rpc, other)], width=0.72, color=amber,
           label=f"No method recorded ({sum(no_method)})", zorder=3)
    tick_indexes = sorted(set([0, 4, 8, 12, 16, 20, 24, len(rows)-1]))
    ax.set_xticks(tick_indexes, [str(int(rows[i]["date"][-2:])) for i in tick_indexes])
    ax.set_xlabel("November 2026 (UTC)", color=muted, labelpad=10)
    ax.set_ylabel("Records per day", color=muted, labelpad=10)
    ax.set_ylim(0, max(totals) + 7)
    ax.set_xlim(-0.8, len(rows)-0.2)
    ax.yaxis.set_major_locator(MaxNLocator(integer=True, nbins=5))
    ax.grid(axis="y", color="#e7eaf0", zorder=0)
    ax.tick_params(axis="both", length=0, colors=muted, pad=7)
    ax.spines["left"].set_visible(False)
    ax.spines["bottom"].set_color("#d7dce5")
    peak = totals.index(max(totals))
    ax.text(peak, totals[peak]+0.8, str(totals[peak]), ha="center", fontsize=10, color=ink)
    fig.legend(*ax.get_legend_handles_labels(), loc="lower left", bbox_to_anchor=(0.063, 0.115),
               ncol=3, frameon=False, fontsize=9.5, handlelength=1.1, columnspacing=1.7)
    fig.text(0.075, 0.073,
             "Zero tool calls means none among parsed, retained JSON-RPC messages; one body is invalid JSON.",
             color=muted, fontsize=9)
    fig.text(0.075, 0.043,
             "Source: firstlightdog/bearbuilds-honeynet · mcp.parquet · revision bbde1f0 · CC BY 4.0",
             color=muted, fontsize=8.5)
    svg, png = results_dir / "mcp-activity.svg", results_dir / "mcp-activity.png"
    fig.savefig(svg, metadata={"Date": None, "Creator": "Bear Builds Honeynet reproducible MCP example"})
    fig.savefig(png, dpi=200, metadata={"Description": "MCP records by UTC date; derived from the pinned public dataset."})
    plt.close(fig)
    return svg, png


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=Path, default=HERE / "results")
    args = parser.parse_args()
    for path in make_chart(args.results_dir):
        print(path)
