"""Shared styles and interval plots for offline timing reports."""
from html import escape
from math import log2

STYLE = """
body{max-width:1080px;margin:auto;padding:3vw;color:#15263a;background:#fff;
font:17px/1.46 Georgia,serif} h1,h2,h3{line-height:1.12;margin:.55em 0}
h1{font-size:2.35em} h2{font-size:1.55em;overflow-wrap:anywhere}
h3,small,nav,th,.tag{font:600 12px/1.6 system-ui;letter-spacing:.045em}
.tag,h3,a{color:#015f60} a{text-underline-offset:3px}
nav{display:flex;gap:.4em 1em;flex-wrap:wrap}p{max-width:85ch;margin:.6em 0}
article,section{margin:2em 0;border-top:1.5px solid #15263a;padding-top:.6em}
.scroll{overflow:auto}table{border-collapse:collapse;width:100%;font:13px/1.5 ui-monospace,monospace}
td,th{padding:7px 5px;text-align:right;border-bottom:1px solid #d8dfe6}
td:first-child,th:first-child{text-align:left}td{white-space:nowrap}
th{background:#eff4f5}td:last-child,th:last-child{text-align:left}
.muted{color:#57616d;background:#f5f5f5}svg{display:block;width:100%;min-width:140px}
code{font-size:.84em;overflow-wrap:anywhere}section p{max-width:none}
strong{color:#8c381f} .note{border-left:3px solid #b78542;padding-left:1em}
.scroll-hint{display:none}
@media screen and (max-width:760px){.scroll-hint{display:block;font-size:.9em}}
@media print{@page{size:A4 landscape;margin:12mm}body{padding:0;font-size:11pt}
nav,.back{display:none}table,th{font-size:9pt}article,section,tr{break-inside:avoid}
.scroll{overflow:visible}a{color:inherit;text-decoration:none}}
"""


def esc(value):
    return escape(str(value))


def plot(row, extent, muted):
    # Symmetric log scale puts reciprocal improvements equally far from 1.
    def x(value):
        return 120 + 112 * log2(value) / extent

    low, mid, high = (x(row[k]) for k in ("low", "paired_ratio", "high"))
    band = x(1.05) - 120
    color = "#737981" if muted else "#006965"
    return f"""<svg viewBox="0 0 240 22" aria-hidden="true">
    <rect x="{120-band:.3f}" width="{2*band:.3f}" height="22" fill="#e4dac4"/>
    <path d="M120 0V22" stroke="#625b52"/>
    <path d="M{low:.3f} 11H{high:.3f} M{low:.3f} 6v10 M{high:.3f} 6v10"
     stroke="{color}" stroke-width="1.7"/>
    <circle cx="{mid:.3f}" cy="11" r="3.4" fill="{color}"/></svg>"""
