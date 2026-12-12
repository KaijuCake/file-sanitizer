"""A self-contained, accessible HTML report that opens in any browser, offline.

The page has no scripts and no external resources (a Content-Security-Policy
forbids both), because file names and decoded hidden text come from untrusted
files. Every value is HTML-escaped. It follows the reader's light/dark, high
contrast and reduced-motion settings, uses real headings, landmarks and table
headers for screen readers, and sizes text in rem so browser zoom works.
"""

from __future__ import annotations

import datetime as _dt
from html import escape
from pathlib import Path

from . import __version__
from .explain import GROUP_LABELS, explain, safety_score, score_word, summarize, verdict
from .report import FileReport
from .ui import SEV_WORD, _key_detail, _status, type_name, visible_findings

CSS = """
:root{--bg:#fbfbfd;--fg:#16161d;--muted:#555566;--card:#ffffff;--line:#d9d9e3;--accent:#5b3cc4;
--good:#0b7a3e;--good-bg:#e3f6ea;--warn:#8a5a00;--warn-bg:#fff3d6;--bad:#b3261e;--bad-bg:#fde7e5;
--neutral:#3c3c4a;--neutral-bg:#ececf2;font-size:100%}
@media (prefers-color-scheme:dark){:root{--bg:#111118;--fg:#ededf3;--muted:#a9a9bd;--card:#1b1b25;--line:#34344a;
--accent:#b9a6ff;--good:#6fe3a0;--good-bg:#11301f;--warn:#ffd27a;--warn-bg:#332708;--bad:#ff8f87;--bad-bg:#3a1412;
--neutral:#d0d0e0;--neutral-bg:#2a2a38}}
@media (prefers-contrast:more){:root{--muted:var(--fg);--line:var(--fg)}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:1rem/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
a{color:var(--accent)}
.skip{position:absolute;left:-999px}.skip:focus{left:1rem;top:1rem;background:var(--card);padding:.5rem 1rem;z-index:9}
:focus-visible{outline:3px solid var(--accent);outline-offset:3px}
header,main,footer{max-width:62rem;margin:0 auto;padding:1.25rem}
header{padding-top:2.5rem}
h1{font-size:2rem;line-height:1.2;margin:.25rem 0}
h2{font-size:1.35rem;margin:0}
h3{font-size:1.05rem;margin:1.25rem 0 .5rem}
.lede{color:var(--muted);margin:.25rem 0 0}
.stats{display:flex;flex-wrap:wrap;gap:.75rem;margin:1.25rem 0 0;padding:0;list-style:none}
.stats li{background:var(--card);border:1px solid var(--line);border-radius:.75rem;padding:.75rem 1rem;min-width:9rem}
.stats strong{display:block;font-size:1.6rem}
.card{background:var(--card);border:1px solid var(--line);border-left:.4rem solid var(--neutral);border-radius:.75rem;
padding:1rem 1.25rem;margin:1rem 0}
.card.good{border-left-color:var(--good)}.card.warn{border-left-color:var(--warn)}.card.bad{border-left-color:var(--bad)}
.meta{color:var(--muted);margin:.25rem 0 .75rem;word-break:break-all}
.pill{display:inline-block;font-weight:700;border-radius:999px;padding:.1rem .7rem;margin-right:.5rem}
.pill.good{background:var(--good-bg);color:var(--good)}.pill.warn{background:var(--warn-bg);color:var(--warn)}
.pill.bad{background:var(--bad-bg);color:var(--bad)}.pill.neutral{background:var(--neutral-bg);color:var(--neutral)}
.meter{display:block;width:100%;max-width:18rem;height:.6rem;margin:.4rem 0}
table{width:100%;border-collapse:collapse;margin-top:.5rem}
caption{text-align:left;font-weight:700;padding:.25rem 0}
th,td{text-align:left;vertical-align:top;padding:.55rem .5rem;border-top:1px solid var(--line)}
th{font-size:.9rem;color:var(--muted)}
td.sev{font-weight:700;white-space:nowrap}
.sev-high{color:var(--bad)}.sev-medium{color:var(--warn)}.sev-low{color:var(--accent)}.sev-info{color:var(--muted)}
.why{display:block;color:var(--muted);font-size:.95rem}
.detail{display:block;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85rem;word-break:break-word}
.status-removed{color:var(--good);font-weight:700}.status-still{color:var(--bad);font-weight:700}
footer{color:var(--muted);font-size:.9rem;padding-bottom:3rem}
@media (forced-colors:active){.card{border-left-width:.4rem}.pill{border:1px solid}}
@media (prefers-reduced-motion:no-preference){.card{transition:transform .15s}.card:hover{transform:translateY(-1px)}}
@media print{.skip{display:none}.card{break-inside:avoid}}
"""


def _e(s: object) -> str:
    return escape(str(s), quote=True)


def _file_section(i: int, rep: FileReport, verbose: bool) -> str:
    v = verdict(rep)
    score = safety_score(rep)
    sid = f"file-{i}"
    out = [f'<section class="card {v.tone}" aria-labelledby="{sid}">',
           f'<h2 id="{sid}">{_e(Path(rep.path).name or rep.path)}</h2>',
           f'<p class="meta">{_e(type_name(rep.detected_type))} &middot; {_e(rep.path)}</p>',
           f'<p><span class="pill {v.tone}">{_e(v.label)}</span>{_e(v.advice)}</p>',
           f'<p>Safety score: <strong>{score} out of 100</strong> ({score_word(score)})'
           f'<meter class="meter" min="0" max="100" low="40" high="70" optimum="100" value="{score}" '
           f'aria-label="Safety score {score} out of 100"></meter></p>']
    if rep.output:
        out.append(f'<p>Clean copy: <code>{_e(rep.output)}</code></p>')
    if rep.error:
        out.append(f'<p>Note: {_e(rep.error)}</p>')
    shown = visible_findings(rep, verbose)
    if shown:
        out.append('<table><caption>What we found</caption><thead><tr><th scope="col">Level</th>'
                   '<th scope="col">Finding</th><th scope="col">Status</th></tr></thead><tbody>')
        for f in shown:
            ex = explain(f.category)
            st = _status(f, rep.action) or "found"
            cls = "status-removed" if st == "removed" else "status-still" if st == "still there" else ""
            d = _key_detail(f)
            out.append(
                f'<tr><td class="sev sev-{f.severity.name.lower()}">{SEV_WORD[f.severity]}</td>'
                f'<td><strong>{_e(f.message)}</strong>'
                f'<span class="why">{_e(ex.title)}: {_e(ex.why)} {_e(ex.fix)}</span>'
                + (f'<span class="detail">{_e(d)}</span>' if d else "")
                + f'</td><td class="{cls}">{_e(st)}</td></tr>')
        out.append("</tbody></table>")
    else:
        out.append("<p>Nothing found.</p>")
    out.append("</section>")
    return "\n".join(out)


def render(reports: list[FileReport], command: str = "scan", verbose: bool = False) -> str:
    s = summarize(reports)
    need = s["warn"] + s["bad"]
    when = _dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    title = "File Sanitizer report"
    lede = (f"Cleaned {s['files']} files and removed {s['removed']} items." if command == "clean"
            else f"Checked {s['files']} files.")
    groups_seen = sorted({explain(f.category).group for r in reports for f in r.findings})
    legend = "".join(f"<li><strong>{_e(GROUP_LABELS[g])}</strong></li>" for g in groups_seen if g in GROUP_LABELS)
    body = "\n".join(_file_section(i, r, verbose) for i, r in enumerate(reports, 1))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'">
<meta name="referrer" content="no-referrer">
<meta name="color-scheme" content="light dark">
<title>{title}</title>
<style>{CSS}</style>
</head>
<body>
<a class="skip" href="#results">Skip to results</a>
<header>
<p class="lede">File Sanitizer {__version__} &middot; {when}</p>
<h1>{title}</h1>
<p class="lede">{_e(lede)} Your original files were not changed.</p>
<ul class="stats" aria-label="Summary">
<li><strong>{s['files']}</strong> files</li>
<li><strong>{s['good']}</strong> look good</li>
<li><strong>{need}</strong> need attention</li>
<li><strong>{s['bad']}</strong> may be dangerous</li>
<li><strong>{s['removed']}</strong> items removed</li>
</ul>
</header>
<main id="results" tabindex="-1">
{body}
</main>
<footer>
<p>Kinds of findings in this report:</p><ul>{legend}</ul>
<p>Watermarks and Content Credentials are detected and reported, not removed. This page has no scripts and loads
nothing from the internet.</p>
</footer>
</body>
</html>
"""


def write(path: str | Path, reports: list[FileReport], command: str = "scan", verbose: bool = False) -> Path:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(render(reports, command, verbose), encoding="utf-8")
    return p
