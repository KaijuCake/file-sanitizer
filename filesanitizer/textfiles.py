"""Scan and sanitize plain text, Markdown, HTML and SVG."""

from __future__ import annotations

import re
from dataclasses import dataclass

from lxml import etree
from lxml import html as lhtml

from .injection import find_injection, strip_injection_lines
from .report import FileReport, Severity
from .unicode_clean import UnicodeResult, clean_unicode


@dataclass
class TextOptions:
    fix_homoglyphs: bool = True
    strip_remote: bool = True
    strip_prompt_injection: bool = False


def decode_text(data: bytes) -> tuple[str, str]:
    for bom, enc in ((b"\xef\xbb\xbf", "utf-8-sig"), (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if data.startswith(bom):
            return data.decode(enc), enc
    try:
        return data.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return data.decode("latin-1"), "latin-1"


def report_unicode(res: UnicodeResult, rep: FileReport, where: str = "") -> None:
    loc = f" in {where}" if where else ""
    if res.tag_payloads:
        hidden = " | ".join(p for p in res.tag_payloads if p)[:500]
        sev = Severity.HIGH if find_injection(hidden) else Severity.MEDIUM
        rep.add(sev, "hidden-unicode-text", f"Hidden text written in invisible Unicode tag characters{loc}",
                decoded=hidden)
    if res.vs_payloads:
        hidden = " | ".join(res.vs_payloads)[:500]
        severity = Severity.HIGH if find_injection(hidden) else Severity.MEDIUM
        rep.add(severity, "hidden-unicode-text",
                f"Data smuggled in invisible variation selectors{loc}", decoded=hidden)
    if res.zero_width:
        detail: dict = {"counts": res.zero_width}
        if res.zero_width_bits:
            detail["decoded_pattern"] = res.zero_width_bits
        rep.add(Severity.LOW, "invisible-chars",
                f"{sum(res.zero_width.values())} zero-width/invisible characters{loc} (often used to fingerprint or "
                "track copies of text)", **detail)
        if res.zero_width_bits and find_injection(res.zero_width_bits):
            rep.add(Severity.HIGH, "hidden-unicode-text", f"Hidden instructions encoded in zero-width characters{loc}",
                    decoded=res.zero_width_bits[:500])
    if res.bidi:
        rep.add(Severity.MEDIUM, "bidi-controls",
                f"{res.bidi} bidirectional control characters{loc} (can make text display differently than it reads)")
    if res.odd_spaces:
        rep.add(Severity.LOW, "whitespace-fingerprint",
                f"Unusual space characters{loc} (normalised to plain spaces)", counts=res.odd_spaces)
    if res.homoglyph_words:
        rep.add(Severity.LOW, "homoglyphs", f"Words mixing look-alike letters from other alphabets{loc}",
                examples=res.homoglyph_words[:10])


UNICODE_CATEGORIES = ("hidden-unicode-text", "invisible-chars", "bidi-controls", "whitespace-fingerprint",
                      "homoglyphs")


# ---------------------------------------------------------------- plain text and Markdown

_MD_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
_MD_DANGEROUS_BLOCK = re.compile(r"<(script|iframe|object|embed|style|frame|frameset|applet|form|base|meta|link)\b"
                                 r"[^>]*>(?:.*?</\1\s*>)?", re.S | re.I)
_MD_HIDDEN_HTML = re.compile(
    r"<(span|div|p|font)\b[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|\shidden[\s>=])"
    r"[^>]*>(.*?)</\1\s*>", re.S | re.I)
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(\s*<?((?:https?:)?//[^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
_MD_REF_IMAGE = re.compile(r"!\[([^\]]*)\]\[([^\]]+)\]")
_MD_REF_DEF = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s*<?((?:https?:)?//\S+?)>?(?:\s|$)", re.M)
_MD_HTML_IMG = re.compile(r"<img\b[^>]*\bsrc\s*=\s*[\"']?((?:https?:)?//[^\"'\s>]+)[^>]*>", re.I)
_MD_JS_LINK = re.compile(r"\]\(\s*(?:javascript|vbscript|data:text/html)(?:[^()\s]|\([^()]*\))*\)", re.I)


def _report_injection(rep: FileReport, hits: list[str]) -> None:
    if hits:
        rep.add(Severity.MEDIUM, "prompt-injection", "Visible or accessible text that looks like instructions "
                "aimed at an AI model", excerpts=hits)


def process_text(data: bytes, kind: str, rep: FileReport, opts: TextOptions) -> bytes:
    text, enc = decode_text(data)
    if kind == "markdown":
        text = _markdown(text, rep, opts)
    res = clean_unicode(text, fix_homoglyphs=opts.fix_homoglyphs)
    report_unicode(res, rep)
    hits = find_injection(res.cleaned)
    _report_injection(rep, hits)
    cleaned = strip_injection_lines(res.cleaned) if hits and opts.strip_prompt_injection else res.cleaned
    out_enc = "utf-8" if enc in ("utf-8", "utf-8-sig", "latin-1") else enc
    return cleaned.encode(out_enc)


def _markdown(text: str, rep: FileReport, opts: TextOptions) -> str:
    comments = _MD_COMMENT.findall(text)
    if comments:
        inj = [c for c in comments if find_injection(c)]
        rep.add(Severity.MEDIUM if inj else Severity.LOW, "hidden-comment",
                f"{len(comments)} HTML comments (invisible when rendered)",
                excerpts=[" ".join(c.split())[:150] for c in (inj or comments)[:5]]).removed = True
        text = _MD_COMMENT.sub("", text)
    hidden = _MD_HIDDEN_HTML.findall(text)
    if hidden:
        inj = [h[1] for h in hidden if find_injection(h[1])]
        rep.add(Severity.MEDIUM, "hidden-text", f"{len(hidden)} hidden HTML elements with text",
                excerpts=[" ".join(h[1].split())[:150] for h in hidden[:5]],
                looks_like_injection=bool(inj)).removed = True
        text = _MD_HIDDEN_HTML.sub("", text)
    blocks = _MD_DANGEROUS_BLOCK.findall(text)
    if blocks:
        rep.add(Severity.HIGH if any(b.lower() == "script" for b in blocks) else Severity.MEDIUM, "active-content",
                "Embedded HTML that can run code or load other pages", tags=sorted(set(b.lower() for b in blocks))
                ).removed = True
        text = _MD_DANGEROUS_BLOCK.sub("", text)
    if _MD_JS_LINK.search(text):
        rep.add(Severity.HIGH, "script-link", "Links that run script (javascript:/data: URLs)").removed = True
        text = _MD_JS_LINK.sub("](#)", text)
    remote = _MD_IMAGE.findall(text) + _MD_HTML_IMG.findall(text)
    refs = {k.lower(): v for k, v in _MD_REF_DEF.findall(text)}
    ref_imgs = [m for m in _MD_REF_IMAGE.findall(text) if m[1].lower() in refs]
    if remote or ref_imgs:
        f = rep.add(Severity.LOW, "remote-resource",
                    f"{len(remote) + len(ref_imgs)} remote images (loading them tells the server who opened the file)",
                    urls=[u if isinstance(u, str) else u[1] for u in remote][:10])
        if opts.strip_remote:
            text = _MD_IMAGE.sub(lambda m: f"[{m.group(1) or 'image'}]({m.group(2)})", text)
            text = _MD_REF_IMAGE.sub(lambda m: f"[{m.group(1) or 'image'}][{m.group(2)}]"
                                     if m.group(2).lower() in refs else m.group(0), text)
            text = _MD_HTML_IMG.sub(lambda m: f"[image]({m.group(1)})", text)
            f.removed = True
    return text


# ---------------------------------------------------------------- HTML

DANGEROUS_TAGS = {"script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "portal",
                  "noscript", "template", "meta-refresh", "param"}
URL_ATTRS = {"href", "src", "action", "formaction", "background", "poster", "data", "cite", "longdesc",
             "lowsrc", "dynsrc", "manifest", "ping", "srcset", "codebase", "archive", "xlink:href",
             "{http://www.w3.org/1999/xlink}href"}
REMOTE_LOAD_TAGS = {"img", "image", "video", "audio", "source", "track", "input", "picture", "link", "use",
                    "feimage", "body", "table", "td", "th"}
_BAD_SCHEME = re.compile(r"^\s*(?:javascript|vbscript|livescript|mocha|data:(?!image/(?:png|gif|jpe?g|webp);))",
                         re.I)
_REMOTE = re.compile(r"^\s*(?:https?:)?//", re.I)
_CSS_REMOTE = re.compile(r"url\(\s*['\"]?\s*(?:https?:)?//[^)]*\)|@import\s+[^;]+;|expression\s*\([^)]*\)",
                         re.I)
_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)|font-size\s*:\s*0(?:px|pt|em)?"
    r"\s*(?:;|$)|(?:left|top|text-indent)\s*:\s*-\d{3,}px|(?:width|height)\s*:\s*0(?:px)?\s*;.*overflow\s*:\s*hidden",
    re.I)
_KEEP_META = {"charset", "viewport", "content-type", "color-scheme"}
_TEXT_ATTRS = {"alt", "title", "aria-label", "placeholder", "value", "content"}


def _tiny(el: etree._Element) -> bool:
    try:
        w = int(re.sub(r"\D", "", el.get("width", "") or "99") or 99)
        h = int(re.sub(r"\D", "", el.get("height", "") or "99") or 99)
    except ValueError:
        return False
    style = el.get("style", "")
    return (w <= 2 and h <= 2) or bool(_HIDDEN_STYLE.search(style))


def _drop(el: etree._Element, keep_tail: bool = True) -> None:
    parent = el.getparent()
    if parent is None:
        return
    if keep_tail and el.tail:
        prev = el.getprevious()
        if prev is not None:
            prev.tail = (prev.tail or "") + el.tail
        else:
            parent.text = (parent.text or "") + el.tail
    parent.remove(el)


def _sanitize_tree(root: etree._Element, rep: FileReport, opts: TextOptions, svg: bool = False) -> None:
    removed_tags: dict[str, int] = {}
    handlers = scripts_urls = remote = pixels = 0
    hidden_texts: list[str] = []
    comments: list[str] = []
    meta_removed: list[str] = []
    forms = 0
    uni_total = UnicodeResult(cleaned="")

    def local(tag: object) -> str:
        if not isinstance(tag, str):
            return ""
        return tag.rsplit("}", 1)[-1].lower()

    for el in list(root.iter()):
        if el.getparent() is None and el is not root:
            continue  # already removed with an ancestor
        if isinstance(el, etree._Comment):
            comments.append(el.text or "")
            _drop(el)
            continue
        if isinstance(el, etree._ProcessingInstruction) or not isinstance(el.tag, str):
            if el is not root:
                _drop(el)
            continue
        tag = local(el.tag)
        if tag in DANGEROUS_TAGS or (svg and tag in ("foreignobject", "script", "handler", "listener", "set",
                                                     "animate")):
            if svg and tag in ("set", "animate") and not any(a.lower() in ("href", "xlink:href") or "href" in a
                                                             for a in el.get("attributeName", "").split()):
                pass
            else:
                removed_tags[tag] = removed_tags.get(tag, 0) + 1
                _drop(el)
                continue
        if tag == "meta":
            key = (el.get("http-equiv") or el.get("name") or ("charset" if el.get("charset") else "")).lower()
            if key == "refresh":
                removed_tags["meta refresh"] = removed_tags.get("meta refresh", 0) + 1
                _drop(el)
                continue
            if key not in _KEEP_META:
                meta_removed.append(key or "unnamed")
                _drop(el)
                continue
        if svg and tag == "metadata":
            meta_removed.append("svg metadata")
            _drop(el)
            continue
        if tag == "form":
            forms += 1
            for a in ("action", "method", "target"):
                el.attrib.pop(a, None)
        if tag == "link" and _REMOTE.match(el.get("href", "")):
            remote += 1
            if opts.strip_remote:
                _drop(el)
                continue
        style = el.get("style", "")
        text_inside = " ".join("".join(el.itertext()).split())
        if style and _HIDDEN_STYLE.search(style) and text_inside or (el.get("hidden") is not None and text_inside):
            hidden_texts.append(text_inside[:200])
            _drop(el)
            continue
        if tag in REMOTE_LOAD_TAGS or svg:
            src_attrs = [a for a in el.attrib if local(a) in ("src", "srcset", "background", "poster", "href")
                         and (tag != "a")]
            for a in src_attrs:
                val = el.get(a, "")
                if _REMOTE.match(val) or (local(a) == "srcset" and "//" in val):
                    if tag in ("img", "image") and _tiny(el):
                        pixels += 1
                        _drop(el)
                        break
                    remote += 1
                    if opts.strip_remote:
                        if tag in ("img", "image"):
                            alt = el.get("alt")
                            if alt and el.getparent() is not None:
                                span = etree.Element("span")
                                span.text = f"[image: {alt}]"
                                span.tail = el.tail
                                el.addprevious(span)
                                el.tail = None
                            _drop(el, keep_tail=not alt)
                            break
                        del el.attrib[a]
            if el.getparent() is None and el is not root:
                continue
        for a in list(el.attrib):
            name = local(a)
            if name.startswith("on"):
                handlers += 1
                del el.attrib[a]
            elif name in URL_ATTRS or a in URL_ATTRS:
                if _BAD_SCHEME.match(el.get(a, "")):
                    scripts_urls += 1
                    del el.attrib[a]
            elif name == "style":
                val = el.get(a, "")
                if _CSS_REMOTE.search(val):
                    remote += 1
                    if opts.strip_remote:
                        el.set(a, _CSS_REMOTE.sub("", val))
            elif name in _TEXT_ATTRS:
                r = clean_unicode(el.get(a, ""), opts.fix_homoglyphs)
                if r.changed:
                    _merge(uni_total, r)
                    el.set(a, r.cleaned)
        if tag == "style" and el.text and _CSS_REMOTE.search(el.text):
            remote += 1
            if opts.strip_remote:
                el.text = _CSS_REMOTE.sub("", el.text)
        for attr in ("text", "tail"):
            val = getattr(el, attr)
            if val:
                r = clean_unicode(val, opts.fix_homoglyphs)
                if r.changed:
                    _merge(uni_total, r)
                    setattr(el, attr, r.cleaned)

    if removed_tags:
        sev = Severity.HIGH if removed_tags.keys() & {"script", "object", "embed", "applet", "handler",
                                                      "foreignobject", "meta refresh"} else Severity.MEDIUM
        rep.add(sev, "active-content", "Elements that can run code, load other pages or redirect",
                tags=removed_tags).removed = True
    if handlers:
        rep.add(Severity.HIGH, "event-handlers", f"{handlers} inline event handlers (onload, onclick, ...)"
                ).removed = True
    if scripts_urls:
        rep.add(Severity.HIGH, "script-link", f"{scripts_urls} javascript:/data: URLs").removed = True
    if pixels:
        rep.add(Severity.MEDIUM, "tracking-pixel", f"{pixels} tracking pixels (tiny or hidden remote images)"
                ).removed = True
    if remote:
        f = rep.add(Severity.LOW, "remote-resource",
                    f"{remote} remote resources (images, stylesheets, fonts loaded from other servers)")
        f.removed = opts.strip_remote
    if hidden_texts:
        inj = [t for t in hidden_texts if find_injection(t)]
        rep.add(Severity.HIGH if inj else Severity.MEDIUM, "hidden-text",
                f"{len(hidden_texts)} hidden elements containing text" + (" that looks like prompt injection"
                                                                         if inj else ""),
                excerpts=(inj or hidden_texts)[:5]).removed = True
    if comments:
        inj = [c for c in comments if find_injection(c)]
        rep.add(Severity.MEDIUM if inj else Severity.LOW, "hidden-comment",
                f"{len(comments)} comments (invisible when rendered)",
                excerpts=[" ".join(c.split())[:150] for c in (inj or comments)[:5]]).removed = True
    if meta_removed:
        rep.add(Severity.LOW, "metadata", "Metadata tags", names=sorted(set(meta_removed))).removed = True
    if forms:
        rep.add(Severity.MEDIUM, "form", f"{forms} forms (submission targets removed)").removed = True
    report_unicode(uni_total, rep)
    rep.mark_removed(*UNICODE_CATEGORIES)
    hits = find_injection(" ".join(root.itertext()))
    for el in root.iter():
        for attr, val in list(el.attrib.items()):
            if local(attr) in _TEXT_ATTRS:
                matches = find_injection(val, limit=1)
                if matches and len(hits) < 5:
                    hits.extend(matches)
                if matches and opts.strip_prompt_injection:
                    del el.attrib[attr]
        if hits and opts.strip_prompt_injection:
            for field in ("text", "tail"):
                value = getattr(el, field)
                if value:
                    setattr(el, field, strip_injection_lines(value))
    _report_injection(rep, hits)


def _merge(total: UnicodeResult, r: UnicodeResult) -> None:
    for k, v in r.zero_width.items():
        total.zero_width[k] = total.zero_width.get(k, 0) + v
    for k, v in r.odd_spaces.items():
        total.odd_spaces[k] = total.odd_spaces.get(k, 0) + v
    total.bidi += r.bidi
    total.tag_payloads += r.tag_payloads
    total.vs_payloads += r.vs_payloads
    total.homoglyph_words += r.homoglyph_words
    if r.zero_width_bits and not total.zero_width_bits:
        total.zero_width_bits = r.zero_width_bits


def process_html(data: bytes, rep: FileReport, opts: TextOptions) -> bytes:
    text, _ = decode_text(data)
    if not text.strip():
        return b""
    root = lhtml.document_fromstring(text) if re.search(r"<html|<body|<head", text[:4096], re.I) \
        else lhtml.fragment_fromstring(text, create_parent="div")
    _sanitize_tree(root, rep, opts)
    tree = root.getroottree()
    doctype = tree.docinfo.doctype or ("<!DOCTYPE html>" if root.tag == "html" else "")
    body = lhtml.tostring(root, encoding="unicode", method="html")
    return ((doctype + "\n" if doctype else "") + body).encode("utf-8")


def process_svg(data: bytes, rep: FileReport, opts: TextOptions) -> bytes:
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False,
                             remove_comments=False)
    if b"<!ENTITY" in data[:65536]:
        rep.add(Severity.HIGH, "xml-entities", "SVG declares XML entities (XXE / billion-laughs risk)").removed = True
    root = etree.fromstring(data, parser)
    _sanitize_tree(root, rep, opts, svg=True)
    return etree.tostring(root, xml_declaration=True, encoding="utf-8")
