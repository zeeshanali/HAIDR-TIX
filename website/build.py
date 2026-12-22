#!/usr/bin/env python3
"""Build the HAIDR-TIX website (static, no JavaScript) into website/public/.

Standard library only. Each page in src/pages/*.html starts with a small header:

    title: Page title
    description: One-sentence description
    path: /url-path/
    ---
    <html body content>

Run:  python3 website/build.py          (writes website/public/)
      python3 website/build.py --check  (exit 1 if public/ is out of date)
"""

from __future__ import annotations

import hashlib
import html
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
OUT = ROOT / "public"
SITE = "https://tix.haidr.net"
REPO = "https://github.com/zeeshanali/HAIDR-TIX"
LASTMOD = date(2026, 12, 22).isoformat()

NAV = [
    ("/", "Overview"),
    ("/how-it-works/", "How it works"),
    ("/sentinel/", "Sentinel"),
    ("/integrations/", "Integrations"),
    ("/feeds/", "Feeds"),
    ("/governance/", "Governance"),
    ("/get-started/", "Get started"),
    ("/roadmap/", "Roadmap"),
]

CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; manifest-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; upgrade-insecure-requests"
)
HEADERS = f"""# Security headers for every response (Workers static assets / Pages _headers format).
# The site has no JavaScript and no third-party origins.
/*
  Content-Security-Policy: {CSP}
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()
  X-Frame-Options: DENY
  Cross-Origin-Opener-Policy: same-origin
  Cross-Origin-Resource-Policy: same-origin
  Strict-Transport-Security: max-age=31536000; includeSubDomains

/assets/*
  Cache-Control: public, max-age=31536000, immutable
"""


def parse_page(path: Path) -> tuple[dict[str, str], str]:
    text = path.read_text(encoding="utf-8")
    head, sep, body = text.partition("\n---\n")
    if not sep:
        raise SystemExit(f"{path}: missing '---' separator after the header")
    meta: dict[str, str] = {}
    for line in head.splitlines():
        if line.strip():
            key, _, value = line.partition(":")
            meta[key.strip()] = value.strip()
    for key in ("title", "description", "path"):
        if key not in meta:
            raise SystemExit(f"{path}: missing '{key}'")
    return meta, body.strip() + "\n"


def nav_html(current: str, mobile: bool = False) -> str:
    items = []
    for href, label in NAV:
        cur = ' aria-current="page"' if href == current else ""
        items.append(f'<li><a href="{href}"{cur}>{html.escape(label)}</a></li>')
    if mobile:
        items.append(f'<li><a href="{REPO}">GitHub repository</a></li>')
        items.append('<li><a href="https://haidr.net/">HAIDR ecosystem</a></li>')
    return "<ul>" + "".join(items) + "</ul>"


def layout(meta: dict[str, str], body: str, css_href: str) -> str:
    title = meta["title"]
    full_title = (
        "HAIDR-TIX — HAIDR Threat Intelligence Exchange" if meta["path"] == "/" else f"{title} — HAIDR-TIX"
    )
    desc = meta["description"]
    url = SITE + meta["path"]
    e = html.escape
    return f"""<!doctype html>
<html lang="en-GB">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(full_title)}</title>
<meta name="description" content="{e(desc)}">
<link rel="canonical" href="{e(url)}">
<meta property="og:site_name" content="HAIDR-TIX">
<meta property="og:type" content="website">
<meta property="og:title" content="{e(full_title)}">
<meta property="og:description" content="{e(desc)}">
<meta property="og:url" content="{e(url)}">
<meta property="og:image" content="{SITE}/og.png">
<meta property="og:image:width" content="1280">
<meta property="og:image:height" content="640">
<meta property="og:image:alt" content="HAIDR-TIX: threat intelligence for the age of agentic attackers">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:image" content="{SITE}/og.png">
<meta name="theme-color" content="#0b131d">
<meta name="color-scheme" content="dark">
<link rel="icon" href="/favicon-32.png" sizes="32x32" type="image/png">
<link rel="icon" href="/favicon-48.png" sizes="48x48" type="image/png">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<link rel="stylesheet" href="{css_href}">
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header class="site-header"><div class="wrap top">
<a class="brand" href="/"><img class="brand-logo" src="/brand/haidr-wordmark.png" width="646" height="135" alt="HAIDR"><span class="brand-product">TIX</span><span class="brand-sub">Threat Intelligence Exchange</span></a>
<nav class="nav-desktop" aria-label="Main">{nav_html(meta["path"])}</nav>
<a class="button small secondary" href="{REPO}">GitHub</a>
<details class="nav-mobile"><summary>Menu</summary><nav aria-label="Main (mobile)">{nav_html(meta["path"], mobile=True)}</nav></details>
</div></header>
<main id="main">
{body}</main>
<footer class="site-footer"><div class="wrap">
<div class="foot">
<div class="foot-brand"><img src="/brand/haidr-wordmark.png" width="646" height="135" alt="HAIDR"><p>HAIDR-TIX is an open-source component of the HAIDR ecosystem: defensive threat intelligence and detection-as-code for AI-assisted offensive frameworks.</p></div>
<div><h2 class="foot-heading">Product</h2><ul><li><a href="/how-it-works/">How it works</a></li><li><a href="/feeds/">Feeds &amp; collections</a></li><li><a href="/integrations/">Integrations</a></li><li><a href="/roadmap/">Roadmap</a></li></ul></div>
<div><h2 class="foot-heading">Use it</h2><ul><li><a href="/get-started/">Get started</a></li><li><a href="/sentinel/">Microsoft Sentinel</a></li><li><a href="{REPO}">Source code</a></li><li><a href="{REPO}/issues">Issues</a></li></ul></div>
<div><h2 class="foot-heading">Trust</h2><ul><li><a href="/governance/">Governance</a></li><li><a href="{REPO}/security/policy">Security policy</a></li><li><a href="{REPO}/blob/HEAD/LICENSE">Apache-2.0 licence</a></li><li><a href="https://haidr.net/">HAIDR ecosystem</a></li></ul></div>
</div>
<div class="legal"><span>© 2026 The HAIDR-TIX Authors. Code licensed under Apache-2.0. HAIDR names and logos are trademarks of their owner and are not covered by the code licence.</span><span>Pre-release software. Defensive use only.</span></div>
</div></footer>
</body>
</html>
"""


def build() -> dict[Path, bytes]:
    """Return {output path: bytes} for the whole site (no writes)."""
    files: dict[Path, bytes] = {}
    css = (SRC / "site.css").read_bytes()
    css_name = f"site.{hashlib.sha256(css).hexdigest()[:10]}.css"
    files[OUT / "assets" / css_name] = css
    css_href = f"/assets/{css_name}"
    urls: list[str] = []
    for page in sorted((SRC / "pages").glob("*.html")):
        meta, body = parse_page(page)
        out_path = (
            OUT / "404.html" if meta["path"] == "/404" else OUT / meta["path"].strip("/") / "index.html"
        )
        files[out_path] = layout(meta, body, css_href).encode()
        if meta["path"] != "/404":
            urls.append(meta["path"])
    sitemap = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for u in sorted(urls):
        sitemap.append(f"  <url><loc>{SITE}{u}</loc><lastmod>{LASTMOD}</lastmod></url>")
    sitemap.append("</urlset>\n")
    files[OUT / "sitemap.xml"] = "\n".join(sitemap).encode()
    files[OUT / "robots.txt"] = f"User-agent: *\nAllow: /\nSitemap: {SITE}/sitemap.xml\n".encode()
    files[OUT / "_headers"] = HEADERS.encode()
    return files


def main() -> int:
    check = "--check" in sys.argv[1:]
    files = build()
    stale = [p for p, data in files.items() if not p.exists() or p.read_bytes() != data]
    old_css = [p for p in (OUT / "assets").glob("site.*.css") if p not in files]
    if check:
        for p in stale + old_css:
            print(f"out of date: {p.relative_to(ROOT)}")
        return 1 if (stale or old_css) else 0
    for p in old_css:
        p.unlink()
    for p, data in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    print(f"built {len(files)} files into {OUT.relative_to(ROOT.parent)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
