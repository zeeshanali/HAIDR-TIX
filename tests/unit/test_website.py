"""Checks for the static website in website/ (no JavaScript, strict CSP, no broken links)."""

from __future__ import annotations

import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2] / "website"
PUBLIC = ROOT / "public"
PAGES = sorted(PUBLIC.rglob("*.html"))


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []
        self.ids: set[str] = set()
        self.scripts = 0
        self.inline_styles = 0
        self.event_handlers = 0
        self.title = ""
        self._in_title = False
        self.meta: dict[str, str] = {}
        self.canonical = ""
        self.imgs_without_alt = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: (v or "") for k, v in attrs}
        if "id" in a:
            self.ids.add(a["id"])
        if tag == "script":
            self.scripts += 1
        if "style" in a:
            self.inline_styles += 1
        if any(k.startswith("on") for k in a):
            self.event_handlers += 1
        if tag == "a" and "href" in a:
            self.links.append(a["href"])
        if tag in ("link", "img") and ("href" in a or "src" in a):
            self.links.append(a.get("href") or a.get("src", ""))
        if tag == "img" and not a.get("alt"):
            self.imgs_without_alt += 1
        if tag == "meta" and "name" in a:
            self.meta[a["name"]] = a.get("content", "")
        if tag == "link" and a.get("rel") == "canonical":
            self.canonical = a.get("href", "")
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


def _parse(path: Path) -> _Collector:
    c = _Collector()
    c.feed(path.read_text(encoding="utf-8"))
    return c


def _resolve(href: str) -> Path | None:
    path = href.split("#")[0].split("?")[0]
    if not path.startswith("/"):
        return None
    target = PUBLIC / path.lstrip("/")
    if path.endswith("/"):
        target = target / "index.html"
    return target


def test_build_is_up_to_date() -> None:
    res = subprocess.run([sys.executable, str(ROOT / "build.py"), "--check"], capture_output=True, text=True)
    assert res.returncode == 0, res.stdout + res.stderr


def test_pages_exist() -> None:
    assert len(PAGES) >= 9


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(PUBLIC)))
def test_page_is_csp_safe_and_complete(page: Path) -> None:
    c = _parse(page)
    assert c.scripts == 0, "the site must not contain JavaScript"
    assert c.inline_styles == 0, "inline style attributes violate style-src 'self'"
    assert c.event_handlers == 0
    assert c.imgs_without_alt == 0
    assert c.title.strip()
    assert len(c.meta.get("description", "")) > 40
    if page.name != "404.html":
        assert c.canonical.startswith("https://tix.haidr.net/")


@pytest.mark.parametrize("page", PAGES, ids=lambda p: str(p.relative_to(PUBLIC)))
def test_internal_links_resolve(page: Path) -> None:
    c = _parse(page)
    for href in c.links:
        if href.startswith(("http://", "https://", "mailto:")):
            assert href.startswith("https://"), f"insecure link {href}"
            continue
        if href.startswith("#"):
            assert href[1:] in c.ids, f"missing anchor {href} in {page}"
            continue
        target = _resolve(href)
        assert target is not None and target.exists(), f"broken link {href} in {page}"


def test_security_headers() -> None:
    headers = (PUBLIC / "_headers").read_text()
    for h in (
        "Content-Security-Policy: default-src 'none'",
        "X-Frame-Options: DENY",
        "X-Content-Type-Options: nosniff",
        "Strict-Transport-Security",
    ):
        assert h in headers


def test_no_secrets_or_account_ids_in_website_config() -> None:
    cfg = (ROOT / "wrangler.jsonc").read_text()
    assert "account_id" not in cfg
    assert not re.search(r"\b[0-9a-f]{32}\b", cfg), "looks like a Cloudflare account or namespace id"
