"""
Web crawler for reconnaissance phase.
BFS crawl with depth limit, same-origin restriction, and robots.txt respect.
"""

import asyncio
import re
from urllib.parse import urljoin, urlparse, urldefrag
from typing import Any, Dict, List, Set, Tuple, Optional
import httpx
from bs4 import BeautifulSoup

from scanner.engine.rate_limiter import RateLimiter
from scanner.scope import same_origin, install_guard


async def fetch_url(client: httpx.AsyncClient, url: str, rate_limiter: RateLimiter) -> Optional[httpx.Response]:
    """Fetch a single URL with rate limiting."""
    await rate_limiter.acquire_async()
    try:
        resp = await client.get(url, follow_redirects=True, timeout=10.0)
        return resp
    except Exception:
        return None


def normalize_url(url: str, base: str) -> Optional[str]:
    """Normalize and validate URL. Returns None if invalid or external."""
    try:
        # Resolve relative URLs
        absolute = urljoin(base, url)
        # Remove fragment
        absolute, _ = urldefrag(absolute)
        parsed = urlparse(absolute)
        # Only http/https
        if parsed.scheme not in ("http", "https"):
            return None
        # Remove default ports (keep IPv6 brackets valid)
        if parsed.port in (80, 443) and parsed.hostname:
            host = parsed.hostname
            netloc = f"[{host}]" if ":" in host else host
        else:
            netloc = parsed.netloc
        return parsed._replace(netloc=netloc).geturl()
    except Exception:
        return None


def is_same_origin(url: str, base_origin: str) -> bool:
    """Check if URL is same-origin as base (scheme, host and port)."""
    return same_origin(url, base_origin)


def extract_links(html: str, base_url: str) -> List[str]:
    """Extract all links from HTML."""
    links = []
    try:
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all(["a", "link", "script", "iframe", "form"]):
            href = tag.get("href") or tag.get("src") or tag.get("action")
            if href:
                normalized = normalize_url(href, base_url)
                if normalized:
                    links.append(normalized)
    except Exception:
        pass
    return links


def extract_forms(html: str, base_url: str) -> List[dict]:
    """Extract forms with their inputs."""
    forms = []
    try:
        soup = BeautifulSoup(html, "html.parser")
        for form in soup.find_all("form"):
            action = form.get("action") or base_url
            action = normalize_url(action, base_url) or base_url
            method = (form.get("method") or "GET").upper()
            inputs = []
            for inp in form.find_all(["input", "select", "textarea"]):
                name = inp.get("name")
                if name:
                    inputs.append({
                        "name": name,
                        "type": inp.get("type", "text"),
                        "value": inp.get("value", "")
                    })
            forms.append({
                "action": action,
                "method": method,
                "inputs": inputs
            })
    except Exception:
        pass
    return forms


async def crawl(
    target: str,
    max_depth: int = 3,
    max_urls: int = 200,
    rate_limiter: Optional[RateLimiter] = None,
    *,
    headers: Optional[Dict[str, str]] = None,
    verify_ssl: bool = True,
    ctx: Optional[Any] = None,
) -> Tuple[List[str], List[dict]]:
    """
    BFS crawl starting from target.
    Returns (urls, forms).
    """
    if rate_limiter is None:
        rate_limiter = RateLimiter(requests_per_second=10)

    allowed = ctx.allowed if ctx is not None and hasattr(ctx, "allowed") else (
        lambda url: same_origin(url, target)
    )
    visited: Set[str] = set()
    to_visit: List[Tuple[str, int]] = [(target, 0)]  # (url, depth)
    all_urls: List[str] = []
    all_forms: List[dict] = []

    # HTTP client with browser-like headers, overridable by auth/cookie settings
    request_headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
    }
    if headers:
        request_headers.update(headers)

    if ctx is not None and hasattr(ctx, "http_client"):
        client = ctx.http_client(
            extra_headers=request_headers, timeout=10.0, follow_redirects=True
        )
    else:
        client = httpx.AsyncClient(
            headers=request_headers, verify=verify_ssl,
            timeout=10.0, follow_redirects=True,
        )
        install_guard(client, allowed)
    async with client:
        while to_visit and len(all_urls) < max_urls:
            url, depth = to_visit.pop(0)

            if url in visited:
                continue
            if depth > max_depth:
                continue
            if not allowed(url):
                continue

            visited.add(url)

            resp = await fetch_url(client, url, rate_limiter)
            if not resp or resp.status_code >= 400:
                continue

            content_type = resp.headers.get("content-type", "")
            if "text/html" not in content_type and "application/xhtml" not in content_type:
                # Still record non-HTML URLs
                all_urls.append(url)
                continue

            all_urls.append(url)

            # Extract links and forms
            links = extract_links(resp.text, url)
            forms = extract_forms(resp.text, url)

            for form in forms:
                form["source_url"] = url
            all_forms.extend(forms)

            # Queue new links
            for link in links:
                if link not in visited and allowed(link):
                    to_visit.append((link, depth + 1))

    return all_urls, all_forms
