"""Optional Playwright/Chromium browser automation.

All navigation is gated by ``browser_allowed`` and every request is intercepted
through a Playwright route before it leaves the browser. Out-of-scope traffic is
aborted and recorded as reconnaissance only. DOM XSS is confirmed solely when a
benign marker payload actually executes inside the browser context; reflection
in HTML is never treated as proof.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from scanner.browser.evidence import chromium_executable, version_provenance
from scanner.browser.models import BrowserEvent, DomProof
from scanner.browser.scope import browser_allowed, redact_url
from scanner.checks.authorization import _role_headers
from scanner.evidence.store import utc_now

PAYLOAD_TEMPLATE = '<svg onload="window.{name}=1">'

# Client-side source/sink indicators used only to classify DOM origin. A
# marker executing in the browser proves XSS, but not that the DOM was the
# origin: server reflection can produce the same execution.
XSS_SOURCE_PATTERN = re.compile(
    r"(?i)(location\.(?:search|hash|href)|document\.(?:URL|documentURI|referrer)|"
    r"window\.name|URLSearchParams|getElementsByTagName\(['\"]script)"
)
XSS_SINK_PATTERN = re.compile(
    r"(?i)(innerHTML|outerHTML|insertAdjacentHTML|document\.write|document\.writeln|"
    r"eval\s*\(|new\s+Function\s*\(|\.html\s*\(|setAttribute\s*\(\s*['\"](?:href|src))"
)

SOURCE_COLLECT_SCRIPT = """
async () => {
  const texts = [];
  for (const script of Array.from(document.scripts).slice(0, 10)) {
    try {
      if (script.textContent) {
        texts.push(script.textContent.slice(0, 20000));
      } else if (script.src) {
        const parsed = new URL(script.src, location.href);
        if (parsed.origin === location.origin) {
          const response = await fetch(parsed.href, {credentials: 'same-origin'});
          texts.push((await response.text()).slice(0, 20000));
        }
      }
    } catch (_) {}
    if (texts.join('').length > 100000) break;
  }
  return texts;
}
"""


SINK_HOOK_SCRIPT = """
(marker) => {
  window.__vapt_sink_hits = [];
  const record = (name, value) => {
    try {
      if (typeof value === "string" && value.indexOf(marker) !== -1) {
        window.__vapt_sink_hits.push(name);
      }
    } catch (_) {}
  };
  for (const proto of [Element.prototype, HTMLElement.prototype, Document.prototype]) {
    for (const prop of ["innerHTML", "outerHTML"]) {
      const descriptor = Object.getOwnPropertyDescriptor(proto, prop);
      if (!descriptor || !descriptor.set) continue;
      Object.defineProperty(proto, prop, {
        configurable: true,
        get: descriptor.get,
        set: function (value) { record(prop, String(value)); return descriptor.set.call(this, value); }
      });
    }
  }
  for (const name of ["write", "writeln"]) {
    const original = document[name];
    if (typeof original === "function") {
      document[name] = function (...args) {
        record("document." + name, args.join(""));
        return original.apply(document, args);
      };
    }
  }
  const originalEval = window.eval;
  if (typeof originalEval === "function") {
    window.eval = function (code) {
      record("eval", String(code));
      return originalEval.call(window, code);
    };
  }
  return true;
}
"""


def playwright_available() -> bool:
    """Return True when the optional Playwright async API can be imported."""
    try:
        import playwright.async_api  # noqa: F401
        return True
    except Exception:
        return False


def playwright_install_hint() -> str:
    return "pip install playwright && playwright install chromium"


def _async_playwright():
    try:
        from playwright.async_api import async_playwright
        return async_playwright
    except Exception:
        return None


def auth_headers(ctx: Any, role: Optional[dict] = None) -> Dict[str, str]:
    """Build browser headers, applying role credentials only when authorized.

    Engagement roles must never be applied implicitly: ``--browser-auth`` is
    the only switch that enables them. Parsing is delegated to the same helper
    used by the authorization checks so all role formats behave identically.
    """
    headers = dict(ctx.headers)
    config = getattr(ctx.config, "browser", None)
    if not getattr(config, "authenticated", False) or not role:
        return headers
    return _role_headers(ctx, role)


async def _marker_in_response(response: Any, payload: str, marker: str) -> bool:
    """Check the raw navigation response, not the post-script DOM."""
    if response is None:
        return False
    getter = getattr(response, "text", None)
    if not callable(getter):
        return False
    try:
        body = getter()
        if asyncio.iscoroutine(body):
            body = await body
        text = str(body or "")
    except Exception:
        return False
    return payload in text or marker in text


def inject_payload(url: str, payload: str) -> str:
    """Inject a payload into the first query parameter (or add one)."""
    parsed = urlparse(url)
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    if pairs:
        name = pairs[0][0]
        pairs[0] = (name, payload)
    else:
        pairs = [("vapt", payload)]
    return urlunparse(parsed._replace(query=urlencode(pairs)))


def _proof_url(url: str) -> Tuple[str, str, str]:
    """Return (test URL, marker name, marker value) for a benign XSS probe."""
    token = secrets.token_hex(6)
    name = f"__vapt_xss_{token}"
    value = f"vapt-{token}"
    payload = PAYLOAD_TEMPLATE.format(name=name)
    return inject_payload(url, payload), name, value


async def run_browser_session(ctx: Any, seeds: List[str], *, xss: bool = False,
                              role: Optional[dict] = None,
                              crawl: bool = True) -> Dict[str, Any]:
    """Crawl in-scope URLs with a real browser and capture redacted evidence."""
    result: Dict[str, Any] = {
        "available": False,
        "reason": "",
        "events": [],
        "visited": [],
        "proof": None,
        "versions": {},
        "third_party": [],
        "errors": [],
    }
    launcher = _async_playwright()
    if launcher is None:
        result["reason"] = playwright_install_hint()
        return result

    config = getattr(ctx.config, "browser", None)
    if config is None:
        result["reason"] = "browser configuration unavailable"
        return result
    max_urls = max(1, int(getattr(config, "max_urls", 50)))
    max_depth = max(0, int(getattr(config, "max_depth", 2)))
    timeout_ms = max(1000, int(getattr(config, "timeout", 30)) * 1000)
    wait_ms = max(0, int(getattr(config, "js_wait_ms", 500)))
    wait_until = getattr(config, "wait_until", "domcontentloaded") or "domcontentloaded"
    headless = bool(getattr(config, "headless", True))
    executable = chromium_executable(getattr(config, "executable", None))
    launch_kwargs: Dict[str, Any] = {"headless": headless}
    if executable:
        launch_kwargs["executable_path"] = executable

    events: List[BrowserEvent] = []
    third_party: List[str] = []
    errors: List[str] = []

    def allowed(url: str) -> bool:
        ok = browser_allowed(url, ctx)
        if not ok:
            host = urlparse(url).hostname or url
            if host and host not in third_party:
                third_party.append(redact_url(host))
        return ok

    def on_request(request: Any) -> None:
        events.append(BrowserEvent(
            kind="request", url=redact_url(request.url), method=str(request.method or "GET"),
            resource_type=str(getattr(request, "resource_type", "") or ""),
            timestamp=utc_now(), in_scope=allowed(request.url),
        ))

    def on_response(response: Any) -> None:
        events.append(BrowserEvent(
            kind="response", url=redact_url(response.url), status=int(response.status or 0),
            timestamp=utc_now(), in_scope=allowed(response.url),
        ))

    def on_websocket(ws: Any) -> None:
        events.append(BrowserEvent(
            kind="websocket", url=redact_url(ws.url), method="WS",
            timestamp=utc_now(), in_scope=allowed(ws.url),
        ))

    def on_console(message: Any) -> None:
        events.append(BrowserEvent(
            kind="console", url="", detail=redact_url(getattr(message, "text", "") or ""),
            timestamp=utc_now(),
        ))

    def on_pageerror(error: Any) -> None:
        events.append(BrowserEvent(
            kind="pageerror", url="", detail=redact_url(str(error)[:500]),
            timestamp=utc_now(),
        ))

    async def route_guard(route: Any) -> None:
        request = route.request
        if allowed(request.url):
            await route.continue_()
        else:
            await route.abort()

    visited: List[str] = []
    browser = None
    try:
        async with launcher() as playwright:
            browser = await playwright.chromium.launch(**launch_kwargs)
            context = await browser.new_context(
                extra_http_headers=auth_headers(ctx, role),
                ignore_https_errors=not bool(getattr(ctx.config, "verify_ssl", True)),
            )
            await context.route("**/*", route_guard)
            page = await context.new_page()
            page.on("request", on_request)
            page.on("response", on_response)
            page.on("websocket", on_websocket)
            page.on("console", on_console)
            page.on("pageerror", on_pageerror)

            queue: List[Tuple[str, int]] = [
                (url, 0) for url in seeds if allowed(url)
            ][:max_urls]
            seen = set()
            proof: Optional[DomProof] = None
            while queue and len(visited) < max_urls:
                url, depth = queue.pop(0)
                if url in seen:
                    continue
                seen.add(url)
                try:
                    await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
                    if wait_ms:
                        await page.wait_for_timeout(wait_ms)
                    visited.append(redact_url(url))
                except Exception as exc:
                    errors.append(f"navigation failed for {redact_url(url)}: {type(exc).__name__}")
                    continue

                if crawl and depth < max_depth:
                    try:
                        links = await page.eval_on_selector_all(
                            "a[href]", "els => els.map(e => e.href)"
                        )
                    except Exception:
                        links = []
                    for link in links or []:
                        link = str(link).split("#", 1)[0]
                        if link and link not in seen and allowed(link):
                            queue.append((link, depth + 1))
                    queue = queue[:max_urls * 2]

                if xss and proof is None and "?" in url:
                    probe, name, value = _proof_url(url)
                    payload = PAYLOAD_TEMPLATE.format(name=name)
                    if allowed(probe):
                        try:
                            await page.evaluate(SINK_HOOK_SCRIPT, name)
                            probe_response = await page.goto(
                                probe, wait_until=wait_until, timeout=timeout_ms
                            )
                            if wait_ms:
                                await page.wait_for_timeout(wait_ms)
                            executed = await page.evaluate(
                                "name => window[name] === 1", name
                            )
                            dom = str(await page.content())[:4000]
                            try:
                                sink_hits = await page.evaluate(
                                    "() => window.__vapt_sink_hits || []", None
                                )
                            except Exception:
                                sink_hits = []
                            try:
                                scripts = await page.evaluate(SOURCE_COLLECT_SCRIPT, None)
                            except Exception:
                                scripts = []
                            if not scripts:
                                try:
                                    scripts = await page.eval_on_selector_all(
                                        "script", "els => els.map(e => e.textContent || '')"
                                    )
                                except Exception:
                                    scripts = []
                            script_text = " ".join(str(item) for item in (scripts or []))
                            source_match = XSS_SOURCE_PATTERN.search(script_text)
                            sink_match = XSS_SINK_PATTERN.search(script_text)
                            hits = [str(item) for item in (sink_hits or [])]
                            # A marker in the post-script DOM is expected for a
                            # genuine DOM sink. Server reflection must be proven
                            # from the raw navigation response body instead.
                            server_reflected = await _marker_in_response(
                                probe_response, payload, name
                            )
                            source = source_match.group(0) if source_match else ""
                            sink = hits[0] if hits else (
                                sink_match.group(0) if sink_match else ""
                            )
                            source_to_sink = bool(
                                executed and source and sink and hits and not server_reflected
                            )
                            origin = "dom" if source_to_sink else (
                                "browser-reflected-or-unknown" if executed else "unconfirmed"
                            )
                            console = [
                                e.detail for e in events if e.kind == "console"
                            ][-20:]
                            proof = DomProof(
                                confirmed=bool(executed), url=redact_url(probe),
                                marker_name=name, marker_value=value,
                                payload=payload,
                                executed=bool(executed), dom_excerpt=redact_url(dom),
                                console=console,
                                browser_version=str(getattr(browser, "version", "") or ""),
                                origin=origin, source=source, sink=sink,
                                sink_hits=hits, source_to_sink=source_to_sink,
                                server_reflected=server_reflected,
                                scripts_examined=len(scripts or []),
                            )
                        except Exception as exc:
                            errors.append(f"XSS probe failed: {type(exc).__name__}")

            result["versions"] = version_provenance(
                str(getattr(browser, "version", "") or ""), ctx.config
            )
            await context.close()
            result["available"] = True
    except Exception as exc:
        errors.append(f"browser session error: {type(exc).__name__}: {exc}")
        result["reason"] = f"Chromium could not be launched: {type(exc).__name__}"
    finally:
        if browser is not None:
            try:
                await browser.close()
            except Exception:
                pass

    result["events"] = [event.to_dict() for event in events]
    result["visited"] = visited
    result["proof"] = proof.to_dict() if proof is not None else None
    result["third_party"] = third_party
    result["errors"] = errors
    return result
