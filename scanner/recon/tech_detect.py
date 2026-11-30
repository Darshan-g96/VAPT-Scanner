"""
Technology fingerprinting from HTTP responses.
Detects frameworks, servers, CMS, JS libraries, etc.
"""

import re
from typing import Callable, Dict, List, Optional, Set
import httpx

from scanner.scope import install_guard_sync


# Technology signatures: (name, [patterns to match in headers/body/cookies])
TECH_SIGNATURES = [
    # Web Servers
    ("Apache", [r"Server:.*Apache"]),
    ("Nginx", [r"Server:.*nginx"]),
    ("IIS", [r"Server:.*Microsoft-IIS"]),
    ("Cloudflare", [r"Server:.*cloudflare", r"cf-ray:"]),
    ("Varnish", [r"Server:.*Varnish", r"X-Varnish:"]),

    # Languages/Frameworks
    ("PHP", [r"X-Powered-By:.*PHP", r"\.php", r"PHPSESSID"]),
    ("Node.js", [r"X-Powered-By:.*Express", r"x-powered-by:.*node"]),
    ("Express", [r"X-Powered-By:.*Express"]),
    ("Next.js", [r"__NEXT_DATA__", r"_next/static"]),
    ("Nuxt.js", [r"__NUXT__", r"_nuxt/"]),
    ("React", [r"react\.development\.js", r"react\.production\.min\.js", r"data-reactroot"]),
    ("Vue.js", [r"vue\.js", r"vue\.runtime", r"data-v-"]),
    ("Angular", [r"angular\.js", r"ng-version", r"angular\.min\.js"]),
    ("Svelte", [r"svelte\.js", r"__SVELTE__"]),
    ("Django", [r"csrftoken", r"sessionid", r"X-Frame-Options:.*DENY"]),
    ("Flask", [r"session=.*\.", r"flask"]),
    ("Laravel", [r"laravel_session", r"XSRF-TOKEN"]),
    ("Ruby on Rails", [r"_session_id", r"X-CSRF-Token", r"rails"]),
    ("Spring", [r"JSESSIONID", r"X-Application-Context"]),
    ("ASP.NET", [r"ASP\.NET", r"__VIEWSTATE", r"X-AspNet-Version"]),
    ("ASP.NET Core", [r"X-Powered-By:.*ASP\.NET"]),

    # CMS
    ("WordPress", [r"wp-content", r"wp-includes", r"wordpress", r"wp-json"]),
    ("Drupal", [r"Drupal", r"drupal\.js", r"X-Drupal-Cache"]),
    ("Joomla", [r"Joomla", r"joomla\.js", r"option=com_"]),
    ("Magento", [r"Mage\.Cookies", r"magento", r"form_key"]),
    ("Shopify", [r"Shopify", r"shopify\.js", r"X-Shopify-Stage"]),
    ("Ghost", [r"Ghost", r"ghost\.js", r"x-powered-by:.*Ghost"]),

    # JavaScript Libraries
    ("jQuery", [r"jquery\.js", r"jQuery v"]),
    ("Bootstrap", [r"bootstrap\.css", r"bootstrap\.js", r"bootstrap@"]),
    ("Lodash", [r"lodash\.js", r"_.VERSION"]),
    ("Moment.js", [r"moment\.js", r"moment@"]),
    ("Axios", [r"axios\.js", r"axios@"]),

    # Security/Analytics
    ("Google Analytics", [r"google-analytics\.com", r"gtag\(", r"ga\("]),
    ("Google Tag Manager", [r"googletagmanager\.com", r"GTM-"]),
    ("reCAPTCHA", [r"recaptcha", r"grecaptcha"]),
    ("Cloudflare Turnstile", [r"turnstile", r"cf-turnstile"]),
    ("hCaptcha", [r"hcaptcha"]),

    # Databases (exposed via errors/headers)
    ("MySQL", [r"mysql", r"MySQL server"]),
    ("PostgreSQL", [r"postgresql", r"PostgreSQL"]),
    ("MongoDB", [r"mongodb", r"MongoDB"]),
    ("Redis", [r"redis", r"Redis"]),
]


def detect_tech_from_response(resp: httpx.Response) -> Set[str]:
    """Extract technologies from a single HTTP response."""
    detected = set()
    text = f"{resp.headers}\n{resp.text[:50000]}"  # Limit body size

    for name, patterns in TECH_SIGNATURES:
        for pattern in patterns:
            if re.search(pattern, text, re.IGNORECASE):
                detected.add(name)
                break

    return detected


def detect_tech_from_url(
    url: str,
    headers: Optional[dict] = None,
    verify_ssl: bool = True,
    allowed: Optional[Callable[[str], bool]] = None,
) -> List[str]:
    """
    Quick technology detection by fetching the homepage.
    Returns sorted list of detected technologies.
    """
    if allowed is not None and not allowed(url):
        return []
    try:
        request_headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
        }
        if headers:
            request_headers.update(headers)
        with httpx.Client(
            headers=request_headers,
            timeout=10.0,
            follow_redirects=True,
            verify=verify_ssl,
        ) as client:
            if allowed is not None:
                install_guard_sync(client, allowed)
            resp = client.get(url)
        detected = detect_tech_from_response(resp)
        return sorted(detected)
    except Exception:
        return []


async def detect_tech_async(
    client: httpx.AsyncClient, urls: List[str],
    allowed: Optional[Callable[[str], bool]] = None,
) -> List[str]:
    """Async version for multiple URLs."""
    detected: Set[str] = set()
    for url in urls[:10]:  # Limit to first 10 URLs
        if allowed is not None and not allowed(url):
            continue
        try:
            resp = await client.get(url, timeout=5.0)
            detected.update(detect_tech_from_response(resp))
        except Exception:
            continue
    return sorted(detected)


# Convenience function for the scanner
def detect_tech(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    verify_ssl: bool = True,
    allowed: Optional[Callable[[str], bool]] = None,
) -> List[str]:
    """Main entry point - sync wrapper."""
    return detect_tech_from_url(url, headers, verify_ssl, allowed)