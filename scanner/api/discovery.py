"""API surface discovery from crawled observations and OpenAPI contracts.

Every artifact is written through the shared evidence store, which redacts
credential-bearing headers, keys and tokens before anything reaches disk.
"""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List, Tuple
from urllib.parse import urljoin, urlparse

import yaml

from scanner.api.owasp import api_refs_for_category
from scanner.evidence.redaction import redact_mapping, redact_text

API_PATH_RE = re.compile(
    r"(?i)(/api/|/v\d+(?:\.\d+)?/|/graphql(?:/|$)|/rest/|/openapi|/swagger)"
)
HTTP_METHODS = ("get", "post", "put", "patch", "delete", "options", "head")


def is_api_url(url: str, prefixes: List[str] | None = None) -> bool:
    """Conservatively recognize an API URL without executing a request."""
    text = str(url or "")
    if API_PATH_RE.search(urlparse(text).path or ""):
        return True
    return any(prefix and prefix.rstrip("/") in text for prefix in (prefixes or []))


def operations_from_observations(ctx: Any) -> List[Dict[str, Any]]:
    """Normalize crawl/browser observations into unique API operations."""
    prefixes = list(getattr(getattr(ctx.config, "api", None), "api_prefixes", []) or [])
    candidates: List[Dict[str, Any]] = []
    for source in (list(ctx.endpoints or []), list((ctx.recon or {}).get("browser_endpoints") or [])):
        for item in source:
            if not isinstance(item, dict):
                continue
            candidates.append(item)

    operations: List[Dict[str, Any]] = []
    seen = set()
    limit = int(getattr(getattr(ctx.config, "api", None), "max_operations", 25) or 25)
    for item in candidates:
        url = str(item.get("url") or "")
        if not url or not ctx.allowed(url) or not is_api_url(url, prefixes):
            continue
        method = str(item.get("method") or "GET").upper()
        key = (url.split("#", 1)[0], method)
        if key in seen:
            continue
        seen.add(key)
        params = item.get("parameters") or []
        operations.append({
            "url": url,
            "method": method,
            "path": urlparse(url).path,
            "source": str(item.get("source") or "crawl"),
            "parameters": [
                str(p.get("name") if isinstance(p, dict) else p)
                for p in params if p
            ],
            "operation_id": "",
            "body_properties": [],
            "kind": "graphql" if "graphql" in url.lower() else "rest",
        })
        if len(operations) >= limit:
            break
    return operations


async def load_spec_document(ctx: Any, source: str, *, timeout: int = 10) -> Tuple[Any, str]:
    """Load an OpenAPI/Swagger document from a local file or in-scope URL."""
    text = str(source or "").strip()
    if not text:
        raise ValueError("empty API specification source")

    if text.lower().startswith(("http://", "https://")):
        if not ctx.allowed(text):
            raise ValueError("API specification URL is outside the authorized scope")
        await ctx.rate_limiter.acquire_async()
        async with ctx.http_client(timeout=float(timeout)) as client:
            response = await client.get(text)
        if response.status_code >= 400:
            raise ValueError(f"API specification returned HTTP {response.status_code}")
        raw = response.text
        label = urlparse(text).path.rsplit("/", 1)[-1] or "openapi"
    else:
        path = Path(text)
        if not path.is_file():
            raise ValueError(f"API specification not found: {path.name}")
        raw = path.read_text(encoding="utf-8", errors="replace")
        label = path.name

    try:
        document = json.loads(raw)
    except (TypeError, ValueError):
        try:
            document = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid API specification: {type(exc).__name__}") from exc
    if not isinstance(document, dict):
        raise ValueError("API specification must contain a JSON/YAML mapping")

    artifact = write_api_artifact(
        ctx, "spec_" + label, {"source": text, "document": document},
        description="Redacted OpenAPI/Swagger contract",
    )
    return document, artifact


def _base_urls(document: Dict[str, Any], target: str) -> List[str]:
    urls: List[str] = []
    for server in (document.get("servers") or [])[:3]:
        value = server.get("url") if isinstance(server, dict) else server
        if not value:
            continue
        value = str(value)
        if value.startswith("/"):
            value = urljoin(target.rstrip("/") + "/", value.lstrip("/"))
        elif "://" not in value:
            value = urljoin(target.rstrip("/") + "/", value)
        if value not in urls:
            urls.append(value.rstrip("/"))
    if not urls:
        scheme = "https"
        schemes = document.get("schemes") or []
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0])
        host = str(document.get("host") or urlparse(target).netloc)
        base = str(document.get("basePath") or "").rstrip("/")
        urls.append(f"{scheme}://{host}{base}")
    return urls


def parse_openapi(document: Dict[str, Any], target: str,
                  *, max_operations: int = 25) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Extract a bounded operation list and non-secret contract metadata."""
    paths = document.get("paths")
    if not isinstance(paths, dict):
        raise ValueError("API specification has no 'paths' mapping")

    security_schemes = (
        (document.get("components") or {}).get("securitySchemes")
        or document.get("securityDefinitions") or {}
    )
    metadata: Dict[str, Any] = {
        "openapi": str(document.get("openapi") or ""),
        "swagger": str(document.get("swagger") or ""),
        "title": redact_text(str((document.get("info") or {}).get("title") or ""), limit=200),
        "version": redact_text(str((document.get("info") or {}).get("version") or ""), limit=100),
        "security_schemes": sorted(str(key) for key in security_schemes) if isinstance(security_schemes, dict) else [],
        "global_security": bool(document.get("security")),
        "base_urls": _base_urls(document, target),
        "path_count": len(paths),
    }

    operations: List[Dict[str, Any]] = []
    seen = set()
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method in HTTP_METHODS:
            operation = path_item.get(method)
            if not isinstance(operation, dict):
                continue
            base = metadata["base_urls"][0].rstrip("/")
            url = urljoin(base + "/", str(path).lstrip("/"))
            key = (url, method.upper())
            if key in seen:
                continue
            seen.add(key)
            parameters: List[str] = []
            for group in (path_item.get("parameters"), operation.get("parameters")):
                for item in group or []:
                    if isinstance(item, dict) and item.get("name"):
                        parameters.append(str(item["name"]))
            body_properties: List[str] = []
            request_body = operation.get("requestBody") or {}
            content = request_body.get("content") or {}
            schema = (content.get("application/json") or {}).get("schema") or {}
            if isinstance(schema.get("properties"), dict):
                body_properties = [str(k) for k in schema["properties"]]
            for item in operation.get("parameters") or []:
                if isinstance(item, dict) and str(item.get("in", "")).lower() == "body":
                    props = (((item.get("schema") or {}).get("properties")) or {})
                    if isinstance(props, dict):
                        body_properties.extend(str(k) for k in props)
            operations.append({
                "url": url,
                "method": method.upper(),
                "path": str(path),
                "source": "openapi",
                "parameters": list(dict.fromkeys(parameters)),
                "body_properties": list(dict.fromkeys(body_properties))[:30],
                "operation_id": redact_text(str(operation.get("operationId") or ""), limit=120),
                "operation_security": bool(operation.get("security")),
                "kind": "graphql" if "graphql" in str(path).lower() else "rest",
            })
            if len(operations) >= max_operations:
                metadata["truncated"] = True
                return operations, metadata
    metadata["truncated"] = False
    return operations, metadata


def parse_graphql_introspection(payload: Any, *, limit: int = 200) -> Dict[str, Any]:
    """Summarize a real introspection response without keeping hostile content."""
    schema = (((payload or {}).get("data") or {}).get("__schema")) if isinstance(payload, dict) else None
    if not isinstance(schema, dict):
        return {"schema_content_confirmed": False, "types": [], "fields": []}

    types = schema.get("types") or []
    if not isinstance(types, list):
        return {"schema_content_confirmed": False, "types": [], "fields": []}

    names: List[str] = []
    fields: List[Dict[str, Any]] = []
    for item in types[:limit]:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "")
        if name and not name.startswith("__") and name not in names:
            names.append(name)
        for field in (item.get("fields") or [])[:limit]:
            if not isinstance(field, dict) or not field.get("name"):
                continue
            args = [
                str(arg.get("name")) for arg in (field.get("args") or [])
                if isinstance(arg, dict) and arg.get("name")
            ]
            fields.append({
                "type": name,
                "field": redact_text(str(field["name"]), limit=120),
                "args": [redact_text(arg, limit=80) for arg in args[:20]],
            })
            if len(fields) >= limit:
                break
        if len(fields) >= limit:
            break

    query_type = ((schema.get("queryType") or {}).get("name")) if isinstance(schema.get("queryType"), dict) else None
    mutation_type = ((schema.get("mutationType") or {}).get("name")) if isinstance(schema.get("mutationType"), dict) else None
    return {
        "schema_content_confirmed": bool(names and fields),
        "types": names[:limit],
        "fields": fields[:limit],
        "query_type": redact_text(str(query_type or ""), limit=120),
        "mutation_type": redact_text(str(mutation_type or ""), limit=120),
        "truncated": len(types) > limit,
    }


def write_api_artifact(ctx: Any, name: str, payload: Any,
                       *, description: str = "") -> str:
    """Write a real redacted API artifact and return its relative path."""
    if ctx.evidence is None:
        return ""
    ref = ctx.evidence.write_blob(
        "api", name, redact_mapping(payload),
        description=description or f"Redacted API evidence: {name}",
    )
    return ref.get("relative_path", "") if ref else ""


def artifact_ref(ctx: Any, relative: str, description: str) -> Dict[str, str]:
    """Build a finding-compatible API evidence reference."""
    path = (ctx.evidence.base / relative) if (ctx.evidence and relative) else None
    return {
        "path": str(path) if path else relative,
        "relative_path": relative,
        "file_name": relative.rsplit("/", 1)[-1] if relative else "api-evidence",
        "kind": "api",
        "description": redact_text(description, limit=200),
    }


def api_finding(category: str, **fields: Any) -> Dict[str, Any]:
    """Build an API finding carrying explicit OWASP API Top 10 2023 refs."""
    refs = api_refs_for_category(category)
    finding = dict(fields)
    finding["category"] = category
    finding["owasp_api"] = [ref["name"] for ref in refs]
    finding["owasp_api_refs"] = refs
    finding.setdefault("evidence_refs", [])
    return finding


async def bounded_request(ctx: Any, method: str, url: str, *, headers=None,
                          json_body=None, params=None, timeout=None):
    """Send one scope-checked, rate-limited API request through the shared client."""
    if not ctx.allowed(url):
        return None
    cfg = getattr(ctx.config, "api", None)
    seconds = float(timeout or getattr(cfg, "timeout", 10) or 10)
    await ctx.rate_limiter.acquire_async()
    async with ctx.http_client(timeout=seconds) as client:
        try:
            return await client.request(
                method.upper(), url, headers=headers, json=json_body,
                params=params, timeout=seconds,
            )
        except Exception:
            return None
