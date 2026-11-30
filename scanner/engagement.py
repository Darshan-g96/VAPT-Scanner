"""Engagement intake: roles, credentials, workflows, exclusions and window."""

from dataclasses import dataclass, field
from datetime import date
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import yaml


@dataclass
class Engagement:
    """Parsed, validated engagement configuration (extends the scope file)."""

    raw: Dict[str, Any] = field(default_factory=dict)
    name: str = ""
    environment: str = ""
    testing_window: str = ""
    exclusions: List[str] = field(default_factory=list)
    roles: Dict[str, dict] = field(default_factory=dict)
    workflows: Dict[str, list] = field(default_factory=dict)
    admin_paths: List[str] = field(default_factory=list)
    upload_endpoints: List[str] = field(default_factory=list)
    wordlists: Dict[str, str] = field(default_factory=dict)
    source_dir: str = ""
    headless: bool = False
    source: str = ""

    @classmethod
    def load(cls, path: Optional[str]) -> Optional["Engagement"]:
        if not path:
            return None
        file_path = Path(path)
        document = yaml.safe_load(file_path.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError(f"Engagement file {path} must contain a YAML mapping")
        data = document.get("engagement", document)
        if not isinstance(data, dict):
            raise ValueError("Engagement file must contain an 'engagement' mapping")

        roles = data.get("roles") or {}
        if isinstance(roles, list):
            roles = {role.get("name", f"role{index}"): role for index, role in enumerate(roles)}
        if not isinstance(roles, dict):
            raise ValueError("engagement.roles must be a mapping or list")

        engagement = cls(
            raw=data,
            name=str(data.get("name") or file_path.stem),
            environment=str(data.get("environment") or ""),
            testing_window=str(data.get("testing_window") or ""),
            exclusions=[str(item) for item in (data.get("exclusions") or [])],
            roles={str(k): dict(v) for k, v in roles.items() if isinstance(v, dict)},
            workflows={
                str(k): list(v or []) for k, v in (data.get("workflows") or {}).items()
                if isinstance(v, (list, dict))
            },
            admin_paths=[str(p) for p in (data.get("admin_paths") or [])],
            upload_endpoints=[str(p) for p in (data.get("upload_endpoints") or [])],
            wordlists={str(k): str(v) for k, v in (data.get("wordlists") or {}).items()},
            source_dir=str(data.get("source_dir") or ""),
            headless=bool(data.get("headless", False)),
            source=str(file_path),
        )
        engagement.validate()
        return engagement

    def validate(self) -> None:
        for name, role in self.roles.items():
            has_login = isinstance(role.get("login"), dict) and role["login"].get("url")
            has_token = bool(role.get("session_header") or role.get("token"))
            if not has_login and not has_token:
                raise ValueError(
                    f"Role '{name}' needs either login.url or session_header/token"
                )

    @property
    def has_roles(self) -> bool:
        return bool(self.roles)

    @property
    def has_workflows(self) -> bool:
        return bool(self.workflows)

    def is_excluded(self, *tags: str) -> bool:
        excluded = {tag.lower() for tag in self.exclusions}
        safety_aliases = {
            "I": ("intrusive",),
            "D": ("dangerous", "intrusive", "execution"),
            "A": ("active",),
            "S": ("safe",),
            "P": ("passive",),
        }
        for tag in tags:
            value = tag.lower()
            if value in excluded:
                return True
            if value.upper() in safety_aliases:
                if any(alias in excluded for alias in safety_aliases[value.upper()]):
                    return True
        return False

    @property
    def network_scan_authorized(self) -> bool:
        """Explicit opt-in required before any Nmap scan may run."""
        return bool(self.raw.get("network_scan_authorization"))

    @property
    def dns_scan_authorized(self) -> bool:
        """Explicit opt-in required before DNS enumeration or domain testing."""
        return bool(self.raw.get("dns_scan_authorization"))

    @property
    def dkim_selectors(self) -> List[str]:
        """DKIM selectors supplied by the engagement (never guessed)."""
        raw = self.raw.get("dkim_selectors") or []
        if isinstance(raw, str):
            raw = [raw]
        return [str(item).strip() for item in raw if str(item).strip()]

    @property
    def browser_scan_authorized(self) -> bool:
        """Explicit opt-in required before browser automation may run."""
        return bool(self.raw.get("browser_scan_authorization"))

    @property
    def browser_js_execution_authorized(self) -> bool:
        """Separate opt-in for executing JavaScript payloads in the browser."""
        return bool(self.raw.get("browser_js_execution_authorization"))

    @property
    def api_scan_authorized(self) -> bool:
        """Explicit opt-in required for advanced API testing."""
        return bool(self.raw.get("api_scan_authorization"))

    @property
    def api_scope_configured(self) -> bool:
        """True when an engagement supplies an explicit destination allowlist."""
        scope = self.raw.get("scope") if isinstance(self.raw.get("scope"), dict) else {}
        return bool(scope.get("in_scope") or self.raw.get("in_scope"))

    @property
    def api_testing_window_active(self) -> bool:
        """Multi-user/business-logic checks require an active declared window."""
        return bool(self.testing_window) and self.within_window() is True

    @property
    def infrastructure_scan_authorized(self) -> bool:
        """Explicit opt-in required for infrastructure/cloud assessment."""
        return bool(self.raw.get("infrastructure_scan_authorization"))

    @property
    def cloud_scan_authorized(self) -> bool:
        """Explicit opt-in required before reviewing cloud posture snapshots."""
        return bool(self.raw.get("cloud_scan_authorization"))

    @property
    def infrastructure_scope_configured(self) -> bool:
        """True when the engagement declares an explicit destination allowlist."""
        return self.api_scope_configured

    @property
    def infrastructure_ready(self) -> bool:
        """Active window plus explicit scope are required for active checks."""
        return bool(
            self.infrastructure_scan_authorized
            and self.within_window() is True
            and self.infrastructure_scope_configured
        )

    @property
    def browser_role(self) -> Optional[dict]:
        """Named role used for authenticated browser crawling, if configured."""
        config = self.raw.get("browser") or {}
        if not isinstance(config, dict):
            return None
        name = config.get("role")
        if not name:
            return None
        role = self.roles.get(str(name))
        return dict(role) if isinstance(role, dict) else None

    @staticmethod
    def _url_matches(url: str, pattern: str) -> bool:
        pattern = str(pattern).strip()
        if not pattern:
            return False
        if fnmatch(url, pattern) or fnmatch(url.rstrip("/"), pattern.rstrip("/")):
            return True
        parsed = urlparse(pattern if "://" in pattern else "https://" + pattern)
        if parsed.netloc and not parsed.path.strip("/"):
            return fnmatch(urlparse(url).netloc, parsed.netloc)
        return False

    def url_allowed(self, url: str) -> bool:
        """Apply engagement-level in_scope/out_of_scope and URL exclusions."""
        scope = self.raw.get("scope") if isinstance(self.raw.get("scope"), dict) else {}
        in_scope = scope.get("in_scope") or self.raw.get("in_scope") or []
        out_of_scope = scope.get("out_of_scope") or self.raw.get("out_of_scope") or []
        if in_scope and not any(self._url_matches(url, item) for item in in_scope):
            return False
        if any(self._url_matches(url, item) for item in out_of_scope):
            return False
        for item in self.exclusions:
            text = str(item)
            # Tag-style exclusions (dos, intrusive, ...) are handled by
            # is_excluded(); only URL-like globs constrain destinations here.
            if any(char in text for char in ("://", "/", "*")) and self._url_matches(url, text):
                return False
        return True

    def within_window(self) -> Optional[bool]:
        """True/False when a window is declared, otherwise None."""
        if not self.testing_window:
            return None
        parts = [part.strip() for part in self.testing_window.split("..")]
        try:
            today = date.today()
            if len(parts) == 2:
                return date.fromisoformat(parts[0]) <= today <= date.fromisoformat(parts[1])
            return date.fromisoformat(parts[0]) == today
        except ValueError:
            return False

    def role(self, name: Optional[str] = None) -> Optional[dict]:
        if name and name in self.roles:
            return self.roles[name]
        return next(iter(self.roles.values()), None) if self.roles else None

    def usernames(self) -> List[str]:
        """Small built-in set plus any configured username wordlist."""
        names = ["admin", "administrator", "root", "test", "user", "guest"]
        path = self.wordlists.get("usernames")
        if path and Path(path).is_file():
            names.extend(
                line.strip() for line in Path(path).read_text(encoding="utf-8", errors="ignore")
                if line.strip() and not line.startswith("#")
            )
        return list(dict.fromkeys(names))

    def paths(self, key: str, defaults: List[str]) -> List[str]:
        configured = getattr(self, key, None) or []
        return list(dict.fromkeys(configured + defaults))

    def summary(self) -> Dict[str, Any]:
        return {
            "source": self.source,
            "name": self.name,
            "environment": self.environment,
            "testing_window": self.testing_window,
            "within_window": self.within_window(),
            "exclusions": self.exclusions,
            "roles": sorted(self.roles),
            "workflows": sorted(self.workflows),
            "admin_paths": self.admin_paths,
            "upload_endpoints": self.upload_endpoints,
            "source_dir": self.source_dir,
            "headless": self.headless,
        }
