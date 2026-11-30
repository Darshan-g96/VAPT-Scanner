"""Parser for Nmap XML output into structured, evidence-backed records.

The parser never invents results. It reads hosts, ports, services, OS guesses
and NSE script output exactly as Nmap reported them.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class ScriptResult:
    id: str
    output: str
    elements: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str
    service: str = ""
    version: str = ""
    product: str = ""
    scripts: List[ScriptResult] = field(default_factory=list)


@dataclass
class OSGuess:
    name: str
    accuracy: int = 0
    vendor: str = ""
    osfamily: str = ""


@dataclass
class HostResult:
    address: str
    address_type: str
    hostnames: List[str] = field(default_factory=list)
    status: str = ""
    ports: List[PortResult] = field(default_factory=list)
    os_guesses: List[OSGuess] = field(default_factory=list)
    scripts: List[ScriptResult] = field(default_factory=list)


@dataclass
class ScanResult:
    nmap_version: str = ""
    command_line: str = ""
    started: str = ""
    finished: str = ""
    summary: str = ""
    hosts: List[HostResult] = field(default_factory=list)

    def all_scripts(self):
        for host in self.hosts:
            for script in host.scripts:
                yield host, None, script
            for port in host.ports:
                for script in port.scripts:
                    yield host, port, script


def _text(element: Optional[ET.Element], attr: str, default: str = "") -> str:
    if element is None:
        return default
    return str(element.get(attr, default) or default)


def parse_nmap_xml(xml_text: str) -> ScanResult:
    """Parse Nmap XML text. Raises ValueError on malformed input."""
    if not xml_text or not xml_text.strip():
        raise ValueError("Empty Nmap XML output")
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Nmap XML: {exc}") from exc

    result = ScanResult(
        nmap_version=_text(root, "version"),
        command_line=_text(root, "args"),
        started=_text(root, "start"),
        finished="",
    )

    for child in root:
        if child.tag == "taskbegin":
            pass
        elif child.tag == "taskend":
            result.finished = _text(child, "time", result.finished)
        elif child.tag == "runstats":
            finished = child.find("finished")
            if finished is not None:
                result.finished = _text(finished, "time", result.finished)
                result.summary = _text(finished, "summary", result.summary)
        elif child.tag == "host":
            result.hosts.append(_parse_host(child))
    return result


def _parse_host(element: ET.Element) -> HostResult:
    address, address_type = "", ""
    addr_el = element.find("address")
    if addr_el is not None:
        address = _text(addr_el, "addr")
        address_type = _text(addr_el, "addrtype")

    status_el = element.find("status")
    status = _text(status_el, "state")

    hostnames: List[str] = []
    hn_container = element.find("hostnames")
    if hn_container is not None:
        for hn in hn_container.findall("hostname"):
            name = _text(hn, "name")
            if name:
                hostnames.append(name)

    ports: List[PortResult] = []
    ports_el = element.find("ports")
    if ports_el is not None:
        for port_el in ports_el.findall("port"):
            ports.append(_parse_port(port_el))

    os_guesses: List[OSGuess] = []
    os_el = element.find("os")
    if os_el is not None:
        for match in os_el.findall("osmatch"):
            os_guesses.append(OSGuess(
                name=_text(match, "name"),
                accuracy=int(_text(match, "accuracy", "0") or 0),
                vendor=_text(match, "vendor"),
                osfamily=_text(match, "osfamily"),
            ))

    scripts = _parse_scripts(element)
    return HostResult(
        address=address, address_type=address_type, hostnames=hostnames,
        status=status, ports=ports, os_guesses=os_guesses, scripts=scripts,
    )


def _parse_port(element: ET.Element) -> PortResult:
    state_el = element.find("state")
    service_el = element.find("service")
    version = ""
    product = ""
    if service_el is not None:
        version = " ".join(filter(None, [
            _text(service_el, "product"), _text(service_el, "version"),
            _text(service_el, "extrainfo"),
        ]))
        product = _text(service_el, "product")

    return PortResult(
        port=int(_text(element, "portid", "0") or 0),
        protocol=_text(element, "protocol", "tcp"),
        state=_text(state_el, "state"),
        service=_text(service_el, "name"),
        version=version,
        product=product,
        scripts=_parse_scripts(element),
    )


def _parse_scripts(element: ET.Element) -> List[ScriptResult]:
    scripts = []
    for script_el in element.findall("script"):
        elements = []
        for child in script_el.findall("elem"):
            elements.append({"key": _text(child, "key"), "value": (child.text or "").strip()})
        scripts.append(ScriptResult(
            id=_text(script_el, "id"),
            output=(script_el.get("output") or "").strip(),
            elements=elements,
        ))
    return scripts


def parse_nmap_xml_file(path: Path) -> ScanResult:
    """Parse Nmap XML from a file."""
    return parse_nmap_xml(Path(path).read_text(encoding="utf-8", errors="replace"))


def scan_to_dict(scan: ScanResult) -> Dict[str, Any]:
    """Convert a ScanResult to a JSON-serializable dictionary."""
    return {
        "nmap_version": scan.nmap_version,
        "command_line": scan.command_line,
        "started": scan.started,
        "finished": scan.finished,
        "summary": scan.summary,
        "hosts": [
            {
                "address": h.address,
                "address_type": h.address_type,
                "hostnames": list(h.hostnames),
                "status": h.status,
                "ports": [
                    {
                        "port": p.port, "protocol": p.protocol, "state": p.state,
                        "service": p.service, "version": p.version, "product": p.product,
                        "scripts": [{"id": s.id, "output": s.output} for s in p.scripts],
                    }
                    for p in h.ports
                ],
                "os_guesses": [
                    {"name": o.name, "accuracy": o.accuracy, "vendor": o.vendor,
                     "osfamily": o.osfamily}
                    for o in h.os_guesses
                ],
                "scripts": [{"id": s.id, "output": s.output} for s in h.scripts],
            }
            for h in scan.hosts
        ],
    }
