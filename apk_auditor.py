#!/usr/bin/env python3
"""
apk-security-auditor: Lightweight static security scanner for Android projects and APK archives.
Author: Essam Mansour (@Esammansour883)
License: MIT
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0

SEVERITY_ORDER = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    location: str
    detail: str
    remediation: str


def _android_attr(elem: ET.Element, name: str) -> str | None:
    return elem.attrib.get(f"{ANDROID_NS}{name}") or elem.attrib.get(f"android:{name}")


def scan_manifest_xml(xml_text: str, source_label: str = "AndroidManifest.xml") -> list[Finding]:
    """Statically audits a plaintext AndroidManifest.xml document."""
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)
    app = root.find("application")
    if app is None:
        return findings

    if _android_attr(app, "debuggable") == "true":
        findings.append(
            Finding(
                rule_id="AND-001",
                severity="HIGH",
                title="Application is marked debuggable",
                location=source_label,
                detail='android:debuggable="true" allows JDWP attachment and runtime memory inspection.',
                remediation='Remove android:debuggable="true" from release manifests.',
            )
        )

    if _android_attr(app, "allowBackup") == "true":
        findings.append(
            Finding(
                rule_id="AND-002",
                severity="MEDIUM",
                title="ADB application data backup enabled",
                location=source_label,
                detail='android:allowBackup="true" permits local extraction of internal files and preferences via adb backup.',
                remediation='Set android:allowBackup="false" or configure strict dataExtractionRules.',
            )
        )

    if _android_attr(app, "usesCleartextTraffic") == "true":
        findings.append(
            Finding(
                rule_id="AND-003",
                severity="HIGH",
                title="Cleartext HTTP network traffic permitted",
                location=source_label,
                detail='android:usesCleartextTraffic="true" exposes unencrypted HTTP requests to on-path interception.',
                remediation='Disable cleartext traffic and enforce HTTPS across all endpoints.',
            )
        )

    protected_system_actions = {
        "android.intent.action.BOOT_COMPLETED",
        "android.intent.action.LOCKED_BOOT_COMPLETED",
        "android.intent.action.MY_PACKAGE_REPLACED",
        "android.intent.action.PACKAGE_ADDED",
        "android.intent.action.PACKAGE_REMOVED",
        "android.intent.action.PACKAGE_REPLACED",
        "android.intent.action.ACTION_SHUTDOWN",
        "android.intent.action.TIME_SET",
        "android.intent.action.TIMEZONE_CHANGED",
    }

    for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
        for comp in app.findall(tag):
            comp_name = _android_attr(comp, "name") or f"<unnamed-{tag}>"
            exported = _android_attr(comp, "exported")
            permission = _android_attr(comp, "permission")
            read_perm = _android_attr(comp, "readPermission")
            write_perm = _android_attr(comp, "writePermission")
            has_intent_filter = comp.find("intent-filter") is not None

            is_effectively_exported = exported == "true" or (exported is None and has_intent_filter)
            if not is_effectively_exported:
                continue

            if tag in ("activity", "activity-alias"):
                actions = {
                    _android_attr(a, "name")
                    for a in comp.findall("./intent-filter/action")
                }
                categories = {
                    _android_attr(c, "name")
                    for c in comp.findall("./intent-filter/category")
                }
                if (
                    actions == {"android.intent.action.MAIN"}
                    and "android.intent.category.LAUNCHER" in categories
                ):
                    continue

            if tag == "receiver" and not permission:
                actions = {
                    _android_attr(a, "name")
                    for a in comp.findall("./intent-filter/action")
                    if _android_attr(a, "name")
                }
                if actions and actions.issubset(protected_system_actions):
                    continue

            if tag == "provider":
                authorities = _android_attr(comp, "authorities") or ""
                if not (permission or (read_perm and write_perm)):
                    findings.append(
                        Finding(
                            rule_id="AND-004",
                            severity="HIGH",
                            title=f"Exported ContentProvider without access permission ({comp_name})",
                            location=f"{source_label} ({authorities or comp_name})",
                            detail="Exported ContentProvider is callable by any local app without signature/custom permissions.",
                            remediation='Set android:exported="false" or enforce signature-level readPermission/writePermission.',
                        )
                    )
                continue

            if not permission:
                findings.append(
                    Finding(
                        rule_id="AND-005",
                        severity="MEDIUM",
                        title=f"Unprotected exported {tag} ({comp_name})",
                        location=f"{source_label} ({comp_name})",
                        detail=f"Exported {tag} lacks android:permission and accepts arbitrary external Intents.",
                        remediation='Set android:exported="false", require a signature permission, or authenticate caller/token.',
                    )
                )

    return findings


def scan_file_paths_xml(xml_text: str, source_label: str = "res/xml/file_paths.xml") -> list[Finding]:
    """Audits FileProvider XML configuration for overly broad root or wildcard directory exposure."""
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)
    for elem in root.iter():
        tag = elem.tag.split("}")[-1]
        if tag == "root-path":
            findings.append(
                Finding(
                    rule_id="AND-006",
                    severity="HIGH",
                    title="FileProvider exposes filesystem <root-path>",
                    location=source_label,
                    detail="<root-path> grants URI sharing capability over the entire accessible filesystem.",
                    remediation="Replace <root-path> with narrowly scoped subdirectories inside <cache-path> or <files-path>.",
                )
            )
        elif tag.endswith("-path"):
            path_val = (elem.attrib.get("path") or "").strip()
            if path_val in ("", ".", "/"):
                findings.append(
                    Finding(
                        rule_id="AND-007",
                        severity="MEDIUM",
                        title=f"Broad FileProvider root scope in <{tag}>",
                        location=source_label,
                        detail=f'<{tag} path="{path_val}"> exposes the entire storage root rather than dedicated subdirectories.',
                        remediation='Restrict path to explicit subdirectories such as path="exports/" or path="reports/".',
                    )
                )
    return findings


def scan_network_security_xml(xml_text: str, source_label: str = "res/xml/network_security_config.xml") -> list[Finding]:
    """Audits Android Network Security Config for cleartext overrides and user CA trust in base/domain configs."""
    findings: list[Finding] = []
    root = ET.fromstring(xml_text)
    for section_name in ("base-config", "domain-config"):
        for sec in root.findall(f".//{section_name}"):
            if sec.attrib.get("cleartextTrafficPermitted") == "true":
                findings.append(
                    Finding(
                        rule_id="AND-008",
                        severity="HIGH",
                        title=f"Cleartext traffic enabled in <{section_name}>",
                        location=source_label,
                        detail=f'<{section_name} cleartextTrafficPermitted="true"> allows unencrypted HTTP connections.',
                        remediation='Set cleartextTrafficPermitted="false" across all production network configurations.',
                    )
                )
            for cert in sec.findall(".//certificates"):
                if cert.attrib.get("src") == "user":
                    findings.append(
                        Finding(
                            rule_id="AND-009",
                            severity="MEDIUM",
                            title=f"User-installed CA certificates trusted in <{section_name}>",
                            location=source_label,
                            detail='Trusting src="user" outside <debug-overrides> facilitates TLS interception via user CAs.',
                            remediation='Move <certificates src="user" /> inside <debug-overrides> only.',
                        )
                    )
    return findings


def inspect_apk_signing_schemes(apk_bytes: bytes) -> set[str]:
    """Detects APK Signature Scheme v2 / v3 IDs inside the ZIP APK Signing Block."""
    schemes: set[str] = set()
    eocd_offset = apk_bytes.rfind(b"PK\x05\x06")
    if eocd_offset == -1 or eocd_offset + 22 > len(apk_bytes):
        return schemes

    cd_offset = struct.unpack_from("<I", apk_bytes, eocd_offset + 16)[0]
    if cd_offset < 32 or cd_offset > len(apk_bytes):
        return schemes

    magic = apk_bytes[cd_offset - 16 : cd_offset]
    if magic != APK_SIG_BLOCK_MAGIC:
        return schemes

    block_size_footer = struct.unpack_from("<Q", apk_bytes, cd_offset - 24)[0]
    block_start = cd_offset - 8 - block_size_footer
    if block_start < 0 or block_start + 8 > cd_offset - 24:
        return schemes

    block_size_header = struct.unpack_from("<Q", apk_bytes, block_start)[0]
    if block_size_header != block_size_footer:
        return schemes

    pos = block_start + 8
    pairs_end = cd_offset - 24
    while pos + 12 <= pairs_end:
        pair_len = struct.unpack_from("<Q", apk_bytes, pos)[0]
        pos += 8
        if pair_len < 4 or pos + pair_len > pairs_end:
            break
        pair_id = struct.unpack_from("<I", apk_bytes, pos)[0]
        if pair_id == APK_SIG_SCHEME_V2_ID:
            schemes.add("v2")
        elif pair_id == APK_SIG_SCHEME_V3_ID:
            schemes.add("v3")
        pos += pair_len

    return schemes


def scan_apk_archive(apk_path: Path) -> list[Finding]:
    """Audits an APK archive for v1/v2/v3 signing schemes and uncompiled/plaintext XML regressions."""
    findings: list[Finding] = []
    raw_bytes = apk_path.read_bytes()
    schemes = inspect_apk_signing_schemes(raw_bytes)

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        has_v1 = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
        if has_v1 and not schemes:
            findings.append(
                Finding(
                    rule_id="AND-010",
                    severity="HIGH",
                    title="APK relies solely on JAR v1 signature (missing v2/v3 Signing Block)",
                    location=apk_path.name,
                    detail="v1-only signed APKs lack whole-file integrity protection (Janus CVE-2017-13156 class on older APIs).",
                    remediation="Sign releases with APK Signature Scheme v2 and v3 via apksigner.",
                )
            )
        elif not has_v1 and not schemes:
            findings.append(
                Finding(
                    rule_id="AND-011",
                    severity="HIGH",
                    title="Unsigned APK archive",
                    location=apk_path.name,
                    detail="No META-INF signature or APK Signing Block (v2/v3) was detected.",
                    remediation="Sign the APK with a release keystore using apksigner (v2/v3 enabled).",
                )
            )

        for name in names:
            if name == "AndroidManifest.xml" or (name.startswith("res/xml/") and name.endswith(".xml")):
                data = zf.read(name)
                if data.lstrip().startswith(b"<"):
                    text = data.decode("utf-8", errors="replace")
                    if name == "AndroidManifest.xml":
                        findings.extend(scan_manifest_xml(text, f"{apk_path.name}!/{name}"))
                    elif "network" in name.lower():
                        findings.extend(scan_network_security_xml(text, f"{apk_path.name}!/{name}"))
                    elif "path" in name.lower():
                        findings.extend(scan_file_paths_xml(text, f"{apk_path.name}!/{name}"))

    return findings


def scan_target(target: Path) -> list[Finding]:
    """Scans an APK file, single XML file, or full Android source/decompiled project directory."""
    findings: list[Finding] = []
    if target.is_file():
        if target.suffix.lower() == ".apk":
            findings.extend(scan_apk_archive(target))
        elif target.name == "AndroidManifest.xml":
            findings.extend(scan_manifest_xml(target.read_text(encoding="utf-8"), str(target.name)))
        elif target.suffix.lower() == ".xml":
            txt = target.read_text(encoding="utf-8")
            if "<paths" in txt:
                findings.extend(scan_file_paths_xml(txt, str(target.name)))
            elif "<network-security-config" in txt:
                findings.extend(scan_network_security_xml(txt, str(target.name)))
    elif target.is_dir():
        for xml_file in sorted(target.rglob("*.xml")):
            parts = set(xml_file.relative_to(target).parts)
            if parts & {"build", ".gradle", ".idea", "test", "androidTest"}:
                continue
            rel = xml_file.relative_to(target).as_posix()
            try:
                txt = xml_file.read_text(encoding="utf-8")
            except OSError:
                continue
            if xml_file.name == "AndroidManifest.xml":
                findings.extend(scan_manifest_xml(txt, rel))
            elif "<paths" in txt:
                findings.extend(scan_file_paths_xml(txt, rel))
            elif "<network-security-config" in txt:
                findings.extend(scan_network_security_xml(txt, rel))

    findings.sort(key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.location))
    return findings


def format_markdown_report(target_label: str, findings: Iterable[Finding]) -> str:
    items = list(findings)
    lines = [
        f"# Android Static Security Audit Report — `{target_label}`",
        "",
        f"Total findings: **{len(items)}**",
        "",
    ]
    if not items:
        lines.append("No security misconfigurations detected.")
        return "\n".join(lines)

    for idx, f in enumerate(items, start=1):
        lines.extend(
            [
                f"### {idx}. [{f.severity}] `{f.rule_id}` — {f.title}",
                f"- **Location:** `{f.location}`",
                f"- **Issue:** {f.detail}",
                f"- **Remediation:** {f.remediation}",
                "",
            ]
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="apk-security-auditor",
        description="Static security scanner for Android source trees, decoded manifests, and APK archives.",
    )
    parser.add_argument("target", help="Path to Android project folder, AndroidManifest.xml, or .apk file")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    parser.add_argument(
        "--fail-on",
        choices=["high", "medium", "low"],
        default=None,
        help="Return non-zero exit code (1) if findings at or above severity are present",
    )
    args = parser.parse_args(argv)

    target_path = Path(args.target)
    if not target_path.exists():
        print(f"Error: target not found: {target_path}", file=sys.stderr)
        return 2

    findings = scan_target(target_path)
    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(format_markdown_report(target_path.name, findings))

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on.upper()]
        if any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
