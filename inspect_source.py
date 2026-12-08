#!/usr/bin/env python3
"""
Interactive static project security triage scanner.

Prompts for an absolute project path, displays prioritized findings, and saves
reports only when requested. It does not execute, import, install, or invoke
anything from the scanned project.

Standard-library only. Findings are indicators for review, not a verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import plistlib
import re
import stat
import sys
import tarfile
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO
from xml.etree import ElementTree


ALWAYS_EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", "security_report",
}

ALWAYS_EXCLUDED_FILES = {".gitmodules", ".gitignore", ".gitattributes"}

FOCUSED_EXCLUDED_DIRS = {
    # Installed or vendored dependencies
    "node_modules", "vendor", "pods", "carthage", "sourcepackages",
    ".venv", "venv", "env", ".tox",
    # Common build outputs, package caches, and generated application bundles
    "build", "dist", "coverage", "target", "bin", "obj", "out",
    "deriveddata", ".build", ".gradle", ".cxx", ".externalnativebuild",
    ".dart_tool", ".next", ".nuxt", ".svelte-kit", ".angular", ".turbo",
    ".vite", ".parcel-cache",
}

UNITY_GENERATED_DIRS = {"library", "temp", "obj"}
UNREAL_GENERATED_DIRS = {"binaries", "intermediate", "saved", "deriveddatacache"}

EXECUTABLE_EXTENSIONS = {
    # Windows binaries, libraries, drivers and installers
    ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv",
    ".msi", ".msp", ".msix", ".appx",
    # Windows scripts
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh",
    # Unix/macOS scripts, binaries and packages
    ".sh", ".bash", ".zsh", ".fish", ".command", ".run", ".bin",
    ".elf", ".so", ".dylib", ".app", ".pkg", ".deb", ".rpm", ".dmg",
    # Runtime and language files
    ".py", ".pyw", ".pyc", ".pyo", ".jar", ".class", ".war",
    # Launchers and browser extensions
    ".lnk", ".url", ".desktop", ".crx", ".xpi",
}

SCRIPT_EXTENSIONS = {
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".wsh", ".sh", ".bash", ".zsh",
    ".fish", ".command", ".run", ".py", ".pyw", ".pyc", ".pyo",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".whl", ".egg", ".jar", ".war", ".7z", ".rar",
    ".tar", ".tgz", ".gz", ".bz2", ".xz",
}

TEXT_EXTENSIONS = {
    ".py", ".pyw", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".java", ".kt", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".cs",
    ".php", ".rb", ".pl", ".lua", ".sh", ".bash", ".zsh", ".fish",
    ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".html", ".htm", ".css",
    ".scss", ".json", ".json5", ".jsonl", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".xml", ".md", ".txt", ".rst", ".sql",
    ".env", ".properties", ".service", ".desktop", ".make", ".lock",
}

TEXT_FILENAMES = {
    "Dockerfile", "Makefile", "justfile", "Procfile", ".env",
    ".bashrc", ".bash_profile", ".profile", ".zshrc",
    "requirements.txt", "Pipfile", "Pipfile.lock", "pyproject.toml",
    "setup.py", "setup.cfg", "package.json", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "Cargo.toml", "Cargo.lock",
    "go.mod", "go.sum", "Gemfile", "Gemfile.lock",
    "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "Jenkinsfile", "Taskfile.yml", "azure-pipelines.yml", "bitbucket-pipelines.yml",
}

TELEMETRY_INDICATORS = {
    "firebase_analytics", "firebase_crashlytics", "google_analytics",
    "segment", "mixpanel", "amplitude", "posthog", "sentry", "datadog",
    "newrelic", "appcenter", "matomo", "countly", "appsflyer", "adjust",
    "branch.io",
}

MOBILE_MANIFEST_NAMES = {"androidmanifest.xml", "info.plist", "entitlements.plist"}

# Patterns are intentionally broad. A match is a lead to investigate, not proof.
PATTERN_GROUPS: dict[str, list[tuple[str, str]]] = {
    "command_execution": [
        ("python_subprocess", r"\bsubprocess\.(?:Popen|run|call|check_call|check_output)\b"),
        ("python_os_command", r"\bos\.(?:system|popen|spawn[a-z]*)\s*\("),
        ("dynamic_execution", r"\b(?:eval|exec|compile)\s*\("),
        ("shell_true", r"\bshell\s*=\s*True\b"),
        ("windows_process_api", r"\b(?:CreateProcess(?:A|W)?|ShellExecute(?:A|W)?|WinExec)\s*\("),
        ("powershell_expression", r"(?i)\b(?:Invoke-Expression|IEX)\b"),
        ("powershell_start_process", r"(?i)\bStart-Process\b"),
    ],
    "download_and_remote_execution": [
        ("python_http_request", r"\b(?:requests\.(?:get|post|put)|urllib\.request\.urlopen)\s*\("),
        ("curl_or_wget", r"(?i)\b(?:curl|wget)\b"),
        ("powershell_download", r"(?i)\b(?:Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Start-BitsTransfer)\b"),
        ("remote_script_pipe", r"(?i)https?://[^\s'\"`]{1,200}\s*\|\s*(?:sh|bash)\b"),
    ],
    "obfuscation_and_decoding": [
        ("base64_decode", r"\b(?:base64\.b64decode|b64decode|FromBase64String)\b"),
        ("marshal_deserialization", r"\bmarshal\.loads?\s*\("),
        ("decompression", r"\b(?:zlib|gzip|bz2|lzma)\.decompress\s*\("),
        ("encoded_powershell", r"(?i)-(?:enc|encodedcommand)\b"),
        ("dynamic_character_construction", r"\bchr\s*\([^)]{1,80}\).{0,100}\b(?:eval|exec)\s*\("),
    ],
    "persistence": [
        ("windows_run_key", r"(?i)\\Software\\Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?"),
        ("registry_command", r"(?i)\breg(?:\.exe)?\s+(?:add|import|delete)\b"),
        ("scheduled_task", r"(?i)\bschtasks(?:\.exe)?\s+/"),
        ("service_creation", r"(?i)\b(?:sc(?:\.exe)?\s+create|New-Service|systemctl\s+enable)\b"),
        ("cron_or_startup", r"(?i)/etc/cron\.(?:d|daily|hourly|weekly)|crontab\s+-|\\Start Menu\\Programs\\Startup"),
        ("shell_profile_reference", r"(?i)(?:\.bashrc|\.bash_profile|\.zshrc|/etc/profile)"),
    ],
    "credential_and_sensitive_data_access": [
        ("secret_variable_names", r"(?i)\b(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|GITHUB_TOKEN|OPENAI_API_KEY|SECRET_KEY|PRIVATE_KEY)\b"),
        ("ssh_key_paths", r"(?i)\.ssh[/\\](?:id_rsa|id_ed25519|known_hosts|authorized_keys)"),
        ("browser_data_paths", r"(?i)(?:Chrome[/\\]User Data|Firefox[/\\]Profiles|Login Data|Cookies)"),
        ("credential_store_apis", r"(?i)(?:CredentialManager|CredRead|keyring\.get_password|cmdkey|vaultcmd)"),
        ("private_key_header", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ],
    "security_evasion": [
        ("disable_defender", r"(?i)(?:Set-MpPreference.{0,100}DisableRealtimeMonitoring|DisableAntiSpyware|WinDefend.{0,80}(?:stop|disable))"),
        ("firewall_modification", r"(?i)\b(?:netsh\s+advfirewall|Set-NetFirewallProfile|New-NetFirewallRule)\b"),
        ("security_service_change", r"(?i)\b(?:sc\s+stop|Stop-Service|Set-Service).{0,100}(?:defender|windefend|security)"),
        ("process_injection_api", r"\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|ptrace)\b"),
        ("privilege_escalation", r"(?i)\b(?:SeDebugPrivilege|runas\s+/user|sudo\s+-S|pkexec)\b"),
        ("anti_debugging", r"\b(?:IsDebuggerPresent|CheckRemoteDebuggerPresent|PTRACE_TRACEME)\b"),
    ],
    "destructive_or_system_operations": [
        ("recursive_delete", r"(?i)(?:shutil\.rmtree|Remove-Item.{0,100}-Recurse|rm\s+-[^\n]{0,20}r[f]?)"),
        ("file_encryption_apis", r"\b(?:Fernet|AES\.new|AESGCM|CryptEncrypt)\b"),
        ("disk_operations", r"(?i)\b(?:diskpart|format\s+[a-z]:|mkfs(?:\.[a-z0-9]+)?|dd\s+if=)\b"),
        ("process_termination", r"\b(?:taskkill|killall|TerminateProcess|os\.kill)\b"),
        ("account_creation", r"(?i)\b(?:net\s+user\s+\S+\s+\S+\s+/add|useradd|New-LocalUser)\b"),
    ],
    "network_activity": [
        ("socket_usage", r"\b(?:socket\.socket|create_connection|connect_ex)\s*\("),
        ("websocket_usage", r"\b(?:websocket\.create_connection|WebSocketApp)\b"),
        ("ftp_or_ssh_client", r"\b(?:ftplib\.FTP|paramiko\.SSHClient)\s*\("),
        ("dns_lookup", r"\b(?:getaddrinfo|gethostbyname|Resolve-DnsName)\s*\("),
    ],
    "data_transmission": [
        ("python_http_post", r"\brequests\.post\s*\("),
        ("python_http_put", r"\brequests\.put\s*\("),
        ("python_httpx", r"\bhttpx\.(?:post|put|request)\s*\("),
        ("fetch_api", r"\bfetch\s*\("),
        ("xml_http_request", r"\bXMLHttpRequest\b"),
        ("send_beacon", r"\bsendBeacon\s*\("),
        ("java_http", r"\b(?:HttpURLConnection|OkHttpClient)\b"),
        ("android_workmanager", r"\bWorkManager\b"),
        ("grpc_client", r"\bManagedChannelBuilder\b"),
        ("websocket_send", r"\.send\s*\("),
        ("smtp_client", r"\b(?:smtplib|SMTP)\b"),
    ],
    "tls_certificate_validation": [
        ("python_verify_false", r"\bverify\s*=\s*False\b"),
        ("python_unverified_context", r"\b_ssl\._create_unverified_context\b"),
        ("python_check_hostname_disabled", r"\bcheck_hostname\s*=\s*False\b"),
        ("java_trust_all", r"\bX509TrustManager\b"),
        ("java_hostname_verifier", r"\bHostnameVerifier\b"),
        ("android_trust_all", r"\bTrustManager\b"),
        ("node_tls_reject_unauthorized", r"\bNODE_TLS_REJECT_UNAUTHORIZED\b"),
        ("node_reject_unauthorized_false", r"\brejectUnauthorized\s*:\s*false\b"),
        ("dart_bad_certificate_callback", r"\bbadCertificateCallback\b"),
    ],
}

PATTERN_GROUPS["obfuscation_and_decoding"].extend([
    ("hex_decode", r"\bbytes\.fromhex\s*\("),
    ("unicode_escape", r"\\u[0-9a-fA-F]{4}"),
    ("hex_escape_sequence", r"\\x[0-9a-fA-F]{2}"),
    ("javascript_char_codes", r"\bString\.fromCharCode\s*\("),
    ("javascript_base64", r"\batob\s*\("),
    ("python_codecs_decode", r"\bcodecs\.decode\s*\("),
    ("rot13", r"(?i)\brot13\b"),
])

URL_RE = re.compile(r"(?i)\bhttps?://[^\s<>'\"`()\[\]{}]+")
IP_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
ENDPOINT_RE = re.compile(
    r"(?ix)(?<![\w.-])(?:https?://)?"
    r"(?P<host>(?:[a-z0-9-]+\.)+"
    r"(?:com|net|org|io|dev|app|cloud|co|ai|info|biz|edu|gov|me|xyz|uk|ca|au|de|fr|jp))\b"
)
SUSPICIOUS_NAME_RE = re.compile(
    r"(?i)(?:payload|backdoor|injector|stealer|keylogger|dropper|"
    r"persistence|bypass|credential|password.?dump|token.?dump)"
)

CONTEXT_PATTERN_RULES = {
    ("command_execution", "python_subprocess"),
    ("command_execution", "python_os_command"),
    ("command_execution", "dynamic_execution"),
    ("command_execution", "windows_process_api"),
    ("command_execution", "powershell_start_process"),
    ("download_and_remote_execution", "python_http_request"),
    ("download_and_remote_execution", "curl_or_wget"),
    ("download_and_remote_execution", "powershell_download"),
    ("obfuscation_and_decoding", "base64_decode"),
    ("obfuscation_and_decoding", "marshal_deserialization"),
    ("obfuscation_and_decoding", "decompression"),
    ("obfuscation_and_decoding", "hex_decode"),
    ("obfuscation_and_decoding", "unicode_escape"),
    ("obfuscation_and_decoding", "hex_escape_sequence"),
    ("obfuscation_and_decoding", "javascript_char_codes"),
    ("obfuscation_and_decoding", "javascript_base64"),
    ("obfuscation_and_decoding", "python_codecs_decode"),
    ("obfuscation_and_decoding", "rot13"),
    ("persistence", "shell_profile_reference"),
    ("credential_and_sensitive_data_access", "secret_variable_names"),
    ("credential_and_sensitive_data_access", "credential_store_apis"),
    ("credential_and_sensitive_data_access", "ssh_key_paths"),
    ("security_evasion", "anti_debugging"),
    ("security_evasion", "privilege_escalation"),
    ("destructive_or_system_operations", "file_encryption_apis"),
    ("destructive_or_system_operations", "process_termination"),
    ("network_activity", "socket_usage"),
    ("network_activity", "websocket_usage"),
    ("network_activity", "ftp_or_ssh_client"),
    ("network_activity", "dns_lookup"),
    ("data_transmission", "python_http_post"),
    ("data_transmission", "python_http_put"),
    ("data_transmission", "python_httpx"),
    ("data_transmission", "fetch_api"),
    ("data_transmission", "xml_http_request"),
    ("data_transmission", "send_beacon"),
    ("data_transmission", "java_http"),
    ("data_transmission", "android_workmanager"),
    ("data_transmission", "grpc_client"),
    ("data_transmission", "websocket_send"),
    ("data_transmission", "smtp_client"),
    ("tls_certificate_validation", "java_trust_all"),
    ("tls_certificate_validation", "java_hostname_verifier"),
    ("tls_certificate_validation", "android_trust_all"),
    ("tls_certificate_validation", "dart_bad_certificate_callback"),
    ("tls_certificate_validation", "node_tls_reject_unauthorized"),
}

MAGIC_SIGNATURES = [
    ("PE executable (MZ)", b"MZ"),
    ("ELF executable/shared object", b"\x7fELF"),
    ("Mach-O 32-bit", b"\xfe\xed\xfa\xce"),
    ("Mach-O 64-bit", b"\xfe\xed\xfa\xcf"),
    ("Mach-O reversed 32-bit", b"\xce\xfa\xed\xfe"),
    ("Mach-O reversed 64-bit", b"\xcf\xfa\xed\xfe"),
    ("Java class", b"\xca\xfe\xba\xbe"),
    ("ZIP archive", b"PK\x03\x04"),
    ("GZIP archive", b"\x1f\x8b"),
    ("PDF document", b"%PDF-"),
]


def iso_time(value: float | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def sha256_file(stream: BinaryIO) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def shannon_entropy(data: bytes) -> float | None:
    if not data:
        return None
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def signature_of(header: bytes) -> str | None:
    for label, magic in MAGIC_SIGNATURES:
        if header.startswith(magic):
            return label
    return None


def excerpt(line: str, limit: int = 240) -> str:
    line = line.strip()
    return line if len(line) <= limit else line[:limit] + "…"


def is_text_file(name: str, sample: bytes) -> bool:
    if Path(name).suffix.lower() in TEXT_EXTENSIONS or Path(name).name in TEXT_FILENAMES:
        return True
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        controls = sum(byte < 9 or 13 < byte < 32 for byte in sample)
        return controls / len(sample) < 0.01


def append_unique(target: list[str], value: str) -> None:
    if value not in target:
        target.append(value)


def suspicious_name_matches(display_path: str) -> tuple[list[str], list[str]]:
    """Return suspicious name terms and path components that contain them."""
    terms: list[str] = []
    components: list[str] = []
    for component in re.split(r"[/\\!]+", display_path):
        if not component:
            continue
        matched = False
        for match in SUSPICIOUS_NAME_RE.finditer(component):
            append_unique(terms, match.group(0).casefold())
            matched = True

        normalized = re.sub(r"[^a-z0-9]+", " ", component.casefold()).strip()
        rat_token = "rat" in normalized.split()
        remote_access_trojan = re.search(
            r"remote[\W_]*access[\W_]*trojan", component, re.IGNORECASE
        ) is not None
        if rat_token or remote_access_trojan:
            append_unique(terms, "rat (remote access trojan)")
            matched = True
        if matched:
            append_unique(components, component)
    return terms, components


class Scanner:
    def __init__(self, args: argparse.Namespace):
        self.root: Path = args.root.resolve()
        self.output: Path = args.output.resolve()
        self.extensive = bool(args.extensive)
        self.scanner_path = Path(__file__).resolve()
        self.scan_scanner = bool(getattr(args, "scan_scanner", False))
        excluded_names = ALWAYS_EXCLUDED_DIRS | set(args.exclude) | {self.output.name}
        if not self.extensive:
            excluded_names |= FOCUSED_EXCLUDED_DIRS
        self.excluded = {name.casefold() for name in excluded_names}
        self.unity_project = (self.root / "Assets").is_dir() and (self.root / "ProjectSettings").is_dir()
        self.unreal_project = next(self.root.glob("*.uproject"), None) is not None
        self.report_excluded_names = set(self.excluded)
        if not self.extensive and self.unity_project:
            self.report_excluded_names |= UNITY_GENERATED_DIRS
        if not self.extensive and self.unreal_project:
            self.report_excluded_names |= UNREAL_GENERATED_DIRS
        self.max_file = args.max_file_mb * 1024 * 1024
        self.max_entry = args.max_archive_entry_mb * 1024 * 1024
        self.max_archive_total = args.max_archive_total_mb * 1024 * 1024
        self.max_entries = args.max_archive_entries
        self.max_depth = args.max_archive_depth
        self.hash_paths: dict[str, list[str]] = {}
        self.archive_entries = 0
        self.archive_bytes = 0
        self.file_count = 0
        self.total_bytes = 0
        self.extensions: Counter[str] = Counter()
        self.report: dict[str, Any] = {
            "scan_metadata": {
                "scanner": "SU-Spec",
                "version": "5.0",
                "started_at": datetime.now(timezone.utc).isoformat(),
                "root": str(self.root),
                "inspection_scope": "extensive" if self.extensive else "focused",
                "include_scanner_source": self.scan_scanner,
                "excluded_directory_names": sorted(self.report_excluded_names),
                "execution_policy": (
                    "Scanned content is never executed, imported, installed, or invoked. "
                    "The target is not modified during scanning."
                ),
                "limits": {
                    "max_file_mb": args.max_file_mb,
                    "max_archive_entry_mb": args.max_archive_entry_mb,
                    "max_archive_total_mb": args.max_archive_total_mb,
                    "max_archive_entries": args.max_archive_entries,
                    "max_archive_depth": args.max_archive_depth,
                },
            },
            "statistics": {},
            "executable_files": [],
            "file_signature_mismatches": [],
            "suspicious_patterns": [],
            "context_patterns": [],
            "network_indicators": {"urls": [], "ip_addresses": [], "hostnames": []},
            "suspicious_filenames": [],
            "file_anomalies": [],
            "context_anomalies": [],
            "dependencies": [],
            "archives": [],
            "network_indicator_locations": {"urls": {}, "ip_addresses": {}, "hostnames": {}},
            "telemetry_indicators": [],
            "mobile_permissions": [],
            "scan_coverage": {
                "excluded_directories": [],
                "skipped_files": [],
                "skipped_links": [],
                "uninspected_archives": [],
            },
            "errors": [],
        }

    def error(self, path: str, operation: str, exc: Exception | str) -> None:
        self.report["errors"].append({
            "path": path, "operation": operation, "error": str(exc)[:500],
        })

    def is_excluded_directory(self, name: str) -> bool:
        normalized = name.casefold()
        if normalized in self.excluded:
            return True
        if self.extensive:
            return False
        if self.unity_project and normalized in UNITY_GENERATED_DIRS:
            return True
        if self.unreal_project and normalized in UNREAL_GENERATED_DIRS:
            return True
        return False

    def walk(self):
        def walk_error(exc: OSError) -> None:
            self.error(getattr(exc, "filename", None) or str(self.root), "directory_walk", exc)

        for current, dirs, files in os.walk(
            self.root, topdown=True, onerror=walk_error, followlinks=False
        ):
            base = Path(current)
            kept = []
            for name in dirs:
                candidate = base / name
                try:
                    if self.is_excluded_directory(name):
                        self.report["scan_coverage"]["excluded_directories"].append(
                            str(candidate.relative_to(self.root))
                        )
                        continue
                    if candidate.is_symlink():
                        self.report["scan_coverage"]["skipped_links"].append({
                            "path": str(candidate.relative_to(self.root)),
                            "type": "directory_symlink_not_followed",
                        })
                        continue
                    kept.append(name)
                except OSError as exc:
                    self.error(str(candidate), "directory_check", exc)
            dirs[:] = kept

            for name in files:
                path = base / name
                try:
                    if not self.scan_scanner and path.resolve() == self.scanner_path:
                        self.report["scan_coverage"]["skipped_files"].append({
                            "path": str(path.relative_to(self.root)),
                            "reason": "scanner_source_skipped_to_avoid_matching_its_own_rules",
                        })
                        continue
                    if name.casefold() in ALWAYS_EXCLUDED_FILES:
                        self.report["scan_coverage"]["skipped_files"].append({
                            "path": str(path.relative_to(self.root)),
                            "reason": "version_control_metadata_out_of_scope",
                        })
                        continue
                    if path.is_symlink():
                        self.report["scan_coverage"]["skipped_links"].append({
                            "path": str(path.relative_to(self.root)),
                            "type": "symlink_not_followed",
                        })
                    elif path.is_file():
                        yield path
                except OSError as exc:
                    self.error(str(path), "file_check", exc)

    def run(self) -> dict[str, Any]:
        for path in self.walk():
            self.scan_file(path, str(path.relative_to(self.root)), 0)

        for digest, paths in self.hash_paths.items():
            if len(paths) > 1:
                self.report["context_anomalies"].append({
                    "type": "duplicate_sha256", "sha256": digest, "paths": paths,
                })

        self.report["statistics"] = {
            "files_scanned": self.file_count,
            "total_file_bytes": self.total_bytes,
            "extension_counts": dict(sorted(self.extensions.items())),
            "archive_entries_inspected": self.archive_entries,
            "archive_bytes_inspected": self.archive_bytes,
            "findings_count": {
                key: len(self.report[key]) for key in (
                    "executable_files", "file_signature_mismatches",
                    "suspicious_patterns",
                    "file_anomalies",
                )
            } | {
                "errors": len(self.report["errors"]),
            },
            "context_count": {
                "context_patterns": len(self.report["context_patterns"]),
                "context_anomalies": len(self.report["context_anomalies"]),
                "filename_indicators": len(self.report["suspicious_filenames"]),
                "dependency_sources": len(self.report["dependencies"]),
                "telemetry_files": len(self.report["telemetry_indicators"]),
                "mobile_permission_files": len(self.report["mobile_permissions"]),
                "archives": len(self.report["archives"]),
                "urls": len(self.report["network_indicators"]["urls"]),
                "ip_addresses": len(self.report["network_indicators"]["ip_addresses"]),
                "hostnames": len(self.report["network_indicators"]["hostnames"]),
                "excluded_directories": len(self.report["scan_coverage"]["excluded_directories"]),
                "skipped_files": len(self.report["scan_coverage"]["skipped_files"]),
                "skipped_links": len(self.report["scan_coverage"]["skipped_links"]),
            },
        }
        self.report["scan_metadata"]["finished_at"] = datetime.now(timezone.utc).isoformat()
        return self.report

    def scan_file(
        self,
        path: Path,
        display_path: str,
        depth: int,
        archive_data: bytes | None = None,
    ) -> None:
        try:
            if archive_data is None:
                st = path.stat(follow_symlinks=False)
                size, mtime, ctime, mode = st.st_size, st.st_mtime, st.st_ctime, st.st_mode
                with path.open("rb") as stream:
                    header = stream.read(8192)
                digest = None
                if size <= self.max_file:
                    with path.open("rb") as stream:
                        digest = sha256_file(stream)
            else:
                size, mtime, ctime, mode = len(archive_data), None, None, 0
                header = archive_data[:8192]
                digest = hashlib.sha256(archive_data).hexdigest()
        except OSError as exc:
            self.error(display_path, "metadata_or_hash", exc)
            return

        self.file_count += 1
        self.total_bytes += size
        suffix = Path(display_path).suffix.lower() or "[no extension]"
        self.extensions[suffix] += 1
        signature = signature_of(header)
        suffix_lower = Path(display_path).suffix.lower()
        executable_ext = suffix_lower in EXECUTABLE_EXTENSIONS

        record = {
            "path": display_path,
            "size_bytes": size,
            "extension": suffix,
            "sha256": digest,
            "signature": signature,
            "modified_utc": iso_time(mtime),
            "created_or_metadata_changed_utc": iso_time(ctime),
            "executable_permission": bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)),
        }

        binary_signature = signature in {
            "PE executable (MZ)", "ELF executable/shared object",
            "Mach-O 32-bit", "Mach-O 64-bit", "Mach-O reversed 32-bit",
            "Mach-O reversed 64-bit", "Java class",
        }
        if binary_signature or (executable_ext and suffix_lower not in SCRIPT_EXTENSIONS):
            self.report["executable_files"].append({
                **record,
                "reason": "executable_extension" if executable_ext
                else "executable_signature_without_matching_extension",
            })

        known_binary_extensions = {
            ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv",
            ".class", ".zip", ".whl", ".egg", ".jar", ".war", ".gz", ".pdf",
        }
        if signature and Path(display_path).suffix.lower() not in known_binary_extensions:
            self.report["file_signature_mismatches"].append({
                "path": display_path, "extension": suffix,
                "detected_signature": signature,
            })

        if digest:
            self.hash_paths.setdefault(digest, []).append(display_path)

        matched_terms, matched_components = suspicious_name_matches(display_path)
        if matched_terms:
            self.report["suspicious_filenames"].append({
                "path": display_path,
                "matched_name": Path(display_path).name,
                "matched_terms": matched_terms,
                "matched_components": matched_components,
                "reason": "filename_or_parent_directory_matches_suspicious_terms",
            })

        if size > self.max_file:
            self.report["scan_coverage"]["skipped_files"].append({
                "path": display_path, "reason": "file_exceeds_content_scan_limit",
                "size_bytes": size, "limit_bytes": self.max_file,
            })

        content: bytes | None = None
        if size <= self.max_file and is_text_file(display_path, header):
            try:
                content = archive_data if archive_data is not None else path.read_bytes()
                self.scan_text(content, display_path)
            except OSError as exc:
                self.error(display_path, "content_scan", exc)

        if content is not None:
            self.inspect_dependency(display_path, content)
            self.inspect_telemetry(display_path, content)

        mobile_name = Path(display_path).name.lower()
        if size <= self.max_file and (
            mobile_name in MOBILE_MANIFEST_NAMES or mobile_name.endswith(".entitlements")
        ):
            try:
                mobile_content = content
                if mobile_content is None:
                    mobile_content = archive_data if archive_data is not None else path.read_bytes()
                self.inspect_mobile_permissions(display_path, mobile_content)
            except OSError as exc:
                self.error(display_path, "mobile_permission_inspection", exc)

        if size >= 4096 and size <= self.max_file:
            try:
                entropy_data = archive_data if archive_data is not None else path.read_bytes()
                value = shannon_entropy(entropy_data[:1024 * 1024])
                if value is not None and value >= 7.6:
                    self.report["context_anomalies"].append({
                        "path": display_path, "type": "high_entropy_content",
                        "entropy_bits_per_byte": round(value, 3),
                        "note": "May indicate compression, encryption, packing, or ordinary binary data.",
                    })
            except OSError as exc:
                self.error(display_path, "entropy_check", exc)

        if depth < self.max_depth:
            if archive_data is None:
                self.inspect_archive_path(path, display_path, depth)
            else:
                self.inspect_archive_bytes(archive_data, display_path, depth)
        elif Path(display_path).suffix.lower() in ARCHIVE_EXTENSIONS:
            skipped_archive = {
                "path": display_path,
                "reason": "maximum_archive_depth_reached",
                "depth": depth,
            }
            self.report["scan_coverage"]["uninspected_archives"].append(skipped_archive)

    def scan_text(self, raw: bytes, display_path: str) -> None:
        try:
            content = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            content = raw.decode("latin-1", errors="replace")

        for line_no, line in enumerate(content.splitlines(), 1):
            for category, rules in PATTERN_GROUPS.items():
                for rule_name, pattern in rules:
                    if re.search(pattern, line):
                        finding = {
                            "path": display_path,
                            "line": line_no,
                            "category": category,
                            "matched_pattern": rule_name,
                            "pattern": pattern,
                            "excerpt": excerpt(line),
                        }
                        destination = (
                            "context_patterns"
                            if (category, rule_name) in CONTEXT_PATTERN_RULES
                            else "suspicious_patterns"
                        )
                        self.report[destination].append(finding)

            for url in URL_RE.findall(line):
                url = url.rstrip(".,;:")
                append_unique(self.report["network_indicators"]["urls"], url)
                locations = self.report["network_indicator_locations"]["urls"].setdefault(url, [])
                location = {"path": display_path, "line": line_no}
                if location not in locations:
                    locations.append(location)
            for match in ENDPOINT_RE.finditer(line):
                host = match.group("host").lower().rstrip(".")
                append_unique(self.report["network_indicators"]["hostnames"], host)
                locations = self.report["network_indicator_locations"]["hostnames"].setdefault(host, [])
                location = {"path": display_path, "line": line_no}
                if location not in locations:
                    locations.append(location)
            for candidate in IP_RE.findall(line):
                try:
                    address = str(ipaddress.ip_address(candidate))
                    append_unique(
                        self.report["network_indicators"]["ip_addresses"],
                        address,
                    )
                    locations = self.report["network_indicator_locations"]["ip_addresses"].setdefault(address, [])
                    location = {"path": display_path, "line": line_no}
                    if location not in locations:
                        locations.append(location)
                except ValueError:
                    pass

    def inspect_dependency(self, display_path: str, raw: bytes) -> None:
        name = Path(display_path).name.lower()
        manifests = {
            "requirements.txt", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock",
            "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
            "cargo.toml", "cargo.lock", "go.mod", "go.sum", "gemfile",
            "gemfile.lock", "pyproject.toml",
        }
        if name not in manifests:
            return
        text = raw.decode("utf-8", errors="replace")
        indicators = []
        for line_no, line in enumerate(text.splitlines(), 1):
            if re.search(r"(?i)(https?://|file:|path\s*=)", line):
                indicators.append({
                    "line": line_no, "excerpt": excerpt(line),
                    "reason": "dependency_from_url_or_local_path",
                })
        if indicators:
            self.report["dependencies"].append({
                "path": display_path, "manifest": name,
                "lines": len(text.splitlines()), "non_registry_sources": indicators,
            })

    def inspect_telemetry(self, display_path: str, raw: bytes) -> None:
        text = raw.decode("utf-8", errors="replace")
        matches = []
        for line_no, line in enumerate(text.splitlines(), 1):
            lowered = line.lower()
            for indicator in sorted(TELEMETRY_INDICATORS):
                if indicator in lowered:
                    matches.append({
                        "indicator": indicator,
                        "line": line_no,
                        "excerpt": excerpt(line),
                    })
        if matches:
            self.report["telemetry_indicators"].append({
                "path": display_path,
                "matches": matches,
                "scope": "Literal indicators in scanned files; not proof of use or transitive dependency analysis.",
            })

    def inspect_mobile_permissions(self, display_path: str, raw: bytes) -> None:
        name = Path(display_path).name.lower()
        permissions: set[str] = set()
        if name == "androidmanifest.xml":
            try:
                root = ElementTree.fromstring(raw)
                android_name = "{http://schemas.android.com/apk/res/android}name"
                for element in root.iter():
                    tag = element.tag.rsplit("}", 1)[-1]
                    if tag.startswith("uses-permission") or tag == "permission":
                        value = element.attrib.get(android_name) or element.attrib.get("name")
                        if value:
                            permissions.add(value)
            except ElementTree.ParseError:
                pass
        elif name in {"info.plist", "entitlements.plist"} or name.endswith(".entitlements"):
            try:
                plist = plistlib.loads(raw)

                def visit(value: Any) -> None:
                    if isinstance(value, dict):
                        for key, nested in value.items():
                            if isinstance(key, str) and (
                                (key.startswith("NS") and key.endswith("UsageDescription"))
                                or key.startswith("com.apple.security.")
                            ):
                                permissions.add(key)
                            visit(nested)
                    elif isinstance(value, (list, tuple)):
                        for nested in value:
                            visit(nested)

                visit(plist)
            except (plistlib.InvalidFileException, ValueError, TypeError):
                pass

        # A text fallback covers malformed or unconventional platform manifests.
        text = raw.decode("utf-8", errors="replace")
        permissions.update(re.findall(
            r"(?i)(?:android\.permission\.[A-Z_]+|NS[A-Za-z]+UsageDescription|"
            r"com\.apple\.security\.[A-Za-z.]+)",
            text,
        ))
        if permissions:
            self.report["mobile_permissions"].append({
                "path": display_path,
                "permissions": sorted(permissions),
            })

    def archive_budget(self, size: int) -> bool:
        return (
            self.archive_entries < self.max_entries
            and 0 <= size <= self.max_entry
            and self.archive_bytes + size <= self.max_archive_total
        )

    def inspect_archive_path(self, path: Path, display_path: str, depth: int) -> None:
        suffix = path.suffix.lower()
        try:
            if zipfile.is_zipfile(path):
                with zipfile.ZipFile(path) as archive:
                    self.inspect_zip(archive, display_path, depth)
            elif tarfile.is_tarfile(path):
                with tarfile.open(path, mode="r:*") as archive:
                    self.inspect_tar(archive, display_path, depth)
            elif suffix in {".7z", ".rar"}:
                self.report["archives"].append({
                    "path": display_path, "format": suffix[1:],
                    "status": "identified_not_opened",
                    "reason": "No external archive library is used.",
                })
                self.report["scan_coverage"]["uninspected_archives"].append({
                    "path": display_path, "reason": f"unsupported_archive_format:{suffix[1:]}",
                })
            elif suffix in {".gz", ".bz2", ".xz"}:
                self.report["archives"].append({
                    "path": display_path, "format": suffix[1:],
                    "status": "identified_not_recursively_inspected",
                    "reason": "Standalone compressed streams are not decompressed.",
                })
                self.report["scan_coverage"]["uninspected_archives"].append({
                    "path": display_path, "reason": "standalone_compressed_stream_not_decompressed",
                })
        except (OSError, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as exc:
            self.error(display_path, "archive_inspection", exc)

    def inspect_archive_bytes(self, data: bytes, display_path: str, depth: int) -> None:
        import io
        try:
            if data.startswith(b"PK"):
                with zipfile.ZipFile(io.BytesIO(data)) as archive:
                    self.inspect_zip(archive, display_path, depth)
            elif data.startswith(b"\x1f\x8b") or (
                len(data) > 262 and data[257:262] == b"ustar"
            ):
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
                    self.inspect_tar(archive, display_path, depth)
        except (OSError, tarfile.TarError, zipfile.BadZipFile, RuntimeError) as exc:
            self.error(display_path, "nested_archive_inspection", exc)

    def inspect_zip(self, archive: zipfile.ZipFile, display_path: str, depth: int) -> None:
        self.report["archives"].append({
            "path": display_path, "format": "zip", "status": "inspected_in_memory",
        })
        for info in archive.infolist():
            if info.is_dir():
                continue
            virtual = f"{display_path}!/{info.filename}"
            if not self.archive_budget(info.file_size):
                self.report["archives"].append({
                    "path": virtual, "status": "entry_skipped_limit",
                    "declared_size_bytes": info.file_size,
                })
                self.report["scan_coverage"]["skipped_files"].append({
                    "path": virtual, "reason": "archive_entry_limit",
                    "declared_size_bytes": info.file_size,
                })
                continue
            try:
                with archive.open(info, "r") as member:
                    data = member.read(self.max_entry + 1)
                if len(data) > self.max_entry:
                    self.report["archives"].append({
                        "path": virtual, "status": "entry_skipped_limit",
                        "reason": "actual_entry_size_exceeded_limit",
                    })
                    self.report["scan_coverage"]["skipped_files"].append({
                        "path": virtual, "reason": "actual_archive_entry_size_exceeded_limit",
                        "limit_bytes": self.max_entry,
                    })
                    continue
                self.archive_entries += 1
                self.archive_bytes += len(data)
                self.scan_file(Path(info.filename), virtual, depth + 1, data)
            except (OSError, RuntimeError, zipfile.BadZipFile) as exc:
                self.error(virtual, "zip_entry_read", exc)

    def inspect_tar(self, archive: tarfile.TarFile, display_path: str, depth: int) -> None:
        self.report["archives"].append({
            "path": display_path, "format": "tar", "status": "inspected_in_memory",
        })
        for member in archive:
            virtual = f"{display_path}!/{member.name}"
            if member.issym() or member.islnk():
                self.report["file_anomalies"].append({
                    "path": virtual, "type": "archive_contains_link",
                })
                continue
            if not member.isfile():
                continue
            if not self.archive_budget(member.size):
                self.report["archives"].append({
                    "path": virtual, "status": "entry_skipped_limit",
                    "declared_size_bytes": member.size,
                })
                self.report["scan_coverage"]["skipped_files"].append({
                    "path": virtual, "reason": "archive_entry_limit",
                    "declared_size_bytes": member.size,
                })
                continue
            try:
                stream = archive.extractfile(member)
                if stream is None:
                    continue
                with stream:
                    data = stream.read(self.max_entry + 1)
                if len(data) > self.max_entry:
                    self.report["archives"].append({
                        "path": virtual, "status": "entry_skipped_limit",
                        "reason": "actual_entry_size_exceeded_limit",
                    })
                    self.report["scan_coverage"]["skipped_files"].append({
                        "path": virtual, "reason": "actual_archive_entry_size_exceeded_limit",
                        "limit_bytes": self.max_entry,
                    })
                    continue
                self.archive_entries += 1
                self.archive_bytes += len(data)
                self.scan_file(Path(member.name), virtual, depth + 1, data)
            except (OSError, tarfile.TarError) as exc:
                self.error(virtual, "tar_entry_read", exc)


PATTERN_CATEGORY_PRIORITY = {
    "destructive_or_system_operations": 0,
    "credential_and_sensitive_data_access": 1,
    "security_evasion": 2,
    "tls_certificate_validation": 3,
    "persistence": 4,
    "download_and_remote_execution": 5,
    "command_execution": 6,
    "obfuscation_and_decoding": 7,
    "data_transmission": 8,
    "network_activity": 9,
}

PATTERN_RULE_PRIORITY = {
    "process_injection_api": 0,
    "file_encryption_apis": 1,
    "disk_operations": 2,
    "private_key_header": 0,
    "credential_store_apis": 1,
    "browser_data_paths": 2,
    "ssh_key_paths": 3,
    "secret_variable_names": 4,
    "disable_defender": 0,
    "security_service_change": 1,
    "firewall_modification": 2,
    "windows_run_key": 0,
    "service_creation": 1,
    "scheduled_task": 2,
    "cron_or_startup": 3,
    "remote_script_pipe": 0,
    "powershell_download": 1,
    "python_http_request": 2,
    "python_subprocess": 0,
    "dynamic_execution": 1,
    "python_os_command": 2,
    "marshal_deserialization": 0,
    "encoded_powershell": 1,
    "base64_decode": 2,
    "websocket_usage": 0,
    "ftp_or_ssh_client": 1,
    "socket_usage": 2,
    "dns_lookup": 3,
    "python_verify_false": 0,
    "python_unverified_context": 1,
    "node_reject_unauthorized_false": 2,
    "android_trust_all": 3,
    "java_trust_all": 4,
    "python_http_post": 0,
    "python_http_put": 1,
    "python_httpx": 2,
    "websocket_send": 3,
    "smtp_client": 4,
}


def finding_priority(key: str, item: dict[str, Any]) -> tuple[Any, ...]:
    """Sort findings so the strongest indicators appear first in each section."""
    path = str(item.get("path", "")).casefold()
    line = item.get("line", 0)

    if key in {"suspicious_patterns", "context_patterns"}:
        return (
            PATTERN_CATEGORY_PRIORITY.get(item.get("category", ""), 99),
            PATTERN_RULE_PRIORITY.get(item.get("matched_pattern", ""), 50),
            path,
            line,
        )
    if key == "executable_files":
        signature = item.get("signature")
        executable_signature = signature not in (None, "ZIP archive", "GZIP archive", "PDF document")
        return (0 if executable_signature else 1, path)
    if key == "file_signature_mismatches":
        executable = item.get("detected_signature") in {
            "PE executable (MZ)", "ELF executable/shared object", "Mach-O 32-bit",
            "Mach-O 64-bit", "Mach-O reversed 32-bit", "Mach-O reversed 64-bit",
            "Java class",
        }
        return (0 if executable else 1, path)
    if key == "suspicious_filenames":
        terms = item.get("matched_terms", [])
        term_order = {
            "backdoor": 0, "stealer": 1, "keylogger": 2,
            "rat (remote access trojan)": 3, "injector": 4,
            "dropper": 5, "payload": 6,
        }
        term_rank = min((term_order.get(term, 50) for term in terms), default=50)
        return (term_rank, path)
    if key == "file_anomalies":
        ranks = {
            "archive_contains_link": 0,
        }
        return (ranks.get(item.get("type", ""), 50), path)
    if key == "context_anomalies":
        return (path, str(item.get("type", "")))
    if key == "dependencies":
        sources = item.get("non_registry_sources", [])
        return (0 if sources else 1, -len(sources), path)
    if key == "archives":
        status_rank = {
            "identified_not_opened": 0,
            "entry_skipped_limit": 1,
            "inspected_in_memory": 2,
            "identified_not_recursively_inspected": 3,
        }
        return (status_rank.get(item.get("status", ""), 50), path)
    if key == "telemetry_indicators":
        return (-len(item.get("matches", [])), path)
    return (path, line)


def prioritize_report(report: dict[str, Any]) -> None:
    """Keep report sections intact while sorting findings by review priority."""
    for key in (
        "executable_files", "file_signature_mismatches", "suspicious_patterns",
        "context_patterns", "suspicious_filenames", "file_anomalies",
        "context_anomalies", "dependencies", "archives", "errors",
        "telemetry_indicators", "mobile_permissions",
    ):
        report[key].sort(key=lambda item: finding_priority(key, item))
    for key in ("urls", "ip_addresses", "hostnames"):
        report["network_indicators"][key].sort()


RISK_SECTIONS = [
    ("EXECUTABLE / BINARY CANDIDATES", "executable_files"),
    ("SIGNATURE / EXTENSION MISMATCHES", "file_signature_mismatches"),
    ("HIGHER-PRIORITY CODE PATTERN MATCHES", "suspicious_patterns"),
    ("ARCHIVE LINK ANOMALIES", "file_anomalies"),
]

CONTEXT_SECTIONS = [
    ("CONTEXTUAL CODE PATTERNS (NOT ALERTS)", "context_patterns"),
    ("WEAK FILENAME INDICATORS", "suspicious_filenames"),
    ("NON-REGISTRY DEPENDENCY SOURCES", "dependencies"),
    ("TELEMETRY SDK HINTS", "telemetry_indicators"),
    ("MOBILE PERMISSIONS / CAPABILITIES", "mobile_permissions"),
    ("ARCHIVE INVENTORY", "archives"),
    ("FILE ANOMALIES / CONTEXT", "context_anomalies"),
]

CAUTION = (
    "WARNING: This is not a guarantee that a project is or is not hacked/compromised. "
    "It reports indicators for skeptical review; findings are not proof of malicious activity. "
    "Context indicators are not alerts. Review reports for sensitive excerpts before sharing."
)


def append_cli_section(lines: list[str], heading: str, items: list[dict[str, Any]]) -> None:
    lines.extend(["", f"{heading} ({len(items)})", "-" * (len(heading) + 8)])
    if not items:
        lines.append("  None.")
        return
    for item in items:
        location = str(item.get("path", "<project>"))
        if "line" in item:
            location += f":{item['line']}"
        lines.append(f"  - {location}")
        for name, value in item.items():
            if name in {
                "path", "line", "excerpt", "pattern", "non_registry_sources", "matches", "permissions",
            }:
                continue
            lines.append(f"      {name}: {json.dumps(value, ensure_ascii=False)}")
        if item.get("excerpt"):
            lines.append(f"      excerpt: {item['excerpt']}")
        for source in item.get("non_registry_sources", []):
            source_location = f"{item.get('path', '<project>')}:{source['line']}"
            lines.append(f"      dependency source at {source_location}: {source['reason']}")
            lines.append(f"        excerpt: {source['excerpt']}")
        for match in item.get("matches", []):
            lines.append(f"      {item.get('path', '<project>')}:{match['line']}: {match['indicator']}")
            lines.append(f"        excerpt: {match['excerpt']}")
        for permission in item.get("permissions", []):
            lines.append(f"      permission/capability: {permission}")


def render_text(report: dict[str, Any]) -> str:
    lines = [
        "STATIC PROJECT INSPECTION REPORT",
        "================================",
        CAUTION,
        "Scanned content was not executed, imported, installed, or invoked.",
        f"Root: {report['scan_metadata']['root']}",
        f"Inspection scope: {report['scan_metadata']['inspection_scope']}",
        f"Started: {report['scan_metadata']['started_at']}",
        f"Finished: {report['scan_metadata'].get('finished_at')}",
        "",
        "STATISTICS",
        "----------",
        json.dumps(report["statistics"], indent=2),
    ]
    for heading, key in RISK_SECTIONS:
        items = report[key]
        lines.extend(["", heading, "-" * len(heading), f"Count: {len(items)}"])
        lines.extend(json.dumps(item, ensure_ascii=False, sort_keys=True) for item in items)

    lines.extend(["", "CONTEXT / INVENTORY (NOT RISK ALERTS)", "===================================="])
    for heading, key in CONTEXT_SECTIONS:
        items = report[key]
        lines.extend(["", heading, "-" * len(heading), f"Count: {len(items)}"])
        lines.extend(json.dumps(item, ensure_ascii=False, sort_keys=True) for item in items)

    append_text_errors = report["errors"]
    lines.extend(["", "SCAN ERRORS", "-----------", f"Count: {len(append_text_errors)}"])
    lines.extend(json.dumps(item, ensure_ascii=False, sort_keys=True) for item in append_text_errors)

    coverage = report["scan_coverage"]
    lines.extend([
        "", "SCAN COVERAGE", "-------------",
        f"Excluded directories: {len(coverage['excluded_directories'])}",
        json.dumps(coverage["excluded_directories"], ensure_ascii=False),
        f"Skipped files: {len(coverage['skipped_files'])}",
        *[json.dumps(item, ensure_ascii=False, sort_keys=True) for item in coverage["skipped_files"]],
        f"Skipped links: {len(coverage['skipped_links'])}",
        *[json.dumps(item, ensure_ascii=False, sort_keys=True) for item in coverage["skipped_links"]],
        f"Uninspected archives: {len(coverage['uninspected_archives'])}",
        *[json.dumps(item, ensure_ascii=False, sort_keys=True) for item in coverage["uninspected_archives"]],
    ])

    network = report["network_indicators"]
    locations = report["network_indicator_locations"]
    lines.extend(["", "NETWORK INDICATORS", "------------------"])
    for label, key in (("URLs", "urls"), ("IP addresses", "ip_addresses"), ("Hostnames", "hostnames")):
        lines.append(f"{label}:")
        for value in network[key]:
            found_at = locations[key].get(value, [])
            places = ", ".join(f"{place['path']}:{place['line']}" for place in found_at)
            lines.append(f"  {value} ({places})")
    return "\n".join(lines) + "\n"


def render_cli(report: dict[str, Any], *, show_context: bool = False) -> str:
    risk_count = sum(len(report[key]) for _, key in RISK_SECTIONS)
    extension_counts = report["statistics"]["extension_counts"]
    script_count = sum(extension_counts.get(ext, 0) for ext in SCRIPT_EXTENSIONS)
    lines = [
        "STATIC PROJECT INSPECTION REPORT",
        "================================",
        CAUTION,
        "Scanned content was not executed, imported, installed, or invoked.",
        "The target is not modified during scanning; report files are written only if you choose to save.",
        f"Target: {report['scan_metadata']['root']}",
        f"Inspection scope: {report['scan_metadata']['inspection_scope']}",
        f"Files scanned: {report['statistics']['files_scanned']}",
        f"Potential risk indicators: {risk_count}",
        f"Higher-priority pattern matches: {len(report['suspicious_patterns'])}",
        f"Executable/binary candidates: {len(report['executable_files'])}",
        f"Script files scanned (not flagged by extension alone): {script_count}",
        f"Errors: {len(report['errors'])}",
    ]
    for heading, key in RISK_SECTIONS:
        append_cli_section(lines, heading, report[key])
    append_cli_section(lines, "SCAN ERRORS", report["errors"])

    network = report["network_indicators"]
    context_summary = report["statistics"]["context_count"]
    lines.extend([
        "", "CONTEXT / INVENTORY (NOT RISK ALERTS)", "====================================",
        f"Contextual code-pattern matches: {context_summary['context_patterns']}",
        f"Filename indicators: {len(report['suspicious_filenames'])}",
        f"Dependency manifests with non-registry sources: {len(report['dependencies'])}",
        f"Telemetry SDK hint files: {len(report['telemetry_indicators'])}",
        f"Mobile permission/capability files: {len(report['mobile_permissions'])}",
        f"Archive records: {len(report['archives'])}",
        f"Contextual file anomalies: {len(report['context_anomalies'])}",
        f"Network indicators: {len(network['urls'])} URLs, {len(network['ip_addresses'])} IPs, "
        f"{len(network['hostnames'])} hostnames",
    ])
    if show_context:
        lines.append("Context details requested with --show-context:")
        for heading, key in CONTEXT_SECTIONS:
            append_cli_section(lines, heading, report[key])
        locations = report["network_indicator_locations"]
        for label, key in (("URL", "urls"), ("IP", "ip_addresses"), ("Hostname", "hostnames")):
            for value in network[key]:
                found_at = locations[key].get(value, [])
                places = ", ".join(f"{item['path']}:{item['line']}" for item in found_at)
                lines.append(f"  {label}: {value} [{places or 'location unavailable'}]")
    else:
        lines.append("Use --show-context to print these lower-confidence details and locations.")

    coverage = report["scan_coverage"]
    lines.extend([
        "", "SCAN COVERAGE", "-------------",
        f"  Excluded directories: {len(coverage['excluded_directories'])}",
    ])
    lines.extend(f"    {path}" for path in coverage["excluded_directories"][:100])
    if len(coverage["excluded_directories"]) > 100:
        lines.append(f"    ... {len(coverage['excluded_directories']) - 100} more (see saved report)")
    lines.append(f"  Skipped files: {len(coverage['skipped_files'])}")
    lines.extend(f"    {json.dumps(item, ensure_ascii=False)}" for item in coverage["skipped_files"][:100])
    if len(coverage["skipped_files"]) > 100:
        lines.append(f"    ... {len(coverage['skipped_files']) - 100} more (see saved report)")
    lines.append(f"  Skipped links: {len(coverage['skipped_links'])}")
    lines.extend(f"    {json.dumps(item, ensure_ascii=False)}" for item in coverage["skipped_links"][:100])
    if len(coverage["skipped_links"]) > 100:
        lines.append(f"    ... {len(coverage['skipped_links']) - 100} more (see saved report)")
    lines.append(f"  Uninspected archives: {len(coverage['uninspected_archives'])}")
    lines.extend(f"    {json.dumps(item, ensure_ascii=False)}" for item in coverage["uninspected_archives"][:100])
    if len(coverage["uninspected_archives"]) > 100:
        lines.append(f"    ... {len(coverage['uninspected_archives']) - 100} more (see saved report)")

    return "\n".join(lines) + "\n"


def absolute_path_from_prompt(prompt: str, *, must_be_directory: bool) -> Path | None:
    while True:
        try:
            raw = input(prompt).strip()
        except EOFError:
            print("No input received; exiting without saving.")
            return None
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
            raw = raw[1:-1].strip()
        if not raw:
            print("Please enter an absolute path.")
            continue
        path = Path(raw).expanduser()
        if not path.is_absolute():
            print("That path is not absolute. Please enter an absolute path.")
            continue
        path = path.resolve()
        if must_be_directory and not path.is_dir():
            print(f"That directory does not exist or is not a directory: {path}")
            continue
        return path


def save_reports(report: dict[str, Any], output: Path) -> None:
    output.mkdir(parents=True, exist_ok=True)
    (output / "report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    (output / "report.txt").write_text(render_text(report), encoding="utf-8")
    (output / "extracted_urls.txt").write_text(
        "\n".join(report["network_indicators"]["urls"]) + "\n", encoding="utf-8"
    )
    (output / "extracted_ips.txt").write_text(
        "\n".join(report["network_indicators"]["ip_addresses"]) + "\n", encoding="utf-8"
    )
    (output / "extracted_hosts.txt").write_text(
        "\n".join(report["network_indicators"]["hostnames"]) + "\n", encoding="utf-8"
    )


def choose_scan_scope() -> bool | None:
    print("\nChoose inspection scope:")
    print("  F - Focused: skip common dependency and generated build folders (recommended)")
    print("  E - Extensive: include those folders too (may take much longer)")
    print("Focused examples: node_modules, vendor, Pods, Carthage, SourcePackages, venvs, build/dist/target.")
    print("Both modes skip repository metadata and small transient caches.")
    while True:
        try:
            choice = input("Choose F or E [F]: ").strip().casefold()
        except EOFError:
            print("No scope selected; exiting without scanning.")
            return None
        if choice in {"", "f", "focused", "1"}:
            return False
        if choice in {"e", "extensive", "2"}:
            return True
        print("Please enter F for focused or E for extensive.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Statically inspect a project for potentially suspicious content."
    )
    parser.add_argument("--exclude", action="append", default=[])
    parser.add_argument(
        "--show-context", action="store_true",
        help="Print lower-confidence context indicators and their locations in the CLI report.",
    )
    parser.add_argument(
        "--scan-scanner", action="store_true",
        help="Include this scanner's own source file if it is inside the target directory.",
    )
    parser.add_argument("--max-file-mb", type=int, default=20)
    parser.add_argument("--max-archive-entry-mb", type=int, default=10)
    parser.add_argument("--max-archive-total-mb", type=int, default=100)
    parser.add_argument("--max-archive-entries", type=int, default=5000)
    parser.add_argument("--max-archive-depth", type=int, default=2)
    args = parser.parse_args()

    if min(args.max_file_mb, args.max_archive_entry_mb,
           args.max_archive_total_mb, args.max_archive_entries) <= 0:
        parser.error("File, archive, and entry limits must be positive.")
    if args.max_archive_depth < 0:
        parser.error("--max-archive-depth cannot be negative.")

    print(CAUTION)
    print("This scanner only inspects content; it does not execute the target project.\n")
    root = absolute_path_from_prompt("Enter the absolute path of the project to inspect: ", must_be_directory=True)
    if root is None:
        return 0
    extensive = choose_scan_scope()
    if extensive is None:
        return 0
    args.root = root
    args.extensive = extensive
    # Keep the legacy default report directory excluded if it already exists in the target.
    args.output = root / "security_report"

    scanner = Scanner(args)
    selected_scope = "extensive" if extensive else "focused"
    print(f"\nScanning ({selected_scope} inspection): {root}")
    report = scanner.run()
    prioritize_report(report)
    print()
    print(render_cli(report, show_context=args.show_context), end="")

    while True:
        try:
            choice = input("\nPress Enter to close without saving, or S to save reports: ").strip().lower()
        except EOFError:
            print("\nClosing without saving.")
            return 0
        if choice == "":
            print("Closing without saving.")
            return 0
        if choice == "s":
            break
        print("Please press Enter to close without saving, or S to save reports.")

    output = absolute_path_from_prompt(
        "Enter the absolute path of the folder where the reports should be saved: ",
        must_be_directory=False,
    )
    if output is None:
        return 0
    try:
        save_reports(report, output)
    except OSError as exc:
        print(f"Could not write reports to {output}: {exc}", file=sys.stderr)
        return 2
    print(f"Reports saved to: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
