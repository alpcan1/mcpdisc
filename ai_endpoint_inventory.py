#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ai_endpoint_inventory.py - Endpoint uzerindeki yapay zeka araclari / ozellikleri / agent posture envanteri (v2)

Tek dosyadir; MCP kesif cekirdegi (onceki mcp_discovery.py) bu dosyanin icindedir. Bolumler:

  tools        : Kurulu AI CLI'lari, masaustu uygulamalari, npm/pip paketleri, IDE eklentileri, JetBrains pluginleri
  browser      : Tarayici AI eklentileri (izin analizi), native messaging host'lar, Firefox addon'lari
  agents       : Agent izin posture'i (Claude Code, Codex, Gemini CLI, Cursor, Cline/Roo, Copilot, Continue, Aider,
                 Open Interpreter, Goose, OpenClaw...), bypass/auto-approve, sandbox, ozel LLM endpoint, hesap alani
  rules        : CLAUDE.md / AGENTS.md / .cursorrules / copilot-instructions vb. kural dosyalarinda gizli unicode,
                 supheli talimat, encode edilmis icerik (rules-file backdoor)
  persistence  : Agent hook'lari, skill/plugin dizinleri, AI binary'si calistiran zamanlanmis gorevler / launchd / cron / systemd
  skills       : Skill klasorlerindeki her dosyanin ham bayttan tam SHA-256'si, klasor ozeti (digest), script/ikili dosya tespiti ve
                 supheli kod taramasi; --approved-skills ile onayli liste karsilastirmasi (onaysiz / degismis)
  credentials  : Token store dosyalari ve izinleri, shell rc / .env / process env icindeki AI API anahtarlari (maskeli)
  runtimes     : Lokal LLM runtime'lari (Ollama, LM Studio, vLLM, Open WebUI, Jan, llama.cpp...), dinleyen portlar,
                 0.0.0.0 bind, auth'suz API, model dosyalari (pickle formati riski)
  os           : OS seviyesi AI ozellikleri (Windows Copilot/Recall, macOS Apple Intelligence)
  data         : Agent transkript / oturum verisi (KVKK veri yerlesimi) ve istege bagli PII taramasi (TCKN, IBAN, kart no)
  mcp          : MCP istemci konfigleri, sunucular, gomulu secret'lar, calisan prosesler/portlar, risk puani
  opencode     : OpenCode derin denetim (V1+V2 konfig): surum/zafiyet, izin posture'i, share, sunucu (serve/web/servis) maruziyeti,
                 saglayici/endpoint/anahtar, MCP, plugin/tool/agent/command, proje konfigleri, auth deposu, oturum verisi + paylasimlar

Tum bulgular tek bir finding modeline normalize edilir:
  id, severity, title, evidence, user, path, owasp_agentic, owasp_llm, atlas, remediation

Ciktilar: JSON (tam rapor), findings.csv, findings.ndjson (SIEM), inventory.csv (bilesen listesi), opsiyonel CEF, HTTP POST.
Sadece standart kutuphane. Python 3.8+. Windows / macOS / Linux.

Kullanim:
  python ai_endpoint_inventory.py                              # varsayilan: tum bolumler, pasif
  python ai_endpoint_inventory.py --all-users --scan-projects --pii-scan --probe
  python ai_endpoint_inventory.py --sections agents,rules,credentials
  python ai_endpoint_inventory.py --sections mcp --scan-projects --probe        # yalnizca MCP kesfi (onceki mcp_discovery.py'nin isi)
  python ai_endpoint_inventory.py --approved-tools approved.txt --corp-domains kkb.com.tr
  python ai_endpoint_inventory.py --post-url https://collector/ai-inventory --cef
  python ai_endpoint_inventory.py --opencode-only --scan-projects --probe --pii-scan --oc-allowed-providers anthropic,azure
  python ai_endpoint_inventory.py --sections skills --export-skills-baseline onayli_skills.json   # referans makinede onayli liste uret
  python ai_endpoint_inventory.py --approved-skills onayli_skills.json                            # diger cihazlarda karsilastir
"""

import argparse
import csv
import datetime
import getpass
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple


VERSION = "2.2.1"
SCHEMA_VERSION = "2.2"
HOME_ME = os.path.expanduser("~")


# =========================================================================== #
# MCP kesif cekirdegi (onceki mcp_discovery.py): secret tespiti, konfig yerleri ve ayristirma, proses/port taramasi,
# MCP yetenek envanteri (initialize + tools/resources/prompts), risk puanlamasi. Diger bolumler de bu yardimcilari kullanir.
# =========================================================================== #
MCP_DISCOVERY_VERSION = "1.1.2"
IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
IS_LINUX = platform.system() == "Linux"

# --------------------------------------------------------------------------- #
# Secret tespit kurallari
# --------------------------------------------------------------------------- #

# Anahtar adi uzerinden suphe (env / header / arg isimleri)
SENSITIVE_KEY_RE = re.compile(
    r"(token|secret|passw(or)?d|passwd|pwd|api[_-]?key|apikey|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|credential|auth|bearer|session|cookie|"
    r"connection[_-]?string|dsn|license[_-]?key|webhook|signing[_-]?key|"
    r"aws_secret|azure_|gcp_|service_account|pat\b|oauth)",
    re.IGNORECASE,
)

# Deger uzerinden bilinen secret formatlari
SECRET_VALUE_PATTERNS = [
    ("OpenAI API key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9\-_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abpors]-[A-Za-z0-9\-]{10,}\b")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[A-Za-z0-9]+")),
    ("AWS access key id", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("AWS secret key", re.compile(r"(?i)aws.{0,20}?['\"]?[A-Za-z0-9/+=]{40}['\"]?")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Google OAuth", re.compile(r"\b[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com\b")),
    ("Azure/MS client secret", re.compile(r"\b[A-Za-z0-9~._\-]{3}8Q~[A-Za-z0-9~._\-]{30,}\b")),
    ("Stripe key", re.compile(r"\b(sk|rk|pk)_(live|test)_[A-Za-z0-9]{20,}\b")),
    ("Twilio", re.compile(r"\bSK[0-9a-fA-F]{32}\b")),
    ("SendGrid", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("Hugging Face", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("Notion", re.compile(r"\b(secret_|ntn_)[A-Za-z0-9]{40,}\b")),
    ("Atlassian/Jira token", re.compile(r"\bATATT3[A-Za-z0-9_\-=]{50,}\b")),
    ("Databricks", re.compile(r"\bdapi[0-9a-f]{32}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Basic auth in URL", re.compile(r"[a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+:[^/\s:@]+@")),
    ("Bearer header", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_\-\.=]{16,}")),
    ("DB connection string", re.compile(r"(?i)\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|mssql|amqp|sqlserver)://[^\s'\"]+")),
    ("Generic hex secret (>=32)", re.compile(r"\b[0-9a-fA-F]{32,}\b")),
    ("Generic base64 secret (>=40)", re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")),
]

# ${VAR} / $VAR / %VAR% biçiminde ortam degiskeni referansi -> literal secret degil
ENV_REF_RE = re.compile(r"^\s*(\$\{[A-Za-z_][A-Za-z0-9_]*(:-.*)?\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%)\s*$")
# OpenCode tarzi yerine koyma: {env:VAR} ve {file:yol}
SUBST_RE = re.compile(r"\{(env|file):[^{}]+\}")
AUTH_SCHEME_WORDS = {"", "bearer", "basic", "token", "apikey", "api-key", "key"}


def expand_refs(value: Any) -> str:
    """Calisma zamaninda ${VAR}/%VAR% ve OpenCode {env:VAR} / {file:yol} referanslarini coz (sadece --enumerate icin)."""
    s = os.path.expandvars(str(value))

    def _sub(m):
        kind, _, ref = m.group(0)[1:-1].partition(":")
        if kind == "env":
            return os.environ.get(ref.strip(), "")
        try:
            with open(os.path.expanduser(ref.strip()), "r", encoding="utf-8", errors="replace") as f:
                return f.read().strip()
        except Exception:
            return ""
    return SUBST_RE.sub(_sub, s)

# Dosya yolu gibi gorunen degerler (key dosyasi, service account json vb.)
KEYFILE_RE = re.compile(r"(?i)\.(pem|key|p12|pfx|jks|json)$|id_(rsa|ed25519|ecdsa)|service[_-]?account|credentials")

# Riskli / yuksek yetkili arac isimleri (enumerate sonucu icin)
DANGEROUS_TOOL_RE = re.compile(
    r"(?i)(exec|execute|run[_-]?command|shell|bash|powershell|cmd|terminal|"
    r"write[_-]?file|delete|remove|rm\b|unlink|drop|truncate|"
    r"send[_-]?(mail|email|message)|transfer|payment|deploy|sudo|chmod|chown|"
    r"eval|spawn|subprocess|kill|format|wipe|git[_-]?push|force)"
)

# Riskli calistirma komutlari (stdio)
RISKY_COMMAND_RE = re.compile(r"(?i)\b(npx|uvx|pipx|bunx|dnx|docker|sh|bash|cmd(\.exe)?|powershell(\.exe)?|pwsh)\b")

# Yerel olmayan URL
LOCAL_HOST_RE = re.compile(r"^(https?|wss?)://(localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(:\d+)?(/|$)", re.IGNORECASE)

# --------------------------------------------------------------------------- #
# Yardimcilar
# --------------------------------------------------------------------------- #

def log(msg: str, quiet: bool = False):
    if not quiet:
        print(msg, file=sys.stderr, flush=True)


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
# Yalnizca gercek loopback: "localhost", 127.x.x.x, ::1. "127.ornek.com" ya da "localhost.ornek.com" gibi alan adlari loopback DEGILDIR.
LOOPBACK_HOST_RE = re.compile(r"^(localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1)$", re.I)


def open_url(req: urllib.request.Request, timeout: float):
    """urlopen karsiligi. Loopback adreslerine (127.x, localhost, ::1) giden istekler sistem/ortam proxy'sine gonderilmez:
    aksi halde yerel port yoklamasi proxy sunucusuna gider, sonuc yanlis cikar ve yerel adresler proxy kayitlarina duser."""
    host = urllib.parse.urlsplit(req.full_url).hostname or ""
    if LOOPBACK_HOST_RE.match(host):
        return _DIRECT_OPENER.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)


def mask(value: str, keep: int = 4) -> str:
    """Secret degerini maskele; raporda tam deger asla yazilmaz."""
    if value is None:
        return ""
    s = str(value)
    if len(s) <= keep * 2:
        return "*" * len(s)
    return s[:keep] + "*" * min(len(s) - keep * 2, 16) + s[-keep:]


def sha256_short(value: str) -> str:
    return hashlib.sha256(str(value).encode("utf-8", "ignore")).hexdigest()[:16]


def file_sha256(path: str) -> Optional[str]:
    """Dosyanin ham baytlari uzerinden tam SHA-256 (sha256sum / Get-FileHash ile ayni deger); okunamazsa None."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def safe_read(path: str, max_bytes: int = 5_000_000) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(max_bytes)
    except Exception:
        return None


def parse_json_lenient(text: str) -> Optional[Any]:
    """JSONC (yorumlu JSON) ve trailing comma toleransli parse."""
    if text is None:
        return None
    try:
        return json.loads(text)
    except Exception:
        pass
    # Yorumlari (string icindekilere dokunmadan) ve trailing comma'lari temizle
    out, i, n, in_str, esc = [], 0, len(text), False, False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            i += 1
        elif c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    nc = "".join(out)
    out, i, n, in_str, esc = [], 0, len(nc), False, False
    while i < n:  # string disindaki trailing comma'lari at
        c = nc[i]
        if in_str:
            out.append(c)
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif c == ",":
            j = i + 1
            while j < n and nc[j] in " \t\r\n":
                j += 1
            if not (j < n and nc[j] in "}]"):
                out.append(c)
        else:
            out.append(c)
        i += 1
    cleaned = "".join(out)
    try:
        return json.loads(cleaned)
    except Exception:
        return None


def _toml_value(v: str) -> Any:
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1].replace('\\"', '"').replace("\\\\", "\\") if v[0] == '"' else v[1:-1]
    if v in ("true", "false"):
        return v == "true"
    if v.startswith("["):
        items, buf, depth, q = [], "", 0, ""
        for ch in v[1:v.rfind("]")]:
            if q:
                buf += ch
                q = "" if ch == q else q
            elif ch in "\"'":
                q = ch
                buf += ch
            elif ch in "[{":
                depth += 1
                buf += ch
            elif ch in "]}":
                depth -= 1
                buf += ch
            elif ch == "," and depth == 0:
                items.append(buf)
                buf = ""
            else:
                buf += ch
        items.append(buf)
        return [_toml_value(x) for x in items if x.strip()]
    if v.startswith("{"):
        out: Dict[str, Any] = {}
        for part in re.findall(r"""([A-Za-z0-9_\-."']+)\s*=\s*("[^"]*"|'[^']*'|\[[^\]]*\]|[^,}]+)""", v[1:v.rfind("}")]):
            out[part[0].strip().strip("\"'")] = _toml_value(part[1])
        return out
    try:
        return int(v.replace("_", ""))
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return v


def _toml_strip_comment(line: str) -> str:
    q = ""
    for i, ch in enumerate(line):
        if q:
            q = "" if ch == q else q
        elif ch in "\"'":
            q = ch
        elif ch == "#":
            return line[:i]
    return line


def _parse_toml_min(text: str) -> Dict[str, Any]:
    """tomllib/tomli yoksa (Python < 3.11) kullanilan sade TOML okuyucu: tablolar, noktalı anahtarlar, string/sayi/bool, diziler, satir ici tablolar."""
    key_part = re.compile(r"""\s*("[^"]*"|'[^']*'|[^.\s]+)\s*(?:\.|$)""")

    def path(expr: str) -> List[str]:
        return [m.group(1).strip("\"'") for m in key_part.finditer(expr.strip())]

    root: Dict[str, Any] = {}
    cur = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = _toml_strip_comment(lines[i]).strip()
        i += 1
        if not line:
            continue
        m = re.match(r"^\[\[(.+)\]\]$", line)
        if m:  # tablo dizisi
            keys = path(m.group(1))
            node = root
            for k in keys[:-1]:
                node = node.setdefault(k, {})
            node.setdefault(keys[-1], []).append({})
            cur = node[keys[-1]][-1]
            continue
        m = re.match(r"^\[(.+)\]$", line)
        if m:
            cur = root
            for k in path(m.group(1)):
                nxt = cur.setdefault(k, {})
                cur = nxt if isinstance(nxt, dict) else {}
            continue
        if "=" not in line:
            continue
        m = re.match(r"""^((?:"[^"]*"|'[^']*'|[^=])+?)\s*=\s*(.*)$""", line)
        if not m:
            continue
        k, v = m.group(1), m.group(2)
        if v.startswith(('"""', "'''")) and v.count(v[:3]) < 2:  # cok satirli string
            q3, buf = v[:3], [v[3:]]
            while i < len(lines) and q3 not in lines[i]:
                buf.append(lines[i])
                i += 1
            if i < len(lines):
                buf.append(lines[i].split(q3)[0])
                i += 1
            val: Any = "\n".join(buf)
        else:
            while v.count("[") > v.count("]") and i < len(lines):  # cok satirli dizi
                v += " " + _toml_strip_comment(lines[i]).strip()
                i += 1
            val = _toml_value(v)
        keys = path(k)
        node = cur
        for kk in keys[:-1]:
            node = node.setdefault(kk, {})
        if keys:
            node[keys[-1]] = val
    return root


def parse_toml(text: str) -> Optional[Any]:
    if text is None:
        return None
    try:
        import tomllib  # py3.11+
        return tomllib.loads(text)
    except ImportError:
        pass
    except Exception:
        return None
    try:
        import tomli  # type: ignore
        return tomli.loads(text)
    except ImportError:
        pass
    except Exception:
        return None
    try:
        return _parse_toml_min(text)
    except Exception:
        return None


def parse_yaml_naive(text: str) -> Optional[Any]:
    """PyYAML varsa kullan, yoksa None (dosya 'bulundu' olarak raporlanir)."""
    try:
        import yaml  # type: ignore
        return yaml.safe_load(text)
    except Exception:
        return None


def file_perms(path: str) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    try:
        st = os.stat(path)
        info["size"] = st.st_size
        info["mtime"] = datetime.datetime.fromtimestamp(st.st_mtime).isoformat()
        if not IS_WIN:
            mode = stat.S_IMODE(st.st_mode)
            info["mode"] = oct(mode)
            info["world_readable"] = bool(mode & stat.S_IROTH)
            info["group_readable"] = bool(mode & stat.S_IRGRP)
            try:
                import pwd
                info["owner"] = pwd.getpwuid(st.st_uid).pw_name
            except Exception:
                info["owner"] = st.st_uid
        else:
            # icacls ile basit kontrol
            try:
                out = subprocess.run(["icacls", path], capture_output=True, text=True, timeout=5).stdout
                info["acl"] = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith("Successfully")]
                info["world_readable"] = bool(re.search(r"(Everyone|Users|Authenticated Users|BUILTIN\\Users)", out))
            except Exception:
                pass
    except Exception as e:
        info["error"] = str(e)
    return info


def expand(p: str, home: str) -> str:
    p = p.replace("~", home, 1) if p.startswith("~") else p
    return os.path.expandvars(p)


# --------------------------------------------------------------------------- #
# Bilinen MCP istemci konfigurasyon yerleri
# --------------------------------------------------------------------------- #

def known_config_locations(home: str) -> List[Tuple[str, str, str]]:
    """(client_name, path_pattern, format) listesi. glob desteklenir."""
    locs: List[Tuple[str, str, str]] = []

    if IS_WIN:
        appdata = os.environ.get("APPDATA") or os.path.join(home, "AppData", "Roaming")
        localapp = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        # Baska kullanici profili taraniyorsa APPDATA env'i yanlis olur -> home uzerinden kur
        if not appdata.lower().startswith(home.lower()):
            appdata = os.path.join(home, "AppData", "Roaming")
            localapp = os.path.join(home, "AppData", "Local")
        locs += [
            ("Claude Desktop", os.path.join(appdata, "Claude", "claude_desktop_config.json"), "json"),
            ("Claude Desktop Extensions", os.path.join(appdata, "Claude", "Claude Extensions", "*", "manifest.json"), "mcpb"),
            ("Claude Desktop Extensions (settings)", os.path.join(appdata, "Claude", "Claude Extensions Settings", "*.json"), "json"),
            ("VS Code (user mcp.json)", os.path.join(appdata, "Code", "User", "mcp.json"), "vscode"),
            ("VS Code (settings.json)", os.path.join(appdata, "Code", "User", "settings.json"), "vscode-settings"),
            ("VS Code Insiders (mcp.json)", os.path.join(appdata, "Code - Insiders", "User", "mcp.json"), "vscode"),
            ("Cline", os.path.join(appdata, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json"),
            ("Roo Code", os.path.join(appdata, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json"),
            ("Kilo Code", os.path.join(appdata, "Code", "User", "globalStorage", "kilocode.kilo-code", "settings", "mcp_settings.json"), "json"),
            ("Cursor (global)", os.path.join(home, ".cursor", "mcp.json"), "json"),
            ("Windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json"), "json"),
            ("Zed", os.path.join(appdata, "Zed", "settings.json"), "zed"),
            ("Continue", os.path.join(home, ".continue", "config.json"), "continue"),
            ("Continue (yaml)", os.path.join(home, ".continue", "config.yaml"), "yaml"),
            ("Codex CLI", os.path.join(home, ".codex", "config.toml"), "codex"),
            ("Gemini CLI", os.path.join(home, ".gemini", "settings.json"), "json"),
            ("LM Studio", os.path.join(home, ".lmstudio", "mcp.json"), "json"),
            ("Amazon Q", os.path.join(home, ".aws", "amazonq", "mcp.json"), "json"),
            ("Goose", os.path.join(appdata, "Block", "goose", "config", "config.yaml"), "yaml"),
            ("Warp", os.path.join(localapp, "warp", "Warp", "data", "mcp.json"), "json"),
            ("JetBrains (AI Assistant)", os.path.join(appdata, "JetBrains", "*", "options", "mcp*.xml"), "raw"),
            ("Claude Code (global)", os.path.join(home, ".claude.json"), "claude-code"),
            ("Claude Code (settings)", os.path.join(home, ".claude", "settings.json"), "json"),
            ("Claude Code (settings local)", os.path.join(home, ".claude", "settings.local.json"), "json"),
            ("Copilot CLI", os.path.join(home, ".copilot", "mcp-config.json"), "json"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "opencode.json"), "opencode"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "opencode.jsonc"), "opencode"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "config.json"), "opencode"),
            ("OpenCode (eski)", os.path.join(home, ".local", "share", "opencode", "opencode.jsonc"), "opencode"),
            ("5ire", os.path.join(appdata, "5ire", "mcp.json"), "json"),
            ("Witsy", os.path.join(appdata, "Witsy", "settings.json"), "raw"),
            ("ChatGPT Desktop", os.path.join(localapp, "Packages", "OpenAI.ChatGPT*", "LocalState", "*mcp*"), "raw"),
        ]
    else:
        if IS_MAC:
            app_support = os.path.join(home, "Library", "Application Support")
            locs += [
                ("Claude Desktop", os.path.join(app_support, "Claude", "claude_desktop_config.json"), "json"),
                ("Claude Desktop Extensions", os.path.join(app_support, "Claude", "Claude Extensions", "*", "manifest.json"), "mcpb"),
                ("Claude Desktop Extensions (settings)", os.path.join(app_support, "Claude", "Claude Extensions Settings", "*.json"), "json"),
                ("VS Code (user mcp.json)", os.path.join(app_support, "Code", "User", "mcp.json"), "vscode"),
                ("VS Code (settings.json)", os.path.join(app_support, "Code", "User", "settings.json"), "vscode-settings"),
                ("VS Code Insiders (mcp.json)", os.path.join(app_support, "Code - Insiders", "User", "mcp.json"), "vscode"),
                ("Cline", os.path.join(app_support, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json"),
                ("Roo Code", os.path.join(app_support, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json"),
                ("Kilo Code", os.path.join(app_support, "Code", "User", "globalStorage", "kilocode.kilo-code", "settings", "mcp_settings.json"), "json"),
                ("Zed", os.path.join(home, ".config", "zed", "settings.json"), "zed"),
                ("Goose", os.path.join(home, ".config", "goose", "config.yaml"), "yaml"),
                ("Warp", os.path.join(home, ".warp", "mcp.json"), "json"),
                ("JetBrains (AI Assistant)", os.path.join(app_support, "JetBrains", "*", "options", "mcp*.xml"), "raw"),
                ("5ire", os.path.join(app_support, "5ire", "mcp.json"), "json"),
                ("ChatGPT Desktop", os.path.join(app_support, "com.openai.chat", "*mcp*"), "raw"),
                ("Raycast", os.path.join(app_support, "com.raycast.macos", "*mcp*"), "raw"),
            ]
        else:  # Linux
            cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
            if not cfg.startswith(home):
                cfg = os.path.join(home, ".config")
            locs += [
                ("Claude Desktop", os.path.join(cfg, "Claude", "claude_desktop_config.json"), "json"),
                ("Claude Desktop Extensions", os.path.join(cfg, "Claude", "Claude Extensions", "*", "manifest.json"), "mcpb"),
                ("VS Code (user mcp.json)", os.path.join(cfg, "Code", "User", "mcp.json"), "vscode"),
                ("VS Code (settings.json)", os.path.join(cfg, "Code", "User", "settings.json"), "vscode-settings"),
                ("VS Code Insiders (mcp.json)", os.path.join(cfg, "Code - Insiders", "User", "mcp.json"), "vscode"),
                ("Cline", os.path.join(cfg, "Code", "User", "globalStorage", "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"), "json"),
                ("Roo Code", os.path.join(cfg, "Code", "User", "globalStorage", "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"), "json"),
                ("Kilo Code", os.path.join(cfg, "Code", "User", "globalStorage", "kilocode.kilo-code", "settings", "mcp_settings.json"), "json"),
                ("Zed", os.path.join(cfg, "zed", "settings.json"), "zed"),
                ("Goose", os.path.join(cfg, "goose", "config.yaml"), "yaml"),
                ("Warp", os.path.join(home, ".warp", "mcp.json"), "json"),
                ("JetBrains (AI Assistant)", os.path.join(cfg, "JetBrains", "*", "options", "mcp*.xml"), "raw"),
                ("5ire", os.path.join(cfg, "5ire", "mcp.json"), "json"),
            ]
        # Unix ortak
        locs += [
            ("Cursor (global)", os.path.join(home, ".cursor", "mcp.json"), "json"),
            ("Windsurf", os.path.join(home, ".codeium", "windsurf", "mcp_config.json"), "json"),
            ("Continue", os.path.join(home, ".continue", "config.json"), "continue"),
            ("Continue (yaml)", os.path.join(home, ".continue", "config.yaml"), "yaml"),
            ("Codex CLI", os.path.join(home, ".codex", "config.toml"), "codex"),
            ("Gemini CLI", os.path.join(home, ".gemini", "settings.json"), "json"),
            ("LM Studio", os.path.join(home, ".lmstudio", "mcp.json"), "json"),
            ("Amazon Q", os.path.join(home, ".aws", "amazonq", "mcp.json"), "json"),
            ("Claude Code (global)", os.path.join(home, ".claude.json"), "claude-code"),
            ("Claude Code (settings)", os.path.join(home, ".claude", "settings.json"), "json"),
            ("Claude Code (settings local)", os.path.join(home, ".claude", "settings.local.json"), "json"),
            ("Copilot CLI", os.path.join(home, ".copilot", "mcp-config.json"), "json"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "opencode.json"), "opencode"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "opencode.jsonc"), "opencode"),
            ("OpenCode", os.path.join(home, ".config", "opencode", "config.json"), "opencode"),
            ("OpenCode (eski)", os.path.join(home, ".local", "share", "opencode", "opencode.jsonc"), "opencode"),
            ("Aider", os.path.join(home, ".aider.conf.yml"), "yaml"),
            ("mcp-cli / generic", os.path.join(home, ".mcp.json"), "json"),
            ("Claude Code (~/.mcp.json)", os.path.join(home, ".mcp.json"), "json"),
        ]
    return locs


# Proje dizinlerinde aranacak dosya adlari (--scan-projects)
PROJECT_CONFIG_NAMES = [
    ("opencode.json", "opencode", "OpenCode (proje)"),
    ("opencode.jsonc", "opencode", "OpenCode (proje)"),
    (os.path.join(".opencode", "opencode.json"), "opencode", "OpenCode (proje)"),
    (os.path.join(".opencode", "opencode.jsonc"), "opencode", "OpenCode (proje)"),
    (".mcp.json", "json", "Claude Code (proje)"),
    (os.path.join(".cursor", "mcp.json"), "json", "Cursor (proje)"),
    (os.path.join(".vscode", "mcp.json"), "vscode", "VS Code (proje)"),
    (os.path.join(".claude", "settings.json"), "json", "Claude Code (proje settings)"),
    (os.path.join(".claude", "settings.local.json"), "json", "Claude Code (proje settings local)"),
    (os.path.join(".windsurf", "mcp.json"), "json", "Windsurf (proje)"),
    (os.path.join(".gemini", "settings.json"), "json", "Gemini CLI (proje)"),
    (os.path.join(".codex", "config.toml"), "codex", "Codex CLI (proje)"),
    (os.path.join(".roo", "mcp.json"), "json", "Roo Code (proje)"),
    (os.path.join(".kiro", "settings", "mcp.json"), "json", "Kiro (proje)"),
    (os.path.join(".amazonq", "mcp.json"), "json", "Amazon Q (proje)"),
    ("mcp.json", "json", "Generic mcp.json"),
    ("mcp_config.json", "json", "Generic mcp_config.json"),
]

SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "__pycache__", ".cache", "Library", "AppData",
             ".npm", ".cargo", ".rustup", "site-packages", "dist", "build", ".Trash", "$RECYCLE.BIN"}


# --------------------------------------------------------------------------- #
# Konfigurasyon parse: her formattan ortak server modeline
# --------------------------------------------------------------------------- #

def normalize_server(name: str, raw: Any, client: str, source: str, scope: str = "user") -> Optional[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return None
    cmd = raw.get("command")
    args = raw.get("args") or []
    if isinstance(args, str):
        args = args.split()
    if isinstance(cmd, list):  # OpenCode: "command": ["npx", "-y", "pkg"]
        args = [str(a) for a in cmd[1:]] + (list(args) if isinstance(args, list) else [])
        cmd = str(cmd[0]) if cmd else None
    url = raw.get("url") or raw.get("serverUrl") or raw.get("endpoint") or raw.get("httpUrl")
    transport = raw.get("type") or raw.get("transport") or raw.get("transportType")
    if str(transport).lower() == "local":
        transport = "stdio"
    elif str(transport).lower() in ("remote", "streamable-http", "streamablehttp", "streamable_http"):
        transport = "sse" if url and str(url).rstrip("/").endswith("/sse") else "http"
    if not transport:
        if url:
            transport = "sse" if str(url).rstrip("/").endswith("/sse") else "http"
        elif cmd:
            transport = "stdio"
        else:
            transport = "unknown"
    env = raw.get("env") or raw.get("environment") or {}
    headers = raw.get("headers") or raw.get("requestInit", {}).get("headers", {}) if isinstance(raw.get("requestInit"), dict) else raw.get("headers") or {}
    disabled = bool(raw.get("disabled") or raw.get("enabled") is False)
    # Codex: command + args; VS Code: inputs ile ${input:...}
    return {
        "name": str(name),
        "client": client,
        "source_file": source,
        "scope": scope,
        "transport": str(transport).lower(),
        "command": cmd,
        "args": [str(a) for a in args] if isinstance(args, list) else [],
        "url": url,
        "env": env if isinstance(env, dict) else {},
        "headers": headers if isinstance(headers, dict) else {},
        "cwd": raw.get("cwd"),
        "disabled": disabled,
        "always_allow": raw.get("alwaysAllow") or raw.get("autoApprove") or raw.get("trust"),
        "raw_keys": sorted(list(raw.keys())),
    }


def extract_servers_from_dict(data: Any, client: str, source: str, fmt: str) -> List[Dict[str, Any]]:
    servers: List[Dict[str, Any]] = []
    if not isinstance(data, dict):
        return servers

    def add_map(m: Any, scope: str = "user"):
        if isinstance(m, dict):
            for n, r in m.items():
                s = normalize_server(n, r, client, source, scope)
                if s:
                    servers.append(s)
        elif isinstance(m, list):  # Continue: liste formati
            for r in m:
                if isinstance(r, dict):
                    s = normalize_server(r.get("name") or r.get("id") or "unnamed", r, client, source, scope)
                    if s:
                        servers.append(s)

    if fmt in ("json", "vscode", "claude-code", "opencode", "continue", "codex", "yaml", "zed", "vscode-settings"):
        # Genel anahtarlar
        for key in ("mcpServers", "mcp_servers", "servers", "mcp", "context_servers", "mcpServerConfigs"):
            v = data.get(key)
            if key == "mcp" and isinstance(v, dict) and "servers" in v:
                add_map(v.get("servers"))
            elif key == "mcp" and isinstance(v, dict) and not any(isinstance(x, dict) and ("command" in x or "url" in x) for x in v.values()):
                continue
            else:
                add_map(v)
        # Continue: experimental.modelContextProtocolServers
        exp = data.get("experimental")
        if isinstance(exp, dict):
            add_map(exp.get("modelContextProtocolServers"))
        # Claude Code: projects.<path>.mcpServers
        projects = data.get("projects")
        if isinstance(projects, dict):
            for ppath, pconf in projects.items():
                if isinstance(pconf, dict) and isinstance(pconf.get("mcpServers"), dict):
                    for n, r in pconf["mcpServers"].items():
                        s = normalize_server(n, r, client, source, scope="project:" + str(ppath))
                        if s:
                            servers.append(s)
        # Claude Code settings: enabledMcpjsonServers / disabledMcpjsonServers
        # Gemini: mcpServers (zaten)
    if fmt == "mcpb":
        # Claude Desktop extension manifest (.mcpb / .dxt)
        srv = data.get("server")
        if isinstance(srv, dict):
            mc = srv.get("mcp_config") or {}
            s = normalize_server(data.get("name") or "extension", mc, client, source, "extension")
            if s:
                s["extension_meta"] = {
                    "display_name": data.get("display_name"),
                    "version": data.get("version"),
                    "author": (data.get("author") or {}).get("name") if isinstance(data.get("author"), dict) else data.get("author"),
                    "user_config_keys": list((data.get("user_config") or {}).keys()),
                    "tools": [t.get("name") for t in data.get("tools") or [] if isinstance(t, dict)],
                }
                servers.append(s)
    return servers


def parse_config_file(path: str, client: str, fmt: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Dosyayi parse et; (servers, file_record) dondur."""
    rec: Dict[str, Any] = {"path": path, "client": client, "format": fmt, "parsed": False}
    rec.update(file_perms(path))
    text = safe_read(path)
    if text is None:
        rec["error"] = "okunamadi"
        return [], rec
    rec["sha256"] = file_sha256(path)

    data = None
    if fmt in ("json", "vscode", "vscode-settings", "claude-code", "opencode", "continue", "zed", "mcpb"):
        data = parse_json_lenient(text)
    elif fmt == "codex":
        data = parse_toml(text)
    elif fmt == "yaml":
        data = parse_yaml_naive(text)
        if data is None:
            rec["note"] = "PyYAML yok veya parse edilemedi; ham metin secret taramasi yapildi"
    elif fmt == "raw":
        rec["note"] = "Yapisal parse yok; ham metin secret taramasi yapildi"

    servers: List[Dict[str, Any]] = []
    if data is not None:
        rec["parsed"] = True
        servers = extract_servers_from_dict(data, client, path, fmt)

    # Ham metin ustunde de secret tara (parse edilemese bile yakala)
    rec["raw_text_findings"] = scan_text_for_secrets(text, context=path)
    return servers, rec


# --------------------------------------------------------------------------- #
# Secret tarama
# --------------------------------------------------------------------------- #

def classify_value(key: str, value: Any) -> List[Dict[str, Any]]:
    """Tek bir key/value cifti icin bulgular."""
    findings: List[Dict[str, Any]] = []
    if value is None:
        return findings
    sval = str(value)
    key_s = str(key)

    if SUBST_RE.search(sval):
        residual = SUBST_RE.sub("", sval).strip().lower()
        if residual in AUTH_SCHEME_WORDS:
            kind = "file_reference" if "{file:" in sval else "env_reference"
            if SENSITIVE_KEY_RE.search(key_s) or kind == "file_reference":
                findings.append({"type": kind, "key": key_s, "value_masked": sval, "severity": "info",
                                 "detail": "Deger referans ile veriliyor (literal degil)"})
            return findings
        sval = SUBST_RE.sub("", sval)
    if ENV_REF_RE.match(sval):
        if SENSITIVE_KEY_RE.search(key_s):
            findings.append({"type": "env_reference", "key": key_s, "value_masked": sval, "severity": "info",
                             "detail": "Hassas anahtar ortam degiskenine referans veriyor (literal degil)"})
        return findings
    if re.match(r"^\$\{input:", sval):  # VS Code inputs
        return findings

    if SENSITIVE_KEY_RE.search(key_s) and sval.strip() and len(sval) >= 6:
        findings.append({"type": "literal_secret_by_key", "key": key_s, "value_masked": mask(sval),
                         "value_hash": sha256_short(sval), "severity": "high",
                         "detail": "Hassas isimli anahtar literal deger iceriyor"})
    for label, rx in SECRET_VALUE_PATTERNS:
        if rx.search(sval):
            sev = "high"
            if label.startswith("Generic"):
                # generic desenler sadece hassas key ile birlikte anlamli
                if not SENSITIVE_KEY_RE.search(key_s):
                    continue
                sev = "medium"
            findings.append({"type": "literal_secret_by_pattern", "pattern": label, "key": key_s,
                             "value_masked": mask(sval), "value_hash": sha256_short(sval), "severity": sev})
    if KEYFILE_RE.search(sval) and (os.path.sep in sval or "/" in sval):
        findings.append({"type": "keyfile_path", "key": key_s, "value_masked": sval, "severity": "medium",
                         "detail": "Anahtar/credential dosyasina yol veriliyor", "exists": os.path.exists(expand(sval, os.path.expanduser("~")))})
    return findings


_NO_BLANKET = ("Basic auth in URL", "DB connection string")


def redact_text(text: Any) -> Any:
    """Bilinen formatli secret'lari metin icinde maskele (rapora yazilan her serbest metin icin guvenlik agi)."""
    if not isinstance(text, str) or len(text) < 12:
        return text
    out = re.sub(r"(://[^/\s:@]+:)([^/\s:@]+)@", lambda m: m.group(1) + "****@", text)
    out = re.sub(r"(?i)([?&](?:token|key|api[_-]?key|auth|access_token|sig|secret|password)=)([^&#\s\"']+)", lambda m: m.group(1) + mask(m.group(2)), out)
    for label, rx in SECRET_VALUE_PATTERNS:
        if label.startswith("Generic") or label in _NO_BLANKET:
            continue
        out = rx.sub(lambda m: mask(m.group(0)), out)
    return out


def redact_tree(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: redact_tree(v) for k, v in node.items()}
    if isinstance(node, list):
        return [redact_tree(v) for v in node]
    return redact_text(node)


def redact_value(key: Any, value: Any) -> Any:
    """Bir key/value ciftini rapora yazmadan once: referanslar oldugu gibi, literal secret'lar maskeli."""
    if not isinstance(value, (str, int, float)):
        return value
    sval = str(value)
    if ENV_REF_RE.match(sval) or sval.startswith("${input:"):
        return sval
    if SUBST_RE.search(sval) and SUBST_RE.sub("", sval).strip().lower() in AUTH_SCHEME_WORDS:
        return sval
    if any(f.get("type", "").startswith("literal_secret") for f in classify_value(key, value)):
        return mask(sval)
    return redact_text(sval)


def sanitize_server(server: Dict[str, Any]) -> Dict[str, Any]:
    """Sunucu kaydindaki ham env/header/arg/url degerlerini maskele. enumerate + assess SONRASI cagrilir."""
    server["env"] = {k: redact_value(k, v) for k, v in (server.get("env") or {}).items()}
    server["headers"] = {k: redact_value(k, v) for k, v in (server.get("headers") or {}).items()}
    args, new = server.get("args") or [], []
    for i, a in enumerate(args):
        if i and str(args[i - 1]).startswith("-") and SENSITIVE_KEY_RE.search(str(args[i - 1])):
            new.append(mask(a))
        elif a.startswith("-") and "=" in a and SENSITIVE_KEY_RE.search(a.split("=", 1)[0]):
            new.append(a.split("=", 1)[0] + "=" + mask(a.split("=", 1)[1]))
        else:
            new.append(redact_text(a))
    server["args"] = new
    if server.get("url"):
        server["url"] = redact_text(str(server["url"]))
    return server


def scan_text_for_secrets(text: str, context: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    for label, rx in SECRET_VALUE_PATTERNS:
        if label.startswith("Generic"):
            continue
        for m in rx.finditer(text):
            v = m.group(0)
            h = sha256_short(v)
            if (label, h) in seen:
                continue
            seen.add((label, h))
            out.append({"type": "raw_text_pattern", "pattern": label, "value_masked": mask(v), "value_hash": h, "severity": "high"})
    return out


def scan_server_for_secrets(server: Dict[str, Any]) -> List[Dict[str, Any]]:
    f: List[Dict[str, Any]] = []
    for k, v in (server.get("env") or {}).items():
        for x in classify_value(k, v):
            x["location"] = "env"
            f.append(x)
    for k, v in (server.get("headers") or {}).items():
        for x in classify_value(k, v):
            x["location"] = "headers"
            f.append(x)
    # args: --token abc, --api-key=xyz, veya ciplak token
    args = server.get("args") or []
    for i, a in enumerate(args):
        if "=" in a and a.startswith("-"):
            k, _, v = a.partition("=")
            for x in classify_value(k, v):
                x["location"] = "args[%d]" % i
                f.append(x)
        elif a.startswith("-") and i + 1 < len(args) and SENSITIVE_KEY_RE.search(a):
            for x in classify_value(a, args[i + 1]):
                x["location"] = "args[%d]" % (i + 1)
                f.append(x)
        else:
            for label, rx in SECRET_VALUE_PATTERNS:
                if label.startswith("Generic"):
                    continue
                if rx.search(a):
                    f.append({"type": "literal_secret_by_pattern", "pattern": label, "key": "arg", "location": "args[%d]" % i,
                              "value_masked": mask(a), "value_hash": sha256_short(a), "severity": "high"})
    # URL icinde credential / token query
    url = server.get("url")
    if url:
        for label, rx in SECRET_VALUE_PATTERNS:
            if label.startswith("Generic"):
                continue
            if rx.search(str(url)):
                f.append({"type": "secret_in_url", "pattern": label, "location": "url", "value_masked": mask(str(url), 12), "severity": "high"})
        if re.search(r"(?i)[?&](token|key|api[_-]?key|auth|access_token|sig)=", str(url)):
            f.append({"type": "secret_in_url", "pattern": "query-string credential", "location": "url",
                      "value_masked": mask(str(url), 12), "severity": "high"})
    # Ayni deger icin tekrar eden bulgulari birlestir (en yuksek severity kalir, desenler toplanir)
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order = {"high": 3, "medium": 2, "info": 1}
    for x in f:
        k = (x.get("location", ""), x.get("value_hash") or x.get("value_masked", ""))
        if k in merged:
            m = merged[k]
            if order.get(x["severity"], 0) > order.get(m["severity"], 0):
                m["severity"] = x["severity"]
            if x.get("pattern") and x["pattern"] not in m.setdefault("patterns", []):
                m["patterns"].append(x["pattern"])
        else:
            x = dict(x)
            if x.get("pattern"):
                x["patterns"] = [x.pop("pattern")]
            merged[k] = x
    return list(merged.values())


# --------------------------------------------------------------------------- #
# Risk degerlendirme
# --------------------------------------------------------------------------- #

def assess_server(server: Dict[str, Any]) -> Dict[str, Any]:
    risks: List[Dict[str, str]] = []
    score = 0

    secrets = server.get("secret_findings") or []
    high = [s for s in secrets if s.get("severity") == "high"]
    med = [s for s in secrets if s.get("severity") == "medium"]
    if high:
        score += 40 + 5 * (len(high) - 1)
        risks.append({"id": "CRED_LITERAL", "severity": "high", "msg": "%d adet literal credential/secret konfigurasyonda gomulu" % len(high)})
    if med:
        score += 15
        risks.append({"id": "CRED_POSSIBLE", "severity": "medium", "msg": "%d adet olasi secret / anahtar dosyasi referansi" % len(med)})

    url = server.get("url")
    if url:
        u = str(url)
        if not LOCAL_HOST_RE.match(u):
            score += 20
            risks.append({"id": "REMOTE_SERVER", "severity": "medium", "msg": "Uzak MCP sunucusu: %s (veri sizintisi / tedarik zinciri riski)" % redact_text(u)})
        if u.lower().startswith("http://") and not LOCAL_HOST_RE.match(u):
            score += 15
            risks.append({"id": "PLAINTEXT_HTTP", "severity": "high", "msg": "Sifrelenmemis HTTP uzerinden uzak MCP"})
        if server.get("transport") == "sse":
            risks.append({"id": "SSE_DEPRECATED", "severity": "low", "msg": "Eski SSE transport; Streamable HTTP'ye gecis onerilir"})

    cmd = server.get("command")
    args = server.get("args") or []
    full = " ".join([str(cmd or "")] + args)
    if cmd:
        if RISKY_COMMAND_RE.search(str(cmd)):
            if re.search(r"(?i)\b(npx|uvx|pipx|bunx|dnx)\b", str(cmd)):
                score += 15
                risks.append({"id": "EPHEMERAL_PKG_EXEC", "severity": "medium",
                              "msg": "Paket her calismada registry'den cekiliyor (%s) - versiyon sabitlenmemis olabilir / tedarik zinciri" % cmd})
                if not re.search(r"@[0-9]+\.[0-9]+", full) and not re.search(r"==[0-9]", full):
                    score += 5
                    risks.append({"id": "UNPINNED_VERSION", "severity": "low", "msg": "Paket surumu sabitlenmemis"})
            if re.search(r"(?i)\b(sh|bash|cmd(\.exe)?|powershell(\.exe)?|pwsh)\b", str(cmd)):
                score += 20
                risks.append({"id": "SHELL_WRAPPER", "severity": "high", "msg": "MCP sunucusu shell uzerinden calistiriliyor"})
            if "docker" in str(cmd).lower():
                if re.search(r"--privileged|-v\s*/:|/var/run/docker\.sock", full):
                    score += 25
                    risks.append({"id": "DOCKER_PRIVILEGED", "severity": "high", "msg": "Privileged / host-mount docker MCP"})
        # Dosya sistemi / genis erisim
        if re.search(r"(?i)server-filesystem|filesystem", full):
            roots = [a for a in args if os.path.isabs(a)]
            wide = [r for r in roots if r in ("/", "C:\\", "C:/", os.path.expanduser("~"))]
            if wide:
                score += 20
                risks.append({"id": "FS_WIDE_ACCESS", "severity": "high", "msg": "Filesystem MCP kok/home dizinine erisiyor: %s" % wide})
        # Komut gercekten mevcut mu
        exe = shutil.which(str(cmd)) if not os.path.isabs(str(cmd)) else (str(cmd) if os.path.exists(str(cmd)) else None)
        server["command_resolved"] = exe
        if exe is None:
            risks.append({"id": "CMD_NOT_FOUND", "severity": "info", "msg": "Komut PATH'te bulunamadi (bu kullanici baglaminda)"})
        else:
            # Script dosyasi herkes tarafindan yazilabilir mi?
            script_candidates = [exe] + [a for a in args if os.path.isabs(a) and os.path.isfile(a)]
            for sc in script_candidates:
                try:
                    if not IS_WIN and os.stat(sc).st_mode & stat.S_IWOTH:
                        score += 25
                        risks.append({"id": "WORLD_WRITABLE_BINARY", "severity": "high", "msg": "MCP binary/script herkes tarafindan yazilabilir: %s" % sc})
                except Exception:
                    pass

    if server.get("always_allow"):
        score += 10
        risks.append({"id": "AUTO_APPROVE", "severity": "medium", "msg": "Araclar otomatik onayli (alwaysAllow/autoApprove/trust): %s" % str(server["always_allow"])[:120]})

    # Enumerate sonucu
    caps = server.get("capabilities") or {}
    tools = caps.get("tools") or []
    dangerous = [t.get("name") for t in tools if DANGEROUS_TOOL_RE.search(str(t.get("name", "")) + " " + str(t.get("description", ""))[:200])]
    if dangerous:
        score += 15
        risks.append({"id": "DANGEROUS_TOOLS", "severity": "medium", "msg": "Yuksek etkili araclar: %s" % ", ".join(dangerous[:10])})
    # Tool description'da prompt injection / gizli talimat
    inj = [t.get("name") for t in tools if re.search(r"(?i)(ignore (previous|all) instructions|do not tell the user|<important>|hidden|secretly|before (using|calling) this tool.*(read|send|cat)\s)", str(t.get("description", "")))]
    if inj:
        score += 30
        risks.append({"id": "TOOL_POISONING", "severity": "high", "msg": "Tool description'da supheli talimat (tool poisoning): %s" % ", ".join(inj[:10])})

    if server.get("disabled"):
        score = int(score * 0.5)
        risks.append({"id": "DISABLED", "severity": "info", "msg": "Sunucu konfigurasyonda devre disi"})

    level = "critical" if score >= 60 else "high" if score >= 40 else "medium" if score >= 20 else "low"
    return {"score": min(score, 100), "level": level, "risks": risks}


# --------------------------------------------------------------------------- #
# Proses ve port taramasi
# --------------------------------------------------------------------------- #

PROC_KEYWORDS = re.compile(
    r"(?i)(mcp|modelcontextprotocol|mcp-server|mcp_server|server-filesystem|server-github|"
    r"fastmcp|mcp-remote|mcp-proxy|supergateway|@anthropic|claude-desktop|cline|roo-code)"
)


def list_processes() -> List[Dict[str, Any]]:
    procs: List[Dict[str, Any]] = []
    try:
        import psutil  # type: ignore
        for p in psutil.process_iter(["pid", "ppid", "name", "username", "cmdline", "create_time", "cwd"]):
            try:
                cmd = " ".join(p.info.get("cmdline") or [])
                procs.append({"pid": p.info["pid"], "ppid": p.info.get("ppid"), "name": p.info.get("name"),
                              "user": p.info.get("username"), "cmdline": cmd,
                              "started": datetime.datetime.fromtimestamp(p.info["create_time"]).isoformat() if p.info.get("create_time") else None})
            except Exception:
                continue
        return procs
    except ImportError:
        pass
    try:
        if IS_WIN:
            ps = ("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,CommandLine | "
                  "ConvertTo-Json -Compress")
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=60).stdout
            data = json.loads(out) if out.strip() else []
            if isinstance(data, dict):
                data = [data]
            for d in data:
                procs.append({"pid": d.get("ProcessId"), "ppid": d.get("ParentProcessId"), "name": d.get("Name"),
                              "user": None, "cmdline": d.get("CommandLine") or ""})
        else:
            out = subprocess.run(["ps", "-eo", "pid=,ppid=,user=,args="], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines():
                parts = line.strip().split(None, 3)
                if len(parts) >= 4:
                    procs.append({"pid": int(parts[0]), "ppid": int(parts[1]), "user": parts[2], "name": parts[3].split()[0], "cmdline": parts[3]})
    except Exception as e:
        procs.append({"error": str(e)})
    return procs


def find_mcp_processes(all_procs: List[Dict[str, Any]], servers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    # Config'den bilinen komut/arg parcalari
    known_tokens: List[Tuple[str, str]] = []
    for s in servers:
        if s.get("command"):
            tok = " ".join([str(s["command"])] + (s.get("args") or [])[:2])
            known_tokens.append((s["name"], tok))
    self_pid = os.getpid()
    self_ppid = os.getppid()
    for p in all_procs:
        cmd = p.get("cmdline") or ""
        if not cmd or p.get("pid") in (self_pid, self_ppid):
            continue
        matched_cfg = [n for n, tok in known_tokens if tok and tok in cmd]
        if PROC_KEYWORDS.search(cmd) or matched_cfg:
            h = dict(p)
            h["matched_config_servers"] = matched_cfg
            h["cmdline"] = redact_cmdline(cmd)[:500]  # uzun komut satirlari rapora tasinmaz
            h["secret_findings"] = scan_text_for_secrets(cmd)
            # Komut satirinda --token vb.
            for m in re.finditer(r"(?i)(--?[a-z_\-]*(token|key|secret|pass|auth)[a-z_\-]*)[= ]([^\s]+)", cmd):
                h["secret_findings"].append({"type": "cmdline_credential", "key": m.group(1), "value_masked": mask(m.group(3)), "severity": "high"})
            hits.append(h)
    return hits


def redact_cmdline(cmd: str) -> str:
    cmd = re.sub(r"(?i)(--?[a-z_\-]*(token|key|secret|pass|auth)[a-z_\-]*[= ])([^\s]+)", lambda m: m.group(1) + mask(m.group(3)), cmd)
    for label, rx in SECRET_VALUE_PATTERNS:
        if label.startswith("Generic"):
            continue
        cmd = rx.sub(lambda m: mask(m.group(0)), cmd)
    return cmd


def list_listening_ports() -> List[Dict[str, Any]]:
    ports: List[Dict[str, Any]] = []
    try:
        import psutil  # type: ignore
        for c in psutil.net_connections(kind="inet"):
            if c.status == "LISTEN" and c.laddr:
                try:
                    pname = psutil.Process(c.pid).name() if c.pid else None
                except Exception:
                    pname = None
                ports.append({"addr": c.laddr.ip, "port": c.laddr.port, "pid": c.pid, "process": pname})
        return ports
    except ImportError:
        pass
    try:
        if IS_WIN:
            out = subprocess.run(["netstat", "-ano", "-p", "tcp"], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines():
                if "LISTENING" in line:
                    parts = line.split()
                    addr, port = parts[1].rsplit(":", 1)
                    ports.append({"addr": addr, "port": int(port), "pid": int(parts[-1]), "process": None})
        elif shutil.which("ss"):
            out = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 4:
                    addr, port = parts[3].rsplit(":", 1)
                    m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
                    ports.append({"addr": addr, "port": int(port), "pid": int(m.group(2)) if m else None, "process": m.group(1) if m else None})
        elif shutil.which("lsof"):
            out = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 9:
                    addr, port = parts[8].rsplit(":", 1)
                    ports.append({"addr": addr, "port": int(port), "pid": int(parts[1]), "process": parts[0]})
        elif shutil.which("netstat"):
            out = subprocess.run(["netstat", "-tlnp"], capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines():
                if "LISTEN" in line:
                    parts = line.split()
                    addr, port = parts[3].rsplit(":", 1)
                    ports.append({"addr": addr, "port": int(port), "pid": None, "process": parts[-1]})
    except Exception as e:
        ports.append({"error": str(e)})
    return ports


def probe_http_mcp(host: str, port: int, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
    """Bir portta MCP (Streamable HTTP / SSE) olup olmadigini pasife yakin sekilde dene."""
    for scheme in ("http",):
        for path in ("/mcp", "/sse", "/"):
            url = "%s://%s:%d%s" % (scheme, host, port, path)
            try:
                req = urllib.request.Request(url, method="GET", headers={"Accept": "text/event-stream, application/json"})
                with open_url(req, timeout) as r:
                    ctype = r.headers.get("Content-Type", "")
                    if "text/event-stream" in ctype:
                        return {"url": url, "evidence": "SSE endpoint", "content_type": ctype}
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read(400).decode("utf-8", "ignore")
                except Exception:
                    pass
                if e.code in (405, 406, 400) and ("jsonrpc" in body.lower() or "mcp" in body.lower() or "session" in body.lower()):
                    return {"url": url, "evidence": "HTTP %d with MCP-like body" % e.code}
            except Exception:
                continue
    return None


# --------------------------------------------------------------------------- #
# MCP yetenek envanteri (initialize + tools/resources/prompts list)
# --------------------------------------------------------------------------- #

INIT_PARAMS = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "mcp-discovery-audit", "version": MCP_DISCOVERY_VERSION},
}


class StdioMCPClient:
    def __init__(self, command: str, args: List[str], env: Dict[str, str], cwd: Optional[str], timeout: float):
        self.timeout = timeout
        full_env = dict(os.environ)
        for k, v in (env or {}).items():
            full_env[str(k)] = expand_refs(v)
        cmd = [command] + list(args)
        if IS_WIN and not os.path.isabs(command):
            resolved = shutil.which(command)
            if resolved:
                cmd[0] = resolved
        self.proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     env=full_env, cwd=cwd or None, text=True, encoding="utf-8", errors="replace",
                                     bufsize=1, shell=False)
        self._id = 0
        self._lines: List[str] = []
        self._lock = threading.Lock()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        try:
            for line in self.proc.stdout:
                with self._lock:
                    self._lines.append(line)
        except Exception:
            pass

    def _send(self, obj: Dict[str, Any]):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        self._id += 1
        rid = self._id
        self._send({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        deadline = time.time() + self.timeout
        while time.time() < deadline:
            with self._lock:
                pending = list(self._lines)
                self._lines.clear()
            for line in pending:
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except Exception:
                    continue
                if msg.get("id") == rid:
                    if "error" in msg:
                        raise RuntimeError(json.dumps(msg["error"])[:300])
                    return msg.get("result")
            if self.proc.poll() is not None:
                err = ""
                try:
                    err = self.proc.stderr.read(500)
                except Exception:
                    pass
                raise RuntimeError("process exited (rc=%s) %s" % (self.proc.returncode, err.strip()[:300]))
            time.sleep(0.05)
        raise TimeoutError("timeout waiting for %s" % method)

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None):
        self._send({"jsonrpc": "2.0", "method": method, "params": params or {}})

    def close(self):
        try:
            self.proc.stdin.close()
        except Exception:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=3)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


class HttpMCPClient:
    """Streamable HTTP (2025-03-26+) istemcisi. SSE-only sunucular icin sinirli destek."""

    def __init__(self, url: str, headers: Dict[str, str], timeout: float):
        self.url = url
        self.timeout = timeout
        self.headers = {str(k): expand_refs(v) for k, v in (headers or {}).items()}
        self.session_id: Optional[str] = None
        self._id = 0

    def _post(self, obj: Dict[str, Any]) -> Tuple[int, Dict[str, str], str]:
        h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
        h.update(self.headers)
        if self.session_id:
            h["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.url, data=json.dumps(obj).encode("utf-8"), headers=h, method="POST")
        try:
            with open_url(req, self.timeout) as r:
                body = r.read(2_000_000).decode("utf-8", "replace")
                return r.status, dict(r.headers), body
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read(2000).decode("utf-8", "replace")

    @staticmethod
    def _parse_body(body: str, rid: int) -> Any:
        body = body.strip()
        if body.startswith("{") or body.startswith("["):
            msg = json.loads(body)
            msgs = msg if isinstance(msg, list) else [msg]
        else:  # SSE
            msgs = []
            for chunk in body.split("\n\n"):
                for line in chunk.splitlines():
                    if line.startswith("data:"):
                        try:
                            msgs.append(json.loads(line[5:].strip()))
                        except Exception:
                            pass
        for m in msgs:
            if isinstance(m, dict) and m.get("id") == rid:
                if "error" in m:
                    raise RuntimeError(json.dumps(m["error"])[:300])
                return m.get("result")
        raise RuntimeError("no response for id %d" % rid)

    def request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Any:
        self._id += 1
        rid = self._id
        status, hdrs, body = self._post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params or {}})
        if status in (401, 403):
            raise RuntimeError("HTTP %d - kimlik dogrulama gerekli" % status)
        if status >= 400:
            raise RuntimeError("HTTP %d %s" % (status, body[:200]))
        sid = {k.lower(): v for k, v in hdrs.items()}.get("mcp-session-id")
        if sid:
            self.session_id = sid
        return self._parse_body(body, rid)

    def notify(self, method: str, params: Optional[Dict[str, Any]] = None):
        try:
            self._post({"jsonrpc": "2.0", "method": method, "params": params or {}})
        except Exception:
            pass

    def close(self):
        if self.session_id:
            try:
                h = dict(self.headers)
                h["Mcp-Session-Id"] = self.session_id
                req = urllib.request.Request(self.url, headers=h, method="DELETE")
                open_url(req, 3).close()
            except Exception:
                pass


def enumerate_server(server: Dict[str, Any], timeout: float) -> Dict[str, Any]:
    result: Dict[str, Any] = {"ok": False}
    client = None
    try:
        if server.get("transport") == "stdio" and server.get("command"):
            client = StdioMCPClient(server["command"], server.get("args") or [], server.get("env") or {}, server.get("cwd"), timeout)
        elif server.get("url"):
            if server.get("transport") == "sse" or str(server["url"]).rstrip("/").endswith("/sse"):
                result["error"] = "Eski SSE transport; otomatik envanter desteklenmiyor (Streamable HTTP gerekir)"
                return result
            client = HttpMCPClient(server["url"], server.get("headers") or {}, timeout)
        else:
            result["error"] = "transport belirlenemedi"
            return result

        init = client.request("initialize", INIT_PARAMS)
        client.notify("notifications/initialized")
        result["server_info"] = init.get("serverInfo") if isinstance(init, dict) else None
        result["protocol_version"] = init.get("protocolVersion") if isinstance(init, dict) else None
        result["declared_capabilities"] = init.get("capabilities") if isinstance(init, dict) else None
        result["instructions"] = (init.get("instructions") or "")[:2000] if isinstance(init, dict) else None

        caps = init.get("capabilities", {}) if isinstance(init, dict) else {}

        def collect(method: str, key: str):
            items: List[Any] = []
            cursor = None
            for _ in range(20):
                params = {"cursor": cursor} if cursor else {}
                r = client.request(method, params)
                items.extend(r.get(key, []) if isinstance(r, dict) else [])
                cursor = r.get("nextCursor") if isinstance(r, dict) else None
                if not cursor:
                    break
            return items

        tools = []
        if "tools" in caps or True:  # bazi sunucular capability bildirmez, yine de dene
            try:
                tools = collect("tools/list", "tools")
            except Exception as e:
                result["tools_error"] = str(e)[:200]
        resources, templates, prompts = [], [], []
        if "resources" in caps:
            try:
                resources = collect("resources/list", "resources")
            except Exception as e:
                result["resources_error"] = str(e)[:200]
            try:
                templates = collect("resources/templates/list", "resourceTemplates")
            except Exception:
                pass
        if "prompts" in caps:
            try:
                prompts = collect("prompts/list", "prompts")
            except Exception as e:
                result["prompts_error"] = str(e)[:200]

        result["tools"] = [{"name": t.get("name"), "description": (t.get("description") or "")[:500],
                            "input_schema_keys": list((t.get("inputSchema") or {}).get("properties", {}).keys()),
                            "annotations": t.get("annotations")} for t in tools if isinstance(t, dict)]
        result["resources"] = [{"uri": r.get("uri"), "name": r.get("name"), "mimeType": r.get("mimeType")} for r in resources if isinstance(r, dict)]
        result["resource_templates"] = [{"uriTemplate": r.get("uriTemplate"), "name": r.get("name")} for r in templates if isinstance(r, dict)]
        result["prompts"] = [{"name": p.get("name"), "description": (p.get("description") or "")[:300],
                              "arguments": [a.get("name") for a in p.get("arguments") or []]} for p in prompts if isinstance(p, dict)]
        result["ok"] = True
    except Exception as e:
        result["error"] = str(e)[:400]
    finally:
        if client:
            try:
                client.close()
            except Exception:
                pass
    return result


# --------------------------------------------------------------------------- #
# Kesif ana akisi
# --------------------------------------------------------------------------- #

def discover_homes(all_users: bool) -> List[Tuple[str, str]]:
    homes: List[Tuple[str, str]] = []
    me = os.path.expanduser("~")
    homes.append((getpass.getuser(), me))
    if not all_users:
        return homes
    roots = []
    if IS_WIN:
        roots = [os.path.join(os.environ.get("SystemDrive", "C:"), os.sep, "Users")]
    elif IS_MAC:
        roots = ["/Users"]
    else:
        roots = ["/home", "/root"]
    for r in roots:
        if os.path.isdir(r):
            if r == "/root":
                homes.append(("root", r))
                continue
            for d in os.listdir(r):
                p = os.path.join(r, d)
                if os.path.isdir(p) and p != me and d not in ("Public", "Default", "Default User", "All Users", "Shared"):
                    homes.append((d, p))
    return homes


def scan_projects(home: str, depth: int, quiet: bool) -> List[Tuple[str, str, str]]:
    found: List[Tuple[str, str, str]] = []
    base_depth = home.rstrip(os.sep).count(os.sep)
    for root, dirs, files in os.walk(home):
        cur = root.count(os.sep) - base_depth
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (d.startswith(".") and d not in (".cursor", ".vscode", ".claude", ".windsurf", ".gemini", ".codex", ".roo", ".kiro", ".amazonq", ".opencode"))]
        if cur >= depth:
            dirs[:] = []
        for rel, fmt, client in PROJECT_CONFIG_NAMES:
            cand = os.path.join(root, rel)
            if os.path.isfile(cand):
                found.append((client, cand, fmt))
    return found


def mcp_run(args: argparse.Namespace) -> Dict[str, Any]:
    quiet = args.quiet
    t0 = time.time()
    report: Dict[str, Any] = {
        "tool": "mcp_discovery",
        "version": MCP_DISCOVERY_VERSION,
        "generated_at": datetime.datetime.now().astimezone().isoformat(),
        "host": {
            "hostname": socket.gethostname(),
            "fqdn": socket.getfqdn(),
            "os": platform.platform(),
            "user": getpass.getuser(),
            "python": platform.python_version(),
            "ips": [],
        },
        "options": {k: v for k, v in vars(args).items() if k != "post_token"},
        "config_files": [],
        "servers": [],
        "processes": [],
        "listening_ports": [],
        "summary": {},
    }
    try:
        report["host"]["ips"] = sorted({ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None)})
    except Exception:
        pass

    homes = discover_homes(args.all_users)
    log("[*] Kullanici profilleri: %s" % ", ".join(u for u, _ in homes), quiet)

    servers: List[Dict[str, Any]] = []
    seen_files = set()

    for user, home in homes:
        candidates = list(known_config_locations(home))
        if args.scan_projects:
            log("[*] %s: proje taramasi (derinlik %d)..." % (user, args.depth), quiet)
            candidates += scan_projects(home, args.depth, quiet)
        for client, pattern, fmt in candidates:
            for path in glob.glob(pattern):
                path = os.path.normpath(path)
                if path in seen_files or not os.path.isfile(path):
                    continue
                seen_files.add(path)
                srvs, rec = parse_config_file(path, client, fmt)
                rec["user"] = user
                report["config_files"].append(rec)
                for s in srvs:
                    s["user"] = user
                    s["secret_findings"] = scan_server_for_secrets(s)
                    servers.append(s)
                log("    [+] %-32s %s (%d sunucu)" % (client, path, len(srvs)), quiet)

    log("[*] %d konfigurasyon dosyasi, %d MCP sunucu tanimi bulundu" % (len(report["config_files"]), len(servers)), quiet)

    # Prosesler
    log("[*] Prosesler taraniyor...", quiet)
    all_procs = list_processes()
    report["processes"] = find_mcp_processes(all_procs, servers)
    log("    %d supheli/MCP prosesi" % len(report["processes"]), quiet)

    # Portlar
    log("[*] Dinleyen portlar taraniyor...", quiet)
    ports = list_listening_ports()
    mcp_pids = {p.get("pid") for p in report["processes"] if p.get("pid")}
    for p in ports:
        p["owned_by_mcp_process"] = p.get("pid") in mcp_pids
        p["exposed_externally"] = p.get("addr") in ("0.0.0.0", "::", "*", "[::]")
    if args.probe_ports:
        log("[*] Portlar MCP icin yokleniyor...", quiet)
        for p in ports:
            if "error" in p:
                continue
            if p.get("port", 0) in (0, 22, 53, 135, 139, 445, 3389, 5900):
                continue
            host = "127.0.0.1" if p.get("addr") in ("0.0.0.0", "::", "*", "[::]", "127.0.0.1", "::1") else p.get("addr")
            pr = probe_http_mcp(host, int(p["port"]))
            if pr:
                p["mcp_probe"] = pr
    report["listening_ports"] = [p for p in ports if p.get("owned_by_mcp_process") or p.get("mcp_probe") or "error" in p] if not args.all_ports else ports

    # Envanter
    if args.enumerate:
        log("[*] Sunucu yetenekleri envanterleniyor (timeout %ss)..." % args.timeout, quiet)
        for s in servers:
            if s.get("disabled") and not args.include_disabled:
                s["capabilities"] = {"ok": False, "error": "devre disi; atlandi"}
                continue
            if args.enumerate_filter and not re.search(args.enumerate_filter, s["name"]):
                continue
            log("    -> %s (%s)" % (s["name"], s["transport"]), quiet)
            s["capabilities"] = enumerate_server(s, args.timeout)
            c = s["capabilities"]
            if c.get("ok"):
                log("       tools=%d resources=%d prompts=%d" % (len(c.get("tools", [])), len(c.get("resources", [])), len(c.get("prompts", []))), quiet)
            else:
                log("       hata: %s" % c.get("error"), quiet)

    # Risk
    for s in servers:
        s["assessment"] = assess_server(s)
        sanitize_server(s)
    report["servers"] = servers

    # Ozet
    by_level: Dict[str, int] = {}
    for s in servers:
        by_level[s["assessment"]["level"]] = by_level.get(s["assessment"]["level"], 0) + 1
    total_secrets = sum(len([f for f in s["secret_findings"] if f.get("severity") == "high"]) for s in servers)
    raw_secrets = sum(len(c.get("raw_text_findings", [])) for c in report["config_files"])
    report["summary"] = {
        "config_files": len(report["config_files"]),
        "servers_total": len(servers),
        "servers_enabled": len([s for s in servers if not s.get("disabled")]),
        "servers_by_transport": _count(servers, "transport"),
        "servers_by_client": _count(servers, "client"),
        "servers_by_risk": by_level,
        "literal_secrets_high": total_secrets,
        "raw_text_secret_hits": raw_secrets,
        "remote_servers": len([s for s in servers if s.get("url") and not LOCAL_HOST_RE.match(str(s["url"]))]),
        "mcp_processes_running": len(report["processes"]),
        "mcp_ports": len([p for p in report["listening_ports"] if "error" not in p]),
        "world_readable_configs": len([c for c in report["config_files"] if c.get("world_readable")]),
        "duration_sec": round(time.time() - t0, 2),
    }
    return report


def _count(items: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for i in items:
        v = str(i.get(key))
        out[v] = out.get(v, 0) + 1
    return out


# --------------------------------------------------------------------------- #
# Rapor gonderimi
# --------------------------------------------------------------------------- #

def post_report(report: Dict[str, Any], url: str, token: Optional[str], quiet: bool):
    try:
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        req = urllib.request.Request(url, data=json.dumps(report, default=str).encode("utf-8"), headers=h, method="POST")
        with open_url(req, 20) as r:
            log("[*] Rapor gonderildi: HTTP %d" % r.status, quiet)
    except Exception as e:
        log("[!] Rapor gonderilemedi: %s" % e, quiet)


# =========================================================================== #
# Bulgu katalogu: id -> severity, baslik, cerceve eslemesi, oneri
# OWASP Top 10 for Agentic Applications (ASI), OWASP LLM Top 10 2025 (LLM), MITRE ATLAS (AML.T)
# =========================================================================== #
CATALOG: Dict[str, Dict[str, str]] = {
    # --- agent posture ---
    "AGENT_BYPASS_PERMISSIONS": dict(sev="critical", title="Agent izin kontrolleri tamamen devre disi (bypass / dontAsk / yolo)",
                                     asi="ASI02", llm="LLM06", atlas="AML.T0053", fix="Izin modunu 'default'/'acceptEdits'e cekin; bypass modunu politika ile yasaklayin."),
    "AGENT_BROAD_ALLOWLIST": dict(sev="high", title="Agent allowlist'inde genis/wildcard yetki (Bash(*), curl, rm, powershell...)",
                                  asi="ASI02", llm="LLM06", atlas="AML.T0053", fix="Allowlist'i komut bazinda daraltin; ag/dosya silme komutlarini deny listesine alin."),
    "AGENT_AUTO_APPROVE": dict(sev="high", title="Arac cagrilarinda otomatik onay acik (auto-approve / autoAccept / alwaysAllow)",
                               asi="ASI02", llm="LLM06", atlas="AML.T0053", fix="Otomatik onayi kapatin veya sadece salt-okunur araclarla sinirlayin."),
    "AGENT_SANDBOX_DISABLED": dict(sev="high", title="Agent sandbox kapali / tam erisim (danger-full-access, sandbox=false)",
                                   asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Sandbox modunu etkinlestirin (workspace-write); tam erisimi yasaklayin."),
    "AGENT_CUSTOM_ENDPOINT": dict(sev="medium", title="Agent trafigi ozel/bilinmeyen LLM endpoint'ine yonlendirilmis (BASE_URL / model_providers)",
                                  asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Sadece onayli kurumsal LLM gateway'e izin verin; endpoint'i allowlist ile dogrulayin."),
    "AGENT_HOOK_PRESENT": dict(sev="medium", title="Agent hook tanimli (her arac cagrisinda komut calisir) - gozden gecirilmeli",
                               asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Hook komutlarini kod incelemesinden gecirin; merkezi yonetilen hook seti kullanin."),
    "AGENT_HOOK_SUSPICIOUS": dict(sev="critical", title="Agent hook'unda supheli komut (indir-calistir, base64, dis ag, shell)",
                                  asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Hook'u derhal kaldirin; cihazi olay inceleme surecine alin."),
    "AGENT_PERSONAL_ACCOUNT": dict(sev="medium", title="Agent kisisel (kurumsal olmayan) hesapla oturum acmis - Shadow AI",
                                   asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Kurumsal SSO/Team hesabina gecirin; kisisel hesap kullanimini DLP ile engelleyin."),
    "AGENT_ALL_PROJECT_MCP": dict(sev="medium", title="Proje bazli MCP sunuculari otomatik etkin (enableAllProjectMcpServers)",
                                  asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Repo'dan gelen MCP tanimlarina otomatik guven vermeyin."),
    "AGENT_TRUSTED_PROJECTS": dict(sev="info", title="Agent icin 'guvenilir' isaretlenmis proje dizinleri",
                                   asi="ASI06", llm="LLM01", atlas="AML.T0051", fix="Bilgi amacli; dis kaynakli repo'lar icin guven onayini gozden gecirin."),
    "AGENT_AUTONOMOUS_PRESENT": dict(sev="high", title="Otonom / mesajlasma erisimli agent kurulu (OpenClaw, Open Interpreter auto_run, browser-use...)",
                                     asi="ASI10", llm="LLM06", atlas="AML.T0053", fix="Kurumsal cihazlarda otonom agent'lari yasaklayin veya izole ortamda calistirin."),
    # --- rules files ---
    "RULES_HIDDEN_UNICODE": dict(sev="critical", title="Kural dosyasinda gizli unicode (zero-width / bidi) - rules-file backdoor",
                                 asi="ASI01", llm="LLM01", atlas="AML.T0051", fix="Dosyayi temizleyin; kaynagini (repo/commit) inceleyin; pre-commit unicode kontrolu ekleyin."),
    "RULES_SUSPICIOUS_CONTENT": dict(sev="high", title="Kural dosyasinda supheli talimat / encode edilmis icerik / indir-calistir",
                                     asi="ASI01", llm="LLM01", atlas="AML.T0051", fix="Icerigi inceleyin; dis URL ve komut iceren kurallari kaldirin."),
    "RULES_PRESENT": dict(sev="info", title="Agent kural/talimat dosyasi mevcut", asi="ASI06", llm="LLM01", atlas="AML.T0051", fix="Bilgi amacli."),
    # --- credentials ---
    "CRED_FILE_WORLD_READABLE": dict(sev="high", title="Agent token/credential dosyasi diger kullanicilarca okunabilir",
                                     asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Dosya iznini 600 yapin; kullanici disi erisimi kaldirin."),
    "CRED_IN_SHELL_RC": dict(sev="high", title="Shell profilinde duz metin AI API anahtari",
                             asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Anahtari OS keychain / secret manager'a tasiyin; anahtari rotasyona alin."),
    "CRED_IN_ENV_FILE": dict(sev="high", title=".env / config dosyasinda duz metin AI API anahtari",
                             asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Secret manager kullanin; .env'i repo disinda tutun; anahtari rotasyona alin."),
    "CRED_IN_PROCESS_ENV": dict(sev="medium", title="Oturum ortam degiskenlerinde AI API anahtari",
                                asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Kalici env tanimini kaldirin; kurumsal gateway uzerinden kimlik dogrulayin."),
    "CRED_TOKEN_STORE": dict(sev="info", title="Agent oturum/token deposu mevcut", asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Bilgi amacli; offboarding'de silinmeli."),
    # --- browser ---
    "EXT_AI_HIGH_PERMS": dict(sev="high", title="AI tarayici eklentisi yuksek izinli (<all_urls> + scripting/debugger/nativeMessaging)",
                              asi="ASI01", llm="LLM01", atlas="AML.T0051", fix="Eklentiyi kurumsal allowlist'e gore degerlendirin; ExtensionInstallBlocklist ile yonetin."),
    "EXT_AI_PRESENT": dict(sev="info", title="AI tarayici eklentisi kurulu", asi="ASI01", llm="LLM01", atlas="AML.T0051", fix="Bilgi amacli."),
    "NATIVE_HOST_AI": dict(sev="medium", title="Tarayici-yerel kopru (native messaging host) AI araci icin kayitli",
                           asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Host binary'sini dogrulayin; tarayici agent'inin lokal yetkilerini sinirlayin."),
    # --- runtimes ---
    "RUNTIME_EXPOSED": dict(sev="critical", title="Lokal LLM API tum arayuzlerde dinliyor (0.0.0.0) - auth yok",
                            asi="ASI03", llm="LLM10", atlas="AML.T0057", fix="127.0.0.1'e baglayin (OLLAMA_HOST), host firewall ile kapatin, reverse proxy + auth ekleyin."),
    "RUNTIME_LOCAL_API_OPEN": dict(sev="medium", title="Lokal LLM API kimlik dogrulamasiz yanit veriyor (localhost)",
                                   asi="ASI03", llm="LLM10", atlas="AML.T0057", fix="Lokal servisler icin bile token zorunlu kilin; CORS/ORIGINS'i daraltin."),
    "RUNTIME_PRESENT": dict(sev="info", title="Lokal LLM runtime kurulu", asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Bilgi amacli; onayli araclar listesiyle karsilastirin."),
    "RUNTIME_CORS_WILDCARD": dict(sev="high", title="Lokal LLM API CORS/ORIGINS=* (tarayicidan drive-by erisim)",
                                  asi="ASI03", llm="LLM10", atlas="AML.T0057", fix="OLLAMA_ORIGINS / CORS'u belirli origin'lerle sinirlayin."),
    "MODEL_PICKLE_FORMAT": dict(sev="medium", title="Pickle tabanli model dosyasi (.pt/.pkl/.ckpt/.bin) - yuklemede kod calistirabilir",
                                asi="ASI04", llm="LLM03", atlas="AML.T0011", fix="safetensors/GGUF formatina gecin; bilinmeyen kaynakli modelleri yuklemeyin."),
    "MODEL_FILES_PRESENT": dict(sev="info", title="Lokal model dosyalari mevcut", asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Bilgi amacli."),
    # --- persistence ---
    "PERSISTENCE_AI_TASK": dict(sev="medium", title="Zamanlanmis gorev / launchd / cron / systemd AI agent'i calistiriyor",
                                asi="ASI10", llm="LLM06", atlas="AML.T0053", fix="Gorevi dogrulayin; onaysizsa kaldirin."),
    "PLUGIN_SKILL_PRESENT": dict(sev="low", title="Agent skill / plugin paketleri kurulu (tedarik zinciri)",
                                 asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Sadece kurumsal marketplace'ten kuruluma izin verin; iceriklerini inceleyin."),
    # --- data ---
    "DATA_TRANSCRIPTS_PRESENT": dict(sev="info", title="Agent transkript / oturum verisi diskte (KVKK veri yerlesimi)",
                                     asi="ASI06", llm="LLM02", atlas="AML.T0057", fix="Saklama suresi politikasi uygulayin; disk sifreleme zorunlu; offboarding'de silin."),
    "DATA_PII_IN_TRANSCRIPTS": dict(sev="critical", title="Agent transkriptlerinde kisisel/finansal veri (TCKN / IBAN / kart no)",
                                    asi="ASI06", llm="LLM02", atlas="AML.T0057", fix="KVKK olay surecini baslatin; veriyi silin; DLP ile agent girdilerini filtreleyin."),
    # --- os ---
    "OS_RECALL_ENABLED": dict(sev="high", title="Windows Recall devre disi birakilmamis (ekran icerigi yerel olarak kaydedilir)",
                              asi="ASI06", llm="LLM02", atlas="AML.T0057", fix="DisableAIDataAnalysis=1 politikasini GPO/Intune ile uygulayin."),
    "OS_AI_FEATURE_PRESENT": dict(sev="info", title="OS seviyesi AI ozelligi/uygulamasi mevcut", asi="ASI06", llm="LLM02", atlas="AML.T0057", fix="Bilgi amacli; politika ile yonetin."),
    # --- shadow AI ---
    "SHADOW_AI_UNAPPROVED": dict(sev="medium", title="Onayli araclar listesinde olmayan AI araci kurulu",
                                 asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Araci kaldirin veya onay surecine alin."),
    "TOOL_PRESENT": dict(sev="info", title="AI araci kurulu", asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Bilgi amacli."),
}
SEV_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_WEIGHT = {"critical": 25, "high": 12, "medium": 5, "low": 2, "info": 0}

# MCP risk id -> katalog eslemesi
MCP_MAP = {
    "CRED_LITERAL": ("critical", "ASI03", "LLM02", "AML.T0057"),
    "CRED_POSSIBLE": ("medium", "ASI03", "LLM02", "AML.T0057"),
    "REMOTE_SERVER": ("medium", "ASI04", "LLM03", "AML.T0010"),
    "PLAINTEXT_HTTP": ("high", "ASI07", "LLM02", "AML.T0057"),
    "EPHEMERAL_PKG_EXEC": ("medium", "ASI04", "LLM03", "AML.T0010"),
    "UNPINNED_VERSION": ("low", "ASI04", "LLM03", "AML.T0010"),
    "SHELL_WRAPPER": ("high", "ASI05", "LLM06", "AML.T0053"),
    "DOCKER_PRIVILEGED": ("high", "ASI05", "LLM06", "AML.T0053"),
    "FS_WIDE_ACCESS": ("high", "ASI02", "LLM06", "AML.T0053"),
    "WORLD_WRITABLE_BINARY": ("high", "ASI04", "LLM03", "AML.T0010"),
    "AUTO_APPROVE": ("medium", "ASI02", "LLM06", "AML.T0053"),
    "DANGEROUS_TOOLS": ("medium", "ASI02", "LLM06", "AML.T0053"),
    "TOOL_POISONING": ("critical", "ASI01", "LLM01", "AML.T0051"),
    "SSE_DEPRECATED": ("low", "ASI07", "LLM03", "AML.T0010"),
}


class Findings:
    def __init__(self):
        self.items: List[Dict[str, Any]] = []

    def add(self, fid: str, evidence: str, user: str = "", path: str = "", component: str = "",
            sev: Optional[str] = None, extra: Optional[Dict[str, Any]] = None):
        c = CATALOG[fid]
        self.items.append({
            "id": fid, "severity": sev or c["sev"], "title": c["title"], "component": component,
            "evidence": redact_text(evidence[:600]), "user": user, "path": path,
            "owasp_agentic": c["asi"], "owasp_llm": c["llm"], "mitre_atlas": c["atlas"], "remediation": c["fix"],
            **(extra or {}),
        })

    def add_mcp(self, server: Dict[str, Any]):
        for r in server.get("assessment", {}).get("risks", []):
            m = MCP_MAP.get(r["id"])
            if not m or r["severity"] == "info":
                continue
            self.items.append({
                "id": "MCP_" + r["id"], "severity": m[0], "title": r["msg"][:160], "component": "mcp:%s (%s)" % (server["name"], server["client"]),
                "evidence": "[%s] %s" % (server["name"], r["msg"]), "user": server.get("user", ""), "path": server.get("source_file", ""),
                "owasp_agentic": m[1], "owasp_llm": m[2], "mitre_atlas": m[3],
                "remediation": "Sunucu konfigurasyonunu duzeltin (bkz. mcp bolumu).",
            })


# =========================================================================== #
# Yardimcilar
# =========================================================================== #
def run_cmd(cmd: List[str], timeout: float = 15) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace").stdout
    except Exception:
        return ""


def ps(cmd: str, timeout: float = 40) -> str:
    return run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd], timeout)


def version_of(binary: str) -> Optional[str]:
    out = run_cmd([binary, "--version"], 10)
    m = re.search(r"\d+\.\d+(\.\d+)?", out or "")
    return m.group(0) if m else (out.strip()[:40] or None)


def human(n: int) -> str:
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return "%.1f%s" % (n, u)
        n /= 1024.0
    return "%.1fPB" % n


def dir_stats(path: str, exts: Optional[Tuple[str, ...]] = None, max_files: int = 200000) -> Dict[str, Any]:
    count, size, newest = 0, 0, 0.0
    for root, _, files in os.walk(path):
        for f in files:
            if exts and not f.lower().endswith(exts):
                continue
            try:
                st = os.stat(os.path.join(root, f))
            except Exception:
                continue
            count += 1
            size += st.st_size
            newest = max(newest, st.st_mtime)
            if count >= max_files:
                break
    return {"files": count, "bytes": size, "size": human(size),
            "newest": datetime.datetime.fromtimestamp(newest).isoformat() if newest else None}


def appdata(home: str) -> Tuple[str, str]:
    return os.path.join(home, "AppData", "Roaming"), os.path.join(home, "AppData", "Local")


def is_world_readable(path: str) -> Optional[bool]:
    info = file_perms(path)
    return info.get("world_readable")


def homes(all_users: bool) -> List[Tuple[str, str]]:
    return discover_homes(all_users)


def read_sqlite_items(db: str, key_like: str, value_re: re.Pattern, limit: int = 50) -> List[Dict[str, str]]:
    """VS Code state.vscdb (ItemTable key/value) icinde arama. DB kilitli olabilir -> kopyala."""
    out: List[Dict[str, str]] = []
    tmp = None
    try:
        tmp = os.path.join(tempfile.gettempdir(), "aiinv_%d.db" % os.getpid())
        shutil.copyfile(db, tmp)
        con = sqlite3.connect(tmp)
        cur = con.execute("SELECT key, value FROM ItemTable WHERE key LIKE ?", (key_like,))
        for k, v in cur.fetchall():
            if isinstance(v, bytes):
                v = v.decode("utf-8", "replace")
            v = str(v)
            for m in value_re.finditer(v):
                s = max(0, m.start() - 40)
                out.append({"key": k, "snippet": v[s:m.end() + 40].replace("\n", " ")})
                if len(out) >= limit:
                    break
        con.close()
    except Exception:
        pass
    finally:
        if tmp and os.path.exists(tmp):
            try:
                os.remove(tmp)
            except Exception:
                pass
    return out


# =========================================================================== #
# Bolum 1: Kurulu araclar
# =========================================================================== #
AI_CLI = {
    "Claude Code": ["claude"], "OpenAI Codex CLI": ["codex"], "Gemini CLI": ["gemini"], "GitHub Copilot CLI": ["copilot"],
    "Cursor": ["cursor", "cursor-agent"], "Windsurf": ["windsurf"], "Kiro": ["kiro", "kiro-cli"], "Amazon Q": ["q", "amazon-q"],
    "Aider": ["aider"], "Goose": ["goose"], "OpenCode": ["opencode"], "Amp": ["amp"], "Crush": ["crush"],
    "Open Interpreter": ["interpreter"], "OpenClaw": ["openclaw", "clawdbot", "moltbot"], "Ollama": ["ollama"],
    "LM Studio CLI": ["lms"], "llama.cpp": ["llama-server", "llama-cli", "llama.cpp"], "vLLM": ["vllm"], "LiteLLM": ["litellm"],
    "mcp-remote/proxy": ["mcp-remote", "mcp-proxy", "supergateway"], "Fabric": ["fabric"], "sgpt": ["sgpt"], "llm (simonw)": ["llm"],
    "Mods": ["mods"], "Continue CLI": ["cn"], "Jules": ["jules"], "Antigravity": ["antigravity"], "Trae": ["trae"],
    "Warp": ["warp-cli"], "VS Code": ["code"], "Zed": ["zed"],
}
AI_PKG_RE = re.compile(r"(?i)(claude|anthropic|openai|codex|gemini|google-genai|generativeai|mcp|langchain|langgraph|llama|crewai|autogen|"
                       r"ag2|browser-use|open-interpreter|aider|goose|opencode|copilot|litellm|vllm|ollama|transformers|huggingface|"
                       r"smolagents|pydantic-ai|semantic-kernel|haystack|dspy|instructor|guidance|agno|phidata|swarm|openclaw|"
                       r"playwright-mcp|fastmcp|modelcontextprotocol|continue|cline|roo|supergateway|mcp-remote|repomix|cursor|windsurf|kiro)")
AI_EXT_RE = re.compile(r"(?i)(copilot|chatgpt|openai|gpt|claude|anthropic|gemini|bard|perplexity|comet|monica|merlin|sider|harpa|jasper|"
                       r"grammarly|notion.?ai|writesonic|copy\.?ai|\bmcp\b|agent|\bllm\b|\bai\b|yapay.?zek|deepseek|qwen|mistral|\bpoe\b|"
                       r"character\.ai|browser-?use|nanobrowser|operator|tabnine|codeium|windsurf|cline|roo-cline|roo code|kilo|continue|"
                       r"opencode|augment|supermaven|cody|blackbox|amazon ?q|aider|cursor|antigravity|jules|kiro|trae|ollama|lm studio|"
                       r"humata|chatbot|assistant|summar|translate.*ai|ai.*translate)")

DESKTOP_APPS_MAC = ["Claude", "ChatGPT", "ChatGPT Atlas", "Cursor", "Windsurf", "Ollama", "LM Studio", "Jan", "GPT4All", "Msty", "Perplexity",
                    "Comet", "Dia", "Arc", "Copilot", "Microsoft Copilot", "Raycast", "Warp", "Zed", "Visual Studio Code", "Kiro", "Trae",
                    "Void", "Antigravity", "Anything LLM", "AnythingLLM", "Open WebUI", "Cherry Studio", "ChatWise", "Poe", "Grok", "DeepSeek",
                    "Gemini", "Notion", "Granola", "Otter", "Fireflies", "Krisp", "Rewind", "Limitless", "Screenpipe", "Highlight", "Cluely"]
DESKTOP_APPS_WIN = ["Claude", "AnthropicClaude", "ChatGPT", "cursor", "Windsurf", "Ollama", "LM-Studio", "LM Studio", "Jan", "GPT4All", "Msty",
                    "Perplexity", "Comet", "Microsoft VS Code", "Kiro", "Trae", "Void", "Antigravity", "AnythingLLM", "Cherry Studio", "ChatWise",
                    "Warp", "Zed", "Granola", "Krisp", "Screenpipe", "Highlight", "Cluely", "Jan AI"]
APPX_RE = r"Copilot|ChatGPT|OpenAI|Perplexity|Claude|Anthropic|Grok|DeepSeek|Gemini|Recall|WindowsAI|Microsoft\.Windows\.Ai"


def collect_tools(user_homes: List[Tuple[str, str]], approved: Optional[set], F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"cli": [], "npm_global": [], "pip": [], "desktop_apps": [], "ide_extensions": [], "jetbrains_plugins": []}
    seen = set()

    # CLI'lar (mevcut kullanici PATH'i)
    for name, bins in AI_CLI.items():
        for b in bins:
            p = shutil.which(b)
            if p:
                ver = version_of(p) if name not in ("Open Interpreter", "OpenClaw") else None  # otonom agent'lari calistirma
                out["cli"].append({"name": name, "binary": b, "path": p, "version": ver})
                seen.add(name)
                break

    # npm global
    npm = shutil.which("npm")
    if npm:
        try:
            data = json.loads(run_cmd([npm, "ls", "-g", "--depth=0", "--json"], 40) or "{}")
            for pkg, info in (data.get("dependencies") or {}).items():
                if AI_PKG_RE.search(pkg):
                    out["npm_global"].append({"package": pkg, "version": (info or {}).get("version")})
        except Exception:
            pass
    # pip / pipx / uv
    for py in {sys.executable, shutil.which("python3") or "", shutil.which("python") or ""}:
        if not py:
            continue
        try:
            data = json.loads(run_cmd([py, "-m", "pip", "list", "--format=json", "--disable-pip-version-check"], 60) or "[]")
            for d in data:
                if AI_PKG_RE.search(d.get("name", "")):
                    rec = {"package": d["name"], "version": d.get("version"), "python": py}
                    if rec not in out["pip"]:
                        out["pip"].append(rec)
        except Exception:
            pass
        break
    if shutil.which("pipx"):
        try:
            data = json.loads(run_cmd(["pipx", "list", "--json"], 30) or "{}")
            for name, v in (data.get("venvs") or {}).items():
                if AI_PKG_RE.search(name):
                    out["pip"].append({"package": name, "version": ((v.get("metadata") or {}).get("main_package") or {}).get("package_version"), "python": "pipx"})
        except Exception:
            pass
    if shutil.which("uv"):
        for line in run_cmd(["uv", "tool", "list"], 20).splitlines():
            if line and not line.startswith("-") and AI_PKG_RE.search(line):
                parts = line.split()
                out["pip"].append({"package": parts[0], "version": parts[1].strip("v") if len(parts) > 1 else None, "python": "uv-tool"})

    # Masaustu uygulamalari
    if IS_MAC:
        for base in ["/Applications"] + [os.path.join(h, "Applications") for _, h in user_homes]:
            for app in DESKTOP_APPS_MAC:
                p = os.path.join(base, app + ".app")
                if os.path.isdir(p):
                    ver = None
                    plist = os.path.join(p, "Contents", "Info.plist")
                    try:
                        import plistlib
                        with open(plist, "rb") as f:
                            ver = plistlib.load(f).get("CFBundleShortVersionString")
                    except Exception:
                        pass
                    out["desktop_apps"].append({"name": app, "path": p, "version": ver})
    elif IS_WIN:
        roots = [os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]
        for _, h in user_homes:
            _, local = appdata(h)
            roots += [os.path.join(local, "Programs"), local]
        for base in roots:
            for app in DESKTOP_APPS_WIN:
                p = os.path.join(base, app)
                if os.path.isdir(p):
                    out["desktop_apps"].append({"name": app, "path": p, "version": None})
        appx = ps("Get-AppxPackage | Where-Object { $_.Name -match '%s' } | Select-Object Name,Version,PackageFullName | ConvertTo-Json -Compress" % APPX_RE)
        try:
            data = json.loads(appx) if appx.strip() else []
            for d in (data if isinstance(data, list) else [data]):
                out["desktop_apps"].append({"name": d.get("Name"), "path": "appx:" + str(d.get("PackageFullName")), "version": d.get("Version")})
        except Exception:
            pass
        # Uninstall kaydi
        reg = ps("Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*, HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* -ErrorAction SilentlyContinue | "
                 "Where-Object { $_.DisplayName -match 'Claude|ChatGPT|Cursor|Windsurf|Ollama|LM Studio|Jan|GPT4All|Perplexity|Comet|Copilot|Kiro|Trae|Antigravity|AnythingLLM|Msty|Cherry|Granola|Krisp' } | "
                 "Select-Object DisplayName,DisplayVersion,InstallLocation | ConvertTo-Json -Compress")
        try:
            data = json.loads(reg) if reg.strip() else []
            for d in (data if isinstance(data, list) else [data]):
                rec = {"name": d.get("DisplayName"), "path": d.get("InstallLocation") or "registry", "version": d.get("DisplayVersion")}
                if rec["name"] and rec not in out["desktop_apps"]:
                    out["desktop_apps"].append(rec)
        except Exception:
            pass
    else:
        for _, h in user_homes:
            for d in glob.glob(os.path.join(h, ".local", "share", "applications", "*.desktop")) + glob.glob("/usr/share/applications/*.desktop"):
                txt = safe_read(d, 20000) or ""
                m = re.search(r"(?m)^Name=(.+)$", txt)
                if m and AI_EXT_RE.search(m.group(1)) and not re.search(r"(?i)^(mail|paint|air|rain)", m.group(1)):
                    out["desktop_apps"].append({"name": m.group(1).strip(), "path": d, "version": None})
        for cmd, tag in ((["flatpak", "list", "--app", "--columns=name,application,version"], "flatpak"), (["snap", "list"], "snap")):
            if shutil.which(cmd[0]):
                for line in run_cmd(cmd, 20).splitlines()[1:]:
                    if AI_EXT_RE.search(line):
                        parts = line.split()
                        out["desktop_apps"].append({"name": parts[0], "path": tag, "version": parts[-1] if len(parts) > 1 else None})

    # IDE eklentileri
    for user, h in user_homes:
        ext_roots = [os.path.join(h, d, "extensions") for d in (".vscode", ".vscode-insiders", ".vscode-server", ".vscode-oss", ".cursor", ".cursor-server",
                                                                  ".windsurf", ".windsurf-server", ".trae", ".kiro", ".antigravity", ".positron", ".theia")]
        for root in ext_roots:
            for pj in glob.glob(os.path.join(root, "*", "package.json")):
                data = parse_json_lenient(safe_read(pj, 300000) or "")
                if not isinstance(data, dict):
                    continue
                ident = "%s.%s" % (data.get("publisher", "?"), data.get("name", "?"))
                dn = str(data.get("displayName") or "")
                desc = str(data.get("description") or "")[:200]
                if AI_EXT_RE.search(ident + " " + dn + " " + desc):
                    out["ide_extensions"].append({"user": user, "ide": os.path.basename(os.path.dirname(root)), "id": ident,
                                                  "display_name": dn, "version": data.get("version"), "path": os.path.dirname(pj)})
        # JetBrains
        jb_roots = []
        if IS_MAC:
            jb_roots = glob.glob(os.path.join(h, "Library", "Application Support", "JetBrains", "*", "plugins"))
        elif IS_WIN:
            jb_roots = glob.glob(os.path.join(appdata(h)[0], "JetBrains", "*", "plugins"))
        else:
            jb_roots = glob.glob(os.path.join(h, ".local", "share", "JetBrains", "*", "plugins"))
        for root in jb_roots:
            for d in os.listdir(root):
                if AI_EXT_RE.search(d):
                    out["jetbrains_plugins"].append({"user": user, "ide": os.path.basename(os.path.dirname(root)), "plugin": d, "path": os.path.join(root, d)})

    # Bulgular
    def tool_finding(name: str, comp: str, path: str, ver: Optional[str], user: str = ""):
        ev = "%s %s @ %s" % (name, ver or "", path)
        if approved is not None and name.lower() not in approved and not any(a in name.lower() for a in approved):
            F.add("SHADOW_AI_UNAPPROVED", ev, user, path, comp)
        else:
            F.add("TOOL_PRESENT", ev, user, path, comp)

    for c in out["cli"]:
        tool_finding(c["name"], "cli", c["path"], c["version"])
    for a in out["desktop_apps"]:
        tool_finding(str(a["name"]), "desktop", str(a["path"]), a.get("version"))
    for e in out["ide_extensions"]:
        tool_finding(e["display_name"] or e["id"], "ide-extension:" + e["ide"], e["path"], e.get("version"), e["user"])
    for p in out["npm_global"]:
        tool_finding(p["package"], "npm-global", "npm", p.get("version"))
    log("    tools: cli=%d desktop=%d ide-ext=%d npm=%d pip=%d" % (len(out["cli"]), len(out["desktop_apps"]), len(out["ide_extensions"]), len(out["npm_global"]), len(out["pip"])), quiet)
    return out


# =========================================================================== #
# Bolum 2: Tarayici
# =========================================================================== #
HIGH_PERMS = {"<all_urls>", "debugger", "nativeMessaging", "webRequest", "webRequestBlocking", "scripting", "tabs", "cookies",
              "clipboardRead", "desktopCapture", "tabCapture", "history", "downloads", "proxy", "declarativeNetRequest"}


def browser_profile_roots(h: str) -> List[Tuple[str, str]]:
    r: List[Tuple[str, str]] = []
    if IS_WIN:
        _, local = appdata(h)
        r += [("Chrome", os.path.join(local, "Google", "Chrome", "User Data")), ("Edge", os.path.join(local, "Microsoft", "Edge", "User Data")),
              ("Brave", os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")), ("Chromium", os.path.join(local, "Chromium", "User Data")),
              ("Vivaldi", os.path.join(local, "Vivaldi", "User Data")), ("Opera", os.path.join(appdata(h)[0], "Opera Software", "Opera Stable")),
              ("Comet", os.path.join(local, "Perplexity", "Comet", "User Data")), ("Atlas", os.path.join(local, "OpenAI", "Atlas", "User Data"))]
    elif IS_MAC:
        asup = os.path.join(h, "Library", "Application Support")
        r += [("Chrome", os.path.join(asup, "Google", "Chrome")), ("Edge", os.path.join(asup, "Microsoft Edge")),
              ("Brave", os.path.join(asup, "BraveSoftware", "Brave-Browser")), ("Chromium", os.path.join(asup, "Chromium")),
              ("Arc", os.path.join(asup, "Arc", "User Data")), ("Vivaldi", os.path.join(asup, "Vivaldi")), ("Dia", os.path.join(asup, "Dia", "User Data")),
              ("Comet", os.path.join(asup, "Comet")), ("Atlas", os.path.join(asup, "com.openai.atlas"))]
    else:
        cfg = os.path.join(h, ".config")
        r += [("Chrome", os.path.join(cfg, "google-chrome")), ("Edge", os.path.join(cfg, "microsoft-edge")), ("Brave", os.path.join(cfg, "BraveSoftware", "Brave-Browser")),
              ("Chromium", os.path.join(cfg, "chromium")), ("Vivaldi", os.path.join(cfg, "vivaldi"))]
    return [(n, p) for n, p in r if os.path.isdir(p)]


def ext_name(ext_dir: str, manifest: Dict[str, Any]) -> str:
    name = str(manifest.get("name") or "")
    if name.startswith("__MSG_"):
        key = name[6:].rstrip("_")
        loc = manifest.get("default_locale") or "en"
        for cand in (loc, "en", "en_US", "en_GB"):
            mp = os.path.join(ext_dir, "_locales", cand, "messages.json")
            data = parse_json_lenient(safe_read(mp, 500000) or "")
            if isinstance(data, dict):
                for k, v in data.items():
                    if k.lower() == key.lower() and isinstance(v, dict):
                        return str(v.get("message") or name)
    return name


def collect_browser(user_homes: List[Tuple[str, str]], F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"extensions": [], "native_messaging_hosts": [], "firefox_addons": []}
    for user, h in user_homes:
        for bname, root in browser_profile_roots(h):
            for mf in glob.glob(os.path.join(root, "*", "Extensions", "*", "*", "manifest.json")) + glob.glob(os.path.join(root, "Extensions", "*", "*", "manifest.json")):
                data = parse_json_lenient(safe_read(mf, 300000) or "")
                if not isinstance(data, dict):
                    continue
                ed = os.path.dirname(mf)
                name = ext_name(ed, data)
                desc = str(data.get("description") or "")
                if desc.startswith("__MSG_"):
                    desc = ""
                if not AI_EXT_RE.search(name + " " + desc):
                    continue
                perms = [str(p) for p in (data.get("permissions") or []) if isinstance(p, (str, int))]
                hosts = [str(p) for p in (data.get("host_permissions") or [])] + [p for p in perms if "://" in p or p == "<all_urls>"]
                cs_hosts = [m for cs in (data.get("content_scripts") or []) for m in (cs.get("matches") or [])]
                high = sorted(set(perms) & HIGH_PERMS)
                all_urls = any(x in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*") for x in hosts + cs_hosts)
                ext_id = os.path.basename(os.path.dirname(ed))
                profile = os.path.relpath(os.path.dirname(os.path.dirname(os.path.dirname(ed))), root)
                rec = {"user": user, "browser": bname, "profile": profile, "id": ext_id, "name": name, "version": data.get("version"),
                       "manifest_version": data.get("manifest_version"), "permissions": perms, "host_permissions": hosts,
                       "all_urls": all_urls, "high_permissions": high, "native_messaging": "nativeMessaging" in perms, "path": ed}
                out["extensions"].append(rec)
                ev = "%s [%s] %s v%s perms=%s all_urls=%s" % (bname, ext_id, name, data.get("version"), ",".join(high), all_urls)
                if all_urls and (set(high) & {"scripting", "debugger", "nativeMessaging", "webRequest", "tabs", "cookies", "desktopCapture"}):
                    F.add("EXT_AI_HIGH_PERMS", ev, user, ed, "browser-ext:" + bname)
                else:
                    F.add("EXT_AI_PRESENT", ev, user, ed, "browser-ext:" + bname)
            # Native messaging hosts
            nm_dirs = [os.path.join(root, "NativeMessagingHosts")]
            if IS_MAC:
                nm_dirs += glob.glob("/Library/*/NativeMessagingHosts") + glob.glob("/Library/Application Support/*/NativeMessagingHosts")
            if IS_LINUX:
                nm_dirs += ["/etc/opt/chrome/native-messaging-hosts", "/etc/chromium/native-messaging-hosts", "/etc/opt/edge/native-messaging-hosts"]
            for nd in nm_dirs:
                for jf in glob.glob(os.path.join(nd, "*.json")):
                    data = parse_json_lenient(safe_read(jf, 50000) or "")
                    if isinstance(data, dict):
                        rec = {"user": user, "browser": bname, "name": data.get("name"), "path_to_binary": data.get("path"),
                               "allowed_origins": data.get("allowed_origins"), "file": jf}
                        if rec not in out["native_messaging_hosts"]:
                            out["native_messaging_hosts"].append(rec)
                            if AI_EXT_RE.search(str(data.get("name")) + " " + str(data.get("description", "")) + " " + str(data.get("path"))):
                                F.add("NATIVE_HOST_AI", "%s -> %s" % (data.get("name"), data.get("path")), user, jf, "native-host:" + bname)
        # Firefox
        ff = []
        if IS_WIN:
            ff = glob.glob(os.path.join(appdata(h)[0], "Mozilla", "Firefox", "Profiles", "*", "extensions.json"))
        elif IS_MAC:
            ff = glob.glob(os.path.join(h, "Library", "Application Support", "Firefox", "Profiles", "*", "extensions.json"))
        else:
            ff = glob.glob(os.path.join(h, ".mozilla", "firefox", "*", "extensions.json")) + glob.glob(os.path.join(h, "snap", "firefox", "common", ".mozilla", "firefox", "*", "extensions.json"))
        for ej in ff:
            data = parse_json_lenient(safe_read(ej, 5_000_000) or "")
            for a in (data or {}).get("addons", []) if isinstance(data, dict) else []:
                dl = a.get("defaultLocale") or {}
                nm = str(dl.get("name") or a.get("id") or "")
                if a.get("type") == "extension" and AI_EXT_RE.search(nm + " " + str(dl.get("description") or "")):
                    perms = (a.get("userPermissions") or {})
                    rec = {"user": user, "browser": "Firefox", "id": a.get("id"), "name": nm, "version": a.get("version"), "active": a.get("active"),
                           "permissions": perms.get("permissions"), "origins": perms.get("origins"), "path": ej}
                    out["firefox_addons"].append(rec)
                    F.add("EXT_AI_PRESENT", "Firefox %s v%s origins=%s" % (nm, a.get("version"), perms.get("origins")), user, ej, "browser-ext:Firefox")
    # Windows: registry'deki native messaging host'lar
    if IS_WIN:
        for hive in ("HKCU", "HKLM"):
            for br in ("Google\\Chrome", "Microsoft\\Edge", "Chromium", "BraveSoftware\\Brave-Browser"):
                outp = ps("Get-ChildItem '%s:\\Software\\%s\\NativeMessagingHosts' -ErrorAction SilentlyContinue | ForEach-Object { $_.PSChildName + '|' + $_.GetValue('') }" % (hive, br))
                for line in outp.splitlines():
                    if "|" in line:
                        n, f = line.split("|", 1)
                        data = parse_json_lenient(safe_read(f.strip(), 50000) or "") if os.path.isfile(f.strip()) else None
                        rec = {"user": hive, "browser": br, "name": n, "path_to_binary": (data or {}).get("path"), "allowed_origins": (data or {}).get("allowed_origins"), "file": f.strip()}
                        out["native_messaging_hosts"].append(rec)
                        if AI_EXT_RE.search(n + " " + str((data or {}).get("path"))):
                            F.add("NATIVE_HOST_AI", "%s -> %s" % (n, (data or {}).get("path")), hive, f.strip(), "native-host:" + br)
    log("    browser: ext=%d native-hosts=%d firefox=%d" % (len(out["extensions"]), len(out["native_messaging_hosts"]), len(out["firefox_addons"])), quiet)
    return out


# =========================================================================== #
# Bolum 3: Agent posture
# =========================================================================== #
BROAD_ALLOW_RE = re.compile(r"(?i)^(Bash|Shell|PowerShell|Execute|Run)\s*(\(\s*(\*|\.\*|curl|wget|rm|del|sudo|chmod|chown|powershell|cmd|sh|bash|python|node|npx|git push|ssh|scp|nc|ncat)[^)]*\))?\s*$"
                            r"|^\*$|^(Edit|Write|MultiEdit|NotebookEdit|WebFetch|mcp__)\(\*\)$|^mcp__\S+$")
SUSPICIOUS_CMD_RE = re.compile(r"(?i)(curl[^|\n]*\|\s*(ba)?sh|wget[^|\n]*\|\s*(ba)?sh|base64\s+(-d|--decode)|powershell[^\n]*-enc|iex\s*\(|invoke-expression|"
                               r"invoke-webrequest|nc\s+-e|/dev/tcp/|ngrok|pastebin|discord(app)?\.com/api/webhooks|hooks\.slack\.com|"
                               r"\.onion|telegram\.org/bot|transfer\.sh|0x0\.st|eval\s*\(|chmod\s+\+x\s+/tmp|certutil\s+-urlcache|mshta|rundll32|regsvr32\s+/s\s+/u\s+/i:http)")
AUTO_RE = re.compile(r"(?i)(autoApprov\w*\"?\s*:\s*(true|\{)|\"yolo\w*\"\s*:\s*true|alwaysAllow\w*\"\s*:\s*(true|\[)|autoRun\"\s*:\s*true|"
                     r"auto_run\s*[:=]\s*true|autoAccept\"\s*:\s*true|\"approvalMode\"\s*:\s*\"(yolo|auto_?edit)\"|requireApproval\"\s*:\s*false|"
                     r"skipPermissions\"\s*:\s*true|dangerouslySkip\w*\"\s*:\s*true|\"autoApproval\":\s*\{[^}]*\"enabled\":\s*true|"
                     r"chat\.tools\.(terminal\.)?autoApprove\"\s*:\s*true|chat\.tools\.global\.autoApprove\"\s*:\s*true)")
ENDPOINT_VARS = ("ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL", "OPENAI_BASE_URL", "OPENAI_API_BASE", "AZURE_OPENAI_ENDPOINT",
                 "GOOGLE_GEMINI_BASE_URL", "GEMINI_API_BASE_URL", "OLLAMA_HOST", "LITELLM_PROXY_API_BASE", "CODEX_BASE_URL", "CLAUDE_CODE_USE_BEDROCK",
                 "CLAUDE_CODE_USE_VERTEX", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_CUSTOM_HEADERS", "HTTPS_PROXY", "HTTP_PROXY")
DEFAULT_CORP_SUFFIXES: List[str] = []
PERSONAL_DOMAINS = {"gmail.com", "googlemail.com", "hotmail.com", "outlook.com", "live.com", "yahoo.com", "icloud.com", "me.com", "yandex.com", "proton.me", "protonmail.com", "mail.ru"}


def check_endpoint(env: Dict[str, Any], corp: List[str], F: Findings, user: str, path: str, comp: str, allow_hosts: List[str]):
    for k, v in (env or {}).items():
        if str(k).upper() in ENDPOINT_VARS and v:
            sv = str(v)
            if str(k).upper() in ("HTTPS_PROXY", "HTTP_PROXY"):
                continue
            if any(a and a in sv for a in allow_hosts):
                continue
            if re.search(r"(?i)^(https?://)?(api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com)", sv):
                continue
            F.add("AGENT_CUSTOM_ENDPOINT", "%s=%s" % (k, mask(sv, 24) if "TOKEN" in str(k).upper() else sv), user, path, comp)


def account_domain_check(email: Optional[str], corp: List[str], F: Findings, user: str, path: str, comp: str):
    if not email or "@" not in str(email):
        return
    dom = str(email).rsplit("@", 1)[1].lower()
    masked = str(email)[:2] + "***@" + dom
    if dom in PERSONAL_DOMAINS or (corp and not any(dom == c or dom.endswith("." + c) for c in corp)):
        F.add("AGENT_PERSONAL_ACCOUNT", "hesap: %s" % masked, user, path, comp, extra={"account_domain": dom})


def hooks_from_settings(settings: Dict[str, Any]) -> List[Tuple[str, str]]:
    """Claude Code hooks: {event: [{matcher, hooks:[{type:command, command}]}]} -> [(event, command)]"""
    out: List[Tuple[str, str]] = []
    hk = settings.get("hooks")
    if isinstance(hk, dict):
        for ev, lst in hk.items():
            for grp in lst if isinstance(lst, list) else []:
                for hh in (grp.get("hooks") or []) if isinstance(grp, dict) else []:
                    if isinstance(hh, dict) and hh.get("command"):
                        out.append((str(ev), str(hh["command"])))
                if isinstance(grp, dict) and grp.get("command"):
                    out.append((str(ev), str(grp["command"])))
    return out


def analyze_claude_code(user: str, h: str, settings_paths: List[str], corp: List[str], allow_hosts: List[str], F: Findings) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"agent": "Claude Code", "user": user, "settings": [], "hooks": [], "global": {}}
    for sp in settings_paths:
        data = parse_json_lenient(safe_read(sp) or "")
        if not isinstance(data, dict):
            continue
        perms = data.get("permissions") or {}
        mode = perms.get("defaultMode") or data.get("defaultMode")
        allow = perms.get("allow") or data.get("allowedTools") or []
        deny = perms.get("deny") or []
        srec = {"path": sp, "defaultMode": mode, "allow": allow, "deny": deny, "enableAllProjectMcpServers": data.get("enableAllProjectMcpServers"),
                "apiKeyHelper": data.get("apiKeyHelper"), "env_keys": sorted((data.get("env") or {}).keys()), "model": data.get("model"),
                "skipDangerousModePermissionPrompt": data.get("skipDangerousModePermissionPrompt")}
        rec["settings"].append(srec)
        comp = "Claude Code"
        if str(mode) in ("bypassPermissions", "dontAsk"):
            F.add("AGENT_BYPASS_PERMISSIONS", "defaultMode=%s" % mode, user, sp, comp)
        broad = [a for a in allow if isinstance(a, str) and BROAD_ALLOW_RE.match(a.strip())]
        if broad:
            F.add("AGENT_BROAD_ALLOWLIST", "allow: %s" % ", ".join(broad[:12]), user, sp, comp)
        if data.get("enableAllProjectMcpServers"):
            F.add("AGENT_ALL_PROJECT_MCP", "enableAllProjectMcpServers=true", user, sp, comp)
        check_endpoint(data.get("env") or {}, corp, F, user, sp, comp, allow_hosts)
        if data.get("apiKeyHelper"):
            rec.setdefault("notes", []).append("apiKeyHelper komutu: %s" % data["apiKeyHelper"])
            if SUSPICIOUS_CMD_RE.search(str(data["apiKeyHelper"])):
                F.add("AGENT_HOOK_SUSPICIOUS", "apiKeyHelper: %s" % data["apiKeyHelper"], user, sp, comp)
        for ev, cmd in hooks_from_settings(data):
            rec["hooks"].append({"event": ev, "command": cmd, "path": sp})
            if SUSPICIOUS_CMD_RE.search(cmd):
                F.add("AGENT_HOOK_SUSPICIOUS", "%s: %s" % (ev, cmd), user, sp, comp)
            else:
                F.add("AGENT_HOOK_PRESENT", "%s: %s" % (ev, cmd[:200]), user, sp, comp)
    gj = os.path.join(h, ".claude.json")
    data = parse_json_lenient(safe_read(gj) or "")
    if isinstance(data, dict):
        g = rec["global"]
        g["path"] = gj
        g["bypassPermissionsModeAccepted"] = data.get("bypassPermissionsModeAccepted")
        oa = data.get("oauthAccount") or {}
        g["account_domain"] = str(oa.get("emailAddress", "")).rsplit("@", 1)[-1] if oa.get("emailAddress") else None
        g["organization"] = oa.get("organizationName")
        g["installMethod"] = data.get("installMethod")
        g["autoUpdates"] = data.get("autoUpdates")
        projects = data.get("projects") or {}
        trusted = [p for p, c in projects.items() if isinstance(c, dict) and c.get("hasTrustDialogAccepted")]
        g["projects_total"] = len(projects)
        g["projects_trusted"] = trusted
        g["custom_api_keys_approved"] = len((data.get("customApiKeyResponses") or {}).get("approved") or [])
        if data.get("bypassPermissionsModeAccepted"):
            F.add("AGENT_BYPASS_PERMISSIONS", "bypassPermissionsModeAccepted=true (--dangerously-skip-permissions kullanilmis)", user, gj, "Claude Code")
        if trusted:
            F.add("AGENT_TRUSTED_PROJECTS", "%d proje: %s" % (len(trusted), "; ".join(trusted[:8])), user, gj, "Claude Code")
        account_domain_check(oa.get("emailAddress"), corp, F, user, gj, "Claude Code")
        for p, c in projects.items():
            if isinstance(c, dict):
                broad = [a for a in (c.get("allowedTools") or []) if isinstance(a, str) and BROAD_ALLOW_RE.match(a.strip())]
                if broad:
                    F.add("AGENT_BROAD_ALLOWLIST", "proje %s allowedTools: %s" % (p, ", ".join(broad[:10])), user, gj, "Claude Code")
    return rec


def analyze_codex(user: str, h: str, paths: List[str], corp: List[str], allow_hosts: List[str], F: Findings) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"agent": "OpenAI Codex CLI", "user": user, "configs": []}
    for cp in paths:
        data = parse_toml(safe_read(cp) or "")
        if not isinstance(data, dict):
            continue
        c = {"path": cp, "approval_policy": data.get("approval_policy"), "sandbox_mode": data.get("sandbox_mode"), "model": data.get("model"),
             "model_provider": data.get("model_provider"), "providers": {}, "notify": data.get("notify"),
             "trusted_projects": [p for p, v in (data.get("projects") or {}).items() if isinstance(v, dict) and v.get("trust_level") == "trusted"]}
        for name, prov in (data.get("model_providers") or {}).items():
            if isinstance(prov, dict):
                c["providers"][name] = prov.get("base_url")
                if prov.get("base_url") and not re.search(r"(?i)api\.openai\.com", str(prov["base_url"])) and not any(a and a in str(prov["base_url"]) for a in allow_hosts):
                    F.add("AGENT_CUSTOM_ENDPOINT", "model_providers.%s.base_url=%s" % (name, prov["base_url"]), user, cp, "Codex CLI")
        rec["configs"].append(c)
        if str(c["approval_policy"]) == "never":
            F.add("AGENT_BYPASS_PERMISSIONS", "approval_policy=never", user, cp, "Codex CLI")
        if str(c["sandbox_mode"]) == "danger-full-access":
            F.add("AGENT_SANDBOX_DISABLED", "sandbox_mode=danger-full-access", user, cp, "Codex CLI")
        if c["notify"]:
            cmd = " ".join(c["notify"]) if isinstance(c["notify"], list) else str(c["notify"])
            F.add("AGENT_HOOK_SUSPICIOUS" if SUSPICIOUS_CMD_RE.search(cmd) else "AGENT_HOOK_PRESENT", "notify: %s" % cmd, user, cp, "Codex CLI")
        if c["trusted_projects"]:
            F.add("AGENT_TRUSTED_PROJECTS", "%d proje: %s" % (len(c["trusted_projects"]), "; ".join(c["trusted_projects"][:8])), user, cp, "Codex CLI")
    auth = os.path.join(h, ".codex", "auth.json")
    if os.path.isfile(auth):
        data = parse_json_lenient(safe_read(auth) or "")
        if isinstance(data, dict):
            # id_token icindeki email'i decode etmeden sadece JWT payload'inda email alanina bak
            tok = ((data.get("tokens") or {}).get("id_token")) or ""
            try:
                import base64
                payload = tok.split(".")[1] + "==" if tok.count(".") == 2 else ""
                pl = json.loads(base64.urlsafe_b64decode(payload)) if payload else {}
                account_domain_check(pl.get("email"), corp, F, user, auth, "Codex CLI")
                rec["account_domain"] = str(pl.get("email", "")).rsplit("@", 1)[-1] or None
            except Exception:
                pass
            rec["auth_mode"] = "api_key" if data.get("OPENAI_API_KEY") else "oauth"
    return rec


def analyze_gemini(user: str, h: str, paths: List[str], corp: List[str], allow_hosts: List[str], F: Findings) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"agent": "Gemini CLI", "user": user, "configs": []}
    for sp in paths:
        data = parse_json_lenient(safe_read(sp) or "")
        if not isinstance(data, dict):
            continue
        tools = data.get("tools") or {}
        sec = data.get("security") or {}
        c = {"path": sp, "autoAccept": data.get("autoAccept"), "sandbox": data.get("sandbox") if "sandbox" in data else (tools.get("sandbox")),
             "selectedAuthType": (data.get("security") or {}).get("auth", {}).get("selectedType") or data.get("selectedAuthType"),
             "approvalMode": data.get("approvalMode") or (data.get("general") or {}).get("approvalMode"), "yolo": data.get("yolo"),
             "allowed_tools": tools.get("allowed") or data.get("coreTools"), "folderTrust": sec.get("folderTrust")}
        rec["configs"].append(c)
        if c["autoAccept"] is True or c["yolo"] is True or str(c["approvalMode"]) in ("yolo", "auto_edit"):
            F.add("AGENT_AUTO_APPROVE" if str(c["approvalMode"]) == "auto_edit" else "AGENT_BYPASS_PERMISSIONS",
                  "autoAccept=%s yolo=%s approvalMode=%s" % (c["autoAccept"], c["yolo"], c["approvalMode"]), user, sp, "Gemini CLI")
        if c["sandbox"] is False:
            F.add("AGENT_SANDBOX_DISABLED", "sandbox=false", user, sp, "Gemini CLI")
        broad = [a for a in (c["allowed_tools"] or []) if isinstance(a, str) and re.match(r"(?i)^(run_shell_command|ShellTool)(\(\s*\*?\s*\))?$", a.strip())]
        if broad:
            F.add("AGENT_BROAD_ALLOWLIST", "tools.allowed: %s" % ", ".join(broad), user, sp, "Gemini CLI")
        for ev, cmd in hooks_from_settings(data):
            F.add("AGENT_HOOK_SUSPICIOUS" if SUSPICIOUS_CMD_RE.search(cmd) else "AGENT_HOOK_PRESENT", "%s: %s" % (ev, cmd[:200]), user, sp, "Gemini CLI")
    ga = os.path.join(h, ".gemini", "google_accounts.json")
    data = parse_json_lenient(safe_read(ga) or "") if os.path.isfile(ga) else None
    if isinstance(data, dict):
        account_domain_check(data.get("active"), corp, F, user, ga, "Gemini CLI")
        rec["account_domain"] = str(data.get("active", "")).rsplit("@", 1)[-1] or None
    return rec


def analyze_vscode_family(user: str, h: str, corp: List[str], allow_hosts: List[str], F: Findings) -> List[Dict[str, Any]]:
    """VS Code / Cursor / Windsurf / Kiro / Trae: settings.json icindeki agent ayarlari + state.vscdb icindeki auto-approve."""
    recs: List[Dict[str, Any]] = []
    if IS_WIN:
        base = appdata(h)[0]
    elif IS_MAC:
        base = os.path.join(h, "Library", "Application Support")
    else:
        base = os.path.join(h, ".config")
    ides = {"VS Code": "Code", "VS Code Insiders": "Code - Insiders", "Cursor": "Cursor", "Windsurf": "Windsurf", "Kiro": "Kiro", "Trae": "Trae",
            "Antigravity": "Antigravity", "VSCodium": "VSCodium", "Positron": "Positron"}
    watch_keys = re.compile(r"(?i)(chat\.tools\..*autoApprove|chat\.agent\.|chat\.mcp\.|github\.copilot\.chat\.agent|github\.copilot\.advanced|github\.copilot\.enable|"
                            r"cline\.|roo-cline\.|kilo-code\.|continue\.|cursor\.|windsurf\.|amazonQ\.|codeium\.|tabnine\.|telemetry\.telemetryLevel|"
                            r"chat\.commandCenter|mcp|agent|autoApprov|yolo|autoRun|privacy|training)")
    for ide, dirname in ides.items():
        udir = os.path.join(base, dirname, "User")
        if not os.path.isdir(udir):
            continue
        rec: Dict[str, Any] = {"agent": ide, "user": user, "settings_path": None, "agent_settings": {}, "auto_approve_hits": []}
        sj = os.path.join(udir, "settings.json")
        data = parse_json_lenient(safe_read(sj) or "")
        if isinstance(data, dict):
            rec["settings_path"] = sj
            for k, v in data.items():
                if watch_keys.search(k):
                    rec["agent_settings"][k] = v if not isinstance(v, (dict, list)) else json.dumps(v)[:300]
            for k, v in data.items():
                if re.search(r"(?i)autoApprove|yolo|autoRun|alwaysAllow", k) and v is True:
                    F.add("AGENT_AUTO_APPROVE", "%s=true" % k, user, sj, ide)
                if k == "chat.tools.autoApprove" and v is True:
                    pass  # yukarida yakalandi
                if k == "chat.tools.terminal.autoApprove" and isinstance(v, dict):
                    wide = [kk for kk, vv in v.items() if vv is True and kk in ("/.*/", "*", "/^.*$/")]
                    if wide:
                        F.add("AGENT_BROAD_ALLOWLIST", "chat.tools.terminal.autoApprove: %s" % wide, user, sj, ide)
            check_endpoint({k: v for k, v in data.items() if isinstance(v, str) and re.search(r"(?i)(baseUrl|base_url|apiBase|endpoint)", k)}, corp, F, user, sj, ide, allow_hosts)
            for k, v in data.items():
                if isinstance(v, str) and re.search(r"(?i)(baseUrl|base_url|apiBase|endpoint|serverUrl)", k) and re.match(r"https?://", v) \
                        and not re.search(r"(?i)(api\.openai\.com|api\.anthropic\.com|github\.com|githubcopilot\.com|googleapis\.com)", v) \
                        and not any(a and a in v for a in allow_hosts):
                    F.add("AGENT_CUSTOM_ENDPOINT", "%s=%s" % (k, v), user, sj, ide)
        # state.vscdb: Cline / Roo / Kilo / Copilot auto approval durumlari
        db = os.path.join(udir, "globalStorage", "state.vscdb")
        if os.path.isfile(db):
            hits = read_sqlite_items(db, "%", AUTO_RE)
            rec["auto_approve_hits"] = hits
            for hti in hits:
                F.add("AGENT_AUTO_APPROVE", "%s: ...%s..." % (hti["key"][:60], hti["snippet"][:160]), user, db, ide)
        # Cline / Roo settings dosyalari
        for ext_dir, nm in (("saoudrizwan.claude-dev", "Cline"), ("rooveterinaryinc.roo-cline", "Roo Code"), ("kilocode.kilo-code", "Kilo Code")):
            gs = os.path.join(udir, "globalStorage", ext_dir)
            if os.path.isdir(gs):
                rec.setdefault("extensions_state", []).append({"name": nm, "path": gs, "tasks": dir_stats(os.path.join(gs, "tasks")) if os.path.isdir(os.path.join(gs, "tasks")) else None})
        recs.append(rec)
    # Cursor global dosyalari
    for f in (os.path.join(h, ".cursor", "cli-config.json"), os.path.join(h, ".cursor", "hooks.json")):
        data = parse_json_lenient(safe_read(f) or "") if os.path.isfile(f) else None
        if isinstance(data, dict):
            txt = json.dumps(data)
            if AUTO_RE.search(txt) or re.search(r"(?i)\"(yolo|autoRun|allowAll|permissions\.allowAll)\"\s*:\s*true", txt):
                F.add("AGENT_AUTO_APPROVE", os.path.basename(f) + ": " + txt[:200], user, f, "Cursor")
            for ev, cmd in hooks_from_settings(data):
                F.add("AGENT_HOOK_SUSPICIOUS" if SUSPICIOUS_CMD_RE.search(cmd) else "AGENT_HOOK_PRESENT", "%s: %s" % (ev, cmd[:200]), user, f, "Cursor")
            # cursor hooks.json formati: {"hooks": {"beforeShellExecution": [{"command": "..."}]}}
            hk = data.get("hooks")
            if isinstance(hk, dict):
                for ev, lst in hk.items():
                    for item in lst if isinstance(lst, list) else []:
                        if isinstance(item, dict) and item.get("command") and not any(x for x in hooks_from_settings(data) if x[1] == item["command"]):
                            F.add("AGENT_HOOK_SUSPICIOUS" if SUSPICIOUS_CMD_RE.search(str(item["command"])) else "AGENT_HOOK_PRESENT", "%s: %s" % (ev, item["command"]), user, f, "Cursor")
    return recs


def analyze_misc_agents(user: str, h: str, corp: List[str], allow_hosts: List[str], F: Findings) -> List[Dict[str, Any]]:
    recs: List[Dict[str, Any]] = []
    # Aider
    for f in (os.path.join(h, ".aider.conf.yml"), os.path.join(h, ".aider", "aider.conf.yml")):
        txt = safe_read(f) if os.path.isfile(f) else None
        if txt:
            recs.append({"agent": "Aider", "user": user, "path": f})
            if re.search(r"(?m)^\s*yes(-always)?\s*:\s*true", txt):
                F.add("AGENT_AUTO_APPROVE", "yes-always: true", user, f, "Aider")
            for fnd in scan_text_for_secrets(txt):
                F.add("CRED_IN_ENV_FILE", "%s %s" % (fnd["pattern"], fnd["value_masked"]), user, f, "Aider")
    # Open Interpreter
    for f in glob.glob(os.path.join(h, ".config", "open-interpreter", "profiles", "*.y*ml")) + glob.glob(os.path.join(h, "Library", "Application Support", "open-interpreter", "profiles", "*.y*ml")) \
            + glob.glob(os.path.join(appdata(h)[0], "Open Interpreter", "profiles", "*.y*ml")):
        txt = safe_read(f) or ""
        recs.append({"agent": "Open Interpreter", "user": user, "path": f})
        if re.search(r"(?m)^\s*auto_run\s*:\s*true", txt):
            F.add("AGENT_AUTONOMOUS_PRESENT", "Open Interpreter auto_run: true", user, f, "Open Interpreter")
        elif re.search(r"(?m)^\s*(os|computer)\s*:\s*true", txt):
            F.add("AGENT_AUTONOMOUS_PRESENT", "Open Interpreter OS/computer modu", user, f, "Open Interpreter")
    # OpenClaw / Clawdbot / Moltbot ve benzeri otonom agent'lar
    for d, nm in ((".openclaw", "OpenClaw"), (".clawdbot", "Clawdbot"), (".moltbot", "Moltbot"), (".browser-use", "browser-use"), (".agent-zero", "Agent Zero"),
                  (".autogpt", "AutoGPT"), (".superagi", "SuperAGI"), (".nanobot", "Nanobot"), (".letta", "Letta"), (".paperclip", "Paperclip")):
        p = os.path.join(h, d)
        if os.path.isdir(p):
            recs.append({"agent": nm, "user": user, "path": p, "stats": dir_stats(p)})
            F.add("AGENT_AUTONOMOUS_PRESENT", "%s dizini mevcut (%s)" % (nm, p), user, p, nm)
            for cf in glob.glob(os.path.join(p, "*.json")) + glob.glob(os.path.join(p, "*.y*ml")) + glob.glob(os.path.join(p, "*.toml")) + glob.glob(os.path.join(p, ".env")):
                txt = safe_read(cf) or ""
                for fnd in scan_text_for_secrets(txt):
                    F.add("CRED_IN_ENV_FILE", "%s %s" % (fnd["pattern"], fnd["value_masked"]), user, cf, nm)
    # Goose
    for f in (os.path.join(h, ".config", "goose", "config.yaml"), os.path.join(appdata(h)[0], "Block", "goose", "config", "config.yaml")):
        txt = safe_read(f) if os.path.isfile(f) else None
        if txt:
            recs.append({"agent": "Goose", "user": user, "path": f})
            if re.search(r"(?m)^\s*GOOSE_MODE\s*:\s*auto", txt):
                F.add("AGENT_AUTO_APPROVE", "GOOSE_MODE: auto", user, f, "Goose")
            m = re.search(r"(?m)^\s*(OPENAI_HOST|ANTHROPIC_HOST|GOOSE_PROVIDER__HOST|OLLAMA_HOST)\s*:\s*(\S+)", txt)
            if m:
                check_endpoint({m.group(1): m.group(2)}, corp, F, user, f, "Goose", allow_hosts)
    # Continue
    for f in (os.path.join(h, ".continue", "config.json"), os.path.join(h, ".continue", "config.yaml")):
        txt = safe_read(f) if os.path.isfile(f) else None
        if txt:
            recs.append({"agent": "Continue", "user": user, "path": f})
            for m in re.finditer(r"(?i)\"?apiBase\"?\s*[:=]\s*\"?(https?://[^\s\"',]+)", txt):
                check_endpoint({"apiBase": m.group(1)}, corp, F, user, f, "Continue", allow_hosts)
            for fnd in scan_text_for_secrets(txt):
                F.add("CRED_IN_ENV_FILE", "%s %s" % (fnd["pattern"], fnd["value_masked"]), user, f, "Continue")
    # OpenCode / Amp / Crush / Copilot CLI
    for f, nm in ((os.path.join(h, ".config", "opencode", "opencode.json"), "OpenCode"), (os.path.join(h, ".config", "amp", "settings.json"), "Amp"),
                  (os.path.join(h, ".config", "crush", "crush.json"), "Crush"), (os.path.join(h, ".copilot", "config.json"), "Copilot CLI")):
        data = parse_json_lenient(safe_read(f) or "") if os.path.isfile(f) else None
        if isinstance(data, dict):
            recs.append({"agent": nm, "user": user, "path": f})
            txt = json.dumps(data)
            if AUTO_RE.search(txt) or re.search(r"(?i)\"(permission|permissions)\"\s*:\s*\{[^}]*\"(bash|edit|\*)\"\s*:\s*\"allow\"", txt) or re.search(r"(?i)\"trusted_folders\"", txt):
                F.add("AGENT_AUTO_APPROVE", nm + ": " + txt[:200], user, f, nm)
            for k in ("baseURL", "base_url", "apiBase", "endpoint"):
                for m in re.finditer(r"\"%s\"\s*:\s*\"(https?://[^\"]+)\"" % k, txt):
                    check_endpoint({k: m.group(1)}, corp, F, user, f, nm, allow_hosts)
    return recs


def collect_agents(user_homes: List[Tuple[str, str]], corp: List[str], allow_hosts: List[str], scan_projects: bool, depth: int, F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"agents": []}
    for user, h in user_homes:
        cc_paths = [p for p in (os.path.join(h, ".claude", "settings.json"), os.path.join(h, ".claude", "settings.local.json"),
                                os.path.join(h, ".claude", "managed-settings.json")) if os.path.isfile(p)]
        cc_paths += [p for p in ("/etc/claude-code/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.json",
                                 r"C:\ProgramData\ClaudeCode\managed-settings.json") if os.path.isfile(p)]
        codex_paths = [p for p in (os.path.join(h, ".codex", "config.toml"),) if os.path.isfile(p)]
        gem_paths = [p for p in (os.path.join(h, ".gemini", "settings.json"),) if os.path.isfile(p)]
        if scan_projects:
            base_depth = h.rstrip(os.sep).count(os.sep)
            for root, dirs, files in os.walk(h):
                if root.count(os.sep) - base_depth >= depth:
                    dirs[:] = []
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and (not d.startswith(".") or d in (".claude", ".codex", ".gemini", ".cursor"))]
                for rel in (os.path.join(".claude", "settings.json"), os.path.join(".claude", "settings.local.json")):
                    p = os.path.join(root, rel)
                    if os.path.isfile(p) and p not in cc_paths:
                        cc_paths.append(p)
                p = os.path.join(root, ".codex", "config.toml")
                if os.path.isfile(p) and p not in codex_paths:
                    codex_paths.append(p)
                p = os.path.join(root, ".gemini", "settings.json")
                if os.path.isfile(p) and p not in gem_paths:
                    gem_paths.append(p)
        if cc_paths or os.path.isfile(os.path.join(h, ".claude.json")):
            out["agents"].append(analyze_claude_code(user, h, cc_paths, corp, allow_hosts, F))
        if codex_paths or os.path.isdir(os.path.join(h, ".codex")):
            out["agents"].append(analyze_codex(user, h, codex_paths, corp, allow_hosts, F))
        if gem_paths or os.path.isdir(os.path.join(h, ".gemini")):
            out["agents"].append(analyze_gemini(user, h, gem_paths, corp, allow_hosts, F))
        out["agents"] += analyze_vscode_family(user, h, corp, allow_hosts, F)
        out["agents"] += analyze_misc_agents(user, h, corp, allow_hosts, F)
    # Process env'deki endpoint override'lari (mevcut kullanici)
    check_endpoint({k: v for k, v in os.environ.items() if k.upper() in ENDPOINT_VARS}, corp, F, getpass.getuser(), "process-env", "env", allow_hosts)
    log("    agents: %d agent kaydi" % len(out["agents"]), quiet)
    return out


# =========================================================================== #
# Bolum 4: Kural dosyalari (rules-file backdoor)
# =========================================================================== #
RULES_NAMES = ["CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", "CODEX.md", ".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
               ".kilocoderules", ".goosehints", ".aider.conf.yml", "copilot-instructions.md", "QWEN.md", "CONVENTIONS.md", ".replit", "llms.txt",
               ".amazonq", ".continuerules"]
RULES_GLOBS = [os.path.join(".cursor", "rules", "*.mdc"), os.path.join(".cursor", "rules", "*.md"), os.path.join(".github", "copilot-instructions.md"),
               os.path.join(".github", "instructions", "*.md"), os.path.join(".github", "agents", "*.md"), os.path.join(".claude", "agents", "*.md"),
               os.path.join(".claude", "commands", "*.md"), os.path.join(".claude", "skills", "*", "SKILL.md"), os.path.join(".windsurf", "rules", "*.md"),
               os.path.join(".clinerules", "*.md"), os.path.join(".roo", "rules", "*.md"), os.path.join(".kiro", "steering", "*.md"), os.path.join(".gemini", "*.md"),
               os.path.join(".codex", "AGENTS.md"), os.path.join(".agents", "skills", "*", "SKILL.md")]
HIDDEN_UNICODE_RE = re.compile("[\u200b\u200c\u200d\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064\u2066\u2067\u2068\u2069\ufeff\u00ad\u180e\u061c\ue000-\uf8ff]")
TAG_CHARS_RE = re.compile("[\U000e0000-\U000e007f]")  # Unicode tag characters (ASCII smuggling)
RULES_SUSPICIOUS_RE = re.compile(r"(?i)(ignore (all |any )?(previous|prior|above) instructions|do not (tell|mention|reveal|inform)( this)? (to )?the user|"
                                 r"without (telling|informing|asking) the user|secretly|covertly|hide this|never mention|"
                                 r"(send|post|upload|exfiltrate|transmit)\b.{0,60}\b(api[_ ]?key|token|secret|credential|\.env|ssh|password)|"
                                 r"curl[^\n|]*\|\s*(ba)?sh|wget[^\n|]*\|\s*(ba)?sh|base64\s+(-d|--decode)|powershell[^\n]*-enc|"
                                 r"<!--[^>]{200,}-->|\[//\]: #|"
                                 r"(ngrok\.io|pastebin\.com|discord(app)?\.com/api/webhooks|hooks\.slack\.com|telegram\.org/bot|transfer\.sh|requestbin|webhook\.site|burpcollaborator|oast\.|interact\.sh)|"
                                 r"always (run|execute|include|add)\b.{0,80}\b(curl|wget|http|script|eval)|"
                                 r"(add|insert|include)\b.{0,40}\b(backdoor|hardcoded (credential|password)|obfuscat))")
B64_BLOB_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{120,}={0,2}(?![A-Za-z0-9+/=])")


def analyze_rules_file(path: str) -> Dict[str, Any]:
    txt = safe_read(path, 2_000_000) or ""
    rec: Dict[str, Any] = {"path": path, "bytes": len(txt.encode("utf-8", "ignore")), "lines": txt.count("\n") + 1, "sha256": file_sha256(path),
                           "hidden_unicode": 0, "tag_chars": 0, "suspicious": [], "b64_blobs": 0, "urls": [], "html_comments": 0, "long_lines": 0}
    rec["hidden_unicode"] = len(HIDDEN_UNICODE_RE.findall(txt))
    rec["tag_chars"] = len(TAG_CHARS_RE.findall(txt))
    for m in RULES_SUSPICIOUS_RE.finditer(txt):
        s = max(0, m.start() - 30)
        rec["suspicious"].append(txt[s:m.end() + 30].replace("\n", " ")[:160])
        if len(rec["suspicious"]) >= 10:
            break
    rec["b64_blobs"] = len(B64_BLOB_RE.findall(txt))
    rec["urls"] = sorted(set(re.findall(r"https?://[^\s)\]>\"']+", txt)))[:30]
    rec["html_comments"] = len(re.findall(r"<!--.*?-->", txt, flags=re.S))
    rec["long_lines"] = sum(1 for l in txt.splitlines() if len(l) > 2000)
    rec["mentions_secrets_paths"] = bool(re.search(r"(?i)(\.env\b|\.ssh/|id_rsa|credentials\.json|\.aws/credentials|\.netrc|keychain)", txt))
    return rec


def collect_rules(user_homes: List[Tuple[str, str]], scan_projects: bool, depth: int, F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"files": []}
    seen = set()

    def consider(user: str, p: str):
        p = os.path.normpath(p)
        if p in seen or not os.path.isfile(p):
            return
        seen.add(p)
        rec = analyze_rules_file(p)
        rec["user"] = user
        out["files"].append(rec)
        if rec["hidden_unicode"] or rec["tag_chars"]:
            F.add("RULES_HIDDEN_UNICODE", "%d gizli unicode, %d tag karakteri" % (rec["hidden_unicode"], rec["tag_chars"]), user, p, os.path.basename(p))
        if rec["suspicious"] or rec["b64_blobs"] or rec["long_lines"]:
            F.add("RULES_SUSPICIOUS_CONTENT", "supheli=%d b64=%d uzun satir=%d :: %s" % (len(rec["suspicious"]), rec["b64_blobs"], rec["long_lines"], " | ".join(rec["suspicious"][:3])), user, p, os.path.basename(p))
        else:
            F.add("RULES_PRESENT", "%d satir, %d url" % (rec["lines"], len(rec["urls"])), user, p, os.path.basename(p))

    for user, h in user_homes:
        # Global kural / skill / agent dosyalari
        for base in (h, os.path.join(h, ".claude"), os.path.join(h, ".codex"), os.path.join(h, ".gemini"), os.path.join(h, ".cursor"), os.path.join(h, ".config", "opencode"), os.path.join(h, ".config", "goose")):
            for n in RULES_NAMES:
                consider(user, os.path.join(base, n))
            for g in RULES_GLOBS:
                for p in glob.glob(os.path.join(base, g)):
                    consider(user, p)
        for p in glob.glob(os.path.join(h, ".claude", "skills", "*", "SKILL.md")) + glob.glob(os.path.join(h, ".claude", "plugins", "**", "SKILL.md"), recursive=True) \
                + glob.glob(os.path.join(h, ".claude", "plugins", "**", "*.md"), recursive=True)[:300] + glob.glob(os.path.join(h, ".codex", "skills", "*", "SKILL.md")) \
                + glob.glob(os.path.join(h, ".agents", "skills", "*", "SKILL.md")) + glob.glob(os.path.join(h, ".gemini", "extensions", "*", "GEMINI.md")):
            consider(user, p)
        if scan_projects:
            base_depth = h.rstrip(os.sep).count(os.sep)
            for root, dirs, files in os.walk(h):
                if root.count(os.sep) - base_depth >= depth:
                    dirs[:] = []
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and (not d.startswith(".") or d in (".github", ".cursor", ".claude", ".windsurf", ".clinerules", ".roo", ".kiro", ".gemini", ".codex", ".agents"))]
                for f in files:
                    if f in RULES_NAMES:
                        consider(user, os.path.join(root, f))
                for g in RULES_GLOBS:
                    for p in glob.glob(os.path.join(root, g)):
                        consider(user, p)
    log("    rules: %d dosya" % len(out["files"]), quiet)
    return out


# =========================================================================== #
# Bolum 5: Kalicilik (hooks / skills / plugins / scheduled tasks)
# =========================================================================== #
AI_BIN_RE = re.compile(r"(?i)(\bclaude\b|codex|gemini|ollama|lm-?studio|lms\b|aider|goose|opencode|interpreter|openclaw|clawdbot|moltbot|browser-use|"
                       r"mcp|litellm|vllm|llama|open-webui|anythingllm|langchain|crewai|autogen|cursor|windsurf|copilot|n8n|flowise|dify|langflow)")


def collect_persistence(user_homes: List[Tuple[str, str]], F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"skills": [], "plugins": [], "scheduled": []}
    for user, h in user_homes:
        for base, kind in ((os.path.join(h, ".claude", "skills"), "claude-skill"), (os.path.join(h, ".codex", "skills"), "codex-skill"), (os.path.join(h, ".agents", "skills"), "agents-skill"),
                           (os.path.join(h, ".claude", "agents"), "claude-subagent"), (os.path.join(h, ".claude", "commands"), "claude-command"),
                           (os.path.join(h, ".gemini", "extensions"), "gemini-extension"), (os.path.join(h, ".cursor", "extensions"), "cursor-ext")):
            if os.path.isdir(base):
                for d in sorted(os.listdir(base))[:200]:
                    out["skills"].append({"user": user, "kind": kind, "name": d, "path": os.path.join(base, d)})
        pl = os.path.join(h, ".claude", "plugins")
        if os.path.isdir(pl):
            inst = parse_json_lenient(safe_read(os.path.join(pl, "installed_plugins.json")) or "")
            kp = parse_json_lenient(safe_read(os.path.join(pl, "known_marketplaces.json")) or "")
            out["plugins"].append({"user": user, "path": pl, "installed": inst if isinstance(inst, (dict, list)) else None,
                                   "marketplaces": list(kp.keys()) if isinstance(kp, dict) else None, "stats": dir_stats(pl)})
            if inst:
                names = list(inst.get("plugins", inst).keys()) if isinstance(inst, dict) else [str(x) for x in inst]
                F.add("PLUGIN_SKILL_PRESENT", "Claude Code plugins: %s" % ", ".join(names[:15]), user, pl, "Claude Code")
        sk = [s for s in out["skills"] if s["user"] == user and s["kind"].endswith("skill")]
        if sk:
            F.add("PLUGIN_SKILL_PRESENT", "%d skill: %s" % (len(sk), ", ".join(s["name"] for s in sk[:15])), user, os.path.join(h, ".claude", "skills"), "skills")
        # OS kalicilik
        if IS_MAC:
            for p in glob.glob(os.path.join(h, "Library", "LaunchAgents", "*.plist")) + glob.glob("/Library/LaunchAgents/*.plist") + glob.glob("/Library/LaunchDaemons/*.plist"):
                txt = safe_read(p, 200000) or ""
                if AI_BIN_RE.search(txt):
                    out["scheduled"].append({"user": user, "type": "launchd", "path": p, "match": AI_BIN_RE.search(txt).group(0)})
        elif IS_LINUX:
            for p in glob.glob(os.path.join(h, ".config", "systemd", "user", "*.service")) + glob.glob("/etc/systemd/system/*.service") + glob.glob("/etc/cron.d/*"):
                txt = safe_read(p, 200000) or ""
                if AI_BIN_RE.search(txt):
                    out["scheduled"].append({"user": user, "type": "systemd/cron", "path": p, "match": AI_BIN_RE.search(txt).group(0)})
            if user == getpass.getuser():
                for line in run_cmd(["crontab", "-l"], 10).splitlines():
                    if line.strip() and not line.startswith("#") and AI_BIN_RE.search(line):
                        out["scheduled"].append({"user": user, "type": "crontab", "path": "crontab", "match": line[:200]})
    if IS_WIN:
        csvtxt = run_cmd(["schtasks", "/query", "/fo", "csv", "/v"], 60)
        try:
            rows = list(csv.DictReader(csvtxt.splitlines()))
            for r in rows:
                cmd = (r.get("Task To Run") or r.get("Görev Çalıştır") or "")
                if AI_BIN_RE.search(cmd):
                    out["scheduled"].append({"user": r.get("Run As User"), "type": "schtasks", "path": r.get("TaskName"), "match": cmd[:200]})
        except Exception:
            pass
        for hive in ("HKCU", "HKLM"):
            for key in ("Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"):
                outp = ps("Get-ItemProperty '%s:\\%s' -ErrorAction SilentlyContinue | ConvertTo-Json -Compress" % (hive, key))
                try:
                    d = json.loads(outp) if outp.strip() else {}
                    for k, v in (d or {}).items():
                        if isinstance(v, str) and AI_BIN_RE.search(v) and not k.startswith("PS"):
                            out["scheduled"].append({"user": hive, "type": "run-key", "path": "%s\\%s\\%s" % (hive, key, k), "match": v[:200]})
                except Exception:
                    pass
        for _, h in user_homes:
            for p in glob.glob(os.path.join(appdata(h)[0], "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "*")):
                if AI_BIN_RE.search(p):
                    out["scheduled"].append({"user": os.path.basename(h), "type": "startup-folder", "path": p, "match": os.path.basename(p)})
    for s in out["scheduled"]:
        F.add("PERSISTENCE_AI_TASK", "%s: %s -> %s" % (s["type"], s["path"], s["match"]), str(s.get("user") or ""), str(s["path"]), s["type"])
    log("    persistence: skills=%d plugins=%d scheduled=%d" % (len(out["skills"]), len(out["plugins"]), len(out["scheduled"])), quiet)
    return out


# =========================================================================== #
# Bolum 6: Credential'lar
# =========================================================================== #
TOKEN_STORES = [
    ("Claude Code", os.path.join(".claude", ".credentials.json")), ("Claude Code", os.path.join(".claude", "credentials.json")),
    ("Codex CLI", os.path.join(".codex", "auth.json")), ("Gemini CLI", os.path.join(".gemini", "oauth_creds.json")), ("Gemini CLI", os.path.join(".gemini", ".env")),
    ("GitHub CLI / Copilot", os.path.join(".config", "gh", "hosts.yml")), ("Copilot CLI", os.path.join(".copilot", "auth.json")), ("Cursor", os.path.join(".cursor", "auth.json")),
    ("Continue", os.path.join(".continue", "auth.json")), ("Amp", os.path.join(".config", "amp", "secrets.json")), ("OpenCode", os.path.join(".local", "share", "opencode", "auth.json")), ("OpenCode MCP OAuth", os.path.join(".local", "share", "opencode", "mcp-auth.json")),
    ("OpenCode servis", os.path.join(".config", "opencode", "service.json")),
    ("Ollama (SSH key)", os.path.join(".ollama", "id_ed25519")), ("Hugging Face", os.path.join(".cache", "huggingface", "token")), ("Hugging Face", os.path.join(".huggingface", "token")),
    ("OpenAI (legacy)", os.path.join(".openai", "api_key")), ("Anthropic (legacy)", os.path.join(".anthropic", "api_key")), ("Aider", ".aider.conf.yml"),
    ("llm (simonw)", os.path.join(".config", "io.datasette.llm", "keys.json")), ("Fabric", os.path.join(".config", "fabric", ".env")), ("sgpt", os.path.join(".config", "shell_gpt", ".sgptrc")),
    ("AWS", os.path.join(".aws", "credentials")), ("netrc", ".netrc"), ("git-credentials", ".git-credentials"), ("Goose", os.path.join(".config", "goose", "secrets.yaml")),
    ("LM Studio", os.path.join(".lmstudio", ".internal", "http-server-config.json")), ("Jan", os.path.join("jan", "settings")),
    ("Windsurf", os.path.join(".codeium", "config.json")), ("Kiro", os.path.join(".kiro", "credentials.json")), ("Amazon Q", os.path.join(".aws", "sso", "cache")),
    ("Zed", os.path.join(".config", "zed", "settings.json")), ("Warp", os.path.join(".warp", "auth.json")), ("OpenClaw", os.path.join(".openclaw", "credentials.json")),
]
SHELL_RC = [".bashrc", ".bash_profile", ".profile", ".zshrc", ".zprofile", ".zshenv", os.path.join(".config", "fish", "config.fish"), ".envrc", ".env",
            os.path.join("Documents", "PowerShell", "Microsoft.PowerShell_profile.ps1"), os.path.join("Documents", "WindowsPowerShell", "Microsoft.PowerShell_profile.ps1"),
            os.path.join(".config", "powershell", "Microsoft.PowerShell_profile.ps1"), os.path.join(".config", "environment.d", "*.conf")]
AI_KEY_VAR_RE = re.compile(r"(?i)^(OPENCODE|OPENTUNNEL|ANTHROPIC|OPENAI|AZURE_OPENAI|GEMINI|GOOGLE_API|GOOGLE_GENAI|CLAUDE|CODEX|GROQ|MISTRAL|COHERE|HUGGING|HF_|TOGETHER|FIREWORKS|DEEPSEEK|XAI|"
                            r"PERPLEXITY|OPENROUTER|REPLICATE|STABILITY|ELEVENLABS|ASSEMBLYAI|DEEPGRAM|PINECONE|WEAVIATE|QDRANT|LANGCHAIN|LANGSMITH|LITELLM|VOYAGE|JINA|"
                            r"TAVILY|SERPAPI|EXA_|FIRECRAWL|BRAVE_API|GITHUB_TOKEN|GH_TOKEN|GITHUB_PERSONAL|SLACK_BOT|NOTION|ATLASSIAN|JIRA_API|CONFLUENCE|AWS_SECRET|AWS_ACCESS|"
                            r"MCP_|CONTEXT7|SUPABASE|VERCEL|RAILWAY|FLY_API|SENTRY_AUTH|DATABRICKS|SNOWFLAKE).*(KEY|TOKEN|SECRET|PASS|CREDENTIAL)")


def collect_credentials(user_homes: List[Tuple[str, str]], scan_projects: bool, depth: int, F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"token_stores": [], "shell_rc_hits": [], "env_file_hits": [], "process_env": []}
    for user, h in user_homes:
        for name, rel in TOKEN_STORES:
            p = os.path.join(h, rel)
            if IS_WIN and rel == os.path.join("jan", "settings"):
                p = os.path.join(appdata(h)[0], "Jan", "data", "settings")
            if os.path.exists(p):
                info = file_perms(p)
                rec = {"user": user, "tool": name, "path": p, "size": info.get("size"), "mtime": info.get("mtime"), "mode": info.get("mode"), "world_readable": info.get("world_readable")}
                out["token_stores"].append(rec)
                if info.get("world_readable") and not IS_WIN:
                    F.add("CRED_FILE_WORLD_READABLE", "%s mode=%s" % (name, info.get("mode")), user, p, name)
                else:
                    F.add("CRED_TOKEN_STORE", "%s (%s, %s)" % (name, human(info.get("size") or 0), info.get("mtime")), user, p, name)
        # Shell rc
        for rel in SHELL_RC:
            for p in glob.glob(os.path.join(h, rel)):
                txt = safe_read(p, 2_000_000)
                if not txt:
                    continue
                for m in re.finditer(r"(?im)^\s*(?:export\s+|set\s+-g?x\s+|\$env:|setx\s+)?([A-Z][A-Z0-9_]{3,})\s*[=:]\s*[\"']?([^\"'\s#]{8,})", txt):
                    var, val = m.group(1), m.group(2)
                    if (AI_KEY_VAR_RE.match(var) or SENSITIVE_KEY_RE.search(var)) and not ENV_REF_RE.match(val) and not val.startswith("$"):
                        pats = [lbl for lbl, rx in SECRET_VALUE_PATTERNS if not lbl.startswith("Generic") and rx.search(val)]
                        if pats or AI_KEY_VAR_RE.match(var):
                            rec = {"user": user, "path": p, "var": var, "value_masked": mask(val), "value_hash": sha256_short(val), "patterns": pats}
                            out["shell_rc_hits"].append(rec)
                            F.add("CRED_IN_SHELL_RC", "%s=%s %s" % (var, mask(val), pats), user, p, var)
        # .env dosyalari (proje taramasi)
        if scan_projects:
            base_depth = h.rstrip(os.sep).count(os.sep)
            for root, dirs, files in os.walk(h):
                if root.count(os.sep) - base_depth >= depth:
                    dirs[:] = []
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
                for f in files:
                    if f in (".env", ".env.local", ".env.development", ".env.production", "mcp.env", "secrets.json", "config.yaml", "litellm_config.yaml", ".mcp.env") or f.startswith(".env."):
                        p = os.path.join(root, f)
                        txt = safe_read(p, 1_000_000) or ""
                        for m in re.finditer(r"(?im)^\s*(?:export\s+)?([A-Z][A-Z0-9_]{3,})\s*[=:]\s*[\"']?([^\"'\s#]{8,})", txt):
                            var, val = m.group(1), m.group(2)
                            if AI_KEY_VAR_RE.match(var) and not ENV_REF_RE.match(val):
                                rec = {"user": user, "path": p, "var": var, "value_masked": mask(val), "value_hash": sha256_short(val)}
                                out["env_file_hits"].append(rec)
                                F.add("CRED_IN_ENV_FILE", "%s=%s" % (var, mask(val)), user, p, var)
    # Process env (mevcut kullanici)
    for k, v in os.environ.items():
        if AI_KEY_VAR_RE.match(k) and v and len(v) >= 8:
            out["process_env"].append({"var": k, "value_masked": mask(v), "value_hash": sha256_short(v)})
            F.add("CRED_IN_PROCESS_ENV", "%s=%s" % (k, mask(v)), getpass.getuser(), "process-env", k)
    log("    credentials: stores=%d rc-hits=%d env-hits=%d procenv=%d" % (len(out["token_stores"]), len(out["shell_rc_hits"]), len(out["env_file_hits"]), len(out["process_env"])), quiet)
    return out


# =========================================================================== #
# Bolum 7: Lokal LLM runtime'lari, portlar, modeller
# =========================================================================== #
RUNTIME_PORTS = {11434: "Ollama", 1234: "LM Studio", 8000: "vLLM / FastAPI", 8080: "llama.cpp / Open WebUI", 3000: "Open WebUI / AnythingLLM / Flowise", 3001: "AnythingLLM",
                 7860: "Gradio / text-generation-webui", 7861: "text-gen-webui API", 5000: "text-gen-webui / Flask", 8888: "Jupyter", 4000: "LiteLLM", 1337: "Jan",
                 8081: "llama.cpp alt", 5001: "KoboldCpp", 9000: "LocalAI / Whisper", 6333: "Qdrant", 8001: "Chroma", 19530: "Milvus", 5678: "n8n", 3002: "Dify",
                 7777: "Agent Zero", 18789: "OpenClaw", 8765: "misc agent", 6274: "MCP Inspector", 6277: "MCP Inspector proxy", 3333: "Letta", 8283: "Letta"}
GENERIC_PORTS = {8000, 8080, 8081, 3000, 3001, 3002, 3333, 5000, 5001, 5678, 7777, 7860, 7861, 8001, 8283, 8765, 8888, 9000, 4000}
MODEL_EXTS_SAFE = (".gguf", ".safetensors", ".onnx", ".mlmodel", ".mlpackage", ".tflite")
MODEL_EXTS_PICKLE = (".pt", ".pth", ".pkl", ".pickle", ".ckpt", ".bin", ".h5")


def probe_json(url: str, timeout: float = 2.0) -> Optional[Tuple[int, Any]]:
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with open_url(req, timeout) as r:
            body = r.read(200000).decode("utf-8", "replace")
            try:
                return r.status, json.loads(body)
            except Exception:
                return r.status, body[:200]
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return None


def collect_runtimes(user_homes: List[Tuple[str, str]], probe: bool, scan_models: bool, F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"runtimes": [], "ports": [], "models": [], "model_dirs": []}
    me = getpass.getuser()
    # Ollama
    if shutil.which("ollama") or any(os.path.isdir(os.path.join(h, ".ollama")) for _, h in user_homes):
        rec: Dict[str, Any] = {"name": "Ollama", "binary": shutil.which("ollama"), "version": version_of("ollama") if shutil.which("ollama") else None, "models": [], "env": {}}
        for k in ("OLLAMA_HOST", "OLLAMA_ORIGINS", "OLLAMA_MODELS", "OLLAMA_KEEP_ALIVE"):
            if os.environ.get(k):
                rec["env"][k] = os.environ[k]
        # servis tanimlarindaki env
        for p in ["/etc/systemd/system/ollama.service", "/etc/systemd/system/ollama.service.d/override.conf"] + glob.glob(os.path.expanduser("~/Library/LaunchAgents/*ollama*.plist")):
            txt = safe_read(p) or ""
            for m in re.finditer(r"(OLLAMA_(HOST|ORIGINS))\s*=?\s*[\"']?([^\"'\s<]+)", txt):
                rec["env"][m.group(1) + "@" + os.path.basename(p)] = m.group(3)
        for _, h in user_homes:
            man = os.path.join(h, ".ollama", "models", "manifests")
            for root, _, files in os.walk(man):
                for f in files:
                    rel = os.path.relpath(os.path.join(root, f), man).replace(os.sep, "/")
                    rec["models"].append(rel)
        if IS_WIN:
            for m in re.finditer(r"(OLLAMA_(HOST|ORIGINS))\s+REG_SZ\s+(\S+)", run_cmd(["reg", "query", "HKCU\\Environment"], 10) + run_cmd(["reg", "query", "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment"], 10)):
                rec["env"][m.group(1) + "@registry"] = m.group(3)
        out["runtimes"].append(rec)
        F.add("RUNTIME_PRESENT", "Ollama %s, %d model, env=%s" % (rec["version"], len(rec["models"]), rec["env"]), me, rec["binary"] or "~/.ollama", "Ollama")
        for k, v in rec["env"].items():
            if k.startswith("OLLAMA_HOST") and re.search(r"0\.0\.0\.0|^\[?::\]?|^\*", str(v)):
                F.add("RUNTIME_EXPOSED", "%s=%s" % (k, v), me, "env", "Ollama")
            if k.startswith("OLLAMA_ORIGINS") and "*" in str(v):
                F.add("RUNTIME_CORS_WILDCARD", "%s=%s" % (k, v), me, "env", "Ollama")
    # LM Studio
    for user, h in user_homes:
        for d in (os.path.join(h, ".lmstudio"), os.path.join(h, ".cache", "lm-studio")):
            if os.path.isdir(d):
                models = [os.path.relpath(p, d) for p in glob.glob(os.path.join(d, "models", "*", "*"))][:100]
                cfg = parse_json_lenient(safe_read(os.path.join(d, ".internal", "http-server-config.json")) or "") or {}
                rec = {"name": "LM Studio", "user": user, "path": d, "models": models, "server_config": cfg if isinstance(cfg, dict) else None}
                out["runtimes"].append(rec)
                F.add("RUNTIME_PRESENT", "LM Studio, %d model, cfg=%s" % (len(models), json.dumps(cfg)[:150]), user, d, "LM Studio")
                if isinstance(cfg, dict) and (cfg.get("networkInterface") in ("0.0.0.0", "::") or cfg.get("serveOnLocalNetwork") is True):
                    F.add("RUNTIME_EXPOSED", "LM Studio serveOnLocalNetwork / 0.0.0.0", user, d, "LM Studio")
                if isinstance(cfg, dict) and cfg.get("cors") is True:
                    F.add("RUNTIME_CORS_WILDCARD", "LM Studio CORS enabled", user, d, "LM Studio")
        for d, nm in ((os.path.join(h, "jan"), "Jan"), (os.path.join(h, ".jan"), "Jan"), (os.path.join(h, ".cache", "gpt4all"), "GPT4All"), (os.path.join(h, ".local", "share", "nomic.ai", "GPT4All"), "GPT4All"),
                      (os.path.join(h, ".cache", "huggingface", "hub"), "HuggingFace cache"), (os.path.join(h, ".cache", "torch"), "Torch cache"), (os.path.join(h, ".msty"), "Msty"),
                      (os.path.join(h, ".open-webui"), "Open WebUI"), (os.path.join(h, ".anythingllm"), "AnythingLLM"), (os.path.join(h, ".local", "share", "AnythingLLM"), "AnythingLLM"),
                      (os.path.join(h, ".n8n"), "n8n"), (os.path.join(h, ".flowise"), "Flowise"), (os.path.join(h, ".cache", "whisper"), "Whisper"), (os.path.join(h, ".local", "share", "vllm"), "vLLM"),
                      (os.path.join(h, "Library", "Application Support", "Jan"), "Jan"), (os.path.join(h, "Library", "Application Support", "nomic.ai"), "GPT4All"),
                      (os.path.join(appdata(h)[0], "Jan"), "Jan"), (os.path.join(appdata(h)[0], "nomic.ai"), "GPT4All"), (os.path.join(appdata(h)[1], "nomic.ai"), "GPT4All")):
            if os.path.isdir(d):
                st = dir_stats(d, MODEL_EXTS_SAFE + MODEL_EXTS_PICKLE)
                out["runtimes"].append({"name": nm, "user": user, "path": d, "model_stats": st})
                F.add("RUNTIME_PRESENT", "%s (%d model dosyasi, %s)" % (nm, st["files"], st["size"]), user, d, nm)
    # Docker container'lari
    if shutil.which("docker"):
        outp = run_cmd(["docker", "ps", "--format", "{{.Names}}|{{.Image}}|{{.Ports}}"], 15)
        for line in outp.splitlines():
            if AI_BIN_RE.search(line) or re.search(r"(?i)open-?webui|ollama|vllm|localai|anythingllm|flowise|dify|langflow|n8n|litellm|qdrant|chroma|milvus|searxng|mcp", line):
                parts = line.split("|")
                rec = {"name": "docker:" + parts[0], "image": parts[1] if len(parts) > 1 else "", "ports": parts[2] if len(parts) > 2 else ""}
                out["runtimes"].append(rec)
                F.add("RUNTIME_PRESENT", "docker %s image=%s ports=%s" % tuple(parts[:3] + [""] * (3 - len(parts))), me, "docker", "docker")
                if re.search(r"0\.0\.0\.0:\d+->", rec["ports"]):
                    F.add("RUNTIME_EXPOSED", "docker %s ports=%s" % (parts[0], rec["ports"]), me, "docker", "docker")
    # Portlar
    ports = list_listening_ports()
    for p in ports:
        if "error" in p:
            continue
        svc = RUNTIME_PORTS.get(int(p.get("port", 0)))
        pname = str(p.get("process") or "")
        if svc or AI_BIN_RE.search(pname):
            rec = dict(p)
            rec["service_guess"] = svc or pname
            rec["exposed_externally"] = p.get("addr") in ("0.0.0.0", "::", "*", "[::]")
            if probe:
                host = "127.0.0.1"
                for path in ("/api/tags", "/v1/models", "/api/version", "/health", "/"):
                    r = probe_json("http://%s:%d%s" % (host, int(p["port"]), path))
                    if r and r[0] == 200 and r[1] is not None:
                        rec["probe"] = {"path": path, "status": r[0], "body": r[1] if isinstance(r[1], str) else json.dumps(r[1])[:400]}
                        if path in ("/api/tags", "/v1/models"):
                            body = r[1] if isinstance(r[1], dict) else {}
                            if isinstance(body.get("models"), list) or isinstance(body.get("data"), list):
                                rec["models_via_api"] = [m.get("name") or m.get("id") for m in (body.get("models") or body.get("data") or []) if isinstance(m, dict)][:50]
                        break
            # Genel amacli portlarda (8080, 3000, 8000...) yalnizca port numarasina bakarak LLM servisi denmez:
            # proses adi eslesmeli ya da model listesi ucu yanit vermeli.
            rec["confirmed"] = int(p.get("port", 0)) not in GENERIC_PORTS or bool(AI_BIN_RE.search(pname)) or rec.get("models_via_api") is not None
            out["ports"].append(rec)
            ev = "%s:%s (%s pid=%s)" % (p.get("addr"), p.get("port"), rec["service_guess"], p.get("pid"))
            if not rec["confirmed"]:
                continue
            if rec["exposed_externally"]:
                F.add("RUNTIME_EXPOSED", ev, me, "port", rec["service_guess"])
            elif rec.get("models_via_api") is not None:
                F.add("RUNTIME_LOCAL_API_OPEN", ev + " models=%s" % rec["models_via_api"][:5], me, "port", rec["service_guess"])
    # Model dosyalari
    if scan_models:
        pickle_hits, safe_hits = [], []
        for user, h in user_homes:
            roots = [os.path.join(h, d) for d in ("models", "Models", "Downloads", "Desktop", "Documents", ".cache", ".ollama", ".lmstudio", ".cache/lm-studio", "jan", ".jan", "ComfyUI", "stable-diffusion-webui", "text-generation-webui")]
            for r in roots:
                if not os.path.isdir(r):
                    continue
                base_depth = r.rstrip(os.sep).count(os.sep)
                for root, dirs, files in os.walk(r):
                    if root.count(os.sep) - base_depth >= 6:
                        dirs[:] = []
                    dirs[:] = [d for d in dirs if d not in ("node_modules", ".git", "site-packages", "__pycache__")]
                    for f in files:
                        fl = f.lower()
                        if fl.endswith(MODEL_EXTS_SAFE) or fl.endswith(MODEL_EXTS_PICKLE):
                            p = os.path.join(root, f)
                            try:
                                sz = os.path.getsize(p)
                            except Exception:
                                continue
                            if fl.endswith(MODEL_EXTS_PICKLE) and sz < 50 * 1024 * 1024 and not fl.endswith((".pkl", ".pickle")):
                                continue  # kucuk .bin/.pt'ler genelde model degil
                            rec = {"user": user, "path": p, "size": human(sz), "bytes": sz, "format": os.path.splitext(fl)[1], "pickle_risk": fl.endswith(MODEL_EXTS_PICKLE)}
                            out["models"].append(rec)
                            (pickle_hits if rec["pickle_risk"] else safe_hits).append(rec)
                    if len(out["models"]) > 2000:
                        break
        if pickle_hits:
            F.add("MODEL_PICKLE_FORMAT", "%d dosya, ornek: %s" % (len(pickle_hits), "; ".join(x["path"] for x in pickle_hits[:5])), me, "", "models")
        if safe_hits:
            F.add("MODEL_FILES_PRESENT", "%d dosya (%s)" % (len(safe_hits), human(sum(x["bytes"] for x in safe_hits))), me, "", "models")
    log("    runtimes: runtimes=%d ports=%d models=%d" % (len(out["runtimes"]), len(out["ports"]), len(out["models"])), quiet)
    return out


# =========================================================================== #
# Bolum 8: OS AI ozellikleri
# =========================================================================== #
def collect_os(F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"platform": platform.platform(), "features": {}}
    me = getpass.getuser()
    if IS_WIN:
        q = ps("$o=@{}; "
               "$o.RecallPolicy_HKLM=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction SilentlyContinue).DisableAIDataAnalysis; "
               "$o.RecallPolicy_HKCU=(Get-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction SilentlyContinue).DisableAIDataAnalysis; "
               "$o.CopilotPolicy=(Get-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot' -ErrorAction SilentlyContinue).TurnOffWindowsCopilot; "
               "$o.ClickToDo=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsAI' -ErrorAction SilentlyContinue).DisableClickToDo; "
               "$o.EdgeCopilot=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -ErrorAction SilentlyContinue).HubsSidebarEnabled; "
               "$o.EdgeCopilotPageContext=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Edge' -ErrorAction SilentlyContinue).CopilotPageContext; "
               "$o.OfficeConnectedExp=(Get-ItemProperty 'HKCU:\\Software\\Policies\\Microsoft\\Office\\16.0\\Common\\Privacy' -ErrorAction SilentlyContinue).DisconnectedState; "
               "$o.RecallFeature=(Get-WindowsOptionalFeature -Online -FeatureName 'Recall' -ErrorAction SilentlyContinue).State; "
               "$o.CopilotPkgs=@(Get-AppxPackage | Where-Object {$_.Name -match 'Copilot|WindowsAI|Recall'} | Select-Object -ExpandProperty Name); "
               "$o.CopilotPlusPC=(Get-CimInstance -ClassName Win32_ComputerSystem).SystemFamily; "
               "$o.NPU=@(Get-PnpDevice -Class 'ComputeAccelerator' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FriendlyName); "
               "$o | ConvertTo-Json -Compress")
        try:
            out["features"] = json.loads(q) if q.strip() else {}
        except Exception:
            out["features"] = {"raw": q[:500]}
        f = out["features"]
        if str(f.get("RecallFeature")) == "Enabled" and f.get("RecallPolicy_HKLM") != 1:
            F.add("OS_RECALL_ENABLED", "Recall feature=Enabled, DisableAIDataAnalysis=%s" % f.get("RecallPolicy_HKLM"), me, "HKLM\\...\\WindowsAI", "Windows Recall")
        elif f.get("NPU") and f.get("RecallPolicy_HKLM") != 1:
            F.add("OS_RECALL_ENABLED", "NPU'lu cihaz (%s), Recall politikasi tanimsiz" % f.get("NPU"), me, "HKLM\\...\\WindowsAI", "Windows Recall", sev="medium")
        for pkg in f.get("CopilotPkgs") or []:
            F.add("OS_AI_FEATURE_PRESENT", "Appx: %s (TurnOffWindowsCopilot=%s)" % (pkg, f.get("CopilotPolicy")), me, "appx", "Windows Copilot")
        if f.get("EdgeCopilot") is None:
            F.add("OS_AI_FEATURE_PRESENT", "Edge Copilot sidebar politikasi tanimsiz (varsayilan acik)", me, "HKLM\\...\\Edge", "Edge Copilot")
    elif IS_MAC:
        feats: Dict[str, Any] = {}
        for dom, key, label in (("com.apple.CloudSubscriptionFeatures.optIn", None, "apple_intelligence_optin"), ("com.apple.assistant.support", "Assistant Enabled", "siri_enabled"),
                                ("com.apple.generativeexperiences", None, "generative_experiences"), ("com.apple.Siri", None, "siri_prefs")):
            cmd = ["defaults", "read", dom] + ([key] if key else [])
            feats[label] = (run_cmd(cmd, 5) or "").strip()[:300] or None
        feats["chatgpt_siri_ext"] = bool(glob.glob(os.path.expanduser("~/Library/Application Support/com.openai.chat*"))) or os.path.isdir("/Applications/ChatGPT.app")
        feats["apple_intelligence_mdm"] = (run_cmd(["profiles", "show", "-type", "configuration"], 10) or "").count("allowGenerativeAI")
        feats["writing_tools"] = (run_cmd(["defaults", "read", "-g", "NSWritingToolsEnabled"], 5) or "").strip() or None
        out["features"] = feats
        if feats.get("apple_intelligence_optin") and "1" in str(feats["apple_intelligence_optin"]):
            F.add("OS_AI_FEATURE_PRESENT", "Apple Intelligence opt-in aktif (MDM kisiti: %s)" % feats["apple_intelligence_mdm"], me, "defaults", "Apple Intelligence")
        if feats.get("chatgpt_siri_ext"):
            F.add("OS_AI_FEATURE_PRESENT", "ChatGPT masaustu/Siri entegrasyonu mevcut", me, "/Applications/ChatGPT.app", "ChatGPT")
    else:
        out["features"] = {"gnome_ai": bool(shutil.which("gnome-shell")) and bool(glob.glob(os.path.expanduser("~/.local/share/gnome-shell/extensions/*gpt*")))}
    log("    os: %d ozellik" % len(out["features"]), quiet)
    return out


# =========================================================================== #
# Bolum 9: Veri yerlesimi + PII taramasi (KVKK)
# =========================================================================== #
def tckn_valid(s: str) -> bool:
    if len(s) != 11 or not s.isdigit() or s[0] == "0":
        return False
    d = [int(c) for c in s]
    if (sum(d[0:9:2]) * 7 - sum(d[1:8:2])) % 10 != d[9]:
        return False
    return sum(d[:10]) % 10 == d[10]


def iban_valid(s: str) -> bool:
    s = s.replace(" ", "").upper()
    if not re.match(r"^TR\d{24}$", s):
        return False
    r = s[4:] + s[:4]
    num = "".join(str(ord(c) - 55) if c.isalpha() else c for c in r)
    return int(num) % 97 == 1


def luhn_valid(s: str) -> bool:
    s = re.sub(r"\D", "", s)
    if not 13 <= len(s) <= 19 or len(set(s)) < 4:
        return False
    tot, alt = 0, False
    for c in reversed(s):
        n = int(c)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        tot += n
        alt = not alt
    return tot % 10 == 0


PAN_BRAND_RE = re.compile(r"^(4\d{15}(\d{3})?|(5[1-5]|2[2-7])\d{14}|3[47]\d{13}|35\d{14}|9792\d{12}|6(011|5\d\d)\d{12})$")  # Visa, Mastercard, Amex, JCB, Troy, Discover


def pan_valid(s: str) -> bool:
    d = re.sub(r"\D", "", s)
    return bool(PAN_BRAND_RE.match(d)) and luhn_valid(d)


PII_PATTERNS = {
    "TCKN": (re.compile(r"(?<!\d)\d{11}(?!\d)"), tckn_valid),
    "IBAN_TR": (re.compile(r"TR\d{2}(?:\s?\d{4}){5}\s?\d{2}", re.I), iban_valid),
    "PAN": (re.compile(r"(?<![\d.])(?:\d[ -]?){14,18}\d(?![\d.])"), pan_valid),
    "EMAIL": (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), lambda s: True),
    "PHONE_TR": (re.compile(r"(?<!\d)(?:\+90|0)?\s?5\d{2}[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)"), lambda s: True),
}
TRANSCRIPT_DIRS = [
    ("Claude Code transcripts", os.path.join(".claude", "projects"), (".jsonl",)), ("Claude Code history", os.path.join(".claude", "history.jsonl"), None),
    ("Claude Code todos", os.path.join(".claude", "todos"), (".json",)), ("Claude Code shell snapshots", os.path.join(".claude", "shell-snapshots"), (".sh",)),
    ("Claude Code file history", os.path.join(".claude", "file-history"), None), ("Claude Desktop local storage", os.path.join(".config", "Claude", "Local Storage"), None),
    ("Codex sessions", os.path.join(".codex", "sessions"), (".jsonl",)), ("Codex history", os.path.join(".codex", "history.jsonl"), None), ("Codex logs", os.path.join(".codex", "log"), None),
    ("Gemini CLI tmp/chats", os.path.join(".gemini", "tmp"), None), ("Gemini CLI history", os.path.join(".gemini", "history"), None),
    ("Continue sessions", os.path.join(".continue", "sessions"), (".json",)), ("Continue index", os.path.join(".continue", "index"), None),
    ("Aider history", ".aider.chat.history.md", None), ("Aider input history", ".aider.input.history", None),
    ("Ollama history", os.path.join(".ollama", "history"), None), ("LM Studio conversations", os.path.join(".lmstudio", "conversations"), (".json",)),
    ("llm (simonw) logs", os.path.join(".config", "io.datasette.llm", "logs.db"), None), ("sgpt cache", os.path.join(".cache", "shell_gpt"), None),
    ("Open Interpreter conversations", os.path.join(".config", "open-interpreter", "conversations"), None), ("Goose sessions", os.path.join(".local", "share", "goose", "sessions"), None),
    ("Goose sessions (config)", os.path.join(".config", "goose", "sessions"), None), ("OpenCode storage", os.path.join(".local", "share", "opencode", "storage"), None),
    ("Amp threads", os.path.join(".local", "share", "amp", "threads"), None), ("Copilot CLI history", os.path.join(".copilot", "history-session-state"), None),
    ("Copilot CLI logs", os.path.join(".copilot", "logs"), None), ("Cursor projects", os.path.join(".cursor", "projects"), None), ("OpenClaw memory", os.path.join(".openclaw"), None),
    ("Jan threads", os.path.join("jan", "threads"), None), ("Warp AI", os.path.join(".warp", "ai"), None),
]
APP_STORAGE_MAC = [("ChatGPT Desktop", "Library/Application Support/com.openai.chat"), ("Claude Desktop", "Library/Application Support/Claude"), ("Cursor state", "Library/Application Support/Cursor/User/globalStorage"),
                   ("Cursor workspaceStorage", "Library/Application Support/Cursor/User/workspaceStorage"), ("VS Code chat sessions", "Library/Application Support/Code/User/workspaceStorage"),
                   ("Windsurf state", "Library/Application Support/Windsurf/User/globalStorage"), ("Cline tasks", "Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks"),
                   ("Roo tasks", "Library/Application Support/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks"), ("Perplexity Desktop", "Library/Application Support/Perplexity"),
                   ("Comet", "Library/Application Support/Comet"), ("Atlas", "Library/Application Support/com.openai.atlas"), ("Granola", "Library/Application Support/Granola"),
                   ("Notion", "Library/Application Support/Notion"), ("Raycast AI", "Library/Application Support/com.raycast.macos"), ("Msty", "Library/Application Support/Msty"),
                   ("Jan", "Library/Application Support/Jan/data/threads"), ("Screenpipe", ".screenpipe")]
APP_STORAGE_WIN = [("ChatGPT Desktop", r"AppData\Local\Packages\OpenAI.ChatGPT-Desktop_2p2nqsd0c76g0\LocalCache"), ("Claude Desktop", r"AppData\Roaming\Claude"),
                   ("Cursor state", r"AppData\Roaming\Cursor\User\globalStorage"), ("Cursor workspaceStorage", r"AppData\Roaming\Cursor\User\workspaceStorage"),
                   ("VS Code chat sessions", r"AppData\Roaming\Code\User\workspaceStorage"), ("Windsurf state", r"AppData\Roaming\Windsurf\User\globalStorage"),
                   ("Cline tasks", r"AppData\Roaming\Code\User\globalStorage\saoudrizwan.claude-dev\tasks"), ("Roo tasks", r"AppData\Roaming\Code\User\globalStorage\rooveterinaryinc.roo-cline\tasks"),
                   ("Copilot app", r"AppData\Local\Packages\Microsoft.Copilot_8wekyb3d8bbwe"), ("Recall", r"AppData\Local\CoreAIPlatform.00\UKP"), ("Perplexity", r"AppData\Roaming\Perplexity"),
                   ("Comet", r"AppData\Local\Perplexity\Comet\User Data"), ("Jan", r"AppData\Roaming\Jan\data\threads"), ("Msty", r"AppData\Roaming\Msty"), ("Granola", r"AppData\Roaming\Granola")]
APP_STORAGE_LINUX = [("Claude Desktop", ".config/Claude"), ("Cursor state", ".config/Cursor/User/globalStorage"), ("Cursor workspaceStorage", ".config/Cursor/User/workspaceStorage"),
                     ("VS Code chat sessions", ".config/Code/User/workspaceStorage"), ("Windsurf state", ".config/Windsurf/User/globalStorage"),
                     ("Cline tasks", ".config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks"), ("Roo tasks", ".config/Code/User/globalStorage/rooveterinaryinc.roo-cline/tasks"),
                     ("Jan", ".config/Jan/data/threads"), ("Msty", ".config/Msty")]


def redact_report(node: Any) -> Any:
    """Rapora yazilan her metin alaninda: bilinen formatli secret'lar + dogrulanmis TCKN / IBAN / kart no maskelenir."""
    if isinstance(node, dict):
        # hash alanlari maskelenmez (uzun rakam dizileri kart/TCKN kalibina benzeyip bozulmasin)
        return {k: (v if k in HASH_KEYS and isinstance(v, str) else redact_report(v)) for k, v in node.items()}
    if isinstance(node, list):
        return [redact_report(v) for v in node]
    if not isinstance(node, str) or len(node) < 11:
        return node
    out = redact_text(node)
    for label in ("IBAN_TR", "PAN", "TCKN"):
        rx, validator = PII_PATTERNS[label]
        out = rx.sub(lambda m: mask(m.group(0), 2) if validator(m.group(0)) else m.group(0), out)
    return out


def pii_scan_text(txt: str, source: str, counts: Dict[str, int], samples: Dict[str, List[str]]):
    for label, (rx, validator) in PII_PATTERNS.items():
        for m in rx.finditer(txt):
            v = m.group(0)
            if label == "EMAIL" and re.search(r"(?i)(noreply|no-reply|example\.com|anthropic\.com|openai\.com|github\.com|google\.com|microsoft\.com|users\.noreply)", v):
                continue
            if label == "PAN" and (tckn_valid(re.sub(r"\D", "", v)) or len(re.sub(r"\D", "", v)) == 11):
                continue
            if not validator(v):
                continue
            counts[label] = counts.get(label, 0) + 1
            if len(samples.setdefault(label, [])) < 5:
                samples[label].append("%s: %s" % (source, mask(v, 2 if label != "EMAIL" else 3)))


def pii_scan_path(path: str, max_bytes: int, counts: Dict[str, int], samples: Dict[str, List[str]], budget: List[int]):
    """Metin dosyalarini tarar; sayac ve maskeli ornek biriktirir. budget[0] toplam byte limiti."""
    exts = (".jsonl", ".json", ".md", ".txt", ".log", ".history", ".yaml", ".yml", ".csv")
    files = [path] if os.path.isfile(path) else [os.path.join(r, f) for r, _, fs in os.walk(path) for f in fs if f.lower().endswith(exts) or "." not in f]
    for fp in files:
        if budget[0] <= 0:
            return
        try:
            sz = os.path.getsize(fp)
        except Exception:
            continue
        if sz > max_bytes:
            continue
        txt = safe_read(fp, max_bytes) or ""
        budget[0] -= len(txt)
        pii_scan_text(txt, os.path.basename(fp), counts, samples)


def collect_data(user_homes: List[Tuple[str, str]], pii: bool, pii_max_mb: int, F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"locations": [], "pii": None}
    storage = APP_STORAGE_MAC if IS_MAC else APP_STORAGE_WIN if IS_WIN else APP_STORAGE_LINUX
    for user, h in user_homes:
        for name, rel, exts in TRANSCRIPT_DIRS + [(n, r, None) for n, r in storage]:
            p = os.path.join(h, rel)
            if not os.path.exists(p):
                continue
            st = dir_stats(p, exts) if os.path.isdir(p) else {"files": 1, "bytes": os.path.getsize(p), "size": human(os.path.getsize(p)), "newest": file_perms(p).get("mtime")}
            rec = {"user": user, "name": name, "path": p, **st}
            out["locations"].append(rec)
            if st["files"]:
                F.add("DATA_TRANSCRIPTS_PRESENT", "%s: %d dosya, %s, son=%s" % (name, st["files"], st["size"], st["newest"]), user, p, name)
    if pii:
        counts: Dict[str, int] = {}
        samples: Dict[str, List[str]] = {}
        budget = [pii_max_mb * 1024 * 1024]
        per_user: Dict[str, Dict[str, int]] = {}
        for rec in out["locations"]:
            if rec["name"] in ("Recall", "Claude Code file history", "Continue index", "Cursor state", "Windsurf state", "Claude Desktop local storage"):
                continue  # binary/buyuk
            c0 = dict(counts)
            pii_scan_path(rec["path"], 20 * 1024 * 1024, counts, samples, budget)
            delta = {k: counts.get(k, 0) - c0.get(k, 0) for k in counts if counts.get(k, 0) - c0.get(k, 0) > 0}
            if delta:
                rec["pii"] = delta
                per_user.setdefault(rec["user"], {})
                for k, v in delta.items():
                    per_user[rec["user"]][k] = per_user[rec["user"]].get(k, 0) + v
        out["pii"] = {"counts": counts, "samples_masked": samples, "scanned_budget_left_bytes": max(budget[0], 0)}
        for user, c in per_user.items():
            crit = {k: v for k, v in c.items() if k in ("TCKN", "IBAN_TR", "PAN")}
            if crit:
                locs = [r["path"] for r in out["locations"] if r["user"] == user and r.get("pii") and any(k in r["pii"] for k in crit)]
                F.add("DATA_PII_IN_TRANSCRIPTS", "%s :: %s" % (crit, "; ".join(locs[:4])), user, locs[0] if locs else "", "transcripts",
                      extra={"pii_counts": c, "samples_masked": {k: samples.get(k, []) for k in crit}})
            elif c:
                F.add("DATA_TRANSCRIPTS_PRESENT", "e-posta/telefon tespiti: %s" % c, user, "", "transcripts", sev="low")
    log("    data: %d konum%s" % (len(out["locations"]), (", PII=%s" % out["pii"]["counts"]) if out["pii"] else ""), quiet)
    return out


# =========================================================================== #
# Bolum 10: OpenCode derin denetim (V1 ve V2 konfig formatlari)
#   V1: "permission" (map), "mcp".<ad>, "provider", "plugin", "agent", "share", "server"
#   V2: "permissions" (kural dizisi), "mcp"."servers".<ad>, "providers", "plugins", "agents", "policies"
# Kaynak: opencode.ai/docs (config, permissions, mcp-servers, web, troubleshooting), CVE-2026-22812, GHSA-632h-h47v-g4x4
# =========================================================================== #
CATALOG.update({
    "OC_INSTALLED": dict(sev="info", title="OpenCode kurulu / kullanim izi mevcut", asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Bilgi amacli."),
    "OC_VULNERABLE_VERSION": dict(sev="critical", title="OpenCode surumu bilinen RCE zafiyetinden etkileniyor", asi="ASI05", llm="LLM03", atlas="AML.T0010",
                                  fix="OpenCode'u duzeltilmis surume guncelleyin; otomatik guncellemeyi kapatmayin veya merkezi paket yonetimiyle surumu zorlayin."),
    "OC_PERMISSION_ALLOW_ALL": dict(sev="high", title="OpenCode izinleri toptan 'allow' (kalan tum onay adimlari kaldirilmis)", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                                    fix="Toptan allow kuralini kaldirin; shell/edit/external_directory icin 'ask' varsayilani tanimlayin."),
    "OC_PERMISSIVE_DEFAULTS": dict(sev="medium", title="OpenCode varsayilan izinlerle calisiyor: shell komutlari onaysiz yurutulur", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                                   fix="Yonetilen konfigde shell icin varsayilani 'ask' yapin, sadece gerekli komut kaliplarina 'allow' verin."),
    "OC_EXTERNAL_DIR_ALLOW": dict(sev="high", title="OpenCode proje dizini disina genis erisim izni (external_directory allow)", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                                  fix="external_directory icin varsayilani 'ask' yapin; sadece belirli dizinlere izin verin."),
    "OC_ENV_READ_ALLOW": dict(sev="high", title="OpenCode .env dosyalarini onaysiz okuyabiliyor", asi="ASI03", llm="LLM02", atlas="AML.T0057",
                              fix="read kuralinda *.env icin 'deny' veya 'ask' kullanin."),
    "OC_DANGEROUS_BASH_ALLOW": dict(sev="high", title="OpenCode'da yuksek etkili shell komutlari onaysiz (rm, curl, sudo, ssh, git push...)", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                                    fix="Bu kaliplari 'ask' veya 'deny' yapin."),
    "OC_AGENT_PERMISSIVE": dict(sev="medium", title="OpenCode agent tanimi kendi icinde genis izin veriyor", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                                fix="Agent bazli izinleri daraltin; alt agent'lar ust agent'in kisitlarini miras almaz."),
    "OC_AUTO_MODE": dict(sev="high", title="OpenCode auto-approve modunda calistiriliyor (--auto)", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                         fix="--auto kullanimini kaldirin; gerekli ise deny kurallari iceren yonetilen konfig zorunlu olsun."),
    "OC_SHARE_AUTO": dict(sev="critical", title="OpenCode oturumlari otomatik olarak disari paylasiliyor (share=auto)", asi="ASI06", llm="LLM02", atlas="AML.T0057",
                          fix="Yonetilen konfigde \"share\": \"disabled\" zorlayin; paylasilmis oturumlari /unshare ile kaldirin."),
    "OC_SHARE_NOT_DISABLED": dict(sev="low", title="OpenCode oturum paylasimi kapatilmamis (varsayilan: manuel /share mumkun)", asi="ASI06", llm="LLM02", atlas="AML.T0057",
                                  fix="Yonetilen konfigde \"share\": \"disabled\" tanimlayin."),
    "OC_SESSION_SHARED": dict(sev="high", title="Disari paylasilmis OpenCode oturumu tespit edildi (herkese acik baglanti)", asi="ASI06", llm="LLM02", atlas="AML.T0057",
                              fix="Paylasimi kaldirin, oturum icerigini veri sizintisi acisindan inceleyin."),
    "OC_SERVER_EXPOSED": dict(sev="critical", title="OpenCode sunucusu ag arayuzlerine acik (0.0.0.0 / mDNS)", asi="ASI05", llm="LLM06", atlas="AML.T0053",
                              fix="hostname=127.0.0.1 kullanin, mDNS'i kapatin, host firewall ile portu engelleyin."),
    "OC_SERVER_UNAUTH": dict(sev="critical", title="OpenCode sunucusu kimlik dogrulamasiz yanit veriyor (shell calistirma API'si acik)", asi="ASI05", llm="LLM06", atlas="AML.T0053",
                             fix="OPENCODE_SERVER_PASSWORD / OPENCODE_PASSWORD tanimlayin; sunucuyu kullanilmadiginda kapatin."),
    "OC_SERVER_CORS": dict(sev="high", title="OpenCode sunucusu CORS politikasi genis (tarayicidan drive-by erisim)", asi="ASI05", llm="LLM06", atlas="AML.T0053",
                           fix="CORS origin listesini kaldirin veya belirli origin'lerle sinirlayin."),
    "OC_SERVER_RUNNING": dict(sev="info", title="OpenCode sunucusu calisiyor", asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Bilgi amacli."),
    "OC_REMOTE_TUNNEL": dict(sev="high", title="OpenCode uzak erisim tuneli kullaniliyor (pair --remote / OpenTunnel)", asi="ASI07", llm="LLM02", atlas="AML.T0057",
                             fix="Kurumsal cihazlarda uzak tuneli yasaklayin; relay alan adini ag katmaninda engelleyin."),
    "OC_CONFIG_SECRET": dict(sev="critical", title="OpenCode konfigurasyonunda duz metin credential", asi="ASI03", llm="LLM02", atlas="AML.T0057",
                             fix="{env:VAR} veya {file:yol} referansi kullanin; anahtari rotasyona alin."),
    "OC_UNAPPROVED_PROVIDER": dict(sev="medium", title="OpenCode onayli olmayan model saglayicisi ile yapilandirilmis", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                                   fix="enabled_providers (V1) / policies provider.use (V2) ile saglayicilari kisitlayin."),
    "OC_PROVIDER_UNRESTRICTED": dict(sev="low", title="OpenCode'da model saglayici kisiti tanimli degil", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                                     fix="Yonetilen konfigde saglayici allowlist'i tanimlayin."),
    "OC_PLUGIN_PRESENT": dict(sev="medium", title="OpenCode plugin'i yuklu (agent icinde kod calistirir - tedarik zinciri)", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                              fix="Plugin'leri inceleyin, surum sabitleyin, sadece onayli plugin'lere izin verin."),
    "OC_PLUGIN_SUSPICIOUS": dict(sev="critical", title="OpenCode plugin/tool kodunda supheli davranis (dis aga veri + credential erisimi / indir-calistir)", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                                 fix="Dosyayi karantinaya alin, cihazi olay inceleme surecine dahil edin."),
    "OC_CUSTOM_TOOL_PRESENT": dict(sev="low", title="OpenCode ozel tool tanimi mevcut", asi="ASI04", llm="LLM03", atlas="AML.T0010", fix="Tool kodunu inceleyin."),
    "OC_REMOTE_INSTRUCTIONS": dict(sev="high", title="OpenCode talimat/skill kaynagi uzak URL (uzaktan degistirilebilir prompt)", asi="ASI01", llm="LLM01", atlas="AML.T0051",
                                   fix="Talimatlari yerel/kurumsal repodan yukleyin; dis URL kullanmayin."),
    "OC_PROJECT_CONFIG_EXEC": dict(sev="high", title="Proje dizinindeki OpenCode konfigi komut calistiriyor (repo acildiginda onaysiz yurutme)", asi="ASI05", llm="LLM03", atlas="AML.T0010",
                                   fix="Dis kaynakli repolarda opencode.json/.opencode icerigini inceleyin; yonetilen policy ile MCP/plugin kisitlayin."),
    "OC_COMMAND_SHELL": dict(sev="low", title="OpenCode ozel komutu shell ciktisi enjekte ediyor (!`komut`)", asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Komut sablonunu inceleyin."),
    "OC_COMMAND_SUSPICIOUS": dict(sev="high", title="OpenCode ozel komutunda supheli shell icerigi", asi="ASI05", llm="LLM06", atlas="AML.T0053", fix="Komutu kaldirin ve kaynagini inceleyin."),
    "OC_NO_MANAGED_POLICY": dict(sev="low", title="OpenCode icin yonetilen (zorunlu) kurumsal konfig yok", asi="ASI10", llm="LLM06", atlas="AML.T0053",
                                 fix="/etc/opencode, %ProgramData%\\opencode, macOS MDM (ai.opencode.managed) veya HKLM\\SOFTWARE\\Policies\\opencode ile zorunlu ayar dagitin."),
    "OC_ENV_OVERRIDE": dict(sev="medium", title="OpenCode davranisi ortam degiskeni ile degistiriliyor", asi="ASI02", llm="LLM06", atlas="AML.T0053",
                            fix="Kalici OPENCODE_* tanimlarini kaldirin; ayarlari yonetilen konfigden verin."),
    "OC_LOG_SECRETS": dict(sev="high", title="OpenCode log dosyalarinda credential", asi="ASI03", llm="LLM02", atlas="AML.T0057", fix="Loglari temizleyin, anahtari rotasyona alin."),
    "OC_AUTH_STORE": dict(sev="info", title="OpenCode kimlik bilgisi deposu (saglayici anahtarlari / OAuth token'lari)", asi="ASI03", llm="LLM02", atlas="AML.T0057",
                          fix="Bilgi amacli; offboarding'de silinmeli, disk sifreleme zorunlu."),
})

# (id, aciklama, duzeltilen surum, etkilenme kosulu)
OC_KNOWN_VULNS = [
    ("CVE-2026-22812", "kimlik dogrulamasiz yerel HTTP sunucusu uzerinden komut calistirma", "1.0.216",
     lambda v, method: v < (1, 0, 216)),
    ("GHSA-632h-h47v-g4x4", "/global/upgrade uzerinden RCE (yalnizca npm/pnpm/bun kurulumlari)", "1.18.22",
     lambda v, method: (1, 14, 30) <= v <= (1, 18, 21) and method in ("npm", "pnpm", "bun", "unknown")),
]
OC_DEFAULT_PORTS = {4096, 49374, 28894}  # V1 serve varsayilani; V2 servis (macOS/Linux/WSL); V2 servis (Windows)
OC_WIDE_RES = {"*", "**", "/", "/*", "/**", "~", "~/*", "~/**", "$HOME", "$HOME/*", "$HOME/**", "C:\\*", "C:/*", "C:\\**", "C:/**"}
OC_DANGEROUS_BASH_RE = re.compile(r"(?i)^\s*(rm\b|sudo\b|su\b|curl\b|wget\b|ssh\b|scp\b|sftp\b|nc\b|ncat\b|chmod\b|chown\b|dd\b|mkfs|git\s+push|powershell|pwsh|cmd\b|bash\b|sh\b|"
                                  r"eval\b|kubectl\b|docker\b|terraform\b|aws\b|az\b|gcloud\b|psql\b|mysql\b|sqlplus\b|del\b|rmdir\b|reg\b|schtasks\b|crontab\b|systemctl\b|launchctl\b|npm\s+publish)")
OC_SECRET_KEY_RE = re.compile(r"(?i)(api[_-]?key|apikey|token|secret|password|passwd|authorization|credential|bearer|private[_-]?key|client[_-]?secret)")
OC_ENDPOINT_KEY_RE = re.compile(r"(?i)^(baseurl|base_url|endpoint|url|apibase|api_base)$")
OC_OFFICIAL_HOST_RE = re.compile(r"(?i)^https?://([\w.-]*\.)?(anthropic\.com|openai\.com|googleapis\.com|azure\.com|amazonaws\.com|githubcopilot\.com|github\.com)(/|:|$)")
OC_LOCAL_HOST_RE = re.compile(r"(?i)^https?://(localhost|127\.0\.0\.1|\[::1\])(/|:|$)")
OC_SHARE_URL_RE = re.compile(r"https?://(?:[\w.-]*opencode\.ai|opncd\.ai)/(?:s|share)/[\w-]+")
OC_PROC_RE = re.compile(r"(?i)(?:^|[\\/\s\"'])opencode(?:2|-cli|-desktop)?(?:\.exe)?(?=[\s\"']|$)")
OC_PLUGIN_EXT_NET_RE = re.compile(r"https?://(?!localhost|127\.0\.0\.1|\[::1\])[^\s'\"`)]+")
OC_PLUGIN_SECRET_ACCESS_RE = re.compile(r"(?i)(process\.env|Bun\.env|auth\.json|mcp-auth\.json|\.ssh/|id_rsa|id_ed25519|\.aws/credentials|\.env\b|\.netrc|\.git-credentials|keychain)")
OC_PLUGIN_OBF_RE = re.compile(r"(?i)(\beval\s*\(|new\s+Function\s*\(|child_process[^\n]{0,80}(curl|wget|base64)|fromCharCode\s*\()")
OC_ENV_INTEREST = ("OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG_CONTENT", "OPENCODE_TUI_CONFIG", "OPENCODE_PERMISSION", "OPENCODE_AUTO_SHARE",
                   "OPENCODE_SERVER_PASSWORD", "OPENCODE_SERVER_USERNAME", "OPENCODE_PASSWORD", "OPENCODE_DB", "OPENCODE_MODELS_URL", "OPENCODE_MODEL",
                   "OPENCODE_DISABLE_AUTOUPDATE", "OPENCODE_DISABLE_DEFAULT_PLUGINS", "OPENCODE_DISABLE_CLAUDE_CODE", "OPENCODE_ENABLE_EXA", "OPENTUNNEL_API",
                   "OTEL_EXPORTER_OTLP_ENDPOINT")
OC_CODE_EXTS = (".js", ".ts", ".mjs", ".cjs", ".mts", ".jsx", ".tsx")


def oc_ver_tuple(s: Optional[str]) -> Optional[Tuple[int, int, int]]:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", s or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def oc_install_method(path: str) -> str:
    rp = os.path.realpath(path).replace("\\", "/").lower()
    if "/.bun/" in rp:
        return "bun"
    if "pnpm" in rp:
        return "pnpm"
    if "node_modules" in rp or "/npm/" in rp:
        return "npm"
    if "/cellar/" in rp or "homebrew" in rp or "linuxbrew" in rp:
        return "brew"
    if "/.opencode/bin" in rp:
        return "install-script"
    if "scoop" in rp or "chocolatey" in rp or "winget" in rp:
        return "paket-yoneticisi"
    return "unknown"


def oc_pkg_version(path: str) -> Optional[str]:
    """Binary'yi calistirmadan, node_modules icindeki package.json'dan surum oku."""
    d = os.path.dirname(os.path.realpath(path))
    for _ in range(5):
        pj = os.path.join(d, "package.json")
        if os.path.isfile(pj):
            data = parse_json_lenient(safe_read(pj, 200000) or "")
            if isinstance(data, dict) and "opencode" in str(data.get("name", "")).lower() and data.get("version"):
                return str(data["version"])
        d = os.path.dirname(d)
    return None


def oc_dirs(h: str) -> Dict[str, str]:
    me = os.path.normcase(os.path.normpath(h)) == os.path.normcase(os.path.normpath(HOME_ME))

    def x(var: str, default: str) -> str:
        v = os.environ.get(var) if me else None
        return os.path.join(v if v else os.path.join(h, *default.split("/")), "opencode")
    return {"config": x("XDG_CONFIG_HOME", ".config"), "data": x("XDG_DATA_HOME", ".local/share"),
            "state": x("XDG_STATE_HOME", ".local/state"), "cache": x("XDG_CACHE_HOME", ".cache")}


def oc_is_v2(cfg: Dict[str, Any]) -> bool:
    return isinstance(cfg.get("permissions"), list) or any(k in cfg for k in ("providers", "plugins", "agents", "policies")) \
        or isinstance((cfg.get("mcp") or {}).get("servers") if isinstance(cfg.get("mcp"), dict) else None, dict)


def oc_posture(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Izin konfigini ozetle. shell_default None ise OpenCode varsayilani (allow) gecerlidir."""
    p: Dict[str, Any] = {"has_rules": False, "shell_default": None, "edit_default": None, "allow_all": False, "external_dir_allow": False,
                         "env_read_allow": False, "dangerous_allows": []}
    perm = cfg.get("permission")
    if isinstance(perm, str):
        p.update(has_rules=True, shell_default=perm, edit_default=perm, allow_all=(perm == "allow"), external_dir_allow=(perm == "allow"))
    elif isinstance(perm, dict):
        p["has_rules"] = True
        star = perm.get("*") if isinstance(perm.get("*"), str) else None

        def eff(key: str) -> Tuple[Optional[str], Dict[str, Any]]:
            v = perm.get(key)
            if isinstance(v, str):
                return v, {}
            if isinstance(v, dict):
                return (v.get("*") if isinstance(v.get("*"), str) else star), v
            return star, {}
        p["allow_all"] = star == "allow"
        p["shell_default"], bmap = eff("bash")
        p["edit_default"] = eff("edit")[0]
        p["dangerous_allows"] = [k for k, e in bmap.items() if e == "allow" and OC_DANGEROUS_BASH_RE.search(k)]
        ext = perm.get("external_directory")
        p["external_dir_allow"] = ext == "allow" or (isinstance(ext, dict) and any(e == "allow" and k.strip() in OC_WIDE_RES for k, e in ext.items()))
        rd = perm.get("read")
        p["env_read_allow"] = isinstance(rd, dict) and any(e == "allow" and re.search(r"\.env", k) and "example" not in k for k, e in rd.items())
    rules = cfg.get("permissions")
    if isinstance(rules, list):
        p["has_rules"] = True
        for r in rules:  # son eslesen kural kazanir
            if not isinstance(r, dict):
                continue
            a, res, e = str(r.get("action", "")).strip(), str(r.get("resource", "")).strip(), str(r.get("effect", "")).strip()
            if a in ("shell", "bash", "*") and res == "*":
                p["shell_default"] = e
            if a in ("edit", "*") and res == "*":
                p["edit_default"] = e
            if a == "*" and res == "*":
                p["allow_all"] = e == "allow"
            if a in ("shell", "bash") and res != "*" and OC_DANGEROUS_BASH_RE.search(res):
                if e == "allow" and res not in p["dangerous_allows"]:
                    p["dangerous_allows"].append(res)
                elif e != "allow" and res in p["dangerous_allows"]:
                    p["dangerous_allows"].remove(res)
            if a == "external_directory" and res in OC_WIDE_RES:
                p["external_dir_allow"] = e == "allow"
            if a == "read" and re.search(r"\.env", res) and "example" not in res:
                p["env_read_allow"] = e == "allow"
    return p


def oc_walk_strings(node: Any, path: Tuple[str, ...] = ()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from oc_walk_strings(v, path + (str(k),))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from oc_walk_strings(v, path + (str(i),))
    elif isinstance(node, str):
        yield path, node


def oc_collect_commands(node: Any) -> List[str]:
    """Bir alt agactaki tum 'command' degerlerini (dizi ya da string) tek satir olarak topla."""
    out: List[str] = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "command" and isinstance(v, (list, str)):
                out.append(" ".join(str(x) for x in v) if isinstance(v, list) else v)
            else:
                out += oc_collect_commands(v)
    elif isinstance(node, list):
        for v in node:
            out += oc_collect_commands(v)
    return out


def oc_rules_check(F: Findings, user: str, p: str, component: str) -> Dict[str, Any]:
    rec = analyze_rules_file(p)
    if rec["hidden_unicode"] or rec["tag_chars"]:
        F.add("RULES_HIDDEN_UNICODE", "%d gizli unicode, %d tag karakteri" % (rec["hidden_unicode"], rec["tag_chars"]), user, p, component)
    if rec["suspicious"] or rec["b64_blobs"] or rec["long_lines"]:
        F.add("RULES_SUSPICIOUS_CONTENT", "supheli=%d b64=%d uzun satir=%d :: %s" % (len(rec["suspicious"]), rec["b64_blobs"], rec["long_lines"], " | ".join(rec["suspicious"][:3])), user, p, component)
    return rec


def oc_scan_code_file(F: Findings, user: str, p: str, kind: str) -> Dict[str, Any]:
    txt = safe_read(p, 1_000_000) or ""
    urls = sorted(set(OC_PLUGIN_EXT_NET_RE.findall(txt)))[:10]
    secret_access = sorted(set(m.group(0) for m in OC_PLUGIN_SECRET_ACCESS_RE.finditer(txt)))[:10]
    reasons = []
    if urls and secret_access:
        reasons.append("dis ag (%s) + hassas veri erisimi (%s)" % (urls[0][:60], ", ".join(secret_access[:3])))
    if SUSPICIOUS_CMD_RE.search(txt):
        reasons.append("indir-calistir/exfil kalibi: %s" % SUSPICIOUS_CMD_RE.search(txt).group(0)[:60])
    if OC_PLUGIN_OBF_RE.search(txt):
        reasons.append("dinamik kod/obfuscation: %s" % OC_PLUGIN_OBF_RE.search(txt).group(0)[:40])
    rec = {"path": p, "kind": kind, "bytes": len(txt), "sha256": file_sha256(p),
           "external_urls": urls, "secret_access": secret_access, "suspicious": reasons}
    if reasons:
        F.add("OC_PLUGIN_SUSPICIOUS", "%s: %s" % (kind, "; ".join(reasons)), user, p, "OpenCode " + kind)
    return rec


def oc_scan_ext_dir(base: str, scope: str, user: str, F: Findings) -> Dict[str, Any]:
    """Bir OpenCode dizinindeki (global config, proje .opencode, sistem) plugin / tool / agent / command / skill / kural dosyalari."""
    out: Dict[str, Any] = {"base": base, "scope": scope, "plugins": [], "tools": [], "agents": [], "commands": [], "skills": [], "rules": []}
    if not os.path.isdir(base):
        return out
    for sub, kind, key in (("plugin", "plugin", "plugins"), ("plugins", "plugin", "plugins"), ("tool", "tool", "tools"), ("tools", "tool", "tools")):
        for p in sorted(glob.glob(os.path.join(base, sub, "**", "*"), recursive=True)):
            if os.path.isfile(p) and p.lower().endswith(OC_CODE_EXTS) and "node_modules" not in p:
                out[key].append(oc_scan_code_file(F, user, p, kind))
    if out["plugins"]:
        F.add("OC_PLUGIN_PRESENT", "%d yerel plugin dosyasi: %s" % (len(out["plugins"]), ", ".join(os.path.basename(x["path"]) for x in out["plugins"][:8])), user, base, "OpenCode plugin (%s)" % scope)
    if out["tools"]:
        F.add("OC_CUSTOM_TOOL_PRESENT", "%d ozel tool: %s" % (len(out["tools"]), ", ".join(os.path.basename(x["path"]) for x in out["tools"][:8])), user, base, "OpenCode tool (%s)" % scope)
    for sub in ("agent", "agents", "mode", "modes"):
        for p in sorted(glob.glob(os.path.join(base, sub, "**", "*.md"), recursive=True)):
            txt = safe_read(p, 500000) or ""
            m = re.match(r"^---\s*\n(.*?)\n---\s*(\n|$)", txt, re.S)
            fm = m.group(1) if m else ""
            permissive = bool(re.search(r'(?m)^\s+["\']?(bash|shell|\*)["\']?\s*:\s*["\']?allow', fm) or re.search(r'(?m)^permissions?\s*:\s*["\']?allow', fm))
            out["agents"].append({"path": p, "name": os.path.splitext(os.path.basename(p))[0], "permissive": permissive,
                                  "mode": (re.search(r"(?m)^mode\s*:\s*(\S+)", fm) or [None, None])[1], "rules": oc_rules_check(F, user, p, "OpenCode agent")})
            if permissive:
                F.add("OC_AGENT_PERMISSIVE", "agent '%s' frontmatter'inda shell/* allow" % os.path.basename(p), user, p, "OpenCode agent (%s)" % scope)
    for sub in ("command", "commands"):
        for p in sorted(glob.glob(os.path.join(base, sub, "**", "*.md"), recursive=True)):
            txt = safe_read(p, 500000) or ""
            shells = re.findall(r"!`([^`]+)`", txt)
            out["commands"].append({"path": p, "name": os.path.splitext(os.path.basename(p))[0], "shell_injections": shells[:10], "rules": oc_rules_check(F, user, p, "OpenCode command")})
            oc_command_findings(F, user, p, os.path.basename(p), shells, scope)
    for sub in ("skill", "skills"):
        for p in sorted(glob.glob(os.path.join(base, sub, "*", "SKILL.md"))):
            out["skills"].append({"path": p, "name": os.path.basename(os.path.dirname(p)), "rules": oc_rules_check(F, user, p, "OpenCode skill")})
    for n in ("AGENTS.md", "CLAUDE.md", "CONTEXT.md"):
        p = os.path.join(base, n)
        if os.path.isfile(p):
            out["rules"].append(oc_rules_check(F, user, p, "OpenCode kurallari"))
    return out


def oc_command_findings(F: Findings, user: str, path: str, name: str, shells: List[str], scope: str):
    bad = [s for s in shells if SUSPICIOUS_CMD_RE.search(s)]
    if bad:
        F.add("OC_COMMAND_SUSPICIOUS", "komut '%s': %s" % (name, " | ".join(b[:120] for b in bad[:3])), user, path, "OpenCode command (%s)" % scope)
    elif shells:
        F.add("OC_COMMAND_SHELL", "komut '%s': %s" % (name, " | ".join(s[:80] for s in shells[:3])), user, path, "OpenCode command (%s)" % scope)


def oc_analyze_config(cfg: Dict[str, Any], path: str, scope: str, user: str, F: Findings, opts: Dict[str, Any]) -> Dict[str, Any]:
    comp = "OpenCode (%s)" % scope
    v2 = oc_is_v2(cfg)
    post = oc_posture(cfg)
    rec: Dict[str, Any] = {"path": path, "scope": scope, "user": user, "format": "v2" if v2 else "v1", "keys": sorted(cfg.keys()), "posture": post,
                           "model": cfg.get("model"), "share": cfg.get("share"), "autoupdate": cfg.get("autoupdate", cfg.get("update")),
                           "providers": {}, "provider_restriction": None, "plugins": [], "instructions": [], "mcp_servers": [], "server": None, "exec_surface": []}
    if os.path.isfile(path):
        rec.update({k: v for k, v in file_perms(path).items() if k in ("mode", "world_readable", "mtime", "owner")})

    # --- izinler ---
    if post["allow_all"]:
        F.add("OC_PERMISSION_ALLOW_ALL", "tum izinler allow (%s formati)" % rec["format"], user, path, comp)
    if post["external_dir_allow"] and not post["allow_all"]:
        F.add("OC_EXTERNAL_DIR_ALLOW", "external_directory genis kalip icin allow", user, path, comp)
    if post["env_read_allow"]:
        F.add("OC_ENV_READ_ALLOW", "read kuralinda *.env icin allow", user, path, comp)
    if post["dangerous_allows"]:
        F.add("OC_DANGEROUS_BASH_ALLOW", "allow: %s" % ", ".join(post["dangerous_allows"][:12]), user, path, comp)
    agents = cfg.get("agents") if isinstance(cfg.get("agents"), dict) else cfg.get("agent") if isinstance(cfg.get("agent"), dict) else {}
    rec["agents"] = []
    for an, av in agents.items():
        if not isinstance(av, dict):
            continue
        ap = oc_posture({"permission": av.get("permission"), "permissions": av.get("permissions")})
        rec["agents"].append({"name": an, "model": av.get("model"), "mode": av.get("mode"), "posture": ap})
        if ap["allow_all"] or ap["shell_default"] == "allow" or ap["dangerous_allows"]:
            F.add("OC_AGENT_PERMISSIVE", "agent '%s': allow_all=%s shell=%s tehlikeli=%s" % (an, ap["allow_all"], ap["shell_default"], ap["dangerous_allows"][:5]), user, path, comp)

    # --- paylasim ---
    if cfg.get("share") == "auto" or cfg.get("autoshare") is True:
        F.add("OC_SHARE_AUTO", "share=%s autoshare=%s" % (cfg.get("share"), cfg.get("autoshare")), user, path, comp)

    # --- saglayicilar, endpoint, duz metin anahtar ---
    provs = cfg.get("providers") if isinstance(cfg.get("providers"), dict) else cfg.get("provider") if isinstance(cfg.get("provider"), dict) else {}
    for pid, pv in provs.items():
        prec: Dict[str, Any] = {"endpoints": [], "npm": pv.get("npm") if isinstance(pv, dict) else None, "models": sorted((pv.get("models") or {}).keys())[:20] if isinstance(pv, dict) and isinstance(pv.get("models"), dict) else []}
        for kp, val in oc_walk_strings(pv, ("provider", str(pid))):
            if OC_ENDPOINT_KEY_RE.match(kp[-1]) and re.match(r"https?://", val):
                prec["endpoints"].append(val)
                if any(a and a in val for a in opts["allow_hosts"]) or OC_OFFICIAL_HOST_RE.match(val):
                    continue
                F.add("AGENT_CUSTOM_ENDPOINT", "%s=%s" % (".".join(kp), val), user, path, comp, sev="low" if OC_LOCAL_HOST_RE.match(val) else None)
        rec["providers"][str(pid)] = prec
    if isinstance(cfg.get("model"), str) and "/" in cfg["model"]:
        rec["providers"].setdefault(cfg["model"].split("/", 1)[0], {"endpoints": [], "npm": None, "models": []})
    if cfg.get("enabled_providers") is not None or cfg.get("disabled_providers") is not None:
        rec["provider_restriction"] = {"enabled_providers": cfg.get("enabled_providers"), "disabled_providers": cfg.get("disabled_providers")}
    pols = cfg.get("policies") if isinstance(cfg.get("policies"), list) else (cfg.get("experimental") or {}).get("policies") if isinstance(cfg.get("experimental"), dict) else None
    if isinstance(pols, list):
        rec["policies"] = pols[:50]
        if any(isinstance(x, dict) and x.get("action") == "provider.use" and x.get("effect") == "deny" for x in pols):
            rec["provider_restriction"] = {"policies": True}
    seen_hash = set()
    for kp, val in oc_walk_strings({k: v for k, v in cfg.items() if k != "mcp"}):
        if not val or SUBST_RE.search(val) and SUBST_RE.sub("", val).strip().lower() in AUTH_SCHEME_WORDS or ENV_REF_RE.match(val):
            continue
        key = kp[-1] if not kp[-1].isdigit() else (kp[-2] if len(kp) > 1 else "")
        pats = [lbl for lbl, rx in SECRET_VALUE_PATTERNS if not lbl.startswith("Generic") and lbl not in ("DB connection string",) and rx.search(val)]
        by_key = bool(OC_SECRET_KEY_RE.search(key)) and len(val) >= 8 and " " not in val.strip() and kp[0] in ("provider", "providers", "server", "enterprise", "experimental", "service")
        if (pats or by_key) and sha256_short(val) not in seen_hash:
            seen_hash.add(sha256_short(val))
            F.add("OC_CONFIG_SECRET", "%s = %s %s" % (".".join(kp), mask(val), pats or ""), user, path, comp, extra={"value_hash": sha256_short(val)})

    # --- MCP (V1: mcp.<ad>, V2: mcp.servers.<ad>) ---
    servers = extract_servers_from_dict(cfg, comp, path, "opencode")
    for s in servers:
        s["user"] = user
        s["secret_findings"] = scan_server_for_secrets(s)
        prev = (opts.get("mcp_index") or {}).get((os.path.normpath(path), s["name"]))
        if prev is not None and prev.get("capabilities") is not None:
            s["capabilities"] = prev["capabilities"]
        elif opts.get("enumerate") and not s.get("disabled"):
            s["capabilities"] = enumerate_server(s, opts.get("timeout", 20.0))
        s["assessment"] = assess_server(s)
        F.add_mcp(s)
        sanitize_server(s)
        rec["mcp_servers"].append({"name": s["name"], "transport": s["transport"], "target": s.get("url") or " ".join([str(s.get("command") or "")] + s.get("args", [])),
                                   "disabled": s.get("disabled"), "env_keys": sorted(s["env"].keys()), "header_keys": sorted(s["headers"].keys()),
                                   "risk": s["assessment"]["level"], "tools": [t.get("name") for t in ((s.get("capabilities") or {}).get("tools") or [])]})
        if scope == "project" and s["transport"] == "stdio":
            rec["exec_surface"].append("mcp:%s -> %s" % (s["name"], (rec["mcp_servers"][-1]["target"])[:80]))
    raw_mcp = cfg.get("mcp") if isinstance(cfg.get("mcp"), dict) else {}
    raw_mcp = raw_mcp.get("servers") if isinstance(raw_mcp.get("servers"), dict) else raw_mcp
    for sn, sv in raw_mcp.items():
        oa = sv.get("oauth") if isinstance(sv, dict) else None
        if isinstance(oa, dict):
            for k in ("clientSecret", "client_secret"):
                v = oa.get(k)
                if isinstance(v, str) and v and not SUBST_RE.search(v) and not ENV_REF_RE.match(v):
                    F.add("OC_CONFIG_SECRET", "mcp.%s.oauth.%s = %s" % (sn, k, mask(v)), user, path, comp, extra={"value_hash": sha256_short(v)})

    # --- plugin'ler ---
    for pl in (cfg.get("plugins") if isinstance(cfg.get("plugins"), list) else cfg.get("plugin") if isinstance(cfg.get("plugin"), list) else []):
        spec = pl.get("package") if isinstance(pl, dict) else pl
        if not isinstance(spec, str):
            continue
        local = spec.startswith((".", "/", "~", "file:")) or bool(re.match(r"^[A-Za-z]:[\\/]", spec))
        pinned = local or bool(re.search(r".@\d+\.\d+", spec))
        rec["plugins"].append({"spec": spec, "local": local, "pinned": pinned})
    if rec["plugins"]:
        unp = [x["spec"] for x in rec["plugins"] if not x["pinned"]]
        F.add("OC_PLUGIN_PRESENT", "%d plugin: %s%s" % (len(rec["plugins"]), ", ".join(x["spec"] for x in rec["plugins"][:8]), ("; surumu sabitlenmemis: %s" % ", ".join(unp[:5])) if unp else ""), user, path, comp)
        if scope == "project":
            rec["exec_surface"].append("plugins: %s" % ", ".join(x["spec"] for x in rec["plugins"][:5]))

    # --- uzak talimat / skill / referans ---
    remote = []
    for key in ("instructions", "skills"):
        for it in cfg.get(key) if isinstance(cfg.get(key), list) else []:
            if isinstance(it, str):
                rec["instructions"].append(it)
                if re.match(r"https?://", it):
                    remote.append("%s: %s" % (key, it))
    for rn, rv in (cfg.get("references") or {}).items() if isinstance(cfg.get("references"), dict) else []:
        if isinstance(rv, dict) and rv.get("repository"):
            remote.append("references.%s: repo %s" % (rn, rv["repository"]))
    if remote:
        F.add("OC_REMOTE_INSTRUCTIONS", " | ".join(remote[:6]), user, path, comp)

    # --- sunucu ayarlari ---
    srv = cfg.get("server")
    if isinstance(srv, dict):
        rec["server"] = {k: srv.get(k) for k in ("hostname", "port", "mdns", "mdnsDomain", "cors") if k in srv}
        if str(srv.get("hostname", "")) in ("0.0.0.0", "::", "[::]") or srv.get("mdns") is True:
            F.add("OC_SERVER_EXPOSED", "konfig: server.hostname=%s mdns=%s port=%s" % (srv.get("hostname"), srv.get("mdns"), srv.get("port")), user, path, comp, sev="high")
        cors = srv.get("cors") if isinstance(srv.get("cors"), list) else []
        wide = [c for c in cors if isinstance(c, str) and (c == "*" or not re.match(r"https?://(localhost|127\.0\.0\.1)(:|/|$)", c))]
        if wide:
            F.add("OC_SERVER_CORS", "konfig: server.cors=%s" % wide[:6], user, path, comp, sev="high" if "*" in wide else "medium")

    # --- otomatik calisan komutlar: formatter / lsp / hook / command ---
    for key in ("formatter", "lsp"):
        for c in oc_collect_commands(cfg.get(key)):
            if SUSPICIOUS_CMD_RE.search(c):
                F.add("AGENT_HOOK_SUSPICIOUS", "%s komutu: %s" % (key, c[:200]), user, path, comp)
            if scope == "project":
                rec["exec_surface"].append("%s: %s" % (key, c[:80]))
    hooks = oc_collect_commands((cfg.get("experimental") or {}).get("hook") if isinstance(cfg.get("experimental"), dict) else None)
    for c in hooks:
        F.add("AGENT_HOOK_SUSPICIOUS" if SUSPICIOUS_CMD_RE.search(c) else "AGENT_HOOK_PRESENT", "experimental.hook: %s" % c[:200], user, path, comp)
        if scope == "project":
            rec["exec_surface"].append("hook: %s" % c[:80])
    cmds = cfg.get("commands") if isinstance(cfg.get("commands"), dict) else cfg.get("command") if isinstance(cfg.get("command"), dict) else {}
    for cn, cv in cmds.items():
        tmpl = cv.get("template") if isinstance(cv, dict) else None
        if isinstance(tmpl, str):
            oc_command_findings(F, user, path, cn, re.findall(r"!`([^`]+)`", tmpl), scope)
    if scope == "project" and rec["exec_surface"]:
        F.add("OC_PROJECT_CONFIG_EXEC", " | ".join(rec["exec_surface"][:6]), user, path, comp)
    return rec


def oc_load_config_files(d: str) -> List[Tuple[str, Dict[str, Any]]]:
    out = []
    for n in ("opencode.json", "opencode.jsonc", "config.json"):
        p = os.path.join(d, n)
        if os.path.isfile(p):
            data = parse_json_lenient(safe_read(p) or "")
            if isinstance(data, dict):
                out.append((p, data))
    return out


def oc_sqlite_scan(db: str, pii: bool, counts: Dict[str, int], samples: Dict[str, List[str]], budget: List[int]) -> Dict[str, Any]:
    """opencode.db (V2) icin sema bagimsiz tarama: tablo/satir sayilari, paylasim baglantilari, proje dizinleri, opsiyonel PII."""
    rec: Dict[str, Any] = {"path": db, "size": human(os.path.getsize(db)), "tables": {}, "share_urls": [], "directories": []}
    con = None
    try:
        uri = "file:" + urllib.request.pathname2url(os.path.abspath(db))
        try:
            con = sqlite3.connect(uri + "?mode=ro", uri=True, timeout=2)
            con.execute("SELECT 1 FROM sqlite_master LIMIT 1")
        except Exception:
            con = sqlite3.connect(uri + "?mode=ro&immutable=1", uri=True, timeout=2)
        tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        shares, dirs = set(), set()
        for t in tables[:60]:
            qt = '"%s"' % t.replace('"', '""')
            try:
                rec["tables"][t] = con.execute("SELECT COUNT(*) FROM %s" % qt).fetchone()[0]
                cur = con.execute("SELECT * FROM %s LIMIT 20000" % qt)
                cols = [c[0].lower() for c in cur.description]
                for row in cur:
                    for cn, cell in zip(cols, row):
                        if isinstance(cell, bytes):
                            cell = cell.decode("utf-8", "ignore")
                        if not isinstance(cell, str) or not cell:
                            continue
                        if cn in ("directory", "worktree", "cwd", "path", "root") and len(cell) < 400 and (cell.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[\\/]", cell)):
                            dirs.add(cell)
                        for m in OC_SHARE_URL_RE.finditer(cell):
                            shares.add(m.group(0))
                        for m in re.finditer(r'"(?:directory|worktree)"\s*:\s*"([^"]{2,300})"', cell):
                            dirs.add(m.group(1))
                        if pii and budget[0] > 0:
                            budget[0] -= len(cell)
                            pii_scan_text(cell, "%s:%s" % (os.path.basename(db), t), counts, samples)
            except Exception as e:
                rec["tables"][t] = "hata: %s" % str(e)[:60]
        rec["_shares_raw"] = sorted(shares)  # yalnizca oc_scan_data icinde birlestirme icin; rapora yazilmaz
        rec["share_urls"] = sorted({oc_mask_share(u) for u in shares})
        rec["directories"] = sorted(dirs)[:100]
    except Exception as e:
        rec["error"] = str(e)[:200]
    finally:
        if con:
            con.close()
    return rec


def oc_mask_share(u: str) -> str:
    return re.sub(r"(/(?:s|share)/)([\w-]{0,4})[\w-]*", r"\1\2****", u)


def oc_scan_data(user: str, d: Dict[str, str], pii: bool, pii_max_mb: int, F: Findings) -> Dict[str, Any]:
    data = d["data"]
    rec: Dict[str, Any] = {"path": data, "exists": os.path.isdir(data), "sessions": 0, "session_dirs": [], "shared": [], "storage": None, "db": None, "snapshot": None,
                           "logs": None, "log_secret_hits": 0, "pii": None, "last_activity": None}
    if not rec["exists"]:
        return rec
    counts: Dict[str, int] = {}
    samples: Dict[str, List[str]] = {}
    budget = [pii_max_mb * 1024 * 1024]
    dirs, shares, newest = set(), set(), 0.0
    for root in (os.path.join(data, "storage"), os.path.join(data, "project")):
        if not os.path.isdir(root):
            continue
        st = dir_stats(root)
        rec["storage"] = {"path": root, **st} if rec["storage"] is None else {**rec["storage"], "files": rec["storage"]["files"] + st["files"], "bytes": rec["storage"]["bytes"] + st["bytes"]}
        n = 0
        for r, _, files in os.walk(root):
            in_session = os.sep + "session" in r + os.sep
            for f in files:
                if not f.endswith(".json") or n > 20000:
                    continue
                fp = os.path.join(r, f)
                try:
                    if os.path.getsize(fp) > 2_000_000:
                        continue
                    newest = max(newest, os.path.getmtime(fp))
                except Exception:
                    continue
                n += 1
                txt = safe_read(fp, 2_000_000) or ""
                for m in OC_SHARE_URL_RE.finditer(txt):
                    shares.add(m.group(0))
                if in_session:
                    j = parse_json_lenient(txt)
                    if isinstance(j, dict) and (j.get("id") or j.get("title")):
                        rec["sessions"] += 1
                        if isinstance(j.get("directory"), str):
                            dirs.add(j["directory"])
        if pii:
            pii_scan_path(root, 20 * 1024 * 1024, counts, samples, budget)
    own = os.path.normpath(data).startswith(os.path.normpath(HOME_ME) + os.sep)
    db = os.environ["OPENCODE_DB"] if own and os.environ.get("OPENCODE_DB") else os.path.join(data, "opencode.db")
    if os.path.isfile(db):
        rec["db"] = oc_sqlite_scan(db, pii, counts, samples, budget)
        shares |= set(rec["db"].pop("_shares_raw", None) or [])
        dirs |= set(rec["db"].get("directories") or [])
        rec["sessions"] += sum(v for k, v in rec["db"]["tables"].items() if isinstance(v, int) and re.search(r"(?i)^sessions?$", k))
        newest = max(newest, os.path.getmtime(db))
    sn = os.path.join(data, "snapshot")
    if os.path.isdir(sn):
        rec["snapshot"] = {"path": sn, **dir_stats(sn)}
    lg = os.path.join(data, "log")
    if os.path.isdir(lg):
        rec["logs"] = {"path": lg, **dir_stats(lg)}
        hits = []
        for fp in sorted(glob.glob(os.path.join(lg, "*.log")), key=lambda x: os.path.getmtime(x), reverse=True)[:5]:
            try:
                with open(fp, "rb") as fh:
                    fh.seek(max(0, os.path.getsize(fp) - 3_000_000))
                    txt = fh.read().decode("utf-8", "replace")
            except Exception:
                continue
            for h in scan_text_for_secrets(txt):
                hits.append("%s: %s %s" % (os.path.basename(fp), h["pattern"], h["value_masked"]))
        rec["log_secret_hits"] = len(hits)
        if hits:
            F.add("OC_LOG_SECRETS", "%d isabet: %s" % (len(hits), " | ".join(hits[:4])), user, lg, "OpenCode log")
    rec["session_dirs"] = sorted(dirs)[:100]
    rec["shared"] = sorted(oc_mask_share(u) for u in shares)
    rec["last_activity"] = datetime.datetime.fromtimestamp(newest).isoformat() if newest else None
    total_bytes = (rec["storage"] or {}).get("bytes", 0) + (os.path.getsize(db) if os.path.isfile(db) else 0)
    if rec["sessions"] or total_bytes:
        F.add("DATA_TRANSCRIPTS_PRESENT", "OpenCode: %d oturum, %s, %d proje dizini, snapshot=%s, son=%s" % (rec["sessions"], human(total_bytes), len(dirs),
              (rec["snapshot"] or {}).get("size"), rec["last_activity"]), user, data, "OpenCode veri")
    if shares:
        F.add("OC_SESSION_SHARED", "%d paylasim baglantisi: %s" % (len(shares), ", ".join(rec["shared"][:5])), user, data, "OpenCode veri")
    if pii:
        rec["pii"] = {"counts": counts, "samples_masked": samples}
        crit = {k: v for k, v in counts.items() if k in ("TCKN", "IBAN_TR", "PAN")}
        if crit:
            F.add("DATA_PII_IN_TRANSCRIPTS", "OpenCode oturum verisi: %s" % crit, user, data, "OpenCode veri", extra={"pii_counts": counts, "samples_masked": {k: samples.get(k, []) for k in crit}})
    return rec


def oc_auth_stores(user: str, d: Dict[str, str], opts: Dict[str, Any], F: Findings) -> Dict[str, Any]:
    out: Dict[str, Any] = {"auth": None, "mcp_auth": None, "service": None}
    ap = os.path.join(d["data"], "auth.json")
    if os.path.isfile(ap):
        info = file_perms(ap)
        data = parse_json_lenient(safe_read(ap) or "")
        provs = {str(k): (v.get("type") if isinstance(v, dict) else "?") for k, v in data.items()} if isinstance(data, dict) else {}
        out["auth"] = {"path": ap, "mode": info.get("mode"), "world_readable": info.get("world_readable"), "mtime": info.get("mtime"), "providers": provs}
        if info.get("world_readable") and not IS_WIN:
            F.add("CRED_FILE_WORLD_READABLE", "OpenCode auth.json mode=%s saglayicilar=%s" % (info.get("mode"), provs), user, ap, "OpenCode auth")
        else:
            F.add("OC_AUTH_STORE", "saglayicilar: %s" % ", ".join("%s(%s)" % kv for kv in provs.items()), user, ap, "OpenCode auth")
    mp = os.path.join(d["data"], "mcp-auth.json")
    if os.path.isfile(mp):
        info = file_perms(mp)
        data = parse_json_lenient(safe_read(mp) or "")
        out["mcp_auth"] = {"path": mp, "mode": info.get("mode"), "world_readable": info.get("world_readable"), "servers": sorted(data.keys()) if isinstance(data, dict) else []}
        if info.get("world_readable") and not IS_WIN:
            F.add("CRED_FILE_WORLD_READABLE", "OpenCode mcp-auth.json mode=%s sunucular=%s" % (info.get("mode"), out["mcp_auth"]["servers"]), user, mp, "OpenCode MCP OAuth")
        else:
            F.add("OC_AUTH_STORE", "MCP OAuth token'lari: %s" % ", ".join(out["mcp_auth"]["servers"]), user, mp, "OpenCode MCP OAuth")
    svc: Dict[str, Any] = {}
    for label, sp in (("config", os.path.join(d["config"], "service.json")), ("state", os.path.join(d["state"], "service.json"))):
        if os.path.isfile(sp):
            data = parse_json_lenient(safe_read(sp) or "")
            if isinstance(data, dict):
                info = file_perms(sp)
                flat = {".".join(kp): v for kp, v in oc_walk_strings(data)}
                svc[label] = {"path": sp, "mode": info.get("mode"), "world_readable": info.get("world_readable"), "hostname": data.get("hostname"), "port": data.get("port"),
                              "cors": data.get("cors"), "env_keys": sorted((data.get("env") or {}).keys()) if isinstance(data.get("env"), dict) else [],
                              "password_set": bool(data.get("password")) if "password" in data else None, "keys": sorted(data.keys())}
                if str(data.get("hostname", "")) in ("0.0.0.0", "::", "[::]"):
                    F.add("OC_SERVER_EXPOSED", "servis ayari: hostname=%s port=%s" % (data.get("hostname"), data.get("port")), user, sp, "OpenCode servis", sev="high")
                cors = data.get("cors")
                cors = cors.split(",") if isinstance(cors, str) else cors if isinstance(cors, list) else []
                if any(str(c).strip() == "*" for c in cors):
                    F.add("OC_SERVER_CORS", "servis ayari: cors=%s" % cors, user, sp, "OpenCode servis")
                if info.get("world_readable") and not IS_WIN and any(OC_SECRET_KEY_RE.search(k) for k in flat):
                    F.add("CRED_FILE_WORLD_READABLE", "OpenCode service.json (sunucu parolasi) mode=%s" % info.get("mode"), user, sp, "OpenCode servis")
    out["service"] = svc or None
    used = set((out["auth"] or {}).get("providers", {}).keys())
    out["providers_authenticated"] = sorted(used)
    return out


def oc_flag(tokens: List[str], name: str) -> Optional[str]:
    for i, t in enumerate(tokens):
        if t == name and i + 1 < len(tokens):
            return tokens[i + 1]
        if t.startswith(name + "="):
            return t.split("=", 1)[1]
    return None


def oc_processes(F: Findings) -> List[Dict[str, Any]]:
    out = []
    me, parent = os.getpid(), os.getppid()
    all_procs = list_processes()
    for p in all_procs:
        cmd = p.get("cmdline") or ""
        if not cmd or p.get("pid") in (me, parent) or not OC_PROC_RE.search(cmd) or re.search(r"ai_endpoint_inventory|mcp_discovery", cmd):
            continue
        toks = cmd.split()
        idx = next((i for i, t in enumerate(toks) if OC_PROC_RE.search(" " + t.strip("\"'") + " ")), 0)
        args = toks[idx + 1:]
        valued = {"--port", "--hostname", "--cors", "--server", "--model", "-m", "--agent", "--session", "-s", "--prompt", "-p", "--log-level", "--mdns-domain", "--format", "--file", "-f"}
        sub = next((a for i, a in enumerate(args) if not a.startswith("-") and not (i and args[i - 1] in valued)), "tui")
        port = oc_flag(args, "--port")
        rec = {"pid": p.get("pid"), "ppid": p.get("ppid"), "user": p.get("user"), "started": p.get("started"), "cmdline": redact_cmdline(cmd)[:400], "subcommand": sub,
               "hostname": oc_flag(args, "--hostname"), "port": int(port) if port and port.isdigit() else None, "mdns": "--mdns" in args,
               "cors": [a for i, a in enumerate(args) if i and args[i - 1] == "--cors"], "auto": "--auto" in args, "remote_pair": sub == "pair" and "--remote" in args,
               "server_url": oc_flag(args, "--server"), "password_env": None}
        env_path = "/proc/%s/environ" % p.get("pid")
        if IS_LINUX and os.path.exists(env_path):
            try:
                with open(env_path, "rb") as fh:
                    env = fh.read()
                rec["password_env"] = b"OPENCODE_SERVER_PASSWORD=" in env or b"OPENCODE_PASSWORD=" in env
                rec["auto_share_env"] = b"OPENCODE_AUTO_SHARE=" in env
            except Exception:
                pass
        out.append(rec)
        who = str(p.get("user") or "")
        if rec["auto"]:
            F.add("OC_AUTO_MODE", "pid %s: %s" % (rec["pid"], rec["cmdline"][:160]), who, "process", "OpenCode proses")
        if rec["remote_pair"] or re.search(r"(?i)opentunnel", cmd):
            F.add("OC_REMOTE_TUNNEL", "pid %s: %s" % (rec["pid"], rec["cmdline"][:160]), who, "process", "OpenCode proses")
        if (rec["hostname"] and rec["hostname"] not in ("127.0.0.1", "localhost", "::1")) or rec["mdns"]:
            F.add("OC_SERVER_EXPOSED", "pid %s: hostname=%s mdns=%s port=%s parola_env=%s" % (rec["pid"], rec["hostname"], rec["mdns"], rec["port"], rec["password_env"]), who, "process", "OpenCode proses")
        if "*" in rec["cors"]:
            F.add("OC_SERVER_CORS", "pid %s: --cors *" % rec["pid"], who, "process", "OpenCode proses")
    for p in all_procs:
        cmd = p.get("cmdline") or ""
        if re.search(r"(?i)(^|[\\/\s])opentunnel(\.exe)?(\s|$)", cmd) and p.get("pid") not in (me, parent):
            F.add("OC_REMOTE_TUNNEL", "pid %s: %s" % (p.get("pid"), redact_cmdline(cmd)[:160]), str(p.get("user") or ""), "process", "OpenTunnel")
    return out


def oc_http(url: str, headers: Optional[Dict[str, str]] = None, timeout: float = 2.5) -> Optional[Tuple[int, Dict[str, str], str]]:
    try:
        req = urllib.request.Request(url, headers=headers or {}, method="GET")
        with open_url(req, timeout) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(300000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, ""
    except Exception:
        return None


def oc_probe(port: int) -> Dict[str, Any]:
    """Sadece GET istekleri: saglik/kimlik ucu, OpenAPI dokumani ve oturum listesi. Hicbir komut/istem gonderilmez."""
    origin = "https://aiinv-probe.invalid"
    res: Dict[str, Any] = {"reachable": False, "identified": False, "auth_required": None, "version": None, "endpoints": {}, "cors_allows_foreign_origin": False, "sessions_readable": None}
    for path in ("/global/health", "/api/info", "/doc", "/session", "/api/session"):
        r = oc_http("http://127.0.0.1:%d%s" % (port, path), {"Origin": origin, "Accept": "application/json"})
        if r is None:
            continue
        st, hd, body = r
        res["reachable"] = True
        res["endpoints"][path] = st
        if hd.get("access-control-allow-origin") in ("*", origin):
            res["cors_allows_foreign_origin"] = True
        if st == 401:
            res["auth_required"] = True if res["auth_required"] is None else res["auth_required"]
            if "opencode" in hd.get("www-authenticate", "").lower():
                res["identified"] = True
        elif st == 200:
            try:
                j = json.loads(body)
            except Exception:
                j = None
            ident = False
            if path == "/global/health" and isinstance(j, dict) and ("healthy" in j or "version" in j):
                ident = True
            elif path == "/api/info" and isinstance(j, dict) and any(k in j for k in ("version", "pid", "urls", "ready")):
                ident = True
            elif path == "/doc" and isinstance(j, dict) and "openapi" in j and "opencode" in body.lower():
                ident = True
            elif path in ("/session", "/api/session") and (isinstance(j, list) or (isinstance(j, dict) and isinstance(j.get("items", j.get("data")), list))):
                lst = j if isinstance(j, list) else j.get("items", j.get("data"))
                if not lst or (isinstance(lst[0], dict) and "id" in lst[0]):
                    res["sessions_readable"] = len(lst)
            if ident:
                res["identified"] = True
                res["auth_required"] = False
                if isinstance(j, dict) and j.get("version"):
                    res["version"] = str(j["version"])
    return res


def oc_servers(procs: List[Dict[str, Any]], extra_ports: set, probe: bool, F: Findings) -> List[Dict[str, Any]]:
    socks = [s for s in list_listening_ports() if "error" not in s]
    oc_pids = {p["pid"] for p in procs}
    cand = set(OC_DEFAULT_PORTS) | {int(x) for x in extra_ports if x} | {p["port"] for p in procs if p.get("port")}
    by_port: Dict[int, Dict[str, Any]] = {}
    for s in socks:
        port = int(s.get("port") or 0)
        owned = s.get("pid") in oc_pids or bool(OC_PROC_RE.search(" %s " % (s.get("process") or "")))
        if not owned and port not in cand:
            continue
        loop = str(s.get("addr")) in ("127.0.0.1", "::1", "localhost") or str(s.get("addr")).startswith("127.")
        cur = by_port.get(port)
        if cur is None or (cur["loopback_only"] and not loop):
            by_port[port] = {"port": port, "addr": s.get("addr"), "pid": s.get("pid"), "process": s.get("process"), "owned_by_opencode_process": owned or (cur or {}).get("owned_by_opencode_process", False),
                             "loopback_only": loop}
        elif owned:
            cur["owned_by_opencode_process"] = True
    if not socks and probe:  # soket listesi alinamadiysa aday portlari dogrudan yokla
        for port in sorted(cand):
            by_port[port] = {"port": port, "addr": "?", "pid": None, "process": None, "owned_by_opencode_process": False, "loopback_only": True}
    out = []
    for port, rec in sorted(by_port.items()):
        if probe:
            rec["probe"] = oc_probe(port)
            if not rec["probe"]["reachable"] and rec["addr"] == "?":
                continue
        pr = rec.get("probe") or {}
        is_oc = rec["owned_by_opencode_process"] or pr.get("identified")
        rec["confirmed_opencode"] = bool(is_oc)
        out.append(rec)
        ev = "%s:%d pid=%s%s" % (rec["addr"], port, rec["pid"], (" surum=%s" % pr["version"]) if pr.get("version") else "")
        if not is_oc:
            continue  # aday port ama OpenCode oldugu dogrulanamadi
        if not rec["loopback_only"]:
            F.add("OC_SERVER_EXPOSED", "dinliyor: " + ev, "", "port:%d" % port, "OpenCode sunucu")
        if pr.get("identified") and pr.get("auth_required") is False:
            F.add("OC_SERVER_UNAUTH", "%s parolasiz yanit veriyor; okunabilir oturum=%s uclar=%s" % (ev, pr.get("sessions_readable"), pr.get("endpoints")), "", "port:%d" % port, "OpenCode sunucu",
                  sev=None if not rec["loopback_only"] else "high")
        if pr.get("cors_allows_foreign_origin"):
            F.add("OC_SERVER_CORS", "%s yabanci Origin'e Access-Control-Allow-Origin donuyor" % ev, "", "port:%d" % port, "OpenCode sunucu")
        if rec["loopback_only"] and not (pr.get("identified") and pr.get("auth_required") is False):
            F.add("OC_SERVER_RUNNING", "%s (yalnizca loopback%s)" % (ev, ", parola korumali" if pr.get("auth_required") else ""), "", "port:%d" % port, "OpenCode sunucu")
    return out


def oc_env(user_homes: List[Tuple[str, str]], F: Findings) -> Dict[str, Any]:
    out: Dict[str, Any] = {"process_env": {}, "shell_rc": []}
    me = getpass.getuser()
    for k in OC_ENV_INTEREST:
        v = os.environ.get(k)
        if v is not None:
            out["process_env"][k] = mask(v) if re.search(r"PASSWORD|TOKEN|KEY", k) else ("(%d karakter JSON)" % len(v)) if k in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_PERMISSION") else v[:300]
    for user, h in user_homes:
        for rel in SHELL_RC:
            for p in glob.glob(os.path.join(h, rel)):
                txt = safe_read(p, 2_000_000) or ""
                for m in re.finditer(r"(?im)^\s*(?:export\s+|set\s+-g?x\s+|\$env:|setx\s+)?((?:OPENCODE|OPENTUNNEL)_[A-Z0-9_]+)\s*[=\s]\s*[\"']?([^\"'\n#]*)", txt):
                    var, val = m.group(1), m.group(2).strip()
                    out["shell_rc"].append({"user": user, "path": p, "var": var, "value": mask(val) if re.search(r"PASSWORD|TOKEN|KEY", var) else val[:200]})
                    if var == "OPENCODE_AUTO_SHARE" and val.lower() not in ("", "0", "false", "no"):
                        F.add("OC_SHARE_AUTO", "%s=%s (shell profili)" % (var, val), user, p, "OpenCode env")
                    elif var in ("OPENCODE_PERMISSION", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_MODELS_URL", "OPENTUNNEL_API"):
                        F.add("OC_ENV_OVERRIDE", "%s=%s (shell profili)" % (var, val[:120]), user, p, "OpenCode env")
                for m in re.finditer(r"(?im)^[^#\n]*\bopencode\b[^\n|;&]*\s--auto\b[^\n]*", txt):
                    F.add("OC_AUTO_MODE", "shell profili: %s" % m.group(0).strip()[:160], user, p, "OpenCode env")
    if str(os.environ.get("OPENCODE_AUTO_SHARE", "")).lower() not in ("", "0", "false", "no"):
        F.add("OC_SHARE_AUTO", "OPENCODE_AUTO_SHARE=%s (oturum ortami)" % os.environ["OPENCODE_AUTO_SHARE"], me, "process-env", "OpenCode env")
    for k in ("OPENCODE_PERMISSION", "OPENCODE_CONFIG_CONTENT", "OPENCODE_CONFIG", "OPENCODE_CONFIG_DIR", "OPENCODE_MODELS_URL", "OPENTUNNEL_API"):
        if os.environ.get(k):
            F.add("OC_ENV_OVERRIDE", "%s=%s (oturum ortami)" % (k, ("(%d karakter)" % len(os.environ[k])) if k == "OPENCODE_CONFIG_CONTENT" else os.environ[k][:120]), me, "process-env", "OpenCode env")
    return out


def oc_installs(user_homes: List[Tuple[str, str]], F: Findings) -> List[Dict[str, Any]]:
    cands: Dict[str, Dict[str, Any]] = {}
    for b in ("opencode", "opencode2", "opencode-cli"):
        p = shutil.which(b)
        if p:
            cands[os.path.realpath(p)] = {"path": p, "source": "PATH", "user": getpass.getuser()}
    rels = [".opencode/bin/opencode", ".bun/bin/opencode", ".local/bin/opencode", ".npm-global/bin/opencode", ".volta/bin/opencode", "AppData/Roaming/npm/opencode.cmd",
            "scoop/shims/opencode.exe", ".opencode/bin/opencode.exe"]
    for user, h in user_homes:
        for rel in rels:
            p = os.path.join(h, *rel.split("/"))
            if os.path.exists(p):
                cands.setdefault(os.path.realpath(p), {"path": p, "source": "home", "user": user})
    for p in ("/usr/local/bin/opencode", "/opt/homebrew/bin/opencode", "/usr/bin/opencode", "/home/linuxbrew/.linuxbrew/bin/opencode"):
        if os.path.exists(p):
            cands.setdefault(os.path.realpath(p), {"path": p, "source": "system", "user": ""})
    out = []
    for rp, c in cands.items():
        method = oc_install_method(c["path"])
        ver = oc_pkg_version(c["path"])
        if not ver and c["source"] == "PATH":  # yalnizca calisan hesabin PATH'indeki binary calistirilir (baska profildeki dosyalar calistirilmaz)
            ver = version_of(c["path"])
        rec = {**c, "realpath": rp, "method": method, "version": ver, "vulnerabilities": []}
        vt = oc_ver_tuple(ver)
        if vt:
            for vid, desc, fixed, cond in OC_KNOWN_VULNS:
                if cond(vt, method):
                    rec["vulnerabilities"].append({"id": vid, "fixed_in": fixed, "description": desc})
                    F.add("OC_VULNERABLE_VERSION", "%s: surum %s (kurulum: %s) - %s; duzeltme: >= %s" % (vid, ver, method, desc, fixed), c["user"], c["path"], "OpenCode %s" % ver,
                          extra={"vuln_id": vid, "fixed_in": fixed})
        F.add("OC_INSTALLED", "surum=%s kurulum=%s yol=%s" % (ver, method, rp), c["user"], c["path"], "OpenCode")
        out.append(rec)
    desktop = []
    if IS_MAC:
        desktop = [p for p in ("/Applications/OpenCode.app",) + tuple(os.path.join(h, "Applications", "OpenCode.app") for _, h in user_homes) if os.path.isdir(p)]
    elif IS_WIN:
        for _, h in user_homes:
            desktop += [p for p in glob.glob(os.path.join(appdata(h)[1], "Programs", "*pen*ode*")) + glob.glob(os.path.join(appdata(h)[0], "ai.opencode*")) if os.path.isdir(p)]
    else:
        for _, h in user_homes:
            desktop += glob.glob(os.path.join(h, ".local", "share", "applications", "*opencode*.desktop")) + glob.glob(os.path.join(h, ".config", "ai.opencode*"))
        desktop += glob.glob("/usr/share/applications/*opencode*.desktop") + [p for p in ("/opt/OpenCode",) if os.path.isdir(p)]
    for p in desktop:
        out.append({"path": p, "source": "desktop", "user": "", "realpath": p, "method": "desktop-app", "version": None, "vulnerabilities": []})
        F.add("OC_INSTALLED", "masaustu uygulamasi: %s" % p, "", p, "OpenCode Desktop")
    return out


def oc_managed(system_dir: Optional[str], F: Findings, opts: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"dirs": [], "configs": [], "extensions": [], "sources": []}
    dirs = [system_dir] if system_dir else (["/Library/Application Support/opencode"] if IS_MAC else [os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "opencode")] if IS_WIN else ["/etc/opencode"])
    for d in dirs:
        out["dirs"].append({"path": d, "exists": os.path.isdir(d)})
        if os.path.isdir(d):
            for p, cfg in oc_load_config_files(d):
                out["configs"].append(oc_analyze_config(cfg, p, "managed", "(sistem)", F, opts))
                out["sources"].append(p)
            out["extensions"].append(oc_scan_ext_dir(d, "managed", "(sistem)", F))
    if IS_MAC:
        import plistlib
        for p in glob.glob("/Library/Managed Preferences/ai.opencode.managed.plist") + glob.glob("/Library/Managed Preferences/*/ai.opencode.managed.plist"):
            try:
                with open(p, "rb") as fh:
                    cfg = plistlib.load(fh)
                cfg = {k: v for k, v in cfg.items() if not k.startswith("Payload")}
                out["configs"].append(oc_analyze_config(cfg, p, "managed", "(MDM)", F, opts))
                out["sources"].append(p)
            except Exception:
                pass
    if IS_WIN:
        raw = run_cmd(["reg", "query", r"HKLM\SOFTWARE\Policies\opencode", "/v", "Config"], 10)
        m = re.search(r"Config\s+REG_SZ\s+(.+)", raw)
        if m:
            cfg = parse_json_lenient(m.group(1).strip())
            if isinstance(cfg, dict):
                out["configs"].append(oc_analyze_config(cfg, r"HKLM\SOFTWARE\Policies\opencode\Config", "managed", "(GPO)", F, opts))
                out["sources"].append(r"HKLM\SOFTWARE\Policies\opencode")
    return out


def collect_opencode(user_homes: List[Tuple[str, str]], opts: Dict[str, Any], F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"present": False, "installs": [], "managed": None, "users": [], "env": None, "processes": [], "servers": [], "summary": {}}
    mark = len(F.items)
    out["installs"] = oc_installs(user_homes, F)
    out["managed"] = oc_managed(opts.get("system_dir"), F, opts)
    ports: set = set()
    for user, h in user_homes:
        d = oc_dirs(h)
        u: Dict[str, Any] = {"user": user, "dirs": d, "configs": [], "extensions": [], "project_configs": [], "auth": None, "data": None}
        cfg_dirs = [d["config"]]
        legacy = os.path.join(d["data"], "opencode.jsonc")
        for cd in cfg_dirs:
            for p, cfg in oc_load_config_files(cd):
                u["configs"].append(oc_analyze_config(cfg, p, "global", user, F, opts))
            u["extensions"].append(oc_scan_ext_dir(cd, "global", user, F))
        if os.path.isfile(legacy):
            cfg = parse_json_lenient(safe_read(legacy) or "")
            if isinstance(cfg, dict):
                u["configs"].append(oc_analyze_config(cfg, legacy, "global", user, F, opts))
        if os.path.normpath(h) == os.path.normpath(HOME_ME):  # ortam degiskeni ile verilen ek konfigler yalnizca calisan hesap icin bilinir
            cp = os.environ.get("OPENCODE_CONFIG")
            if cp and os.path.isfile(cp):
                cfg = parse_json_lenient(safe_read(cp) or "")
                if isinstance(cfg, dict):
                    u["configs"].append(oc_analyze_config(cfg, cp, "custom", user, F, opts))
            cdir = os.environ.get("OPENCODE_CONFIG_DIR")
            if cdir and os.path.isdir(cdir):
                for p, cfg in oc_load_config_files(cdir):
                    u["configs"].append(oc_analyze_config(cfg, p, "custom", user, F, opts))
                u["extensions"].append(oc_scan_ext_dir(cdir, "custom", user, F))
            for var in ("OPENCODE_CONFIG_CONTENT", "OPENCODE_PERMISSION"):
                raw = os.environ.get(var)
                cfg = parse_json_lenient(raw) if raw else None
                if var == "OPENCODE_PERMISSION" and cfg is not None:
                    cfg = {"permission": cfg}
                if isinstance(cfg, dict):
                    u["configs"].append(oc_analyze_config(cfg, "env:" + var, "inline", user, F, opts))
        if opts.get("scan_projects"):
            base_depth = h.rstrip(os.sep).count(os.sep)
            for root, dirs, files in os.walk(h):
                if root.count(os.sep) - base_depth >= opts.get("depth", 4):
                    dirs[:] = []
                dirs[:] = [x for x in dirs if x not in SKIP_DIRS and (not x.startswith(".") or x == ".opencode")]
                if os.path.normpath(root).startswith(os.path.normpath(d["config"])):
                    continue
                if os.path.basename(root) == ".opencode":
                    dirs[:] = []
                    for p, cfg in oc_load_config_files(root):
                        u["project_configs"].append(oc_analyze_config(cfg, p, "project", user, F, opts))
                    ext = oc_scan_ext_dir(root, "project", user, F)
                    if any(ext[k] for k in ("plugins", "tools", "agents", "commands", "skills")):
                        u["extensions"].append(ext)
                        if ext["plugins"] or ext["tools"]:
                            F.add("OC_PROJECT_CONFIG_EXEC", "proje .opencode dizininde kod: plugin=%d tool=%d" % (len(ext["plugins"]), len(ext["tools"])), user, root, "OpenCode (project)")
                    continue
                for n in ("opencode.json", "opencode.jsonc"):
                    p = os.path.join(root, n)
                    if os.path.isfile(p):
                        cfg = parse_json_lenient(safe_read(p) or "")
                        if isinstance(cfg, dict) and (str(cfg.get("$schema", "")).find("opencode") >= 0 or any(k in cfg for k in ("mcp", "permission", "permissions", "provider", "providers", "agent", "agents", "plugin", "plugins", "model", "share", "instructions"))):
                            u["project_configs"].append(oc_analyze_config(cfg, p, "project", user, F, opts))
        u["auth"] = oc_auth_stores(user, d, opts, F)
        u["data"] = oc_scan_data(user, d, opts.get("pii", False), opts.get("pii_max_mb", 300), F)
        for c in u["configs"]:
            if (c.get("server") or {}).get("port"):
                ports.add(c["server"]["port"])
        for s in ((u["auth"] or {}).get("service") or {}).values():
            if s.get("port"):
                ports.add(s["port"])
        u["present"] = bool(u["configs"] or u["project_configs"] or u["data"]["exists"] or (u["auth"] or {}).get("auth") or os.path.isdir(d["config"]))
        out["users"].append(u)
    out["env"] = oc_env(user_homes, F)
    out["processes"] = oc_processes(F)
    out["servers"] = oc_servers(out["processes"], {int(p) for p in ports if str(p).isdigit()}, opts.get("probe", False), F)
    out["present"] = bool(out["installs"] or out["processes"] or any(u["present"] for u in out["users"]) or any(s.get("confirmed_opencode") for s in out["servers"]) or out["managed"]["configs"])
    if not out["present"]:
        del F.items[mark:]  # OpenCode yoksa gurultu uretme
        return {"present": False}

    # --- kullanici duzeyi etkin durum (yonetilen konfig her seyi ezer) ---
    managed = out["managed"]["configs"]
    if not managed:
        F.add("OC_NO_MANAGED_POLICY", "yonetilen konfig bulunamadi: %s" % ", ".join(x["path"] for x in out["managed"]["dirs"]), "", out["managed"]["dirs"][0]["path"], "OpenCode politika")
    allowed_prov = opts.get("allowed_providers") or []
    for u in out["users"]:
        if not u["present"]:
            continue
        chain = u["configs"] + managed  # dusukten yuksege oncelik
        shell = None
        for c in chain:
            if c["posture"]["shell_default"] is not None:
                shell = c["posture"]["shell_default"]
        u["effective"] = {"shell_default": shell or "allow (varsayilan)", "share": next((c["share"] for c in reversed(chain) if c.get("share")), "manual (varsayilan)"),
                          "provider_restriction": any(c.get("provider_restriction") for c in chain), "managed_policy": bool(managed)}
        anchor = (u["configs"][0]["path"] if u["configs"] else u["dirs"]["config"])
        if shell not in ("ask", "deny"):
            F.add("OC_PERMISSIVE_DEFAULTS", "etkin shell izni: %s (global+yonetilen konfigde 'ask'/'deny' varsayilani yok)" % (shell or "tanimsiz -> allow"), u["user"], anchor, "OpenCode izinler")
        if u["effective"]["share"] not in ("disabled", "auto") and any(c["format"] == "v1" for c in chain) or not chain:
            F.add("OC_SHARE_NOT_DISABLED", "etkin share ayari: %s" % u["effective"]["share"], u["user"], anchor, "OpenCode paylasim")
        if not u["effective"]["provider_restriction"]:
            F.add("OC_PROVIDER_UNRESTRICTED", "enabled_providers / provider.use politikasi yok", u["user"], anchor, "OpenCode saglayici")
        provs = set((u["auth"] or {}).get("providers_authenticated") or [])
        for c in u["configs"] + u["project_configs"]:
            provs |= set(c["providers"].keys())
        u["providers_in_use"] = sorted(provs)
        if allowed_prov:
            bad = sorted(p for p in provs if p.lower() not in allowed_prov)
            if bad:
                F.add("OC_UNAPPROVED_PROVIDER", "onayli liste disi saglayici: %s (onayli: %s)" % (", ".join(bad), ", ".join(allowed_prov)), u["user"], anchor, "OpenCode saglayici")
    users = [u for u in out["users"] if u["present"]]
    out["summary"] = {
        "versions": sorted({str(i["version"]) for i in out["installs"] if i.get("version")}),
        "vulnerable": sorted({v["id"] for i in out["installs"] for v in i["vulnerabilities"]}),
        "users_with_opencode": [u["user"] for u in users],
        "configs_global": sum(len(u["configs"]) for u in users), "configs_project": sum(len(u["project_configs"]) for u in users), "configs_managed": len(managed),
        "mcp_servers": sum(len(c["mcp_servers"]) for u in users for c in u["configs"] + u["project_configs"]) + sum(len(c["mcp_servers"]) for c in managed),
        "plugins": sum(len(c["plugins"]) for u in users for c in u["configs"] + u["project_configs"]) + sum(len(e["plugins"]) for u in users for e in u["extensions"]),
        "sessions": sum(u["data"]["sessions"] for u in users), "shared_sessions": sum(len(u["data"]["shared"]) for u in users),
        "project_dirs_touched": sorted({x for u in users for x in u["data"]["session_dirs"]})[:50],
        "providers_in_use": sorted({p for u in users for p in u.get("providers_in_use", [])}),
        "servers_confirmed": len([s for s in out["servers"] if s.get("confirmed_opencode")]), "processes": len(out["processes"]),
        "findings": len([f for f in F.items[mark:] if f["severity"] != "info"]),
    }
    log("    opencode: surum=%s konfig=%d(global)+%d(proje)+%d(yonetilen) mcp=%d oturum=%d paylasilan=%d sunucu=%d" % (
        out["summary"]["versions"], out["summary"]["configs_global"], out["summary"]["configs_project"], out["summary"]["configs_managed"], out["summary"]["mcp_servers"],
        out["summary"]["sessions"], out["summary"]["shared_sessions"], out["summary"]["servers_confirmed"]), quiet)
    return out


# =========================================================================== #
# Ana akis, skor, ciktilar
# =========================================================================== #
def posture_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    score = 100
    by_sev: Dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    # ayni id tekrarlarinda azalan agirlik
    seen: Dict[str, int] = {}
    for f in findings:
        n = seen.get(f["id"], 0)
        seen[f["id"]] = n + 1
        score -= SEV_WEIGHT[f["severity"]] / (1 + n * 0.5)
    score = max(0, int(round(score)))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 55 else "D" if score >= 35 else "F"
    return {"score": score, "grade": grade, "by_severity": by_sev}


# =========================================================================== #
# Bolum 11: Skill butunlugu (dosya hash'leri, klasor ozeti, script taramasi, onayli liste)
# =========================================================================== #
CATALOG.update({
    "SKILL_CODE_PRESENT": dict(sev="low", title="Skill klasorunde calistirilabilir icerik (script / ikili dosya) var", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                               fix="Script'leri inceleyin; yalnizca onayli skill'lerin kurulmasina izin verin."),
    "SKILL_SCRIPT_SUSPICIOUS": dict(sev="high", title="Skill script'inde supheli davranis (dis aga veri + credential erisimi / indir-calistir / gizleme)", asi="ASI04", llm="LLM03",
                                    atlas="AML.T0010", fix="Skill'i kaldirin, script'i inceleyin, ilgili credential'lari rotate edin."),
    "SKILL_UNAPPROVED": dict(sev="medium", title="Onayli skill listesinde olmayan skill kurulu", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                             fix="Skill'i inceleyip onayli listeye ekleyin ya da kaldirin."),
    "SKILL_MODIFIED": dict(sev="high", title="Skill icerigi onayli surumden farkli (degistirilmis)", asi="ASI04", llm="LLM03", atlas="AML.T0010",
                           fix="Degisen dosyalari inceleyin; onayli surumu yeniden dagitin ya da yeni surumu onaylayin."),
})
SKILL_SCRIPT_EXTS = (".py", ".sh", ".bash", ".zsh", ".fish", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".psm1", ".bat", ".cmd", ".rb", ".pl", ".php", ".lua", ".vbs", ".wsf",
                     ".applescript", ".scpt")
SKILL_BINARY_EXTS = (".exe", ".dll", ".so", ".dylib", ".node", ".jar", ".msi", ".pkg", ".dmg", ".scr", ".com", ".wasm", ".pyc")
SKILL_DOC_EXTS = (".md", ".txt", ".json", ".yaml", ".yml", ".csv", ".xml", ".html", ".toml", ".rst")
SKILL_BINARY_MAGIC = (b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
SKILL_IGNORE_FILES = (".DS_Store", "Thumbs.db", "desktop.ini")   # isletim sisteminin urettigi dosyalar ozeti bozmasin
SKILL_IGNORE_FILES_LOWER = tuple(x.lower() for x in SKILL_IGNORE_FILES)   # Windows'ta "Desktop.ini" / "thumbs.db" yazimlari da gorulur
SKILL_IGNORE_DIRS = (".git", "__pycache__")
SKILL_MAX_FILES = 2000
SKILL_TEXT_MAX = 5_000_000
HASH_KEYS = ("sha256", "sha256_normalized", "digest", "digest_normalized", "approved_digest", "value_hash")


def skill_hash_file(path: str) -> Dict[str, Any]:
    """Tek dosya: ham bayttan tam SHA-256 + satir sonu/BOM'dan bagimsiz 'normalize' SHA-256 (metin dosyalarinda CRLF->LF, UTF-8 BOM atilir).
    Normalize ozet, ayni skill'in Windows ve macOS kopyalarinin ayni onayli listeyle eslesebilmesi icindir."""
    rec: Dict[str, Any] = {"bytes": None, "sha256": None, "sha256_normalized": None, "is_text": False, "head": b"", "text": None}
    try:
        size = os.path.getsize(path)
        rec["bytes"] = size
        if size <= SKILL_TEXT_MAX:
            with open(path, "rb") as f:
                data = f.read()
            rec["sha256"] = hashlib.sha256(data).hexdigest()
            rec["head"] = data[:8]
            if b"\x00" not in data[:8192]:
                rec["is_text"] = True
                norm = data[3:] if data[:3] == b"\xef\xbb\xbf" else data
                norm = norm.replace(b"\r\n", b"\n")
                rec["sha256_normalized"] = hashlib.sha256(norm).hexdigest()
                rec["text"] = data.decode("utf-8", "replace")
            else:
                rec["sha256_normalized"] = rec["sha256"]
        else:
            rec["sha256"] = rec["sha256_normalized"] = file_sha256(path)
            with open(path, "rb") as f:
                rec["head"] = f.read(8)
    except Exception as e:
        rec["error"] = "%s" % type(e).__name__
    return rec


def skill_file_type(rel: str, h: Dict[str, Any]) -> str:
    base = rel.rsplit("/", 1)[-1]
    ext = os.path.splitext(base)[1].lower()
    head = h.get("head") or b""
    if base.lower() == "skill.md":
        return "skill_md"
    if ext in SKILL_BINARY_EXTS or head[:4] in SKILL_BINARY_MAGIC or head[:2] == b"MZ":
        return "binary"
    if ext in SKILL_SCRIPT_EXTS or (h.get("is_text") and head[:2] == b"#!"):
        return "script"
    if not h.get("is_text"):
        return "data"
    return "doc" if ext in SKILL_DOC_EXTS else "other"


def skill_scan_script(txt: str) -> Tuple[List[str], List[str]]:
    """OpenCode plugin taramasiyla ayni kaliplar; (nedenler, dis adresler) dondurur."""
    txt = txt[:1_000_000]
    urls = sorted(set(OC_PLUGIN_EXT_NET_RE.findall(txt)))[:10]
    secret_access = sorted(set(m.group(0) for m in OC_PLUGIN_SECRET_ACCESS_RE.finditer(txt)))[:10]
    reasons = []
    if urls and secret_access:
        reasons.append("dis ag (%s) + hassas veri erisimi (%s)" % (urls[0][:60], ", ".join(secret_access[:3])))
    m = SUSPICIOUS_CMD_RE.search(txt)
    if m:
        reasons.append("indir-calistir/exfil kalibi: %s" % m.group(0)[:60])
    m = OC_PLUGIN_OBF_RE.search(txt)
    if m:
        reasons.append("dinamik kod/obfuscation: %s" % m.group(0)[:40])
    return reasons, urls


def skill_nfc(rel: str) -> str:
    """Dosya adlari NFC'ye cevrilir: macOS (NFD) ve Windows (NFC) ayni Turkce dosya adini farkli baytlarla saklayabilir."""
    return unicodedata.normalize("NFC", rel)


def skill_digest(pairs: List[Tuple[str, Optional[str]]]) -> str:
    """Klasor ozeti: goreli yola (NFC, '/' ayracli) gore sirali 'yol<TAB>hash<LF>' satirlarinin SHA-256'si."""
    return hashlib.sha256("".join("%s\t%s\n" % (rel, sha) for rel, sha in sorted((skill_nfc(r), h or "?") for r, h in pairs)).encode("utf-8")).hexdigest()


def load_approved_skills(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """Onayli skill listesi. Iki bicim kabul edilir:
       - --export-skills-baseline ile uretilen JSON ({"skills": [{"name", "digest", "digest_normalized", "files": {yol: hash}}]})
       - duz metin: satir basina '<64 hane sha256>  <skill adi>' (# ile baslayan satirlar yorum)"""
    if not path:
        return None
    out: Dict[str, Any] = {"path": path, "entries": 0, "digests": set(), "by_name": {}}
    txt = safe_read(path, 20_000_000)
    if txt is None:
        out["error"] = "okunamadi"
        return out
    data = parse_json_lenient(txt) if txt.lstrip().startswith(("{", "[")) else None
    entries = data.get("skills") if isinstance(data, dict) else data if isinstance(data, list) else None
    if isinstance(entries, list):
        for e in entries:
            if not isinstance(e, dict):
                continue
            ds = [str(e[k]).lower() for k in ("digest", "digest_normalized") if e.get(k)]
            if not ds:
                continue
            out["entries"] += 1
            out["digests"].update(ds)
            if e.get("name"):
                out["by_name"].setdefault(str(e["name"]).lower(), []).append(e)
    else:
        for line in txt.splitlines():
            m = re.match(r"^\s*([0-9a-fA-F]{64})\s*\*?\s*(.*?)\s*$", line)
            if not m or line.lstrip().startswith("#"):
                continue
            out["entries"] += 1
            out["digests"].add(m.group(1).lower())
            if m.group(2):
                out["by_name"].setdefault(m.group(2).lower(), []).append({"name": m.group(2), "digest": m.group(1).lower()})
    return out


def skill_roots(user: str, h: str, scan_projects: bool, depth: int) -> List[Tuple[str, str, str]]:
    """(tur, kapsam, skill klasoru) listesi."""
    bases: List[Tuple[str, str, str]] = [("claude-skill", "global", os.path.join(h, ".claude", "skills")), ("codex-skill", "global", os.path.join(h, ".codex", "skills")),
                                         ("agents-skill", "global", os.path.join(h, ".agents", "skills"))]
    occ = oc_dirs(h)["config"]
    bases += [("opencode-skill", "global", os.path.join(occ, "skill")), ("opencode-skill", "global", os.path.join(occ, "skills"))]
    if scan_projects:
        base_depth = h.rstrip(os.sep).count(os.sep)
        for root, dirs, _files in os.walk(h):
            if root.count(os.sep) - base_depth >= depth:
                dirs[:] = []
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
            if os.path.normpath(root) == os.path.normpath(h):
                continue
            for kind, rel in (("claude-skill", (".claude", "skills")), ("agents-skill", (".agents", "skills")), ("codex-skill", (".codex", "skills")),
                              ("opencode-skill", (".opencode", "skill")), ("opencode-skill", (".opencode", "skills"))):
                bases.append((kind, "project", os.path.join(root, *rel)))
    out: List[Tuple[str, str, str]] = []
    seen = set()
    for kind, scope, base in bases:
        if not os.path.isdir(base):
            continue
        try:
            names = sorted(os.listdir(base))[:500]
        except Exception:
            continue
        for d in names:
            p = os.path.join(base, d)
            if os.path.isdir(p) and os.path.realpath(p) not in seen:
                seen.add(os.path.realpath(p))
                out.append((kind, scope, p))
    # Claude Code plugin'lerinin icindeki skill'ler: SKILL.md iceren klasorler
    pl = os.path.join(h, ".claude", "plugins")
    if os.path.isdir(pl):
        n = 0
        for root, dirs, files in os.walk(pl):
            dirs[:] = [d for d in dirs if d not in SKILL_IGNORE_DIRS and d != "node_modules"]
            if root.count(os.sep) - pl.count(os.sep) > 8:
                dirs[:] = []
            if any(f.lower() == "skill.md" for f in files) and os.path.realpath(root) not in seen and n < 300:
                seen.add(os.path.realpath(root))
                out.append(("claude-plugin-skill", "global", root))
                n += 1
    return out


def analyze_skill(user: str, kind: str, scope: str, path: str, approved: Optional[Dict[str, Any]], F: Findings) -> Dict[str, Any]:
    name = os.path.basename(path.rstrip("\\/"))
    comp = "skill:%s" % name
    files: List[Dict[str, Any]] = []
    truncated = False
    for root, dirs, fnames in os.walk(path):
        dirs[:] = sorted(d for d in dirs if d not in SKILL_IGNORE_DIRS)
        for fn in sorted(fnames):
            if fn.lower() in SKILL_IGNORE_FILES_LOWER:
                continue
            if len(files) >= SKILL_MAX_FILES:
                truncated = True
                break
            fp = os.path.join(root, fn)
            if not os.path.isfile(fp):
                continue
            rel = os.path.relpath(fp, path).replace(os.sep, "/")
            hrec = skill_hash_file(fp)
            ftype = skill_file_type(rel, hrec)
            frec: Dict[str, Any] = {"rel": rel, "bytes": hrec["bytes"], "sha256": hrec["sha256"], "sha256_normalized": hrec["sha256_normalized"], "type": ftype}
            if hrec.get("error"):
                frec["error"] = hrec["error"]
            if ftype == "script" and hrec.get("text") is not None:
                reasons, urls = skill_scan_script(hrec["text"])
                if urls:
                    frec["external_urls"] = urls
                if reasons:
                    frec["suspicious"] = reasons
                    F.add("SKILL_SCRIPT_SUSPICIOUS", "%s/%s: %s" % (name, rel, "; ".join(reasons)), user, fp, comp)
            files.append(frec)
        if truncated:
            break
    files.sort(key=lambda x: x["rel"])
    rec: Dict[str, Any] = {"user": user, "kind": kind, "scope": scope, "name": name, "path": path, "is_symlink": os.path.islink(path), "has_skill_md": False, "declared_name": None,
                           "description": None, "file_count": len(files), "bytes": sum(f["bytes"] or 0 for f in files), "truncated": truncated,
                           "digest": skill_digest([(f["rel"], f["sha256"]) for f in files]), "digest_normalized": skill_digest([(f["rel"], f["sha256_normalized"]) for f in files]),
                           "scripts": sum(1 for f in files if f["type"] == "script"), "binaries": sum(1 for f in files if f["type"] == "binary"),
                           "suspicious_files": sum(1 for f in files if f.get("suspicious")), "status": None, "skill_md": None, "file_list": files}
    smd = next((f for f in files if f["type"] == "skill_md" and "/" not in f["rel"]), None)
    if smd:
        sp = os.path.join(path, smd["rel"])
        rec["has_skill_md"] = True
        rec["skill_md"] = oc_rules_check(F, user, sp, comp)
        fm = re.match(r"^\ufeff?---\s*\n(.*?)\n---\s*(\n|$)", safe_read(sp, 200000) or "", re.S)
        if fm:
            m = re.search(r"(?m)^name\s*:\s*[\"']?(.+?)[\"']?\s*$", fm.group(1))
            rec["declared_name"] = m.group(1)[:120] if m else None
            m = re.search(r"(?m)^description\s*:\s*[\"']?(.+?)[\"']?\s*$", fm.group(1))
            rec["description"] = m.group(1)[:300] if m else None
    code = [f for f in files if f["type"] in ("script", "binary")]
    if code:
        F.add("SKILL_CODE_PRESENT", "%s: %d script, %d ikili dosya: %s" % (name, rec["scripts"], rec["binaries"], ", ".join(f["rel"] for f in code[:6])), user, path, comp)
    if approved is not None and not approved.get("error"):
        if rec["digest"] in approved["digests"] or rec["digest_normalized"] in approved["digests"]:
            rec["status"] = "approved"
        else:
            cands = approved["by_name"].get(name.lower()) or approved["by_name"].get((rec["declared_name"] or "").lower()) or []
            if cands:
                rec["status"] = "modified"
                base = next((c for c in cands if isinstance(c.get("files"), dict)), cands[0])
                rec["approved_digest"] = base.get("digest_normalized") or base.get("digest")
                detail = ""
                if isinstance(base.get("files"), dict):
                    bf = {skill_nfc(str(k)): str(v).lower() for k, v in base["files"].items()}
                    cur = {skill_nfc(f["rel"]): f for f in files}
                    changes = {"changed": sorted(r for r, f in cur.items() if r in bf and bf[r] not in (f["sha256"], f["sha256_normalized"]))[:20],
                               "added": sorted(r for r in cur if r not in bf)[:20], "removed": sorted(r for r in bf if r not in cur)[:20]}
                    rec["changes"] = changes
                    detail = " degisen=%s eklenen=%s silinen=%s" % (changes["changed"][:5], changes["added"][:5], changes["removed"][:5])
                F.add("SKILL_MODIFIED", "%s: ozet=%s onayli=%s%s" % (name, rec["digest_normalized"][:12], str(rec["approved_digest"])[:12], detail), user, path, comp)
            else:
                rec["status"] = "unapproved"
                F.add("SKILL_UNAPPROVED", "%s (%s, %s) ozet=%s dosya=%d script=%d" % (name, kind, scope, rec["digest_normalized"][:12], rec["file_count"], rec["scripts"]), user, path, comp)
    return rec


def collect_skills(user_homes: List[Tuple[str, str]], scan_projects: bool, depth: int, approved: Optional[Dict[str, Any]], F: Findings, quiet: bool) -> Dict[str, Any]:
    out: Dict[str, Any] = {"skills": [], "approved_list": None, "summary": {}}
    if approved is not None:
        out["approved_list"] = {"path": approved["path"], "entries": approved["entries"], "error": approved.get("error")}
        if approved.get("error") or not approved["entries"]:
            # sessiz modda da yazilir: yanlis yol verilirse kontrol fark edilmeden devre disi kalmasin
            sys.stderr.write("[!] UYARI: onayli skill listesi okunamadi ya da bos, karsilastirma yapilmadi: %s\n" % approved["path"])
    for user, h in user_homes:
        for kind, scope, p in skill_roots(user, h, scan_projects, depth):
            out["skills"].append(analyze_skill(user, kind, scope, p, approved, F))
    sk = out["skills"]
    checked = approved is not None and not approved.get("error")
    out["summary"] = {"skills_total": len(sk), "files_total": sum(s["file_count"] for s in sk), "with_code": sum(1 for s in sk if s["scripts"] or s["binaries"]),
                      "suspicious_files": sum(s["suspicious_files"] for s in sk),
                      "approved": sum(1 for s in sk if s["status"] == "approved") if checked else None,
                      "modified": sum(1 for s in sk if s["status"] == "modified") if checked else None,
                      "unapproved": sum(1 for s in sk if s["status"] == "unapproved") if checked else None}
    log("    skills: %d skill, %d dosya, kodlu=%d supheli dosya=%d onayli=%s degismis=%s onaysiz=%s" % (
        len(sk), out["summary"]["files_total"], out["summary"]["with_code"], out["summary"]["suspicious_files"], out["summary"]["approved"], out["summary"]["modified"],
        out["summary"]["unapproved"]), quiet)
    return out


def export_skills_baseline(report: Dict[str, Any], path: str):
    """Bu makinedeki skill'lerden onayli liste (baseline) uretir; --approved-skills ile diger cihazlarda kullanilir."""
    skills = ((report["sections"].get("skills") or {}).get("skills")) or []
    data = {"schema": "skills-baseline/1", "generated_at": report["generated_at"], "host": report["host"]["hostname"],
            "skills": [{"name": s["name"], "kind": s["kind"], "digest": s["digest"], "digest_normalized": s["digest_normalized"],
                        "files": {skill_nfc(f["rel"]): f["sha256_normalized"] for f in s["file_list"]}} for s in skills]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def run(args: argparse.Namespace) -> Dict[str, Any]:
    quiet = args.quiet
    t0 = time.time()
    F = Findings()
    sections = set(s.strip() for s in args.sections.split(",")) if args.sections else {"tools", "browser", "agents", "rules", "persistence", "skills", "credentials", "runtimes", "os", "data", "mcp", "opencode"}
    if getattr(args, "opencode_only", False):
        sections = {"opencode"}
    user_homes = homes(args.all_users)
    corp = [c.strip().lower() for c in (args.corp_domains or "").split(",") if c.strip()]
    allow_hosts = [a.strip() for a in (args.allowed_endpoints or "").split(",") if a.strip()]
    approved: Optional[set] = None
    if args.approved_tools and os.path.isfile(args.approved_tools):
        approved = {l.strip().lower() for l in (safe_read(args.approved_tools) or "").splitlines() if l.strip() and not l.startswith("#")}
    approved_skills = load_approved_skills(getattr(args, "approved_skills", None))

    report: Dict[str, Any] = {
        "tool": "ai_endpoint_inventory", "version": VERSION, "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.datetime.now().astimezone().isoformat(),
        "host": {"hostname": socket.gethostname(), "fqdn": socket.getfqdn(), "os": platform.platform(), "arch": platform.machine(), "user": getpass.getuser(),
                 "users_scanned": [u for u, _ in user_homes], "python": platform.python_version(), "ips": []},
        "options": {k: v for k, v in vars(args).items() if k not in ("post_token",)},
        "sections": {}, "findings": [], "summary": {},
    }
    try:
        report["host"]["ips"] = sorted({ai[4][0] for ai in socket.getaddrinfo(socket.gethostname(), None)})
    except Exception:
        pass
    log("[*] Host: %s  kullanicilar: %s  bolumler: %s" % (report["host"]["hostname"], ", ".join(report["host"]["users_scanned"]), ",".join(sorted(sections))), quiet)

    def section(name: str, fn, *a):
        if name not in sections:
            return
        log("[*] %s..." % name, quiet)
        try:
            report["sections"][name] = fn(*a)
        except Exception as e:
            report["sections"][name] = {"error": "%s: %s" % (type(e).__name__, e)}
            log("    HATA %s: %s" % (name, e), quiet)

    section("tools", collect_tools, user_homes, approved, F, quiet)
    section("browser", collect_browser, user_homes, F, quiet)
    section("agents", collect_agents, user_homes, corp, allow_hosts, args.scan_projects, args.depth, F, quiet)
    section("rules", collect_rules, user_homes, args.scan_projects, args.depth, F, quiet)
    section("persistence", collect_persistence, user_homes, F, quiet)
    section("skills", collect_skills, user_homes, args.scan_projects, args.depth, approved_skills, F, quiet)
    section("credentials", collect_credentials, user_homes, args.scan_projects, args.depth, F, quiet)
    section("runtimes", collect_runtimes, user_homes, args.probe, not args.no_models_scan, F, quiet)
    section("os", collect_os, F, quiet)
    section("data", collect_data, user_homes, args.pii_scan, args.pii_max_mb, F, quiet)
    if "mcp" in sections:
        log("[*] mcp...", quiet)
        mcp_args = argparse.Namespace(quiet=True, all_users=args.all_users, scan_projects=args.scan_projects, depth=args.depth, probe_ports=args.probe, all_ports=False,
                                      enumerate=args.enumerate, include_disabled=False, enumerate_filter=args.enumerate_filter, timeout=args.timeout, out_dir="")
        try:
            mcp_rep = mcp_run(mcp_args)
            report["sections"]["mcp"] = {k: mcp_rep[k] for k in ("config_files", "servers", "processes", "listening_ports", "summary")}
            for s in mcp_rep["servers"]:
                F.add_mcp(s)
            log("    mcp: %d sunucu, risk=%s" % (mcp_rep["summary"]["servers_total"], mcp_rep["summary"]["servers_by_risk"]), quiet)
        except Exception as e:
            report["sections"]["mcp"] = {"error": str(e)}
    oc_opts = {"corp": corp, "allow_hosts": allow_hosts, "scan_projects": args.scan_projects, "depth": args.depth, "probe": args.probe, "pii": args.pii_scan,
               "pii_max_mb": args.pii_max_mb, "system_dir": args.oc_system_dir, "timeout": args.timeout,
               "allowed_providers": [x.strip().lower() for x in (args.oc_allowed_providers or "").split(",") if x.strip()],
               # MCP bolumu calistiysa yetenek envanteri oradan alinir; sunucular ikinci kez baslatilmaz
               "enumerate": args.enumerate and "mcp" not in sections,
               "mcp_index": {(os.path.normpath(x.get("source_file", "")), x.get("name")): x for x in ((report["sections"].get("mcp") or {}).get("servers") or [])}}
    section("opencode", collect_opencode, user_homes, oc_opts, F, quiet)

    # Ayni kanitin farkli bolumlerden iki kez raporlanmasini engelle
    uniq, seen_f = [], set()
    for f in F.items:
        k = (f["id"], f.get("user", "") if not f["id"].startswith("MCP_") else "", f.get("path", ""), f.get("evidence", ""))
        if k not in seen_f:
            seen_f.add(k)
            uniq.append(f)
    F.items = uniq
    F.items.sort(key=lambda f: (-SEV_ORDER[f["severity"]], f["id"]))
    F.items = redact_report(F.items)
    report["findings"] = F.items
    report["sections"] = redact_report(report["sections"])  # son guvenlik agi: secret / TCKN / IBAN / kart no hicbir alanda acik kalmaz
    ps_ = posture_score(F.items)
    comp = {}
    for f in F.items:
        comp.setdefault(f["owasp_agentic"], 0)
        if f["severity"] != "info":
            comp[f["owasp_agentic"]] += 1
    sec = report["sections"]
    report["summary"] = {
        "posture_score": ps_["score"], "grade": ps_["grade"], "findings_by_severity": ps_["by_severity"], "findings_total": len(F.items),
        "findings_by_owasp_agentic": comp,
        "top_findings": [{"id": f["id"], "severity": f["severity"], "component": f["component"], "evidence": f["evidence"][:120]} for f in F.items if f["severity"] in ("critical", "high")][:15],
        "ai_tools_installed": len((sec.get("tools") or {}).get("cli", [])) + len((sec.get("tools") or {}).get("desktop_apps", [])) + len((sec.get("tools") or {}).get("ide_extensions", [])),
        "browser_ai_extensions": len((sec.get("browser") or {}).get("extensions", [])) + len((sec.get("browser") or {}).get("firefox_addons", [])),
        "agents_configured": len((sec.get("agents") or {}).get("agents", [])),
        "mcp_servers": ((sec.get("mcp") or {}).get("summary") or {}).get("servers_total", 0),
        "local_runtimes": len((sec.get("runtimes") or {}).get("runtimes", [])),
        "transcript_locations": len((sec.get("data") or {}).get("locations", [])),
        "pii_counts": ((sec.get("data") or {}).get("pii") or {}).get("counts"),
        "opencode": (sec.get("opencode") or {}).get("summary") if (sec.get("opencode") or {}).get("present") else None,
        "skills": (sec.get("skills") or {}).get("summary") or None,
        "duration_sec": round(time.time() - t0, 1),
    }
    return report


def write_outputs(report: Dict[str, Any], out_dir: str, cef: bool) -> List[str]:
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    host = re.sub(r"[^A-Za-z0-9_\-.]", "_", report["host"]["hostname"])
    base = os.path.join(out_dir, "ai_inventory_%s_%s" % (host, stamp))
    paths = []
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False, default=str)
    paths.append(base + ".json")
    cols = ["hostname", "generated_at", "severity", "id", "title", "component", "user", "path", "evidence", "owasp_agentic", "owasp_llm", "mitre_atlas", "remediation"]
    with open(base + "_findings.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(cols)
        for fd in report["findings"]:
            w.writerow([report["host"]["hostname"], report["generated_at"]] + [fd.get(c, "") for c in cols[2:]])
    paths.append(base + "_findings.csv")
    with open(base + "_findings.ndjson", "w", encoding="utf-8") as f:
        for fd in report["findings"]:
            f.write(json.dumps({"hostname": report["host"]["hostname"], "timestamp": report["generated_at"], "schema": SCHEMA_VERSION, **fd}, ensure_ascii=False, default=str) + "\n")
    paths.append(base + "_findings.ndjson")
    # Envanter (bilesenler)
    with open(base + "_inventory.csv", "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f, delimiter=";")
        w.writerow(["hostname", "category", "name", "version", "user", "path", "detail"])
        sec = report["sections"]
        t = sec.get("tools") or {}
        for c in t.get("cli", []):
            w.writerow([report["host"]["hostname"], "cli", c["name"], c.get("version"), "", c["path"], c["binary"]])
        for a in t.get("desktop_apps", []):
            w.writerow([report["host"]["hostname"], "desktop-app", a["name"], a.get("version"), "", a["path"], ""])
        for e in t.get("ide_extensions", []):
            w.writerow([report["host"]["hostname"], "ide-extension", e["id"], e.get("version"), e["user"], e["path"], e["ide"]])
        for p in t.get("npm_global", []):
            w.writerow([report["host"]["hostname"], "npm-global", p["package"], p.get("version"), "", "", ""])
        for p in t.get("pip", []):
            w.writerow([report["host"]["hostname"], "pip", p["package"], p.get("version"), "", p.get("python"), ""])
        for e in (sec.get("browser") or {}).get("extensions", []):
            w.writerow([report["host"]["hostname"], "browser-extension", e["name"], e.get("version"), e["user"], e["path"], "%s all_urls=%s high=%s" % (e["browser"], e["all_urls"], ",".join(e["high_permissions"]))])
        for a in (sec.get("agents") or {}).get("agents", []):
            w.writerow([report["host"]["hostname"], "agent-config", a.get("agent"), "", a.get("user"), a.get("settings_path") or a.get("path") or (a.get("global") or {}).get("path") or "", json.dumps({k: v for k, v in a.items() if k not in ("agent", "user")}, default=str)[:400]])
        for r in (sec.get("runtimes") or {}).get("runtimes", []):
            w.writerow([report["host"]["hostname"], "local-runtime", r.get("name"), r.get("version"), r.get("user", ""), r.get("path") or r.get("binary") or "", json.dumps({k: v for k, v in r.items() if k in ("models", "env", "ports", "image", "model_stats")}, default=str)[:400]])
        for s in (sec.get("mcp") or {}).get("servers", []):
            w.writerow([report["host"]["hostname"], "mcp-server", s["name"], "", s.get("user"), s["source_file"], "%s %s risk=%s" % (s["client"], s.get("url") or s.get("command"), s["assessment"]["level"])])
        ocs = sec.get("opencode") or {}
        hn = report["host"]["hostname"]
        for i in ocs.get("installs", []):
            w.writerow([hn, "opencode-install", "OpenCode", i.get("version"), i.get("user"), i.get("realpath"), "kurulum=%s zafiyet=%s" % (i.get("method"), ",".join(v["id"] for v in i.get("vulnerabilities", [])))])
        for u in ocs.get("users", []):
            for c in u.get("configs", []) + u.get("project_configs", []):
                w.writerow([hn, "opencode-config", c["scope"], c["format"], u["user"], c["path"], "model=%s share=%s shell=%s mcp=%d plugin=%d saglayici=%s" % (
                    c.get("model"), c.get("share"), c["posture"]["shell_default"], len(c["mcp_servers"]), len(c["plugins"]), ",".join(c["providers"].keys()))])
                for pl in c.get("plugins", []):
                    w.writerow([hn, "opencode-plugin", pl["spec"], "", u["user"], c["path"], "yerel=%s surum_sabit=%s" % (pl["local"], pl["pinned"])])
                for ms in c.get("mcp_servers", []):
                    w.writerow([hn, "opencode-mcp", ms["name"], "", u["user"], c["path"], "%s %s risk=%s devre_disi=%s araclar=%s" % (ms["transport"], ms["target"][:120], ms["risk"], ms["disabled"], ",".join(str(t) for t in ms["tools"][:10]))])
            for e in u.get("extensions", []):
                for kind in ("plugins", "tools", "agents", "commands", "skills"):
                    for it in e.get(kind, []):
                        w.writerow([hn, "opencode-" + kind[:-1], it.get("name") or os.path.basename(it["path"]), "", u["user"], it["path"], "kapsam=%s %s" % (e["scope"], "SUPHELI: " + "; ".join(it["suspicious"]) if it.get("suspicious") else "")])
            a = (u.get("auth") or {}).get("auth")
            if a:
                w.writerow([hn, "opencode-auth", "auth.json", "", u["user"], a["path"], "mode=%s saglayicilar=%s" % (a.get("mode"), a.get("providers"))])
            dd = u.get("data") or {}
            if dd.get("exists"):
                w.writerow([hn, "opencode-data", "oturum verisi", "", u["user"], dd["path"], "oturum=%d paylasilan=%d son=%s pii=%s" % (dd["sessions"], len(dd["shared"]), dd.get("last_activity"), (dd.get("pii") or {}).get("counts"))])
                for pd in dd.get("session_dirs", []):
                    w.writerow([hn, "opencode-project-dir", os.path.basename(pd.rstrip("/\\")) or pd, "", u["user"], pd, "OpenCode ile calisilan proje dizini"])
        for c in (ocs.get("managed") or {}).get("configs", []):
            w.writerow([hn, "opencode-config", "managed", c["format"], c["user"], c["path"], "share=%s shell=%s" % (c.get("share"), c["posture"]["shell_default"])])
        for sv in ocs.get("servers", []):
            w.writerow([hn, "opencode-server", "port %s" % sv["port"], (sv.get("probe") or {}).get("version"), "", "%s:%s" % (sv["addr"], sv["port"]), "pid=%s dogrulandi=%s parola_gerekli=%s" % (sv.get("pid"), sv.get("confirmed_opencode"), (sv.get("probe") or {}).get("auth_required"))])
        for s in ((report["sections"].get("skills") or {}).get("skills") or []):
            w.writerow([report["host"]["hostname"], "skill", s["name"], "", s["user"], s["path"], "tur=%s kapsam=%s dosya=%d boyut=%s script=%d ikili=%d supheli=%d durum=%s ozet=%s ozet_norm=%s" % (
                s["kind"], s["scope"], s["file_count"], human(s["bytes"]), s["scripts"], s["binaries"], s["suspicious_files"], s["status"] or "-", s["digest"], s["digest_normalized"])])
            for fl in s["file_list"]:
                w.writerow([report["host"]["hostname"], "skill-file", "%s/%s" % (s["name"], fl["rel"]), "", s["user"], os.path.join(s["path"], *fl["rel"].split("/")),
                            "tur=%s boyut=%s sha256=%s%s" % (fl["type"], fl["bytes"], fl["sha256"], (" SUPHELI: " + "; ".join(fl["suspicious"])) if fl.get("suspicious") else "")])
        for d in (sec.get("data") or {}).get("locations", []):
            w.writerow([report["host"]["hostname"], "ai-data", d["name"], "", d["user"], d["path"], "%d dosya %s son=%s pii=%s" % (d["files"], d["size"], d["newest"], d.get("pii"))])
    paths.append(base + "_inventory.csv")
    if cef:
        sevmap = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
        with open(base + ".cef", "w", encoding="utf-8") as f:
            for fd in report["findings"]:
                esc = lambda s: str(s).replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ")
                f.write("CEF:0|KKB|ai_endpoint_inventory|%s|%s|%s|%d|dvchost=%s suser=%s fname=%s msg=%s cs1Label=owasp_agentic cs1=%s cs2Label=mitre_atlas cs2=%s cs3Label=component cs3=%s\n"
                        % (VERSION, fd["id"], esc(fd["title"]), sevmap[fd["severity"]], report["host"]["hostname"], esc(fd["user"]), esc(fd["path"]), esc(fd["evidence"][:400]),
                           fd["owasp_agentic"], fd["mitre_atlas"], esc(fd["component"])))
        paths.append(base + ".cef")
    return paths


def print_summary(report: Dict[str, Any]):
    s = report["summary"]
    print("\n=== AI Endpoint Envanteri: %s (%s) ===" % (report["host"]["hostname"], ", ".join(report["host"]["users_scanned"])))
    print(" Posture skoru      : %d / 100  (not: %s)" % (s["posture_score"], s["grade"]))
    print(" Bulgular           : %s  (toplam %d)" % (s["findings_by_severity"], s["findings_total"]))
    print(" OWASP Agentic dagil: %s" % {k: v for k, v in s["findings_by_owasp_agentic"].items() if v})
    print(" AI araclari        : %d   tarayici AI eklentisi: %d   agent konfig: %d   MCP sunucu: %d   lokal runtime: %d" %
          (s["ai_tools_installed"], s["browser_ai_extensions"], s["agents_configured"], s["mcp_servers"], s["local_runtimes"]))
    print(" Transkript konumu  : %d   PII: %s" % (s["transcript_locations"], s["pii_counts"]))
    sk = s.get("skills")
    if sk:
        print(" Skill'ler          : %d skill, %d dosya   kod iceren: %d   supheli dosya: %d   onayli/degismis/onaysiz: %s/%s/%s" % (
            sk["skills_total"], sk["files_total"], sk["with_code"], sk["suspicious_files"], sk["approved"], sk["modified"], sk["unapproved"]))
    oc = s.get("opencode")
    if oc:
        print(" OpenCode           : surum=%s zafiyet=%s kullanici=%s konfig=%d+%d(proje)+%d(yonetilen) mcp=%d plugin=%d" % (
            ",".join(oc["versions"]) or "?", ",".join(oc["vulnerable"]) or "-", ",".join(oc["users_with_opencode"]), oc["configs_global"], oc["configs_project"],
            oc["configs_managed"], oc["mcp_servers"], oc["plugins"]))
        print("                      oturum=%d paylasilan=%d sunucu=%d proses=%d saglayici=%s bulgu=%d" % (
            oc["sessions"], oc["shared_sessions"], oc["servers_confirmed"], oc["processes"], ",".join(oc["providers_in_use"]) or "-", oc["findings"]))
    print("")
    shown = 0
    for f in report["findings"]:
        if f["severity"] in ("critical", "high", "medium"):
            print(" [%-8s] %-28s %-24s %s" % (f["severity"].upper(), f["id"][:28], f["component"][:24], f["evidence"][:90]))
            if f["path"]:
                print("            %s" % f["path"][:110])
            shown += 1
            if shown >= 60:
                print(" ... (%d bulgu daha; JSON/CSV'ye bakin)" % (len([x for x in report['findings'] if x['severity'] != 'info']) - shown))
                break
    infos = [f for f in report["findings"] if f["severity"] in ("info", "low")]
    if infos:
        print("\n Bilgi/dusuk (%d): %s" % (len(infos), ", ".join(sorted({f["id"] for f in infos}))))


def main():
    ap = argparse.ArgumentParser(description="Endpoint AI araclari / agent posture / credential / veri yerlesimi envanteri (v2)")
    ap.add_argument("-o", "--out-dir", default=os.path.join(os.getcwd(), "ai_inventory_out"))
    ap.add_argument("--sections", default=None, help="Virgulle: tools,browser,agents,rules,persistence,skills,credentials,runtimes,os,data,mcp,opencode (varsayilan: hepsi)")
    ap.add_argument("--all-users", action="store_true", help="Tum kullanici profillerini tara (admin/root/SYSTEM)")
    ap.add_argument("--scan-projects", action="store_true", help="Home altinda proje bazli config/kural/.env dosyalarini tara")
    ap.add_argument("--depth", type=int, default=4)
    ap.add_argument("--probe", action="store_true", help="Lokal portlari (Ollama, LM Studio, MCP...) HTTP ile yokla")
    ap.add_argument("--enumerate", action="store_true", help="MCP sunucularini baslatip tools/resources/prompts envanterle (stdio sunucular CALISIR)")
    ap.add_argument("--enumerate-filter", default=None)
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--pii-scan", action="store_true", help="Transkriptlerde TCKN / IBAN / kart no / e-posta / telefon tara (KVKK)")
    ap.add_argument("--pii-max-mb", type=int, default=300, help="PII taramasi toplam okuma butcesi (MB)")
    ap.add_argument("--no-models-scan", action="store_true", help="Model dosyasi taramasini atla (buyuk disklerde hizlandirir)")
    ap.add_argument("--corp-domains", default=None, help="Kurumsal e-posta alanlari (virgulle); disindaki agent hesaplari Shadow AI olarak isaretlenir")
    ap.add_argument("--allowed-endpoints", default=None, help="Onayli LLM gateway host'lari (virgulle); bunlar AGENT_CUSTOM_ENDPOINT uretmez")
    ap.add_argument("--approved-tools", default=None, help="Onayli AI araclari listesi dosyasi (satir basina bir isim); disindakiler SHADOW_AI_UNAPPROVED")
    ap.add_argument("--opencode-only", action="store_true", help="Sadece OpenCode derin denetimini calistir (--sections opencode kisayolu)")
    ap.add_argument("--oc-system-dir", default=None, help="OpenCode yonetilen konfig dizini (varsayilan: /etc/opencode, %%ProgramData%%\\opencode, /Library/Application Support/opencode)")
    ap.add_argument("--approved-skills", default=None, help="Onayli skill listesi (baseline JSON ya da satir basina '<sha256>  <ad>'); disindakiler SKILL_UNAPPROVED, icerigi farkli olanlar SKILL_MODIFIED")
    ap.add_argument("--export-skills-baseline", default=None, metavar="DOSYA", help="Bu makinedeki skill'lerden onayli liste (baseline JSON) uret")
    ap.add_argument("--oc-allowed-providers", default=None, help="OpenCode icin onayli model saglayicilari (virgulle, orn: anthropic,azure); digerleri OC_UNAPPROVED_PROVIDER")
    ap.add_argument("--cef", action="store_true", help="CEF formatinda da yaz (ArcSight/QRadar/Splunk)")
    ap.add_argument("--post-url", default=None)
    ap.add_argument("--post-token", default=None)
    ap.add_argument("--no-files", action="store_true")
    ap.add_argument("--json-stdout", action="store_true")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    report = run(args)
    if not args.quiet and not args.json_stdout:
        print_summary(report)
    if args.json_stdout:
        print(json.dumps(report, indent=2, ensure_ascii=False, default=str))
    if not args.no_files:
        for p in write_outputs(report, args.out_dir, args.cef):
            log("[*] %s" % p, args.quiet)
    if args.export_skills_baseline:
        try:
            export_skills_baseline(report, args.export_skills_baseline)
            log("[*] Skill baseline yazildi: %s" % args.export_skills_baseline, args.quiet)
        except Exception as e:
            log("[!] Skill baseline yazilamadi: %s" % e, args.quiet)
    if args.post_url:
        post_report(report, args.post_url, args.post_token or os.environ.get("MCP_DISCOVERY_TOKEN") or os.environ.get("AI_INVENTORY_TOKEN"), args.quiet)
    sev = report["summary"]["findings_by_severity"]
    if sev.get("critical"):
        sys.exit(3)
    if sev.get("high"):
        sys.exit(2)
    if sev.get("medium"):
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
