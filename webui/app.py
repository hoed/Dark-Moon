"""
DarkMoon Community — Web Console Backend (FastAPI)

Provides a single-service web dashboard on top of DarkMoon Community:
- Circular Campaign Map API (/api/map) grouped by zones (Edge, Application, Data, Tooling, Internet)
- Overview API (/api/overview) integrating mcp/api executive, treatment, framework & path modules
- Launch & stop assessments via ./darkmoon.sh with live WebSocket log streaming
- Stream MCP session logs via ./darkmoon.sh --log <session_id>
- Findings explorer, Markdown report viewer, LLM Settings (.opencode.env), & Docker stack control
"""

from __future__ import annotations

import asyncio
import csv
import html as html_lib
import importlib
import io
import json
import os
import pty
import re
import shlex
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Paths & constants
# ---------------------------------------------------------------------------

WEBUI_DIR = Path(__file__).resolve().parent
ROOT_DIR = WEBUI_DIR.parent
MCP_DIR = ROOT_DIR / "mcp"
DATA_DIR = Path(os.environ.get("DARKMOON_DATA_DIR", str(ROOT_DIR / "darkmoon-settings")))
REPORTS_DIR = Path(os.environ.get("DARKMOON_REPORTS_DIR", str(ROOT_DIR / "reports")))
WEBUI_LOGS_DIR = WEBUI_DIR / "logs"
CONF_AGENTS_DIR = ROOT_DIR / "conf" / "agents"
ENV_FILE = ROOT_DIR / ".opencode.env"
INTEGRATIONS_FILE = DATA_DIR / "webui-integrations.json"
COLAB_FILE = DATA_DIR / "webui-colab.json"
SCHEDULES_FILE = DATA_DIR / "webui-schedules.json"
DARKMOON_SH = ROOT_DIR / "darkmoon.sh"

# Allow importing DarkMoon's read-only local analytics modules from mcp/api
os.environ.setdefault("DARKMOON_DATA_DIR", str(DATA_DIR))
os.environ.setdefault("DARKMOON_REPORTS_DIR", str(REPORTS_DIR))
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
SESSION_ID_RE = re.compile(r"\b(ses_[A-Za-z0-9_-]+)\b")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

ZONE_LABELS = {
    "edge": "Edge",
    "app": "Application",
    "data": "Data",
    "tooling": "Tooling",
    "internet": "Internet",
}
ZONE_ORDER = ["edge", "app", "data", "tooling", "internet"]

app = FastAPI(title="DarkMoon Web Console", version="2.0.0")
templates = Jinja2Templates(directory=str(WEBUI_DIR / "templates"))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _read_json_safe(path: Path, default: Any = None) -> Any:
    if not path.exists():
        return default
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _is_safe_id(val: str) -> bool:
    return bool(SAFE_ID_RE.fullmatch(val))


def _normalize_severity(raw: Any) -> str:
    s = str(raw or "info").strip().lower()
    if s in ("crit", "critical"):
        return "critical"
    if s == "high":
        return "high"
    if s in ("med", "medium", "moderate"):
        return "medium"
    if s == "low":
        return "low"
    return "info"


def _parse_iso_ts(val: Any) -> Optional[datetime]:
    if not val:
        return None
    try:
        txt = str(val).strip().replace("Z", "+00:00")
        dt = datetime.fromisoformat(txt)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _import_mcp_api(module_name: str) -> Any:
    """Dynamically import a module from mcp/api (added to sys.path at startup)."""
    return importlib.import_module(f"api.{module_name}")


def _classify_zone(node_type: str, label: str) -> str:
    try:
        zones_mod = _import_mcp_api("zones")
        z = zones_mod.zone_of_node({"node_type": node_type, "label": label, "id": label})
        return z if z in ZONE_LABELS else "app"
    except Exception:  # noqa: BLE001
        low = f"{node_type} {label}".lower()
        if any(k in low for k in ("db", "sql", "database", "redis", "mongo", "auth", "vault", "storage")):
            return "data"
        if any(k in low for k in ("api", "gateway", "proxy", "edge", "nginx", "ftp", "endpoint", "tls")):
            return "edge"
        if any(k in low for k in ("tool", "jenkins", "ci", "iot")):
            return "tooling"
        if any(k in low for k in ("host", "domain", "ip", "dns")):
            return "internet"
        return "app"


def parse_env_file(path: Path) -> Dict[str, str]:
    env: Dict[str, str] = {}
    if not path.exists():
        return env
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
                v = v[1:-1]
            env[k] = v
    except OSError:
        pass
    return env


def write_env_file(path: Path, lines: List[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".opencode.env.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines).rstrip() + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def summarize_llm_config(env: Dict[str, str]) -> Dict[str, Any]:
    warnings: List[str] = []
    mode, provider, model, base_url = "unconfigured", "", "", ""
    has_api_key = False

    if env.get("AZURE_RESOURCE_NAME") and env.get("AZURE_MODEL"):
        mode = "azure"
        provider = f"azure ({env.get('AZURE_RESOURCE_NAME')})"
        model = env.get("AZURE_MODEL", "")
        has_api_key = bool(env.get("AZURE_API_KEY"))
    elif env.get("OPENCODE_LOCAL_MODE", "").lower() == "true" and env.get("OPENCODE_LOCAL_BASE_URL"):
        mode = "local"
        provider = env.get("OPENCODE_LOCAL_PROVIDER_ID", "local")
        model = env.get("OPENCODE_LOCAL_MODEL", "")
        base_url = env.get("OPENCODE_LOCAL_BASE_URL", "")
        has_api_key = bool(env.get("OPENCODE_LOCAL_API_KEY"))
        if "localhost" in base_url or "127.0.0.1" in base_url:
            warnings.append("OPENCODE_LOCAL_BASE_URL uses localhost/127.0.0.1 (unreachable from inside Docker).")
        if model.strip().lower() in ("", "ollama"):
            warnings.append(f"Model '{model or '(empty)'}' is not a valid Ollama model tag.")
    elif env.get("ANTHROPIC_BASE_URL") and env.get("ANTHROPIC_MODEL"):
        mode = "anthropic"
        provider = "anthropic-onprem"
        model = env.get("ANTHROPIC_MODEL", "")
        base_url = env.get("ANTHROPIC_BASE_URL", "")
        has_api_key = bool(env.get("ANTHROPIC_API_KEY"))
    elif env.get("OPENROUTER_PROVIDER") and env.get("OPENCODE_MODEL"):
        mode = "cloud"
        provider = env.get("OPENROUTER_PROVIDER", "")
        model = env.get("OPENCODE_MODEL", "")
        has_api_key = bool(env.get("OPENROUTER_API_KEY"))
        if not has_api_key:
            warnings.append("API key is missing for cloud provider.")
        if provider.lower() == "openrouter" and "/" not in model:
            warnings.append(
                f"Model OpenRouter '{model}' harus memakai prefix vendor (contoh: anthropic/{model} atau anthropic/claude-sonnet-4.6)."
            )
    else:
        warnings.append("No LLM provider configured yet. Open LLM Settings to configure one.")

    return {
        "mode": mode,
        "provider": provider,
        "model": model,
        "base_url": base_url,
        "has_api_key": has_api_key,
        "warnings": warnings,
        "raw": {
            "OPENROUTER_PROVIDER": env.get("OPENROUTER_PROVIDER", ""),
            "OPENCODE_MODEL": env.get("OPENCODE_MODEL", ""),
            "OPENCODE_LOCAL_MODE": env.get("OPENCODE_LOCAL_MODE", "false"),
            "OPENCODE_LOCAL_PROVIDER_ID": env.get("OPENCODE_LOCAL_PROVIDER_ID", "ollama"),
            "OPENCODE_LOCAL_PROVIDER_NAME": env.get("OPENCODE_LOCAL_PROVIDER_NAME", "Local LLM"),
            "OPENCODE_LOCAL_BASE_URL": env.get("OPENCODE_LOCAL_BASE_URL", ""),
            "OPENCODE_LOCAL_MODEL": env.get("OPENCODE_LOCAL_MODEL", ""),
            "ANTHROPIC_BASE_URL": env.get("ANTHROPIC_BASE_URL", ""),
            "ANTHROPIC_MODEL": env.get("ANTHROPIC_MODEL", ""),
            "AZURE_RESOURCE_NAME": env.get("AZURE_RESOURCE_NAME", ""),
            "AZURE_MODEL": env.get("AZURE_MODEL", ""),
            "AZURE_USE_COMPLETION_URLS": env.get("AZURE_USE_COMPLETION_URLS", "false"),
        },
    }


def check_docker_status() -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "available": False,
        "error": None,
        "containers": {
            "darkmoon": {"status": "unknown", "running": False},
            "opencode": {"status": "unknown", "running": False},
        },
    }
    try:
        proc = subprocess.run(
            ["docker", "ps", "-a", "--format", "{{.Names}}|{{.Status}}|{{.State}}"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        if proc.returncode != 0:
            result["error"] = (proc.stderr or proc.stdout or "Docker unavailable").strip()
            return result
        result["available"] = True
        for line in proc.stdout.splitlines():
            parts = line.split("|", 2)
            if len(parts) != 3:
                continue
            name, status_txt, state = parts
            if name in result["containers"]:
                result["containers"][name] = {
                    "status": status_txt,
                    "running": state.lower() == "running",
                }
    except FileNotFoundError:
        result["error"] = "docker binary not found"
    except subprocess.TimeoutExpired:
        result["error"] = "docker command timed out"
    except Exception as exc:  # noqa: BLE001
        result["error"] = str(exc)
    return result


# ---------------------------------------------------------------------------
# Data loaders & Campaign Map builder
# ---------------------------------------------------------------------------

def load_campaign_vulns(campaign_id: str) -> List[Dict[str, Any]]:
    if not _is_safe_id(campaign_id):
        return []
    path = DATA_DIR / "vulnerabilities" / f"{campaign_id}.json"
    data = _read_json_safe(path, default=[])
    if not isinstance(data, list):
        return []
    items = []
    for idx, v in enumerate(data):
        if not isinstance(v, dict):
            continue
        sev = _normalize_severity(v.get("severity"))
        items.append({
            **v,
            "id": v.get("id") or f"{campaign_id}_v{idx+1}",
            "campaign_id": v.get("campaign_id") or campaign_id,
            "severity": sev,
        })
    items.sort(key=lambda x: SEVERITY_ORDER.get(x["severity"], 99))
    return items


def load_all_campaigns() -> List[Dict[str, Any]]:
    camp_dir = DATA_DIR / "campaigns"
    campaigns: List[Dict[str, Any]] = []
    if camp_dir.exists():
        for f in sorted(camp_dir.glob("*.json")):
            data = _read_json_safe(f)
            if isinstance(data, dict):
                campaigns.append(data)
            elif isinstance(data, list):
                campaigns.extend([c for c in data if isinstance(c, dict)])

    targets_raw = _read_json_safe(DATA_DIR / "targets.json", default=[])
    targets_by_id: Dict[str, Dict[str, Any]] = {}
    if isinstance(targets_raw, list):
        for t in targets_raw:
            if isinstance(t, dict) and t.get("id"):
                targets_by_id[str(t["id"])] = t

    enriched: List[Dict[str, Any]] = []
    for c in campaigns:
        cid = str(c.get("id") or "")
        tid = str(c.get("target_id") or "")
        tinfo = targets_by_id.get(tid) or {}
        resolved_target = str(c.get("target") or tinfo.get("host") or tinfo.get("ip") or "").strip()
        resolved_name = str(c.get("name") or "").strip()
        if not resolved_name:
            resolved_name = re.sub(r"^https?://", "", resolved_target).strip("/") if resolved_target else cid
        resolved_date = str(c.get("created_at") or c.get("started_at") or c.get("date") or "")[:10]

        vulns = load_campaign_vulns(cid) if _is_safe_id(cid) else []
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulns:
            counts[_normalize_severity(v.get("severity"))] += 1
        enriched.append({
            **c,
            "name": resolved_name,
            "target": resolved_target,
            "root_session_id": str(c.get("root_session_id") or c.get("opencode_session_id") or "").strip(),
            "created_at": c.get("created_at") or c.get("started_at") or resolved_date,
            "finding_count": len(vulns),
            "severity_counts": counts,
        })

    enriched.sort(key=lambda x: str(x.get("created_at") or x.get("date") or x.get("id") or ""), reverse=True)
    return enriched


def list_report_files() -> List[Dict[str, Any]]:
    seen: Dict[str, Dict[str, Any]] = {}
    for folder in (REPORTS_DIR, DATA_DIR / "reports"):
        if not folder.exists():
            continue
        for f in sorted(folder.glob("*.md"), key=lambda p: p.stat().st_mtime, reverse=True):
            if f.name in seen:
                continue
            try:
                st = f.stat()
                seen[f.name] = {
                    "name": f.name,
                    "size": st.st_size,
                    "modified": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(),
                }
            except OSError:
                continue
    return sorted(seen.values(), key=lambda x: x["modified"], reverse=True)


def build_campaign_map(campaign_id: Optional[str] = None) -> Dict[str, Any]:
    campaigns = load_all_campaigns()
    if not campaigns:
        return {
            "empty": True,
            "campaign": None,
            "zones": [{"id": z, "label": ZONE_LABELS[z], "count": 0} for z in ZONE_ORDER],
            "assets": [],
            "other_campaigns": [],
            "max_minute": 50,
        }

    selected = campaigns[0]
    if campaign_id:
        for c in campaigns:
            if c.get("id") == campaign_id:
                selected = c
                break

    cid = str(selected.get("id") or "")
    vulns = load_campaign_vulns(cid)
    infra_nodes: List[Dict[str, Any]] = []
    infra_edges: List[Dict[str, Any]] = []
    try:
        ig_mod = _import_mcp_api("infrastructure_graph")
        built = ig_mod.build_infrastructure(cid, selected)
        if isinstance(built, dict):
            infra_nodes = [n for n in (built.get("nodes") or []) if isinstance(n, dict)]
            infra_edges = [e for e in (built.get("edges") or []) if isinstance(e, dict)]
            if built.get("vulnerabilities"):
                vulns = [
                    {
                        **v,
                        "id": v.get("id") or f"{cid}_v{i+1}",
                        "campaign_id": v.get("campaign_id") or cid,
                        "severity": _normalize_severity(v.get("severity")),
                    }
                    for i, v in enumerate(built["vulnerabilities"])
                    if isinstance(v, dict)
                ]
    except Exception:  # noqa: BLE001
        raw_nodes = _read_json_safe(DATA_DIR / "infrastructure" / f"{cid}.json", default=[])
        infra_nodes = [n for n in raw_nodes if isinstance(n, dict)] if isinstance(raw_nodes, list) else []

    camp_start = _parse_iso_ts(selected.get("started_at") or selected.get("created_at"))

    assets_by_key: Dict[str, Dict[str, Any]] = {}
    for node in infra_nodes:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id") or node.get("label") or uuid.uuid4().hex[:8])
        label = str(node.get("label") or node.get("name") or nid)
        ntype = str(node.get("node_type") or node.get("type") or "application")
        zone = _classify_zone(ntype, label)
        assets_by_key[nid] = {
            "id": nid,
            "label": label,
            "zone": zone,
            "node_type": ntype,
            "findings": [],
        }

    # Map findings to assets (or synthesize assets from finding target/endpoint)
    for idx, v in enumerate(vulns):
        asset_key = str(
            v.get("asset_id")
            or v.get("node_id")
            or v.get("asset")
            or v.get("endpoint")
            or v.get("target")
            or selected.get("target")
            or "Target Root"
        )
        if asset_key not in assets_by_key:
            zone = _classify_zone(str(v.get("category") or v.get("type") or ""), asset_key)
            assets_by_key[asset_key] = {
                "id": f"asset_{idx}_{re.sub(r'[^A-Za-z0-9_-]', '_', asset_key)[:24]}",
                "label": asset_key[:48],
                "zone": zone,
                "node_type": "endpoint" if zone == "edge" else "application",
                "findings": [],
            }

        minute = 5 + ((idx * 3) % 45)
        f_ts = _parse_iso_ts(v.get("created_at") or v.get("timestamp") or v.get("discovered_at"))
        if camp_start and f_ts:
            diff_m = int(max(0, (f_ts - camp_start).total_seconds() // 60))
            minute = min(diff_m, 120)

        assets_by_key[asset_key]["findings"].append({
            **v,
            "minute": minute,
        })

    assets_list = list(assets_by_key.values())
    max_minute = 50
    for a in assets_list:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        a["findings"].sort(key=lambda x: (SEVERITY_ORDER.get(x["severity"], 99), x.get("minute", 0)))
        for f in a["findings"]:
            counts[f["severity"]] += 1
            if f.get("minute", 0) > max_minute:
                max_minute = ((int(f["minute"]) + 9) // 10) * 10
        a["severity_counts"] = counts
        a["finding_count"] = len(a["findings"])

    zone_counts = {z: sum(a["finding_count"] for a in assets_list if a["zone"] == z) for z in ZONE_ORDER}

    # Try computing attack paths via mcp/api
    paths_count = 0
    attack_paths_summary: List[Dict[str, Any]] = []
    try:
        ap_mod = _import_mcp_api("attack_paths_local")
        pdoc = ap_mod.attack_paths_doc(cid, include_steps=True)
        if isinstance(pdoc, dict):
            raw_paths = pdoc.get("paths") or []
            paths_count = len(raw_paths)
            attack_paths_summary = raw_paths[:30]
    except Exception:  # noqa: BLE001
        pass

    date_str = str(selected.get("created_at") or selected.get("started_at") or "")[:10] or "Local"
    other = [
        {
            "id": str(c.get("id") or ""),
            "name": str(c.get("name") or c.get("target") or c.get("id") or "Assessment"),
            "critical": (c.get("severity_counts") or {}).get("critical", 0),
            "date": str(c.get("created_at") or c.get("started_at") or "")[:10] or "Local",
        }
        for c in campaigns
    ]

    return {
        "empty": False,
        "campaign": {
            "id": cid,
            "name": str(selected.get("name") or selected.get("target") or cid),
            "target": str(selected.get("target") or ""),
            "status": str(selected.get("status") or "Completed").capitalize(),
            "date": date_str,
            "finding_count": len(vulns),
            "critical_count": sum(1 for v in vulns if v["severity"] == "critical"),
            "asset_count": len(assets_list),
            "paths_count": paths_count,
        },
        "zones": [{"id": z, "label": ZONE_LABELS[z], "count": zone_counts[z]} for z in ZONE_ORDER],
        "assets": assets_list,
        "edges": infra_edges[:200],
        "attack_paths": attack_paths_summary,
        "other_campaigns": other,
        "max_minute": max_minute,
    }


# ---------------------------------------------------------------------------
# Smart Log Diagnostics & Persistent Scan Job Manager
# ---------------------------------------------------------------------------

def diagnose_logs(lines: List[str]) -> Optional[Dict[str, str]]:
    """Inspect scan output lines for actionable failure patterns."""
    blob = "\n".join(lines[-120:])
    low = blob.lower()
    if "providermodelnotfounderror" in low or "is not a valid model" in low or "no endpoints found" in low:
        return {
            "severity": "error",
            "title": "Model ID tidak ditemukan di provider",
            "detail": "Pastikan Model ID sesuai format provider (untuk OpenRouter wajib pakai prefix vendor, mis. anthropic/claude-sonnet-4.6).",
            "action": "settings",
            "action_label": "Perbaiki di LLM Settings",
        }
    if "401" in blob and ("unauthorized" in low or "invalid api key" in low or "authentication" in low):
        return {
            "severity": "error",
            "title": "API Key ditolak (401 Unauthorized)",
            "detail": "API key tidak valid atau sudah dicabut. Perbarui API key di LLM Settings.",
            "action": "settings",
            "action_label": "Update API Key",
        }
    if "402" in blob or "insufficient credits" in low or "more credits" in low:
        return {
            "severity": "error",
            "title": "Saldo / Kredit LLM tidak cukup (402)",
            "detail": "Akun provider LLM kehabisan kredit atau limit token terlalu tinggi untuk saldo saat ini.",
            "action": "settings",
            "action_label": "Ganti Model / Provider",
        }
    if "mcp is not ready" in low or "mcp not ready" in low:
        return {
            "severity": "warning",
            "title": "DarkMoon MCP Server belum siap",
            "detail": "Container opencode baru saja start atau MCP crash. Cek MCP Boot Log atau restart container opencode.",
            "action": "docker",
            "action_label": "Buka Docker Stack",
        }
    if "llm endpoint not reachable" in low:
        return {
            "severity": "error",
            "title": "Endpoint LLM tidak terjangkau dari container",
            "detail": "Container Docker tidak dapat menghubungi URL LLM. Gunakan IP LAN host (bukan localhost) atau beralih ke Cloud API.",
            "action": "settings",
            "action_label": "Perbaiki URL di LLM Settings",
        }
    if "429" in blob and ("rate limit" in low or "too many requests" in low):
        return {
            "severity": "warning",
            "title": "Rate Limit tercapai (429)",
            "detail": "Provider LLM membatasi jumlah request per menit. Tunggu sebentar atau pilih model lain.",
            "action": "settings",
            "action_label": "Ganti Model",
        }
    return None


@dataclass
class ScanJob:
    id: str
    target: str
    prompt: str
    agent: str = "pentest"
    model: str = ""
    status: str = "running"
    started_at: str = field(default_factory=_now_iso)
    ended_at: Optional[str] = None
    return_code: Optional[int] = None
    session_id: Optional[str] = None
    logs: Deque[str] = field(default_factory=lambda: deque(maxlen=4000))
    subscribers: Set[asyncio.Queue[Optional[str]]] = field(default_factory=set)
    process: Optional[asyncio.subprocess.Process] = None

    def meta_path(self) -> Path:
        return WEBUI_LOGS_DIR / f"{self.id}.json"

    def log_path(self) -> Path:
        return WEBUI_LOGS_DIR / f"{self.id}.log"

    def save_meta(self) -> None:
        try:
            WEBUI_LOGS_DIR.mkdir(parents=True, exist_ok=True)
            payload = {
                "id": self.id,
                "target": self.target,
                "prompt": self.prompt,
                "agent": self.agent,
                "model": self.model,
                "status": self.status,
                "started_at": self.started_at,
                "ended_at": self.ended_at,
                "return_code": self.return_code,
                "session_id": self.session_id,
            }
            self.meta_path().write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except OSError:
            pass

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "prompt": self.prompt,
            "agent": self.agent,
            "model": self.model,
            "status": self.status,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "return_code": self.return_code,
            "session_id": self.session_id,
            "log_lines": len(self.logs),
            "diagnosis": diagnose_logs(list(self.logs)),
        }

    def publish(self, line: str) -> None:
        clean = _strip_ansi(line.rstrip("\r\n"))
        self.logs.append(clean)
        try:
            WEBUI_LOGS_DIR.mkdir(parents=True, exist_ok=True)
            with open(self.log_path(), "a", encoding="utf-8") as lf:
                lf.write(clean + "\n")
        except OSError:
            pass
        if not self.session_id:
            m = SESSION_ID_RE.search(clean)
            if m:
                self.session_id = m.group(1)
                self.save_meta()
        for q in list(self.subscribers):
            try:
                q.put_nowait(clean)
            except asyncio.QueueFull:
                pass

    def close_subscribers(self) -> None:
        for q in list(self.subscribers):
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                pass


SCAN_JOBS: Dict[str, ScanJob] = {}


def _load_persisted_jobs() -> None:
    if not WEBUI_LOGS_DIR.exists():
        return
    for mf in sorted(WEBUI_LOGS_DIR.glob("scan_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)[:40]:
        meta = _read_json_safe(mf)
        if not isinstance(meta, dict) or not meta.get("id"):
            continue
        jid = str(meta["id"])
        status = str(meta.get("status") or "completed")
        if status == "running":
            status = "interrupted"
        job = ScanJob(
            id=jid,
            target=str(meta.get("target") or ""),
            prompt=str(meta.get("prompt") or ""),
            agent=str(meta.get("agent") or "pentest"),
            model=str(meta.get("model") or ""),
            status=status,
            started_at=str(meta.get("started_at") or _now_iso()),
            ended_at=meta.get("ended_at"),
            return_code=meta.get("return_code"),
            session_id=meta.get("session_id"),
        )
        lp = job.log_path()
        if lp.exists():
            try:
                for line in lp.read_text(encoding="utf-8", errors="replace").splitlines()[-4000:]:
                    job.logs.append(line)
            except OSError:
                pass
        SCAN_JOBS[jid] = job


_load_persisted_jobs()


async def _run_scan_job(job: ScanJob, args: List[str]) -> None:
    master_fd: Optional[int] = None
    slave_fd: Optional[int] = None
    try:
        job.publish(f"[webui] Starting: {' '.join(shlex.quote(a) for a in args)}")
        job.publish("[webui] Running container preflight & booting OpenCode (local models may take extra time on first prompt)...")
        # Use a PTY so docker compose / opencode flushes output line-by-line immediately
        master_fd, slave_fd = pty.openpty()
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(ROOT_DIR),
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            start_new_session=True,
            env={**os.environ, "TERM": "xterm-256color", "NO_COLOR": "1"},
        )
        os.close(slave_fd)
        slave_fd = None
        job.process = proc

        loop = asyncio.get_running_loop()
        buf = ""

        def _read_chunk() -> bytes:
            try:
                return os.read(master_fd, 4096)  # type: ignore[arg-type]
            except OSError:
                return b""

        while True:
            chunk = await loop.run_in_executor(None, _read_chunk)
            if not chunk:
                break
            text = chunk.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
            buf += text
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                if line.strip():
                    job.publish(line)
        if buf.strip():
            job.publish(buf)

        rc = await proc.wait()
        job.return_code = rc
        job.ended_at = _now_iso()
        if job.status != "stopped":
            job.status = "completed" if rc == 0 else "failed"
        job.save_meta()
        job.publish(f"[webui] Process exited with code {rc} (status: {job.status})")
        asyncio.create_task(_dispatch_scan_webhook(job))
    except Exception as exc:  # noqa: BLE001
        job.ended_at = _now_iso()
        job.status = "failed"
        job.save_meta()
        job.publish(f"[webui] Error: {exc}")
        asyncio.create_task(_dispatch_scan_webhook(job))
    finally:
        for fd in (slave_fd, master_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        job.close_subscribers()


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class LaunchScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    extra_prompt: str = Field(default="", max_length=2000)
    session_id: str = Field(default="", max_length=128)
    agent: str = Field(default="pentest", max_length=64)
    model: str = Field(default="", max_length=160)


class SuggestAgentRequest(BaseModel):
    target: str = Field(default="", max_length=500)
    extra_prompt: str = Field(default="", max_length=1000)


class TriageUpdateRequest(BaseModel):
    finding_id: str = Field(..., min_length=1, max_length=160)
    status: str = Field(..., pattern="^(open|in_progress|applied|risk_accepted|false_positive)$")
    by_role: str = Field(default="Security Analyst", max_length=80)
    note: str = Field(default="", max_length=1000)
    action_id: str = Field(default="", max_length=128)


class IntegrationsSettingsRequest(BaseModel):
    webhook_enabled: bool = False
    webhook_url: str = Field(default="", max_length=1000)
    webhook_secret: str = Field(default="", max_length=256)
    notify_on_complete: bool = True
    notify_on_fail: bool = True


class ScheduleCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    target: str = Field(..., min_length=1, max_length=500)
    agent: str = Field(default="pentest", max_length=64)
    extra_prompt: str = Field(default="", max_length=1000)
    interval_hours: int = Field(default=24, ge=1, le=720)
    enabled: bool = True


class ColabConfigRequest(BaseModel):
    tunnel_url: str = Field(default="", max_length=500)
    model: str = Field(default="qwen3:8b", max_length=160)
    mcp_enabled: bool = True


class ColabPullRequest(BaseModel):
    tunnel_url: str = Field(default="", max_length=500)
    model: str = Field(..., min_length=1, max_length=160)


class LlmSettingsRequest(BaseModel):
    mode: str = Field(..., pattern="^(cloud|local|anthropic|azure)$")
    openrouter_provider: str = ""
    openrouter_api_key: str = ""
    opencode_model: str = ""
    local_provider_id: str = "ollama"
    local_provider_name: str = "Local LLM"
    local_base_url: str = ""
    local_model: str = ""
    local_api_key: str = ""
    anthropic_base_url: str = ""
    anthropic_api_key: str = ""
    anthropic_model: str = ""
    azure_resource_name: str = ""
    azure_api_key: str = ""
    azure_model: str = ""
    azure_use_completion_urls: bool = False
    apply_now: bool = True


# ---------------------------------------------------------------------------
# Routes: UI, Map, Overview & Status
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request, "index.html")


@app.get("/api/status")
async def get_status():
    env = parse_env_file(ENV_FILE)
    llm = summarize_llm_config(env)
    docker = check_docker_status()
    campaigns = load_all_campaigns()
    total_findings = sum(c.get("finding_count", 0) for c in campaigns)
    severity_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for c in campaigns:
        for k, v in (c.get("severity_counts") or {}).items():
            severity_totals[k] = severity_totals.get(k, 0) + v

    return {
        "docker": docker,
        "llm": llm,
        "stats": {
            "campaigns": len(campaigns),
            "findings": total_findings,
            "severity": severity_totals,
            "reports": len(list_report_files()),
            "active_scans": sum(1 for j in SCAN_JOBS.values() if j.status == "running"),
        },
        "workspace": str(ROOT_DIR),
    }


@app.get("/api/map")
async def api_map(campaign_id: Optional[str] = Query(default=None)):
    return build_campaign_map(campaign_id=campaign_id)


@app.get("/api/overview/{campaign_id}")
async def api_overview(campaign_id: str):
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")

    executive = None
    paths = []
    treatment = []
    frameworks = []
    try:
        exec_mod = _import_mcp_api("executive_local")
        executive = exec_mod.campaign_doc(campaign_id)
    except Exception:  # noqa: BLE001
        pass
    try:
        ap_mod = _import_mcp_api("attack_paths_local")
        pdoc = ap_mod.attack_paths_doc(campaign_id, include_steps=True)
        if isinstance(pdoc, dict):
            paths = pdoc.get("paths") or []
    except Exception:  # noqa: BLE001
        pass
    try:
        treat_mod = _import_mcp_api("treatment_local")
        tdoc = treat_mod.plan_doc(campaign_id)
        if isinstance(tdoc, dict):
            treatment = tdoc.get("actions") or tdoc.get("items") or []
    except Exception:  # noqa: BLE001
        pass
    try:
        fw_mod = _import_mcp_api("framework_local")
        fdoc = fw_mod.assessment_doc(campaign_id)
        if isinstance(fdoc, dict):
            frameworks = fdoc.get("frameworks") or []
    except Exception:  # noqa: BLE001
        pass

    return {
        "executive": executive,
        "treatment_plan": treatment,
        "frameworks": frameworks,
        "attack_paths": paths,
    }


@app.get("/api/sessions")
async def api_sessions():
    """Read-only list of recent OpenCode sessions from darkmoon-settings/opencode.db."""
    db_path = DATA_DIR / "opencode.db"
    if not db_path.exists():
        return {"sessions": []}
    sessions: List[Dict[str, Any]] = []
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(session)").fetchall()}
            order_col = "time_updated" if "time_updated" in cols else ("time_created" if "time_created" in cols else "rowid")
            rows = conn.execute(
                f"SELECT id, slug, title FROM session ORDER BY {order_col} DESC LIMIT 20"
            ).fetchall()
            for sid, slug, title in rows:
                sessions.append({"id": sid, "slug": slug or "", "title": title or sid})
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return {"sessions": []}
    return {"sessions": sessions}


# ---------------------------------------------------------------------------
# Routes: Campaigns, Findings & Reports
# ---------------------------------------------------------------------------

@app.get("/api/campaigns")
async def api_campaigns():
    return {"campaigns": load_all_campaigns()}


@app.delete("/api/campaigns/{campaign_id}")
async def api_delete_campaign(campaign_id: str):
    """Delete a stored campaign and its associated JSON records (vulnerabilities, infrastructure, triage, treatments, coverage_signals)."""
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    targets = [
        DATA_DIR / "campaigns" / f"{campaign_id}.json",
        DATA_DIR / "vulnerabilities" / f"{campaign_id}.json",
        DATA_DIR / "infrastructure" / f"{campaign_id}.json",
        DATA_DIR / "coverage_signals" / f"{campaign_id}.json",
        DATA_DIR / "triage" / f"{campaign_id}.json",
        DATA_DIR / "treatments" / f"{campaign_id}.json",
    ]
    removed: List[str] = []
    errors: List[str] = []
    found = False
    for path in targets:
        if path.exists():
            found = True
            rel = f"{path.parent.name}/{path.name}"
            try:
                path.unlink()
                removed.append(rel)
            except PermissionError:
                # Files created inside Docker are owned by root/nobody; fall back to container rm
                try:
                    proc = await asyncio.create_subprocess_exec(
                        "docker", "exec", "-u", "0", "opencode", "rm", "-f", f"/root/.local/share/opencode/{rel}",
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.STDOUT,
                    )
                    await asyncio.wait_for(proc.communicate(), timeout=10)
                    if path.exists():
                        # If opencode container is stopped, use an ephemeral container on the data dir
                        proc2 = await asyncio.create_subprocess_exec(
                            "docker", "run", "--rm", "--user", "0:0", "--entrypoint", "rm",
                            "-v", f"{DATA_DIR.resolve()}:/data",
                            "ascit/opencode-darkmoon:latest", "-f", f"/data/{rel}",
                            stdout=asyncio.subprocess.PIPE,
                            stderr=asyncio.subprocess.STDOUT,
                        )
                        await asyncio.wait_for(proc2.communicate(), timeout=15)
                    if not path.exists():
                        removed.append(rel)
                    else:
                        errors.append(f"{rel}: permission denied (host & container)")
                except Exception as exc:  # noqa: BLE001
                    errors.append(f"{rel}: {exc}")
            except OSError as exc:
                errors.append(f"{rel}: {exc}")
    if not found:
        raise HTTPException(status_code=404, detail="Campaign not found")
    if errors:
        raise HTTPException(status_code=403, detail="Gagal menghapus sebagian file (cek permission folder): " + "; ".join(errors))
    return {"deleted": True, "campaign_id": campaign_id, "removed_files": removed}


@app.post("/api/campaigns/{campaign_id}/resume")
async def api_resume_campaign(campaign_id: str):
    """Resume an existing campaign using its saved root_session_id without creating a new campaign."""
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    if not DARKMOON_SH.exists():
        raise HTTPException(status_code=500, detail="darkmoon.sh not found in workspace")

    matched = next((c for c in load_all_campaigns() if c.get("id") == campaign_id), None)
    if not matched:
        raise HTTPException(status_code=404, detail="Campaign not found")

    target = str(matched.get("target") or matched.get("name") or campaign_id).strip()
    root_sid = str(matched.get("root_session_id") or matched.get("opencode_session_id") or "").strip()

    if root_sid and _is_safe_id(root_sid):
        prompt = (
            f"Continue the previous assessment for campaign {campaign_id} ({target}) "
            f"from where it stopped. Do NOT create a new campaign or restart from scratch; "
            f"resume the remaining checks, record findings to campaign {campaign_id}, and finalize."
        )
        args = [str(DARKMOON_SH), prompt, "-s", root_sid]
    else:
        prompt = target if target.lower().startswith("target:") else f"TARGET: {target}"
        args = [str(DARKMOON_SH), prompt]

    job_id = f"scan_{uuid.uuid4().hex[:10]}"
    job = ScanJob(
        id=job_id,
        target=target,
        prompt=prompt,
        agent="pentest",
        session_id=root_sid or None,
    )
    job.save_meta()
    SCAN_JOBS[job_id] = job
    asyncio.create_task(_run_scan_job(job, args))
    return {"scan": job.to_dict(), "campaign_id": campaign_id, "resumed_session": root_sid or None}


@app.get("/api/findings")
async def api_findings(
    campaign_id: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
):
    findings: List[Dict[str, Any]] = []
    if campaign_id:
        if not _is_safe_id(campaign_id):
            raise HTTPException(status_code=400, detail="Invalid campaign ID")
        findings = load_campaign_vulns(campaign_id)
    else:
        vuln_dir = DATA_DIR / "vulnerabilities"
        if vuln_dir.exists():
            for f in sorted(vuln_dir.glob("*.json")):
                cid = f.stem
                if _is_safe_id(cid):
                    findings.extend(load_campaign_vulns(cid))

    if severity and severity.lower() != "all":
        sev_norm = _normalize_severity(severity)
        findings = [f for f in findings if f.get("severity") == sev_norm]

    if q and q.strip():
        needle = q.strip().lower()
        findings = [f for f in findings if needle in json.dumps(f, ensure_ascii=False).lower()]

    findings.sort(key=lambda x: SEVERITY_ORDER.get(x.get("severity", "info"), 99))
    return {"findings": findings, "total": len(findings)}


@app.get("/api/reports")
async def api_reports():
    return {"reports": list_report_files()}


@app.get("/api/reports/{filename}", response_class=PlainTextResponse)
async def api_report_content(filename: str):
    if "/" in filename or "\\" in filename or ".." in filename or not filename.endswith(".md"):
        raise HTTPException(status_code=400, detail="Invalid report filename")
    for folder in (REPORTS_DIR, DATA_DIR / "reports"):
        candidate = (folder / filename).resolve()
        try:
            if candidate.is_relative_to(folder.resolve()) and candidate.is_file():
                return candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
    raise HTTPException(status_code=404, detail="Report not found")


# ---------------------------------------------------------------------------
# Routes: Scan Launcher & Live WebSocket Streaming
# ---------------------------------------------------------------------------

@app.get("/api/scans")
async def api_list_scans():
    jobs = sorted(SCAN_JOBS.values(), key=lambda j: j.started_at, reverse=True)
    return {"scans": [j.to_dict() for j in jobs]}


@app.post("/api/scans/launch")
async def api_launch_scan(req: LaunchScanRequest):
    if not DARKMOON_SH.exists():
        raise HTTPException(status_code=500, detail="darkmoon.sh not found in workspace")

    target = req.target.strip()
    prompt = target if target.lower().startswith("target:") else f"TARGET: {target}"
    if req.extra_prompt.strip():
        prompt = f"{prompt}\n{req.extra_prompt.strip()}"

    args = [str(DARKMOON_SH), prompt]
    agent = req.agent.strip() or "pentest"
    if not _is_safe_id(agent):
        raise HTTPException(status_code=400, detail="Invalid agent name")
    if agent != "pentest":
        args.extend(["--agent", agent])
    model_override = req.model.strip()
    if model_override:
        if any(c in model_override for c in (" ", ";", "&", "|", "`", "$", "\n")):
            raise HTTPException(status_code=400, detail="Invalid model format")
        args.extend(["-m", model_override])
    if req.session_id.strip():
        sid = req.session_id.strip()
        if not _is_safe_id(sid):
            raise HTTPException(status_code=400, detail="Invalid session_id format")
        args.extend(["-s", sid])

    job_id = f"scan_{uuid.uuid4().hex[:10]}"
    job = ScanJob(id=job_id, target=target, prompt=prompt, agent=agent, model=model_override)
    job.save_meta()
    SCAN_JOBS[job_id] = job
    asyncio.create_task(_run_scan_job(job, args))
    return {"scan": job.to_dict()}


def _terminate_scan_process(job: ScanJob) -> None:
    if job.process and job.process.returncode is None:
        try:
            os.killpg(job.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except Exception:  # noqa: BLE001
            try:
                job.process.terminate()
            except ProcessLookupError:
                pass


@app.post("/api/scans/{job_id}/stop")
async def api_stop_scan(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.process and job.status == "running":
        job.status = "stopped"
        job.save_meta()
        job.publish("[webui] Stop requested by user...")
        _terminate_scan_process(job)
    return {"scan": job.to_dict()}


@app.on_event("shutdown")
async def _shutdown_active_scans():
    for job in list(SCAN_JOBS.values()):
        if job.status == "running":
            job.status = "stopped"
            job.save_meta()
            _terminate_scan_process(job)


def _remove_scan_files(job: ScanJob) -> None:
    for path in (job.meta_path(), job.log_path()):
        try:
            if path.exists():
                path.unlink()
        except OSError:
            pass


@app.post("/api/scans/{job_id}/resume")
async def api_resume_scan(job_id: str):
    """Resume a failed, stopped, or interrupted scan run in-place using its existing session_id."""
    if not _is_safe_id(job_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    job = SCAN_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.status == "running":
        raise HTTPException(status_code=400, detail="Scan ini masih sedang berjalan.")
    if not DARKMOON_SH.exists():
        raise HTTPException(status_code=500, detail="darkmoon.sh not found in workspace")

    target = job.target.strip()
    agent = job.agent.strip() or "pentest"
    model_override = job.model.strip()

    # If session_id wasn't captured in stdout, check if a matching campaign has root_session_id
    sid = (job.session_id or "").strip()
    if not sid:
        for c in load_all_campaigns():
            if c.get("target") == target and c.get("root_session_id"):
                sid = str(c["root_session_id"]).strip()
                job.session_id = sid
                break

    if sid and _is_safe_id(sid):
        prompt = (
            f"Continue the previous assessment for {target} from where it stopped. "
            f"Do NOT create a new campaign or restart from scratch; resume remaining tasks and finalize."
        )
        args = [str(DARKMOON_SH), prompt]
        if agent != "pentest" and _is_safe_id(agent):
            args.extend(["--agent", agent])
        if model_override and not any(c in model_override for c in (" ", ";", "&", "|", "`", "$", "\n")):
            args.extend(["-m", model_override])
        args.extend(["-s", sid])
    else:
        prompt = job.prompt.strip() or (target if target.lower().startswith("target:") else f"TARGET: {target}")
        args = [str(DARKMOON_SH), prompt]
        if agent != "pentest" and _is_safe_id(agent):
            args.extend(["--agent", agent])
        if model_override and not any(c in model_override for c in (" ", ";", "&", "|", "`", "$", "\n")):
            args.extend(["-m", model_override])

    job.status = "running"
    job.ended_at = None
    job.return_code = None
    job.save_meta()
    job.publish(f"[webui] Resuming scan in-place (session: {sid or 'new'})...")
    asyncio.create_task(_run_scan_job(job, args))
    return {"scan": job.to_dict(), "resumed_from": job_id}


@app.delete("/api/scans/{job_id}")
async def api_delete_scan(job_id: str):
    """Delete a finished/failed/stopped scan run and its persisted log files."""
    if not _is_safe_id(job_id):
        raise HTTPException(status_code=400, detail="Invalid scan ID")
    job = SCAN_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.status == "running":
        raise HTTPException(status_code=400, detail="Hentikan scan yang sedang berjalan terlebih dahulu sebelum menghapus.")
    _remove_scan_files(job)
    SCAN_JOBS.pop(job_id, None)
    return {"deleted": True, "id": job_id}


@app.post("/api/scans/cleanup")
async def api_cleanup_scans():
    """Delete all failed, stopped, or interrupted scan runs and their persisted log files."""
    removable = ("failed", "stopped", "interrupted")
    removed_ids: List[str] = []
    for jid, job in list(SCAN_JOBS.items()):
        if job.status in removable:
            _remove_scan_files(job)
            SCAN_JOBS.pop(jid, None)
            removed_ids.append(jid)
    return {"deleted": len(removed_ids), "removed_ids": removed_ids}


@app.websocket("/ws/scans/{job_id}")
async def ws_scan_logs(websocket: WebSocket, job_id: str):
    await websocket.accept()
    job = SCAN_JOBS.get(job_id)
    if not job:
        await websocket.send_json({"type": "error", "data": "Scan job not found"})
        await websocket.close()
        return

    queue: asyncio.Queue[Optional[str]] = asyncio.Queue(maxsize=1000)
    job.subscribers.add(queue)
    try:
        for line in list(job.logs):
            await websocket.send_json({"type": "log", "data": line})
        if job.status != "running":
            await websocket.send_json({"type": "status", "data": job.to_dict()})
            await websocket.close()
            return
        while True:
            line = await queue.get()
            if line is None:
                await websocket.send_json({"type": "status", "data": job.to_dict()})
                break
            await websocket.send_json({"type": "log", "data": line})
    except WebSocketDisconnect:
        pass
    finally:
        job.subscribers.discard(queue)


@app.websocket("/ws/mcp-log/{session_id}")
async def ws_mcp_log(websocket: WebSocket, session_id: str):
    await websocket.accept()
    if not _is_safe_id(session_id):
        await websocket.send_json({"type": "error", "data": "Invalid session_id"})
        await websocket.close()
        return
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            str(DARKMOON_SH), "--log", session_id,
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, "TERM": "dumb", "NO_COLOR": "1"},
        )
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            await websocket.send_json({
                "type": "log",
                "data": _strip_ansi(raw.decode("utf-8", errors="replace").rstrip("\r\n")),
            })
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # noqa: BLE001
        await websocket.send_json({"type": "error", "data": str(exc)})
    finally:
        if proc and proc.returncode is None:
            try:
                proc.terminate()
            except ProcessLookupError:
                pass


# ---------------------------------------------------------------------------
# Routes: LLM Settings & Docker control
# ---------------------------------------------------------------------------

@app.get("/api/settings/llm")
async def api_get_llm_settings():
    return summarize_llm_config(parse_env_file(ENV_FILE))


@app.post("/api/settings/llm")
async def api_save_llm_settings(req: LlmSettingsRequest):
    existing = parse_env_file(ENV_FILE)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    lines = [f"# Darkmoon LLM config — updated via Web UI on {now_str}"]

    if req.mode == "cloud":
        api_key = req.openrouter_api_key.strip() or existing.get("OPENROUTER_API_KEY", "")
        if not req.openrouter_provider.strip() or not req.opencode_model.strip():
            raise HTTPException(status_code=400, detail="Provider and Model are required for cloud mode.")
        if req.openrouter_provider.strip().lower() == "openrouter" and "/" not in req.opencode_model.strip():
            raise HTTPException(
                status_code=400,
                detail=f"Untuk OpenRouter, Model ID harus memakai prefix vendor (contoh: anthropic/{req.opencode_model.strip()}).",
            )
        if not api_key:
            raise HTTPException(status_code=400, detail="API Key is required for cloud mode.")
        lines.extend([
            "OPENCODE_LOCAL_MODE=false",
            f"OPENROUTER_PROVIDER={req.openrouter_provider.strip()}",
            f"OPENROUTER_API_KEY={api_key}",
            f"OPENCODE_MODEL={req.opencode_model.strip()}",
        ])
    elif req.mode == "local":
        if not req.local_base_url.strip() or not req.local_model.strip():
            raise HTTPException(status_code=400, detail="Base URL and Model are required for local mode.")
        norm_url = _normalize_http_url(req.local_base_url)
        api_key = req.local_api_key.strip() or existing.get("OPENCODE_LOCAL_API_KEY", "")
        lines.extend([
            "OPENCODE_LOCAL_MODE=true",
            f"OPENCODE_LOCAL_PROVIDER_ID={req.local_provider_id.strip() or 'ollama'}",
            f"OPENCODE_LOCAL_PROVIDER_NAME={req.local_provider_name.strip() or 'Local LLM'}",
            f"OPENCODE_LOCAL_BASE_URL={norm_url}",
            f"OPENCODE_LOCAL_MODEL={req.local_model.strip()}",
        ])
        if api_key:
            lines.append(f"OPENCODE_LOCAL_API_KEY={api_key}")
    elif req.mode == "anthropic":
        if not req.anthropic_base_url.strip() or not req.anthropic_model.strip():
            raise HTTPException(status_code=400, detail="Base URL and Model are required for on-prem Anthropic mode.")
        api_key = req.anthropic_api_key.strip() or existing.get("ANTHROPIC_API_KEY", "")
        lines.extend([
            "OPENCODE_LOCAL_MODE=false",
            f"ANTHROPIC_BASE_URL={req.anthropic_base_url.strip()}",
            f"ANTHROPIC_MODEL={req.anthropic_model.strip()}",
        ])
        if api_key:
            lines.append(f"ANTHROPIC_API_KEY={api_key}")
    elif req.mode == "azure":
        if not req.azure_resource_name.strip() or not req.azure_model.strip():
            raise HTTPException(status_code=400, detail="Resource Name and Model are required for Azure mode.")
        api_key = req.azure_api_key.strip() or existing.get("AZURE_API_KEY", "")
        if not api_key:
            raise HTTPException(status_code=400, detail="Azure API Key is required.")
        lines.extend([
            "OPENCODE_LOCAL_MODE=false",
            f"AZURE_RESOURCE_NAME={req.azure_resource_name.strip()}",
            f"AZURE_API_KEY={api_key}",
            f"AZURE_MODEL={req.azure_model.strip()}",
            f"AZURE_USE_COMPLETION_URLS={'true' if req.azure_use_completion_urls else 'false'}",
        ])

    write_env_file(ENV_FILE, lines)

    docker_apply = None
    if req.apply_now:
        try:
            proc = await asyncio.create_subprocess_exec(
                "docker", "compose", "up", "-d", "--force-recreate", "opencode",
                cwd=str(ROOT_DIR),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
            out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
            docker_apply = {"ok": proc.returncode == 0, "output": out.decode("utf-8", errors="replace").strip()}
        except Exception as exc:  # noqa: BLE001
            docker_apply = {"ok": False, "output": str(exc)}

    return {
        "saved": True,
        "llm": summarize_llm_config(parse_env_file(ENV_FILE)),
        "docker_apply": docker_apply,
    }


@app.post("/api/docker/up")
async def api_docker_up():
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "compose", "up", "-d",
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=90)
        return {
            "ok": proc.returncode == 0,
            "output": out.decode("utf-8", errors="replace").strip(),
            "docker": check_docker_status(),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "output": str(exc), "docker": check_docker_status()}


@app.post("/api/docker/down")
async def api_docker_down():
    """Stop and remove DarkMoon containers & network without deleting mounted data or stopping Docker daemon."""
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "compose", "down",
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        return {
            "ok": proc.returncode == 0,
            "output": out.decode("utf-8", errors="replace").strip(),
            "docker": check_docker_status(),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "output": str(exc), "docker": check_docker_status()}


@app.post("/api/docker/restart/{container}")
async def api_docker_restart(container: str):
    if container not in ("opencode", "darkmoon"):
        raise HTTPException(status_code=400, detail="Invalid container name")
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "restart", container,
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=60)
        return {
            "ok": proc.returncode == 0,
            "output": out.decode("utf-8", errors="replace").strip(),
            "docker": check_docker_status(),
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "output": str(exc), "docker": check_docker_status()}


@app.get("/api/docker/mcp-log", response_class=PlainTextResponse)
async def api_docker_mcp_boot_log():
    try:
        proc = await asyncio.create_subprocess_exec(
            "docker", "exec", "opencode", "cat", "/tmp/darkmoon-mcp-boot.log",
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=10)
        return out.decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001
        return f"Unable to read MCP boot log: {exc}"


# ---------------------------------------------------------------------------
# Routes: Specialist Agents, LLM Connection Test, Triage, Export & Intelligence
# ---------------------------------------------------------------------------

@app.get("/api/agents")
async def api_agents():
    agents: Dict[str, Dict[str, Any]] = {}
    for folder, source in ((CONF_AGENTS_DIR, "shipped"), (DATA_DIR / "agents", "custom")):
        if not folder.exists():
            continue
        for md in sorted(folder.glob("*.md")):
            aid = md.stem
            desc = ""
            try:
                for line in md.read_text(encoding="utf-8", errors="replace").splitlines()[:15]:
                    s = line.strip()
                    if s.lower().startswith("description:"):
                        desc = s.split(":", 1)[1].strip().strip('"').strip("'")
                        break
            except OSError:
                pass
            agents[aid] = {
                "id": aid,
                "name": aid.replace("-", " ").title(),
                "description": desc or f"DarkMoon specialist agent ({aid})",
                "source": source,
            }
    ordered = sorted(agents.values(), key=lambda a: (0 if a["id"] == "pentest" else 1, a["id"]))
    return {"agents": ordered}


def _normalize_http_url(url: str) -> str:
    u = url.strip().rstrip("/")
    if u and "://" not in u:
        u = f"http://{u}"
    return u


def _probe_llm_sync(req: LlmSettingsRequest, existing_env: Dict[str, str]) -> Dict[str, Any]:
    t0 = time.monotonic()
    url = ""
    headers: Dict[str, str] = {"User-Agent": "DarkMoon-WebUI/2.0", "Accept": "application/json"}
    model_to_check = ""

    if req.mode == "cloud":
        provider = req.openrouter_provider.strip().lower()
        api_key = req.openrouter_api_key.strip() or existing_env.get("OPENROUTER_API_KEY", "")
        model_to_check = req.opencode_model.strip()
        if not api_key:
            return {"ok": False, "latency_ms": 0, "message": "API Key masih kosong."}
        if provider == "openrouter":
            if "/" not in model_to_check:
                return {
                    "ok": False,
                    "latency_ms": 0,
                    "message": f"Model OpenRouter '{model_to_check}' wajib memakai prefix vendor (contoh: anthropic/{model_to_check}).",
                }
            url = "https://openrouter.ai/api/v1/models"
            headers["Authorization"] = f"Bearer {api_key}"
        elif provider == "anthropic":
            url = "https://api.anthropic.com/v1/models"
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
        elif provider == "openai":
            url = "https://api.openai.com/v1/models"
            headers["Authorization"] = f"Bearer {api_key}"
        elif provider == "google":
            url = f"https://generativelanguage.googleapis.com/v1beta/models?key={urllib.parse.quote(api_key)}"
        else:
            return {"ok": True, "latency_ms": 0, "message": f"Provider '{provider}' siap disimpan (endpoint test khusus belum tersedia untuk provider ini)."}
    elif req.mode == "local":
        base = _normalize_http_url(req.local_base_url)
        model_to_check = req.local_model.strip()
        if not base:
            return {"ok": False, "latency_ms": 0, "message": "Base URL kosong."}
        url = f"{base}/models"
        api_key = req.local_api_key.strip() or existing_env.get("OPENCODE_LOCAL_API_KEY", "")
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    elif req.mode == "anthropic":
        base = _normalize_http_url(req.anthropic_base_url)
        model_to_check = req.anthropic_model.strip()
        if not base:
            return {"ok": False, "latency_ms": 0, "message": "Anthropic Base URL kosong."}
        url = f"{base}/v1/models"
        api_key = req.anthropic_api_key.strip() or existing_env.get("ANTHROPIC_API_KEY", "")
        if api_key:
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
    elif req.mode == "azure":
        res_name = req.azure_resource_name.strip()
        api_key = req.azure_api_key.strip() or existing_env.get("AZURE_API_KEY", "")
        if not res_name or not api_key:
            return {"ok": False, "latency_ms": 0, "message": "Azure Resource Name dan API Key wajib diisi."}
        url = f"https://{res_name}.openai.azure.com/openai/models?api-version=2024-06-01"
        headers["api-key"] = api_key

    try:
        http_req = urllib.request.Request(url, headers=headers, method="GET")
        with urllib.request.urlopen(http_req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            ms = int((time.monotonic() - t0) * 1000)
            model_found = None
            suggestions: List[str] = []
            try:
                parsed = json.loads(raw)
                items = None
                is_gemini = False
                if isinstance(parsed, dict):
                    if isinstance(parsed.get("data"), list):
                        items = parsed.get("data")
                    elif isinstance(parsed.get("models"), list):
                        items = parsed.get("models")
                        is_gemini = True
                if isinstance(items, list) and model_to_check:
                    if is_gemini:
                        ids = [str(x.get("name") or "").removeprefix("models/") for x in items if isinstance(x, dict)]
                    else:
                        ids = [str(x.get("id") or "") for x in items if isinstance(x, dict)]
                    model_found = model_to_check in ids
                    if not model_found:
                        needle = model_to_check.split("/")[-1].lower()
                        suggestions = [mid for mid in ids if needle in mid.lower()][:5]
            except ValueError:
                pass

            if model_found is False:
                hint = f" Saran mirip: {', '.join(suggestions)}" if suggestions else ""
                return {
                    "ok": False,
                    "status_code": resp.status,
                    "latency_ms": ms,
                    "message": f"Koneksi berhasil ({ms} ms), tetapi model '{model_to_check}' tidak ditemukan di katalog provider.{hint}",
                    "suggestions": suggestions,
                }
            extra = " & model terverifikasi tersedia" if model_found else ""
            return {
                "ok": True,
                "status_code": resp.status,
                "latency_ms": ms,
                "message": f"Koneksi berhasil ({ms} ms){extra}!",
                "suggestions": [],
            }
    except urllib.error.HTTPError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "status_code": exc.code,
            "latency_ms": ms,
            "message": f"HTTP {exc.code}: {exc.reason}. Periksa API key / izin akun Anda.",
        }
    except Exception as exc:  # noqa: BLE001
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": False, "latency_ms": ms, "message": f"Gagal terhubung ke {url}: {exc}"}


@app.post("/api/settings/llm/test")
async def api_test_llm_settings(req: LlmSettingsRequest):
    existing = parse_env_file(ENV_FILE)
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _probe_llm_sync, req, existing)


def _triage_file(campaign_id: str) -> Path:
    return DATA_DIR / "triage" / f"{campaign_id}.json"


@app.get("/api/triage/{campaign_id}")
async def api_get_triage(campaign_id: str):
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    data = _read_json_safe(_triage_file(campaign_id), default={})
    return {"campaign_id": campaign_id, "triage": data if isinstance(data, dict) else {}}


@app.post("/api/triage/{campaign_id}")
async def api_update_triage(campaign_id: str, req: TriageUpdateRequest):
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    tpath = _triage_file(campaign_id)
    tpath.parent.mkdir(parents=True, exist_ok=True)
    current = _read_json_safe(tpath, default={})
    if not isinstance(current, dict):
        current = {}
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    current[req.finding_id] = {
        "status": req.status,
        "by_role": req.by_role.strip() or "Security Analyst",
        "note": req.note.strip(),
        "at": today,
    }
    tpath.write_text(json.dumps(current, indent=2, ensure_ascii=False), encoding="utf-8")

    # Also append to DarkMoon Community's official treatment declarations file if an action_id is supplied
    if req.action_id.startswith("act_") and req.status in ("applied", "risk_accepted"):
        tr_path = DATA_DIR / "treatments" / f"{campaign_id}.json"
        tr_path.parent.mkdir(parents=True, exist_ok=True)
        tr_doc = _read_json_safe(tr_path, default={
            "schema_version": "darkmoon-treatment-declarations/1",
            "campaign_id": campaign_id,
            "declarations": [],
        })
        if isinstance(tr_doc, dict) and isinstance(tr_doc.get("declarations"), list):
            entry: Dict[str, Any] = {
                "action_id": req.action_id,
                "at": today,
                "by_role": req.by_role.strip() or "Security Analyst",
                "status": req.status,
                "note": req.note.strip(),
            }
            tr_doc["declarations"].append(entry)
            tr_path.write_text(json.dumps(tr_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    return {"saved": True, "triage": current}


@app.get("/api/export/{campaign_id}")
async def api_export_campaign(
    campaign_id: str,
    format: str = Query(default="csv", pattern="^(csv|json|html)$"),
):
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    camp = _read_json_safe(DATA_DIR / "campaigns" / f"{campaign_id}.json")
    if not camp:
        raise HTTPException(status_code=404, detail="Campaign not found")
    vulns = load_campaign_vulns(campaign_id)
    triage = _read_json_safe(_triage_file(campaign_id), default={})
    if not isinstance(triage, dict):
        triage = {}

    if format == "json":
        return {"campaign": camp, "findings": vulns, "triage": triage}

    if format == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["ID", "Severity", "Title", "Asset/Target", "Status", "Triage", "CVSS", "CWE", "Description", "Remediation"])
        for v in vulns:
            tr = (triage.get(str(v.get("id"))) or {}).get("status", "open")
            writer.writerow([
                v.get("id", ""),
                v.get("severity", ""),
                v.get("title") or v.get("name") or "",
                v.get("asset") or v.get("target") or v.get("endpoint") or "",
                v.get("status") or "",
                tr,
                v.get("cvss_score") or "",
                v.get("cwe") or "",
                (v.get("description") or "").replace("\n", " "),
                (v.get("remediation") or v.get("recommendation") or "").replace("\n", " "),
            ])
        return PlainTextResponse(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="{campaign_id}-findings.csv"'},
        )

    # Printable HTML report (ready for browser Print -> Save as PDF)
    rows_html = []
    for v in vulns:
        tr = (triage.get(str(v.get("id"))) or {}).get("status", "open")
        rows_html.append(
            f"<tr><td><b>{html_lib.escape(str(v.get('severity','')).upper())}</b></td>"
            f"<td>{html_lib.escape(str(v.get('title') or v.get('name') or ''))}</td>"
            f"<td><code>{html_lib.escape(str(v.get('asset') or v.get('target') or '-'))}</code></td>"
            f"<td>{html_lib.escape(str(tr))}</td>"
            f"<td>{html_lib.escape(str(v.get('cwe') or '-'))}</td></tr>"
        )
    doc_html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>DarkMoon Report — {html_lib.escape(campaign_id)}</title>
<style>
body{{font-family:system-ui,sans-serif;color:#111;max-width:960px;margin:2rem auto;padding:0 1rem;}}
h1{{margin-bottom:0.25rem;}} .meta{{color:#555;font-size:0.9rem;margin-bottom:1.5rem;}}
table{{width:100%;border-collapse:collapse;font-size:0.85rem;}}
th,td{{border:1px solid #ddd;padding:8px;text-align:left;vertical-align:top;}}
th{{background:#f4f4f6;}}
@media print{{.no-print{{display:none;}}}}
</style></head><body>
<div class="no-print" style="margin-bottom:1rem;"><button onclick="window.print()" style="padding:8px 16px;cursor:pointer;">Print / Save as PDF</button></div>
<h1>DarkMoon Security Assessment Report</h1>
<div class="meta">Campaign: <b>{html_lib.escape(str(camp.get('name') or camp.get('target') or campaign_id))}</b> · ID: <code>{html_lib.escape(campaign_id)}</code> · Total Findings: <b>{len(vulns)}</b></div>
<table><thead><tr><th>Severity</th><th>Title</th><th>Asset / Target</th><th>Triage</th><th>CWE</th></tr></thead>
<tbody>{''.join(rows_html) or '<tr><td colspan="5">No findings recorded.</td></tr>'}</tbody></table>
</body></html>"""
    return HTMLResponse(doc_html)


@app.post("/api/intel/suggest-agent")
async def api_intel_suggest_agent(req: SuggestAgentRequest):
    """Smart Target Profiler: recommends specialist agents & scope hints from target syntax."""
    text = f"{req.target} {req.extra_prompt}".lower()
    suggestions: List[Dict[str, str]] = []
    surface = "Web / Full-Stack Target"
    suggested_scope = "Run full discovery, prioritize authentication, access control, and high-impact exposure."

    rules = [
        (("wp-admin", "wordpress", "wp-content"), "wordpress", "WordPress CMS", "Focus on WordPress core, plugins, themes, XML-RPC, and user enumeration."),
        (("graphql", "/gql"), "graphql", "GraphQL API", "Check introspection, authorization bypass, batching, and nested query depth."),
        (("github.com", "github"), "github", "GitHub Repository / Org", "Inspect exposed secrets, workflow permissions, and branch protection gaps."),
        (("gitlab",), "gitlab", "GitLab Instance / CI", "Inspect CI runners, token scopes, and public repository leaks."),
        (("jenkins",), "jenkins", "Jenkins CI/CD", "Check unauthenticated endpoints, script console, and credential exposure."),
        (("k8s", "kubernetes", ":6443", "kube"), "kubernetes", "Kubernetes Cluster", "Assess API server auth, RBAC misconfigurations, and workload isolation."),
        (("aws", "amazonaws.com", "s3."), "aws", "AWS Cloud Surface", "Check IAM permissions, S3 bucket policies, and metadata/service exposure."),
        (("azure", "azurewebsites.net", "entra"), "azure", "Azure / Entra ID", "Assess identity configuration, storage access, and app service hardening."),
        (("gcp", "googleapis.com", "appspot.com"), "gcp", "Google Cloud Platform", "Inspect IAM roles, storage buckets, and exposed cloud endpoints."),
        (("api.", "/api", "swagger", "openapi"), "nodejs-express-angular", "REST / Web API", "Focus on API authn/authz, IDOR/BOLA, mass assignment, and input validation."),
        (("ollama", "openai", "v1/chat", "llm", "inference"), "llm", "AI / LLM Inference Endpoint", "Assess OWASP LLM Top 10 prompt handling, model boundary, and data leakage."),
        (("drupal",), "drupal", "Drupal CMS", "Check Drupal core/module CVEs and permission configurations."),
        (("joomla",), "joomla", "Joomla CMS", "Check Joomla components, admin exposure, and known CVEs."),
        (("magento",), "magento", "Magento Storefront", "Inspect storefront APIs, admin routes, and payment/session security."),
        (("docker", ":2375", ":2376"), "docker", "Docker Host / Engine", "Inspect exposed Docker daemon APIs and container privileges."),
    ]

    matched_ids = set()
    for keywords, agent_id, surf, scope in rules:
        if any(k in text for k in keywords) and agent_id not in matched_ids:
            matched_ids.add(agent_id)
            suggestions.append({"agent": agent_id, "reason": f"Terdeteksi pola {surf}"})
            surface = surf
            suggested_scope = scope

    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", req.target) and not matched_ids:
        surface = "IP / Network Host"
        suggested_scope = "Enumerate exposed network services, ports, TLS configuration, and web/admin panels."
        suggestions.append({"agent": "firewall-network", "reason": "Target berupa alamat IP langsung"})

    # Always include the main autonomous orchestrator as primary recommendation
    suggestions.insert(0, {"agent": "pentest", "reason": "Orchestrator utama (otomatis mendispatch specialist agent lain)"})
    return {
        "surface": surface,
        "recommended_agent": suggestions[1]["agent"] if len(suggestions) > 1 and "full" not in text else "pentest",
        "suggestions": suggestions[:4],
        "suggested_scope": suggested_scope,
    }


@app.get("/api/intel/insights/{campaign_id}")
async def api_intel_insights(campaign_id: str):
    """Smart Risk & Executive Insights computed from real campaign findings & assets."""
    if not _is_safe_id(campaign_id):
        raise HTTPException(status_code=400, detail="Invalid campaign ID")
    cmap = build_campaign_map(campaign_id=campaign_id)
    if cmap.get("empty"):
        return {"empty": True, "blast_radius": [], "quick_wins": [], "alerts": []}

    weights = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}
    blast_radius = []
    cwe_groups: Dict[str, Dict[str, Any]] = {}
    unconfirmed_crit = 0

    for a in cmap.get("assets") or []:
        score = sum(weights.get(f.get("severity", "info"), 0) for f in a.get("findings") or [])
        if score > 0:
            blast_radius.append({
                "asset_id": a["id"],
                "label": a["label"],
                "zone": a["zone"],
                "risk_score": score,
                "finding_count": a["finding_count"],
                "critical": a["severity_counts"].get("critical", 0),
                "high": a["severity_counts"].get("high", 0),
            })
        for f in a.get("findings") or []:
            if f.get("severity") == "critical" and str(f.get("status") or "").upper() not in ("CONFIRMED", "EXPLOITED"):
                unconfirmed_crit += 1
            cwe = str(f.get("cwe") or f.get("category") or "General Hardening").strip()
            g = cwe_groups.setdefault(cwe, {"key": cwe, "count": 0, "risk_reduction": 0, "sample_remediation": ""})
            g["count"] += 1
            g["risk_reduction"] += weights.get(f.get("severity", "info"), 0)
            if not g["sample_remediation"] and (f.get("remediation") or f.get("recommendation")):
                g["sample_remediation"] = str(f.get("remediation") or f.get("recommendation"))[:180]

    blast_radius.sort(key=lambda x: x["risk_score"], reverse=True)
    quick_wins = sorted(cwe_groups.values(), key=lambda x: (x["risk_reduction"], x["count"]), reverse=True)[:4]

    alerts: List[Dict[str, str]] = []
    if unconfirmed_crit > 0:
        alerts.append({
            "type": "warning",
            "text": f"{unconfirmed_crit} temuan Critical masih berstatus unconfirmed — verifikasi raw evidence sebelum eskalasi.",
        })
    if blast_radius:
        top = blast_radius[0]
        alerts.append({
            "type": "info",
            "text": f"Asset paling berisiko: {top['label']} (risk score {top['risk_score']}, {top['critical']} critical, {top['high']} high).",
        })

    return {
        "empty": False,
        "blast_radius": blast_radius[:5],
        "quick_wins": quick_wins,
        "alerts": alerts,
    }


# ---------------------------------------------------------------------------
# Routes: n8n / Webhook Integrations & Prometheus /metrics (Grafana)
# ---------------------------------------------------------------------------

def _load_integrations() -> Dict[str, Any]:
    default = {
        "webhook_enabled": False,
        "webhook_url": "",
        "webhook_secret": "",
        "notify_on_complete": True,
        "notify_on_fail": True,
    }
    raw = _read_json_safe(INTEGRATIONS_FILE, default={})
    if not isinstance(raw, dict):
        return default
    return {**default, **raw}


def _send_webhook_sync(url: str, payload: Dict[str, Any], secret: str = "") -> Dict[str, Any]:
    t0 = time.monotonic()
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "DarkMoon-WebUI/2.0",
    }
    if secret:
        headers["X-DarkMoon-Token"] = secret
    try:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            ms = int((time.monotonic() - t0) * 1000)
            return {"ok": 200 <= resp.status < 300, "status_code": resp.status, "latency_ms": ms, "message": f"HTTP {resp.status} ({ms} ms)"}
    except urllib.error.HTTPError as exc:
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": False, "status_code": exc.code, "latency_ms": ms, "message": f"HTTP {exc.code}: {exc.reason}"}
    except Exception as exc:  # noqa: BLE001
        ms = int((time.monotonic() - t0) * 1000)
        return {"ok": False, "latency_ms": ms, "message": str(exc)}


async def _dispatch_scan_webhook(job: ScanJob) -> None:
    cfg = _load_integrations()
    if not cfg.get("webhook_enabled") or not str(cfg.get("webhook_url") or "").strip():
        return
    if job.status == "completed" and not cfg.get("notify_on_complete", True):
        return
    if job.status == "failed" and not cfg.get("notify_on_fail", True):
        return
    if job.status not in ("completed", "failed"):
        return

    campaigns = load_all_campaigns()
    sev_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for c in campaigns:
        for k, v in (c.get("severity_counts") or {}).items():
            sev_totals[k] = sev_totals.get(k, 0) + v

    payload = {
        "event": "darkmoon.scan.finished",
        "timestamp": _now_iso(),
        "scan": {
            "id": job.id,
            "target": job.target,
            "agent": job.agent,
            "status": job.status,
            "session_id": job.session_id,
            "return_code": job.return_code,
            "started_at": job.started_at,
            "ended_at": job.ended_at,
        },
        "summary": {
            "campaigns": len(campaigns),
            "severity": sev_totals,
            "total_findings": sum(sev_totals.values()),
        },
    }
    loop = asyncio.get_running_loop()
    res = await loop.run_in_executor(None, _send_webhook_sync, str(cfg["webhook_url"]).strip(), payload, str(cfg.get("webhook_secret") or ""))
    job.publish(f"[webui] Webhook delivery: {'OK' if res.get('ok') else 'FAILED'} ({res.get('message')})")


@app.get("/api/settings/integrations")
async def api_get_integrations():
    cfg = _load_integrations()
    return {
        "webhook_enabled": bool(cfg.get("webhook_enabled")),
        "webhook_url": cfg.get("webhook_url", ""),
        "has_secret": bool(cfg.get("webhook_secret")),
        "notify_on_complete": bool(cfg.get("notify_on_complete", True)),
        "notify_on_fail": bool(cfg.get("notify_on_fail", True)),
    }


@app.post("/api/settings/integrations")
async def api_save_integrations(req: IntegrationsSettingsRequest):
    existing = _load_integrations()
    url = req.webhook_url.strip()
    if req.webhook_enabled and not (url.startswith("http://") or url.startswith("https://")):
        raise HTTPException(status_code=400, detail="Webhook URL harus diawali http:// atau https://")
    secret = req.webhook_secret.strip() or existing.get("webhook_secret", "")
    data = {
        "webhook_enabled": req.webhook_enabled,
        "webhook_url": url,
        "webhook_secret": secret,
        "notify_on_complete": req.notify_on_complete,
        "notify_on_fail": req.notify_on_fail,
    }
    INTEGRATIONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    INTEGRATIONS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(INTEGRATIONS_FILE, 0o600)
    except OSError:
        pass
    return {"saved": True, "webhook_enabled": data["webhook_enabled"], "webhook_url": data["webhook_url"], "has_secret": bool(secret)}


@app.post("/api/settings/integrations/test")
async def api_test_integrations(req: IntegrationsSettingsRequest):
    existing = _load_integrations()
    url = req.webhook_url.strip() or str(existing.get("webhook_url") or "").strip()
    if not (url.startswith("http://") or url.startswith("https://")):
        raise HTTPException(status_code=400, detail="Masukkan Webhook URL yang valid (http:// atau https://).")
    secret = req.webhook_secret.strip() or str(existing.get("webhook_secret") or "")
    payload = {
        "event": "darkmoon.test",
        "timestamp": _now_iso(),
        "message": "Test webhook from DarkMoon Community Web Console",
    }
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _send_webhook_sync, url, payload, secret)


@app.get("/api/integrations/grafana-dashboard")
async def api_grafana_dashboard_download():
    dash_path = WEBUI_DIR / "grafana-dashboard.json"
    if not dash_path.exists():
        raise HTTPException(status_code=404, detail="Grafana template not found")
    return PlainTextResponse(
        dash_path.read_text(encoding="utf-8"),
        media_type="application/json",
        headers={"Content-Disposition": 'attachment; filename="darkmoon-grafana-dashboard.json"'},
    )


@app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics():
    """Prometheus-compatible metrics endpoint for Grafana security-posture dashboards."""
    campaigns = load_all_campaigns()
    sev_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for c in campaigns:
        for k, v in (c.get("severity_counts") or {}).items():
            if k in sev_totals:
                sev_totals[k] += int(v)
    docker = check_docker_status()
    active_scans = sum(1 for j in SCAN_JOBS.values() if j.status == "running")
    reports_count = len(list_report_files())

    lines = [
        "# HELP darkmoon_campaigns_total Total security assessment campaigns in local store",
        "# TYPE darkmoon_campaigns_total gauge",
        f"darkmoon_campaigns_total {len(campaigns)}",
        "# HELP darkmoon_findings_total Total findings grouped by severity",
        "# TYPE darkmoon_findings_total gauge",
    ]
    for sev, count in sev_totals.items():
        lines.append(f'darkmoon_findings_total{{severity="{sev}"}} {count}')
    lines.extend([
        "# HELP darkmoon_active_scans Currently running assessment scans",
        "# TYPE darkmoon_active_scans gauge",
        f"darkmoon_active_scans {active_scans}",
        "# HELP darkmoon_reports_total Total Markdown reports stored locally",
        "# TYPE darkmoon_reports_total gauge",
        f"darkmoon_reports_total {reports_count}",
        "# HELP darkmoon_container_up Docker container running status (1=running, 0=stopped)",
        "# TYPE darkmoon_container_up gauge",
        f'darkmoon_container_up{{container="opencode"}} {1 if docker["containers"]["opencode"]["running"] else 0}',
        f'darkmoon_container_up{{container="darkmoon"}} {1 if docker["containers"]["darkmoon"]["running"] else 0}',
    ])
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/plain; version=0.0.4; charset=utf-8")


# ---------------------------------------------------------------------------
# Routes: Global Dashboard, Multi-Campaign Trends & Built-in Scheduler
# ---------------------------------------------------------------------------

@app.get("/api/dashboard")
async def api_dashboard():
    """Global cross-project Dashboard: statistics, severity %, security posture, and last campaigns."""
    projects = _read_json_safe(DATA_DIR / "projects.json", default=[])
    if not isinstance(projects, list):
        projects = []
    targets = _read_json_safe(DATA_DIR / "targets.json", default=[])
    if not isinstance(targets, list):
        targets = []
    campaigns = load_all_campaigns()

    sev_totals = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for c in campaigns:
        for k, v in (c.get("severity_counts") or {}).items():
            if k in sev_totals:
                sev_totals[k] += int(v)
    total_vulns = sum(sev_totals.values())
    sev_pct = {
        k: round((v / total_vulns) * 100, 2) if total_vulns > 0 else 0.0
        for k, v in sev_totals.items()
    }

    # Security Posture per project (or grouped by target if projects.json is empty)
    posture: List[Dict[str, Any]] = []
    if projects:
        for p in projects:
            pid = str(p.get("id") or "")
            p_camps = [c for c in campaigns if c.get("project_id") == pid]
            latest = p_camps[0] if p_camps else None
            grade, score_val, first_action, first_status = "—", None, "—", ""
            try:
                exec_mod = _import_mcp_api("executive_local")
                pdoc = exec_mod.project_doc(pid)
                if isinstance(pdoc, dict):
                    sc = pdoc.get("score") or {}
                    grade = sc.get("grade") or "—"
                    score_val = sc.get("score")
                    fa = pdoc.get("first_actions") or []
                    if fa and isinstance(fa[0], dict):
                        first_action = str(fa[0].get("title") or fa[0].get("action") or "—")
                        first_status = str(fa[0].get("status") or "Proposed")
            except Exception:  # noqa: BLE001
                pass
            posture.append({
                "id": pid,
                "name": str(p.get("name") or pid),
                "campaign_count": len(p_camps),
                "latest_campaign_id": latest.get("id") if latest else None,
                "latest_date": str((latest or {}).get("created_at") or (latest or {}).get("started_at") or "")[:10] or "—",
                "grade": grade,
                "score": score_val,
                "first_action": first_action,
                "first_status": first_status,
            })
    else:
        for c in campaigns[:8]:
            sc_cnt = c.get("severity_counts") or {}
            risk = "Critical" if sc_cnt.get("critical") else ("High" if sc_cnt.get("high") else ("Medium" if sc_cnt.get("medium") else "Low"))
            posture.append({
                "id": str(c.get("id") or ""),
                "name": str(c.get("name") or c.get("target") or c.get("id") or "Campaign"),
                "campaign_count": 1,
                "latest_campaign_id": c.get("id"),
                "latest_date": str(c.get("created_at") or c.get("started_at") or "")[:10] or "—",
                "grade": "E" if risk == "Critical" else ("D" if risk == "High" else ("C" if risk == "Medium" else "B")),
                "score": None,
                "first_action": f"Review {c.get('finding_count', 0)} findings",
                "first_status": "Proposed",
            })

    # Last campaigns with delta vs previous scan of same target
    last_campaigns: List[Dict[str, Any]] = []
    by_target_seen: Dict[str, int] = {}
    for c in reversed(campaigns):
        tkey = str(c.get("target") or c.get("target_id") or c.get("name") or "")
        cnt = int(c.get("finding_count") or 0)
        prev = by_target_seen.get(tkey)
        delta_txt = "First scan" if prev is None else (f"+{cnt - prev}" if cnt >= prev else f"{cnt - prev}")
        by_target_seen[tkey] = cnt
        sc = c.get("severity_counts") or {}
        risk = "Critical" if sc.get("critical") else ("High" if sc.get("high") else ("Medium" if sc.get("medium") else ("Low" if sc.get("low") else "Info")))
        last_campaigns.append({
            "id": str(c.get("id") or ""),
            "name": str(c.get("name") or c.get("target") or c.get("id") or ""),
            "target": tkey or "—",
            "root_session_id": str(c.get("root_session_id") or ""),
            "critical": sc.get("critical", 0),
            "high": sc.get("high", 0),
            "medium": sc.get("medium", 0),
            "low": sc.get("low", 0),
            "info": sc.get("info", 0),
            "total": cnt,
            "risk": risk,
            "date": str(c.get("created_at") or c.get("started_at") or "")[:10] or "—",
            "delta": delta_txt,
            "status": str(c.get("status") or "completed"),
        })
    last_campaigns.reverse()

    return {
        "counts": {
            "projects": len(projects) or len({c["target"] for c in last_campaigns if c["target"] != "—"}),
            "targets": len(targets) or len({c["target"] for c in last_campaigns if c["target"] != "—"}),
            "campaigns": len(campaigns),
            "vulnerabilities": total_vulns,
        },
        "severity": sev_totals,
        "severity_pct": sev_pct,
        "posture": posture,
        "last_campaigns": last_campaigns[:30],
    }


@app.get("/api/trends")
async def api_trends():
    """Multi-campaign findings trend series for sparkline charts."""
    campaigns = list(reversed(load_all_campaigns()))[-12:]
    points = []
    for c in campaigns:
        sc = c.get("severity_counts") or {}
        points.append({
            "id": str(c.get("id") or ""),
            "label": str(c.get("created_at") or c.get("started_at") or "")[:10] or str(c.get("id") or "")[:8],
            "total": int(c.get("finding_count") or 0),
            "critical": int(sc.get("critical") or 0),
            "high": int(sc.get("high") or 0),
            "medium": int(sc.get("medium") or 0),
            "low": int(sc.get("low") or 0),
        })
    delta = {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    if len(points) >= 2:
        for k in delta:
            delta[k] = points[-1][k] - points[-2][k]
    return {"points": points, "delta": delta}


# ---------------------------------------------------------------------------
# Built-in Recurring Scheduler
# ---------------------------------------------------------------------------

def _load_schedules() -> List[Dict[str, Any]]:
    data = _read_json_safe(SCHEDULES_FILE, default=[])
    return data if isinstance(data, list) else []


def _save_schedules(items: List[Dict[str, Any]]) -> None:
    SCHEDULES_FILE.parent.mkdir(parents=True, exist_ok=True)
    SCHEDULES_FILE.write_text(json.dumps(items, indent=2, ensure_ascii=False), encoding="utf-8")


async def _launch_scheduled_item(item: Dict[str, Any]) -> Dict[str, Any]:
    req = LaunchScanRequest(
        target=str(item.get("target") or ""),
        extra_prompt=str(item.get("extra_prompt") or ""),
        agent=str(item.get("agent") or "pentest"),
    )
    return await api_launch_scan(req)


async def _scheduler_loop() -> None:
    while True:
        try:
            await asyncio.sleep(30)
            items = _load_schedules()
            now = datetime.now(timezone.utc)
            changed = False
            for it in items:
                if not it.get("enabled"):
                    continue
                nxt = _parse_iso_ts(it.get("next_run"))
                if nxt and now >= nxt:
                    it["last_run"] = now.isoformat()
                    hours = max(1, int(it.get("interval_hours") or 24))
                    it["next_run"] = (now + timedelta(hours=hours)).isoformat()
                    changed = True
                    try:
                        await _launch_scheduled_item(it)
                    except Exception:  # noqa: BLE001
                        pass
            if changed:
                _save_schedules(items)
        except asyncio.CancelledError:
            break
        except Exception:  # noqa: BLE001
            pass


@app.on_event("startup")
async def _start_scheduler_bg():
    asyncio.create_task(_scheduler_loop())


@app.get("/api/schedules")
async def api_list_schedules():
    return {"schedules": _load_schedules()}


@app.post("/api/schedules")
async def api_create_schedule(req: ScheduleCreateRequest):
    if not _is_safe_id(req.agent.strip() or "pentest"):
        raise HTTPException(status_code=400, detail="Invalid agent")
    now = datetime.now(timezone.utc)
    item = {
        "id": f"sch_{uuid.uuid4().hex[:8]}",
        "name": req.name.strip(),
        "target": req.target.strip(),
        "agent": req.agent.strip() or "pentest",
        "extra_prompt": req.extra_prompt.strip(),
        "interval_hours": req.interval_hours,
        "enabled": req.enabled,
        "created_at": now.isoformat(),
        "last_run": None,
        "next_run": (now + timedelta(hours=req.interval_hours)).isoformat(),
    }
    items = _load_schedules()
    items.insert(0, item)
    _save_schedules(items)
    return {"schedule": item}


@app.post("/api/schedules/{schedule_id}/toggle")
async def api_toggle_schedule(schedule_id: str):
    items = _load_schedules()
    for it in items:
        if it.get("id") == schedule_id:
            it["enabled"] = not bool(it.get("enabled"))
            if it["enabled"]:
                it["next_run"] = (datetime.now(timezone.utc) + timedelta(hours=max(1, int(it.get("interval_hours") or 24)))).isoformat()
            _save_schedules(items)
            return {"schedule": it}
    raise HTTPException(status_code=404, detail="Schedule not found")


@app.post("/api/schedules/{schedule_id}/run")
async def api_run_schedule_now(schedule_id: str):
    items = _load_schedules()
    for it in items:
        if it.get("id") == schedule_id:
            now = datetime.now(timezone.utc)
            it["last_run"] = now.isoformat()
            it["next_run"] = (now + timedelta(hours=max(1, int(it.get("interval_hours") or 24)))).isoformat()
            _save_schedules(items)
            res = await _launch_scheduled_item(it)
            return {"schedule": it, "scan": res.get("scan")}
    raise HTTPException(status_code=404, detail="Schedule not found")


@app.delete("/api/schedules/{schedule_id}")
async def api_delete_schedule(schedule_id: str):
    items = _load_schedules()
    new_items = [it for it in items if it.get("id") != schedule_id]
    if len(new_items) == len(items):
        raise HTTPException(status_code=404, detail="Schedule not found")
    _save_schedules(new_items)
    return {"deleted": True}


# ---------------------------------------------------------------------------
# Routes: Google Colab GPU LLM & MCP Integration (/colab-mcp)
# ---------------------------------------------------------------------------

def _colab_root_url(url: str) -> str:
    u = _normalize_http_url(url)
    if u.endswith("/v1"):
        u = u[:-3]
    return u.rstrip("/")


def _load_colab_config() -> Dict[str, Any]:
    default = {
        "tunnel_url": "",
        "model": "qwen3:8b",
        "mcp_enabled": True,
    }
    raw = _read_json_safe(COLAB_FILE, default={})
    if not isinstance(raw, dict):
        return default
    return {**default, **raw}


def _save_colab_config(cfg: Dict[str, Any]) -> None:
    COLAB_FILE.parent.mkdir(parents=True, exist_ok=True)
    COLAB_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")


def _probe_colab_sync(tunnel_url: str) -> Dict[str, Any]:
    root = _colab_root_url(tunnel_url)
    if not root:
        return {"ok": False, "message": "Colab Tunnel URL masih kosong.", "models": [], "running": []}
    t0 = time.monotonic()
    try:
        req = urllib.request.Request(f"{root}/api/tags", headers={"User-Agent": "DarkMoon-Colab-MCP/1.0"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            tags_data = json.loads(resp.read().decode("utf-8", errors="replace"))
        ms = int((time.monotonic() - t0) * 1000)
        models = [
            {
                "name": m.get("name") or m.get("model"),
                "size_gb": round((m.get("size") or 0) / (1024 ** 3), 2),
                "family": (m.get("details") or {}).get("family", ""),
                "params": (m.get("details") or {}).get("parameter_size", ""),
            }
            for m in (tags_data.get("models") or [])
            if isinstance(m, dict)
        ]
        running = []
        try:
            ps_req = urllib.request.Request(f"{root}/api/ps", headers={"User-Agent": "DarkMoon-Colab-MCP/1.0"})
            with urllib.request.urlopen(ps_req, timeout=5) as ps_resp:
                ps_data = json.loads(ps_resp.read().decode("utf-8", errors="replace"))
                running = [r.get("name") for r in (ps_data.get("models") or []) if isinstance(r, dict)]
        except Exception:  # noqa: BLE001
            pass
        return {
            "ok": True,
            "latency_ms": ms,
            "root_url": root,
            "base_url": f"{root}/v1",
            "models": models,
            "running": running,
            "message": f"Colab Ollama aktif ({ms} ms) — {len(models)} model tersedia.",
        }
    except urllib.error.HTTPError as exc:
        return {"ok": False, "message": f"HTTP {exc.code}: {exc.reason}", "models": [], "running": []}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": f"Gagal terhubung ke Colab ({root}): {exc}", "models": [], "running": []}


def _pull_colab_model_sync(tunnel_url: str, model_name: str) -> Dict[str, Any]:
    root = _colab_root_url(tunnel_url)
    if not root:
        return {"ok": False, "message": "Colab Tunnel URL kosong."}
    body = json.dumps({"name": model_name.strip(), "stream": False}).encode("utf-8")
    req = urllib.request.Request(
        f"{root}/api/pull",
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": "DarkMoon-Colab-MCP/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=300) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return {"ok": 200 <= resp.status < 300, "message": f"Model '{model_name}' berhasil di-pull di Colab.", "raw": raw[:300]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "message": f"Gagal pull model di Colab: {exc}"}


@app.get("/api/integrations/colab-notebook")
async def api_colab_notebook_download():
    nb_path = WEBUI_DIR / "colab_llm_server.ipynb"
    if not nb_path.exists():
        raise HTTPException(status_code=404, detail="Colab notebook template not found")
    return PlainTextResponse(
        nb_path.read_text(encoding="utf-8"),
        media_type="application/x-ipynb+json",
        headers={"Content-Disposition": 'attachment; filename="darkmoon-colab-llm.ipynb"'},
    )


@app.get("/api/colab/config")
async def api_get_colab_config():
    cfg = _load_colab_config()
    root = _colab_root_url(str(cfg.get("tunnel_url") or ""))
    return {
        **cfg,
        "base_url": f"{root}/v1" if root else "",
        "mcp_endpoint": "/colab-mcp",
    }


@app.post("/api/colab/config")
async def api_save_colab_config(req: ColabConfigRequest):
    root = _colab_root_url(req.tunnel_url)
    if req.tunnel_url.strip() and not (root.startswith("http://") or root.startswith("https://")):
        raise HTTPException(status_code=400, detail="Tunnel URL harus berupa URL http:// atau https:// yang valid.")
    cfg = {
        "tunnel_url": root,
        "model": req.model.strip() or "qwen3:8b",
        "mcp_enabled": bool(req.mcp_enabled),
    }
    _save_colab_config(cfg)
    return {
        "saved": True,
        **cfg,
        "base_url": f"{root}/v1" if root else "",
        "mcp_endpoint": "/colab-mcp",
    }


@app.post("/api/colab/status")
async def api_colab_status(req: ColabConfigRequest):
    cfg = _load_colab_config()
    url = req.tunnel_url.strip() or str(cfg.get("tunnel_url") or "")
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _probe_colab_sync, url)


@app.post("/api/colab/pull")
async def api_colab_pull(req: ColabPullRequest):
    cfg = _load_colab_config()
    url = req.tunnel_url.strip() or str(cfg.get("tunnel_url") or "")
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _pull_colab_model_sync, url, req.model)


COLAB_MCP_TOOLS = [
    {
        "name": "colab_check_health",
        "description": "Check Google Colab Ollama GPU server health, latency, loaded VRAM models, and available models.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tunnel_url": {"type": "string", "description": "Optional Colab tunnel URL override"}
            },
        },
    },
    {
        "name": "colab_list_models",
        "description": "List LLM models currently installed on the connected Google Colab Ollama instance.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "colab_pull_model",
        "description": "Pull/download a model (e.g. qwen3:8b, qwen2.5-coder:14b) on the connected Google Colab Ollama GPU instance.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "model": {"type": "string", "description": "Model name/tag to pull on Colab"}
            },
            "required": ["model"],
        },
    },
    {
        "name": "colab_get_config",
        "description": "Get current Google Colab tunnel URL, OpenAI-compatible base_url (/v1), and configured model.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


@app.post("/colab-mcp")
async def colab_mcp_endpoint(request: Request):
    """Streamable HTTP JSON-RPC 2.0 MCP Server for Google Colab Local LLM management."""
    cfg = _load_colab_config()
    if not cfg.get("mcp_enabled", True):
        raise HTTPException(status_code=503, detail="Colab MCP integration is disabled in Settings.")

    try:
        body = await request.json()
    except Exception:
        return {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}

    rpc_id = body.get("id")
    method = str(body.get("method") or "")
    params = body.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "darkmoon-colab-mcp", "version": "1.0.0"},
            },
        }
    if method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": COLAB_MCP_TOOLS}}
    if method == "tools/call":
        name = str(params.get("name") or "")
        args = params.get("arguments") or {}
        loop = asyncio.get_running_loop()

        if name == "colab_get_config":
            root = _colab_root_url(str(cfg.get("tunnel_url") or ""))
            res_obj = {**cfg, "base_url": f"{root}/v1" if root else ""}
        elif name in ("colab_check_health", "colab_list_models"):
            url = str(args.get("tunnel_url") or cfg.get("tunnel_url") or "")
            res_obj = await loop.run_in_executor(None, _probe_colab_sync, url)
        elif name == "colab_pull_model":
            model_name = str(args.get("model") or "").strip()
            if not model_name:
                return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32602, "message": "Missing 'model' argument"}}
            url = str(cfg.get("tunnel_url") or "")
            res_obj = await loop.run_in_executor(None, _pull_colab_model_sync, url, model_name)
        else:
            return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

        return {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "content": [{"type": "text", "text": json.dumps(res_obj, indent=2, ensure_ascii=False)}],
                "isError": not bool(res_obj.get("ok", True)),
            },
        }

    return {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
