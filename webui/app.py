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
import importlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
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
ENV_FILE = ROOT_DIR / ".opencode.env"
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
        return datetime.fromisoformat(txt)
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

    enriched: List[Dict[str, Any]] = []
    for c in campaigns:
        cid = str(c.get("id") or "")
        vulns = load_campaign_vulns(cid) if _is_safe_id(cid) else []
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for v in vulns:
            counts[_normalize_severity(v.get("severity"))] += 1
        enriched.append({
            **c,
            "finding_count": len(vulns),
            "severity_counts": counts,
        })

    enriched.sort(key=lambda x: str(x.get("created_at") or x.get("started_at") or ""), reverse=True)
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
    infra_nodes = _read_json_safe(DATA_DIR / "infrastructure" / f"{cid}.json", default=[])
    if not isinstance(infra_nodes, list):
        infra_nodes = []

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

    # Try computing attack paths count via mcp/api
    paths_count = 0
    try:
        ap_mod = _import_mcp_api("attack_paths_local")
        pdoc = ap_mod.attack_paths_doc(cid, include_steps=False)
        if isinstance(pdoc, dict):
            paths_count = len(pdoc.get("paths") or [])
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
        "other_campaigns": other,
        "max_minute": max_minute,
    }


# ---------------------------------------------------------------------------
# Scan Job Manager (async subprocess + WebSocket broadcast)
# ---------------------------------------------------------------------------

@dataclass
class ScanJob:
    id: str
    target: str
    prompt: str
    status: str = "running"
    started_at: str = field(default_factory=_now_iso)
    ended_at: Optional[str] = None
    return_code: Optional[int] = None
    session_id: Optional[str] = None
    logs: Deque[str] = field(default_factory=lambda: deque(maxlen=4000))
    subscribers: Set[asyncio.Queue[Optional[str]]] = field(default_factory=set)
    process: Optional[asyncio.subprocess.Process] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "prompt": self.prompt,
            "status": self.status,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "return_code": self.return_code,
            "session_id": self.session_id,
            "log_lines": len(self.logs),
        }

    def publish(self, line: str) -> None:
        clean = _strip_ansi(line.rstrip("\r\n"))
        self.logs.append(clean)
        if not self.session_id:
            m = SESSION_ID_RE.search(clean)
            if m:
                self.session_id = m.group(1)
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


async def _run_scan_job(job: ScanJob, args: List[str]) -> None:
    try:
        job.publish(f"[webui] Starting: {' '.join(shlex.quote(a) for a in args)}")
        proc = await asyncio.create_subprocess_exec(
            *args,
            cwd=str(ROOT_DIR),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env={**os.environ, "TERM": "dumb", "NO_COLOR": "1"},
        )
        job.process = proc
        assert proc.stdout is not None
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            job.publish(raw.decode("utf-8", errors="replace"))
        rc = await proc.wait()
        job.return_code = rc
        job.ended_at = _now_iso()
        if job.status != "stopped":
            job.status = "completed" if rc == 0 else "failed"
        job.publish(f"[webui] Process exited with code {rc} (status: {job.status})")
    except Exception as exc:  # noqa: BLE001
        job.ended_at = _now_iso()
        job.status = "failed"
        job.publish(f"[webui] Error: {exc}")
    finally:
        job.close_subscribers()


# ---------------------------------------------------------------------------
# Request schemas
# ---------------------------------------------------------------------------

class LaunchScanRequest(BaseModel):
    target: str = Field(..., min_length=1, max_length=500)
    extra_prompt: str = Field(default="", max_length=2000)
    session_id: str = Field(default="", max_length=128)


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


# ---------------------------------------------------------------------------
# Routes: Campaigns, Findings & Reports
# ---------------------------------------------------------------------------

@app.get("/api/campaigns")
async def api_campaigns():
    return {"campaigns": load_all_campaigns()}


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
    if req.session_id.strip():
        sid = req.session_id.strip()
        if not _is_safe_id(sid):
            raise HTTPException(status_code=400, detail="Invalid session_id format")
        args.extend(["-s", sid])

    job_id = f"scan_{uuid.uuid4().hex[:10]}"
    job = ScanJob(id=job_id, target=target, prompt=prompt)
    SCAN_JOBS[job_id] = job
    asyncio.create_task(_run_scan_job(job, args))
    return {"scan": job.to_dict()}


@app.post("/api/scans/{job_id}/stop")
async def api_stop_scan(job_id: str):
    job = SCAN_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Scan job not found")
    if job.process and job.status == "running":
        job.status = "stopped"
        job.publish("[webui] Stop requested by user...")
        try:
            job.process.terminate()
        except ProcessLookupError:
            pass
    return {"scan": job.to_dict()}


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
        api_key = req.local_api_key.strip() or existing.get("OPENCODE_LOCAL_API_KEY", "")
        lines.extend([
            "OPENCODE_LOCAL_MODE=true",
            f"OPENCODE_LOCAL_PROVIDER_ID={req.local_provider_id.strip() or 'ollama'}",
            f"OPENCODE_LOCAL_PROVIDER_NAME={req.local_provider_name.strip() or 'Local LLM'}",
            f"OPENCODE_LOCAL_BASE_URL={req.local_base_url.strip()}",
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
