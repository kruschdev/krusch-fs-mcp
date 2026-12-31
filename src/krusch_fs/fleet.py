"""
KruschFS Multi-Node Fleet Topology & Zero-Dependency SSH Streamer (fleet.py)
============================================================================
Indexes files across the local computer and optional remote SSH fleet nodes
from a central workstation without requiring any daemon or heavy dependencies
to be installed on remote/edge machines.

Configuration:
- Reads multi-node topology from `KRUSCH_FS_FLEET_CONFIG` or `~/.krusch-fs/fleet.json`.
- If no external fleet configuration file exists, defaults to indexing the local
  workstation (`KRUSCH_FS_NODE` or system hostname).
- See `fleet.example.json` for a sample multi-node SSH configuration.

Security & Performance Guarantees:
1. Secret values in `.env` / credential files are redacted ON THE REMOTE NODE
   before crossing the SSH pipe.
2. Vault-locked files (`~/.ssh/id_*`, `*.pem`, `*.key`, `shadow`) never have their
   contents read on the remote node.
3. Unchanged files (matching `known_hashes` by `file_path`) skip content transfer.
4. Offline/sleeping nodes time out cleanly in <2s (`status="offline_skipped"`).
"""

import inspect
import math
import os
import json
import logging
import posixpath
import socket
import subprocess
import time
from pathlib import Path
from typing import Dict, List, Optional, Any

logger = logging.getLogger(__name__)


class RemoteScanResult(list):
    """List of streamed remote file entries carrying scan completeness metadata."""

    def __init__(
        self,
        entries: Optional[List[Dict[str, Any]]] = None,
        *,
        complete: bool = False,
        truncated: bool = False,
        errors: Optional[List[str]] = None,
        resolved_roots: Optional[Dict[str, str]] = None,
    ) -> None:
        super().__init__(entries or [])
        self.complete: bool = bool(complete)
        self.truncated: bool = bool(truncated)
        self.errors: List[str] = list(errors) if errors is not None else []
        self.resolved_roots: Dict[str, str] = (
            dict(resolved_roots) if resolved_roots is not None else {}
        )


def _is_valid_remote_entry(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    fp = obj.get("file_path")
    fh = obj.get("file_hash")
    sz = obj.get("size_bytes")
    ino = obj.get("inode")
    if not isinstance(fp, str) or not fp.strip():
        return False
    if not isinstance(fh, str) or not fh.strip():
        return False
    if isinstance(sz, bool) or not isinstance(sz, int) or sz < 0:
        return False
    if isinstance(ino, bool) or not isinstance(ino, int) or not (0 <= ino < (1 << 64)):
        return False
    for ts_key in ("mtime", "atime"):
        if ts_key in obj and obj[ts_key] is not None:
            ts_val = obj[ts_key]
            if isinstance(ts_val, bool) or not isinstance(ts_val, (int, float)) or not math.isfinite(ts_val):
                return False
    if "text_content" in obj and obj["text_content"] is not None and not isinstance(obj["text_content"], str):
        return False
    if "unchanged" in obj and not isinstance(obj["unchanged"], bool):
        return False
    return True


def get_default_local_node_name() -> str:
    """Return the configured node identifier or the local system short hostname."""
    env_node = os.getenv("KRUSCH_FS_NODE", "").strip()
    if env_node:
        return env_node
    try:
        host = socket.gethostname().split(".")[0].strip()
        return host or "local"
    except Exception as exc:
        logger.debug("Falling back to default node name 'local': %s", exc)
        return "local"


def _build_default_local_fleet() -> Dict[str, Dict[str, Any]]:
    """Construct a safe, portable single-node default for out-of-the-box local usage."""
    node_name = get_default_local_node_name()
    home = Path.home()
    return {
        node_name: {
            "local": True,
            "role": "Local Workstation",
            "ssh_targets": [],
            "default_roots": [
                "/etc/systemd/system",
                "/etc/fstab",
                "/etc/hosts",
                str(home / "Documents"),
                str(home / "Downloads"),
            ],
        }
    }


def get_fleet_config_path() -> str:
    """Resolve the fleet configuration file path from environment or default home path."""
    return os.getenv(
        "KRUSCH_FS_FLEET_CONFIG",
        str(Path.home() / ".krusch-fs" / "fleet.json"),
    )


def validate_fleet_topology(data: Any) -> bool:
    """Validate that loaded fleet JSON conforms to expected node topology structure."""
    if not isinstance(data, dict) or not data:
        return False
    for node_name, spec in data.items():
        if not isinstance(node_name, str) or not node_name.strip():
            return False
        if not isinstance(spec, dict):
            return False
        if "local" in spec and not isinstance(spec["local"], bool):
            return False
        if "ssh_targets" in spec:
            targets = spec["ssh_targets"]
            if not isinstance(targets, list) or not all(
                isinstance(t, str) and bool(t.strip()) for t in targets
            ):
                return False
        if "default_roots" in spec:
            roots = spec["default_roots"]
            if not isinstance(roots, list) or not all(
                isinstance(r, str) and bool(r.strip()) for r in roots
            ):
                return False
    return True


def _dedupe_normalized_roots(roots: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for raw in roots:
        cleaned = raw.strip()
        if not cleaned:
            continue
        if cleaned.startswith("~"):
            norm = cleaned.rstrip("/") or "~"
        elif cleaned.startswith("/"):
            norm = posixpath.normpath(cleaned)
        else:
            norm = cleaned
        if norm not in seen:
            seen.add(norm)
            out.append(norm)
    return out


def load_fleet_nodes(config_path: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """
    Load multi-node fleet topology from `KRUSCH_FS_FLEET_CONFIG` or `~/.krusch-fs/fleet.json`.
    Falls back to a single local workstation entry when no external config file is present.
    """
    target_path = config_path or get_fleet_config_path()
    if target_path and os.path.isfile(target_path):
        try:
            with open(target_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if validate_fleet_topology(data):
                for spec in data.values():
                    if "default_roots" in spec:
                        spec["default_roots"] = _dedupe_normalized_roots(spec["default_roots"])
                return data
            logger.warning("Invalid fleet topology schema in %s; falling back to local default", target_path)
        except Exception as exc:
            logger.warning("Failed to load fleet topology from %s: %s", target_path, exc)
    return _build_default_local_fleet()


# Loaded dynamically at import time; refreshed on demand via `load_fleet_nodes()`.
FLEET_NODES: Dict[str, Dict[str, Any]] = load_fleet_nodes()

# Self-contained Python 3 stdlib agent executed over SSH stdin (`python3 -`) on remote fleet nodes.
_REMOTE_SCANNER_SCRIPT_BODY = r'''
import os, sys, json, hashlib, re, logging, posixpath, stat
from pathlib import Path

_probe_log = logging.getLogger("krusch_fs.remote_scanner")
logging.basicConfig(
    stream=sys.stderr,
    level=logging.DEBUG if os.environ.get("KRUSCH_FS_DEBUG") else logging.WARNING,
    format="%(levelname)s:%(name)s:%(message)s",
)

payload = json.loads(__PAYLOAD_JSON_STR__)
roots = payload.get("roots", [])
known_hashes = payload.get("known_hashes", {})
known_privacy = payload.get("known_privacy")
if not isinstance(known_privacy, dict):
    known_privacy = None
max_depth = int(payload.get("max_depth", 3))
max_files = int(payload.get("max_files", 400))
max_parse_bytes = int(payload.get("max_parse_bytes", 50 * 1024 * 1024))
emit_meta = bool(payload.get("emit_meta", False))

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "mcp_env",
    "site-packages", "dist-packages",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", ".nuxt", ".cache", ".ingested", "overlay2", "Trash", ".Trash",
    ".local", ".mozilla", ".npm", ".cargo", ".rustup", ".ollama",
    ".docker", "snap", ".vscode", ".cursor", ".gemini"
}
IGNORED_PATH_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/lib/docker")
VAULT_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "shadow", "gshadow", "master.key", "Cookies", "Login Data"}
VAULT_EXTS = {".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore"}
TEXT_EXTS = {
    ".md", ".txt", ".rst", ".service", ".timer", ".socket", ".target", ".mount",
    ".conf", ".ini", ".toml", ".yaml", ".yml", ".json", ".sh", ".csv",
    ".py", ".js", ".sql", ".log"
}
_SYSTEMD_MASK_EXTS = (".service", ".timer", ".socket", ".mount", ".target", ".conf")
ENV_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$")
_COMMENTED_ENV_RE = re.compile(r"^\s*#\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=")
_COMMENT_SECRET_RES = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PRIVATE |[A-Z0-9]+ )?PRIVATE KEY-----"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])xai-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:sk|rk)_live_[A-Za-z0-9_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{22,})"),
    re.compile(r"(?<![A-Za-z0-9_-])xox[baprs]-[A-Za-z0-9-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
    re.compile(r"(?<![A-Za-z0-9_-])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])"),
]
_INLINE_URL_SECRET_RE = re.compile(r"://([^/\s:?#@]+):([^/\s?#@]+)@")
_SYSTEMD_ENV_DIR_RE = re.compile(r"^(\s*Environment\s*=\s*)(.+)$")
_SYSTEMD_KEY_PREFIX_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=")
PRIV_RANK = {"standard": 0, "metadata_only": 1, "keys_only": 2, "vault_locked": 3}

__SCANNER_HELPERS__

def most_restrictive_privacy(p1, p2):
    return p1 if PRIV_RANK.get(p1, 0) >= PRIV_RANK.get(p2, 0) else p2

def _has_unescaped_delim(text, delim):
    if delim in ("'", "'" * 3):
        return delim in text
    i = 0
    n = len(text)
    bs = chr(92)
    while i < n:
        if text[i] == bs:
            i += 2
            continue
        if text.startswith(delim, i):
            return True
        i += 1
    return False

def _detect_unclosed_quote_delim(raw_val):
    val = raw_val.lstrip()
    for delim in ('"' * 3, "'" * 3, '"', "'"):
        if val.startswith(delim):
            rest = val[len(delim):]
            if not _has_unescaped_delim(rest, delim):
                return delim
            return None
    return None

def _has_comment_secret(line):
    for pat in _COMMENT_SECRET_RES:
        for m in pat.finditer(line):
            if "REDACTED" not in m.group(0).upper():
                return True
    for um in _INLINE_URL_SECRET_RE.finditer(line):
        pwd = um.group(2)
        if (
            "REDACTED" in pwd.upper()
            or "***" in pwd
            or "<" in pwd
            or (pwd.startswith("${") and pwd.endswith("}"))
        ):
            continue
        return True
    return False

def _ends_with_unescaped_backslash(line):
    s = line.rstrip("\r\n")
    count = 0
    i = len(s) - 1
    while i >= 0 and s[i] == "\\":
        count += 1
        i -= 1
    return (count % 2) == 1

def _consume_word_tail(scan_rhs, pos, n):
    j = pos
    bs = chr(92)
    unclosed_quote = None
    while j < n and not scan_rhs[j].isspace():
        if scan_rhs[j] == bs and j + 1 < n:
            j += 2
            continue
        if scan_rhs[j] in ('"', "'"):
            quote = scan_rhs[j]
            j += 1
            closed = False
            while j < n:
                if scan_rhs[j] == bs:
                    j += 2
                    continue
                if scan_rhs[j] == quote:
                    closed = True
                    j += 1
                    break
                j += 1
            if not closed:
                unclosed_quote = quote
                break
            continue
        j += 1
    return j, unclosed_quote

def _redact_systemd_env_rhs(rhs, open_quote=None):
    cont_suffix = ""
    scan_rhs = rhs
    if _ends_with_unescaped_backslash(rhs):
        scan_rhs = rhs[:-1]
        cont_suffix = "\\"
    out = []
    i = 0
    n = len(scan_rhs)
    found_key = False
    bs = chr(92)
    if open_quote is not None:
        found_key = True
        j = 0
        while j < n:
            if scan_rhs[j] == bs:
                j += 2
                continue
            if scan_rhs[j] == open_quote:
                break
            j += 1
        if j < n and scan_rhs[j] == open_quote:
            closed_q = open_quote
            next_pos, unclosed_q = _consume_word_tail(scan_rhs, j + 1, n)
            out.append(f"[REDACTED]{closed_q}{unclosed_q or ''}")
            open_quote = unclosed_q
            i = next_pos
        else:
            out.append("[REDACTED]")
            return "".join(out) + cont_suffix, found_key, open_quote
    while i < n:
        if scan_rhs[i].isspace():
            out.append(scan_rhs[i])
            i += 1
            continue
        ch = scan_rhs[i]
        if ch in ('"', "'"):
            quote = ch
            j = i + 1
            while j < n:
                if scan_rhs[j] == bs:
                    j += 2
                    continue
                if scan_rhs[j] == quote:
                    break
                j += 1
            inner = scan_rhs[i + 1 : j]
            closed = j < n and scan_rhs[j] == quote
            km = _SYSTEMD_KEY_PREFIX_RE.match(inner)
            if km:
                found_key = True
                if closed:
                    next_pos, unclosed_q = _consume_word_tail(scan_rhs, j + 1, n)
                    out.append(f"{quote}{km.group(1)}=[REDACTED]{quote}{unclosed_q or ''}")
                    open_quote = unclosed_q
                    i = next_pos
                else:
                    out.append(f"{quote}{km.group(1)}=[REDACTED]")
                    open_quote = quote
                    i = n
            else:
                out.append(scan_rhs[i : (j + 1 if closed else n)])
                if not closed:
                    open_quote = quote
                i = j + 1 if closed else n
        else:
            j, unclosed_q = _consume_word_tail(scan_rhs, i, n)
            tok = scan_rhs[i:j]
            km = _SYSTEMD_KEY_PREFIX_RE.match(tok)
            if km:
                found_key = True
                if unclosed_q is not None:
                    open_quote = unclosed_q
                suffix = open_quote if open_quote is not None else ""
                out.append(f"{km.group(1)}={suffix}[REDACTED]")
            else:
                out.append(tok)
                if unclosed_q is not None:
                    open_quote = unclosed_q
            i = j
    return "".join(out) + cont_suffix, found_key, open_quote

def _redact_systemd_text(text):
    if not text:
        return text
    out_lines = []
    in_env_cont = False
    open_quote = None
    for ln in text.splitlines():
        if in_env_cont and ln.lstrip().startswith(("#", ";")):
            out_lines.append(ln)
            continue
        m = _SYSTEMD_ENV_DIR_RE.match(ln) if not in_env_cont else None
        if m:
            red_rhs, _, open_quote = _redact_systemd_env_rhs(m.group(2))
            out_lines.append(f"{m.group(1)}{red_rhs}")
            in_env_cont = _ends_with_unescaped_backslash(ln)
            if not in_env_cont:
                open_quote = None
        elif in_env_cont:
            if not ln.strip():
                out_lines.append(ln)
            else:
                lead_len = len(ln) - len(ln.lstrip())
                lead = ln[:lead_len]
                body = ln[lead_len:]
                has_cont = _ends_with_unescaped_backslash(body)
                red_body, found_key, open_quote = _redact_systemd_env_rhs(body, open_quote=open_quote)
                if found_key:
                    out_lines.append(f"{lead}{red_body}")
                else:
                    out_lines.append(f"{lead}[REDACTED] \\" if has_cont else f"{lead}[REDACTED]")
            in_env_cont = _ends_with_unescaped_backslash(ln)
            if not in_env_cont:
                open_quote = None
        else:
            out_lines.append(ln)
    return "\n".join(out_lines)

def _read_text_fallback(fpath, limit=None):
    for enc in ("utf-8-sig", "utf-8", "latin-1"):
        try:
            with open(fpath, "r", encoding=enc) as f:
                return f.read() if limit is None else f.read(limit)
        except UnicodeDecodeError:
            continue
    with open(fpath, "r", encoding="utf-8", errors="replace") as f:
        return f.read() if limit is None else f.read(limit)

def _find_enclosing_git_root(dir_path):
    cur = os.path.abspath(dir_path)
    if os.path.isfile(cur):
        cur = os.path.dirname(cur)
    while True:
        if os.path.exists(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return None
        cur = parent

def fast_hash(fpath, size_b, privacy, st_ino, st_mtime):
    if privacy == "vault_locked":
        return f"vault_locked:{st_ino}:{size_b}:{int(st_mtime)}"
    full_limit = max_parse_bytes
    h = hashlib.sha256()
    if size_b <= full_limit:
        with open(fpath, "rb") as f:
            while chunk := f.read(65536):
                h.update(chunk)
        return h.hexdigest()
    h.update(f"sampled:{size_b}:".encode("utf-8"))
    with open(fpath, "rb") as f:
        h.update(f.read(65536))
        f.seek(size_b // 2)
        h.update(f.read(65536))
        f.seek(max(0, size_b - 65536))
        h.update(f.read(65536))
    return h.hexdigest()

def redact_env(fpath):
    raw_text = _read_text_fallback(fpath)
    lines = []
    in_multiline_quote = None
    for idx, ln in enumerate(raw_text.splitlines(), 1):
        if in_multiline_quote is not None:
            lines.append("# [REDACTED_MULTILINE]")
            if _has_unescaped_delim(ln, in_multiline_quote):
                in_multiline_quote = None
            continue
        m = ENV_RE.match(ln)
        if m:
            in_multiline_quote = _detect_unclosed_quote_delim(m.group(2))
            lines.append(f"{m.group(1)}=[REDACTED]")
        elif ln.strip().startswith("#"):
            if _COMMENTED_ENV_RE.match(ln) or _has_comment_secret(ln):
                lines.append("# [REDACTED_COMMENT]")
            else:
                lines.append(ln)
        elif not ln.strip():
            lines.append(ln)
        else:
            lines.append(f"# [REDACTED_LINE_{idx}]")
    return "\n".join(lines)

def _read_standard_text(fpath):
    t_content = _read_text_fallback(fpath, limit=256 * 1024)
    if fpath.lower().endswith(_SYSTEMD_MASK_EXTS) or "[Service]" in t_content:
        t_content = _redact_systemd_text(t_content)
    return t_content

def _is_unchanged(fpath, fhash, priv):
    if known_hashes.get(fpath) != fhash:
        return False
    if known_privacy is not None and known_privacy.get(fpath) != priv:
        return False
    return True

def _repo_has_eligible_handoff(repo_dir, errors_list):
    repo_key = os.path.abspath(repo_dir)
    if repo_key in emitted_repos:
        return False
    for doc in ("README.md", "AGENTS.md"):
        cand = os.path.join(repo_dir, doc)
        if not os.path.exists(cand) or os.path.islink(cand):
            continue
        abs_cand = os.path.abspath(cand)
        if abs_cand in emitted_paths:
            continue
        real_cand = os.path.realpath(cand)
        if should_ignore_path(cand) or should_ignore_path(real_cand):
            continue
        try:
            st = os.stat(cand)
            if stat.S_ISREG(st.st_mode):
                return True
        except OSError as exc:
            errors_list.append(f"handoff_probe:{cand}:{exc}")
    env_dirs = [repo_dir]
    proj_sub = os.path.join(repo_dir, "projects")
    if os.path.isdir(proj_sub) and not os.path.islink(proj_sub):
        try:
            for sub in sorted(os.listdir(proj_sub)):
                sp = os.path.join(proj_sub, sub)
                if os.path.isdir(sp) and not os.path.islink(sp):
                    env_dirs.append(sp)
        except OSError as exc:
            errors_list.append(f"env_probe_list:{proj_sub}:{exc}")
    for ed in env_dirs:
        try:
            for fn in sorted(os.listdir(ed)):
                low = fn.lower()
                if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
                    ep = os.path.join(ed, fn)
                    if not os.path.exists(ep) or os.path.islink(ep):
                        continue
                    abs_ep = os.path.abspath(ep)
                    if abs_ep in emitted_paths:
                        continue
                    real_ep = os.path.realpath(ep)
                    if should_ignore_path(ep) or should_ignore_path(real_ep):
                        continue
                    try:
                        st = os.stat(ep)
                        if stat.S_ISREG(st.st_mode):
                            return True
                    except OSError as exc:
                        errors_list.append(f"env_probe:{ep}:{exc}")
        except OSError as exc:
            errors_list.append(f"env_probe_scan:{ed}:{exc}")
    return False

def _has_eligible_file_beneath(start_dirs, errors_list):
    def _on_probe_err(exc):
        errors_list.append(f"walk:{getattr(exc, 'filename', '')}:{exc}")

    for sd in start_dirs:
        for wdir, wdirs, wfiles in os.walk(sd, topdown=True, onerror=_on_probe_err):
            if os.path.exists(os.path.join(wdir, ".git")):
                if _repo_has_eligible_handoff(wdir, errors_list):
                    return True
                wdirs[:] = []
                continue
            wdirs[:] = [
                d for d in sorted(wdirs)
                if d not in IGNORED_DIRS
                and not d.startswith(".Trash")
                and not os.path.islink(os.path.join(wdir, d))
                and not should_ignore_path(os.path.join(wdir, d))
                and not should_ignore_path(os.path.realpath(os.path.join(wdir, d)))
            ]
            for wfn in wfiles:
                wfpath = os.path.join(wdir, wfn)
                if os.path.islink(wfpath):
                    continue
                abs_wfp = os.path.abspath(wfpath)
                if abs_wfp in emitted_paths:
                    continue
                real_wfp = os.path.realpath(abs_wfp)
                if should_ignore_path(abs_wfp) or should_ignore_path(real_wfp):
                    continue
                try:
                    if stat.S_ISREG(os.lstat(abs_wfp).st_mode):
                        return True
                except OSError as exc:
                    errors_list.append(f"file_probe:{abs_wfp}:{exc}")
    return False

def _emit_git_handoff(repo_dir, errors_list):
    global emitted, file_budget_exhausted
    repo_key = os.path.abspath(repo_dir)
    if repo_key in emitted_repos:
        return
    emitted_repos.add(repo_key)
    repo_name = os.path.basename(repo_dir)
    for doc in ("README.md", "AGENTS.md"):
        cand = os.path.join(repo_dir, doc)
        if not os.path.exists(cand) or os.path.islink(cand):
            continue
        abs_cand = os.path.abspath(cand)
        real_cand = os.path.realpath(cand)
        if should_ignore_path(cand) or should_ignore_path(real_cand):
            continue
        if abs_cand in emitted_paths:
            continue
        try:
            st = os.stat(cand)
            if not stat.S_ISREG(st.st_mode):
                continue
            if emitted >= max_files:
                file_budget_exhausted = True
                return
            priv = most_restrictive_privacy(
                classify_privacy(cand, st.st_size),
                classify_privacy(real_cand, st.st_size),
            )
            fhash = fast_hash(cand, st.st_size, priv, st.st_ino, st.st_mtime)
            unchanged = _is_unchanged(cand, fhash, priv)
            t_content = None
            if not unchanged:
                if priv == "keys_only":
                    t_content = redact_env(cand)
                elif priv == "standard":
                    t_content = _read_standard_text(cand)
            print(json.dumps({
                "file_path": cand,
                "device_id": str(st.st_dev),
                "inode": int(st.st_ino),
                "size_bytes": int(st.st_size),
                "mtime": float(st.st_mtime),
                "atime": float(st.st_atime),
                "privacy_level": priv,
                "file_hash": fhash,
                "unchanged": unchanged,
                "handoff_repo": repo_name,
                "text_content": t_content,
            }))
            emitted_paths.add(abs_cand)
            emitted += 1
        except (OSError, ValueError, UnicodeError) as exc:
            errors_list.append(f"handoff_doc:{cand}:{exc}")
            _probe_log.debug("Skipping handoff doc %s: %s", cand, exc)
    env_dirs = [repo_dir]
    proj_sub = os.path.join(repo_dir, "projects")
    if os.path.isdir(proj_sub) and not os.path.islink(proj_sub):
        try:
            for sub in sorted(os.listdir(proj_sub)):
                sp = os.path.join(proj_sub, sub)
                if os.path.isdir(sp) and not os.path.islink(sp):
                    env_dirs.append(sp)
        except OSError as exc:
            errors_list.append(f"env_dir_list:{proj_sub}:{exc}")
            _probe_log.debug("Skipping project env-dir scan under %s: %s", proj_sub, exc)
    for ed in env_dirs:
        try:
            for fn in sorted(os.listdir(ed)):
                low = fn.lower()
                if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
                    ep = os.path.join(ed, fn)
                    if not os.path.exists(ep) or os.path.islink(ep):
                        continue
                    abs_ep = os.path.abspath(ep)
                    real_ep = os.path.realpath(ep)
                    if should_ignore_path(ep) or should_ignore_path(real_ep):
                        continue
                    if abs_ep in emitted_paths:
                        continue
                    try:
                        st = os.stat(ep)
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        if emitted >= max_files:
                            file_budget_exhausted = True
                            return
                        priv = most_restrictive_privacy(
                            classify_privacy(ep, st.st_size),
                            classify_privacy(real_ep, st.st_size),
                        )
                        fhash = fast_hash(ep, st.st_size, priv, st.st_ino, st.st_mtime)
                        unchanged = _is_unchanged(ep, fhash, priv)
                        t_content = None
                        if not unchanged and priv == "keys_only":
                            t_content = redact_env(ep)
                        print(json.dumps({
                            "file_path": ep,
                            "device_id": str(st.st_dev),
                            "inode": int(st.st_ino),
                            "size_bytes": int(st.st_size),
                            "mtime": float(st.st_mtime),
                            "atime": float(st.st_atime),
                            "privacy_level": priv,
                            "file_hash": fhash,
                            "unchanged": unchanged,
                            "handoff_repo": None,
                            "text_content": t_content,
                        }))
                        emitted_paths.add(abs_ep)
                        emitted += 1
                    except (OSError, ValueError, UnicodeError) as exc:
                        errors_list.append(f"handoff_env:{ep}:{exc}")
                        _probe_log.debug("Skipping env file %s: %s", ep, exc)
        except OSError as exc:
            errors_list.append(f"env_scan:{ed}:{exc}")
            _probe_log.debug("Skipping env scan in %s: %s", ed, exc)

emitted = 0
depth_truncated = False
file_budget_exhausted = False
errors = []
resolved_roots = {}
seen_abs_roots = set()
emitted_repos = set()
emitted_paths = set()
pending_depth_dirs = []

for raw_r in roots:
    if file_budget_exhausted:
        break
    r = os.path.expanduser(raw_r)
    abs_r = os.path.abspath(r)
    resolved_roots[raw_r] = abs_r
    if abs_r in seen_abs_roots:
        continue
    seen_abs_roots.add(abs_r)
    try:
        root_st = os.lstat(abs_r)
    except FileNotFoundError:
        continue
    except OSError as exc:
        errors.append(f"root_stat:{abs_r}:{exc}")
        continue
    if stat.S_ISLNK(root_st.st_mode):
        continue
    real_r = os.path.realpath(abs_r)
    if should_ignore_path(abs_r) or should_ignore_path(real_r):
        continue
    if stat.S_ISREG(root_st.st_mode):
        if abs_r in emitted_paths:
            continue
        if emitted >= max_files:
            file_budget_exhausted = True
            break
        try:
            st = root_st
            priv = most_restrictive_privacy(
                classify_privacy(abs_r, st.st_size),
                classify_privacy(real_r, st.st_size),
            )
            parent_dir = os.path.dirname(abs_r)
            base_name = os.path.basename(abs_r)
            handoff_repo = None
            if (
                base_name in ("README.md", "AGENTS.md")
                and os.path.exists(os.path.join(parent_dir, ".git"))
            ):
                handoff_repo = os.path.basename(parent_dir)
            fhash = fast_hash(abs_r, st.st_size, priv, st.st_ino, st.st_mtime)
            unchanged = _is_unchanged(abs_r, fhash, priv)
            text_content = None
            if not unchanged:
                if priv == "keys_only":
                    text_content = redact_env(abs_r)
                elif priv == "standard":
                    text_content = _read_standard_text(abs_r)
            print(json.dumps({
                "file_path": abs_r,
                "device_id": str(st.st_dev),
                "inode": int(st.st_ino),
                "size_bytes": int(st.st_size),
                "mtime": float(st.st_mtime),
                "atime": float(st.st_atime),
                "privacy_level": priv,
                "file_hash": fhash,
                "unchanged": unchanged,
                "handoff_repo": handoff_repo,
                "text_content": text_content,
            }))
            emitted_paths.add(abs_r)
            emitted += 1
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(f"file:{abs_r}:{exc}")
        continue
    if not stat.S_ISDIR(root_st.st_mode):
        continue

    enclosing_repo = _find_enclosing_git_root(abs_r)
    if enclosing_repo is not None and enclosing_repo != abs_r:
        _emit_git_handoff(enclosing_repo, errors)
        continue

    base_depth = abs_r.rstrip("/").count("/")
    def _on_walk_error(exc):
        errors.append(f"walk:{getattr(exc, 'filename', '')}:{exc}")

    for cur_dir, dirnames, filenames in os.walk(abs_r, topdown=True, onerror=_on_walk_error):
        if file_budget_exhausted:
            break
        cur_depth = cur_dir.rstrip("/").count("/") - base_depth
        if os.path.exists(os.path.join(cur_dir, ".git")):
            _emit_git_handoff(cur_dir, errors)
            dirnames[:] = []
            continue

        eligible_dirs = [
            d for d in sorted(dirnames)
            if d not in IGNORED_DIRS
            and not d.startswith(".Trash")
            and not os.path.islink(os.path.join(cur_dir, d))
            and not should_ignore_path(os.path.join(cur_dir, d))
            and not should_ignore_path(os.path.realpath(os.path.join(cur_dir, d)))
        ]
        if cur_depth >= max_depth:
            if eligible_dirs:
                pending_depth_dirs.extend(os.path.join(cur_dir, d) for d in eligible_dirs)
            dirnames[:] = []
        else:
            dirnames[:] = eligible_dirs

        for fname in sorted(filenames):
            fpath = os.path.join(cur_dir, fname)
            if os.path.islink(fpath):
                continue
            abs_fpath = os.path.abspath(fpath)
            real_fpath = os.path.realpath(abs_fpath)
            if should_ignore_path(abs_fpath) or should_ignore_path(real_fpath):
                continue
            if abs_fpath in emitted_paths:
                continue
            try:
                st = os.lstat(abs_fpath)
                if not stat.S_ISREG(st.st_mode):
                    continue
                if emitted >= max_files:
                    file_budget_exhausted = True
                    break
                priv = most_restrictive_privacy(
                    classify_privacy(abs_fpath, st.st_size),
                    classify_privacy(real_fpath, st.st_size),
                )
                fhash = fast_hash(abs_fpath, st.st_size, priv, st.st_ino, st.st_mtime)
                unchanged = _is_unchanged(abs_fpath, fhash, priv)
                t_content = None
                if not unchanged:
                    if priv == "keys_only":
                        t_content = redact_env(abs_fpath)
                    elif priv == "standard":
                        t_content = _read_standard_text(abs_fpath)
                print(json.dumps({
                    "file_path": abs_fpath,
                    "device_id": str(st.st_dev),
                    "inode": int(st.st_ino),
                    "size_bytes": int(st.st_size),
                    "mtime": float(st.st_mtime),
                    "atime": float(st.st_atime),
                    "privacy_level": priv,
                    "file_hash": fhash,
                    "unchanged": unchanged,
                    "handoff_repo": None,
                    "text_content": t_content,
                }))
                emitted_paths.add(abs_fpath)
                emitted += 1
            except (OSError, ValueError, UnicodeError) as exc:
                errors.append(f"file:{abs_fpath}:{exc}")
                continue

if not file_budget_exhausted and pending_depth_dirs:
    if _has_eligible_file_beneath(pending_depth_dirs, errors):
        depth_truncated = True

truncated = depth_truncated or file_budget_exhausted
if emit_meta:
    print(json.dumps({
        "__krusch_fs_meta__": True,
        "complete": (not truncated and not errors),
        "truncated": truncated,
        "errors": errors,
        "resolved_roots": resolved_roots,
    }))
'''

IGNORED_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "mcp_env",
    "site-packages", "dist-packages",
    "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
    ".next", ".nuxt", ".cache", ".ingested", "overlay2", "Trash", ".Trash",
    ".local", ".mozilla", ".npm", ".cargo", ".rustup", ".ollama",
    ".docker", "snap", ".vscode", ".cursor", ".gemini"
}
IGNORED_PATH_PREFIXES = ("/proc", "/sys", "/dev", "/run", "/var/lib/docker")
VAULT_NAMES = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "shadow", "gshadow", "master.key", "Cookies", "Login Data"}
VAULT_EXTS = {".pem", ".key", ".p12", ".pfx", ".kdbx", ".keystore"}
TEXT_EXTS = {
    ".md", ".txt", ".rst", ".service", ".timer", ".socket", ".target", ".mount",
    ".conf", ".ini", ".toml", ".yaml", ".yml", ".json", ".sh", ".csv",
    ".py", ".js", ".sql", ".log"
}

_SCANNER_IGNORED_DIRS = IGNORED_DIRS
_SCANNER_IGNORED_PREFIXES = IGNORED_PATH_PREFIXES
_SCANNER_VAULT_NAMES = VAULT_NAMES
_SCANNER_VAULT_EXTS = VAULT_EXTS
_SCANNER_TEXT_EXTS = TEXT_EXTS


def should_ignore_path(path_str: str) -> bool:
    """Validate and check whether a filesystem path should be ignored by the fleet scanner."""
    if not isinstance(path_str, str) or not path_str.strip():
        raise ValueError("path_str must be a non-empty string")
    norm = os.path.abspath(path_str)
    bname = os.path.basename(norm)
    if (
        bname.startswith((".lock.", ".~lock.", "~$"))
        or bname.endswith((".swp", ".tmp", ".part", ".crdownload"))
        or bname in (".DS_Store", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "Cargo.lock", "poetry.lock", "uv.lock", "bun.lockb")
    ):
        return True
    for prefix in IGNORED_PATH_PREFIXES:
        if norm == prefix or norm.startswith(prefix + "/"):
            return True
    for part in Path(norm).parts:
        if part in IGNORED_DIRS or part.endswith(("_venv", "-venv", "_env", "-env")):
            return True
    if os.path.isdir(norm) and os.path.isfile(os.path.join(norm, "pyvenv.cfg")):
        return True
    return False


def classify_privacy(fpath: str, size_b: int) -> str:
    """Validate inputs and classify a file path into its 3-Zone Privacy Shield tier."""
    if not isinstance(fpath, str) or not fpath.strip():
        raise ValueError("fpath must be a string")
    if isinstance(size_b, bool) or not isinstance(size_b, (int, float)) or size_b < 0:
        raise ValueError("size_b must be numeric")
    size_b = int(size_b)
    norm = fpath.replace("\\", "/").strip()
    name = posixpath.basename(norm)
    low = name.lower()
    ext = posixpath.splitext(low)[1]
    if name in VAULT_NAMES or ext in VAULT_EXTS:
        return "vault_locked"
    parts = [p.lower() for p in norm.split("/") if p]
    if ".ssh" in parts and not (low in ("config", "known_hosts") or low.endswith(".pub")):
        return "vault_locked"
    if ".gnupg" in parts:
        return "vault_locked"
    if low == ".env" or low.startswith(".env.") or low.endswith(".env") or "credentials" in low or "secret" in low:
        return "keys_only"
    if size_b > 256 * 1024 or (ext not in TEXT_EXTS and name not in ("fstab", "hosts", "hostname", "crontab")):
        return "metadata_only"
    return "standard"


REMOTE_SCANNER_SCRIPT_TEMPLATE = _REMOTE_SCANNER_SCRIPT_BODY.replace(
    "__SCANNER_HELPERS__",
    f"{inspect.getsource(should_ignore_path)}\n{inspect.getsource(classify_privacy)}",
)


def probe_node_ssh(node_name: str, timeout_sec: float = 2.0, fleet_map: Optional[Dict[str, Dict[str, Any]]] = None) -> Optional[str]:
    """Return the first responsive SSH target for a fleet node within a total monotonic deadline, or None."""
    nodes = fleet_map if fleet_map is not None else load_fleet_nodes()
    node_cfg = nodes.get(node_name)
    if not node_cfg or node_cfg.get("local"):
        return None
    deadline = time.monotonic() + max(0.0, float(timeout_sec))
    for target in node_cfg.get("ssh_targets", []):
        if not target or not isinstance(target, str):
            continue
        clean_target = target.strip()
        if not clean_target or clean_target.startswith("-"):
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        connect_timeout = max(1, int(math.ceil(remaining)))
        try:
            res = subprocess.run(
                [
                    "ssh",
                    "-o", "BatchMode=yes",
                    "-o", f"ConnectTimeout={connect_timeout}",
                    "-o", "StrictHostKeyChecking=accept-new",
                    "--",
                    clean_target,
                    "true",
                ],
                capture_output=True,
                timeout=remaining,
            )
            if res.returncode == 0:
                return clean_target
        except FileNotFoundError:
            return None
        except (subprocess.TimeoutExpired, OSError):
            continue
    return None


def stream_remote_node_entries(
    ssh_target: str,
    roots: List[str],
    known_hashes: Dict[str, str],
    max_depth: int = 3,
    max_files: int = 400,
    timeout_sec: int = 25,
    known_privacy: Optional[Dict[str, str]] = None,
) -> RemoteScanResult:
    """Execute the zero-dependency scanner over SSH stdin (`python3 -`) and return streamed file entries."""
    if not ssh_target or not isinstance(ssh_target, str) or ssh_target.strip().startswith("-"):
        raise ValueError(f"Invalid ssh_target: {ssh_target!r}")
    clean_target = ssh_target.strip()
    payload_obj: Dict[str, Any] = {
        "roots": roots,
        "known_hashes": known_hashes,
        "max_depth": max_depth,
        "max_files": max_files,
        "emit_meta": True,
    }
    if known_privacy is not None:
        payload_obj["known_privacy"] = known_privacy
    payload_json_literal = json.dumps(json.dumps(payload_obj))
    script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace("__PAYLOAD_JSON_STR__", payload_json_literal)
    res = subprocess.run(
        [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=3",
            "--",
            clean_target,
            "python3",
            "-",
        ],
        input=script_code,
        text=True,
        capture_output=True,
        timeout=timeout_sec,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"Remote scan failed (rc={res.returncode}): {(res.stderr or '').strip()[:240]}"
        )
    entries: List[Dict[str, Any]] = []
    meta_seen = False
    complete = False
    truncated = False
    errors: List[str] = []
    resolved_roots: Dict[str, str] = {}
    for line in (res.stdout or "").splitlines():
        line_s = line.strip()
        if not line_s:
            continue
        if not line_s.startswith("{"):
            errors.append(f"non_json_line:{line_s[:120]}")
            continue
        try:
            obj = json.loads(line_s)
        except (ValueError, TypeError) as exc:
            errors.append(f"malformed_json:{exc}")
            continue
        if isinstance(obj, dict) and obj.get("__krusch_fs_meta__") is True:
            meta_seen = True
            raw_truncated = obj.get("truncated")
            raw_complete = obj.get("complete")
            if isinstance(raw_truncated, bool):
                truncated = raw_truncated
            else:
                errors.append(f"invalid_meta_truncated:{raw_truncated!r}")
                truncated = False
            if isinstance(raw_complete, bool):
                complete = raw_complete
            else:
                errors.append(f"invalid_meta_complete:{raw_complete!r}")
                complete = False
            meta_errors = obj.get("errors")
            if isinstance(meta_errors, list):
                errors.extend(str(e) for e in meta_errors)
            elif meta_errors is not None:
                errors.append(f"invalid_meta_errors:{type(meta_errors).__name__}")
            meta_roots = obj.get("resolved_roots")
            if isinstance(meta_roots, dict):
                resolved_roots.update({str(k): str(v) for k, v in meta_roots.items()})
            elif meta_roots is not None:
                errors.append(f"invalid_meta_resolved_roots:{type(meta_roots).__name__}")
            continue
        if not _is_valid_remote_entry(obj):
            errors.append(f"invalid_entry:{line_s[:120]}")
            continue
        entries.append(obj)
    if not meta_seen or errors or truncated:
        complete = False
    return RemoteScanResult(
        entries,
        complete=complete,
        truncated=truncated,
        errors=errors,
        resolved_roots=resolved_roots,
    )
