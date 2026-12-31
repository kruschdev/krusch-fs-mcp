"""
KruschFS Core Engine & Multi-Node Fleet Client (client.py)
==========================================================
Implements:
1. In-place OS Pointer Indexing via KruschNexus (`parse_os_file_with_nexus` + `chunk_document_pages`)
2. Multi-Node Fleet SSH Streaming (`sync_fleet` / `scan_remote_node`) across configured fleet hosts
3. O(1) Inode Move / Rename Tracking (preserving `FSPage` and `PageMemory` records across moves)
4. Per-Page SHA-256 (`page_hash`) Delta Re-Indexing & Page-Granular Memory Drift Detection
5. Write-Through Page Memory Pinning (`remember_on_page`) with `INV-12` Verbatim Span Verification
6. Hybrid RRF Search (`page_memories` + `fs_chunks`) with Dual-Clock Recency Decay and `host_node` filtering
"""

import hashlib
import inspect
import os
import posixpath
import re
import json
import logging
import math
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass, is_dataclass
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Union, Tuple

import sys
from sqlalchemy import func, text, tuple_
from sqlalchemy.engine import make_url
from . import config as fs_config

logger = logging.getLogger("krusch_fs.client")

try:
    from krusch_nexus import chunk_document_pages, format_citation
except ImportError:
    _nexus_candidates = [
        os.getenv("KRUSCH_NEXUS_PATH"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))), "krusch-nexus", "src"),
        "/home/agent/homelab/projects/krusch-nexus/src",
        os.path.expanduser("~/homelab/projects/krusch-nexus/src"),
    ]
    for _cand in _nexus_candidates:
        if _cand and os.path.isdir(_cand) and _cand not in sys.path:
            sys.path.insert(0, _cand)
            break
    try:
        from krusch_nexus import chunk_document_pages, format_citation
    except ImportError:
        from .shield import format_citation  # type: ignore[assignment]

        @dataclass
        class _FallbackChunk:
            text: str
            pdf_page: Optional[int] = None
            printed_page: Optional[str] = None
            locator: Optional[str] = None
            header: Optional[str] = None
            char_start: Optional[int] = None
            char_end: Optional[int] = None
            source_hash: str = ""
            bbox: Optional[List[float]] = None

        def chunk_document_pages(  # type: ignore[misc]
            pages,
            filename: str,
            file_hash: str,
            max_chars: int = 1800,
            overlap_chars: int = 150,
            **_: Any,
        ) -> List[_FallbackChunk]:
            _ = (filename, file_hash)
            chunks: List[_FallbackChunk] = []
            max_len = max(100, int(max_chars))
            overlap = max(0, min(int(overlap_chars), max_len // 2))
            for idx, page_data in enumerate(pages, start=1):
                raw_text = getattr(page_data, "text", "") or ""
                if not raw_text.strip():
                    continue
                p_idx = getattr(page_data, "index", None) or idx
                pdf_p = getattr(page_data, "pdf_page", None) or p_idx
                printed_p = getattr(page_data, "printed_page", None)
                locator = getattr(page_data, "locator", None)
                struct_loc = getattr(page_data, "structured_locator", None)
                header = locator or (struct_loc.header if struct_loc else f"Page {p_idx}")
                total_len = len(raw_text)
                pos = 0
                while pos < total_len:
                    end = min(total_len, pos + max_len)
                    if end < total_len:
                        split_at = raw_text.rfind("\n", pos + max_len // 2, end)
                        if split_at < 0:
                            split_at = raw_text.rfind(" ", pos + max_len // 2, end)
                        if split_at > pos:
                            end = split_at
                    piece = raw_text[pos:end]
                    if piece.strip():
                        c_hash = hashlib.sha256(piece.encode("utf-8", errors="replace")).hexdigest()
                        chunks.append(
                            _FallbackChunk(
                                text=piece,
                                pdf_page=pdf_p,
                                printed_page=printed_p,
                                locator=locator,
                                header=header,
                                char_start=pos,
                                char_end=end,
                                source_hash=c_hash,
                                bbox=None,
                            )
                        )
                    if end >= total_len:
                        break
                    next_pos = max(pos + 1, end - overlap)
                    pos = next_pos
            return chunks

from .models import (
    KruschFSConfig,
    WorkspaceZone,
    PrivacyLevel,
    PageMemoryItem,
    PageView,
    PageTreeNode,
    FilePageTree,
    PageSearchHit,
    FileLocationHit,
    SyncReport,
    FleetNodeSyncResult,
    FleetSyncReport,
)
from .store import (
    create_db_session_factory,
    pack_float32_vector,
    resolve_stored_vector,
    build_fts5_match_query,
    encode_inode_for_db,
    decode_inode_from_db,
    FSWatchRoot,
    FSFile,
    FSPage,
    FSChunk,
    PageMemory,
)
from .shield import (
    compute_fast_file_hash,
    compute_page_hash,
    should_ignore_path,
    is_git_repo_root,
    classify_workspace_zone,
    classify_privacy_level,
    most_restrictive_privacy_level,
    parse_os_file_with_nexus,
    parse_remote_text_with_nexus,
    scan_for_secret_leak,
)
from .embeddings import (
    embed_text,
    embed_batch,
    canonical_embed_model_tag,
    calibrate_query_similarity,
    fast_unit_dot,
    cosine_similarity,
)
from .fleet import load_fleet_nodes, probe_node_ssh, stream_remote_node_entries

QUERY_TOKEN_RE = re.compile(r"[a-z0-9_\.\-]{2,}")
UNATTESTED_TOKEN_RE = re.compile(r"[A-Za-z0-9_]{3,}")
UNATTESTED_STOPWORDS = {
    "the", "and", "for", "with", "from", "that", "this", "what", "where",
    "when", "which", "who", "how", "why", "into", "onto", "over", "under",
    "about", "all", "any", "are", "was", "were", "has", "have", "had",
    "does", "did", "can", "will", "not", "file", "files", "page", "pages",
    "node", "nodes", "find", "show", "list", "search",
}


def compute_unattested_query_terms(query: str, hits: List[PageSearchHit]) -> List[str]:
    """
    Identify non-stopword query terms (`len >= 3`) absent from all returned hits'
    filenames, paths, headers, snippets, and attached `page_memories` (`INV-FS-BUDGET-04`).
    """
    if not query or not query.strip():
        return []
    candidate_terms: List[str] = []
    seen = set()
    for tok in UNATTESTED_TOKEN_RE.findall(query):
        low = tok.lower()
        if low in UNATTESTED_STOPWORDS or low.isdigit() or low in seen:
            continue
        seen.add(low)
        candidate_terms.append(tok)
    if not candidate_terms:
        return []
    if not hits:
        return candidate_terms

    parts: List[str] = []
    for h in hits:
        parts.append(
            f"{h.host_node or ''} {h.file_name or ''} {h.file_path or ''} "
            f"{h.header or ''} {h.locator or ''} {h.citation or ''} {h.snippet or ''}"
        )
        for m in h.page_memories or []:
            parts.append(
                f"{m.memory_key or ''} {m.memory_content or ''} "
                f"{m.quoted_sentence or ''} {m.locator or ''}"
            )
    haystack = " ".join(parts).lower()
    unattested: List[str] = []
    for tok in candidate_terms:
        low = tok.lower()
        if low in haystack:
            continue
        if len(low) >= 5 and low.endswith("s") and not low.endswith("ss") and low[:-1] in haystack:
            continue
        unattested.append(tok)
    return unattested


class InvalidPageNumberError(ValueError):
    """Raised when page_number cannot be parsed as a valid integer."""


class PageNumberOutOfRangeError(ValueError):
    """Raised when page_number is less than 1 (1-based page index required)."""


def _validate_page_number(page_number: object) -> int:
    """Validate that page_number is a numeric integer >= 1 (1-based page index)."""
    if isinstance(page_number, bool):
        raise InvalidPageNumberError(f"Invalid page_number '{page_number}': must be a numeric integer.")
    if isinstance(page_number, int):
        parsed = page_number
    elif isinstance(page_number, float):
        if not math.isfinite(page_number) or not page_number.is_integer():
            raise InvalidPageNumberError(f"Invalid page_number '{page_number}': must be an exact integer.")
        parsed = int(page_number)
    elif isinstance(page_number, str):
        raw = page_number.strip()
        if not raw or not re.fullmatch(r"[+-]?\d+", raw):
            raise InvalidPageNumberError(f"Invalid page_number '{page_number}': must be a numeric integer.")
        try:
            parsed = int(raw)
        except ValueError as exc:
            raise InvalidPageNumberError(f"Invalid page_number '{page_number}': must be a numeric integer.") from exc
    else:
        raise InvalidPageNumberError(f"Invalid page_number '{page_number}': must be a numeric integer.")
    if parsed < 1:
        raise PageNumberOutOfRangeError(f"page_number must be >= 1 (1-based page index), got {parsed}.")
    if parsed > 9_223_372_036_854_775_807:
        raise PageNumberOutOfRangeError(
            f"page_number must be <= 9223372036854775807 (signed 64-bit integer max), got {parsed}."
        )
    return parsed


def _union_overlapping_blocks_bbox(
    blocks_json: Optional[str],
    chunk_text: Optional[str],
    page_text: Optional[str] = None,
    char_start: Optional[int] = None,
    char_end: Optional[int] = None,
) -> Optional[str]:
    if not blocks_json or not chunk_text:
        return None
    target = chunk_text.strip()
    if not target:
        return None
    try:
        blocks = json.loads(blocks_json)
    except Exception:
        return None
    if not isinstance(blocks, list):
        return None

    matched_bboxes: List[Tuple[float, float, float, float]] = []

    def _parse_xywh(raw_bbox: Any) -> Optional[Tuple[float, float, float, float]]:
        if not raw_bbox or not isinstance(raw_bbox, (list, tuple)) or len(raw_bbox) < 4:
            return None
        try:
            x, y, w, h = (
                float(raw_bbox[0]),
                float(raw_bbox[1]),
                float(raw_bbox[2]),
                float(raw_bbox[3]),
            )
        except (TypeError, ValueError):
            return None
        if not all(math.isfinite(v) for v in (x, y, w, h)):
            return None
        return (x, y, w, h)

    use_intervals = (
        isinstance(page_text, str)
        and bool(page_text)
        and char_start is not None
        and char_end is not None
        and char_end > char_start
    )
    if use_intervals:
        assert page_text is not None and char_start is not None and char_end is not None
        cursor = 0
        interval_matched: List[Tuple[float, float, float, float]] = []
        def _find_block_span(b_text: str, start_at: int) -> Tuple[int, int]:
            """Find earliest whitespace-equivalent span of b_text starting at start_at."""
            words = b_text.split()
            if not words:
                return (-1, -1)
            norm_pat = r"\s+".join(map(re.escape, words))
            if len(words) == 1 and len(words[0]) <= 3 and re.fullmatch(r"\w+", words[0]):
                norm_pat = rf"(?<!\w){norm_pat}(?!\w)"
            m = re.search(norm_pat, page_text[start_at:])
            if m is not None:
                return (start_at + m.start(), start_at + m.end())
            return (-1, -1)

        for b in blocks:
            if not isinstance(b, dict):
                continue
            raw_b_text = b.get("text") or ""
            b_text = raw_b_text.strip()
            if not b_text:
                continue
            pos, end_pos = _find_block_span(b_text, cursor)
            if pos < 0:
                # Out-of-order block fallback: accept only if unique across page_text
                alt_pos, alt_end = _find_block_span(b_text, 0)
                if alt_pos >= 0:
                    second_pos, _ = _find_block_span(b_text, alt_end)
                    if second_pos < 0:
                        pos, end_pos = alt_pos, alt_end
                if pos < 0:
                    continue
            else:
                cursor = end_pos
            if pos < char_end and end_pos > char_start:
                parsed = _parse_xywh(b.get("bbox"))
                if parsed is not None:
                    interval_matched.append(parsed)
        matched_bboxes = interval_matched

    if not matched_bboxes and not use_intervals:
        norm_target = " ".join(target.split())
        for b in blocks:
            if not isinstance(b, dict):
                continue
            b_text = (b.get("text") or "").strip()
            if not b_text:
                continue
            norm_b = " ".join(b_text.split())
            if b_text in target or target in b_text or norm_b in norm_target or norm_target in norm_b:
                parsed = _parse_xywh(b.get("bbox"))
                if parsed is not None:
                    matched_bboxes.append(parsed)

    if not matched_bboxes:
        return None
    min_x = min(x for x, _, _, _ in matched_bboxes)
    min_y = min(y for _, y, _, _ in matched_bboxes)
    max_r = max(x + w for x, _, w, _ in matched_bboxes)
    max_b = max(y + h for _, y, _, h in matched_bboxes)
    return json.dumps(
        [
            round(min_x, 2),
            round(min_y, 2),
            round(max_r - min_x, 2),
            round(max_b - min_y, 2),
        ]
    )


def _match_quote_bbox(blocks_json: Optional[str], quote: Optional[str]) -> Optional[str]:
    if not blocks_json or not quote:
        return None
    try:
        blocks = json.loads(blocks_json)
        for b in blocks:
            b_text = b.get("text", "")
            if quote in b_text and b.get("bbox"):
                return json.dumps(b["bbox"])
    except Exception:
        return None
    return None


def _tombstone_file_path(file_path: str, file_id: int) -> str:
    suffix = f"#replaced:{file_id}:{int(time.time() * 1000)}"
    max_prefix = max(0, 1024 - len(suffix))
    return f"{file_path[:max_prefix]}{suffix}"


_TOMBSTONE_RE = re.compile(r"#replaced:\d+:\d+$")

_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:password|passwd|pwd|passphrase|token|access_token|refresh_token|id_token|auth_token|session_token|secret|client_secret|api_key|private_key|sslpassword)=)[^&#\s]*",
    flags=re.IGNORECASE,
)


def _redact_url_query_secrets(url_str: str) -> str:
    """Mask secret-bearing URL query parameters case-insensitively."""
    if not url_str:
        return url_str
    return _URL_QUERY_SECRET_RE.sub(r"\1<redacted>", url_str)


def format_public_status(status_dict: Dict[str, Any]) -> Dict[str, Any]:
    """Return a status dictionary safe for external CLI/MCP output (masks SQLite paths and URL secrets)."""
    out = dict(status_dict)
    raw_db_url = out.get("db_url")
    if isinstance(raw_db_url, str):
        if raw_db_url.lower().startswith("sqlite"):
            out["db_url"] = "sqlite://<redacted-path>"
        else:
            out["db_url"] = _redact_url_query_secrets(raw_db_url)
    return out


def _normalize_roots(
    scanned_roots: Optional[List[str]],
    resolved_roots: Optional[Dict[str, str]] = None,
    *,
    use_posix: bool = False,
) -> List[str]:
    if not scanned_roots:
        return []
    norm_roots: List[str] = []
    r_map = resolved_roots or {}
    path_mod = posixpath if use_posix else os.path
    for r in scanned_roots:
        if not r:
            continue
        r_abs = r_map.get(r) or r_map.get(r.rstrip("/"))
        if not r_abs and path_mod.isabs(r):
            r_abs = r
        if not r_abs:
            continue
        r_norm = path_mod.normpath(r_abs)
        if r_norm not in norm_roots:
            norm_roots.append(r_norm)
    return norm_roots


def _is_under_roots(
    fpath: str,
    canonical_roots: List[str],
    *,
    use_posix: bool = False,
) -> bool:
    if not canonical_roots:
        return False
    path_mod = posixpath if use_posix else os.path
    f_norm = path_mod.normpath(fpath)
    for nr in canonical_roots:
        if nr == "/":
            if f_norm.startswith("/"):
                return True
        elif f_norm == nr or f_norm.startswith(nr + "/"):
            return True
    return False


def _glob_to_regex(pattern: str) -> re.Pattern:
    """Compile a case-insensitive glob pattern where * and ? never cross '/' boundaries."""
    parts: List[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if i + 1 < n and pattern[i + 1] == "*":
                if i + 2 < n and pattern[i + 2] == "/":
                    parts.append("(?:.*/)?")
                    i += 3
                    continue
                parts.append(".*")
                i += 2
                continue
            parts.append("[^/]*")
            i += 1
        elif ch == "?":
            parts.append("[^/]")
            i += 1
        elif ch == "[":
            j = i + 1
            if j < n and pattern[j] == "!":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(r"\[")
                i += 1
                continue
            stuff = pattern[i + 1 : j]
            if not stuff:
                parts.append(r"\[\]")
                i = j + 1
                continue
            negated = False
            if stuff[0] == "!":
                negated = True
                stuff = stuff[1:]
            esc_stuff = stuff.replace("\\", r"\\")
            if esc_stuff.startswith("]"):
                esc_stuff = r"\]" + esc_stuff[1:]
            elif esc_stuff.startswith("^") and not negated:
                esc_stuff = r"\^" + esc_stuff[1:]
            class_expr = f"(?!\\/)[^{esc_stuff}]" if negated else f"(?!\\/)[{esc_stuff}]"
            try:
                re.compile(class_expr, flags=re.IGNORECASE)
                parts.append(class_expr)
            except re.error:
                parts.append(re.escape(pattern[i : j + 1]))
            i = j + 1
        else:
            parts.append(re.escape(ch))
            i += 1
    parts.append("$")
    return re.compile("".join(parts), flags=re.IGNORECASE)


def _primary_stem_token(tok: str) -> str:
    t = tok.lower()
    if len(t) >= 5 and t.endswith("ies"):
        return t[:-3] + "y"
    if len(t) >= 6 and t.endswith("ing"):
        base = t[:-3]
        if len(base) >= 3 and base[-1] == base[-2] and base[-1] not in "lsz":
            base = base[:-1]
        return base
    if len(t) >= 5 and t.endswith("ed"):
        base = t[:-2]
        if len(base) >= 3 and base[-1] == base[-2] and base[-1] not in "lsz":
            base = base[:-1]
        return base
    if len(t) >= 5 and t.endswith(("sses", "shes", "ches", "xes", "zes")):
        return t[:-2]
    if len(t) >= 4 and t.endswith("s") and not t.endswith("ss"):
        return t[:-1]
    return t


def _simple_stem_token(tok: str) -> str:
    stem = _primary_stem_token(tok)
    if len(stem) >= 5 and stem.endswith("e") and not stem.endswith(("ee", "ye", "oe")):
        return stem[:-1]
    return stem


class KruschFSClient:
    """Canonical client for the KruschFS OS & Page-Anchored Memory engine."""

    def __init__(self, config: Optional[KruschFSConfig] = None):
        self.config = config or KruschFSConfig()
        self._is_sqlite = (self.config.db_url or "").strip().lower().startswith("sqlite")
        self._vec_cache: "OrderedDict[tuple, Any]" = OrderedDict()
        self._vec_cache_lock = threading.Lock()
        self._vec_cache_max = 16384
        self.engine, self.SessionLocal = create_db_session_factory(self.config.db_url)

    @classmethod
    def from_env(cls) -> "KruschFSClient":
        return cls(KruschFSConfig())

    def _resolve_node(self, host_node: Optional[str]) -> str:
        if not host_node or not host_node.strip() or host_node.strip().lower() == "all":
            return self.config.host_node
        return host_node.strip()

    def _active_model_tag(self) -> str:
        return canonical_embed_model_tag(self.config.embed_backend, self.config.embed_model)

    def _embed(self, text_val: str, mode: str = "document") -> Optional[List[float]]:
        return embed_text(
            text=text_val,
            backend=self.config.embed_backend,
            ollama_url=self.config.ollama_url,
            model=self.config.embed_model,
            dim=self.config.embed_dim,
            mode=mode,
            domain="fs",
        )

    def _embed_batch(self, texts: List[str], mode: str = "document") -> List[Optional[List[float]]]:
        return embed_batch(
            texts=texts,
            backend=self.config.embed_backend,
            ollama_url=self.config.ollama_url,
            model=self.config.embed_model,
            dim=self.config.embed_dim,
            mode=mode,
            domain="fs",
        )

    def _encode_vector_columns(
        self, vec: Optional[List[float]]
    ) -> Tuple[Optional[List[float]], Optional[bytes], Optional[str]]:
        if vec is None:
            return None, None, None
        blob = pack_float32_vector(vec, dim=self.config.embed_dim)
        if blob is None:
            return None, None, None
        tag = self._active_model_tag()
        if self._is_sqlite:
            return None, blob, tag
        return vec, blob, tag

    def _resolve_cached_vec(
        self,
        table_tag: str,
        row_id: int,
        anchor_hash: str,
        blob: Optional[bytes],
        legacy_emb: Any,
        row_model: Optional[str],
        expected_tag: str,
    ):
        if blob is None and legacy_emb is None:
            return None
        cache_key = (table_tag, row_id, anchor_hash, row_model or "", expected_tag)
        with self._vec_cache_lock:
            cached = self._vec_cache.get(cache_key)
            if cached is not None:
                self._vec_cache.move_to_end(cache_key)
                return cached
        resolved = resolve_stored_vector(
            embedding_blob=blob,
            legacy_embedding=legacy_emb,
            row_embed_model=row_model,
            expected_model_tag=expected_tag,
            dim=self.config.embed_dim,
        )
        if resolved is not None:
            with self._vec_cache_lock:
                self._vec_cache[cache_key] = resolved
                self._vec_cache.move_to_end(cache_key)
                while len(self._vec_cache) > self._vec_cache_max:
                    self._vec_cache.popitem(last=False)
        return resolved

    @staticmethod
    def _memory_to_item(
        mem: PageMemory,
        file_path: str,
        current_page_hash: Optional[str] = None,
        host_node: Optional[str] = None,
    ) -> PageMemoryItem:
        resolved_node = fs_config.get_host_node(mem, host_node)
        bbox_val = None
        if mem.bbox:
            try:
                bbox_val = json.loads(mem.bbox) if isinstance(mem.bbox, str) else list(mem.bbox)
            except (json.JSONDecodeError, TypeError) as exc:
                logger.error("BBox deserialization failed", exc_info=exc)
                bbox_val = None
        is_drifted_bool = bool(mem.is_drifted)
        return PageMemoryItem(
            id=mem.id,
            host_node=resolved_node,
            file_id=mem.file_id,
            file_path=file_path,
            workspace=mem.workspace,
            page_number=mem.page_number,
            printed_page=mem.printed_page,
            category=mem.category,
            memory_key=mem.memory_key,
            memory_content=mem.memory_content,
            quoted_sentence=mem.quoted_sentence,
            citation=mem.citation,
            locator=mem.locator,
            bbox=bbox_val,
            char_start=mem.char_start,
            char_end=mem.char_end,
            anchor_page_hash=mem.anchor_page_hash,
            current_page_hash=current_page_hash if current_page_hash is not None else mem.anchor_page_hash,
            is_drifted=is_drifted_bool,
            drift_status="STALE_DRIFT" if is_drifted_bool else "VALID",
            created_at=mem.created_at.isoformat() if mem.created_at else None,
        )

    def _update_citations_on_rename(self, db, fs_file: FSFile, old_name: str, new_name: str):
        rename_prefix = bool(old_name and old_name != new_name)
        for p in db.query(FSPage).filter(FSPage.file_id == fs_file.id).all():
            if rename_prefix and p.citation and p.citation.startswith(old_name):
                p.citation = new_name + p.citation[len(old_name):]
            p.workspace = fs_file.workspace
        for c in db.query(FSChunk).filter(FSChunk.file_id == fs_file.id).all():
            if rename_prefix and c.citation and c.citation.startswith(old_name):
                c.citation = new_name + c.citation[len(old_name):]
            c.workspace = fs_file.workspace
        for m in db.query(PageMemory).filter(PageMemory.file_id == fs_file.id).all():
            if rename_prefix and m.citation and m.citation.startswith(old_name):
                m.citation = new_name + m.citation[len(old_name):]
            m.workspace = fs_file.workspace

    def _soft_delete_file_row(
        self,
        db,
        fs_file: FSFile,
        _report: Optional[SyncReport] = None,
        tombstone: bool = False,
    ) -> None:
        fs_file.is_deleted = True
        fs_file.updated_at = datetime.now(timezone.utc)
        if tombstone:
            fs_file.file_path = _tombstone_file_path(fs_file.file_path, fs_file.id)
        db.query(FSChunk).filter(FSChunk.file_id == fs_file.id).delete()
        for mem in db.query(PageMemory).filter(PageMemory.file_id == fs_file.id).all():
            if not mem.is_drifted:
                mem.is_drifted = True
                if _report is not None:
                    _report.memories_flagged_drifted += 1
            else:
                mem.is_drifted = True

    def _precheck_local_page_bounds(
        self,
        node_name: str,
        abs_path: str,
        start_page: int,
        end_page: Optional[int] = None,
    ) -> None:
        if node_name != self.config.host_node:
            return
        db = self.SessionLocal()
        try:
            existing = (
                db.query(FSFile)
                .filter(
                    FSFile.host_node == node_name,
                    FSFile.file_path == abs_path,
                    FSFile.is_deleted == False,  # noqa: E712
                )
                .first()
            )
            if existing is None:
                return
            is_oob = start_page > existing.total_pages or (
                end_page is not None and end_page > existing.total_pages
            )
            if not is_oob:
                return
            unchanged_or_missing = not os.path.exists(abs_path)
            if not unchanged_or_missing and os.path.isfile(abs_path):
                try:
                    st = os.stat(abs_path)
                    unchanged_or_missing = (
                        int(st.st_size) == int(existing.size_bytes)
                        and float(st.st_mtime) == float(existing.mtime)
                        and str(st.st_dev) == str(existing.device_id)
                        and encode_inode_for_db(int(st.st_ino)) == existing.inode
                    )
                except OSError:
                    unchanged_or_missing = False
            if unchanged_or_missing:
                if end_page is not None and end_page > existing.total_pages:
                    raise PageNumberOutOfRangeError(
                        f"Requested end_page {end_page} out of range for {existing.file_name} (1..{existing.total_pages})."
                    )
                raise PageNumberOutOfRangeError(
                    f"Page {start_page} does not exist in {existing.file_name} (total_pages={existing.total_pages})."
                )
        finally:
            db.close()

    def _refresh_local_file_if_needed(self, node_name: str, abs_path: str) -> None:
        if node_name != self.config.host_node:
            return
        ws_override: Optional[str] = None
        handoff_override: Optional[str] = None
        exists_on_disk = os.path.exists(abs_path)
        is_file_on_disk = os.path.isfile(abs_path)

        db = self.SessionLocal()
        try:
            existing = (
                db.query(FSFile)
                .filter(
                    FSFile.host_node == node_name,
                    FSFile.file_path == abs_path,
                    FSFile.is_deleted == False,  # noqa: E712
                )
                .first()
            )
            if existing is not None:
                if not exists_on_disk or not is_file_on_disk:
                    self._soft_delete_file_row(db, existing)
                    db.commit()
                    raise FileNotFoundError(
                        f"File no longer exists as a regular file on disk for node '{node_name}': {abs_path}"
                    )
                ws_override = existing.workspace
                handoff_override = existing.handoff_repo
            elif is_file_on_disk and not os.path.islink(abs_path):
                deleted_candidates = (
                    db.query(FSFile)
                    .filter(
                        FSFile.host_node == node_name,
                        FSFile.file_path == abs_path,
                        FSFile.is_deleted == True,  # noqa: E712
                    )
                    .order_by(FSFile.updated_at.desc(), FSFile.id.desc())
                    .all()
                )
                deleted_match = next(
                    (c for c in deleted_candidates if not _TOMBSTONE_RE.search(c.file_path or "")),
                    None,
                )
                if deleted_match is not None:
                    try:
                        st = os.stat(abs_path)
                        st_dev = str(st.st_dev)
                        st_ino_db = encode_inode_for_db(int(st.st_ino))
                        size_b = int(st.st_size)
                        priv = most_restrictive_privacy_level(
                            classify_privacy_level(abs_path, size_b, self.config.max_parse_bytes),
                            classify_privacy_level(os.path.realpath(abs_path), size_b, self.config.max_parse_bytes),
                        )
                        same_inode = (
                            deleted_match.device_id == st_dev
                            and deleted_match.inode == st_ino_db
                        )
                        same_hash = (
                            priv != PrivacyLevel.VAULT_LOCKED
                            and deleted_match.file_hash == compute_fast_file_hash(abs_path, size_b)
                        )
                        if same_inode or same_hash:
                            ws_override = deleted_match.workspace
                            handoff_override = deleted_match.handoff_repo
                    except OSError:
                        pass
        finally:
            db.close()

        if is_file_on_disk:
            self.index_file(
                abs_path,
                workspace=ws_override,
                handoff_repo=handoff_override,
                host_node=node_name,
            )

    def _pick_moved_candidate(
        self,
        db,
        node_name: str,
        device_id: str,
        db_inode: int,
        exclude_id: Optional[int] = None,
        file_hash: Optional[str] = None,
    ) -> Optional[FSFile]:
        q = db.query(FSFile).filter(
            FSFile.host_node == node_name,
            FSFile.device_id == device_id,
            FSFile.inode == db_inode,
        )
        if exclude_id is not None:
            q = q.filter(FSFile.id != exclude_id)
        candidates = q.order_by(FSFile.is_deleted.asc(), FSFile.updated_at.desc(), FSFile.id.desc()).all()
        for cand in candidates:
            if cand.is_deleted:
                if _TOMBSTONE_RE.search(cand.file_path or ""):
                    continue
                if file_hash is None or cand.file_hash != file_hash:
                    continue
            return cand
        return None

    def _upsert_parsed_file_pages(
        self,
        db,
        node_name: str,
        abs_path: str,
        device_id: str,
        inode: int,
        size_bytes: int,
        mtime: float,
        atime: float,
        file_hash: str,
        privacy: PrivacyLevel,
        target_ws: str,
        handoff_repo: Optional[str],
        parsed_res,
        auto_slots: List[Dict[str, Any]],
        existing_by_path: Optional[FSFile],
        _report: Optional[SyncReport] = None,
        force: bool = False,
        was_deleted: Optional[bool] = None,
    ) -> FSFile:
        file_name = os.path.basename(abs_path)
        parent_path = os.path.dirname(abs_path)
        ext = os.path.splitext(file_name)[1].lower()
        total_pages = max(1, len(parsed_res.pages))
        db_inode = encode_inode_for_db(inode)
        effective_was_deleted = (
            bool(was_deleted) if was_deleted is not None else bool(existing_by_path and existing_by_path.is_deleted)
        )

        if existing_by_path is None:
            fs_file = FSFile(
                host_node=node_name,
                workspace=target_ws,
                device_id=device_id,
                inode=db_inode,
                file_path=abs_path,
                parent_path=parent_path,
                file_name=file_name,
                extension=ext,
                mime_type=parsed_res.detected_mime or parsed_res.mime,
                size_bytes=size_bytes,
                mtime=mtime,
                atime=atime,
                file_hash=file_hash,
                total_pages=total_pages,
                privacy_level=privacy.value,
                handoff_repo=handoff_repo,
                is_deleted=False,
            )
            db.add(fs_file)
            db.flush()
        else:
            fs_file = existing_by_path
            fs_file.file_path = abs_path
            fs_file.workspace = target_ws
            fs_file.device_id = device_id
            fs_file.inode = db_inode
            fs_file.parent_path = parent_path
            fs_file.file_name = file_name
            fs_file.extension = ext
            fs_file.mime_type = parsed_res.detected_mime or parsed_res.mime
            fs_file.size_bytes = size_bytes
            fs_file.mtime = mtime
            fs_file.atime = atime
            fs_file.file_hash = file_hash
            fs_file.total_pages = total_pages
            fs_file.privacy_level = privacy.value
            if handoff_repo:
                fs_file.handoff_repo = handoff_repo
            fs_file.is_deleted = False
            fs_file.updated_at = datetime.now(timezone.utc)
            db.flush()

        existing_pages: Dict[int, FSPage] = {
            p.page_number: p
            for p in db.query(FSPage).filter(FSPage.file_id == fs_file.id).all()
        }
        seen_page_numbers = set()
        live_pages_by_num: Dict[int, FSPage] = {}
        changed_or_removed_pages = set()
        pending_embed_records: List[Tuple[Any, str]] = []

        for page_idx, page_data in enumerate(parsed_res.pages, start=1):
            p_num = page_data.index or page_idx
            seen_page_numbers.add(p_num)
            p_hash = compute_page_hash(page_data.text)
            sec_hdr = page_data.locator or (
                page_data.structured_locator.header if page_data.structured_locator else f"Page {p_num}"
            )
            cit = format_citation(
                filename=file_name,
                page_number=p_num,
                pdf_page=page_data.pdf_page or p_num,
                printed_page=page_data.printed_page,
                locator=page_data.locator,
                header=sec_hdr,
            )
            blocks_payload = json.dumps([
                b.model_dump() if hasattr(b, "model_dump") else (asdict(b) if is_dataclass(b) else b)
                for b in (page_data.blocks or [])
            ])

            old_page = existing_pages.get(p_num)
            if old_page and old_page.page_hash == p_hash and not force and not effective_was_deleted:
                new_ocr_applied = bool(page_data.ocr_applied)
                new_ocr_conf = page_data.confidence
                new_blocks_changed = (old_page.blocks_json or "") != (blocks_payload or "")
                old_sec_hdr = old_page.section_header
                old_locator = old_page.locator
                meta_changed = (
                    old_page.workspace != target_ws
                    or old_page.printed_page != page_data.printed_page
                    or old_page.section_header != sec_hdr
                    or old_page.locator != page_data.locator
                    or old_page.citation != cit
                    or new_blocks_changed
                    or bool(old_page.ocr_applied) != new_ocr_applied
                    or old_page.ocr_confidence != new_ocr_conf
                )
                if meta_changed:
                    old_page.workspace = target_ws
                    old_page.printed_page = page_data.printed_page
                    old_page.section_header = sec_hdr
                    old_page.locator = page_data.locator
                    old_page.citation = cit
                    old_page.blocks_json = blocks_payload
                    old_page.ocr_applied = new_ocr_applied
                    old_page.ocr_confidence = new_ocr_conf
                    old_page.updated_at = datetime.now(timezone.utc)
                    page_chunks = db.query(FSChunk).filter(FSChunk.page_id == old_page.id).all()
                    rebuilt_bbox_by_idx: Optional[Dict[int, Optional[str]]] = None
                    if new_blocks_changed and page_chunks:
                        try:
                            rebuilt_chunks = chunk_document_pages(
                                pages=[page_data],
                                filename=file_name,
                                file_hash=file_hash,
                                max_chars=1800,
                                overlap_chars=150,
                            )
                            if len(rebuilt_chunks) == len(page_chunks):
                                rebuilt_bbox_by_idx = {
                                    c_idx: (json.dumps(nc.bbox) if nc.bbox else None)
                                    for c_idx, nc in enumerate(rebuilt_chunks)
                                }
                        except Exception:
                            rebuilt_bbox_by_idx = None
                    for c_row in page_chunks:
                        c_row.workspace = target_ws
                        c_row.printed_page = page_data.printed_page
                        if not c_row.header or c_row.header in (old_sec_hdr, "General"):
                            c_row.header = sec_hdr
                        if not c_row.locator or c_row.locator == old_locator:
                            c_row.locator = page_data.locator
                        c_row.citation = format_citation(
                            filename=file_name,
                            page_number=p_num,
                            pdf_page=page_data.pdf_page or p_num,
                            printed_page=page_data.printed_page,
                            locator=c_row.locator,
                            header=c_row.header or sec_hdr,
                        )
                        if new_blocks_changed:
                            c_idx_key = int(c_row.chunk_index or 0)
                            if rebuilt_bbox_by_idx is not None and c_idx_key in rebuilt_bbox_by_idx:
                                c_row.bbox = rebuilt_bbox_by_idx[c_idx_key]
                            else:
                                c_text = c_row.content or ""
                                p_txt = page_data.text or old_page.page_text or ""
                                if not c_text:
                                    if c_row.char_start is not None and c_row.char_end is not None:
                                        c_text = p_txt[c_row.char_start:c_row.char_end]
                                    else:
                                        c_text = p_txt
                                c_row.bbox = _union_overlapping_blocks_bbox(
                                    blocks_payload,
                                    c_text.strip() or c_text,
                                    page_text=p_txt,
                                    char_start=c_row.char_start,
                                    char_end=c_row.char_end,
                                )
                    for m_row in (
                        db.query(PageMemory)
                        .filter(PageMemory.file_id == fs_file.id, PageMemory.page_number == p_num)
                        .all()
                    ):
                        m_row.workspace = target_ws
                        m_row.printed_page = page_data.printed_page
                        m_row.locator = page_data.locator or sec_hdr
                        m_row.citation = cit
                        if new_blocks_changed:
                            m_row.bbox = _match_quote_bbox(blocks_payload, m_row.quoted_sentence)
                live_pages_by_num[p_num] = old_page
                if _report is not None:
                    _report.pages_unchanged_skipped += 1
                continue

            changed_or_removed_pages.add(p_num)
            if old_page is None:
                fs_page = FSPage(
                    file_id=fs_file.id,
                    workspace=target_ws,
                    page_number=p_num,
                    printed_page=page_data.printed_page,
                    page_hash=p_hash,
                    section_header=sec_hdr,
                    locator=page_data.locator,
                    citation=cit,
                    page_text=page_data.text,
                    blocks_json=blocks_payload,
                    char_count=len(page_data.text or ""),
                    ocr_applied=bool(page_data.ocr_applied),
                    ocr_confidence=page_data.confidence,
                )
                db.add(fs_page)
                db.flush()
            else:
                fs_page = old_page
                fs_page.workspace = target_ws
                fs_page.printed_page = page_data.printed_page
                fs_page.page_hash = p_hash
                fs_page.section_header = sec_hdr
                fs_page.locator = page_data.locator
                fs_page.citation = cit
                fs_page.page_text = page_data.text
                fs_page.blocks_json = blocks_payload
                fs_page.char_count = len(page_data.text or "")
                fs_page.ocr_applied = bool(page_data.ocr_applied)
                fs_page.ocr_confidence = page_data.confidence
                fs_page.updated_at = datetime.now(timezone.utc)
                db.query(FSChunk).filter(FSChunk.page_id == fs_page.id).delete()
                db.query(PageMemory).filter(
                    PageMemory.file_id == fs_file.id,
                    PageMemory.page_number == p_num,
                    PageMemory.auto_extracted == True,  # noqa: E712
                ).delete()
                db.flush()

            live_pages_by_num[p_num] = fs_page

            if privacy not in (PrivacyLevel.VAULT_LOCKED,):
                nexus_chunks = chunk_document_pages(
                    pages=[page_data],
                    filename=file_name,
                    file_hash=file_hash,
                    max_chars=1800,
                    overlap_chars=150,
                )
                page_full_text = page_data.text or ""
                for c_idx, nc in enumerate(nexus_chunks):
                    c_cit = format_citation(
                        filename=file_name,
                        page_number=p_num,
                        pdf_page=nc.pdf_page or p_num,
                        printed_page=nc.printed_page or page_data.printed_page,
                        locator=nc.locator or page_data.locator,
                        header=nc.header or sec_hdr,
                    )
                    c_start = nc.char_start
                    c_end = nc.char_end
                    nc_text = nc.text or ""
                    if (c_start is None or c_end is None) and nc_text:
                        if nc_text in page_full_text:
                            c_start = page_full_text.find(nc_text)
                            c_end = c_start + len(nc_text)
                        else:
                            norm_pat = r"\s+".join(map(re.escape, nc_text.strip().split()))
                            m_slice = re.search(norm_pat, page_full_text)
                            if m_slice:
                                c_start = m_slice.start()
                                c_end = m_slice.end()
                    can_slice = False
                    if (
                        c_start is not None
                        and c_end is not None
                        and 0 <= c_start < c_end <= len(page_full_text)
                    ):
                        sliced = page_full_text[c_start:c_end]
                        can_slice = (
                            sliced == nc_text
                            or " ".join(sliced.split()) == " ".join(nc_text.split())
                        )
                    chunk_obj = FSChunk(
                        file_id=fs_file.id,
                        page_id=fs_page.id,
                        workspace=target_ws,
                        page_number=p_num,
                        printed_page=nc.printed_page or page_data.printed_page,
                        chunk_index=c_idx,
                        citation=c_cit,
                        header=nc.header or sec_hdr,
                        locator=nc.locator or page_data.locator,
                        content="" if can_slice else nc_text,
                        source_hash=nc.source_hash,
                        char_start=c_start,
                        char_end=c_end,
                        bbox=json.dumps(nc.bbox) if nc.bbox else None,
                    )
                    pending_embed_records.append((chunk_obj, f"{sec_hdr or ''} {nc_text}"))
            if _report is not None:
                _report.pages_indexed += 1

            page_slots = [s for s in auto_slots if s.get("page_number") == p_num]
            if page_slots:
                existing_pinned_for_page = (
                    db.query(PageMemory)
                    .filter(
                        PageMemory.file_id == fs_file.id,
                        PageMemory.page_number == p_num,
                        PageMemory.auto_extracted == False,  # noqa: E712
                    )
                    .all()
                )
                pinned_content_keys = {
                    (pm.category, pm.memory_key, pm.memory_content)
                    for pm in existing_pinned_for_page
                }
                pinned_quote_keys = {
                    (pm.category, pm.memory_key, pm.quoted_sentence)
                    for pm in existing_pinned_for_page
                }
            else:
                pinned_content_keys = set()
                pinned_quote_keys = set()
            for slot in page_slots:
                s_cat = slot.get("category", "slot")
                s_key = slot.get("memory_key")
                s_content = slot["memory_content"]
                s_quote = slot["quoted_sentence"]
                if (s_cat, s_key, s_content) in pinned_content_keys or (
                    s_cat, s_key, s_quote
                ) in pinned_quote_keys:
                    continue
                slot_obj = PageMemory(
                    file_id=fs_file.id,
                    page_id=fs_page.id,
                    workspace=target_ws,
                    page_number=p_num,
                    printed_page=page_data.printed_page,
                    category=s_cat,
                    memory_key=s_key,
                    memory_content=s_content,
                    quoted_sentence=s_quote,
                    citation=cit,
                    locator=slot.get("locator") or page_data.locator,
                    char_start=slot.get("char_start", 0),
                    char_end=slot.get("char_end", len(s_quote)),
                    anchor_page_hash=p_hash,
                    is_drifted=False,
                    auto_extracted=True,
                )
                pending_embed_records.append(
                    (
                        slot_obj,
                        f"{s_key or ''} {s_content} {s_quote}",
                    )
                )
                if _report is not None:
                    _report.memories_auto_extracted += 1

        new_auto_slot_ids = set()
        if pending_embed_records:
            batch_vecs = self._embed_batch(
                [txt for _, txt in pending_embed_records],
                mode="document",
            )
            for (rec_obj, _), vec in zip(pending_embed_records, batch_vecs):
                leg_emb, emb_blob, emb_tag = self._encode_vector_columns(vec)
                rec_obj.embedding = leg_emb
                rec_obj.embedding_blob = emb_blob
                rec_obj.embed_model = emb_tag
                db.add(rec_obj)
            db.flush()
            new_auto_slot_ids = {
                rec_obj.id
                for rec_obj, _ in pending_embed_records
                if isinstance(rec_obj, PageMemory) and rec_obj.auto_extracted
            }

        for old_p_num, old_p in existing_pages.items():
            if old_p_num not in seen_page_numbers:
                changed_or_removed_pages.add(old_p_num)
                db.query(PageMemory).filter(
                    PageMemory.file_id == fs_file.id,
                    PageMemory.page_number == old_p_num,
                    PageMemory.auto_extracted == True,  # noqa: E712
                ).delete()
                db.delete(old_p)
        db.flush()

        # Reconcile pinned PageMemory anchors:
        # 1) Same-page exact hash or cross-page exact page_hash relocation (prioritizes unmodified shifted page)
        # 2) Same-page substring re-anchoring (if page modified in place and quote still exists)
        # 3) Cross-page substring relocation (if shifted page was also modified)
        # 4) True content drift (clamp onto total_pages if file shrank, keeping is_drifted = True)
        if changed_or_removed_pages:
            def _remove_duplicate_auto_slots(target_page_num: int, pinned: PageMemory) -> None:
                dups = (
                    db.query(PageMemory)
                    .filter(
                        PageMemory.file_id == fs_file.id,
                        PageMemory.page_number == target_page_num,
                        PageMemory.auto_extracted == True,  # noqa: E712
                        PageMemory.category == pinned.category,
                        PageMemory.memory_key == pinned.memory_key,
                    )
                    .all()
                )
                for dup in dups:
                    if (
                        dup.memory_content == pinned.memory_content
                        or dup.quoted_sentence == pinned.quoted_sentence
                    ):
                        is_new = dup.id in new_auto_slot_ids
                        db.delete(dup)
                        if is_new and _report is not None and _report.memories_auto_extracted > 0:
                            _report.memories_auto_extracted -= 1

            pinned_memories = (
                db.query(PageMemory)
                .filter(
                    PageMemory.file_id == fs_file.id,
                    PageMemory.auto_extracted == False,  # noqa: E712
                )
                .all()
            )
            for mem in pinned_memories:
                if mem.page_number not in changed_or_removed_pages and not mem.is_drifted and mem.page_number <= total_pages:
                    if mem.workspace != target_ws:
                        mem.workspace = target_ws
                    continue

                curr_page = live_pages_by_num.get(mem.page_number)
                # 1a. Same page has exact matching anchor_page_hash
                if (
                    curr_page is not None
                    and curr_page.page_hash == mem.anchor_page_hash
                    and mem.quoted_sentence
                    and mem.quoted_sentence in (curr_page.page_text or "")
                ):
                    pos = curr_page.page_text.find(mem.quoted_sentence)
                    mem.workspace = target_ws
                    mem.page_id = curr_page.id
                    mem.printed_page = curr_page.printed_page
                    mem.citation = curr_page.citation
                    mem.locator = curr_page.locator
                    mem.bbox = _match_quote_bbox(curr_page.blocks_json, mem.quoted_sentence)
                    mem.anchor_page_hash = curr_page.page_hash
                    mem.char_start = pos
                    mem.char_end = pos + len(mem.quoted_sentence)
                    mem.is_drifted = False
                    _remove_duplicate_auto_slots(curr_page.page_number, mem)
                    continue

                # 1b. Another page has exact matching anchor_page_hash (pure page shift)
                relocated = False
                if mem.anchor_page_hash:
                    exact_hash_pages = sorted(
                        (
                            p
                            for p_num, p in live_pages_by_num.items()
                            if p_num != mem.page_number and p.page_hash == mem.anchor_page_hash
                        ),
                        key=lambda p: (abs(p.page_number - mem.page_number), p.page_number),
                    )
                    for cand_page in exact_hash_pages:
                        cand_text = cand_page.page_text or ""
                        if not mem.quoted_sentence or mem.quoted_sentence in cand_text:
                            pos = cand_text.find(mem.quoted_sentence) if mem.quoted_sentence else 0
                            mem.workspace = target_ws
                            mem.page_id = cand_page.id
                            mem.page_number = cand_page.page_number
                            mem.printed_page = cand_page.printed_page
                            mem.citation = cand_page.citation
                            mem.locator = cand_page.locator
                            mem.bbox = _match_quote_bbox(cand_page.blocks_json, mem.quoted_sentence)
                            mem.anchor_page_hash = cand_page.page_hash
                            if mem.quoted_sentence and pos >= 0:
                                mem.char_start = pos
                                mem.char_end = pos + len(mem.quoted_sentence)
                            mem.is_drifted = False
                            _remove_duplicate_auto_slots(cand_page.page_number, mem)
                            if _report is not None:
                                _report.memories_relocated += 1
                            relocated = True
                            break
                if relocated:
                    continue

                # 2. Same-page substring re-anchoring on modified page
                if curr_page is not None and mem.quoted_sentence and mem.quoted_sentence in (curr_page.page_text or ""):
                    pos = curr_page.page_text.find(mem.quoted_sentence)
                    mem.workspace = target_ws
                    mem.page_id = curr_page.id
                    mem.printed_page = curr_page.printed_page
                    mem.citation = curr_page.citation
                    mem.locator = curr_page.locator
                    mem.bbox = _match_quote_bbox(curr_page.blocks_json, mem.quoted_sentence)
                    mem.anchor_page_hash = curr_page.page_hash
                    mem.char_start = pos
                    mem.char_end = pos + len(mem.quoted_sentence)
                    mem.is_drifted = False
                    _remove_duplicate_auto_slots(curr_page.page_number, mem)
                    continue

                # 3. Cross-page substring relocation
                if mem.quoted_sentence:
                    candidate_pages = sorted(
                        (p for p_num, p in live_pages_by_num.items() if p_num != mem.page_number),
                        key=lambda p: (abs(p.page_number - mem.page_number), p.page_number),
                    )
                    for cand_page in candidate_pages:
                        cand_text = cand_page.page_text or ""
                        if mem.quoted_sentence in cand_text:
                            pos = cand_text.find(mem.quoted_sentence)
                            mem.workspace = target_ws
                            mem.page_id = cand_page.id
                            mem.page_number = cand_page.page_number
                            mem.printed_page = cand_page.printed_page
                            mem.citation = cand_page.citation
                            mem.locator = cand_page.locator
                            mem.bbox = _match_quote_bbox(cand_page.blocks_json, mem.quoted_sentence)
                            mem.anchor_page_hash = cand_page.page_hash
                            mem.char_start = pos
                            mem.char_end = pos + len(mem.quoted_sentence)
                            mem.is_drifted = False
                            _remove_duplicate_auto_slots(cand_page.page_number, mem)
                            if _report is not None:
                                _report.memories_relocated += 1
                            relocated = True
                            break

                # 4. Un-relocated drift: clamp onto total_pages if file shrank
                if not relocated:
                    if mem.page_number > total_pages:
                        mem.page_number = total_pages
                    clamped_page = live_pages_by_num.get(mem.page_number)
                    mem.workspace = target_ws
                    mem.page_id = clamped_page.id if clamped_page is not None else None
                    if clamped_page is not None:
                        mem.printed_page = clamped_page.printed_page
                        mem.citation = clamped_page.citation
                        mem.locator = clamped_page.locator
                    mem.bbox = None
                    mem.char_start = None
                    mem.char_end = None
                    mem.is_drifted = True
                    if _report is not None:
                        _report.memories_flagged_drifted += 1

        db.commit()
        db.refresh(fs_file)
        if _report is not None:
            _report.files_indexed += 1
        return fs_file

    def index_file(
        self,
        file_path: str,
        workspace: Optional[str] = None,
        handoff_repo: Optional[str] = None,
        host_node: Optional[str] = None,
        _report: Optional[SyncReport] = None,
        force: bool = False,
    ) -> Optional[FSFile]:
        """Index or incrementally update a local OS file in-place."""
        node_name = self._resolve_node(host_node)
        raw_expanded = os.path.expanduser(file_path)
        if os.path.islink(raw_expanded):
            return None
        abs_path = os.path.abspath(raw_expanded)
        if os.path.islink(abs_path) or not os.path.isfile(abs_path):
            return None
        real_path = os.path.realpath(abs_path)
        if should_ignore_path(abs_path) or should_ignore_path(real_path):
            return None

        st = os.stat(abs_path)
        size_bytes = int(st.st_size)
        inode = int(st.st_ino)
        device_id = str(st.st_dev)
        mtime = float(st.st_mtime)
        atime = float(st.st_atime)
        file_name = os.path.basename(abs_path)
        parent_path = os.path.dirname(abs_path)
        ext = os.path.splitext(file_name)[1].lower()

        target_ws = (
            WorkspaceZone.REPO_BOUNDARIES.value
            if handoff_repo
            else classify_workspace_zone(abs_path, workspace)
        )
        privacy = most_restrictive_privacy_level(
            classify_privacy_level(abs_path, size_bytes, self.config.max_parse_bytes),
            classify_privacy_level(real_path, size_bytes, self.config.max_parse_bytes),
        )

        if privacy == PrivacyLevel.VAULT_LOCKED:
            file_hash = f"vault_locked:{inode}:{size_bytes}:{int(mtime)}"
        else:
            file_hash = compute_fast_file_hash(abs_path, size_bytes)

        db_inode = encode_inode_for_db(inode)
        db = self.SessionLocal()
        try:
            existing_by_path = (
                db.query(FSFile)
                .filter(FSFile.host_node == node_name, FSFile.file_path == abs_path)
                .first()
            )
            orig_was_deleted: Optional[bool] = None

            if (
                not force
                and existing_by_path
                and existing_by_path.file_hash == file_hash
                and not existing_by_path.is_deleted
                and existing_by_path.workspace == target_ws
                and existing_by_path.privacy_level == privacy.value
                and existing_by_path.device_id == device_id
                and existing_by_path.inode == db_inode
            ):
                existing_by_path.mtime = mtime
                existing_by_path.atime = atime
                existing_by_path.size_bytes = size_bytes
                existing_by_path.device_id = device_id
                existing_by_path.inode = db_inode
                if handoff_repo and not existing_by_path.handoff_repo:
                    existing_by_path.handoff_repo = handoff_repo
                db.commit()
                db.refresh(existing_by_path)
                if _report is not None:
                    _report.files_unchanged += 1
                return existing_by_path

            if inode > 0 and (
                existing_by_path is None
                or existing_by_path.is_deleted
                or existing_by_path.device_id != device_id
                or existing_by_path.inode != db_inode
            ):
                moved_candidate = self._pick_moved_candidate(
                    db=db,
                    node_name=node_name,
                    device_id=device_id,
                    db_inode=db_inode,
                    exclude_id=existing_by_path.id if existing_by_path is not None else None,
                    file_hash=file_hash,
                )
                if moved_candidate is not None and not os.path.exists(moved_candidate.file_path):
                    if existing_by_path is not None:
                        self._soft_delete_file_row(
                            db,
                            existing_by_path,
                            _report=_report if not existing_by_path.is_deleted else None,
                            tombstone=True,
                        )
                        db.flush()
                    orig_was_deleted = bool(moved_candidate.is_deleted)
                    old_name = moved_candidate.file_name
                    can_fast_move = (
                        not force
                        and not orig_was_deleted
                        and moved_candidate.file_hash == file_hash
                        and moved_candidate.privacy_level == privacy.value
                        and moved_candidate.handoff_repo == handoff_repo
                    )
                    moved_candidate.file_path = abs_path
                    moved_candidate.parent_path = parent_path
                    moved_candidate.file_name = file_name
                    moved_candidate.extension = ext
                    moved_candidate.workspace = target_ws
                    moved_candidate.mtime = mtime
                    moved_candidate.atime = atime
                    moved_candidate.size_bytes = size_bytes
                    moved_candidate.device_id = device_id
                    moved_candidate.inode = db_inode
                    moved_candidate.handoff_repo = handoff_repo
                    moved_candidate.is_deleted = False
                    moved_candidate.updated_at = datetime.now(timezone.utc)
                    self._update_citations_on_rename(db, moved_candidate, old_name, file_name)
                    if can_fast_move:
                        db.commit()
                        db.refresh(moved_candidate)
                        if _report is not None:
                            _report.files_moved_in_place += 1
                        return moved_candidate
                    db.flush()
                    existing_by_path = moved_candidate

            if privacy == PrivacyLevel.VAULT_LOCKED and _report is not None:
                _report.vault_locked_skipped += 1

            parsed_res, auto_slots = parse_os_file_with_nexus(abs_path, privacy, file_hash)
            return self._upsert_parsed_file_pages(
                db=db,
                node_name=node_name,
                abs_path=abs_path,
                device_id=device_id,
                inode=inode,
                size_bytes=size_bytes,
                mtime=mtime,
                atime=atime,
                file_hash=file_hash,
                privacy=privacy,
                target_ws=target_ws,
                handoff_repo=handoff_repo,
                parsed_res=parsed_res,
                auto_slots=auto_slots,
                existing_by_path=existing_by_path,
                _report=_report,
                force=force,
                was_deleted=orig_was_deleted,
            )
        finally:
            db.close()

    def _mark_missing_files_deleted(
        self,
        db,
        node_name: str,
        scanned_roots: List[str],
        seen_paths: set,
        _report: Optional[SyncReport] = None,
        resolved_roots: Optional[Dict[str, str]] = None,
    ) -> None:
        """Mark active FSFile rows under scanned_roots that were not seen in the scan as is_deleted=True."""
        norm_roots = _normalize_roots(scanned_roots, resolved_roots)
        if not norm_roots:
            return

        active_files = (
            db.query(FSFile)
            .filter(FSFile.host_node == node_name, FSFile.is_deleted == False)  # noqa: E712
            .all()
        )

        for f in active_files:
            if f.file_path in seen_paths:
                continue
            if not _is_under_roots(f.file_path, norm_roots):
                continue
            self._soft_delete_file_row(db, f, _report=_report)
        db.commit()

    def index_remote_entry(
        self,
        host_node: str,
        entry: Dict[str, Any],
        workspace: Optional[str] = None,
        _report: Optional[SyncReport] = None,
        force: bool = False,
        seen_remote_paths: Optional[set] = None,
        scanned_roots: Optional[List[str]] = None,
        resolved_roots: Optional[Dict[str, str]] = None,
        observed_remote_paths: Optional[set] = None,
    ) -> Optional[FSFile]:
        """Index a file entry streamed over SSH from a remote fleet node (`compute-node-01`, `storage-node-01`, etc.)."""
        abs_path = entry["file_path"]
        device_id = str(entry.get("device_id", "0"))
        inode = int(entry.get("inode", 0))
        db_inode = encode_inode_for_db(inode)
        size_bytes = int(entry.get("size_bytes", 0))
        raw_mtime = entry.get("mtime")
        mtime = float(raw_mtime) if raw_mtime is not None else 0.0
        raw_atime = entry.get("atime")
        atime = float(raw_atime) if raw_atime is not None else mtime
        file_hash = str(entry["file_hash"])
        handoff_repo = entry.get("handoff_repo")
        priv_str = entry.get("privacy_level", "standard")
        privacy = PrivacyLevel(priv_str) if priv_str in [p.value for p in PrivacyLevel] else PrivacyLevel.STANDARD
        target_ws = (
            WorkspaceZone.REPO_BOUNDARIES.value
            if handoff_repo
            else classify_workspace_zone(abs_path, workspace)
        )

        db = self.SessionLocal()
        try:
            existing_by_path = (
                db.query(FSFile)
                .filter(FSFile.host_node == host_node, FSFile.file_path == abs_path)
                .first()
            )
            orig_was_deleted: Optional[bool] = None
            moved_rebound = False
            defer_identity_reassignment = False

            existing_has_inode = bool(
                existing_by_path is not None
                and existing_by_path.inode is not None
                and decode_inode_from_db(existing_by_path.inode) > 0
            )
            identity_mismatch = bool(
                inode > 0
                and existing_has_inode
                and (existing_by_path.device_id != device_id or existing_by_path.inode != db_inode)
            )

            # Resolve changed device/inode identity (tombstone B / transfer A) BEFORE unchanged shortcuts
            if inode > 0 and (
                existing_by_path is None
                or existing_by_path.is_deleted
                or existing_by_path.device_id != device_id
                or existing_by_path.inode != db_inode
            ):
                moved_candidate = self._pick_moved_candidate(
                    db=db,
                    node_name=host_node,
                    device_id=device_id,
                    db_inode=db_inode,
                    exclude_id=existing_by_path.id if existing_by_path is not None else None,
                    file_hash=file_hash,
                )
                live_paths = observed_remote_paths if observed_remote_paths is not None else seen_remote_paths
                source_confirmed_live = bool(
                    moved_candidate is not None
                    and live_paths is not None
                    and moved_candidate.file_path in live_paths
                )
                old_path_confirmed_gone = False
                if moved_candidate is not None and not source_confirmed_live:
                    if moved_candidate.is_deleted:
                        old_path_confirmed_gone = True
                    elif (
                        seen_remote_paths is not None
                        and moved_candidate.file_path not in seen_remote_paths
                    ):
                        if scanned_roots is not None or resolved_roots is not None:
                            canonical_roots = _normalize_roots(
                                scanned_roots or list((resolved_roots or {}).values()),
                                resolved_roots,
                                use_posix=True,
                            )
                            old_path_confirmed_gone = _is_under_roots(
                                moved_candidate.file_path,
                                canonical_roots,
                                use_posix=True,
                            )
                        else:
                            old_path_confirmed_gone = True
                if (
                    moved_candidate is not None
                    and not old_path_confirmed_gone
                    and not source_confirmed_live
                    and existing_by_path is not None
                    and identity_mismatch
                ):
                    defer_identity_reassignment = True
                if moved_candidate is not None and old_path_confirmed_gone:
                    if (
                        entry.get("text_content") is None
                        and privacy in (PrivacyLevel.STANDARD, PrivacyLevel.KEYS_ONLY)
                        and (
                            moved_candidate.is_deleted
                            or moved_candidate.file_hash != file_hash
                            or moved_candidate.privacy_level != privacy.value
                        )
                    ):
                        if (
                            existing_by_path is not None
                            and not existing_by_path.is_deleted
                            and existing_by_path.file_hash == file_hash
                            and existing_by_path.privacy_level == privacy.value
                        ):
                            ws_changed = existing_by_path.workspace != target_ws
                            existing_by_path.workspace = target_ws
                            existing_by_path.device_id = device_id
                            existing_by_path.inode = db_inode
                            existing_by_path.handoff_repo = handoff_repo
                            existing_by_path.mtime = mtime
                            existing_by_path.atime = atime
                            existing_by_path.size_bytes = size_bytes
                            existing_by_path.updated_at = datetime.now(timezone.utc)
                            if ws_changed:
                                self._update_citations_on_rename(
                                    db,
                                    existing_by_path,
                                    existing_by_path.file_name,
                                    existing_by_path.file_name,
                                )
                            db.flush()
                            dest_pages = (
                                db.query(FSPage)
                                .filter(FSPage.file_id == existing_by_path.id)
                                .order_by(FSPage.page_number.asc())
                                .all()
                            )
                            dest_by_num = {p.page_number: p for p in dest_pages}
                            dest_pinned = (
                                db.query(PageMemory)
                                .filter(
                                    PageMemory.file_id == existing_by_path.id,
                                    PageMemory.auto_extracted == False,  # noqa: E712
                                )
                                .all()
                            )
                            existing_dest_keys = {
                                (
                                    pm.page_number,
                                    pm.category,
                                    pm.memory_key,
                                    pm.memory_content,
                                    pm.quoted_sentence,
                                )
                                for pm in dest_pinned
                            }
                            src_pinned = (
                                db.query(PageMemory)
                                .filter(
                                    PageMemory.file_id == moved_candidate.id,
                                    PageMemory.auto_extracted == False,  # noqa: E712
                                )
                                .all()
                            )
                            first_page = dest_pages[0] if dest_pages else None
                            for src_mem in src_pinned:
                                was_drifted = bool(src_mem.is_drifted)
                                matched_page = None
                                match_pos = None
                                same_page = dest_by_num.get(src_mem.page_number)
                                # 1) Exact page_hash match (same page first, then nearest)
                                if src_mem.anchor_page_hash:
                                    if same_page is not None and same_page.page_hash == src_mem.anchor_page_hash:
                                        matched_page = same_page
                                    else:
                                        hash_candidates = [
                                            p for p in dest_pages if p.page_hash == src_mem.anchor_page_hash
                                        ]
                                        if hash_candidates:
                                            matched_page = min(
                                                hash_candidates,
                                                key=lambda p: (abs(p.page_number - src_mem.page_number), p.page_number),
                                            )
                                    if matched_page is not None and src_mem.quoted_sentence:
                                        mp_text = matched_page.page_text or ""
                                        if src_mem.quoted_sentence in mp_text:
                                            match_pos = mp_text.find(src_mem.quoted_sentence)
                                        else:
                                            matched_page = None
                                # 2) Substring quote match (same page first, then nearest)
                                if matched_page is None and src_mem.quoted_sentence:
                                    if same_page is not None and src_mem.quoted_sentence in (same_page.page_text or ""):
                                        matched_page = same_page
                                        match_pos = (same_page.page_text or "").find(src_mem.quoted_sentence)
                                    else:
                                        quote_candidates = [
                                            p for p in dest_pages if src_mem.quoted_sentence in (p.page_text or "")
                                        ]
                                        if quote_candidates:
                                            matched_page = min(
                                                quote_candidates,
                                                key=lambda p: (abs(p.page_number - src_mem.page_number), p.page_number),
                                            )
                                            match_pos = (matched_page.page_text or "").find(src_mem.quoted_sentence)
                                # 3) Resolve target page (clamped on drift, sparse-page safe)
                                if matched_page is not None:
                                    target_page = matched_page
                                    target_page_num = matched_page.page_number
                                else:
                                    src_pnum = max(1, int(src_mem.page_number or 1))
                                    if dest_pages:
                                        target_page = dest_by_num.get(src_pnum) or min(
                                            dest_pages,
                                            key=lambda p: (abs(p.page_number - src_pnum), p.page_number),
                                        )
                                        target_page_num = target_page.page_number
                                    else:
                                        target_page = None
                                        target_page_num = src_pnum
                                # Pinned-over-automatic precedence on resolved destination page
                                auto_dups = (
                                    db.query(PageMemory)
                                    .filter(
                                        PageMemory.file_id == existing_by_path.id,
                                        PageMemory.page_number == target_page_num,
                                        PageMemory.auto_extracted == True,  # noqa: E712
                                        PageMemory.category == src_mem.category,
                                        PageMemory.memory_key == src_mem.memory_key,
                                    )
                                    .all()
                                )
                                for auto_dup in auto_dups:
                                    if (
                                        auto_dup.memory_content == src_mem.memory_content
                                        or auto_dup.quoted_sentence == src_mem.quoted_sentence
                                    ):
                                        db.delete(auto_dup)
                                dup_sig = (
                                    target_page_num,
                                    src_mem.category,
                                    src_mem.memory_key,
                                    src_mem.memory_content,
                                    src_mem.quoted_sentence,
                                )
                                if dup_sig in existing_dest_keys:
                                    continue
                                src_mem.file_id = existing_by_path.id
                                src_mem.workspace = target_ws
                                if matched_page is not None:
                                    src_mem.page_id = matched_page.id
                                    src_mem.page_number = matched_page.page_number
                                    src_mem.printed_page = matched_page.printed_page
                                    src_mem.citation = matched_page.citation
                                    src_mem.locator = matched_page.locator
                                    src_mem.anchor_page_hash = matched_page.page_hash
                                    if match_pos is not None:
                                        src_mem.char_start = match_pos
                                        src_mem.char_end = match_pos + len(src_mem.quoted_sentence)
                                    src_mem.bbox = _match_quote_bbox(
                                        matched_page.blocks_json,
                                        src_mem.quoted_sentence,
                                    )
                                    src_mem.is_drifted = False
                                else:
                                    src_mem.page_id = target_page.id if target_page is not None else None
                                    src_mem.page_number = target_page_num
                                    if target_page is not None:
                                        src_mem.printed_page = target_page.printed_page
                                        src_mem.citation = target_page.citation
                                        src_mem.locator = target_page.locator
                                    src_mem.bbox = None
                                    src_mem.char_start = None
                                    src_mem.char_end = None
                                    src_mem.is_drifted = True
                                    if not was_drifted and _report is not None:
                                        _report.memories_flagged_drifted += 1
                                existing_dest_keys.add(dup_sig)
                            db.flush()
                            self._soft_delete_file_row(db, moved_candidate, _report=None, tombstone=True)
                            db.commit()
                            db.refresh(existing_by_path)
                            if _report is not None:
                                _report.files_moved_in_place += 1
                            return existing_by_path
                        if _report is not None:
                            _report.files_unchanged += 1
                        if existing_by_path is not None and not existing_by_path.is_deleted:
                            return existing_by_path
                        return moved_candidate
                    if existing_by_path is not None:
                        self._soft_delete_file_row(
                            db,
                            existing_by_path,
                            _report=_report if not existing_by_path.is_deleted else None,
                            tombstone=True,
                        )
                        db.flush()
                    orig_was_deleted = bool(moved_candidate.is_deleted)
                    old_name = moved_candidate.file_name
                    new_name = os.path.basename(abs_path)
                    can_fast_move = (
                        not force
                        and not orig_was_deleted
                        and moved_candidate.file_hash == file_hash
                        and moved_candidate.privacy_level == privacy.value
                        and moved_candidate.handoff_repo == handoff_repo
                    )
                    moved_candidate.file_path = abs_path
                    moved_candidate.parent_path = os.path.dirname(abs_path)
                    moved_candidate.file_name = new_name
                    moved_candidate.extension = os.path.splitext(new_name)[1].lower()
                    moved_candidate.workspace = target_ws
                    moved_candidate.mtime = mtime
                    moved_candidate.atime = atime
                    moved_candidate.size_bytes = size_bytes
                    moved_candidate.device_id = device_id
                    moved_candidate.inode = db_inode
                    moved_candidate.handoff_repo = handoff_repo
                    moved_candidate.is_deleted = False
                    moved_candidate.updated_at = datetime.now(timezone.utc)
                    self._update_citations_on_rename(db, moved_candidate, old_name, new_name)
                    if can_fast_move or (
                        entry.get("text_content") is None
                        and privacy in (PrivacyLevel.STANDARD, PrivacyLevel.KEYS_ONLY)
                        and not orig_was_deleted
                        and moved_candidate.file_hash == file_hash
                        and moved_candidate.privacy_level == privacy.value
                    ):
                        db.commit()
                        db.refresh(moved_candidate)
                        if _report is not None:
                            _report.files_moved_in_place += 1
                        return moved_candidate
                    db.flush()
                    existing_by_path = moved_candidate
                    identity_mismatch = False
                    moved_rebound = True

            if (
                entry.get("unchanged")
                and existing_by_path
                and entry.get("text_content") is None
                and existing_by_path.file_hash == file_hash
                and existing_by_path.privacy_level == privacy.value
                and not existing_by_path.is_deleted
                and not identity_mismatch
                and not moved_rebound
                and not orig_was_deleted
            ):
                ws_changed = existing_by_path.workspace != target_ws
                existing_by_path.workspace = target_ws
                existing_by_path.mtime = mtime
                existing_by_path.atime = atime
                existing_by_path.size_bytes = size_bytes
                existing_by_path.device_id = device_id
                existing_by_path.inode = db_inode
                if "handoff_repo" in entry:
                    existing_by_path.handoff_repo = handoff_repo
                if ws_changed:
                    self._update_citations_on_rename(
                        db,
                        existing_by_path,
                        existing_by_path.file_name,
                        existing_by_path.file_name,
                    )
                db.commit()
                db.refresh(existing_by_path)
                if _report is not None:
                    _report.files_unchanged += 1
                return existing_by_path

            if (
                not force
                and existing_by_path
                and existing_by_path.file_hash == file_hash
                and not existing_by_path.is_deleted
                and existing_by_path.workspace == target_ws
                and existing_by_path.privacy_level == privacy.value
                and not identity_mismatch
                and not moved_rebound
                and not orig_was_deleted
            ):
                existing_by_path.mtime = mtime
                existing_by_path.atime = atime
                existing_by_path.size_bytes = size_bytes
                existing_by_path.device_id = device_id
                existing_by_path.inode = db_inode
                if "handoff_repo" in entry:
                    existing_by_path.handoff_repo = handoff_repo
                db.commit()
                db.refresh(existing_by_path)
                if _report is not None:
                    _report.files_unchanged += 1
                return existing_by_path

            # Never replace existing content with a "[STANDARD] ..." placeholder when text_content is absent
            if (
                existing_by_path is not None
                and entry.get("text_content") is None
                and privacy in (PrivacyLevel.STANDARD, PrivacyLevel.KEYS_ONLY)
            ):
                if moved_rebound:
                    db.rollback()
                    db.refresh(existing_by_path)
                elif (
                    not existing_by_path.is_deleted
                    and not orig_was_deleted
                    and existing_by_path.privacy_level == privacy.value
                    and existing_by_path.file_hash == file_hash
                ):
                    ws_changed = existing_by_path.workspace != target_ws
                    existing_by_path.workspace = target_ws
                    if not defer_identity_reassignment:
                        existing_by_path.device_id = device_id
                        existing_by_path.inode = db_inode
                    existing_by_path.mtime = mtime
                    existing_by_path.atime = atime
                    existing_by_path.size_bytes = size_bytes
                    if "handoff_repo" in entry:
                        existing_by_path.handoff_repo = handoff_repo
                    existing_by_path.updated_at = datetime.now(timezone.utc)
                    if ws_changed:
                        self._update_citations_on_rename(
                            db,
                            existing_by_path,
                            existing_by_path.file_name,
                            existing_by_path.file_name,
                        )
                    db.commit()
                    db.refresh(existing_by_path)
                if _report is not None:
                    _report.files_unchanged += 1
                return existing_by_path

            if privacy == PrivacyLevel.VAULT_LOCKED and _report is not None:
                _report.vault_locked_skipped += 1
            if handoff_repo and _report is not None:
                _report.repo_boundaries_handed_off += 1

            effective_device_id = (
                existing_by_path.device_id
                if defer_identity_reassignment and existing_by_path is not None
                else device_id
            )
            effective_inode = (
                decode_inode_from_db(existing_by_path.inode)
                if (
                    defer_identity_reassignment
                    and existing_by_path is not None
                    and existing_by_path.inode is not None
                )
                else inode
            )
            parsed_res, auto_slots = parse_remote_text_with_nexus(
                file_path=abs_path,
                text_content=entry.get("text_content"),
                privacy_level=privacy,
                file_hash=file_hash,
                size_bytes=size_bytes,
            )
            return self._upsert_parsed_file_pages(
                db=db,
                node_name=host_node,
                abs_path=abs_path,
                device_id=effective_device_id,
                inode=effective_inode,
                size_bytes=size_bytes,
                mtime=mtime,
                atime=atime,
                file_hash=file_hash,
                privacy=privacy,
                target_ws=target_ws,
                handoff_repo=handoff_repo,
                parsed_res=parsed_res,
                auto_slots=auto_slots,
                existing_by_path=existing_by_path,
                _report=_report,
                force=force,
                was_deleted=orig_was_deleted,
            )
        finally:
            db.close()

    def scan_path(
        self,
        target_path: str,
        workspace: Optional[str] = None,
        register_watch_root: bool = True,
        host_node: Optional[str] = None,
        force: bool = False,
    ) -> SyncReport:
        """Scan a local or remote directory/file into KruschFS."""
        node_name = self._resolve_node(host_node)
        fleet_map = load_fleet_nodes()
        if node_name != self.config.host_node:
            if node_name in fleet_map and not fleet_map[node_name].get("local"):
                return self.scan_remote_node(node_name, roots=[target_path], workspace=workspace, force=force)
            if node_name not in fleet_map:
                raise ValueError(f"Unknown fleet host_node '{node_name}'.")

        t0 = time.perf_counter()
        abs_root = os.path.abspath(os.path.expanduser(target_path))
        report = SyncReport(host_node=node_name, scanned_paths=[abs_root])

        if not os.path.exists(abs_root):
            raise FileNotFoundError(f"Path not found: {abs_root}")

        if os.path.isfile(abs_root):
            report.files_discovered = 1
            self.index_file(abs_root, workspace=workspace, host_node=node_name, _report=report, force=force)
            report.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return report

        if register_watch_root:
            db = self.SessionLocal()
            try:
                ws_zone = classify_workspace_zone(abs_root, workspace)
                wr = (
                    db.query(FSWatchRoot)
                    .filter(FSWatchRoot.host_node == node_name, FSWatchRoot.root_path == abs_root)
                    .first()
                )
                if wr is None:
                    wr = FSWatchRoot(
                        host_node=node_name,
                        root_path=abs_root,
                        workspace=ws_zone,
                        enabled=True,
                        last_scanned_at=datetime.now(timezone.utc),
                    )
                    db.add(wr)
                else:
                    wr.last_scanned_at = datetime.now(timezone.utc)
                    if workspace:
                        wr.workspace = workspace
                db.commit()
            finally:
                db.close()

        seen_paths: set = set()
        walk_errors: List[OSError] = []
        for current_dir, dirnames, filenames in os.walk(abs_root, topdown=True, onerror=walk_errors.append):
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in (".git", "node_modules", ".venv", "venv", "__pycache__", ".cache", ".ingested")
                and not os.path.islink(os.path.join(current_dir, d))
                and not should_ignore_path(os.path.join(current_dir, d))
                and not should_ignore_path(os.path.realpath(os.path.join(current_dir, d)))
            ]

            if is_git_repo_root(current_dir):
                repo_name = os.path.basename(current_dir)
                report.repo_boundaries_handed_off += 1
                for doc_candidate in ("README.md", "AGENTS.md"):
                    candidate_path = os.path.join(current_dir, doc_candidate)
                    if os.path.isfile(candidate_path) and not os.path.islink(candidate_path):
                        report.files_discovered += 1
                        indexed = self.index_file(
                            candidate_path,
                            workspace=WorkspaceZone.REPO_BOUNDARIES.value,
                            handoff_repo=repo_name,
                            host_node=node_name,
                            _report=report,
                            force=force,
                        )
                        if indexed is not None:
                            seen_paths.add(os.path.abspath(candidate_path))
                env_dirs = [current_dir]
                projects_sub = os.path.join(current_dir, "projects")
                if os.path.isdir(projects_sub) and not os.path.islink(projects_sub):
                    try:
                        for sub in sorted(os.listdir(projects_sub)):
                            sub_p = os.path.join(projects_sub, sub)
                            if os.path.isdir(sub_p) and not os.path.islink(sub_p):
                                env_dirs.append(sub_p)
                    except OSError as exc:
                        walk_errors.append(exc)
                for ed in env_dirs:
                    try:
                        for fn in sorted(os.listdir(ed)):
                            low = fn.lower()
                            if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
                                ep = os.path.join(ed, fn)
                                if os.path.isfile(ep) and not os.path.islink(ep):
                                    report.files_discovered += 1
                                    indexed = self.index_file(
                                        ep,
                                        workspace=WorkspaceZone.SYSTEM_CONFIG.value,
                                        host_node=node_name,
                                        _report=report,
                                        force=force,
                                    )
                                    if indexed is not None:
                                        seen_paths.add(os.path.abspath(ep))
                    except OSError as exc:
                        walk_errors.append(exc)
                dirnames[:] = []
                continue

            for fname in sorted(filenames):
                fpath = os.path.join(current_dir, fname)
                if should_ignore_path(fpath) or os.path.islink(fpath):
                    continue
                report.files_discovered += 1
                indexed = self.index_file(fpath, workspace=workspace, host_node=node_name, _report=report, force=force)
                if indexed is not None:
                    seen_paths.add(os.path.abspath(fpath))

        if not walk_errors:
            db = self.SessionLocal()
            try:
                self._mark_missing_files_deleted(
                    db=db,
                    node_name=node_name,
                    scanned_roots=[abs_root],
                    seen_paths=seen_paths,
                    _report=report,
                )
            finally:
                db.close()

        report.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return report

    def _scan_remote_node_with_meta(
        self,
        node_name: str,
        roots: Optional[List[str]] = None,
        workspace: Optional[str] = None,
        ssh_target_override: Optional[str] = None,
        force: bool = False,
    ) -> Tuple[SyncReport, bool, List[str]]:
        """Scan a remote computer over SSH and return `(report, complete, errors)`."""
        t0 = time.perf_counter()
        fleet_map = load_fleet_nodes()
        node_cfg = fleet_map.get(node_name, {})
        raw_roots = list(roots or node_cfg.get("default_roots", ["/etc/systemd/system", "/etc/fstab"]))
        target_roots: List[str] = []
        seen_root_keys: set = set()
        for r in raw_roots:
            r_clean = (r or "").strip()
            if not r_clean:
                continue
            if r_clean.startswith("~"):
                r_norm = r_clean.rstrip("/") or "/"
            elif posixpath.isabs(r_clean):
                r_norm = posixpath.normpath(r_clean)
            else:
                r_norm = r_clean.rstrip("/") or "/"
            if r_norm not in seen_root_keys:
                seen_root_keys.add(r_norm)
                target_roots.append(r_norm)

        report = SyncReport(host_node=node_name, scanned_paths=target_roots)

        if ssh_target_override is not None and ssh_target_override.strip().startswith("-"):
            raise ValueError(f"Invalid ssh_target_override: {ssh_target_override!r}")

        ssh_target = ssh_target_override or probe_node_ssh(node_name, fleet_map=fleet_map)
        if not ssh_target:
            raise ConnectionError(f"Fleet node '{node_name}' is unreachable over SSH.")

        ws_override = (
            workspace.strip()
            if workspace and workspace.strip() and workspace.strip().lower() != "all"
            else None
        )
        db = self.SessionLocal()
        try:
            if force:
                known_hashes: Dict[str, str] = {}
                known_privacy: Dict[str, str] = {}
            else:
                active_rows = (
                    db.query(FSFile)
                    .filter(FSFile.host_node == node_name, FSFile.is_deleted == False)  # noqa: E712
                    .all()
                )
                eligible_rows = [
                    f for f in active_rows if ws_override is None or f.workspace == ws_override
                ]
                known_hashes = {f.file_path: f.file_hash for f in eligible_rows}
                known_privacy = {f.file_path: f.privacy_level for f in eligible_rows}
            for r_path in target_roots:
                ws_zone = classify_workspace_zone(r_path, workspace)
                wr = (
                    db.query(FSWatchRoot)
                    .filter(FSWatchRoot.host_node == node_name, FSWatchRoot.root_path == r_path)
                    .first()
                )
                if wr is None:
                    db.add(
                        FSWatchRoot(
                            host_node=node_name,
                            root_path=r_path,
                            workspace=ws_zone,
                            enabled=True,
                            last_scanned_at=datetime.now(timezone.utc),
                        )
                    )
                else:
                    wr.last_scanned_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()

        stream_kwargs: Dict[str, Any] = {
            "ssh_target": ssh_target,
            "roots": target_roots,
            "known_hashes": known_hashes,
        }
        try:
            sig = inspect.signature(stream_remote_node_entries)
            accepts_known_privacy = "known_privacy" in sig.parameters or any(
                p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
            )
        except (TypeError, ValueError):
            accepts_known_privacy = True
        if accepts_known_privacy:
            stream_kwargs["known_privacy"] = known_privacy

        entries = stream_remote_node_entries(**stream_kwargs)
        scan_truncated = getattr(entries, "truncated", False) is True
        scan_complete = (getattr(entries, "complete", False) is True) and not scan_truncated
        resolved_roots = getattr(entries, "resolved_roots", None)
        scan_errors = [str(e) for e in (getattr(entries, "errors", None) or [])]
        if scan_truncated and not any("truncated" in e.lower() for e in scan_errors):
            scan_errors.append("remote scan truncated (max_files/max_depth limit reached)")

        report.files_discovered = len(entries)
        seen_remote_paths: set = {
            entry["file_path"] for entry in entries if isinstance(entry, dict) and "file_path" in entry
        }
        for entry in entries:
            self.index_remote_entry(
                host_node=node_name,
                entry=entry,
                workspace=workspace,
                _report=report,
                force=force,
                seen_remote_paths=(seen_remote_paths if scan_complete else None),
                scanned_roots=target_roots,
                resolved_roots=resolved_roots,
                observed_remote_paths=seen_remote_paths,
            )

        if scan_complete:
            db = self.SessionLocal()
            try:
                self._mark_missing_files_deleted(
                    db=db,
                    node_name=node_name,
                    scanned_roots=target_roots,
                    seen_paths=seen_remote_paths,
                    _report=report,
                    resolved_roots=resolved_roots,
                )
            finally:
                db.close()

        report.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return report, scan_complete, scan_errors

    def scan_remote_node(
        self,
        node_name: str,
        roots: Optional[List[str]] = None,
        workspace: Optional[str] = None,
        ssh_target_override: Optional[str] = None,
        force: bool = False,
    ) -> SyncReport:
        """Scan a remote computer on the fleet over SSH and index its pages into KruschFS."""
        rep, _, _ = self._scan_remote_node_with_meta(
            node_name=node_name,
            roots=roots,
            workspace=workspace,
            ssh_target_override=ssh_target_override,
            force=force,
        )
        return rep

    def sync_fleet(self, nodes: Optional[List[str]] = None, force: bool = False) -> FleetSyncReport:
        """
        Synchronize all computers configured in `~/.krusch-fs/fleet.json` (or the local workstation).
        Online nodes are indexed immediately; sleeping/offline edge nodes are skipped in <2s.
        """
        t0 = time.perf_counter()
        try:
            raw_map = load_fleet_nodes()
        except Exception as exc:
            logger.error("Failed to load fleet nodes: %s", exc)
            return FleetSyncReport(
                total_nodes_configured=0,
                nodes_online_indexed=0,
                nodes_offline_skipped=0,
                total_files_indexed=0,
                total_pages_indexed=0,
                total_memories_extracted=0,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                nodes=[
                    FleetNodeSyncResult(
                        host_node="fleet_config",
                        role="Configuration",
                        status="error",
                        error=f"Failed to load fleet nodes: {exc}",
                    )
                ],
            )
        if not isinstance(raw_map, dict):
            logger.error("fleet_map is not a dict: %r", raw_map)
            return FleetSyncReport(
                total_nodes_configured=0,
                nodes_online_indexed=0,
                nodes_offline_skipped=0,
                total_files_indexed=0,
                total_pages_indexed=0,
                total_memories_extracted=0,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                nodes=[
                    FleetNodeSyncResult(
                        host_node="fleet_config",
                        role="Configuration",
                        status="error",
                        error="Invalid fleet map",
                    )
                ],
            )
        fleet_map = raw_map
        target_nodes = [n for n in (nodes or list(fleet_map.keys())) if n and n.strip().lower() != "all"]
        if not target_nodes:
            target_nodes = list(fleet_map.keys())
        node_results: List[FleetNodeSyncResult] = []

        total_files = 0
        total_pages = 0
        total_memories = 0
        online_cnt = 0
        offline_cnt = 0

        for node_name in target_nodes:
            cfg = fleet_map.get(node_name)
            if not isinstance(cfg, dict) or not cfg:
                node_results.append(
                    FleetNodeSyncResult(
                        host_node=node_name,
                        role="Unknown Node",
                        status="error",
                        error=f"Node '{node_name}' is not in configured fleet registry.",
                    )
                )
                continue

            if cfg.get("local"):
                try:
                    combined = SyncReport(host_node=node_name, scanned_paths=[])
                    for r_path in cfg.get("default_roots", []):
                        exp_path = os.path.expanduser(r_path)
                        if os.path.exists(exp_path):
                            sub = self.scan_path(exp_path, host_node=node_name, force=force)
                            combined.scanned_paths.extend(sub.scanned_paths)
                            combined.files_discovered += sub.files_discovered
                            combined.files_indexed += sub.files_indexed
                            combined.files_moved_in_place += sub.files_moved_in_place
                            combined.files_unchanged += sub.files_unchanged
                            combined.pages_indexed += sub.pages_indexed
                            combined.pages_unchanged_skipped += sub.pages_unchanged_skipped
                            combined.memories_auto_extracted += sub.memories_auto_extracted
                            combined.memories_relocated += sub.memories_relocated
                            combined.memories_flagged_drifted += sub.memories_flagged_drifted
                            combined.repo_boundaries_handed_off += sub.repo_boundaries_handed_off
                            combined.vault_locked_skipped += sub.vault_locked_skipped
                            combined.duration_ms = round(combined.duration_ms + sub.duration_ms, 2)
                    online_cnt += 1
                    total_files += combined.files_indexed
                    total_pages += combined.pages_indexed
                    total_memories += combined.memories_auto_extracted
                    node_results.append(
                        FleetNodeSyncResult(
                            host_node=node_name,
                            role=str(cfg.get("role", "Local Workstation")),
                            status="indexed",
                            ssh_target="local",
                            report=combined,
                        )
                    )
                except Exception as e:
                    node_results.append(
                        FleetNodeSyncResult(
                            host_node=node_name,
                            role=str(cfg.get("role", "Local Workstation")),
                            status="error",
                            ssh_target="local",
                            error=str(e),
                        )
                    )
            else:
                node_role = str(cfg.get("role", "Remote Node"))
                ssh_target = probe_node_ssh(node_name, fleet_map=fleet_map)
                if not ssh_target:
                    offline_cnt += 1
                    node_results.append(
                        FleetNodeSyncResult(
                            host_node=node_name,
                            role=node_role,
                            status="offline_skipped",
                            ssh_target=None,
                        )
                    )
                    continue
                try:
                    rep, scan_complete, scan_errors = self._scan_remote_node_with_meta(
                        node_name,
                        ssh_target_override=ssh_target,
                        force=force,
                    )
                    if not scan_complete:
                        err_msg = (
                            "; ".join(scan_errors)[:240]
                            if scan_errors
                            else "incomplete remote scan (missing completion metadata)"
                        )
                        node_results.append(
                            FleetNodeSyncResult(
                                host_node=node_name,
                                role=node_role,
                                status="error",
                                ssh_target=ssh_target,
                                error=err_msg,
                                report=rep,
                            )
                        )
                    else:
                        online_cnt += 1
                        total_files += rep.files_indexed
                        total_pages += rep.pages_indexed
                        total_memories += rep.memories_auto_extracted
                        node_results.append(
                            FleetNodeSyncResult(
                                host_node=node_name,
                                role=node_role,
                                status="indexed",
                                ssh_target=ssh_target,
                                report=rep,
                            )
                        )
                except Exception as e:
                    node_results.append(
                        FleetNodeSyncResult(
                            host_node=node_name,
                            role=node_role,
                            status="error",
                            ssh_target=ssh_target,
                            error=str(e),
                        )
                    )

        return FleetSyncReport(
            total_nodes_configured=len(target_nodes),
            nodes_online_indexed=online_cnt,
            nodes_offline_skipped=offline_cnt,
            total_files_indexed=total_files,
            total_pages_indexed=total_pages,
            total_memories_extracted=total_memories,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            nodes=node_results,
        )

    def remember_on_page(
        self,
        file_path: str,
        page_number: int,
        memory_content: str,
        quoted_sentence: str,
        category: str = "fact",
        memory_key: Optional[str] = None,
        host_node: Optional[str] = None,
    ) -> PageMemoryItem:
        """Write-Through Page Memory Anchor (`krusch_fs_remember_on_page`) across local or remote fleet files.

        Expects a 1-based page index (`page_number >= 1`).
        """
        # Validate page_number against non-numeric input and enforce 1-based page index (>= 1)
        validated_page = _validate_page_number(page_number)
        node_name = self._resolve_node(host_node)
        abs_path = os.path.abspath(os.path.expanduser(file_path)) if node_name == self.config.host_node else file_path

        clean_quote = (quoted_sentence or "").strip()
        if not clean_quote:
            raise ValueError("quoted_sentence is required to anchor a memory to a specific page (INV-12).")

        clean_content = (memory_content or "").strip()
        if not clean_content:
            raise ValueError("memory_content is required.")
        leak_reason = (
            scan_for_secret_leak(clean_content)
            or (scan_for_secret_leak(memory_key) if memory_key else None)
            or scan_for_secret_leak(clean_quote)
        )
        if leak_reason:
            raise ValueError(
                f"Secret Shield blocked page memory write (INV-FS-BUDGET-04): detected {leak_reason}."
            )

        self._precheck_local_page_bounds(node_name, abs_path, validated_page)
        self._refresh_local_file_if_needed(node_name, abs_path)

        db = self.SessionLocal()
        try:
            fs_file = (
                db.query(FSFile)
                .filter(
                    FSFile.host_node == node_name,
                    FSFile.file_path == abs_path,
                    FSFile.is_deleted == False,  # noqa: E712
                )
                .first()
            )
            if not fs_file:
                raise FileNotFoundError(f"File not found in KruschFS index for node '{node_name}': {abs_path}")

            fs_page = (
                db.query(FSPage)
                .filter(FSPage.file_id == fs_file.id, FSPage.page_number == validated_page)
                .first()
            )
            if not fs_page:
                raise ValueError(
                    f"Page {validated_page} does not exist in {fs_file.file_name} (total_pages={fs_file.total_pages})."
                )

            page_text = fs_page.page_text or ""
            pos = page_text.find(clean_quote)
            if pos < 0:
                norm_pattern = r"\s+".join(map(re.escape, clean_quote.split()))
                m = re.search(norm_pattern, page_text, flags=re.IGNORECASE)
                if not m:
                    raise ValueError(
                        f"Span grounding failed (INV-12): quoted_sentence '{clean_quote[:80]}' "
                        f"was not found on page {page_number} of {fs_file.file_name}."
                    )
                pos = m.start()
                end_pos = m.end()
                matched_verbatim = page_text[pos:end_pos]
            else:
                end_pos = pos + len(clean_quote)
                matched_verbatim = clean_quote

            matched_bbox = None
            if fs_page.blocks_json:
                try:
                    blocks = json.loads(fs_page.blocks_json)
                    for b in blocks:
                        b_text = b.get("text", "")
                        if matched_verbatim in b_text and b.get("bbox"):
                            matched_bbox = b["bbox"]
                            break
                except Exception:
                    matched_bbox = None

            existing_mem = (
                db.query(PageMemory)
                .filter(
                    PageMemory.file_id == fs_file.id,
                    PageMemory.page_number == fs_page.page_number,
                    PageMemory.category == category,
                    PageMemory.memory_key == memory_key,
                    PageMemory.memory_content == clean_content,
                    PageMemory.quoted_sentence == matched_verbatim,
                )
                .first()
            )
            active_tag = self._active_model_tag()
            if existing_mem is not None:
                existing_mem.workspace = fs_file.workspace
                existing_mem.page_id = fs_page.id
                existing_mem.printed_page = fs_page.printed_page
                existing_mem.citation = fs_page.citation
                existing_mem.locator = fs_page.locator or fs_page.section_header
                existing_mem.bbox = json.dumps(matched_bbox) if matched_bbox else existing_mem.bbox
                existing_mem.char_start = pos
                existing_mem.char_end = end_pos
                existing_mem.anchor_page_hash = fs_page.page_hash
                existing_mem.is_drifted = False
                existing_mem.auto_extracted = False
                if existing_mem.embed_model != active_tag or (
                    existing_mem.embedding_blob is None and existing_mem.embedding is None
                ):
                    vec = self._embed(
                        f"{memory_key or ''} {clean_content} {matched_verbatim}",
                        mode="document",
                    )
                    leg_emb, emb_blob, emb_tag = self._encode_vector_columns(vec)
                    existing_mem.embedding = leg_emb
                    existing_mem.embedding_blob = emb_blob
                    existing_mem.embed_model = emb_tag
                db.commit()
                db.refresh(existing_mem)
                return self._memory_to_item(existing_mem, fs_file.file_path, fs_page.page_hash, fs_file.host_node)

            vec = self._embed(
                f"{memory_key or ''} {clean_content} {matched_verbatim}",
                mode="document",
            )
            leg_emb, emb_blob, emb_tag = self._encode_vector_columns(vec)
            mem = PageMemory(
                file_id=fs_file.id,
                page_id=fs_page.id,
                workspace=fs_file.workspace,
                page_number=fs_page.page_number,
                printed_page=fs_page.printed_page,
                category=category,
                memory_key=memory_key,
                memory_content=clean_content,
                quoted_sentence=matched_verbatim,
                citation=fs_page.citation,
                locator=fs_page.locator or fs_page.section_header,
                bbox=json.dumps(matched_bbox) if matched_bbox else None,
                char_start=pos,
                char_end=end_pos,
                anchor_page_hash=fs_page.page_hash,
                is_drifted=False,
                auto_extracted=False,
                embedding=leg_emb,
                embedding_blob=emb_blob,
                embed_model=emb_tag,
            )
            db.add(mem)
            db.commit()
            db.refresh(mem)
            return self._memory_to_item(mem, fs_file.file_path, fs_page.page_hash, fs_file.host_node)
        finally:
            db.close()

    def get_page_tree(self, file_path: str, host_node: Optional[str] = None) -> FilePageTree:
        """Return the PageIndex Table of Contents tree (`krusch_fs_page_tree`) for a local or remote fleet file."""
        node_name = self._resolve_node(host_node)
        abs_path = os.path.abspath(os.path.expanduser(file_path)) if node_name == self.config.host_node else file_path
        self._refresh_local_file_if_needed(node_name, abs_path)

        db = self.SessionLocal()
        try:
            fs_file = (
                db.query(FSFile)
                .filter(
                    FSFile.host_node == node_name,
                    FSFile.file_path == abs_path,
                    FSFile.is_deleted == False,  # noqa: E712
                )
                .first()
            )
            if not fs_file:
                raise FileNotFoundError(f"File not found in KruschFS index for node '{node_name}': {abs_path}")

            pages = (
                db.query(FSPage)
                .filter(FSPage.file_id == fs_file.id)
                .order_by(FSPage.page_number.asc())
                .all()
            )
            all_memories = (
                db.query(PageMemory)
                .filter(PageMemory.file_id == fs_file.id)
                .order_by(PageMemory.page_number.asc(), PageMemory.id.asc())
                .all()
            )
            mem_by_page: Dict[int, List[PageMemory]] = {}
            for m in all_memories:
                mem_by_page.setdefault(m.page_number, []).append(m)

            nodes: List[PageTreeNode] = []
            for p in pages:
                p_mems = [
                    self._memory_to_item(m, fs_file.file_path, p.page_hash, fs_file.host_node)
                    for m in mem_by_page.get(p.page_number, [])
                ]
                drifted_cnt = sum(1 for m in p_mems if m.is_drifted)
                preview_text = " ".join((p.page_text or "").strip().split())[:200]
                nodes.append(
                    PageTreeNode(
                        page_number=p.page_number,
                        printed_page=p.printed_page,
                        section_header=p.section_header or f"Page {p.page_number}",
                        locator=p.locator,
                        page_hash=p.page_hash,
                        char_count=p.char_count,
                        memory_count=len(p_mems),
                        drifted_memory_count=drifted_cnt,
                        preview=preview_text,
                        memories=p_mems,
                    )
                )

            return FilePageTree(
                host_node=fs_file.host_node,
                file_id=fs_file.id,
                file_path=fs_file.file_path,
                file_name=fs_file.file_name,
                workspace=fs_file.workspace,
                mime_type=fs_file.mime_type,
                total_pages=fs_file.total_pages,
                total_memories=len(all_memories),
                privacy_level=fs_file.privacy_level,
                handoff_repo=fs_file.handoff_repo,
                pages=nodes,
            )
        finally:
            db.close()

    def read_page(
        self,
        file_path: str,
        page_number: int = 1,
        end_page: Optional[int] = None,
        host_node: Optional[str] = None,
    ) -> Union[PageView, List[PageView]]:
        """Hydrate a single page (or page range) of a local or remote fleet file (`krusch_fs_read_page`)."""
        validated_start = _validate_page_number(page_number)
        target_end = _validate_page_number(end_page) if end_page is not None else validated_start
        if end_page is not None and target_end < validated_start:
            raise InvalidPageNumberError(
                f"end_page ({target_end}) must be >= page_number ({validated_start})."
            )
        node_name = self._resolve_node(host_node)
        abs_path = os.path.abspath(os.path.expanduser(file_path)) if node_name == self.config.host_node else file_path
        self._precheck_local_page_bounds(
            node_name,
            abs_path,
            validated_start,
            target_end if end_page is not None else None,
        )
        self._refresh_local_file_if_needed(node_name, abs_path)

        db = self.SessionLocal()
        try:
            fs_file = (
                db.query(FSFile)
                .filter(
                    FSFile.host_node == node_name,
                    FSFile.file_path == abs_path,
                    FSFile.is_deleted == False,  # noqa: E712
                )
                .first()
            )
            if not fs_file:
                raise FileNotFoundError(f"File not found in KruschFS index for node '{node_name}': {abs_path}")

            if end_page is not None and target_end > fs_file.total_pages:
                raise PageNumberOutOfRangeError(
                    f"Requested end_page {target_end} out of range for {fs_file.file_name} (1..{fs_file.total_pages})."
                )
            pages = (
                db.query(FSPage)
                .filter(
                    FSPage.file_id == fs_file.id,
                    FSPage.page_number >= validated_start,
                    FSPage.page_number <= target_end,
                )
                .order_by(FSPage.page_number.asc())
                .all()
            )
            if not pages:
                raise ValueError(
                    f"Requested page {validated_start} out of range for {fs_file.file_name} (1..{fs_file.total_pages})."
                )

            all_range_mems = (
                db.query(PageMemory)
                .filter(
                    PageMemory.file_id == fs_file.id,
                    PageMemory.page_number >= validated_start,
                    PageMemory.page_number <= target_end,
                )
                .order_by(PageMemory.id.asc())
                .all()
            )
            mems_by_page: Dict[int, List[PageMemory]] = {}
            for rm in all_range_mems:
                mems_by_page.setdefault(rm.page_number, []).append(rm)

            views: List[PageView] = []
            for p in pages:
                mems = mems_by_page.get(p.page_number, [])
                blocks_list = []
                if p.blocks_json:
                    try:
                        blocks_list = json.loads(p.blocks_json)
                    except Exception:
                        blocks_list = []
                views.append(
                    PageView(
                        host_node=fs_file.host_node,
                        file_id=fs_file.id,
                        file_path=fs_file.file_path,
                        file_name=fs_file.file_name,
                        workspace=fs_file.workspace,
                        page_number=p.page_number,
                        total_pages=fs_file.total_pages,
                        printed_page=p.printed_page,
                        page_hash=p.page_hash,
                        section_header=p.section_header,
                        locator=p.locator,
                        citation=p.citation,
                        text=p.page_text,
                        ocr_applied=bool(p.ocr_applied),
                        ocr_confidence=p.ocr_confidence,
                        blocks=blocks_list,
                        memories=[
                            self._memory_to_item(m, fs_file.file_path, p.page_hash, fs_file.host_node) for m in mems
                        ],
                        privacy_level=fs_file.privacy_level,
                        handoff_repo=fs_file.handoff_repo,
                    )
                )

            return views[0] if end_page is None else views
        finally:
            db.close()

    def search(
        self,
        query: str,
        workspace: Optional[str] = None,
        path_prefix: Optional[str] = None,
        category: Optional[str] = None,
        host_node: Optional[str] = None,
        include_memories: bool = True,
        limit: int = 5,
        node: Optional[str] = None,
        top_k: Optional[int] = None,
        limit_tokens: Optional[int] = None,
    ) -> List[PageSearchHit]:
        """
        Hybrid RRF Search (`krusch_fs_search`) across all fleet nodes (or a specific `host_node`).
        Uses SQLite external-content Porter FTS5 + IEEE-754 Float32 `math.sumprod` + lazy Top-K `FSPage` hydration.
        """
        q_clean = (query or "").strip()
        if not q_clean:
            return []

        effective_node = host_node or node
        effective_limit = max(1, int(top_k if top_k is not None else limit))
        if workspace and workspace.strip().lower() == "all":
            workspace = None
        cat_norm = (category or "").strip().lower()
        mem_category: Optional[str] = category
        if cat_norm in ("", "all", "*"):
            mem_category = None
        elif cat_norm in ("systemd", "config", "env", "system_config", "service"):
            workspace = workspace or WorkspaceZone.SYSTEM_CONFIG.value
            mem_category = None
        elif cat_norm in ("docs", "user_docs", "document", "documents"):
            workspace = workspace or WorkspaceZone.USER_DOCS.value
            mem_category = None

        active_tag = self._active_model_tag()
        q_vec = self._embed(q_clean, mode="query")
        q_lower = q_clean.lower()
        q_tokens = set(QUERY_TOKEN_RE.findall(q_lower))
        now_ts = time.time()

        db = self.SessionLocal()
        try:
            has_file_filter = False
            file_q = db.query(FSFile).filter(FSFile.is_deleted == False)  # noqa: E712
            if effective_node and effective_node.strip().lower() != "all":
                file_q = file_q.filter(FSFile.host_node == effective_node)
                has_file_filter = True
            if workspace:
                file_q = file_q.filter(FSFile.workspace == workspace)
                has_file_filter = True
            if path_prefix:
                is_remote_filter = bool(
                    effective_node
                    and effective_node.strip().lower() != "all"
                    and effective_node.strip() != self.config.host_node
                )
                pref_raw = path_prefix if is_remote_filter else os.path.expanduser(path_prefix)
                pref_norm = pref_raw.rstrip("/") or "/"
                pref_with_slash = "/" if pref_norm == "/" else (pref_norm + "/")
                file_q = file_q.filter(
                    (FSFile.file_path == pref_norm)
                    | (func.substr(FSFile.file_path, 1, len(pref_with_slash)) == pref_with_slash)
                )
                has_file_filter = True

            files_map: Dict[int, FSFile] = {f.id: f for f in file_q.all()}
            if not files_map:
                return []

            valid_file_ids = list(files_map.keys())
            use_sql_in = has_file_filter and len(valid_file_ids) <= 800

            fts_page_scores: Dict[Tuple[int, int], float] = {}
            fts_mem_scores: Dict[int, float] = {}
            fts_active = False

            if self._is_sqlite:
                fts_match = build_fts5_match_query(q_clean)
                if fts_match:
                    try:
                        page_fts_rows = db.execute(
                            text(
                                "SELECT p.file_id, p.page_number, "
                                "-bm25(fs_pages_fts, 2.0, 1.5, 1.0, 1.0) AS score "
                                "FROM fs_pages_fts "
                                "JOIN fs_pages p ON p.id = fs_pages_fts.rowid "
                                "WHERE fs_pages_fts MATCH :q"
                            ),
                            {"q": fts_match},
                        ).fetchall()
                        fts_active = True
                        for fid, pnum, raw_bm25 in page_fts_rows:
                            if fid not in files_map:
                                continue
                            val = max(0.0, float(raw_bm25 or 0.0))
                            norm_bm25 = (val / (val + 1.5)) if val > 0.0 else 0.0
                            pkey = (int(fid), int(pnum))
                            if norm_bm25 > fts_page_scores.get(pkey, 0.0):
                                fts_page_scores[pkey] = norm_bm25

                        if include_memories:
                            mem_fts_rows = db.execute(
                                text(
                                    "SELECT m.id, -bm25(page_memories_fts, 2.5, 1.5, 1.0, 1.0) AS score "
                                    "FROM page_memories_fts "
                                    "JOIN page_memories m ON m.id = page_memories_fts.rowid "
                                    "WHERE page_memories_fts MATCH :q"
                                ),
                                {"q": fts_match},
                            ).fetchall()
                            for mid, raw_bm25 in mem_fts_rows:
                                val = max(0.0, float(raw_bm25 or 0.0))
                                if val > 0.0:
                                    fts_mem_scores[int(mid)] = val / (val + 1.5)
                    except Exception:
                        fts_active = False
                else:
                    try:
                        has_fts_tbl = db.execute(
                            text(
                                "SELECT 1 FROM sqlite_master "
                                "WHERE type='table' AND name='fs_pages_fts'"
                            )
                        ).scalar()
                        fts_active = bool(has_fts_tbl)
                    except Exception:
                        fts_active = False

            # Only non-SQLite (or builds without FTS5) needs fallback page_text for lexical scoring
            fallback_page_texts: Dict[Tuple[int, int], str] = {}
            if not fts_active and not mem_category:
                fb_q = db.query(FSPage.file_id, FSPage.page_number, FSPage.page_text)
                if use_sql_in:
                    fb_q = fb_q.filter(FSPage.file_id.in_(valid_file_ids))
                for fid, pnum, ptxt in fb_q.all():
                    if fid in files_map:
                        fallback_page_texts[(fid, pnum)] = ptxt or ""

            all_mems: List[PageMemory] = []
            mems_by_file_page: Dict[Tuple[int, int], List[PageMemory]] = {}
            if include_memories:
                mem_q = db.query(PageMemory)
                if use_sql_in:
                    mem_q = mem_q.filter(PageMemory.file_id.in_(valid_file_ids))
                all_mems = [
                    m for m in mem_q.order_by(PageMemory.id.asc()).all() if m.file_id in files_map
                ]
                for m in all_mems:
                    mems_by_file_page.setdefault((m.file_id, m.page_number), []).append(m)

            candidates: Dict[Tuple[int, int], Dict[str, Any]] = {}

            def _is_exact_memory_key(mem_key: Optional[str]) -> bool:
                if not mem_key:
                    return False
                mk = mem_key.strip().lower()
                if not mk:
                    return False
                if mk == q_lower or mk in q_tokens:
                    return True
                return (
                    re.search(rf"(?<![a-z0-9_]){re.escape(mk)}(?![a-z0-9_])", q_lower)
                    is not None
                )

            q_phrase_re = re.compile(rf"(?<!\w){re.escape(q_lower)}(?!\w)") if q_lower else None

            def _lexical_score(text_blob: str) -> float:
                if not q_tokens or not text_blob:
                    return 0.0
                lower_blob = text_blob.lower()
                if not any(tok in lower_blob for tok in q_tokens):
                    return 0.0
                blob_tokens = set(QUERY_TOKEN_RE.findall(lower_blob))
                overlap = len(q_tokens & blob_tokens) / max(1, len(q_tokens))
                phrase_bonus = (
                    0.35
                    if (q_phrase_re is not None and q_phrase_re.search(lower_blob) is not None)
                    else 0.0
                )
                return overlap + phrase_bonus

            def _stem_overlap_score(text_blob: str, stem_fn=_simple_stem_token) -> float:
                if not q_tokens or not text_blob:
                    return 0.0
                lower_blob = text_blob.lower()
                raw_tokens = QUERY_TOKEN_RE.findall(lower_blob)
                blob_tokens = {
                    tok.strip(".,;:!?()[]{}'\"`") for tok in raw_tokens
                } - {""}
                if not blob_tokens:
                    return 0.0
                q_stems = {stem_fn(t.strip(".,;:!?()[]{}'\"`")) for t in q_tokens if t.strip(".,;:!?()[]{}'\"`")}
                b_stems = {stem_fn(t) for t in blob_tokens}
                hits_cnt = len(q_stems & b_stems)
                return hits_cnt / max(1, len(q_tokens))

            q_vec_is_sparse = False
            if q_vec is not None and len(q_vec) > 0:
                q_sample = q_vec[:64]
                q_vec_is_sparse = (
                    sum(1 for x in q_sample if abs(float(x)) > 1e-7) < min(12, len(q_sample))
                )

            def _dense_score(doc_vec) -> float:
                if q_vec is None or doc_vec is None:
                    return 0.0
                raw_cos = fast_unit_dot(q_vec, doc_vec)
                if raw_cos <= 0.0:
                    return 0.0
                if q_vec_is_sparse:
                    return min(1.0, float(raw_cos))
                return calibrate_query_similarity(
                    raw_cos,
                    model=self.config.embed_model,
                    backend=self.config.embed_backend,
                    query_vec=None,
                )

            if include_memories:
                for m in all_mems:
                    if mem_category and m.category != mem_category:
                        continue
                    f_obj = files_map.get(m.file_id)
                    if not f_obj:
                        continue
                    searchable = (
                        f"{f_obj.host_node} {f_obj.file_name} {m.memory_key or ''} "
                        f"{m.memory_content} {m.quoted_sentence} {m.locator or ''}"
                    )
                    fts_m_score = fts_mem_scores.get(m.id, 0.0)
                    lex = max(_lexical_score(searchable), fts_m_score)
                    m_vec = self._resolve_cached_vec(
                        "mem",
                        m.id,
                        m.anchor_page_hash or "",
                        m.embedding_blob,
                        m.embedding,
                        m.embed_model,
                        active_tag,
                    )
                    dense = _dense_score(m_vec)
                    key_exact = 0.5 if _is_exact_memory_key(m.memory_key) else 0.0
                    raw_score = (
                        (lex + key_exact)
                        if q_vec is None
                        else ((0.55 * dense) + (0.45 * lex) + key_exact)
                    )
                    if raw_score <= 0.05 and not (q_vec is None and fts_m_score > 0.0):
                        continue

                    key = (m.file_id, m.page_number)
                    reasons = ["page_memory_match"]
                    if key_exact > 0:
                        reasons.append("exact_memory_key")
                    if m.is_drifted:
                        raw_score *= 0.75
                        reasons.append("memory_drifted_warning")

                    entry = candidates.get(key)
                    if entry is None or raw_score > entry["raw_score"]:
                        bbox_val = None
                        if m.bbox:
                            try:
                                bbox_val = json.loads(m.bbox)
                            except Exception:
                                bbox_val = None
                        candidates[key] = {
                            "raw_score": raw_score,
                            "match_source": "page_memory",
                            "match_reasons": reasons,
                            "snippet": f"[Memory: {m.memory_content}] (Quote: \"{m.quoted_sentence}\")",
                            "needs_page_slice": False,
                            "header": m.locator,
                            "locator": m.locator,
                            "citation": m.citation,
                            "bbox": bbox_val,
                            "char_start": m.char_start,
                            "char_end": m.char_end,
                        }

            if not mem_category:
                chunk_q = db.query(
                    FSChunk.id,
                    FSChunk.file_id,
                    FSChunk.page_number,
                    FSChunk.chunk_index,
                    FSChunk.citation,
                    FSChunk.header,
                    FSChunk.locator,
                    FSChunk.content,
                    FSChunk.source_hash,
                    FSChunk.char_start,
                    FSChunk.char_end,
                    FSChunk.bbox,
                    FSChunk.embedding_blob,
                    FSChunk.embedding,
                    FSChunk.embed_model,
                )
                if use_sql_in:
                    chunk_q = chunk_q.filter(FSChunk.file_id.in_(valid_file_ids))
                chunk_dense_range: Dict[Tuple[int, int], List[float]] = {}
                for (
                    c_id,
                    c_file_id,
                    c_page_num,
                    c_chunk_index,
                    c_citation,
                    c_header,
                    c_locator,
                    c_content,
                    c_source_hash,
                    c_char_start,
                    c_char_end,
                    c_bbox,
                    c_emb_blob,
                    c_legacy_emb,
                    c_emb_model,
                ) in chunk_q.all():
                    f_obj = files_map.get(c_file_id)
                    if not f_obj:
                        continue
                    key = (c_file_id, c_page_num)
                    inline_text = c_content or ""
                    if not inline_text and not fts_active:
                        fb_txt = fallback_page_texts.get(key, "")
                        if fb_txt:
                            if c_char_start is not None and c_char_end is not None:
                                inline_text = fb_txt[c_char_start:c_char_end]
                            else:
                                inline_text = fb_txt

                    searchable = (
                        f"{f_obj.host_node} {f_obj.file_name} {c_header or ''} "
                        f"{c_locator or ''} {inline_text}"
                    )
                    fts_p_score = fts_page_scores.get(key, 0.0)
                    lex = max(_lexical_score(searchable), fts_p_score)
                    c_vec = self._resolve_cached_vec(
                        "chk",
                        c_id,
                        c_source_hash or "",
                        c_emb_blob,
                        c_legacy_emb,
                        c_emb_model,
                        active_tag,
                    )
                    dense = _dense_score(c_vec)
                    raw_score = lex if q_vec is None else ((0.50 * dense) + (0.50 * lex))
                    if raw_score <= 0.05 and not (q_vec is None and fts_p_score > 0.0):
                        continue

                    d_bounds = chunk_dense_range.get(key)
                    if d_bounds is None:
                        chunk_dense_range[key] = [dense, dense]
                    else:
                        if dense < d_bounds[0]:
                            d_bounds[0] = dense
                        if dense > d_bounds[1]:
                            d_bounds[1] = dense

                    existing = candidates.get(key)
                    if existing is None:
                        bbox_val = None
                        if c_bbox:
                            try:
                                bbox_val = json.loads(c_bbox)
                            except Exception:
                                bbox_val = None
                        candidates[key] = {
                            "raw_score": raw_score,
                            "match_source": "page_chunk",
                            "match_reasons": ["hybrid_chunk_match"],
                            "snippet": inline_text[:300].strip(),
                            "needs_page_slice": not bool(inline_text),
                            "header": c_header,
                            "locator": c_locator,
                            "citation": c_citation,
                            "bbox": bbox_val,
                            "char_start": c_char_start,
                            "char_end": c_char_end,
                            "chunk_count": 1,
                        }
                    else:
                        existing["chunk_count"] = existing.get("chunk_count", 1) + 1
                        is_memory_upgrade = existing["match_source"] == "page_memory"
                        if raw_score > existing["raw_score"] and not is_memory_upgrade:
                            bbox_val = None
                            if c_bbox:
                                try:
                                    bbox_val = json.loads(c_bbox)
                                except Exception:
                                    bbox_val = None
                            existing["snippet"] = inline_text[:300].strip()
                            existing["needs_page_slice"] = not bool(inline_text)
                            existing["header"] = c_header
                            existing["locator"] = c_locator
                            existing["citation"] = c_citation
                            existing["bbox"] = bbox_val
                            existing["char_start"] = c_char_start
                            existing["char_end"] = c_char_end
                        existing["raw_score"] = max(existing["raw_score"], raw_score) + (
                            0.15 if is_memory_upgrade else 0.0
                        )
                        if is_memory_upgrade:
                            existing["match_source"] = "hybrid_page_and_memory"
                        if "hybrid_chunk_match" not in existing["match_reasons"]:
                            existing["match_reasons"].append("hybrid_chunk_match")

                for key, d_bounds in chunk_dense_range.items():
                    cand = candidates.get(key)
                    if cand is not None:
                        cand["dense_advantage"] = (d_bounds[1] - d_bounds[0]) > 1e-6

            if not candidates:
                return []

            # Score & rank BEFORE hydrating FSPage (`INV-FS-FTS5-03`: lazy Top-K hydration only!)
            scored_keys: List[Tuple[float, Tuple[int, int], Dict[str, Any]]] = []
            for (file_id, page_num), cand in candidates.items():
                f_obj = files_map[file_id]
                effective_mtime = f_obj.mtime if f_obj.mtime is not None else now_ts
                effective_atime = f_obj.atime if f_obj.atime is not None else effective_mtime
                age_mod_days = max(0.0, (now_ts - effective_mtime) / 86400.0)
                age_acc_days = max(0.0, (now_ts - effective_atime) / 86400.0)
                decay = 0.7 * math.exp(-0.005 * age_mod_days) + 0.3 * math.exp(-0.01 * age_acc_days)
                final_score = round(cand["raw_score"] * decay, 4)
                scored_keys.append((final_score, (file_id, page_num), cand))

            scored_keys.sort(key=lambda item: item[0], reverse=True)
            top_scored = scored_keys[:effective_limit]

            top_pairs = [pair for _, pair, _ in top_scored]
            hydrated_pages: Dict[Tuple[int, int], Tuple[str, Optional[str], str]] = {}
            if top_pairs:
                page_rows = (
                    db.query(
                        FSPage.file_id,
                        FSPage.page_number,
                        FSPage.page_hash,
                        FSPage.printed_page,
                        FSPage.page_text,
                    )
                    .filter(tuple_(FSPage.file_id, FSPage.page_number).in_(top_pairs))
                    .all()
                )
                for fid, pnum, phash, pprinted, ptxt in page_rows:
                    hydrated_pages[(fid, pnum)] = (phash or "", pprinted, ptxt or "")

            disambiguate_pairs = [
                pair
                for _, pair, cand in top_scored
                if cand.get("match_source") == "page_chunk"
                and cand.get("needs_page_slice")
                and not cand.get("dense_advantage")
                and cand.get("chunk_count", 1) > 1
            ]
            disambig_chunks_by_pair: Dict[Tuple[int, int], List[Any]] = {}
            if disambiguate_pairs:
                d_rows = (
                    db.query(
                        FSChunk.file_id,
                        FSChunk.page_number,
                        FSChunk.chunk_index,
                        FSChunk.citation,
                        FSChunk.header,
                        FSChunk.locator,
                        FSChunk.content,
                        FSChunk.char_start,
                        FSChunk.char_end,
                        FSChunk.bbox,
                    )
                    .filter(tuple_(FSChunk.file_id, FSChunk.page_number).in_(disambiguate_pairs))
                    .order_by(FSChunk.chunk_index.asc())
                    .all()
                )
                for row in d_rows:
                    disambig_chunks_by_pair.setdefault((row[0], row[1]), []).append(row)

            hits: List[PageSearchHit] = []
            for final_score, (file_id, page_num), cand in top_scored:
                f_obj = files_map[file_id]
                p_hash, p_printed, p_text = hydrated_pages.get((file_id, page_num), ("", None, ""))

                snippet = cand["snippet"]
                d_chunks = disambig_chunks_by_pair.get((file_id, page_num))
                if d_chunks and p_text:
                    chunk_entries: List[Tuple[str, Any, Any, Any, Any, Any, Any, str]] = []
                    for row in d_chunks:
                        _, _, c_idx, c_cit, c_hdr, c_loc, c_cnt, c_start, c_end, c_bbox = row
                        c_text = c_cnt or ""
                        if not c_text:
                            if c_start is not None and c_end is not None:
                                c_text = p_text[c_start:c_end]
                            else:
                                c_text = p_text
                        chunk_entries.append((c_text, c_idx, c_cit, c_hdr, c_loc, c_start, c_end, c_bbox))

                    best_row = None
                    best_key = (-1.0, -1.0, -1.0, 0)
                    for c_text, c_idx, c_cit, c_hdr, c_loc, c_start, c_end, c_bbox in chunk_entries:
                        c_hay = f"{f_obj.host_node} {f_obj.file_name} {c_hdr or ''} {c_loc or ''} {c_text}"
                        c_lex = _lexical_score(c_hay)
                        c_pstem = _stem_overlap_score(c_hay, _primary_stem_token)
                        c_sstem = _stem_overlap_score(c_hay, _simple_stem_token)
                        rank_key = (c_lex, c_pstem, c_sstem, -int(c_idx or 0))
                        if best_row is None or rank_key > best_key:
                            best_key = rank_key
                            best_row = (c_cit, c_hdr, c_loc, c_text, c_start, c_end, c_bbox)

                    if best_row is not None and (best_key[0] > 0.0 or best_key[1] > 0.0 or best_key[2] > 0.0):
                        c_cit, c_hdr, c_loc, c_text, c_start, c_end, c_bbox = best_row
                        bbox_val = None
                        if c_bbox:
                            try:
                                bbox_val = json.loads(c_bbox)
                            except Exception:
                                bbox_val = None
                        cand["citation"] = c_cit
                        cand["header"] = c_hdr
                        cand["locator"] = c_loc
                        cand["char_start"] = c_start
                        cand["char_end"] = c_end
                        cand["bbox"] = bbox_val
                        snippet = (c_text or p_text)[:300].strip() or p_text[:300].strip()

                if (not snippet or (cand.get("needs_page_slice") and not d_chunks)) and p_text:
                    c_start = cand["char_start"]
                    c_end = cand["char_end"]
                    if c_start is not None and c_end is not None:
                        sliced = p_text[c_start:c_end]
                    else:
                        sliced = p_text
                    snippet = (sliced or p_text)[:300].strip() or p_text[:300].strip()

                raw_page_mems = mems_by_file_page.get((file_id, page_num), [])
                pinned_mems = [m for m in raw_page_mems if not m.auto_extracted]
                auto_mems = [m for m in raw_page_mems if m.auto_extracted]
                if len(auto_mems) > 1:
                    auto_mems.sort(
                        key=lambda m: (
                            1 if _is_exact_memory_key(m.memory_key) else 0,
                            max(
                                _lexical_score(
                                    f"{m.memory_key or ''} {m.memory_content} {m.quoted_sentence}"
                                ),
                                fts_mem_scores.get(m.id, 0.0),
                            ),
                            -(m.id or 0),
                        ),
                        reverse=True,
                    )
                if len(auto_mems) > 3:
                    auto_mems = auto_mems[:3]

                bounded_mems = [
                    self._memory_to_item(m, f_obj.file_path, p_hash, f_obj.host_node)
                    for m in (pinned_mems + auto_mems)
                ]

                hits.append(
                    PageSearchHit(
                        host_node=f_obj.host_node,
                        file_id=f_obj.id,
                        file_path=f_obj.file_path,
                        file_name=f_obj.file_name,
                        workspace=f_obj.workspace,
                        page_number=page_num,
                        printed_page=p_printed,
                        citation=cand["citation"],
                        header=cand["header"],
                        locator=cand["locator"],
                        score=final_score,
                        match_source=cand["match_source"],
                        match_reasons=cand["match_reasons"],
                        snippet=snippet,
                        bbox=cand["bbox"],
                        char_start=cand["char_start"],
                        char_end=cand["char_end"],
                        page_hash=p_hash,
                        page_memories=bounded_mems,
                        handoff_repo=f_obj.handoff_repo,
                    )
                )

            if limit_tokens is not None and int(limit_tokens) > 0 and len(hits) > 1:
                max_chars = int(limit_tokens) * 4
                budgeted_hits: List[PageSearchHit] = []
                used_chars = 0
                for idx, h in enumerate(hits):
                    hit_chars = len(json.dumps(h.model_dump()))
                    if idx == 0 or (used_chars + hit_chars) <= max_chars:
                        budgeted_hits.append(h)
                        used_chars += hit_chars
                    else:
                        break
                return budgeted_hits

            return hits
        finally:
            db.close()

    def locate(
        self,
        pattern: Optional[str] = None,
        workspace: Optional[str] = None,
        extension: Optional[str] = None,
        min_size_mb: Optional[float] = None,
        modified_within_hours: Optional[float] = None,
        find_duplicates: bool = False,
        host_node: Optional[str] = None,
        limit: int = 25,
        node: Optional[str] = None,
        category: Optional[str] = None,
        min_size_bytes: Optional[int] = None,
    ) -> List[FileLocationHit]:
        """Fast Tier-A metadata & inode locator across the fleet (`krusch_fs_locate`)."""
        effective_node = host_node or node
        if workspace and workspace.strip().lower() == "all":
            workspace = None
        cat_norm = (category or "").strip().lower()
        if cat_norm in ("systemd", "config", "env", "system_config", "service") and not workspace:
            workspace = WorkspaceZone.SYSTEM_CONFIG.value
        elif cat_norm in ("docs", "user_docs", "document", "documents") and not workspace:
            workspace = WorkspaceZone.USER_DOCS.value

        db = self.SessionLocal()
        try:
            q = db.query(FSFile).filter(FSFile.is_deleted == False)  # noqa: E712
            if effective_node and effective_node.strip().lower() != "all":
                q = q.filter(FSFile.host_node == effective_node)
            if workspace:
                q = q.filter(FSFile.workspace == workspace)
            glob_pattern: Optional[str] = None
            if pattern:
                p_clean = pattern.strip()
                if p_clean not in ("*", "**", "*.*", ""):
                    has_glob_meta = ("*" in p_clean or "?" in p_clean) or (
                        "[" in p_clean and "]" in p_clean[p_clean.index("[") + 1 :]
                    )
                    if has_glob_meta:
                        glob_pattern = p_clean.lower()
                    else:
                        sql_lit = (
                            p_clean.replace("\\", "\\\\")
                            .replace("%", "\\%")
                            .replace("_", "\\_")
                        )
                        pat = f"%{sql_lit}%"
                        q = q.filter(
                            (FSFile.file_name.ilike(pat, escape="\\"))
                            | (FSFile.file_path.ilike(pat, escape="\\"))
                        )
            if extension:
                ext_norm = extension if extension.startswith(".") else f".{extension}"
                q = q.filter(FSFile.extension == ext_norm.lower())
            if min_size_mb is not None:
                q = q.filter(FSFile.size_bytes >= int(float(min_size_mb) * 1024 * 1024))
            elif min_size_bytes is not None and int(min_size_bytes) > 0:
                q = q.filter(FSFile.size_bytes >= int(min_size_bytes))
            if modified_within_hours is not None:
                cutoff = time.time() - (float(modified_within_hours) * 3600.0)
                q = q.filter(FSFile.mtime >= cutoff)

            if isinstance(limit, bool):
                raise ValueError("limit must be an integer, not bool")
            effective_limit = min(max(1, int(limit)), 9_223_372_036_854_775_807)

            glob_re = _glob_to_regex(glob_pattern) if glob_pattern is not None else None
            glob_is_path = bool(glob_pattern and "/" in glob_pattern)

            def _matches_glob(row: FSFile) -> bool:
                if glob_re is None:
                    return True
                return bool(glob_re.match(row.file_path if glob_is_path else row.file_name))

            if find_duplicates:
                dup_q = q.filter(
                    FSFile.privacy_level != PrivacyLevel.VAULT_LOCKED.value,
                    FSFile.size_bytes <= self.config.max_parse_bytes,
                )
                rows = dup_q.order_by(FSFile.mtime.desc()).all()
                if glob_pattern is not None:
                    rows = [r for r in rows if _matches_glob(r)]
                hash_counts: Dict[str, int] = {}
                for r in rows:
                    hash_counts[r.file_hash] = hash_counts.get(r.file_hash, 0) + 1
                selected_rows = [r for r in rows if hash_counts.get(r.file_hash, 0) > 1][:effective_limit]
            elif glob_pattern is not None:
                all_rows = q.order_by(FSFile.mtime.desc()).all()
                selected_rows = [r for r in all_rows if _matches_glob(r)][:effective_limit]
            else:
                selected_rows = q.order_by(FSFile.mtime.desc()).limit(effective_limit).all()

            mem_counts: Dict[int, int] = {}
            if selected_rows:
                selected_ids = [r.id for r in selected_rows]
                for i in range(0, len(selected_ids), 500):
                    batch_ids = selected_ids[i : i + 500]
                    for fid, cnt in (
                        db.query(PageMemory.file_id, func.count(PageMemory.id))
                        .filter(PageMemory.file_id.in_(batch_ids))
                        .group_by(PageMemory.file_id)
                        .all()
                    ):
                        mem_counts[int(fid)] = int(cnt)

            results: List[FileLocationHit] = []
            for r in selected_rows:
                mem_cnt = mem_counts.get(r.id, 0)
                results.append(
                    FileLocationHit(
                        host_node=r.host_node,
                        file_id=r.id,
                        file_path=r.file_path,
                        file_name=r.file_name,
                        workspace=r.workspace,
                        extension=r.extension,
                        mime_type=r.mime_type,
                        size_bytes=r.size_bytes,
                        inode=decode_inode_from_db(r.inode),
                        mtime=r.mtime,
                        file_hash=r.file_hash,
                        total_pages=r.total_pages,
                        memory_count=mem_cnt,
                        privacy_level=r.privacy_level,
                        handoff_repo=r.handoff_repo,
                    )
                )
            return results
        finally:
            db.close()

    def status(self) -> Dict[str, Any]:
        """Return index health, counts per fleet node and workspace zone, and drifted memory diagnostics."""
        db = self.SessionLocal()
        try:
            active_files = db.query(FSFile).filter(FSFile.is_deleted == False).all()  # noqa: E712
            total_pages = (
                db.query(FSPage)
                .join(FSFile, FSPage.file_id == FSFile.id)
                .filter(FSFile.is_deleted == False)  # noqa: E712
                .count()
            )
            total_chunks = (
                db.query(FSChunk)
                .join(FSFile, FSChunk.file_id == FSFile.id)
                .filter(FSFile.is_deleted == False)  # noqa: E712
                .count()
            )
            total_memories = db.query(PageMemory).count()
            drifted_memories = db.query(PageMemory).filter(PageMemory.is_drifted == True).count()  # noqa: E712
            roots = db.query(FSWatchRoot).all()

            by_workspace: Dict[str, int] = {ws.value: 0 for ws in WorkspaceZone}
            by_host_node: Dict[str, int] = {}
            for f in active_files:
                by_workspace[f.workspace] = by_workspace.get(f.workspace, 0) + 1
                by_host_node[f.host_node] = by_host_node.get(f.host_node, 0) + 1

            try:
                safe_db_url = _redact_url_query_secrets(
                    make_url(self.config.db_url).render_as_string(hide_password=True)
                )
            except Exception:
                safe_db_url = "<redacted-db-url>"

            return {
                "default_host_node": self.config.host_node,
                "db_url": safe_db_url,
                "total_files": len(active_files),
                "total_pages": total_pages,
                "total_chunks": total_chunks,
                "total_page_memories": total_memories,
                "drifted_page_memories": drifted_memories,
                "files_by_host_node": by_host_node,
                "files_by_workspace": by_workspace,
                "watch_roots": [
                    {
                        "host_node": r.host_node,
                        "root_path": r.root_path,
                        "workspace": r.workspace,
                        "enabled": r.enabled,
                        "last_scanned_at": r.last_scanned_at.isoformat() if r.last_scanned_at else None,
                    }
                    for r in roots
                ],
            }
        finally:
            db.close()
