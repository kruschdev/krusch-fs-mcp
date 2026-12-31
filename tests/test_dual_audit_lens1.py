"""
Targeted Regression Tests for Dual-Audit R01 Lens 1 (`krusch-fs`).
Covers fleet.py, shield.py, store.py, embeddings.py, models.py, and config.py.
"""

import argparse
import hashlib
import importlib.util
import json
import math
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError
from sqlalchemy import Text, text
from sqlalchemy.pool import StaticPool

from krusch_fs.config import get_host_node, validate_nodes, validate_single_node
from krusch_fs.embeddings import (
    _normalize_model_name,
    _ollama_api_model_name,
    calibrate_query_similarity,
    canonical_embed_model_tag,
    cosine_similarity,
    embed_batch,
    embed_text,
)
from krusch_fs.fleet import (
    IGNORED_DIRS,
    REMOTE_SCANNER_SCRIPT_TEMPLATE,
    RemoteScanResult,
    TEXT_EXTS,
    load_fleet_nodes,
    probe_node_ssh,
    stream_remote_node_entries,
    validate_fleet_topology,
)
from krusch_fs.models import KruschFSConfig, PrivacyLevel, _default_embed_backend
from krusch_fs.shield import (
    _has_unescaped_delim,
    _redact_systemd_env_line,
    _segment_unpaged_text_into_pages,
    classify_privacy_level,
    classify_workspace_zone,
    compute_fast_file_hash,
    compute_page_hash,
    find_git_repo_root,
    is_env_filename,
    parse_os_file_with_nexus,
    parse_remote_text_with_nexus,
    redact_env_content_to_pages,
)
from krusch_fs.store import (
    FSPage,
    PageMemory,
    _migrate_postgres_columns,
    build_fts5_match_query,
    create_db_session_factory,
    decode_inode_from_db,
    encode_inode_for_db,
    migrate_sqlite_schema_and_fts5,
    pack_float32_vector,
    resolve_stored_vector,
)


def _run_remote_scanner(payload_obj: dict) -> list[dict]:
    script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
        "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
    )
    proc = subprocess.run([sys.executable, "-c", script_code], capture_output=True, text=True, check=True)
    return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]


def test_stream_remote_node_entries_nonzero_exit_and_meta_sentinel(monkeypatch):
    # Non-zero SSH exit must raise RuntimeError
    def fake_fail(cmd, *args, **kwargs):
        return SimpleNamespace(returncode=255, stdout="", stderr="Permission denied (publickey)")

    monkeypatch.setattr(subprocess, "run", fake_fail)
    with pytest.raises(RuntimeError, match="rc=255"):
        stream_remote_node_entries("10.0.0.10", ["/etc"], {})

    # Valid entry + meta sentinel stripped cleanly
    valid_entry = {
        "file_path": "/etc/hosts",
        "device_id": "1",
        "inode": 42,
        "size_bytes": 120,
        "mtime": 1700000000.0,
        "atime": 1700000000.0,
        "privacy_level": "standard",
        "file_hash": "abc123",
        "unchanged": False,
        "handoff_repo": None,
        "text_content": "127.0.0.1 localhost\n",
    }
    meta = {
        "__krusch_fs_meta__": True,
        "complete": True,
        "truncated": False,
        "errors": [],
        "resolved_roots": {"~/docs": "/home/alice/docs"},
    }

    def fake_ok(cmd, *args, **kwargs):
        assert '\\"emit_meta\\": true' in kwargs["input"]
        return SimpleNamespace(
            returncode=0,
            stdout=json.dumps(valid_entry) + "\n" + json.dumps(meta) + "\n",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", fake_ok)
    res = stream_remote_node_entries("10.0.0.10", ["~/docs"], {})
    assert isinstance(res, RemoteScanResult)
    assert len(res) == 1
    assert res.complete is True
    assert res.truncated is False
    assert res.errors == []
    assert res.resolved_roots == {"~/docs": "/home/alice/docs"}

    # Missing sentinel yields complete=False
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps(valid_entry) + "\n", stderr=""),
    )
    res_no_meta = stream_remote_node_entries("10.0.0.10", ["/etc"], {})
    assert res_no_meta.complete is False

    # Malformed line + invalid entry (bool inode, NaN mtime) recorded in errors and complete=False
    bad_entry_bool = dict(valid_entry, inode=True)
    bad_entry_nan = dict(valid_entry, mtime=float("nan"))
    stdout_bad = "\n".join(
        [
            "{not-json",
            json.dumps(bad_entry_bool),
            json.dumps(bad_entry_nan),
            json.dumps(meta),
        ]
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=stdout_bad, stderr=""),
    )
    res_bad = stream_remote_node_entries("10.0.0.10", ["/etc"], {})
    assert len(res_bad) == 0
    assert res_bad.complete is False
    assert len(res_bad.errors) == 3


def test_remote_scanner_meta_gating_truncation_fifo_and_masking(tmp_path):
    # 1. Without emit_meta -> no meta sentinel line
    doc = tmp_path / "note.md"
    doc.write_text("# Title\nHello\n", encoding="utf-8")
    no_meta = _run_remote_scanner({"roots": [str(doc)], "known_hashes": {}, "max_depth": 2, "max_files": 10})
    assert len(no_meta) == 1
    assert "__krusch_fs_meta__" not in no_meta[0]

    # 2. With emit_meta=True -> meta sentinel emitted with resolved_roots
    with_meta = _run_remote_scanner(
        {"roots": [str(doc)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert len(with_meta) == 2
    assert with_meta[-1]["__krusch_fs_meta__"] is True
    assert with_meta[-1]["complete"] is True
    assert with_meta[-1]["resolved_roots"][str(doc)] == os.path.abspath(str(doc))

    # 3. FIFO is skipped safely (S_ISREG check)
    fifo_dir = tmp_path / "fifo_dir"
    fifo_dir.mkdir()
    fifo_path = fifo_dir / "pipe.txt"
    os.mkfifo(fifo_path)
    fifo_res = _run_remote_scanner(
        {"roots": [str(fifo_dir)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert fifo_res[-1]["__krusch_fs_meta__"] is True
    assert len(fifo_res) == 1  # only meta, FIFO not read or emitted

    # 4. max_files truncation inside .git handoff loops
    repo = tmp_path / "mini_repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "README.md").write_text("# Repo\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    (repo / ".env").write_text("API_KEY=supersecret\n", encoding="utf-8")
    trunc_res = _run_remote_scanner(
        {"roots": [str(repo)], "known_hashes": {}, "max_depth": 2, "max_files": 1, "emit_meta": True}
    )
    assert trunc_res[-1]["truncated"] is True
    assert trunc_res[-1]["complete"] is False
    assert len(trunc_res) == 2  # 1 entry + meta

    # 5. Enclosing .git detection when scanning nested subdir of a repo
    sub = repo / "src" / "pkg"
    sub.mkdir(parents=True)
    (sub / "secret.py").write_text("X = 1\n", encoding="utf-8")
    sub_res = _run_remote_scanner(
        {"roots": [str(sub)], "known_hashes": {}, "max_depth": 3, "max_files": 20, "emit_meta": True}
    )
    entries = [r for r in sub_res if not r.get("__krusch_fs_meta__")]
    assert not any(e["file_path"].endswith("secret.py") for e in entries)
    assert any(e["handoff_repo"] == "mini_repo" for e in entries)

    # 6. Remote systemd Environment= masking (spaces, escaped quotes, line continuation)
    svc = tmp_path / "app.service"
    svc.write_text(
        "[Unit]\nDescription=App\n\n[Service]\n"
        'Environment="TOKEN=abc \\"quoted\\" def" \'ALT=single val\' PLAIN=raw \\\n'
        '  "CONT_KEY=cont secret value" \\\n'
        "  dangling_secret\n"
        "ExecStart=/usr/bin/app\n",
        encoding="utf-8",
    )
    svc_res = _run_remote_scanner(
        {"roots": [str(svc)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    svc_text = svc_res[0]["text_content"]
    assert "TOKEN=[REDACTED]" in svc_text
    assert "ALT=[REDACTED]" in svc_text
    assert "PLAIN=[REDACTED]" in svc_text
    assert "CONT_KEY=[REDACTED]" in svc_text
    for leaked in ("abc", "quoted", "single val", "raw", "cont secret value", "dangling_secret"):
        assert leaked not in svc_text

    # 7. Remote .env masking parity: BOM, commented secrets, single-quote trailing backslash
    env_p = tmp_path / ".env.test"
    env_bytes = (
        "\ufeffFIRST_KEY=bom_secret\n"
        "# COMMENTED_KEY=hidden_val\n"
        "# note sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456\n"
        "# harmless comment\n"
        "SQ_KEY='trailing_bs\\'\n"
        "AFTER_SQ=must_be_redacted\n"
    ).encode("utf-8")
    env_p.write_bytes(env_bytes)
    env_res = _run_remote_scanner(
        {"roots": [str(env_p)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    env_txt = env_res[0]["text_content"]
    assert "FIRST_KEY=[REDACTED]" in env_txt
    assert "SQ_KEY=[REDACTED]" in env_txt
    assert "AFTER_SQ=[REDACTED]" in env_txt
    assert env_txt.count("# [REDACTED_COMMENT]") == 2
    assert "# harmless comment" in env_txt
    for leaked in ("bom_secret", "hidden_val", "sk-proj-", "trailing_bs", "must_be_redacted"):
        assert leaked not in env_txt


def test_fleet_parity_topology_validation_and_probe_deadline(tmp_path, monkeypatch):
    # IGNORED_DIRS does not unconditionally ignore .config; TEXT_EXTS includes .log/.socket/.mount/.target
    assert ".config" not in IGNORED_DIRS
    assert {".log", ".socket", ".mount", ".target"}.issubset(TEXT_EXTS)

    # validate_fleet_topology checks bool local and non-empty string list items
    assert not validate_fleet_topology({"n1": {"local": "yes"}})
    assert not validate_fleet_topology({"n1": {"ssh_targets": ["ok", ""]}})
    assert not validate_fleet_topology({"n1": {"default_roots": [123]}})
    assert validate_fleet_topology({"n1": {"local": False, "ssh_targets": ["h1"], "default_roots": ["/etc"]}})

    # load_fleet_nodes deduplicates normalized roots preserving order
    cfg_path = tmp_path / "fleet.json"
    cfg_path.write_text(
        json.dumps(
            {
                "n1": {
                    "local": False,
                    "ssh_targets": ["10.0.0.2"],
                    "default_roots": ["/etc/", "/etc", "~/docs/", "~/docs", "/var/log"],
                }
            }
        ),
        encoding="utf-8",
    )
    loaded = load_fleet_nodes(str(cfg_path))
    assert loaded["n1"]["default_roots"] == ["/etc", "~/docs", "/var/log"]

    # probe_node_ssh returns None immediately on FileNotFoundError
    calls = []

    def fake_missing_ssh(cmd, *args, **kwargs):
        calls.append(cmd)
        raise FileNotFoundError("ssh not found")

    monkeypatch.setattr(subprocess, "run", fake_missing_ssh)
    fleet_map = {"r1": {"local": False, "ssh_targets": ["h1", "h2", "h3"]}}
    assert probe_node_ssh("r1", timeout_sec=1.0, fleet_map=fleet_map) is None
    assert len(calls) == 1

    # probe_node_ssh enforces total monotonic deadline across multiple targets
    timeouts_seen = []

    def fake_slow_ssh(cmd, *args, **kwargs):
        timeouts_seen.append(kwargs["timeout"])
        time.sleep(0.25)
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    monkeypatch.setattr(subprocess, "run", fake_slow_ssh)
    t0 = time.monotonic()
    assert probe_node_ssh("r1", timeout_sec=0.5, fleet_map=fleet_map) is None
    elapsed = time.monotonic() - t0
    assert elapsed < 1.2
    assert len(timeouts_seen) >= 1
    assert timeouts_seen[0] <= 0.55


def test_shield_masking_bom_oserror_env_filename_offsets_and_hash(tmp_path):
    # 1. Single-quote trailing backslash does NOT escape closing quote
    assert _has_unescaped_delim("abc\\'", "'") is True
    assert _has_unescaped_delim("abc\\'", '"') is False
    assert _has_unescaped_delim('abc\\"', '"') is False

    # 2. is_env_filename reused across zone and privacy classification
    assert is_env_filename(".ENV") is True
    assert is_env_filename("notes.environment.md") is False
    assert classify_workspace_zone("/tmp/.ENV") == "system_config"
    assert classify_privacy_level("/tmp/.ENV", 10) == PrivacyLevel.KEYS_ONLY
    assert classify_workspace_zone("/tmp/notes.environment.md") == "user_docs"
    assert classify_privacy_level("/tmp/notes.environment.md", 10) == PrivacyLevel.STANDARD

    # 3. compute_page_hash normalizes CRLF only (preserves trailing double spaces)
    assert compute_page_hash("line1\r\nline2") == compute_page_hash("line1\nline2")
    assert compute_page_hash("line1  \nline2") != compute_page_hash("line1\nline2")

    # 4. .env BOM, commented secrets, single-quote backslash, and exact offsets
    env_file = tmp_path / ".env.local"
    env_file.write_bytes(
        (
            "\ufeffBOM_KEY=val1\n"
            "# OLD_SECRET=should_redact\n"
            "# leaked sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234\n"
            "# benign comment\n"
            "SQ_VAL='abc\\'\n"
            "DUP_KEY=first\n"
            "DUP_KEY=second\n"
        ).encode("utf-8")
    )
    res, slots = redact_env_content_to_pages(str(env_file), ".env.local", "h1")
    txt = res.pages[0].text
    assert "BOM_KEY=[REDACTED]" in txt
    assert "should_redact" not in txt
    assert "sk-ant-" not in txt
    assert txt.count("# [REDACTED_COMMENT]") == 2
    assert "# benign comment" in txt
    dup_slots = [s for s in slots if s["memory_key"] == "DUP_KEY"]
    assert len(dup_slots) == 2
    assert dup_slots[1]["char_start"] > dup_slots[0]["char_start"]
    for s in slots:
        assert txt[s["char_start"] : s["char_end"]] == s["quoted_sentence"]

    # Remote parser parity
    rem_res, rem_slots = parse_remote_text_with_nexus(
        str(env_file),
        env_file.read_text(encoding="utf-8-sig"),
        PrivacyLevel.KEYS_ONLY,
        "h1",
    )
    assert rem_res.pages[0].text.count("# [REDACTED_COMMENT]") == 2
    assert len([s for s in rem_slots if s["memory_key"] == "DUP_KEY"]) == 2

    # 5. Systemd masking + .socket/.mount/.target routing + exact duplicate offsets
    assert _redact_systemd_env_line('Environment="A=x \\"y\\" z" \'B=1 2\' C=3') == (
        'Environment="A=[REDACTED]" \'B=[REDACTED]\' C=[REDACTED]'
    )
    unit_text = (
        "[Service]\n"
        'Environment="SECRET=line1 val" \\\n'
        "  cont_secret_part\n"
        "ExecStart=/usr/bin/echo hi\n"
        "ExecStart=/usr/bin/echo hi\n"
    )
    for ext in (".socket", ".mount", ".target"):
        p = tmp_path / f"demo{ext}"
        p.write_text(unit_text, encoding="utf-8")
        u_res, u_slots = parse_os_file_with_nexus(str(p), PrivacyLevel.STANDARD, "h2")
        page_txt = u_res.pages[0].text
        assert "line1 val" not in page_txt
        assert "cont_secret_part" not in page_txt
        assert "SECRET=[REDACTED]" in page_txt
        exec_slots = [s for s in u_slots if s["memory_key"] == "ExecStart"]
        assert len(exec_slots) == 2
        assert exec_slots[1]["char_start"] > exec_slots[0]["char_start"]
        for s in exec_slots:
            assert page_txt[s["char_start"] : s["char_end"]] == s["quoted_sentence"]

    # 6. OSError propagation (never swallowed into empty file placeholder)
    missing = tmp_path / "does_not_exist.env"
    with pytest.raises(OSError):
        redact_env_content_to_pages(str(missing), ".env", "h3")
    with pytest.raises(OSError):
        parse_os_file_with_nexus(str(tmp_path / "missing.service"), PrivacyLevel.STANDARD, "h3")

    # 7. find_git_repo_root walks enclosing parent directories
    repo = tmp_path / "outer_repo"
    (repo / ".git").mkdir(parents=True)
    nested = repo / "a" / "b"
    nested.mkdir(parents=True)
    assert find_git_repo_root(str(nested)) == os.path.abspath(str(repo))
    assert find_git_repo_root(str(tmp_path)) != os.path.abspath(str(repo))
    # Verify None is returned when no ancestor contains .git
    real_exists = os.path.exists
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(os.path, "exists", lambda p: False if str(p).endswith("/.git") else real_exists(p))
        assert find_git_repo_root(str(tmp_path)) is None

    # 8. compute_fast_file_hash fully hashes files <= max_parse_bytes (21 MiB > old 20 MiB)
    large_f = tmp_path / "big_text.txt"
    chunk = b"x" * (1024 * 1024)
    h = hashlib.sha256()
    with open(large_f, "wb") as f:
        for i in range(21):
            block = (b"A" if i == 3 else b"x") * (1024 * 1024)
            f.write(block)
            h.update(block)
    assert compute_fast_file_hash(str(large_f)) == h.hexdigest()


def test_shield_standalone_import_without_krusch_nexus(tmp_path):
    # Load models.py + shield.py in an isolated subprocess with krusch_nexus blocked
    # (bypassing krusch_fs/__init__.py which eagerly imports client.py)
    src_pkg_dir = str(Path(__file__).resolve().parent.parent / "src" / "krusch_fs")
    code = f"""
import importlib.util, os, sys, types
from pathlib import Path

os.environ["KRUSCH_NEXUS_PATH"] = "/nonexistent_nexus_path"
sys.path = [p for p in sys.path if not p.rstrip("/").endswith("krusch-nexus/src")]

class BlockNexus:
    def find_spec(self, fullname, path, target=None):
        if fullname == "krusch_nexus" or fullname.startswith("krusch_nexus."):
            raise ImportError("blocked for standalone test")
        return None

sys.meta_path.insert(0, BlockNexus())

src_dir = {src_pkg_dir!r}
pkg = types.ModuleType("krusch_fs")
pkg.__path__ = [src_dir]
sys.modules["krusch_fs"] = pkg

def _load(mod_name, file_name):
    spec = importlib.util.spec_from_file_location(mod_name, os.path.join(src_dir, file_name))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod

models_mod = _load("krusch_fs.models", "models.py")
shield_mod = _load("krusch_fs.shield", "shield.py")

f = Path({str(tmp_path / "standalone.txt")!r})
f.write_text("# Heading\\nStandalone body text.\\n", encoding="utf-8")
res, slots = shield_mod.parse_os_file_with_nexus(str(f), models_mod.PrivacyLevel.STANDARD, "hash1")
assert res.parser_name == "stdlib-text-fallback"
assert len(res.pages) == 1
assert "Standalone body text." in res.pages[0].text
assert "standalone.txt" in shield_mod.format_citation("standalone.txt", pdf_page=1, header="Heading")
"""
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"


def test_store_blob_isolation_inode_text_cols_staticpool_fts5_and_unicode(tmp_path):
    # 1. Untagged embedding_blob isolation
    vec = [1.0 / 32.0] * 1024
    blob = pack_float32_vector(vec, dim=1024)
    assert resolve_stored_vector(blob, None, None, "ollama:snowflake-arctic-embed2", 1024) is None
    assert resolve_stored_vector(blob, None, "", "ollama:snowflake-arctic-embed2", 1024) is None
    assert resolve_stored_vector(blob, None, None, "deterministic:blake2b-v1", 1024) is not None

    # 2. Reversible uint64 <-> int64 inode mapping
    for val in (0, 1, (1 << 63) - 1, 1 << 63, (1 << 64) - 1):
        encoded = encode_inode_for_db(val)
        assert -(1 << 63) <= encoded < (1 << 63)
        assert decode_inode_from_db(encoded) == val
    with pytest.raises(ValueError):
        encode_inode_for_db(True)
    with pytest.raises(ValueError):
        encode_inode_for_db(-1)
    with pytest.raises(ValueError):
        encode_inode_for_db(1 << 64)

    # 3. Text column types on FSPage & PageMemory
    for col in (FSPage.section_header, FSPage.locator, FSPage.citation):
        assert isinstance(col.type, Text)
    for col in (PageMemory.locator, PageMemory.citation):
        assert isinstance(col.type, Text)

    # 4. StaticPool for sqlite:///:memory: across threads
    engine, SessionLocal = create_db_session_factory("sqlite:///:memory:")
    assert isinstance(engine.pool, StaticPool)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO fs_files (host_node, workspace, device_id, inode, file_path, parent_path, file_name, extension, mime_type, size_bytes, mtime, atime, file_hash, total_pages, privacy_level, is_deleted) "
                "VALUES ('n1', 'user_docs', '0', 1, '/tmp/a.md', '/tmp', 'a.md', '.md', 'text/plain', 10, 0.0, 0.0, 'h1', 1, 'standard', 0)"
            )
        )
    seen_counts = []

    def _reader():
        with engine.connect() as conn:
            seen_counts.append(conn.execute(text("SELECT count(*) FROM fs_files")).scalar())

    t = threading.Thread(target=_reader)
    t.start()
    t.join()
    assert seen_counts == [1]

    # 5. Partial FTS5 mismatch rebuild
    db_file = tmp_path / "fts_partial.db"
    eng2, _ = create_db_session_factory(f"sqlite:///{db_file}")
    with eng2.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO fs_files (id, host_node, workspace, device_id, inode, file_path, parent_path, file_name, extension, mime_type, size_bytes, mtime, atime, file_hash, total_pages, privacy_level, is_deleted) "
                "VALUES (1, 'n1', 'user_docs', '0', 1, '/tmp/a.md', '/tmp', 'a.md', '.md', 'text/plain', 10, 0.0, 0.0, 'h1', 2, 'standard', 0)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO fs_pages (id, file_id, workspace, page_number, page_hash, citation, page_text, char_count, ocr_applied) "
                "VALUES (1, 1, 'user_docs', 1, 'ph1', 'a.md p.1', 'alpha bravo charlie', 19, 0)"
            )
        )
        conn.execute(text("DROP TRIGGER fs_pages_fts_ai"))
        conn.execute(
            text(
                "INSERT INTO fs_pages (id, file_id, workspace, page_number, page_hash, citation, page_text, char_count, ocr_applied) "
                "VALUES (2, 1, 'user_docs', 2, 'ph2', 'a.md p.2', 'delta echo foxtrot', 18, 0)"
            )
        )
    assert migrate_sqlite_schema_and_fts5(eng2) is True
    with eng2.connect() as conn:
        fts_cnt = conn.execute(text("SELECT count(*) FROM fs_pages_fts_docsize")).scalar()
        assert fts_cnt == 2
        hits = conn.execute(
            text("SELECT rowid FROM fs_pages_fts WHERE fs_pages_fts MATCH '\"foxtrot\"'")
        ).fetchall()
        assert [h[0] for h in hits] == [2]

    # 6. Unicode FTS5 query tokenization
    q_uni = build_fts5_match_query("北京 café naïve keep_alive")
    assert q_uni is not None
    assert '"北京"' in q_uni
    assert '"café"' in q_uni
    assert '"naïve"' in q_uni
    assert '"keep_alive"' in q_uni and '"keep"' in q_uni and '"alive"' in q_uni
    assert build_fts5_match_query("???") is None

    # 7. _migrate_postgres_columns idempotent mock verification
    executed = []
    mock_conn = MagicMock()

    def fake_exec(stmt):
        sql = str(stmt)
        executed.append(sql)
        res = MagicMock()
        if "to_regclass('fs_files')" in sql:
            res.fetchall.return_value = [("inode", "integer"), ("size_bytes", "bigint")]
        elif "to_regclass('fs_pages')" in sql:
            res.fetchall.return_value = [("section_header", "character varying(512)"), ("locator", "text")]
        elif "to_regclass('page_memories')" in sql and "format_type" in sql:
            res.fetchall.return_value = [("citation", "character varying(512)")]
        elif "to_regclass('fs_chunks')" in sql:
            res.fetchall.return_value = [("id",)]
        elif "to_regclass('page_memories')" in sql:
            res.fetchall.return_value = [("id",)]
        else:
            res.fetchall.return_value = []
        return res

    mock_conn.execute.side_effect = fake_exec
    mock_eng = MagicMock()
    mock_eng.dialect.name = "postgresql"
    mock_eng.begin.return_value.__enter__.return_value = mock_conn

    assert _migrate_postgres_columns(mock_eng) is True
    assert any("ALTER TABLE fs_files ALTER COLUMN inode TYPE BIGINT" in s for s in executed)
    assert any("ALTER TABLE fs_pages ALTER COLUMN section_header TYPE TEXT" in s for s in executed)
    assert any("ALTER TABLE page_memories ALTER COLUMN citation TYPE TEXT" in s for s in executed)
    assert any("ALTER TABLE fs_chunks ADD COLUMN IF NOT EXISTS embedding_blob BYTEA" in s for s in executed)
    assert any("ALTER TABLE page_memories ADD COLUMN IF NOT EXISTS embed_model VARCHAR(128)" in s for s in executed)


def test_embeddings_models_and_config_validation(monkeypatch):
    # 1. Consistent model prefix stripping
    assert _ollama_api_model_name("ollama/models/snowflake-arctic-embed2:latest") == "snowflake-arctic-embed2:latest"
    assert _normalize_model_name("ollama/models/snowflake-arctic-embed2:latest") == "snowflake-arctic-embed2"
    assert canonical_embed_model_tag("ollama", "ollama/models/snowflake-arctic-embed2:latest") == "ollama:snowflake-arctic-embed2"
    assert _ollama_api_model_name("models/ollama/qwen3-embedding:4b") == "qwen3-embedding:4b"

    # 2. Unicode deterministic embeddings distinguish CJK terms
    v_bj = embed_text("北京", backend="deterministic")
    v_ty = embed_text("東京", backend="deterministic")
    assert v_bj is not None and v_ty is not None
    assert cosine_similarity(v_bj, v_ty) < 0.99

    # 3. Reject invalid embed_backend typos in both models and embeddings
    with pytest.raises(ValidationError):
        KruschFSConfig(embed_backend="olama")
    for fn in (
        lambda: embed_text("hi", backend="olama"),
        lambda: embed_batch(["hi"], backend="olama"),
        lambda: canonical_embed_model_tag("olama", "foo"),
        lambda: calibrate_query_similarity(0.5, backend="olama"),
    ):
        with pytest.raises(ValueError, match="Invalid embed_backend"):
            fn()

    # 4. Explicit CI / MOCK_EMBEDDINGS parsing
    monkeypatch.delenv("KRUSCH_FS_EMBED_BACKEND", raising=False)
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("MOCK_EMBEDDINGS", raising=False)
    monkeypatch.setenv("OLLAMA_URL", "http://127.0.0.1:11434")
    for falsy in ("", "0", "false", "FALSE", "no"):
        monkeypatch.setenv("CI", falsy)
        assert _default_embed_backend() == "ollama"
    for truthy in ("1", "true", "TRUE", "yes"):
        monkeypatch.setenv("CI", truthy)
        assert _default_embed_backend() == "deterministic"

    # 5. validate_single_node vs validate_nodes and get_host_node
    assert validate_single_node("kruschdev") == "kruschdev"
    assert validate_nodes("krusch,kruschdev") == "krusch,kruschdev"
    for bad in ("", "krusch,kruschdev", "bad;node", "-flag"):
        with pytest.raises(ValueError):
            validate_single_node(bad)
    with monkeypatch.context() as mp:
        mp.setenv("KRUSCH_FS_NODE", "krusch,kruschdev")
        with pytest.raises(argparse.ArgumentTypeError):
            get_host_node(None)
