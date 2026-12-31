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
        elif "to_regclass('fs_chunks')" in sql and "format_type" in sql:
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


def test_r02_fleet_root_errors_tilde_dedupe_fast_hash_and_known_privacy(tmp_path):
    from krusch_fs.fleet import _dedupe_normalized_roots

    # Item 1: os.lstat propagates non-ENOENT OSError (e.g. PermissionError) -> complete=False
    unreadable_dir = tmp_path / "no_exec"
    unreadable_dir.mkdir()
    target_inside = unreadable_dir / "child.md"
    target_inside.write_text("secret\n", encoding="utf-8")
    # ENOTDIR: treating a regular file as a parent directory triggers NotADirectoryError (OSError, not FileNotFoundError)
    not_a_dir_child = tmp_path / "regular_file"
    not_a_dir_child.write_text("hi\n", encoding="utf-8")
    bad_parent_root = str(not_a_dir_child / "child.md")
    enotdir_res = _run_remote_scanner(
        {"roots": [bad_parent_root], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    meta = enotdir_res[-1]
    assert meta["__krusch_fs_meta__"] is True
    assert meta["complete"] is False
    assert any("root_stat:" in e for e in meta["errors"])

    # Missing root (FileNotFoundError) is still skipped cleanly with complete=True
    missing_res = _run_remote_scanner(
        {"roots": [str(tmp_path / "does_not_exist")], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert missing_res[-1]["complete"] is True
    assert missing_res[-1]["errors"] == []

    # Broken symlink root is skipped cleanly with complete=True
    broken_link = tmp_path / "broken_link"
    broken_link.symlink_to(tmp_path / "nowhere")
    sym_res = _run_remote_scanner(
        {"roots": [str(broken_link)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert sym_res[-1]["complete"] is True
    assert sym_res[-1]["errors"] == []

    # Item 2: _dedupe_normalized_roots does NOT collapse ~/../shared before tilde expansion
    deduped = _dedupe_normalized_roots(["~/../shared/", "~/../shared", "~/", "~", "~/docs/", "~/docs", "/etc/../etc/"])
    assert deduped == ["~/../shared", "~", "~/docs", "/etc"]

    # Item 3: Remote fast_hash hashes non-.env files <= 50 MiB identically to local compute_fast_file_hash
    # Use a 21 MiB binary (metadata_only) file — old remote cap was 20 MiB
    big_bin = tmp_path / "archive.bin"
    expected_h = hashlib.sha256()
    with open(big_bin, "wb") as f:
        for i in range(21):
            block = (b"Z" if i == 5 else b"x") * (1024 * 1024)
            f.write(block)
            expected_h.update(block)
    local_hash = compute_fast_file_hash(str(big_bin))
    assert local_hash == expected_h.hexdigest()
    bin_res = _run_remote_scanner(
        {"roots": [str(big_bin)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert bin_res[0]["privacy_level"] == "metadata_only"
    assert bin_res[0]["file_hash"] == local_hash

    # Item 9: Remote known_privacy forces re-transfer when privacy tier changes even if hash matches
    note = tmp_path / "note.md"
    note.write_text("# Hello\nFresh body\n", encoding="utf-8")
    note_hash = compute_fast_file_hash(str(note))
    # Backward compatibility: known_privacy omitted -> unchanged=True, text_content=None
    compat_res = _run_remote_scanner(
        {"roots": [str(note)], "known_hashes": {str(note): note_hash}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    assert compat_res[0]["unchanged"] is True
    assert compat_res[0]["text_content"] is None
    # Mismatched known_privacy -> unchanged=False, text_content populated
    mismatch_res = _run_remote_scanner(
        {
            "roots": [str(note)],
            "known_hashes": {str(note): note_hash},
            "known_privacy": {str(note): "metadata_only"},
            "max_depth": 2,
            "max_files": 10,
            "emit_meta": True,
        }
    )
    assert mismatch_res[0]["unchanged"] is False
    assert "Fresh body" in mismatch_res[0]["text_content"]
    # Matching known_privacy -> unchanged=True, text_content=None
    match_res = _run_remote_scanner(
        {
            "roots": [str(note)],
            "known_hashes": {str(note): note_hash},
            "known_privacy": {str(note): "standard"},
            "max_depth": 2,
            "max_files": 10,
            "emit_meta": True,
        }
    )
    assert match_res[0]["unchanged"] is True
    assert match_res[0]["text_content"] is None


def test_r02_systemd_continuation_conf_dropin_and_env_comment_parity(tmp_path):
    from krusch_fs.shield import redact_secret_tokens, scan_for_secret_leak

    # Items 4, 10, 11: Unquoted embedded quotes, escaped spaces, multiline quotes across comments, and .conf drop-ins
    dropin_content = (
        "[Mount]\n"
        'Environment=KEY="secret with spaces" OTHER=esc\\ val\\ here\n'
        'Environment="MULTI=first secret part \\\n'
        "# systemd comment inside continuation\n"
        "; semicolon comment inside continuation\n"
        '  second secret part" TAIL=after_val\n'
        'Environment=EMB="emb line1 \\\n'
        "# another comment\n"
        '  emb line2" END=final_secret\n'
        "What=/dev/sdb1\n"
    )
    dropin = tmp_path / "override.conf"
    dropin.write_text(dropin_content, encoding="utf-8")

    # Local shield.py parser
    local_res, _ = parse_os_file_with_nexus(str(dropin), PrivacyLevel.STANDARD, "h-conf")
    local_txt = "\n".join(p.text for p in local_res.pages)

    # Remote fleet.py scanner
    rem_scan = _run_remote_scanner(
        {"roots": [str(dropin)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    remote_txt = rem_scan[0]["text_content"]

    # Remote shield.py parser over streamed text
    rem_parsed, _ = parse_remote_text_with_nexus(str(dropin), remote_txt, PrivacyLevel.STANDARD, "h-conf")
    rem_parsed_txt = "\n".join(p.text for p in rem_parsed.pages)

    leaked_tokens = (
        "secret with spaces",
        "esc",
        "val",
        "here",
        "first secret part",
        "second secret part",
        "after_val",
        "emb line1",
        "emb line2",
        "final_secret",
    )
    for label, txt in (("local", local_txt), ("remote_scan", remote_txt), ("remote_parsed", rem_parsed_txt)):
        for tok in leaked_tokens:
            assert tok not in txt, f"Leaked {tok!r} in {label}: {txt}"
        assert "KEY=[REDACTED]" in txt
        assert "OTHER=[REDACTED]" in txt
        assert "TAIL=[REDACTED]" in txt
        assert "END=[REDACTED]" in txt
        assert "# systemd comment inside continuation" in txt
        assert "; semicolon comment inside continuation" in txt
        assert "# another comment" in txt

    # Item 5: Benign "# See PRIVATE KEY documentation" preserved identically locally & remotely
    env_p = tmp_path / ".env.doc"
    env_p.write_text(
        "# See PRIVATE KEY documentation\n"
        "# URL https://user:${DB_PASS}@db.internal\n"
        "# Real leak https://admin:supersecretpw@db.internal\n"
        "# -----BEGIN RSA PRIVATE KEY-----\n"
        "TOKEN=val123\n",
        encoding="utf-8",
    )
    local_env_res, _ = redact_env_content_to_pages(str(env_p), ".env.doc", "h-env")
    local_env_txt = local_env_res.pages[0].text
    rem_env_scan = _run_remote_scanner(
        {"roots": [str(env_p)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    remote_env_txt = rem_env_scan[0]["text_content"]
    assert local_env_txt == remote_env_txt
    assert "# See PRIVATE KEY documentation" in local_env_txt
    assert "# URL https://user:${DB_PASS}@db.internal" in local_env_txt
    assert "supersecretpw" not in local_env_txt
    assert "BEGIN RSA PRIVATE KEY" not in local_env_txt
    assert local_env_txt.count("# [REDACTED_COMMENT]") == 2

    # Item 12: redact_secret_tokens helper reuses _SECRET_LEAK_PATTERNS without breaking scan_for_secret_leak
    sample = (
        "leak=sk-ant-api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234 "
        "url=postgres://alice:hunter2pw@db.internal/app "
        "env_url=postgres://alice:${PG_PASS}@db.internal/app "
        "doc=See PRIVATE KEY docs"
    )
    cleaned = redact_secret_tokens(sample)
    assert "sk-ant-" not in cleaned
    assert "hunter2pw" not in cleaned
    assert "${PG_PASS}" in cleaned
    assert "PRIVATE KEY docs" in cleaned
    assert scan_for_secret_leak(cleaned) is None
    assert scan_for_secret_leak(sample) is not None


def test_r02_probe_deadline_exact_limits_dedup_repos_and_sentinel(tmp_path, monkeypatch):
    # Item 6: probe_node_ssh never inflates timeout beyond remaining monotonic deadline
    recorded_timeouts = []
    now = [100.0]

    def fake_monotonic():
        return now[0]

    def fake_run(cmd, *args, **kwargs):
        recorded_timeouts.append(kwargs["timeout"])
        now[0] += 0.08
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=kwargs["timeout"])

    with monkeypatch.context() as mp:
        mp.setattr(time, "monotonic", fake_monotonic)
        mp.setattr(subprocess, "run", fake_run)
        fleet_map = {"r1": {"local": False, "ssh_targets": ["h1", "h2", "h3"]}}
        assert probe_node_ssh("r1", timeout_sec=0.1, fleet_map=fleet_map) is None
        assert len(recorded_timeouts) == 2
        assert recorded_timeouts[0] == pytest.approx(0.1)
        assert recorded_timeouts[1] == pytest.approx(0.02)

        # Zero deadline spawns no subprocess
        recorded_timeouts.clear()
        assert probe_node_ssh("r1", timeout_sec=0.0, fleet_map=fleet_map) is None
        assert recorded_timeouts == []

    # Item 7: Exact-limit repo handoff reports truncated=False, complete=True
    single_repo = tmp_path / "single_repo"
    (single_repo / ".git").mkdir(parents=True)
    (single_repo / "README.md").write_text("# Only Readme\n", encoding="utf-8")
    exact_res = _run_remote_scanner(
        {"roots": [str(single_repo)], "known_hashes": {}, "max_depth": 2, "max_files": 1, "emit_meta": True}
    )
    assert len(exact_res) == 2
    assert exact_res[-1]["truncated"] is False
    assert exact_res[-1]["complete"] is True

    # Depth limit with only empty/ignored dirs beneath does NOT report truncated=True
    # (isolate subprocess from any enclosing /.git on temp filesystem ancestor like /tmp/.git)
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    shallow = tmp_path / "shallow"
    (shallow / "empty_sub" / "nested_empty").mkdir(parents=True)
    (shallow / "ignored_sub" / "node_modules").mkdir(parents=True)
    (shallow / "ignored_sub" / "node_modules" / "pkg.js").write_text("x=1\n", encoding="utf-8")
    (shallow / "top.md").write_text("top\n", encoding="utf-8")
    depth_clean = _run_scanner_no_ancestor_git(
        {"roots": [str(shallow)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    assert len([e for e in depth_clean if not e.get("__krusch_fs_meta__")]) == 1
    assert depth_clean[-1]["truncated"] is False
    assert depth_clean[-1]["complete"] is True

    # Depth limit with an eligible file beneath DOES report truncated=True
    (shallow / "empty_sub" / "deep.md").write_text("deep\n", encoding="utf-8")
    depth_trunc = _run_scanner_no_ancestor_git(
        {"roots": [str(shallow)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    assert len([e for e in depth_trunc if not e.get("__krusch_fs_meta__")]) == 1
    assert depth_trunc[-1]["truncated"] is True
    assert depth_trunc[-1]["complete"] is False

    # Carbon #7: Duplicate subdir roots under same repo emit handoff only once
    multi_sub = tmp_path / "multi_repo"
    (multi_sub / ".git").mkdir(parents=True)
    (multi_sub / "README.md").write_text("# Shared\n", encoding="utf-8")
    sub_a = multi_sub / "a"
    sub_b = multi_sub / "b"
    sub_a.mkdir()
    sub_b.mkdir()
    dedup_repo_res = _run_remote_scanner(
        {"roots": [str(sub_a), str(sub_b)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    repo_entries = [r for r in dedup_repo_res if not r.get("__krusch_fs_meta__")]
    assert len(repo_entries) == 1
    assert repo_entries[0]["file_path"] == str(multi_sub / "README.md")

    # Item 8: _is_valid_remote_entry bounds & strict bool meta sentinel checks
    base_entry = {
        "file_path": "/etc/hosts",
        "device_id": "1",
        "inode": 42,
        "size_bytes": 10,
        "mtime": 1.0,
        "atime": 1.0,
        "privacy_level": "standard",
        "file_hash": "abc",
        "unchanged": False,
        "text_content": "ok",
    }
    bad_entries = [
        dict(base_entry, inode=1 << 64),
        dict(base_entry, text_content=123),
        dict(base_entry, unchanged="false"),
    ]
    good_meta = {
        "__krusch_fs_meta__": True,
        "complete": True,
        "truncated": False,
        "errors": [],
        "resolved_roots": {},
    }
    stdout_entries = "\n".join(json.dumps(x) for x in [*bad_entries, good_meta])
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=stdout_entries, stderr=""),
    )
    res_invalid = stream_remote_node_entries("10.0.0.10", ["/etc"], {})
    assert len(res_invalid) == 0
    assert res_invalid.complete is False
    assert len(res_invalid.errors) == 3

    # Non-bool complete/truncated strings on meta sentinel are rejected (never coerced to True)
    bad_meta = {
        "__krusch_fs_meta__": True,
        "complete": "false",
        "truncated": "false",
        "errors": [],
        "resolved_roots": {},
    }
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(returncode=0, stdout=json.dumps(bad_meta), stderr=""),
    )
    res_bad_meta = stream_remote_node_entries("10.0.0.10", ["/etc"], {})
    assert res_bad_meta.complete is False
    assert res_bad_meta.truncated is False
    assert any("invalid_meta_complete" in e for e in res_bad_meta.errors)
    assert any("invalid_meta_truncated" in e for e in res_bad_meta.errors)


def test_r02_store_fs_chunk_text_driver_sqlite_memory_and_backend_validation(monkeypatch):
    from krusch_fs.store import FSChunk

    # Item 13: FSChunk.citation, header, locator widened to Text + included in PG migration
    for col in (FSChunk.citation, FSChunk.header, FSChunk.locator):
        assert isinstance(col.type, Text)

    executed = []
    mock_conn = MagicMock()

    def fake_exec(stmt):
        sql = str(stmt)
        executed.append(sql)
        res = MagicMock()
        if "to_regclass('fs_chunks')" in sql and "format_type" in sql:
            res.fetchall.return_value = [
                ("citation", "character varying(512)"),
                ("header", "character varying(512)"),
                ("locator", "character varying(512)"),
            ]
        elif "to_regclass('fs_chunks')" in sql:
            res.fetchall.return_value = [("id",)]
        else:
            res.fetchall.return_value = []
        return res

    mock_conn.execute.side_effect = fake_exec
    mock_eng = MagicMock()
    mock_eng.dialect.name = "postgresql"
    mock_eng.begin.return_value.__enter__.return_value = mock_conn
    assert _migrate_postgres_columns(mock_eng) is True
    assert any("ALTER TABLE fs_chunks ALTER COLUMN citation TYPE TEXT" in s for s in executed)
    assert any("ALTER TABLE fs_chunks ALTER COLUMN header TYPE TEXT" in s for s in executed)
    assert any("ALTER TABLE fs_chunks ALTER COLUMN locator TYPE TEXT" in s for s in executed)

    # Item 14: Driver-qualified sqlite+pysqlite:///:memory: uses StaticPool and shares state across threads
    eng_drv, _ = create_db_session_factory("sqlite+pysqlite:///:memory:")
    assert isinstance(eng_drv.pool, StaticPool)
    with eng_drv.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO fs_files (host_node, workspace, device_id, inode, file_path, parent_path, file_name, extension, mime_type, size_bytes, mtime, atime, file_hash, total_pages, privacy_level, is_deleted) "
                "VALUES ('n1', 'user_docs', '0', 1, '/tmp/drv.md', '/tmp', 'drv.md', '.md', 'text/plain', 5, 0.0, 0.0, 'hdrv', 1, 'standard', 0)"
            )
        )
    seen = []
    t = threading.Thread(target=lambda: seen.append(eng_drv.connect().execute(text("SELECT count(*) FROM fs_files")).scalar()))
    t.start()
    t.join()
    assert seen == [1]

    # Item 15: validate_default=True rejects invalid KRUSCH_FS_EMBED_BACKEND env default
    monkeypatch.setenv("KRUSCH_FS_EMBED_BACKEND", "olama")
    with pytest.raises(ValidationError):
        KruschFSConfig()

    # Early-return validation in embed_batch([]) and calibrate_query_similarity(0.0)
    with pytest.raises(ValueError, match="Invalid embed_backend"):
        embed_batch([], backend="olama")
    with pytest.raises(ValueError, match="Invalid embed_backend"):
        calibrate_query_similarity(0.0, backend="olama")


def test_r03_systemd_word_tail_suffixes_and_single_quote_escapes(tmp_path):
    svc_content = (
        "[Service]\n"
        'Environment="KEY=sec1"SECRET_TAIL NEXT=after_tail\n'
        'Environment="K2=p1 \\\n'
        '  p2"SUFFIX_SECRET\n'
        'Environment=K3="p1 \\\n'
        '  p2"EMB_SUFFIX_SECRET\n'
        'Environment="K4=p1 \\\n'
        '  p2""NOEQ_SECRET"\n'
        "Environment='MESSAGE=it\\'s sunny' LANG=C\n"
        "Environment='K5=it\\'s \\\n"
        "  still \\'quoted\\'' NEXT_SQ=val_sq\n"
        'Environment="K6=p1 \\\n'
        '  p2"TAIL="p3 \\\n'
        '  p4" AFTER_K6=end_k6\n'
        "ExecStart=/usr/bin/app\n"
    )
    svc = tmp_path / "r03.service"
    svc.write_text(svc_content, encoding="utf-8")

    local_res, _ = parse_os_file_with_nexus(str(svc), PrivacyLevel.STANDARD, "h-r03")
    local_txt = "\n".join(p.text for p in local_res.pages)

    rem_scan = _run_remote_scanner(
        {"roots": [str(svc)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    remote_txt = rem_scan[0]["text_content"]

    rem_parsed, _ = parse_remote_text_with_nexus(str(svc), remote_txt, PrivacyLevel.STANDARD, "h-r03")
    rem_parsed_txt = "\n".join(p.text for p in rem_parsed.pages)

    leaked = (
        "sec1",
        "SECRET_TAIL",
        "after_tail",
        "p1",
        "p2",
        "SUFFIX_SECRET",
        "EMB_SUFFIX_SECRET",
        "NOEQ_SECRET",
        "sunny",
        "LANG=C",
        "still",
        "quoted",
        "val_sq",
        "p3",
        "p4",
        "TAIL=",
        "end_k6",
    )
    for label, txt in (("local", local_txt), ("remote_scan", remote_txt), ("remote_parsed", rem_parsed_txt)):
        for tok in leaked:
            assert tok not in txt, f"Leaked {tok!r} in {label}:\n{txt}"
        assert 'KEY=[REDACTED]' in txt
        assert 'NEXT=[REDACTED]' in txt
        assert 'MESSAGE=[REDACTED]' in txt
        assert 'LANG=[REDACTED]' in txt
        assert 'NEXT_SQ=[REDACTED]' in txt
        assert 'AFTER_K6=[REDACTED]' in txt
    assert local_txt == remote_txt
    assert remote_txt == rem_parsed_txt

    # Ensure .env single-quote literal backslash semantics were NOT changed
    assert _has_unescaped_delim("abc\\'", "'") is True
    assert _has_unescaped_delim("abc\\'", '"') is False


def test_r03_env_comment_literal_url_passwords_and_placeholders(tmp_path):
    from krusch_fs.shield import redact_secret_tokens, scan_for_secret_leak

    env_p = tmp_path / ".env.r03"
    env_p.write_text(
        "# See PRIVATE KEY documentation\n"
        "# URL https://user:demo@example.invalid\n"
        "# URL https://user:sample:phrase@example.invalid\n"
        "# URL https://user:REDACTED@example.invalid\n"
        "# URL https://user:***@example.invalid\n"
        "# URL https://user:<password>@example.invalid\n"
        "# URL https://user:${DB_PASS}@example.invalid\n"
        "APP_KEY=secretval\n",
        encoding="utf-8",
    )
    local_res, _ = redact_env_content_to_pages(str(env_p), ".env.r03", "h-env-r03")
    local_txt = local_res.pages[0].text
    rem_scan = _run_remote_scanner(
        {"roots": [str(env_p)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    remote_txt = rem_scan[0]["text_content"]

    assert local_txt == remote_txt
    assert "# See PRIVATE KEY documentation" in local_txt
    assert "# URL https://user:REDACTED@example.invalid" in local_txt
    assert "# URL https://user:***@example.invalid" in local_txt
    assert "# URL https://user:<password>@example.invalid" in local_txt
    assert "# URL https://user:${DB_PASS}@example.invalid" in local_txt
    assert "demo" not in local_txt
    assert "sample:phrase" not in local_txt
    assert "secretval" not in local_txt
    assert local_txt.count("# [REDACTED_COMMENT]") == 2
    assert "APP_KEY=[REDACTED]" in local_txt

    for raw in (
        "https://user:demo@example.invalid",
        "https://user:sample:phrase@example.invalid",
    ):
        assert scan_for_secret_leak(raw) == "Inline URL password"
        cleaned = redact_secret_tokens(raw)
        assert "://user:[REDACTED]@example.invalid" == cleaned.replace("https", "")
        assert scan_for_secret_leak(cleaned) is None


def test_r03_depth_truncation_continues_siblings_and_subsequent_roots(tmp_path):
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    root1 = tmp_path / "root1"
    (root1 / "a" / "nested").mkdir(parents=True)
    (root1 / "z").mkdir(parents=True)
    (root1 / "top1.md").write_text("top1\n", encoding="utf-8")
    (root1 / "a" / "at_limit.md").write_text("at_limit\n", encoding="utf-8")
    (root1 / "a" / "nested" / "deep.md").write_text("deep\n", encoding="utf-8")
    (root1 / "z" / "sibling.md").write_text("sibling\n", encoding="utf-8")

    root2 = tmp_path / "root2"
    root2.mkdir()
    (root2 / "top2.md").write_text("top2\n", encoding="utf-8")

    res = _run_scanner_no_ancestor_git(
        {
            "roots": [str(root1), str(root2)],
            "known_hashes": {},
            "max_depth": 1,
            "max_files": 10,
            "emit_meta": True,
        },
        "/tmp",
    )
    entries = [r for r in res if not r.get("__krusch_fs_meta__")]
    meta = res[-1]
    seen_paths = {e["file_path"] for e in entries}

    assert str(root1 / "top1.md") in seen_paths
    assert str(root1 / "a" / "at_limit.md") in seen_paths
    assert str(root1 / "z" / "sibling.md") in seen_paths
    assert str(root2 / "top2.md") in seen_paths
    assert str(root1 / "a" / "nested" / "deep.md") not in seen_paths
    assert meta["truncated"] is True
    assert meta["complete"] is False


def test_r03_overlapping_roots_no_false_exact_limit_truncation(tmp_path):
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    docs = tmp_path / "docs"
    sub = docs / "n"
    sub.mkdir(parents=True)
    only = sub / "only.md"
    only.write_text("# Only\n", encoding="utf-8")

    for roots in ([str(docs), str(sub)], [str(sub), str(docs)], [str(only), str(docs)]):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 2, "max_files": 1, "emit_meta": True},
            "/tmp",
        )
        entries = [r for r in res if not r.get("__krusch_fs_meta__")]
        meta = res[-1]
        assert len(entries) == 1
        assert entries[0]["file_path"] == str(only)
        assert meta["truncated"] is False
        assert meta["complete"] is True

    # Overlapping repo file root + repo root with max_files=1
    repo = tmp_path / "overlap_repo"
    (repo / ".git").mkdir(parents=True)
    readme = repo / "README.md"
    readme.write_text("# Repo\n", encoding="utf-8")
    repo_res = _run_scanner_no_ancestor_git(
        {"roots": [str(readme), str(repo)], "known_hashes": {}, "max_depth": 2, "max_files": 1, "emit_meta": True},
        "/tmp",
    )
    repo_entries = [r for r in repo_res if not r.get("__krusch_fs_meta__")]
    assert len(repo_entries) == 1
    assert repo_res[-1]["truncated"] is False
    assert repo_res[-1]["complete"] is True

    # Truly exceeding max_files with a second distinct file still reports truncated=True
    (docs / "second.md").write_text("# Second\n", encoding="utf-8")
    trunc_res = _run_scanner_no_ancestor_git(
        {"roots": [str(docs), str(sub)], "known_hashes": {}, "max_depth": 2, "max_files": 1, "emit_meta": True},
        "/tmp",
    )
    trunc_entries = [r for r in trunc_res if not r.get("__krusch_fs_meta__")]
    assert len(trunc_entries) == 1
    assert trunc_res[-1]["truncated"] is True
    assert trunc_res[-1]["complete"] is False


def test_r04_symlink_alias_roots_and_depth_helpers_skip_emitted(tmp_path):
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    # 1. Symlinked alias roots [/data/docs, /link/docs] emit both absolute paths
    data_dir = tmp_path / "data"
    docs_dir = data_dir / "docs"
    docs_dir.mkdir(parents=True)
    real_note = docs_dir / "note.md"
    real_note.write_text("# Alias Note\n", encoding="utf-8")

    link_dir = tmp_path / "link"
    link_dir.symlink_to(data_dir)
    alias_docs = link_dir / "docs"
    alias_note = alias_docs / "note.md"

    alias_res = _run_scanner_no_ancestor_git(
        {"roots": [str(docs_dir), str(alias_docs)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    alias_entries = [r for r in alias_res if not r.get("__krusch_fs_meta__")]
    assert sorted(e["file_path"] for e in alias_entries) == sorted([str(real_note), str(alias_note)])
    assert alias_res[-1]["truncated"] is False
    assert alias_res[-1]["complete"] is True

    # Overlapping non-alias roots still dedup on normalized abspath
    nested_dir = docs_dir / "sub"
    nested_dir.mkdir()
    nested_note = nested_dir / "deep.md"
    nested_note.write_text("# Deep\n", encoding="utf-8")
    overlap_res = _run_scanner_no_ancestor_git(
        {"roots": [str(docs_dir), str(nested_dir)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    overlap_entries = [r for r in overlap_res if not r.get("__krusch_fs_meta__")]
    assert sorted(e["file_path"] for e in overlap_entries) == sorted([str(real_note), str(nested_note)])
    assert overlap_res[-1]["complete"] is True

    # 2. _has_eligible_file_beneath skips already-emitted over-depth file
    depth_base = tmp_path / "depth_base"
    deep_sub = depth_base / "a"
    deep_sub.mkdir(parents=True)
    only_deep = deep_sub / "only_deep.md"
    only_deep.write_text("# Only Deep\n", encoding="utf-8")
    depth_res = _run_scanner_no_ancestor_git(
        {"roots": [str(deep_sub), str(depth_base)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    depth_entries = [r for r in depth_res if not r.get("__krusch_fs_meta__")]
    assert [e["file_path"] for e in depth_entries] == [str(only_deep)]
    assert depth_res[-1]["truncated"] is False
    assert depth_res[-1]["complete"] is True

    # 3. _repo_has_eligible_handoff skips already-emitted repo handoff doc
    repo_base = tmp_path / "repo_base"
    nested_repo = repo_base / "r"
    (nested_repo / ".git").mkdir(parents=True)
    nested_readme = nested_repo / "README.md"
    nested_readme.write_text("# Nested Repo\n", encoding="utf-8")
    repo_depth_clean = _run_scanner_no_ancestor_git(
        {"roots": [str(nested_readme), str(repo_base)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    assert [e["file_path"] for e in repo_depth_clean if not e.get("__krusch_fs_meta__")] == [str(nested_readme)]
    assert repo_depth_clean[-1]["truncated"] is False
    assert repo_depth_clean[-1]["complete"] is True

    # Adding an un-emitted AGENTS.md in that repo makes truncation True again
    (nested_repo / "AGENTS.md").write_text("# Agents\n", encoding="utf-8")
    repo_depth_trunc = _run_scanner_no_ancestor_git(
        {"roots": [str(nested_readme), str(repo_base)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    assert repo_depth_trunc[-1]["truncated"] is True
    assert repo_depth_trunc[-1]["complete"] is False


def test_r04_overlapping_repo_roots_preserve_handoff_repo_order_independence(tmp_path):
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    repo = tmp_path / "order_repo"
    (repo / ".git").mkdir(parents=True)
    readme = repo / "README.md"
    readme.write_text("# Order Repo\n", encoding="utf-8")
    agents = repo / "AGENTS.md"
    agents.write_text("# Order Agents\n", encoding="utf-8")
    env_file = repo / ".env"
    env_file.write_text("TOKEN=secret123\n", encoding="utf-8")

    res_file_first = _run_scanner_no_ancestor_git(
        {"roots": [str(readme), str(agents), str(env_file), str(repo)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    res_repo_first = _run_scanner_no_ancestor_git(
        {"roots": [str(repo), str(readme), str(agents), str(env_file)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    map_file_first = {e["file_path"]: e["handoff_repo"] for e in res_file_first if not e.get("__krusch_fs_meta__")}
    map_repo_first = {e["file_path"]: e["handoff_repo"] for e in res_repo_first if not e.get("__krusch_fs_meta__")}
    assert map_file_first == map_repo_first == {
        str(readme): "order_repo",
        str(agents): "order_repo",
        str(env_file): None,
    }

    # Non-repo README.md still emits handoff_repo=None
    plain_dir = tmp_path / "plain_dir"
    plain_dir.mkdir()
    plain_readme = plain_dir / "README.md"
    plain_readme.write_text("# Plain\n", encoding="utf-8")
    plain_res = _run_scanner_no_ancestor_git(
        {"roots": [str(plain_readme)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    assert plain_res[0]["handoff_repo"] is None


def test_r04_inline_url_regex_stops_at_query_and_fragment(tmp_path):
    from krusch_fs.shield import redact_secret_tokens, scan_for_secret_leak

    env_p = tmp_path / ".env.r04"
    env_p.write_text(
        "# Doc http://docs.example:80?q=@me\n"
        "# Doc http://docs.example:80#section@me\n"
        "# URL https://user:demo@example.invalid\n"
        "# URL https://user:sample:phrase@example.invalid\n"
        "APP_KEY=secretval\n",
        encoding="utf-8",
    )
    local_res, _ = redact_env_content_to_pages(str(env_p), ".env.r04", "h-env-r04")
    local_txt = local_res.pages[0].text
    rem_scan = _run_remote_scanner(
        {"roots": [str(env_p)], "known_hashes": {}, "max_depth": 2, "max_files": 10, "emit_meta": True}
    )
    remote_txt = rem_scan[0]["text_content"]

    assert local_txt == remote_txt
    assert "# Doc http://docs.example:80?q=@me" in local_txt
    assert "# Doc http://docs.example:80#section@me" in local_txt
    assert "demo" not in local_txt
    assert "sample:phrase" not in local_txt
    assert "secretval" not in local_txt
    assert local_txt.count("# [REDACTED_COMMENT]") == 2
    assert "APP_KEY=[REDACTED]" in local_txt

    for benign in (
        "http://docs.example:80?q=@me",
        "http://docs.example:80#section@me",
    ):
        assert scan_for_secret_leak(benign) is None
        assert redact_secret_tokens(benign) == benign

    for raw in (
        "https://user:demo@example.invalid",
        "https://user:sample:phrase@example.invalid",
    ):
        assert scan_for_secret_leak(raw) == "Inline URL password"
        cleaned = redact_secret_tokens(raw)
        assert cleaned == "https://user:[REDACTED]@example.invalid"
        assert scan_for_secret_leak(cleaned) is None


def test_r05_symlink_alias_repos_and_order_independent_depth_truncation(tmp_path):
    def _run_scanner_no_ancestor_git(payload_obj: dict, ancestor_root: str) -> list[dict]:
        script_code = REMOTE_SCANNER_SCRIPT_TEMPLATE.replace(
            "__PAYLOAD_JSON_STR__", json.dumps(json.dumps(payload_obj))
        )
        prefix = (
            "import os\n"
            "_orig_exists = os.path.exists\n"
            f"_ignore_git = os.path.join({ancestor_root!r}, '.git')\n"
            "os.path.exists = lambda p: False if os.path.abspath(str(p)) == _ignore_git else _orig_exists(p)\n"
        )
        proc = subprocess.run([sys.executable, "-c", prefix + script_code], capture_output=True, text=True, check=True)
        return [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip().startswith("{")]

    # 1. Symlinked alias git repo roots emit both normalized absolute paths
    data_dir = tmp_path / "data"
    real_repo = data_dir / "repo"
    (real_repo / ".git").mkdir(parents=True)
    real_readme = real_repo / "README.md"
    real_readme.write_text("# Alias Repo\n", encoding="utf-8")
    real_sub = real_repo / "sub"
    real_sub.mkdir()

    link = tmp_path / "link"
    link.symlink_to(data_dir)
    alias_repo = link / "repo"
    alias_readme = alias_repo / "README.md"

    alias_res = _run_scanner_no_ancestor_git(
        {"roots": [str(real_repo), str(alias_repo)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    alias_entries = [r for r in alias_res if not r.get("__krusch_fs_meta__")]
    assert sorted(e["file_path"] for e in alias_entries) == sorted([str(real_readme), str(alias_readme)])
    assert all(e["handoff_repo"] == "repo" for e in alias_entries)
    assert alias_res[-1]["truncated"] is False
    assert alias_res[-1]["complete"] is True

    # [real_repo, link] at max_depth=0 skips symlink root cleanly
    link_root_res = _run_scanner_no_ancestor_git(
        {"roots": [str(real_repo), str(link)], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    link_root_entries = [r for r in link_root_res if not r.get("__krusch_fs_meta__")]
    assert [e["file_path"] for e in link_root_entries] == [str(real_readme)]
    assert link_root_res[-1]["truncated"] is False
    assert link_root_res[-1]["complete"] is True

    # Emitting alias_repo does NOT suppress depth-truncation check for real_repo beneath data_dir
    for roots in ([str(alias_repo), str(data_dir)], [str(data_dir), str(alias_repo)]):
        alias_depth_res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        alias_depth_entries = [r for r in alias_depth_res if not r.get("__krusch_fs_meta__")]
        assert [e["file_path"] for e in alias_depth_entries] == [str(alias_readme)]
        assert alias_depth_res[-1]["truncated"] is True
        assert alias_depth_res[-1]["complete"] is False

    # Non-alias overlapping repo roots still dedup via normalized abspath
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    dotdot_repo = str(other_dir / ".." / "data" / "repo")
    dedup_res = _run_scanner_no_ancestor_git(
        {"roots": [str(real_repo), str(real_sub), dotdot_repo], "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
        "/tmp",
    )
    dedup_entries = [r for r in dedup_res if not r.get("__krusch_fs_meta__")]
    assert [e["file_path"] for e in dedup_entries] == [str(real_readme)]
    assert dedup_res[-1]["truncated"] is False
    assert dedup_res[-1]["complete"] is True

    # 2. Depth truncation is root-order independent for plain files
    plain_data = tmp_path / "plain_data"
    deep = plain_data / "a" / "b" / "c" / "d"
    deep.mkdir(parents=True)
    only_deep = deep / "n.md"
    only_deep.write_text("# Deep Only\n", encoding="utf-8")

    for roots in ([str(plain_data), str(deep)], [str(deep), str(plain_data)]):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        entries = [r for r in res if not r.get("__krusch_fs_meta__")]
        assert [e["file_path"] for e in entries] == [str(only_deep)]
        assert res[-1]["truncated"] is False
        assert res[-1]["complete"] is True

    # Adding an un-emitted file beneath max_depth triggers truncation in both orders
    (plain_data / "a" / "b" / "other.md").write_text("# Other\n", encoding="utf-8")
    for roots in ([str(plain_data), str(deep)], [str(deep), str(plain_data)]):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        entries = [r for r in res if not r.get("__krusch_fs_meta__")]
        assert [e["file_path"] for e in entries] == [str(only_deep)]
        assert res[-1]["truncated"] is True
        assert res[-1]["complete"] is False

    # 3. Depth truncation is root-order independent for git handoff docs
    repo_base = tmp_path / "git_depth_base"
    nested_repo = repo_base / "r"
    (nested_repo / ".git").mkdir(parents=True)
    nested_readme = nested_repo / "README.md"
    nested_readme.write_text("# Nested\n", encoding="utf-8")

    for roots in (
        [str(repo_base), str(nested_readme)],
        [str(nested_readme), str(repo_base)],
        [str(repo_base), str(nested_repo)],
        [str(nested_repo), str(repo_base)],
    ):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        entries = [r for r in res if not r.get("__krusch_fs_meta__")]
        assert [e["file_path"] for e in entries] == [str(nested_readme)]
        assert res[-1]["truncated"] is False
        assert res[-1]["complete"] is True

    nested_agents = nested_repo / "AGENTS.md"
    nested_agents.write_text("# Agents\n", encoding="utf-8")
    for roots in ([str(repo_base), str(nested_readme)], [str(nested_readme), str(repo_base)]):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        assert res[-1]["truncated"] is True
        assert res[-1]["complete"] is False

    for roots in ([str(repo_base), str(nested_repo)], [str(nested_repo), str(repo_base)]):
        res = _run_scanner_no_ancestor_git(
            {"roots": roots, "known_hashes": {}, "max_depth": 0, "max_files": 10, "emit_meta": True},
            "/tmp",
        )
        entries = [r for r in res if not r.get("__krusch_fs_meta__")]
        assert sorted(e["file_path"] for e in entries) == sorted([str(nested_readme), str(nested_agents)])
        assert res[-1]["truncated"] is False
        assert res[-1]["complete"] is True
