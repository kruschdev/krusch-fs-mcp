"""
Dual-Audit R01 Regression Tests for Lens 2 (`client.py`, `mcp.py`, `cli.py`).
"""

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from krusch_fs import cli as fs_cli
from krusch_fs import mcp as fs_mcp
from krusch_fs.client import (
    InvalidPageNumberError,
    KruschFSClient,
    PageNumberOutOfRangeError,
)
from krusch_fs.fleet import RemoteScanResult
from krusch_fs.models import KruschFSConfig, PrivacyLevel, WorkspaceZone
from krusch_fs.shield import ContentBlock, PageData, ParserResult, StructuredLocator
from krusch_fs.store import FSChunk, FSFile, FSPage, PageMemory, decode_inode_from_db, encode_inode_for_db


@pytest.fixture()
def fs_client(tmp_path):
    db_file = tmp_path / "lens2.db"
    cfg = KruschFSConfig(
        db_url=f"sqlite:///{db_file}",
        host_node="krusch-test",
        embed_backend="deterministic",
    )
    client = KruschFSClient(cfg)
    root = tmp_path / "workspace"
    root.mkdir()
    return client, root, db_file


def test_status_masks_pg_credentials_and_mcp_masks_sqlite_path(fs_client, monkeypatch):
    client, _, db_file = fs_client

    # PG URL password hidden via SQLAlchemy make_url
    orig_url = client.config.db_url
    try:
        client.config.db_url = "postgresql://alice:SuperSecretPass@db.internal:5432/kruschfs"
        st = client.status()
        assert "SuperSecretPass" not in st["db_url"]
        assert "alice" in st["db_url"]
        assert "***" in st["db_url"]

        # Unparseable URL falls back to redacted marker
        client.config.db_url = "not-a-valid-url://:bad[host"
        st_bad = client.status()
        assert st_bad["db_url"] == "<redacted-db-url>"
    finally:
        client.config.db_url = orig_url

    # MCP status masks SQLite filesystem path
    monkeypatch.setattr(fs_mcp, "get_client", lambda: client)
    out = json.loads(fs_mcp.krusch_fs_sync(action="status"))
    assert out["status"] == "success"
    assert out["index"]["db_url"] == "sqlite://<redacted-path>"
    assert str(db_file) not in out["index"]["db_url"]


def test_scan_path_rejects_unknown_host_node(fs_client, monkeypatch):
    client, root, _ = fs_client
    doc = root / "hello.md"
    doc.write_text("# Hello\nWorld\n", encoding="utf-8")

    monkeypatch.setattr(
        "krusch_fs.client.load_fleet_nodes",
        lambda: {
            "krusch-test": {"local": True, "default_roots": []},
            "local-alias": {"local": True, "default_roots": []},
            "remote-node": {"local": False, "default_roots": ["/etc"]},
        },
    )

    with pytest.raises(ValueError, match="Unknown fleet host_node 'typo-node'"):
        client.scan_path(str(doc), host_node="typo-node")

    # Explicitly configured local node alias is permitted
    rep = client.scan_path(str(doc), host_node="local-alias")
    assert rep.host_node == "local-alias"
    assert rep.files_indexed == 1


def test_read_tree_remember_preserve_custom_workspace_and_soft_delete_missing(fs_client):
    client, root, _ = fs_client

    cfg_doc = root / "service.conf"
    cfg_doc.write_text("[Unit]\nDescription=Demo Service\n", encoding="utf-8")
    client.index_file(str(cfg_doc), workspace=WorkspaceZone.SYSTEM_CONFIG.value)

    # Modify file slightly so read-through refresh actually re-indexes
    cfg_doc.write_text("[Unit]\nDescription=Demo Service v2\n", encoding="utf-8")

    view = client.read_page(str(cfg_doc), page_number=1)
    assert view.workspace == WorkspaceZone.SYSTEM_CONFIG.value

    tree = client.get_page_tree(str(cfg_doc))
    assert tree.workspace == WorkspaceZone.SYSTEM_CONFIG.value

    mem = client.remember_on_page(
        str(cfg_doc),
        page_number=1,
        memory_content="Service description updated to v2",
        quoted_sentence="Description=Demo Service v2",
    )
    assert mem.workspace == WorkspaceZone.SYSTEM_CONFIG.value

    # Repo handoff preservation
    repo_readme = root / "README.md"
    repo_readme.write_text("# MyRepo\nImportant architecture doc.\n", encoding="utf-8")
    client.index_file(
        str(repo_readme),
        workspace=WorkspaceZone.REPO_BOUNDARIES.value,
        handoff_repo="my-repo",
    )
    repo_readme.write_text("# MyRepo\nImportant architecture doc v2.\n", encoding="utf-8")
    r_view = client.read_page(str(repo_readme), page_number=1)
    assert r_view.workspace == WorkspaceZone.REPO_BOUNDARIES.value
    assert r_view.handoff_repo == "my-repo"

    # Missing local file gets soft-deleted (chunks removed, memories drifted, FileNotFoundError raised)
    cfg_doc.unlink()
    with pytest.raises(FileNotFoundError):
        client.read_page(str(cfg_doc), page_number=1)

    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.file_path == str(cfg_doc)).first()
        assert row is not None and row.is_deleted is True
        assert db.query(FSChunk).filter(FSChunk.file_id == row.id).count() == 0
        m_row = db.query(PageMemory).filter(PageMemory.id == mem.id).first()
        assert m_row is not None and m_row.is_drifted is True
    finally:
        db.close()


def test_remote_workspace_change_with_unchanged_hash(fs_client, monkeypatch):
    client, _, _ = fs_client

    entry_initial = {
        "file_path": "/srv/docs/runbook.md",
        "device_id": "10",
        "inode": 555,
        "size_bytes": 120,
        "mtime": 1700000000.0,
        "atime": 1700000000.0,
        "privacy_level": "standard",
        "file_hash": "hash_runbook_1",
        "unchanged": False,
        "handoff_repo": None,
        "text_content": "# Runbook\nRestart command: systemctl restart demo.\n",
    }
    client.index_remote_entry("remote-a", entry_initial, workspace="user_docs")
    client.remember_on_page(
        "/srv/docs/runbook.md",
        page_number=1,
        memory_content="Restart demo via systemctl",
        quoted_sentence="Restart command: systemctl restart demo.",
        host_node="remote-a",
    )

    # Same hash, unchanged=True, text_content=None, workspace overridden to system_config
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        unchanged_ws_entry = {
            **entry_initial,
            "unchanged": True,
            "text_content": None,
            "mtime": 1700000050.0,
            "atime": 1700000060.0,
            "size_bytes": 120,
        }
        res = client.index_remote_entry("remote-a", unchanged_ws_entry, workspace="system_config")
        mock_parse.assert_not_called()
        assert res.workspace == "system_config"
        assert res.mtime == 1700000050.0
        assert res.atime == 1700000060.0

    db = client.SessionLocal()
    try:
        f_row = db.query(FSFile).filter(FSFile.host_node == "remote-a").first()
        assert f_row.workspace == "system_config"
        assert all(p.workspace == "system_config" for p in db.query(FSPage).filter(FSPage.file_id == f_row.id).all())
        assert all(c.workspace == "system_config" for c in db.query(FSChunk).filter(FSChunk.file_id == f_row.id).all())
        assert all(m.workspace == "system_config" for m in db.query(PageMemory).filter(PageMemory.file_id == f_row.id).all())
    finally:
        db.close()

    # scan_remote_node excludes mismatched workspace from known_hashes
    captured_known = {}

    def fake_stream(ssh_target, roots, known_hashes):
        captured_known.update(known_hashes)
        return RemoteScanResult([], complete=False, resolved_roots={})

    monkeypatch.setattr("krusch_fs.client.stream_remote_node_entries", fake_stream)
    client.scan_remote_node(
        "remote-a",
        roots=["/srv/docs"],
        workspace="user_docs",
        ssh_target_override="10.0.0.2",
    )
    assert "/srv/docs/runbook.md" not in captured_known


def test_remember_on_page_promotes_auto_extracted_and_rejects_empty(fs_client, monkeypatch):
    client, root, _ = fs_client
    doc = root / "config.env"
    doc.write_text("API_PORT=8080\nLOG_LEVEL=info\nDB_HOST=db.local\nMAX_CONN=50\n", encoding="utf-8")
    client.index_file(str(doc), workspace="system_config")

    # Reject empty/whitespace memory_content
    with pytest.raises(ValueError, match="memory_content is required"):
        client.remember_on_page(
            str(doc),
            page_number=1,
            memory_content="   ",
            quoted_sentence="API_PORT",
        )

    # Fetch an auto-extracted memory if present, else create one
    db = client.SessionLocal()
    try:
        auto_m = db.query(PageMemory).filter(PageMemory.auto_extracted == True).first()  # noqa: E712
        if auto_m is None:
            p = db.query(FSPage).first()
            auto_m = PageMemory(
                file_id=p.file_id,
                page_id=p.id,
                workspace="system_config",
                page_number=1,
                category="slot",
                memory_key="api_port",
                memory_content="API port is 8080",
                quoted_sentence="API_PORT",
                citation=p.citation,
                locator=p.locator,
                anchor_page_hash=p.page_hash,
                is_drifted=False,
                auto_extracted=True,
            )
            db.add(auto_m)
            db.commit()
            db.refresh(auto_m)
        target_id = auto_m.id
        target_key = auto_m.memory_key
        target_cat = auto_m.category
        target_content = auto_m.memory_content
        target_quote = auto_m.quoted_sentence
    finally:
        db.close()

    # Explicitly pin the identical memory -> promotes auto_extracted to False
    promoted = client.remember_on_page(
        str(doc),
        page_number=1,
        memory_content=target_content,
        quoted_sentence=target_quote,
        category=target_cat,
        memory_key=target_key,
    )
    assert promoted.id == target_id

    db = client.SessionLocal()
    try:
        row = db.query(PageMemory).filter(PageMemory.id == target_id).first()
        assert row.auto_extracted is False
    finally:
        db.close()

    # Edit page -> promoted memory survives instead of being deleted as auto-extracted
    doc.write_text("API_PORT=9090\nLOG_LEVEL=debug\nDB_HOST=db2.local\nMAX_CONN=100\n", encoding="utf-8")
    client.index_file(str(doc), workspace="system_config")
    db = client.SessionLocal()
    try:
        surviving = db.query(PageMemory).filter(PageMemory.id == target_id).first()
        assert surviving is not None
        assert surviving.auto_extracted is False
    finally:
        db.close()

    # MCP krusch_fs_remember_on_page requires quoted_sentence and non-empty memory_content
    monkeypatch.setattr(fs_mcp, "get_client", lambda: client)
    r_no_quote = json.loads(
        fs_mcp.krusch_fs_remember_on_page(
            file_path=str(doc),
            page_number=1,
            memory_content="Some fact",
        )
    )
    assert r_no_quote["status"] == "error"
    assert "quoted_sentence" in r_no_quote["error"]

    r_blank = json.loads(
        fs_mcp.krusch_fs_remember_on_page(
            file_path=str(doc),
            page_number=1,
            memory_content="   ",
            quoted_sentence="API_PORT",
        )
    )
    assert r_blank["status"] == "error"


def test_safe_deletion_root_boundary_complete_flag_dedup_roots_and_walk_error(fs_client, monkeypatch):
    client, root, _ = fs_client

    # Seed remote files including a misleading substring match /mnt/backup/Documents/keep.md
    for fp in ("/home/bob/Documents/drop.md", "/mnt/backup/Documents/keep.md"):
        client.index_remote_entry(
            "remote-del",
            {
                "file_path": fp,
                "device_id": "1",
                "inode": 100 if "drop" in fp else 101,
                "size_bytes": 50,
                "mtime": 1700000000.0,
                "atime": 1700000000.0,
                "privacy_level": "standard",
                "file_hash": f"h_{'drop' if 'drop' in fp else 'keep'}",
                "unchanged": False,
                "handoff_repo": None,
                "text_content": f"# Doc\nPath {fp}\n",
            },
        )

    # 1. Plain list (no complete=True) must NOT soft-delete anything
    monkeypatch.setattr("krusch_fs.client.stream_remote_node_entries", lambda **kw: [])
    client.scan_remote_node(
        "remote-del",
        roots=["~/Documents", "~/Documents/"],  # duplicate roots must dedupe cleanly!
        ssh_target_override="10.0.0.9",
    )
    db = client.SessionLocal()
    try:
        assert db.query(FSFile).filter(FSFile.host_node == "remote-del", FSFile.is_deleted == False).count() == 2  # noqa: E712
    finally:
        db.close()

    # 2. complete=False must NOT soft-delete anything
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult([], complete=False, resolved_roots={"~/Documents": "/home/bob/Documents"}),
    )
    client.scan_remote_node("remote-del", roots=["~/Documents"], ssh_target_override="10.0.0.9")
    db = client.SessionLocal()
    try:
        assert db.query(FSFile).filter(FSFile.host_node == "remote-del", FSFile.is_deleted == False).count() == 2  # noqa: E712
    finally:
        db.close()

    # 3. complete=True with unresolved ~/Documents must NOT match /mnt/backup/Documents/keep.md by substring
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult([], complete=True, resolved_roots={}),
    )
    client.scan_remote_node("remote-del", roots=["~/Documents"], ssh_target_override="10.0.0.9")
    db = client.SessionLocal()
    try:
        keep_row = db.query(FSFile).filter(FSFile.file_path == "/mnt/backup/Documents/keep.md").first()
        drop_row = db.query(FSFile).filter(FSFile.file_path == "/home/bob/Documents/drop.md").first()
        assert keep_row.is_deleted is False
        assert drop_row.is_deleted is False
    finally:
        db.close()

    # 4. complete=True WITH resolved_roots deletes ONLY /home/bob/Documents/drop.md
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult([], complete=True, resolved_roots={"~/Documents": "/home/bob/Documents"}),
    )
    client.scan_remote_node("remote-del", roots=["~/Documents"], ssh_target_override="10.0.0.9")
    db = client.SessionLocal()
    try:
        keep_row = db.query(FSFile).filter(FSFile.file_path == "/mnt/backup/Documents/keep.md").first()
        drop_row = db.query(FSFile).filter(FSFile.file_path == "/home/bob/Documents/drop.md").first()
        assert keep_row.is_deleted is False
        assert drop_row.is_deleted is True
    finally:
        db.close()

    # 5. Local scan_path with os.walk onerror skips deletion reconciliation
    local_dir = root / "walk_err_dir"
    local_dir.mkdir()
    kept = local_dir / "present.md"
    kept.write_text("# Present\nHere\n", encoding="utf-8")
    vanished = local_dir / "vanished.md"
    vanished.write_text("# Vanished\nGone\n", encoding="utf-8")
    client.scan_path(str(local_dir))
    vanished.unlink()

    def fake_walk(top, topdown=True, onerror=None):
        if onerror is not None:
            onerror(PermissionError("denied"))
        yield str(local_dir), [], ["present.md"]

    with patch("krusch_fs.client.os.walk", side_effect=fake_walk):
        client.scan_path(str(local_dir))

    db = client.SessionLocal()
    try:
        v_row = db.query(FSFile).filter(FSFile.file_path == str(vanished)).first()
        assert v_row is not None and v_row.is_deleted is False
    finally:
        db.close()


def test_inode_resurrection_rename_edit_overwrite_hardlink_and_uint64(fs_client):
    client, root, _ = fs_client

    # 1. Cross-root move resurrection
    dir1 = root / "r1"
    dir2 = root / "r2"
    dir1.mkdir()
    dir2.mkdir()
    f1 = dir1 / "note.md"
    f1.write_text("# Alpha\nUnique sentence for resurrection test.\n", encoding="utf-8")
    client.scan_path(str(dir1))
    mem = client.remember_on_page(
        str(f1),
        page_number=1,
        memory_content="Resurrection fact",
        quoted_sentence="Unique sentence for resurrection test.",
    )
    f2 = dir2 / "note_moved.md"
    os.rename(f1, f2)
    # Rescan dir1 -> marks f1 soft-deleted & memory drifted
    client.scan_path(str(dir1))
    # Now scan dir2 -> resurrects same inode, rebuilds chunks, clears drift!
    client.scan_path(str(dir2))
    v = client.read_page(str(f2), page_number=1)
    assert len(v.memories) == 1
    assert v.memories[0].id == mem.id
    assert v.memories[0].is_drifted is False
    db = client.SessionLocal()
    try:
        assert db.query(FSChunk).filter(FSChunk.file_id == mem.file_id).count() >= 1
    finally:
        db.close()

    # 2. Rename + edit (same inode, modified content)
    f3 = dir2 / "note_edited.md"
    os.rename(f2, f3)
    f3.write_text("# Alpha\nUnique sentence for resurrection test.\nAdded extra line.\n", encoding="utf-8")
    client.scan_path(str(f3))
    v3 = client.read_page(str(f3), page_number=1)
    assert v3.file_name == "note_edited.md"
    assert len(v3.memories) == 1
    assert v3.memories[0].id == mem.id
    assert v3.memories[0].is_drifted is False
    assert v3.memories[0].citation.startswith("note_edited.md")

    # 3. Rename A over existing B (os.replace)
    file_b = dir2 / "target_b.md"
    file_b.write_text("# Target B\nOld B content that will be replaced.\n", encoding="utf-8")
    client.scan_path(str(file_b))
    mem_b = client.remember_on_page(
        str(file_b),
        page_number=1,
        memory_content="B memory",
        quoted_sentence="Old B content that will be replaced.",
    )
    os.replace(f3, file_b)
    client.scan_path(str(file_b))
    vb = client.read_page(str(file_b), page_number=1)
    assert vb.memories[0].id == mem.id
    db = client.SessionLocal()
    try:
        b_old = db.query(FSFile).filter(FSFile.id == mem_b.file_id).first()
        assert b_old.is_deleted is True
        assert db.query(FSChunk).filter(FSChunk.file_id == b_old.id).count() == 0
        b_mem_row = db.query(PageMemory).filter(PageMemory.id == mem_b.id).first()
        assert b_mem_row.is_drifted is True
    finally:
        db.close()

    # 4. Remote hard link safety + uint64 inode round-trip + no DetachedInstanceError
    high_inode = (1 << 63) + 42
    orig_remote = client.index_remote_entry(
        "remote-hl",
        {
            "file_path": "/data/orig.md",
            "device_id": "77",
            "inode": high_inode,
            "size_bytes": 40,
            "mtime": 1700000001.0,
            "atime": 1700000001.0,
            "privacy_level": "standard",
            "file_hash": "hl_hash_1",
            "unchanged": False,
            "text_content": "# Hardlink\nSame inode.\n",
        },
    )
    assert orig_remote.inode == encode_inode_for_db(high_inode)
    located = client.locate(host_node="remote-hl")
    assert len(located) == 1
    assert located[0].inode == high_inode
    assert decode_inode_from_db(orig_remote.inode) == high_inode

    # Unchanged branch returns attached/refreshed object (accessing fields must not raise DetachedInstanceError)
    unchanged_remote = client.index_remote_entry(
        "remote-hl",
        {
            "file_path": "/data/orig.md",
            "device_id": "77",
            "inode": high_inode,
            "size_bytes": 40,
            "mtime": 1700000099.0,
            "atime": 1700000100.0,
            "privacy_level": "standard",
            "file_hash": "hl_hash_1",
            "unchanged": True,
            "text_content": None,
        },
    )
    assert unchanged_remote.mtime == 1700000099.0
    assert unchanged_remote.atime == 1700000100.0

    # Second path sharing same inode while /data/orig.md is STILL in seen_remote_paths -> separate row!
    client.index_remote_entry(
        "remote-hl",
        {
            "file_path": "/data/hardlink.md",
            "device_id": "77",
            "inode": high_inode,
            "size_bytes": 40,
            "mtime": 1700000101.0,
            "atime": 1700000101.0,
            "privacy_level": "standard",
            "file_hash": "hl_hash_1",
            "unchanged": False,
            "text_content": "# Hardlink\nSame inode.\n",
        },
        seen_remote_paths={"/data/orig.md", "/data/hardlink.md"},
    )
    assert len(client.locate(host_node="remote-hl")) == 2

    # True remote rename when old path is absent from seen_remote_paths
    renamed_remote = client.index_remote_entry(
        "remote-hl",
        {
            "file_path": "/data/renamed.md",
            "device_id": "77",
            "inode": high_inode,
            "size_bytes": 40,
            "mtime": 1700000200.0,
            "atime": 1700000200.0,
            "privacy_level": "standard",
            "file_hash": "hl_hash_1",
            "unchanged": False,
            "text_content": "# Hardlink\nSame inode.\n",
        },
        seen_remote_paths={"/data/renamed.md"},
    )
    assert renamed_remote.file_path == "/data/renamed.md"


def test_same_page_hash_metadata_refresh_and_relocated_bbox_clearing(fs_client):
    client, root, _ = fs_client
    f = root / "meta.md"
    f.write_text("Important quoted sentence here.\n", encoding="utf-8")

    # Initial parse with printed_page="i" and bbox on page 1
    p1_v1 = PageData(
        index=1,
        pdf_page=1,
        printed_page="i",
        locator="Sec 1",
        structured_locator=StructuredLocator.from_raw(page=1, pdf_page=1, printed_page="i", header="Sec 1"),
        text="Important quoted sentence here.",
        blocks=[ContentBlock(text="Important quoted sentence here.", bbox=[10.0, 20.0, 30.0, 40.0])],
        char_count=31,
    )
    res_v1 = ParserResult(filename="meta.md", mime="text/plain", detected_mime="text/plain", file_hash="h1", parser_name="test", parser_version="1.0", pages=[p1_v1])

    db = client.SessionLocal()
    try:
        fs_file = client._upsert_parsed_file_pages(
            db=db,
            node_name="remote-meta",
            abs_path=str(f),
            device_id="1",
            inode=1234,
            size_bytes=50,
            mtime=1.0,
            atime=1.0,
            file_hash="h1",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=res_v1,
            auto_slots=[],
            existing_by_path=None,
        )
        fid = fs_file.id
    finally:
        db.close()

    mem = client.remember_on_page(
        str(f),
        page_number=1,
        memory_content="Fact with bbox",
        quoted_sentence="Important quoted sentence here.",
        host_node="remote-meta",
    )
    assert mem.bbox == [10.0, 20.0, 30.0, 40.0]

    # Same text (same page_hash) but changed workspace & printed_page -> updates metadata without re-embedding
    p1_v2 = PageData(
        index=1,
        pdf_page=1,
        printed_page="1",
        locator="Updated Sec 1",
        structured_locator=StructuredLocator.from_raw(page=1, pdf_page=1, printed_page="1", header="Updated Sec 1"),
        text="Important quoted sentence here.",
        blocks=[],
        char_count=31,
    )
    res_v2 = ParserResult(filename="meta.md", mime="text/plain", detected_mime="text/plain", file_hash="h1", parser_name="test", parser_version="1.0", pages=[p1_v2])
    db = client.SessionLocal()
    try:
        existing = db.query(FSFile).filter(FSFile.id == fid).first()
        with patch.object(client, "_embed_batch") as mock_embed:
            client._upsert_parsed_file_pages(
                db=db,
                node_name="remote-meta",
                abs_path=str(f),
                device_id="1",
                inode=1234,
                size_bytes=50,
                mtime=2.0,
                atime=2.0,
                file_hash="h1",
                privacy=PrivacyLevel.STANDARD,
                target_ws="system_config",
                handoff_repo=None,
                parsed_res=res_v2,
                auto_slots=[],
                existing_by_path=existing,
            )
            mock_embed.assert_not_called()
    finally:
        db.close()

    db = client.SessionLocal()
    try:
        p_row = db.query(FSPage).filter(FSPage.file_id == fid).first()
        c_row = db.query(FSChunk).filter(FSChunk.file_id == fid).first()
        m_row = db.query(PageMemory).filter(PageMemory.id == mem.id).first()
        assert p_row.workspace == "system_config" and p_row.printed_page == "1" and p_row.locator == "Updated Sec 1"
        assert c_row.workspace == "system_config" and c_row.printed_page == "1"
        assert m_row.workspace == "system_config" and m_row.printed_page == "1" and m_row.locator == "Updated Sec 1"
    finally:
        db.close()

    # Relocate quote onto page 2 with NO matching block bbox -> old bbox must be cleared to None
    new_p1 = PageData(index=1, pdf_page=1, printed_page="1", locator="Intro", text="New cover page.", blocks=[], char_count=15)
    new_p2 = PageData(
        index=2,
        pdf_page=2,
        printed_page="2",
        locator="Moved Sec",
        text="Important quoted sentence here.",
        blocks=[],
        char_count=31,
    )
    res_v3 = ParserResult(
        filename="meta.md",
        mime="text/plain",
        detected_mime="text/plain",
        file_hash="h3",
        parser_name="test",
        parser_version="1.0",
        pages=[new_p1, new_p2],
    )
    db = client.SessionLocal()
    try:
        existing = db.query(FSFile).filter(FSFile.id == fid).first()
        client._upsert_parsed_file_pages(
            db=db,
            node_name="remote-meta",
            abs_path=str(f),
            device_id="1",
            inode=1234,
            size_bytes=80,
            mtime=3.0,
            atime=3.0,
            file_hash="h3",
            privacy=PrivacyLevel.STANDARD,
            target_ws="system_config",
            handoff_repo=None,
            parsed_res=res_v3,
            auto_slots=[],
            existing_by_path=existing,
        )
    finally:
        db.close()

    db = client.SessionLocal()
    try:
        m_row = db.query(PageMemory).filter(PageMemory.id == mem.id).first()
        assert m_row.page_number == 2
        assert m_row.printed_page == "2"
        assert m_row.locator == "Moved Sec"
        assert m_row.bbox is None
    finally:
        db.close()


def test_read_page_validation_before_refresh_and_upper_bound(fs_client):
    client, root, _ = fs_client
    doc = root / "two_pages.md"
    doc.write_text("# Page One\nAlpha\n# Page Two\nBeta\n", encoding="utf-8")
    client.scan_path(str(doc))

    with patch.object(client, "index_file") as mock_idx:
        with pytest.raises(InvalidPageNumberError):
            client.read_page(str(doc), page_number=2, end_page=1)
        mock_idx.assert_not_called()

    with pytest.raises(PageNumberOutOfRangeError):
        client.read_page(str(doc), page_number=1, end_page=5)


def test_sync_fleet_isolates_local_error(fs_client, monkeypatch):
    client, root, _ = fs_client
    good_dir = root / "good"
    good_dir.mkdir()
    (good_dir / "ok.md").write_text("# OK\nHello\n", encoding="utf-8")

    monkeypatch.setattr(
        "krusch_fs.client.load_fleet_nodes",
        lambda: {
            "bad-local": {"local": True, "role": "Local Bad", "default_roots": [str(root)]},
            "good-local": {"local": True, "role": "Local Good", "default_roots": [str(good_dir)]},
        },
    )

    orig_scan = client.scan_path

    def flaky_scan(path, workspace=None, register_watch_root=True, host_node=None, force=False):
        if host_node == "bad-local":
            raise PermissionError("simulated local denial")
        return orig_scan(path, workspace=workspace, register_watch_root=register_watch_root, host_node=host_node, force=force)

    monkeypatch.setattr(client, "scan_path", flaky_scan)
    rep = client.sync_fleet()
    by_node = {n.host_node: n for n in rep.nodes}
    assert by_node["bad-local"].status == "error"
    assert "simulated local denial" in by_node["bad-local"].error
    assert by_node["good-local"].status == "indexed"


def test_search_fts_null_embed_chunk_selection_workspace_all_and_path_prefix(fs_client, monkeypatch):
    client, root, _ = fs_client

    # Multi-chunk single page so lexical disambiguation must pick chunk 1 (containing ZEBRA_NEEDLE_99)
    filler = " ".join(f"fillerword{i}" for i in range(420))
    long_doc = root / "long.md"
    long_doc.write_text(f"# Huge Page\n{filler}\n\nTarget block ZEBRA_NEEDLE_99 lives here.\n", encoding="utf-8")
    client.scan_path(str(long_doc), workspace="system_config")

    # Component boundary test files
    d1 = root / "dir"
    d2 = root / "dir2"
    d1.mkdir()
    d2.mkdir()
    (d1 / "a.md").write_text("# A\nPREFIX_TOKEN_42\n", encoding="utf-8")
    (d2 / "b.md").write_text("# B\nPREFIX_TOKEN_42\n", encoding="utf-8")
    client.scan_path(str(d1))
    client.scan_path(str(d2))

    # Query with embed=None picks the chunk containing ZEBRA_NEEDLE_99
    monkeypatch.setattr(client, "_embed", lambda text_val, mode="query": None)
    hits = client.search("ZEBRA_NEEDLE_99")
    assert hits
    assert "ZEBRA_NEEDLE_99" in hits[0].snippet

    # workspace="all" normalized before category alias -> still respects category="config"
    cfg_hits = client.search("ZEBRA_NEEDLE_99", workspace="all", category="config")
    assert cfg_hits
    assert cfg_hits[0].workspace == "system_config"

    # path_prefix exact component boundary
    pref_hits = client.search("PREFIX_TOKEN_42", path_prefix=str(d1))
    assert len(pref_hits) == 1
    assert pref_hits[0].file_path == str(d1 / "a.md")

    # Remote path_prefix must not expanduser
    with patch("krusch_fs.client.os.path.expanduser") as mock_exp:
        client.search("anything", host_node="remote-box", path_prefix="~/remote_only")
        mock_exp.assert_not_called()


def test_locate_escaping_glob_workspace_all_and_duplicate_exclusions(fs_client):
    client, root, _ = fs_client

    for name, body in (
        ("file.md", "same content dup"),
        ("file.md.bak", "same content dup"),
        ("alpha_100%_test.txt", "literal percent underscore"),
        ("betaX100ZZtest.txt", "should not match escaped percent/underscore"),
        ("id_rsa", "vault locked dup"),
        ("id_ed25519", "vault locked dup"),
    ):
        (root / name).write_text(body, encoding="utf-8")

    client.scan_path(str(root), workspace="system_config")

    # Literal % and _ must NOT act as SQL wildcards
    lit_hits = client.locate(pattern="100%_")
    assert [h.file_name for h in lit_hits] == ["alpha_100%_test.txt"]

    # Glob boundary: *.md must match file.md and NOT file.md.bak
    glob_hits = client.locate(pattern="*.md")
    assert [h.file_name for h in glob_hits] == ["file.md"]

    # workspace="all" normalized before category="config"
    ws_hits = client.locate(pattern="*.md", workspace="all", category="config")
    assert [h.file_name for h in ws_hits] == ["file.md"]

    # find_duplicates excludes VAULT_LOCKED and files > max_parse_bytes
    for idx in (1, 2):
        client.index_remote_entry(
            "krusch-test",
            {
                "file_path": f"/huge/big_{idx}.bin",
                "device_id": "99",
                "inode": 9000 + idx,
                "size_bytes": client.config.max_parse_bytes + 1024,
                "mtime": 1700000000.0,
                "atime": 1700000000.0,
                "privacy_level": "standard",
                "file_hash": "sampled_hash_same",
                "unchanged": False,
                "text_content": "",
            },
        )
    dup_hits = client.locate(find_duplicates=True)
    dup_names = {h.file_name for h in dup_hits}
    assert "file.md" in dup_names and "file.md.bak" in dup_names
    assert "id_rsa" not in dup_names and "id_ed25519" not in dup_names
    assert "big_1.bin" not in dup_names and "big_2.bin" not in dup_names


def test_vec_cache_thread_safety(fs_client):
    client, root, _ = fs_client
    doc = root / "vec.md"
    doc.write_text("# Vec\nConcurrent vector cache access.\n", encoding="utf-8")
    client.scan_path(str(doc))

    errors = []

    def worker():
        try:
            for _ in range(25):
                res = client.search("Concurrent vector cache")
                assert len(res) >= 1
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_sanitize_mcp_error_message_comprehensive():
    assert fs_mcp._sanitize_mcp_error_message("") == "Unknown error"
    assert fs_mcp._sanitize_mcp_error_message("   ") == "Unknown error"
    assert fs_mcp._sanitize_mcp_error_message(RuntimeError("")) == "Unknown error"

    url_err = fs_mcp._sanitize_mcp_error_message("connect postgres://user:TopSecret99@db.local:5432/prod failed")
    assert "TopSecret99" not in url_err
    assert "://<redacted>@" in url_err

    for secret in (
        "sk-ant-1234567890abcdef",
        "sk-1234567890abcdef1234",
        "xai-1234567890abcdef",
        "ghp_1234567890abcdef123456",
        "github_pat_1234567890abcdef1234",
        "AIzaSyA1234567890123456789012345",
        "AKIA1234567890ABCDEF",
        "xoxb-123456-abcdef",
        "rk_live_1234567890ab",
        "sk_live_1234567890ab",
    ):
        cleaned = fs_mcp._sanitize_mcp_error_message(f"leaked token {secret} in response")
        assert secret not in cleaned
        assert "<redacted-secret>" in cleaned

    pem_cleaned = fs_mcp._sanitize_mcp_error_message(
        "bad key -----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"
    )
    assert "MIIE" not in pem_cleaned
    assert "<redacted-secret>" in pem_cleaned

    spaced = fs_mcp._sanitize_mcp_error_message("cannot open '/home/alice/My Private Docs/tax.pdf': denied")
    assert "My Private Docs" not in spaced
    assert "<redacted-path>" in spaced


def test_cli_operational_error_and_singular_node_validation(capsys):
    # Operational error returns 1 with stderr message instead of traceback
    with patch("krusch_fs.cli.KruschFSClient.from_env", side_effect=RuntimeError("db offline")):
        rc = fs_cli.main(["status"])
    assert rc == 1
    assert "db offline" in capsys.readouterr().err

    # Singular --node rejects commas
    for cmd in (
        ["scan", "/tmp", "--node", "a,b"],
        ["search", "q", "--node", "a,b"],
        ["tree", "/tmp/a.md", "--node", "a,b"],
        ["page", "/tmp/a.md", "--node", "a,b"],
        ["remember", "/tmp/a.md", "--page", "1", "--quote", "q", "--memory", "m", "--node", "a,b"],
        ["locate", "--node", "a,b"],
    ):
        with pytest.raises(SystemExit):
            fs_cli.main(cmd)

    # sync-fleet --nodes still accepts commas; search/locate accept 'all'
    assert fs_cli._validate_node_or_all_arg("all") == "all"
    assert fs_cli._validate_node_or_all_arg("node-1") == "node-1"
    with pytest.raises(argparse.ArgumentTypeError):
        fs_cli._validate_single_node_arg("a,b")


def test_standalone_client_without_krusch_nexus(tmp_path):
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    db_file = tmp_path / "standalone.db"
    doc = tmp_path / "solo.md"
    doc.write_text("# Standalone\nWorks without krusch_nexus installed.\n", encoding="utf-8")

    code = (
        "import sys, types\n"
        "sys.modules['krusch_nexus'] = None\n"
        f"sys.path.insert(0, {src_dir!r})\n"
        "from krusch_fs.client import KruschFSClient\n"
        "from krusch_fs.models import KruschFSConfig\n"
        f"c = KruschFSClient(KruschFSConfig(db_url='sqlite:///{db_file}', embed_backend='deterministic'))\n"
        f"rep = c.scan_path({str(doc)!r})\n"
        "assert rep.files_indexed == 1\n"
        "hits = c.search('Standalone')\n"
        "assert len(hits) == 1\n"
        f"pv = c.read_page({str(doc)!r}, page_number=1)\n"
        "assert 'krusch_nexus' in pv.text\n"
        "print('STANDALONE_OK')\n"
    )
    env = os.environ.copy()
    env["KRUSCH_NEXUS_PATH"] = "/nonexistent_nexus_path"
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, check=True)
    assert "STANDALONE_OK" in proc.stdout


# ---------------------------------------------------------------------------
# Dual-Audit R02 Regression Tests (Lens 2 union of Carbon + Astra)
# ---------------------------------------------------------------------------


def test_r02_remote_cross_root_and_partial_scan_hardlink_protection(fs_client, monkeypatch):
    client, _, _ = fs_client
    client.index_remote_entry(
        "remote-r2",
        {
            "file_path": "/root_a/a.md",
            "device_id": "10",
            "inode": 5001,
            "size_bytes": 40,
            "mtime": 1700000001.0,
            "atime": 1700000001.0,
            "privacy_level": "standard",
            "file_hash": "hash_5001",
            "unchanged": False,
            "text_content": "# Root A\nOriginal file in root A.\n",
        },
    )

    # 1. Cross-root hardlink: /root_a/a.md is NOT under scanned_roots=["/root_b"]
    client.index_remote_entry(
        "remote-r2",
        {
            "file_path": "/root_b/b.md",
            "device_id": "10",
            "inode": 5001,
            "size_bytes": 40,
            "mtime": 1700000002.0,
            "atime": 1700000002.0,
            "privacy_level": "standard",
            "file_hash": "hash_5001",
            "unchanged": False,
            "text_content": "# Root B\nHardlink in root B.\n",
        },
        seen_remote_paths={"/root_b/b.md"},
        scanned_roots=["/root_b"],
        resolved_roots={"/root_b": "/root_b"},
    )
    paths = {h.file_path for h in client.locate(host_node="remote-r2")}
    assert paths == {"/root_a/a.md", "/root_b/b.md"}

    # 2. Partial scan (complete=False) must NOT treat absent same-root path as confirmed gone
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult(
            [
                {
                    "file_path": "/root_a/c.md",
                    "device_id": "10",
                    "inode": 5001,
                    "size_bytes": 40,
                    "mtime": 1700000003.0,
                    "atime": 1700000003.0,
                    "privacy_level": "standard",
                    "file_hash": "hash_5001",
                    "unchanged": False,
                    "text_content": "# Root A C\nPartial scan hardlink.\n",
                }
            ],
            complete=False,
            resolved_roots={"/root_a": "/root_a"},
        ),
    )
    client.scan_remote_node("remote-r2", roots=["/root_a"], ssh_target_override="10.0.0.9")
    paths_after_partial = {h.file_path for h in client.locate(host_node="remote-r2")}
    assert "/root_a/a.md" in paths_after_partial
    assert "/root_a/c.md" in paths_after_partial

    # 3. Complete scan confirming /root_b/b.md is gone under /root_b renames it cleanly
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult(
            [
                {
                    "file_path": "/root_b/b_moved.md",
                    "device_id": "10",
                    "inode": 5001,
                    "size_bytes": 40,
                    "mtime": 1700000004.0,
                    "atime": 1700000004.0,
                    "privacy_level": "standard",
                    "file_hash": "hash_5001",
                    "unchanged": False,
                    "text_content": "# Root B\nHardlink in root B.\n",
                }
            ],
            complete=True,
            resolved_roots={"/root_b": "/root_b"},
        ),
    )
    client.scan_remote_node("remote-r2", roots=["/root_b"], ssh_target_override="10.0.0.9")
    paths_after_complete = {h.file_path for h in client.locate(host_node="remote-r2")}
    assert "/root_b/b.md" not in paths_after_complete
    assert "/root_b/b_moved.md" in paths_after_complete


def test_r02_remote_same_content_overwrite_identity_resolution(fs_client):
    client, _, _ = fs_client
    same_hash = "identical_sha256_hash"
    client.index_remote_entry(
        "remote-ow",
        {
            "file_path": "/data/a.md",
            "device_id": "5",
            "inode": 100,
            "size_bytes": 30,
            "mtime": 1700000001.0,
            "atime": 1700000001.0,
            "privacy_level": "standard",
            "file_hash": same_hash,
            "unchanged": False,
            "text_content": "# Shared\nIdentical sentence alpha.\n",
        },
    )
    mem_a = client.remember_on_page(
        "/data/a.md",
        page_number=1,
        memory_content="Memory owned by A",
        quoted_sentence="Identical sentence alpha.",
        host_node="remote-ow",
    )
    row_b = client.index_remote_entry(
        "remote-ow",
        {
            "file_path": "/data/b.md",
            "device_id": "5",
            "inode": 200,
            "size_bytes": 30,
            "mtime": 1700000002.0,
            "atime": 1700000002.0,
            "privacy_level": "standard",
            "file_hash": same_hash,
            "unchanged": False,
            "text_content": "# Shared\nIdentical sentence alpha.\n",
        },
    )
    b_id = row_b.id

    # Move A over B with unchanged=True and text_content=None -> must tombstone B & transfer A!
    moved = client.index_remote_entry(
        "remote-ow",
        {
            "file_path": "/data/b.md",
            "device_id": "5",
            "inode": 100,
            "size_bytes": 30,
            "mtime": 1700000003.0,
            "atime": 1700000003.0,
            "privacy_level": "standard",
            "file_hash": same_hash,
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths={"/data/b.md"},
        scanned_roots=["/data"],
        resolved_roots={"/data": "/data"},
    )
    assert moved.id == mem_a.file_id
    assert moved.inode == encode_inode_for_db(100)
    page_view = client.read_page("/data/b.md", page_number=1, host_node="remote-ow")
    assert [m.id for m in page_view.memories] == [mem_a.id]
    db = client.SessionLocal()
    try:
        old_b = db.query(FSFile).filter(FSFile.id == b_id).first()
        assert old_b.is_deleted is True
        assert "#replaced:" in old_b.file_path
    finally:
        db.close()

    # Overwrite by unindexed inode 300 with same hash and text_content=None -> update inode, keep text!
    updated = client.index_remote_entry(
        "remote-ow",
        {
            "file_path": "/data/b.md",
            "device_id": "5",
            "inode": 300,
            "size_bytes": 30,
            "mtime": 1700000004.0,
            "atime": 1700000004.0,
            "privacy_level": "standard",
            "file_hash": same_hash,
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths={"/data/b.md"},
        scanned_roots=["/data"],
        resolved_roots={"/data": "/data"},
    )
    assert decode_inode_from_db(updated.inode) == 300
    pv2 = client.read_page("/data/b.md", page_number=1, host_node="remote-ow")
    assert "Identical sentence alpha." in pv2.text
    assert "[STANDARD]" not in pv2.text


def test_r02_recycled_inode_does_not_resurrect_tombstone_or_unrelated_deleted(fs_client):
    client, _, _ = fs_client
    db = client.SessionLocal()
    try:
        # Tombstoned row with same inode & hash must NEVER be resurrected
        tomb = FSFile(
            host_node="remote-rec",
            workspace="user_docs",
            device_id="9",
            inode=encode_inode_for_db(777),
            file_path="/data/old.md#replaced:1:1700000000000",
            parent_path="/data",
            file_name="old.md",
            extension=".md",
            mime_type="text/markdown",
            size_bytes=10,
            mtime=1.0,
            atime=1.0,
            file_hash="hash_same",
            total_pages=1,
            privacy_level="standard",
            is_deleted=True,
        )
        # Soft-deleted row with same inode & DIFFERENT hash must NOT be resurrected
        deleted_other = FSFile(
            host_node="remote-rec",
            workspace="user_docs",
            device_id="9",
            inode=encode_inode_for_db(888),
            file_path="/data/gone_other.md",
            parent_path="/data",
            file_name="gone_other.md",
            extension=".md",
            mime_type="text/markdown",
            size_bytes=10,
            mtime=1.0,
            atime=1.0,
            file_hash="hash_old_unrelated",
            total_pages=1,
            privacy_level="standard",
            is_deleted=True,
        )
        # Soft-deleted row with same inode & SAME hash SHOULD be resurrected
        deleted_same = FSFile(
            host_node="remote-rec",
            workspace="user_docs",
            device_id="9",
            inode=encode_inode_for_db(999),
            file_path="/data/gone_same.md",
            parent_path="/data",
            file_name="gone_same.md",
            extension=".md",
            mime_type="text/markdown",
            size_bytes=10,
            mtime=1.0,
            atime=1.0,
            file_hash="hash_match",
            total_pages=1,
            privacy_level="standard",
            is_deleted=True,
        )
        db.add_all([tomb, deleted_other, deleted_same])
        db.commit()
        tomb_id, other_id, same_id = tomb.id, deleted_other.id, deleted_same.id
    finally:
        db.close()

    res_tomb = client.index_remote_entry(
        "remote-rec",
        {
            "file_path": "/data/new_tomb.md",
            "device_id": "9",
            "inode": 777,
            "size_bytes": 10,
            "mtime": 2.0,
            "atime": 2.0,
            "privacy_level": "standard",
            "file_hash": "hash_same",
            "unchanged": False,
            "text_content": "# New\nFresh.\n",
        },
    )
    assert res_tomb.id != tomb_id

    res_other = client.index_remote_entry(
        "remote-rec",
        {
            "file_path": "/data/new_unrelated.md",
            "device_id": "9",
            "inode": 888,
            "size_bytes": 10,
            "mtime": 2.0,
            "atime": 2.0,
            "privacy_level": "standard",
            "file_hash": "hash_completely_different",
            "unchanged": False,
            "text_content": "# Unrelated\nNew file.\n",
        },
    )
    assert res_other.id != other_id

    res_same = client.index_remote_entry(
        "remote-rec",
        {
            "file_path": "/data/moved_same.md",
            "device_id": "9",
            "inode": 999,
            "size_bytes": 10,
            "mtime": 2.0,
            "atime": 2.0,
            "privacy_level": "standard",
            "file_hash": "hash_match",
            "unchanged": False,
            "text_content": "# Same\nMoved file.\n",
        },
    )
    assert res_same.id == same_id


def test_r02_changed_pages_and_forced_rebuild_sync_pinned_memory_workspace(fs_client):
    client, root, _ = fs_client
    doc = root / "ws_sync.md"
    doc.write_text("# One\nAlpha sentence one.\n# Two\nBeta sentence two.\n", encoding="utf-8")
    client.index_file(str(doc), workspace="user_docs")
    m1 = client.remember_on_page(
        str(doc),
        page_number=1,
        memory_content="Fact one",
        quoted_sentence="Alpha sentence one.",
    )
    m2 = client.remember_on_page(
        str(doc),
        page_number=2,
        memory_content="Fact two",
        quoted_sentence="Beta sentence two.",
    )

    # Modify page 1 (so page 1 changes while page 2 stays) and change workspace to system_config
    doc.write_text("# One\nAlpha sentence one. Extra edit.\n# Two\nBeta sentence two.\n", encoding="utf-8")
    client.index_file(str(doc), workspace="system_config")

    # Also test drifted / clamped branch with workspace change
    doc.write_text("# One\nTotally rewritten single page.\n", encoding="utf-8")
    client.index_file(str(doc), workspace="repo_boundaries", force=True)

    db = client.SessionLocal()
    try:
        mem_rows = db.query(PageMemory).filter(PageMemory.id.in_([m1.id, m2.id])).all()
        assert len(mem_rows) == 2
        assert all(m.workspace == "repo_boundaries" for m in mem_rows)
        assert all(m.is_drifted is True for m in mem_rows)
    finally:
        db.close()


def test_r02_status_and_format_public_status_redact_query_secrets(fs_client, monkeypatch, capsys):
    client, _, db_file = fs_client
    orig_url = client.config.db_url
    try:
        client.config.db_url = (
            "postgresql://alice:TopPass@db.internal:5432/kruschfs"
            "?password=QueryPass1&SSLPassword=SslSecret2&api_key=Key3&token=Tok4&secret=Sec5&passwd=Pw6&pwd=Pw7&sslmode=require"
        )
        st = client.status()
        for leak in ("TopPass", "QueryPass1", "SslSecret2", "Key3", "Tok4", "Sec5", "Pw6", "Pw7"):
            assert leak not in st["db_url"]
        assert "sslmode=require" in st["db_url"]
        assert "password=<redacted>" in st["db_url"]

        monkeypatch.setattr(fs_mcp, "get_client", lambda: client)
        mcp_out = json.loads(fs_mcp.krusch_fs_sync(action="status"))
        assert "QueryPass1" not in mcp_out["index"]["db_url"]

        with patch("krusch_fs.cli.KruschFSClient.from_env", return_value=client):
            rc = fs_cli.main(["status"])
        assert rc == 0
        cli_out = json.loads(capsys.readouterr().out)
        assert "QueryPass1" not in cli_out["db_url"]
    finally:
        client.config.db_url = orig_url

    # CLI masks SQLite filesystem path too
    with patch("krusch_fs.cli.KruschFSClient.from_env", return_value=client):
        rc = fs_cli.main(["status"])
    assert rc == 0
    cli_sqlite = json.loads(capsys.readouterr().out)
    assert cli_sqlite["db_url"] == "sqlite://<redacted-path>"
    assert str(db_file) not in cli_sqlite["db_url"]


def test_r02_upper_page_bounds_precheck_missing_and_grown_file(fs_client):
    client, root, _ = fs_client
    doc = root / "one_page.md"
    doc.write_text("# Only\nSingle page content.\n", encoding="utf-8")
    client.scan_path(str(doc))

    # Unchanged file rejects out-of-range page BEFORE refresh
    with patch.object(client, "index_file") as mock_idx:
        with pytest.raises(PageNumberOutOfRangeError):
            client.read_page(str(doc), page_number=2)
        with pytest.raises(PageNumberOutOfRangeError):
            client.read_page(str(doc), page_number=1, end_page=2)
        with pytest.raises(PageNumberOutOfRangeError):
            client.remember_on_page(str(doc), page_number=2, memory_content="m", quoted_sentence="q")
        mock_idx.assert_not_called()

    # File grown on disk DOES refresh so page 2 is readable
    doc.write_text("# Only\nSingle page content.\n# Second\nNewly appended page two.\n", encoding="utf-8")
    os.utime(doc, (time.time() + 5, time.time() + 5))
    pv2 = client.read_page(str(doc), page_number=2)
    assert "Newly appended page two." in pv2.text

    # Missing file with out-of-range request must reject BEFORE soft-deleting
    doc.unlink()
    with pytest.raises(PageNumberOutOfRangeError):
        client.read_page(str(doc), page_number=1, end_page=3)
    with pytest.raises(PageNumberOutOfRangeError):
        client.remember_on_page(str(doc), page_number=3, memory_content="m", quoted_sentence="q")
    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.file_path == str(doc)).first()
        assert row is not None and row.is_deleted is False
    finally:
        db.close()


def test_r02_replacing_file_with_directory_soft_deletes_and_raises(fs_client):
    client, root, _ = fs_client
    target = root / "morph.md"
    target.write_text("# Morph\nWill become a directory.\n", encoding="utf-8")
    client.scan_path(str(target))
    target.unlink()
    target.mkdir()

    with pytest.raises(FileNotFoundError):
        client.read_page(str(target), page_number=1)

    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.file_path == str(target)).first()
        assert row is not None and row.is_deleted is True
    finally:
        db.close()


def test_r02_read_through_resurrection_preserves_workspace_override(fs_client):
    client, root, _ = fs_client
    doc = root / "custom_ws.md"
    doc.write_text("# Config\nCustom workspace override.\n", encoding="utf-8")
    client.index_file(str(doc), workspace="system_config")
    doc.unlink()
    client.scan_path(str(root))

    # Recreate file with same content -> read_page resurrects with stored workspace override
    doc.write_text("# Config\nCustom workspace override.\n", encoding="utf-8")
    pv = client.read_page(str(doc), page_number=1)
    assert pv.workspace == "system_config"


def test_r02_same_page_hash_refreshes_blocks_ocr_headers_and_bbox(fs_client):
    client, root, _ = fs_client
    f = root / "ocr_meta.md"
    f.write_text("Exact quoted sentence.\n", encoding="utf-8")

    p_v1 = PageData(
        index=1,
        pdf_page=1,
        printed_page="i",
        locator="Old Header",
        structured_locator=StructuredLocator.from_raw(page=1, pdf_page=1, printed_page="i", header="Old Header"),
        text="Exact quoted sentence.",
        blocks=[ContentBlock(text="Exact quoted sentence.", bbox=[1.0, 2.0, 3.0, 4.0])],
        char_count=22,
        ocr_applied=False,
        confidence=None,
    )
    res_v1 = ParserResult(
        filename="ocr_meta.md",
        mime="text/plain",
        detected_mime="text/plain",
        file_hash="h_ocr",
        parser_name="test",
        parser_version="1.0",
        pages=[p_v1],
    )
    db = client.SessionLocal()
    try:
        fs_file = client._upsert_parsed_file_pages(
            db=db,
            node_name="remote-ocr",
            abs_path=str(f),
            device_id="1",
            inode=4444,
            size_bytes=22,
            mtime=1.0,
            atime=1.0,
            file_hash="h_ocr",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=res_v1,
            auto_slots=[],
            existing_by_path=None,
        )
        fid = fs_file.id
    finally:
        db.close()

    mem = client.remember_on_page(
        str(f),
        page_number=1,
        memory_content="OCR quote",
        quoted_sentence="Exact quoted sentence.",
        host_node="remote-ocr",
    )
    assert mem.bbox == [1.0, 2.0, 3.0, 4.0]

    # Same text (same page_hash) but updated blocks, OCR flags, header, locator, workspace
    p_v2 = PageData(
        index=1,
        pdf_page=1,
        printed_page="1",
        locator="New Header",
        structured_locator=StructuredLocator.from_raw(page=1, pdf_page=1, printed_page="1", header="New Header"),
        text="Exact quoted sentence.",
        blocks=[ContentBlock(text="Exact quoted sentence.", bbox=[9.0, 8.0, 7.0, 6.0])],
        char_count=22,
        ocr_applied=True,
        confidence=0.94,
    )
    res_v2 = ParserResult(
        filename="ocr_meta.md",
        mime="text/plain",
        detected_mime="text/plain",
        file_hash="h_ocr",
        parser_name="test",
        parser_version="1.0",
        pages=[p_v2],
    )
    db = client.SessionLocal()
    try:
        existing = db.query(FSFile).filter(FSFile.id == fid).first()
        with patch.object(client, "_embed_batch") as mock_embed:
            client._upsert_parsed_file_pages(
                db=db,
                node_name="remote-ocr",
                abs_path=str(f),
                device_id="1",
                inode=4444,
                size_bytes=22,
                mtime=2.0,
                atime=2.0,
                file_hash="h_ocr",
                privacy=PrivacyLevel.STANDARD,
                target_ws="system_config",
                handoff_repo=None,
                parsed_res=res_v2,
                auto_slots=[],
                existing_by_path=existing,
            )
            mock_embed.assert_not_called()
    finally:
        db.close()

    pv = client.read_page(str(f), page_number=1, host_node="remote-ocr")
    assert pv.ocr_applied is True
    assert pv.ocr_confidence == pytest.approx(0.94)
    assert pv.blocks[0]["bbox"] == [9.0, 8.0, 7.0, 6.0]
    assert pv.memories[0].bbox == [9.0, 8.0, 7.0, 6.0]
    assert pv.memories[0].workspace == "system_config"

    db = client.SessionLocal()
    try:
        c_row = db.query(FSChunk).filter(FSChunk.file_id == fid).first()
        assert c_row.header == "New Header"
        assert c_row.locator == "New Header"
        assert "New Header" in c_row.citation
    finally:
        db.close()


def test_r02_clamped_memory_clears_char_offsets_and_bbox(fs_client):
    client, root, _ = fs_client
    doc = root / "shrink.md"
    doc.write_text("# P1\nKeep me.\n# P2\nUnique page two quote.\n", encoding="utf-8")
    client.scan_path(str(doc))
    mem = client.remember_on_page(
        str(doc),
        page_number=2,
        memory_content="Page two fact",
        quoted_sentence="Unique page two quote.",
    )
    assert mem.char_start is not None and mem.char_end is not None

    doc.write_text("# P1\nCompletely different single page.\n", encoding="utf-8")
    client.scan_path(str(doc))

    db = client.SessionLocal()
    try:
        m_row = db.query(PageMemory).filter(PageMemory.id == mem.id).first()
        assert m_row.page_number == 1
        assert m_row.is_drifted is True
        assert m_row.bbox is None
        assert m_row.char_start is None
        assert m_row.char_end is None
    finally:
        db.close()


def test_r02_promoted_auto_memory_not_duplicated_on_reindex(fs_client):
    client, root, _ = fs_client
    f = root / "auto_dup.conf"
    f.write_text("[Service]\nRestart=always\n", encoding="utf-8")
    p1 = PageData(
        index=1,
        pdf_page=1,
        printed_page="1",
        locator="Service",
        structured_locator=StructuredLocator.from_raw(page=1, pdf_page=1, printed_page="1", header="Service"),
        text="[Service]\nRestart=always",
        char_count=24,
    )
    res = ParserResult(
        filename="auto_dup.conf",
        mime="text/plain",
        detected_mime="text/plain",
        file_hash="h_auto",
        parser_name="test",
        parser_version="1.0",
        pages=[p1],
    )
    slots = [
        {
            "page_number": 1,
            "category": "config_rule",
            "memory_key": "Restart",
            "memory_content": "Restart is set to always",
            "quoted_sentence": "Restart=always",
            "locator": "Service",
        }
    ]
    db = client.SessionLocal()
    try:
        fs_file = client._upsert_parsed_file_pages(
            db=db,
            node_name="krusch-test",
            abs_path=str(f),
            device_id="1",
            inode=3333,
            size_bytes=24,
            mtime=1.0,
            atime=1.0,
            file_hash="h_auto",
            privacy=PrivacyLevel.STANDARD,
            target_ws="system_config",
            handoff_repo=None,
            parsed_res=res,
            auto_slots=slots,
            existing_by_path=None,
        )
        fid = fs_file.id
    finally:
        db.close()

    # Promote auto-extracted memory to user-pinned
    client.remember_on_page(
        str(f),
        page_number=1,
        memory_content="Restart is set to always",
        quoted_sentence="Restart=always",
        category="config_rule",
        memory_key="Restart",
    )

    # Force reindex with same auto_slots -> must NOT duplicate promoted memory
    db = client.SessionLocal()
    try:
        existing = db.query(FSFile).filter(FSFile.id == fid).first()
        client._upsert_parsed_file_pages(
            db=db,
            node_name="krusch-test",
            abs_path=str(f),
            device_id="1",
            inode=3333,
            size_bytes=24,
            mtime=2.0,
            atime=2.0,
            file_hash="h_auto",
            privacy=PrivacyLevel.STANDARD,
            target_ws="system_config",
            handoff_repo=None,
            parsed_res=res,
            auto_slots=slots,
            existing_by_path=existing,
            force=True,
        )
        mems = db.query(PageMemory).filter(PageMemory.file_id == fid).all()
        assert len(mems) == 1
        assert mems[0].auto_extracted is False
    finally:
        db.close()


def test_r02_stemmed_fts5_multi_chunk_disambiguation_and_nonempty_snippet(fs_client, monkeypatch):
    client, root, _ = fs_client
    doc = root / "stem_chunks.md"
    chunk0_text = " ".join(["preamble"] * 260)
    chunk1_text = "Quarterly compliance audits verify every security control."
    doc.write_text(f"# Report\n{chunk0_text}\n\n{chunk1_text}\n", encoding="utf-8")
    client.scan_path(str(doc))

    monkeypatch.setattr(client, "_embed", lambda *a, **kw: None)
    hits = client.search("auditing", limit=3)
    assert len(hits) >= 1
    assert hits[0].snippet.strip() != ""
    assert "audits" in hits[0].snippet.lower()


def test_r02_locate_glob_respects_directory_boundaries(fs_client):
    client, _, _ = fs_client
    for fp in (
        "/etc/a.conf",
        "/etc/axc.conf",
        "/etc/sub/b.conf",
        "/etc/sub/deep/c.conf",
        "/etc/a/c.conf",
    ):
        client.index_remote_entry(
            "remote-glob",
            {
                "file_path": fp,
                "device_id": "1",
                "inode": abs(hash(fp)) % 100000 + 1,
                "size_bytes": 12,
                "mtime": 1700000000.0,
                "atime": 1700000000.0,
                "privacy_level": "standard",
                "file_hash": f"h_{fp}",
                "unchanged": False,
                "text_content": "# conf\n",
            },
        )

    top_only = {h.file_path for h in client.locate(pattern="/etc/*.conf", host_node="remote-glob")}
    assert top_only == {"/etc/a.conf", "/etc/axc.conf"}

    recursive = {h.file_path for h in client.locate(pattern="/etc/**/*.conf", host_node="remote-glob")}
    assert recursive == {"/etc/a.conf", "/etc/axc.conf", "/etc/sub/b.conf", "/etc/sub/deep/c.conf", "/etc/a/c.conf"}

    q_match = {h.file_path for h in client.locate(pattern="/etc/a?c.conf", host_node="remote-glob")}
    assert q_match == {"/etc/axc.conf"}


def test_r02_remote_known_privacy_placeholder_guard_incomplete_sync_and_root_norm(fs_client, monkeypatch):
    client, _, _ = fs_client
    client.index_remote_entry(
        "remote-kp",
        {
            "file_path": "/srv/app/.env",
            "device_id": "3",
            "inode": 222,
            "size_bytes": 40,
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "keys_only",
            "file_hash": "h_env",
            "unchanged": False,
            "text_content": "API_KEY=[REDACTED]\n",
        },
    )

    captured_calls = []

    def fake_stream(ssh_target, roots, known_hashes, known_privacy=None):
        captured_calls.append({"roots": roots, "known_hashes": known_hashes, "known_privacy": known_privacy})
        return RemoteScanResult([], complete=False, errors=["permission denied on /srv/secret"])

    monkeypatch.setattr("krusch_fs.client.stream_remote_node_entries", fake_stream)
    client.scan_remote_node(
        "remote-kp",
        roots=["/srv//app/../app", "/srv/app", "~/notes", "~/notes/"],
        ssh_target_override="10.0.0.5",
    )
    assert captured_calls[0]["roots"] == ["/srv/app", "~/notes"]
    assert captured_calls[0]["known_privacy"] == {"/srv/app/.env": "keys_only"}

    # force=True clears known_privacy
    client.scan_remote_node("remote-kp", roots=["/srv/app"], ssh_target_override="10.0.0.5", force=True)
    assert captured_calls[1]["known_privacy"] == {}

    # privacy mismatch with text_content=None does NOT replace with [STANDARD] placeholder
    client.index_remote_entry(
        "remote-kp",
        {
            "file_path": "/srv/app/.env",
            "device_id": "3",
            "inode": 222,
            "size_bytes": 40,
            "mtime": 1700000005.0,
            "atime": 1700000005.0,
            "privacy_level": "standard",
            "file_hash": "h_env_2",
            "unchanged": False,
            "text_content": None,
        },
    )
    pv = client.read_page("/srv/app/.env", page_number=1, host_node="remote-kp")
    assert "API_KEY=[REDACTED]" in pv.text
    assert "[STANDARD]" not in pv.text

    # sync_fleet surfaces incomplete scan errors as status="error"
    monkeypatch.setattr(
        "krusch_fs.client.load_fleet_nodes",
        lambda: {"remote-kp": {"local": False, "role": "Worker", "ssh_targets": ["10.0.0.5"], "default_roots": ["/srv/app"]}},
    )
    monkeypatch.setattr("krusch_fs.client.probe_node_ssh", lambda *a, **kw: "10.0.0.5")
    fleet_rep = client.sync_fleet(nodes=["remote-kp"])
    assert fleet_rep.nodes[0].status == "error"
    assert "permission denied" in (fleet_rep.nodes[0].error or "")


def test_r02_mcp_sanitize_error_query_secrets_tokens_and_parenthesized_paths():
    # URL query-string secrets
    q_err = fs_mcp._sanitize_mcp_error_message(
        "connect postgres://alice@host:5432/db?password=MyQPass&sslpassword=MySslPass&api_key=MyKey&token=MyTok"
    )
    for leak in ("MyQPass", "MySslPass", "MyKey", "MyTok"):
        assert leak not in q_err
    assert "password=<redacted>" in q_err

    # Additional token prefixes from shield.py
    for tok in (
        "gho_1234567890abcdef123456",
        "xoxp-123456-abcdef-789012",
        "ASIA1234567890ABCDEF",
    ):
        cleaned = fs_mcp._sanitize_mcp_error_message(f"token leak {tok} here")
        assert tok not in cleaned
        assert "<redacted-secret>" in cleaned

    # Pre-existing literal [REDACTED] preserved
    lit = fs_mcp._sanitize_mcp_error_message("value=[REDACTED] key=gho_1234567890abcdef123456")
    assert "[REDACTED]" in lit
    assert "<redacted-secret>" in lit

    # Embedded parentheses in paths fully redacted
    p1 = fs_mcp._sanitize_mcp_error_message("cannot open '/home/alice/Tax (2025)/Private Report.pdf': denied")
    assert "Tax" not in p1 and "Private Report" not in p1
    assert "<redacted-path>" in p1

    p2 = fs_mcp._sanitize_mcp_error_message("error (/home/alice/Tax (2025)/Private Report.pdf)")
    assert "Tax" not in p2 and "Private Report" not in p2
    assert p2 == "error (<redacted-path>)"


def test_r02_cli_sqlalchemy_error_and_reject_node_all_on_singular_commands(capsys):
    from sqlalchemy.exc import OperationalError

    with patch(
        "krusch_fs.cli.KruschFSClient.from_env",
        side_effect=OperationalError("SELECT 1", {}, Exception("conn refused")),
    ):
        rc = fs_cli.main(["status"])
    assert rc == 1
    assert "conn refused" in capsys.readouterr().err

    for cmd in (
        ["scan", "/tmp", "--node", "all"],
        ["tree", "/tmp/a.md", "--node", "ALL"],
        ["page", "/tmp/a.md", "--node", "all"],
        ["remember", "/tmp/a.md", "--page", "1", "--quote", "q", "--memory", "m", "--node", "All"],
    ):
        with pytest.raises(SystemExit):
            fs_cli.main(cmd)

    assert fs_cli._validate_node_or_all_arg("all") == "all"
    with pytest.raises(argparse.ArgumentTypeError):
        fs_cli._validate_single_node_arg("all")


def test_r03_soft_deleted_remote_resurrection_guard_and_chunk_rebuild(fs_client):
    client, _, _ = fs_client
    orig_text = "# Guide\nPrimary token policy rotates keys every 90 days.\n"
    client.index_remote_entry(
        "remote-res",
        {
            "file_path": "/srv/docs/guide.md",
            "device_id": "10",
            "inode": 9001,
            "size_bytes": len(orig_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_guide_1",
            "unchanged": False,
            "text_content": orig_text,
        },
    )
    mem = client.remember_on_page(
        "/srv/docs/guide.md",
        page_number=1,
        memory_content="Keys rotate every 90 days",
        quoted_sentence="Primary token policy rotates keys every 90 days.",
        host_node="remote-res",
    )

    # Soft-delete the file (wipes FSChunk, flags memory drifted, keeps FSPage text)
    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.host_node == "remote-res").first()
        client._soft_delete_file_row(db, row)
        db.commit()
    finally:
        db.close()

    # 1) Same-path resurrection with text_content=None must NOT overwrite FSPage with [STANDARD]
    client.index_remote_entry(
        "remote-res",
        {
            "file_path": "/srv/docs/guide.md",
            "device_id": "10",
            "inode": 9001,
            "size_bytes": len(orig_text),
            "mtime": 1700000010.0,
            "atime": 1700000010.0,
            "privacy_level": "standard",
            "file_hash": "h_guide_1",
            "unchanged": True,
            "text_content": None,
        },
    )
    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.host_node == "remote-res").first()
        assert row.is_deleted is True
        page = db.query(FSPage).filter(FSPage.file_id == row.id).first()
        assert "rotates keys every 90 days" in page.page_text
        assert "[STANDARD]" not in page.page_text
        assert db.query(FSChunk).filter(FSChunk.file_id == row.id).count() == 0
    finally:
        db.close()

    # 2) Move resurrection with text_content=None must also keep is_deleted=True and FSPage intact
    client.index_remote_entry(
        "remote-res",
        {
            "file_path": "/srv/docs/guide-moved.md",
            "device_id": "10",
            "inode": 9001,
            "size_bytes": len(orig_text),
            "mtime": 1700000015.0,
            "atime": 1700000015.0,
            "privacy_level": "standard",
            "file_hash": "h_guide_1",
            "unchanged": True,
            "text_content": None,
        },
    )
    db = client.SessionLocal()
    try:
        row = db.query(FSFile).filter(FSFile.host_node == "remote-res").first()
        assert row.is_deleted is True
        assert row.file_path == "/srv/docs/guide.md"
        page = db.query(FSPage).filter(FSPage.file_id == row.id).first()
        assert "rotates keys every 90 days" in page.page_text
        assert "[STANDARD]" not in page.page_text
    finally:
        db.close()

    # 3) Move resurrection WITH text_content (even if unchanged=True and same hash)
    #    rebuilds FSChunk and clears is_drifted=False
    resurrected = client.index_remote_entry(
        "remote-res",
        {
            "file_path": "/srv/docs/guide-moved.md",
            "device_id": "10",
            "inode": 9001,
            "size_bytes": len(orig_text),
            "mtime": 1700000020.0,
            "atime": 1700000020.0,
            "privacy_level": "standard",
            "file_hash": "h_guide_1",
            "unchanged": True,
            "text_content": orig_text,
        },
    )
    assert resurrected.is_deleted is False
    assert resurrected.file_path == "/srv/docs/guide-moved.md"
    db = client.SessionLocal()
    try:
        assert db.query(FSChunk).filter(FSChunk.file_id == resurrected.id).count() >= 1
        m_row = db.query(PageMemory).filter(PageMemory.id == mem.id).first()
        assert m_row is not None and m_row.is_drifted is False
    finally:
        db.close()


def test_r03_remote_overwrite_identity_deferral_and_hash_mismatch_guard(fs_client):
    client, _, _ = fs_client
    text_a = "# Alpha\nAlpha original content.\n"
    text_b = "# Beta\nBeta original content.\n"

    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/a.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(text_a),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "hA",
            "unchanged": False,
            "text_content": text_a,
        },
    )
    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/b.md",
            "device_id": "1",
            "inode": 200,
            "size_bytes": len(text_b),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "hB",
            "unchanged": False,
            "text_content": text_b,
        },
    )

    # 1) Incomplete scan (seen_remote_paths=None): must NOT steal A's inode 100 onto B
    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/b.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(text_b),
            "mtime": 1700000010.0,
            "atime": 1700000010.0,
            "privacy_level": "standard",
            "file_hash": "hB",
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths=None,
        scanned_roots=["/srv"],
    )
    db = client.SessionLocal()
    try:
        row_a = db.query(FSFile).filter(FSFile.host_node == "remote-ov", FSFile.file_path == "/srv/a.md").first()
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-ov", FSFile.file_path == "/srv/b.md").first()
        assert decode_inode_from_db(row_a.inode) == 100 and not row_a.is_deleted
        assert decode_inode_from_db(row_b.inode) == 200 and not row_b.is_deleted
    finally:
        db.close()

    # 2) Incomplete scan with fresh text_content for B still must NOT steal A's inode while A is active
    text_b2 = "# Beta\nBeta updated content.\n"
    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/b.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(text_b2),
            "mtime": 1700000015.0,
            "atime": 1700000015.0,
            "privacy_level": "standard",
            "file_hash": "hB2",
            "unchanged": False,
            "text_content": text_b2,
        },
        seen_remote_paths=None,
        scanned_roots=["/srv"],
    )
    db = client.SessionLocal()
    try:
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-ov", FSFile.file_path == "/srv/b.md").first()
        assert decode_inode_from_db(row_b.inode) == 200
        page_b = db.query(FSPage).filter(FSPage.file_id == row_b.id).first()
        assert "Beta updated content." in page_b.page_text
    finally:
        db.close()

    # 3) Complete scan confirms A gone, incoming B has inode=100, file_hash="hB2" (!= hA), text_content=None, unchanged=True:
    #    must keep B's content intact and NOT overwrite with stale A pages or [STANDARD] placeholder
    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/b.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(text_b2),
            "mtime": 1700000020.0,
            "atime": 1700000020.0,
            "privacy_level": "standard",
            "file_hash": "hB2",
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths={"/srv/b.md"},
        scanned_roots=["/srv"],
    )
    db = client.SessionLocal()
    try:
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-ov", FSFile.file_path == "/srv/b.md").first()
        assert row_b is not None and not row_b.is_deleted
        page_b = db.query(FSPage).filter(FSPage.file_id == row_b.id).first()
        assert "Beta updated content." in page_b.page_text
        assert "[STANDARD]" not in page_b.page_text
    finally:
        db.close()

    # 4) Complete scan confirms A gone, incoming B has inode=100, file_hash="hC", text_content provided (even unchanged=True):
    #    transfers A -> B, tombstones old B, and stores fresh content without taking unchanged shortcut
    text_c = "# Gamma\nFresh transferred content.\n"
    client.index_remote_entry(
        "remote-ov",
        {
            "file_path": "/srv/b.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(text_c),
            "mtime": 1700000030.0,
            "atime": 1700000030.0,
            "privacy_level": "standard",
            "file_hash": "hC",
            "unchanged": True,
            "text_content": text_c,
        },
        seen_remote_paths={"/srv/b.md"},
        scanned_roots=["/srv"],
    )
    db = client.SessionLocal()
    try:
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-ov", FSFile.file_path == "/srv/b.md").first()
        assert row_b is not None and not row_b.is_deleted
        assert row_b.file_hash == "hC"
        assert decode_inode_from_db(row_b.inode) == 100
        page_b = db.query(FSPage).filter(FSPage.file_id == row_b.id).first()
        assert "Fresh transferred content." in page_b.page_text
    finally:
        db.close()


def test_r03_placeholder_guard_updates_workspace_and_citations(fs_client):
    client, _, _ = fs_client
    doc_text = "# Config\nSetting alpha equals enabled.\n"
    client.index_remote_entry(
        "remote-ws",
        {
            "file_path": "/srv/cfg/app.md",
            "device_id": "5",
            "inode": 300,
            "size_bytes": len(doc_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_cfg_1",
            "unchanged": False,
            "text_content": doc_text,
        },
        workspace="user_docs",
    )
    client.remember_on_page(
        "/srv/cfg/app.md",
        page_number=1,
        memory_content="Alpha is enabled",
        quoted_sentence="Setting alpha equals enabled.",
        host_node="remote-ws",
    )

    # Replacement inode (301, no active moved_candidate), unchanged hash, text_content=None, workspace changed
    client.index_remote_entry(
        "remote-ws",
        {
            "file_path": "/srv/cfg/app.md",
            "device_id": "5",
            "inode": 301,
            "size_bytes": len(doc_text),
            "mtime": 1700000010.0,
            "atime": 1700000010.0,
            "privacy_level": "standard",
            "file_hash": "h_cfg_1",
            "unchanged": False,
            "text_content": None,
        },
        workspace="system_config",
    )
    db = client.SessionLocal()
    try:
        f_row = db.query(FSFile).filter(FSFile.host_node == "remote-ws", FSFile.file_path == "/srv/cfg/app.md").first()
        assert decode_inode_from_db(f_row.inode) == 301
        assert f_row.workspace == "system_config"
        assert all(p.workspace == "system_config" for p in db.query(FSPage).filter(FSPage.file_id == f_row.id).all())
        assert all(c.workspace == "system_config" for c in db.query(FSChunk).filter(FSChunk.file_id == f_row.id).all())
        assert all(m.workspace == "system_config" for m in db.query(PageMemory).filter(PageMemory.file_id == f_row.id).all())
    finally:
        db.close()


def test_r03_url_credential_query_params_and_nested_paren_quoted_paths(fs_client):
    client, _, _ = fs_client
    from krusch_fs.client import _redact_url_query_secrets, format_public_status

    secret_keys = (
        "access_token",
        "client_secret",
        "refresh_token",
        "id_token",
        "auth_token",
        "private_key",
        "passphrase",
        "session_token",
    )
    for k in secret_keys:
        raw_url = f"postgresql://alice@db.internal:5432/app?{k}=TopSec_{k}_Val&{k.upper()}=UpperSec_{k}"
        red = _redact_url_query_secrets(raw_url)
        assert f"TopSec_{k}_Val" not in red
        assert f"UpperSec_{k}" not in red
        assert f"{k}=<redacted>" in red

    pub = format_public_status(
        {"db_url": "postgresql://alice@db.internal:5432/app?access_token=SecretAT&passphrase=SecretPP"}
    )
    assert "SecretAT" not in pub["db_url"]
    assert "SecretPP" not in pub["db_url"]

    # Nested parens inside single- and double-quoted private paths in MCP sanitizer
    s1 = fs_mcp._sanitize_mcp_error_message("cannot open '/home/alice/Report (revised (2)).pdf': denied")
    assert s1 == "cannot open '<redacted-path>': denied"

    s2 = fs_mcp._sanitize_mcp_error_message('failed reading "/mnt/vault/Tax (2025 (final)).pdf"')
    assert s2 == 'failed reading "<redacted-path>"'

    s3 = fs_mcp._sanitize_mcp_error_message("copy '/home/alice/A (1 (2)).txt' to '/var/tmp/B (3).txt'")
    assert s3 == "copy '<redacted-path>' to '<redacted-path>'"


def test_r03_precheck_local_page_bounds_detects_inode_replacement(fs_client):
    client, root, _ = fs_client
    doc = root / "same_meta.md"
    content_v1 = "# One\nSingle page content alpha.\n"
    doc.write_text(content_v1, encoding="utf-8")
    st_v1 = os.stat(doc)
    client.index_file(str(doc))

    # Replace atomically with a new inode having the exact same size and mtime, now with 2 pages
    content_v2 = "# P1\nShort one.\n\n# P2\nShort now!\n"
    assert len(content_v2) == len(content_v1)
    tmp_file = root / "same_meta.md.tmp"
    tmp_file.write_text(content_v2, encoding="utf-8")
    os.utime(tmp_file, (st_v1.st_atime, st_v1.st_mtime))
    os.replace(tmp_file, doc)
    st_v2 = os.stat(doc)
    assert st_v2.st_size == st_v1.st_size
    assert st_v2.st_mtime == st_v1.st_mtime
    assert st_v2.st_ino != st_v1.st_ino

    # Bounds precheck must NOT raise PageNumberOutOfRangeError; refresh updates total_pages to 2
    pv = client.read_page(str(doc), page_number=2)
    assert pv.page_number == 2
    assert "Short now!" in pv.text


def test_r03_same_page_hash_refresh_recomputes_chunk_bbox(fs_client):
    client, _, _ = fs_client
    page_text = "Quarterly budget variance remained under two percent."
    blocks_v1 = [ContentBlock(text=page_text, bbox=[10, 20, 100, 40])]
    blocks_v2 = [ContentBlock(text=page_text, bbox=[55, 66, 220, 99])]
    blocks_v3 = [ContentBlock(text="completely different block text", bbox=[1, 2, 3, 4])]

    db = client.SessionLocal()
    try:
        pr1 = ParserResult(
            filename="budget.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_bud_1",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v1, char_count=len(page_text))],
        )
        f1 = client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/budget.pdf",
            device_id="1",
            inode=777,
            size_bytes=len(page_text),
            mtime=1700000000.0,
            atime=1700000000.0,
            file_hash="h_bud_1",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr1,
            auto_slots=[],
            existing_by_path=None,
        )
        c1 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert json.loads(c1.bbox) == [10, 20, 100, 40]

        # Same page_hash, updated bbox coordinates
        pr2 = ParserResult(
            filename="budget.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_bud_2",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v2, char_count=len(page_text))],
        )
        client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/budget.pdf",
            device_id="1",
            inode=777,
            size_bytes=len(page_text),
            mtime=1700000001.0,
            atime=1700000001.0,
            file_hash="h_bud_2",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr2,
            auto_slots=[],
            existing_by_path=f1,
        )
        c2 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert json.loads(c2.bbox) == [55, 66, 220, 99]

        # Same page_hash, unmatched blocks -> bbox cleared to None
        pr3 = ParserResult(
            filename="budget.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_bud_3",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v3, char_count=len(page_text))],
        )
        client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/budget.pdf",
            device_id="1",
            inode=777,
            size_bytes=len(page_text),
            mtime=1700000002.0,
            atime=1700000002.0,
            file_hash="h_bud_3",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr3,
            auto_slots=[],
            existing_by_path=f1,
        )
        c3 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert c3.bbox is None
    finally:
        db.close()

    hits = client.search("budget variance", include_memories=False, limit=2)
    assert hits and hits[0].bbox is None


def test_r03_promoted_memory_does_not_duplicate_on_page_shift(fs_client):
    client, root, _ = fs_client
    svc = root / "worker.service"
    svc.write_text("[Service]\nExecStart=/usr/bin/worker-daemon\n", encoding="utf-8")
    client.index_file(str(svc), workspace=WorkspaceZone.SYSTEM_CONFIG.value)

    # Promote the auto-extracted [Service] ExecStart memory to pinned (auto_extracted=False)
    db = client.SessionLocal()
    try:
        auto_mem = (
            db.query(PageMemory)
            .filter(PageMemory.auto_extracted == True)  # noqa: E712
            .first()
        )
        assert auto_mem is not None
        auto_mem.auto_extracted = False
        promoted_id = auto_mem.id
        promoted_key = auto_mem.memory_key
        db.commit()
    finally:
        db.close()

    # Prepend [Unit] section so [Service] shifts from page 1 to page 2 (exact hash shift)
    svc.write_text("[Unit]\nDescription=Worker Daemon\n\n[Service]\nExecStart=/usr/bin/worker-daemon\n", encoding="utf-8")
    client.index_file(str(svc), workspace=WorkspaceZone.SYSTEM_CONFIG.value)

    db = client.SessionLocal()
    try:
        mems = (
            db.query(PageMemory)
            .filter(PageMemory.memory_key == promoted_key)
            .all()
        )
        assert len(mems) == 1
        assert mems[0].id == promoted_id
        assert mems[0].auto_extracted is False
        assert mems[0].page_number == 2
        assert mems[0].is_drifted is False
    finally:
        db.close()

    # Also verify modified shifted page (cross-page substring relocation) doesn't duplicate
    svc.write_text(
        "[Unit]\nDescription=Worker Daemon v2\n\n[Service]\nExecStart=/usr/bin/worker-daemon\nRestart=always\n",
        encoding="utf-8",
    )
    client.index_file(str(svc), workspace=WorkspaceZone.SYSTEM_CONFIG.value)
    db = client.SessionLocal()
    try:
        mems = db.query(PageMemory).filter(PageMemory.memory_key == promoted_key).all()
        assert len(mems) == 1
        assert mems[0].id == promoted_id
        assert mems[0].auto_extracted is False
        assert mems[0].is_drifted is False
    finally:
        db.close()


def test_r03_stem_scoring_prefers_exact_stems_over_loose_prefixes(fs_client, monkeypatch):
    from krusch_fs.client import _simple_stem_token

    assert _simple_stem_token("running") == "run"
    assert _simple_stem_token("runs") == "run"
    assert _simple_stem_token("auditing") == "audit"
    assert _simple_stem_token("audits") == "audit"
    assert _simple_stem_token("auditorium") != "audit"

    client, root, _ = fs_client
    doc1 = root / "runs_doc.md"
    preamble = " ".join(["filler"] * 260)
    doc1.write_text(f"# Report\n{preamble}\n\nScheduled job runs every midnight.\n", encoding="utf-8")

    doc2 = root / "audit_doc.md"
    doc2.write_text(
        "# Facilities\nThe main auditorium holds two hundred guests.\n\n"
        + " ".join(["spacer"] * 260)
        + "\n\nQuarterly security audits verify access policies.\n",
        encoding="utf-8",
    )
    client.scan_path(str(doc1))
    client.scan_path(str(doc2))

    monkeypatch.setattr(client, "_embed", lambda *a, **kw: None)

    run_hits = client.search("running", limit=3)
    assert run_hits
    assert "runs" in run_hits[0].snippet.lower()
    assert "# Report" not in run_hits[0].snippet

    audit_hits = client.search("auditing", limit=3)
    assert audit_hits
    assert "audits" in audit_hits[0].snippet.lower()
    assert "auditorium" not in audit_hits[0].snippet.lower()


def test_r03_glob_character_classes_and_slash_exclusion(fs_client):
    from krusch_fs.client import _glob_to_regex

    assert _glob_to_regex("file[0-9].conf").match("file3.conf")
    assert not _glob_to_regex("file[0-9].conf").match("filea.conf")
    assert _glob_to_regex("file[!0-9].conf").match("filea.conf")
    assert not _glob_to_regex("file[!0-9].conf").match("file3.conf")
    assert not _glob_to_regex("file[!0-9].conf").match("file/.conf")
    assert not _glob_to_regex("a[.-0]b").match("a/b")
    assert _glob_to_regex("a[.-0]b").match("a.b")
    assert _glob_to_regex("a[.-0]b").match("a0b")
    assert _glob_to_regex("a[]x]b").match("a]b")
    assert _glob_to_regex("a[z-a]b").match("a[z-a]b")
    assert _glob_to_regex("a[unclosed").match("a[unclosed")

    client, _, _ = fs_client
    for fp in ("/etc/node1.conf", "/etc/node2.conf", "/etc/nodea.conf"):
        client.index_remote_entry(
            "remote-cls",
            {
                "file_path": fp,
                "device_id": "1",
                "inode": abs(hash(fp)) % 100000 + 1,
                "size_bytes": 10,
                "mtime": 1700000000.0,
                "atime": 1700000000.0,
                "privacy_level": "standard",
                "file_hash": f"h_{fp}",
                "unchanged": False,
                "text_content": "# cfg\n",
            },
        )
    digits = {h.file_path for h in client.locate(pattern="/etc/node[0-9].conf", host_node="remote-cls")}
    assert digits == {"/etc/node1.conf", "/etc/node2.conf"}
    not_digits = {h.file_path for h in client.locate(pattern="/etc/node[!0-9].conf", host_node="remote-cls")}
    assert not_digits == {"/etc/nodea.conf"}


def test_r03_truncated_and_incomplete_fleet_scans_report_error(fs_client, monkeypatch):
    client, _, _ = fs_client
    monkeypatch.setattr(
        "krusch_fs.client.load_fleet_nodes",
        lambda: {"remote-inc": {"local": False, "role": "Worker", "ssh_targets": ["10.0.0.9"], "default_roots": ["/srv"]}},
    )
    monkeypatch.setattr("krusch_fs.client.probe_node_ssh", lambda *a, **kw: "10.0.0.9")

    # 1) Truncated scan (even if errors list is empty)
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult([], complete=False, truncated=True, errors=[]),
    )
    rep_trunc = client.sync_fleet(nodes=["remote-inc"])
    assert rep_trunc.nodes[0].status == "error"
    assert "truncated" in (rep_trunc.nodes[0].error or "").lower()

    # 2) Missing completion metadata (plain list)
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: [],
    )
    rep_meta = client.sync_fleet(nodes=["remote-inc"])
    assert rep_meta.nodes[0].status == "error"
    assert "incomplete" in (rep_meta.nodes[0].error or "").lower()

    # 3) Explicit scan errors
    monkeypatch.setattr(
        "krusch_fs.client.stream_remote_node_entries",
        lambda **kw: RemoteScanResult([], complete=False, truncated=False, errors=["ssh read timeout"]),
    )
    rep_err = client.sync_fleet(nodes=["remote-inc"])
    assert rep_err.nodes[0].status == "error"
    assert "ssh read timeout" in (rep_err.nodes[0].error or "")


def test_r04_confirmed_live_hardlink_adopts_inode_without_transfer(fs_client):
    client, _, _ = fs_client
    text_a = "# Shared\nHardlink source content.\n"
    text_b = "# Dest\nExisting destination content.\n"

    client.index_remote_entry(
        "remote-hl-r04",
        {
            "file_path": "/srv/hl/a.md",
            "device_id": "7",
            "inode": 500,
            "size_bytes": len(text_a),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "hl_hA",
            "unchanged": False,
            "text_content": text_a,
        },
    )
    client.index_remote_entry(
        "remote-hl-r04",
        {
            "file_path": "/srv/hl/b.md",
            "device_id": "7",
            "inode": 501,
            "size_bytes": len(text_b),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "hl_hB",
            "unchanged": False,
            "text_content": text_b,
        },
    )

    # Complete scan confirms /srv/hl/a.md is still live, and /srv/hl/b.md now shares inode 500
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        client.index_remote_entry(
            "remote-hl-r04",
            {
                "file_path": "/srv/hl/b.md",
                "device_id": "7",
                "inode": 500,
                "size_bytes": len(text_b),
                "mtime": 1700000010.0,
                "atime": 1700000010.0,
                "privacy_level": "standard",
                "file_hash": "hl_hB",
                "unchanged": False,
                "text_content": None,
            },
            seen_remote_paths={"/srv/hl/a.md", "/srv/hl/b.md"},
            scanned_roots=["/srv/hl"],
        )
        mock_parse.assert_not_called()

    db = client.SessionLocal()
    try:
        row_a = db.query(FSFile).filter(FSFile.host_node == "remote-hl-r04", FSFile.file_path == "/srv/hl/a.md").first()
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-hl-r04", FSFile.file_path == "/srv/hl/b.md").first()
        assert row_a is not None and not row_a.is_deleted
        assert decode_inode_from_db(row_a.inode) == 500
        assert row_b is not None and not row_b.is_deleted
        assert decode_inode_from_db(row_b.inode) == 500
        page_b = db.query(FSPage).filter(FSPage.file_id == row_b.id).first()
        assert "Existing destination content." in page_b.page_text
    finally:
        db.close()

    # Also verify with fresh text_content on confirmed live hardlink
    text_b2 = "# Dest\nUpdated hardlink destination content.\n"
    client.index_remote_entry(
        "remote-hl-r04",
        {
            "file_path": "/srv/hl/b.md",
            "device_id": "8",
            "inode": 500,
            "size_bytes": len(text_b2),
            "mtime": 1700000020.0,
            "atime": 1700000020.0,
            "privacy_level": "standard",
            "file_hash": "hl_hB2",
            "unchanged": False,
            "text_content": text_b2,
        },
        seen_remote_paths={"/srv/hl/a.md", "/srv/hl/b.md"},
        scanned_roots=["/srv/hl"],
    )
    db = client.SessionLocal()
    try:
        row_a = db.query(FSFile).filter(FSFile.host_node == "remote-hl-r04", FSFile.file_path == "/srv/hl/a.md").first()
        row_b = db.query(FSFile).filter(FSFile.host_node == "remote-hl-r04", FSFile.file_path == "/srv/hl/b.md").first()
        assert row_a is not None and not row_a.is_deleted
        assert row_b is not None and not row_b.is_deleted
        assert row_b.device_id == "8"
        assert decode_inode_from_db(row_b.inode) == 500
        assert row_b.file_hash == "hl_hB2"
    finally:
        db.close()


def test_r04_metadata_only_move_preserves_pages_and_handles_reconciliation(fs_client):
    from krusch_fs.models import SyncReport

    client, _, _ = fs_client
    doc_text = "# Policy\nKey rotation interval is 30 days.\n"

    # 1) Active move with changed handoff_repo AND text_content=None preserves pages/chunks/memories
    client.index_remote_entry(
        "remote-mv-r04",
        {
            "file_path": "/srv/mv/policy.md",
            "device_id": "1",
            "inode": 1001,
            "size_bytes": len(doc_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_pol_1",
            "unchanged": False,
            "handoff_repo": "repo-a",
            "text_content": doc_text,
        },
        workspace="user_docs",
    )
    mem_pol = client.remember_on_page(
        "/srv/mv/policy.md",
        page_number=1,
        memory_content="Rotate every 30 days",
        quoted_sentence="Key rotation interval is 30 days.",
        host_node="remote-mv-r04",
    )

    rep1 = SyncReport(host_node="remote-mv-r04", scanned_paths=["/srv/mv"])
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        moved = client.index_remote_entry(
            "remote-mv-r04",
            {
                "file_path": "/srv/mv/policy-repo-b.md",
                "device_id": "1",
                "inode": 1001,
                "size_bytes": len(doc_text),
                "mtime": 1700000010.0,
                "atime": 1700000010.0,
                "privacy_level": "standard",
                "file_hash": "h_pol_1",
                "unchanged": True,
                "handoff_repo": "repo-b",
                "text_content": None,
            },
            workspace="system_config",
            seen_remote_paths={"/srv/mv/policy-repo-b.md"},
            scanned_roots=["/srv/mv"],
            _report=rep1,
        )
        mock_parse.assert_not_called()

    assert rep1.files_moved_in_place == 1
    assert moved.handoff_repo == "repo-b"
    assert moved.workspace == WorkspaceZone.REPO_BOUNDARIES.value
    db = client.SessionLocal()
    try:
        p = db.query(FSPage).filter(FSPage.file_id == moved.id).first()
        assert "Key rotation interval is 30 days." in p.page_text
        assert "[STANDARD]" not in p.page_text
        assert db.query(FSChunk).filter(FSChunk.file_id == moved.id).count() >= 1
        m = db.query(PageMemory).filter(PageMemory.id == mem_pol.id).first()
        assert m.workspace == WorkspaceZone.REPO_BOUNDARIES.value
        assert m.citation.startswith("policy-repo-b.md")
    finally:
        db.close()

    # 2) Active move with force=True AND text_content=None still preserves pages
    rep2 = SyncReport(host_node="remote-mv-r04", scanned_paths=["/srv/mv"])
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        moved2 = client.index_remote_entry(
            "remote-mv-r04",
            {
                "file_path": "/srv/mv/policy-final.md",
                "device_id": "1",
                "inode": 1001,
                "size_bytes": len(doc_text),
                "mtime": 1700000020.0,
                "atime": 1700000020.0,
                "privacy_level": "standard",
                "file_hash": "h_pol_1",
                "unchanged": True,
                "handoff_repo": "repo-b",
                "text_content": None,
            },
            workspace="system_config",
            seen_remote_paths={"/srv/mv/policy-final.md"},
            scanned_roots=["/srv/mv"],
            force=True,
            _report=rep2,
        )
        mock_parse.assert_not_called()

    assert rep2.files_moved_in_place == 1
    assert moved2.file_path == "/srv/mv/policy-final.md"
    db = client.SessionLocal()
    try:
        p = db.query(FSPage).filter(FSPage.file_id == moved2.id).first()
        assert "Key rotation interval is 30 days." in p.page_text
        assert "[STANDARD]" not in p.page_text
    finally:
        db.close()

    # 3a) Active deferred overwrite collision: active source (mismatched hash) confirmed gone,
    #     colliding with active destination already holding incoming file_hash
    src_text = "# Src\nShared fact retained after move.\nOld sentence removed at dest.\n"
    dst_text = "# Dst\nShared fact retained after move.\nDestination specific details.\n"
    src_file = client.index_remote_entry(
        "remote-rc-r04",
        {
            "file_path": "/srv/rc/src.md",
            "device_id": "3",
            "inode": 2001,
            "size_bytes": len(src_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_rc_src",
            "unchanged": False,
            "text_content": src_text,
        },
        workspace="user_docs",
    )
    dst_file = client.index_remote_entry(
        "remote-rc-r04",
        {
            "file_path": "/srv/rc/dst.md",
            "device_id": "3",
            "inode": 2002,
            "size_bytes": len(dst_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_rc_dst",
            "unchanged": False,
            "text_content": dst_text,
        },
        workspace="user_docs",
    )
    # Matching quote memory, absent quote memory, and duplicate memory already on destination
    m_match = client.remember_on_page(
        "/srv/rc/src.md",
        page_number=1,
        memory_content="Shared fact memo",
        quoted_sentence="Shared fact retained after move.",
        host_node="remote-rc-r04",
    )
    m_absent = client.remember_on_page(
        "/srv/rc/src.md",
        page_number=1,
        memory_content="Old fact memo",
        quoted_sentence="Old sentence removed at dest.",
        host_node="remote-rc-r04",
    )
    m_dup_src = client.remember_on_page(
        "/srv/rc/src.md",
        page_number=1,
        memory_content="Dup memo",
        quoted_sentence="Shared fact retained after move.",
        host_node="remote-rc-r04",
    )
    client.remember_on_page(
        "/srv/rc/dst.md",
        page_number=1,
        memory_content="Dup memo",
        quoted_sentence="Shared fact retained after move.",
        host_node="remote-rc-r04",
    )

    rep3 = SyncReport(host_node="remote-rc-r04", scanned_paths=["/srv/rc"])
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        reconciled = client.index_remote_entry(
            "remote-rc-r04",
            {
                "file_path": "/srv/rc/dst.md",
                "device_id": "3",
                "inode": 2001,
                "size_bytes": len(dst_text),
                "mtime": 1700000050.0,
                "atime": 1700000050.0,
                "privacy_level": "standard",
                "file_hash": "h_rc_dst",
                "unchanged": True,
                "handoff_repo": "repo-rc",
                "text_content": None,
            },
            workspace="system_config",
            seen_remote_paths={"/srv/rc/dst.md"},
            scanned_roots=["/srv/rc"],
            _report=rep3,
        )
        mock_parse.assert_not_called()

    assert rep3.files_moved_in_place == 1
    assert reconciled.id == dst_file.id
    assert decode_inode_from_db(reconciled.inode) == 2001
    assert reconciled.workspace == WorkspaceZone.REPO_BOUNDARIES.value
    assert reconciled.handoff_repo == "repo-rc"

    db = client.SessionLocal()
    try:
        src_after = db.query(FSFile).filter(FSFile.id == src_file.id).first()
        assert src_after.is_deleted is True
        assert "#replaced:" in src_after.file_path

        mm = db.query(PageMemory).filter(PageMemory.id == m_match.id).first()
        assert mm.file_id == dst_file.id
        assert mm.is_drifted is False
        assert mm.workspace == WorkspaceZone.REPO_BOUNDARIES.value
        assert mm.char_start is not None and mm.char_end is not None

        ma = db.query(PageMemory).filter(PageMemory.id == m_absent.id).first()
        assert ma.file_id == dst_file.id
        assert ma.page_number == 1
        assert ma.is_drifted is True
        assert ma.bbox is None and ma.char_start is None and ma.char_end is None
        assert ma.workspace == WorkspaceZone.REPO_BOUNDARIES.value

        # Duplicate pinned memory was skipped (not duplicated onto dst_file)
        md_on_dst = (
            db.query(PageMemory)
            .filter(
                PageMemory.file_id == dst_file.id,
                PageMemory.memory_content == "Dup memo",
            )
            .all()
        )
        assert len(md_on_dst) == 1
        md_src = db.query(PageMemory).filter(PageMemory.id == m_dup_src.id).first()
        assert md_src.file_id == src_file.id
    finally:
        db.close()

    # 3b) Already-deleted source with matching file_hash colliding with active destination
    del_text = "# Same\nTransferred from soft-deleted source.\n"
    del_src = client.index_remote_entry(
        "remote-rc-del",
        {
            "file_path": "/srv/del/src.md",
            "device_id": "4",
            "inode": 3001,
            "size_bytes": len(del_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_del_same",
            "unchanged": False,
            "text_content": del_text,
        },
        workspace="user_docs",
    )
    del_dst = client.index_remote_entry(
        "remote-rc-del",
        {
            "file_path": "/srv/del/dst.md",
            "device_id": "4",
            "inode": 3002,
            "size_bytes": len(del_text),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_del_same",
            "unchanged": False,
            "text_content": del_text,
        },
        workspace="user_docs",
    )
    m_del = client.remember_on_page(
        "/srv/del/src.md",
        page_number=1,
        memory_content="Deleted source memo",
        quoted_sentence="Transferred from soft-deleted source.",
        host_node="remote-rc-del",
    )
    db = client.SessionLocal()
    try:
        d_row = db.query(FSFile).filter(FSFile.id == del_src.id).first()
        client._soft_delete_file_row(db, d_row)
        db.commit()
    finally:
        db.close()

    rep3b = SyncReport(host_node="remote-rc-del", scanned_paths=["/srv/del"])
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        res_del = client.index_remote_entry(
            "remote-rc-del",
            {
                "file_path": "/srv/del/dst.md",
                "device_id": "4",
                "inode": 3001,
                "size_bytes": len(del_text),
                "mtime": 1700000060.0,
                "atime": 1700000060.0,
                "privacy_level": "standard",
                "file_hash": "h_del_same",
                "unchanged": True,
                "text_content": None,
            },
            workspace="system_config",
            seen_remote_paths={"/srv/del/dst.md"},
            scanned_roots=["/srv/del"],
            _report=rep3b,
        )
        mock_parse.assert_not_called()

    assert rep3b.files_moved_in_place == 1
    assert res_del.id == del_dst.id
    assert decode_inode_from_db(res_del.inode) == 3001
    db = client.SessionLocal()
    try:
        src_del_after = db.query(FSFile).filter(FSFile.id == del_src.id).first()
        assert src_del_after.is_deleted is True and "#replaced:" in src_del_after.file_path
        m_del_after = db.query(PageMemory).filter(PageMemory.id == m_del.id).first()
        assert m_del_after.file_id == del_dst.id
        assert m_del_after.is_drifted is False
        assert m_del_after.workspace == "system_config"
    finally:
        db.close()

    # 4) unchanged=True carrying mismatched file_hash and text_content=None never writes placeholder
    with patch("krusch_fs.client.parse_remote_text_with_nexus") as mock_parse:
        kept = client.index_remote_entry(
            "remote-rc-r04",
            {
                "file_path": "/srv/rc/dst.md",
                "device_id": "3",
                "inode": 2001,
                "size_bytes": len(dst_text),
                "mtime": 1700000090.0,
                "atime": 1700000090.0,
                "privacy_level": "standard",
                "file_hash": "h_rc_mismatched",
                "unchanged": True,
                "text_content": None,
            },
            workspace="system_config",
        )
        mock_parse.assert_not_called()
    assert kept.file_hash == "h_rc_dst"
    db = client.SessionLocal()
    try:
        p = db.query(FSPage).filter(FSPage.file_id == dst_file.id).first()
        assert "Destination specific details." in p.page_text
        assert "[STANDARD]" not in p.page_text
    finally:
        db.close()


def test_r04_same_page_hash_multiblock_chunk_bbox_union_parity(fs_client):
    client, _, _ = fs_client
    line1 = "First budget line item approved."
    line2 = "Second budget line item deferred."
    page_text = f"{line1}\n{line2}"
    blocks_v1 = [
        ContentBlock(text=line1, bbox=[10, 20, 100, 40]),
        ContentBlock(text=line2, bbox=[12, 50, 180, 75]),
    ]
    blocks_v2 = [
        ContentBlock(text=line1, bbox=[20, 30, 120, 50]),
        ContentBlock(text=line2, bbox=[15, 60, 240, 90]),
    ]

    db = client.SessionLocal()
    try:
        pr1 = ParserResult(
            filename="multiblock.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_mb_1",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v1, char_count=len(page_text))],
        )
        f1 = client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/multiblock.pdf",
            device_id="1",
            inode=888,
            size_bytes=len(page_text),
            mtime=1700000000.0,
            atime=1700000000.0,
            file_hash="h_mb_1",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr1,
            auto_slots=[],
            existing_by_path=None,
        )
        c1 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert json.loads(c1.bbox) == [10.0, 20.0, 182.0, 105.0]

        # Same page_hash, shifted multi-block coordinates -> matches unioned bbox [15.0, 30.0, 240.0, 120.0]
        pr2 = ParserResult(
            filename="multiblock.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_mb_2",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v2, char_count=len(page_text))],
        )
        client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/multiblock.pdf",
            device_id="1",
            inode=888,
            size_bytes=len(page_text),
            mtime=1700000001.0,
            atime=1700000001.0,
            file_hash="h_mb_2",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr2,
            auto_slots=[],
            existing_by_path=f1,
        )
        c2 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        refreshed_bbox = json.loads(c2.bbox)
        assert refreshed_bbox == [15.0, 30.0, 240.0, 120.0]

        # Compare parity against force=True rebuild
        client._upsert_parsed_file_pages(
            db=db,
            node_name=client.config.host_node,
            abs_path="/srv/docs/multiblock.pdf",
            device_id="1",
            inode=888,
            size_bytes=len(page_text),
            mtime=1700000002.0,
            atime=1700000002.0,
            file_hash="h_mb_2",
            privacy=PrivacyLevel.STANDARD,
            target_ws="user_docs",
            handoff_repo=None,
            parsed_res=pr2,
            auto_slots=[],
            existing_by_path=f1,
            force=True,
        )
        c_forced = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert json.loads(c_forced.bbox) == refreshed_bbox

        # Also verify union fallback when rebuilt chunk count differs from stored chunks
        blocks_v3 = [
            ContentBlock(text=line1, bbox=[1, 2, 50, 10]),
            ContentBlock(text=line2, bbox=[5, 12, 99, 30]),
        ]
        pr3 = ParserResult(
            filename="multiblock.pdf",
            mime="application/pdf",
            detected_mime="application/pdf",
            file_hash="h_mb_3",
            parser_name="test",
            parser_version="1.0",
            pages=[PageData(index=1, text=page_text, locator="P1", blocks=blocks_v3, char_count=len(page_text))],
        )
        with patch("krusch_fs.client.chunk_document_pages", return_value=[]):
            client._upsert_parsed_file_pages(
                db=db,
                node_name=client.config.host_node,
                abs_path="/srv/docs/multiblock.pdf",
                device_id="1",
                inode=888,
                size_bytes=len(page_text),
                mtime=1700000003.0,
                atime=1700000003.0,
                file_hash="h_mb_3",
                privacy=PrivacyLevel.STANDARD,
                target_ws="user_docs",
                handoff_repo=None,
                parsed_res=pr3,
                auto_slots=[],
                existing_by_path=f1,
            )
        c3 = db.query(FSChunk).filter(FSChunk.file_id == f1.id).first()
        assert json.loads(c3.bbox) == [1.0, 2.0, 103.0, 40.0]
    finally:
        db.close()


def test_r04_silent_e_stemming_word_boundary_and_stem_priority(fs_client, monkeypatch):
    from krusch_fs.client import _simple_stem_token

    assert _simple_stem_token("updating") == "updat"
    assert _simple_stem_token("updated") == "updat"
    assert _simple_stem_token("updates") == "updat"
    assert _simple_stem_token("managing") == "manag"
    assert _simple_stem_token("managed") == "manag"
    assert _simple_stem_token("manages") == "manag"
    assert _simple_stem_token("auditing") == "audit"
    assert _simple_stem_token("audits") == "audit"
    assert _simple_stem_token("running") == "run"
    assert _simple_stem_token("runs") == "run"
    assert _simple_stem_token("auditorium") == "auditorium"

    client, root, _ = fs_client
    doc = root / "venue_and_sec.md"
    doc.write_text(
        "# Facilities\nThe main auditorium holds two hundred guests.\n\n"
        + " ".join(["spacer"] * 260)
        + "\n\nQuarterly security audits verify access policies.\n",
        encoding="utf-8",
    )
    client.scan_path(str(doc))
    monkeypatch.setattr(client, "_embed", lambda *a, **kw: None)

    hits = client.search("audit", limit=3)
    assert hits
    assert "audits" in hits[0].snippet.lower()
    assert "auditorium" not in hits[0].snippet.lower()


def test_r04_negated_glob_class_leading_hyphen(fs_client):
    from krusch_fs.client import _glob_to_regex

    pat = _glob_to_regex("file[!-a].cfg")
    assert pat.match("fileb.cfg")
    assert pat.match("fileB.cfg")
    assert pat.match("file5.cfg")
    assert pat.match("fileZ.cfg")
    assert not pat.match("file-.cfg")
    assert not pat.match("filea.cfg")
    assert not pat.match("fileA.cfg")
    assert not pat.match("file/.cfg")

    client, _, _ = fs_client
    for fp in (
        "/etc/file-.cfg",
        "/etc/filea.cfg",
        "/etc/fileb.cfg",
        "/etc/file5.cfg",
        "/etc/fileZ.cfg",
    ):
        client.index_remote_entry(
            "remote-hyp",
            {
                "file_path": fp,
                "device_id": "1",
                "inode": abs(hash(fp)) % 100000 + 1,
                "size_bytes": 10,
                "mtime": 1700000000.0,
                "atime": 1700000000.0,
                "privacy_level": "standard",
                "file_hash": f"h_{fp}",
                "unchanged": False,
                "text_content": "# cfg\n",
            },
        )
    matched = {h.file_path for h in client.locate(pattern="/etc/file[!-a].cfg", host_node="remote-hyp")}
    assert matched == {"/etc/fileb.cfg", "/etc/file5.cfg", "/etc/fileZ.cfg"}


def test_r05_resurrected_hardlink_scan_order_independence(fs_client):
    from krusch_fs.store import FSFile, PageMemory

    client, _, _ = fs_client
    text = "# Shared\nShared hardlink body.\n"
    a_entry = {
        "file_path": "/srv/hl/a.md",
        "device_id": "10",
        "inode": 11,
        "size_bytes": len(text),
        "mtime": 1700000001.0,
        "atime": 1700000001.0,
        "privacy_level": "standard",
        "file_hash": "h_shared_hl",
        "unchanged": False,
        "text_content": text,
    }
    b_entry = {
        "file_path": "/srv/hl/b.md",
        "device_id": "10",
        "inode": 22,
        "size_bytes": len(text),
        "mtime": 1700000002.0,
        "atime": 1700000002.0,
        "privacy_level": "standard",
        "file_hash": "h_shared_hl",
        "unchanged": False,
        "text_content": text,
    }
    client.index_remote_entry("remote-r05-hl", a_entry)
    client.index_remote_entry("remote-r05-hl", b_entry)
    client.remember_on_page("/srv/hl/a.md", 1, "Pin on A", "Shared hardlink body.", host_node="remote-r05-hl")
    client.remember_on_page("/srv/hl/b.md", 1, "Pin on B", "Shared hardlink body.", host_node="remote-r05-hl")

    # Soft-delete A and commit so resurrection path is actually exercised
    db = client.SessionLocal()
    try:
        row_a = db.query(FSFile).filter(FSFile.host_node == "remote-r05-hl", FSFile.file_path == "/srv/hl/a.md").one()
        client._soft_delete_file_row(db, row_a)
        db.commit()
    finally:
        db.close()

    # Verify soft-deletion persisted before running incomplete-scan hardlink check
    db = client.SessionLocal()
    try:
        assert db.query(FSFile).filter(FSFile.host_node == "remote-r05-hl", FSFile.file_path == "/srv/hl/a.md").one().is_deleted is True
    finally:
        db.close()

    # Incomplete scan (seen_remote_paths=None) with observed_remote_paths containing BOTH A and B
    observed = {"/srv/hl/a.md", "/srv/hl/b.md"}
    client.index_remote_entry(
        "remote-r05-hl",
        {
            "file_path": "/srv/hl/b.md",
            "device_id": "10",
            "inode": 11,
            "size_bytes": len(text),
            "mtime": 1700000010.0,
            "atime": 1700000010.0,
            "privacy_level": "standard",
            "file_hash": "h_shared_hl",
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths=None,
        observed_remote_paths=observed,
        scanned_roots=["/srv/hl"],
        resolved_roots={"/srv/hl": "/srv/hl"},
    )
    client.index_remote_entry(
        "remote-r05-hl",
        {
            "file_path": "/srv/hl/a.md",
            "device_id": "10",
            "inode": 11,
            "size_bytes": len(text),
            "mtime": 1700000010.0,
            "atime": 1700000010.0,
            "privacy_level": "standard",
            "file_hash": "h_shared_hl",
            "unchanged": False,
            "text_content": text,
        },
        seen_remote_paths=None,
        observed_remote_paths=observed,
        scanned_roots=["/srv/hl"],
        resolved_roots={"/srv/hl": "/srv/hl"},
    )

    db = client.SessionLocal()
    try:
        rows = (
            db.query(FSFile)
            .filter(FSFile.host_node == "remote-r05-hl", FSFile.is_deleted == False)  # noqa: E712
            .order_by(FSFile.file_path.asc())
            .all()
        )
        assert [(r.file_path, r.inode) for r in rows] == [("/srv/hl/a.md", 11), ("/srv/hl/b.md", 11)]
        mems_by_path = {
            r.file_path: [
                m.memory_content
                for m in db.query(PageMemory).filter(PageMemory.file_id == r.id, PageMemory.auto_extracted == False).all()  # noqa: E712
            ]
            for r in rows
        }
        assert mems_by_path["/srv/hl/a.md"] == ["Pin on A"]
        assert mems_by_path["/srv/hl/b.md"] == ["Pin on B"]
    finally:
        db.close()


def test_r05_collision_reconciliation_page_anchors_autodedup_and_drift_counter(fs_client):
    from krusch_fs.models import SyncReport
    from krusch_fs.store import FSFile, PageMemory

    client, _, _ = fs_client
    src_text = (
        "# One\nRepeated quote.\n\n"
        "# Two\nRepeated quote.\n\n"
        "# Three\nMissing on destination.\n"
    )
    dst_text = (
        "# First\nRepeated quote.\n\n"
        "# Second\nRepeated quote.\n\n"
        "# Third\nDifferent body.\n"
    )
    client.index_remote_entry(
        "remote-r05-col",
        {
            "file_path": "/srv/col/src.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(src_text),
            "mtime": 10.0,
            "atime": 10.0,
            "privacy_level": "standard",
            "file_hash": "h_src",
            "unchanged": False,
            "text_content": src_text,
        },
    )
    client.index_remote_entry(
        "remote-r05-col",
        {
            "file_path": "/srv/col/dst.md",
            "device_id": "1",
            "inode": 200,
            "size_bytes": len(dst_text),
            "mtime": 10.0,
            "atime": 10.0,
            "privacy_level": "standard",
            "file_hash": "h_dst",
            "unchanged": False,
            "text_content": dst_text,
        },
    )
    client.remember_on_page("/srv/col/src.md", 1, "Repeated note", "Repeated quote.", host_node="remote-r05-col")
    client.remember_on_page("/srv/col/src.md", 2, "Repeated note", "Repeated quote.", host_node="remote-r05-col")
    client.remember_on_page("/srv/col/src.md", 3, "Missing note", "Missing on destination.", host_node="remote-r05-col")

    # Add matching auto_extracted slot on destination page 1 to verify pinned-over-automatic dedup
    db = client.SessionLocal()
    try:
        dst_row = db.query(FSFile).filter(FSFile.host_node == "remote-r05-col", FSFile.file_path == "/srv/col/dst.md").one()
        from krusch_fs.store import FSPage
        dst_p1 = db.query(FSPage).filter(FSPage.file_id == dst_row.id, FSPage.page_number == 1).one()
        db.add(
            PageMemory(
                file_id=dst_row.id,
                page_id=dst_p1.id,
                workspace="user_docs",
                page_number=1,
                category="fact",
                memory_key=None,
                memory_content="Repeated note",
                quoted_sentence="Repeated quote.",
                citation="dst.md p.1",
                anchor_page_hash="h_auto",
                is_drifted=False,
                auto_extracted=True,
            )
        )
        db.commit()
    finally:
        db.close()

    rep = SyncReport(host_node="remote-r05-col", scanned_paths=["/srv/col"])
    client.index_remote_entry(
        "remote-r05-col",
        {
            "file_path": "/srv/col/dst.md",
            "device_id": "1",
            "inode": 100,
            "size_bytes": len(dst_text),
            "mtime": 20.0,
            "atime": 20.0,
            "privacy_level": "standard",
            "file_hash": "h_dst",
            "unchanged": True,
            "text_content": None,
        },
        seen_remote_paths={"/srv/col/dst.md"},
        scanned_roots=["/srv/col"],
        resolved_roots={"/srv/col": "/srv/col"},
        _report=rep,
    )
    assert rep.memories_flagged_drifted == 1

    db = client.SessionLocal()
    try:
        dst_row = db.query(FSFile).filter(FSFile.host_node == "remote-r05-col", FSFile.file_path == "/srv/col/dst.md").one()
        dst_mems = db.query(PageMemory).filter(PageMemory.file_id == dst_row.id).order_by(PageMemory.page_number.asc()).all()
        assert [(m.page_number, m.memory_content, m.is_drifted, m.auto_extracted) for m in dst_mems] == [
            (1, "Repeated note", False, False),
            (2, "Repeated note", False, False),
            (3, "Missing note", True, False),
        ]
    finally:
        db.close()


def test_r05_placeholder_guard_refreshes_compatible_metadata_on_force(fs_client):
    from krusch_fs.store import FSPage

    client, _, _ = fs_client
    text = "# Service\nReal body content stays intact.\n"
    client.index_remote_entry(
        "remote-r05-meta",
        {
            "file_path": "/srv/meta/README.md",
            "device_id": "1",
            "inode": 300,
            "size_bytes": len(text),
            "mtime": 10.0,
            "atime": 10.0,
            "privacy_level": "standard",
            "file_hash": "h_meta_1",
            "handoff_repo": None,
            "unchanged": False,
            "text_content": text,
        },
    )
    updated = client.index_remote_entry(
        "remote-r05-meta",
        {
            "file_path": "/srv/meta/README.md",
            "device_id": "1",
            "inode": 300,
            "size_bytes": len(text),
            "mtime": 99.0,
            "atime": 99.0,
            "privacy_level": "standard",
            "file_hash": "h_meta_1",
            "handoff_repo": "repo-x",
            "unchanged": False,
            "text_content": None,
        },
        force=True,
    )
    assert updated.handoff_repo == "repo-x"
    assert updated.mtime == 99.0
    db = client.SessionLocal()
    try:
        pg = db.query(FSPage).filter(FSPage.file_id == updated.id, FSPage.page_number == 1).one()
        assert "Real body content stays intact." in (pg.page_text or "")
        assert not (pg.page_text or "").startswith("[STANDARD]")
    finally:
        db.close()


def test_r05_union_overlapping_blocks_bbox_xywh_and_char_intervals():
    import json
    from krusch_fs.client import _union_overlapping_blocks_bbox

    # Disjoint [left, top, width, height] boxes where left + width > max(width)
    blocks_disjoint = json.dumps([
        {"text": "Alpha block", "bbox": [10, 20, 50, 15]},
        {"text": "Beta block", "bbox": [120, 200, 30, 15]},
    ])
    res_disjoint = json.loads(_union_overlapping_blocks_bbox(blocks_disjoint, "Alpha block Beta block"))
    assert res_disjoint == [10.0, 20.0, 140.0, 195.0]

    # Partial overlap via character intervals
    page_text = "First part ends\nsecond part begins\nRepeated line\nRepeated line"
    blocks_partial = json.dumps([
        {"text": "First part ends", "bbox": [10, 10, 40, 10]},
        {"text": "second part begins", "bbox": [10, 25, 60, 10]},
        {"text": "Repeated line", "bbox": [10, 40, 50, 10]},
        {"text": "Repeated line", "bbox": [10, 80, 50, 10]},
    ])
    c_start = page_text.index("part ends")
    c_end = page_text.index(" begins")
    res_partial = json.loads(
        _union_overlapping_blocks_bbox(
            blocks_partial,
            page_text[c_start:c_end],
            page_text=page_text,
            char_start=c_start,
            char_end=c_end,
        )
    )
    assert res_partial == [10.0, 10.0, 60.0, 25.0]

    # Repeated block text outside interval is excluded
    r_start = page_text.rindex("Repeated line")
    r_end = r_start + len("Repeated line")
    res_rep = json.loads(
        _union_overlapping_blocks_bbox(
            blocks_partial,
            page_text[r_start:r_end],
            page_text=page_text,
            char_start=r_start,
            char_end=r_end,
        )
    )
    assert res_rep == [10.0, 80.0, 50.0, 10.0]


def test_r05_primary_vs_soft_stem_and_sentence_final_punctuation(fs_client, monkeypatch):
    from krusch_fs.client import _primary_stem_token, _simple_stem_token

    assert _primary_stem_token("planning") == "plan"
    assert _primary_stem_token("plans") == "plan"
    assert _primary_stem_token("plane") == "plane"
    assert _simple_stem_token("updating") == "updat"
    assert _simple_stem_token("updates") == "updat"
    assert _simple_stem_token("updated") == "updat"

    client, _, _ = fs_client
    monkeypatch.setattr(client, "_embed", lambda *a, **kw: None)

    plane_doc = (
        "# Schedule\n"
        + ("Neutral filler words about logistics and routing. " * 42)
        + "\nThe plane arrives late.\n"
        + ("More neutral background prose about office operations. " * 42)
        + "\nThe team plans work.\n"
    )
    audit_doc = (
        "# Notes\n"
        + ("Auditorium seating chart details here. " * 45)
        + "\nQuarterly security audits.\n"
    )
    client.index_remote_entry(
        "remote-r05-stem",
        {
            "file_path": "/srv/stem/plane_vs_plans.md",
            "device_id": "1",
            "inode": 401,
            "size_bytes": len(plane_doc),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_plane_plans",
            "unchanged": False,
            "text_content": plane_doc,
        },
    )
    client.index_remote_entry(
        "remote-r05-stem",
        {
            "file_path": "/srv/stem/audit_punct.md",
            "device_id": "1",
            "inode": 402,
            "size_bytes": len(audit_doc),
            "mtime": 1700000000.0,
            "atime": 1700000000.0,
            "privacy_level": "standard",
            "file_hash": "h_audit_punct",
            "unchanged": False,
            "text_content": audit_doc,
        },
    )

    plan_hits = client.search("planning", host_node="remote-r05-stem", include_memories=False)
    assert plan_hits
    assert plan_hits[0].char_start is not None and plan_hits[0].char_start > 3000
    assert plan_hits[0].char_end is not None and plan_hits[0].char_end >= len(plane_doc) - 10
    p_view = client.read_page("/srv/stem/plane_vs_plans.md", 1, host_node="remote-r05-stem")
    assert "the team plans" in p_view.text[plan_hits[0].char_start : plan_hits[0].char_end].lower()

    audit_hits = client.search("audit", host_node="remote-r05-stem", include_memories=False)
    assert audit_hits
    assert audit_hits[0].char_start is not None
    a_view = client.read_page("/srv/stem/audit_punct.md", 1, host_node="remote-r05-stem")
    assert "security audits" in a_view.text[audit_hits[0].char_start : audit_hits[0].char_end].lower()


def test_r06_anchor_preservation_dup_auto_cleanup_handoff_clear_and_bbox_spans(fs_client):
    import json
    from krusch_fs.client import _union_overlapping_blocks_bbox
    from krusch_fs.store import FSFile, FSPage, PageMemory

    client, _, _ = fs_client

    # 1. Mixed-whitespace, short-token, and out-of-order block alignment
    ws_text = "a  b\na b"
    ws_blocks = json.dumps([
        {"text": "a b", "bbox": [1, 2, 10, 5]},
        {"text": "a b", "bbox": [1, 20, 10, 5]},
    ])
    assert json.loads(_union_overlapping_blocks_bbox(ws_blocks, "a  b", page_text=ws_text, char_start=0, char_end=4)) == [1.0, 2.0, 10.0, 5.0]
    assert json.loads(_union_overlapping_blocks_bbox(ws_blocks, "a b", page_text=ws_text, char_start=5, char_end=8)) == [1.0, 20.0, 10.0, 5.0]

    short_blocks = json.dumps([{"text": "no", "bbox": [10, 80, 20, 10]}])
    assert _union_overlapping_blocks_bbox(short_blocks, "Annotation", page_text="Annotation line\nno", char_start=0, char_end=10) is None

    ooo_blocks = json.dumps([
        {"text": "Second line", "bbox": [10, 40, 50, 10]},
        {"text": "First line", "bbox": [10, 10, 50, 10]},
    ])
    assert json.loads(_union_overlapping_blocks_bbox(ooo_blocks, "First line\nSecond line", page_text="First line\nSecond line", char_start=0, char_end=22)) == [10.0, 10.0, 50.0, 40.0]

    # 2. Collision reconciliation preserves anchor_page_hash on drift, cleans auto slot even on dup pin, clamps sparse pages
    src_t = "# S1\nExecStart=/usr/bin/service\n\n# S2\nMissing quote on page two.\n"
    dst_t = "# D1\nExecStart=/usr/bin/service\n\n# D3\nDifferent page three.\n"
    client.index_remote_entry("r06-col", {"file_path": "/r06/src.md", "device_id": "1", "inode": 10, "size_bytes": len(src_t), "mtime": 1.0, "atime": 1.0, "privacy_level": "standard", "file_hash": "hs", "unchanged": False, "text_content": src_t})
    client.index_remote_entry("r06-col", {"file_path": "/r06/dst.md", "device_id": "1", "inode": 20, "size_bytes": len(dst_t), "mtime": 1.0, "atime": 1.0, "privacy_level": "standard", "file_hash": "hd", "unchanged": False, "text_content": dst_t})
    client.remember_on_page("/r06/src.md", 1, "Same pin", "ExecStart=/usr/bin/service", category="config_rule", memory_key="ExecStart", host_node="r06-col")
    client.remember_on_page("/r06/dst.md", 1, "Same pin", "ExecStart=/usr/bin/service", category="config_rule", memory_key="ExecStart", host_node="r06-col")
    client.remember_on_page("/r06/src.md", 2, "Only on src", "Missing quote on page two.", host_node="r06-col")

    db = client.SessionLocal()
    try:
        src_f = db.query(FSFile).filter(FSFile.host_node == "r06-col", FSFile.file_path == "/r06/src.md").one()
        dst_f = db.query(FSFile).filter(FSFile.host_node == "r06-col", FSFile.file_path == "/r06/dst.md").one()
        orig_src_p2_hash = db.query(PageMemory).filter(PageMemory.file_id == src_f.id, PageMemory.page_number == 2).one().anchor_page_hash
        dst_p1 = db.query(FSPage).filter(FSPage.file_id == dst_f.id, FSPage.page_number == 1).one()
        dst_p2 = db.query(FSPage).filter(FSPage.file_id == dst_f.id, FSPage.page_number == 2).one()
        # Make destination pages sparse: [1, 3]
        dst_p2.page_number = 3
        db.add(PageMemory(
            file_id=dst_f.id, page_id=dst_p1.id, workspace="user_docs", page_number=1,
            category="config_rule", memory_key="ExecStart", memory_content="Auto extracted content",
            quoted_sentence="ExecStart=/usr/bin/service", citation="dst.md p.1", anchor_page_hash="ha",
            is_drifted=False, auto_extracted=True,
        ))
        db.commit()
    finally:
        db.close()

    client.index_remote_entry(
        "r06-col",
        {"file_path": "/r06/dst.md", "device_id": "1", "inode": 10, "size_bytes": len(dst_t), "mtime": 5.0, "atime": 5.0, "privacy_level": "standard", "file_hash": "hd", "unchanged": True, "text_content": None},
        seen_remote_paths={"/r06/dst.md"},
        observed_remote_paths={"/r06/dst.md"},
        scanned_roots=["/r06"],
        resolved_roots={"/r06": "/r06"},
    )
    db = client.SessionLocal()
    try:
        dst_f = db.query(FSFile).filter(FSFile.host_node == "r06-col", FSFile.file_path == "/r06/dst.md").one()
        mems = db.query(PageMemory).filter(PageMemory.file_id == dst_f.id).order_by(PageMemory.page_number.asc()).all()
        assert not any(m.auto_extracted for m in mems)
        drifted_mem = next(m for m in mems if m.memory_content == "Only on src")
        assert drifted_mem.is_drifted is True
        assert drifted_mem.anchor_page_hash == orig_src_p2_hash
        # Sparse pages [1, 3] with src page_number=2 -> nearest is 1 (tie broken by lower page_number)
        assert drifted_mem.page_number == 1
    finally:
        db.close()

    # 3. Explicit handoff_repo=None clears old handoff across compatible metadata paths
    client.index_remote_entry(
        "r06-hr",
        {"file_path": "/r06/README.md", "device_id": "1", "inode": 55, "size_bytes": 20, "mtime": 1.0, "atime": 1.0, "privacy_level": "standard", "file_hash": "hhr", "handoff_repo": "old-repo", "unchanged": False, "text_content": "# Repo\nBody.\n"},
    )
    cleared = client.index_remote_entry(
        "r06-hr",
        {"file_path": "/r06/README.md", "device_id": "1", "inode": 55, "size_bytes": 20, "mtime": 2.0, "atime": 2.0, "privacy_level": "standard", "file_hash": "hhr", "handoff_repo": None, "unchanged": True, "text_content": None},
    )
    assert cleared.handoff_repo is None
    assert cleared.workspace == "user_docs"


def test_r07_bbox_lookbehind_overlapping_uniqueness_and_sparse_nontie(fs_client):
    import json
    from krusch_fs.client import _union_overlapping_blocks_bbox
    from krusch_fs.store import FSFile, FSPage, PageMemory

    client, _, _ = fs_client

    # 1. Left word-boundary preservation after cursor advance (no string slicing)
    order_blocks = json.dumps([
        {"text": "Order", "bbox": [10, 10, 50, 10]},
        {"text": "ID", "bbox": [10, 40, 50, 10]},
    ])
    assert json.loads(
        _union_overlapping_blocks_bbox(order_blocks, "ID", page_text="OrderID\nID", char_start=8, char_end=10)
    ) == [10.0, 40.0, 50.0, 10.0]

    ms_text = "1000ms budget, cap 5 ms"
    ms_blocks = json.dumps([
        {"text": "1000", "bbox": [0, 0, 30, 10]},
        {"text": "ms", "bbox": [200, 10, 20, 10]},
    ])
    assert json.loads(
        _union_overlapping_blocks_bbox(ms_blocks, "5 ms", page_text=ms_text, char_start=19, char_end=23)
    ) == [200.0, 10.0, 20.0, 10.0]
    assert json.loads(
        _union_overlapping_blocks_bbox(ms_blocks, "1000ms", page_text=ms_text, char_start=0, char_end=6)
    ) == [0.0, 0.0, 30.0, 10.0]

    # 2. Overlapping out-of-order uniqueness rejection (search second occurrence from alt_pos + 1)
    zero_blocks = json.dumps([
        {"text": "Total", "bbox": [10, 10, 50, 10]},
        {"text": "0 0", "bbox": [10, 40, 50, 10]},
    ])
    assert _union_overlapping_blocks_bbox(zero_blocks, "0", page_text="0 0 0\nTotal", char_start=0, char_end=1) is None

    aaa_blocks = json.dumps([
        {"text": "a a a", "bbox": [0, 0, 50, 10]},
        {"text": "a a", "bbox": [10, 80, 20, 10]},
    ])
    assert json.loads(
        _union_overlapping_blocks_bbox(aaa_blocks, "a a a", page_text="a a a", char_start=0, char_end=5)
    ) == [0.0, 0.0, 50.0, 10.0]

    # 3. Sparse destination non-tie nearest-page drift clamping: [1, 4] with src page 3 -> 4 (not fallback 1)
    src_t = "# S1\nP1.\n\n# S2\nP2.\n\n# S3\nMissing quote on page three.\n"
    dst_t = "# D1\nDst one.\n\n# D4\nDst four.\n"
    client.index_remote_entry("r07-nt", {"file_path": "/r07/src.md", "device_id": "1", "inode": 30, "size_bytes": len(src_t), "mtime": 1.0, "atime": 1.0, "privacy_level": "standard", "file_hash": "h7s", "unchanged": False, "text_content": src_t})
    client.index_remote_entry("r07-nt", {"file_path": "/r07/dst.md", "device_id": "1", "inode": 40, "size_bytes": len(dst_t), "mtime": 1.0, "atime": 1.0, "privacy_level": "standard", "file_hash": "h7d", "unchanged": False, "text_content": dst_t})
    client.remember_on_page("/r07/src.md", 3, "Only on src p3", "Missing quote on page three.", host_node="r07-nt")

    db = client.SessionLocal()
    try:
        src_f = db.query(FSFile).filter(FSFile.host_node == "r07-nt", FSFile.file_path == "/r07/src.md").one()
        dst_f = db.query(FSFile).filter(FSFile.host_node == "r07-nt", FSFile.file_path == "/r07/dst.md").one()
        orig_src_p3_hash = db.query(PageMemory).filter(PageMemory.file_id == src_f.id, PageMemory.page_number == 3).one().anchor_page_hash
        dst_p2 = db.query(FSPage).filter(FSPage.file_id == dst_f.id, FSPage.page_number == 2).one()
        dst_p2.page_number = 4
        db.commit()
    finally:
        db.close()

    client.index_remote_entry(
        "r07-nt",
        {"file_path": "/r07/dst.md", "device_id": "1", "inode": 30, "size_bytes": len(dst_t), "mtime": 5.0, "atime": 5.0, "privacy_level": "standard", "file_hash": "h7d", "unchanged": True, "text_content": None},
        seen_remote_paths={"/r07/dst.md"},
        observed_remote_paths={"/r07/dst.md"},
        scanned_roots=["/r07"],
        resolved_roots={"/r07": "/r07"},
    )
    db = client.SessionLocal()
    try:
        dst_f = db.query(FSFile).filter(FSFile.host_node == "r07-nt", FSFile.file_path == "/r07/dst.md").one()
        drifted_mem = db.query(PageMemory).filter(PageMemory.file_id == dst_f.id, PageMemory.memory_content == "Only on src p3").one()
        assert drifted_mem.is_drifted is True
        assert drifted_mem.anchor_page_hash == orig_src_p3_hash
        assert drifted_mem.page_number == 4
    finally:
        db.close()
