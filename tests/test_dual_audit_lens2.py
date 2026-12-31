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
