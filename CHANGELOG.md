# Changelog

All notable changes to `krusch-fs` (`krusch-fs-mcp`) are documented in this file.

## [0.3.1] - 2026-12-30

### Added
- **Pointer-Slice Chunk Deduplication (`INV-FS-9`)**: `FSChunk` stores `content=""` whenever `char_start..char_end` cleanly slices `FSPage.page_text`, reconstructing snippets on demand during `search()`.
- **Float32 Vector Packing & FTS5 Porter Stemming**: Compact float32 blob storage (`INV-FS-BLOB-02`), FTS5 Porter-stemmed lexical search (`INV-FS-FTS5-03`), and standalone fallback mode when `krusch_nexus` is not installed.
- **Expanded Verification Suite**: Automated test coverage expanded to `108` full `pytest` tests (`86` standalone tests without `krusch_nexus`), covering Lens 1 and Lens 2 dual-family audit regressions.

### Fixed
- **Hardened Remote SSH Fleet Scanning**: Added `RemoteScanResult` metadata sentinel gating, monotonic `probe_node_ssh` deadlines, symlink-alias root and repository deduplication, order-independent depth truncation, and stricter `.env`, systemd continuation/drop-in/single-quote, and inline-URL privacy masking.
- **Sync, Drift & Bbox Integrity**: Separated `observed_remote_paths` from `seen_remote_paths` so incomplete scans protect confirmed-live hardlinks without enabling absence-based deletions; preserved `anchor_page_hash` during collision drift clamping; clamped sparse destination pages to the nearest existing page (breaking ties toward lower `page_number`); ran `auto_extracted` duplicate cleanup before manual-pin skip; honored explicit `handoff_repo=None` clears across compatible metadata shortcuts; switched `_find_block_span` to `re.compile(norm_pat).search(page_text, start_at)` so short-token left word-boundary lookbehind inspects full page context; checked out-of-order uniqueness from `alt_pos + 1` to reject overlapping duplicates; and stored inodes in BigInt-safe text columns.

## [0.3.0-alpha] - 2026-10-17

### Added
- **Universal 1-Based `KruschNexus` Page Spine**: In-place OS pointer indexing (`FSFile`, `FSPage`, `FSChunk`) consuming `krusch_nexus` in Zero-Config Library Mode with per-page SHA-256 `page_hash` delta re-indexing.
- **Write-Through Agent Page Memory (`PageMemory`)**: `krusch_fs_remember_on_page` tool verifying verbatim `quoted_sentence` (`INV-12`) and flagging `is_drifted=True` only when the anchored page mutates.
- **3-Zone Workspace Isolation & Privacy Shield**: Automatic classification into `user_docs`, `system_config` (`.env` value redaction `KEY=[REDACTED]` in `KEYS_ONLY` mode and SSH/private key `VAULT_LOCKED` mode), and `repo_boundaries` (`.git` repository boundary handoff to `krusch-git`).
- **Multi-Node SSH Fleet Indexing**: Agentless stdlib SSH scanner (`stream_remote_node_entries`) configured via `~/.krusch-fs/fleet.json` (`KRUSCH_FS_FLEET_CONFIG`) with `<2s` offline node skip (`probe_node_ssh`).
- **6 Canonical MCP Tools**: `krusch_fs_search`, `krusch_fs_page_tree`, `krusch_fs_read_page`, `krusch_fs_remember_on_page`, `krusch_fs_locate`, and `krusch_fs_sync` with all 4 boolean MCP behavioral annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
