# Roadmap

## v0.1.2 — prototype
- [x] Offline Cloudflare expression generation
- [x] Read-only WAF audit
- [x] Input validation
- [x] Unit tests written (execution pending Rust toolchain)
- [x] CI workflow defined (execution pending GitHub upload)
- [x] Documentation and upstream proposal

## v0.2 — correctness and safe planning
- [ ] Mocked HTTP integration tests covering status codes and missing rulesets
- [x] Zone name lookup and exact matching across enabled rules
- [ ] JSON schema and golden snapshots
- [ ] Structured plan diff and duplicate-rule detection
- [ ] Provider-specific permissions and plan limit checks

## v0.3 — opt-in changes
- [ ] Explicit user approval and immutable backups
- [ ] Idempotent API create/update with post-change verification
- [ ] Rollback on verified matching state (do not overwrite unrelated edits)
- [ ] Network range provenance and false-positive review
