## Summary
<!-- Concise description of what this PR changes and why -->

## Related Architecture / Phase
- Phase: <!-- e.g. Phase 2 (DNS Proxy) -->
- Docs updated (if contracts changed): [ ] Yes / [ ] N/A

## Verification Checklist
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo check --workspace --all-targets` passes
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes
- [ ] `cargo test --workspace` passes
- [ ] No `.unwrap()` / `.expect()` / `panic!()` added in runtime hot paths
- [ ] Privilege boundaries (`rustguard-ui` vs `rustguard-service`) preserved
