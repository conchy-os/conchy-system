# AGENTS.md — `conchy-system`

Guidance for AI coding agents and contributors working in `conchy-system`.

`conchy-system` applies declarative system state (`/usr/share/conchy/system/*.kdl` + `/etc/conchy/system.d/*.kdl`) and executes idempotent journaled system and user migrations on **Conchy OS**.

## Rules

- **Rolling release**: No semantic version numbers; date-based packaging only.
- **Target OS**: **Void Linux (`glibc` / `runit` / `xbps`) first**, **Arch Linux (`systemd`) second**. Keep init handling behind the `InitBackend` trait.
- **Idempotency**: Repeating `conchy-system apply` or `conchy-system migrate` without state changes must produce zero changes.
- **Safety**: Never mutate host `/` in tests — pass `--root <tempdir>`, `--system-dir`, `--override-dir`, and `--no-live-commands`.
- **Language**: English in code, comments, docstrings, and CLI text.
- **Verification**:
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
