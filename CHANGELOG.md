# Changelog

All notable changes to this project will be documented in this file. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.8.6] - 2026-12-04

### Fixed
- MCP `exec` returns when the command ends even if it left a background job
  holding stdout/stderr (for example `cd dir && job > log &`, where the `&`
  backgrounds the whole list). It used to wait until the timeout. The result
  says `background_still_running`; the job keeps running.
- `upload` creates missing remote parent directories instead of failing with a
  bare "file does not exist", and its errors name the remote path.
- `find_servers` no longer returns nothing when one query word matches no
  server: if no server matches every word, the best partial matches come back
  with `unmatched_terms` and `partial`.

### Changed
- MCP `exec` / `exec_multi` return at most 48 KiB per stream by default (head
  and tail kept, `truncated` set); `max_output_bytes` changes it, 0 returns all
  captured output. One chatty command no longer floods the caller's context.
- The `exec` description and skill explain that many MCP clients move calls
  running past ~120 s to the background: use `detach` plus short polls.

## [0.8.5] - 2026-11-27

### Added
- `sync` (including the home menu's Sync) now lists local servers the cloud
  does not have yet and lets you pick which to upload; all are selected by
  default. Unselected servers stay local and are not offered again. Without a
  terminal, sync prints a hint instead of prompting.
- The interactive `add` wizard asks, when logged in, whether to upload the new
  server to the cloud and sync it right away.
- `cloud import --only <alias>` (repeatable) imports just the named servers.

## [0.8.4] - 2026-11-24

### Fixed
- macOS `service install` over a running service no longer fails
  intermittently with "could not register local service startup": launchd
  finishes the bootout asynchronously, so the bootstrap is now retried for up
  to five seconds.

## [0.8.3] - 2026-11-24

### Added
- `cloud import --restore-deleted <alias>` (repeatable) re-adds a local
  connection whose cloud record was deleted earlier. Import still skips
  deleted records by default; the cleared deletion survives the next sync.

## [0.8.2] - 2026-11-10

### Fixed
- `service install` over a running service now restarts it on the new
  binary: macOS boots out the loaded launchd job before bootstrapping (it
  used to fail with "could not register local service startup"), and
  Linux restarts the unit instead of relying on `enable --now`.

## [0.8.1] - 2026-11-10

### Changed
- Terminal UI, update prompts, pairing output and error messages say
  hopkit instead of SSHM. Wire markers and Windows firewall rule names are
  unchanged.

## [0.8.0] - 2026-11-10

### Changed
- The project is renamed from sshm to **hopkit** to avoid confusion with an
  unrelated SSH manager of the same name. The binary, Go module path
  (`github.com/michael-ltm/hopkit`), Homebrew formula and Scoop manifest are
  now `hopkit`, and so are the MCP server (`hopkit`, tools appear as
  `mcp__hopkit__*`), the skill (`hopkit-server-ops`) and the plugin
  (`hopkit-skill@hopkit`). `integrations install --mcp` replaces an existing
  `sshm` MCP registration, and installing or refreshing the skill moves an
  unmodified `sshm-server-ops` skill aside. For compatibility the config
  directory (`~/.config/sshm`), `SSHM_*` environment variables, remote
  markers and the signed update feed are unchanged, and installed `sshm`
  binaries keep updating themselves.
- Relicensed from MIT to Apache-2.0.

### Fixed
- Skill reinstall backups are kept in `skill-backups/` next to the skills
  directory instead of inside it, where agents loaded them as duplicate
  skills.
- MCP `list_servers`, `find_servers` and `get_server` no longer present a
  recorded `last_status` as live: they expose `last_checked` and mark
  observations older than 15 minutes (or of unknown age) with
  `status_stale`, and the bundled skill requires a fresh `check_ssh` before
  calling such a host offline.

## [0.7.1] — 2026-09-10

### Fixed
- POSIX pairing accepts the case-insensitive keyword spelling emitted by
  OpenSSH 10.5 effective-configuration output, including `Port 22`.
- Pairing payloads use maximum gzip compression so Windows one-line commands
  remain below the traditional console command-length ceiling.
- Release tests now isolate the process-local SSH agent fallback from an
  installed `ssh-agent`, follow the current project-reference deletion
  behavior through MCP, and avoid proxy-dependent DNS fixtures.

## [0.8.0-cloud-preview.34] — 2026-09-09

### Added
- `sshm pair` now pairs public-IP servers without a target callback: when the
  controller cannot be reached back, it installs the embedded key and polls SSH
  instead of prompting for a callback address. The login user defaults to root
  (Administrator on Windows), and the wait follows `--timeout`.

### Changed
- The home menu compacts its header and groups entries (main / cloud / more);
  the update status only appears when a release is available. `sshm add`
  defaults to manual entry and labels the pairing option "any network".
- `sshm rm` and the interactive delete action can tombstone the cloud vault
  entry in the same step, and removal is no longer blocked by project-profile
  references, which are cleared on delete.

### Fixed

- Unlocking the cloud vault loads decryptable SSH identities into a session
  agent without rewriting private keys. `CloudEntry` no longer blocks local
  key or agent authentication; `auth=cloud` can use a local key or an exact
  agent match, including sibling `alias~xxxxxxxx` public keys.
- `copy-id` now reports success only after a real key-authenticated reconnect;
  when the key is installed but rejected by sshd, it returns an actionable error.
- `exec --ask-password` now securely prompts for password-auth aliases, matching
  the CLI guidance instead of rejecting a flag that did not exist.

### Added
- Plain `sshm pair` now opens a complete guided workflow for alias, address,
  port, Windows/Linux/macOS platform, description, tags, and group. `sshm add`
  first offers recommended automatic pairing or advanced manual entry, and the
  interactive inventory can pair or repair an existing server. Pairing an
  existing alias also prompts for platform, and VPN/TUN route failures stay in
  the wizard with a target-reachable callback-address prompt.
- `sshm pair <alias> [--host <host>]` creates a self-contained one-line setup
  command for Administrator PowerShell or a Linux/macOS shell. It can install
  and start OpenSSH, generate/install an encrypted ed25519 key, discover the
  target username, and persists the alias only after key-authenticated
  `whoami`/`hostname` verification.
- Windows OpenSSH setup first uses the Windows Capability and falls back to the
  pinned official Microsoft Win32-OpenSSH ZIP with multiple download methods,
  an offline `SSHM_OPENSSH_ZIP` option, whole-archive SHA-256 verification, and
  an Authenticode check. POSIX setup covers common package/service managers and
  macOS Remote Login.
- Version-5 server records distinguish creation, successful SSH use, last
  reachable time, and last checked time. Authenticated CLI/MCP operations update
  use history; TCP-only probes update check/seen state without pretending a
  login occurred.
- `sshm cleanup` provides an opt-in guided review of idle records. It excludes
  legacy records with unknown history by default, protects default/project/
  ProxyJump/manual references, requires explicit selection and confirmation,
  and creates a private config backup before atomic removal (`0600` on POSIX;
  current-user/LocalSystem ACL on Windows).

### Changed
- Config read-modify-write operations now share a per-config inter-process lock,
  preventing concurrent CLI and MCP processes from losing activity or metadata
  updates. Cleanup validates, snapshots, backs up, and removes records inside
  that same transaction.
- Version-4 `last_seen` values are carried forward as conservative usage
  evidence during the version-5 upgrade, while records with no evidence remain
  explicitly `history_unknown`.

### Fixed
- Pairing now proves the selected private key can sign through the active
  keychain/ssh-agent before printing any target-side command. Agent/keychain
  failures can no longer install an unusable public key and fail only after
  mutating the target.
- The interactive server picker now sizes its viewport from the real terminal
  dimensions and display-width-truncates every option to one physical line, so
  large inventories and long CJK descriptions can scroll through the final
  server and action rows without disappearing.
- Concurrent reachability checks now persist each host's own completion time,
  so an older slow batch cannot overwrite a genuinely newer observation.
- Changing a server's host, port, or username clears activity inherited from
  the old connection identity while preserving its creation time and metadata;
  a separate identity-change timestamp becomes the fresh cleanup baseline.
  Successful SSH sessions now warn when activity history cannot be persisted;
  MCP reachability tools return the same condition as `activity_warning`.
- Retried target callbacks are idempotently acknowledged when their normalized
  identity report matches the first accepted report, so a lost HTTP response
  does not turn a successful pairing into a false network failure.
- Proxy-aware MCP SSH checks now continue to the configured SSH transport even
  when the direct TCP diagnostic fails; proxy-only hosts are no longer reported
  unusable before authentication is attempted.

## [0.7.0] — 2026-07-16

### Added
- Interactive `sshm list` / `sshm ls` server manager for keyboard selection,
  details, reachability checks, connect, add/edit descriptions, remote password
  changes, default selection, server creation, and guarded deletion. `--plain`
  preserves deterministic table output for scripts and redirected commands.
- First-class server `description` metadata with legacy `notes` fallback, quick
  add/edit support, table/detail display, and MCP read/write exposure.
- Read-only `find_servers` MCP tool ranks aliases by description, group, tags,
  user, and host so AI clients can locate capability-appropriate hosts
  without guessing or loading the full inventory.
- Remote reverse-engineering workflow guidance that connects sshm project
  profiles with jadx, IDA export, and live dynamic-reverse capability evidence.

### Security
- CLI server removal now requires typing the exact alias unless `--yes` is
  explicitly supplied; MCP removal requires a matching `confirm_alias`.
- Remote password changes run `passwd` or the Windows account command under a
  direct SSH PTY. Password bytes never enter MCP, config, audit logs, or chat.
- AI-visible descriptions/tags/groups are bounded and reject credential-like
  material; private notes are excluded from MCP results and discovery. Terminal
  rendering strips control sequences, and `--redacted` provides share-safe JSON.

## [0.6.0] — 2026-07-13

### Added
- Version-3 project profiles with stable local root, remote workspace/run root, artifact path, shell, build command, and verification command fields. New MCP tools `list_projects`, `get_project`, and audited `upsert_project` expose those profiles without guessing paths.
- `exec_project` runs commands in a profile's `workspace`, `runs`, or `artifact_parent` directory while preserving the existing dangerous-command filter, timeout/detach behavior, masking, audit reason, and host-key verification.

### Changed
- Detached jobs and `tail_logs` are cross-platform: Windows launch results expose concrete PID/log metadata, while log reads accept `platform=auto|posix|windows` and use the remote platform's native command.
- The `sshm-server-ops` skill now uses conditional references for project builds, Windows EXE packaging, artifact verification, and onboarding. Its always-loaded core fell from 642 to 383 words; the common project path is 1040 words (383 core + 657 workflow) instead of the previous 1199-word default load.
- Compatibility remains additive: version-2 configuration files load without implicit migration and upgrade only when saved, and existing server-only CLI/MCP tool names and behavior remain available.

## [0.5.1] — 2026-07-09

### Added
- `check_ssh` MCP tool for layered diagnostics: TCP reachability, SSH auth/handshake, and a minimal `hostname` exec check. This avoids treating an open port as proof that remote commands can run.
- Background MCP transfers via `transfer_start` and `transfer_status`, so large uploads/downloads can continue outside a single tool-call timeout and be polled by transfer id.
- CLI `sshm upload` and `sshm download` commands for direct SFTP file transfer with `--resume`, `--sha256`, and `--timeout`.

### Changed
- MCP `upload` / `download` now write through `.part` files, support `resume: true`, return SHA-256, and atomically rename after a successful transfer.
- `exec detach` can auto-detect Windows remotes and launch detached commands through PowerShell instead of assuming a POSIX shell.

### Fixed
- The dangerous-command filter no longer blocks benign `/dev/null` redirections like `2>/dev/null` and `>/dev/null`, while still blocking redirects to real device nodes and system paths.

## [0.5.0] — 2026-07-04

### Added
- Secure-by-default key provisioning. `gen_key` (CLI and MCP) now generates a **passphrase-encrypted** ed25519 key, stores the passphrase in the OS keystore (macOS login keychain via `ssh-add --apple-use-keychain`; Windows OpenSSH agent / DPAPI; Linux ssh-agent, session-only), and writes a `0600` recovery file. The MCP result returns only a recovery-file pointer — never the passphrase.
- `sshm provision <alias> [--harden]` — one command to generate an encrypted key, install it (one-shot password on the CLI), verify key auth, and optionally disable password login on the server. `--harden` refuses to run unless the connectivity test passed, and verifies via `sshd -T` that password auth is actually off before reporting success.
- `internal/keystore` package: cross-platform passphrase storage + agent loading, reusing the per-OS agent dialer.

### Changed
- `sshm gen-key` encrypts by default; pass `--no-encrypt` for the old plaintext behaviour. Agent/keystore loading is best-effort — a headless host with no agent still generates and registers the encrypted key (reported as not-persisted) rather than failing.

## [0.4.1] — 2026-07-03

### Added
- Encrypted (passphrase-protected) private keys now work with `auth = "key"`: when the key file is encrypted, sshm resolves the matching identity from the running ssh-agent by exact public-key match — a keychain-backed agent signs without sshm ever handling the passphrase. Only that one identity is offered, so a server's `MaxAuthTries` is never exhausted by unrelated agent keys.
- Windows: ssh-agent support via the `\\.\pipe\openssh-ssh-agent` named pipe (the "OpenSSH Authentication Agent" service) for both `auth = "agent"` and the encrypted-key fallback.
- Legacy PEM-encrypted keys (no embedded public key): the identity for the agent lookup is recovered from the sibling `.pub` file.

### Changed
- New dependency: `github.com/Microsoft/go-winio` (Windows named-pipe dialing; non-Windows builds unaffected).

### Fixed
- Plugin distribution: the repo now has a proper `.claude-plugin/marketplace.json` so `claude plugins marketplace add michael-ltm/sshm` works. The plugin manifest moved to `.claude-plugin/plugin.json` and the MCP registration to `.mcp.json` per the Claude Code plugin format.

## [0.4.0] — 2026-06-16

### Added
- Proxy/VPN-aware SSH dialing with transport precedence: `proxy_command` > `proxy_jump` > `proxy` (SOCKS5) > direct.
- `proxy_command`: runs a shell command as the transport; supports `%h`/`%p`/`%r` substitution (e.g. `nc -X 5 -x 127.0.0.1:7890 %h %p`).
- `proxy_jump`: single-hop jump host — an existing sshm alias or `[user@]host[:port]`.
- `proxy`: per-host SOCKS5 URL (`socks5://[user:pass@]host:port`); authenticated SOCKS5 supported.
- Zero-config SOCKS5: if no `proxy` is set, sshm auto-detects a local proxy from env vars `ALL_PROXY`, `SOCKS5_PROXY`, `HTTPS_PROXY` (upper- and lower-case) — works out of the box behind a local VPN or proxy.
- Retry / fallback: if a proxy or jump-host attempt fails, sshm automatically retries via a direct connection (covers TUN/VPN-active environments).
- `add_server` / `edit_server` MCP tools gained optional `proxy`, `proxy_jump`, and `proxy_command` args.

### Changed
- New dependency: `golang.org/x/net` (SOCKS5 dialer).

## [0.3.0] — 2026-06-16

### Added
- `upload` / `download` MCP tools — move single files between the local machine and a server over SFTP (returns `{uploaded/downloaded, bytes}`; never returns file content).
- `exec`: new optional `timeout_seconds` arg (0 = no timeout, default 60); on timeout, captured partial output is returned with `timed_out: true`. New `detach` arg runs the command in the background on a POSIX remote and returns a `log_path` to poll with `tail_logs`.
- `exec_multi` now runs concurrently (bounded); returns `{results, succeeded, failed}` instead of a flat map.

### Changed
- `list_servers` results are now sorted by alias.
- `tail_logs`: `lines` arg is clamped to [1, 5000].
- `gen_key`: automatically sets `auth=key` on the server record; surfaces save errors instead of silently discarding them.
- MCP server version now reflects the build version (set via ldflags at release).

### Fixed
- Concurrency: config read-modify-write serialised via `config.Update`; audit log appends are locked — eliminates lost-update races under mcp-go's worker pool.
- All read/ops MCP handlers now honour the request context (cancellation propagates correctly).
- `ProbeMany` stops launching new probes when its context is cancelled.

### Security
- Host-key verification via TOFU by default: unknown hosts are pinned to `~/.ssh/known_hosts` (accept-new); known hosts are verified; a changed key is rejected as a potential MITM. Pass `--insecure` on `exec`/`connect` to opt out. MCP tools always verify.
- `MaskSecrets` broadened to cover kv/env secrets, password flags, GitHub/AWS/Slack tokens, JWT, Bearer tokens, and IPv6 addresses (previously IPv4 + PEM only).
- `IsDangerous` broadened to cover pipe-to-shell patterns, `rm -rf` of absolute/home paths, `find -delete`, `dd of=/dev/*`, `shred /dev/*`, `chmod/chown -R /`, and redirects onto system files — without flagging relative-path or `/tmp` operations.

## [0.2.0]

### Added
- `sshm mcp` — built-in MCP server exposing 13 tools for AI assistants.
- `sshm status` — remote resource snapshot (uptime, load, memory, disk).
- `sshm init` — baseline server hardening (installs fail2ban, reports sshd state).
- `internal/safety` — dangerous-command filter, secret masking, audit log.
- Claude Code plugin `sshm-skill` (install: `claude plugins marketplace add michael-ltm/sshm` then `claude plugins install sshm-skill@sshm`).
- `docs/ai-integration.md`, `docs/security.md`.

## [0.1.0]

### Added
- Initial project scaffold.
