# singbox-H Web Panel Architecture

## Status

Architecture baseline for replacing the current SSH prompt-driven configuration flow. This document is not a claim that a Web panel already exists.

## Current state

- `singbox-H.sh` is a Bash installer, configuration generator, service manager, status and uninstall entry point.
- Normal configuration currently uses sequential `read -r -p` prompts in `main()`.
- There is no existing Web server, frontend, API, login/session system, or panel asset tree in this repository.
- The existing script already contains protocol-specific config generation, sing-box validation, egress policy setup, systemd management and transaction rollback. These behaviors must be preserved behind a non-interactive apply interface rather than reimplemented independently in the browser.

## Target user experience

1. Run the installer once as root. It installs the sing-box binary and panel service, creates protected state/config directories, and prints the panel URL and first-login/bootstrap instructions.
2. Open the panel in a browser and authenticate.
3. Configure an inbound with a protocol selector. Only fields relevant to the selected protocol are shown.
4. Configure listen address, port(s), credentials/keys, TLS/transport options, outbound and egress mode.
5. Review a generated configuration summary and validation errors before applying.
6. Apply the candidate. The backend validates it with the installed sing-box binary, stages routing/service changes, atomically activates the config, and rolls back on any failure.
7. View service health, effective config summary, recent logs, and per-family egress diagnostics in the panel.

The normal install/configure path must not ask the operator to answer protocol or port prompts in SSH. CLI subcommands such as `status`, `uninstall`, and explicit maintenance commands may remain.

## Component boundaries

- **Installer (`singbox-H.sh`)**: root/dependency checks, verified sing-box download, directory and systemd installation, upgrade orchestration, and panel URL output. It must not own an interactive protocol wizard.
- **Panel service**: authenticated HTTP API, form validation, configuration model, preview, apply orchestration, status and log endpoints. Run as a dedicated unprivileged service account where practical; use a narrowly scoped privileged helper for system changes.
- **Frontend**: responsive browser UI for protocol selection, protocol-specific forms, port/egress settings, validation, preview, apply progress, status and logs.
- **Apply engine**: one authoritative backend path reusing/refactoring existing config generation, `sing-box check`, egress setup, atomic activation and rollback. Browser requests must never construct arbitrary shell commands.
- **sing-box**: remains the data plane. The panel is the control plane; do not introduce another proxy/DNS implementation.

## API and configuration model

Minimum API surface:

- `GET /api/v1/session`: authentication/session state and setup status.
- `POST /api/v1/session/login`, `POST /api/v1/session/logout`: login/logout with CSRF protection.
- `GET /api/v1/config`: current redacted configuration model.
- `POST /api/v1/config/validate`: validate a candidate without applying it.
- `POST /api/v1/config/preview`: return a redacted, formatted candidate preview.
- `POST /api/v1/config/apply`: apply a validated candidate through the transaction engine.
- `GET /api/v1/status`: service and egress health.
- `GET /api/v1/logs`: bounded, filtered recent service logs.

The configuration model must be versioned and typed. Secrets must be redacted from read/preview responses and must never be written to browser logs or ordinary application logs. The server must reject unknown fields, invalid ports, conflicting listeners, malformed credentials/keys, and unsupported protocol combinations.

## Security requirements

- No unauthenticated configuration or apply endpoint.
- First-run administrator bootstrap must use a one-time secret or local setup flow; never ship a default password.
- Store password verifiers using a modern password-hashing algorithm and store sessions securely.
- Require CSRF protection for state-changing requests; use HttpOnly, SameSite cookies and Secure cookies whenever HTTPS is used.
- Bind to loopback by default. Remote binding must require explicit configuration and HTTPS (directly or through a documented trusted reverse proxy).
- Apply strict request-size limits, rate-limit login attempts, validate all input server-side, and avoid shell interpolation.
- Do not expose raw private keys, passwords, tokens, or full secret-bearing sing-box config through status, preview, or logs.
- Keep panel state/config permissions restrictive and separate panel process privileges from the apply helper.

## Migration and compatibility

- Preserve existing installed sing-box config and service state during panel installation.
- Existing CLI configuration should not be silently removed until the panel apply engine has feature parity for every currently supported inbound/outbound protocol and WireGuard peer workflow.
- Provide an explicit import/read-only migration path for an existing config.
- Keep `status` and `uninstall` usable without the panel.
- Do not modify Mihomo or unrelated WireGuard Lite entry points.

## Implementation batches and acceptance gates

1. **Backend/apply boundary**: extract a non-interactive typed config input and a single apply function from the current prompt flow; add unit tests and preserve transaction rollback.
2. **Panel service and authentication**: add service lifecycle, bootstrap/login/session/CSRF, restrictive permissions and API tests.
3. **Frontend forms**: add protocol-aware forms and client-side usability while keeping server-side validation authoritative.
4. **Protocol parity**: cover every supported inbound/outbound type, TLS/transport options and multi-peer WireGuard; add generated-config schema tests.
5. **Operational UI**: status, logs, egress IPv4/IPv6 health, apply history and rollback feedback.
6. **Installer migration**: default install starts the panel and prints its URL; no SSH wizard is invoked. Retain explicit maintenance CLI commands.
7. **End-to-end verification**: clean install, upgrade with existing config, auth/CSRF, every protocol fixture, apply failure injection, rollback, service restart, and uninstall isolation.

Completion means a browser can configure and apply all supported features without any protocol/port SSH prompts, and failure tests prove the prior config and routing/service state are restored.
