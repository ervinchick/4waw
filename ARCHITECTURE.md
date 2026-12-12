# 4WAW: architecture direction

## What exists today

The project has a Rust browser core (`fourwaw-browser`), a native desktop host behind the `native` Cargo feature, and a web-based interface in `index.html`. The core owns tab state, navigation/search URL resolution, per-tab history, bookmarks, groups, and private-context policy. The native host connects those commands to Wry WebViews and relays navigation, title, loading, popup, and download events back to the interface. On Linux, Wry uses WebKitGTK; normal pages and the interface share a persistent profile, while private views request Wry's incognito mode. Permissions are denied by default, and only HTTP(S) page navigations are allowed. A Rust security policy blocks a small built-in tracker-domain set and flags common brand lookalikes on top-level navigation. The native settings UI can save and list credentials in a local encrypted vault using Argon2id and XChaCha20-Poly1305. Sync batches have a versioned encrypted envelope, deterministic merge primitives, device revocation state, and encrypted file export/import for manual transfer.

The native feature has not yet been built or exercised in this environment. It requires GTK 3 and WebKitGTK 4.1 development libraries and a graphical session. The default Rust core and its unit tests do not require those system libraries. `src/cef_adapter.rs` remains as unexported legacy source; it is not the active browser backend.

This is an initial real-WebView integration, not yet a production browser or a security boundary. WebKitGTK's site isolation and private-storage behavior must be independently verified. Tracker blocking is limited to top-level navigations; it does not filter page subresources. Phishing detection is heuristic and there is no maintained or signed reputation feed. Site-specific permission controls, WAW Account/Cloud, automatic network sync, reader mode, translation, antivirus scanning, and durable Rust history/bookmark storage are not implemented. The encrypted sync types are protocol primitives and manual transfer, not a connected service; passwords must not be uploaded without an account key lifecycle and device-revocation design.

Run the core checks with `cargo test` and `cargo clippy --all-targets -- -D warnings`. Build the Linux desktop application with `cargo check --features native` after installing the GTK/WebKitGTK development dependencies. Unit tests cover URL handling, navigation state, independent tab views, private-context policy, and engine-error behavior; they do not prove native rendering or data isolation.

## Engine assessment and direction

| Engine / embedding option | Compatibility and performance | Integration and maintenance | License and fit |
| --- | --- | --- | --- |
| **Gecko / GeckoView** | Excellent modern-web compatibility; a strong independent engine. GeckoView is a practical, supported embedding route on Android. | Desktop integration from Rust is difficult: Gecko does not offer a comparably straightforward, stable, cross-platform desktop embedding API. Its embedding internals and platform glue raise ongoing maintenance cost. | Gecko is principally MPL-2.0; audit bundled components and notices. Best future option for a dedicated Android client or if desktop embedding support changes. |
| **CEF (Chromium Embedded Framework)** | Excellent Chromium compatibility and mature multi-process rendering. Resource use and distribution size are substantial; Chromium's site isolation and sandbox are valuable foundations, not a substitute for application policy. | A possible future desktop backend, but its C++ boundary, process model, distribution size, and maintenance costs are substantial. | CEF is BSD-licensed; Chromium and bundled third-party components have their own licenses and notices. Reassess if Chromium-specific capabilities become a product requirement. |
| **Servo** | Implemented largely in Rust and architecturally promising, but not yet a drop-in replacement for the web-compatibility and production maturity expected of a general-purpose browser. | Attractive Rust integration and research potential, but adopting it would require accepting compatibility gaps and contributing to engine maturity. | MPL-2.0; confirm the current upstream license and dependency notices at adoption time. Re-evaluate as it matures; do not make it the first general-purpose engine. |
| **Wry / platform webviews** | Good web compatibility for ordinary sites, but the engine and behavior vary by operating system (WebKitGTK, WebView2, WKWebView). | The current native prototype uses Wry to reach a working engine from Rust without bundling Chromium. System dependencies and platform differences remain; browser-specific security guarantees must be verified per target. | Check the selected wrapper and system-webview license notices per target. Chosen for the first native integration, subject to compatibility and security validation. |

**Decision:** keep browser services and policy in Rust and use Wry as the current native integration. This is a pragmatic first milestone, not a long-term engine commitment: evaluate CEF or another engine if Wry's platform-dependent controls cannot support required browser security and compatibility. GeckoView remains a potential Android-specific option, not a desktop Gecko embedding solution. Before product launch, verify the engine's isolation and sandbox behavior, update cadence, distribution obligations, and security advisories for every target.

## Proposed Rust workspace

The first Rust core is currently a single crate with modules under `src/`. Split it into explicit workspace crates as the native host is introduced:

- `browser-core`: typed tab/window/session state, navigation intents, history, bookmarks, settings, and event types.
- `engine-api`: a small engine-neutral contract (`create_view`, `navigate`, `back`, `forward`, `reload`, permission request, and lifecycle events); no engine types leak into core.
- `engine-wry`: native platform-webview host and event bridge; isolate platform-specific behavior behind the engine contract.
- `storage`: SQLite-backed history, bookmarks, settings, and resumable session; migrations and explicit private-session storage policy.
- `security`: top-level tracker and lookalike checks plus future permission decisions, URL scheme validation, download verdict integration, and key management.
- `sync`: versioned encrypted batch, deterministic conflict merge, device revocation state, and manual encrypted file transfer; this crate does not connect to an account service.
- `vault`: native settings UI and local passphrase-protected credentials, encrypted with Argon2id-derived XChaCha20-Poly1305 keys and written with restrictive file permissions.
- `desktop`: window management, keyboard/context-menu actions, and the UI bridge. The UI sends validated commands and subscribes to typed events.

Prefer Tokio only for genuinely asynchronous browser services (sync, reputation lookups, and downloads); keep UI and engine event loops responsive without introducing a runtime into every crate. Define interfaces in Rust, validate inputs at each process boundary, and persist schema migrations before shipping data-dependent features.

## Delivery order

1. Build and exercise the Wry desktop host; verify HTTPS navigation, cookies, multiple views, private storage, and recovery behavior on each supported platform. Continue reducing duplicated UI and Rust state.
2. Verify normal/private storage separation; implement persistent Rust history/bookmarks, clear-data controls, and engine-enforced per-site permissions. Replace the heuristic threat policy with a regularly updated, authenticated feed and content-level tracker blocking.
3. Add engine-supported site isolation and safe-download handling, then integrate regularly updated tracker and phishing lists. Do not promise protection until the enforcement path and update behavior are tested.
4. Add WAW Account and device enrollment to the encrypted batch primitives. Sync bookmarks, settings, and tabs first; define versioning, conflict handling, revocation, and end-to-end encryption before considering history or password-vault sync.
5. Add reading mode, translation, and cross-device handoff as optional services with clear privacy controls.

The interface uses local storage for preferences and bookmark/history demonstration; the Rust core currently keeps history and bookmarks in memory. There is no account, cloud service, password vault, tracker list, or phishing reputation service.
