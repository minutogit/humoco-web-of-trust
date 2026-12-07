---
project: humoco-web-of-trust
version: "0.3.0"
phase: "active-development"
health: "green"
last_updated: "2026-12-07"
blocks: []
blocked_by: []
priority_tasks:
  - id: "WOT-019"
    title: "Fail-Closed KeySuccessorAttestation Fork Detection (`M5c`)"
    status: "done"
    priority: "high"
    depends_on: ["WOT-018"]
    description: "Added `WotError::SuccessorForkDetected { old_did, successors }` and updated `resolve_successor_chain` (`src/successor_and_offenders.rs`) to fail closed when multiple conflicting verified successor DIDs exist for any hop while preserving idempotent re-attestations to the same canonical `new_did` and ignoring forged attestations. Verified with `cargo fmt --check`, `cargo clippy --all-targets --offline -- -D warnings`, `cargo check --target wasm32-unknown-unknown --offline`, full `cargo nextest`, `scan_test_slop.py`, and targeted `cargo mutants` on `resolve_successor_chain`."
  - id: "WOT-018"
    title: "Remove Subaccount Prefix Support & Enforce Bare Canonical did:key Identifiers"
    status: "done"
    priority: "high"
    depends_on: ["WOT-017"]
    description: "Removed `@` / `<prefix>:<checksum>` parsing and sync-specific prefix length/token checks from `canonicalize_did` (`src/identity.rs`), updated tests and ADR-04/ADR-07 to enforce strictly bare canonical `did:key:z...` identifiers (while preserving outer whitespace trimming, Multicodec/weak-key/canonical-Base58 checks, and wire canonicalization guards), and bumped crate version to `0.3.0`."
  - id: "WOT-017"
    title: "Provider Filter Seal Metadata (`description` & `info_url`) and ADR-08 Finalization"
    status: "done"
    priority: "medium"
    depends_on: ["WOT-010"]
    description: "Added optional forward-compatible `description` (<= 500 chars, single-line plain text without control/Bidi chars) and `info_url` (strict ASCII `https://`, <= 2048 bytes, no `@` userinfo) to `ProviderFilterPayload` with `ProviderFilterMetadata` builder input and shared validation across sign/parse paths, finalized ADR-08 scope/privacy documentation, and verified all unit/integration/proptest suites + wasm32 check."
  - id: "WOT-016"
    title: "Explicit SyncScope::OwnListOnly & Ephemeral WoT Overlay (Payment Requests)"
    status: "done"
    priority: "high"
    depends_on: ["WOT-015"]
    description: "Added explicit `SyncScope::{OwnListOnly, WithThirdParty}` on `prepare_sync_package` guaranteeing 0 third-party lists when `OwnListOnly` is selected, plus `evaluate_trust_with_ephemeral_list` / `TrustRegister::evaluate_voucher_with_ephemeral_list` with Ed25519 verification, hard `iss == canonicalize_did(expected_recipient_did)` binding, strictly 1-hop + guarantor-bridge evaluation, and zero `TrustRegister` mutation (`52/52` tests passing, `clippy` 0 warnings)."
  - id: "WOT-015"
    title: "Security & Correctness Audit Hardening + Property-Based Test Suite"
    status: "done"
    priority: "high"
    depends_on: ["WOT-014"]
    description: "Full crate security/mutation audit (`778` baseline mutants + `588` targeted verification mutants) and remediation: `BinaryFuse64` sizing & malformed-parameter panic/DoS protection, `WotEquivocationProof::verify` `entry_hash`-only alignment with `humoco-proto`, `KeySuccessorAttestation::verify` & `parse_and_verify_provider_filter` canonical DID enforcement, idempotent `import_provider_filter` `payload_b64` equivocation check, `scorer.rs` reverse-BFS + bounded Best-First Search against Sybil-clique DFS DoS, deterministic pivot tie-break & stale-`iat` clearing on guarantor upgrade, `sync.rs` envelope `max_hops`/union-merge target dedup/`peek_unverified_issuer` bounds, saturating graph BFS distances, and `49/49` passing tests (`6` unit + `28` integration + `15` audit/KAT/`proptest` suites)."
  - id: "WOT-014"
    title: "5-Field HUMOCO-LOCK-DELEGATE-V1 Relocation-Safe Delegation Alignment"
    status: "done"
    priority: "medium"
    depends_on: ["WOT-013"]
    description: "Clean-break update of `WotLockDelegation` in `src/successor_and_offenders.rs` and `docs/adr/adr-10-server-sanktionsliste-server-offender-list.md` to sign `(admin_pub, lock_pub, write_url, read_url, issued_at)` in `HUMOCO-LOCK-DELEGATE-V1` so delegation signatures cryptographically bind relocated service endpoints to `lock_pub`. Verified with `cargo fmt --all --check`, `cargo clippy --all-targets -- -D warnings` (0 warnings), `cargo check --target wasm32-unknown-unknown --offline`, and `34/34` tests (6 unit + 28 integration)."
  - id: "WOT-013"
    title: "ADR-09 KeySuccessorAttestation & ADR-10 ServerOffenderList via EquivocationProof"
    status: "done"
    priority: "high"
    depends_on: ["WOT-010"]
    description: "Added German ADR-09 (`docs/adr/adr-09-schluesselnachfolge-key-successor-attestation.md`), German ADR-10 (`docs/adr/adr-10-server-sanktionsliste-server-offender-list.md`), glossary definitions (`0000-glossar.md`), and standalone `#![forbid(unsafe_code)]` WASM-portable module `src/successor_and_offenders.rs` (`KeySuccessorAttestation` dual-signed rotation + bounded acyclic `resolve_successor_chain`, `ServerOffenderList` validating `HUMOCO_LOCK_RECEIPT_V1` `EquivocationProof` + `HUMOCO-LOCK-DELEGATE-V1` `admin_pub`/`lock_pub` revocation + `BinaryFuse64` denylist filter). Verified with `cargo fmt --check`, `clippy -D warnings` (0 warnings), `cargo check --target wasm32-unknown-unknown --offline`, and 33 tests (6 unit + 27 integration)."
  - id: "WOT-012"
    title: "Drop-Sync Freshness Prioritization & Defense-in-Depth Redaction Verification"
    status: "done"
    priority: "high"
    depends_on: ["WOT-011"]
    description: "Sorted drop-sync subpackages by (dist ASC, v DESC, issuer ASC) so fresh lists are never starved by stale ones under class byte caps, and enforced recipient-side redaction depth verification (discarding disclosures with contact_max_hops < hop_distance unless a shorter local path exists). Verified with 31 tests (6 unit + 25 integration) and clippy (0 warnings). Plan: ../docs/plans/SYNC_REACH_PLAN.md."
  - id: "WOT-011"
    title: "Sent-Log transport binding & distance-class subpackages for encrypted multi-reader drop trust list sync"
    status: "done"
    priority: "high"
    depends_on: ["WOT-005", "WOT-010"]
    description: "Added transport-bound Sent-Log isolation (`prepare_drop_sync_subpackages`, `export_drop_sync_subpackage_for_distance_class`), distance-class subpackage segregation preventing multi-reader cross-exposure, authorized drop readers evaluation excluding Level 0 entries, and zero cross-repo Cargo dependencies (29 tests: 6 unit + 23 integration passing)."
  - id: "WOT-010"
    title: "Global Hop Policy, 1-Year Freshness Grace + Decay & BinaryFuse64 Provider Seals (ADR-08)"
    status: "done"
    priority: "high"
    depends_on: ["WOT-005", "WOT-007"]
    description: "Added `TrustRegister::set_own_list_max_hops` (`own_list_max_hops = 2` default, decoupled `max_eval_depth = 5` / `max_import_depth = 5` preserving guarantor bridges at 1 hop), 1-year grace period + 1-year half-life freshness curve (`freshness_grace_secs = 31_536_000`), `O(N)` `continue`-based sync package packing, pure-Rust safe `BinaryFuse64` signed provider filters (`wot-provider-filter+v1`, $2^{-64}$ anti-grinding false-positive rate, zero new Cargo dependencies) evaluated across both voucher creators and guarantors under Shannon Shared-Edge Factoring, and German `ADR-08` (`docs/adr/adr-08-dienstleister-pruefsiegel-binary-fuse.md`)."
  - id: "WOT-005"
    title: "Rust implementation of WoT crate (humoco-wot)"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Implement the WoT library as a separate, WASM-compatible Rust crate (#![forbid(unsafe_code)]). Core integrates via TrustProvider trait and Transaction Piggybacking."
  - id: "WOT-001"
    title: "Finalize Vertrauensregister (Trust Register) JSON structure"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Specified in ADR-0007: TrustRegister with own_contacts, own_signed_list, raw_list_store, sent_log, and WotPolicy."
  - id: "WOT-002"
    title: "Define cryptographic & gossip interfaces to human_money_core"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Specified in ADR-0007: canonicalize_did, TrustEvaluation, WotSyncPackage, and TrustProvider trait implementation."
  - id: "WOT-006"
    title: "ADR-007: Trust Establishment Protocol (Handschlag)"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Specified in ADR-0007: Decoupled handshake workflow, unreciprocated_hops base visibility, and WotSyncPackage."
  - id: "WOT-008"
    title: "Define MVP transport and scope parameters"
    status: "done"
    priority: "high"
    depends_on: []
    description: "Specified in ADR-0004 & ADR-0007: 128-bit CSPRNG salts + decoys, v = max(last_v + 1, now), no hard exp, transport-agnostic packaging."
  - id: "WOT-009"
    title: "Dual Storage System Architecture (Graphen-Caches)"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Specified in ADR-0007: Dual Storage Architecture (raw_list_store for signatur-preserving routing + EgoGraphCache for sub-ms path evaluation)."
  - id: "WOT-004"
    title: "UI/UX designs for trust badge (Vertrauens-Ausweis)"
    status: "done"
    priority: "medium"
    depends_on: []
    description: "Human-semantic contact trust levels (Unrated, Real Person, Acquaintance, Good Contact, Close Confidant) and color/percentage/bridge-contact <TrustBadge /> delivered across human-money-app (APP-002 / APP-044)."
  - id: "WOT-007"
    title: "ADR-006: Vertrauens-Propagation (Gossip)"
    status: "done"
    priority: "critical"
    depends_on: []
    description: "Specified in ADR-0006: Sent-Log delta-sync, topological spam filter, and deterministic union-merge."
---

# HuMoCo Web of Trust — Status

## Current Focus

**Prefix-Free Bare `did:key` Identity Cleanup, Provider Seal Metadata, SyncScope & Full Ecosystem Integration Completed (`v0.3.0` / `WOT-018`).**
The `humoco-wot` crate is implemented as a standalone, WASM-compatible safe-Rust library (`#![forbid(unsafe_code)]`, `wasm32-unknown-unknown` verified):
- **Subaccount Prefix Removal (`WOT-018`):** Enforced strictly bare canonical `did:key:z...` identifiers in `canonicalize_did` (`src/identity.rs`) and `ADR-04`/`ADR-07`, removing all `<prefix>:<checksum>@did:key` handling (`v0.3.0`).
- **Provider Filter Metadata (`WOT-017`, `ADR-08`):** Optional `description` and `info_url` (`https://`) metadata on `ProviderFilterPayload` (`ProviderFilterMetadata`) with shared validation.
- **`SyncScope` & Ephemeral Overlay (`WOT-016`):** Explicit `SyncScope::{OwnListOnly, WithThirdParty}` on `prepare_sync_package` and pure `evaluate_trust_with_ephemeral_list` / `evaluate_voucher_with_ephemeral_list`.
- **Security & Correctness Audit Hardening (`WOT-015`):** Hardened `BinaryFuse64` sizing/decode validation, `scorer.rs` bounded Best-First Search & deterministic tie-breaking, `WotEquivocationProof` `entry_hash` parity with `humoco-proto`, canonical DID verification in `KeySuccessorAttestation`/`ProviderFilter`, `import_sync_package` bounds/dedup, and `proptest!` + KAT coverage.
- **Relocation-Safe Server Offender Delegation (`WOT-014`):** Clean-break 5-field `HUMOCO-LOCK-DELEGATE-V1` alignment in `src/successor_and_offenders.rs` and `ADR-10` (`(admin_pub, lock_pub, write_url, read_url, issued_at)`).
- **Key Succession & Server Sanctions (`WOT-013`, `ADR-09`/`ADR-10`):** Dual-signed acyclic `KeySuccessorAttestation` (`MAX_SUCCESSOR_CHAIN_LEN = 8`) and `ServerOffenderList` (`WotEquivocationProof` + `BinaryFuse64` denylist).
- **Drop-Sync Freshness Prioritization & Redaction Check (`WOT-012`):** Deterministic `(dist ASC, v DESC, issuer ASC)` packing in `Sent-Log` and recipient-side `contact_max_hops >= hop_distance` verification.
- **Drop Sync Isolation & Distance-Class Subpackages (`WOT-011`):** Transport-bound `drop_sent_log`, distance-class segregated subpackages (`1..=3`), strict Level-0 exclusion from `authorized_drop_readers`, and zero new Cargo dependencies.
- **Global Hop Policy, Freshness Decay & Provider Seals (`WOT-010`, `ADR-08`):** `TrustRegister::set_own_list_max_hops` (`1..=3`, default `2`, 30d shrink tombstones, decoupled `max_eval_depth = 5` / `max_import_depth = 5`), `freshness_grace_secs = 31_536_000` + half-life decay, and pure-Rust safe `BinaryFuse64` seals (`wot-provider-filter+v1`).
- **Core & App Hooks:** `evaluate_trust_from_observer` / `evaluate_voucher_for_observer` and third-party export guard integrated in `human-money-core` and `human-money-app`.

### MVP Priority Chain

```
[WOT-001..WOT-018] (Done ✅)
    ├── CORE-010 / CORE-011 / CORE-022 / CORE-029 (Sync Piggybacking, .wot Containers, s_wot, Sync-Locks & Prefix Removal) [Done ✅]
    └── APP-044 / APP-052 / APP-059 / APP-072 / APP-082 (Reach Selector, TrustBadges, Provider Seals, Drop Sync, Lock Lifecycle & Prefix Removal) [Done ✅]
```

## Architecture

- **Architecture Decision Records (ADRs)**:
  - [`0000`: Glossar](docs/adr/0000-glossar.md) (Begriffe und Definitionen)
  - [`0000` / `ADR-00`: WoT Grundprinzip](docs/adr/adr-00-wot-grundprinzip.md) (MVP-Architektur, Offline-First & Transport-Entkopplung)
  - [`0001`: Pfadberechnung und Vertrauenswahrscheinlichkeiten](docs/adr/adr-01-pfadberechnung-und-vertrauenswahrscheinlichkeiten.md) (Netzwerk-Vertrauen & Shared-Edge Factoring)
  - [`0003`: UI-Design Vertrauen und Haftung](docs/adr/adr-03-ui-design-vertrauen-haftung.md) (30 %, 60 %, 85 % und Stufe 0)
  - [`0004`: Vertrauenslisten als SD-JWTs](docs/adr/adr-04-sd-jwt-vertrauenslisten.md) (128-Bit Truncation, 128-Bit CSPRNG-Salts, Decoy-Padding, $v = \max(\text{last\_v}+1, \text{now})$)
  - [`0005`: Reziprokes Routing](docs/adr/adr-05-reziprokes-routing-sd-jwt.md) (Distanzbasierte Redaktion ohne Zähler-Mutation & Tit-for-Tat-Policy)
  - [`0006`: Vertrauens-Propagation](docs/adr/adr-06-asynchrones-gossip-protokoll.md) (Gossip, Sent-Log Delta-Sync, topologischer Spam-Filter & Union-Merge)
  - [`0007`: Datenstruktur, Speicher & Schnittstellen](docs/adr/adr-07-datenstruktur-speicher-und-schnittstellen.md) (Dual-Storage `TrustRegister` + `EgoGraphCache`, Handschlag & Core-Schnittstellen)
  - [`0008` / `ADR-08`: Dienstleister-Prüfsiegel & Verbände](docs/adr/adr-08-dienstleister-pruefsiegel-binary-fuse.md) (Pure-Rust BinaryFuse64 Filter, $2^{-64}$ Anti-Grinding, Shannon-Integration)
  - [`0009` / `ADR-09`: Schlüsselnachfolge & Anti-Vampire-Schutz](docs/adr/adr-09-schluesselnachfolge-key-successor-attestation.md) (`KeySuccessorAttestation` Dual-Signatur- & Notfall-Nachfolge, max. 8 Hops)
  - [`0010` / `ADR-10`: Server-Sanktionsliste (`ServerOffenderList`)](docs/adr/adr-10-server-sanktionsliste-server-offender-list.md) (`EquivocationProof`, `HUMOCO-LOCK-DELEGATE-V1`, `BinaryFuse64`-Sperrfilter)
- **Research documents**: Concept canvas, Stranger discovery protocol, Game theory & attack vectors
- **WoT Simulator**: Interactive HTML simulation for network visualization (`wot-simulation/index.html`)

### Core Architectural Decisions (Updated 2026-10-30)

| Decision | Approach |
|---|---|
| **Trust Model** | Asymmetrisch, multiplikative Vertrauensfaktoren (Netzwerk-Vertrauen) mit Shared-Edge Factoring |
| **Trust Levels** | 4-stufiges Modell: Stufe 0 (Existenz, 0 %), Level 1 (30 %), Level 2 (60 %), Level 3 (85 %) |
| **Data Structures** | **SD-JWTs** (128-Bit Truncated Hashes, 128-Bit CSPRNG-Salts, Decoy-Padding, $v = \max(\text{last\_v}+1, \text{now})$, kein Pflicht-`exp`) |
| **Routing & Privacy** | Distanzbasierte Redaktion (Weglassen von Disclosures, Signatur bleibt unverändert) + Tit-for-Tat-Policy mit Offenheitsdeckelung |
| **Graph Storage** | **Dual-Storage-Architektur:** `raw_list_store` (persistente JWS-Rohdaten) + `EgoGraphCache` (schnelle In-Memory Matrix) |
| **Data Sync** | Unidirektionaler Delta-Sync über lokales Versand-Logbuch (`Sent-Log`) mit Hop-1-Priorisierung |
| **Spam Defense** | Topologischer Erreichbarkeits-Filter (Verwerfen unverbundener Insel-Listen vor Krypto-Prüfung) |

## Known Issues

- No open blockers in `humoco-web-of-trust` (`v0.3.0`). All unit, integration, property-based (`proptest`), `clippy`, and `wasm32-unknown-unknown` build checks pass.

## Recent Milestones

- [x] Bereinigung der Architektur auf rein SD-JWT-basierte Vertrauenslisten (inkl. Level 0-3 & Hops).
- [x] Spezifikation von 128-Bit CSPRNG-Salts und Decoy-Padding gegen GPU-Brute-Force und Größen-Tracking (ADR-0004).
- [x] Definition der monotonen Zeitstempel-Versionierung $v = \max(\text{last\_v} + 1, \text{now})$ für kollisionsfreien Seedphrase-Recovery (ADR-0004).
- [x] Spezifikation der distanzbasierten Redaktion und des reziproken Tit-for-Tat-Anreizmodells (ADR-0005).
- [x] Spezifikation des topologischen Spam-Filters und des deterministischen Union-Merge (ADR-0006).
- [x] Definition des Schemas für das `TrustRegister`, Dual-Storage-Architektur und `EgoGraphCache` (ADR-0007).
- [x] Spezifikation des entkoppelten Handschlag-Workflows und `WotSyncPackage` (ADR-0007).
- [x] Spezifikation der Rust-APIs und der `TrustProvider`-Kompatibilität für `human-money-core` (ADR-0007).
- [x] **WOT-005**: Vollständige Rust-Implementierung des eigenständigen Crates `humoco-wot` (`#![forbid(unsafe_code)]`, WASM-kompatibel, Dual-Storage, 2-Phasen Export, Handschlag-Import, Shannon-Pivoting, Garbage Collection).
- [x] Erweiterung des WoT-Simulators (`wot-simulation/index.html`) um echten Nadelöhr-Schutz (Shared-Edge Factoring nach ADR-01).
- [x] **WOT-004 & App/Core-Härtung (2026-10-31)**: `evaluate_trust_from_observer` / `TrustRegister::evaluate_voucher_for_observer` für empfängerorientiertes Coin-Selection-Scoring (`s_wot`), Third-Party-Export-Guard in `prepare_sync_package` für unbewertete/Level-0-Empfänger sowie vollständige UI/UX-Umsetzung des Vertrauens-Ausweises (`<TrustBadge />`) in `human-money-app`.
- [x] **WOT-010: Global Hop Policy, 1-Year Freshness Grace + Decay & BinaryFuse64 Provider Seals (ADR-08, 2026-11-01)**: Added `TrustRegister::set_own_list_max_hops` (`own_list_max_hops` default `2`, decoupled `max_eval_depth = 5` / `max_import_depth = 5` preserving guarantor bridges at 1 hop), 1-year grace period + 1-year half-life freshness curve (`freshness_grace_secs = 31_536_000`), `O(N)` `continue`-based sync package packing, pure-Rust safe `BinaryFuse64` signed provider filters (`wot-provider-filter+v1`, $2^{-64}$ anti-grinding false-positive rate, zero new Cargo dependencies) evaluated across both voucher creators and guarantors under Shannon Shared-Edge Factoring, and German `ADR-08` (`docs/adr/adr-08-dienstleister-pruefsiegel-binary-fuse.md`).
- [x] **WOT-011: Sent-Log Transport Binding & Distance-Class Subpackages for Drop Sync (2026-11-08)**: Transportgebundene `Sent-Log`-Isolation (`prepare_drop_sync_subpackages`, `export_drop_sync_subpackage_for_distance_class`), distanzbasierte Subpaket-Aufteilung zur Verhinderung von Mehrleser-Metadatenlecks auf Ablagen, Berechtigtenprüfung unter Ausschluss von Stufe-0-Kontakten und zero neue Cargo-Dependencies (29 Tests: 6 Unit + 23 Integrationstests passing).
- [x] **WOT-012: Drop-Sync Freshness Prioritization & Defense-in-Depth Redaction Verification (2026-11-15)**: Sortierung nach `(dist ASC, v DESC, issuer ASC)` im `Sent-Log`-Packer gegen Starvation alter Listen sowie empfängerseitige Redaktions-Tiefenprüfung (`contact_max_hops < hop_distance`) beim Import (`test_24`, `test_25`; 31 Tests: 6 Unit + 25 Integrationstests passing, `clippy` 0 Warnings).
- [x] **WOT-013: `KeySuccessorAttestation` (`ADR-09`) & `ServerOffenderList` (`ADR-10`, 2026-11-17)**: Spezifikation und `#![forbid(unsafe_code)]`/WASM-Implementierung von `KeySuccessorAttestation` (Dual-Signatur, Zyklus-/8-Hop-Schutz) und `ServerOffenderList` (`EquivocationProof` + `HUMOCO-LOCK-DELEGATE-V1` + `BinaryFuse64`-Sperrfilter; `test_26`, `test_27`; 33 Tests: 6 Unit + 27 Integrationstests passing, `clippy` 0 Warnings, `wasm32-unknown-unknown` grün).
- [x] **WOT-014: 5-Field `HUMOCO-LOCK-DELEGATE-V1` Alignment (2026-11-20)**: Updated `WotLockDelegation` and `ADR-10` for relocation-safe delegation binding (`34/34` tests passing).
- [x] **WOT-015: Audit Hardening, Mutation & Property-Based Verification (2026-11-23)**: Remediated `BinaryFuse64` sizing/decode bounds, `scorer.rs` Sybil-clique DFS DoS & determinism, `WotEquivocationProof` `entry_hash` parity, `KeySuccessorAttestation`/provider canonical DIDs, and sync import hardening (`49/49` tests passing, `clippy` 0 warnings, `wasm32` green).
- [x] **WOT-016: `SyncScope::OwnListOnly` & Ephemeral Voucher Overlay (2026-11-27)**: Added explicit `SyncScope` parameter to `prepare_sync_package` and pure `evaluate_trust_with_ephemeral_list` / `TrustRegister::evaluate_voucher_with_ephemeral_list` with hard `iss == expected_recipient_did` enforcement (`52/52` tests passing, `clippy` 0 warnings).
- [x] **WOT-017: Provider Filter Metadata & ADR-08 Finalization**: Added optional `description` & `info_url` (`https://`) fields to `ProviderFilterPayload` and finalized ADR-08 scope/privacy documentation.
- [x] **WOT-018: Subaccount Prefix Removal (`v0.3.0`, 2026-12-04)**: Removed `@` / `<prefix>:<checksum>` parsing from `canonicalize_did` (`src/identity.rs`), enforced bare canonical `did:key:z...` identifiers, updated ADR-04/ADR-07, and bumped crate to `0.3.0`.

## Next Milestones

- [ ] **CORE-002 / APP-003 (Post-MVP)**: Optional BLE/NFC Stranger-Discovery handshake
