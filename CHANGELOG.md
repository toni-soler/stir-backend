# Changelog

## Identity verification: hardening and keys in OpenBao

After a red team (`stir-doc/docs/security/kyc-red-team.md`). A credential names its holder under the signature, so moving a verified subject to another account in the database is worth nothing (credential schema 2). V32: the subject–account link can only be cut, a revoked credential cannot be deleted and put back, nobody names themselves reviewer, only reviewers reach evidence, a salt makes the audit digests of erased people unguessable, and erasing deletes their identity notices. A selfie is recognised by its pixels and not by its bytes. `identity-engine` kills what a job leaves running, closes its memory and decodes only JPEG and PNG. `OpenBaoKeyManagementService` (`STIR_IDENTITY_KEYS=OPENBAO`): wrapping, fingerprints and signatures in Transit with STIR's own policies (`openbao/`), short tokens, TLS always, a circuit breaker and no fallback; a previous keyring still reads what it made. `IdentityRedTeamTest`, `OpenBaoKeysTest`, `OpenBaoIdentityPostgresTest`.

## Identity verification that keeps no documents

`stir-doc/IDENTITY_VERIFICATION.md`. V31 adds opaque identity subjects, verifications, a signed credential with an assurance level (IA2 a document, IA3 document and person), risk signals, STIR's own operator roster and an audit trail, all without personal data; `idax_admin` has no access. Pictures are encrypted with a key each on a volume outside the database and every backup, and destroyed with the result. `identity-engine/` is a new isolated container: the only place a picture is decoded (Tesseract, YuNet, SFace; no InsightFace). Providers are replaceable; a person confirms every result unless the community decides otherwise. `IdentityService` answers other modules by level; `@RequiresIdentity` lets a community ask for one (`identity_requirement_policy`, new ordinary proposal `IDENTITY_REQUIREMENT_CHANGE`). Off by default. `audit-verifier` learns the `IDENTITY` domain and its Testcontainers matches the backend's.

## A platform administrator's refused write is a clear 403

Since V17 a platform administrator's database role cannot write STIR data, which surfaced as a 500 "service unavailable". `DatabasePrivilegeErrors` answers a write refused for lack of privilege (SQLSTATE 42501) with 403: `PLATFORM_ADMIN_NOT_PARTICIPANT: ...` for a platform superuser, a plain refusal for anyone else, and logs it. Only the exception types such a refusal arrives as are handled, so other data-access handlers keep theirs.

## Agreement cases

Reviewing an unfulfilled obligation without judging the person (`stir-doc/AGREEMENT_CASES.md`). V24 adds a STIR-owned reviewer roster set by community authority (registered in osTRIS as the community resolution authority), cases opened by the party an obligation is owed to, append-only evidence with an optional reviewers-only visibility, an append-only timeline, and three separate decision types - finding about the effect, attribution of conduct, sanction (a warning only) - each with its own appeal window and an appeal decided by a reviewer other than its author. Containment pauses an Agreement's execution and amendments, never a person. A final finding can order a full reversal of the community-unit exchange: an adjudicated osTRIS `REVERSAL` on a `FINAL_DISPUTE_RESOLUTION` basis, signed by the reviewers' own keys. Nothing is automatic. `GET /obligations` adds `cases`, `corrections` and `containment`; `GET /api/stir/instance` reports `agreementCasesVersion: 1`; notifications `CASE_OPENED` and `CASE_UPDATED`. Requires the osTRIS resolution surface (`claude/dispute-resolution-contract`).

## Agreement fulfilment

Per-obligation fulfilment for every Agreement (`stir-doc/AGREEMENT_FULFILMENT.md`). V23 adds obligations derived from the snapshot (never rewriting it), typed append-only declarations by each party, amendments that name what they replace and chain to the snapshot, and a persisted, classified record of every economic execution attempt (`COMMITTED`, `EXPOSURE_REFUSAL`, `AUTHORISATION_INCOMPLETE`, `INVALID_DESCRIPTION`, `IMPLEMENTATION_FAULT`, `UNKNOWN`). `/economic/me` adds `availableCapacity`; profiles add an opt-in, score-free fulfilment history. New permission `stir.agreements.fulfil`; `GET /api/stir/instance` reports `agreementFulfilmentVersion: 1`. The four new tables are RLS-scoped and covered by the governed-state audit trigger.

## Upstream 0.4 baseline

The backend now compiles against the public `es.idynamicsax.idax:idax-core:0.4.0` artifact from the public IDAX Maven repository. No STIR domain or HTTP contract changed as part of this dependency alignment.

## 0.3.0-SNAPSHOT

Economic Exchange: `MarketplaceEconomicBinding`/`ParticipantEconomicBinding` (`V3__economic_exchange.sql`, same forced-RLS pattern) make tenant<->osTRIS-community/unit and user<->osTRIS-participant/account bindings explicit, never inferred. `EconomicActivationService`/`EconomicController` bootstrap the marketplace's one economic community/unit and activate a participant with a client-generated Ed25519 public key. `Trade`/`TradeService`/`TradeController` carry one osTRIS EXCHANGE per Agreement through activate -> sign (relayed, never STIR-produced) -> commit -> COMMITTED/REJECTED, with `sync()` reconciliation and idempotent activate/commit; a REJECTED write is recorded through a separate `@Transactional(REQUIRES_NEW)` bean (`TradeRejectionRecorder`) so it survives the failing commit's own rollback. `OstrisClient` is the sole caller of osTRIS's HTTP API, relaying the caller's own bearer token. `Agreement.payerUserId`/`payeeUserId` are frozen at accept time from `Listing.direction`; `economicPhase` gains AWAITING_SIGNATURES/COMMITTING/COMMITTED/REJECTED alongside the existing NOT_APPLICABLE/AWAITING_ECONOMIC_EXECUTION. `AgreementSnapshot` canonicalization moved to real RFC 8785 JCS (`io.github.erdtman:java-json-canonicalization`, format `STIR-AGREEMENT-JCS-1`, schemaVersion 2). New permissions: `stir.economic.{read,manage}`.

## 0.2.0-SNAPSHOT

Marketplace MVP: ParticipantProfile (tenant-scoped presence, distinct from IDAX login); Offer/Negotiation/Agreement/AgreementSnapshot on top of Listing. Negotiation is an append-only, alternating-author Offer thread (accept/counter/decline all version-checked, 404 for non-parties, 409 for stale/closed/superseded); accepting freezes one Agreement + one immutable canonical AgreementSnapshot (own compact sorted-key JSON canonicalizer + SHA-256, not a general JCS library) with `economicPhase=AWAITING_ECONOMIC_EXECUTION` - no osTRIS call happens yet. Listing read paths now include the owner's ParticipantProfile.displayName; write paths are unchanged. Same tenant-only forced-RLS + explicit server-side party/ownership pattern as 0.1's Listing on every new table (`V2__marketplace.sql`). New permissions: `stir.participants.{read,update}`, `stir.negotiations.{read,create,update}`, `stir.agreements.read`.

## 0.1.0-SNAPSHOT

Initial public marketplace foundation; development preview.
