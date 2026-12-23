
## [0.43.1] - 2026-12-23

### Documentation

- docs: use one unkeyed registration call for v1 and v2 in the issuance example ([#214](https://github.com/dnsid-ai/dnsid-ts/pull/214))
- docs: share the v1 and v2 issuance flow in the registry example ([#217](https://github.com/dnsid-ai/dnsid-ts/pull/217))


## [0.43.0] - 2026-12-16

### Features

- feat(sdk)!: move Foundry workflows and deployment configuration to Known ([#211](https://github.com/dnsid-ai/dnsid-ts/pull/211))

### Other

- perf(protocol): fetch the C2SP bundle alongside runtime keys after signature verification ([#213](https://github.com/dnsid-ai/dnsid-ts/pull/213))


## [0.42.0] - 2026-12-16

### Documentation

- docs: correct Google Cloud KMS support in the TypeScript SDK reference ([#208](https://github.com/dnsid-ai/dnsid-ts/pull/208))

### Features

- feat(sdk): expose loadDocument for decoded deployment configuration ([#210](https://github.com/dnsid-ai/dnsid-ts/pull/210))


## [0.41.0] - 2026-12-15

**[Upgrade guide](https://github.com/dnsid-ai/dnsid-ts/blob/main/UPGRADING-0.41.0.md)** — Check AWS key IDs and finish pending rotations before upgrading.

### Bug Fixes

- fix(key-aws)!: use RFC 7638 thumbprint kids and validate managed Live registration ([#202](https://github.com/dnsid-ai/dnsid-ts/pull/202))
- fix(foundry): reopen AWS rotation state and preserve singleton trust bindings ([#205](https://github.com/dnsid-ai/dnsid-ts/pull/205))

### Chores

- chore(deps): update SDK and build dependencies and group Dependabot updates ([#203](https://github.com/dnsid-ai/dnsid-ts/pull/203))
- chore(deps): update eight npm dependencies and separate major upgrades ([#204](https://github.com/dnsid-ai/dnsid-ts/pull/204))
- chore: correct dependency notices and 0.41.0 release notes ([#207](https://github.com/dnsid-ai/dnsid-ts/pull/207))

### Documentation

- docs: document safe upgrades to v0.41.0 and key recovery precautions ([#206](https://github.com/dnsid-ai/dnsid-ts/pull/206))

### Features

- feat(foundry)!: retire the Live registration nonce/proof exchange ([#179](https://github.com/dnsid-ai/dnsid-ts/pull/179))
- feat(foundry): add id.rotate() for E7 operational key rotation ([#184](https://github.com/dnsid-ai/dnsid-ts/pull/184))
- feat!: support C2SP trust catalogs and opt-in advertised log discovery ([#197](https://github.com/dnsid-ai/dnsid-ts/pull/197))
- feat(registry)!: support named Live convergence and create-time ISSUANCE ([#198](https://github.com/dnsid-ai/dnsid-ts/pull/198))
- feat(oidc)!: add RFC 9449 DPoP proofs and opt-in OIDC token binding. `verifyOIDCToken` now rejects tokens with any `cnf` claim ([#199](https://github.com/dnsid-ai/dnsid-ts/pull/199))
- feat(foundry): default to managed log trust when omitted ([#196](https://github.com/dnsid-ai/dnsid-ts/pull/196))


## [0.40.2] - 2026-12-09

### Bug Fixes

- fix: align verification and managed recovery with compliance design ([#190](https://github.com/dnsid-ai/dnsid-ts/pull/190))
- fix(sdk): preserve recovery keys for managed registry clients ([#192](https://github.com/dnsid-ai/dnsid-ts/pull/192))


## [0.40.1] - 2026-12-08

### Documentation

- docs: add v1 and v2 registry issuance example ([#188](https://github.com/dnsid-ai/dnsid-ts/pull/188))


## [0.40.0] - 2026-12-07

### Bug Fixes

- fix: reuse fresh lifecycle snapshot for non-revocation ([#180](https://github.com/dnsid-ai/dnsid-ts/pull/180))
- fix(registry): follow the settled v2 contract ([#187](https://github.com/dnsid-ai/dnsid-ts/pull/187))

### Features

- feat(registry)!: open server api ([#185](https://github.com/dnsid-ai/dnsid-ts/pull/185))

### Testing

- test: add pinned registry server compatibility checks ([#186](https://github.com/dnsid-ai/dnsid-ts/pull/186))


## [0.39.0] - 2026-12-02

### Bug Fixes

- fix: compare hosts in canonical form and apply the DNS length limit to gi ([#170](https://github.com/dnsid-ai/dnsid-ts/pull/170))

### Features

- feat!: browser-only verification with DoH, browser fetchers, and nullable tlsCert ([#177](https://github.com/dnsid-ai/dnsid-ts/pull/177))


## [0.38.0] - 2026-11-24

### Bug Fixes

- fix: check the IPv4 address inside well-known NAT64 addresses in the SSRF guard ([#167](https://github.com/dnsid-ai/dnsid-ts/pull/167))
- fix: support alternate registry lifecycle responses ([#171](https://github.com/dnsid-ai/dnsid-ts/pull/171))
- fix: preserve migration notes and correct release references ([#172](https://github.com/dnsid-ai/dnsid-ts/pull/172))

### Features

- feat: add the Known logs to the managed verification catalog ([#160](https://github.com/dnsid-ai/dnsid-ts/pull/160))
- feat!: **breaking** Web Bot Auth draft-01; upgrade signers and verifiers together (incompatible with 0.37). Removes `signatureAgent.type` and `SignatureAgentType`; changes Signature-Agent, directory URLs, and JWK `alg` rules. See the [draft-00 migration guide](https://github.com/dnsid-ai/dnsid-ts/blob/main/packages/web-bot-auth/README.md#upgrade-from-draft-00) ([#169](https://github.com/dnsid-ai/dnsid-ts/pull/169))

### Other

- Support policyViolation revocation reason ([#161](https://github.com/dnsid-ai/dnsid-ts/pull/161))
- Single-cloud multi-region operational keys (Known Foundry #61) ([#163](https://github.com/dnsid-ai/dnsid-ts/pull/163))


## [0.37.0] - 2026-11-11

### Features

- feat: trust new stream-bundle keys and add the staging log to the managed catalog ([#157](https://github.com/dnsid-ai/dnsid-ts/pull/157))


## [0.36.0] - 2026-11-11

### Bug Fixes

- fix(foundry): finish missing-key and private helper review fixes ([#156](https://github.com/dnsid-ai/dnsid-ts/pull/156))

### Features

- Feat/known foundry create ([#151](https://github.com/dnsid-ai/dnsid-ts/pull/151))
- feat: explicit AWS/GCP KMS-first operational key setup (#58) ([#152](https://github.com/dnsid-ai/dnsid-ts/pull/152))
- feat: trust dnsid-dev's secret-held stream-bundle key ([#154](https://github.com/dnsid-ai/dnsid-ts/pull/154))


## [0.35.0] - 2026-11-06

### Bug Fixes

- fix: omit blank deployment key-source strings ([#139](https://github.com/dnsid-ai/dnsid-ts/pull/139))
- fix(security): address PR 139 scan findings ([#141](https://github.com/dnsid-ai/dnsid-ts/pull/141))
- fix: mock unavailable GCP provider in config loading test ([#149](https://github.com/dnsid-ai/dnsid-ts/pull/149))

### Features

- feat(key-gcp): optional Google Cloud KMS Ed25519 provider ([#142](https://github.com/dnsid-ai/dnsid-ts/pull/142))

### Other

- log-c2sp-tlog: load the Node transport on first use ([#143](https://github.com/dnsid-ai/dnsid-ts/pull/143))
- http-signatures: bound the body when signing requests ([#144](https://github.com/dnsid-ai/dnsid-ts/pull/144))

### Testing

- test: guard local operational key startup warnings (#57) ([#148](https://github.com/dnsid-ai/dnsid-ts/pull/148))


## [0.34.0] - 2026-10-29

### Bug Fixes

- fix(c2sp): fail closed on excessive JSON nesting (DEV-035) ([#135](https://github.com/dnsid-ai/dnsid-ts/pull/135))
- fix(verification): report revoked status instead of HTTP failures ([#137](https://github.com/dnsid-ai/dnsid-ts/pull/137))

### Features

- feat(c2sp-tlog): verify recursive migration histories ([#136](https://github.com/dnsid-ai/dnsid-ts/pull/136))

### Other

- Pin shared security workflow to v1.4.0 and enable codeql-actions ([#133](https://github.com/dnsid-ai/dnsid-ts/pull/133))


## [0.33.0] - 2026-10-28

### Bug Fixes

- fix(registry): retry 5xx prepared-event submissions with the same bytes ([#131](https://github.com/dnsid-ai/dnsid-ts/pull/131))
- fix: observe late transport rejections in negotiated fetch ([#132](https://github.com/dnsid-ai/dnsid-ts/pull/132))

### Chores

- ci(security): bump shared workflow to v1.3.0; consolidate CodeQL ([#124](https://github.com/dnsid-ai/dnsid-ts/pull/124))

### Features

- feat!: negotiated RFC 9421 response signatures, node:http response-signing middleware, and a default HTTP content bound raised from 1 MiB to 8 MiB ([#125](https://github.com/dnsid-ai/dnsid-ts/pull/125))


## [0.32.0] - 2026-10-27

### Bug Fixes

- fix!: verify log reads and persist managed rotation recovery ([#111](https://github.com/dnsid-ai/dnsid-ts/pull/111))
- fix: update vulnerable A2A transitive dependencies ([#119](https://github.com/dnsid-ai/dnsid-ts/pull/119))
- fix: reject small-order Ed25519 keys and oversized P-256 coordinates ([#117](https://github.com/dnsid-ai/dnsid-ts/pull/117))
- fix: reject BOM-prefixed C2SP entries and non-RFC https URIs in TXT records ([#114](https://github.com/dnsid-ai/dnsid-ts/pull/114))
- fix: reject a root dot in the ku and ek hosts ([#116](https://github.com/dnsid-ai/dnsid-ts/pull/116))
- fix: reject non-LDH and reserved-hyphen labels in normalizeFQDN ([#115](https://github.com/dnsid-ai/dnsid-ts/pull/115))

### Chores

- chore: standardize legal entity naming ([#113](https://github.com/dnsid-ai/dnsid-ts/pull/113))
- ci(security): pin shared workflow to v1.2.0 and drop duplicate lint/test ([#121](https://github.com/dnsid-ai/dnsid-ts/pull/121))
- refactor: remove prepared-event log reference header dependency ([#123](https://github.com/dnsid-ai/dnsid-ts/pull/123))

### Features

- feat(log-c2sp-tlog): verify checkpoint consistency with hash tiles ([#122](https://github.com/dnsid-ai/dnsid-ts/pull/122))


## [0.31.0] - 2026-10-21

### Bug Fixes

- fix!: require patched Node.js releases for emSign compromise ([#108](https://github.com/dnsid-ai/dnsid-ts/pull/108))

### Chores

- chore(deps-dev): bump @types/node from 26.6.2 to 26.6.5 ([#87](https://github.com/dnsid-ai/dnsid-ts/pull/87))
- chore(deps): bump taiki-e/install-action from 2.87.13 to 2.87.28 ([#106](https://github.com/dnsid-ai/dnsid-ts/pull/106))


## [0.30.0] - 2026-10-20

### Bug Fixes

- fix(sdk)!: validate managed recovery and onboarding bindings ([#85](https://github.com/dnsid-ai/dnsid-ts/pull/85))

### Chores

- ci: track main for SDK compliance workflow ([#103](https://github.com/dnsid-ai/dnsid-ts/pull/103))


## [0.29.0] - 2026-10-19

### Bug Fixes

- fix!: enforce checkpoint continuity and trusted storage contracts ([#98](https://github.com/dnsid-ai/dnsid-ts/pull/98))
- fix: classify missing identity records as RecordNotFound ([#100](https://github.com/dnsid-ai/dnsid-ts/pull/100))
- fix: classify checkpoint contract changes as breaking for releases ([#101](https://github.com/dnsid-ai/dnsid-ts/pull/101))

### Chores

- ci: add security scanning via shared github-actions workflow ([#81](https://github.com/dnsid-ai/dnsid-ts/pull/81))


## [0.28.0] - 2026-10-16

### Features

- feat(web-bot-auth): align with published WG draft 00 ([#94](https://github.com/dnsid-ai/dnsid-ts/pull/94))
- feat(web-bot-auth): harden directory timing and key refresh ([#96](https://github.com/dnsid-ai/dnsid-ts/pull/96))
- feat: add the partner log to the managed verification catalog ([#48](https://github.com/dnsid-ai/dnsid-ts/pull/48))


## [0.27.0] - 2026-10-14

### Bug Fixes

- fix(protocol): preserve parsed empty optional TXT tags ([#83](https://github.com/dnsid-ai/dnsid-ts/pull/83))

### Features

- feat(web-bot-auth): verify DNSid requests and signed directories ([#86](https://github.com/dnsid-ai/dnsid-ts/pull/86))


## [0.26.0] - 2026-10-12

### Documentation

- docs: add trust policy setup example ([#80](https://github.com/dnsid-ai/dnsid-ts/pull/80))

### Features

- feat: registry client options ([#76](https://github.com/dnsid-ai/dnsid-ts/pull/76))


## [0.25.0] - 2026-10-07

### Chores

- chore(deps): bump brace-expansion from 5.0.9 to 5.0.12 ([#66](https://github.com/dnsid-ai/dnsid-ts/pull/66))
- chore(deps): bump markdown-it from 14.3.0 to 14.3.2 ([#67](https://github.com/dnsid-ai/dnsid-ts/pull/67))
- chore(deps): bump source-map-js from 1.2.1 to 1.2.2 ([#74](https://github.com/dnsid-ai/dnsid-ts/pull/74))
- chore(deps): bump undici from 8.10.2 to 8.11.0 ([#60](https://github.com/dnsid-ai/dnsid-ts/pull/60))
- chore(deps): bump jose from 6.2.10 to 6.2.12 ([#58](https://github.com/dnsid-ai/dnsid-ts/pull/58))
- chore(deps-dev): bump tsx from 4.23.13 to 4.23.15 ([#57](https://github.com/dnsid-ai/dnsid-ts/pull/57))

### Features

- feat(registry): support unified registration and publication snapshots ([#72](https://github.com/dnsid-ai/dnsid-ts/pull/72))


## [0.24.2] - 2026-09-30

### Bug Fixes

- fix: run A2A example with short local .test domains ([#64](https://github.com/dnsid-ai/dnsid-ts/pull/64))


## [0.24.1] - 2026-09-29

### Bug Fixes

- fix: use a dns resolver that provides ttl ([#52](https://github.com/dnsid-ai/dnsid-ts/pull/52))

### Chores

- chore(deps): bump structured-headers from 2.0.3 to 2.1.0 ([#29](https://github.com/dnsid-ai/dnsid-ts/pull/29))
- chore(deps): bump ip-address from 10.4.0 to 10.7.2 ([#51](https://github.com/dnsid-ai/dnsid-ts/pull/51))
- chore(deps): bump @aws-sdk/client-kms from 3.1124.0 to 3.1137.0 ([#33](https://github.com/dnsid-ai/dnsid-ts/pull/33))
- chore(deps): bump github/codeql-action/analyze ([#36](https://github.com/dnsid-ai/dnsid-ts/pull/36))
- chore(deps): bump github/codeql-action/init ([#34](https://github.com/dnsid-ai/dnsid-ts/pull/34))
- chore(deps): bump anchore/sbom-action ([#37](https://github.com/dnsid-ai/dnsid-ts/pull/37))
- chore(deps): bump taiki-e/install-action from 2.87.8 to 2.87.13 ([#38](https://github.com/dnsid-ai/dnsid-ts/pull/38))
- chore(deps): bump github/codeql-action/autobuild ([#35](https://github.com/dnsid-ai/dnsid-ts/pull/35))
- chore(deps-dev): bump typedoc-plugin-markdown from 4.12.0 to 4.13.0 ([#31](https://github.com/dnsid-ai/dnsid-ts/pull/31))
- chore(deps-dev): bump @types/node from 26.5.0 to 26.6.2 ([#32](https://github.com/dnsid-ai/dnsid-ts/pull/32))


## [0.24.0] - 2026-09-28

### Features

- feat!: re-pin the managed production trust entry to the new log.dnsid.ai keys ([#49](https://github.com/dnsid-ai/dnsid-ts/pull/49))


## [0.23.1] - 2026-09-25

### Bug Fixes

- fix: pin current development C2SP log trust ([#44](https://github.com/dnsid-ai/dnsid-ts/pull/44))

### Documentation

- docs: correct tlog guidance and refresh API reference ([#46](https://github.com/dnsid-ai/dnsid-ts/pull/46))


## [0.23.0] - 2026-09-24

### Bug Fixes

- fix(ci): pin compliance workflow and stop inheriting secrets ([#41](https://github.com/dnsid-ai/dnsid-ts/pull/41))

### Chores

- security: reject URL syntax and IP literals in FQDNs ([#42](https://github.com/dnsid-ai/dnsid-ts/pull/42))

### Features

- feat(sdk): configuration loading per design 12 ([#40](https://github.com/dnsid-ai/dnsid-ts/pull/40))


## [0.22.0] - 2026-09-23

### Features

- feat(transport)!: rename allowedUnsafeHosts to privateAddressHosts ([#28](https://github.com/dnsid-ai/dnsid-ts/pull/28))

## [unreleased]

### Features

- [**breaking**] sdk: configuration loading follows SDK design 12 (loaders parse; constructors default). `@dnsid-ai/sdk/node` adds `loadEnvironment`, `loadFile`, `loadCliDirectory`, `mergeLoadedConfig`, `constructIdentityManager`, `createNodeIdentityManagerFromEnvironment`, `createNodeIdentityManagerFromFile`, and `createRegistryClientFromEnvironment`. Removed `configFromEnvironment`, `dnsidEnvironmentVariables`, `registryClientOptionsFromEnvironment`, `LocalKeyProvider.fromEnvironment`, and `keyStorePathFromEnvironment` (with its `DNSID_KEY_STORE_PATH`/`DNSID_KEYSTORE_PATH` aliases).
- [**breaking**] sdk: loaders no longer substitute a `noop:0` log reference or derive `statusUrl` from a registry URL; a local identity needs `DNSID_LOG_REF` and `DNSID_STATUS_URL` (or the persisted CLI values) or construction fails with `ArgumentError`.
- [**breaking**] sdk: `createNodeIdentityManagerFromDnsid()` with no directory reads `~/.dnsid` and no longer consults `DNSID_CONFIG_DIR`. Under `dnsid local run` use `createNodeIdentityManagerFromEnvironment()`, which takes keys from `DNSID_CONFIG_DIR`.
- [**breaking**] sdk: `DNSID_API_KEY` is no longer returned in `LoadedConfig` or merged configuration; `createRegistryClientFromEnvironment()` reads the secret directly.
- sdk: `loadFile()` rejects unknown and mistyped nested `dnsid` members before construction, while leaving semantic validation and defaults to the constructor.
- sdk: new variables `DNSID_PUBLISH_PROFILE`, `DNSID_CAPABILITIES_URL`, `DNSID_LOG_POLICY_URL`, `DNSID_LOG_POLICY_FILE`, `DNSID_LOG_TRUST_PROFILE_FILE`, `DNSID_CONFIG_DIR`; `DNSID_PUBLIC_URL`, `DNSID_AGENT_PORT`, `DNSID_AGENT_NAME` are no longer read by the SDK.
- [**breaking**] transport: rename `allowedUnsafeHosts` to `privateAddressHosts` (no alias) on `TransportConfig`, `HTTPSFetchOptions`, and `SsrfSafeFetchOptions`
- [**breaking**] transport: `.test` names are no longer implicitly allowed to resolve to loopback/private addresses; configure `privateAddressHosts: ['.test']`
- transport: `privateAddressHosts` accepts leading-dot suffix entries (`.test` matches `test` and every name beneath it, label-bounded, case-insensitive); IP-literal URLs are never exempted; entries are validated with `ArgumentError` at construction
- sdk: `loadEnvironment` reads `DNSID_PRIVATE_HOSTS` (comma-separated) into `transport.privateAddressHosts`
- [**breaking**] protocol/registry: `IdentityManager.verifyPublicationEvidence` is no longer part of the published typings (`stripInternal`); `awaitRegistryManagedPublication` takes an `IdentityManager` and `RegistryPublicationVerifier` is no longer exported

## [0.21.0] - 2026-09-22

### Chores

- ci: stage npm releases for 2FA approval instead of direct publish ([#24](https://github.com/dnsid-ai/dnsid-ts/pull/24))
- ci: drop accept-unsigned from readiness caller — npm provenance is live (0.20.2) ([#26](https://github.com/dnsid-ai/dnsid-ts/pull/26))

### Features

- feat: verify against a private registry such as dnsid local ([#27](https://github.com/dnsid-ai/dnsid-ts/pull/27))


## [0.20.2] - 2026-09-22

### Chores

- chore: normalize repository.url to git+https (npm pkg fix) ([#22](https://github.com/dnsid-ai/dnsid-ts/pull/22))


## [0.20.1] - 2026-09-21

### Other

- registry: accept sandbox environment in agent registration ([#18](https://github.com/dnsid-ai/dnsid-ts/pull/18))


## [0.20.0] - 2026-09-21

### Bug Fixes

- fix: rename packages ([#8](https://github.com/dnsid-ai/dnsid-ts/pull/8))

### Chores

- Bump @a2a-js/sdk from 1.0.1 to 1.1.0 ([#1](https://github.com/dnsid-ai/dnsid-ts/pull/1))
- Bump vitest from 4.1.11 to 5.0.0 ([#2](https://github.com/dnsid-ai/dnsid-ts/pull/2))
- Bump undici from 8.9.0 to 8.10.2 ([#3](https://github.com/dnsid-ai/dnsid-ts/pull/3))
- Bump tsx from 4.23.5 to 4.23.13 ([#5](https://github.com/dnsid-ai/dnsid-ts/pull/5))
- ci: sign release PR commits via GitHub API ([#10](https://github.com/dnsid-ai/dnsid-ts/pull/10))
- ci: sign regenerated-docs commits via GitHub API ([#12](https://github.com/dnsid-ai/dnsid-ts/pull/12))
- Chore/public release cleanup ([#15](https://github.com/dnsid-ai/dnsid-ts/pull/15))

### Documentation

- docs: describe registration positively ([#14](https://github.com/dnsid-ai/dnsid-ts/pull/14))

### Features

- feat(transport): allowedUnsafeHosts on fetchJson ([#6](https://github.com/dnsid-ai/dnsid-ts/pull/6))
- Add release-readiness check from dnsid-sdk-compliance ([#9](https://github.com/dnsid-ai/dnsid-ts/pull/9))

### Other

- perf(protocol): run post-sg identity and status work concurrently ([#11](https://github.com/dnsid-ai/dnsid-ts/pull/11))
- registry: default registration environment to production ([#13](https://github.com/dnsid-ai/dnsid-ts/pull/13))
- examples(validate-domain): support the local registry via dnsid local env ([#17](https://github.com/dnsid-ai/dnsid-ts/pull/17))


## [0.19.1] - 2026-09-15

### Chores

- chore: add copyright line to NOTICE header ([#239](https://github.com/dnsid-ai/dnsid-ts/pull/239))

### Other

- build(deps): bump @noble/hashes from 2.2.0 to 2.4.0 ([#240](https://github.com/dnsid-ai/dnsid-ts/pull/240))

### Testing

- test: cover delegated-agent acceptance and observable dnsServer plumbing ([#287](https://github.com/dnsid-ai/dnsid-ts/pull/287))


## [0.19.0] - 2026-09-15

### Bug Fixes

- fix(transport): disable caching for unknown DNS TXT TTLs ([#279](https://github.com/dnsid-ai/dnsid-ts/pull/279))
- fix(core): classify missing DNS identity records as resolution failures ([#281](https://github.com/dnsid-ai/dnsid-ts/pull/281))
- fix(registry)!: require replay keys and expose registration recovery details ([#280](https://github.com/dnsid-ai/dnsid-ts/pull/280))
- fix(sdk): persist local key stores atomically with durable backups ([#278](https://github.com/dnsid-ai/dnsid-ts/pull/278))
- fix: name generated keys by their RFC 7638 thumbprint ([#282](https://github.com/dnsid-ai/dnsid-ts/pull/282))
- fix(transport): never resume TLS sessions on protocol fetches ([#284](https://github.com/dnsid-ai/dnsid-ts/pull/284))

### Features

- feat!: consolidate DnsidConfig and add counterparty acceptance ([#286](https://github.com/dnsid-ai/dnsid-ts/pull/286))

### Other

- build(deps): bump taiki-e/install-action from 2.86.2 to 2.87.8 ([#285](https://github.com/dnsid-ai/dnsid-ts/pull/285))
- build(deps-dev): bump vitest from 4.1.10 to 4.1.11 ([#269](https://github.com/dnsid-ai/dnsid-ts/pull/269))
- build(deps): bump qs from 6.15.3 to 6.16.0 ([#261](https://github.com/dnsid-ai/dnsid-ts/pull/261))
- build(deps): bump jose from 6.2.7 to 6.2.10 ([#244](https://github.com/dnsid-ai/dnsid-ts/pull/244))
- build(deps): bump @aws-sdk/client-kms from 3.1101.0 to 3.1124.0 ([#243](https://github.com/dnsid-ai/dnsid-ts/pull/243))
- build(deps-dev): bump @types/node from 26.1.2 to 26.5.0 ([#242](https://github.com/dnsid-ai/dnsid-ts/pull/242))
- build(deps): bump express-rate-limit from 8.6.0 to 8.7.0 ([#241](https://github.com/dnsid-ai/dnsid-ts/pull/241))


## [0.18.0] - 2026-09-09

### Bug Fixes

- fix(registry): harden public key boundaries ([#264](https://github.com/dnsid-ai/dnsid-ts/pull/264))
- fix: align verification and C2SP design contracts ([#267](https://github.com/dnsid-ai/dnsid-ts/pull/267))


## [0.17.0] - 2026-09-03

### Bug Fixes

- fix: exact 500 errors ([#256](https://github.com/dnsid-ai/dnsid-ts/pull/256))
- fix: return logged state evidence ([#257](https://github.com/dnsid-ai/dnsid-ts/pull/257))
- fix(c2sp): return evidence for migrated histories ([#260](https://github.com/dnsid-ai/dnsid-ts/pull/260))
- fix(registry): align client with live API ([#262](https://github.com/dnsid-ai/dnsid-ts/pull/262))

### Features

- Add security baseline config ([#252](https://github.com/dnsid-ai/dnsid-ts/pull/252))
- feat: add C2SP tlog trust profiles ([#253](https://github.com/dnsid-ai/dnsid-ts/pull/253))
- feat: support direct C2SP bundle verifier keys ([#259](https://github.com/dnsid-ai/dnsid-ts/pull/259))
- feat: add production stream bundle trust profile ([#263](https://github.com/dnsid-ai/dnsid-ts/pull/263))

### Other

- perf: coalesce same-domain verification ([#250](https://github.com/dnsid-ai/dnsid-ts/pull/250))
- perf: prefer C2SP stream bundles for verification ([#255](https://github.com/dnsid-ai/dnsid-ts/pull/255))


## [0.16.0] - 2026-08-24

### Bug Fixes

- fix(deps): resolve Dependabot alerts for nanoid and esbuild ([#235](https://github.com/dnsid-ai/dnsid-ts/pull/235))
- fix(examples): point validate-domain at a live sandbox domain ([#236](https://github.com/dnsid-ai/dnsid-ts/pull/236))
- fix: trust testnet log policy URL from environment ([#248](https://github.com/dnsid-ai/dnsid-ts/pull/248))
- fix governance validation and logchk support ([#249](https://github.com/dnsid-ai/dnsid-ts/pull/249))

### Chores

- ci: call the compliance suite from its standalone repo ([#237](https://github.com/dnsid-ai/dnsid-ts/pull/237))
- chore: point CODEOWNERS at the sdk-maintainers team ([#238](https://github.com/dnsid-ai/dnsid-ts/pull/238))

### Documentation

- Document SDK security operations ([#228](https://github.com/dnsid-ai/dnsid-ts/pull/228))

### Features

- feat: add c2sp-tlog verification registry ([#246](https://github.com/dnsid-ai/dnsid-ts/pull/246))

### Other

- build(deps): bump taiki-e/install-action from 2.85.2 to 2.85.7 ([#233](https://github.com/dnsid-ai/dnsid-ts/pull/233))
- build(deps): bump @aws-sdk/client-kms from 3.1096.0 to 3.1101.0 ([#232](https://github.com/dnsid-ai/dnsid-ts/pull/232))
- build(deps-dev): bump tsx from 4.23.1 to 4.23.5 ([#231](https://github.com/dnsid-ai/dnsid-ts/pull/231))
- build(deps): bump jose from 6.2.4 to 6.2.7 ([#230](https://github.com/dnsid-ai/dnsid-ts/pull/230))
- build(deps-dev): bump @types/node from 26.1.1 to 26.1.2 ([#229](https://github.com/dnsid-ai/dnsid-ts/pull/229))
- build(deps): bump taiki-e/install-action from 2.85.7 to 2.86.2 ([#247](https://github.com/dnsid-ai/dnsid-ts/pull/247))


## [0.15.0] - 2026-08-07

### Chores

- ci: auto-regenerate reference docs on PR branches ([#223](https://github.com/dnsid-ai/dnsid-ts/pull/223))
- chore: add NOTICE ([#225](https://github.com/dnsid-ai/dnsid-ts/pull/225))

### Features

- feat!: add revoke ops ([#227](https://github.com/dnsid-ai/dnsid-ts/pull/227))


## [0.14.0] - 2026-08-07

### Bug Fixes

- fix: align HTTP signatures with corrected profile ([#218](https://github.com/dnsid-ai/dnsid-ts/pull/218))
- fix: a2a example ([#221](https://github.com/dnsid-ai/dnsid-ts/pull/221))

### Chores

- chore: mark root jose dependency as development-only ([#220](https://github.com/dnsid-ai/dnsid-ts/pull/220))

### Features

- feat: add dashboard to show a2a process ([#222](https://github.com/dnsid-ai/dnsid-ts/pull/222))

### Other

- build(deps): bump brace-expansion from 5.0.8 to 5.0.9 ([#211](https://github.com/dnsid-ai/dnsid-ts/pull/211))
- build(deps): bump postcss from 8.5.20 to 8.5.25 ([#210](https://github.com/dnsid-ai/dnsid-ts/pull/210))
- build(deps): bump taiki-e/install-action from 2.84.0 to 2.85.2 ([#204](https://github.com/dnsid-ai/dnsid-ts/pull/204))
- build(deps): bump jose from 6.2.3 to 6.2.4 ([#202](https://github.com/dnsid-ai/dnsid-ts/pull/202))
- build(deps): bump @a2a-js/sdk from 1.0.0-beta.0 to 1.0.1 ([#201](https://github.com/dnsid-ai/dnsid-ts/pull/201))
- build(deps): bump @aws-sdk/client-kms from 3.1092.0 to 3.1096.0 ([#200](https://github.com/dnsid-ai/dnsid-ts/pull/200))


## [0.13.0] - 2026-08-04

### Bug Fixes

- fix: load authoritative publication configuration ([#217](https://github.com/dnsid-ai/dnsid-ts/pull/217))

### Features

- feat(sdk)!: remove dnsid-testts binary ([#216](https://github.com/dnsid-ai/dnsid-ts/pull/216))
- feat: prepare for public release ([#207](https://github.com/dnsid-ai/dnsid-ts/pull/207))

### Other

- build(deps): bump undici from 8.7.0 to 8.9.0 ([#203](https://github.com/dnsid-ai/dnsid-ts/pull/203))
- build(deps): bump ip-address from 10.2.0 to 10.4.0 ([#214](https://github.com/dnsid-ai/dnsid-ts/pull/214))


## [0.12.0] - 2026-08-03

### Features

- feat: parity registration verifier ([#208](https://github.com/dnsid-ai/dnsid-ts/pull/208))


## [0.11.1] - 2026-08-03

### Bug Fixes

- fix: make package browser safe ([#206](https://github.com/dnsid-ai/dnsid-ts/pull/206))

### Chores

- chore: harden public release surface ([#199](https://github.com/dnsid-ai/dnsid-ts/pull/199))


## [0.11.0] - 2026-07-31

### Bug Fixes

- fix: align c2sp lifecycle semantics ([#196](https://github.com/dnsid-ai/dnsid-ts/pull/196))
- fix: add local key provider support for es256 ([#197](https://github.com/dnsid-ai/dnsid-ts/pull/197))
- Fix/secure managed issuance ([#198](https://github.com/dnsid-ai/dnsid-ts/pull/198))

### Documentation

- docs: harmonize reference nav with the Go/Python naming and nest kind pages ([#193](https://github.com/dnsid-ai/dnsid-ts/pull/193))

### Features

- feat: expose SDK conformance metadata ([#195](https://github.com/dnsid-ai/dnsid-ts/pull/195))

### Other

- build(deps): bump taiki-e/install-action from 2.83.2 to 2.84.0 ([#181](https://github.com/dnsid-ai/dnsid-ts/pull/181))
- build(deps): bump actions/checkout from 7.0.0 to 7.0.1 ([#180](https://github.com/dnsid-ai/dnsid-ts/pull/180))
- build(deps): bump @aws-sdk/client-kms from 3.1086.0 to 3.1092.0 ([#179](https://github.com/dnsid-ai/dnsid-ts/pull/179))
- build(deps): bump structured-headers from 2.0.2 to 2.0.3 ([#178](https://github.com/dnsid-ai/dnsid-ts/pull/178))
- build(deps): bump express-rate-limit from 8.5.2 to 8.6.0 ([#177](https://github.com/dnsid-ai/dnsid-ts/pull/177))
- build(deps-dev): bump @types/node from 25.9.4 to 26.1.1 ([#161](https://github.com/dnsid-ai/dnsid-ts/pull/161))


## [0.10.0] - 2026-07-29

### Bug Fixes

- fix!: align DNSSEC verification policy ([#189](https://github.com/dnsid-ai/dnsid-ts/pull/189))
- fix: bugs identified during compliance testing ([#191](https://github.com/dnsid-ai/dnsid-ts/pull/191))

### Chores

- ci: grant compliance workflow permissions ([#190](https://github.com/dnsid-ai/dnsid-ts/pull/190))

### Documentation

- docs: TSDoc coverage, TypeDoc reference pipeline, READMEs, and examples ([#187](https://github.com/dnsid-ai/dnsid-ts/pull/187))
- docs: split oversized reference pages by member kind ([#192](https://github.com/dnsid-ai/dnsid-ts/pull/192))


## [0.9.0] - 2026-07-28

### Features

- feat: enforce strict lifecycle state machine ([#185](https://github.com/dnsid-ai/dnsid-ts/pull/185))


## [0.8.1] - 2026-07-27

### Bug Fixes

- fix: address outstanding design issues ([#183](https://github.com/dnsid-ai/dnsid-ts/pull/183))


## [0.8.0] - 2026-07-27

### Bug Fixes

- fix: improve verification and lifecycle semantics ([#166](https://github.com/dnsid-ai/dnsid-ts/pull/166))
- fix: align registry lifecycle behavior ([#168](https://github.com/dnsid-ai/dnsid-ts/pull/168))
- fix: various to support tweaked design doc ([#169](https://github.com/dnsid-ai/dnsid-ts/pull/169))
- fix: preserve pre-v1 breaking version bumps ([#182](https://github.com/dnsid-ai/dnsid-ts/pull/182))

### Features

- feat: align to ddoc versioning scheme ([#170](https://github.com/dnsid-ai/dnsid-ts/pull/170))
- feat!: complete SDK design compliance ([#175](https://github.com/dnsid-ai/dnsid-ts/pull/175))

### Other

- build(deps): bump undici from 8.6.0 to 8.7.0 ([#145](https://github.com/dnsid-ai/dnsid-ts/pull/145))
- build(deps-dev): bump tsx from 4.23.0 to 4.23.1 ([#158](https://github.com/dnsid-ai/dnsid-ts/pull/158))
- build(deps-dev): bump vitest from 4.1.9 to 4.1.10 ([#159](https://github.com/dnsid-ai/dnsid-ts/pull/159))
- build(deps): bump @aws-sdk/client-kms from 3.1079.0 to 3.1086.0 ([#160](https://github.com/dnsid-ai/dnsid-ts/pull/160))
- build(deps): bump taiki-e/install-action from 2.82.9 to 2.83.2 ([#162](https://github.com/dnsid-ai/dnsid-ts/pull/162))
- build(deps): bump actions/setup-node from 6.4.0 to 7.0.0 ([#163](https://github.com/dnsid-ai/dnsid-ts/pull/163))


## [0.7.0] - 2026-07-21

### Bug Fixes

- fix: fixes issues with version, sg, and ek/gi validation ([#148](https://github.com/dnsid-ai/dnsid-ts/pull/148))
- fix: several fixes to improve key handling and spec compliance ([#149](https://github.com/dnsid-ai/dnsid-ts/pull/149))
- fix(core): reject malformed lr in DnsIdTxtRecord.validate() ([#151](https://github.com/dnsid-ai/dnsid-ts/pull/151))
- fix: align more with registry and spec ([#150](https://github.com/dnsid-ai/dnsid-ts/pull/150))
- fix: validate() rejects malformed lr values locally ([#140](https://github.com/dnsid-ai/dnsid-ts/pull/140))
- fix: expect line delimited instead of json policy ([#153](https://github.com/dnsid-ai/dnsid-ts/pull/153))
- fix: correct example readme ([#154](https://github.com/dnsid-ai/dnsid-ts/pull/154))
- fix: remove use owner ([#155](https://github.com/dnsid-ai/dnsid-ts/pull/155))
- fix: security fixes for c2sp signing pre checks ([#156](https://github.com/dnsid-ai/dnsid-ts/pull/156))
- fix: mTLS and cache fixes to match design doc ([#157](https://github.com/dnsid-ai/dnsid-ts/pull/157))
- fix: address p0 sdk protocol and sec gaps ([#164](https://github.com/dnsid-ai/dnsid-ts/pull/164))
- fix: improve http signature handling ([#165](https://github.com/dnsid-ai/dnsid-ts/pull/165))

### Chores

- chore: add security policy and ops docs ([#152](https://github.com/dnsid-ai/dnsid-ts/pull/152))

### Documentation

- docs: document signed commit setup ([#135](https://github.com/dnsid-ai/dnsid-ts/pull/135))
- docs(security): publish SECURITY.md and add CodeQL workflow ([#128](https://github.com/dnsid-ai/dnsid-ts/pull/128))

### Features

- feat(core): enforce pairwise ek/ku RFC 7638 thumbprint distinctness ([#105](https://github.com/dnsid-ai/dnsid-ts/pull/105))
- feat: implement ek≠ku JWK thumbprint distinctness check (#105) ([#117](https://github.com/dnsid-ai/dnsid-ts/pull/117))
- feat: add c2sp-tlog support ([#109](https://github.com/dnsid-ai/dnsid-ts/pull/109))
- feat: add a2a example back ([#103](https://github.com/dnsid-ai/dnsid-ts/pull/103))

### Other

- build(deps): bump @aws-sdk/client-kms from 3.1068.0 to 3.1079.0 ([#142](https://github.com/dnsid-ai/dnsid-ts/pull/142))
- build(deps): bump uuid from 14.0.0 to 14.0.1 ([#144](https://github.com/dnsid-ai/dnsid-ts/pull/144))
- build(deps-dev): bump tsx from 4.22.4 to 4.23.0 ([#146](https://github.com/dnsid-ai/dnsid-ts/pull/146))
- build(deps): bump taiki-e/install-action from 2.82.6 to 2.82.9 ([#147](https://github.com/dnsid-ai/dnsid-ts/pull/147))

### Testing

- test: cover dnsid-draft01 version dispatch and EdDSA sg verification (closes #64) ([#141](https://github.com/dnsid-ai/dnsid-ts/pull/141))


## [0.6.0] - 2026-07-09

### Bug Fixes

- fix: verify sg as detached compact JWS against ek key (draft-01) ([#111](https://github.com/dnsid-ai/dnsid-ts/pull/111))
- fix(core): reject cross-profile protocol tags ek/oi as invalid (#116) ([#120](https://github.com/dnsid-ai/dnsid-ts/pull/120))
- fix(core): reject FQDN labels with leading/trailing hyphen (#114) ([#121](https://github.com/dnsid-ai/dnsid-ts/pull/121))

### Features

- feat: implement fl=mtls peer-certificate validation ([#129](https://github.com/dnsid-ai/dnsid-ts/pull/129))
- feat(core): dual-signed ISSUANCE model + concrete bilateral binding check (#106) ([#124](https://github.com/dnsid-ai/dnsid-ts/pull/124))


## [0.5.0] - 2026-07-09

### Bug Fixes

- fix(core): emit v= first in canonical() for cross-SDK sg= verification ([#115](https://github.com/dnsid-ai/dnsid-ts/pull/115))
- fix(core): map UTS46 label separators to '.' in normalizeFQDN (#113) ([#123](https://github.com/dnsid-ai/dnsid-ts/pull/123))

### Features

- feat: dnsid1 support ([#97](https://github.com/dnsid-ai/dnsid-ts/pull/97))

### Other

- build(deps): bump undici from 8.3.0 to 8.6.0 ([#84](https://github.com/dnsid-ai/dnsid-ts/pull/84))
- build(deps): bump taiki-e/install-action from 2.81.8 to 2.82.6 ([#101](https://github.com/dnsid-ai/dnsid-ts/pull/101))
- build(deps-dev): bump @types/node from 25.9.1 to 26.0.1 ([#99](https://github.com/dnsid-ai/dnsid-ts/pull/99))
- build(deps-dev): bump vitest from 4.1.8 to 4.1.9 ([#87](https://github.com/dnsid-ai/dnsid-ts/pull/87))
- build(deps-dev): bump vite from 8.0.12 to 8.1.3 ([#77](https://github.com/dnsid-ai/dnsid-ts/pull/77))
- build(deps): bump actions/checkout from 6.0.3 to 7.0.0 ([#95](https://github.com/dnsid-ai/dnsid-ts/pull/95))
- Type log-derived lifecycle state as AgentStatusState (#108) ([#110](https://github.com/dnsid-ai/dnsid-ts/pull/110))


## [0.4.0] - 2026-06-26

### Bug Fixes

- fix: dont trust pub key will match, rederive it ([#92](https://github.com/dnsid-ai/dnsid-ts/pull/92))

### Features

- feat: allow init from config created by cli tool ([#89](https://github.com/dnsid-ai/dnsid-ts/pull/89))
- feat: Web bot auth support ([#93](https://github.com/dnsid-ai/dnsid-ts/pull/93))


## [0.3.0] - 2026-06-18

### Bug Fixes

- fix: emit v=dnsid-draft-01-20260504 in TXT records ([#82](https://github.com/dnsid-ai/dnsid-ts/pull/82))

### Features

- Add private DNSid evaluation license ([#72](https://github.com/dnsid-ai/dnsid-ts/pull/72))
- feat: add oidc feature ([#76](https://github.com/dnsid-ai/dnsid-ts/pull/76))
- feat: local key example ([#79](https://github.com/dnsid-ai/dnsid-ts/pull/79))
- feat: add dnsid-testts CLI binary to SDK ([#69](https://github.com/dnsid-ai/dnsid-ts/pull/69))
- Add DNSid OIDC token minting API ([#78](https://github.com/dnsid-ai/dnsid-ts/pull/78))
- feat: default server/base URL to https://api.dnsid.ai ([#83](https://github.com/dnsid-ai/dnsid-ts/pull/83))

### Other

- AWS KMS Implementation ([#80](https://github.com/dnsid-ai/dnsid-ts/pull/80))


## [0.2.2] - 2026-06-12

### Bug Fixes

- fix: align TypeScript SDK with deployed DNSid TXT version ([#66](https://github.com/dnsid-ai/dnsid-ts/pull/66))
- fix: Add simple verify domain example ([#71](https://github.com/dnsid-ai/dnsid-ts/pull/71))


## [0.2.1] - 2026-06-11

### Bug Fixes

- fix: make wire behavior conformant ([#54](https://github.com/dnsid-ai/dnsid-ts/pull/54))
- fix: improve tag handling and tests ([#55](https://github.com/dnsid-ai/dnsid-ts/pull/55))
- fix casing ([#56](https://github.com/dnsid-ai/dnsid-ts/pull/56))
- fix: improve transport security checks, add tests ([#57](https://github.com/dnsid-ai/dnsid-ts/pull/57))
- fix: adding retry and cache helpers ([#58](https://github.com/dnsid-ai/dnsid-ts/pull/58))
- fix: update alg handling ([#59](https://github.com/dnsid-ai/dnsid-ts/pull/59))
- fix: add capabilities url, add special transport for testnet ([#60](https://github.com/dnsid-ai/dnsid-ts/pull/60))
- fix: send user agent from node transport ([#65](https://github.com/dnsid-ai/dnsid-ts/pull/65))

### Chores

- ci: pin workflow actions to commit SHAs ([#49](https://github.com/dnsid-ai/dnsid-ts/pull/49))

### Features

- feat: add TypeScript SDK walkthrough ([#62](https://github.com/dnsid-ai/dnsid-ts/pull/62))

### Other

- build(deps-dev): bump tsx from 4.22.3 to 4.22.4 ([#44](https://github.com/dnsid-ai/dnsid-ts/pull/44))
- build(deps-dev): bump vitest from 4.1.7 to 4.1.8 ([#45](https://github.com/dnsid-ai/dnsid-ts/pull/45))
- build(deps): bump actions/checkout from 4.3.1 to 6.0.3 ([#51](https://github.com/dnsid-ai/dnsid-ts/pull/51))
- build(deps): bump actions/setup-node from 4.4.0 to 6.4.0 ([#52](https://github.com/dnsid-ai/dnsid-ts/pull/52))


## [0.2.0] - 2026-06-04

### Bug Fixes

- fix: make example work ([#42](https://github.com/dnsid-ai/dnsid-ts/pull/42))

### Chores

- chore: add todo, fix scope in release ([#43](https://github.com/dnsid-ai/dnsid-ts/pull/43))

### Features

- feat(refactor): refactor and migrate packages ([#40](https://github.com/dnsid-ai/dnsid-ts/pull/40))


## [0.1.1] - 2026-06-02

### Bug Fixes

- fix: patch deviations from design  ([#36](https://github.com/dnsid-ai/dnsid-ts/pull/36))

### Chores

- chore: upgrade uuid to v14 and patch qs DoS vulnerability ([#35](https://github.com/dnsid-ai/dnsid-ts/pull/35))

### Other

- examples: make the a2a example work and add doc for testnet ([#24](https://github.com/dnsid-ai/dnsid-ts/pull/24))
- build(deps-dev): bump @types/node from 25.6.0 to 25.9.0 ([#32](https://github.com/dnsid-ai/dnsid-ts/pull/32))
- build(deps): bump undici from 7.25.0 to 8.3.0 ([#34](https://github.com/dnsid-ai/dnsid-ts/pull/34))
- build(deps-dev): bump tsx from 4.21.0 to 4.22.3 ([#33](https://github.com/dnsid-ai/dnsid-ts/pull/33))
- build(deps-dev): bump vitest from 4.1.5 to 4.1.7 ([#38](https://github.com/dnsid-ai/dnsid-ts/pull/38))
- build(deps-dev): bump @types/node from 25.9.0 to 25.9.1 ([#39](https://github.com/dnsid-ai/dnsid-ts/pull/39))


## [0.1.0] - 2026-05-20

### Bug Fixes

- fix(errors): Add fqdn from claims to errors during verification ([#2](https://github.com/dnsid-ai/dnsid-ts/pull/2))
- fix(config): ensure default token lifetime is not greater than max token lifetime ([#3](https://github.com/dnsid-ai/dnsid-ts/pull/3))
- fix(verify): match verification status casing ([#4](https://github.com/dnsid-ai/dnsid-ts/pull/4))
- fix(verify): match go sdk behavior for key selection ([#5](https://github.com/dnsid-ai/dnsid-ts/pull/5))
- fix(errors): surface signature error instead of network error for rotation case ([#6](https://github.com/dnsid-ai/dnsid-ts/pull/6))
- fix(lifecycle): handle request cancelling better ([#7](https://github.com/dnsid-ai/dnsid-ts/pull/7))
- fix: dont leak errors ([#18](https://github.com/dnsid-ai/dnsid-ts/pull/18))
- fix: update content sig stuff to match spec ([#20](https://github.com/dnsid-ai/dnsid-ts/pull/20))

### Chores

- update readme with changes ([#8](https://github.com/dnsid-ai/dnsid-ts/pull/8))
- sec: dont suggest brand new versions of packages ([#19](https://github.com/dnsid-ai/dnsid-ts/pull/19))

### Features

- feat(sign): refactor key provider to signer pattern ([#1](https://github.com/dnsid-ai/dnsid-ts/pull/1))
- add arch file, cleanup ([#9](https://github.com/dnsid-ai/dnsid-ts/pull/9))
- Add versioning/release workflows to dnsid-ts (mirror dnsid-go) ([#25](https://github.com/dnsid-ai/dnsid-ts/pull/25))

### Other

- create a better a2a example ([#10](https://github.com/dnsid-ai/dnsid-ts/pull/10))
- rewrite ([#11](https://github.com/dnsid-ai/dnsid-ts/pull/11))
- Enable Dependabot updates and add a baseline TypeScript compile CI workflow ([#13](https://github.com/dnsid-ai/dnsid-ts/pull/13))
- Initial implementation based on design doc ([#12](https://github.com/dnsid-ai/dnsid-ts/pull/12))
- build(deps-dev): bump @types/node from 22.19.17 to 25.6.0 ([#23](https://github.com/dnsid-ai/dnsid-ts/pull/23))
- build(deps-dev): bump vitest from 2.1.9 to 4.1.5 ([#22](https://github.com/dnsid-ai/dnsid-ts/pull/22))

# Changelog
