# GoreeCloud Identity — distribution rights and branding gates

| Document control | Value |
| --- | --- |
| Internal document revision | rev.11 |
| External document version | 0.1 (development draft) |
| Last edited | 2026-12-23T12:00:00+00:00 |
| Status | Development evidence; redistribution clearance outstanding |
| Owning source | GoreeCloud/identity/docs/DISTRIBUTION-RIGHTS.md |

## Exact qualification baseline

Identity commit `2b9d7efd9bb2ea065f476e424303057b35d57452` passed both mandatory hosted checks in [run 49123591449](https://github.com/GoreeCloud/identity/actions/runs/49123591449), including actual HTTPS website transport and negative transport assertions in embedded and MariaDB fixtures. The distribution evidence ZIP SHA-256 is `1a2bceeb5f2a3a00b5fd0b8470a27247832bc1866f2d8557135c05fb2354ec1a`. It contains 481 JAR inventory entries, 993 SBOM entries (514 Maven library entries and 479 file entries), 509 matching regular ZIP/TAR files and seven reviewed supplemental notices. The Syft/Trivy scan reports no findings; this is not redistribution, reachability, trademark or release clearance. Evidence is historical at the exact source revision, not a claim about subsequent commits.

## Reconciliation of retained review evidence

| Review item | Exact observed result | Limitation |
| --- | --- | --- |
| Maven component identity | 514 entries, 487 distinct PURLs; PURL multiset identical to the original 432683e distribution | Package identity is not byte or rights equivalence |
| Packaged JARs | 481 matching paths, 440 identical SHA-256 digests, 41 changed digests | Investigate changed artifacts and embedded notices before carrying earlier conclusions forward; cause not established |
| SBOM license declarations | 310 library entries declare license metadata; 204 Maven entries lack declarations in this SBOM | Declarations and earlier source/POM leads are not legal clearance |
| Prior artifact review | Four previously Maven Central byte-matched JARs (Angus Mail 2.0.5, Nashorn 15.4, Graal SDK nativeimage and word 25.0.4.1) still match their earlier digests | Supplemental notices retained; file-specific terms and applicable source-delivery obligations remain open |
| Packaged font files | 194/194 path/digest matches to reviewed 6492f05 inventory | Earlier byte provenance applies to these same files, not necessarily all asset license obligations |
| PatternFly fonts | 52 v3, 108 v4, 34 v5; 86 prior exact source-blob matches overall | v4 exact source/notice provenance incomplete; font-specific terms and SVG assets not cleared |
| Non-Maven file entries | 479 | Separate inventory and applicable rights assessment needed; do not count these as Maven libraries |

Earlier POM/source correlation supplied preliminary license candidates for 506 of 514 Maven entries and specific source leads for the remaining eight. The later four-artifact review and supplemental notices improved evidence for those entries, but neither constitutes complete artifact-level compliance. Do not equate source reference, SPDX declaration, package version or byte match with permission for a particular distribution.

## JAR drift investigation and improved evidence

The 41 changed digests between 432683e and 2b9d7ef are exclusively paths for imported Keycloak modules or Quarkus server/generated output, including the shaded administration CLI and vendor theme JAR. The other 440 archive hashes match. The retained source diff under engines/keycloak between those exact revisions consists of distribution assembly configuration and eight supplemental notice/documentation files; no Java or theme source changes were observed. This narrows the likely origin to build/assembly output but does not prove that timestamps alone caused the differences. The earlier archive bodies were not retained as qualification artifacts, so their entry-level equivalence cannot be established from the old SHA-256 inventories.

Distribution evidence schema 3 now retains each whole-JAR SHA-256 and a secondary SHA-256 of a canonical sorted JSON list of relative file paths and their uncompressed content SHA-256 digests. It records file counts and candidate license/notice paths and hashes, without copying their contents to CI evidence. The fingerprint ignores entry ordering, compression and ZIP timestamps; it is not an archive signature, legal clearance, a complete nested dependency inventory or proof of reproducible executable behavior. The existing whole-archive, SBOM, vendor boundaries and ZIP/TAR parity checks remain intact. Invalid ZIPs and unsafe or duplicate paths fail rather than silently receiving a fingerprint.

Seven distribution-evidence tests and all 26 other local regressions passed, including equivalence across archive metadata changes, changed file content/path detection, notice inventory and invalid archive rejection. Actual full-distribution schema 3 evidence requires hosted qualification. Future comparisons must use the same fingerprint schema; old reports cannot be upgraded without the original archive bytes.

## Qualified content evidence and expanded asset inventory

Exact 57a96b6471718bc2e62fc59010d1f4f3bc65c777 passed both mandatory hosted checks in [run 49124723465](https://github.com/GoreeCloud/identity/actions/runs/49124723465), including actual HTTPS website and authorization smoke in embedded and MariaDB environments. Schema 3 evidence verifies fingerprints for all 481 JARs and covers 97,257 regular file entries. It found 289 candidate notice paths in 218 JARs (87 distinct notice digests). This is a filename-based candidate inventory, not a determination that the other JARs lack applicable notices or that any notice satisfies redistribution duties. The ZIP SHA-256 is 0556b8eba065326b560ecbb83a2d2a421e9c22f0fbb282819d3edb70442e2c95; the SBOM contains 993 entries (514 Maven), no reported findings, seven supplemental notices and 509 matching archive files.

Schema 4 extends the same content fingerprint without changing its algorithm. Every regular non-JAR file in the outer distribution is now recorded with path, byte count and digest, reusing the complete ZIP hash map for TAR parity. Each JAR records candidate theme asset paths, sizes and digests for common image and font extensions, including SVG. An SVG candidate may be an image, font or executable markup; no rendering or content-type or rights determination is implied. The inventory covers matching paths under theme/ in directly packaged JARs; it is not a complete recursive inventory of embedded archives, images outside theme paths, or assets without recognized extensions. Existing font and notice inventories and gates are preserved. All 33 local regressions, syntax, source and diff checks passed, including candidate inclusion/exclusion, loose-file attribution and complete outer-file counts in the synthetic fixture. Actual schema 4 distribution acceptance awaits hosted CI.

PatternFly v4 npm registry metadata for 4.224.5 confirms MIT declaration and SHA-512 integrity exactly matching the retained pnpm lockfile. It provides no gitHead, and exact version tag prefix queries v4.224 and 4.224 returned no refs in the upstream patternfly/patternfly repository at this checkpoint. This is a scoped lookup, not proof that no corresponding commit exists. Exact source mapping and asset-specific terms remain open; no license notice is synthesized or copied from an unrelated release.

## Residual upstream branding

The following six tracked theme asset paths remain under `engines/keycloak/themes/src/main/resources/theme/`. They are source inventory, not a claim that every asset is reachable or packaged:

| Relative path | Required review |
| --- | --- |
| keycloak.v2/login/resources/img/keycloak-logo-text.svg | Referenced by v2 login CSS |
| keycloak/common/resources/img/favicon.ico | Favicon inheritance and template reference |
| keycloak/login/resources/img/keycloak-logo-text.png | Referenced by legacy login CSS |
| keycloak/login/resources/img/keycloak-logo.png | Determine reachability and necessity |
| keycloak/welcome/resources/background.svg | Referenced by welcome template |
| keycloak/welcome/resources/logo.svg | Referenced by welcome template |

The base and v2 login templates refer to favicon resources; the welcome template refers to the common favicon, background and logo. No trademark permission or approved replacement asset has been established by this audit. Preserve attribution, upstream provenance and license notices. Keep protocol identifiers, Java/Maven namespaces and compatibility-sensitive paths distinct from user-visible branding. Do not rename them wholesale. Replace or remove branding only with reviewed rights-cleared original assets and verify inherited themes, browser login, welcome behavior and archive contents. The complete native UI is outside this import checkpoint.

## Qualified asset inventory and text-first rebranding

Exact 505ef0a2dc4c03b88902087b3df89558d97d2d2b passed both mandatory hosted checks in [run 49125217400](https://github.com/GoreeCloud/identity/actions/runs/49125217400). Schema 4 reports 550 theme asset candidates, including 168 SVGs, 158 PNGs, two ICOs, 195 recognized font files, 19 JPGs and eight GIFs (font count includes the WOFF/WOFF2/OTF/EOT/TTF categories; 194 of these are in the vendor font inventory). There are 28 loose files and 481 JARs, totaling 509 matching outer archive files. ZIP SHA-256 a00307cfd0b290cf3704af0674a41c3a9a678004d79f4b81610545b9716ed0b5; 993 SBOM entries, seven reviewed notices, zero reported findings.

Comparing this exact schema 4 report to the preceding schema 3 report at 57a96b6: 440/481 whole-JAR hashes, 479/481 secondary content fingerprints and all 481 notice-candidate lists match. Of 41 changed archive hashes, 39 have matching uncompressed path/content fingerprints. The two differing content fingerprints are keycloak-common and Quarkus generated-bytecode; their changed internal files and cause are not established by the aggregate fingerprint. These are comparisons of 57a96b6 and 505ef0a, not retroactive conclusions about the original 432683e archive.

Nine non-vendor theme paths matching logo/favicon/background/keycloak-bg names are packaged, including the six previously inventoried paths and three additional login backgrounds (v2 keycloak-bg-darken.svg, v2 keycloak-bg.png, legacy keycloak-bg.png). This is a name-based scoped inventory, not a trademark determination.

The follow-up makes the existing GoreeCloud Identity product name visible instead of the upstream logo artwork in legacy and v2 fallback login CSS and the welcome template. Both login styles now expose the existing sanitized realm display-name text; the welcome page uses the existing productName value as text. No new logo or visual identity is asserted. Realm-specific display names, HTML sanitization, authentication logic, protocol identifiers, attribution and original image files are preserved. The welcome and login background/favicon references remain. The change is a minimal text-first fallback, not native UI or full GC UI conformance. Custom themes relying on the removed default logo CSS variables or hidden text need visual review.

Source assertions prevent reintroduction of the two default logo-image references and hidden display-name span; hosted smoke now checks the actual master bootstrap display name, rendered welcome title/text and rendered synthetic realm sign-in text while retaining all existing authentication assertions. All 33 local regressions, source, syntax and diff checks passed. Actual-server fallback rendering assertions and visual/browser acceptance remain pending. No assets have been deleted; qualification of removal and rights review are separate gates.

## Qualified fallback and obsolete logo packaging exclusions

Exact 9c84f928fd8f24ca8d6d02f39cc3cb1a1667501d passed both mandatory hosted checks in [run 49125810561](https://github.com/GoreeCloud/identity/actions/runs/49125810561), including actual master bootstrap display name, welcome HTML, synthetic realm login text and the retained authentication and HTTPS integration suite in both databases. Schema 4 ZIP SHA-256 466c6471b3f56ed4688497d08f0182e1dd2343cb139cc2f336145802ed4ee9b2; 550 theme asset candidates, 509 matching outer archive files, 993 SBOM entries, seven reviewed supplemental notices and no reported vulnerability findings. Rendered HTML evidence does not establish visual or accessibility acceptance in a real browser.

Four obsolete default logo files remain in that qualified package: v2 login keycloak-logo-text.svg (7,009 bytes), legacy login keycloak-logo-text.png (19,994 bytes), legacy login keycloak-logo.png (5,281 bytes), and welcome logo.svg (7,009 bytes). A scoped tracked-source reference search after the text-first change found no active references to those paths in the retained engine. The follow-up excludes exactly those four resource paths in the themes Maven module, totaling 39,293 uncompressed bytes in the prior package. Original tracked source files, upstream attribution and Git history remain intact. The distribution evidence gate rejects their exact paths in directly packaged JARs and matching loose outer files; unrelated custom logos, shared favicon, backgrounds, fonts and other resources remain allowed. Tests cover every excluded path, a loose-file reintroduction and permitted unrelated logo/favicon fixtures. This is not a general trademark filter, nor a source deletion.

All 34 local regressions, syntax, source and diff checks passed. Hosted archive absence, actual login/SSO regression and distribution acceptance await the new candidate. Third-party custom themes that directly reference these obsolete image URLs may require migration to their own rights-cleared resources. No installed or production themes were assessed or changed. Rollback is a reviewed revert of the narrow resource exclusions and corresponding gate. Retained backgrounds, favicon, asset rights, browser visual review and native GC UI conformance remain separate work.

## Neutral fallback backgrounds

The logo-exclusion candidate f2251803b5087b077f4e65f0fa7fbd60563b2fb4 passed source integrity, the imported-server build and embedded runtime in [run 49126470985](https://github.com/GoreeCloud/identity/actions/runs/49126470985); MariaDB and distribution assessment were pending at observation. The subsequent local candidate replaces the three active default upstream background-image references in legacy login, v2 login and welcome with a neutral solid background (#1b1b1b). The existing legacy mobile background rule and realm-specific display names remain intact. The welcome background-image element is removed and a page-scoped CSS rule provides the solid background. This is a minimal fallback, not a final approved visual identity. Source assertions prohibit reintroduction of the referenced background artwork in the two default login styles and welcome template; actual-server smoke checks that the rendered welcome HTML omits the obsolete image URL.

All 34 local regressions, source, syntax and diff checks passed. The original artwork files remain tracked and the background resources are still packaged until the replacement is independently qualified. Shared favicon and all other authentication resources remain unchanged. Real browser appearance, contrast across all supported modes, responsive behavior and custom-theme dependencies remain unqualified. No production configuration, asset deletion or dependency change. Rollback via reviewed revert. Retain the new candidate separately until the preceding exact hosted result is known.

## Obsolete background artwork packaging candidate

The neutral-background replacement at df684c11fd4407193a06edd8194f54bd5b8133dd passed source integrity in [run 49127059193](https://github.com/GoreeCloud/identity/actions/runs/49127059193); full hosted runtime and distribution acceptance were pending when this follow-up was prepared. The preceding qualified f225180 package contains four now-unreferenced default background files: v2 keycloak-bg-darken.svg (66,325 bytes), v2 keycloak-bg.png (81,862 bytes), legacy keycloak-bg.png (81,862 bytes) and welcome background.svg (66,325 bytes), totaling 296,374 uncompressed bytes. A scoped tracked engine reference search at df684c1 found no remaining references. The follow-up adds precisely these four Maven resource exclusions, preserving original files and attribution, and expands the existing exact logo exclusion gate to eight artwork paths. Both the packaged JAR and loose distribution negative fixtures exercise every excluded path; unrelated custom logo/background and the shared favicon remain allowed.

All 34 local regressions, source, syntax and diff checks passed. This candidate must remain separate from the preceding hosted qualification until replacement acceptance is known. Actual minimized archive absence and authentication regression acceptance require its own exact hosted run. No image deletion, production theme modification or new dependencies. Custom themes referencing excluded URLs may require migration; browser appearance and accessibility, favicon replacement, full asset rights and native GC UI remain unqualified. Rollback via reviewed revert of the narrow packaging and verification changes.

## Accepted minimized distribution and frozen-vendor byte reconciliation

Exact 6828789244b0b0dcf793872b01bc7f84831939a6 passed both mandatory hosted checks in [run 49310970156](https://github.com/GoreeCloud/identity/actions/runs/49310970156), including isolated MariaDB logical recovery. ZIP SHA-256 832a77523348660186df1a79893b070ecd854d9fd70e5d878793f316b28d3bce, 993 SBOM entries, seven reviewed supplemental notices, 509 matching regular archive files, zero reported vulnerability findings. All 542 theme candidate records match the preceding qualified minimized distribution. The eight obsolete logos/backgrounds are absent from the packaged distribution (335,667 uncompressed bytes); original source files and attribution remain preserved.

The offline tools/compare-vendor-assets.py verifier compared schema-4 image/font candidates against the separately retained frozen vendor installation, using the resource mappings in themes-vendor/pom.xml, exact package identities and versions, and relative path, byte size and SHA-256:

| Package | Exact matches | Missing | Different |
| --- | ---: | ---: | ---: |
| patternfly 3.59.5 | 117 | 0 | 0 |
| @patternfly/patternfly 4.224.5 | 159 | 0 | 0 |
| @patternfly/patternfly 5.4.2 (alias) | 92 | 0 | 0 |
| Total | 368 | 0 | 0 |

This compares recognized image/font candidates, including SVG, not all vendor resources, nested archives or CSS. Source commit identity and asset-specific licensing remain separate obligations. The exact installed v4 package manifest declares the expected name/version, but no root license/notice file was found; the earlier registry declaration and lock integrity do not establish the exact source or complete obligations. Do not synthesize an upstream notice. The remaining common favicon is 627 bytes and has active references in base/v2 login and welcome templates; preserve pending reviewed visual identity and browser acceptance. The comparison is offline and read-only, takes a previously reviewed installation, rejects source revision or package identity mismatch, duplicates, invalid paths and resolved paths outside their package, and reports missing or differing bytes. It neither installs dependencies nor qualifies an installation by itself. Seven local verifier tests pass; CI source-integrity includes the synthetic tests. Full distribution hosted acceptance for this follow-up remains pending.

## Full shared-vendor resource comparison gate

Exact 06bc00491cef5a8e39f58d0c87f827d8075c4cdb passed both mandatory checks in [run 49313247514](https://github.com/GoreeCloud/identity/actions/runs/49313247514), including actual MariaDB isolated recovery and distribution qualification. Exact ZIP SHA-256 81ba72f24eba6af85135eeaad0d59a7121a54bfe6558632d93ed5415076d9514, 993 SBOM entries, seven reviewed supplemental notices, 509 matching archive files and no reported vulnerability findings. The offline schema-4 comparison independently reproduced 368/368 exact recognized PatternFly image/font matches on this new qualified distribution.

Schema 5 adds path, byte size and SHA-256 for every regular file below the shared vendor resource prefix of the single packaged vendor JAR. It includes CSS, images, fonts, other copied assets and the retained rfc4648 JavaScript. The existing whole-JAR and content fingerprints, notice, artwork-exclusion, dependency, font and ZIP/TAR parity gates remain unchanged. The existing offline comparison now supports schema 4 historical evidence and schema 5 full shared-vendor resource evidence. Schema 5 requires all four expected package groups and rejects unknown groups, out-of-scope paths, duplicates, missing or changed files and package/path mismatches. The hosted distribution assessment runs this comparison against the frozen build installation and retains a separate vendor-provenance.json receipt alongside the existing evidence artifacts. It does not install new dependencies or copy resource contents into the receipt. This proves a scoped packaged-resource-to-installed-file byte comparison, not source-commit identity, integrity of every upstream build step, or licensing clearance.

All 53 local regressions, source, syntax and diff checks passed. Actual schema-5 comparison against the freshly built distribution is pending exact hosted acceptance. The remaining v4 upstream source and asset-specific rights obligations, browser qualification and release review are unchanged.

## Exact resource membership and hosted retry

Run 49314453771 attempt 1 at f886427948cf26842acd2e28b7151088f949fb48 passed source integrity but failed before common engine compilation because the Maven wrapper could not fetch its existing 3.9.16 distribution from Maven Central. The build, runtime and schema-5 comparison were skipped; no provenance mismatch was observed or ruled out. A same-revision failed-job retry was requested, without changing the wrapper URL, version or trust settings. Attempt 2 was in progress at observation. The wrapper properties currently pin the version/URL but do not declare a distribution checksum; independent wrapper supply-chain integrity remains a separate review item.

The follow-up adds a two-way comparison of the selected frozen resource paths and the packaged shared-vendor path set, preserving the existing byte checks. The selected paths mirror the four scoped Maven resource copy rules, including explicit CSS/JavaScript and recursive font/image/asset directories. Expected omissions and unselected additional files fail the comparison, even if remaining files match. Selected symlinks and escapes are refused. The reviewed frozen installation contains 119 PatternFly v3, 183 v4, 114 v5 and one rfc4648 selected regular file (417 total). This is a source selection count, not an observed schema-5 packaged count. The current source selection contains no symlinks or hidden files in the selected scope. Future changes to Maven selection must reconcile the verifier; additional Maven-specific default exclusions are not inferred automatically.

All 55 local regression tests, source, syntax and diff checks passed, including new omitted-file and unselected-file tests. The prior 06bc004 distribution remains the accepted baseline. Keep the separate follow-up local pending the existing exact-revision retry; actual hosted package membership and byte comparison remain unqualified. No runtime, dependency, licensing or production change.

## Remaining acceptance gates

- Establish a versioned, artifact-level inventory including changed and shaded JARs, embedded dependency notices, corresponding-source obligations where applicable, the remaining non-Maven files, all fonts and images.
- Reconcile PatternFly v4 exact provenance and font-specific license evidence; verify notices remain present in both archives.
- Identify approved GoreeCloud Identity visual assets and resolve retained upstream marks without erasing attribution.
- Preserve backend REST and login protocol compatibility; qualify any source/asset removal in both databases and browser flows.
- Complete independent review, signing, operational MIPS and release gates. Do not publish runtime distribution artifacts or assert Stable/Anchor on this evidence.

This document consolidates existing retained evidence and a scoped source/inventory comparison. No license change, asset deletion, new third-party source download or distribution publication was performed.

## Browser tab icon replaced

On December 23, 2026 the founder approved the official Identity icon. Its source is `products/identity` in [brand-assets](https://github.com/GoreeCloud/brand-assets). It replaces the upstream favicon at `keycloak/common/resources/img/favicon.ico`, which the login and welcome pages use. The path is unchanged, so themes that refer to it still work. `tools/check-source.py` pins the exact file, and the smoke test checks that the welcome and login pages serve it. This closes the favicon point above. Trademark clearance of the new icon was not checked, and the other open points remain.
