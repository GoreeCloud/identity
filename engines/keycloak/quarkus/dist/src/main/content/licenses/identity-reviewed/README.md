# Reviewed third-party license notices

| Document control | Value |
| --- | --- |
| Internal document revision | rev.3 |
| External document version | 0.1 (draft) |
| Last edited | 2026-12-13T12:52:51+00:00 |
| Status | Partial redistribution evidence; release blocked |

These exact notices supplement, not replace, the original licenses and embedded notices of the imported engine and its dependencies. Scope is four binary JARs SHA-256 matched to the hosted distribution of 432683ed90751458c3996ef7bda77464a5c512e5 (run 49109361697).

- Angus Mail 2.0.5: license and notice copied unchanged from the exact packaged JAR. Its notice states EPL-2.0 and secondary GPL-2.0 with Classpath Exception terms subject to the EPL conditions. See https://github.com/eclipse-ee4j/angus-mail/tree/2.0.5.
- Nashorn 15.4: GPL v2 with Classpath Exception as declared in its published Maven POM. Exact upstream LICENSE and ADDITIONAL_LICENSE_INFO from https://github.com/openjdk/nashorn/tree/release-15.4.
- GraalVM SDK nativeimage and word 25.0.4.1: UPL-1.0 declared by both published POMs; exact SDK license from https://github.com/oracle/graal/blob/vm-25.0.4.1/sdk/LICENSE.md. This is distinct from the aggregate GraalVM CE license.

The assembly includes seven original notice files verbatim and the root GoreeCloud attribution NOTICE. The two additional MIT package notices cover PatternFly 3.59.5 and 5.4.2 (identical LICENSE.txt blob 8d9091a9e256d2fd58887d61bf0261b9bb56f452 from their respective npm gitHead revisions e6703af226f5c1673f5609234e06150d3a9ad97b and 98daf38b464e21a32fe71d275cca0c3530d46087) and rfc4648 1.5.4 (upstream gitHead 2bdf8bdb974988393994d809523aa80eeb8cd465; license matches installed package). PatternFly 4.224.5 package declares MIT but its exact upstream source revision and missing notice remain unresolved. Package-level notices do not license every bundled font or graphical asset. Qualification checks both ZIP and TAR.GZ for exact regular-file content parity, verifies the root license and attribution, rejects missing or altered reviewed notices, and inventories packaged vendor font file hashes. Prior exact 6492f05acd1dd2e32202e5f4fe3e65aaa862e393 passed hosted run 49111387108: 507 regular files matched across ZIP and TAR.GZ, five original reviewed notices and root attribution verified, zero reported vulnerabilities. All 194 inventoried font files match the frozen local installation after checking icon-font paths; 86 matched exact upstream source blobs in the first correlation. The two added package notices await hosted verification. Font inventory excludes SVG and is not redistribution clearance. This partial change does not establish corresponding-source delivery, every embedded dependency's terms, comprehensive notice compliance, font or graphical asset rights, or release approval. No binaries are published as part of this change. All remaining obligations remain release blockers.
