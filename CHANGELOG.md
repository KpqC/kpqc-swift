# Changelog

## 0.2.2

- Replaced the bundled native cores with pure Swift implementations.
- Added full Swift KAT coverage for all 1,600 shared test vectors.
- Removed the C build and source-generation steps from SwiftPM and CocoaPods.
- Made immutable algorithm descriptors `Sendable` and added strict concurrency CI checks.
- Added best-effort clearing of temporary secret buffers at the public API boundary.

## 0.2.1

- Synchronized HAETAE with the pinned upstream reference implementation.
- Standardized KEM terminology and pinned upstream source revisions.
- Validated all supported parameter sets against the shared KAT repository.

## 0.2.0

- Added Swift Package Manager support alongside CocoaPods.
- Replaced AIM2 with AIM3 and updated AIMer signature sizes.
- AIMer keys and signatures from 0.1.x are not compatible with this release.

## 0.1.0

- Initial release.
