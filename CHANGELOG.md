# Changelog

## [1.2.0](https://github.com/An020/hasher/compare/v1.1.0...v1.2.0) - 2026-12-14

### Added

- *(gui)* support creating SHA-256 checksums.txt from Batch Check

## [1.1.0](https://github.com/An020/hasher/compare/v1.0.1...v1.1.0) - 2026-12-14

### Added

- *(gui)* generate checksum.txt and checksums.txt with best-algo selection
- add Linux desktop port and file manager context menus

### Other

- Revise Linux installation instructions in README
- Update README.md
- Update README.md
- Update README.md

## [1.0.1] - 2026-11-23

### Features

* Add Tab 2 `Batch Check` GUI, multi-GB streaming pipeline, and dynamic `Save Hash` / `Save Hashes` export with `.txt` fallback prompts.

### Security

* Guard `hashcheck` manifest checking and clipboard probing against traversal, drive/UNC/device paths, and CWD GUI binary hijacking, and patch `url` (`RUSTSEC-2026-0592`).

## 1.0.0 (2026-11-23)


### Features

* fast hash verifier with CLI, GUI, and Explorer integration ([0d1d4a3](https://github.com/An020/hasher/commit/0d1d4a36e2c58479649e43e6c87a379c34fe6a98))
