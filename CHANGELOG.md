# Change Log

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com), and this project adheres to [Semantic Versioning](https://semver.org).

## [1.3.5] - 2026-12-31

### Fixed
- Added the field mapping for correlate only: `correlateOnly/fieldMapping.json` was an empty file. It has the field `ExternalID`, which the correlation uses.

## [1.3.4] - 2026-11-05

### Fixed
- Fixed update script overwriting the account reference with an object when `PrimaryEmail` changed, which broke all subsequent scripts that expect the account reference to be the Google user id.

## [1.3.3] - 2026-08-28

### Fixed
- Added placeholders for clientid and subject.

## [1.3.2] - 2026-08-14

### Fixed
- Fixed issue [37](https://github.com/Tools4everBV/HelloID-Conn-Prov-Target-Google-Workspace/issues/37) and added a conditional check before creating OUs.
- Fixed import permissions scripts for groups to filter account references to only include accounts that exist in HelloID, preventing orphaned permission assignments for non-existent or unimported accounts.

## [1.3.1] - 2026-02-09

### Changed
- Updated permission grant and revoke scripts to use built-in `PermissionDisplayName` instead of `DisplayName` from identification object for both groups and licenses permissions.

### Removed
- Removed `DisplayName` property from identification objects in permissions scripts.

## [1.3.0] - 2026-02-18

### Added
- Added correlate only scripting and fieldMapping
- Added permission for drives (permission, grant, revoke and subPermissions)
- Added resources for drives

## [1.2.0] - 2025-02-09

### Added
- Added `deleteAccount` configuration option to skip account deletion operations instead of permanently deleting accounts.
- Added support for building location information (`buildingId`) in user accounts, extractable from the `locations` field mapping.
- Added flexibility to specify Organizational Unit (OU) from either configuration settings (`InitialContainer`, `EnabledContainer`, `DisabledContainer`) or field mapping.
- Enhanced action context with `previousData` and `data` tracking for better change management and auditability.
- Import script now extracts and includes `buildingId` in the account object.

### Changed
- Updated configuration descriptions:
  - `DefaultDomain`: Now clarifies usage for resource creation and group sub-permissions.
  - `ParentOrgUnitPath`: Now clarifies usage for organizational unit resource creation.
- Improved character limit handling for `displayName` and `description` fields (max 100 characters).
- Moved logging statements outside of dry-run checks for better auditability.

### Fixed
- Improved handling of organizational unit changes during account updates.

## [1.1.1] - 2025-06-16

### Changed
- Fixed incorrect encoding in PowerShell 5.1 for `POST`/`PUT` requests.
- Fixed (phone) comparison logic.
- Fixed issues with updating mobile and work phone numbers.
- Fixed incorrect container changes when `MoveAccountOnUpdate` is enabled.
- Fixed potential type change when only one item remains in an array
- Updated ConvertTo-HelloIDAccountObject in Update, Create and Import script to be consistent.

## [1.1.0] - 2025-05-28

### Added
- Added Account Import script
- Added Group Permissions Import script
- Added Licenses Permissions Import script
- Added `Collection` parameter in function `Invoke-GoogleWSRestMethodWithPaging`

### Changed
- Bug Fix paging counter in `Invoke-GoogleWSRestMethodWithPaging`
- Bug Fix account object create/update script

## [1.0.0] - 2025-01-21

This is the first official release of _HelloID-Conn-Prov-Target-GoogleWorkSpace_. This release is based on template version _2.0.1_.

### Added

### Changed

### Deprecated

### Removed
