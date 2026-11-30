# Installation and image management: implementation and maintenance

For configuration and command usage, see the [user guide](../users/installation.md).

## Reliability and implementation

The ISO carries `/nvyr/image.json`, containing build identity, supported layout and
configuration-format versions, architecture, payload sizes and SHA-256 hashes.
Installation validates it before making installation changes and verifies copied
payloads again. These hashes detect corruption, **not publisher authenticity**;
install only trusted images.

After integrity verification, the installed-image workflow mounts the target
SquashFS read-only. Early checks from this trusted image run on the source host.
Retained configurations are migrated and schema-validated by the target Python
inside its root filesystem. The live installer already runs the target runtime.
Config scripts still apply the configuration at boot.

## Adding a release migration

Saved documents and the ISO manifest carry a `section_versions` dictionary.
Versions belong to logical sections such as `firewall`, `container` or `ethernet`.
An unversioned section starts at 1. Ordinary releases keep the same values.
Append a function to that section's tuple in `nvyr.upgrades.STEPS` when its
format changes. The first function upgrades 1 to 2, the next upgrades 2 to 3.
Keep released steps in order. Each function receives the full configuration
dictionary to update, including references elsewhere in the tree. For a manual
correction, raise `ManualChange(path, message)` from `nvyr.upgrades.migration`.
Supply the concrete configuration path and the action the operator needs to take.
Boot can then identify the owner of that path even for a cross-section reference.
The target processes sections in registry order, validates the result, and
rebuilds saved dependency metadata. Only the reviewed copy goes to the new image.

On a cold boot, configd compares the saved section versions with its registry.
The installer and configd use the same migration functions. A failed step's
writes are discarded. Independent sections can finish migrating in memory.
Configd writes the saved document atomically once all steps and schema validation
succeed. When a step needs correction, the engine keeps the partially migrated
intent and the versions it reached alongside its normal startup recovery
record. Restart and commit retry the outstanding steps. A new kernel boot
always starts from the saved file. Early operational checks run in the installer.

Each installed image has an installation ID supplied by the initramfs. On first
startup configd records this ID in private state, retaining durable login intent
and resetting any commit history or pending transactions copied by an older
installer. Subsequent boots and daemon restarts of that installation use ordinary
recovery. The previous GRUB entry still selects its original private state.

For an operational consequence or manual prerequisite, add a standalone
Python script to `src/nvyr/upgrades/checks/` in the target release. Scripts run
in filename order with the source host's isolated Python interpreter. Use the
standard library or tools available on the source image. Read one JSON object
from stdin. It contains `source_version` (the build version), `source_directory`
(the selected config directory), `source_running` and `saved` (the saved document,
or null). For an offline source, inspect its supplied directory. Live probes
describe the source router only when `source_running` is true. Checks are
read-only. Write a JSON array to stdout, for example:

```json
[{"level": "info", "message": "Setting X will be removed in the next release. Use Y."}]
```

Return an empty array when the check does not apply. Use `stop` for a manual
prerequisite and provide the action the operator needs to take before retrying.
All findings are shown before a blocking result ends installation. A check that
cannot complete should exit unsuccessfully and explain why on stderr.

Images are staged privately and flushed before publication. The installed filesystem
contains `/boot/nvyr/generation-*/{catalog.json,grub.cfg}` and a `current` symlink.
One atomic, durable pointer replacement publishes the metadata and boot menu together.
The stable `/boot/grub/grub.cfg` sources that menu. Upgrades never reinstall shared
GRUB binaries or rewrite EFI variables. Interrupted publication can leave an unused
staging/generation directory or complete unreferenced image; it cannot expose an
incomplete image in the active menu. Such remnants may be inspected and removed by
an administrator while offline; do not remove catalog-referenced image directories.

The EFI fallback loader allows boot without depending on NVRAM registration. Keep
the disk's EFI fallback entry available in firmware. Physical firmware and storage
hardware still require qualification in addition to the VM regression tests.

Image operations use an exclusive filesystem lock. Configuration copying holds
configd's snapshot lock while rechecking the reviewed configuration and copying
durable files. Commit history, running state, transactions and pending confirmed
or scheduled commits belong to the source image. The retained snapshot includes
the login settings the source would use after a reboot. User applications modifying their own
files are not quiesced automatically. Stop such workloads for a consistent copy.
Migration providers in `helpers/image_migration.py` are the extension point for
future services needing additional data transfer or application-aware snapshots.

The operational script starts a root transient systemd service with an attached
PTY. This allows mounting/partitioning without weakening configd's sandbox. Ctrl+C
unwinds mounts and staging; do not kill power during an explicitly approved fresh
disk erase. Normal upgrades preserve all older image directories and boot paths.

General Debian APT sources are excluded from the SquashFS and automatic APT timers
are masked. Use image upgrades for the operating system; unmanaged package upgrades
are not supported.

## Verification

Image migration preserves rsync diagnostics and treats nonzero exits as errors.
The interactive installer supplies a confirmation callback for exit 24 only:
copy providers collect vanished-file reports, release the configuration snapshot
lock, and then ask for consent before publication. Without a callback, exit 24
remains fatal. Declining raises an installation error so `Images.add()` removes
the staging directory without updating the catalog or boot selection.

Container attribution reads the committed configuration under the snapshot lock,
falling back to the copied saved configuration. It matches vanished paths to
relative or absolute bind-volume sources using directory boundaries; shared
volumes can identify multiple containers. Unmatched paths remain in the displayed
rsync diagnostics. This is advisory attribution, not a database consistency check.

Unit tests: `pytest tests/test_images.py tests/test_image_upgrade.py tests/test_build_metadata.py`.
GRUB BIOS/UEFI serial and VGA tests: `NVYR_CONSOLE_BOOT_TEST=1 pytest tests/test_console_boot_live.py`.
Full disposable VM installation/upgrade/rollback test:

```
NVYR_INSTALL_BOOT_TEST=1 NVYR_INSTALL_ISO=/path/to/nvyr.iso \
    pytest -s tests/test_installation_boot_live.py
```

Manual qualification: install onto a disposable disk using both BIOS and UEFI;
verify authenticated VGA/serial login, save and reboot a configuration, change an
OS file and a `/config` file, then add a new image. Verify transferred config/user
files and selected SSH-key behavior, clean new OS overlay, and unchanged old-image
files after rolling back. Exercise cancelling both confirmations, a corrupt ISO,
an out-of-space destination, interrupted addition, rename, default selection and
protected deletion. Check `show system image` against GRUB's menu each time.

Qualification on 2026-10-16 UTC used Debian 13 build containers and disposable QEMU
BIOS/OVMF guests. Both guests completed a real CLI installation, disk boot with the
chosen password, image addition, a boot into the new image, default selection and
rollback. `/config` files and credentials transferred; OS overlay changes remained
specific to their image, and rollback recovered the older image's original files.
An additional guest run verified rename, protected deletion and inactive-image deletion.
Separate GRUB tests verified serial input/output and VGA display/keyboard handling.

The installation refinements were additionally tested through both firmware paths:
factory seeds skip the retention prompt, image listings have independent running
and default columns, `rename ... to ...` updates the catalog, invalid ISOs return
readable errors, and Ctrl+C cancels prompts and a stalled HTTP download without a
traceback or subprocess diagnostic. Partial downloads are removed. Permission tests
use an unprivileged process to verify copying is allowed while writes, replacement,
and deletion of the saved file fail. The built ISO contains all requested diagnostic
tools (`dnsutils` is provided by Debian's `bind9-dnsutils` package).

Use a current QEMU/OVMF environment for VM qualification. The host's QEMU 6.2
encountered an early UEFI kernel panic; repeating the complete UEFI workflow with
Debian 13's QEMU 10.0.13 passed. This did not require changing the installed OS.

The loop-backed root currently produces busy-loop teardown messages during poweroff;
systemd remounts its ext4 storage read-only and synchronizes filesystems, and the reboot/persistence checks passed. Physical
hardware, abrupt power loss and Secure Boot have not been qualified.

## Saved configuration metadata

Saved JSON reserves `_nvyr` for file metadata. Its `factory` flag is `true` for
the factory seed and `false` after an explicit save or installer-selected
administrator credentials. Saved dependency metadata also lives in this object.
Configd and `load` remove it before using the configuration tree; it is not part of running configuration, scripts, or history.
Saved files require this metadata; `load` also accepts a raw JSON configuration tree.
Image upgrades preserve metadata, and all install/upgrade paths offer retention only for non-factory
saved files. Future file directives can live under `_nvyr` without adding CLI nodes.

## Persistent state binding

`/config/.nvyr` is private, root-owned 0700. At early boot it is bound to
`/var/lib/nvyr`, preserving configd history, recovery journals, durable login state,
account UID reservations, physical port naming and SSH keys before services start.
Custom development `--state` directories use `boot.json` unless `--saved` is supplied.
Only the selected saved path is read; files at other locations are not imported.
