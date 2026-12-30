#!/usr/bin/env bash
set -euo pipefail

# Configuration (override via environment variables)
PROFILE="${PROFILE:-release}"
FEATURES="${FEATURES:-}"
ISO_OUT="${ISO_OUT:-dist/l2rt-os.iso}"
SKIP_BUILD="${SKIP_BUILD:-0}"
EFI_BIN="${EFI_BIN:-}"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# Check required tools up front
missing_tools=()
for tool in xorriso mkfs.vfat mcopy mmd; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    missing_tools+=("$tool")
  fi
done

if ((${#missing_tools[@]} > 0)); then
  echo "error: missing required tool(s): ${missing_tools[*]}" >&2
  echo "Install them with:" >&2
  echo "  sudo apt-get update" >&2
  echo "  sudo apt-get install -y xorriso dosfstools mtools" >&2
  exit 1
fi

# Build the UEFI kernel unless SKIP_BUILD=1
if [[ "$SKIP_BUILD" != "1" ]]; then
  build_args=(build -p l2rt-kernel --target x86_64-unknown-uefi)

  case "$PROFILE" in
    release)
      build_args+=(--release)
      ;;
    debug|dev)
      ;;
    *)
      build_args+=(--profile "$PROFILE")
      ;;
  esac

  if [[ -n "$FEATURES" ]]; then
    build_args+=(--features "$FEATURES")
  fi

  echo "[build-iso] Building l2rt-kernel (profile=$PROFILE, features=${FEATURES:-none})"
  cargo "${build_args[@]}"
fi

if [[ -z "$EFI_BIN" ]]; then
  case "$PROFILE" in
    release)
      EFI_BIN="target/x86_64-unknown-uefi/release/l2rt-kernel.efi"
      ;;
    debug|dev)
      EFI_BIN="target/x86_64-unknown-uefi/debug/l2rt-kernel.efi"
      ;;
    *)
      EFI_BIN="target/x86_64-unknown-uefi/$PROFILE/l2rt-kernel.efi"
      ;;
  esac
fi

if [[ ! -f "$EFI_BIN" ]]; then
  echo "error: UEFI binary not found: $EFI_BIN" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/l2rt-iso.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

# Create FAT16 UEFI System Partition image (8 MiB)
ESP_IMG="$WORK_DIR/efiboot.img"
echo "[build-iso] Creating FAT16 ESP image (8 MiB)"
dd if=/dev/zero of="$ESP_IMG" bs=1M count=8 status=none
mkfs.vfat -F 16 -n L2RT_ESP "$ESP_IMG" >/dev/null
mmd -i "$ESP_IMG" ::/EFI
mmd -i "$ESP_IMG" ::/EFI/BOOT
mcopy -i "$ESP_IMG" "$EFI_BIN" ::/EFI/BOOT/BOOTX64.EFI

# Fallback script for UEFI shells: boot the default removable-media path
STARTUP_NSH="$WORK_DIR/startup.nsh"
printf '@echo -off\r\n\\EFI\\BOOT\\BOOTX64.EFI\r\n' >"$STARTUP_NSH"
mcopy -i "$ESP_IMG" "$STARTUP_NSH" ::/startup.nsh

# Stage ISO root directory
ISO_ROOT="$WORK_DIR/iso-root"
mkdir -p "$ISO_ROOT/EFI/BOOT"
cp "$ESP_IMG" "$ISO_ROOT/efiboot.img"
cp "$EFI_BIN" "$ISO_ROOT/EFI/BOOT/BOOTX64.EFI"

cat >"$ISO_ROOT/README-INSTALL.txt" <<'EOF'
L2RT OS - Installation and Boot Guide
=====================================

This ISO is a hybrid UEFI-bootable image (ISO-9660 / El Torito + GPT hybrid).

Booting on bare-metal UEFI
--------------------------
1. Write the ISO to a USB drive (replace /dev/sdX with your device):

     sudo dd if=l2rt-os.iso of=/dev/sdX bs=4M status=progress oflag=sync

   WARNING: this erases the entire target device.
2. Reboot and enter your firmware boot menu (usually F12/F10/Esc).
3. Select the UEFI USB device. Disable Secure Boot if your firmware
   refuses to run unsigned EFI binaries.

Booting with QEMU (UEFI + OVMF)
-------------------------------
Install QEMU and OVMF, for example on Debian/Ubuntu:

     sudo apt-get install -y qemu-system-x86 ovmf

Then boot the ISO:

     qemu-system-x86_64 \
       -machine q35 \
       -cpu qemu64,+apic \
       -smp 4 \
       -m 256M \
       -bios /usr/share/ovmf/OVMF.fd \
       -cdrom l2rt-os.iso \
       -serial mon:stdio \
       -display none \
       -no-reboot \
       -device isa-debug-exit,iobase=0xf4,iosize=0x04

(If OVMF is located elsewhere on your system, adjust the -bios path,
for example /usr/share/ovmf/x64/OVMF.4m.fd.)

The ISO contains:
  EFI/BOOT/BOOTX64.EFI  - UEFI boot loader/kernel
  efiboot.img           - FAT16 UEFI System Partition image
  startup.nsh           - fallback script for UEFI shells

The selftest ISO runs the built-in self-tests and exits QEMU with code 33
when the serial log reports "PASS:".
EOF

# Ensure output directory exists (ISO_OUT may be relative)
ISO_OUT_DIR="$(dirname "$ISO_OUT")"
mkdir -p "$ISO_OUT_DIR"

# Build hybrid UEFI-bootable ISO-9660 image
echo "[build-iso] Creating ISO image: $ISO_OUT"
xorriso -as mkisofs \
  -V "L2RT_OS" \
  -o "$ISO_OUT" \
  -r -J \
  -eltorito-alt-boot \
  -e efiboot.img \
  -no-emul-boot \
  -isohybrid-gpt-basdat \
  "$ISO_ROOT"

# Generate checksum
sha256sum "$ISO_OUT" >"${ISO_OUT}.sha256"

echo "[build-iso] Done:"
echo "  ISO:      $ISO_OUT"
echo "  Checksum: ${ISO_OUT}.sha256"
