#!/usr/bin/env bash
set -euo pipefail

CPUS="${1:-4}"
MODE="${2:-selftest}"
PROFILE="${PROFILE:-debug}"

EXTRA_ARGS=()
if [[ "$MODE" == "interactive" ]]; then
  EXTRA_ARGS+=(--features interactive)
fi

if [[ "$PROFILE" == "release" ]]; then
  cargo build -p l2rt-kernel --target x86_64-unknown-uefi --release "${EXTRA_ARGS[@]}"
  EFI_BIN="target/x86_64-unknown-uefi/release/l2rt-kernel.efi"
else
  cargo build -p l2rt-kernel --target x86_64-unknown-uefi "${EXTRA_ARGS[@]}"
  EFI_BIN="target/x86_64-unknown-uefi/debug/l2rt-kernel.efi"
fi

ESP_DIR="target/esp"
mkdir -p "$ESP_DIR/EFI/BOOT"
cp "$EFI_BIN" "$ESP_DIR/EFI/BOOT/BOOTX64.EFI"

CONFIG_IMG="${CONFIG_IMG:-target/l2rt-config.img}"
if [[ ! -f "$CONFIG_IMG" ]]; then
  mkdir -p "$(dirname "$CONFIG_IMG")"
  dd if=/dev/zero of="$CONFIG_IMG" bs=1M count=1 status=none
fi

if [[ "$MODE" == "interactive" ]]; then
  echo "[run-qemu] Starting interactive mode (Serial on stdio, SSH forwarded on tcp::2222 -> :22, user=admin pass=l2rt)"
  echo "[run-qemu] Use 'shutdown' in l2rt> shell or Ctrl-A X to exit QEMU."
  exec qemu-system-x86_64 \
    -machine q35 \
    -cpu qemu64,+apic \
    -smp "$CPUS" \
    -m 256M \
    -bios /usr/share/ovmf/x64/OVMF.4m.fd \
    -drive format=raw,file=fat:rw:"$ESP_DIR" \
    -netdev user,id=wan0,hostfwd=tcp::2222-:22 \
    -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01,disable-modern=on \
    -netdev user,id=lan0 \
    -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02,disable-modern=on \
    -drive file="$CONFIG_IMG",format=raw,if=none,id=cfg0 \
    -device virtio-blk-pci,drive=cfg0,disable-modern=on \
    -serial mon:stdio \
    -display none \
    -no-reboot \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04
fi

SERIAL_LOG="target/qemu-serial.log"
rm -f "$SERIAL_LOG"

set +e
timeout 25s qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+apic \
  -smp "$CPUS" \
  -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:"$ESP_DIR" \
  -netdev user,id=wan0 \
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01,disable-modern=on \
  -netdev user,id=lan0 \
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02,disable-modern=on \
  -drive file="$CONFIG_IMG",format=raw,if=none,id=cfg0 \
  -device virtio-blk-pci,drive=cfg0,disable-modern=on \
  -serial file:"$SERIAL_LOG" \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
STATUS=$?
set -e

if [[ -f "$SERIAL_LOG" ]]; then
  cat "$SERIAL_LOG"
fi

if [[ "$STATUS" -eq 33 ]]; then
  echo "[run-qemu] QEMU exited cleanly with self-test PASS (exit code 33)."
  exit 0
else
  echo "[run-qemu] QEMU exited with unexpected status: $STATUS"
  exit 1
fi
