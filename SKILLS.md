# Rust OS Development & QEMU Skills Guide (`SKILLS.md`)

このドキュメントは、Rust を用いたベアメタル / UEFI ベースの自作 OS（特に L2 トンネル特化型ルーター OS `l2rt`）の開発・デバッグ・マルチコア検証に必要なスキルと知識、および QEMU の実践的な使い方をまとめたリファレンスです。

---

## 1. Rust ベアメタル / UEFI OS 開発スキル

### 1.1 ツールチェーンとターゲット構成
- **ターゲット**: `x86_64-unknown-uefi`（stable Rust で利用可能。64bit ロングモードから直接起動でき、OVMF と組み合わせて高速に検証可能）
  ```bash
  rustup target add x86_64-unknown-uefi
  ```
- **ワークスペース分離パターン（推奨）**:
  - `crates/l2rt-core`: `#![no_std]`（必要に応じ `extern crate alloc;`）の純粋なプロトコル・データプレーンライブラリ。ホスト (`x86_64-unknown-linux-gnu`) で `cargo test` を実行できる設計にし、パケット処理・チェックサム・状態管理の単体テストを高速に回す。
  - `crates/l2rt-kernel`: `#![no_std]` `#![no_main]` の UEFI OS カーネルバイナリ（`x86_64-unknown-uefi` 向け）。エントリポイント `efi_main`、シリアルドライバ、PCI/VirtIO-Net、ACPI/APIC SMP 初期化、マルチコアワーカーディスパッチを担当する。
- **暗号・TCP/IP 既存クレートの `x86_64-unknown-uefi` ビルドTips**:
  - `smoltcp` や `sunset`（SSH-2.0）など `no_std` 既存クレートを組み合わせる場合、`getrandom` は `.cargo/config.toml` に `--cfg getrandom_backend="custom"` を設定し、カーネル側で `#[unsafe(no_mangle)] unsafe extern "Rust" fn __getrandom_v03_custom(...)`（RDTSC 等）を提供する。
  - `poly1305` / `sha2` / `curve25519-dalek` 等の暗号クレートは `x86_64-unknown-uefi` のデフォルト `soft-float` と衝突するため、`.cargo/config.toml` に `-C target-feature=-soft-float,+sse,+sse2` と `--cfg curve25519_dalek_backend="u64"` を指定する（カーネルの SMP トランポリンで CR4 `OSFXSR | OSXMMEXCPT` を有効化しておく）。

### 1.2 `#![no_std]` と `#![no_main]` の基本
- `core` のみを使用（ヒープが必要なら `alloc` + 自前 `#[global_allocator]` として固定サイズバンプ/スラブアロケータまたは静的プールを用意）。
- ルーター OS のデータプレーンでは **ゼロアロケーション / 固定サイズリングバッファ・静的テーブル** を優先し、パケット処理中のロック競合やヒープ断片化を回避する。
- パニックハンドラをカーネル側に実装する:
  ```rust
  #[panic_handler]
  fn panic(info: &core::panic::PanicInfo) -> ! {
      // シリアルポートへログ出力して hlt ループ
      loop { unsafe { core::arch::asm!("cli; hlt"); } }
  }
  ```
- **UEFI エントリポイント**:
  ```rust
  #[unsafe(no_mangle)]
  pub extern "efiapi" fn efi_main(
      image_handle: *mut core::ffi::c_void,
      system_table: *const EfiSystemTable,
  ) -> usize
  ```
  - `ExitBootServices` 呼び出し前に、ACPI RSDP ポインタ（`EFI_ACPI_20_TABLE_GUID`）およびメモリマップを取得しておく。
  - `ExitBootServices` 後は UEFI Boot Services を一切呼ばず、ハードウェア直接制御（シリアル、APIC、PCI、VirtIO）へ移行する。

### 1.3 低レベル x86_64 ハードウェア制御スキル
- **ポート I/O (`in` / `out`)**:
  - `core::arch::asm!` で `inb`/`outb`/`inl`/`outl` を実装。
  - シリアル出力（COM1: `0x3F8`）でデバッグログを即座に取得可能にする（QEMU `-serial stdio` で閲覧）。
  - PCI Configuration Space は I/O ポート `0xCF8` (CONFIG_ADDRESS) / `0xCFC` (CONFIG_DATA) でスキャン・BAR 読み取り・Bus Mastering 有効化を行う。
- **MMIO (Memory-Mapped I/O)**:
  - `core::ptr::read_volatile` / `write_volatile` を必ず使用し、コンパイラ最適化によるリオーダリングや削除を防ぐ。
  - 必要に応じ `core::sync::atomic::fence(Ordering::SeqCst)` や x86 `mfence` を挿入する。
- **メモリ順序と同期プリミティブ**:
  - `#[no_std]` 環境では `core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering}` を用いたスピンロック（Ticket Lock / TTAS Spinlock）や SPSC/MPMC ロックフリーリングバッファを実装する。
  - スピンループ内では `core::hint::spin_loop()`（x86 の `pause` 命令）を呼び、マルチコア環境でのメモリバス競合と電力消費を抑える。

### 1.4 CPU マルチコア (SMP) 起動スキル (x86_64)
1. **ACPI RSDP → XSDT/RSDT → MADT (`APIC`) のパース**:
   - UEFI System Table の `ConfigurationTable` から ACPI 2.0 RSDP (`8868e871-e4f1-11d3-bc22-0080c73c8881`) を検索。
   - MADT エントリ Type 0 (Processor Local APIC) を走査し、有効な CPU の `apic_id` 一覧と Local APIC ベースアドレス（通常 `0xFEE0_0000`）を取得。
2. **AP (Application Processor) トランポリン**:
   - 物理アドレス 1MiB 未満の 4KiB アライン領域（例: `0x8000`、ベクタ `0x08`）に 16-bit Real Mode → 32-bit Protected Mode → 64-bit Long Mode へ遷移するマシン語トランポリンを配置。
   - BSP の現在の `CR3`（ページテーブル）、GDT、AP 用スタックポインタ、Rust エントリ関数アドレスをトランポリン内の共有データ領域へ書き込む。
3. **Local APIC ICR による INIT-SIPI-SIPI シーケンス**:
   - ICR High (`0x310`) にターゲット `apic_id << 24` を書き込む。
   - ICR Low (`0x300`) に INIT IPI (`0x0000_4500`) を送信 → 約 10ms 待機。
   - ICR Low に Startup IPI (`0x0000_4600 | vector`) を送信 → 約 200us 待機 → 念のため再度 SIPI 送信。
   - 各 AP が起動完了フラグ (`AtomicUsize` の `AP_READY_COUNT`) をインクリメントするのを BSP が確認する。
4. **マルチコアパケット処理設計**:
   - **RSS / Flow-hash ディスパッチ**: パケットの 5-tuple / MAC / IPv6 フローをハッシュし、同一フローが同一ワーカーコアへ振り分けられるようにする（パケット順序逆転を防止）。
   - **Per-Core リングキュー + ロックレス統計**: 各コアに専用 RX/TX リングと統計カウンタを割り当て、共有テーブル（MAC テーブル、フラグメント再構成テーブル）はシャーディングまたは細粒度ロックで保護する。

### 1.5 VirtIO-Net ドライバ基礎スキル
- PCI Vendor ID `0x1AF4`、Device ID `0x1000` (legacy/transitional) または `0x1041` (modern) を検出。
- Legacy PCI I/O BAR0 を使用するとベアメタル実装が非常にシンプル:
  - Device Status (`+0x12`): Reset (`0`) → `ACKNOWLEDGE (1)` → `DRIVER (2)` → Feature 交渉 → `DRIVER_OK (4)`。
  - Virtqueue 0 = RX、Virtqueue 1 = TX。Queue Select (`+0x0E`) → Queue Size (`+0x0C`) → Queue Address (`+0x08`, 物理ページ番号 `addr >> 12`)。
  - Descriptor Table / Available Ring / Used Ring を 4KiB アライン物理メモリ上に配置し、Queue Notify (`+0x10`) で送信・受信バッファ供給を通知する。
  - 各パケット先頭に `VirtioNetHdr`（10 bytes、MRG_RXBUF なしの場合）が付加される点に注意。

### 1.6 ネットワークプロトコル実装スキル (L2 ルーター特化)
- **EtherIP over IPv6 (RFC 3378)**:
  - IPv6 Next Header = `97` (`0x61`, EtherIP)。
  - EtherIP ヘッダは **2 バイト**: 上位 4 bit が Version (`0x3`)、下位 12 bit が Reserved (`0x000`) → バイト列 `[0x30, 0x00]`。
  - その直後に完全な Ethernet フレーム（Dst MAC, Src MAC, EtherType, Payload。FCS なし）が続く。
- **L2 ブリッジ (IEEE 802.1D 相当)**:
  - ポート（物理 LAN ポート / EtherIP トンネルポート）間で L2 フレームを転送。
  - 送信元 MAC と受信ポートを FDB (Forwarding Database) に学習し、タイムスタンプ/ティックでエージング。
  - 宛先 MAC がブロードキャスト / マルチキャスト / 未知ユニキャストの場合は受信ポート以外の全ポートへフラッディング。
- **IPv6 フラグメンテーション & リアセンブリ (RFC 8200 Section 4.5)**:
  - Fragment Header (`Next Header = 44`) は 8 バイト: `[Next Header (1B), Reserved (1B), Fragment Offset (13b) | Res (2b) | M flag (1b), Identification (4B)]`。
  - 送信時: パケットサイズがパス MTU を超える場合、非フラグメント部（IPv6 基本ヘッダ 40B）の後に Fragment Header を挿入し、ペイロードを 8 バイト境界で分割して複数パケットを生成。
  - 受信時: `(Src IPv6, Dst IPv6, Identification)` をキーにフラグメントをバッファリングし、全片（offset 0 から M=0 の末尾まで隙間なく）が揃ったら元パケットを再構成。タイムアウトによる古いエントリの破棄も実装。
- **TCP MSS Clamping (RFC 793 / RFC 6691)**:
  - カプセル化（IPv6 40B + EtherIP 2B + 外側 Ethernet 14B = 56B 以上のオーバーヘッド）により内側 TCP の MSS が大きすぎるとフラグメントやブラックホールが発生する。
  - ブリッジ/トンネル通過時に内側 Ethernet フレーム内の IPv4 / IPv6 + TCP パケットで `SYN` フラグが立っているものを検査。
  - TCP オプションを走査し、Kind=2 (MSS), Length=4 の値を確認。設定値 `max_mss` を超えていれば書き換え、**RFC 1624 増分チェックサム更新**（または再計算）で TCP チェックサムを整合させる。

---

## 2. QEMU の使い方スキル

### 2.1 OVMF (UEFI) での最小起動
UEFI バイナリを FAT ディレクトリの `EFI/BOOT/BOOTX64.EFI` に配置し、QEMU の仮想 FAT (`fat:rw:esp`) を使うとディスクイメージ作成ツール不要で即座に起動できる。

```bash
mkdir -p target/esp/EFI/BOOT
cp target/x86_64-unknown-uefi/debug/l2rt-kernel.efi target/esp/EFI/BOOT/BOOTX64.EFI

qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+apic \
  -smp 4 \
  -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:target/esp \
  -serial stdio \
  -display none \
  -no-reboot
```

### 2.2 重要な QEMU オプション一覧
| オプション | 用途 |
|---|---|
| `-machine q35` | モダンな PCIe チップセット（ACPI/APIC/PCI 構成が安定） |
| `-smp 4` | 4 コア CPU 構成（SMP マルチコア起動・処理のテスト用） |
| `-m 256M` | メモリサイズ指定 |
| `-bios /usr/share/ovmf/x64/OVMF.4m.fd` | UEFI ファームウェア (OVMF) を読み込む |
| `-drive format=raw,file=fat:rw:<dir>` | ホストディレクトリを仮想 FAT ドライブとしてマウント |
| `-serial stdio` | COM1 シリアル出力を標準出力へ接続（非対話・CI環境でハングする場合は `-serial file:serial.log` を推奨） |
| `-display none` / `-nographic` | ヘッドレス実行（CI や自動テストに必須） |
| `-no-reboot` | トリプルフォルト時に再起動せず終了する |
| `-device isa-debug-exit,iobase=0xf4,iosize=0x04` | OS からポート `0xF4` への書き込みで QEMU を任意の終了コードで終了させる（自動テスト用） |

### 2.3 仮想ネットワーク構成 (VirtIO-Net 複数 NIC)
ルーター OS のテストでは、WAN (IPv6 EtherIP トンネル側) と LAN (L2 ブリッジ側) の複数 NIC を接続する。

```bash
# 例: 2枚の VirtIO-Net NIC を接続（Legacy PCI モードで互換性確保）
qemu-system-x86_64 \
  -machine q35 -smp 4 -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:target/esp \
  -netdev user,id=wan0 \
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01,disable-modern=on \
  -netdev socket,id=lan0,mcast=230.0.0.1:1234 \
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02,disable-modern=on \
  -serial stdio -display none -no-reboot
```
- **2台の QEMU ルーター同士を接続する場合**:
  - `-netdev socket,listen=:12345` と `-netdev socket,connect=127.0.0.1:12345`、または `mcast=` を使うと root 権限 (TAP/bridge) なしで L2 ネットワークを仮想接続できる。
- **パケットキャプチャ**:
  - `-object filter-dump,id=f1,netdev=wan0,file=wan0.pcap` を追加すると、QEMU が自動で pcap ファイルを出力し `tcpdump`/`tshark` で解析できる。

### 2.4 デバッグテクニック
- **GDB リモートデバッグ**:
  - `-s -S` を付けると TCP 1234 番ポートで GDB 接続待ちのまま停止する。
  - `gdb -ex "target remote :1234"` でレジスタ・メモリ・逆アセンブルを確認可能。
- **CPU 例外・割り込みトレース**:
  - `-d int,cpu_reset -D qemu.log` を指定すると、トリプルフォルトやページフォルト、AP の SIPI 受信ログが `qemu.log` に詳細記録される。
- **タイムアウト付き自動テスト実行**:
  ```bash
  timeout 15s qemu-system-x86_64 ... -device isa-debug-exit,iobase=0xf4,iosize=0x04
  ```
  OS 側でセルフテスト成功時に `outb(0xF4, 0x10)` を実行すると、QEMU は `(0x10 << 1) | 1 = 33` で即座に終了する。

---

## 3. 開発・レビューチェックリスト

1. **`#![no_std]` 準拠**: コアライブラリに `std` 依存が混入していないか。
2. **境界チェック**: パケット長チェック不足によるスライス範囲外パニックがないか。
3. **エンディアン**: ネットワークバイトオーダー（ビッグエンディアン）とホストオーダーの変換ミスがないか。
4. **チェックサム**: IPv4 ヘッダ / TCP / UDP / ICMPv6 のチェックサム（疑似ヘッダ含む）が正確か。
5. **マルチコア安全性**: 共有状態のデータ競合・デッドロック・メモリオーダー不足 (`Acquire`/`Release`) がないか。
6. **実機/QEMU 検証**: `cargo test` だけでなく、実際に `x86_64-unknown-uefi` でビルドし QEMU `-smp 4` で起動・ログ検証したか。
