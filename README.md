# l2rt — UEFI ベアメタル L2 トンネルルーター OS

`l2rt` は、Rust で実装された **x86_64 UEFI ベアメタル向けの L2 トンネルルーター OS** です。Linux などのホスト OS や UEFI Boot Services に依存せず、UEFI から直接起動してハードウェア（ACPI/APIC、PCI、VirtIO-Net、シリアル）を制御します。コアライブラリは `#![no_std]` で、固定長バッファと静的テーブルを基本としたゼロヒープ指向の設計です。

## 主な機能

- **EtherIP over IPv6 (RFC 3378)**: IPv6 Next Header `97` (`0x61`) と 2 バイトの EtherIP ヘッダ (`0x30 0x00`) による L2 フレームのカプセル化・デカプセル化。RA/NDP からのアンダーレイ次ホップ MAC 自動解決および動的 MTU 反映に対応。
- **IPsec ESP (RFC 4303 + RFC 7634 ChaCha20-Poly1305 AEAD)**: IPv6 Transport Mode ESP（Next Header `50`）による EtherIP トンネルの暗号化・改ざん検知・64-bit リプレイ防止ウィンドウ・平文ダウングレード拒否・`show security ipsec` 統計表示。
- **VXLAN (IPv4 / IPv6) + 拡張可能な `TunnelRegistry`**: VNI・UDP ポート・トンネル名による検索に対応。新しいトンネルプロトコルを追加できる `L2TunnelCodec` / `TunnelRegistry` 抽象化（最大 16 トンネル）。
- **O(1) 4-way ハッシュ L2 ブリッジ (`bridge-domains`)**: 256 バケット × 4-way の固定長 FDB（最大 1024 エントリ）による高速な MAC 学習・転送・フラッディング。物理 NIC（`eth0`, `eth1` 等）とトンネル I/F（`etherip0` 等）を Junos 風 `bridge-domains` で柔軟にブリッジ可能。
- **IPv6 フラグメンテーション / リアセンブリ (RFC 8200)**: 動的パス MTU に応じた送信フラグメント分割と、64 同時セッション対応の受信リアセンブリ（順不同到着・タイムアウト対応）。
- **TCP MSS クランピング (RFC 6691)**: SYN パケットの TCP MSS オプションを設定上限値（デフォルト 1360、動的変更可）に書き換え、チェックサムを増分更新。
- **低レイテンシ・省CPUデータプレーン**: Modern VirtIO 1.0 + Legacy 両対応の VirtIO-Net（256 スロット RX/TX）、EtherIP/ESP の `smoltcp` 完全バイパス、ゼロコピー転送経路、APIC 100µs タイマー＋IDT による Adaptive Polling（アイドル時 `hlt` で低 CPU 使用率を維持）。
- **smoltcp ベースの管理スタック**: IPv4/IPv6、IPv6 RA/SLAAC 自動アドレス設定、TCP、ARP、NDP、LPM ルーティング、ICMP/ICMPv6 Ping を固定長ストレージで提供。
- **SSH-2.0 サーバー (`sunset` + RustCrypto)**: Curve25519/Ed25519 鍵交換・ChaCha20-Poly1305 暗号化、切断後の即時再接続対応、ソルト付き SHA-256（`$5$`）暗号化パスワード認証（デフォルト `admin` / `l2rt`、ポート 22）。
- **Juniper Junos 風 CLI シェル**: Operational Mode / Configuration Mode、十字キー（履歴・行中編集・Home/End・Ctrl-A/E）、文脈依存の `?` ヘルプ、`show | display set` / `compare` / `commit` / `rollback 0` をシリアル・SSH 共通で提供。
- **再起動をまたぐ設定の永続化**: VirtIO-Blk 設定ディスクによる CRC32 付き設定保存・復元（Proxmox VE / QEMU 対応）。
- **UEFI ブート可能 ISO + GitHub Actions**: `scripts/build-iso.sh` によるハイブリッド UEFI ISO の生成と、CI でのテスト・セルフテスト ISO の QEMU/OVMF 起動検証・GitHub Release 公開。

## クイックスタート

### 1. 単体テスト

```bash
cargo test -p l2rt-core
```

### 2. QEMU での自動マルチコア・セルフテスト

```bash
# 4 コアでデバッグビルドを実行（成功時は終了コード 33）
./scripts/run-qemu.sh 4

# 8 コアでリリースビルドを実行
PROFILE=release ./scripts/run-qemu.sh 8
```

シリアルログに `PASS:` が出力され、QEMU が終了コード `33` で終了すれば成功です。詳細は [docs/USAGE.md](docs/USAGE.md) を参照してください。

### 3. QEMU 対話モード（シリアル + SSH）

```bash
./scripts/run-qemu.sh 4 interactive
```

- シリアルコンソール: Junos 風プロンプト `admin@l2rt> `（旧 RouterShell は `l2rt> `）
- SSH: 別ターミナルから `ssh -p 2222 admin@127.0.0.1`、パスワードは `l2rt`
- 終了: CLI で `shutdown` / `request system power-off`、または QEMU で `Ctrl-A X`

### 4. UEFI ブート可能 ISO のビルド

```bash
./scripts/build-iso.sh
# => dist/l2rt-os.iso と dist/l2rt-os.iso.sha256

# 対話モード組み込み ISO
FEATURES=interactive ./scripts/build-iso.sh
```

## リポジトリ構成

```text
.
├── Cargo.toml                     # Cargo ワークスペース（l2rt-core / l2rt-kernel）
├── Cargo.lock
├── .cargo/config.toml             # x86_64-unknown-uefi 向け rustflags
├── crates/
│   ├── l2rt-core/                 # no_std プロトコル・データプレーン・CLI ライブラリ
│   │   ├── Cargo.toml
│   │   └── src/
│   │       ├── lib.rs             # モジュール公開
│   │       ├── types.rs           # MAC/IPv6/PortId/PacketBuf など基本型
│   │       ├── checksum.rs        # IPv4/TCP/UDP/ICMP チェックサム
│   │       ├── etherip.rs         # EtherIP over IPv6
│   │       ├── ipsec.rs           # IPsec ESP (RFC 4303 / RFC 7634 ChaCha20-Poly1305)
│   │       ├── vxlan.rs           # VXLAN (IPv4/IPv6)
│   │       ├── tunnel.rs          # L2TunnelCodec / TunnelRegistry
│   │       ├── bridge.rs          # O(1) 4-way ハッシュ L2 ブリッジ
│   │       ├── fragment.rs        # IPv6 フラグメンテーション/リアセンブリ
│   │       ├── mss.rs             # TCP MSS クランピング
│   │       ├── routing.rs         # ARP/NDP/LPM ルーティング
│   │       ├── netstack.rs        # smoltcp ベース管理スタック（SSH/Ping）
│   │       ├── pipeline.rs        # SMP ワーカーパイプライン・統計
│   │       ├── ssh.rs             # sunset ベース SSH-2.0 サーバー
│   │       ├── shell.rs           # RouterShell（Operational CLI）
│   │       ├── junos.rs           # Juniper Junos 風 CLI/設定モデル
│   │       └── persist.rs         # 永続設定のシリアライズ/ストレージ抽象化
│   └── l2rt-kernel/               # UEFI カーネルバイナリ
│       ├── Cargo.toml
│       └── src/
│           ├── main.rs            # efi_main・起動シーケンス・セルフテスト
│           ├── uefi.rs            # UEFI System Table/RSDP/ExitBootServices
│           ├── acpi.rs            # RSDP/XSDT/MADT 解析
│           ├── pci.rs             # PCI マルチバスコンフィグ空間スキャン
│           ├── virtio_net.rs      # VirtIO-Net (Modern 1.0 + Legacy, 256スロット)
│           ├── storage.rs         # VirtIO-Blk 永続設定ディスクドライバ
│           ├── idt.rs             # 最小 IDT・APIC タイマー/IPI 起床ハンドラ
│           ├── smp.rs             # AP トランポリン・マルチコア実行
│           ├── router_ctl.rs      # ルーター制御・対話ループ・SSH 統合
│           ├── ssh_client.rs      # セルフテスト用 SSH クライアント
│           ├── serial.rs          # COM1 シリアルドライバ
│           ├── io.rs              # ポート I/O・QEMU exit
│           ├── crypto.rs          # 乱数/暗号サポート
│           └── rng.rs             # CPU 機能検出・RDTSC
├── scripts/
│   ├── run-qemu.sh                # セルフテスト/対話モード起動
│   └── build-iso.sh               # UEFI ブート可能 ISO 生成
├── .github/workflows/build-iso.yml# CI: テスト・ISO 生成・起動検証・Release
├── docs/
│   └── USAGE.md                   # 詳細な使い方・CLI リファレンス
└── SKILLS.md                      # ベアメタル Rust / QEMU 開発スキルガイド
```

## ドキュメント

- [docs/USAGE.md](docs/USAGE.md) — 前提ツール、ビルド、QEMU 実行、永続設定ディスク、マルチルーター実験、完全な CLI リファレンス、設定レシピ、ISO ビルド、GitHub Actions の詳細。
- [SKILLS.md](SKILLS.md) — UEFI/`no_std` Rust、マルチコア SMP、VirtIO、プロトコル実装、QEMU デバッグのスキルガイド。
