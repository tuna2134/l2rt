# l2rt 使い方ガイド

このドキュメントでは、`l2rt` のビルド、QEMU での実行、Junos 風 CLI の操作、設定レシピ、UEFI ISO の作成、GitHub Actions ワークフローについて説明します。

---

## 1. 前提条件とビルド

### 1.1 必要なツール

| 用途 | 必要なもの |
|---|---|
| Rust ビルド | `rustup` / stable Rust、ターゲット `x86_64-unknown-uefi` |
| QEMU 実行 | `qemu-system-x86_64`、OVMF ファームウェア (`ovmf`) |
| ISO 作成 | `xorriso`、`dosfstools` (`mkfs.vfat`)、`mtools` (`mcopy`/`mmd`) |

Debian/Ubuntu の例:

```bash
sudo apt-get update
sudo apt-get install -y qemu-system-x86 ovmf xorriso dosfstools mtools
```

Rust ターゲットを追加します:

```bash
rustup target add x86_64-unknown-uefi
```

`scripts/run-qemu.sh` は OVMF を `/usr/share/ovmf/x64/OVMF.4m.fd` に固定して参照します。ディストリビューションによって配置が異なる場合は、このパスに OVMF が存在することを確認してください（例: `/usr/share/ovmf/OVMF.fd` や `/usr/share/OVMF/OVMF_CODE.fd`）。

### 1.2 ターゲット設定

`.cargo/config.toml` により `x86_64-unknown-uefi` 向けに次の rustflags が設定されています。

- `-C target-feature=-soft-float,+sse,+sse2`
- `--cfg getrandom_backend="custom"`
- `--cfg curve25519_dalek_backend="u64"`

これにより `smoltcp` / `sunset` / RustCrypto 系クレートをベアメタル UEFI ターゲットでビルドできます。

### 1.3 ホスト単体テスト

```bash
cargo test -p l2rt-core
```

`l2rt-core` はホストターゲットでテスト可能で、プロトコル処理、ブリッジ、ルーティング、CLI、SSH などの単体テストが実行されます。

### 1.4 カーネルのビルド

```bash
# デバッグビルド
cargo build -p l2rt-kernel --target x86_64-unknown-uefi

# リリースビルド
cargo build -p l2rt-kernel --target x86_64-unknown-uefi --release

# 対話機能つきビルド
cargo build -p l2rt-kernel --target x86_64-unknown-uefi --features interactive
```

生成される EFI バイナリ:

- デバッグ: `target/x86_64-unknown-uefi/debug/l2rt-kernel.efi`
- リリース: `target/x86_64-unknown-uefi/release/l2rt-kernel.efi`

---

## 2. QEMU での実行

`scripts/run-qemu.sh` の引数は次の通りです。

```text
./scripts/run-qemu.sh [CPUS] [MODE]
```

- `CPUS`: CPU コア数（デフォルト `4`）
- `MODE`: `selftest`（デフォルト）または `interactive`
- 環境変数 `PROFILE`: `debug`（デフォルト）または `release`

スクリプトはカーネルをビルドし、`target/esp/EFI/BOOT/BOOTX64.EFI` に配置して QEMU を起動します。QEMU は `-machine q35`、`-m 256M`、2 枚の VirtIO-Net（WAN `52:54:00:12:34:01` / LAN `52:54:00:12:34:02`、`disable-modern=on`）、`isa-debug-exit` (`0xf4`) を使用します。

### 2.1 自動マルチコア・セルフテスト

```bash
./scripts/run-qemu.sh 4
PROFILE=release ./scripts/run-qemu.sh 8
```

- QEMU は `timeout 25s` で実行され、シリアル出力は `target/qemu-serial.log` に保存・表示されます。
- カーネルは全オンラインコアで EtherIP / IPv6 フラグメント / MSS クランピング / L2 ブリッジの 4 タスクを実行し、ダイジェスト一致を検証します。続けて制御プレーン、VXLAN/EtherIP/TunnelRegistry、JunosShell、SSH-2.0、シリアル CLI のセルフテストを実行します。
- 成功時はシリアルログに `PASS:` が出力され、`isa-debug-exit` により QEMU が終了コード **33** で終了します。スクリプトは終了コード 33 を成功として扱います。
- 失敗時やタイムアウト時は終了コードが 33 以外になり、スクリプトはエラー終了します。

### 2.2 対話モード（シリアル + SSH）

```bash
./scripts/run-qemu.sh 4 interactive
```

`interactive` を指定すると `--features interactive` でビルドされ、WAN 側に `hostfwd=tcp::2222-:22` が追加されます。セルフテスト成功後にシェルが起動します。

- **シリアルコンソール**: QEMU の stdio に接続（`-serial mon:stdio`）。
  - Junos 風 CLI のバナー `l2rt Junos-style CLI` とプロンプト `admin@l2rt> ` が表示されます。
  - Configuration Mode では `[edit]`（階層移動時は `[edit <path>]`）と `admin@l2rt# ` に変わります。
  - 旧 `RouterShell` 単体のプロンプトは `l2rt> ` です。
- **SSH**: ホストの TCP 2222 番がゲストの SSH (TCP 22) に転送されます。

```bash
ssh -p 2222 admin@127.0.0.1
# パスワード: l2rt
```

- SSH 認証情報はデフォルトでユーザー名 `admin`、パスワード `l2rt` です（`SshServerConfig::default_config()`）。
- ホスト鍵は固定シードから生成されるため、再接続時に known_hosts の警告が出る場合は `ssh -o StrictHostKeyChecking=no -p 2222 admin@127.0.0.1` などで回避できます。
- 終了方法:
  - CLI で `shutdown` または `request system power-off`
  - QEMU シリアルから `Ctrl-A X`

### 2.3 永続設定ディスク (`target/l2rt-config.img` / VirtIO-Blk)

設定の永続化先は raw イメージ `target/l2rt-config.img` です。QEMU に VirtIO-Blk デバイスとして接続し、同じイメージを指定して再起動することで、`commit` 済みの設定を再起動後も復元するワークフローです。

#### ディスクイメージの作成

```bash
qemu-img create -f raw target/l2rt-config.img 1M
```

任意のイメージ作成方法（例: `truncate -s 1M target/l2rt-config.img`）でも構いません。初回作成後は同じファイルを再利用します。

#### VirtIO-Blk として接続して起動

`scripts/run-qemu.sh` は設定ディスクを自動では接続しないため、同等の QEMU オプションに VirtIO-Blk ドライブを追加して起動します。

```bash
# 対話用 ESP を用意（初回のみ、または run-qemu.sh 実行後）
mkdir -p target/esp/EFI/BOOT
cargo build -p l2rt-kernel --target x86_64-unknown-uefi --features interactive
cp target/x86_64-unknown-uefi/debug/l2rt-kernel.efi target/esp/EFI/BOOT/BOOTX64.EFI

qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+apic \
  -smp 4 \
  -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:target/esp \
  -drive if=none,id=cfg0,format=raw,file=target/l2rt-config.img \
  -device virtio-blk-pci,drive=cfg0 \
  -netdev user,id=wan0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01,disable-modern=on \
  -netdev user,id=lan0 \
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02,disable-modern=on \
  -serial mon:stdio \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

#### 設定を保存して再起動後に確認する手順

```text
admin@l2rt> configure
[edit]
admin@l2rt# set system host-name edge1
admin@l2rt# set security flow tcp-mss all-tcp mss 1340
admin@l2rt# set routing-options static route 10.10.0.0/16 next-hop 10.0.0.2 metric 10
admin@l2rt# commit
commit complete
admin@l2rt# exit
admin@l2rt> show configuration | display set
```

1. `commit` で候補設定を検証・確定します。
2. `shutdown` または `request system power-off` で終了します。
3. **同じ `target/l2rt-config.img` を指定して** QEMU を再起動します。
4. 起動後に `show configuration | display set`（運用モード）または `configure` → `show` で設定が復元されていることを確認します。`show route` で静的ルートが反映されていることも確認できます。

> **永続化の仕組み**: `crates/l2rt-core/src/persist.rs`（`L2RT` マジック＋CRC-32 付き Junos `set` コンテナ）および `crates/l2rt-kernel/src/storage.rs`（Legacy VirtIO-Blk ドライバ）が実装済みで、`scripts/run-qemu.sh` は `target/l2rt-config.img`（1 MiB）を自動生成・接続します。`commit` 時に自動保存され、再起動後に自動復元されます。

### 2.4 マルチルーター QEMU ラボ（`-netdev socket`）

2 台の QEMU ルーターを `-netdev socket` で L2 接続し、EtherIP/VXLAN やブリッジを実験できます。QEMU の socket netdev は root 権限なしで仮想イーサネットセグメントを作れます。

まずルーターごとの ESP と設定ディスク（必要なら）を準備します:

```bash
# 対話用 EFI をビルド
cargo build -p l2rt-kernel --target x86_64-unknown-uefi --features interactive

# ルーター A / B 用の ESP（QEMU の fat:rw を共有しないよう別ディレクトリにする）
mkdir -p target/esp-a/EFI/BOOT target/esp-b/EFI/BOOT
cp target/x86_64-unknown-uefi/debug/l2rt-kernel.efi target/esp-a/EFI/BOOT/BOOTX64.EFI
cp target/x86_64-unknown-uefi/debug/l2rt-kernel.efi target/esp-b/EFI/BOOT/BOOTX64.EFI

# ルーターごとの設定ディスク（任意）
qemu-img create -f raw target/l2rt-config-a.img 1M
qemu-img create -f raw target/l2rt-config-b.img 1M
```

ターミナル A で Router A（socket サーバー）を起動します:

```bash
qemu-system-x86_64 \
  -machine q35 -cpu qemu64,+apic -smp 4 -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:target/esp-a \
  -netdev user,id=wan0,hostfwd=tcp::2222-:22 \
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01,disable-modern=on \
  -netdev socket,id=lan0,listen=:12345 \
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02,disable-modern=on \
  -serial mon:stdio -display none -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

ターミナル B で Router B（socket クライアント）を起動します:

```bash
qemu-system-x86_64 \
  -machine q35 -cpu qemu64,+apic -smp 4 -m 256M \
  -bios /usr/share/ovmf/x64/OVMF.4m.fd \
  -drive format=raw,file=fat:rw:target/esp-b \
  -netdev user,id=wan0,hostfwd=tcp::2223-:22 \
  -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:11,disable-modern=on \
  -netdev socket,id=lan0,connect=127.0.0.1:12345 \
  -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:12,disable-modern=on \
  -serial mon:stdio -display none -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

- 先に Router A（`listen=:12345`）を起動し、次に Router B（`connect=127.0.0.1:12345`）を起動します。
- 共有 L2 セグメント上で MAC アドレスが重複しないよう、各ルーターの NIC に異なる MAC を設定しています。
- SSH は Router A が `localhost:2222`、Router B が `localhost:2223` に転送されます。
- マルチキャスト方式を使う場合は、両方に `-netdev socket,id=lan0,mcast=230.0.0.1:1234` を指定する方法もあります。
- パケットキャプチャには `-object filter-dump,id=f1,netdev=lan0,file=lan0.pcap` を追加します。

---

### 2.5 Proxmox VE での実行と設定の永続化

Proxmox VE 上で `l2rt`（`FEATURES=interactive` ISO 等）を運用し、再起動後も設定を保持するための構成手順です。

#### VM 推奨設定（Proxmox VE）
- **BIOS**: `OVMF (UEFI)`（Secure Boot 無効 / Pre-Enroll keys オフ）
- **Machine**: `q35`（推奨）または `i440fx`。`storage.rs` は Modern VirtIO 1.0 PCI MMIO（Legacy フォールバック付き）に対応しているため、`q35` でも `VirtIO Block` をそのまま利用できます。
- **NIC**: `VirtIO (paravirtualized)` を必要枚数追加（例: `net0` = アンダーレイ WAN / RA 管理用 `eth0`、`net1` = L2 ブリッジ用 `eth1`）。実 VirtIO MAC アドレスが自動検出されます。
- **Serial Port**: `serial0` を追加（`qm terminal <VMID>` でシリアルコンソール接続可能）

#### 永続設定ディスクの追加手順
`l2rt` は **VirtIO-Blk (`virtio0` 等) の生ディスク先頭セクタ（Sector 0 から 16 KiB）** に、`L2RT` マジック＋CRC32 チェックサム＋`set ...` 設定テキストを直接書き込みます。

1. **ブート用 ISO / EFI ディスクとは別に**、設定保存専用の VirtIO Block ディスクを追加します。
   - **Web GUI**: VM → `Hardware` → `Add` → `Hard Disk` → Bus/Device: **`VirtIO Block`**（`virtio0` 等）、サイズ: 最小（例: `1 GiB`、`Discard` オフ）。※ **`SCSI` / `SATA` / `IDE` は非対応**です。
   - **Proxmox シェル（軽量な 1 MiB raw イメージを割り当てる場合）**:
     ```bash
     # 例: VMID=100、local-lvm またはディレクトリストレージに小さな VirtIO-Blk ディスクを追加
     qm set 100 --virtio0 local-lvm:1
     ```
2. VM を起動し、起動ログに VirtIO-Blk 認識ログが出ることを確認します。
3. CLI で設定して `commit` を実行すると、以下のように表示されディスクへ即座に保存されます。
   ```text
   commit complete
   [persist] configuration saved to disk (XXX bytes)
   ```
4. 再起動時、起動直後に CRC32 検証付きで自動復元され、インターフェース・`etherip0`・`bridge-domains`・`security ipsec`・暗号化済みログインパスワードがすべて自動適用されます。

> **補足（`q35` マシンタイプの場合）**: `storage.rs`（VirtIO-Blk ドライバ）は Modern VirtIO 1.0 PCI MMIO を優先して使用し、利用できない場合は Legacy I/O BAR0 にフォールバックします。そのため `q35` 環境でも `VirtIO Block` はネイティブに動作し、`i440fx` へ変更する必要はありません（`disable-legacy=on` やホスト側キューサイズが 256 を超える構成にも対応します）。

---

## 3. Juniper Junos 風 CLI リファレンス

### 3.1 モードとプロンプト

| モード | プロンプト | 説明 |
|---|---|---|
| Operational Mode | `admin@l2rt> ` | 状態表示・ping・ベンチマーク・終了など |
| Configuration Mode | `[edit]`（階層移動時は `[edit <path>]`）に続く `admin@l2rt# ` | 候補設定の編集・commit・rollback |
| 旧 RouterShell | `l2rt> ` | `shell.rs` の Operational CLI。`route add/del` などの互換コマンドを提供 |

- プロンプトのホスト名はアクティブ設定の `system host-name` に追従します（commit 後）。
- バナーは `l2rt Junos-style CLI` です。
- 行編集: バックスペース / DEL で削除、`Ctrl-C` で入力行キャンセル。改行は CR/LF 両対応。
- 1 行は最大 256 バイト、1 コマンドのトークンは最大 32 個です。

### 3.2 Operational Mode コマンド

| コマンド | 説明 |
|---|---|
| `configure` / `edit` | Configuration Mode へ入る |
| `show configuration` / `show config` | アクティブ設定を階層（brace）形式で表示 |
| `show configuration \| display set` | アクティブ設定を `set` コマンド形式で表示 |
| `show configuration \| compare` | アクティブ設定と候補設定の差分を `+` / `-` 形式で表示 |
| `show` | 上記の `show configuration` と同等 |
| `show \| display set` | アクティブ設定を `set` 形式で表示 |
| `show status` | オンラインコア数、uptime ticks、NIC 数、SSH 接続/認証状態 |
| `show interfaces` / `show if` | ポート（LAN/トンネル）、MAC、IPv4/IPv6 アドレス |
| `show mac` / `show ethernet-switching table` | MAC アドレステーブル（FDB） |
| `show arp` | ARP キャッシュ |
| `show ndp` / `show ipv6 neighbors` | NDP キャッシュ |
| `show route` / `show routes` | IPv4/IPv6 ルーティングテーブル |
| `show tunnels` / `show tunnel` / `tunnel show` | カーネルのトンネル設定・MTU・MSS |
| `show system statistics` / `stats` | ワーカー別送受信統計 |
| `ping <ipv4\|ipv6> [count <n>\|<n>]` | ICMP/ICMPv6 Echo。デフォルト 4 回、最大 16 回 |
| `bench [packets]` | パケットベンチマーク。デフォルト 1000 パケット |
| `request system bench [packets]` | 同上（Junos 風） |
| `request system power-off` | シャットダウン |
| `shutdown` / `poweroff` | シャットダウン |
| `exit` / `quit` | セッション終了（SSH 切断、シリアルは再プロンプト） |
| `help` / `?` | コマンド一覧 |

#### Operational Mode の互換コマンド（`KernelShell` 経由）

カーネルの対話ループでは、Operational Mode の先頭が `route` のコマンドを旧 `RouterShell` に委譲します。

```text
route add <cidr> [via <gw>] [dev <port>] [metric <n>]
route del <cidr>
```

例:

```text
admin@l2rt> route add 172.16.0.0/12 via 10.0.0.2 dev 1 metric 5
Added IPv4 route 172.16.0.0/12
admin@l2rt> route del 172.16.0.0/12
Deleted IPv4 route 172.16.0.0/12
```

`dev` は数値のポート ID です（`0` = LAN、`1` = トンネル）。`show route` の実行結果例:

```text
IPv4 routes:
  10.0.0.0/24 via connected dev 0 metric 0
  10.1.0.0/16 via 192.168.1.254 dev 0 metric 10
IPv6 routes:
  2001:db8:1::/64 via fe80::1 dev 0 metric 20
```

その他の表示例:

```text
admin@l2rt> show status
Online cores: 4
Uptime ticks: ...
NIC count: 2
SSH connected: false
SSH authenticated: false

admin@l2rt> show tunnels
Tunnel port 1
  local 2001:db8::1 remote 2001:db8::2
  local mac 02:00:00:00:00:01 remote mac 02:00:00:00:00:02
  hop_limit 64 traffic_class 0 flow_label 0
  tunnel_mtu 1280 max_mss 1360
```

`show status` の `SSH connected` / `SSH authenticated` は SSH セッションの状態に応じて変化します。

### 3.3 Configuration Mode コマンド

| コマンド | 説明 |
|---|---|
| `configure` / `edit` | （Operational Mode から）Configuration Mode へ入る |
| `set <path> ...` | 候補設定にステートメントを設定（同種の既存値は上書き） |
| `delete <path> ...` | 候補設定からステートメントを削除 |
| `edit <path>` | 設定階層を移動（`edit` のみで階層をクリア） |
| `up` | 1 階層上へ移動 |
| `top` | 階層の先頭へ移動 |
| `show` | 候補設定を階層（brace）形式で表示 |
| `show \| display set` | 候補設定を `set` コマンド形式で表示 |
| `show \| compare` | アクティブ設定との差分を `+` / `-` 付き `set` 形式で表示 |
| `commit` | 候補設定を検証し、差分を適用してアクティブ設定にする |
| `commit check` | 検証のみ行う（適用しない） |
| `commit and-quit` | commit 後に Operational Mode へ戻る |
| `rollback` / `rollback 0` | 候補設定をアクティブ設定の状態へ戻す（`0` のみ対応） |
| `run <operational-command>` | Configuration Mode のまま Operational コマンドを実行 |
| `exit` / `quit` | Operational Mode へ戻る（未 commit の変更があれば警告） |
| `exit configuration-mode` | Operational Mode へ戻る |
| `help` / `?` | Configuration Mode のコマンド一覧 |

補足:

- `commit check` は全設定の妥当性（ホスト名、MSS、インターフェース、トンネル、静的ルート、テーブル容量）を検証し、成功時に `configuration check succeeds`、失敗時に `error: ...` と `configuration check fails` を表示します。
- `commit` は検証後、静的 IPv4/IPv6 ルートの差分を実行中のルーティングテーブルへ追加・削除し、`commit complete` を表示します。ルート以外の設定ステートメントはアクティブ設定として保持され、`show configuration` / `show | display set` に反映されます。
- `rollback 0` 以外の番号を指定すると `error: only rollback 0 is supported` となります。
- 未 commit の変更がある状態で `exit` / `quit` すると `Warning: uncommitted configuration changes discarded` が表示されます。

### 3.4 設定ステートメント一覧

#### システム・ログイン（暗号化パスワード）

```text
set system host-name <name>
delete system host-name

set system login user <username> password <plaintext>
set system login user <username> authentication plain-text-password <plaintext>
set system login user <username> authentication encrypted-password <$5$salt$hash>
delete system login [user <username>]
```

- ホスト名・ユーザー名・パスワードは 1〜32 バイト。`delete system host-name` で `l2rt`、`delete system login` でデフォルト（`admin` / `l2rt`）に戻ります。
- `password` / `plain-text-password` で入力したパスワードは**即座に 256 ラウンドのソルト付き SHA-256（`$5$<16桁hex>$<64桁hex>`）へハッシュ化**され、平文はメモリ上の設定・`show configuration`・永続ディスクのいずれにも残りません。

#### インターフェースアドレス・RA・有効/無効

```text
set interfaces <ifname> unit 0 family inet address <ipv4>/<prefix>
set interfaces <ifname> unit 0 family inet6 address <ipv6>/<prefix>
set interfaces <ifname> unit 0 family inet6 autoconf
set interfaces <ifname> disable
delete interfaces <ifname> [unit 0 family inet|inet6 address|autoconf]
delete interfaces <ifname> disable
delete interfaces <ifname>
```

- `autoconf`（または `ra`）を設定すると、IPv6 Router Advertisement（SLAAC）による自動アドレス・デフォルトルーター学習を有効化します。
- 物理 NIC は実検出されたもののみ `show interfaces` に表示され、設定状態は `[enabled]` / `[disabled]` / `[unconfigured]` で明示されます（ブリッジ所属 NIC も `[enabled]` になります）。

#### ブリッジドメイン (`bridge-domains`)

```text
set bridge-domains <bd-name> interface <ifname>
delete bridge-domains <bd-name> [interface <ifname>]
```

- 最大 4 ドメイン、各ドメイン最大 8 メンバー（物理 NIC `eth0` / `eth1` 等とトンネル I/F `etherip0` 等の混在可）。
- 例: `eth1` と `etherip0` をブリッジし、`eth0` を IPv6 アンダーレイとする構成:
  ```text
  set bridge-domains br0 interface eth1
  set bridge-domains br0 interface etherip0
  ```

#### IPsec ESP (`security ipsec`)

```text
set security ipsec tunnel <tunnel-name> spi <u32-or-0xhex>
set security ipsec tunnel <tunnel-name> spi-in <u32-or-0xhex>
set security ipsec tunnel <tunnel-name> spi-out <u32-or-0xhex>
set security ipsec tunnel <tunnel-name> key <64-hex-chars>
set security ipsec tunnel <tunnel-name> salt <8-hex-chars>
delete security ipsec [tunnel <tunnel-name>]
```

- **暗号方式**: RFC 4303 IPv6 Transport Mode ESP（Next Header `50`）＋ RFC 7634 `ENCR_CHACHA20_POLY1305`（256-bit 鍵 + 32-bit ソルト + 128-bit Poly1305 タグ + 64-bit リプレイ防止ウィンドウ）。
- IPsec 有効時は同一トンネル宛ての平文 EtherIP パケットを自動拒否します（ダウングレード防止）。
- 運用確認は Operational Mode で `show security ipsec` を実行します（SPI、送受信数、`auth_failures`、`replay_drops` を表示）。

#### トンネル

**EtherIP over IPv6:**

```text
set interfaces <tunnel-name> tunnel type etherip-v6 local <ipv6> remote <ipv6> [mtu <n>]
delete interfaces <tunnel-name> tunnel
```

- `local` と `remote` は必須（IPv6）。
- `mtu` のデフォルトは `1280`。
- 例: `set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1400`

**VXLAN:**

```text
set interfaces <tunnel-name> tunnel type vxlan vni <vni> local <ipv4|ipv6> remote <ipv4|ipv6> [port <port>] [mtu <n>]
delete interfaces <tunnel-name> tunnel
```

- `vni` は `u32`、`port` のデフォルトは `4789`、`mtu` のデフォルトは `1500`。
- `local` と `remote` は必須で、同じアドレスファミリ（IPv4 同士または IPv6 同士）である必要があります。
- 例（IPv4）: `set interfaces vxlan0 tunnel type vxlan vni 100 local 10.0.0.1 remote 10.0.0.2 port 4789 mtu 1450`
- 例（IPv6）: `set interfaces vxlan0 tunnel type vxlan vni 100 local 2001:db8::1 remote 2001:db8::2 port 4789 mtu 1450`
- `set interfaces <name> tunnel ...` は同じ名前のトンネルステートメントを丸ごと置き換えます。オプションを変更する場合も `vni` / `local` / `remote` / `port` / `mtu` をすべて指定してください。

#### 静的ルート

```text
set routing-options static route <ipv4-cidr> next-hop <ipv4> [metric <n>]
delete routing-options static route <ipv4-cidr>

set routing-options rib inet6.0 static route <ipv6-cidr> next-hop <ipv6> [metric <n>]
delete routing-options rib inet6.0 static route <ipv6-cidr>
```

- `next-hop` は必須、`metric` のデフォルトは `0`。
- 同じプレフィックスの設定は上書き（upsert）されます。
- 存在しないルートの `delete` はエラー（`IPv4 static route not found` / `IPv6 static route not found`）になります。

#### TCP MSS クランピング

```text
set security flow tcp-mss all-tcp mss <n>
delete security flow tcp-mss all-tcp mss
```

- `<n>` は 0 以外の `u16`。デフォルトは `1360`。
- `delete security flow tcp-mss ...` でデフォルト `1360` に戻ります。
- `commit` 時に `tcp-mss` およびトンネルの `mtu`（例: `mtu 1500`）はデータプレーンへ動的に反映されます。IPsec 併用時は ESP オーバーヘッド（最大 37B）を考慮し `mtu 1500`・`mss 1320` 程度を推奨します。

### 3.5 設定容量とデフォルト値

| 項目 | 値 |
|---|---|
| インターフェース設定数 | 最大 8 (`MAX_JUNOS_INTERFACES`) |
| トンネル設定数 | 最大 8 (`MAX_JUNOS_TUNNELS`) |
| ブリッジドメイン数 | 最大 4（各最大 8 メンバー） |
| IPv4 静的ルート数 | 最大 32 (`MAX_JUNOS_STATIC_V4`) |
| IPv6 静的ルート数 | 最大 32 (`MAX_JUNOS_STATIC_V6`) |
| IPv6 フラグメント同時再構築数 | 64 (`MAX_REASSEMBLY_SESSIONS`) |
| VirtIO-Net RX/TX リングスロット | 各 256 (`RX_SLOT_COUNT` / `TX_SLOT_COUNT`) |
| 名前の最大長（ホスト名/インターフェース/トンネル） | 32 バイト |
| デフォルトホスト名 | `l2rt` |
| デフォルトログイン | `admin` / `l2rt`（変更後は `$5$` ソルト付き SHA-256 保存） |
| デフォルト TCP MSS | `1360` |
| EtherIP デフォルト MTU | `1280`（`mtu 1500` 指定で通常 TCP の断片化を回避可能） |
| VXLAN デフォルト MTU | `1500` |
| VXLAN デフォルトポート | `4789` |
| IPsec 暗号方式 | `chacha20-poly1305` (RFC 7634) |

---

## 4. 実用的な設定レシピ

すべてのレシピは Operational Mode から `configure` で入り、`show | compare` で差分確認、`commit check`、`commit` の順で適用します。

### 4.1 EtherIP over IPv6 トンネル

```text
admin@l2rt> configure
[edit]
admin@l2rt# set system host-name edge1
admin@l2rt# set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
admin@l2rt# set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64
admin@l2rt# set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1280
admin@l2rt# show | compare
- set system host-name l2rt
+ set system host-name edge1
+ set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
+ set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64
+ set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1280
[edit]
admin@l2rt# commit check
configuration check succeeds
admin@l2rt# commit
commit complete
[edit]
admin@l2rt# show | display set
set system host-name edge1
set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24
set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64
set interfaces et-0/0/0 tunnel type etherip-v6 local 2001:db8::1 remote 2001:db8::2 mtu 1280
set security flow tcp-mss all-tcp mss 1360
[edit]
admin@l2rt# exit
admin@edge1>
```

### 4.2 VXLAN トンネル（IPv4 / IPv6）

IPv4 アンダーレイ:

```text
admin@l2rt> configure
[edit]
admin@l2rt# set interfaces vxlan0 tunnel type vxlan vni 100 local 10.0.0.1 remote 10.0.0.2 port 4789 mtu 1450
admin@l2rt# commit check
configuration check succeeds
admin@l2rt# commit
commit complete
```

IPv6 アンダーレイ:

```text
admin@l2rt> configure
[edit]
admin@l2rt# set interfaces vxlan0 tunnel type vxlan vni 100 local 2001:db8::1 remote 2001:db8::2 port 4789 mtu 1450
admin@l2rt# commit
commit complete
```

トンネル削除:

```text
admin@l2rt> configure
[edit]
admin@l2rt# delete interfaces vxlan0 tunnel
admin@l2rt# commit
commit complete
```

### 4.3 静的 IPv4 / IPv6 ルート

```text
admin@l2rt> configure
[edit]
admin@l2rt# set interfaces ge-0/0/0 unit 0 family inet address 192.168.1.1/24
admin@l2rt# set routing-options static route 10.1.0.0/16 next-hop 192.168.1.254 metric 10
admin@l2rt# set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop fe80::1 metric 20
admin@l2rt# commit
commit complete
[edit]
admin@l2rt# run show route
IPv4 routes:
  192.168.1.0/24 via connected dev 0 metric 0
  10.1.0.0/16 via 192.168.1.254 dev 0 metric 10
IPv6 routes:
  2001:db8:1::/64 via fe80::1 dev 0 metric 20
[edit]
admin@l2rt# exit
```

ルート削除と再 commit:

```text
admin@l2rt> configure
[edit]
admin@l2rt# delete routing-options static route 10.1.0.0/16
admin@l2rt# delete routing-options rib inet6.0 static route 2001:db8:1::/64
admin@l2rt# show | compare
- set routing-options static route 10.1.0.0/16 next-hop 192.168.1.254 metric 10
- set routing-options rib inet6.0 static route 2001:db8:1::/64 next-hop fe80::1 metric 20
admin@l2rt# commit
commit complete
```

### 4.4 TCP MSS クランピング

```text
admin@l2rt> configure
[edit]
admin@l2rt# set security flow tcp-mss all-tcp mss 1340
admin@l2rt# show | compare
- set security flow tcp-mss all-tcp mss 1360
+ set security flow tcp-mss all-tcp mss 1340
admin@l2rt# commit
commit complete
admin@l2rt# exit
admin@l2rt> show configuration | display set
...
set security flow tcp-mss all-tcp mss 1340
```

デフォルトに戻す場合:

```text
admin@l2rt> configure
[edit]
admin@l2rt# delete security flow tcp-mss all-tcp mss
admin@l2rt# commit
commit complete
```

### 4.5 保存と再起動後の検証

```text
admin@l2rt> configure
[edit]
admin@l2rt# set system host-name edge1
admin@l2rt# set security flow tcp-mss all-tcp mss 1340
admin@l2rt# set routing-options static route 10.10.0.0/16 next-hop 10.0.0.2 metric 10
admin@l2rt# show | compare
admin@l2rt# commit check
configuration check succeeds
admin@l2rt# commit
commit complete
admin@l2rt# exit
admin@l2rt> show configuration | display set
```

再起動して同じ `target/l2rt-config.img` を VirtIO-Blk で接続した後:

```text
admin@l2rt> show configuration | display set
set system host-name edge1
set routing-options static route 10.10.0.0/16 next-hop 10.0.0.2 metric 10
set security flow tcp-mss all-tcp mss 1340
admin@l2rt> show route
```

設定ディスクの作成・接続手順と現行実装の注意点は「2.3 永続設定ディスク」を参照してください。

---

## 5. UEFI ブート可能 ISO の作成

### 5.1 ビルド

```bash
./scripts/build-iso.sh
```

デフォルトではリリースビルドのカーネルから `dist/l2rt-os.iso` と `dist/l2rt-os.iso.sha256` を生成します。ISO は ISO-9660 / El Torito + GPT ハイブリッドの UEFI ブート可能イメージで、ボリュームラベルは `L2RT_OS` です。

主な環境変数:

| 変数 | デフォルト | 説明 |
|---|---|---|
| `PROFILE` | `release` | `release` / `debug`（`dev`） / 任意の Cargo プロファイル |
| `FEATURES` | 空 | カーネルに渡す `--features`（例: `interactive`） |
| `ISO_OUT` | `dist/l2rt-os.iso` | 出力 ISO パス（`.sha256` も同梱生成） |
| `SKIP_BUILD` | `0` | `1` でカーネルビルドをスキップ |
| `EFI_BIN` | プロファイルに応じたパス | 使用する EFI バイナリを明示指定 |

使用例:

```bash
# セルフテスト用 ISO
PROFILE=release ISO_OUT=dist/l2rt-os-selftest.iso ./scripts/build-iso.sh

# 対話モード組み込み ISO
FEATURES=interactive PROFILE=release ISO_OUT=dist/l2rt-os.iso ./scripts/build-iso.sh

# 既存の EFI バイナリを再利用して ISO だけ作る
SKIP_BUILD=1 EFI_BIN=target/x86_64-unknown-uefi/release/l2rt-kernel.efi ./scripts/build-iso.sh
```

`build-iso.sh` は `xorriso` / `mkfs.vfat` / `mcopy` / `mmd` の存在を確認し、無い場合は `sudo apt-get install -y xorriso dosfstools mtools` を案内して終了します。ISO 内訳:

- `EFI/BOOT/BOOTX64.EFI` — UEFI ブートローダー兼カーネル
- `efiboot.img` — FAT16 (8 MiB, ラベル `L2RT_ESP`) の UEFI System Partition イメージ
- `startup.nsh` — UEFI シェル用フォールバックスクリプト（`\EFI\BOOT\BOOTX64.EFI` を実行）
- `README-INSTALL.txt` — インストール・起動ガイド

### 5.2 実機 USB への書き込み

```bash
# /dev/sdX は対象デバイスに置き換える（データは完全に消去される）
sudo dd if=dist/l2rt-os.iso of=/dev/sdX bs=4M status=progress oflag=sync
```

ファームウェアのブートメニュー（F12/F10/Esc など）から UEFI USB デバイスを選択します。未署名 EFI バイナリを拒否するファームウェアでは Secure Boot を無効化してください。

### 5.3 ISO を QEMU/OVMF で起動

```bash
qemu-system-x86_64 \
  -machine q35 \
  -cpu qemu64,+apic \
  -smp 4 \
  -m 256M \
  -bios /usr/share/ovmf/OVMF.fd \
  -cdrom dist/l2rt-os.iso \
  -serial mon:stdio \
  -display none \
  -no-reboot \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

OVMF のパスが異なる場合は `/usr/share/ovmf/x64/OVMF.4m.fd` などに読み替えてください。セルフテスト ISO はシリアルログに `PASS:` を出力し、成功時に終了コード 33 で QEMU を終了します。対話モード ISO はセルフテスト後にシェルを起動します。

---

## 6. GitHub Actions CI / Release ワークフロー

`.github/workflows/build-iso.yml` は次のイベントで実行されます。

- `main` / `master` ブランチへの `push`
- `v*` 形式のタグの `push`
- `pull_request`
- `workflow_dispatch`（手動実行。`interactive` boolean 入力あり）

ジョブ `test-and-build-iso`（`ubuntu-latest`）の流れ:

1. リポジトリをチェックアウト（`actions/checkout@v4`）。
2. `dtolnay/rust-toolchain@stable` で stable Rust と `x86_64-unknown-uefi` ターゲットを導入。
3. `Swatinem/rust-cache@v2` で Cargo キャッシュを復元。
4. `xorriso dosfstools mtools ovmf qemu-system-x86` をインストール。
5. `cargo test -p l2rt-core` を実行。
6. セルフテスト ISO をビルド:
   `PROFILE=release ISO_OUT=dist/l2rt-os-selftest.iso ./scripts/build-iso.sh`
7. 対話モード組み込み ISO をビルド:
   `FEATURES=interactive PROFILE=release ISO_OUT=dist/l2rt-os.iso ./scripts/build-iso.sh`
8. セルフテスト ISO を QEMU + OVMF で起動検証:
   - `q35`、`-cpu qemu64,+apic`、`-smp 4`、`-m 256M`、`-cdrom dist/l2rt-os-selftest.iso`
   - WAN/LAN の VirtIO-Net 2 枚、シリアルログ `dist/selftest-serial.log`、`timeout 90s`
   - 終了コードが `33` であること、ログに `PASS:` が含まれることを確認
9. `l2rt-os-iso` という名前のアーティファクトとして `dist/*.iso` と `dist/*.sha256` をアップロード。
10. `refs/tags/v*` の場合は `softprops/action-gh-release@v2` で GitHub Release を作成し、`dist/l2rt-os.iso` と `dist/l2rt-os.iso.sha256` を添付（`permissions: contents: write`）。

手動実行時の `interactive` 入力は説明用として残されていますが、ワークフロー内では push/PR を含め常にセルフテスト ISO と対話モード ISO の両方がビルドされます。

---

## 7. トラブルシューティング

- **OVMF が見つからない**: `scripts/run-qemu.sh` は `/usr/share/ovmf/x64/OVMF.4m.fd` を参照します。`ovmf` パッケージをインストールし、必要ならパスを確認してください。
- **セルフテストが失敗する**: `target/qemu-serial.log` の `FAIL:` 行を確認してください。QEMU 終了コードが 33 以外の場合は失敗です。
- **SSH が接続できない**: 対話モード（`interactive`）で起動しているか、ホストの 2222 番ポートが空いているか確認してください。接続先は `admin@127.0.0.1`、パスワードは `l2rt` です。
- **SSH の known_hosts 警告**: ホスト鍵が固定シード由来で毎回同じ場合でも、イメージ再作成などで警告が出ることがあります。`-o StrictHostKeyChecking=no` を利用するか、`~/.ssh/known_hosts` の該当エントリを削除してください。
- **ISO ビルドでツール不足**: `sudo apt-get install -y xorriso dosfstools mtools` を実行してください。
- **QEMU が終了しない**: 対話モードでは `shutdown` を実行するか、`Ctrl-A X` で終了します。
