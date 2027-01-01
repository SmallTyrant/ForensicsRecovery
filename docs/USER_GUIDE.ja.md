# ForensicsRecovery

[한국어](README.md) | [English](README.en.md) | **日本語**

> **大切なファイルが消えてしまい、急いで復元したい方へ**  
> コマンド操作なしでそのまま手順通りに進められる 👉 **[初心者向けGUI復元ガイド（USER_GUIDE.ja.md）](docs/USER_GUIDE.ja.md)** | **[最新の Windows 実行ファイルをダウンロード（Releases）](https://github.com/SmallTyrant/ForensicsRecovery/releases)**

![ForensicsRecovery GUI メイン画面](docs/images/01_gui_main.png)

外部Cライブラリ（`libtsk`、`libewf`）に依存せず、純粋な Rust で実装した無料のディスクイメージング・ファイル復元・完全性検証ツールです。  
読み取り専用の入力アクセス、不良セクタの `Mapfile` 分離記録、追記専用 SHA-256 ハッシュチェーン監査ログ、Ed25519 署名付き `CaseManifest` 封印を基本動作としています。

- **言語 / ライセンス:** Rust（Cargo Workspace）、MIT OR Apache-2.0 デュアルライセンス（容量制限・課金なし）
- **実行ファイル:** `forensic-gui.exe`（ネイティブデスクトップ GUI）、`forensic-cli.exe`（CLI）
- **ドキュメント基準バージョン:** `v0.2.6`

---

## 目次

1. [使用前の主な制限事項（Limitations）](#1-使用前の主な制限事項limitations)
2. [インストールと実行](#2-インストールと実行)
3. [GUI の使い方（`forensic-gui.exe`）](#3-gui-の使い方forensic-guiexe)
4. [CLI の使い方（`forensic-cli.exe`）](#4-cli-の使い方forensic-cliexe)
5. [復元モードの違いと元フォルダ構成への復元](#5-復元モードの違いと元フォルダ構成への復元)
6. [完全性モデルと設計原則](#6-完全性モデルと設計原則)
7. [アーキテクチャ（Cargo Workspace）](#7-アーキテクチャcargo-workspace)
8. [自主検証結果（NIST CFReDS / CFTT 公開参照イメージ 11種）](#8-自主検証結果nist-cfreds--cftt-公開参照イメージ-11種)
9. [対応フォーマット一覧](#9-対応フォーマット一覧)
10. [ライセンスおよび法的範囲に関する注記](#10-ライセンスおよび法的範囲に関する注記)

---

## 1. 使用前の主な制限事項（Limitations）

実務や紛争の証跡作成に使用する前に、以下の主要な制約を確認してください。

- **NIST 公式認証ツールではない:** 後述の 11 種検証結果は NIST による認証ではなく、公開されている NIST CFReDS/CFTT 参照イメージ（L0 基本カービングおよび一部 DFR ケース）に対して開発者が実施した**自主再現検証（Self-Validation）**です。
- **ハードウェアライトブロッカー必須:** ソフトウェアの `GENERIC_READ` / `O_RDONLY` は本プロセスからの書き込みしか防げず、OS の自動マウントやジャーナル再生によるカーネル書き込みは防げません。証拠保全では必ず**ハードウェアライトブロッカー（Write Blocker）**を使用してください。
- **通常復元モードは証拠提出用ではない:** GUI の通常復元モードは稼働中ボリュームを直接スキャンし、監査ログやマニフェストを生成しません。個人向けの簡易復元専用です。
- **SSD の TRIM 済みブロックは復元不可:** 削除後に OS の TRIM により `0x00` 初期化されたブロックは、どのソフトウェアでも復元できません。

<details>
<summary><b>詳細な技術制約および未対応範囲を展開する（v0.2.6 時点）</b></summary>

- **署名鍵・確認書・タイムスタンプの制約:**
  - CLI は事前発行した固定鑑定人鍵（`--signing-key-file`）に対応していますが、GUI は現時点でセッションごとの一時鍵（ephemeral key）のみを使用します。
  - 監査ログの UTC 時刻は実行ホストのローカル時計基準です。第三者による時刻証明が必要な場合は、封印済みの `.manifest.json` に対して外部の認定 TSA で RFC 3161 タイムスタンプ（`.tsr`）を別途取得してください。
  - `evidence_certificate.html` は現在 `recover` コマンドのみ生成します（`acquire`/`clone` は `.manifest.json` と `.sha256` を出力）。
- **未対応フォーマット・機能範囲:**
  - `clone` サブコマンドは現時点で物理ディスクへの直接書き込みではなく、**ファイルベースの出力先（事前作成したターゲットイメージファイル）**へのインプレース複製と Read-back 検証のみに対応しています。
  - `.E01` は EWF v1 の**読み取り専用**（書き出し未対応）であり、NIST 照合検証は単一セグメント（`103 MB`）イメージのみ完了しています。EWF v2（`.Ex01`）は未対応です。
  - 未対応: BitLocker/LUKS/FileVault の復号（ヘッダ検出のみ）、NTFS LZNT1 圧縮、APFS/HFS+/ReFS の解析、高度に断片化したファイルのカービング。
- **コード署名:** リリースバイナリには商用 EV コード署名証明書が付与されていません。ソースからのビルド、またはリリース同梱の `SHA256SUMS.txt` および GitHub Artifact Attestation の照合を推奨します。

</details>

---

## 2. インストールと実行

外部ランタイムやシステム側 SQLite のインストールは不要で、単一コマンドで CLI と GUI が両方ビルドされます（`rusqlite` `bundled` feature 使用、Release プロファイル `lto = "fat"`, `codegen-units = 1`）。

- **ビルド済みバイナリ:** GitHub [Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases) から `forensic-gui.exe`、`forensic-cli.exe`、`SHA256SUMS.txt` をダウンロード
- **ソースからビルド:**
  ```powershell
  cargo build --release
  # 生成パス:
  #   target\release\forensic-gui.exe
  #   target\release\forensic-cli.exe
  ```

### 実行権限の目安（Windows）
- **通常権限:** 既存のイメージファイル（`.dd`/`.E01`/`.001`）解析、ごみ箱（`$Recycle.Bin`）復元、完全性検証
- **管理者権限（`右クリック → 管理者として実行`）:** 物理ディスク一覧の取得（`list-devices`）、物理ドライブの直接イメージング（`\\.\PhysicalDriveN`）、完全削除（`Shift+Delete`・ごみ箱を空にしたファイル）の生ボリュームスキャン

---

## 3. GUI の使い方（`forensic-gui.exe`）

主要ボタン右側の `[?]` から処理内容と保護ルールを確認できます。時間のかかる処理は上部バナーの `■ 作業キャンセル` で安全に中断可能です。

| 現在の状況 | 使用するメニュー | 主な特徴 |
| :--- | :--- | :--- |
| 誤って消した・ごみ箱を空にしたファイルの復元 | **ファイル復元 → 通常復元モード** | 生存予測マーク・リアルタイムプレビュー確認後、チェック選択復元 |
| 「フォーマットが必要」/ RAW / パーティション破損 USB・SD | **ディスクイメージング → フォレンジック復元モード** | `.dd` 保全コピー取得後に全件復元・カービング + `📁 元のフォルダ構造で別コピー` |
| 復元結果の 1 バイト改ざん有無を確認 | **完全性検証** | ハッシュチェーン・末尾切り詰め・Ed25519 署名・実体ファイル全件再ハッシュ |

<details>
<summary><b>シナリオ A: 削除ファイルを素早く選別復元 — 通常復元モード（クリック手順を展開）</b></summary>

> 個人向けの簡易復元専用です。保存先には必ず**元ドライブとは別のドライブ**を指定してください（同一ドライブへの保存は自動ブロックされます）。

1. `forensic-gui.exe` を起動（完全削除ファイルの復元は**右クリック → 管理者として実行**。Windows の青い警告画面が出たら `詳細情報` → `実行`）→ **ファイル復元** → **通常復元モード**を選択
2. 対象ドライブまたはイメージ（`.dd`/`.E01`/`.001`）を選択してスキャン
3. 一覧の**生存予測マーク**（`● 良好` / `▲ 注意` / `■ 消失/0`）と右側の**プレビュー**（サムネイル・テキスト・先頭 256B Hex）を確認
4. 対象にチェック → 別ドライブの保存先フォルダを選択 → 必要に応じて `元のフォルダ構造をそのまま復元` / `復元レポート(HTML)` をチェック → **▶ 選択したファイルを復元**
5. 完了後の行ステータスを確認（`✓ ハッシュ一致` / `⚠ 上書き・破損` / `✗ 復元失敗`）。検出 0 件の場合は画面の切り替えボタンからフォレンジック全領域カービングへ移行できます。

</details>

<details>
<summary><b>シナリオ B: RAW・パーティション破損・フォーマット済みディスクの復元 — フォレンジックモード（クリック手順を展開）</b></summary>

> Windows が表示する**「フォーマットする必要があります」**や**「ディスクの初期化」**、`chkdsk /f` は元メタデータを上書きするため絶対に実行しないでください。  
> 証拠保全では必ず**ハードウェアライトブロッカー**を経由し、通常の復元でも接続前に OS の自動マウント無効化（`diskpart` の `automount disable`）を推奨します。

1. **保全コピーの作成（ディスクイメージング）:**
   - **ストレージ一覧**でモデル名・容量から破損ディスクを特定し、**イメージング元として選択**をクリック
   - **ディスクイメージング**画面で別ドライブに保存する `.dd` パスを指定（保存先が FAT32 の場合は `分割イメージ` を有効にして `2048 MB` 等に設定）
   - `書き込み後にイメージ全体を再読み込み検証する` を有効のまま **▶ イメージング開始** → 完了後に元の破損ディスクを取り外す
2. **ボリューム診断（任意）:**
   - **ボリューム診断**で作成した `.dd` を選択 → `512バイト全セクタ精密ディープスキャン` をチェック → **▶ ボリューム診断実行**
   - バックアップ GPT 候補、残存する FAT32/exFAT/NTFS/ext4 オフセット、暗号化ボリューム（BitLocker/LUKS/APFS）の有無を確認します。
3. **フォレンジック復元の実行:**
   - **ファイル復元 → フォレンジック復元モード**で `.dd`（または `.E01`/`.001`）を選択（同フォルダの `.mapfile.json` が自動紐付け）
   - 空の保存先フォルダを指定 → `未割り当て領域の精密カービングを含める`・`復元ファイル明細書を自動生成` をチェック（ボリュームが一切検出されない場合は `全領域を強制カービング` もチェック）→ **▶ 復元開始**
4. **元のフォルダ・ファイル名へ取り出す（任意）:**
   - 完了後、結果エリアの **`📁 元のフォルダ構造で別コピー`** ボタンを押し、別の空フォルダへコピーします（封印された `recovered/` 証跡フォルダはそのまま保全されます）。

</details>

<details>
<summary><b>シナリオ C: 改ざんの有無を検証 — 完全性検証タブ（クリック手順を展開）</b></summary>

1. 上部の**完全性検証**タブを開く
2. `recover.audit.jsonl`（または `evidence.dd.audit.jsonl`）と対になる `.manifest.json` を選択
3. 別途保管しておいた 64 桁 Hex の Ed25519 公開鍵（`.pubkey.hex`）を入力 → **▶ 完全性検証を実行**
   - ハッシュチェーン連続性、ログの 1 バイト改変、中間行の削除・入替、末尾切り詰め（Tail Truncation）、Ed25519 署名、ディスク上の全出力ファイル（`files/*`, `exports/*`）の SHA-256 を一括検証します。
   - 公開鍵を空欄にした場合はマニフェスト内蔵鍵のみで照合し、`EMBEDDED_MANIFEST_PUBKEY_ONLY` 警告が表示されます。

</details>

![フォレンジック復元完了および完全性検証画面](docs/images/04_forensic_verify.png)

<details>
<summary><b>GUI 全メニュー一覧およびフォレンジック出力フォルダ構成を展開する</b></summary>

### GUI メニュー一覧

| メニュー | 機能 |
| :--- | :--- |
| **ホーム** | 6 つの主要ワークフローへのショートカット |
| **ファイル復元** | **通常復元モード**（プレビュー・選別復元）/ **フォレンジック復元モード**（イメージ+Mapfile 全件復元・カービング・証跡封印・元フォルダ構造への別コピー） |
| **ディスクイメージング** | 物理ディスク・イメージを単一/分割 RAW（`.dd`/`.001`）へマルチパス複製 + `.mapfile.json` 生成 |
| **ボリューム診断** | 破損 MBR/GPT のバックアップ復旧候補、VBR・スーパーブロック探索、暗号化ボリュームヘッダ診断 |
| **イメージ複製** | 事前作成済みターゲットファイルへのインプレース複製（8 桁確認トークン必須）+ Read-back ハッシュ照合 |
| **ストレージ一覧** | 接続中の物理ディスク（パス・モデル・容量・シリアル・8 桁トークン）表示とイメージング元ワンクリック選択 |
| **完全性検証** | 監査ログ・マニフェスト・署名・ディスク実体ファイルの全件再検証 |
| **⚙ 設定** | 言語切替（韓国語 / English / 日本語）、既定 Case ID・Operator 保存、実行バイナリ自身の SHA-256 確認 |

### フォレンジック復元の出力フォルダ構成

```text
D:\cases\CASE-001\recovered\
├─ files\
│  ├─ ART-000001__contract.hwp          # 固有 ID + パス無害化済みの元ファイル名
│  ├─ ART-000002__photo.heic
│  └─ ART-000003__carved_0x0001A000.jpg # 未割り当て領域からのカービング（元ファイル名なし）
├─ artifacts.csv                        # 全アーティファクト明細（Excel 対応）
├─ artifacts.jsonl                      # 全アーティファクト明細（JSON Lines）
├─ artifacts.sqlite                     # 全アーティファクト明細（SQLite DB）
├─ evidence_certificate.html            # A4 印刷用 復元およびハッシュ確認書
├─ recovery_summary.txt                 # ステータス別集計サマリー
├─ recover.audit.jsonl                  # 追記専用 SHA-256 ハッシュチェーン監査ログ
├─ recover.manifest.json                # ファイルハッシュ・ログ末尾封印 + Ed25519 署名
└─ recover.manifest.json.pubkey.hex     # 検証用 64 桁 Ed25519 公開鍵
```

> `recovered\files\` 内のファイル名変更や削除を行うと `verify-audit` が失敗します。`recovered\` 自体はそのまま保全し、元のフォルダ階層で使いたい場合は GUI の **`📁 元のフォルダ構造で別コピー`** ボタン（または第 5 節の PowerShell スクリプト）を使用してください。

</details>

---

## 4. CLI の使い方（`forensic-cli.exe`）

以下は **Windows PowerShell** での実行例です。Linux/macOS では改行記号のバッククォート（`` ` ``）を `\` に置き換え、デバイスパスに `/dev/sdX` や `/dev/rdiskN` を指定してください。

```powershell
# 1) 鑑定人用の固定 Ed25519 鍵ペアを発行（秘密鍵は安全な別媒体で保管）
.\target\release\forensic-cli.exe keygen --out-dir D:\keys

# 2) 接続中の物理ディスクと 8 桁デバイストークン一覧を取得（管理者権限）
.\target\release\forensic-cli.exe list-devices

# 3) マルチパス・イメージング（読み取り専用 + 書き込み後再読み込み検証 + Mapfile/監査ログ）
.\target\release\forensic-cli.exe acquire `
  --source \\.\PhysicalDrive1 `
  --output D:\cases\CASE-001\evidence.dd `
  --split-bytes 2147483648 `
  --verify-after-write `
  --operator examiner_kim `
  --case-id CASE-2026-001 `
  --signing-key-file D:\keys\examiner.key `
  --write-blocker-used

# 4) 破損パーティションおよび VBR / スーパーブロック探索
.\target\release\forensic-cli.exe scan `
  --input D:\cases\CASE-001\evidence.dd `
  --deep-sector-scan

# 5) フォレンジック復元 + 未割り当て領域カービング + 明細エクスポート
#    （ボリュームメタデータが完全消失している場合は --carve-scope full を指定）
.\target\release\forensic-cli.exe recover `
  --input D:\cases\CASE-001\evidence.dd `
  --mapfile D:\cases\CASE-001\evidence.dd.mapfile.json `
  --output-dir D:\cases\CASE-001\recovered `
  --carve `
  --carve-scope unallocated `
  --signing-key-file D:\keys\examiner.key `
  --export-csv D:\cases\CASE-001\recovered\artifacts.csv `
  --export-jsonl D:\cases\CASE-001\recovered\artifacts.jsonl `
  --export-sqlite D:\cases\CASE-001\recovered\artifacts.sqlite

# 6) イメージファイル複製（対象フィンガープリント確認 + Read-back 検証）
.\target\release\forensic-cli.exe clone `
  --source D:\cases\CASE-001\evidence.dd `
  --target E:\backup\evidence_copy.raw `
  --confirm-target-id a1b2c3d4 `
  --operator examiner_kim

# 7) 完全性検証（チェーン + 末尾切り詰め + Ed25519 署名 + ディスク実体ファイル全件再ハッシュ）
.\target\release\forensic-cli.exe verify-audit `
  --audit-log D:\cases\CASE-001\recovered\recover.audit.jsonl `
  --manifest D:\cases\CASE-001\recovered\recover.manifest.json `
  --pubkey <事前保管した64桁Hex公開鍵>
```

---

## 5. 復元モードの違いと元フォルダ構成への復元

### 通常復元モード vs フォレンジック復元モード

| 比較項目 | 通常復元モード（GUI 専用） | フォレンジック復元モード（CLI / GUI） |
| :--- | :--- | :--- |
| **用途** | 個人 PC・USB からのプレビュー付き選別復元 | 破損・フォーマット済みディスクの解析、監査ログ・ハッシュ証跡保全 |
| **入力対象** | ドライブ直接アクセスまたはイメージ（`.dd`/`.E01`/`.001`） | 事前保全したイメージ + `.mapfile.json`（推奨） |
| **保存形式** | 元ファイル名・フォルダ構成のまま保存（同一ドライブ禁止） | `files/ART-XXXXXX__<safe_name>`（パス無害化） |
| **完全性成果物** | 復元直後のハッシュ・マジックヘッダ検査、復元レポート（HTML） | `artifacts.{csv,jsonl,sqlite}`、`recover.audit.jsonl`、署名済み `recover.manifest.json`、`evidence_certificate.html` |
| **スキャン上限** | メモリ保護のため 1 回最大 200 万レコード | 全件走査（上限なし） |
| **証拠提出適性** | **不適**（稼働ドライブ変容リスクあり、監査チェーンなし） | 保全手順遵守 + 外部 TSA + 標準ツール交差検証と併用で活用可 |

### フォレンジック復元結果を元のフォルダ・ファイル名へコピーする

- **GUI 使用時（推奨）:** フォレンジック復元完了画面の **`📁 元のフォルダ構造で別コピー`** ボタンを押し、空の保存先フォルダを選択します。封印済みの `recovered/` は一切変更せず、`Failed`/`ZeroedOrTrimmed` の除外や Windows 予約語・長パス対応まで自動で安全にコピーします。
- **CLI / 自動化環境:** 下記の PowerShell スクリプトで同等のコピー処理を実行できます。

<details>
<summary><b>CLI・自動化用 PowerShell 一括復元スクリプトを展開する（`artifacts.csv` ベース）</b></summary>

封印済みの `recovered/` ディレクトリには触れず、別フォルダへコピーします。別 PC や別ドライブへ移動した場合の相対パスフォールバック、Windows 予約デバイス名（`CON`、`NUL`、`PRN`、`COM1` 等）の回避、`\\?\` 長パス対応を含んでいます。

```powershell
$CsvPath    = "D:\cases\CASE-001\recovered\artifacts.csv"
$RestoreDir = "D:\cases\CASE-001\restored_original"

$BaseDir  = Split-Path -Parent (Resolve-Path -LiteralPath $CsvPath)
$Reserved = '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$'
$rows     = Import-Csv -Path $CsvPath -Encoding UTF8
$copied   = 0
$skipped  = 0

function To-LongPath([string]$p) {
    if ($p.StartsWith("\\?\")) { return $p }
    if ($p.StartsWith("\\"))   { return "\\?\UNC\" + $p.Substring(2) }
    return "\\?\" + $p
}

foreach ($row in $rows) {
    if ([string]::IsNullOrWhiteSpace($row.recovered_local_path) -or
        $row.status -in @("Failed", "ZeroedOrTrimmed")) {
        $skipped++
        continue
    }

    # フォルダ移動で絶対パスが無効な場合、artifacts.csv 基準の相対パスへフォールバック
    $srcPath = $row.recovered_local_path
    if (-not (Test-Path -LiteralPath $srcPath)) {
        $candidate = Join-Path $BaseDir $srcPath
        if (Test-Path -LiteralPath $candidate) {
            $srcPath = $candidate
        } else {
            $skipped++
            continue
        }
    }

    if ($row.original_path -eq "[Unallocated]" -or [string]::IsNullOrWhiteSpace($row.original_path)) {
        $safeLeaf = ($row.file_name -replace '[:*?"<>|]', '_').TrimEnd(' ', '.')
        if ($safeLeaf -match $Reserved) { $safeLeaf = "_$safeLeaf" }
        $relPath = Join-Path "_Carved_Unallocated" $safeLeaf
    } else {
        $parts = ($row.original_path -split '[/\\]') | Where-Object {
            $_ -ne "" -and $_ -ne "." -and $_ -ne ".." -and $_ -notmatch '^[A-Za-z]:$'
        } | ForEach-Object {
            $seg = ($_ -replace '[:*?"<>|]', '_').TrimEnd(' ', '.')
            if ([string]::IsNullOrWhiteSpace($seg)) { $seg = "_" }
            if ($seg -match $Reserved) { $seg = "_$seg" }
            $seg
        }
        $relPath = if ($parts.Count -gt 0) { $parts -join "\" } else { "$($row.artifact_id)__file" }
    }

    $destPath = Join-Path $RestoreDir $relPath
    $destDir  = Split-Path -Parent $destPath
    New-Item -ItemType Directory -Force -Path (To-LongPath $destDir) | Out-Null

    if (Test-Path -LiteralPath (To-LongPath $destPath)) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($destPath)
        $ext  = [System.IO.Path]::GetExtension($destPath)
        $destPath = Join-Path $destDir ("{0} ({1}){2}" -f $stem, $row.artifact_id, $ext)
    }

    Copy-Item -LiteralPath (To-LongPath (Resolve-Path -LiteralPath $srcPath)) `
              -Destination (To-LongPath $destPath)
    $copied++
}

Write-Host "復元完了: コピー $copied 件 / スキップ $skipped 件 -> $RestoreDir"
```

</details>

---

## 6. 完全性モデルと設計原則

### 主要な完全性ルール
1. **不良セクタと元データ `0x00` の分離:** RAW イメージング中に読み取り失敗したセクタは LBA 整合性維持のため `0x00` で埋めて記録し、`.mapfile.json` に `BadSector` として独立記録します。復元ステータス判定では `PartialBadSector` が常に `ZeroedOrTrimmed` より優先されます。
2. **マルチパス後の最終検証ハッシュ:** 第 1 パス（1 MiB）で不良セクタが発生し、第 2 パス（4 KiB → 512 B 正逆方向）で 1 セクタでもパッチ復旧が行われた場合、第 1 パスのストリーミングハッシュは破棄し、出力イメージ全体を読み直す Final Verification Read Pass で確定ハッシュを算出します。
3. **末尾切り詰め（Tail Truncation）対策:** ハッシュチェーン単体では末尾 N 行の削除を検知できないため、セッション終了時に `last_seq`・`last_event_hash`・`total_events` および全出力ファイル（`files/*`, `exports/*`）の相対パス別 SHA-256 を `CaseManifest` に記録し Ed25519 で署名封印します。
4. **公開鍵信頼レベルの分離:** `verify-audit` で `--pubkey` を指定しない場合はマニフェスト内蔵公開鍵のみで検証し、`EMBEDDED_MANIFEST_PUBKEY_ONLY` 警告を出します（内蔵鍵単独の検証は破損確認に留まり、改ざん防止にはなりません）。
5. **パストラバーサル対策:** 出力ファイルは必ず `<output-dir>/files/ART-XXXXXX__<sanitized_name>` として保存し、`..` 経路脱出および Windows 予約語との衝突を防ぎます。

### 並列処理と逐次実行の使い分け
- **マルチコア並列（`rayon`）:** 未割り当て領域の第 1 段階シグネチャスキャン、3 種ハッシュ（SHA-256 / MD5 / BLAKE3）の同時演算、オンディスク出力ファイルの全件再ハッシュ（結果は `BTreeMap` で決定論的順序を維持）。
- **意図的な単一逐次実行:** 物理ディスク I/O（故障ディスクでのシーク競合や追加破損を防止）、ハッシュチェーン監査ログの追記、ファイルシステムメタデータの走査（実行ごとに同一の `ART-XXXXXX` 採番を保証）。

---

## 7. アーキテクチャ（Cargo Workspace）

```text
crates/
├─ forensic-core/       # BlockDevice, FileSystemAdapter trait, 7段階 RecoveryStatus, ArtifactRecord, パス無害化, 元フォルダ構造コピーエンジン
├─ forensic-audit/      # ハッシュチェーン AuditLogger, CaseManifest, Ed25519 署名/検証, 実体ファイル再検証
├─ forensic-io/         # 4096B AlignedBuffer, FileBlockDevice, 分割 RAW リーダ, 純Rust EWF v1 リーダ, RawDiskDevice, Mapfile, マルチパスイメージャ, イメージクローンエンジン
├─ forensic-partition/  # MBR/EBR, GPT + バックアップ GPT CRC32 検証, 1MB/512B VBR・スーパーブロック探索, 暗号化ヘッダ検出
├─ forensic-fs/         # 純Rust FAT32, exFAT, NTFS($MFT Fixup Array), ext2/ext3/ext4 アダプタ
├─ forensic-carver/     # 2段階並列スキャン + ストリーミング抽出カーバ (JPEG/PNG/HEIC/HWP/HWPX/PDF/ZIP/OOXML/7z/MP4/MOV)
├─ forensic-cli/        # CLI インターフェースおよび CSV / JSONL / SQLite(bundled) / HTML エクスポータ
└─ forensic-gui/        # ネイティブデスクトップ GUI（通常復元 / フォレンジック復元 / イメージング / 診断 / 完全性検証 / 元フォルダ構造コピー）
```

---

## 8. 自主検証結果（NIST CFReDS / CFTT 公開参照イメージ 11種）

> **検証の位置付け:** 以下は NIST による公式認証・評価ではなく、公開されている [CFReDS Archive](https://cfreds-archive.nist.gov/) の参照イメージ 11 種に対して開発者が実施した**自主再現検証**です。実行環境: Windows 11、16 論理コア、`cargo build --release`（`lto = "fat"`）。各イメージの元 SHA-256 と再現手順は `VALIDATION.md` に分離管理する方針です。

### サマリー指標
- **入力イメージ不変性（`Before SHA-256 == After SHA-256`）:** 11 / 11 一致
- **監査チェーン・署名・実体ファイル再検証（`verify-audit --pubkey`）:** 11 / 11 合格
- **EWF v1 読み取りビット一致（`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`）:** 103,219,200 B 一致（`ae220d69...61ceaa9`、CLI 0.15s / GUI 再読み込み検証込み 0.563s）
- **Carving L0 4 種（対応フォーマット内の正解ファイル 12 件）:** 12 / 12 SHA-256 一致、誤検知 0 件（イメージ内の未対応フォーマットは分母から除外）

### イメージ別実測結果（CLI 基準）

| スイート | NIST 参照イメージ | 確認された挙動および結果 | CLI 所要 |
| :--- | :--- | :--- | :---: |
| EWF v1 | `Cfreds-utf-8.E01` | 純 Rust リーダで `.dd` 書き出し時、元イメージ `Cfreds001A001.dd`（103,219,200 B）と SHA-256 一致 | `0.15s` |
| DFR (exFAT) | `dfr-01-xfat.dd` | 削除ファイル `Betelgeuse.txt`（4,396 B）、`._501`（4,096 B）を復元しハッシュ一致 | `0.02s` |
| DFR (NTFS) | `dfr-01-ntfs.dd`, `dfr-02-ntfs.dd` | 削除ファイル `Bunda.txt`（4,296 B / 8,192 B）を復元しハッシュ一致 | `0.05s` |
| DFR (NTFS MFT) | `dfr-11-mft-ntfs.dd` | MFT 常駐（Resident）削除ファイル `/Lyra/Sheliak.txt`、`Vega.txt`、`Sulafat.txt` 3 件復元 | `0.05s` |
| DFR (ext2/3/4) | `dfr-01-ext.dd` | ext2 削除 inode `#13` のスラック領域ファイル名（`/Bellatrix.txt`）+ データ（712 B）復元。unlink 時にエクステント消去済みの項目は `EXT4_DELETED_EXTENTS_WIPED` として分類 | `0.34s` |
| DFR (FAT32) | `dfr-01-fat.dd` | 122,880 クラスタ環境の `FstClusHI=0` 削除エントリに対し誤復元をブロックし `FAT32_HI_CLUSTER_ZEROED` を出力（ファイル復元ではなく誤復元防止動作の確認） | `0.04s` |
| Carving (Graphic) | `L0_Graphic.dd` | `000_0021.png`（12.96 MB）、`09260002.jpg`（60.7 KB）— 2 / 2 SHA-256 一致 | `0.07s` |
| Carving (Documents) | `L0_Documents.dd` | `D1.pdf`、`D2.pdf`（Linearized）、`D3~D4.xlsx`、`D5~D6.docx`、`D7.pptx` — 7 / 7 SHA-256 一致 | `0.05s` |
| Carving (Archive) | `L0_Archive.dd` | `arc1.7z`、`arc7.zip` — 2 / 2 SHA-256 一致（加えて `arc4.tar` 内の非圧縮 JPEG 2 件を抽出） | `0.04s` |
| Carving (Video) | `L0_Video.dd` | `vid1.mp4` — 1 / 1 SHA-256 一致（加えて QuickTime コンテナ `vid3.mov` 1 件を抽出） | `0.04s` |

`forensic-gui.exe` による同 11 種の連続実行は合計 8.05s、GUI 完全性検証タブ 11 / 11 合格。

---

## 9. 対応フォーマット一覧

- **イメージ読み込み:** 単一 RAW（`.dd`、`.img`、`.raw`）、分割 RAW（`.001`、`.002`、…）、EnCase EWF v1（`.E01`、`.E02`、…）
- **イメージ書き出し:** 単一 / 分割 RAW（`.dd`、`.001`、…）
- **ファイルシステム:** FAT32、exFAT、NTFS（標準 `$MFT` Resident/Non-resident）、ext2/ext3/ext4
- **カービング（2 段階構造検証付き）:** JPEG（EXIF サムネイルでの早期終了を回避）、PNG、HEIC、HWP（OLE2）、HWPX、PDF（Linearized 対応）、ZIP、DOCX、XLSX、PPTX、7z、MP4、MOV（QuickTime `ftyp`）
- **暗号化ボリュームヘッダ検出:** BitLocker（`-FVE-FS-`）、LUKS1/LUKS2、Apple APFS/FileVault

---

## 10. ライセンスおよび法的範囲に関する注記

- **ライセンス:** MIT または Apache-2.0 のデュアルライセンス（[LICENSE-MIT](LICENSE-MIT)、[LICENSE-APACHE](LICENSE-APACHE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）
- **法的範囲に関する注記:** 本ツールは技術的な複製・復元およびハッシュ・監査ログ記録を補助するソフトウェアです。法的証拠能力は保全手続きの適法性（権限、当事者立会い、ハードウェアライトブロッカーの使用等）、外部時刻証明、および管轄裁判所の判断に委ねられ、本ツールの使用のみによって法的効力が保証されるものではありません。紛争提出時は `FTK Imager` や `The Sleuth Kit` など既存の標準ツールとのハッシュ交差検証を推奨します。