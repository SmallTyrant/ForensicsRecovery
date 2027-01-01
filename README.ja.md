# Forensic Data Recovery Suite (Rust)

[한국어](README.md) | [English](README.en.md) | **日本語**

**元データの不変性（完全Read-Only保護）**、**失敗の透明性（`Mapfile`による不良セクタ記録）**、**決定論的再現性**、**改ざん検知SHA-256ハッシュチェーン監査ログ**、および **Ed25519電子署名付き `CaseManifest` 封印** を最優先に設計された、純粋Rust製デジタル・フォレンジック複製・復元スイートです。

---

## 目次
1. [NIST CFTT / CFReDS 公式公開イメージ CLI 実測検証結果](#1-nist-cftt--cfreds-公式公開イメージ-cli-実測検証結果)
   - [1-1. NIST CFTT / CFReDS 公式公開イメージ GUI 実測検証結果](#1-1-nist-cftt--cfreds-公式公開イメージ-gui-実測検証結果)
   - [1-2. マルチコア並列処理（`rayon`）と逐次I/Oハイブリッド設計](#1-2-マルチコア並列処理rayonと逐次ioハイブリッド設計)
2. [復元モード選択ガイド（通常復元 vs フォレンジック復元）](#2-復元モード選択ガイド通常復元-vs-フォレンジック復元)
3. [通常復元モード使用時の注意点と発生し得る問題](#3-通常復元モード使用時の注意点と発生し得る問題)
4. [フォレンジック復元モードの詳細手順と元のファイル名・フォルダ階層への復元方法](#4-フォレンジック復元モードの詳細手順と元のファイル名フォルダ階層への復元方法)
5. [MBR・パーティションテーブル破損ディスクのイメージ作成とファイル復元ガイド](#5-mbrパーティションテーブル破損ディスクのイメージ作成とファイル復元ガイド)
6. [ビルドおよび実行方法（GUI / CLI）](#6-ビルドおよび実行方法gui--cli)
7. [GUI 使用ガイド（`forensic-gui.exe` メニュー別操作手順）](#7-gui-使用ガイドforensic-guiexe-メニュー別操作手順)
8. [CLI サブコマンドリファレンスおよび GUI での整合性検証](#8-cli-サブコマンドリファレンスおよび-gui-での整合性検証)
9. [アーキテクチャ（Cargo Workspace）](#9-アーキテクチャcargo-workspace)
10. [対応範囲・ライセンスおよび法的範囲の告知](#10-対応範囲ライセンスおよび法的範囲の告知)

---

## 1. NIST CFTT / CFReDS 公式公開イメージ CLI 実測検証結果

米国国立標準技術研究所（NIST）の公式フォレンジックツール検証用公開データセット（[CFReDS Archive](https://cfreds-archive.nist.gov/)）11種に対し、`forensic-cli.exe` で実測ベンチマークを実施した結果です。

### CLI 総合サマリー
- **元イメージ不変性（実行前後 `SHA-256` 完全一致）:** 11 / 11（**100% 合格**）
- **監査ハッシュチェーン・Ed25519電子署名・ディスク実ファイル全数ハッシュ再検証（`verify-audit --pubkey`）:** 11 / 11（**100% 合格**）
- **公式 EnCase `.E01` ↔ RAW `.dd` ビット単位一致検証（`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`）:** LGPL `libewf` なしで純粋Rustリーダー単体により `103,219,200 B` **100% ビット完全一致（`SHA-256: ae220d69...61ceaa9`）**
- **NIST File Carving `L0` 4種（対応12種の元ファイルとの1:1 SHA-256照合）:** **12 / 12（`100.0%`）完全一致・誤検知（False Positive）0件**

### CLI 詳細検証マトリクス

| スイート | NIST 公式イメージ | 検証内容および実測結果 | 所要時間 |
| :--- | :--- | :--- | :---: |
| **EWF `.E01` ↔ `.dd`** | `Cfreds-utf-8.E01` | `.dd` 変換結果が基準 `Cfreds001A001.dd`（`103,219,200 B`）と **SHA-256 100%一致** | `0.15s` |
| **DFR（exFAT）** | `dfr-01-xfat.dd` | 削除ファイル `Betelgeuse.txt`（`4,396 B`）、`._501`（`4,096 B`）を100%完全復元 | `0.02s` |
| **DFR（NTFS）** | `dfr-01-ntfs.dd`, `dfr-02-ntfs.dd` | 削除ファイル `Bunda.txt`（`4,296 B`、`8,192 B`）を100%完全復元 | `0.05s` |
| **DFR（NTFS MFT）** | `dfr-11-mft-ntfs.dd` | MFT常駐（Resident）削除ファイル `/Lyra/Sheliak.txt`、`Vega.txt`、`Sulafat.txt` 3種を100%完全復元 | `0.05s` |
| **DFR（ext2/3/4）** | `dfr-01-ext.dd` | `ext2` 削除アイノード `#13` の**元ファイル名（`/Bellatrix.txt`）＋データ（`712 B`）をスラック相関復元**；`ext3`/`ext4` の unlink 初期化項目は `EXT4_DELETED_EXTENTS_WIPED` として正確に分類 | `0.34s` |
| **DFR（FAT32）** | `dfr-01-fat.dd` | 122,880クラスタ（`>65,535`）FAT32の `FstClusHI=0` 削除エントリに対し `FAT32_HI_CLUSTER_ZEROED` 誤復元防止ガードが正常作動 | `0.04s` |
| **Carving（`L0_Graphic`）** | `L0_Graphic.dd` | `000_0021.png`（`12.96 MB`）、`09260002.jpg`（`60.7 KB`）— **2 / 2 SHA-256 100%一致** | `0.07s` |
| **Carving（`L0_Documents`）** | `L0_Documents.dd` | `D1.pdf`（`3.17 MB`, Linearized）、`D2.pdf`（`2.52 MB`, Linearized）、`D3.xlsx`、`D4.xlsx`、`D5.docx`、`D6.docx`、`D7.pptx`（`Carving_PPTX`）— **7 / 7 SHA-256 100%一致** | `0.05s` |
| **Carving（`L0_Archive`）** | `L0_Archive.dd` | `arc1.7z`（`1.13 MB`, `Carving_7Z`）、`arc7.zip`（`643 KB`）— **2 / 2 SHA-256 100%一致**（＋ `arc4.tar` 内の非圧縮JPEG 2件を追加復元） | `0.04s` |
| **Carving（`L0_Video`）** | `L0_Video.dd` | `vid1.mp4`（`1.13 MB`, `Carving_MP4`）— **1 / 1 SHA-256 100%一致**（＋ `vid3.mov` 追加復元） | `0.04s` |

---

### 1-1. NIST CFTT / CFReDS 公式公開イメージ GUI 実測検証結果

同一の NIST CFTT / CFReDS 公式イメージ11種を `forensic-gui.exe v0.2.3` の **実際の GUI 実行経路**（イメージ作成・通常復元モードの選択復元・復元予測信号・読み取り専用プレビュー・フォレンジック復元モード・リアルタイム進捗バー・GUI 整合性検証タブ）で全数検証した結果です。（Windows 11 / 16論理コア / Release LTO ビルド、全11種連続完了 `8.05s`）

#### GUI 総合サマリー
- **元イメージ不変性（実行前後 `SHA-256` 完全一致）:** 11 / 11（**100% 合格**）
- **GUI `整合性検証` タブ（ハッシュチェーン＋Ed25519署名＋並列オンディスク実ファイル再検証）:** 11 / 11（**100% 合格**、1件あたり `0.001s ~ 0.056s`）
- **GUI `イメージ作成`（`.E01` → `.dd` ＋ 書込後再読込検証 ＋ 進捗バー）:** `103,219,200 B` **SHA-256 100%ビット一致（`0.563s`）**、進捗率 `0.0% → 100.0%` 正常表示
- **GUI `通常復元モード`（DFR 6種）:** 復元予測信号・リアルタイムプレビュー・元フォルダ階層維持・`evidence_certificate.html` 確認書 6 / 6 正常生成
- **GUI `フォレンジック復元モード` カービング（`L0` 4種）:** **12 / 12（`100.0%`）SHA-256 完全一致・誤検知0件**（`0.036s ~ 0.063s`）、**外側ウィンドウのスクロールなし（一覧のみスクロール）** を確認

#### GUI 詳細検証マトリクス

| GUI 検証機能 | NIST 公式イメージ | 通常復元モード（予測信号・プレビュー・選択復元） | フォレンジック復元 / イメージ作成 実測結果 | GUI 整合性検証 |
| :--- | :--- | :--- | :--- | :---: |
| **イメージ作成** | `Cfreds-utf-8.E01` | — | `.dd`（`103,219,200 B`）**SHA-256 100%一致**・進捗 `100.0%`（`0.563s`, 再読込検証含む） | **PASS** (`0.056s`) |
| **復元（FAT32）** | `dfr-01-fat.dd` | `Bellatrix.txt` 検知・`■ 消失/0` 正常警告・プレビューOK（`0.002s`） | 3件（`FAT32_HI_CLUSTER_ZEROED` 誤復元防止作動、`0.027s`） | **PASS** (`0.001s`) |
| **復元（exFAT）** | `dfr-01-xfat.dd` | 削除2件（`● 有望` 2/2）・**ハッシュ一致 2/2**・HTML確認書（`0.013s`） | 5件（`Betelgeuse.txt` 完全復元、`0.019s`） | **PASS** (`0.001s`) |
| **復元（NTFS）** | `dfr-01-ntfs.dd` | `Bunda.txt`（`● 有望`）・プレビューOK・**ハッシュ一致 1/1**（`0.003s`） | 11件（`Bunda.txt` 完全復元、`0.039s`） | **PASS** (`0.005s`) |
| **復元（ext2/3/4）** | `dfr-01-ext.dd` | 削除3件検知・プレビューOK・正常 `Bellatrix.txt` **ハッシュ一致 1/1**（`0.375s`） | 9件（`ext2` スラック `/Bellatrix.txt` 復元、`0.423s`） | **PASS** (`0.001s`) |
| **復元（NTFS Multi）** | `dfr-02-ntfs.dd` | `Bunda.txt`（`● 有望`）・プレビューOK・**ハッシュ一致 1/1**（`0.004s`） | 12件（`Bunda.txt` 完全復元、`0.062s`） | **PASS** (`0.006s`) |
| **復元（NTFS MFT）** | `dfr-11-mft-ntfs.dd` | 削除3件（`Sheliak/Vega/Sulafat.txt`, `● 有望` 3/3）・**ハッシュ一致 3/3**（`0.011s`） | 17件（MFT常駐削除3種を完全復元、`0.063s`） | **PASS** (`0.007s`) |
| **カービング（`L0_Graphic`）** | `L0_Graphic.dd` | — | **2 / 2 SHA-256 100%一致**・進捗 `100.0%`（`0.063s`） | **PASS** (`0.007s`) |
| **カービング（`L0_Documents`）** | `L0_Documents.dd` | — | **7 / 7 SHA-256 100%一致**（`PDF×2/XLSX×2/DOCX×2/PPTX×1`, `0.038s`） | **PASS** (`0.002s`) |
| **カービング（`L0_Archive`）** | `L0_Archive.dd` | — | **2 / 2 SHA-256 100%一致**（＋ `arc4.tar` 内 JPEG 2件、`0.036s`） | **PASS** (`0.001s`) |
| **カービング（`L0_Video`）** | `L0_Video.dd` | — | **1 / 1 SHA-256 100%一致**（＋ `vid3.mov` 1件、`0.036s`） | **PASS** (`0.001s`) |

---

### 1-2. マルチコア並列処理（`rayon`）と逐次I/Oハイブリッド設計

本スイートは、**CPU負荷の高いハッシュ演算・カービングスキャンは全コア並列化（`rayon`）で高速化し、物理ディスク保護とフォレンジック決定論が必須の箇所は意図的に単一スレッド逐次実行を維持**するハイブリッド構成を採用しています。

| 処理フェーズ | 実行モデル | 設計理由（速度・ハードウェア保護・再現性） |
| :--- | :---: | :--- |
| **カービング第1段階ヘッダースキャン** (`forensic-carver/stage1.rs`) | **マルチコア並列（`rayon`）** | 1 MiBチャンク単位で全CPUコアに分散走査（16コア環境で約 `1 GB/s`、40〜62 MBイメージを `0.036s ~ 0.063s` で完了）。 |
| **イメージ作成・クローン3種ハッシュ演算** (`forensic-io/hashing.rs`) | **マルチコア並列（`rayon::join`）** | 読み込んだ1 MiBバッファに対し `SHA-256`・`MD5`・`BLAKE3` を3コアで同時計算し、ハッシュ律速を解消。 |
| **整合性検証のディスク実ファイル再ハッシュ** (`forensic-audit/verify.rs`) | **マルチコア並列（`rayon::par_iter`）** | 数千〜数万件の封印済み証拠ファイルを全コアで並列再検証しつつ、結果は決定論的 `BTreeMap` 順序で集約。 |
| **物理ディスクのイメージ作成（`acquire`）・複製（`clone`）読込** | **意図的な逐次実行** | 物理HDDや不良セクタを抱えた故障証拠ドライブへのマルチスレッド並列読込は **シーク競合（Seek Thrashing）** による5〜10倍の速度低下と **致命的なヘッドクラッシュ（永久破損）** リスクを招きます。1 MiB逐次読込が先読み効率と `Mapfile` LBA精度を最大化します。 |
| **暗号学的監査ハッシュチェーン記録** (`AuditLogger`) | **意図的な逐次実行** | 各イベントが直前ハッシュに連鎖する構造（`H[N] = SHA-256(H[N-1] \|\| payload)`）のため厳密な逐次記録が必須です。 |
| **ファイルシステムメタデータ走査** (`NTFS`/`FAT32`/`exFAT`/`ext4`) | **意図的な逐次実行** | 1 GBボリュームでも既に `0.02s ~ 0.06s` で完了し、逐次走査により決定論的な `ART-000001` IDと再現可能なマニフェストを保証します。 |

---

## 2. 復元モード選択ガイド（通常復元 vs フォレンジック復元）

`forensic-gui.exe` の **ファイル復元** メニューには、目的に応じた2つのサブモードがあります。

| 区分 | 通常復元モード（Standard Recovery） | フォレンジック復元モード（Forensic Recovery） |
| :--- | :--- | :--- |
| **主な用途** | 個人PC・USB・全体イメージ（`.dd`/`.E01`/`.001`）から必要なファイルだけを事前確認して選択復元 | 裁判・法的証拠保全、フォーマット・MBR破損ディスクの精密解析、全ファイル証跡化 |
| **操作フロー** | ドライブまたはイメージ選択 → 復元予測信号・リアルタイムプレビュー確認 → チェックした項目のみ復元 | `.dd`/`.E01`/`.001` ＋ `.mapfile.json` 連携で全ファイルシステム復元＋未割当領域カービング |
| **保存ファイル名** | 元のファイル名そのまま（`[✓] 元のフォルダ階層を維持して復元` 対応） | `files/ART-000001__contract.pdf`（固有ID＋パストラバーサル安全化） |
| **整合性・証跡出力** | 復元直後の Read-back SHA-256 ＋ マジックヘッダー検証、印刷用 `evidence_certificate.html` 作成 | `artifacts.csv`/`.jsonl`/`.sqlite`、`evidence_certificate.html`、`recover.audit.jsonl`、Ed25519署名付き `recover.manifest.json` |

---

## 3. 通常復元モード使用時の注意点と発生し得る問題

1. **復元元と同一ドライブへの保存は強制遮断されます（上書き防止）**
   - 例：`C:\` から削除したファイルを `C:\` 内のフォルダへ保存しようとすると、UI・バックエンド双方で即座にブロックされます。同一ドライブへの書き込みは他の未復元削除ファイルのクラスタを上書き破壊するため、必ず **別ドライブ（`D:\`、`E:\`、外付けUSB等）** を指定してください。
2. **生ボリューム深層スキャンには管理者権限が必要です**
   - Windows で通常権限のまま実行した場合、OS の保護により `$Recycle.Bin`（ごみ箱）内の項目のみが表示されます。`Shift+Delete` で完全削除したファイルを探索する場合は、`forensic-gui.exe` を **右クリック → 管理者として実行** してください。
3. **物理故障・不良セクタが疑われるディスク**
   - 異音や読み取り遅延が発生しているディスクは直接スキャンを繰り返すと故障が悪化します。直ちに作業を中止し、**[5. MBR・破損ディスクのイメージ作成と復元ガイド](#5-mbrパーティションテーブル破損ディスクのイメージ作成とファイル復元ガイド)** の手順で先に `.dd` イメージを保全してください。
4. **SSD の TRIM による `0x00` 初期化と上書き破損の事前判別**
   - SSD 上で TRIM 実行済みのファイルや他データで上書きされた削除ファイルを見分けるため、本ツールはスキャン段階で **復元予測信号（`● 有望` / `▲ 要注意` / `■ 消失/0`）** と **読み取り専用リアルタイムプレビュー（`確認`ボタン：画像サムネイル・UTF-8/UTF-16テキスト・先頭256バイト Hex+ASCII ダンプ）** を提供します。
5. **復元後のマジックヘッダー自動検証**
   - 復元完了後、Read-back SHA-256 照合に加えて拡張子ごとのヘッダー署名（JPG/PNG/PDF/HWP/HWPX/DOCX/XLSX/PPTX/7z/MP4/HEIC 等）を検査し、上書き破損が疑われるファイルは緑ではなく **橙色（`⚠ 上書き/破損疑い`）** で警告表示します。

---

## 4. フォレンジック復元モードの詳細手順と元のファイル名・フォルダ階層への復元方法

### 4-1. フォレンジック復元の実行手順
1. **元イメージの保全（推奨）:** 上部 **イメージ作成** から読み取り専用で `.dd`（または分割 `.001/.002...`）と `.mapfile.json` を作成します（既存の `.E01` イメージも直接読み込み可能）。
2. **フォレンジック復元を実行:**
   - `forensic-gui.exe` → **ファイル復元** → **フォレンジック復元モード** を選択。
   - **1. 元イメージファイル**（`.dd`/`.img`/`.E01`/`.001`）と **2. 保存先フォルダ**（別ドライブ）を指定。
   - **未割当領域の精密カービングを含める**（JPG/PNG/HEIC、HWP/HWPX/PDF(Linearized対応)/DOCX/XLSX/PPTX、ZIP/7z、MP4）および **一覧表自動生成** にチェックし、**`▶ 復元を開始する`** をクリック。
3. **生成されるフォルダ構成:**
   ```text
   D:\cases\CASE-001\recovered\
   ├── files\
   │   ├── ART-000001__contract.hwp
   │   ├── ART-000002__photo.heic
   │   └── ART-000003__carved_0x0001A000.pdf
   ├── artifacts.csv                      # Excel対応 全アーティファクト一覧表
   ├── artifacts.jsonl                    # 決定論的正規 JSON Lines
   ├── artifacts.sqlite                   # SQLite 3 データベース
   ├── evidence_certificate.html          # A4印刷・PDF用 ハッシュ整合性確認書（署名欄付き）
   ├── recovery_summary.txt               # ステータス別サマリー
   ├── recover.audit.jsonl                # 追記専用 SHA-256 ハッシュチェーン監査ログ
   ├── recover.manifest.json              # 全ファイルハッシュ・監査ログ封印＋Ed25519署名マニフェスト
   └── recover.manifest.json.pubkey.hex   # 検証用64桁Hex Ed25519公開鍵
   ```

### 4-2. `ART-XXXXXX__` ファイルを元のファイル名・フォルダ構造へ一括復元する（PowerShell）

> **証拠保全の原則:** 封印済みの `recovered\files\` 内を直接リネーム・移動すると `verify-audit` で改ざん検知されます。`recovered\` はそのまま保管し、別フォルダ（`restored_original\` 等）へ **コピー** して復元してください。

```powershell
$CsvPath    = "D:\cases\CASE-001\recovered\artifacts.csv"
$RestoreDir = "D:\cases\CASE-001\restored_original"

$rows = Import-Csv -Path $CsvPath -Encoding UTF8
$copied = 0; $skipped = 0

foreach ($row in $rows) {
    if ([string]::IsNullOrWhiteSpace($row.recovered_local_path) -or
        -not (Test-Path -LiteralPath $row.recovered_local_path) -or
        $row.status -in @("Failed", "ZeroedOrTrimmed")) {
        $skipped++; continue
    }
    if ($row.original_path -eq "[Unallocated]" -or [string]::IsNullOrWhiteSpace($row.original_path)) {
        $relPath = Join-Path "_Carved_Unallocated" $row.file_name
    } else {
        $parts = ($row.original_path -split '[/\\]') | Where-Object {
            $_ -ne "" -and $_ -ne "." -and $_ -ne ".." -and $_ -notmatch '^[A-Za-z]:$'
        } | ForEach-Object { ($_ -replace '[:*?"<>|]', '_').TrimEnd(' ', '.') }
        $relPath = if ($parts.Count -gt 0) { $parts -join "\" } else { $row.file_name }
    }
    $destPath = Join-Path $RestoreDir $relPath
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destPath) | Out-Null
    if (Test-Path -LiteralPath $destPath) {
        $destPath = Join-Path (Split-Path -Parent $destPath) ("{0} ({1}){2}" -f `
            [IO.Path]::GetFileNameWithoutExtension($destPath), $row.artifact_id, [IO.Path]::GetExtension($destPath))
    }
    Copy-Item -LiteralPath $row.recovered_local_path -Destination $destPath
    $copied++
}
Write-Host "元のフォルダ構造への復元完了: コピー $copied 件 / 除外 $skipped 件 -> $RestoreDir"
```

---

## 5. MBR・パーティションテーブル破損ディスクのイメージ作成とファイル復元ガイド

> **絶対禁止事項:** Windows の「**ディスクをフォーマットしますか？**」「**ディスクの初期化（MBR/GPT）**」や `chkdsk /f` は元ディスクへ直接書き込むため、**イメージ保全前に絶対実行しないでください。**

1. **物理ディスク番号の確認（管理者実行）:** **デバイス一覧**（CLI: `forensic-cli list-devices`）から対象ディスク（例：`\\.\PhysicalDrive1`）を確認し、**イメージ作成元に選択** を押します。
2. **マルチパス安全イメージ作成（`acquire`）:** 十分な空き容量のある別ドライブへ `.dd`（または分割 `.001/.002...`）を保存します。不良セクタは LBA 境界を維持して `0x00` 埋め＋ `.mapfile.json` 記録後、2次パス（`4KB → 512B` 正逆方向）で精密再試行し、**Final Verification Read Pass** で最終ハッシュ（`SHA-256` / `MD5` / `BLAKE3`）を確定します。
3. **破損パーティション・隠しボリューム診断（`scan`）:** 元ディスクを取り外し、`evidence.dd` に対して **512バイト全セクタ精密ディープスキャン** を実行します。主・バックアップ GPT CRC32 検証、暗号化ボリューム（`BitLocker` / `LUKS1/2` / `APFS`）判定、消去済み FAT32/exFAT/NTFS/ext4 ボリューム探索を行います。
4. **フォレンジック復元・カービング（`recover`）:** `evidence.dd` と `evidence.dd.mapfile.json` を指定して復元します。パーティションとファイルシステム記録が完全に消失している場合は **全領域を強制カービング**（`--carve-scope full`）を有効にしてください。
5. **整合性検証（`verify-audit`）:** **整合性検証** 画面から監査ログ・マニフェスト・公開鍵を照合し、作業後の改ざんやファイル欠損がないことを確認します。

---

## 6. ビルドおよび実行方法（GUI / CLI）

SQLite 同梱・Fat LTO 最適化で単一コマンドによりネイティブ実行ファイル（`forensic-gui.exe` / `forensic-cli.exe`）をビルドできます。

```bash
cargo build --release
```

- **デスクトップ GUI（設定画面から韓国語・英語・日本語を即時切替可能）:** `target/release/forensic-gui.exe`
- **コマンドライン（CLI）:** `target/release/forensic-cli.exe <サブコマンド>`
- **署名済みビルド済みバイナリ:** [GitHub Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases) からダウンロード可能

---

## 7. GUI 使用ガイド（`forensic-gui.exe` メニュー別操作手順）

`forensic-gui.exe` はコマンドを一切入力せず、マウス操作だけでイメージ作成・ファイル復元・復元前プレビュー・整合性検証を完結できるネイティブデスクトップアプリです。

- **実行権限:** イメージファイル（`.dd`/`.E01`/`.001`）の解析やごみ箱復元は通常権限で動作します。Windows で物理ディスク直接イメージ作成（`\\.\PhysicalDriveN`）や完全削除ファイルの生ボリュームスキャンを行う場合は、**`forensic-gui.exe` を右クリック → 管理者として実行** してください。
- **各ボタン右端の `[?]` ヘルプ:** 上部タブや主要ボタン右端の **`[?]`** をクリックすると、処理内容・元データ保護規則・出力ファイルを解説するガイドが表示されます。
- **即時キャンセル（`■ 中止`）:** 実行中バナーの経過時間を確認しながら **`■ 中止`** を押すと、イメージ作成・複製・並列カービング・復元スレッドを即座に安全停止できます。

### メニュー別の操作手順

| 上部タブ | 操作フローと主な機能 |
| :--- | :--- |
| **ホーム** | 6枚の作業カードから目的の機能をクリックして直接移動します。 |
| **ファイル復元** | **`通常復元モード`** と **`フォレンジック復元モード`** を切り替えられます。<br>• **通常復元モード:** ドライブをクリックするか **`イメージ（.dd/.E01/.001）選択復元`** → 一覧の **復元予測**（`● 有望` / `▲ 要注意` / `■ 消失/0`）を確認 → 各行の **`確認`** ボタンで復元前に画像サムネイル・テキスト・先頭256B Hexダンプを閲覧 → 復元する項目にチェック → 別ドライブの保存先を指定（同一ドライブは自動ブロック） → **`元のフォルダ階層を維持して復元`** / **`裁判・証明用ハッシュ確認書（印刷用HTML）も作成`** を選んで **`▶ 選択したファイルを復元`** をクリック → 完了後に行の色（緑 `✓ ハッシュ一致` / 橙 `⚠ 上書き/破損疑い` / 赤 `✗ 復元失敗`）を確認。（0件の場合は **`🔍 全領域精密カービングへ切替`** ボタンでワンクリック移行）<br>• **フォレンジック復元モード:** 元イメージ（`.dd`/`.E01`/`.001`）・保存先・任意マップファイルを選択 → カービングおよび一覧表出力をチェック → **`▶ 復元を開始する`** → 下部のフィルタ表でステータス別に確認し **`📂 保存フォルダを開く`**。 |
| **イメージ作成** | **`物理ディスクを探す`** または **`ファイル選択`** で入力元を指定 → 別ドライブの保存先 `.dd` を指定 → 必要に応じて分割保存（`.001`, `.002`...）および再読込検証をチェック → **`▶ イメージ作成を開始`**。 |
| **ボリューム診断** | 破損・RAWドライブのイメージを選択し、必要に応じて **`512バイト全セクタ精密ディープスキャン`** をチェック → **`▶ ボリューム診断を実行`** でバックアップGPT・隠しボリューム・暗号化ボリューム（`BitLocker`/`LUKS`/`APFS`）を診断します。 |
| **ディスク複製** | 複製元・複製先を選択 → **`トークンを確認`** から8桁確認トークンをコピー入力 → **`▶ 複製およびRead-back検証を実行`**。 |
| **デバイス一覧** | 接続中の物理ディスクのパス・モデル名・容量・シリアル・8桁トークンを表示します。**`イメージ作成元に選択`** でそのままイメージ作成画面へ移動でき、**`トークンをコピー`** でクローン用トークンをコピーできます。 |
| **整合性検証** | 監査ログ（`.audit.jsonl`）、マニフェスト（`.manifest.json`）、任意の Ed25519 公開鍵（`.pubkey.hex`）を選択して **`▶ 整合性検証を実行`** を押します。 |
| **⚙ 設定** | **`한국어 (Korean)` / `English (영어)` / `日本語 (Japanese)`** ボタンでUI・ヘルプ・実行結果を即座に切り替えられます。既定の案件番号・担当者の保存や、実行中 `forensic-gui.exe` の自己 SHA-256 証明もここで確認できます。 |

---

## 8. CLI サブコマンドリファレンスおよび GUI での整合性検証

```bash
# 1. 接続されている物理ディスクと8桁確認トークン一覧を表示
forensic-cli list-devices

# 2. マルチパス読み取り専用イメージ作成（単一 .dd または分割 .001/.002...）
forensic-cli acquire --source \\.\PhysicalDrive1 --output D:\cases\evidence.dd \
  --split-bytes 2147483648 --verify-after-write --operator examiner --case-id CASE-001 --write-blocker-used

# 3. 1:1 ディスク直接複製（8桁確認トークン＋必須 Read-back ハッシュ照合）
forensic-cli clone --source D:\cases\source.dd --target E:\target.raw \
  --confirm-target-id a1b2c3d4 --operator examiner

# 4. パーティション・バックアップGPT・暗号化ボリューム・VBR/スーパーブロック診断
forensic-cli scan --input D:\cases\evidence.E01 --deep-sector-scan

# 5. ファイルシステム復元＋カービング＋CSV/JSONL/SQLite/印刷用HTML確認書出力
forensic-cli recover --input D:\cases\evidence.dd --mapfile D:\cases\evidence.dd.mapfile.json \
  --output-dir D:\cases\recovered --carve --carve-scope unallocated \
  --export-csv D:\cases\recovered\artifacts.csv \
  --export-jsonl D:\cases\recovered\artifacts.jsonl \
  --export-sqlite D:\cases\recovered\artifacts.sqlite

# 6. 監査ログハッシュチェーン・Ed25519署名・ディスク実ファイル全数ハッシュ検証
forensic-cli verify-audit \
  --audit-log D:\cases\recovered\recover.audit.jsonl \
  --manifest D:\cases\recovered\recover.manifest.json \
  --pubkey <pubkey.hexの64桁Hex文字列>
```

### GUI でも CLI と 100% 同一の整合性検証を実行できます（`整合性検証` タブ）

コマンドライン（`forensic-cli verify-audit`）を使わなくても、**`forensic-gui.exe` の `整合性検証` タブからまったく同一の暗号学的検証エンジンを実行**できます。

1. `forensic-gui.exe` 上部メニューの **`整合性検証`** タブを開きます。
2. **`1. 監査ログ (.jsonl)`** の **`ログを選択`** から `recover.audit.jsonl`（または `evidence.dd.audit.jsonl`）を選択します。
3. **`2. マニフェスト (.json)`** の **`マニフェスト選択`** から対になる `recover.manifest.json`（または `evidence.dd.manifest.json`）を選択します。
4. **`Ed25519 公開鍵（任意）`** は空欄のままでもマニフェスト内蔵の Ed25519 署名を自動検証しますが、別途保管した `.pubkey.hex` の64桁Hex文字列を貼り付けると信頼済み公開鍵との一致まで厳密に照合します。
5. **`▶ 整合性検証を実行`** をクリックすると、以下の **6項目を一括検証**します：
   - ① 先頭から最終イベントまでの SHA-256 ハッシュチェーン連続性
   - ② 監査ログ内の1バイト改ざん・空白変更の検知
   - ③ 途中行の削除・順序入れ替えの検知
   - ④ 末尾 N 行の削除（**末尾切断 / Tail Truncation**）の検知
   - ⑤ マニフェストの **Ed25519 電子署名** 検証
   - ⑥ **ディスク上に保存された実際の復元ファイル（`files/*`）、イメージ（`.dd`/`.001`）、CSV/SQLite 一覧表、HTML 証明書の現在 SHA-256 を全数再計算し、作業後の1バイト改ざん・ファイル削除を検知**
6. すべて問題なければ **緑色の合格バナー**、1バイトでも改ざんやファイル欠損があれば **赤色の不合格バナー**とともに具体的な異常箇所が表示されます。

---

## 9. アーキテクチャ（Cargo Workspace）

- `crates/forensic-core`: Read-Only `BlockDevice` / `FileSystemAdapter` トレイト、7段階 `RecoveryStatus`、決定論的 `ArtifactRecord`、拡張子保持パス安全化、スレッド隔離キャンセル制御
- `crates/forensic-audit`: Git コミット埋め込み、実行バイナリ自己 SHA-256、実 UTC タイムスタンプ、追記専用 JSONL ハッシュチェーン、末尾切断防止 `CaseManifest`、自動 Ed25519 署名・検証、ディスク実ファイルハッシュ再検証
- `crates/forensic-io`: 4096B `AlignedBuffer`、`FileBlockDevice`、分割 RAW `MultiSegmentFileDevice`、純粋 Rust `.E01` `PureRustEwfDevice`、クロスプラットフォーム `RawDiskDevice`、`Mapfile`、マルチパスイメージャ、1:1 クローンエンジン
- `crates/forensic-partition`: MBR/EBR（ループ遮断）、主・バックアップ GPT CRC32 検証、1MB/512B VBR・スーパーブロックハンター、`BitLocker`/`LUKS1/2`/`APFS` 暗号化検知
- `crates/forensic-fs`: 純粋 Rust FAT32（`FAT32_HI_CLUSTER_ZEROED` 保護）、exFAT、NTFS（`$MFT` Fixup 復元・Resident/Non-resident）、ext2/ext3/ext4（Extent Tree・Indirect・削除アイノードおよび `ext2` スラックファイル名復元）
- `crates/forensic-carver`: 2段階並列ストリーミングカーバー（`rayon` + `aho-corasick`/`memchr`）— JPEG（EXIFサムネイル誤切断防止）、PNG、HEIC、HWP（OLE2）、HWPX、PDF（Linearized・増分更新対応）、ZIP/DOCX/XLSX/PPTX、7z、MP4
- `crates/forensic-cli`: `clap` CLI および CSV / JSONL / SQLite 3 / A4印刷用 HTML 証明書エクスポーター
- `crates/forensic-gui`: ネイティブデスクトップ GUI（通常復元・フォレンジック復元、復元予測信号、読み取り専用ライブプレビュー、全ボタン `[?]` ヘルプ、韓国語・英語・日本語即時切替）

---

## 10. 対応範囲・ライセンスおよび法的範囲の告知

- **対応イメージ形式:** 単一 RAW（`.dd`, `.img`, `.raw`）、分割 RAW（`.001`, `.002`...）、**EnCase EWF v1（`.E01`, `.E02`... — LGPL `libewf` 不使用の100%純粋Rust実装）**
- **対応ファイルシステム:** FAT32、exFAT、NTFS、ext2 / ext3 / ext4
- **対応カービング形式:** JPEG、PNG、HEIC、HWP（OLE2）、HWPX（OWPML）、PDF（Linearized 対応）、ZIP、DOCX、XLSX、PPTX、7z、MP4
- **現在の非対応範囲:** 鍵なしでの暗号化ボリューム復号（BitLocker/LUKS/FileVault は検出と復号ガイドを表示）、EWF v2（`.Ex01`）、NTFS LZNT1 圧縮、APFS/HFS+/ReFS ツリー解析
- **ライセンス:** `MIT` または `Apache-2.0` デュアルライセンス（[LICENSE-MIT](LICENSE-MIT)、[LICENSE-APACHE](LICENSE-APACHE)、[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）
- **法的範囲の告知:** *本ツールは技術的な複製・復元およびハッシュ・監査ログ記録を補助するものであり、法的証拠能力は収集手続の適法性（権限、立会権等）および管轄裁判所の判断に従います。*
