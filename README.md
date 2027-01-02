# ForensicsRecovery

**한국어** | [English](README.en.md) | [日本語](README.ja.md)

> **파일이 날아가서 급하게 복구하러 오셨나요?**  
> 명령어를 몰라도 마우스 클릭만으로 따라 할 수 있는 👉 **[웹 따라하기 복구 가이드](https://smalltyrant.github.io/ForensicsRecovery/guide.html)** | **[초보자용 GUI 가이드 (USER_GUIDE.md)](docs/USER_GUIDE.md)** | **[최신 Windows 실행 파일 다운로드 (Releases)](https://github.com/SmallTyrant/ForensicsRecovery/releases)**

![ForensicsRecovery GUI 메인 화면](docs/images/01_gui_main.png)

외부 C 라이브러리(`libtsk`, `libewf`) 의존성 없이 순수 Rust로 구현한 무료 디스크 이미징·파일 복구·무결성 검증 도구입니다.  
읽기 전용 입력, 배드섹터 `Mapfile` 분리 기록, SHA-256 해시 체인 감사 로그, Ed25519 서명 `CaseManifest` 봉인을 기본 동작으로 합니다.

- **언어 / 라이선스:** Rust (Cargo Workspace), MIT OR Apache-2.0 듀얼 라이선스 (용량 제한·유료 결제 없음)
- **실행 파일:** `forensic-gui.exe` (네이티브 데스크톱 GUI), `forensic-cli.exe` (CLI)
- **문서 기준 버전:** `v0.2.8`

---

## 목차

1. [시작 전 핵심 제약 (Limitations)](#1-시작-전-핵심-제약-limitations)
2. [설치 및 실행](#2-설치-및-실행)
3. [GUI 사용법 (`forensic-gui.exe`)](#3-gui-사용법-forensic-guiexe)
4. [CLI 사용법 (`forensic-cli.exe`)](#4-cli-사용법-forensic-cliexe)
5. [복구 모드 구분 및 원본 폴더 구조 복원](#5-복구-모드-구분-및-원본-폴더-구조-복원)
6. [무결성 모델 및 설계 원칙](#6-무결성-모델-및-설계-원칙)
7. [아키텍처 (Cargo Workspace)](#7-아키텍처-cargo-workspace)
8. [자체 검증 결과 (NIST CFReDS / CFTT 공개 참조 이미지 11종)](#8-자체-검증-결과-nist-cfreds--cftt-공개-참조-이미지-11종)
9. [지원 포맷 요약](#9-지원-포맷-요약)
10. [라이선스 및 법적 범위 고지](#10-라이선스-및-법적-범위-고지)

---

## 1. 시작 전 핵심 제약 (Limitations)

실무나 분쟁 증빙에 투입하기 전에 아래 핵심 제약을 먼저 확인해야 합니다.

- **NIST 공식 인증 도구가 아님:** 하단의 11종 검증은 NIST 공식 인증이 아니라 공개된 NIST CFReDS/CFTT 참조 이미지(L0 기본 카빙 및 일부 DFR 케이스)를 대상으로 개발자가 수행한 **자체 재현 검증(Self-Validation)**입니다.
- **하드웨어 쓰기 방지기 필요:** 소프트웨어 `GENERIC_READ` / `O_RDONLY`는 본 프로세스의 쓰기만 차단하며 OS 자동 마운트·저널 리플레이 쓰기는 막지 못합니다. 증거 수집 시 반드시 **하드웨어 쓰기 방지기(Write Blocker)**를 사용해야 합니다.
- **일반 복구 모드는 증거 제출용이 아님:** GUI 일반 복구 모드는 라이브 볼륨을 직접 스캔하며 감사 로그와 매니페스트를 생성하지 않습니다. 개인 편의 복구 전용입니다.
- **SSD TRIM 블록 복구 불가:** 삭제 후 OS가 TRIM으로 `0x00` 초기화한 블록은 어떤 소프트웨어로도 복구할 수 없습니다.

<details>
<summary><b>세부 기술 제약 및 미지원 범위 펼치기 (v0.2.8 기준)</b></summary>

- **서명 키·확인서·타임스탬프 제약:**
  - CLI(`--signing-key-file`)와 GUI(`⚙ 설정 → 고정 Ed25519 서명 키`) 모두 사전 발급한 고정 감정인 키를 지원하며, 미지정 시 일회용 세션 키(ephemeral key)로 서명합니다.
  - 감사 로그의 UTC 시각은 실행 호스트 시계 기준입니다. 제3자 시점 증명이 필요하면 봉인된 `.manifest.json`에 대해 외부 공인 TSA로 RFC 3161 타임스탬프(`.tsr`)를 별도 발급해야 합니다.
  - `evidence_certificate.html`은 현재 `recover` 명령에서만 생성됩니다(`acquire`/`clone`은 `.manifest.json` 및 `.sha256` 생성).
- **포맷·기능 미지원 범위:**
  - `clone` 명령은 현재 물리 디스크 직접 쓰기가 아니라 **파일 기반 대상(사전 생성된 대상 이미지 파일)**의 인플레이스 복제 및 Read-back 검증만 지원합니다.
  - `.E01`은 EWF v1 **읽기 전용**이며(쓰기 미지원), 현재 단일 세그먼트 이미지(`103 MB`) 기준으로만 NIST 대조 검증되었습니다. EWF v2(`.Ex01`)는 미지원입니다.
  - 미지원: BitLocker/LUKS/FileVault 복호화(헤더 탐지만 지원), NTFS LZNT1 압축, APFS/HFS+/ReFS 파싱, 고도 단편화 파일 카빙.
- **코드 서명:** 릴리즈 바이너리는 상용 EV 인증서로 서명되어 있지 않습니다. 소스 빌드 또는 릴리즈 `SHA256SUMS.txt` 대조를 권장합니다.

</details>

---

## 2. 설치 및 실행

외부 런타임이나 시스템 SQLite 설치 없이 단일 명령으로 CLI와 GUI가 함께 빌드됩니다(`rusqlite` `bundled` feature 사용, Release 프로필 `lto = "fat"`, `codegen-units = 1`).

- **사전 빌드 다운로드:** GitHub [Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases) 페이지에서 `forensic-gui.exe`, `forensic-cli.exe`, `SHA256SUMS.txt` 다운로드
- **소스 빌드:**
  ```powershell
  cargo build --release
  # 생성 경로:
  #   target\release\forensic-gui.exe
  #   target\release\forensic-cli.exe
  ```

### 실행 권한 기준 (Windows)
- **일반 권한 실행:** 기존 이미지 파일(`.dd`/`.E01`/`.001`) 분석, 휴지통(`$Recycle.Bin`) 복구, 무결성 검증
- **관리자 권한 실행 (`우클릭 → 관리자 권한으로 실행`):** 물리 디스크 조회(`list-devices`), 물리 드라이브 직접 이미징(`\\.\PhysicalDriveN`), 영구 삭제(`Shift+Delete`·휴지통 비움) 원시 볼륨 스캔

---

## 3. GUI 사용법 (`forensic-gui.exe`)

주요 버튼 우측의 `[?]`에서 동작과 주의사항을 확인할 수 있으며, 긴 작업 중에는 상단 배너의 `■ 작업 취소`로 백그라운드 작업을 안전하게 중단할 수 있습니다.

| 지금 상황 | 사용할 메뉴 | 핵심 특징 |
| :--- | :--- | :--- |
| 실수로 지운 파일·휴지통 비운 파일 복구 | **파일 복구 → 일반 복구 모드** | 생존 신호등·실시간 미리보기 확인 후 체크박스 선별 복원 |
| "포맷해야 합니다" / RAW / 파티션 손상 USB·SD | **디스크 이미징 → 포렌식 복구 모드** | `.dd` 사본 확보 후 전체 복구·카빙 + `📁 원래 폴더 구조로 별도 복사` |
| 복구 결과 1바이트 위변조 확인 | **무결성 검증** | 해시 체인·꼬리 절단·Ed25519 서명·실물 파일 전체 재해시 |

<details>
<summary><b>시나리오 A: 삭제한 파일 빠르게 골라 복구하기 — 일반 복구 모드 (클릭 순서 펼치기)</b></summary>

> 개인 편의 복구 전용입니다. 원본과 **다른 드라이브**(외장 USB, `D:\` 등)를 저장 위치로 지정해야 합니다(동일 드라이브 저장은 자동 차단).

1. `forensic-gui.exe` 실행(영구 삭제 복구 시 **우클릭 → 관리자 권한으로 실행**; Windows 파란 경고창이 뜨면 `추가 정보` → `실행`) → 상단 **파일 복구** → **일반 복구 모드** 선택
2. 복구할 드라이브 또는 이미지(`.dd`/`.E01`/`.001`) 선택 후 스캔
3. 목록에서 **생존 예측 신호등**(`● 유망` / `▲ 주의` / `■ 소실/0`)과 행 우측 **미리보기**(이미지 썸네일·텍스트·256B Hex) 확인
4. 필요한 파일 체크 → 다른 드라이브의 저장 폴더 지정 → 필요 시 `원래 폴더 구조 그대로 복원` / `복구 내역서(HTML)` 체크 → **▶ 선택한 파일 복구하기**
5. 완료 후 행 상태 확인(`✓ 해시 일치` / `⚠ 덮어쓰기·손상` / `✗ 복구 실패`). 스캔 결과가 0건이면 화면 전환 버튼으로 포렌식 전체 영역 카빙으로 이동합니다.

</details>

<details>
<summary><b>시나리오 B: RAW·파티션 손상·포맷 디스크 복구 — 포렌식 모드 (클릭 순서 펼치기)</b></summary>

> Windows가 띄우는 **"포맷해야 합니다"**, **"디스크 초기화"**, `chkdsk /f`는 원본 메타데이터를 덮어쓰므로 절대 실행하지 마세요.  
> 증거 목적이라면 반드시 **하드웨어 쓰기 방지기(Write Blocker)**를 거쳐 연결하고, 일반 복구 목적이라도 연결 전 OS 자동 마운트 차단(`diskpart`에서 `automount disable`)을 권장합니다.

1. **원본 사본 생성 (디스크 이미징):**
   - **저장장치 목록**에서 손상 디스크의 모델명·용량을 확인하고 **이미징 원본으로 선택** 클릭
   - **디스크 이미징** 화면에서 다른 정상 드라이브에 저장할 `.dd` 경로 지정 (저장 드라이브가 FAT32면 `분할 이미지` 체크 후 `2048 MB` 등 설정)
   - `쓰기 완료 후 전체 이미지 재읽기 검증 수행` 유지 → **▶ 이미징 시작하기** → 완료 후 원본 디스크 분리
2. **볼륨 진단 (선택):**
   - **볼륨 진단**에서 생성된 `.dd` 선택 → `512바이트 전 섹터 정밀 딥 스캔` 체크 → **▶ 볼륨 진단 실행**
   - 백업 GPT 또는 살아남은 FAT32/exFAT/NTFS/ext4 오프셋과 암호화 볼륨(BitLocker/LUKS/APFS) 여부를 확인합니다.
3. **포렌식 복구 실행:**
   - **파일 복구 → 포렌식 복구 모드**에서 `.dd`(또는 `.E01`/`.001`) 선택 (같은 폴더의 `.mapfile.json` 자동 연결)
   - 저장 폴더 지정 → `비할당 영역 정밀 카빙 포함` 및 `복구 파일 명세서 자동 생성` 체크 (볼륨이 전혀 잡히지 않았으면 `전체 영역 강제 카빙` 체크) → **▶ 복구 시작하기**
4. **원래 폴더·파일명으로 꺼내기 (선택):**
   - 복구 완료 후 결과 영역의 **`📁 원래 폴더 구조로 별도 복사`** 버튼을 눌러 별도 작업 폴더로 복사합니다. (`recovered/` 증적 원본 폴더는 건드리지 않고 그대로 보존됩니다.)

</details>

<details>
<summary><b>시나리오 C: 복구 결과 위변조 검증 — 무결성 검증 탭 (클릭 순서 펼치기)</b></summary>

1. 상단 **무결성 검증** 탭 이동
2. `recover.audit.jsonl`(또는 `evidence.dd.audit.jsonl`)과 짝이 되는 `.manifest.json` 선택
3. 별도 보관한 64자리 Ed25519 공개키(`.pubkey.hex`) 입력 → **▶ 무결성 검증 실행**
   - 해시 체인 연결성, 로그 1바이트 변조, 중간 삭제, 꼬리 절단(Tail Truncation), Ed25519 서명, 온디스크 실물 파일(`files/*`, `exports/*`) 전체 SHA-256을 일괄 검증합니다.
   - 공개키를 비워두면 매니페스트 내장 키로만 대조하며 `EMBEDDED_MANIFEST_PUBKEY_ONLY` 경고가 표시됩니다.

</details>

![포렌식 복구 완료 및 무결성 검증 화면](docs/images/04_forensic_verify.png)

<details>
<summary><b>GUI 전체 메뉴 요약 및 포렌식 복구 출력 폴더 구조 펼치기</b></summary>

### GUI 메뉴 요약

| 메뉴 | 역할 |
| :--- | :--- |
| **홈** | 6개 핵심 작업 카드 바로가기 |
| **파일 복구** | **일반 복구 모드**(미리보기·선별 복원) / **포렌식 복구 모드**(이미지+맵파일 전체 복구·카빙·증적 생성·원래 폴더 구조 별도 복사) |
| **디스크 이미징** | 물리 디스크/이미지를 단일·분할 RAW(`.dd`/`.001`)로 멀티패스 복제 + `.mapfile.json` 생성 |
| **볼륨 진단** | 손상된 MBR/GPT 백업 복원 후보, VBR·슈퍼블록 오프셋, 암호화 볼륨 헤더 진단 |
| **이미지 복제** | 사전 생성된 대상 이미지 파일에 인플레이스 복제(8자리 확인 토큰 필수) + Read-back 해시 검증 |
| **저장장치 목록** | 연결된 물리 디스크 경로·모델·용량·시리얼·8자리 토큰 조회 및 이미징 원본 바로 선택 |
| **무결성 검증** | 감사 로그·매니페스트·서명·실물 파일 해시 전수 재검증 |
| **⚙ 설정** | 언어 전환(한국어 / English / 日本語), 기본 Case ID·Operator 저장, 실행 파일 자체 SHA-256 확인 |

### 포렌식 복구 출력 폴더 구조

```text
D:\cases\CASE-001\recovered\
├─ files\
│  ├─ ART-000001__contract.hwp          # 고유 ID + 경로 안전화된 원본 파일명
│  ├─ ART-000002__photo.heic
│  └─ ART-000003__carved_0x0001A000.jpg # 비할당 영역 카빙 파일 (원본명 없음)
├─ artifacts.csv                        # 전체 파일 명세서 (Excel용)
├─ artifacts.jsonl                      # 전체 파일 명세서 (JSON Lines)
├─ artifacts.sqlite                     # 전체 파일 명세서 (SQLite DB)
├─ evidence_certificate.html            # A4 인쇄용 복구 및 해시 확인서
├─ recovery_summary.txt                 # 상태별 집계 요약
├─ recover.audit.jsonl                  # SHA-256 해시 체인 감사 로그
├─ recover.manifest.json                # 파일 해시·감사 로그 봉인 + Ed25519 서명
└─ recover.manifest.json.pubkey.hex     # 검증용 64자리 Ed25519 공개키
```

> `recovered\files\` 내부 파일의 이름을 바꾸거나 삭제하면 `verify-audit` 검증이 실패합니다. 원래 폴더·파일명 구조로 사용하려면 `recovered\`는 그대로 보관하고, GUI의 **`📁 원래 폴더 구조로 별도 복사`** 버튼(또는 5절의 PowerShell 스크립트)을 사용하세요.

</details>

---

## 4. CLI 사용법 (`forensic-cli.exe`)

아래 예시는 **Windows PowerShell** 기준입니다. Linux/macOS에서는 줄바꿈 백틱(`` ` ``) 대신 `\`를 사용하고 장치 경로를 `/dev/sdX`, `/dev/rdiskN` 형식으로 지정합니다.

```powershell
# 1) 감정인 고정 Ed25519 키쌍 발급 (비밀키는 별도 안전 매체에 보관)
.\target\release\forensic-cli.exe keygen --out-dir D:\keys

# 2) 연결된 물리 디스크 및 8자리 장치 핑거프린트 토큰 조회 (관리자 권한)
.\target\release\forensic-cli.exe list-devices

# 3) 멀티패스 이미징 (읽기 전용 + 쓰기 후 재읽기 검증 + Mapfile/감사로그 생성)
.\target\release\forensic-cli.exe acquire `
  --source \\.\PhysicalDrive1 `
  --output D:\cases\CASE-001\evidence.dd `
  --split-bytes 2147483648 `
  --verify-after-write `
  --operator examiner_kim `
  --case-id CASE-2026-001 `
  --signing-key-file D:\keys\examiner.key `
  --write-blocker-used

# 4) 손상 파티션 / VBR / 슈퍼블록 진단
.\target\release\forensic-cli.exe scan `
  --input D:\cases\CASE-001\evidence.dd `
  --deep-sector-scan

# 5) 포렌식 복구 + 비할당 영역 카빙 + 명세서 내보내기
#    (볼륨 메타데이터가 완전히 소실된 경우 --carve-scope full 사용)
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

# 6) 이미지 파일 복제 (대상 핑거프린트 토큰 확인 + Read-back 검증)
.\target\release\forensic-cli.exe clone `
  --source D:\cases\CASE-001\evidence.dd `
  --target E:\backup\evidence_copy.raw `
  --confirm-target-id a1b2c3d4 `
  --operator examiner_kim

# 7) 무결성 검증 (체인 + 꼬리 절단 + Ed25519 서명 + 디스크 실물 파일 전체 재해시)
.\target\release\forensic-cli.exe verify-audit `
  --audit-log D:\cases\CASE-001\recovered\recover.audit.jsonl `
  --manifest D:\cases\CASE-001\recovered\recover.manifest.json `
  --pubkey <사전 보관한 64자리 Hex 공개키>
```

---

## 5. 복구 모드 구분 및 원본 폴더 구조 복원

### 일반 복구 모드 vs 포렌식 복구 모드

| 구분 | 일반 복구 모드 (GUI 전용) | 포렌식 복구 모드 (CLI / GUI) |
| :--- | :--- | :--- |
| **적합 용도** | 개인 PC·USB에서 특정 파일 미리보기 후 선별 복구 | 손상·포맷 디스크 분석, 감사 로그 및 해시 증적 보존 |
| **입력 대상** | 드라이브 직접 접근 또는 이미지(`.dd`/`.E01`/`.001`) | 사전 확보한 이미지 + `.mapfile.json` (권장) |
| **저장 구조** | 원본 파일명·폴더 구조 그대로 저장 (동일 드라이브 차단) | `files/ART-XXXXXX__<safe_name>` (경로 안전화) |
| **무결성 산출물** | 복구 직후 해시·매직헤더 검사, 복구 내역서(HTML) | `artifacts.{csv,jsonl,sqlite}`, `recover.audit.jsonl`, 서명된 `recover.manifest.json`, `evidence_certificate.html` |
| **스캔 제한** | 메모리 보호를 위해 1회 최대 200만 레코드 상한 | 전체 순회 (상한 없음) |
| **증거 제출 적합성** | **부적합** (라이브 볼륨 변조 가능, 해시 체인 없음) | 절차 준수 + 공인 TSA + 표준 도구 교차 검증 시 활용 가능 |

### 포렌식 복구 결과를 원래 폴더·파일명으로 복사하기

- **GUI 사용 시 (권장):** 포렌식 복구 완료 화면의 **`📁 원래 폴더 구조로 별도 복사`** 버튼을 클릭하고 빈 대상 폴더를 선택하면, 봉인된 `recovered/` 폴더를 건드리지 않고 원래 경로와 파일명으로 안전하게 복사합니다(`Failed`/`ZeroedOrTrimmed` 제외, Windows 예약어·긴 경로 자동 처리).
- **CLI / 자동화 환경:** 아래 PowerShell 스크립트로 동일한 복사 작업을 수행할 수 있습니다.

<details>
<summary><b>CLI·자동화용 PowerShell 일괄 복원 스크립트 펼치기 (`artifacts.csv` 기반)</b></summary>

봉인된 `recovered/` 디렉터리는 건드리지 않고 별도 경로로 복사합니다. 다른 드라이브나 PC로 폴더를 옮긴 경우에도 `artifacts.csv` 기준 상대 경로로 동작하며, Windows 예약어(`CON`, `NUL`, `PRN`, `COM1` 등)와 260자 긴 경로를 안전하게 처리합니다.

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

    # 절대 경로가 이동으로 깨졌을 때 CSV 기준 상대 경로(files/<name>) 폴백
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

Write-Host "복원 완료: 복사 $copied 건 / 제외 $skipped 건 -> $RestoreDir"
```

</details>

---

## 6. 무결성 모델 및 설계 원칙

### 핵심 무결성 규칙
1. **배드섹터와 원본 `0x00` 분리:** RAW 이미징 중 읽기 실패한 섹터는 LBA 오프셋 유지를 위해 `0x00`으로 채워 기록하되, `.mapfile.json`에 `BadSector`로 별도 기록합니다. 복구 판정 시 `PartialBadSector`가 `ZeroedOrTrimmed`보다 항상 우선합니다.
2. **멀티패스 재검증 해싱:** 1차(1 MiB) 읽기 중 배드섹터가 발생해 2차(4 KiB → 512 B 정·역방향) 재시도로 섹터 패치가 일어나면 1차 스트리밍 해시를 폐기하고, 최종 기록된 이미지를 처음부터 끝까지 다시 읽는 검증 패스(Final Verification Read Pass)로 확정 해시를 산출합니다.
3. **꼬리 절단(Tail Truncation) 방지:** Append-only JSONL 해시 체인만으로는 마지막 N줄 삭제를 잡지 못하므로, 세션 종료 시 `CaseManifest`에 `last_seq`, `last_event_hash`, `total_events`, 내보낸 파일(`files/*`, `exports/*`)의 상대 경로별 SHA-256을 함께 기록해 Ed25519로 서명합니다.
4. **신뢰 공개키 검증 등급 분리:** `verify-audit` 실행 시 `--pubkey`로 외부 신뢰 공개키를 지정하지 않으면 매니페스트 내장 공개키로만 검증하며 `EMBEDDED_MANIFEST_PUBKEY_ONLY` 경고를 출력합니다. (내장 키 단독 검증은 위변조 방지가 아닌 손상 확인 수준입니다.)
5. **경로 안전화:** 복구 파일은 원본 경로를 OS 경로에 직접 결합하지 않고 `<output-dir>/files/ART-XXXXXX__<sanitized_name>`으로 저장해 Path Traversal(`..`) 및 Windows 예약어(`CON`, `NUL` 등) 충돌을 차단합니다.

### 병렬 처리와 순차 실행 분리
- **멀티코어 병렬 (`rayon`):** 비할당 영역 1단계 시그니처 스캔, 3종 해시(SHA-256/MD5/BLAKE3) 동시 연산, 온디스크 복구 파일 전수 재해시(결과는 `BTreeMap`으로 결정론적 정렬).
- **단일 순차 실행:** 물리 디스크 I/O(배드섹터 디스크의 헤드 탐색 경합 및 추가 손상 방지), 해시 체인 감사 로그 기록, 파일 시스템 메타데이터 트리 순회(실행 간 동일한 `ART-XXXXXX` 번호 보장).

---

## 7. 아키텍처 (Cargo Workspace)

```text
crates/
├─ forensic-core/       # BlockDevice, FileSystemAdapter trait, 7단계 RecoveryStatus, ArtifactRecord, 경로 안전화, 원본 구조 복사 엔진
├─ forensic-audit/      # 해시 체인 AuditLogger, CaseManifest, Ed25519 서명/검증, 온디스크 실물 파일 재검증
├─ forensic-io/         # 4096B AlignedBuffer, FileBlockDevice, 분할 RAW 리더, 순수 Rust EWF v1 리더, RawDiskDevice, Mapfile, 멀티패스 이미저, 파일 이미지 클로너
├─ forensic-partition/  # MBR/EBR, GPT + 백업 GPT CRC32 교차 검증, 1MB/512B VBR·슈퍼블록 헌터, 암호화 헤더 탐지
├─ forensic-fs/         # 순수 Rust FAT32, exFAT, NTFS($MFT Fixup Array), ext2/ext3/ext4 어댑터
├─ forensic-carver/     # 2단계 병렬 스캔 + 스트리밍 전방 추출 카버 (JPEG/PNG/HEIC/HWP/HWPX/PDF/ZIP/OOXML/7z/MP4/MOV)
├─ forensic-cli/        # CLI 인터페이스, CSV/JSONL/SQLite(bundled)/HTML 내보내기
└─ forensic-gui/        # 네이티브 데스크톱 GUI (일반 복구 / 포렌식 복구 / 이미징 / 진단 / 무결성 검증 / 원본 구조 복사)
```

---

## 8. 자체 검증 결과 (NIST CFReDS / CFTT 공개 참조 이미지 11종)

> **검증 성격 명시:** 아래 결과는 NIST 공식 인증이 아니며, 공개된 [CFReDS Archive](https://cfreds-archive.nist.gov/) 참조 이미지 11종에 대해 개발자가 직접 실행한 **자체 재현 검증**입니다. 검증 환경: Windows 11, 16 logical cores, `cargo build --release` (`lto = "fat"`). 이미지별 원본 SHA-256과 재현 절차는 `VALIDATION.md`에 분리 기록하는 것을 원칙으로 합니다.

### 요약 지표
- **입력 이미지 불변성 (`Before SHA-256 == After SHA-256`):** 11 / 11 일치
- **감사 체인·서명·온디스크 파일 재검증 (`verify-audit --pubkey`):** 11 / 11 통과
- **EWF v1 읽기 비트 일치 (`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`):** 103,219,200 B 일치 (`ae220d69...61ceaa9`, CLI 0.15s / GUI 재읽기 검증 포함 0.563s)
- **Carving L0 4종 (본 도구 지원 포맷 기준 정답 파일 12건):** 12 / 12 SHA-256 일치, 오탐 0건 (이미지 내 미지원 포맷은 제외된 분모임)

### 이미지별 실측 내역 (CLI 기준)

| 스위트 | NIST 참조 이미지 | 확인된 동작 및 결과 | CLI 소요 |
| :--- | :--- | :--- | :---: |
| EWF v1 | `Cfreds-utf-8.E01` | 순수 Rust 리더로 `.dd` 추출 시 원본 `Cfreds001A001.dd`(103,219,200 B)와 SHA-256 일치 | `0.15s` |
| DFR (exFAT) | `dfr-01-xfat.dd` | 삭제 파일 `Betelgeuse.txt`(4,396 B), `._501`(4,096 B) 복원 및 해시 일치 | `0.02s` |
| DFR (NTFS) | `dfr-01-ntfs.dd`, `dfr-02-ntfs.dd` | 삭제 파일 `Bunda.txt`(4,296 B / 8,192 B) 복원 및 해시 일치 | `0.05s` |
| DFR (NTFS MFT) | `dfr-11-mft-ntfs.dd` | MFT Resident 삭제 파일 `/Lyra/Sheliak.txt`, `Vega.txt`, `Sulafat.txt` 3건 복원 | `0.05s` |
| DFR (ext2/3/4) | `dfr-01-ext.dd` | ext2 삭제 아이노드 `#13` 슬랙 파일명(`/Bellatrix.txt`) + 데이터(712 B) 복원; unlink 시 익스텐트가 초기화된 항목은 `EXT4_DELETED_EXTENTS_WIPED`로 분류 | `0.34s` |
| DFR (FAT32) | `dfr-01-fat.dd` | 122,880 클러스터 볼륨의 `FstClusHI=0` 삭제 엔트리에 대해 오복구를 차단하고 `FAT32_HI_CLUSTER_ZEROED`로 경고 (데이터 복원 아님, 오복구 방지 동작 확인) | `0.04s` |
| Carving (Graphic) | `L0_Graphic.dd` | `000_0021.png`(12.96 MB), `09260002.jpg`(60.7 KB) — 2 / 2 SHA-256 일치 | `0.07s` |
| Carving (Documents) | `L0_Documents.dd` | `D1.pdf`, `D2.pdf`(Linearized), `D3~D4.xlsx`, `D5~D6.docx`, `D7.pptx` — 7 / 7 SHA-256 일치 | `0.05s` |
| Carving (Archive) | `L0_Archive.dd` | `arc1.7z`, `arc7.zip` — 2 / 2 SHA-256 일치 (추가로 `arc4.tar` 내부 비압축 JPEG 2건 추출) | `0.04s` |
| Carving (Video) | `L0_Video.dd` | `vid1.mp4` — 1 / 1 SHA-256 일치 (추가로 QuickTime 컨테이너 `vid3.mov` 1건 추출) | `0.04s` |

GUI(`forensic-gui.exe`) 동일 11종 연속 실행 시 총 소요 시간 8.05s, 무결성 검증 탭 11/11 통과.

---

## 9. 지원 포맷 요약

- **이미지 읽기:** 단일 RAW(`.dd`, `.img`, `.raw`), 분할 RAW(`.001`, `.002`, …), EnCase EWF v1(`.E01`, `.E02`, …)
- **이미지 쓰기:** 단일/분할 RAW(`.dd`, `.001`, …)
- **파일 시스템:** FAT32, exFAT, NTFS(표준 `$MFT` Resident/Non-resident), ext2/ext3/ext4
- **카빙 (2단계 구조 검증):** JPEG(EXIF 썸네일 조기 절단 방지), PNG, HEIC, HWP(OLE2), HWPX, PDF(Linearized 포함), ZIP, DOCX, XLSX, PPTX, 7z, MP4, MOV(QuickTime `ftyp`)
- **암호화 볼륨 헤더 탐지:** BitLocker(`-FVE-FS-`), LUKS1/LUKS2, Apple APFS/FileVault

---

## 10. 라이선스 및 법적 범위 고지

- **라이선스:** MIT 또는 Apache-2.0 듀얼 라이선스 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md))
- **법적 범위 고지:** 본 도구는 기술적 복제·복구 및 해시·감사 로그 기록을 보조하는 소프트웨어입니다. 법적 증거능력은 수집 절차의 적법성(권한, 당사자 참여권, 하드웨어 쓰기 방지기 사용 등), 외부 시점 증명 및 관할 법원의 판단에 따르며, 도구의 사용만으로 법적 효력이 보장되지 않습니다. 분쟁 제출 시 `FTK Imager`, `The Sleuth Kit` 등 기존 표준 도구와의 해시 교차 검증을 권장합니다.
