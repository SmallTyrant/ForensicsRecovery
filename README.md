# Forensic Data Recovery Suite (Rust)

**한국어** | [English](README.en.md) | [日本語](README.ja.md)

> **파일이 날아가서 급하게 복구하러 오셨나요?**  
> 명령어를 몰라도 마우스 클릭만으로 따라 할 수 있는 👉 **[초보자용 GUI 복구 가이드 (USER_GUIDE.md)](docs/USER_GUIDE.md)** 를 먼저 보세요.

원본 불변성(Read-Only), 실패의 투명성(`Mapfile` 배드섹터 기록), 결정론적 재현성, 감사 해시 체인 및 Ed25519 서명 `CaseManifest` 봉인을 최우선으로 설계된 디지털 포렌식 데이터 복제·복구 스위트입니다.

---

## 목차
1. [NIST CFTT / CFReDS 공식 공개 이미지 CLI 실측 검증 결과](#1-nist-cftt--cfreds-공식-공개-이미지-cli-실측-검증-결과)
   - [1-1. NIST CFTT / CFReDS 공식 공개 이미지 GUI 실측 검증 결과](#1-1-nist-cftt--cfreds-공식-공개-이미지-gui-실측-검증-결과)
   - [1-2. 멀티코어 병렬 처리(`rayon`) 및 순차 I/O 하이브리드 설계 원칙](#1-2-멀티코어-병렬-처리rayon-및-순차-io-하이브리드-설계-원칙)
2. [복구 모드 선택 가이드 (일반 복구 vs 포렌식 복구)](#2-복구-모드-선택-가이드-일반-복구-vs-포렌식-복구)
3. [일반 복구 모드 사용 시 주의사항 및 발생 가능한 문제](#3-일반-복구-모드-사용-시-주의사항-및-발생-가능한-문제)
4. [포렌식 복구 모드 상세 사용법 및 원래 파일명·폴더 구조로 복원하기](#4-포렌식-복구-모드-상세-사용법-및-원래-파일명폴더-구조로-복원하기)
5. [MBR / 파티션 테이블이 망가진 디스크 이미지 생성 및 파일 복구 가이드](#5-mbr--파티션-테이블이-망가진-디스크-이미지-생성-및-파일-복구-가이드)
6. [빌드 및 실행 방법](#6-빌드-및-실행-방법)
7. [GUI 사용법 (`forensic-gui.exe` 메뉴별 상세 가이드)](#7-gui-사용법-forensic-guiexe-메뉴별-상세-가이드)
8. [CLI 서브커맨드 레퍼런스 및 GUI 무결성 검증 안내](#8-cli-서브커맨드-레퍼런스-및-gui-무결성-검증-안내)
9. [아키텍처 (Cargo Workspace)](#9-아키텍처-cargo-workspace)
10. [지원 범위, 라이선스 및 법적 범위 고지](#10-지원-범위-라이선스-및-법적-범위-고지)

---

## 1. NIST CFTT / CFReDS 공식 공개 이미지 CLI 실측 검증 결과

미국 국립표준기술연구소(NIST)의 공식 포렌식 도구 검증용 공개 데이터셋([CFReDS Archive](https://cfreds-archive.nist.gov/)) 11종을 대상으로 `forensic-cli.exe` 실측 벤치마크를 수행한 결과입니다.

### CLI 종합 요약
- **원본 이미지 불변성 (`Before SHA-256 == After SHA-256`):** 11 / 11 (**100% 통과**)
- **암호화 감사 체인·Ed25519 서명·디스크 실물 파일 해시 검증 (`verify-audit --pubkey`):** 11 / 11 (**100% 통과**)
- **공식 EnCase `.E01` ↔ RAW `.dd` 비트 단위 일치성 (`Cfreds-utf-8.E01` vs `Cfreds001A001.dd`):** LGPL `libewf` 없이 순수 Rust 리더 단독으로 `103,219,200 B` **100% 비트 일치 (`SHA-256: ae220d69...61ceaa9`)**
- **NIST File Carving `L0` 4종 (지원 포맷 12개 원본 파일 1:1 SHA-256 대조):** **12 / 12 (`100.0%`) 완전 일치 · 오탐 0건**

### CLI 세부 검증 성적표

| 스위트 | NIST 공식 이미지 | 검증 대상 및 실측 결과 | 소요 시간 |
| :--- | :--- | :--- | :---: |
| **EWF `.E01` ↔ `.dd`** | `Cfreds-utf-8.E01` | `.dd` 사본 생성 시 원본 `Cfreds001A001.dd`와 103,219,200 B **SHA-256 100% 일치** | `0.15s` |
| **DFR (exFAT)** | `dfr-01-xfat.dd` | 삭제 파일 `Betelgeuse.txt` (`4,396 B`), `._501` (`4,096 B`) 완전 복원 | `0.02s` |
| **DFR (NTFS)** | `dfr-01-ntfs.dd`, `dfr-02-ntfs.dd` | 삭제 파일 `Bunda.txt` (`4,296 B`, `8,192 B`) 완전 복원 | `0.05s` |
| **DFR (NTFS MFT)** | `dfr-11-mft-ntfs.dd` | MFT 상주(Resident) 삭제 파일 `/Lyra/Sheliak.txt`, `Vega.txt`, `Sulafat.txt` 3종 완전 복원 | `0.05s` |
| **DFR (ext2/3/4)** | `dfr-01-ext.dd` | `ext2` 삭제 아이노드 `#13`의 **원본 파일명(`/Bellatrix.txt`) + 데이터(`712 B`) 슬랙 상관 복원**; `ext3`/`ext4` unlink 초기화 항목은 `EXT4_DELETED_EXTENTS_WIPED`로 정직 분류 | `0.34s` |
| **DFR (FAT32)** | `dfr-01-fat.dd` | 122,880 클러스터(`>65,535`) FAT32의 `FstClusHI=0` 삭제 엔트리에 대해 `FAT32_HI_CLUSTER_ZEROED` 오복구 방지 차단 정상 작동 | `0.04s` |
| **Carving (`L0_Graphic`)** | `L0_Graphic.dd` | `000_0021.png` (`12.96 MB`), `09260002.jpg` (`60.7 KB`) — **2 / 2 SHA-256 100% 일치** | `0.07s` |
| **Carving (`L0_Documents`)** | `L0_Documents.dd` | `D1.pdf` (`3.17 MB`, Linearized), `D2.pdf` (`2.52 MB`, Linearized), `D3.xlsx`, `D4.xlsx`, `D5.docx`, `D6.docx`, `D7.pptx` (`Carving_PPTX`) — **7 / 7 SHA-256 100% 일치** | `0.05s` |
| **Carving (`L0_Archive`)** | `L0_Archive.dd` | `arc1.7z` (`1.13 MB`, `Carving_7Z`), `arc7.zip` (`643 KB`) — **2 / 2 SHA-256 100% 일치** (+ `arc4.tar` 내 비압축 JPEG 2건 추가 복구) | `0.04s` |
| **Carving (`L0_Video`)** | `L0_Video.dd` | `vid1.mp4` (`1.13 MB`, `Carving_MP4`) — **1 / 1 SHA-256 100% 일치** (+ `vid3.mov` 추가 복구) | `0.04s` |

---

### 1-1. NIST CFTT / CFReDS 공식 공개 이미지 GUI 실측 검증 결과

동일한 NIST CFTT / CFReDS 공식 이미지 11종을 `forensic-gui.exe v0.2.3`의 **실제 GUI 실행 경로**(디스크 이미징·일반 복구 모드 선택 복원·생존 예측 신호등·읽기 전용 실시간 미리보기·포렌식 복구 모드·실시간 퍼센테이지/프로그레스바·GUI 무결성 검증 탭)로 전수 실측 검증한 결과입니다. (Windows 11 / 16 논리 코어 / Release LTO 빌드, 전체 11종 연속 완료 `8.05s`)

#### GUI 종합 요약
- **원본 이미지 불변성 (`Before SHA-256 == After SHA-256`):** 11 / 11 (**100% 통과**)
- **GUI `무결성 검증` 탭 (해시 체인 + Ed25519 서명 + 병렬 온디스크 실물 파일 재해시):** 11 / 11 (**100% 통과**, 건당 `0.001s ~ 0.056s`)
- **GUI `디스크 이미징` (`.E01` → `.dd` + 쓰기 후 전체 재읽기 검증 + 실시간 프로그레스바):** `103,219,200 B` **SHA-256 100% 비트 일치 (`0.563s`)**, 진행률 `0.0% → 100.0%` 정상 표시
- **GUI `일반 복구 모드` (DFR 6종):** 생존 예측 신호등 + 읽기 전용 미리보기(Hex/텍스트) + 원래 폴더 구조 복원 + `evidence_certificate.html` 법원 확인서 6/6 정상 생성
- **GUI `포렌식 복구 모드` 카빙 (`L0` 4종):** **12 / 12 (`100.0%`) SHA-256 완전 일치 · 오탐 0건** (`0.036s ~ 0.063s`), **외부 창 스크롤 0 (내부 목록만 스크롤)** 유지 확인

#### GUI 세부 검증 성적표

| GUI 테스트 메뉴 | NIST 공식 이미지 | 일반 복구 모드 (신호등·미리보기·선택복구) | 포렌식 모드 / 이미징 실측 결과 | GUI 무결성 검증 |
| :--- | :--- | :--- | :--- | :---: |
| **디스크 이미징** | `Cfreds-utf-8.E01` | — | `.dd` (`103,219,200 B`) **SHA-256 100% 일치** · 진행률 `100.0%` (`0.563s`, 재읽기 검증 포함) | **PASS** (`0.056s`) |
| **파일 복구 (FAT32)** | `dfr-01-fat.dd` | `Bellatrix.txt` 감지 · 신호등 `■ 소실/0` 정확 경고 · 미리보기 OK (`0.002s`) | 아티팩트 3건 (`FAT32_HI_CLUSTER_ZEROED` 오복구 차단, `0.027s`) | **PASS** (`0.001s`) |
| **파일 복구 (exFAT)** | `dfr-01-xfat.dd` | 삭제 2건(`● 유망` 2/2) · **해시 일치 2/2** · HTML 확인서 (`0.013s`) | 아티팩트 5건 (`Betelgeuse.txt` 등 완전 복원, `0.019s`) | **PASS** (`0.001s`) |
| **파일 복구 (NTFS)** | `dfr-01-ntfs.dd` | `Bunda.txt`(`● 유망`) · 미리보기 OK · **해시 일치 1/1** (`0.003s`) | 아티팩트 11건 (`Bunda.txt` 완전 복원, `0.039s`) | **PASS** (`0.005s`) |
| **파일 복구 (ext2/3/4)** | `dfr-01-ext.dd` | 삭제 3건 감지 · 미리보기 OK · 정상 `Bellatrix.txt` **해시 일치 1/1** (`0.375s`) | 아티팩트 9건 (`ext2` 슬랙 파일명 `/Bellatrix.txt` 복원, `0.423s`) | **PASS** (`0.001s`) |
| **파일 복구 (NTFS Multi)** | `dfr-02-ntfs.dd` | `Bunda.txt`(`● 유망`) · 미리보기 OK · **해시 일치 1/1** (`0.004s`) | 아티팩트 12건 (`Bunda.txt` 완전 복원, `0.062s`) | **PASS** (`0.006s`) |
| **파일 복구 (NTFS MFT)** | `dfr-11-mft-ntfs.dd` | 삭제 3건(`Sheliak/Vega/Sulafat.txt`, `● 유망` 3/3) · **해시 일치 3/3** (`0.011s`) | 아티팩트 17건 (MFT 상주 삭제 3종 완전 복원, `0.063s`) | **PASS** (`0.007s`) |
| **카빙 (`L0_Graphic`)** | `L0_Graphic.dd` | — | **2 / 2 SHA-256 100% 일치** · 진행률 `100.0%` (`0.063s`) | **PASS** (`0.007s`) |
| **카빙 (`L0_Documents`)** | `L0_Documents.dd` | — | **7 / 7 SHA-256 100% 일치** (`PDF×2/XLSX×2/DOCX×2/PPTX×1`, `0.038s`) | **PASS** (`0.002s`) |
| **카빙 (`L0_Archive`)** | `L0_Archive.dd` | — | **2 / 2 SHA-256 100% 일치** (+ `arc4.tar` 내 JPEG 2건, `0.036s`) | **PASS** (`0.001s`) |
| **카빙 (`L0_Video`)** | `L0_Video.dd` | — | **1 / 1 SHA-256 100% 일치** (+ `vid3.mov` 1건, `0.036s`) | **PASS** (`0.001s`) |

---

### 1-2. 멀티코어 병렬 처리(`rayon`) 및 순차 I/O 하이브리드 설계 원칙

본 스위트는 무조건 모든 작업을 멀티스레드로 돌리지 않고, **CPU 연산 구간은 전 코어 병렬화(`rayon`)로 극대화하되 물리 디스크 보호와 포렌식 결정론이 필수인 구간은 의도적으로 단일 순차 실행을 유지**하는 하이브리드 아키텍처를 채택했습니다.

| 처리 단계 | 실행 방식 | 설계 이유 (성능 · 안전성 · 증거능력) |
| :--- | :---: | :--- |
| **비할당 카빙 1단계 시그니처 스캔** (`forensic-carver/stage1.rs`) | **멀티코어 병렬 (`rayon`)** | 1 MiB 청크 단위로 전체 CPU 코어에 분산 스캔 (16코어 기준 40~62 MB 이미지를 `0.036s ~ 0.063s`, 약 `1 GB/s` 이상 처리) |
| **이미징·클론 3종 해시 계산** (`forensic-io/hashing.rs`) | **멀티코어 병렬 (`rayon::join`)** | 디스크에서 읽은 1 MiB 버퍼에 대해 `SHA-256`, `MD5`, `BLAKE3` 3종 해시를 3개 코어에서 **동시 병렬 연산**하여 해시 병목 제거 |
| **무결성 검증 온디스크 실물 파일 재해시** (`forensic-audit/verify.rs`) | **멀티코어 병렬 (`rayon::par_iter`)** | 수천~수만 개 복구 파일의 디스크 SHA-256 재검증을 전 코어 병렬 수행하며, 결과는 결정론적 `BTreeMap` 순서를 유지 |
| **물리 디스크 이미징(`acquire`) · 복제(`clone`) 읽기 I/O** | **의도적 단일 순차 실행** | 물리 HDD나 배드섹터가 있는 손상 증거 디스크에 멀티스레드 랜덤 읽기를 보내면 **헤드 탐색 경합(Seek Thrashing)**으로 속도가 5~10배 저하되고 **치명적 헤드 크래시(영구 파손)** 위험이 커집니다. 1 MiB 순차 읽기가 드라이브 Read-ahead 효율과 `Mapfile` LBA 정확도를 극대화합니다. |
| **암호화 감사 해시 체인 기록** (`AuditLogger`) | **의도적 단일 순차 실행** | 각 이벤트가 직전 이벤트 해시에 의존(`H[N] = SHA-256(H[N-1] \|\| payload)`)하는 수학적 연쇄 구조이므로 순차 기록이 필수입니다. |
| **파일시스템 메타데이터 트리 순회** (`NTFS`/`FAT32`/`exFAT`/`ext4`) | **의도적 단일 순차 실행** | 1 GB 볼륨도 이미 `0.02s ~ 0.06s` 내 완료되며, 순차 순회를 통해 매 실행마다 동일한 `ART-000001` 번호와 결정론적 매니페스트를 보장합니다. |

---

## 2. 복구 모드 선택 가이드 (일반 복구 vs 포렌식 복구)

`forensic-gui.exe`의 **파일 복구** 메뉴는 목적에 따라 두 가지 하위 모드를 제공합니다.

| 구분 | 일반 복구 모드 (Standard Recovery) | 포렌식 복구 모드 (Forensic Recovery) |
| :--- | :--- | :--- |
| **추천 용도** | 개인 PC·USB·전체 이미지(`.dd`/`.E01`/`.001`)에서 원하는 파일만 미리보고 골라 복원 | 법적 증거 수집, 손상·포맷·MBR 파손 디스크 정밀 복구, 전체 파일 증적화 |
| **동작 방식** | 드라이브 클릭 또는 이미지 선택 → 생존 신호등·실시간 미리보기 확인 → 체크박스 선택 복구 | `.dd`/`.E01`/`.001` 이미지 + `.mapfile.json` 연동 전체 파일 시스템 복구 + 비할당 영역 카빙 |
| **저장되는 파일명** | 원래 파일명 그대로 저장 (`[✓] 원래 폴더 구조 그대로 복원` 옵션 지원) | `files/ART-000001__계약서.pdf` (고유 식별자 + 경로 안전화) |
| **증적/무결성 산출물** | 복구 직후 Read-back SHA-256 + 매직헤더 대조 및 인쇄용 `evidence_certificate.html` 생성 | `artifacts.csv`/`.jsonl`/`.sqlite`, `evidence_certificate.html`, `recover.audit.jsonl`, Ed25519 서명 `recover.manifest.json` |

---

## 3. 일반 복구 모드 사용 시 주의사항 및 발생 가능한 문제

일반 복구 모드는 빠르고 간편하지만, 실제 사용 시 아래 문제·제약이 발생할 수 있습니다.

1. **원본과 동일한 드라이브에 저장할 수 없음 (안전 차단)**
   - 예를 들어 `C:\`에서 삭제한 파일을 `C:\Users\...\Desktop`에 저장하려고 하면 **원본 덮어쓰기 방지 차단**이 동작합니다.
   - 같은 드라이브에 파일을 저장하면 아직 복구하지 못한 다른 삭제 파일의 빈 공간(비할당 클러스터)을 덮어써 영구 손실시킬 수 있기 때문입니다. 반드시 **다른 드라이브(예: 외장 USB, `D:\`, `E:\`)**를 저장 폴더로 선택하세요.
2. **일반 권한 실행 시 휴지통(`$Recycle.Bin`) 항목만 표시될 수 있음**
   - Windows에서 일반 권한으로 실행하면 드라이브 원시 영역(`\\.\C:` 등) 접근이 OS에 의해 차단되어, **휴지통에 남아 있는 최근 삭제 파일만 표시**됩니다.
   - `Shift+Delete`로 영구 삭제했거나 휴지통을 비운 파일까지 찾으려면 `forensic-gui.exe`를 **우클릭 → 관리자 권한으로 실행**해야 합니다.
3. **물리적 손상(배드섹터)이 있는 디스크에 직접 사용하면 디스크 상태가 악화될 수 있음**
   - 디스크에서 소음이 나거나 읽기 오류가 잦은 경우, 일반 복구로 디스크를 여러 번 탐색하면 고장이 더 진행될 수 있습니다. 물리적 손상이 의심되면 즉시 일반 복구를 중단하고 **[5. MBR/손상 디스크 이미징 후 복구](#5-mbr--파티션-테이블이-망가진-디스크-이미지-생성-및-파일-복구-가이드)** 절차를 따르세요.
4. **SSD의 TRIM 기능으로 이미 `0x00` 초기화된 파일은 복구 불가**
   - 최근 삭제 목록에 파일 이름과 크기가 표시되더라도, SSD에서 삭제 후 OS가 **TRIM**을 실행한 파일은 실제 데이터 영역이 모두 `0x00`으로 비워져 있어 복구 후 열어도 빈 파일이거나 열리지 않을 수 있습니다.
5. **덮어쓰기·단편화된 파일의 손상 가능성 (생존 예측 신호등 & 매직헤더 자동 감지)**
   - 파일이 삭제된 뒤 해당 드라이브를 계속 사용했다면 원래 클러스터에 새 파일이 덮어씌워졌을 수 있습니다.
   - 본 도구는 스캔 단계에서 **생존 예측 신호등(`● 유망` / `▲ 주의` / `■ 소실/0`)**과 **복구 전 실시간 미리보기(이미지 썸네일 / 텍스트 / 256B Hex+ASCII 덤프)**를 제공하며, 복구 완료 후에도 확장자별 매직헤더(JPG/PNG/PDF/HWP/HWPX/DOCX/XLSX/7z/MP4/HEIC 등)를 자동 검사해 덮어쓰기가 의심되면 주황색(`⚠ 덮어쓰기/손상`)으로 경고합니다.
6. **법적 증빙 확인서 생성 vs 전체 해시 체인 봉인**
   - 일반 복구 모드에서도 `[✓] 법원·증빙용 해시 확인서(HTML/인쇄용) 함께 생성`을 켜면 참관인·수행자 서명란이 포함된 `evidence_certificate.html`을 즉시 발급할 수 있습니다. 다만 전체 디스크 아티팩트 전수 목록(`artifacts.csv`/`.sqlite`), 감사 해시 체인(`.audit.jsonl`), Ed25519 전자서명 매니페스트(`.manifest.json`)까지 모두 필요한 정식 사건에서는 **포렌식 복구 모드**를 사용하세요.
7. **대용량 드라이브(파일 200만 개 초과) 상한 안내**
   - 무한 루프·메모리 고갈 방지를 위해 1회 스캔 상한이 200만 레코드로 설정되어 있으며, 상한에 근접하면 화면에 안내 문구가 표시됩니다.

---

## 4. 포렌식 복구 모드 상세 사용법 및 원래 파일명·폴더 구조로 복원하기

### 4-1. 포렌식 복구 실행 절차

1. **원본 이미지(`.dd`/`.img`) 확보 (권장)**
   - 물리 디스크를 바로 분석하기보다 상단 **`디스크 이미징`** 메뉴에서 `.dd` 사본과 `.mapfile.json`을 먼저 생성합니다.
2. **포렌식 복구 모드 실행**
   - `forensic-gui.exe` → 상단 **`파일 복구`** → 하위 메뉴 **`포렌식 복구 모드`** 클릭
   - `1. 원본 이미지 파일`: 확보한 `.dd`/`.img`/`.E01`/`.001` 파일 선택 (분할 이미지 `.001`이나 EnCase `.E01` 선택 시 `.002...` / `.E02...`가 자동 결합되며, 같은 폴더에 `.mapfile.json`이 있으면 자동 연결됨)
   - `2. 저장할 폴더`: 원본과 **다른 드라이브**의 빈 폴더 선택
   - 옵션 선택:
     - **비할당 영역 정밀 카빙 포함**: 파일 시스템 이름표가 지워진 **JPG, PNG, HEIC(아이폰 사진), HWP/HWPX(한글 문서), PDF(Linearized 포함), DOCX, XLSX, PPTX, ZIP, 7z, MP4**까지 2단계 정밀 카빙으로 추가 추출
     - **복구 파일 명세서 자동 생성**: `artifacts.csv`(엑셀 호환), `artifacts.jsonl`, `artifacts.sqlite`, `evidence_certificate.html`(법원 제출 인쇄용 확인서), Ed25519 서명 `recover.manifest.json` 생성
   - **`▶ 복구 시작하기`** 클릭
3. **생성되는 결과 폴더 구조**
   ```text
   D:\cases\CASE-001\recovered\
   ├── files\
   │   ├── ART-000001__contract.hwp       # 고유 번호(ART-XXXXXX__) + 안전화된 원본 파일명
   │   ├── ART-000002__photo.heic
   │   └── ART-000003__carved_0x0001A000.jpg  # 비할당 영역 카빙 파일 (원본명 소실)
   ├── artifacts.csv                      # 엑셀용 전체 파일 명세서 (원본 경로·상태·복구율·해시)
   ├── artifacts.jsonl                    # JSON Lines 형식 명세서
   ├── artifacts.sqlite                   # SQLite DB 형식 명세서
   ├── evidence_certificate.html          # A4 인쇄/PDF용 디지털 증거 복구 및 해시 무결성 확인서 (서명란 포함)
   ├── recovery_summary.txt               # 상태별 요약 보고서
   ├── recover.audit.jsonl                # SHA-256 해시 체인 감사 로그
   ├── recover.manifest.json              # 전체 파일 해시·감사 로그 봉인 + Ed25519 전자서명 매니페스트
   └── recover.manifest.json.pubkey.hex   # 매니페스트 검증용 64자리 Ed25519 공개키
   ```

### 4-2. 포렌식 복구 결과(`ART-XXXXXX__`)를 원래 파일명·폴더 구조로 복원하는 방법

> **중요 (증거 보존 원칙):** `recovered\files\` 폴더 안의 파일 이름을 직접 바꾸거나 이동하면 `recover.manifest.json`의 해시·파일명 증적이 깨집니다. **반드시 원본 `recovered\` 폴더는 그대로 보관하고, 별도의 작업 폴더(예: `restored_original\`)로 복사해서 복원하세요.**

#### 방법 A. 필요한 파일 몇 개만 수동으로 원래 이름으로 복원하기
1. `recovered\artifacts.csv`를 엑셀(Excel)로 엽니다.
2. `file_name` 또는 `original_path` 열에서 원하는 파일을 검색하고, `status`가 정상(`VerifiedFull` 또는 `CompleteUnverified`)인지, `coverage_percent`가 `100.00%`인지 확인합니다.
3. 해당 행의 `artifact_id`(예: `ART-000012`)를 확인한 뒤 `recovered\files\` 폴더에서 `ART-000012__...` 파일을 **다른 폴더로 복사**하고, 앞의 `ART-000012__` 접두사만 지우면 원래 파일명 그대로 사용할 수 있습니다.

#### 방법 B. `artifacts.csv`를 이용해 원래 폴더 구조와 원본 파일명으로 일괄 자동 복원하기 (Windows PowerShell)
아래 스크립트는 봉인된 `recovered\files\` 원본은 건드리지 않고, `artifacts.csv`의 `original_path`를 읽어 **별도 폴더(`restored_original\`)에 원래 폴더 계층과 파일명 그대로 복사**합니다.

- `Failed` / `ZeroedOrTrimmed`(복구 불가·TRIM 빈 파일)는 자동으로 건너뜁니다.
- 파일 시스템 이름이 없어 비할당 영역에서 카빙된 항목(`[Unallocated]`)은 `_Carved_Unallocated\` 폴더로 따로 모읍니다.
- 같은 경로에 삭제된 동명 파일이 여러 개 있으면 덮어쓰지 않고 `파일명 (ART-000005).확장자`로 모두 보존합니다.

```powershell
# 1) 경로를 본인 환경에 맞게 수정하세요
$CsvPath    = "D:\cases\CASE-001\recovered\artifacts.csv"
$RestoreDir = "D:\cases\CASE-001\restored_original"

$rows = Import-Csv -Path $CsvPath -Encoding UTF8
$copied = 0
$skipped = 0

foreach ($row in $rows) {
    # 복구 파일이 없거나 Failed / ZeroedOrTrimmed 상태면 건너뜀
    if ([string]::IsNullOrWhiteSpace($row.recovered_local_path) -or
        -not (Test-Path -LiteralPath $row.recovered_local_path) -or
        $row.status -in @("Failed", "ZeroedOrTrimmed")) {
        $skipped++
        continue
    }

    # 원본 경로 정리 (카빙 파일은 _Carved_Unallocated 폴더로 분류)
    if ($row.original_path -eq "[Unallocated]" -or [string]::IsNullOrWhiteSpace($row.original_path)) {
        $relPath = Join-Path "_Carved_Unallocated" $row.file_name
    } else {
        # 앞쪽 슬래시/드라이브 문자/상위경로(..) 및 Windows 금지문자 안전 제거
        $parts = ($row.original_path -split '[/\\]') | Where-Object {
            $_ -ne "" -and $_ -ne "." -and $_ -ne ".." -and $_ -notmatch '^[A-Za-z]:$'
        } | ForEach-Object {
            ($_ -replace '[:*?"<>|]', '_').TrimEnd(' ', '.')
        }
        $relPath = if ($parts.Count -gt 0) { $parts -join "\" } else { $row.file_name }
    }

    $destPath = Join-Path $RestoreDir $relPath
    $destDir  = Split-Path -Parent $destPath
    New-Item -ItemType Directory -Force -Path $destDir | Out-Null

    # 동일 경로·파일명 충돌 시 artifact_id를 붙여 덮어쓰기 방지
    if (Test-Path -LiteralPath $destPath) {
        $stem = [System.IO.Path]::GetFileNameWithoutExtension($destPath)
        $ext  = [System.IO.Path]::GetExtension($destPath)
        $destPath = Join-Path $destDir ("{0} ({1}){2}" -f $stem, $row.artifact_id, $ext)
    }

    Copy-Item -LiteralPath $row.recovered_local_path -Destination $destPath
    $copied++
}

Write-Host "원본 구조 복원 완료: 복사 $copied 개 / 제외 $skipped 개 -> $RestoreDir"
```

---

## 5. MBR / 파티션 테이블이 망가진 디스크 이미지 생성 및 파일 복구 가이드

디스크의 **MBR(Master Boot Record)**이나 **주 GPT(LBA 1)** 파티션 테이블이 손상되면 Windows 탐색기에서 드라이브가 **RAW**로 표시되거나, *"드라이브를 사용하기 전에 포맷해야 합니다"* / *"디스크 초기화"* 팝업이 뜹니다.

> **절대 금지 사항**
> 1. Windows가 띄우는 **"디스크 포맷"** 또는 디스크 관리의 **"디스크 초기화(MBR/GPT)"**를 **절대 누르지 마세요.** (메타데이터를 덮어써 복구율이 급격히 떨어집니다.)
> 2. `chkdsk /f` 같은 자동 복구 명령도 원본 디스크에 직접 쓰기를 하므로 **이미징 전에는 절대 실행하지 마세요.**

### 1단계: 관리자 권한 실행 및 물리 디스크 번호 확인
1. `forensic-gui.exe`를 **우클릭 → 관리자 권한으로 실행**합니다. (CLI 사용 시 관리자 PowerShell 실행)
2. 상단 **`저장장치 목록`** 메뉴(CLI: `forensic-cli list-devices`)를 눌러 연결된 물리 디스크를 확인합니다.
   - 모델명과 실제 용량을 보고 손상된 디스크의 장치 경로(예: `\\.\PhysicalDrive1`)를 정확히 식별합니다.
   - **팁:** `저장장치 목록` 행 우측의 **`이미징 원본으로 선택`** 버튼을 누르면 경로를 직접 입력할 필요 없이 바로 다음 단계로 이동합니다.

### 2단계: 멀티패스 디스크 이미징 (원본 사본 `.dd` + 배드섹터 `.mapfile.json` 생성)
손상된 원본 디스크를 건드리지 않고, 용량이 충분한 **다른 정상 드라이브**에 전체 섹터 사본을 뜹니다.

- **GUI 방법:**
  1. 상단 **`디스크 이미징`** 화면으로 이동합니다.
  2. `1. 원본 장치/파일`: `\\.\PhysicalDrive1` (1단계에서 확인한 손상 디스크)
  3. `2. 저장할 이미지(.dd)`: 다른 정상 드라이브의 경로 (예: `D:\cases\MBR_BROKEN\evidence.dd`)
     - 대상 드라이브 파일 시스템이 FAT32(단일 파일 4GB 제한)라면 `분할 이미지(.001, .002...)`를 체크하고 `2048 MB` 등으로 설정합니다.
  4. `쓰기 완료 후 전체 이미지 재읽기 검증 수행 (권장)` 체크 유지 후 **`▶ 이미징 시작하기`** 클릭.
- **CLI 방법:**
  ```bash
  forensic-cli acquire \
    --source \\.\PhysicalDrive1 \
    --output D:\cases\MBR_BROKEN\evidence.dd \
    --verify-after-write \
    --operator examiner_kim \
    --case-id CASE-MBR-001
  ```
- **자동 처리 내용:** 1차 1MB 고속 읽기 중 배드섹터가 발견되면 LBA 정렬을 유지하기 위해 `0x00`으로 채우고 `evidence.dd.mapfile.json`에 기록한 뒤, 2차 패스(`4KB → 512B` 정·역방향)로 정밀 재시도를 수행하고 최종 재읽기 검증 패스로 SHA-256/MD5/BLAKE3 해시를 확정합니다.

### 3단계: 손상된 파티션 및 숨겨진 볼륨(VBR / 슈퍼블록) 진단
이제 원본 디스크는 안전하게 분리해 두고, 생성된 **`evidence.dd` 사본만**으로 진단합니다.

- **GUI 방법:**
  1. 상단 **`볼륨 진단`** 메뉴로 이동합니다.
  2. `진단할 이미지/장치`: `D:\cases\MBR_BROKEN\evidence.dd` 선택
  3. **`512바이트 전 섹터 정밀 딥 스캔`** 체크 (MBR이 완전히 지워졌거나 파티션 시작 위치가 비표준인 경우 필수)
  4. **`▶ 볼륨 진단 실행`** 클릭
- **CLI 방법:**
  ```bash
  forensic-cli scan --input D:\cases\MBR_BROKEN\evidence.dd --deep-sector-scan
  ```
- **진단 결과 확인:**
  - **주 GPT만 손상된 경우:** 디스크 끝의 **백업 GPT CRC32**를 자동 검증해 복구 가능한 파티션 목록을 즉시 찾아냅니다.
  - **MBR이 완전히 0으로 지워졌거나 손상된 경우:** VBR/슈퍼블록 헌터가 전체 섹터를 탐색해 살아남은 FAT32·exFAT·NTFS·ext4 볼륨의 정확한 시작 오프셋과 신뢰도 점수(`0~100`)를 보고합니다.

### 4단계: 포렌식 복구 및 카빙 실행
- **GUI 방법:**
  1. 상단 **`파일 복구`** → **`포렌식 복구 모드`**로 이동합니다.
  2. `1. 원본 이미지 파일`: `D:\cases\MBR_BROKEN\evidence.dd` 선택 (`evidence.dd.mapfile.json` 자동 연결 확인)
  3. `2. 저장할 폴더`: `D:\cases\MBR_BROKEN\recovered` 선택
  4. 옵션 설정:
     - **비할당 영역 정밀 카빙 포함** 체크
     - 만약 3단계 `볼륨 진단`에서 MBR뿐만 아니라 파일 시스템 부트 섹터(VBR/`$MFT`/슈퍼블록)까지 심하게 손상되어 볼륨이 잡히지 않았다면 **`전체 영역 강제 카빙`**도 함께 체크합니다.
     - **복구 파일 명세서 자동 생성** 체크
  5. **`▶ 복구 시작하기`** 클릭
- **CLI 방법:**
  ```bash
  # (A) 볼륨이 감지된 경우: 파일 시스템 복구 + 비할당 영역 카빙
  forensic-cli recover \
    --input D:\cases\MBR_BROKEN\evidence.dd \
    --mapfile D:\cases\MBR_BROKEN\evidence.dd.mapfile.json \
    --output-dir D:\cases\MBR_BROKEN\recovered \
    --carve \
    --carve-scope unallocated \
    --export-csv D:\cases\MBR_BROKEN\recovered\artifacts.csv \
    --export-jsonl D:\cases\MBR_BROKEN\recovered\artifacts.jsonl \
    --export-sqlite D:\cases\MBR_BROKEN\recovered\artifacts.sqlite

  # (B) MBR + 파일 시스템 메타데이터까지 완전히 파손된 경우: 전체 영역 강제 카빙
  forensic-cli recover \
    --input D:\cases\MBR_BROKEN\evidence.dd \
    --mapfile D:\cases\MBR_BROKEN\evidence.dd.mapfile.json \
    --output-dir D:\cases\MBR_BROKEN\recovered \
    --carve \
    --carve-scope full \
    --export-csv D:\cases\MBR_BROKEN\recovered\artifacts.csv \
    --export-jsonl D:\cases\MBR_BROKEN\recovered\artifacts.jsonl \
    --export-sqlite D:\cases\MBR_BROKEN\recovered\artifacts.sqlite
  ```

### 5단계: 결과 확인, 원본 폴더 복원 및 무결성 검증
1. 복구 완료 후 **`📂 저장 폴더 열기`**를 눌러 `artifacts.csv`에서 복구 상태(`VerifiedFull`, `PartialBadSector` 등)를 확인합니다.
2. 실사용을 위해 원래 폴더·파일명 구조로 되돌리려면 **[4-2. 원래 파일명·폴더 구조로 복원하기](#4-2-포렌식-복구-결과art-xxxxxx__를-원래-파일명폴더-구조로-복원하는-방법)**의 스크립트를 실행합니다.
3. 증거 무결성 확인이 필요하면 상단 **`무결성 검증`** 메뉴(CLI: `verify-audit`)에서 `recover.audit.jsonl`과 `recover.manifest.json`을 검증해 작업 이후 1바이트 변조나 로그 절단이 없음을 확인합니다.

---

## 6. 빌드 및 실행 방법

외부 시스템 SQLite나 추가 런타임 설치 없이 단일 명령으로 CLI(`forensic-cli.exe`)와 네이티브 그래픽 UI(`forensic-gui.exe`)가 모두 빌드됩니다(`lto = "fat"`, `codegen-units = 1`):

```bash
cargo build --release
```

- **그래픽 UI 실행 (CLI 없이 마우스 클릭으로 사용):** `target/release/forensic-gui.exe` 실행 (물리 디스크 직접 접근 시 관리자 권한 실행)
- **명령줄(CLI) 실행:** `target/release/forensic-cli.exe <서브커맨드>`
- **사전 빌드 바이너리 다운로드:** GitHub [Releases](https://github.com/SmallTyrant/ForensicsRecovery/releases) 페이지에서 `forensic-gui.exe`, `forensic-cli.exe`, `SHA256SUMS.txt` 다운로드 가능

---

## 7. GUI 사용법 (`forensic-gui.exe` 메뉴별 상세 가이드)

`forensic-gui.exe`는 명령어를 전혀 입력하지 않고 마우스 클릭만으로 모든 포렌식 이미징·복구·미리보기·무결성 검증을 수행할 수 있는 네이티브 데스크톱 앱입니다.

- **실행 권한:** 일반 실행으로도 이미지 파일(`.dd`/`.E01`/`.001`) 분석과 휴지통 복구가 가능하며, 물리 디스크 직접 이미징(`\\.\PhysicalDriveN`)이나 영구 삭제 원시 볼륨 스캔 시에는 **`forensic-gui.exe` 우클릭 → 관리자 권한으로 실행**을 사용하세요.
- **모든 버튼 우측 `[?]` 도움말:** 상단 탭과 주요 버튼 오른쪽 끝의 **`[?]`** 버튼을 누르면 해당 기능이 수행하는 작업, 원본 보호 규칙, 생성 파일을 상세 팝업으로 안내합니다.
- **실시간 취소 (`■ 작업 취소`):** 이미징·복제·카빙·복구 등 시간이 걸리는 작업 중 상단 진행 배너의 경과 시간을 확인하며 **`■ 작업 취소`**를 누르면 백그라운드 스레드가 즉시 안전하게 중단됩니다.

### 메뉴별 사용 흐름

| 상단 메뉴 | 주요 기능 및 마우스 조작 순서 |
| :--- | :--- |
| **홈** | 6개 핵심 작업 카드 중 원하는 작업을 클릭해 바로 이동합니다. |
| **파일 복구** | **`일반 복구 모드`**와 **`포렌식 복구 모드`** 중 선택합니다.<br>• **일반 복구 모드:** 드라이브 클릭 또는 **`이미지(.dd/.E01/.001) 선택 복구`** → 목록에서 **생존 예측 신호등**(`● 유망` / `▲ 주의` / `■ 소실/0`) 확인 → 행 우측 **`미리보기`** 버튼으로 복구 전 사진 썸네일·텍스트·상위 256B Hex 덤프 확인 → 체크박스 선택 → 저장 폴더 지정(원본과 같은 드라이브 자동 차단) → **`원래 폴더 구조 그대로 복원`** / **`법원·증빙용 해시 확인서(HTML)`** 옵션 선택 후 **`▶ 선택한 파일 복구하기`** 클릭 → 완료 후 행 색상(`✓ 해시 일치` 초록 / `⚠ 덮어쓰기·손상` 주황 / `✗ 복구 실패` 빨강) 확인. (스캔 결과가 0건이면 **`🔍 포렌식 전체 영역 정밀 카빙으로 바로 전환`** 버튼으로 즉시 이동)<br>• **포렌식 복구 모드:** 원본 이미지(`.dd`/`.E01`/`.001`)·저장 폴더·맵파일 선택 → 카빙 및 명세서 옵션 체크 → **`▶ 복구 시작하기`** 클릭 → 하단 필터 표에서 상태별 조회 및 **`📂 저장 폴더 열기`**. |
| **디스크 이미징** | **`물리 디스크 찾기`** 또는 **`파일 찾기`**로 원본 지정 → 다른 드라이브에 저장할 `.dd` 경로 지정 → 필요 시 분할 크기(`.001`, `.002`...) 및 쓰기 후 재읽기 검증 체크 → **`▶ 이미징 시작하기`** 클릭. |
| **볼륨 진단** | 손상·RAW 드라이브 이미지를 선택하고 필요 시 **`512바이트 전 섹터 정밀 딥 스캔`** 체크 → **`▶ 볼륨 진단 실행`**으로 백업 GPT, 숨겨진 파일 시스템, `BitLocker`/`LUKS`/`APFS` 암호화 볼륨 여부를 진단합니다. |
| **디스크 복제** | 원본 경로·대상 파일 선택 → **`토큰 확인하기`**로 8자리 대상 확인 토큰을 복사해 입력 → **`▶ 복제 및 Read-back 검증 실행`**으로 1:1 복제 및 해시 대조를 수행합니다. |
| **저장장치 목록** | 연결된 물리 디스크의 경로·모델명·실제 용량·시리얼·8자리 토큰을 확인합니다. 행 우측 **`이미징 원본으로 선택`**을 누르면 경로 입력 없이 바로 디스크 이미징 화면으로 이동하며, **`토큰 복사`**로 클론 토큰을 클립보드에 복사합니다. |
| **무결성 검증** | 감사 로그(`.audit.jsonl`), 매니페스트(`.manifest.json`), 선택적 Ed25519 공개키(`.pubkey.hex`)를 선택하고 **`▶ 무결성 검증 실행`**을 눌러 위변조 여부를 판정합니다. |
| **⚙ 설정** | **`한국어 (Korean)` / `English (영어)` / `日本語 (Japanese)`** 버튼 클릭 시 모든 메뉴·도움말·결과 메시지가 즉시 전환됩니다. 기본 사건 번호(Case ID)·작업자(Operator) 저장 및 현재 실행 중인 `forensic-gui.exe`의 자체 SHA-256도 이 화면에서 확인할 수 있습니다. |

---

## 8. CLI 서브커맨드 레퍼런스 및 GUI 무결성 검증 안내

### 1. 연결된 물리 디스크 및 8자리 확인 토큰 조회
```bash
forensic-cli list-devices
```

### 2. 멀티패스 포렌식 이미징 (RAW 단일/분할 + 사이드카 생성)
```bash
forensic-cli acquire \
  --source \\.\PhysicalDrive1 \
  --output D:\cases\CASE-001\evidence.dd \
  --split-bytes 2147483648 \
  --verify-after-write \
  --operator examiner_kim \
  --case-id CASE-2026-001 \
  --write-blocker-used
```

### 3. 디스크/이미지 직접 복제 (핑거프린트 토큰 확인 + 필수 Read-back 검증)
```bash
forensic-cli clone \
  --source D:\cases\source.dd \
  --target E:\target_disk.raw \
  --confirm-target-id a1b2c3d4 \
  --operator examiner_kim
```

### 4. 파티션 테이블 및 손상 볼륨 VBR/슈퍼블록 스캔
```bash
forensic-cli scan --input D:\cases\CASE-001\evidence.dd --deep-sector-scan
```

### 5. 파일 복구 + 비할당 영역 카빙 + CSV/JSONL/SQLite 내보내기
```bash
forensic-cli recover \
  --input D:\cases\CASE-001\evidence.dd \
  --mapfile D:\cases\CASE-001\evidence.dd.mapfile.json \
  --output-dir D:\cases\CASE-001\recovered \
  --carve \
  --carve-scope unallocated \
  --export-csv D:\cases\CASE-001\recovered\artifacts.csv \
  --export-jsonl D:\cases\CASE-001\recovered\artifacts.jsonl \
  --export-sqlite D:\cases\CASE-001\recovered\artifacts.sqlite
```

### 6. 감사 로그 해시 체인 및 매니페스트 봉인(꼬리 절단·변조) 검증
```bash
forensic-cli verify-audit \
  --audit-log D:\cases\CASE-001\recovered\recover.audit.jsonl \
  --manifest D:\cases\CASE-001\recovered\recover.manifest.json \
  --pubkey <recover.manifest.json.pubkey.hex 안의 64자리 Hex>
```

### GUI에서도 CLI와 100% 동일하게 무결성 검증이 가능합니다 (`무결성 검증` 탭)

명령줄(`forensic-cli verify-audit`)을 사용하지 않고 **`forensic-gui.exe` 그래픽 화면에서도 완전히 동일한 암호화 무결성 검증 엔진을 실행**할 수 있습니다.

1. `forensic-gui.exe` 상단 메뉴에서 **`무결성 검증`** 탭을 클릭합니다.
2. **`1. 감사 로그 (.jsonl)`** 옆 **`로그 선택`**을 눌러 `recover.audit.jsonl` (또는 `evidence.dd.audit.jsonl`)을 선택합니다.
3. **`2. 매니페스트 (.json)`** 옆 **`매니페스트 선택`**을 눌러 짝이 되는 `recover.manifest.json` (또는 `evidence.dd.manifest.json`)을 선택합니다.
4. **`Ed25519 공개키 (선택)`** 입력란은 비워두어도 매니페스트에 내장된 Ed25519 서명을 자동 검증하며, 별도 보관한 `.pubkey.hex` 파일의 64자리 Hex 문자열을 붙여넣으면 신뢰된 공개키 일치 여부까지 교차 검증합니다.
5. **`▶ 무결성 검증 실행`**을 클릭하면 아래 **6가지 항목을 한 번에 자동 검사**합니다:
   - ① 최초 이벤트부터 마지막 이벤트까지의 SHA-256 해시 체인 연결성
   - ② 감사 로그 내 1바이트 수정·공백 변조 탐지
   - ③ 중간 이벤트 행 삭제·순서 변조 탐지
   - ④ 마지막 N줄 삭제(**꼬리 절단 / Tail Truncation**) 탐지
   - ⑤ 매니페스트 **Ed25519 전자서명** 검증
   - ⑥ **디스크에 실제 저장된 복구 파일(`files/*`), 이미지(`.dd`/`.001`), CSV/SQLite 명세서, HTML 확인서의 현재 SHA-256을 전수 재계산해 사후 1바이트 변조 또는 파일 삭제 여부 탐지**
6. 모든 검사를 통과하면 화면 하단에 **초록색 통과 배너**(`검증 통과: 해시 체인 변조나 꼬리 절단이 없습니다`)가 표시되며, 단 1바이트라도 수정되거나 파일이 삭제된 경우 **빨간색 실패 배너**와 함께 정확한 변조 위치·원인이 출력됩니다.

---

## 9. 아키텍처 (Cargo Workspace)

- `crates/forensic-core`: 읽기 전용 `BlockDevice` / `FileSystemAdapter` trait, 7단계 `RecoveryStatus`, 결정론적 `ArtifactRecord`, 확장자 보존 경로 탈출 방지 `sanitize_output_filename`, 스레드 격리형 협력적 작업 취소 토큰
- `crates/forensic-audit`: Git 커밋 해시 주입, 실행 바이너리 SHA-256 캐싱, 실제 UTC 타임스탬프, Append-only JSONL 해시 체인 `AuditLogger`, 꼬리 절단 방지 `CaseManifest`, Ed25519 자동 전자서명/검증, 디스크 실물 파일 해시 전수 재검증(`verify_exported_files_on_disk`)
- `crates/forensic-io`: 4096B `AlignedBuffer`, `FileBlockDevice`, 분할 RAW 통합 리더(`MultiSegmentFileDevice`), 순수 Rust `.E01/.E02...` EWF v1 리더(`PureRustEwfDevice`), `RawDiskDevice`(Windows/Linux/macOS, 배드섹터 섹터 단위 정밀 폴백 및 Windows 물리 디스크↔드라이브 역매핑 차단), `Mapfile`, 멀티패스 이미저(Final Verification Read Pass), Disk-to-Disk 클론 엔진
- `crates/forensic-partition`: MBR/EBR(루프 차단), GPT + 백업 GPT CRC32 교차 검증 및 자동 복원, 1MB/512B VBR·슈퍼블록 헌터(FAT32/exFAT/NTFS/ext4 정밀 Sanity Check), 암호화 볼륨 자동 탐지(`BitLocker`, `LUKS1/2`, `Apple APFS/FileVault`)
- `crates/forensic-fs`: 순수 Rust FAT32(`FAT32_HI_CLUSTER_ZEROED` 보호 포함), exFAT(Allocation Bitmap 재할당 감지 포함), NTFS(`$MFT` Fixup Array 복원 및 Resident/Non-resident Runlist 디코딩), ext2/ext3/ext4(Extent Tree·Indirect 블록 포인터·삭제 아이노드 및 `ext2` 0-inode 디렉터리 슬랙 파일명 복원) 어댑터, `Mapfile` 연동 복구 리더
- `crates/forensic-carver`: 2단계 병렬·스트리밍 카버(`rayon` + `aho-corasick`/`memchr`, EXIF 썸네일 조기 절단 방지 JPEG, PNG, ZIP/DOCX/XLSX/PPTX/HWPX, HWP(OLE2), Linearized PDF 대응 PDF, MP4, HEIC, 7z 정밀 검증기)
- `crates/forensic-cli`: `clap` 기반 CLI 및 CSV / JSONL / SQLite(`rusqlite` `bundled`) / 법원 제출용 A4 인쇄 확인서(`evidence_certificate.html`) 내보내기
- `crates/forensic-gui`: 카드형 네이티브 데스크톱 GUI(`forensic-gui.exe`) — 일반 복구(폴더 구조 유지·생존 신호등·실시간 이미지/텍스트/Hex 미리보기·매직헤더 대조) / 포렌식 복구 하위 모드, 주요 버튼 오른쪽 끝 `[?]` 상세 기능 도움말, 한국어·영어·일본어 실시간 전환, 전 작업 즉시 `■ 작업 취소` 지원

---

## 10. 지원 범위, 라이선스 및 법적 범위 고지

### 지원 범위 및 주의사항
- **지원 포맷 및 파일 시스템:**
  - 이미지: 단일 RAW(`.dd`, `.img`, `.raw`), 분할 RAW(`.001`, `.002`, ...), **EnCase EWF v1(`.E01`, `.E02`, ... — LGPL `libewf` 의존성 없는 100% 순수 Rust 리더)**
  - 파일 시스템: FAT32, exFAT, NTFS(표준 `$MFT` Resident/Non-resident), ext2/ext3/ext4
  - 카빙: **JPEG, PNG, HEIC, HWP(한글 OLE2), HWPX(한글 OWPML), PDF(Linearized 포함), ZIP, DOCX, XLSX, PPTX, 7z, MP4**
  - 암호화 볼륨 진단 안내: Windows BitLocker(`-FVE-FS-`), Linux LUKS1/LUKS2, Apple APFS/FileVault 암호화 헤더 자동 식별 및 복호화 안내
- **현재 미지원 범위:**
  - 암호화된 볼륨의 키 없는 직접 복호화(BitLocker/LUKS/FileVault는 복호화·마운트 후 복구 필요), EWF v2(`.Ex01`), NTFS 압축(LZNT1), APFS/HFS+/ReFS 파일 시스템 트리 파싱
- **Windows 관리자 권한:** 물리 디스크 조회(`list-devices`) 및 물리 드라이브 직접 이미징(`\\.\PhysicalDriveN`)은 관리자 권한으로 실행해야 합니다.
- **클론 대상:** CLI/GUI의 `clone` 명령은 현재 파일 기반 대상(사전 생성된 대상 이미지 파일)에 대한 인플레이스 스트리밍 복제 및 Read-back 검증을 직접 지원합니다.

### 라이선스
본 프로젝트는 `MIT` 또는 `Apache-2.0` 듀얼 라이선스로 배포됩니다([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

### 법적 범위 고지
> 본 도구는 기술적 복제·복구 및 해시·로그 기록을 보조하며, 법적 증거능력은 수집 절차의 적법성(권한, 참여권 등)과 관할 법원의 판단에 따른다
