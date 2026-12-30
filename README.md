# Forensic Data Recovery Suite (Rust)

원본 불변성(Read-Only), 실패의 투명성(`Mapfile` 배드섹터 기록), 결정론적 재현성, 감사 해시 체인 및 `CaseManifest` 봉인을 최우선으로 설계된 디지털 포렌식 데이터 복제·복구 스위트입니다.

## 아키텍처 (Cargo Workspace)

- `crates/forensic-core`: 읽기 전용 `BlockDevice` / `FileSystemAdapter` trait, 7단계 `RecoveryStatus`, 결정론적 `ArtifactRecord`, 경로 탈출 방지 `sanitize_output_filename`
- `crates/forensic-audit`: Git 커밋 해시 주입, 실행 바이너리 SHA-256 캐싱, Append-only JSONL 해시 체인 `AuditLogger`, 꼬리 절단 방지 `CaseManifest`, Ed25519 서명/검증
- `crates/forensic-io`: 4096B `AlignedBuffer`, `FileBlockDevice`, `RawDiskDevice`(Windows/Linux/macOS), `Mapfile`, 멀티패스 이미저(Final Verification Read Pass), Disk-to-Disk 클론 엔진
- `crates/forensic-partition`: MBR/EBR(루프 차단), GPT + 백업 GPT CRC32 교차 검증 및 자동 복원, 1MB/512B VBR·슈퍼블록 헌터(FAT32/exFAT/NTFS/ext4 정밀 Sanity Check)
- `crates/forensic-fs`: 순수 Rust FAT32(`FAT32_HI_CLUSTER_ZEROED` 보호 포함), exFAT(Allocation Bitmap 재할당 감지 포함), NTFS(`$MFT` Fixup Array 복원 및 Resident/Non-resident Runlist 디코딩), ext4(Extent Tree·Indirect 블록 포인터·삭제 아이노드 탐색) 어댑터, `Mapfile` 연동 복구 리더 및 선택적 FFI 확장 피처(`--features ewf,tsk`, 기본 비활성)
- `crates/forensic-carver`: 2단계 병렬·스트리밍 카버(`rayon` + `aho-corasick`/`memchr`, EXIF 썸네일 조기 절단 방지 JPEG 파서, PNG, ZIP/DOCX/XLSX, PDF, MP4 검증기)
- `crates/forensic-cli`: `clap` 기반 CLI 및 CSV / JSONL / SQLite(`rusqlite` `bundled`) 내보내기
- `crates/forensic-gui`: 카드형 네이티브 데스크톱 GUI(`forensic-gui.exe`) — 홈 작업 카드 선택, 주요 버튼 오른쪽 끝의 `[?]` 상세 기능 도움말 모달/툴팁, 설정(`⚙ 설정 / Settings / 設定`)에서 한국어·영어·일본어 실시간 전환 및 실행, 파일/폴더 탐색기 대화상자, 실시간 복구 목록 테이블 제공

## 빌드 및 실행 방법

외부 시스템 SQLite나 추가 런타임 설치 없이 단일 명령으로 CLI(`forensic-cli.exe`)와 네이티브 그래픽 UI(`forensic-gui.exe`)가 모두 빌드됩니다(`lto = "fat"`, `codegen-units = 1`):

```bash
cargo build --release
```

- **그래픽 UI 실행 (CLI 없이 마우스 클릭으로 사용):** `target/release/forensic-gui.exe` 더블클릭 실행
- **명령줄(CLI) 실행:** `target/release/forensic-cli.exe <서브커맨드>`

## 서브커맨드 사용 예시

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

### 3. 물리 디스크 직접 복제 (핑거프린트 토큰 확인 + 필수 Read-back 검증)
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
  --manifest D:\cases\CASE-001\recovered\recover.manifest.json
```

## 지원 범위 및 주의사항

- **지원 포맷 및 파일 시스템:**
  - 이미지: RAW(`.dd`, `.img`, `.raw`), 분할 이미지(`.001`, `.002`, ...)
  - 파일 시스템: FAT32, exFAT, NTFS(표준 `$MFT` Resident/Non-resident), ext4
  - 카빙: JPEG, PNG, PDF, ZIP/DOCX/XLSX, MP4
- **현재 미지원 범위:**
  - BitLocker/EFS 등 암호화 볼륨, NTFS 압축(LZNT1), APFS/HFS+/ReFS
  - `.E01`/`.Ex01`(EWF) 및 `libtsk`는 라이선스 분리를 위해 trait 슬롯 인터페이스(`--features ewf,tsk`)만 정의되어 있으며 기본 빌드에는 포함되지 않음
- **Windows 관리자 권한:** 물리 디스크 조회(`list-devices`) 및 물리 드라이브 직접 이미징(`\\.\PhysicalDriveN`)은 관리자 권한으로 실행해야 합니다.
- **클론 대상:** CLI/GUI의 `clone` 명령은 현재 파일 기반 대상(사전 생성된 대상 이미지 파일)에 대한 인플레이스 스트리밍 복제 및 Read-back 검증을 직접 지원합니다.

## 라이선스

본 프로젝트는 `MIT` 또는 `Apache-2.0` 듀얼 라이선스로 배포됩니다([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE), [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)).

## 법적 범위 고지

> 본 도구는 기술적 복제·복구 및 해시·로그 기록을 보조하며, 법적 증거능력은 수집 절차의 적법성(권한, 참여권 등)과 관할 법원의 판단에 따른다
