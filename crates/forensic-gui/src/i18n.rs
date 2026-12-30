use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Supported UI languages selectable in Settings (`한국어`, `English`, `日本語`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum UiLanguage {
    #[default]
    Korean,
    English,
    Japanese,
}

impl UiLanguage {
    #[cfg(test)]
    pub const ALL: [Self; 3] = [Self::Korean, Self::English, Self::Japanese];

    pub const fn native_name(self) -> &'static str {
        match self {
            Self::Korean => "한국어",
            Self::English => "English",
            Self::Japanese => "日本語",
        }
    }
}

/// Persisted user settings for `forensic-gui`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuiSettings {
    pub language: UiLanguage,
    pub default_case_id: String,
    pub default_operator: String,
    pub default_verify_after_write: bool,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            language: UiLanguage::Korean,
            default_case_id: String::from("CASE-2026-001"),
            default_operator: String::from("examiner"),
            default_verify_after_write: true,
        }
    }
}

impl GuiSettings {
    pub fn default_config_path() -> Option<PathBuf> {
        if let Ok(appdata) = env::var("APPDATA") {
            let p = PathBuf::from(appdata)
                .join("ForensicRecoverySuite")
                .join("gui_settings.json");
            return Some(p);
        }
        if let Ok(home) = env::var("HOME") {
            let p = PathBuf::from(home)
                .join(".config")
                .join("forensic-recovery-suite")
                .join("gui_settings.json");
            return Some(p);
        }
        None
    }

    pub fn load_from_path(path: &Path) -> Option<Self> {
        let content = fs::read_to_string(path).ok()?;
        serde_json::from_str::<Self>(&content).ok()
    }

    pub fn load_or_default() -> Self {
        Self::default_config_path()
            .and_then(|p| Self::load_from_path(&p))
            .unwrap_or_default()
    }

    pub fn save_to_path(&self, path: &Path) -> Result<(), std::io::Error> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        fs::write(path, json)
    }

    pub fn save_default(&self) -> Result<(), std::io::Error> {
        if let Some(p) = Self::default_config_path() {
            self.save_to_path(&p)?;
        }
        Ok(())
    }
}

/// Every interactive button in the GUI maps to a dedicated [`HelpId`]
/// rendered via a `[ ? ]` button at its right end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpId {
    // Top bar & Home cards (Home itself has no `?` button)
    NavRecover,
    NavAcquire,
    NavScan,
    NavClone,
    NavDevices,
    NavVerifyAudit,

    // Recover buttons
    PickRecoverInput,
    PickRecoverOutputDir,
    PickRecoverMapfile,
    RunRecover,

    // Acquire buttons
    PickAcquireSourceFile,
    FindPhysicalDisk,
    PickAcquireOutputFile,
    RunAcquire,

    // Scan buttons
    PickScanInput,
    RunScan,

    // Clone buttons
    PickCloneSource,
    PickCloneTarget,
    LookupDeviceToken,
    RunClone,

    // Devices screen buttons
    RefreshDevices,
    SelectAsAcquireSource,
    CopyConfirmToken,

    // Verify Audit buttons
    PickAuditLog,
    PickManifestJson,
    RunVerifyAudit,

    // Outcome & Artifact table buttons
    OpenOutputFolder,
    FilterAll,
    FilterIntact,
    FilterDegraded,
    FilterFailedOrTrimmed,
}

/// Localized content shown when hovering or clicking any right-end `[ ? ]` button.
#[derive(Debug, Clone, Copy)]
pub struct HelpTopic {
    pub title: &'static str,
    pub summary: &'static str,
    pub what_it_does: &'static str,
    pub safety_note: &'static str,
    pub output_or_effect: &'static str,
}

impl HelpId {
    #[cfg(test)]
    pub const ALL: [Self; 31] = [
        Self::NavRecover,
        Self::NavAcquire,
        Self::NavScan,
        Self::NavClone,
        Self::NavDevices,
        Self::NavVerifyAudit,
        Self::PickRecoverInput,
        Self::PickRecoverOutputDir,
        Self::PickRecoverMapfile,
        Self::RunRecover,
        Self::PickAcquireSourceFile,
        Self::FindPhysicalDisk,
        Self::PickAcquireOutputFile,
        Self::RunAcquire,
        Self::PickScanInput,
        Self::RunScan,
        Self::PickCloneSource,
        Self::PickCloneTarget,
        Self::LookupDeviceToken,
        Self::RunClone,
        Self::RefreshDevices,
        Self::SelectAsAcquireSource,
        Self::CopyConfirmToken,
        Self::PickAuditLog,
        Self::PickManifestJson,
        Self::RunVerifyAudit,
        Self::OpenOutputFolder,
        Self::FilterAll,
        Self::FilterIntact,
        Self::FilterDegraded,
        Self::FilterFailedOrTrimmed,
    ];

    pub const fn topic(self, lang: UiLanguage) -> HelpTopic {
        match lang {
            UiLanguage::Korean => self.topic_ko(),
            UiLanguage::English => self.topic_en(),
            UiLanguage::Japanese => self.topic_ja(),
        }
    }

    const fn topic_ko(self) -> HelpTopic {
        match self {
            Self::NavRecover => HelpTopic {
                title: "파일 복구 & 삭제 데이터 찾기",
                summary: "디스크 이미지에서 삭제된 파일과 비할당 영역의 사진·문서·영상을 찾아 안전한 폴더로 복구합니다.",
                what_it_does: "FAT32, exFAT, NTFS($MFT Fixup 복원 포함), ext4 파일 시스템을 분석하여 정상·삭제 파일을 복구하고, 옵션에 따라 비할당 영역에서 JPG, PNG, PDF, DOCX, XLSX, ZIP, MP4 파일을 2단계 정밀 카빙으로 추출합니다.",
                safety_note: "원본 이미지는 100% 읽기 전용(Read-Only)으로 열리며, 원본과 동일한 경로로의 출력은 즉시 차단됩니다. 파일명은 경로 탈출 공격 방지 안전화가 적용됩니다.",
                output_or_effect: "복구된 파일들, CSV(엑셀 호환)/JSONL/SQLite 명세서, 감사 로그(.audit.jsonl) 및 봉인 매니페스트(.manifest.json)를 생성합니다.",
            },
            Self::NavAcquire => HelpTopic {
                title: "안전 디스크 이미징 (사본 생성)",
                summary: "USB, SD카드, 디스크 또는 파일을 읽기 전용으로 읽어 포렌식 표준 .dd 사본과 해시 증명을 생성합니다.",
                what_it_does: "1차 고속 블록 읽기 후 배드섹터가 발견되면 0x00으로 LBA 정렬을 유지하고 맵파일에 기록한 뒤, 2차 패스(4KB → 512B 정·역방향)로 정밀 재시도 패치를 수행합니다.",
                safety_note: "원본 장치에는 단 1바이트도 쓰지 않습니다. 배드섹터 재시도가 발생하면 쓰기 완료 후 최종 이미지를 처음부터 다시 읽는 Final Verification Read Pass로 SHA-256/MD5/BLAKE3 해시를 확정합니다.",
                output_or_effect: "단일(.dd) 또는 분할(.001, .002...) 이미지, .mapfile.json, .sha256, .audit.jsonl, .manifest.json 파일을 생성합니다.",
            },
            Self::NavScan => HelpTopic {
                title: "파티션 & 손상 볼륨 진단",
                summary: "열리지 않거나 파티션이 지워진(RAW) 드라이브의 파티션 구조와 숨겨진 파일 시스템을 진단합니다.",
                what_it_does: "MBR/EBR 확장 체인, 주·백업 GPT 헤더 CRC32를 교차 검증하고, 주 GPT 손상 시 백업 GPT 자동 복원 후보를 제시합니다. 또한 VBR/슈퍼블록 헌터로 숨겨진 FAT32/exFAT/NTFS/ext4 볼륨을 탐색합니다.",
                safety_note: "진단은 완전한 읽기 전용 분석으로 수행되며 디스크의 파티션 테이블을 직접 덮어쓰지 않습니다.",
                output_or_effect: "파티션 목록, 백업 GPT 복원 정보, 발견된 볼륨 오프셋 및 신뢰도 점수(0~100점) 리포트를 화면에 표시합니다.",
            },
            Self::NavClone => HelpTopic {
                title: "디스크 직접 복제 (1:1 클론)",
                summary: "원본 저장소를 다른 대상 파일/디스크로 1:1 복제하고 전체 Read-back 해시 일치 여부를 검증합니다.",
                what_it_does: "8자리 대상 확인 토큰을 검증한 뒤 원본 데이터를 대상에 1:1로 기록하고, 완료 직후 대상의 0..원본크기 구간을 처음부터 끝까지 다시 읽어 원본 해시와 대조합니다.",
                safety_note: "실수로 다른 디스크를 덮어쓰는 사고를 막기 위해 ① 원본==대상 차단 ② 대상 용량 >= 원본 용량 확인 ③ 8자리 대상 핑거프린트 토큰 일치 검증의 3중 안전장치가 작동합니다.",
                output_or_effect: "검증 완료된 1:1 복제본과 복제 감사 로그·매니페스트 메타데이터를 생성합니다.",
            },
            Self::NavDevices => HelpTopic {
                title: "연결된 저장장치 목록",
                summary: "현재 컴퓨터에 연결된 물리 저장장치의 경로, 모델명, 용량, 시리얼, 8자리 확인 토큰을 조회합니다.",
                what_it_does: "OS Raw I/O 인터페이스를 통해 물리 디스크(예: \\\\.\\PhysicalDriveN)를 열거하고 각 장치의 고유 8자리 확인 토큰을 계산해 보여줍니다.",
                safety_note: "장치 메타데이터만 읽기 전용으로 조회하며 디스크 내용을 변경하지 않습니다.",
                output_or_effect: "조회된 장치를 클릭 한 번으로 [디스크 이미징] 원본으로 지정하거나 클론용 8자리 토큰을 복사할 수 있습니다.",
            },
            Self::NavVerifyAudit => HelpTopic {
                title: "감사 로그 & 매니페스트 무결성 검증",
                summary: "복구·이미징 작업의 감사 로그(.jsonl)와 매니페스트(.json)가 변조되거나 삭제되지 않았는지 검증합니다.",
                what_it_does: "최초 이벤트부터 마지막 이벤트까지의 SHA-256 해시 체인 연결성, 1바이트 수정 여부, 중간 줄 삭제, 그리고 마지막 N줄 절단(Tail Truncation) 여부를 매니페스트 봉인 값 및 선택적 Ed25519 공개키로 검증합니다.",
                safety_note: "로그와 매니페스트 파일을 읽기 전용으로 검사합니다.",
                output_or_effect: "무결성 통과 여부(정상 / 위변조 탐지 원인)를 즉시 판정해 표시합니다.",
            },
            Self::PickRecoverInput => HelpTopic {
                title: "복구할 원본 이미지 파일 선택",
                summary: "파일 탐색기를 열어 복구 대상 디스크 이미지(.dd, .img, .raw, .001 등)를 선택합니다.",
                what_it_does: "선택한 이미지 경로를 입력란에 채우고, 같은 위치에 <파일명>.mapfile.json이 존재하면 배드섹터 맵파일 경로도 자동으로 연결합니다.",
                safety_note: "선택된 원본 파일은 복구 내내 읽기 전용으로만 접근됩니다.",
                output_or_effect: "원본 이미지 경로(및 존재하는 경우 맵파일 경로)가 자동 입력됩니다.",
            },
            Self::PickRecoverOutputDir => HelpTopic {
                title: "복구 결과 저장 폴더 선택",
                summary: "복구된 파일들과 CSV/SQLite 명세서를 저장할 폴더를 지정합니다.",
                what_it_does: "탐색기에서 결과물이 저장될 대상 폴더를 선택합니다.",
                safety_note: "원본 훼손 방지를 위해 원본 이미지와 다른 드라이브나 별도의 빈 폴더를 선택하는 것을 권장합니다.",
                output_or_effect: "복구 출력 폴더 경로가 설정됩니다.",
            },
            Self::PickRecoverMapfile => HelpTopic {
                title: "배드섹터 맵파일(.mapfile.json) 선택",
                summary: "이미징 단계에서 생성된 배드섹터 기록 파일을 불러와 손상 구간을 정확히 판정합니다.",
                what_it_does: "파일 복구 시 해당 파일의 데이터 범위가 물리적 배드섹터와 겹치는지 대조하여, 배드섹터로 0이 채워진 파일을 TRIM 초기화 파일로 오분류하지 않고 '배드섹터 일부 포함'으로 정확히 분류합니다.",
                safety_note: "선택 사항이며, 비워두더라도 동일 폴더의 .mapfile.json을 자동 탐색합니다.",
                output_or_effect: "정밀 배드섹터 교차 판정이 활성화됩니다.",
            },
            Self::RunRecover => HelpTopic {
                title: "복구 시작하기 실행",
                summary: "선택한 이미지에서 파일 시스템 복구와 비할당 영역 카빙, 리포트 봉인을 백그라운드로 실행합니다.",
                what_it_does: "파티션 탐색 → 파일 시스템(FAT32/exFAT/NTFS/ext4) 삭제·정상 파일 추출 → (체크 시) 2단계 병렬/스트리밍 파일 카빙 → CSV/JSONL/SQLite 명세서 및 SHA-256 감사 매니페스트 봉인을 순차 수행합니다.",
                safety_note: "원본 파일과 저장 폴더가 모두 입력되어야 활성화됩니다. 실행 중에도 원본은 절대 수정되지 않습니다.",
                output_or_effect: "완료 후 화면 하단에 검색·필터 가능한 복구 파일 목록 표와 [저장 폴더 열기] 버튼이 나타납니다.",
            },
            Self::PickAcquireSourceFile => HelpTopic {
                title: "이미징 원본 파일 선택",
                summary: "이미징 사본을 만들 원본 이미지/덤프 파일을 파일 탐색기에서 선택합니다.",
                what_it_does: "파일 형태의 원본 소스를 선택해 입력란에 채웁니다. 물리 USB/디스크를 선택하려면 우측의 [물리 디스크 찾기] 버튼을 사용하세요.",
                safety_note: "원본은 읽기 전용으로만 열립니다.",
                output_or_effect: "이미징 원본 경로가 설정됩니다.",
            },
            Self::FindPhysicalDisk => HelpTopic {
                title: "물리 디스크 찾기",
                summary: "[저장장치 목록] 화면으로 이동해 PC에 연결된 USB·SD카드·물리 디스크를 검색하고 선택합니다.",
                what_it_does: "연결된 물리 디스크 목록을 자동 새로고침하여 복잡한 장치 경로(\\\\.\\PhysicalDrive1 등)를 직접 타이핑하지 않고 버튼 클릭만으로 지정할 수 있게 합니다.",
                safety_note: "Windows에서 물리 디스크 직접 접근 시 관리자 권한 실행이 필요할 수 있습니다.",
                output_or_effect: "저장장치 목록 화면이 열리고 장치를 즉시 검색합니다.",
            },
            Self::PickAcquireOutputFile => HelpTopic {
                title: "생성할 이미지(.dd) 저장 위치 지정",
                summary: "새로 생성될 포렌식 RAW 이미지(.dd) 파일의 저장 경로와 파일명을 지정합니다.",
                what_it_does: "저장 대화상자를 열어 출력 이미지 경로를 설정합니다.",
                safety_note: "원본과 동일한 파일이나 원본 디스크 내부 경로를 지정하면 안전장치에 의해 실행이 즉시 차단됩니다.",
                output_or_effect: "출력 이미지 및 사이드카(.mapfile.json, .manifest.json, .sha256) 저장 위치가 설정됩니다.",
            },
            Self::RunAcquire => HelpTopic {
                title: "이미징 시작하기 실행",
                summary: "멀티패스 읽기 전용 디스크 이미징과 SHA-256/MD5/BLAKE3 해시 봉인을 시작합니다.",
                what_it_does: "1차 고속 스트리밍 복사 → 배드섹터 구간 2차 4KB/512B 정·역방향 재시도 패치 → (배드섹터 발생 또는 재검증 옵션 시) Final Verification Read Pass로 최종 해시를 확정하고 매니페스트에 기록합니다.",
                safety_note: "원본 불변성이 엄격히 유지되며 모든 배드섹터 오프셋은 숨김없이 .mapfile.json에 기록됩니다.",
                output_or_effect: "사본 이미지(.dd 또는 .001..), 맵파일, 해시 증명서, 감사 로그가 생성됩니다.",
            },
            Self::PickScanInput => HelpTopic {
                title: "진단할 이미지 파일 선택",
                summary: "파티션 구조 및 손상된 파일 시스템을 검사할 디스크 이미지를 선택합니다.",
                what_it_does: "탐색기에서 진단 대상 이미지 파일을 지정합니다.",
                safety_note: "읽기 전용으로 헤더와 섹터 시그니처만 검사합니다.",
                output_or_effect: "볼륨 진단 입력 경로가 설정됩니다.",
            },
            Self::RunScan => HelpTopic {
                title: "볼륨 진단 실행",
                summary: "MBR/GPT 파티션 테이블 검증 및 지워진 볼륨(VBR/슈퍼블록) 탐색을 시작합니다.",
                what_it_does: "주·백업 GPT CRC32 대조와 함께 FAT32, exFAT(공식 롤링 체크섬 검증), NTFS(오탐 필터 포함), ext4(0xEF53 매직 검증) 볼륨 시작 위치를 고속(1MB 경계) 또는 딥 스캔(512B 전체 섹터)으로 찾아냅니다.",
                safety_note: "원본 이미지를 전혀 수정하지 않는 안전한 진단 작업입니다.",
                output_or_effect: "발견된 파티션과 숨겨진 볼륨 후보의 오프셋, 포맷, 신뢰도 점수 및 판정 근거를 출력합니다.",
            },
            Self::PickCloneSource => HelpTopic {
                title: "복제 원본 경로 선택",
                summary: "1:1 복제의 기준이 될 원본 이미지 파일을 선택합니다.",
                what_it_does: "탐색기에서 읽기 전용 원본 경로를 지정합니다.",
                safety_note: "원본 경로는 절대 쓰기 모드로 열리지 않습니다.",
                output_or_effect: "클론 원본 경로가 설정됩니다.",
            },
            Self::PickCloneTarget => HelpTopic {
                title: "복제 대상 경로 선택",
                summary: "원본 데이터가 덮어써질 복제 대상 파일을 선택합니다.",
                what_it_does: "탐색기에서 복제본이 기록될 대상 경로를 지정합니다.",
                safety_note: "주의: 대상 파일의 기존 내용은 원본 데이터로 덮어써집니다. 반드시 원본 이상의 크기를 가진 올바른 대상을 선택하세요.",
                output_or_effect: "클론 대상 경로가 설정됩니다.",
            },
            Self::LookupDeviceToken => HelpTopic {
                title: "저장장치 8자리 확인 토큰 조회",
                summary: "[저장장치 목록] 화면으로 이동해 복제 대상 장치의 고유 8자리 확인 토큰을 확인합니다.",
                what_it_does: "대상 장치의 ID·모델·용량·시리얼 조합으로 계산된 8자리 핑거프린트 토큰을 조회·복사할 수 있게 합니다.",
                safety_note: "이 토큰이 일치하지 않으면 복제 엔진이 쓰기를 즉시 거부하여 오작동 덮어쓰기를 방지합니다.",
                output_or_effect: "저장장치 목록이 열리고 각 장치의 8자리 토큰이 표시됩니다.",
            },
            Self::RunClone => HelpTopic {
                title: "복제 및 Read-back 검증 실행",
                summary: "8자리 확인 토큰을 대조한 뒤 1:1 복제와 필수 Read-back 해시 대조 검증을 수행합니다.",
                what_it_does: "원본==대상 여부 및 용량 검사 → 8자리 토큰 일치 확인 → 1:1 블록 복제 → (선택 시) 남는 뒤쪽 공간(Tail) 0x00 초기화 → 대상의 복제 구간 전체 재읽기(Read-back) 해시 검증을 실행합니다.",
                safety_note: "원본·대상·8자리 토큰이 모두 유효해야 버튼이 활성화됩니다.",
                output_or_effect: "원본과 해시가 100% 일치함이 증명된 1:1 복제본과 감사 매니페스트가 생성됩니다.",
            },
            Self::RefreshDevices => HelpTopic {
                title: "저장장치 목록 새로고침",
                summary: "새로 연결하거나 분리한 USB·SD카드·디스크 상태를 다시 스캔합니다.",
                what_it_does: "운영체제의 물리 디스크 목록을 다시 열거하고 용량 및 8자리 확인 토큰을 갱신합니다.",
                safety_note: "읽기 전용 장치 열거만 수행합니다.",
                output_or_effect: "최신 물리 저장장치 표가 화면에 반영됩니다.",
            },
            Self::SelectAsAcquireSource => HelpTopic {
                title: "이미징 원본으로 선택",
                summary: "이 물리 디스크 경로를 [디스크 이미징] 화면의 원본 입력란에 자동 입력하고 화면을 전환합니다.",
                what_it_does: "복잡한 물리 드라이브 경로를 수동 입력할 필요 없이 즉시 안전한 디스크 이미징 준비 상태로 이동합니다.",
                safety_note: "경로만 입력하며 사용자가 [이미징 시작하기]를 누르기 전까지 실행되지 않습니다.",
                output_or_effect: "디스크 이미징 화면으로 이동하며 원본 경로가 자동 지정됩니다.",
            },
            Self::CopyConfirmToken => HelpTopic {
                title: "8자리 확인 토큰 클립보드 복사",
                summary: "해당 장치의 8자리 핑거프린트 확인 토큰을 클립보드에 복사합니다.",
                what_it_does: "[디스크 복제] 화면의 확인 토큰 입력란에 바로 붙여넣기(Ctrl+V)할 수 있도록 8자리 토큰 문자열을 복사합니다.",
                safety_note: "클립보드에 텍스트만 복사합니다.",
                output_or_effect: "8자리 토큰이 클립보드에 저장됩니다.",
            },
            Self::PickAuditLog => HelpTopic {
                title: "감사 로그(.audit.jsonl) 파일 선택",
                summary: "무결성을 검증할 Append-only 해시 체인 감사 로그(.jsonl) 파일을 선택합니다.",
                what_it_does: "이미징·복구·클론 작업 시 생성된 .audit.jsonl 파일을 지정합니다.",
                safety_note: "파일을 읽기 전용으로만 검사합니다.",
                output_or_effect: "검증 대상 감사 로그 경로가 입력됩니다.",
            },
            Self::PickManifestJson => HelpTopic {
                title: "매니페스트(.manifest.json) 파일 선택",
                summary: "감사 로그의 마지막 시퀀스와 최종 해시를 봉인한 .manifest.json 파일을 선택합니다.",
                what_it_does: "감사 로그와 짝을 이루는 케이스 매니페스트 JSON 파일을 지정합니다.",
                safety_note: "로그의 마지막 줄이 삭제되는 꼬리 절단(Tail Truncation) 공격을 탐지하는 핵심 기준 파일입니다.",
                output_or_effect: "검증 대상 매니페스트 경로가 입력됩니다.",
            },
            Self::RunVerifyAudit => HelpTopic {
                title: "무결성 검증 실행",
                summary: "감사 로그 해시 체인과 매니페스트 봉인(및 선택적 Ed25519 전자서명)을 정밀 대조합니다.",
                what_it_does: "① 모든 이벤트의 이전 해시→현재 해시 연결 검증 ② 1글자라도 수정된 페이로드 탐지 ③ 중간 이벤트 누락 탐지 ④ 마지막 이벤트 번호·해시와 매니페스트 대조(꼬리 절단 탐지) ⑤ 공개키 입력 시 Ed25519 서명 검증을 수행합니다.",
                safety_note: "검증 중 원본 로그나 매니페스트는 절대 수정되지 않습니다.",
                output_or_effect: "검증 통과(무결성 확인) 또는 구체적인 변조·불일치 위치 진단을 표시합니다.",
            },
            Self::OpenOutputFolder => HelpTopic {
                title: "저장 폴더 열기",
                summary: "방금 완료된 작업의 결과물(복구 파일, 이미지, 엑셀 CSV 리포트 등)이 저장된 폴더를 탐색기로 엽니다.",
                what_it_does: "Windows 파일 탐색기(Explorer)를 실행해 출력 디렉터리를 즉시 보여줍니다.",
                safety_note: "폴더 열기만 수행하며 파일을 변경하지 않습니다.",
                output_or_effect: "운영체제 파일 탐색기 창이 열립니다.",
            },
            Self::FilterAll => HelpTopic {
                title: "전체 복구 항목 보기",
                summary: "복구 상태와 관계없이 발견된 모든 파일 및 아티팩트를 표에 표시합니다.",
                what_it_does: "완전 복구, 배드섹터 일부 포함, 일부 절단, TRIM 의심, 복구 불가 항목을 모두 한눈에 조회합니다.",
                safety_note: "화면 표시 필터만 변경하며 저장된 복구 파일에는 영향을 주지 않습니다.",
                output_or_effect: "전체 아티팩트 목록이 표시됩니다.",
            },
            Self::FilterIntact => HelpTopic {
                title: "완전 복구 파일만 보기",
                summary: "손상 없이 온전하게 복구된 파일(구조 검증 완료 및 완전 복구)만 필터링해 보여줍니다.",
                what_it_does: "배드섹터나 절단 없이 100% 복구된 정상·삭제·카빙 파일만 추려 빠르게 확인할 수 있게 합니다.",
                safety_note: "화면 표시 필터만 변경합니다.",
                output_or_effect: "VerifiedFull 및 CompleteUnverified 상태의 항목만 표시됩니다.",
            },
            Self::FilterDegraded => HelpTopic {
                title: "배드섹터 / 일부 절단 파일만 보기",
                summary: "물리적 배드섹터가 일부 포함되었거나 크기가 절단/충돌한 주의 필요 파일만 모아서 봅니다.",
                what_it_does: "부분 복구된 문서·사진·영상 중 추가 확인이 필요한 항목(PartialBadSector, PartialTruncated, RecoveredCarvedConflict)만 표시합니다.",
                safety_note: "화면 표시 필터만 변경합니다.",
                output_or_effect: "부분 복구·주의 상태 항목만 표시됩니다.",
            },
            Self::FilterFailedOrTrimmed => HelpTopic {
                title: "TRIM 초기화 / 복구 불가 항목 보기",
                summary: "SSD TRIM 등으로 전 구간이 0x00으로 비워졌거나 데이터 클러스터가 소실된 항목만 표시합니다.",
                what_it_does: "파일 이름이나 메타데이터 흔적은 남아 있었으나 실제 데이터 영역이 0으로 초기화된(ZeroedOrTrimmed) 항목과 복구 불가(Failed) 사유를 확인할 때 사용합니다.",
                safety_note: "배드섹터로 인해 0이 채워진 파일은 이 필터가 아니라 '배드섹터/일부절단'으로 엄격히 구분됩니다.",
                output_or_effect: "ZeroedOrTrimmed 및 Failed 상태 항목만 표시됩니다.",
            },
        }
    }

    const fn topic_en(self) -> HelpTopic {
        match self {
            Self::NavRecover => HelpTopic {
                title: "File Recovery & Deleted Data Finder",
                summary: "Recover deleted files and carve photos, documents, and videos from a disk image into a safe folder.",
                what_it_does: "Parses FAT32, exFAT, NTFS (including $MFT Fixup restoration), and ext4 file systems for active/deleted files, plus optional 2-stage parallel carving for JPG, PNG, PDF, DOCX, XLSX, ZIP, and MP4 in unallocated space.",
                safety_note: "Source images are opened strictly Read-Only. Writing to the source path is blocked, and recovered filenames are sanitized against path traversal.",
                output_or_effect: "Produces recovered files, CSV/JSONL/SQLite manifests, an append-only .audit.jsonl chain, and a sealed .manifest.json.",
            },
            Self::NavAcquire => HelpTopic {
                title: "Safe Disk Imaging (Create Forensic Copy)",
                summary: "Read a USB drive, SD card, disk, or image strictly Read-Only to create a .dd image with hash proofs.",
                what_it_does: "Runs a fast 1 MB sequential pass, fills bad sectors with LBA-aligned 0x00 in the image while logging them in a Mapfile, retries bad regions in 4 KB/512 B forward/reverse passes, and computes SHA-256/MD5/BLAKE3.",
                safety_note: "Zero bytes are ever written to the source. Whenever any bad sector occurs or is patched, a full Final Verification Read Pass hashes the final image on disk.",
                output_or_effect: "Creates raw (.dd or split .001/.002...), .mapfile.json, .sha256, .audit.jsonl, and .manifest.json.",
            },
            Self::NavScan => HelpTopic {
                title: "Partition & Damaged Volume Diagnostics",
                summary: "Inspect MBR/GPT partition tables and hunt for lost file systems on damaged or RAW drives.",
                what_it_does: "Cross-validates MBR/EBR chains and Primary/Backup GPT CRC32 headers (suggesting automatic Backup GPT recovery if corrupted), and scans for hidden FAT32, exFAT, NTFS, and ext4 VBR/superblocks.",
                safety_note: "100% read-only inspection; never overwrites partition tables on the drive.",
                output_or_effect: "Displays partition tables, GPT recovery candidates, and discovered volume offsets with confidence scores (0–100).",
            },
            Self::NavClone => HelpTopic {
                title: "Direct Disk Clone (1:1 Copy)",
                summary: "Clone a source image/device 1:1 onto a target and run a mandatory Read-back hash verification.",
                what_it_does: "Verifies the 8-character target confirmation token, copies all blocks 1:1, optionally zero-wipes trailing target space, and re-reads 0..source_size from the target to verify an exact SHA-256 match.",
                safety_note: "Protected by triple safeguards: blocks source == target, enforces target capacity >= source capacity, and requires an exact 8-char target fingerprint token.",
                output_or_effect: "Produces a Read-back verified 1:1 clone plus sealed audit and manifest logs.",
            },
            Self::NavDevices => HelpTopic {
                title: "Connected Storage Devices",
                summary: "List physical storage devices connected to this PC along with model, size, serial, and 8-char token.",
                what_it_does: "Enumerates physical disks (e.g. \\\\.\\PhysicalDriveN) read-only and computes each device's 8-character confirmation fingerprint token.",
                safety_note: "Queries device metadata read-only without altering any disk sectors.",
                output_or_effect: "Lets you send a device path straight to Disk Imaging or copy its 8-char confirmation token.",
            },
            Self::NavVerifyAudit => HelpTopic {
                title: "Audit Log & Manifest Integrity Verification",
                summary: "Verify that an .audit.jsonl log and .manifest.json have not been tampered with or truncated.",
                what_it_does: "Checks every event's SHA-256 hash chain link, detects 1-byte edits, middle-line deletions, and tail truncation against the sealed manifest (plus optional Ed25519 signature verification).",
                safety_note: "Reads the audit log and manifest strictly read-only.",
                output_or_effect: "Reports immediate verification PASS or pinpoints any detected tampering/mismatch.",
            },
            Self::PickRecoverInput => HelpTopic {
                title: "Browse Source Image for Recovery",
                summary: "Open a file picker to select the forensic disk image (.dd, .img, .raw, .001) to recover files from.",
                what_it_does: "Fills the source image path and automatically links <image>.mapfile.json if found alongside the image.",
                safety_note: "The selected source file is opened strictly Read-Only.",
                output_or_effect: "Populates the recovery input path (and auto-detected mapfile path if present).",
            },
            Self::PickRecoverOutputDir => HelpTopic {
                title: "Choose Recovery Output Folder",
                summary: "Select an output folder where recovered files and CSV/SQLite reports will be saved.",
                what_it_does: "Opens a folder dialog to choose the destination directory.",
                safety_note: "Always choose a separate empty folder or different drive from the source evidence.",
                output_or_effect: "Sets the destination folder for recovered artifacts and reports.",
            },
            Self::PickRecoverMapfile => HelpTopic {
                title: "Select Bad-Sector Mapfile (.mapfile.json)",
                summary: "Attach a Mapfile created during imaging so bad-sector overlaps are accurately classified.",
                what_it_does: "Cross-checks every recovered file's byte ranges against known bad sectors so zero-filled bad sectors are reported as 'Partial Bad Sector' rather than mistaken for SSD TRIM.",
                safety_note: "Optional; if left blank, an adjacent <image>.mapfile.json is loaded automatically when present.",
                output_or_effect: "Enables bad-sector-aware RecoveryStatus precedence classification.",
            },
            Self::RunRecover => HelpTopic {
                title: "Start File Recovery",
                summary: "Run file-system recovery, optional unallocated carving, and report sealing in the background.",
                what_it_does: "Detects partitions → recovers active & deleted files from FAT32/exFAT/NTFS/ext4 → runs 2-stage parallel carving (if checked) → exports CSV/JSONL/SQLite catalogs and seals the SHA-256 CaseManifest.",
                safety_note: "Enabled once both Source Image and Output Folder are provided. Never modifies the source.",
                output_or_effect: "Displays an interactive, searchable table of recovered files and an [Open Output Folder] button.",
            },
            Self::PickAcquireSourceFile => HelpTopic {
                title: "Select Source File for Imaging",
                summary: "Pick a source image/dump file via file dialog to acquire a forensic copy.",
                what_it_does: "Sets a file-based imaging source. To image a physical USB/SD/Disk, click [Find Physical Disk] next to it.",
                safety_note: "Opened strictly Read-Only.",
                output_or_effect: "Sets the imaging source path.",
            },
            Self::FindPhysicalDisk => HelpTopic {
                title: "Find Physical Disk",
                summary: "Jump to [Devices] and scan connected USB drives, SD cards, and disks so you can select one safely.",
                what_it_does: "Enumerates physical drives so you don't have to type raw device paths like \\\\.\\PhysicalDrive1 manually.",
                safety_note: "Administrator privileges may be required by Windows to enumerate or open raw physical drives.",
                output_or_effect: "Opens the Devices screen and triggers a live device scan.",
            },
            Self::PickAcquireOutputFile => HelpTopic {
                title: "Choose Output Image (.dd) Path",
                summary: "Specify where to save the newly acquired RAW forensic image (.dd).",
                what_it_does: "Opens a save-file dialog to choose the destination .dd path.",
                safety_note: "If the output path matches or resides inside the source, the safety guard blocks execution immediately.",
                output_or_effect: "Sets the destination path for the .dd image and its sidecar files.",
            },
            Self::RunAcquire => HelpTopic {
                title: "Start Forensic Imaging",
                summary: "Launch multi-pass read-only imaging with bad-sector recovery and SHA-256/MD5/BLAKE3 sealing.",
                what_it_does: "Pass 1 copies in 1 MB blocks while logging bad sectors; Pass 2 retries bad sectors in 4 KB/512 B steps; if patched/degraded (or verify-after-write is checked), runs a Final Verification Read Pass.",
                safety_note: "Preserves 100% source immutability and records every bad sector transparently in .mapfile.json.",
                output_or_effect: "Generates .dd (or .001/.002...), .mapfile.json, .sha256, .audit.jsonl, and .manifest.json.",
            },
            Self::PickScanInput => HelpTopic {
                title: "Select Image to Diagnose",
                summary: "Choose a disk image file to inspect partition tables and hunt for lost file systems.",
                what_it_does: "Fills the volume diagnostics input path via file dialog.",
                safety_note: "Strictly read-only analysis.",
                output_or_effect: "Sets the target path for volume scanning.",
            },
            Self::RunScan => HelpTopic {
                title: "Run Volume Diagnostics",
                summary: "Analyze MBR/GPT headers and hunt for hidden FAT32, exFAT, NTFS, and ext4 volumes.",
                what_it_does: "Validates MBR/EBR loops and Primary/Backup GPT CRC32s, then runs fast (1 MB boundary) or deep (every 512 B sector) VBR/superblock sanity checks including official exFAT rolling checksum verification.",
                safety_note: "Read-only diagnostic scan; makes zero changes to the input.",
                output_or_effect: "Outputs discovered partitions, GPT recovery options, and volume candidates with confidence scores.",
            },
            Self::PickCloneSource => HelpTopic {
                title: "Select Clone Source",
                summary: "Pick the read-only source file to clone from.",
                what_it_does: "Sets the source path in the 1:1 Disk Clone form.",
                safety_note: "Opened strictly Read-Only.",
                output_or_effect: "Populates the clone source path.",
            },
            Self::PickCloneTarget => HelpTopic {
                title: "Select Clone Target",
                summary: "Pick the destination file that will receive the 1:1 cloned bytes.",
                what_it_does: "Sets the target path in the Disk Clone form.",
                safety_note: "Warning: Existing data in the target will be overwritten. Ensure the target capacity is >= source size.",
                output_or_effect: "Populates the clone target path.",
            },
            Self::LookupDeviceToken => HelpTopic {
                title: "Look Up 8-Char Device Confirmation Token",
                summary: "Open [Devices] to view and copy the target device's 8-character fingerprint confirmation token.",
                what_it_does: "Computes and displays each device's 8-char hash token derived from device ID, model, size, and serial.",
                safety_note: "Cloning refuses to start unless this 8-char token matches the target, preventing accidental overwrites.",
                output_or_effect: "Navigates to Devices and refreshes the token table.",
            },
            Self::RunClone => HelpTopic {
                title: "Run Clone & Read-back Verification",
                summary: "Verify the 8-char token, execute a 1:1 clone, and verify the target via full Read-back hashing.",
                what_it_does: "Checks source != target, capacity >= source, and 8-char token match → writes 1:1 blocks → optionally zero-wipes tail space → re-reads target 0..source_size to verify identical SHA-256.",
                safety_note: "Requires valid source, target, and 8-character confirmation token before enabling.",
                output_or_effect: "Creates a verified 1:1 clone and sealed clone metadata logs.",
            },
            Self::RefreshDevices => HelpTopic {
                title: "Refresh Storage Device List",
                summary: "Re-scan physical disks connected to this machine.",
                what_it_does: "Queries OS raw disk handles again to reflect newly plugged or unplugged USB/SD/Disk devices.",
                safety_note: "Read-only metadata enumeration.",
                output_or_effect: "Updates the displayed device table and 8-char tokens.",
            },
            Self::SelectAsAcquireSource => HelpTopic {
                title: "Select as Imaging Source",
                summary: "Fill this physical disk's path into [Disk Imaging] and jump directly to that screen.",
                what_it_does: "Saves you from typing raw device paths manually and prepares read-only forensic imaging.",
                safety_note: "Only fills the input field; imaging does not start until you click [Start Imaging].",
                output_or_effect: "Switches to Disk Imaging with the selected device path pre-filled.",
            },
            Self::CopyConfirmToken => HelpTopic {
                title: "Copy 8-Char Confirmation Token",
                summary: "Copy this device's 8-character fingerprint token to the system clipboard.",
                what_it_does: "Copies the 8-char token so you can paste (Ctrl+V) it into the Disk Clone confirmation field.",
                safety_note: "Copies text to clipboard only.",
                output_or_effect: "Stores the 8-character token on your clipboard.",
            },
            Self::PickAuditLog => HelpTopic {
                title: "Select Audit Log (.audit.jsonl)",
                summary: "Choose the append-only JSONL hash-chain audit log file to verify.",
                what_it_does: "Selects the .audit.jsonl file generated during Acquire, Recover, or Clone.",
                safety_note: "Inspected strictly Read-Only.",
                output_or_effect: "Sets the audit log path for verification.",
            },
            Self::PickManifestJson => HelpTopic {
                title: "Select Case Manifest (.manifest.json)",
                summary: "Choose the sealed .manifest.json file paired with the audit log.",
                what_it_does: "Selects the CaseManifest JSON containing last_seq, last_event_hash, and exported artifact hashes.",
                safety_note: "Essential for detecting tail-truncation attacks where trailing log lines were deleted.",
                output_or_effect: "Sets the manifest path for verification.",
            },
            Self::RunVerifyAudit => HelpTopic {
                title: "Run Integrity Verification",
                summary: "Verify hash-chain continuity, payload integrity, tail-truncation seal, and optional Ed25519 signature.",
                what_it_does: "Validates prev_event_hash → event_hash across all lines, detects 1-byte edits or missing lines, cross-checks the final sequence/hash against CaseManifest, and verifies Ed25519 if a public key is given.",
                safety_note: "Never modifies the audit log or manifest files.",
                output_or_effect: "Displays PASS confirmation or exact tamper/mismatch diagnostics.",
            },
            Self::OpenOutputFolder => HelpTopic {
                title: "Open Output Folder",
                summary: "Open the destination folder containing recovered files, images, and reports in your OS file explorer.",
                what_it_does: "Launches Windows Explorer (or macOS Finder / Linux file manager) at the output directory.",
                safety_note: "Opens the folder view without altering any files.",
                output_or_effect: "Opens an OS file manager window.",
            },
            Self::FilterAll => HelpTopic {
                title: "Show All Recovered Items",
                summary: "Display every discovered file and carved artifact regardless of recovery status.",
                what_it_does: "Shows intact, degraded (bad-sector/truncated), TRIM-zeroed, and failed items together.",
                safety_note: "Changes table view filtering only; saved files on disk are unaffected.",
                output_or_effect: "Displays all artifacts in the results table.",
            },
            Self::FilterIntact => HelpTopic {
                title: "Filter: Intact Files Only",
                summary: "Show only completely recovered files (structure-verified or complete).",
                what_it_does: "Filters the table to VerifiedFull and CompleteUnverified artifacts for quick review.",
                safety_note: "Changes table view filtering only.",
                output_or_effect: "Displays only intact recovered files.",
            },
            Self::FilterDegraded => HelpTopic {
                title: "Filter: Bad Sector / Truncated Only",
                summary: "Show partially recovered files affected by bad sectors, size truncation, or carve structure conflicts.",
                what_it_does: "Filters the table to PartialBadSector, PartialTruncated, and RecoveredCarvedConflict items.",
                safety_note: "Changes table view filtering only.",
                output_or_effect: "Displays degraded/partial artifacts requiring examiner review.",
            },
            Self::FilterFailedOrTrimmed => HelpTopic {
                title: "Filter: TRIM-Zeroed / Failed Only",
                summary: "Show entries whose data clusters were all 0x00 (suspected SSD TRIM) or unrecoverable.",
                what_it_does: "Filters the table to ZeroedOrTrimmed and Failed records so you can inspect metadata-only remnants.",
                safety_note: "Zero-filled regions caused by physical bad sectors are strictly separated under 'Bad Sector / Truncated', never misclassified as TRIM.",
                output_or_effect: "Displays ZeroedOrTrimmed and Failed items.",
            },
        }
    }

    const fn topic_ja(self) -> HelpTopic {
        match self {
            Self::NavRecover => HelpTopic {
                title: "ファイル復元 & 削除データ検索",
                summary: "ディスクイメージから削除されたファイルや未割当領域の写真・文書・動画を検出し、安全なフォルダへ復元します。",
                what_it_does: "FAT32、exFAT、NTFS（$MFT Fixup復元対応）、ext4を解析して通常・削除ファイルを復元し、オプションで未割当領域からJPG、PNG、PDF、DOCX、XLSX、ZIP、MP4を2段階並列カービングで抽出します。",
                safety_note: "元イメージは完全に読み取り専用（Read-Only）で開かれ、元と同じパスへの出力は即座にブロックされます。ファイル名にはパストラバーサル防止処理が適用されます。",
                output_or_effect: "復元ファイル群、CSV（Excel対応）/JSONL/SQLite一覧表、監査ログ（.audit.jsonl）、封印マニフェスト（.manifest.json）を生成します。",
            },
            Self::NavAcquire => HelpTopic {
                title: "安全なディスクイメージ作成（証拠保全コピー）",
                summary: "USBメモリ・SDカード・ディスク・ファイルを読み取り専用で読み取り、.ddイメージとハッシュ証明を作成します。",
                what_it_does: "1次パスで1MB単位の高速読み取りを行い、不良セクタはLBA境界を保って0x00で埋めマップファイルに記録後、2次パス（4KB→512B正逆方向）で再試行パッチを行います。",
                safety_note: "元メディアには1バイトも書き込みません。不良セクタが発生・修復された場合は、完了後に最終イメージ全体を再読込するFinal Verification Read PassでSHA-256/MD5/BLAKE3を確定します。",
                output_or_effect: "単一（.dd）または分割（.001, .002...）イメージ、.mapfile.json、.sha256、.audit.jsonl、.manifest.jsonを生成します。",
            },
            Self::NavScan => HelpTopic {
                title: "パーティション & 破損ボリューム診断",
                summary: "開けないドライブやパーティション情報が消えた（RAW）ドライブの構造と隠しファイルシステムを診断します。",
                what_it_does: "MBR/EBR拡張チェーン、主・バックアップGPTのCRC32を交差検証（主GPT破損時はバックアップからの復元候補を提示）し、VBR/スーパーブロックハンターでFAT32/exFAT/NTFS/ext4を探索します。",
                safety_note: "100%読み取り専用の診断であり、ディスクのパーティションテーブルを直接書き換えることはありません。",
                output_or_effect: "パーティション一覧、GPT復元候補、検出されたボリューム位置と信頼度スコア（0〜100点）を表示します。",
            },
            Self::NavClone => HelpTopic {
                title: "ディスク直接複製（1:1クローン）",
                summary: "元のストレージを別の保存先へ1:1で複製し、必須のRead-backハッシュ照合検証を実行します。",
                what_it_does: "8桁の対象確認トークンを照合して1:1でブロック複製を行い、完了直後に対象の0..元サイズ区間を最初から再読込して元のSHA-256と一致するか検証します。",
                safety_note: "誤上書き事故を防ぐため、①元==対象の遮断 ②対象容量>=元容量の確認 ③8桁フィンガープリントトークン一致確認の3重安全装置が作動します。",
                output_or_effect: "Read-back検証済みの1:1クローンと監査ログ・マニフェストを生成します。",
            },
            Self::NavDevices => HelpTopic {
                title: "接続デバイス一覧",
                summary: "PCに接続されている物理ストレージのパス、モデル名、容量、シリアル番号、8桁確認トークンを表示します。",
                what_it_does: "OSのRaw I/Oを通じて物理ディスク（例: \\\\.\\PhysicalDriveN）を読み取り専用で列挙し、各デバイスの固有8桁確認トークンを算出します。",
                safety_note: "デバイスのメタデータのみを読み取り専用で取得し、中身は一切変更しません。",
                output_or_effect: "ワンクリックで［イメージ作成］の入力元に指定したり、クローン用の8桁トークンをコピーできます。",
            },
            Self::NavVerifyAudit => HelpTopic {
                title: "監査ログ & マニフェスト整合性検証",
                summary: "監査ログ（.audit.jsonl）とマニフェスト（.manifest.json）に改ざんや末尾切断がないか検証します。",
                what_it_does: "全イベントのSHA-256ハッシュチェーン接続、1バイト改ざん、途中行の削除、末尾N行の削除（Tail Truncation）をマニフェスト封印値および任意のEd25519公開鍵で検証します。",
                safety_note: "ログとマニフェストは読み取り専用で検査されます。",
                output_or_effect: "検証合格（改ざんなし）または不一致・改ざん箇所の診断結果を即座に表示します。",
            },
            Self::PickRecoverInput => HelpTopic {
                title: "復元元のイメージファイルを選択",
                summary: "ファイル選択ダイアログを開き、復元対象のディスクイメージ（.dd, .img, .raw, .001等）を選択します。",
                what_it_does: "選択したイメージパスを入力欄に設定し、同じフォルダに<ファイル名>.mapfile.jsonがあれば不良セクタマップファイルも自動連携します。",
                safety_note: "選択された元ファイルは常に読み取り専用で開かれます。",
                output_or_effect: "復元元イメージパス（および存在する場合はマップファイルパス）が自動入力されます。",
            },
            Self::PickRecoverOutputDir => HelpTopic {
                title: "復元先の保存フォルダを選択",
                summary: "復元されたファイルとCSV/SQLiteレポートを保存するフォルダを指定します。",
                what_it_does: "フォルダ選択ダイアログで出力先ディレクトリを指定します。",
                safety_note: "元データ保護のため、元イメージとは別の空フォルダまたは別ドライブを選択してください。",
                output_or_effect: "復元結果の保存先フォルダが設定されます。",
            },
            Self::PickRecoverMapfile => HelpTopic {
                title: "不良セクタマップファイル（.mapfile.json）を選択",
                summary: "イメージ作成時に記録された不良セクタ情報を読み込み、破損範囲を正確に判定します。",
                what_it_does: "ファイルのバイト範囲が物理的な不良セクタと重なるか照合し、不良セクタによる0x00埋め領域をSSDのTRIM初期化と誤認せず「不良セクタ一部含む」と正確に分類します。",
                safety_note: "任意項目です。空欄でも同じフォルダに.mapfile.jsonがあれば自動的に読み込みます。",
                output_or_effect: "不良セクタ連動の厳密なステータス優先度判定が有効になります。",
            },
            Self::RunRecover => HelpTopic {
                title: "復元を開始する",
                summary: "ファイルシステム復元、未割当領域カービング、レポート封印をバックグラウンドで実行します。",
                what_it_does: "パーティション検出 → FAT32/exFAT/NTFS/ext4の通常・削除ファイル抽出 →（有効時）2段階並列カービング → CSV/JSONL/SQLite出力とSHA-256マニフェスト封印を実行します。",
                safety_note: "元ファイルと保存先フォルダの両方が入力されると有効になります。元のファイルは一切変更されません。",
                output_or_effect: "完了後、検索・フィルタ可能な復元ファイル一覧テーブルと［保存フォルダを開く］ボタンが表示されます。",
            },
            Self::PickAcquireSourceFile => HelpTopic {
                title: "イメージ作成元のファイルを選択",
                summary: "コピーを作成する元のイメージ/ダンプファイルをファイルダイアログから選択します。",
                what_it_does: "ファイル形式の入力元を設定します。物理USB/SD/ディスクを選ぶ場合は右隣の［物理ディスクを探す］を押してください。",
                safety_note: "読み取り専用でのみ開かれます。",
                output_or_effect: "イメージ作成元のパスが設定されます。",
            },
            Self::FindPhysicalDisk => HelpTopic {
                title: "物理ディスクを探す",
                summary: "［デバイス一覧］画面へ移動し、PCに接続されたUSB・SDカード・物理ディスクを検索して選択します。",
                what_it_does: "接続中の物理ドライブを自動スキャンし、\\\\.\\PhysicalDrive1などのパスを手入力せずにボタン1つで指定できるようにします。",
                safety_note: "Windowsで物理ドライブに直接アクセスする場合、管理者権限での起動が必要になることがあります。",
                output_or_effect: "デバイス一覧画面が開き、接続ストレージを即座にスキャンします。",
            },
            Self::PickAcquireOutputFile => HelpTopic {
                title: "出力イメージ（.dd）の保存先を指定",
                summary: "新しく作成するRAWフォレンジックイメージ（.dd）の保存場所とファイル名を指定します。",
                what_it_does: "保存ダイアログを開いて出力先パスを設定します。",
                safety_note: "入力元と同一のファイルや入力元ドライブ内部を指定した場合、安全装置により即座に遮断されます。",
                output_or_effect: "出力イメージおよびサイドカーファイル群の保存先が設定されます。",
            },
            Self::RunAcquire => HelpTopic {
                title: "イメージ作成を開始する",
                summary: "マルチパス読み取り専用イメージングとSHA-256/MD5/BLAKE3ハッシュ封印を開始します。",
                what_it_does: "1次高速コピー → 不良セクタ区間の2次4KB/512B正逆再試行パッチ →（不良セクタ発生時または再検証オプション時）Final Verification Read Passで最終ハッシュを確定しマニフェストに記録します。",
                safety_note: "元データの不変性が厳格に守られ、すべての不良セクタ位置は隠さず.mapfile.jsonに記録されます。",
                output_or_effect: ".dd（または.001/.002...）、.mapfile.json、.sha256、.audit.jsonl、.manifest.jsonを生成します。",
            },
            Self::PickScanInput => HelpTopic {
                title: "診断するイメージを選択",
                summary: "パーティション構造や破損ファイルシステムを検査するディスクイメージを選択します。",
                what_it_does: "ダイアログから診断対象のイメージファイルを指定します。",
                safety_note: "読み取り専用でヘッダとシグネチャのみを検査します。",
                output_or_effect: "ボリューム診断の入力パスが設定されます。",
            },
            Self::RunScan => HelpTopic {
                title: "ボリューム診断を実行",
                summary: "MBR/GPTパーティション検証と消去されたボリューム（VBR/スーパーブロック）の探索を開始します。",
                what_it_does: "主・バックアップGPTのCRC32照合に加え、FAT32、exFAT（公式ローリングチェックサム検証）、NTFS（誤検出フィルタ付き）、ext4（0xEF53検証）を高速（1MB境界）またはディープスキャン（全512Bセクタ）で検出します。",
                safety_note: "入力イメージを一切書き換えない安全な読み取り専用診断です。",
                output_or_effect: "検出されたパーティション、GPT復元候補、ボリューム候補のオフセットと信頼度スコアを表示します。",
            },
            Self::PickCloneSource => HelpTopic {
                title: "複製元（ソース）を選択",
                summary: "1:1クローンの元となる読み取り専用ファイルを選択します。",
                what_it_does: "クローン元のファイルパスを設定します。",
                safety_note: "複製元が書き込みモードで開かれることは一切ありません。",
                output_or_effect: "クローン元のパスが入力されます。",
            },
            Self::PickCloneTarget => HelpTopic {
                title: "複製先（ターゲット）を選択",
                summary: "元データが1:1で書き込まれる複製先ファイルを選択します。",
                what_it_does: "クローン先のファイルパスを設定します。",
                safety_note: "注意：複製先の既存データは上書きされます。複製元以上の容量を持つ正しい対象を選択してください。",
                output_or_effect: "クローン先のパスが入力されます。",
            },
            Self::LookupDeviceToken => HelpTopic {
                title: "8桁の対象確認トークンを確認",
                summary: "［デバイス一覧］画面を開き、複製先デバイスの固有8桁フィンガープリント確認トークンを確認します。",
                what_it_does: "デバイスID・モデル・容量・シリアルから算出された8桁の確認トークンを表示・コピーできるようにします。",
                safety_note: "この8桁トークンが一致しない限り複製エンジンは書き込みを拒否し、誤上書きを防止します。",
                output_or_effect: "デバイス一覧画面へ移動し、各デバイスの8桁トークンを表示します。",
            },
            Self::RunClone => HelpTopic {
                title: "複製およびRead-back検証を実行",
                summary: "8桁トークンを確認後、1:1クローンと必須のRead-backハッシュ照合検証を実行します。",
                what_it_does: "元!=対象・容量検査 → 8桁トークン照合 → 1:1ブロック複製 →（選択時）末尾余白（Tail）の0x00消去 → 複製先の0..元サイズ全体を再読込（Read-back）してSHA-256一致を検証します。",
                safety_note: "複製元・複製先・8桁トークンがすべて有効な場合のみ実行ボタンが有効になります。",
                output_or_effect: "元データとハッシュが100%一致することが証明された1:1クローンと監査マニフェストを生成します。",
            },
            Self::RefreshDevices => HelpTopic {
                title: "デバイス一覧を更新",
                summary: "新しく接続・取り外しされたUSB・SDカード・ディスクの状態を再スキャンします。",
                what_it_does: "OSの物理ディスク一覧を再取得し、容量や8桁確認トークンを最新状態に更新します。",
                safety_note: "読み取り専用のデバイス列挙のみを行います。",
                output_or_effect: "最新の物理ストレージ一覧がテーブルに反映されます。",
            },
            Self::SelectAsAcquireSource => HelpTopic {
                title: "イメージ作成元に選択",
                summary: "この物理ディスクのパスを［イメージ作成］画面の入力元に自動設定し、画面を切り替えます。",
                what_it_does: "複雑な物理ドライブパスを手入力することなく、すぐに安全なイメージ作成の準備画面へ進めます。",
                safety_note: "パスを入力するだけで、［イメージ作成を開始］を押すまで処理は始まりません。",
                output_or_effect: "入力元パスが設定された状態でイメージ作成画面へ移動します。",
            },
            Self::CopyConfirmToken => HelpTopic {
                title: "8桁確認トークンをコピー",
                summary: "このデバイスの8桁フィンガープリント確認トークンをクリップボードにコピーします。",
                what_it_does: "［ディスク複製］画面の確認トークン欄へそのまま貼り付け（Ctrl+V）できるようコピーします。",
                safety_note: "クリップボードにテキストをコピーするのみです。",
                output_or_effect: "8桁トークンがクリップボードに保存されます。",
            },
            Self::PickAuditLog => HelpTopic {
                title: "監査ログ（.audit.jsonl）を選択",
                summary: "整合性を検証する追記専用ハッシュチェーン監査ログ（.jsonl）を選択します。",
                what_it_does: "イメージ作成・復元・複製時に生成された.audit.jsonlファイルを指定します。",
                safety_note: "読み取り専用で検査します。",
                output_or_effect: "検証対象の監査ログパスが設定されます。",
            },
            Self::PickManifestJson => HelpTopic {
                title: "マニフェスト（.manifest.json）を選択",
                summary: "監査ログの最終シーケンス番号と最終ハッシュを封印した.manifest.jsonを選択します。",
                what_it_does: "監査ログと対になるケースマニフェストJSONファイルを指定します。",
                safety_note: "ログの末尾行が削除される末尾切断（Tail Truncation）攻撃を検知するための必須ファイルです。",
                output_or_effect: "検証対象のマニフェストパスが設定されます。",
            },
            Self::RunVerifyAudit => HelpTopic {
                title: "整合性検証を実行",
                summary: "監査ログのハッシュチェーンとマニフェスト封印（および任意のEd25519署名）を厳密に照合します。",
                what_it_does: "①全イベントのハッシュ連鎖検証 ②1バイト改ざん検知 ③途中行削除検知 ④最終イベント番号・ハッシュとマニフェストの照合（末尾切断検知）⑤公開鍵入力時のEd25519電子署名検証を実行します。",
                safety_note: "検証中にログやマニフェストを変更することは一切ありません。",
                output_or_effect: "検証合格（改ざんなし）または具体的な改ざん・不一致箇所を表示します。",
            },
            Self::OpenOutputFolder => HelpTopic {
                title: "保存フォルダを開く",
                summary: "完了した作業の出力先フォルダ（復元ファイル、イメージ、CSVレポート等）をエクスプローラーで開きます。",
                what_it_does: "OSのファイルマネージャー（Windows Explorer等）を起動して保存先フォルダを表示します。",
                safety_note: "フォルダを開くだけでファイルは変更しません。",
                output_or_effect: "ファイルエクスプローラーが開きます。",
            },
            Self::FilterAll => HelpTopic {
                title: "すべての復元項目を表示",
                summary: "復元ステータスを問わず、検出されたすべてのファイルとアーティファクトを一覧表示します。",
                what_it_does: "完全復元、不良セクタ・一部切断、TRIM初期化疑い、復元不可の全項目を表示します。",
                safety_note: "画面上の表示フィルタを切り替えるのみで、保存済みファイルには影響しません。",
                output_or_effect: "全アーティファクトが一覧テーブルに表示されます。",
            },
            Self::FilterIntact => HelpTopic {
                title: "完全復元ファイルのみ表示",
                summary: "破損なく完全に復元されたファイル（構造検証済み・完全復元）のみに絞り込みます。",
                what_it_does: "不良セクタや切断のない100%復元ファイルを素早く確認したいときに使用します。",
                safety_note: "画面上の表示フィルタのみを変更します。",
                output_or_effect: "VerifiedFullおよびCompleteUnverified項目のみが表示されます。",
            },
            Self::FilterDegraded => HelpTopic {
                title: "不良セクタ / 一部切断のみ表示",
                summary: "物理不良セクタを含むファイルや、一部切断・カービング構造競合がある要注意項目のみを表示します。",
                what_it_does: "部分的に復元された写真・文書・動画のうち内容確認が必要な項目（PartialBadSector、PartialTruncated、RecoveredCarvedConflict）を抽出します。",
                safety_note: "画面上の表示フィルタのみを変更します。",
                output_or_effect: "部分復元・要注意ステータスの項目のみが表示されます。",
            },
            Self::FilterFailedOrTrimmed => HelpTopic {
                title: "TRIM初期化 / 復元不可のみ表示",
                summary: "SSDのTRIM等で全領域が0x00になっている項目や、データ領域が消失した項目のみを表示します。",
                what_it_does: "ファイル名等のメタデータ痕跡は残っているものの実データが0初期化された（ZeroedOrTrimmed）項目や復元不可（Failed）理由を確認します。",
                safety_note: "不良セクタにより0埋めされたファイルはこのフィルタではなく「不良セクタ/一部切断」に厳密に分類されます。",
                output_or_effect: "ZeroedOrTrimmedおよびFailed項目のみが表示されます。",
            },
        }
    }
}

/// All localized static UI labels for a given [`UiLanguage`].
pub struct UiText {
    // Top bar & Footer
    pub nav_home: &'static str,
    pub nav_recover: &'static str,
    pub nav_acquire: &'static str,
    pub nav_scan: &'static str,
    pub nav_clone: &'static str,
    pub nav_devices: &'static str,
    pub nav_verify: &'static str,
    pub nav_settings: &'static str,
    pub badge_readonly_guard: &'static str,
    pub legal_translation_note: Option<&'static str>,

    // Help modal labels
    pub help_modal_header: &'static str,
    pub help_section_what: &'static str,
    pub help_section_safety: &'static str,
    pub help_section_output: &'static str,
    pub help_btn_close: &'static str,
    pub help_tooltip_hint: &'static str,

    // Home Launcher
    pub home_heading: &'static str,
    pub home_subheading: &'static str,
    pub card_recover_title: &'static str,
    pub card_recover_badge: &'static str,
    pub card_recover_desc: &'static str,
    pub card_acquire_title: &'static str,
    pub card_acquire_badge: &'static str,
    pub card_acquire_desc: &'static str,
    pub card_scan_title: &'static str,
    pub card_scan_badge: &'static str,
    pub card_scan_desc: &'static str,
    pub card_clone_title: &'static str,
    pub card_clone_badge: &'static str,
    pub card_clone_desc: &'static str,
    pub card_devices_title: &'static str,
    pub card_devices_badge: &'static str,
    pub card_devices_desc: &'static str,
    pub card_verify_title: &'static str,
    pub card_verify_badge: &'static str,
    pub card_verify_desc: &'static str,

    // Common form controls
    pub btn_running_busy: &'static str,
    pub case_meta_header: &'static str,
    pub label_case_id: &'static str,
    pub label_operator: &'static str,

    // Recover screen
    pub recover_title: &'static str,
    pub recover_desc: &'static str,
    pub recover_lbl_input: &'static str,
    pub recover_hint_input: &'static str,
    pub btn_browse_file: &'static str,
    pub recover_lbl_outdir: &'static str,
    pub recover_hint_outdir: &'static str,
    pub btn_browse_folder: &'static str,
    pub recover_lbl_mapfile: &'static str,
    pub recover_hint_mapfile: &'static str,
    pub btn_browse_mapfile: &'static str,
    pub recover_chk_carve: &'static str,
    pub recover_chk_carve_full: &'static str,
    pub recover_chk_reports: &'static str,
    pub btn_run_recover: &'static str,
    pub progress_recover: &'static str,

    // Acquire screen
    pub acquire_title: &'static str,
    pub acquire_desc: &'static str,
    pub acquire_lbl_source: &'static str,
    pub acquire_hint_source: &'static str,
    pub btn_find_physical_disk: &'static str,
    pub acquire_lbl_output: &'static str,
    pub acquire_hint_output: &'static str,
    pub btn_pick_save_path: &'static str,
    pub acquire_chk_verify: &'static str,
    pub acquire_chk_split: &'static str,
    pub acquire_chk_write_blocker: &'static str,
    pub btn_run_acquire: &'static str,
    pub progress_acquire: &'static str,

    // Scan screen
    pub scan_title: &'static str,
    pub scan_desc: &'static str,
    pub scan_lbl_input: &'static str,
    pub scan_chk_deep: &'static str,
    pub btn_run_scan: &'static str,
    pub progress_scan: &'static str,

    // Clone screen
    pub clone_title: &'static str,
    pub clone_desc: &'static str,
    pub clone_lbl_source: &'static str,
    pub clone_lbl_target: &'static str,
    pub btn_pick_source: &'static str,
    pub btn_pick_target: &'static str,
    pub clone_lbl_token: &'static str,
    pub clone_hint_token: &'static str,
    pub btn_lookup_token: &'static str,
    pub clone_chk_wipe_tail: &'static str,
    pub btn_run_clone: &'static str,
    pub progress_clone: &'static str,

    // Devices screen
    pub devices_title: &'static str,
    pub btn_refresh: &'static str,
    pub devices_desc: &'static str,
    pub devices_empty_msg: &'static str,
    pub col_dev_path: &'static str,
    pub col_dev_model: &'static str,
    pub col_dev_size: &'static str,
    pub col_dev_serial: &'static str,
    pub col_dev_token: &'static str,
    pub col_dev_actions: &'static str,
    pub serial_none: &'static str,
    pub btn_select_for_acquire: &'static str,
    pub btn_copy_token: &'static str,
    pub progress_devices: &'static str,

    // Verify Audit screen
    pub verify_title: &'static str,
    pub verify_desc: &'static str,
    pub verify_lbl_audit: &'static str,
    pub verify_hint_audit: &'static str,
    pub btn_pick_audit: &'static str,
    pub verify_lbl_manifest: &'static str,
    pub verify_hint_manifest: &'static str,
    pub btn_pick_manifest: &'static str,
    pub verify_lbl_pubkey: &'static str,
    pub verify_hint_pubkey: &'static str,
    pub btn_run_verify: &'static str,
    pub progress_verify: &'static str,

    // Settings screen
    pub settings_title: &'static str,
    pub settings_desc: &'static str,
    pub settings_lang_section: &'static str,
    pub settings_lang_hint: &'static str,
    pub settings_defaults_section: &'static str,
    pub settings_chk_default_verify: &'static str,
    pub btn_save_settings: &'static str,
    pub btn_reset_settings: &'static str,
    pub settings_saved_toast: &'static str,
    pub settings_env_section: &'static str,

    // Outcome & Recovered Artifacts table
    pub btn_open_folder: &'static str,
    pub recovered_list_title: &'static str,
    pub search_hint: &'static str,
    pub filter_all: &'static str,
    pub filter_intact: &'static str,
    pub filter_degraded: &'static str,
    pub filter_failed: &'static str,
    pub col_art_status: &'static str,
    pub col_art_rate: &'static str,
    pub col_art_name: &'static str,
    pub col_art_method: &'static str,
    pub col_art_size: &'static str,
    pub col_art_path: &'static str,
    pub chk_show_raw_log: &'static str,
}

const TEXT_KO: UiText = UiText {
    nav_home: "홈",
    nav_recover: "파일 복구",
    nav_acquire: "디스크 이미징",
    nav_scan: "볼륨 진단",
    nav_clone: "디스크 복제",
    nav_devices: "저장장치 목록",
    nav_verify: "무결성 검증",
    nav_settings: "⚙ 설정",
    badge_readonly_guard: "원본 쓰기 차단 (Read-Only 보호)",
    legal_translation_note: None,

    help_modal_header: "기능 안내 도움말",
    help_section_what: "수행하는 작업",
    help_section_safety: "원본 보호 및 안전 규칙",
    help_section_output: "실행 결과 / 생성 파일",
    help_btn_close: "닫기",
    help_tooltip_hint: "클릭하면 상세 기능 안내가 열립니다",

    home_heading: "원하시는 작업을 선택하세요",
    home_subheading: "명령어 입력 없이 원하는 기능을 누르고 실행할 수 있습니다. 각 버튼 오른쪽 끝의 [?](도움말)를 누르면 수행 내용을 자세히 안내합니다.",
    card_recover_title: "파일 복구 & 삭제 데이터 찾기",
    card_recover_badge: "추천 · 원클릭 복구",
    card_recover_desc: "삭제된 파일(FAT32/exFAT/NTFS/ext4)과 비할당 영역의 사진·문서·영상을 자동으로 찾아 복구하고 엑셀(CSV)/SQLite 목록을 만듭니다.",
    card_acquire_title: "안전 디스크 이미징 (사본 생성)",
    card_acquire_badge: "원본 보존 1단계",
    card_acquire_desc: "USB·SD카드·디스크를 읽기 전용으로 읽어 안전한 .dd 이미지 사본, 배드섹터 맵파일(.mapfile), 해시 증명을 생성합니다.",
    card_scan_title: "파티션 & 손상 볼륨 진단",
    card_scan_badge: "RAW 드라이브 탐색",
    card_scan_desc: "파티션 테이블이 지워졌거나 열리지 않는 드라이브에서 백업 GPT 및 숨겨진 파일 시스템(VBR/슈퍼블록)을 찾아냅니다.",
    card_clone_title: "디스크 직접 복제 (1:1 클론)",
    card_clone_badge: "8자리 토큰 안전장치",
    card_clone_desc: "원본을 다른 저장소로 직접 복제하며, 대상 확인 토큰 검증과 쓰기 후 전체 Read-back 해시 대조를 필수로 수행합니다.",
    card_devices_title: "연결된 저장장치 조회",
    card_devices_badge: "물리 디스크 확인",
    card_devices_desc: "현재 PC에 연결된 디스크의 장치 경로, 모델명, 실제 용량, 시리얼 번호와 8자리 확인 토큰을 한눈에 확인합니다.",
    card_verify_title: "감사 로그 & 증거 무결성 검증",
    card_verify_badge: "위변조·절단 탐지",
    card_verify_desc: "생성된 감사 로그(.audit.jsonl)와 매니페스트(.manifest.json)를 대조해 1글자 변조나 마지막 줄 삭제 여부를 검증합니다.",

    btn_running_busy: "작업 실행 중...",
    case_meta_header: "사건 기록 정보 (선택 사항 · 기본값 자동 입력)",
    label_case_id: "사건 번호(Case ID):",
    label_operator: "작업자(Operator):",

    recover_title: "파일 복구 & 삭제 데이터 찾기",
    recover_desc: "디스크 이미지(.dd/.img)와 저장할 폴더를 선택한 뒤 [▶ 복구 시작하기]를 누르세요.",
    recover_lbl_input: "1. 원본 이미지 파일",
    recover_hint_input: "예: D:\\cases\\evidence.dd",
    btn_browse_file: "파일 찾기",
    recover_lbl_outdir: "2. 저장할 폴더",
    recover_hint_outdir: "복구된 파일과 엑셀(CSV)/SQLite 리포트가 저장될 빈 폴더",
    btn_browse_folder: "폴더 선택",
    recover_lbl_mapfile: "맵파일 (선택):",
    recover_hint_mapfile: "비워두면 <이미지>.mapfile.json이 있을 때 자동으로 불러옵니다",
    btn_browse_mapfile: "맵파일 선택",
    recover_chk_carve: "비할당 영역 정밀 카빙 포함 (파일 시스템 기록이 지워진 사진 JPG/PNG, 문서 PDF/DOCX/XLSX, 영상 MP4 추가 복구)",
    recover_chk_carve_full: "전체 영역 강제 카빙 (파티션이 완전히 손상된 경우 체크 · 기본은 중복 방지를 위해 비할당 영역만 스캔)",
    recover_chk_reports: "복구 파일 명세서(CSV 엑셀 호환 · JSONL · SQLite DB) 및 해시 매니페스트 자동 생성",
    btn_run_recover: "▶ 복구 시작하기",
    progress_recover: "파일 시스템 분석 및 스트리밍 복구/카빙 진행 중...",

    acquire_title: "안전 디스크 이미징 (읽기 전용 사본 만들기)",
    acquire_desc: "원본 드라이브나 이미지를 읽기 전용으로 읽어 .dd 사본을 생성합니다. 배드섹터 발견 시 2차 정밀 재시도 후 최종 검증 패스로 정확한 해시를 확정합니다.",
    acquire_lbl_source: "1. 원본 장치/파일",
    acquire_hint_source: "예: \\\\.\\PhysicalDrive1 또는 원본 이미지 경로",
    btn_find_physical_disk: "물리 디스크 찾기",
    acquire_lbl_output: "2. 저장할 이미지(.dd)",
    acquire_hint_output: "원본과 다른 디스크의 저장 경로 (예: D:\\cases\\evidence.dd)",
    btn_pick_save_path: "저장 위치 지정",
    acquire_chk_verify: "쓰기 완료 후 전체 이미지 재읽기 검증 수행 (권장)",
    acquire_chk_split: "분할 이미지(.001, .002...)로 나누어 저장:",
    acquire_chk_write_blocker: "외장 하드웨어 쓰기 방지기(Write Blocker) 연결됨 (매니페스트 기록용)",
    btn_run_acquire: "▶ 이미징 시작하기",
    progress_acquire: "멀티패스 디스크 이미징 및 해시 계산 진행 중...",

    scan_title: "파티션 & 손상 볼륨 진단",
    scan_desc: "MBR/EBR, 주·백업 GPT CRC32 교차 검증 및 지워진 파티션의 VBR/슈퍼블록(FAT32, exFAT, NTFS, ext4)을 탐색합니다.",
    scan_lbl_input: "진단할 이미지/장치:",
    scan_chk_deep: "512바이트 전 섹터 정밀 딥 스캔 (파티션 정렬이 비표준이거나 완전히 초기화된 경우 체크)",
    btn_run_scan: "▶ 볼륨 진단 실행",
    progress_scan: "파티션 테이블 및 숨겨진 볼륨 스캔 중...",

    clone_title: "디스크 직접 복제 (1:1 클론 & Read-back 검증)",
    clone_desc: "실수로 잘못된 대상을 덮어쓰지 않도록 8자리 대상 장치 확인 토큰이 일치하고 대상 용량이 원본 이상일 때만 실행됩니다.",
    clone_lbl_source: "1. 원본 경로 (읽기 전용)",
    clone_lbl_target: "2. 복제 대상 파일",
    btn_pick_source: "원본 선택",
    btn_pick_target: "대상 선택",
    clone_lbl_token: "3. 8자리 대상 확인 토큰",
    clone_hint_token: "[저장장치 목록]의 8자리 토큰 입력",
    btn_lookup_token: "토큰 확인하기",
    clone_chk_wipe_tail: "대상의 남는 뒤쪽 여유 공간(Tail)을 0x00으로 깨끗이 초기화 (체크 해제 시 기존 상태 유지)",
    btn_run_clone: "▶ 복제 및 Read-back 검증 실행",
    progress_clone: "1:1 복제 및 Read-back 무결성 검증 진행 중...",

    devices_title: "연결된 물리 저장장치 목록",
    btn_refresh: "↻ 새로고침",
    devices_desc: "우측의 [이미징 원본으로 선택] 버튼을 누르면 경로를 직접 입력하지 않고 바로 디스크 이미징 화면으로 이동합니다.",
    devices_empty_msg: "표시할 물리 디스크가 없거나 아직 조회 전입니다. (Windows에서 물리 드라이브 조회가 제한될 경우 관리자 권한 실행이 필요할 수 있습니다.)",
    col_dev_path: "장치 경로",
    col_dev_model: "모델명",
    col_dev_size: "용량",
    col_dev_serial: "시리얼",
    col_dev_token: "8자리 확인 토큰",
    col_dev_actions: "빠른 작업",
    serial_none: "없음",
    btn_select_for_acquire: "이미징 원본으로 선택",
    btn_copy_token: "토큰 복사",
    progress_devices: "저장장치 검색 중...",

    verify_title: "감사 로그 & 매니페스트 무결성 검증",
    verify_desc: "감사 로그(.audit.jsonl)와 봉인된 매니페스트(.manifest.json)를 대조해 해시 체인 연결, 1바이트 변조, 중간 삭제, 마지막 줄 절단(Tail Truncation) 여부를 검사합니다.",
    verify_lbl_audit: "1. 감사 로그 (.jsonl)",
    verify_hint_audit: "예: D:\\cases\\recovered\\recover.audit.jsonl",
    btn_pick_audit: "로그 선택",
    verify_lbl_manifest: "2. 매니페스트 (.json)",
    verify_hint_manifest: "예: D:\\cases\\recovered\\recover.manifest.json",
    btn_pick_manifest: "매니페스트 선택",
    verify_lbl_pubkey: "Ed25519 공개키 (선택):",
    verify_hint_pubkey: "전자서명이 포함된 매니페스트일 때만 64자리 Hex 입력",
    btn_run_verify: "▶ 무결성 검증 실행",
    progress_verify: "해시 체인 및 매니페스트 봉인 검증 중...",

    settings_title: "환경 설정 & 다국어 전환",
    settings_desc: "프로그램 표시 및 실행 언어를 한국어·영어·일본어로 즉시 전환하고 기본 작업 정보를 관리합니다.",
    settings_lang_section: "1. 인터페이스 및 실행 언어 (Language / 言語)",
    settings_lang_hint: "언어 버튼을 누르면 메뉴, 각 버튼 우측의 [?] 기능 도움말, 작업 실행 결과 메시지가 선택한 언어로 즉시 변환됩니다.",
    settings_defaults_section: "2. 기본 사건 및 작업자 설정",
    settings_chk_default_verify: "디스크 이미징 시 '쓰기 완료 후 전체 재읽기 검증'을 기본으로 켜기",
    btn_save_settings: "✓ 설정 저장 및 적용",
    btn_reset_settings: "기본값으로 초기화",
    settings_saved_toast: "설정이 저장되어 현재 세션에 적용되었습니다.",
    settings_env_section: "3. 실행 바이너리 무결성 및 법적 범위 고지",

    btn_open_folder: "📂 저장 폴더 열기",
    recovered_list_title: "복구된 파일 목록",
    search_hint: "파일명 또는 경로 검색...",
    filter_all: "전체",
    filter_intact: "완전 복구",
    filter_degraded: "배드섹터/일부절단",
    filter_failed: "TRIM/복구불가",
    col_art_status: "복구 상태",
    col_art_rate: "복구율",
    col_art_name: "파일명",
    col_art_method: "발견 방식",
    col_art_size: "크기",
    col_art_path: "원본 경로",
    chk_show_raw_log: "상세 포렌식 리포트 및 해시 로그 보기",
};

const TEXT_EN: UiText = UiText {
    nav_home: "Home",
    nav_recover: "Recover",
    nav_acquire: "Imaging",
    nav_scan: "Scan",
    nav_clone: "Clone",
    nav_devices: "Devices",
    nav_verify: "Verify",
    nav_settings: "⚙ Settings",
    badge_readonly_guard: "Read-Only Source Protection Active",
    legal_translation_note: Some(
        "Legal Scope Notice: This tool assists technical acquisition, recovery, hashing, and audit logging; legal admissibility depends on lawful collection procedures and the judgment of the competent court.",
    ),

    help_modal_header: "Action Help Guide",
    help_section_what: "What This Action Performs",
    help_section_safety: "Source Safety & Forensic Guarantees",
    help_section_output: "Outputs & Effect",
    help_btn_close: "Close",
    help_tooltip_hint: "Click to view what this action performs",

    home_heading: "Select an Action to Perform",
    home_subheading: "No CLI required—click an action, pick your file, and press Run. Click [?] (Help) at the right end of any button to see exactly what it performs.",
    card_recover_title: "File Recovery & Deleted Data",
    card_recover_badge: "Recommended · One-Click",
    card_recover_desc: "Recover deleted files (FAT32/exFAT/NTFS/ext4) and carve photos, documents, and videos from unallocated space with CSV/SQLite reports.",
    card_acquire_title: "Safe Disk Imaging (Create Copy)",
    card_acquire_badge: "Step 1 · Preserve Source",
    card_acquire_desc: "Read USB drives, SD cards, or disks strictly Read-Only to produce a .dd image, bad-sector Mapfile, and SHA-256/MD5/BLAKE3 proofs.",
    card_scan_title: "Partition & Volume Diagnostics",
    card_scan_badge: "RAW Drive Hunter",
    card_scan_desc: "Cross-check MBR/GPT CRC32 headers, suggest Backup GPT recovery, and hunt for hidden VBR/superblocks on damaged drives.",
    card_clone_title: "Direct Disk Clone (1:1 Copy)",
    card_clone_badge: "8-Char Token Safeguard",
    card_clone_desc: "Clone a source 1:1 onto target media with mandatory 8-character target token confirmation and full Read-back hash verification.",
    card_devices_title: "Connected Storage Devices",
    card_devices_badge: "Inspect Physical Disks",
    card_devices_desc: "View connected physical drives, model names, exact byte capacity, serial numbers, and 8-character confirmation tokens.",
    card_verify_title: "Audit Log & Manifest Verification",
    card_verify_badge: "Tamper & Truncation Check",
    card_verify_desc: "Verify an .audit.jsonl hash chain against its sealed .manifest.json to detect 1-byte edits, deleted lines, or tail truncation.",

    btn_running_busy: "Running Task...",
    case_meta_header: "Case Metadata (Optional · Auto-filled with defaults)",
    label_case_id: "Case ID:",
    label_operator: "Operator:",

    recover_title: "File Recovery & Deleted Data Finder",
    recover_desc: "Select a disk image (.dd/.img) and an output folder, then click [▶ Start Recovery].",
    recover_lbl_input: "1. Source Image File",
    recover_hint_input: "e.g. D:\\cases\\evidence.dd",
    btn_browse_file: "Browse File",
    recover_lbl_outdir: "2. Output Folder",
    recover_hint_outdir: "Empty folder where recovered files and CSV/SQLite reports will be saved",
    btn_browse_folder: "Choose Folder",
    recover_lbl_mapfile: "Mapfile (Optional):",
    recover_hint_mapfile: "Leave blank to auto-load <image>.mapfile.json when present",
    btn_browse_mapfile: "Pick Mapfile",
    recover_chk_carve: "Include 2-stage unallocated space carving (recover JPG/PNG photos, PDF/DOCX/XLSX docs, ZIP, MP4 videos)",
    recover_chk_carve_full: "Force full-disk carving (check if partitions are severely damaged; default scans unallocated space only)",
    recover_chk_reports: "Export artifact catalogs (Excel-compatible CSV · JSONL · SQLite DB) and sealed SHA-256 CaseManifest",
    btn_run_recover: "▶ Start Recovery",
    progress_recover: "Analyzing file systems and streaming recovery/carving...",

    acquire_title: "Safe Disk Imaging (Read-Only Forensic Copy)",
    acquire_desc: "Acquires a .dd image strictly Read-Only. If bad sectors occur, retries in 4 KB/512 B steps and runs a Final Verification Read Pass to seal exact hashes.",
    acquire_lbl_source: "1. Source Device/File",
    acquire_hint_source: "e.g. \\\\.\\PhysicalDrive1 or source image path",
    btn_find_physical_disk: "Find Physical Disk",
    acquire_lbl_output: "2. Output Image (.dd)",
    acquire_hint_output: "Destination path on a different drive (e.g. D:\\cases\\evidence.dd)",
    btn_pick_save_path: "Save As",
    acquire_chk_verify: "Verify entire output image by re-reading after write (Recommended)",
    acquire_chk_split: "Split output image into segments (.001, .002...):",
    acquire_chk_write_blocker: "Hardware Write Blocker attached (recorded in CaseManifest)",
    btn_run_acquire: "▶ Start Imaging",
    progress_acquire: "Running multi-pass forensic imaging and hash sealing...",

    scan_title: "Partition & Damaged Volume Diagnostics",
    scan_desc: "Cross-validates MBR/EBR and Primary/Backup GPT CRC32 headers, and hunts for lost VBR/superblocks (FAT32, exFAT, NTFS, ext4).",
    scan_lbl_input: "Image / Device to Scan:",
    scan_chk_deep: "Deep 512-byte sector scan (check when partition alignment is non-standard or wiped)",
    btn_run_scan: "▶ Run Volume Scan",
    progress_scan: "Scanning partition tables and hunting hidden volumes...",

    clone_title: "Direct Disk Clone (1:1 Copy & Read-back Verification)",
    clone_desc: "Requires an exact 8-character target confirmation token and target capacity >= source size to prevent accidental overwrites.",
    clone_lbl_source: "1. Source Path (Read-Only)",
    clone_lbl_target: "2. Clone Target File",
    btn_pick_source: "Pick Source",
    btn_pick_target: "Pick Target",
    clone_lbl_token: "3. 8-Char Confirm Token",
    clone_hint_token: "Enter 8-char token from [Devices]",
    btn_lookup_token: "Look Up Token",
    clone_chk_wipe_tail: "Zero-wipe remaining trailing space (Tail) on target with 0x00 (leave unchecked to keep untouched)",
    btn_run_clone: "▶ Run Clone & Read-back Verify",
    progress_clone: "Executing 1:1 clone and mandatory Read-back hash verification...",

    devices_title: "Connected Physical Storage Devices",
    btn_refresh: "↻ Refresh",
    devices_desc: "Click [Select for Imaging] on any row to jump directly to Disk Imaging without typing device paths.",
    devices_empty_msg: "No physical drives listed yet. (On Windows, Administrator privileges may be required to enumerate raw physical drives.)",
    col_dev_path: "Device Path",
    col_dev_model: "Model",
    col_dev_size: "Capacity",
    col_dev_serial: "Serial",
    col_dev_token: "8-Char Token",
    col_dev_actions: "Quick Actions",
    serial_none: "None",
    btn_select_for_acquire: "Select for Imaging",
    btn_copy_token: "Copy Token",
    progress_devices: "Scanning connected storage devices...",

    verify_title: "Audit Log & Manifest Integrity Verification",
    verify_desc: "Cross-checks an .audit.jsonl hash chain against its sealed .manifest.json to detect 1-byte edits, missing events, or tail truncation.",
    verify_lbl_audit: "1. Audit Log (.jsonl)",
    verify_hint_audit: "e.g. D:\\cases\\recovered\\recover.audit.jsonl",
    btn_pick_audit: "Pick Log",
    verify_lbl_manifest: "2. Case Manifest (.json)",
    verify_hint_manifest: "e.g. D:\\cases\\recovered\\recover.manifest.json",
    btn_pick_manifest: "Pick Manifest",
    verify_lbl_pubkey: "Ed25519 Public Key (Optional):",
    verify_hint_pubkey: "64-char hex public key (only when manifest is signed)",
    btn_run_verify: "▶ Run Integrity Check",
    progress_verify: "Verifying hash chain continuity and manifest seal...",

    settings_title: "Settings & Language Selection",
    settings_desc: "Switch the UI and job execution language between Korean, English, and Japanese, and manage default case settings.",
    settings_lang_section: "1. Interface & Execution Language (언어 / 言語)",
    settings_lang_hint: "Clicking a language immediately updates all menus, right-end [?] help guides, status badges, and executed job summaries.",
    settings_defaults_section: "2. Default Case & Operator Metadata",
    settings_chk_default_verify: "Enable 'Verify output image after write' by default in Disk Imaging",
    btn_save_settings: "✓ Save & Apply Settings",
    btn_reset_settings: "Reset Defaults",
    settings_saved_toast: "Settings saved and applied to the current session.",
    settings_env_section: "3. Binary Provenance & Legal Scope Notice",

    btn_open_folder: "📂 Open Output Folder",
    recovered_list_title: "Recovered Files",
    search_hint: "Search filename or path...",
    filter_all: "All",
    filter_intact: "Intact Only",
    filter_degraded: "Bad Sector / Truncated",
    filter_failed: "TRIM / Failed",
    col_art_status: "Status",
    col_art_rate: "Coverage",
    col_art_name: "File Name",
    col_art_method: "Discovery",
    col_art_size: "Size",
    col_art_path: "Original Path",
    chk_show_raw_log: "Show detailed forensic report & hash log",
};

const TEXT_JA: UiText = UiText {
    nav_home: "ホーム",
    nav_recover: "ファイル復元",
    nav_acquire: "イメージ作成",
    nav_scan: "ボリューム診断",
    nav_clone: "ディスク複製",
    nav_devices: "デバイス一覧",
    nav_verify: "整合性検証",
    nav_settings: "⚙ 設定",
    badge_readonly_guard: "元データ書き込み遮断（Read-Only保護）",
    legal_translation_note: Some(
        "法的範囲の告知：本ツールは技術的な複製・復元およびハッシュ・監査ログ記録を補助するものであり、法的証拠能力は収集手続の適法性および管轄裁判所の判断に従います。",
    ),

    help_modal_header: "機能ガイド（ヘルプ）",
    help_section_what: "実行される処理内容",
    help_section_safety: "元データ保護・安全規則",
    help_section_output: "出力ファイル・実行結果",
    help_btn_close: "閉じる",
    help_tooltip_hint: "クリックすると詳しい機能説明を表示します",

    home_heading: "実行したい作業を選択してください",
    home_subheading: "コマンド入力は不要です。やりたい作業を選んで実行するだけで完了します。各ボタン右端の［?］（ヘルプ）を押すと処理内容を詳しく確認できます。",
    card_recover_title: "ファイル復元 & 削除データ検索",
    card_recover_badge: "推奨 · ワンクリック復元",
    card_recover_desc: "削除ファイル（FAT32/exFAT/NTFS/ext4）や未割当領域の写真・文書・動画を自動検出して復元し、CSV/SQLite一覧を作成します。",
    card_acquire_title: "安全なディスクイメージ作成",
    card_acquire_badge: "証拠保全の第1歩",
    card_acquire_desc: "USB・SDカード・ディスクを読み取り専用で読み取り、安全な.ddコピー、不良セクタマップ、ハッシュ証明を生成します。",
    card_scan_title: "パーティション & 破損ボリューム診断",
    card_scan_badge: "RAWドライブ探索",
    card_scan_desc: "パーティション情報が消えたり開けないドライブから、バックアップGPTや隠しファイルシステム（VBR/スーパーブロック）を検出します。",
    card_clone_title: "ディスク直接複製（1:1クローン）",
    card_clone_badge: "8桁トークン安全装置",
    card_clone_desc: "元データを別ストレージへ直接複製し、8桁確認トークン照合と書き込み後の全体Read-backハッシュ検証を必須実行します。",
    card_devices_title: "接続デバイス一覧",
    card_devices_badge: "物理ディスク確認",
    card_devices_desc: "PCに接続されたディスクのデバイスパスのほか、モデル名、実容量、シリアル番号、8桁確認トークンを一覧表示します。",
    card_verify_title: "監査ログ & 証拠整合性検証",
    card_verify_badge: "改ざん・末尾切断検知",
    card_verify_desc: "生成された監査ログ（.audit.jsonl）とマニフェスト（.manifest.json）を照合し、1文字の改ざんや末尾行削除を検知します。",

    btn_running_busy: "処理を実行中...",
    case_meta_header: "案件記録情報（任意 · 既定値が自動入力されます）",
    label_case_id: "案件番号 (Case ID):",
    label_operator: "担当者 (Operator):",

    recover_title: "ファイル復元 & 削除データ検索",
    recover_desc: "ディスクイメージ（.dd/.img）と保存先フォルダを選択し、［▶ 復元を開始する］を押してください。",
    recover_lbl_input: "1. 元イメージファイル",
    recover_hint_input: "例: D:\\cases\\evidence.dd",
    btn_browse_file: "ファイル選択",
    recover_lbl_outdir: "2. 保存先フォルダ",
    recover_hint_outdir: "復元ファイルとCSV/SQLiteレポートを保存する空フォルダ",
    btn_browse_folder: "フォルダ選択",
    recover_lbl_mapfile: "マップファイル（任意）:",
    recover_hint_mapfile: "空欄でも <イメージ>.mapfile.json があれば自動的に読み込みます",
    btn_browse_mapfile: "マップ選択",
    recover_chk_carve: "未割当領域の精密カービングを含める（ファイルシステム記録が消えた写真JPG/PNG、文書PDF/DOCX/XLSX、動画MP4を追加復元）",
    recover_chk_carve_full: "全領域を強制カービング（パーティションが完全に破損している場合にチェック · 既定は重複防止のため未割当領域のみ）",
    recover_chk_reports: "復元ファイル一覧表（Excel対応CSV · JSONL · SQLite DB）およびハッシュマニフェストを自動生成",
    btn_run_recover: "▶ 復元を開始する",
    progress_recover: "ファイルシステム解析およびストリーミング復元・カービングを実行中...",

    acquire_title: "安全なディスクイメージ作成（読み取り専用コピー）",
    acquire_desc: "元ドライブやイメージを読み取り専用で読み取り.ddコピーを作成します。不良セクタ検出時は2次精密再試行後に最終検証パスで正確なハッシュを確定します。",
    acquire_lbl_source: "1. 入力元デバイス/ファイル",
    acquire_hint_source: "例: \\\\.\\PhysicalDrive1 または元イメージのパス",
    btn_find_physical_disk: "物理ディスクを探す",
    acquire_lbl_output: "2. 保存先イメージ (.dd)",
    acquire_hint_output: "入力元とは別ドライブの保存パス（例: D:\\cases\\evidence.dd）",
    btn_pick_save_path: "保存先を指定",
    acquire_chk_verify: "書き込み完了後に出力イメージ全体の再読込検証を実行（推奨）",
    acquire_chk_split: "分割イメージ（.001, .002...）に分けて保存:",
    acquire_chk_write_blocker: "ハードウェア書き込み防止装置（Write Blocker）接続済み（マニフェスト記録用）",
    btn_run_acquire: "▶ イメージ作成を開始",
    progress_acquire: "マルチパス・ディスクイメージングおよびハッシュ計算を実行中...",

    scan_title: "パーティション & 破損ボリューム診断",
    scan_desc: "MBR/EBR、主・バックアップGPTのCRC32交差検証および消去されたパーティションのVBR/スーパーブロック（FAT32, exFAT, NTFS, ext4）を探索します。",
    scan_lbl_input: "診断するイメージ/デバイス:",
    scan_chk_deep: "512バイト全セクタ精密ディープスキャン（非標準アライメントや完全初期化された場合にチェック）",
    btn_run_scan: "▶ ボリューム診断を実行",
    progress_scan: "パーティションテーブルおよび隠しボリュームをスキャン中...",

    clone_title: "ディスク直接複製（1:1クローン & Read-back検証）",
    clone_desc: "誤って別の対象を上書きしないよう、8桁の対象確認トークンが一致し、対象容量が元以上の場合にのみ実行されます。",
    clone_lbl_source: "1. 複製元パス（読み取り専用）",
    clone_lbl_target: "2. 複製先ファイル",
    btn_pick_source: "複製元を選択",
    btn_pick_target: "複製先を選択",
    clone_lbl_token: "3. 8桁の対象確認トークン",
    clone_hint_token: "［デバイス一覧］の8桁トークンを入力",
    btn_lookup_token: "トークンを確認",
    clone_chk_wipe_tail: "複製先の末尾の余白領域（Tail）を0x00で消去する（未チェック時は既存状態を維持）",
    btn_run_clone: "▶ 複製およびRead-back検証を実行",
    progress_clone: "1:1クローンおよびRead-back整合性検証を実行中...",

    devices_title: "接続されている物理ストレージ一覧",
    btn_refresh: "↻ 更新",
    devices_desc: "右側の［イメージ作成元に選択］ボタンを押すと、パスを手入力せずにそのままイメージ作成画面へ移動します。",
    devices_empty_msg: "表示できる物理ディスクがないか、まだ取得されていません。（Windowsで物理ドライブ取得が制限される場合は管理者権限での実行が必要な場合があります。）",
    col_dev_path: "デバイスパス",
    col_dev_model: "モデル名",
    col_dev_size: "容量",
    col_dev_serial: "シリアル",
    col_dev_token: "8桁確認トークン",
    col_dev_actions: "クイック操作",
    serial_none: "なし",
    btn_select_for_acquire: "イメージ作成元に選択",
    btn_copy_token: "トークンをコピー",
    progress_devices: "接続ストレージを検索中...",

    verify_title: "監査ログ & マニフェスト整合性検証",
    verify_desc: "監査ログ（.audit.jsonl）と封印マニフェスト（.manifest.json）を照合し、ハッシュ連鎖、1バイト改ざん、途中削除、末尾行切断（Tail Truncation）を検査します。",
    verify_lbl_audit: "1. 監査ログ (.jsonl)",
    verify_hint_audit: "例: D:\\cases\\recovered\\recover.audit.jsonl",
    btn_pick_audit: "ログを選択",
    verify_lbl_manifest: "2. マニフェスト (.json)",
    verify_hint_manifest: "例: D:\\cases\\recovered\\recover.manifest.json",
    btn_pick_manifest: "マニフェスト選択",
    verify_lbl_pubkey: "Ed25519 公開鍵（任意）:",
    verify_hint_pubkey: "電子署名付きマニフェストの場合のみ64桁Hexを入力",
    btn_run_verify: "▶ 整合性検証を実行",
    progress_verify: "ハッシュチェーンおよびマニフェスト封印を検証中...",

    settings_title: "環境設定 & 言語切り替え",
    settings_desc: "画面表示およびジョブ実行言語を韓国語・英語・日本語に即座に切り替え、既定の案件情報を管理します。",
    settings_lang_section: "1. 表示および実行言語 (Language / 언어)",
    settings_lang_hint: "言語ボタンを押すと、メニュー、各ボタン右端の［?］機能ヘルプ、ステータスバッジ、処理完了メッセージが即座に切り替わります。",
    settings_defaults_section: "2. 既定の案件・担当者設定",
    settings_chk_default_verify: "イメージ作成時に「書き込み完了後の全体再読込検証」を既定でオンにする",
    btn_save_settings: "✓ 設定を保存して適用",
    btn_reset_settings: "初期値にリセット",
    settings_saved_toast: "設定を保存し、現在のセッションに適用しました。",
    settings_env_section: "3. 実行バイナリ証明 & 法的範囲の告知",

    btn_open_folder: "📂 保存フォルダを開く",
    recovered_list_title: "復元されたファイル一覧",
    search_hint: "ファイル名またはパスを検索...",
    filter_all: "すべて",
    filter_intact: "完全復元",
    filter_degraded: "不良セクタ/一部切断",
    filter_failed: "TRIM/復元不可",
    col_art_status: "復元状態",
    col_art_rate: "復元率",
    col_art_name: "ファイル名",
    col_art_method: "検出方式",
    col_art_size: "サイズ",
    col_art_path: "元のパス",
    chk_show_raw_log: "詳細なフォレンジックレポートとハッシュログを表示",
};

pub const fn ui_text(lang: UiLanguage) -> &'static UiText {
    match lang {
        UiLanguage::Korean => &TEXT_KO,
        UiLanguage::English => &TEXT_EN,
        UiLanguage::Japanese => &TEXT_JA,
    }
}
