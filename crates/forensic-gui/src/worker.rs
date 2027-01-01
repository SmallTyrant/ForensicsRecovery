use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

use forensic_cli::{execute_cli, Cli, CliCarveScope, Commands};
use forensic_core::{restore_original_tree, ArtifactRecord, RestoreTreeOptions};
use forensic_io::{compute_target_fingerprint_token, enumerate_raw_disks, RawDiskInfo};

use crate::i18n::UiLanguage;
use crate::quick_recovery::{
    enumerate_quick_disks, recover_selected_items_with_options, scan_recently_deleted_with_cancel,
    QuickDeletedItem, QuickDiskChoice, QuickItemRecoveryResult, QuickRecoverOptions,
    QuickScanResult, QuickSourceKind,
};

/// Discovered physical device row displayed in the GUI device selector & list view.
#[derive(Debug, Clone)]
pub struct GuiDeviceRow {
    pub info: RawDiskInfo,
    pub confirm_token: String,
}

/// Background job request dispatched when the user clicks an execute button in the GUI.
#[derive(Debug, Clone)]
pub enum GuiJobRequest {
    ListDevices,
    Acquire {
        source: PathBuf,
        output: PathBuf,
        split_mb: Option<u64>,
        verify_after_write: bool,
        write_blocker_used: bool,
        case_id: String,
        operator: String,
        signing_key_file: Option<PathBuf>,
    },
    Scan {
        input: PathBuf,
        deep_sector_scan: bool,
    },
    Recover {
        input: PathBuf,
        mapfile: Option<PathBuf>,
        output_dir: PathBuf,
        carve: bool,
        carve_full_disk: bool,
        export_reports: bool,
        case_id: String,
        operator: String,
        signing_key_file: Option<PathBuf>,
    },
    Clone {
        source: PathBuf,
        target: PathBuf,
        confirm_token: String,
        wipe_tail: bool,
        case_id: String,
        operator: String,
        signing_key_file: Option<PathBuf>,
    },
    VerifyAudit {
        audit_log: PathBuf,
        manifest: PathBuf,
        pubkey: Option<String>,
        tsr: Option<PathBuf>,
        tsa_ca: Option<PathBuf>,
    },
    RestoreTree {
        artifacts_csv: PathBuf,
        restore_dir: PathBuf,
        include_partial: bool,
    },
}

/// Structured result returned from the background worker thread back to the UI.
#[derive(Debug)]
pub struct GuiJobOutcome {
    pub title: String,
    pub success: bool,
    pub headline: String,
    pub detail_log: String,
    pub openable_folder: Option<PathBuf>,
    pub devices: Vec<GuiDeviceRow>,
    pub recovered_artifacts: Vec<ArtifactRecord>,
}

/// Executes `request` synchronously (invoked inside a background worker thread)
/// and formats outcome titles and headlines in `lang` (`Korean`, `English`, or `Japanese`).
pub fn execute_gui_job(request: GuiJobRequest, lang: UiLanguage) -> GuiJobOutcome {
    match request {
        GuiJobRequest::ListDevices => {
            let title = match lang {
                UiLanguage::Korean => "연결된 저장장치 조회",
                UiLanguage::English => "Storage Device Scan",
                UiLanguage::Japanese => "接続デバイス検索",
            };
            match enumerate_raw_disks() {
                Ok(disks) => {
                    let rows: Vec<GuiDeviceRow> = disks
                        .into_iter()
                        .map(|d| {
                            let token = compute_target_fingerprint_token(&d.to_target_identity());
                            GuiDeviceRow {
                                info: d,
                                confirm_token: token,
                            }
                        })
                        .collect();
                    let count = rows.len();
                    let cli_text = execute_cli(
                        Cli {
                            command: Commands::ListDevices,
                        },
                        vec![String::from("forensic-gui"), String::from("list-devices")],
                    )
                    .unwrap_or_default();

                    let headline = match lang {
                        UiLanguage::Korean => {
                            format!("총 {count}개의 물리 저장장치를 감지했습니다.")
                        }
                        UiLanguage::English => {
                            format!("Detected {count} physical storage device(s).")
                        }
                        UiLanguage::Japanese => {
                            format!("合計 {count} 台の物理ストレージデバイスを検出しました。")
                        }
                    };

                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: cli_text,
                        openable_folder: None,
                        devices: rows,
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("저장장치 조회 실패: {err}"),
                        UiLanguage::English => format!("Failed to list storage devices: {err}"),
                        UiLanguage::Japanese => format!("デバイスの取得に失敗しました: {err}"),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::Acquire {
            source,
            output,
            split_mb,
            verify_after_write,
            write_blocker_used,
            case_id,
            operator,
            signing_key_file,
        } => {
            let title = match lang {
                UiLanguage::Korean => "안전 디스크 이미징",
                UiLanguage::English => "Safe Disk Imaging",
                UiLanguage::Japanese => "安全なディスクイメージ作成",
            };
            let split_bytes = split_mb
                .filter(|&mb| mb > 0)
                .map(|mb| mb.saturating_mul(1024 * 1024));
            let out_folder = output.parent().map(PathBuf::from);
            let cmd = Commands::Acquire {
                source,
                output: output.clone(),
                split_bytes,
                verify_after_write,
                operator,
                case_id,
                evidence_id: String::from("EVID-001"),
                write_blocker_used,
                signing_key_file,
            };
            match execute_cli(
                Cli { command: cmd },
                vec![String::from("forensic-gui"), String::from("acquire")],
            ) {
                Ok(report) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!(
                            "이미징 및 해시·매니페스트 봉인이 완료되었습니다 ({})",
                            output.display()
                        ),
                        UiLanguage::English => format!(
                            "Forensic imaging and hash/manifest sealing completed ({})",
                            output.display()
                        ),
                        UiLanguage::Japanese => format!(
                            "イメージ作成およびハッシュ・マニフェスト封印が完了しました ({})",
                            output.display()
                        ),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: report,
                        openable_folder: out_folder,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("이미징 중단: {err}"),
                        UiLanguage::English => format!("Imaging aborted: {err}"),
                        UiLanguage::Japanese => format!("イメージ作成が中断されました: {err}"),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::Scan {
            input,
            deep_sector_scan,
        } => {
            let title = match lang {
                UiLanguage::Korean => "파티션 & 손상 볼륨 진단",
                UiLanguage::English => "Partition & Volume Diagnostics",
                UiLanguage::Japanese => "パーティション & ボリューム診断",
            };
            let cmd = Commands::Scan {
                input,
                deep_sector_scan,
            };
            match execute_cli(
                Cli { command: cmd },
                vec![String::from("forensic-gui"), String::from("scan")],
            ) {
                Ok(report) => {
                    let headline = match lang {
                        UiLanguage::Korean => {
                            String::from("파티션 및 파일 시스템 정밀 스캔이 완료되었습니다.")
                        }
                        UiLanguage::English => {
                            String::from("Partition and hidden file-system scan completed.")
                        }
                        UiLanguage::Japanese => String::from(
                            "パーティションおよびファイルシステムの精密スキャンが完了しました。",
                        ),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: report,
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("스캔 실패: {err}"),
                        UiLanguage::English => format!("Scan failed: {err}"),
                        UiLanguage::Japanese => format!("スキャンに失敗しました: {err}"),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::Recover {
            input,
            mapfile,
            output_dir,
            carve,
            carve_full_disk,
            export_reports,
            case_id,
            operator,
            signing_key_file,
        } => {
            let title = match lang {
                UiLanguage::Korean => "파일 복구 & 카빙",
                UiLanguage::English => "File Recovery & Carving",
                UiLanguage::Japanese => "ファイル復元 & カービング",
            };
            let jsonl_internal = output_dir.join("artifacts.jsonl");
            let export_csv = if export_reports {
                Some(output_dir.join("artifacts.csv"))
            } else {
                None
            };
            let export_sqlite = if export_reports {
                Some(output_dir.join("artifacts.sqlite"))
            } else {
                None
            };
            let carve_scope = if carve_full_disk {
                CliCarveScope::Full
            } else {
                CliCarveScope::Unallocated
            };

            let cmd = Commands::Recover {
                input,
                mapfile,
                output_dir: output_dir.clone(),
                carve,
                carve_scope,
                export_csv,
                export_jsonl: Some(jsonl_internal.clone()),
                export_sqlite,
                operator,
                case_id,
                evidence_id: String::from("EVID-001"),
                signing_key_file,
            };

            match execute_cli(
                Cli { command: cmd },
                vec![String::from("forensic-gui"), String::from("recover")],
            ) {
                Ok(report) => {
                    let mut parsed_records = Vec::new();
                    if let Ok(content) = fs::read_to_string(&jsonl_internal) {
                        for line in content.lines() {
                            if let Ok(rec) = serde_json::from_str::<ArtifactRecord>(line) {
                                parsed_records.push(rec);
                            }
                        }
                    }
                    let count = parsed_records.len();
                    let headline = match lang {
                        UiLanguage::Korean => format!(
                            "총 {count}개의 파일/아티팩트 복구 및 무결성 봉인이 완료되었습니다."
                        ),
                        UiLanguage::English => format!(
                            "Recovered {count} file(s)/artifact(s) and sealed integrity manifest."
                        ),
                        UiLanguage::Japanese => format!(
                            "合計 {count} 件のファイル/アーティファクト復元と整合性封印が完了しました。"
                        ),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: report,
                        openable_folder: Some(output_dir),
                        devices: Vec::new(),
                        recovered_artifacts: parsed_records,
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("복구 실패: {err}"),
                        UiLanguage::English => format!("Recovery failed: {err}"),
                        UiLanguage::Japanese => format!("復元に失敗しました: {err}"),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::Clone {
            source,
            target,
            confirm_token,
            wipe_tail,
            case_id,
            operator,
            signing_key_file,
        } => {
            let title = match lang {
                UiLanguage::Korean => "디스크 직접 복제",
                UiLanguage::English => "Direct Disk Clone",
                UiLanguage::Japanese => "ディスク直接複製",
            };
            let meta_dir = target.parent().map(|p| p.join("clone_metadata"));
            let cmd = Commands::Clone {
                source,
                target,
                confirm_target_id: confirm_token,
                operator,
                case_id,
                evidence_id: String::from("EVID-CLONE-001"),
                metadata_dir: meta_dir.clone(),
                wipe_tail,
                signing_key_file,
            };
            match execute_cli(
                Cli { command: cmd },
                vec![String::from("forensic-gui"), String::from("clone")],
            ) {
                Ok(report) => {
                    let headline = match lang {
                        UiLanguage::Korean => {
                            String::from("복제 및 Read-back 해시 대조 검증을 통과했습니다.")
                        }
                        UiLanguage::English => {
                            String::from("1:1 clone and Read-back hash verification passed.")
                        }
                        UiLanguage::Japanese => {
                            String::from("1:1複製およびRead-backハッシュ照合検証に合格しました。")
                        }
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: report,
                        openable_folder: meta_dir,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("복제 차단/실패: {err}"),
                        UiLanguage::English => format!("Clone blocked/failed: {err}"),
                        UiLanguage::Japanese => {
                            format!("複製が遮断または失敗しました: {err}")
                        }
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::VerifyAudit {
            audit_log,
            manifest,
            pubkey,
            tsr,
            tsa_ca,
        } => {
            let title = match lang {
                UiLanguage::Korean => "감사 로그 무결성 검증",
                UiLanguage::English => "Audit Integrity Verification",
                UiLanguage::Japanese => "監査ログ整合性検証",
            };
            let clean_pk = pubkey
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let used_external_pubkey = clean_pk.is_some();
            let cmd = Commands::VerifyAudit {
                audit_log,
                manifest,
                pubkey: clean_pk,
                tsr,
                tsa_ca,
            };
            match execute_cli(
                Cli { command: cmd },
                vec![String::from("forensic-gui"), String::from("verify-audit")],
            ) {
                Ok(report) => {
                    let embedded_only_warn =
                        !used_external_pubkey && report.contains("EMBEDDED_MANIFEST_PUBKEY_ONLY");
                    let headline = match (lang, embedded_only_warn) {
                        (UiLanguage::Korean, false) => String::from(
                            "검증 통과: 외부 신뢰 공개키 서명·해시 체인·디스크 실물 파일 변조가 없습니다.",
                        ),
                        (UiLanguage::Korean, true) => String::from(
                            "검증 통과 (주의: 공개키 미지정 — 매니페스트 내장 키로만 대조됨, 별도 보관된 신뢰 공개키 입력 권장)",
                        ),
                        (UiLanguage::English, false) => String::from(
                            "Verification PASSED: External trusted public key, hash chain, and sealed disk files match.",
                        ),
                        (UiLanguage::English, true) => String::from(
                            "Verification PASSED (Warning: verified with manifest-embedded key only — provide trusted external pubkey).",
                        ),
                        (UiLanguage::Japanese, false) => String::from(
                            "検証合格：外部信頼公開鍵の署名・ハッシュチェーン・実ファイルに改ざんはありません。",
                        ),
                        (UiLanguage::Japanese, true) => String::from(
                            "検証合格（注意：公開鍵未指定のためマニフェスト内蔵鍵のみで照合 — 別途保管の信頼公開鍵の入力を推奨）",
                        ),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: true,
                        headline,
                        detail_log: report,
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => {
                            format!("무결성 검증 실패 (변조 또는 불일치 탐지): {err}")
                        }
                        UiLanguage::English => {
                            format!("Integrity verification FAILED (tampering or mismatch): {err}")
                        }
                        UiLanguage::Japanese => {
                            format!("整合性検証に失敗しました（改ざんまたは不一致を検知）: {err}")
                        }
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }

        GuiJobRequest::RestoreTree {
            artifacts_csv,
            restore_dir,
            include_partial,
        } => {
            let title = match lang {
                UiLanguage::Korean => "원래 폴더 구조로 별도 복사",
                UiLanguage::English => "Copy to Original Folder Tree",
                UiLanguage::Japanese => "元のフォルダ構造で別コピー",
            };
            let opts = RestoreTreeOptions { include_partial };
            match restore_original_tree(&artifacts_csv, &restore_dir, &opts, None, |_, _| {}) {
                Ok(summary) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!(
                            "복사 완료: 총 {}개 (부분 복구 {}개 포함) · 제외 {}개 · 실패 {}개 — 원본 증적(recovered/)은 변경되지 않았습니다.",
                            summary.copied_count,
                            summary.partial_count,
                            summary.skipped_count,
                            summary.failed_count
                        ),
                        UiLanguage::English => format!(
                            "Copy complete: {} copied ({} partial included) · {} skipped · {} failed — original evidence (recovered/) untouched.",
                            summary.copied_count,
                            summary.partial_count,
                            summary.skipped_count,
                            summary.failed_count
                        ),
                        UiLanguage::Japanese => format!(
                            "コピー完了：合計 {} 件（部分復元 {} 件含む）・除外 {} 件・失敗 {} 件 — 元の証拠（recovered/）は未変更です。",
                            summary.copied_count,
                            summary.partial_count,
                            summary.skipped_count,
                            summary.failed_count
                        ),
                    };
                    let detail_log = format!(
                        "Source CSV: {}\nTarget Restore Dir: {}\nInclude Partial: {}\nCopied: {}\nPartial Included: {}\nSkipped (Filtered): {}\nFailed: {}\nOriginal Evidence Mutated: false (Copy-Only)",
                        artifacts_csv.display(),
                        summary.restore_dir.display(),
                        include_partial,
                        summary.copied_count,
                        summary.partial_count,
                        summary.skipped_count,
                        summary.failed_count
                    );
                    GuiJobOutcome {
                        title: String::from(title),
                        success: summary.failed_count == 0,
                        headline,
                        detail_log,
                        openable_folder: Some(summary.restore_dir),
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
                Err(err) => {
                    let headline = match lang {
                        UiLanguage::Korean => format!("별도 복사 차단/실패: {err}"),
                        UiLanguage::English => format!("Folder tree copy blocked/failed: {err}"),
                        UiLanguage::Japanese => format!("別コピーが遮断または失敗しました: {err}"),
                    };
                    GuiJobOutcome {
                        title: String::from(title),
                        success: false,
                        headline,
                        detail_log: err.to_string(),
                        openable_folder: None,
                        devices: Vec::new(),
                        recovered_artifacts: Vec::new(),
                    }
                }
            }
        }
    }
}

/// Asynchronous messages for Standard (Quick) / Full-Image Selective Recovery mode.
#[derive(Debug)]
pub enum QuickWorkerEvent {
    DisksEnumerated(Vec<QuickDiskChoice>),
    ScanFinished(Result<QuickScanResult, String>),
    RecoverFinished {
        outcome: GuiJobOutcome,
        item_results: BTreeMap<String, QuickItemRecoveryResult>,
    },
}

pub fn run_quick_list_disks() -> QuickWorkerEvent {
    QuickWorkerEvent::DisksEnumerated(enumerate_quick_disks())
}

pub fn run_quick_scan_deleted(
    source: QuickSourceKind,
    include_active_files: bool,
    cancel_flag: Option<&AtomicBool>,
) -> QuickWorkerEvent {
    QuickWorkerEvent::ScanFinished(scan_recently_deleted_with_cancel(
        &source,
        include_active_files,
        cancel_flag,
    ))
}

pub fn run_quick_recover_selected(
    items: Vec<QuickDeletedItem>,
    output_dir: PathBuf,
    options: QuickRecoverOptions,
    lang: UiLanguage,
    cancel_flag: Option<&AtomicBool>,
) -> QuickWorkerEvent {
    let title = match lang {
        UiLanguage::Korean => "선택 복구 및 해시 검증",
        UiLanguage::English => "Selective Recovery & Hash Check",
        UiLanguage::Japanese => "選択復元・ハッシュ検証",
    };

    match recover_selected_items_with_options(&items, &output_dir, &options, cancel_flag) {
        Ok(summary) => {
            let headline = match lang {
                UiLanguage::Korean => format!(
                    "해시 일치 {}개 · 해시 변경/주의 {}개 · 복구 실패 {}개 (총 {} 바이트)",
                    summary.matched_count,
                    summary.mismatch_or_degraded_count,
                    summary.failed_count,
                    summary.total_recovered_bytes
                ),
                UiLanguage::English => format!(
                    "Hash Matched: {} · Hash Changed/Partial: {} · Failed: {} ({} bytes)",
                    summary.matched_count,
                    summary.mismatch_or_degraded_count,
                    summary.failed_count,
                    summary.total_recovered_bytes
                ),
                UiLanguage::Japanese => format!(
                    "ハッシュ一致 {} 件・変更/一部破損 {} 件・復元失敗 {} 件（合計 {} バイト）",
                    summary.matched_count,
                    summary.mismatch_or_degraded_count,
                    summary.failed_count,
                    summary.total_recovered_bytes
                ),
            };
            QuickWorkerEvent::RecoverFinished {
                outcome: GuiJobOutcome {
                    title: String::from(title),
                    success: summary.failed_count == 0 && summary.mismatch_or_degraded_count == 0,
                    headline,
                    detail_log: summary.detail_log,
                    openable_folder: Some(summary.output_dir),
                    devices: Vec::new(),
                    recovered_artifacts: summary.artifacts,
                },
                item_results: summary.item_results,
            }
        }
        Err(err) => {
            let headline = match lang {
                UiLanguage::Korean => format!("선택 복구 실패: {err}"),
                UiLanguage::English => format!("Selected recovery failed: {err}"),
                UiLanguage::Japanese => format!("選択復元に失敗しました: {err}"),
            };
            QuickWorkerEvent::RecoverFinished {
                outcome: GuiJobOutcome {
                    title: String::from(title),
                    success: false,
                    headline,
                    detail_log: err,
                    openable_folder: None,
                    devices: Vec::new(),
                    recovered_artifacts: Vec::new(),
                },
                item_results: BTreeMap::new(),
            }
        }
    }
}
