#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arboard::Clipboard;
use eframe::egui::{
    self, Align, Align2, CollapsingHeader, Color32, ComboBox, CornerRadius, FontFamily, FontId,
    Frame, Id, Key, Label, LayerId, Layout, Margin, Order, ProgressBar, RichText, ScrollArea,
    Stroke, StrokeKind, TextEdit, TopBottomPanel, Vec2, ViewportBuilder,
};
use hasher::algo::HashAlgorithm;
use hasher::batch::{
    BatchTargetRef, SaveHashOutcome, bounded_parallel_workers, build_folder_hash_filename,
    build_single_hash_filename, canonical_path_key, checksum_manifest_filename,
    common_batch_directory, format_batch_hash_manifest, format_checksums_manifest,
    format_single_checksum_txt, format_single_hash_file_content, hash_file_dialog_extensions,
    is_dedicated_checksum_extension, is_text_or_checksum_extension, natural_cmp,
    plan_manifest_assignments_best, scan_folder_for_batch, should_warn_large_parallel_batch,
    write_hash_file_with_fallback,
};
use hasher::digest::{
    MAX_HASH_FILE_BYTES, ParsedDigest, parse_best_digest_from_file, parse_digest_entries_from_file,
    parse_digest_entries_from_str, parse_digest_str,
};
use hasher::verify::{VerifyReport, compute_only, verify_target};
use rfd::FileDialog;

const BYTES_PER_MIB: f64 = 1024.0 * 1024.0;

fn main() -> eframe::Result {
    let native_options = eframe::NativeOptions {
        viewport: ViewportBuilder::default()
            .with_title("Hasher - File Hash Verifier")
            .with_inner_size([880.0, 620.0])
            .with_min_inner_size([640.0, 440.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Hasher",
        native_options,
        Box::new(|cc| Ok(Box::new(HasherApp::new(cc)))),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    SingleFile,
    BatchCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AlgorithmChoice {
    Auto,
    Specific(HashAlgorithm),
}

impl AlgorithmChoice {
    fn dropdown_options() -> impl Iterator<Item = Self> {
        std::iter::once(Self::Auto).chain(
            HashAlgorithm::picker_order()
                .iter()
                .copied()
                .map(Self::Specific),
        )
    }

    fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto (by length)",
            Self::Specific(algo) => algo.as_str(),
        }
    }

    fn to_override(self) -> Option<HashAlgorithm> {
        match self {
            Self::Auto => None,
            Self::Specific(algo) => Some(algo),
        }
    }

    fn compute_algorithm(self) -> HashAlgorithm {
        match self {
            Self::Auto => HashAlgorithm::DEFAULT_COMPUTE_ALGORITHM,
            Self::Specific(algo) => algo,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum StartupMode {
    #[default]
    Normal,
    Verify,
    GetHash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SingleSaveMode {
    CustomHashFile,
    ChecksumTxt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchExportMode {
    CustomHashFile,
    ChecksumsTxt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JobFinishAction {
    None,
    SaveHash(SingleSaveMode),
    CopyHash,
}

enum JobMode {
    Verify(ParsedDigest),
    ComputeOnly(HashAlgorithm),
}

struct RunningJob {
    bytes_read: Arc<AtomicU64>,
    total_bytes: u64,
    cancel_flag: Arc<AtomicBool>,
    started_at: Instant,
    receiver: Receiver<Result<VerifyReport, String>>,
    finish_action: JobFinishAction,
}

enum AppOutcome {
    Report(VerifyReport),
    Error(String),
}

#[derive(Debug, Clone)]
struct SingleSavePayload {
    primary_path: PathBuf,
    fallback_txt_path: PathBuf,
    content: String,
    forced_fallback_reason: Option<String>,
    primary_ext: Option<&'static str>,
}

enum PendingSingleSave {
    MismatchConfirm(SingleSavePayload),
    OverwriteConfirm(SingleSavePayload),
}

#[derive(Debug, Clone)]
enum SaveNotice {
    Saved {
        path: PathBuf,
    },
    FallbackWarning {
        path: PathBuf,
        reason: String,
        content: String,
        suggested_dir: Option<PathBuf>,
        suggested_name: String,
        primary_ext: Option<&'static str>,
    },
    Failed {
        message: String,
        content: String,
        suggested_dir: Option<PathBuf>,
        suggested_name: String,
        primary_ext: Option<&'static str>,
    },
}

enum BatchRowState {
    Idle,
    Queued,
    Running {
        bytes_read: Arc<AtomicU64>,
        total_bytes: u64,
        started_at: Instant,
    },
    Finished(VerifyReport),
    Cancelled,
    Error(String),
}

struct BatchRow {
    id: u64,
    path: PathBuf,
    canonical_key: PathBuf,
    relative_label: String,
    size_bytes: u64,
    expected_input: String,
    algo_choice: AlgorithmChoice,
    state: BatchRowState,
}

enum BatchTaskKind {
    Verify(ParsedDigest),
    ComputeOnly(HashAlgorithm),
}

struct BatchTask {
    row_id: u64,
    path: PathBuf,
    kind: BatchTaskKind,
    total_bytes: u64,
}

enum BatchWorkerMsg {
    Started {
        row_id: u64,
        bytes_read: Arc<AtomicU64>,
        total_bytes: u64,
        started_at: Instant,
    },
    Finished {
        row_id: u64,
        result: Result<VerifyReport, String>,
    },
    AllDone,
}

struct BatchRun {
    cancel_flag: Arc<AtomicBool>,
    receiver: Receiver<BatchWorkerMsg>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BatchRunPurpose {
    CheckAll,
    SaveHashes(BatchExportMode),
    CreateSha256Checksums,
}

enum PendingBatchConfirm {
    MissingHashes {
        missing_count: usize,
        filled_count: usize,
    },
    LargeParallelBatch {
        file_count: usize,
        total_bytes: u64,
        purpose: BatchRunPurpose,
    },
}

#[derive(Debug, Clone)]
struct BatchExportEntry {
    path: PathBuf,
    algo: HashAlgorithm,
    hex: String,
}

#[derive(Debug, Clone)]
struct BatchSavePayload {
    mode: BatchExportMode,
    entries: Vec<BatchExportEntry>,
    base_dir: Option<PathBuf>,
    uniform_algo: Option<HashAlgorithm>,
    forced_fallback_reason: Option<String>,
}

enum PendingBatchSave {
    QualityWarning {
        payload: BatchSavePayload,
        mismatch_count: usize,
        incomplete_count: usize,
    },
    OverwriteConfirm {
        payload: BatchSavePayload,
        primary_path: PathBuf,
        fallback_txt_path: PathBuf,
    },
}

struct BatchState {
    folder_input: String,
    last_imported_folder: Option<PathBuf>,
    include_subfolders: bool,
    auto_save_checksums: bool,
    loaded_manifest_keys: HashSet<PathBuf>,
    rows: Vec<BatchRow>,
    next_row_id: u64,
    running: Option<BatchRun>,
    pending_export: Option<BatchExportMode>,
    pending_confirm: Option<PendingBatchConfirm>,
    pending_save: Option<PendingBatchSave>,
    save_notice: Option<SaveNotice>,
    info_message: Option<String>,
    error_message: Option<String>,
}

impl Default for BatchState {
    fn default() -> Self {
        Self {
            folder_input: String::new(),
            last_imported_folder: None,
            include_subfolders: false,
            auto_save_checksums: true,
            loaded_manifest_keys: HashSet::new(),
            rows: Vec::new(),
            next_row_id: 0,
            running: None,
            pending_export: None,
            pending_confirm: None,
            pending_save: None,
            save_notice: None,
            info_message: None,
            error_message: None,
        }
    }
}

struct HasherApp {
    active_tab: ActiveTab,
    startup_mode: StartupMode,
    file_path: String,
    expected_input: String,
    algo_choice: AlgorithmChoice,
    auto_save_checksum: bool,
    loaded_hash_file: Option<PathBuf>,
    running: Option<RunningJob>,
    outcome: Option<AppOutcome>,
    pending_single_save: Option<PendingSingleSave>,
    single_save_notice: Option<SaveNotice>,
    info_message: Option<String>,
    copied_until: Option<Instant>,
    cached_target_size: (String, Option<u64>),
    batch: BatchState,
}

impl HasherApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.style_mut(|style| {
            style.spacing.item_spacing = Vec2::new(8.0, 8.0);
        });
        let mut app = Self::from_args(std::env::args().skip(1));
        app.apply_startup_mode(&cc.egui_ctx);
        app
    }

    fn from_args<I>(args: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        let parsed = parse_startup_args(args);
        let mut app = Self {
            active_tab: ActiveTab::SingleFile,
            startup_mode: parsed.mode,
            file_path: String::new(),
            expected_input: String::new(),
            algo_choice: AlgorithmChoice::Auto,
            auto_save_checksum: true,
            loaded_hash_file: None,
            running: None,
            outcome: None,
            pending_single_save: None,
            single_save_notice: None,
            info_message: None,
            copied_until: None,
            cached_target_size: (String::new(), None),
            batch: BatchState::default(),
        };

        let paths: Vec<PathBuf> = parsed.positional_args.iter().map(PathBuf::from).collect();
        let has_dir = paths.iter().any(|p| p.is_dir());
        let non_checksum_count = paths
            .iter()
            .filter(|p| p.is_file() && !is_text_or_checksum_extension(p))
            .count();
        if has_dir || non_checksum_count >= 2 || parsed.positional_args.len() > 2 {
            app.active_tab = ActiveTab::BatchCheck;
            app.import_batch_selection(&paths);
            if let Some(choice) = parsed.algo {
                for row in &mut app.batch.rows {
                    if row.algo_choice == AlgorithmChoice::Auto
                        || parsed.mode == StartupMode::GetHash
                    {
                        row.algo_choice = choice;
                    }
                }
            }
            if let Some(err) = parsed.algo_error {
                app.batch.error_message = Some(err);
            }
            return app;
        }

        let mut iter = parsed.positional_args.into_iter().take(2);
        let first_raw = iter.next();
        let second_raw = iter.next();

        let (file_arg, hash_arg) = match (first_raw, second_raw) {
            (Some(first), Some(second)) => resolve_startup_pair(first, second),
            (Some(first), None) => (first, String::new()),
            (None, _) => (String::new(), String::new()),
        };

        app.file_path = file_arg;
        app.refresh_target_size();
        if let Some(choice) = parsed.algo {
            app.algo_choice = choice;
        }

        if !hash_arg.is_empty() {
            let hash_path = Path::new(&hash_arg);
            if hash_path.is_file() {
                app.load_expected_from_file(hash_path);
            } else {
                app.expected_input = hash_arg;
            }
        }

        if let Some(err) = parsed.algo_error {
            app.outcome = Some(AppOutcome::Error(err));
        }

        app
    }

    fn try_prefill_expected_digest(
        &mut self,
        text: &str,
        explicit_algo: Option<HashAlgorithm>,
    ) -> bool {
        let effective_override = explicit_algo.or_else(|| self.algo_choice.to_override());
        let Ok(parsed) = parse_digest_str(text, effective_override) else {
            return false;
        };
        self.expected_input = parsed.hex;
        if (explicit_algo.is_some() || parsed.explicit_algo)
            && self.algo_choice == AlgorithmChoice::Auto
        {
            self.algo_choice = AlgorithmChoice::Specific(parsed.algorithm);
        }
        true
    }

    fn apply_startup_mode(&mut self, ctx: &egui::Context) {
        match (self.startup_mode, self.active_tab) {
            (StartupMode::Normal, _) => {}
            (StartupMode::Verify, ActiveTab::SingleFile) => {
                if self.outcome.is_some() {
                    return;
                }
                if self.clean_file_path().is_empty() {
                    self.info_message =
                        Some("Select a file and paste an expected hash to verify.".to_owned());
                    return;
                }
                if self.expected_input.trim().is_empty() {
                    match read_clipboard_digest_or_raw(self.algo_choice.to_override()) {
                        Ok((text, explicit_algo))
                            if self.try_prefill_expected_digest(&text, explicit_algo) =>
                        {
                            self.start_verification(ctx);
                        }
                        Ok(_) | Err(_) => {
                            self.info_message = Some(
                                "Clipboard has no valid hash. Paste an expected hash or load a checksum file to verify."
                                    .to_owned(),
                            );
                        }
                    }
                } else {
                    self.start_verification(ctx);
                }
            }
            (StartupMode::GetHash, ActiveTab::SingleFile) => {
                if self.outcome.is_some() {
                    return;
                }
                if self.clean_file_path().is_empty() {
                    self.info_message =
                        Some("Select a file to compute and copy its hash.".to_owned());
                    return;
                }
                let Some((target_path, total_bytes)) = self.validate_single_target_file() else {
                    return;
                };
                let algo = self.algo_choice.compute_algorithm();
                self.launch_single_job(
                    target_path,
                    total_bytes,
                    JobMode::ComputeOnly(algo),
                    JobFinishAction::CopyHash,
                    ctx,
                );
            }
            (StartupMode::Verify, ActiveTab::BatchCheck) => {
                if self.batch.error_message.is_some() || self.batch.rows.is_empty() {
                    return;
                }
                let has_valid_expected = self.batch.rows.iter().any(|row| {
                    let trimmed = row.expected_input.trim();
                    !trimmed.is_empty()
                        && parse_digest_str(trimmed, row.algo_choice.to_override()).is_ok()
                });
                if has_valid_expected {
                    self.proceed_check_all_after_missing_check(ctx);
                }
            }
            (StartupMode::GetHash, ActiveTab::BatchCheck) => {
                if self.batch.error_message.is_some() || self.batch.rows.is_empty() {
                    return;
                }
                self.start_batch_compute_only(ctx);
            }
        }
    }

    fn clean_file_path(&self) -> String {
        strip_surrounding_quotes(&self.file_path)
    }

    fn refresh_target_size(&mut self) {
        let cleaned = self.clean_file_path();
        if cleaned == self.cached_target_size.0 && !cleaned.is_empty() {
            return;
        }
        let size = if cleaned.is_empty() {
            None
        } else {
            std::fs::metadata(&cleaned)
                .ok()
                .filter(std::fs::Metadata::is_file)
                .map(|meta| meta.len())
        };
        self.cached_target_size = (cleaned, size);
    }

    fn set_target_file(&mut self, path: &Path) {
        self.file_path = path.to_string_lossy().into_owned();
        self.loaded_hash_file = None;
        self.outcome = None;
        self.info_message = None;
        self.pending_single_save = None;
        if !matches!(
            self.single_save_notice,
            Some(SaveNotice::FallbackWarning { .. })
        ) {
            self.single_save_notice = None;
        }
        self.refresh_target_size();
    }

    fn load_expected_from_file(&mut self, hash_file: &Path) {
        let cleaned_target = self.clean_file_path();
        let target_opt = (!cleaned_target.is_empty()).then(|| Path::new(&cleaned_target));
        let override_algo = self.algo_choice.to_override();

        match parse_best_digest_from_file(hash_file, target_opt, override_algo) {
            Ok(parsed) => {
                self.expected_input = parsed.hex;
                self.loaded_hash_file = Some(canonical_path_key(hash_file));
                if parsed.explicit_algo && self.algo_choice == AlgorithmChoice::Auto {
                    self.algo_choice = AlgorithmChoice::Specific(parsed.algorithm);
                }
                self.outcome = None;
                self.pending_single_save = None;
                let file_label = hash_file.file_name().map_or_else(
                    || hash_file.display().to_string(),
                    |name| name.to_string_lossy().into_owned(),
                );
                let algo_name = parsed.algorithm.as_str();
                self.info_message = Some(format!("Loaded {algo_name} hash from {file_label}."));
            }
            Err(err) => {
                let file_display = hash_file.display();
                self.info_message = None;
                self.pending_single_save = None;
                self.outcome = Some(AppOutcome::Error(format!(
                    "Could not extract hash from {file_display}: {err}"
                )));
            }
        }
    }

    fn paste_expected_from_clipboard(&mut self) {
        match read_clipboard_digest_or_raw(self.algo_choice.to_override()) {
            Ok((text, explicit_algo)) => {
                self.expected_input = text;
                self.loaded_hash_file = None;
                if let Some(algo) = explicit_algo
                    && self.algo_choice == AlgorithmChoice::Auto
                {
                    self.algo_choice = AlgorithmChoice::Specific(algo);
                }
                self.outcome = None;
                self.pending_single_save = None;
                self.info_message = if self.expected_input.is_empty() {
                    Some("Clipboard text is empty.".to_owned())
                } else if let Some(algo) = explicit_algo {
                    Some(format!("Pasted {} hash from clipboard.", algo.as_str()))
                } else {
                    Some("Pasted hash from clipboard.".to_owned())
                };
            }
            Err(err) => {
                self.info_message = None;
                self.pending_single_save = None;
                self.outcome = Some(AppOutcome::Error(err));
            }
        }
    }

    fn pick_target_file(&mut self) {
        if let Some(path) = FileDialog::new().pick_file() {
            self.set_target_file(&path);
        }
    }

    fn pick_hash_file(&mut self) {
        let exts = hash_file_dialog_extensions();
        let picked = FileDialog::new()
            .add_filter("Checksum / Text Files", &exts)
            .add_filter("All Files", &["*"])
            .pick_file();

        if let Some(path) = picked {
            self.load_expected_from_file(&path);
        }
    }

    fn validate_single_target_file(&mut self) -> Option<(PathBuf, u64)> {
        let cleaned = self.clean_file_path();
        if cleaned.is_empty() {
            self.outcome = Some(AppOutcome::Error(
                "Select or enter a target file path first.".to_owned(),
            ));
            return None;
        }

        let target_path = PathBuf::from(&cleaned);
        let total_bytes = match std::fs::metadata(&target_path) {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => {
                self.outcome = Some(AppOutcome::Error(
                    "Selected path is not a regular file.".to_owned(),
                ));
                return None;
            }
            Err(err) => {
                self.outcome = Some(AppOutcome::Error(format!("Cannot access file: {err}")));
                return None;
            }
        };
        self.cached_target_size = (cleaned, Some(total_bytes));
        Some((target_path, total_bytes))
    }

    fn launch_single_job(
        &mut self,
        target_path: PathBuf,
        total_bytes: u64,
        mode: JobMode,
        finish_action: JobFinishAction,
        ctx: &egui::Context,
    ) {
        let bytes_read = Arc::new(AtomicU64::new(0));
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel::<Result<VerifyReport, String>>();

        let worker_ctx = ctx.clone();
        let worker_bytes = Arc::clone(&bytes_read);
        let worker_cancel = Arc::clone(&cancel_flag);

        std::thread::spawn(move || {
            let mut on_chunk = |_read: u64, _total: u64| {
                worker_ctx.request_repaint();
            };
            let result = match mode {
                JobMode::Verify(expected) => verify_target(
                    &target_path,
                    &expected,
                    Some(&worker_bytes),
                    Some(&worker_cancel),
                    Some(&mut on_chunk),
                ),
                JobMode::ComputeOnly(algo) => compute_only(
                    &target_path,
                    algo,
                    Some(&worker_bytes),
                    Some(&worker_cancel),
                    Some(&mut on_chunk),
                ),
            };
            let mapped = result.map_err(|err| err.to_string());
            let _ = sender.send(mapped);
            worker_ctx.request_repaint();
        });

        self.outcome = None;
        self.info_message = None;
        self.pending_single_save = None;
        if !matches!(
            self.single_save_notice,
            Some(SaveNotice::FallbackWarning { .. })
        ) {
            self.single_save_notice = None;
        }
        self.running = Some(RunningJob {
            bytes_read,
            total_bytes,
            cancel_flag,
            started_at: Instant::now(),
            receiver,
            finish_action,
        });
    }

    fn start_verification(&mut self, ctx: &egui::Context) {
        let Some((target_path, total_bytes)) = self.validate_single_target_file() else {
            return;
        };

        let trimmed_expected = self.expected_input.trim();
        let mode = if trimmed_expected.is_empty() {
            JobMode::ComputeOnly(self.algo_choice.compute_algorithm())
        } else {
            match parse_digest_str(trimmed_expected, self.algo_choice.to_override()) {
                Ok(parsed) => JobMode::Verify(parsed),
                Err(err) => {
                    self.outcome = Some(AppOutcome::Error(format!("Invalid expected hash: {err}")));
                    return;
                }
            }
        };

        self.launch_single_job(target_path, total_bytes, mode, JobFinishAction::None, ctx);
    }

    fn resolve_single_save_algorithm(&self) -> HashAlgorithm {
        if let Some(algo) = self.algo_choice.to_override() {
            return algo;
        }
        let trimmed = self.expected_input.trim();
        if !trimmed.is_empty()
            && let Ok(parsed) = parse_digest_str(trimmed, None)
        {
            return parsed.algorithm;
        }
        self.algo_choice.compute_algorithm()
    }

    fn request_save_single_hash(&mut self, mode: SingleSaveMode, ctx: &egui::Context) {
        if self.running.is_some() {
            return;
        }
        self.pending_single_save = None;
        let Some((target_path, total_bytes)) = self.validate_single_target_file() else {
            return;
        };

        let target_algo = self.resolve_single_save_algorithm();
        let fresh_report = match &self.outcome {
            Some(AppOutcome::Report(report))
                if canonical_path_key(Path::new(&report.file))
                    == canonical_path_key(&target_path)
                    && HashAlgorithm::from_alias(&report.algorithm) == Some(target_algo) =>
            {
                Some(report.clone())
            }
            _ => None,
        };

        if let Some(report) = fresh_report {
            self.begin_single_save_from_report(&report, mode, false);
        } else {
            self.launch_single_job(
                target_path,
                total_bytes,
                JobMode::ComputeOnly(target_algo),
                JobFinishAction::SaveHash(mode),
                ctx,
            );
        }
    }

    fn begin_single_save_from_report(
        &mut self,
        report: &VerifyReport,
        mode: SingleSaveMode,
        is_auto: bool,
    ) {
        let target_file = PathBuf::from(&report.file);
        let parent = target_file
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let algo_opt = HashAlgorithm::from_alias(&report.algorithm);

        if is_auto && report.expected.is_some() && !report.identical {
            return;
        }

        let basename = target_file.file_name().map_or_else(
            || "file".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );

        let payload = match mode {
            SingleSaveMode::CustomHashFile => {
                let primary_path = parent.join(build_single_hash_filename(&target_file, algo_opt));
                let fallback_txt_path = parent.join(build_single_hash_filename(&target_file, None));
                let content = algo_opt.map_or_else(
                    || format!("{}  {basename}\n", report.actual.trim()),
                    |algo| format_single_hash_file_content(&target_file, algo, &report.actual),
                );
                let forced_fallback_reason = algo_opt.is_none().then(|| {
                    format!(
                        "Unrecognized algorithm '{}'; saved .txt fallback.",
                        report.algorithm
                    )
                });
                let primary_ext = algo_opt.as_ref().map(HashAlgorithm::cli_name);
                SingleSavePayload {
                    primary_path,
                    fallback_txt_path,
                    content,
                    forced_fallback_reason,
                    primary_ext,
                }
            }
            SingleSaveMode::ChecksumTxt => {
                let checksum_path = parent.join("checksum.txt");
                if is_auto
                    && self
                        .loaded_hash_file
                        .as_ref()
                        .is_some_and(|loaded| *loaded == canonical_path_key(&checksum_path))
                {
                    self.info_message = Some(
                        "Skipped auto-save checksum.txt (loaded as verification source)."
                            .to_owned(),
                    );
                    return;
                }
                let content = algo_opt.map_or_else(
                    || format!("{}  {basename}\n", report.actual.trim()),
                    |algo| format_single_checksum_txt(&target_file, algo, &report.actual),
                );
                SingleSavePayload {
                    primary_path: checksum_path.clone(),
                    fallback_txt_path: checksum_path,
                    content,
                    forced_fallback_reason: None,
                    primary_ext: None,
                }
            }
        };

        if !is_auto && report.expected.is_some() && !report.identical {
            self.pending_single_save = Some(PendingSingleSave::MismatchConfirm(payload));
        } else {
            self.confirm_or_write_single_save(payload);
        }
    }

    fn confirm_or_write_single_save(&mut self, payload: SingleSavePayload) {
        let effective = if payload.forced_fallback_reason.is_some() {
            &payload.fallback_txt_path
        } else {
            &payload.primary_path
        };
        if effective.is_file() {
            self.pending_single_save = Some(PendingSingleSave::OverwriteConfirm(payload));
        } else {
            self.execute_single_save(payload);
        }
    }

    fn execute_single_save(&mut self, payload: SingleSavePayload) {
        let outcome = write_hash_file_with_fallback(
            &payload.primary_path,
            &payload.fallback_txt_path,
            &payload.content,
            payload.forced_fallback_reason,
        );
        let suggested_dir = payload
            .primary_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);
        let suggested_name = payload.fallback_txt_path.file_name().map_or_else(
            || "filehash.txt".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        self.single_save_notice = Some(outcome_to_save_notice(
            outcome,
            payload.content,
            suggested_dir,
            suggested_name,
            payload.primary_ext,
        ));
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let Some(ref job) = self.running else {
            return;
        };

        match job.receiver.try_recv() {
            Ok(Ok(report)) => {
                let finish_action = job.finish_action;
                self.running = None;
                self.outcome = Some(AppOutcome::Report(report.clone()));
                match finish_action {
                    JobFinishAction::None => {
                        if self.auto_save_checksum {
                            self.begin_single_save_from_report(
                                &report,
                                SingleSaveMode::ChecksumTxt,
                                true,
                            );
                        }
                    }
                    JobFinishAction::SaveHash(mode) => {
                        self.begin_single_save_from_report(&report, mode, false);
                    }
                    JobFinishAction::CopyHash => {
                        self.copy_to_clipboard(&report.actual);
                        if self.auto_save_checksum {
                            self.begin_single_save_from_report(
                                &report,
                                SingleSaveMode::ChecksumTxt,
                                true,
                            );
                        }
                    }
                }
            }
            Ok(Err(err_msg)) => {
                let was_cancelled = job.cancel_flag.load(Ordering::Relaxed);
                self.running = None;
                let message = if was_cancelled {
                    "Verification cancelled.".to_owned()
                } else {
                    err_msg
                };
                self.outcome = Some(AppOutcome::Error(message));
            }
            Err(TryRecvError::Disconnected) => {
                self.running = None;
                self.outcome = Some(AppOutcome::Error(
                    "Background hashing thread terminated unexpectedly.".to_owned(),
                ));
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped = ctx.input(|input| input.raw.dropped_files.clone());
        if dropped.is_empty() {
            return;
        }

        if self.running.is_some() || self.batch.running.is_some() {
            let msg = "Cancel the current operation before dropping new files.".to_owned();
            if self.active_tab == ActiveTab::BatchCheck {
                self.batch.info_message = Some(msg);
            } else {
                self.info_message = Some(msg);
            }
            return;
        }

        let paths: Vec<PathBuf> = dropped.into_iter().filter_map(|file| file.path).collect();
        if paths.is_empty() {
            return;
        }

        let has_dir = paths.iter().any(|p| p.is_dir());
        let non_checksum_count = paths
            .iter()
            .filter(|p| p.is_file() && !is_text_or_checksum_extension(p))
            .count();

        if self.active_tab == ActiveTab::BatchCheck
            || has_dir
            || non_checksum_count >= 2
            || paths.len() > 2
        {
            self.active_tab = ActiveTab::BatchCheck;
            self.import_batch_selection(&paths);
            return;
        }

        if paths.len() >= 2 {
            let first = &paths[0];
            let second = &paths[1];
            if is_small_regular_file(first)
                && is_text_or_checksum_extension(first)
                && !is_text_or_checksum_extension(second)
            {
                self.set_target_file(second);
                self.load_expected_from_file(first);
            } else {
                self.set_target_file(first);
                if is_small_regular_file(second) && is_text_or_checksum_extension(second) {
                    self.load_expected_from_file(second);
                }
            }
            return;
        }

        let dropped_path = &paths[0];
        let has_target = !self.file_path.trim().is_empty();
        if has_target
            && is_small_regular_file(dropped_path)
            && is_dedicated_checksum_extension(dropped_path)
        {
            self.load_expected_from_file(dropped_path);
        } else {
            self.set_target_file(dropped_path);
        }
    }

    fn copy_to_clipboard(&mut self, text: &str) {
        match Clipboard::new().and_then(|mut clipboard| clipboard.set_text(text.to_owned())) {
            Ok(()) => {
                self.copied_until = Some(Instant::now() + Duration::from_secs(2));
                let msg = "Copied hash to clipboard.".to_owned();
                if self.active_tab == ActiveTab::BatchCheck {
                    self.batch.info_message = Some(msg);
                } else {
                    self.info_message = Some(msg);
                }
            }
            Err(err) => {
                let msg = format!("Clipboard copy failed: {err}");
                if self.active_tab == ActiveTab::BatchCheck {
                    self.batch.error_message = Some(msg);
                } else {
                    self.info_message = Some(msg);
                }
            }
        }
    }

    fn import_batch_paths(&mut self, paths: &[PathBuf], base_dir: Option<&Path>) -> (usize, usize) {
        let mut seen: HashSet<PathBuf> = self
            .batch
            .rows
            .iter()
            .map(|row| row.canonical_key.clone())
            .collect();
        let mut added = 0usize;
        let mut skipped_dups = 0usize;

        for path in paths {
            let Ok(meta) = std::fs::metadata(path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let key = canonical_path_key(path);
            if !seen.insert(key.clone()) {
                skipped_dups += 1;
                continue;
            }

            let relative_label = base_dir
                .and_then(|root| path.strip_prefix(root).ok())
                .map_or_else(
                    || {
                        path.file_name().map_or_else(
                            || path.display().to_string(),
                            |name| name.to_string_lossy().into_owned(),
                        )
                    },
                    |rel| rel.to_string_lossy().into_owned(),
                );

            self.batch.next_row_id += 1;
            self.batch.rows.push(BatchRow {
                id: self.batch.next_row_id,
                path: path.clone(),
                canonical_key: key,
                relative_label,
                size_bytes: meta.len(),
                expected_input: String::new(),
                algo_choice: AlgorithmChoice::Auto,
                state: BatchRowState::Idle,
            });
            added += 1;
        }

        (added, skipped_dups)
    }

    fn import_batch_folder(&mut self, dir: &Path) {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;
        self.batch.loaded_manifest_keys.clear();
        self.batch.error_message = None;
        self.batch.folder_input = dir.display().to_string();

        match scan_folder_for_batch(dir, self.batch.include_subfolders) {
            Ok(scan) => {
                let (added, dups) = self.import_batch_paths(&scan.target_files, Some(dir));
                let row_paths: Vec<&Path> =
                    self.batch.rows.iter().map(|r| r.path.as_path()).collect();
                self.batch.last_imported_folder =
                    common_batch_directory(Some(dir), &row_paths).map(|_| dir.to_path_buf());
                let mut note = format!("Added {added} file(s) from {}", dir.display());
                if dups > 0 {
                    let _ = write!(note, " ({dups} already listed)");
                }
                note.push('.');

                if scan.checksum_files.len() == 1 {
                    let cs_path = &scan.checksum_files[0];
                    if let Ok(entries) = parse_digest_entries_from_file(cs_path, None) {
                        self.batch
                            .loaded_manifest_keys
                            .insert(canonical_path_key(cs_path));
                        let label = cs_path.file_name().map_or_else(
                            || cs_path.display().to_string(),
                            |n| n.to_string_lossy().into_owned(),
                        );
                        let summary = self.apply_batch_entries(&entries, &label);
                        self.batch.info_message = Some(format!("{note} {summary}"));
                        return;
                    }
                } else if scan.checksum_files.len() > 1 {
                    let _ = write!(
                        note,
                        " Found {} .txt/checksum files; click Load .txt... to choose one.",
                        scan.checksum_files.len()
                    );
                }

                self.batch.info_message = Some(note);
            }
            Err(err) => {
                self.batch.error_message = Some(format!("Failed to scan folder: {err}"));
            }
        }
    }

    fn import_batch_selection(&mut self, paths: &[PathBuf]) {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;
        self.batch.error_message = None;

        let mut dirs = Vec::new();
        let mut target_files = Vec::new();
        let mut checksum_files = Vec::new();

        for path in paths {
            if path.is_dir() {
                dirs.push(path.clone());
            } else if path.is_file() {
                if is_text_or_checksum_extension(path) {
                    checksum_files.push(path.clone());
                } else {
                    target_files.push(path.clone());
                }
            }
        }

        target_files.sort_by(|a, b| {
            let na = a.file_name().unwrap_or_default().to_string_lossy();
            let nb = b.file_name().unwrap_or_default().to_string_lossy();
            natural_cmp(&na, &nb)
        });

        let mut messages = Vec::new();
        for dir in dirs {
            self.import_batch_folder(&dir);
            if let Some(msg) = self.batch.info_message.take() {
                messages.push(msg);
            }
        }

        if !target_files.is_empty() {
            let (added, dups) = self.import_batch_paths(&target_files, None);
            let mut msg = format!("Added {added} file(s).");
            if dups > 0 {
                msg = format!("Added {added} file(s) ({dups} already listed).");
            }
            messages.push(msg);
        }

        let row_paths: Vec<&Path> = self.batch.rows.iter().map(|r| r.path.as_path()).collect();
        self.batch.last_imported_folder =
            common_batch_directory(self.batch.last_imported_folder.as_deref(), &row_paths);

        for cs_path in checksum_files {
            self.load_batch_hashes_from_file(&cs_path);
            if let Some(msg) = self.batch.info_message.take() {
                messages.push(msg);
            }
        }

        if !messages.is_empty() {
            self.batch.info_message = Some(messages.join(" "));
        }
    }

    fn apply_batch_entries(
        &mut self,
        entries: &[(Option<String>, ParsedDigest)],
        source_label: &str,
    ) -> String {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        if self.batch.rows.is_empty() {
            let msg = format!(
                "Loaded {} hash entry(s) from {source_label}, but no target files are imported yet.",
                entries.len()
            );
            self.batch.error_message = Some(msg.clone());
            return msg;
        }

        let plan = {
            let targets: Vec<BatchTargetRef<'_>> = self
                .batch
                .rows
                .iter()
                .map(|row| BatchTargetRef {
                    path: &row.path,
                    relative_label: &row.relative_label,
                })
                .collect();
            plan_manifest_assignments_best(&targets, entries)
        };

        for (idx, parsed) in &plan.assignments {
            if let Some(row) = self.batch.rows.get_mut(*idx) {
                row.expected_input.clone_from(&parsed.hex);
                row.algo_choice = if parsed.explicit_algo {
                    AlgorithmChoice::Specific(parsed.algorithm)
                } else {
                    AlgorithmChoice::Auto
                };
                row.state = BatchRowState::Idle;
            }
        }

        let filled_total = self
            .batch
            .rows
            .iter()
            .filter(|r| !r.expected_input.trim().is_empty())
            .count();
        let remaining_blank = self.batch.rows.len().saturating_sub(filled_total);

        let mut summary = format!(
            "Auto-filled {} hash(es) from {source_label} ({} matched by path, {} positional).",
            plan.assignments.len(),
            plan.matched_by_path,
            plan.matched_positionally
        );
        if plan.conflicted_rows > 0 {
            let _ = write!(
                summary,
                " {} row(s) skipped due to conflicting digests for the same algorithm.",
                plan.conflicted_rows
            );
        }
        if plan.unmatched_entries > 0 {
            let _ = write!(
                summary,
                " {} extra/unmatched entry(s) ignored.",
                plan.unmatched_entries
            );
        }
        if remaining_blank > 0 {
            let _ = write!(summary, " {remaining_blank} row(s) still need hashes.");
        }

        self.batch.error_message = None;
        self.batch.info_message = Some(summary.clone());
        summary
    }

    fn load_batch_hashes_from_file(&mut self, path: &Path) {
        let label = path.file_name().map_or_else(
            || path.display().to_string(),
            |name| name.to_string_lossy().into_owned(),
        );
        match parse_digest_entries_from_file(path, None) {
            Ok(entries) => {
                self.batch
                    .loaded_manifest_keys
                    .insert(canonical_path_key(path));
                self.apply_batch_entries(&entries, &label);
            }
            Err(err) => {
                self.batch.error_message =
                    Some(format!("Could not load hashes from {label}: {err}"));
            }
        }
    }

    fn paste_batch_hash_list(&mut self) {
        self.batch.pending_confirm = None;
        match Clipboard::new().and_then(|mut cb| cb.get_text()) {
            Ok(text) => {
                let entries = parse_digest_entries_from_str(&text, None);
                if entries.is_empty() {
                    self.batch.error_message =
                        Some("Clipboard does not contain any valid hash lines.".to_owned());
                } else {
                    self.apply_batch_entries(&entries, "clipboard");
                }
            }
            Err(err) => {
                self.batch.error_message = Some(format!("Clipboard read failed: {err}"));
            }
        }
    }

    fn paste_into_batch_row(&mut self, row_id: u64) {
        let Some(row) = self.batch.rows.iter_mut().find(|r| r.id == row_id) else {
            return;
        };
        match read_clipboard_digest_or_raw(row.algo_choice.to_override()) {
            Ok((text, explicit_algo)) => {
                if text.is_empty() {
                    self.batch.info_message = Some("Clipboard text is empty.".to_owned());
                    return;
                }
                row.expected_input = text;
                if let Some(algo) = explicit_algo
                    && row.algo_choice == AlgorithmChoice::Auto
                {
                    row.algo_choice = AlgorithmChoice::Specific(algo);
                }
                row.state = BatchRowState::Idle;
                self.batch.pending_confirm = None;
                self.batch.pending_save = None;
                self.batch.error_message = None;
            }
            Err(err) => {
                self.batch.error_message = Some(err);
            }
        }
    }

    fn pick_batch_folder(&mut self) {
        if let Some(dir) = FileDialog::new().pick_folder() {
            self.import_batch_folder(&dir);
        }
    }

    fn pick_batch_files(&mut self) {
        if let Some(paths) = FileDialog::new().pick_files() {
            self.import_batch_selection(&paths);
        }
    }

    fn pick_batch_hash_file(&mut self) {
        let exts = hash_file_dialog_extensions();
        if let Some(path) = FileDialog::new()
            .add_filter("Checksum / Text Files", &exts)
            .add_filter("All Files", &["*"])
            .pick_file()
        {
            self.load_batch_hashes_from_file(&path);
        }
    }

    fn start_single_batch_row(&mut self, row_id: u64, ctx: &egui::Context) {
        if self.batch.running.is_some() {
            return;
        }
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;
        self.batch.error_message = None;

        let Some(row) = self.batch.rows.iter_mut().find(|r| r.id == row_id) else {
            return;
        };
        let trimmed = row.expected_input.trim();
        if trimmed.is_empty() {
            row.state = BatchRowState::Error("Enter an expected hash first.".to_owned());
            return;
        }
        let parsed = match parse_digest_str(trimmed, row.algo_choice.to_override()) {
            Ok(p) => p,
            Err(err) => {
                row.state = BatchRowState::Error(format!("Invalid expected hash: {err}"));
                return;
            }
        };
        let total_bytes = match std::fs::metadata(&row.path) {
            Ok(meta) if meta.is_file() => {
                row.size_bytes = meta.len();
                meta.len()
            }
            Ok(_) => {
                row.state = BatchRowState::Error("Target path is not a regular file.".to_owned());
                return;
            }
            Err(err) => {
                row.state = BatchRowState::Error(format!("Cannot access file: {err}"));
                return;
            }
        };

        row.state = BatchRowState::Queued;
        let task = BatchTask {
            row_id: row.id,
            path: row.path.clone(),
            kind: BatchTaskKind::Verify(parsed),
            total_bytes,
        };
        self.launch_batch_tasks(vec![task], 1, ctx);
    }

    fn batch_primary_button_label(&self) -> std::borrow::Cow<'static, str> {
        let has_expected_hash = self
            .batch
            .rows
            .iter()
            .any(|row| !row.expected_input.trim().is_empty());
        if !self.batch.rows.is_empty() && !has_expected_hash {
            std::borrow::Cow::Owned(format!(
                "Create {}",
                checksum_manifest_filename(self.batch.rows.len())
            ))
        } else {
            std::borrow::Cow::Borrowed("Check All")
        }
    }

    fn request_check_all(&mut self, ctx: &egui::Context) {
        if self.batch.running.is_some() || self.batch.rows.is_empty() {
            return;
        }
        self.batch.error_message = None;
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;

        let filled_count = self
            .batch
            .rows
            .iter()
            .filter(|r| !r.expected_input.trim().is_empty())
            .count();
        if filled_count == 0 {
            self.request_create_batch_checksums_txt(ctx);
            return;
        }

        let missing_count = self.batch.rows.len().saturating_sub(filled_count);
        if missing_count > 0 {
            self.batch.pending_confirm = Some(PendingBatchConfirm::MissingHashes {
                missing_count,
                filled_count,
            });
            return;
        }

        self.proceed_check_all_after_missing_check(ctx);
    }

    fn request_create_batch_checksums_txt(&mut self, ctx: &egui::Context) {
        if self.batch.running.is_some() || self.batch.rows.is_empty() {
            return;
        }
        self.batch.error_message = None;
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;

        let (runnable_count, total_bytes) = self
            .batch
            .rows
            .iter()
            .filter(|r| {
                let trimmed = r.expected_input.trim();
                trimmed.is_empty() || parse_digest_str(trimmed, r.algo_choice.to_override()).is_ok()
            })
            .fold((0usize, 0u64), |(cnt, sum), r| {
                let bytes = std::fs::metadata(&r.path).map_or(r.size_bytes, |m| m.len());
                (cnt + 1, sum.saturating_add(bytes))
            });

        if should_warn_large_parallel_batch(runnable_count, total_bytes) {
            self.batch.pending_confirm = Some(PendingBatchConfirm::LargeParallelBatch {
                file_count: runnable_count,
                total_bytes,
                purpose: BatchRunPurpose::CreateSha256Checksums,
            });
            return;
        }

        let workers = bounded_parallel_workers(total_bytes);
        self.execute_create_batch_checksums_txt(workers, ctx);
    }

    fn execute_create_batch_checksums_txt(&mut self, max_workers: usize, ctx: &egui::Context) {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.error_message = None;
        let mut tasks = Vec::new();

        for row in &mut self.batch.rows {
            let trimmed = row.expected_input.trim();
            let Some(kind) = (if trimmed.is_empty() {
                Some(BatchTaskKind::ComputeOnly(HashAlgorithm::Sha256))
            } else {
                match parse_digest_str(trimmed, row.algo_choice.to_override()) {
                    Ok(parsed) => Some(BatchTaskKind::Verify(parsed)),
                    Err(err) => {
                        row.state = BatchRowState::Error(format!("Invalid expected hash: {err}"));
                        None
                    }
                }
            }) else {
                continue;
            };

            if let Some(task) = build_batch_task(row, kind) {
                tasks.push(task);
            }
        }

        if tasks.is_empty() {
            self.batch.pending_export = None;
            self.batch.error_message = Some("No valid rows are ready to hash.".to_owned());
            return;
        }

        self.batch.pending_export = Some(BatchExportMode::ChecksumsTxt);
        self.launch_batch_tasks(tasks, max_workers, ctx);
    }

    fn proceed_check_all_after_missing_check(&mut self, ctx: &egui::Context) {
        self.batch.pending_confirm = None;
        let (file_count, total_bytes) = self
            .batch
            .rows
            .iter()
            .filter(|r| !r.expected_input.trim().is_empty())
            .fold((0usize, 0u64), |(cnt, sum), r| {
                let bytes = std::fs::metadata(&r.path).map_or(r.size_bytes, |m| m.len());
                (cnt + 1, sum.saturating_add(bytes))
            });

        if should_warn_large_parallel_batch(file_count, total_bytes) {
            self.batch.pending_confirm = Some(PendingBatchConfirm::LargeParallelBatch {
                file_count,
                total_bytes,
                purpose: BatchRunPurpose::CheckAll,
            });
            return;
        }

        let workers = bounded_parallel_workers(total_bytes);
        self.execute_check_all(workers, ctx);
    }

    fn execute_check_all(&mut self, max_workers: usize, ctx: &egui::Context) {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;
        self.batch.error_message = None;
        let mut tasks = Vec::new();

        for row in &mut self.batch.rows {
            let trimmed = row.expected_input.trim();
            if trimmed.is_empty() {
                if !matches!(row.state, BatchRowState::Finished(_)) {
                    row.state = BatchRowState::Idle;
                }
                continue;
            }

            let Some(parsed) = (match parse_digest_str(trimmed, row.algo_choice.to_override()) {
                Ok(p) => Some(p),
                Err(err) => {
                    row.state = BatchRowState::Error(format!("Invalid expected hash: {err}"));
                    None
                }
            }) else {
                continue;
            };

            if let Some(task) = build_batch_task(row, BatchTaskKind::Verify(parsed)) {
                tasks.push(task);
            }
        }

        if tasks.is_empty() {
            if self.batch.error_message.is_none() {
                self.batch.error_message = Some("No valid rows are ready to verify.".to_owned());
            }
            return;
        }

        self.launch_batch_tasks(tasks, max_workers, ctx);
    }

    fn start_batch_compute_only(&mut self, ctx: &egui::Context) {
        if self.batch.running.is_some() || self.batch.rows.is_empty() {
            return;
        }
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.pending_export = None;
        self.batch.error_message = None;

        let mut tasks = Vec::new();
        let mut total_bytes = 0u64;
        for row in &mut self.batch.rows {
            let algo = row.algo_choice.compute_algorithm();
            if let Some(task) = build_batch_task(row, BatchTaskKind::ComputeOnly(algo)) {
                total_bytes = total_bytes.saturating_add(task.total_bytes);
                tasks.push(task);
            }
        }

        if tasks.is_empty() {
            return;
        }

        let workers = bounded_parallel_workers(total_bytes);
        self.launch_batch_tasks(tasks, workers, ctx);
    }

    fn request_save_batch(&mut self, mode: BatchExportMode, ctx: &egui::Context) {
        if self.batch.running.is_some() || self.batch.rows.is_empty() {
            return;
        }
        self.batch.error_message = None;
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;

        let (runnable_count, total_bytes) = self
            .batch
            .rows
            .iter()
            .filter(|r| !matches!(r.state, BatchRowState::Finished(_)))
            .filter(|r| {
                let trimmed = r.expected_input.trim();
                trimmed.is_empty() || parse_digest_str(trimmed, r.algo_choice.to_override()).is_ok()
            })
            .fold((0usize, 0u64), |(cnt, sum), r| {
                let bytes = std::fs::metadata(&r.path).map_or(r.size_bytes, |m| m.len());
                (cnt + 1, sum.saturating_add(bytes))
            });

        if runnable_count == 0 {
            self.begin_batch_save_from_rows(mode, false);
            return;
        }

        if should_warn_large_parallel_batch(runnable_count, total_bytes) {
            self.batch.pending_confirm = Some(PendingBatchConfirm::LargeParallelBatch {
                file_count: runnable_count,
                total_bytes,
                purpose: BatchRunPurpose::SaveHashes(mode),
            });
            return;
        }

        let workers = bounded_parallel_workers(total_bytes);
        self.execute_batch_compute_for_save(mode, workers, ctx);
    }

    fn execute_batch_compute_for_save(
        &mut self,
        mode: BatchExportMode,
        max_workers: usize,
        ctx: &egui::Context,
    ) {
        self.batch.pending_confirm = None;
        self.batch.pending_save = None;
        self.batch.error_message = None;
        let mut tasks = Vec::new();

        for row in &mut self.batch.rows {
            if matches!(row.state, BatchRowState::Finished(_)) {
                continue;
            }
            let trimmed = row.expected_input.trim();
            let Some(kind) = (if trimmed.is_empty() {
                Some(BatchTaskKind::ComputeOnly(
                    row.algo_choice.compute_algorithm(),
                ))
            } else {
                match parse_digest_str(trimmed, row.algo_choice.to_override()) {
                    Ok(parsed) => Some(BatchTaskKind::Verify(parsed)),
                    Err(err) => {
                        row.state = BatchRowState::Error(format!("Invalid expected hash: {err}"));
                        None
                    }
                }
            }) else {
                continue;
            };

            if let Some(task) = build_batch_task(row, kind) {
                tasks.push(task);
            }
        }

        if tasks.is_empty() {
            self.batch.pending_export = None;
            self.begin_batch_save_from_rows(mode, false);
            return;
        }

        self.batch.pending_export = Some(mode);
        self.launch_batch_tasks(tasks, max_workers, ctx);
    }

    fn begin_batch_save_from_rows(&mut self, mode: BatchExportMode, is_auto: bool) {
        let mut entries = Vec::new();
        let mut mismatch_count = 0usize;
        let mut incomplete_count = 0usize;

        for row in &self.batch.rows {
            match &row.state {
                BatchRowState::Finished(report) => {
                    if let Some(algo) = HashAlgorithm::from_alias(&report.algorithm) {
                        if report.expected.is_some() && !report.identical {
                            mismatch_count += 1;
                        }
                        entries.push(BatchExportEntry {
                            path: row.path.clone(),
                            algo,
                            hex: report.actual.clone(),
                        });
                    } else {
                        incomplete_count += 1;
                    }
                }
                _ => incomplete_count += 1,
            }
        }

        if entries.is_empty() {
            if !is_auto {
                self.batch.error_message =
                    Some("No completed file hashes are available to save.".to_owned());
            }
            return;
        }

        if is_auto && (mismatch_count > 0 || incomplete_count > 0) {
            return;
        }

        let (uniform_algo, forced_fallback_reason) = match mode {
            BatchExportMode::CustomHashFile => {
                let first_algo = entries[0].algo;
                if entries.iter().all(|entry| entry.algo == first_algo) {
                    (Some(first_algo), None)
                } else {
                    (
                        None,
                        Some(
                            "Mixed algorithms detected across exported rows; saved as .txt manifest. Please check the saved file."
                                .to_owned(),
                        ),
                    )
                }
            }
            BatchExportMode::ChecksumsTxt => (None, None),
        };

        let row_paths: Vec<&Path> = entries.iter().map(|e| e.path.as_path()).collect();
        let base_dir =
            common_batch_directory(self.batch.last_imported_folder.as_deref(), &row_paths);

        if is_auto && mode == BatchExportMode::ChecksumsTxt {
            let Some(ref dir) = base_dir else {
                self.batch.info_message = Some(
                    "Skipped auto-save checksums.txt: files span multiple folders; click Generate checksums.txt to choose location."
                        .to_owned(),
                );
                return;
            };
            let target_name = checksum_manifest_filename(entries.len());
            let target_path = dir.join(target_name);
            if self
                .batch
                .loaded_manifest_keys
                .contains(&canonical_path_key(&target_path))
            {
                self.batch.info_message = Some(format!(
                    "Skipped auto-save {target_name} (loaded as verification source)."
                ));
                return;
            }
        }

        let payload = BatchSavePayload {
            mode,
            entries,
            base_dir,
            uniform_algo,
            forced_fallback_reason,
        };

        if !is_auto && (mismatch_count > 0 || incomplete_count > 0) {
            self.batch.pending_save = Some(PendingBatchSave::QualityWarning {
                payload,
                mismatch_count,
                incomplete_count,
            });
        } else {
            self.proceed_batch_save(payload);
        }
    }

    fn proceed_batch_save(&mut self, payload: BatchSavePayload) {
        let Some(ref dir) = payload.base_dir else {
            let _ = self.save_batch_via_dialog(&payload);
            return;
        };

        let (primary_path, fallback_txt_path) = match payload.mode {
            BatchExportMode::CustomHashFile => (
                dir.join(build_folder_hash_filename(dir, payload.uniform_algo)),
                dir.join(build_folder_hash_filename(dir, None)),
            ),
            BatchExportMode::ChecksumsTxt => {
                let p = dir.join(checksum_manifest_filename(payload.entries.len()));
                (p.clone(), p)
            }
        };
        let effective = if payload.forced_fallback_reason.is_some() {
            &fallback_txt_path
        } else {
            &primary_path
        };

        if effective.is_file() {
            self.batch.pending_save = Some(PendingBatchSave::OverwriteConfirm {
                payload,
                primary_path,
                fallback_txt_path,
            });
        } else {
            let dir_copy = dir.clone();
            self.execute_batch_save(&payload, &dir_copy, &primary_path, &fallback_txt_path);
        }
    }

    fn execute_batch_save(
        &mut self,
        payload: &BatchSavePayload,
        base_dir: &Path,
        primary_path: &Path,
        fallback_txt_path: &Path,
    ) {
        let items: Vec<(&Path, HashAlgorithm, &str)> = payload
            .entries
            .iter()
            .map(|entry| (entry.path.as_path(), entry.algo, entry.hex.as_str()))
            .collect();
        let content = match payload.mode {
            BatchExportMode::CustomHashFile => format_batch_hash_manifest(base_dir, &items),
            BatchExportMode::ChecksumsTxt => format_checksums_manifest(Some(base_dir), &items),
        };
        let outcome = write_hash_file_with_fallback(
            primary_path,
            fallback_txt_path,
            &content,
            payload.forced_fallback_reason.clone(),
        );
        let suggested_name = fallback_txt_path.file_name().map_or_else(
            || "batchhash.txt".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        );
        let primary_ext = match payload.mode {
            BatchExportMode::CustomHashFile => {
                payload.uniform_algo.as_ref().map(HashAlgorithm::cli_name)
            }
            BatchExportMode::ChecksumsTxt => None,
        };
        if !matches!(outcome, SaveHashOutcome::Failed { .. }) {
            self.batch.error_message = None;
        }
        self.batch.save_notice = Some(outcome_to_save_notice(
            outcome,
            content,
            Some(base_dir.to_path_buf()),
            suggested_name,
            primary_ext,
        ));
    }

    fn save_batch_via_dialog(&mut self, payload: &BatchSavePayload) -> bool {
        let seed_dir = payload
            .base_dir
            .as_deref()
            .unwrap_or_else(|| Path::new("batch"));
        let suggested_name = match payload.mode {
            BatchExportMode::CustomHashFile => {
                build_folder_hash_filename(seed_dir, payload.uniform_algo)
            }
            BatchExportMode::ChecksumsTxt => {
                checksum_manifest_filename(payload.entries.len()).to_owned()
            }
        };
        let primary_ext = match payload.mode {
            BatchExportMode::CustomHashFile => payload
                .forced_fallback_reason
                .is_none()
                .then(|| payload.uniform_algo.as_ref().map(HashAlgorithm::cli_name))
                .flatten(),
            BatchExportMode::ChecksumsTxt => None,
        };

        let Some(chosen) =
            save_dialog_pick_path(payload.base_dir.as_deref(), &suggested_name, primary_ext)
        else {
            return false;
        };

        let effective_dir = chosen
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let items: Vec<(&Path, HashAlgorithm, &str)> = payload
            .entries
            .iter()
            .map(|entry| (entry.path.as_path(), entry.algo, entry.hex.as_str()))
            .collect();
        let content = match payload.mode {
            BatchExportMode::CustomHashFile => format_batch_hash_manifest(&effective_dir, &items),
            BatchExportMode::ChecksumsTxt => {
                let row_paths: Vec<&Path> =
                    payload.entries.iter().map(|e| e.path.as_path()).collect();
                let shared_base = common_batch_directory(Some(&effective_dir), &row_paths);
                format_checksums_manifest(shared_base.as_deref(), &items)
            }
        };
        let notice = match std::fs::write(&chosen, &content) {
            Ok(()) => {
                self.batch.error_message = None;
                if let Some(ref reason) = payload.forced_fallback_reason {
                    SaveNotice::FallbackWarning {
                        path: chosen,
                        reason: reason.clone(),
                        content,
                        suggested_dir: Some(effective_dir),
                        suggested_name,
                        primary_ext: None,
                    }
                } else {
                    SaveNotice::Saved { path: chosen }
                }
            }
            Err(err) => SaveNotice::Failed {
                message: format!("Failed to write '{}': {err}", chosen.display()),
                content,
                suggested_dir: Some(effective_dir),
                suggested_name,
                primary_ext,
            },
        };
        self.batch.save_notice = Some(notice);
        true
    }

    fn launch_batch_tasks(
        &mut self,
        tasks: Vec<BatchTask>,
        max_workers: usize,
        ctx: &egui::Context,
    ) {
        let task_count = tasks.len();
        let worker_count = max_workers.min(task_count).max(1);
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let (sender, receiver) = mpsc::channel::<BatchWorkerMsg>();
        let queue = Arc::new(Mutex::new(VecDeque::from(tasks)));

        let worker_ctx = ctx.clone();
        let batch_cancel = Arc::clone(&cancel_flag);

        std::thread::spawn(move || {
            std::thread::scope(|scope| {
                for _ in 0..worker_count {
                    let q = Arc::clone(&queue);
                    let tx = sender.clone();
                    let cancel = Arc::clone(&batch_cancel);
                    let repaint_ctx = worker_ctx.clone();
                    scope.spawn(move || {
                        run_batch_worker_loop(&q, &tx, &cancel, &repaint_ctx);
                    });
                }
            });
            let _ = sender.send(BatchWorkerMsg::AllDone);
            worker_ctx.request_repaint();
        });

        self.batch.running = Some(BatchRun {
            cancel_flag,
            receiver,
        });
    }

    fn poll_batch_worker(&mut self, ctx: &egui::Context) {
        let mut finished = false;
        let was_cancelled = self
            .batch
            .running
            .as_ref()
            .is_some_and(|run| run.cancel_flag.load(Ordering::Relaxed));

        if let Some(ref run) = self.batch.running {
            loop {
                match run.receiver.try_recv() {
                    Ok(BatchWorkerMsg::Started {
                        row_id,
                        bytes_read,
                        total_bytes,
                        started_at,
                    }) => {
                        if let Some(row) = self.batch.rows.iter_mut().find(|r| r.id == row_id) {
                            row.state = BatchRowState::Running {
                                bytes_read,
                                total_bytes,
                                started_at,
                            };
                        }
                    }
                    Ok(BatchWorkerMsg::Finished { row_id, result }) => {
                        if let Some(row) = self.batch.rows.iter_mut().find(|r| r.id == row_id) {
                            row.state = match result {
                                Ok(report) => BatchRowState::Finished(report),
                                Err(_) if was_cancelled => BatchRowState::Cancelled,
                                Err(err) => BatchRowState::Error(err),
                            };
                        }
                    }
                    Ok(BatchWorkerMsg::AllDone) | Err(TryRecvError::Disconnected) => {
                        finished = true;
                        break;
                    }
                    Err(TryRecvError::Empty) => break,
                }
            }
        }

        if finished {
            let pending_export = self.batch.pending_export.take();
            self.batch.running = None;
            for row in &mut self.batch.rows {
                if matches!(
                    row.state,
                    BatchRowState::Queued | BatchRowState::Running { .. }
                ) {
                    row.state = if was_cancelled {
                        BatchRowState::Cancelled
                    } else {
                        BatchRowState::Idle
                    };
                }
            }
            if !was_cancelled {
                if let Some(mode) = pending_export {
                    self.begin_batch_save_from_rows(mode, false);
                } else if self.batch.auto_save_checksums {
                    self.begin_batch_save_from_rows(BatchExportMode::ChecksumsTxt, true);
                }
            }
        } else if self.batch.running.is_some() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn render_header(ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Hasher").size(20.0).strong());
            ui.label(
                RichText::new("Fast File Hash Verifier")
                    .size(13.0)
                    .color(ui.visuals().weak_text_color()),
            );
        });
        ui.separator();
    }

    fn render_file_section(&mut self, ui: &mut egui::Ui, running: bool) -> bool {
        let mut enter_pressed = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new("File Path").strong());
            if let Some(size) = self.cached_target_size.1 {
                let formatted = format_bytes(size);
                ui.label(
                    RichText::new(format!("({formatted})"))
                        .size(12.0)
                        .color(ui.visuals().weak_text_color()),
                );
            }
        });

        ui.horizontal(|ui| {
            let edit_width = (ui.available_width() - 92.0).max(140.0);
            let response = ui.add_enabled(
                !running,
                TextEdit::singleline(&mut self.file_path)
                    .hint_text("Drop a file here, browse, or paste path...")
                    .desired_width(edit_width),
            );
            if response.changed() {
                if let Some(unquoted) = unquote_pasted_path(&self.file_path) {
                    self.file_path = unquoted;
                }
                self.outcome = None;
                self.info_message = None;
                self.loaded_hash_file = None;
                self.pending_single_save = None;
                self.refresh_target_size();
            }
            if response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
                enter_pressed = true;
            }

            if ui
                .add_enabled(
                    !running,
                    egui::Button::new("Browse...").min_size(Vec2::new(84.0, 24.0)),
                )
                .clicked()
            {
                self.pick_target_file();
            }
        });

        ui.label(
            RichText::new("Tip: Drag and drop any file onto this window to select it.")
                .size(11.5)
                .color(ui.visuals().weak_text_color()),
        );

        enter_pressed
    }

    fn render_expected_section(&mut self, ui: &mut egui::Ui, running: bool) -> bool {
        let mut enter_pressed = false;
        ui.label(RichText::new("Expected Hash").strong());

        let response = ui.add_enabled(
            !running,
            TextEdit::singleline(&mut self.expected_input)
                .font(FontId::new(13.0, FontFamily::Monospace))
                .hint_text("Paste hex hash, sha256:..., or GNU/OpenSSL checksum line (leave blank to compute)")
                .desired_width(f32::INFINITY),
        );
        if response.changed() {
            self.outcome = None;
            self.info_message = None;
            self.loaded_hash_file = None;
            self.pending_single_save = None;
        }
        if response.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter)) {
            enter_pressed = true;
        }

        ui.horizontal(|ui| {
            if ui
                .add_enabled(!running, egui::Button::new("Paste"))
                .clicked()
            {
                self.paste_expected_from_clipboard();
            }
            if ui
                .add_enabled(!running, egui::Button::new("Load .txt..."))
                .clicked()
            {
                self.pick_hash_file();
            }
            if ui
                .add_enabled(!running, egui::Button::new("Clear"))
                .clicked()
            {
                self.expected_input.clear();
                self.outcome = None;
                self.info_message = None;
                self.loaded_hash_file = None;
                self.pending_single_save = None;
            }

            ui.separator();
            ui.label("Algorithm:");
            let previous_algo = self.algo_choice;
            ui.add_enabled_ui(!running, |ui| {
                ComboBox::from_id_salt("algo_dropdown")
                    .selected_text(self.algo_choice.label())
                    .width(150.0)
                    .show_ui(ui, |ui| {
                        for option in AlgorithmChoice::dropdown_options() {
                            ui.selectable_value(&mut self.algo_choice, option, option.label());
                        }
                    });
            });
            if self.algo_choice != previous_algo {
                self.outcome = None;
                self.pending_single_save = None;
            }
        });

        self.render_digest_hint(ui);
        enter_pressed
    }

    fn render_digest_hint(&self, ui: &mut egui::Ui) {
        let trimmed = self.expected_input.trim();
        if trimmed.is_empty() {
            let algo_name = self.algo_choice.compute_algorithm().as_str();
            ui.label(
                RichText::new(format!(
                    "Expected Hash is empty - will compute {algo_name} digest."
                ))
                .size(11.5)
                .color(ui.visuals().weak_text_color()),
            );
            return;
        }

        match parse_digest_str(trimmed, self.algo_choice.to_override()) {
            Ok(parsed) => {
                let algo_name = parsed.algorithm.as_str();
                let hex_len = parsed.hex.len();
                ui.label(
                    RichText::new(format!("Detected: {algo_name} ({hex_len} hex chars)"))
                        .size(11.5)
                        .color(Color32::from_rgb(22, 163, 74)),
                );
            }
            Err(err) => {
                ui.label(
                    RichText::new(format!("Digest preview: {err}"))
                        .size(11.5)
                        .color(Color32::from_rgb(217, 119, 6)),
                );
            }
        }
    }

    fn render_action_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, running: bool) {
        let action_label = if self.expected_input.trim().is_empty() {
            "Compute Only"
        } else {
            "Verify"
        };

        let primary_button = egui::Button::new(
            RichText::new(action_label)
                .size(15.0)
                .strong()
                .color(Color32::WHITE),
        )
        .fill(Color32::from_rgb(37, 99, 235))
        .corner_radius(CornerRadius::same(6))
        .min_size(Vec2::new(140.0, 34.0));

        let save_button = egui::Button::new(RichText::new("Save Hash").size(14.5).strong())
            .corner_radius(CornerRadius::same(6))
            .min_size(Vec2::new(112.0, 34.0));

        let checksum_button =
            egui::Button::new(RichText::new("Generate checksum.txt").size(14.0).strong())
                .corner_radius(CornerRadius::same(6))
                .min_size(Vec2::new(172.0, 34.0));

        let has_target = !self.clean_file_path().is_empty();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(!running, primary_button).clicked() {
                self.start_verification(ctx);
            }
            if ui
                .add_enabled(!running && has_target, save_button)
                .clicked()
            {
                self.request_save_single_hash(SingleSaveMode::CustomHashFile, ctx);
            }
            if ui
                .add_enabled(!running && has_target, checksum_button)
                .clicked()
            {
                self.request_save_single_hash(SingleSaveMode::ChecksumTxt, ctx);
            }
            ui.add_enabled_ui(!running, |ui| {
                ui.checkbox(&mut self.auto_save_checksum, "Auto-save checksum.txt");
            });
        });
    }

    fn render_single_save_prompt(&mut self, ui: &mut egui::Ui) {
        let Some(prompt) = self.pending_single_save.take() else {
            return;
        };
        let mut next_prompt = Some(prompt);

        Frame::new()
            .fill(Color32::from_rgb(120, 53, 15))
            .stroke(Stroke::new(1.5_f32, Color32::from_rgb(245, 158, 11)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                match next_prompt.take() {
                    Some(PendingSingleSave::MismatchConfirm(payload)) => {
                        ui.label(
                            RichText::new(
                                "Last verification was NOT IDENTICAL. Save the file's computed (actual) hash anyway?",
                            )
                            .strong()
                            .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Save Computed Hash").clicked() {
                                self.confirm_or_write_single_save(payload);
                            } else if ui.button("Save As...").clicked() {
                                if let Some(notice) = save_single_payload_via_dialog(&payload) {
                                    self.single_save_notice = Some(notice);
                                } else {
                                    next_prompt = Some(PendingSingleSave::MismatchConfirm(payload));
                                }
                            } else if !ui.button("Cancel").clicked() {
                                next_prompt = Some(PendingSingleSave::MismatchConfirm(payload));
                            }
                        });
                    }
                    Some(PendingSingleSave::OverwriteConfirm(payload)) => {
                        let target_name = if payload.forced_fallback_reason.is_some() {
                            payload.fallback_txt_path.file_name()
                        } else {
                            payload.primary_path.file_name()
                        }
                        .map_or_else(
                            || "hash file".to_owned(),
                            |n| n.to_string_lossy().into_owned(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "'{target_name}' already exists. Overwrite or choose another location?"
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Overwrite").clicked() {
                                self.execute_single_save(payload);
                            } else if ui.button("Save As...").clicked() {
                                if let Some(notice) = save_single_payload_via_dialog(&payload) {
                                    self.single_save_notice = Some(notice);
                                } else {
                                    next_prompt = Some(PendingSingleSave::OverwriteConfirm(payload));
                                }
                            } else if !ui.button("Cancel").clicked() {
                                next_prompt = Some(PendingSingleSave::OverwriteConfirm(payload));
                            }
                        });
                    }
                    None => {}
                }
            });

        if self.pending_single_save.is_none() {
            self.pending_single_save = next_prompt;
        }
    }

    fn render_progress(&self, ui: &mut egui::Ui) {
        let Some(ref job) = self.running else {
            return;
        };

        let read = job.bytes_read.load(Ordering::Relaxed);
        let total = job.total_bytes;
        let fraction = progress_fraction(read, total);
        let percent = fraction * 100.0;
        let read_mib = bytes_to_mib(read);
        let total_mib = bytes_to_mib(total);
        let elapsed_secs = job.started_at.elapsed().as_secs_f64().max(1e-6);
        let live_mbps = if read > 0 {
            read_mib / elapsed_secs
        } else {
            0.0
        };

        ui.horizontal(|ui| {
            let bar_width = (ui.available_width() - 98.0).max(120.0);
            ui.add(
                ProgressBar::new(fraction)
                    .text(format!("{percent:.1}%"))
                    .desired_width(bar_width),
            );

            let is_cancelling = job.cancel_flag.load(Ordering::Relaxed);
            let cancel_text = if is_cancelling {
                "Cancelling..."
            } else {
                "Cancel"
            };
            let cancel_btn = egui::Button::new(cancel_text).min_size(Vec2::new(90.0, 22.0));
            if ui.add_enabled(!is_cancelling, cancel_btn).clicked() {
                job.cancel_flag.store(true, Ordering::Relaxed);
            }
        });

        ui.label(
            RichText::new(format!(
                "{read_mib:.1} / {total_mib:.1} MiB   |   {live_mbps:.1} MB/s"
            ))
            .size(12.0)
            .monospace(),
        );
    }

    fn render_outcome(&mut self, ui: &mut egui::Ui) {
        let copy_label = if self
            .copied_until
            .is_some_and(|until| Instant::now() < until)
        {
            "Copied!"
        } else {
            "Copy Hash"
        };

        let mut copy_requested: Option<String> = None;

        if let Some(ref outcome) = self.outcome {
            match outcome {
                AppOutcome::Report(report) => match report.expected.as_deref() {
                    Some(_) if report.identical => {
                        let style = DigestCardStyle {
                            title: "IDENTICAL",
                            title_size: 26.0,
                            fill: Color32::from_rgb(22, 163, 74),
                            border: Color32::from_rgb(21, 128, 61),
                            subtext: Color32::from_rgb(240, 253, 244),
                        };
                        if render_single_digest_card(ui, report, copy_label, style) {
                            copy_requested = Some(report.actual.clone());
                        }
                    }
                    Some(expected_hex) => {
                        if render_mismatch_card(ui, report, expected_hex, copy_label) {
                            copy_requested = Some(report.actual.clone());
                        }
                    }
                    None => {
                        let algo = &report.algorithm;
                        let title = format!("COMPUTED ({algo})");
                        let style = DigestCardStyle {
                            title: &title,
                            title_size: 20.0,
                            fill: Color32::from_rgb(30, 58, 138),
                            border: Color32::from_rgb(59, 130, 246),
                            subtext: Color32::from_rgb(226, 232, 240),
                        };
                        if render_single_digest_card(ui, report, copy_label, style) {
                            copy_requested = Some(report.actual.clone());
                        }
                    }
                },
                AppOutcome::Error(message) => {
                    render_error_card(ui, message);
                }
            }
        }

        if let Some(hash) = copy_requested {
            self.copy_to_clipboard(&hash);
        }
    }

    fn render_single_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, running: bool) {
        ScrollArea::vertical().show(ui, |ui| {
            Frame::new().inner_margin(Margin::same(6)).show(ui, |ui| {
                let file_enter = self.render_file_section(ui, running);
                ui.add_space(8.0);
                let hash_enter = self.render_expected_section(ui, running);
                ui.add_space(10.0);
                self.render_action_bar(ui, ctx, running);

                if !running && (file_enter || hash_enter) {
                    self.start_verification(ctx);
                }

                if self.running.is_some() {
                    ui.add_space(10.0);
                    self.render_progress(ui);
                }

                if self.pending_single_save.is_some() {
                    ui.add_space(8.0);
                    self.render_single_save_prompt(ui);
                }

                if self.single_save_notice.is_some() {
                    ui.add_space(8.0);
                    render_save_notice(ui, &mut self.single_save_notice);
                }

                if let Some(ref info) = self.info_message {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(info)
                            .size(12.0)
                            .color(ui.visuals().weak_text_color()),
                    );
                }

                if self.outcome.is_some() {
                    ui.add_space(10.0);
                    self.render_outcome(ui);
                }
            });
        });
    }

    fn render_batch_toolbar(&mut self, ui: &mut egui::Ui, batch_running: bool) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Folder").strong());
            let edit_width = (ui.available_width() - 325.0).max(160.0);
            let resp = ui.add_enabled(
                !batch_running,
                TextEdit::singleline(&mut self.batch.folder_input)
                    .hint_text("Enter or drop containing folder path...")
                    .desired_width(edit_width),
            );
            if resp.changed() {
                if let Some(unquoted) = unquote_pasted_path(&self.batch.folder_input) {
                    self.batch.folder_input = unquoted;
                }
            }
            let enter_import = resp.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));

            let import_clicked = ui
                .add_enabled(
                    !batch_running && !self.batch.folder_input.trim().is_empty(),
                    egui::Button::new("Import Folder"),
                )
                .clicked();
            if !batch_running && (enter_import || import_clicked) {
                let cleaned = strip_surrounding_quotes(&self.batch.folder_input);
                if !cleaned.is_empty() {
                    let dir = PathBuf::from(cleaned);
                    self.import_batch_folder(&dir);
                }
            }

            if ui
                .add_enabled(!batch_running, egui::Button::new("Browse Folder..."))
                .clicked()
            {
                self.pick_batch_folder();
            }

            ui.add_enabled_ui(!batch_running, |ui| {
                ui.checkbox(&mut self.batch.include_subfolders, "Include subfolders");
            });
        });

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!batch_running, egui::Button::new("Select Files..."))
                .clicked()
            {
                self.pick_batch_files();
            }
            if ui
                .add_enabled(!batch_running, egui::Button::new("Load .txt..."))
                .clicked()
            {
                self.pick_batch_hash_file();
            }
            if ui
                .add_enabled(!batch_running, egui::Button::new("Paste List"))
                .clicked()
            {
                self.paste_batch_hash_list();
            }
            if ui
                .add_enabled(
                    !batch_running && !self.batch.rows.is_empty(),
                    egui::Button::new("Clear All"),
                )
                .clicked()
            {
                self.batch.rows.clear();
                self.batch.last_imported_folder = None;
                self.batch.loaded_manifest_keys.clear();
                self.batch.pending_export = None;
                self.batch.pending_confirm = None;
                self.batch.pending_save = None;
                self.batch.error_message = None;
                self.batch.info_message = Some("Cleared batch file list.".to_owned());
            }

            ui.label(
                RichText::new("Tip: Drag files, folders, or hash .txt manifests here.")
                    .size(11.5)
                    .color(ui.visuals().weak_text_color()),
            );
        });
    }

    fn render_batch_confirm(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(confirm) = self.batch.pending_confirm.take() else {
            return;
        };
        let mut next_confirm: Option<PendingBatchConfirm> = Some(confirm);

        Frame::new()
            .fill(Color32::from_rgb(120, 53, 15))
            .stroke(Stroke::new(1.5_f32, Color32::from_rgb(245, 158, 11)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                match next_confirm {
                    Some(PendingBatchConfirm::MissingHashes {
                        missing_count,
                        filled_count,
                    }) => {
                        let checksum_name = checksum_manifest_filename(self.batch.rows.len());
                        ui.label(
                            RichText::new(format!(
                                "{missing_count} file(s) are missing hashes ({filled_count} file(s) ready). Verify filled rows and compute SHA-256 for empty rows, or skip empty files?"
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui
                                .button(format!("Verify & Create {checksum_name}"))
                                .clicked()
                            {
                                next_confirm = None;
                                self.request_create_batch_checksums_txt(ctx);
                            }
                            if ui.button("Skip Empty & Check").clicked() {
                                next_confirm = None;
                                self.proceed_check_all_after_missing_check(ctx);
                            }
                            if ui.button("Cancel").clicked() {
                                next_confirm = None;
                            }
                        });
                    }
                    Some(PendingBatchConfirm::LargeParallelBatch {
                        file_count,
                        total_bytes,
                        purpose,
                    }) => {
                        let size_text = format_bytes(total_bytes);
                        let cap = bounded_parallel_workers(total_bytes);
                        ui.label(
                            RichText::new(format!(
                                "{file_count} files totaling {size_text} (> 2.00 GiB) queued. Parallel hashing can saturate disk I/O and slow throughput."
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Run Sequentially (Recommended for >2 GiB)").clicked() {
                                next_confirm = None;
                                match purpose {
                                    BatchRunPurpose::CheckAll => self.execute_check_all(1, ctx),
                                    BatchRunPurpose::SaveHashes(mode) => {
                                        self.execute_batch_compute_for_save(mode, 1, ctx);
                                    }
                                    BatchRunPurpose::CreateSha256Checksums => {
                                        self.execute_create_batch_checksums_txt(1, ctx);
                                    }
                                }
                            }
                            if ui
                                .button(format!("Run Bounded Parallel (Max {cap})"))
                                .clicked()
                            {
                                next_confirm = None;
                                match purpose {
                                    BatchRunPurpose::CheckAll => self.execute_check_all(cap, ctx),
                                    BatchRunPurpose::SaveHashes(mode) => {
                                        self.execute_batch_compute_for_save(mode, cap, ctx);
                                    }
                                    BatchRunPurpose::CreateSha256Checksums => {
                                        self.execute_create_batch_checksums_txt(cap, ctx);
                                    }
                                }
                            }
                            if ui.button("Cancel").clicked() {
                                next_confirm = None;
                            }
                        });
                    }
                    None => {}
                }
            });

        if self.batch.pending_confirm.is_none() {
            self.batch.pending_confirm = next_confirm;
        }
    }

    fn render_batch_save_prompt(&mut self, ui: &mut egui::Ui) {
        let Some(prompt) = self.batch.pending_save.take() else {
            return;
        };
        let mut next_prompt: Option<PendingBatchSave> = None;

        Frame::new()
            .fill(Color32::from_rgb(120, 53, 15))
            .stroke(Stroke::new(1.5_f32, Color32::from_rgb(245, 158, 11)))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::same(10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                match prompt {
                    PendingBatchSave::QualityWarning {
                        payload,
                        mismatch_count,
                        incomplete_count,
                    } => {
                        let msg = format!(
                            "{mismatch_count} row(s) were NOT IDENTICAL and {incomplete_count} row(s) are incomplete/errored and omitted. Export completed computed hashes anyway?"
                        );
                        ui.label(RichText::new(msg).strong().color(Color32::WHITE));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Export Anyway").clicked() {
                                self.proceed_batch_save(payload);
                            } else if !ui.button("Cancel").clicked() {
                                next_prompt = Some(PendingBatchSave::QualityWarning {
                                    payload,
                                    mismatch_count,
                                    incomplete_count,
                                });
                            }
                        });
                    }
                    PendingBatchSave::OverwriteConfirm {
                        payload,
                        primary_path,
                        fallback_txt_path,
                    } => {
                        let target_name = if payload.forced_fallback_reason.is_some() {
                            fallback_txt_path.file_name()
                        } else {
                            primary_path.file_name()
                        }
                        .map_or_else(
                            || "hash manifest".to_owned(),
                            |n| n.to_string_lossy().into_owned(),
                        );
                        ui.label(
                            RichText::new(format!(
                                "'{target_name}' already exists. Overwrite or choose another location?"
                            ))
                            .strong()
                            .color(Color32::WHITE),
                        );
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Overwrite").clicked() {
                                let base_dir = payload
                                    .base_dir
                                    .as_deref()
                                    .or_else(|| primary_path.parent())
                                    .unwrap_or_else(|| Path::new("."))
                                    .to_path_buf();
                                self.execute_batch_save(
                                    &payload,
                                    &base_dir,
                                    &primary_path,
                                    &fallback_txt_path,
                                );
                            } else if ui.button("Save As...").clicked() {
                                if !self.save_batch_via_dialog(&payload) {
                                    next_prompt = Some(PendingBatchSave::OverwriteConfirm {
                                        payload,
                                        primary_path,
                                        fallback_txt_path,
                                    });
                                }
                            } else if !ui.button("Cancel").clicked() {
                                next_prompt = Some(PendingBatchSave::OverwriteConfirm {
                                    payload,
                                    primary_path,
                                    fallback_txt_path,
                                });
                            }
                        });
                    }
                }
            });

        if self.batch.pending_save.is_none() {
            self.batch.pending_save = next_prompt;
        }
    }

    fn render_batch_footer_counts(&self, ui: &mut egui::Ui) {
        let total = self.batch.rows.len();
        let mut identical = 0usize;
        let mut computed = 0usize;
        let mut mismatch = 0usize;
        let mut errors = 0usize;
        for row in &self.batch.rows {
            match &row.state {
                BatchRowState::Finished(rep) if rep.expected.is_none() => computed += 1,
                BatchRowState::Finished(rep) if rep.identical => identical += 1,
                BatchRowState::Finished(_) => mismatch += 1,
                BatchRowState::Error(_) => errors += 1,
                _ => {}
            }
        }
        let pending = total.saturating_sub(identical + computed + mismatch + errors);

        ui.label(RichText::new(format!("Total: {total}")).strong());
        ui.separator();
        let id_color = if identical > 0 {
            Color32::from_rgb(22, 163, 74)
        } else {
            ui.visuals().text_color()
        };
        ui.label(RichText::new(format!("Identical: {identical}")).color(id_color));
        if computed > 0 {
            ui.separator();
            ui.label(
                RichText::new(format!("Computed: {computed}"))
                    .color(Color32::from_rgb(96, 165, 250)),
            );
        }
        ui.separator();
        let mis_color = if mismatch > 0 {
            Color32::from_rgb(220, 38, 38)
        } else {
            ui.visuals().text_color()
        };
        ui.label(RichText::new(format!("Mismatch: {mismatch}")).color(mis_color));
        ui.separator();
        ui.label(format!("Pending: {pending}"));
        if errors > 0 {
            ui.separator();
            ui.label(
                RichText::new(format!("Errors: {errors}")).color(Color32::from_rgb(217, 119, 6)),
            );
        }
    }

    fn render_batch_footer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, batch_running: bool) {
        let checksum_name = checksum_manifest_filename(self.batch.rows.len());
        Frame::new()
            .inner_margin(Margin::symmetric(8, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    self.render_batch_footer_counts(ui);

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let save_btn =
                            egui::Button::new(RichText::new("Save Hashes").size(14.0).strong())
                                .corner_radius(CornerRadius::same(6))
                                .min_size(Vec2::new(116.0, 32.0));

                        if ui
                            .add_enabled(!batch_running && !self.batch.rows.is_empty(), save_btn)
                            .clicked()
                        {
                            self.request_save_batch(BatchExportMode::CustomHashFile, ctx);
                        }

                        let primary_label = self.batch_primary_button_label();
                        let check_btn = egui::Button::new(
                            RichText::new(primary_label.as_ref())
                                .size(14.5)
                                .strong()
                                .color(Color32::WHITE),
                        )
                        .fill(Color32::from_rgb(37, 99, 235))
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(124.0, 32.0));

                        if ui
                            .add_enabled(!batch_running && !self.batch.rows.is_empty(), check_btn)
                            .clicked()
                        {
                            self.request_check_all(ctx);
                        }

                        if let Some(ref run) = self.batch.running {
                            let cancelling = run.cancel_flag.load(Ordering::Relaxed);
                            let label = if cancelling {
                                "Cancelling..."
                            } else {
                                "Cancel"
                            };
                            let cancel_btn =
                                egui::Button::new(label).min_size(Vec2::new(92.0, 32.0));
                            if ui.add_enabled(!cancelling, cancel_btn).clicked() {
                                self.batch.pending_export = None;
                                run.cancel_flag.store(true, Ordering::Relaxed);
                            }
                        }
                    });
                });

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add_enabled_ui(!batch_running, |ui| {
                        ui.checkbox(
                            &mut self.batch.auto_save_checksums,
                            format!("Auto-save {checksum_name}"),
                        );
                    });

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let gen_btn = egui::Button::new(
                            RichText::new(format!("Generate {checksum_name}"))
                                .size(13.5)
                                .strong(),
                        )
                        .corner_radius(CornerRadius::same(6))
                        .min_size(Vec2::new(172.0, 28.0));

                        if ui
                            .add_enabled(!batch_running && !self.batch.rows.is_empty(), gen_btn)
                            .clicked()
                        {
                            self.request_save_batch(BatchExportMode::ChecksumsTxt, ctx);
                        }
                    });
                });
            });
    }

    fn render_batch_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, batch_running: bool) {
        Frame::new().inner_margin(Margin::same(6)).show(ui, |ui| {
            self.render_batch_toolbar(ui, batch_running);

            if let Some(ref err) = self.batch.error_message {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(err)
                        .size(12.0)
                        .color(Color32::from_rgb(239, 68, 68)),
                );
            } else if let Some(ref info) = self.batch.info_message {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(info)
                        .size(12.0)
                        .color(ui.visuals().weak_text_color()),
                );
            }

            if self.batch.pending_confirm.is_some() {
                ui.add_space(6.0);
                self.render_batch_confirm(ui, ctx);
            }

            if self.batch.pending_save.is_some() {
                ui.add_space(6.0);
                self.render_batch_save_prompt(ui);
            }

            if self.batch.save_notice.is_some() {
                ui.add_space(6.0);
                render_save_notice(ui, &mut self.batch.save_notice);
            }

            ui.add_space(6.0);
            ui.separator();
            ui.add_space(4.0);

            if self.batch.rows.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space(40.0);
                    ui.label(RichText::new("No files imported yet.").size(15.0).strong());
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(
                            "Import a folder, use Select Files..., or drag & drop files here.",
                        )
                        .color(ui.visuals().weak_text_color()),
                    );
                });
                return;
            }

            let mut deferred_action: Option<BatchRowAction> = None;
            ScrollArea::vertical()
                .id_salt("batch_rows_scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for row in &mut self.batch.rows {
                        if let Some(act) = render_batch_row(ui, row, batch_running) {
                            deferred_action = Some(act);
                        }
                        ui.add_space(6.0);
                    }
                });

            if let Some(action) = deferred_action {
                match action {
                    BatchRowAction::Paste(id) => self.paste_into_batch_row(id),
                    BatchRowAction::Check(id) => self.start_single_batch_row(id, ctx),
                    BatchRowAction::Remove(id) => {
                        self.batch.rows.retain(|row| row.id != id);
                        self.batch.pending_confirm = None;
                        self.batch.pending_save = None;
                        let row_paths: Vec<&Path> =
                            self.batch.rows.iter().map(|r| r.path.as_path()).collect();
                        self.batch.last_imported_folder = common_batch_directory(
                            self.batch.last_imported_folder.as_deref(),
                            &row_paths,
                        );
                    }
                    BatchRowAction::Copy(text) => self.copy_to_clipboard(&text),
                    BatchRowAction::InvalidateSave => self.batch.pending_save = None,
                }
            }
        });
    }
}

impl Drop for HasherApp {
    fn drop(&mut self) {
        if let Some(ref job) = self.running {
            job.cancel_flag.store(true, Ordering::Relaxed);
        }
        if let Some(ref batch) = self.batch.running {
            batch.cancel_flag.store(true, Ordering::Relaxed);
        }
    }
}

impl eframe::App for HasherApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker(ctx);
        self.poll_batch_worker(ctx);
        self.handle_dropped_files(ctx);

        if let Some(until) = self.copied_until {
            if Instant::now() >= until {
                self.copied_until = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(250));
            }
        }

        let running = self.running.is_some();
        let batch_running = self.batch.running.is_some();

        TopBottomPanel::top("hasher_top_bar").show(ctx, |ui| {
            Frame::new()
                .inner_margin(Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    Self::render_header(ui);
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.selectable_value(
                            &mut self.active_tab,
                            ActiveTab::SingleFile,
                            "Single File",
                        );
                        let batch_label = if self.batch.rows.is_empty() {
                            "Batch Check".to_owned()
                        } else {
                            format!("Batch Check ({})", self.batch.rows.len())
                        };
                        ui.selectable_value(
                            &mut self.active_tab,
                            ActiveTab::BatchCheck,
                            batch_label,
                        );
                    });
                });
        });

        if self.active_tab == ActiveTab::BatchCheck {
            TopBottomPanel::bottom("batch_footer").show(ctx, |ui| {
                self.render_batch_footer(ui, ctx, batch_running);
            });
        }

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            ActiveTab::SingleFile => self.render_single_tab(ui, ctx, running),
            ActiveTab::BatchCheck => self.render_batch_tab(ui, ctx, batch_running),
        });

        let hovering_files = ctx.input(|input| !input.raw.hovered_files.is_empty());
        if hovering_files {
            render_drop_overlay(ctx);
        }
    }
}

enum BatchRowAction {
    Paste(u64),
    Check(u64),
    Remove(u64),
    Copy(String),
    InvalidateSave,
}

fn outcome_to_save_notice(
    outcome: SaveHashOutcome,
    content: String,
    suggested_dir: Option<PathBuf>,
    suggested_name: String,
    primary_ext: Option<&'static str>,
) -> SaveNotice {
    match outcome {
        SaveHashOutcome::SavedPrimary(path) => SaveNotice::Saved { path },
        SaveHashOutcome::SavedFallbackTxt { path, reason } => SaveNotice::FallbackWarning {
            path,
            reason,
            content,
            suggested_dir,
            suggested_name,
            primary_ext,
        },
        SaveHashOutcome::Failed {
            primary_path,
            primary_err,
            fallback_path,
            fallback_err,
        } => {
            let message = if primary_path == fallback_path {
                format!(
                    "Save failed for '{}': {fallback_err}.",
                    fallback_path.display()
                )
            } else {
                format!(
                    "Save failed (primary '{}': {primary_err}; fallback '{}': {fallback_err}).",
                    primary_path.display(),
                    fallback_path.display()
                )
            };
            SaveNotice::Failed {
                message,
                content,
                suggested_dir,
                suggested_name,
                primary_ext,
            }
        }
    }
}

fn save_dialog_pick_path(
    suggested_dir: Option<&Path>,
    suggested_name: &str,
    primary_ext: Option<&'static str>,
) -> Option<PathBuf> {
    let mut dialog = FileDialog::new().set_file_name(suggested_name);
    if let Some(dir) = suggested_dir.filter(|p| p.is_dir()) {
        dialog = dialog.set_directory(dir);
    }
    if let Some(ext) = primary_ext {
        dialog = dialog
            .add_filter("Hash File", &[ext])
            .add_filter("Text File", &["txt"]);
    } else {
        dialog = dialog.add_filter("Text File", &["txt"]);
    }
    dialog.add_filter("All Files", &["*"]).save_file()
}

fn save_content_via_dialog(
    suggested_dir: Option<&Path>,
    suggested_name: &str,
    primary_ext: Option<&'static str>,
    content: &str,
) -> Option<SaveNotice> {
    let chosen = save_dialog_pick_path(suggested_dir, suggested_name, primary_ext)?;
    let chosen_dir = chosen
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| suggested_dir.map(Path::to_path_buf));
    let notice = match std::fs::write(&chosen, content) {
        Ok(()) => SaveNotice::Saved { path: chosen },
        Err(err) => SaveNotice::Failed {
            message: format!("Failed to write '{}': {err}", chosen.display()),
            content: content.to_owned(),
            suggested_dir: chosen_dir,
            suggested_name: suggested_name.to_owned(),
            primary_ext,
        },
    };
    Some(notice)
}

fn save_single_payload_via_dialog(payload: &SingleSavePayload) -> Option<SaveNotice> {
    let parent_opt = payload
        .primary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty());
    let use_primary = payload.forced_fallback_reason.is_none();
    let suggested_name = if use_primary {
        payload.primary_path.file_name()
    } else {
        payload.fallback_txt_path.file_name()
    }
    .map_or_else(
        || "filehash.txt".to_owned(),
        |n| n.to_string_lossy().into_owned(),
    );
    let ext = use_primary.then_some(payload.primary_ext).flatten();
    save_content_via_dialog(parent_opt, &suggested_name, ext, &payload.content)
}

struct ActionableNoticeStyle<'a> {
    fill: Color32,
    border: Color32,
    title: &'a str,
    title_color: Color32,
    body: &'a str,
}

fn render_actionable_save_notice(
    ui: &mut egui::Ui,
    style: &ActionableNoticeStyle<'_>,
    suggested_dir: Option<&Path>,
    suggested_name: &str,
    primary_ext: Option<&'static str>,
    content: &str,
) -> (Option<SaveNotice>, bool) {
    let mut replacement = None;
    let mut keep = true;

    Frame::new()
        .fill(style.fill)
        .stroke(Stroke::new(1.5_f32, style.border))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(10))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(style.title).strong().color(style.title_color));
            ui.add(Label::new(RichText::new(style.body).size(12.5).color(Color32::WHITE)).wrap());
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Save As...").clicked()
                    && let Some(next) =
                        save_content_via_dialog(suggested_dir, suggested_name, primary_ext, content)
                {
                    replacement = Some(next);
                }
                if ui.button("Dismiss").clicked() {
                    keep = false;
                }
            });
        });

    (replacement, keep)
}

fn render_save_notice(ui: &mut egui::Ui, notice: &mut Option<SaveNotice>) {
    let Some(current) = notice.take() else {
        return;
    };
    let mut keep = true;
    let mut replacement: Option<SaveNotice> = None;

    match &current {
        SaveNotice::Saved { path } => {
            Frame::new()
                .fill(Color32::from_rgb(20, 83, 45))
                .stroke(Stroke::new(1.5_f32, Color32::from_rgb(34, 197, 94)))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(format!("Saved hash to '{}'.", path.display()))
                                .strong()
                                .color(Color32::WHITE),
                        );
                        if ui.button("Dismiss").clicked() {
                            keep = false;
                        }
                    });
                });
        }
        SaveNotice::FallbackWarning {
            path,
            reason,
            content,
            suggested_dir,
            suggested_name,
            primary_ext,
        } => {
            let body = format!(
                "Saved to '{}'. {reason} Please inspect the saved file.",
                path.display()
            );
            let style = ActionableNoticeStyle {
                fill: Color32::from_rgb(120, 53, 15),
                border: Color32::from_rgb(245, 158, 11),
                title: "Fallback .txt Saved - Please Check File",
                title_color: Color32::from_rgb(254, 243, 199),
                body: &body,
            };
            (replacement, keep) = render_actionable_save_notice(
                ui,
                &style,
                suggested_dir.as_deref(),
                suggested_name,
                *primary_ext,
                content,
            );
        }
        SaveNotice::Failed {
            message,
            content,
            suggested_dir,
            suggested_name,
            primary_ext,
        } => {
            let style = ActionableNoticeStyle {
                fill: Color32::from_rgb(127, 29, 29),
                border: Color32::from_rgb(239, 68, 68),
                title: "Save Failed",
                title_color: Color32::from_rgb(254, 226, 226),
                body: message,
            };
            (replacement, keep) = render_actionable_save_notice(
                ui,
                &style,
                suggested_dir.as_deref(),
                suggested_name,
                *primary_ext,
                content,
            );
        }
    }

    if let Some(next) = replacement {
        *notice = Some(next);
    } else if keep {
        *notice = Some(current);
    }
}

fn read_clipboard_digest_or_raw(
    override_algo: Option<HashAlgorithm>,
) -> Result<(String, Option<HashAlgorithm>), String> {
    let text = Clipboard::new()
        .and_then(|mut cb| cb.get_text())
        .map_err(|err| format!("Clipboard read failed: {err}"))?;
    let trimmed = text.trim();
    if (trimmed.contains('\n') || trimmed.contains('\r'))
        && let Ok(parsed) = parse_digest_str(trimmed, override_algo)
    {
        let detected = parsed.explicit_algo.then_some(parsed.algorithm);
        return Ok((parsed.hex, detected));
    }
    Ok((trimmed.to_owned(), None))
}

fn run_batch_worker_loop(
    queue: &Arc<Mutex<VecDeque<BatchTask>>>,
    sender: &mpsc::Sender<BatchWorkerMsg>,
    cancel: &Arc<AtomicBool>,
    repaint_ctx: &egui::Context,
) {
    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let task = {
            let Ok(mut guard) = queue.lock() else {
                break;
            };
            guard.pop_front()
        };
        let Some(task) = task else {
            break;
        };

        let bytes_read = Arc::new(AtomicU64::new(0));
        let started_at = Instant::now();
        let _ = sender.send(BatchWorkerMsg::Started {
            row_id: task.row_id,
            bytes_read: Arc::clone(&bytes_read),
            total_bytes: task.total_bytes,
            started_at,
        });
        repaint_ctx.request_repaint();

        let mut on_chunk = |_read: u64, _total: u64| {
            repaint_ctx.request_repaint();
        };
        let result = match &task.kind {
            BatchTaskKind::Verify(expected) => verify_target(
                &task.path,
                expected,
                Some(&bytes_read),
                Some(cancel),
                Some(&mut on_chunk),
            ),
            BatchTaskKind::ComputeOnly(algo) => compute_only(
                &task.path,
                *algo,
                Some(&bytes_read),
                Some(cancel),
                Some(&mut on_chunk),
            ),
        }
        .map_err(|err| err.to_string());
        let _ = sender.send(BatchWorkerMsg::Finished {
            row_id: task.row_id,
            result,
        });
        repaint_ctx.request_repaint();
    }
}

fn render_batch_row(
    ui: &mut egui::Ui,
    row: &mut BatchRow,
    batch_running: bool,
) -> Option<BatchRowAction> {
    let mut action: Option<BatchRowAction> = None;
    let row_locked = batch_running
        || matches!(
            row.state,
            BatchRowState::Queued | BatchRowState::Running { .. }
        );

    Frame::new()
        .fill(ui.visuals().faint_bg_color)
        .stroke(Stroke::new(
            1.0_f32,
            ui.visuals().widgets.noninteractive.bg_stroke.color,
        ))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(8))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if let Some(ctrl_act) = render_batch_row_controls(ui, row, row_locked) {
                action = Some(ctrl_act);
            }
            render_batch_row_hint(ui, row);
            ui.add_space(4.0);
            if let Some(copy_act) = render_batch_row_progress(ui, row) {
                action = Some(copy_act);
            }
        });

    action
}

fn render_batch_row_controls(
    ui: &mut egui::Ui,
    row: &mut BatchRow,
    row_locked: bool,
) -> Option<BatchRowAction> {
    let mut action: Option<BatchRowAction> = None;
    ui.horizontal(|ui| {
        let file_title = format!("{} ({})", row.relative_label, format_bytes(row.size_bytes));
        let file_resp = ui.add_sized(
            [220.0, 22.0],
            Label::new(RichText::new(file_title).strong()).truncate(),
        );
        file_resp.on_hover_text(row.path.display().to_string());

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(!row_locked, egui::Button::new("X"))
                .on_hover_text("Remove file")
                .clicked()
            {
                action = Some(BatchRowAction::Remove(row.id));
            }
            if ui
                .add_enabled(!row_locked, egui::Button::new("Check"))
                .clicked()
            {
                action = Some(BatchRowAction::Check(row.id));
            }
            if ui
                .add_enabled(!row_locked, egui::Button::new("Paste"))
                .clicked()
            {
                action = Some(BatchRowAction::Paste(row.id));
            }

            let prev_algo = row.algo_choice;
            ui.add_enabled_ui(!row_locked, |ui| {
                ComboBox::from_id_salt(("batch_algo", row.id))
                    .selected_text(row.algo_choice.label())
                    .width(105.0)
                    .show_ui(ui, |ui| {
                        for option in AlgorithmChoice::dropdown_options() {
                            ui.selectable_value(&mut row.algo_choice, option, option.label());
                        }
                    });
            });
            if row.algo_choice != prev_algo {
                row.state = BatchRowState::Idle;
                action = Some(BatchRowAction::InvalidateSave);
            }

            let hash_width = ui.available_width().max(120.0);
            let hash_resp = ui.add_enabled(
                !row_locked,
                TextEdit::singleline(&mut row.expected_input)
                    .font(FontId::new(12.5, FontFamily::Monospace))
                    .hint_text("Paste hash for this file...")
                    .desired_width(hash_width),
            );
            if hash_resp.changed() {
                row.state = BatchRowState::Idle;
                action = Some(BatchRowAction::InvalidateSave);
            }
            if !row_locked && hash_resp.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                action = Some(BatchRowAction::Check(row.id));
            }
        });
    });
    action
}

fn render_batch_row_hint(ui: &mut egui::Ui, row: &BatchRow) {
    let trimmed = row.expected_input.trim();
    if trimmed.is_empty() || !matches!(row.state, BatchRowState::Idle | BatchRowState::Cancelled) {
        return;
    }

    match parse_digest_str(trimmed, row.algo_choice.to_override()) {
        Ok(parsed) => {
            let algo_name = parsed.algorithm.as_str();
            let hex_len = parsed.hex.len();
            ui.label(
                RichText::new(format!("Detected: {algo_name} ({hex_len} hex chars)"))
                    .size(11.0)
                    .color(Color32::from_rgb(22, 163, 74)),
            );
        }
        Err(err) => {
            ui.label(
                RichText::new(format!("Digest preview: {err}"))
                    .size(11.0)
                    .color(Color32::from_rgb(217, 119, 6)),
            );
        }
    }
}

fn render_batch_row_progress(ui: &mut egui::Ui, row: &BatchRow) -> Option<BatchRowAction> {
    let bar_width = ui.available_width();

    match &row.state {
        BatchRowState::Idle => {
            ui.add(
                ProgressBar::new(0.0)
                    .text("Ready")
                    .desired_width(bar_width)
                    .desired_height(20.0),
            );
        }
        BatchRowState::Queued => {
            ui.add(
                ProgressBar::new(0.0)
                    .text("Queued...")
                    .desired_width(bar_width)
                    .desired_height(20.0),
            );
        }
        BatchRowState::Running {
            bytes_read,
            total_bytes,
            started_at,
        } => {
            let read = bytes_read.load(Ordering::Relaxed);
            let fraction = progress_fraction(read, *total_bytes);
            let percent = fraction * 100.0;
            let read_mib = bytes_to_mib(read);
            let total_mib = bytes_to_mib(*total_bytes);
            let secs = started_at.elapsed().as_secs_f64().max(1e-6);
            let mbps = if read > 0 { read_mib / secs } else { 0.0 };
            ui.add(
                ProgressBar::new(fraction)
                    .text(format!(
                        "{percent:.1}%   {read_mib:.1} / {total_mib:.1} MiB   |   {mbps:.1} MB/s"
                    ))
                    .desired_width(bar_width)
                    .desired_height(20.0),
            );
        }
        BatchRowState::Finished(report) => {
            return render_batch_row_finished(ui, report, row.id, bar_width);
        }
        BatchRowState::Cancelled => {
            ui.add(
                ProgressBar::new(0.0)
                    .text("Cancelled")
                    .desired_width(bar_width)
                    .desired_height(20.0),
            );
        }
        BatchRowState::Error(msg) => {
            ui.add(
                ProgressBar::new(1.0)
                    .fill(Color32::from_rgb(180, 83, 9))
                    .text(
                        RichText::new(format!("Error: {msg}"))
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .desired_width(bar_width)
                    .desired_height(22.0),
            );
        }
    }

    None
}

fn render_batch_row_finished(
    ui: &mut egui::Ui,
    report: &VerifyReport,
    row_id: u64,
    bar_width: f32,
) -> Option<BatchRowAction> {
    let mut action = None;
    if report.expected.is_none() {
        let label = format!(
            "100%   COMPUTED   ({}  |  {} ms  |  {:.1} MB/s)",
            report.algorithm, report.elapsed_ms, report.throughput_mbps
        );
        ui.horizontal(|ui| {
            let pb_width = (bar_width - 96.0).max(120.0);
            ui.add(
                ProgressBar::new(1.0)
                    .fill(Color32::from_rgb(30, 58, 138))
                    .text(RichText::new(label).color(Color32::WHITE).strong())
                    .desired_width(pb_width)
                    .desired_height(22.0),
            );
            if ui.button("Copy Hash").clicked() {
                action = Some(BatchRowAction::Copy(report.actual.clone()));
            }
        });
        return action;
    }

    if report.identical {
        let label = format!(
            "100%   IDENTICAL   ({}  |  {} ms  |  {:.1} MB/s)",
            report.algorithm, report.elapsed_ms, report.throughput_mbps
        );
        ui.horizontal(|ui| {
            let pb_width = (bar_width - 96.0).max(120.0);
            ui.add(
                ProgressBar::new(1.0)
                    .fill(Color32::from_rgb(22, 163, 74))
                    .text(RichText::new(label).color(Color32::WHITE).strong())
                    .desired_width(pb_width)
                    .desired_height(22.0),
            );
            if ui.button("Copy Hash").clicked() {
                action = Some(BatchRowAction::Copy(report.actual.clone()));
            }
        });
        return action;
    }

    let label = format!(
        "100%   NOT IDENTICAL. BE CAUTIOUS.   ({}  |  {} ms)",
        report.algorithm, report.elapsed_ms
    );
    ui.horizontal(|ui| {
        let pb_width = (bar_width - 102.0).max(120.0);
        ui.add(
            ProgressBar::new(1.0)
                .fill(Color32::from_rgb(220, 38, 38))
                .text(RichText::new(label).color(Color32::WHITE).strong())
                .desired_width(pb_width)
                .desired_height(22.0),
        );
        if ui.button("Copy Actual").clicked() {
            action = Some(BatchRowAction::Copy(report.actual.clone()));
        }
    });
    CollapsingHeader::new("Mismatch details (Expected vs Actual)")
        .id_salt(("batch_mismatch", row_id))
        .default_open(true)
        .show(ui, |ui| {
            let expected = report.expected.as_deref().unwrap_or("<none>");
            ui.label(
                RichText::new(format!("Expected: {expected}"))
                    .monospace()
                    .size(11.5),
            );
            ui.label(
                RichText::new(format!("Actual  : {}", report.actual))
                    .monospace()
                    .size(11.5)
                    .color(Color32::from_rgb(248, 113, 113)),
            );
        });
    action
}

#[derive(Clone, Copy)]
struct DigestCardStyle<'a> {
    title: &'a str,
    title_size: f32,
    fill: Color32,
    border: Color32,
    subtext: Color32,
}

fn render_single_digest_card(
    ui: &mut egui::Ui,
    report: &VerifyReport,
    copy_label: &str,
    style: DigestCardStyle<'_>,
) -> bool {
    let mut copy_clicked = false;

    Frame::new()
        .fill(style.fill)
        .stroke(Stroke::new(1.5_f32, style.border))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(style.title)
                        .size(style.title_size)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(8.0);
                if ui.add(banner_copy_button(copy_label)).clicked() {
                    copy_clicked = true;
                }
            });
            ui.add_space(6.0);
            render_card_details(ui, report, style.subtext);
            ui.add_space(6.0);
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 48))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(8))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Digest")
                            .size(11.5)
                            .strong()
                            .color(style.subtext),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(&report.actual)
                                .monospace()
                                .size(13.0)
                                .color(Color32::WHITE),
                        )
                        .wrap(),
                    );
                });
        });

    copy_clicked
}

fn render_mismatch_card(
    ui: &mut egui::Ui,
    report: &VerifyReport,
    expected_hex: &str,
    copy_label: &str,
) -> bool {
    let mut copy_clicked = false;
    let soft_white = Color32::from_rgb(254, 242, 242);

    Frame::new()
        .fill(Color32::from_rgb(220, 38, 38))
        .stroke(Stroke::new(1.5_f32, Color32::from_rgb(185, 28, 28)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new("NOT IDENTICAL. BE CAUTIOUS.")
                        .size(21.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(8.0);
                if ui.add(banner_copy_button(copy_label)).clicked() {
                    copy_clicked = true;
                }
            });
            ui.add_space(6.0);
            render_card_details(ui, report, soft_white);
            ui.add_space(6.0);
            Frame::new()
                .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 55))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.label(
                        RichText::new("Expected")
                            .size(11.5)
                            .strong()
                            .color(soft_white),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(expected_hex)
                                .monospace()
                                .size(13.0)
                                .color(Color32::WHITE),
                        )
                        .wrap(),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("Actual")
                            .size(11.5)
                            .strong()
                            .color(soft_white),
                    );
                    ui.add(
                        Label::new(
                            RichText::new(&report.actual)
                                .monospace()
                                .size(13.0)
                                .color(Color32::from_rgb(254, 240, 138)),
                        )
                        .wrap(),
                    );
                });
        });

    copy_clicked
}

fn render_error_card(ui: &mut egui::Ui, message: &str) {
    Frame::new()
        .fill(Color32::from_rgb(120, 53, 15))
        .stroke(Stroke::new(1.5_f32, Color32::from_rgb(245, 158, 11)))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(12))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                RichText::new("Error")
                    .size(15.0)
                    .strong()
                    .color(Color32::from_rgb(254, 243, 199)),
            );
            ui.add_space(4.0);
            ui.add(Label::new(RichText::new(message).size(13.0).color(Color32::WHITE)).wrap());
        });
}

fn render_card_details(ui: &mut egui::Ui, report: &VerifyReport, text_color: Color32) {
    let algo = &report.algorithm;
    let file = &report.file;
    let size_human = format_bytes(report.bytes);
    let bytes = report.bytes;
    let elapsed_ms = report.elapsed_ms;
    let mbps = report.throughput_mbps;

    ui.add(
        Label::new(
            RichText::new(format!("Algorithm: {algo}   |   File: {file}"))
                .size(12.5)
                .color(text_color),
        )
        .wrap(),
    );
    ui.label(
        RichText::new(format!(
            "Size: {size_human} ({bytes} bytes)   |   Time: {elapsed_ms} ms   |   Speed: {mbps:.2} MB/s"
        ))
        .size(12.5)
        .color(text_color),
    );
}

fn banner_copy_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
        .fill(Color32::from_rgba_unmultiplied(0, 0, 0, 75))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(255, 255, 255, 175),
        ))
        .corner_radius(CornerRadius::same(5))
}

fn render_drop_overlay(ctx: &egui::Context) {
    let rect = ctx.screen_rect().shrink(12.0);
    let painter = ctx.layer_painter(LayerId::new(Order::Foreground, Id::new("drop_overlay")));
    painter.rect_filled(
        rect,
        CornerRadius::same(10),
        Color32::from_rgba_unmultiplied(15, 23, 42, 205),
    );
    painter.rect_stroke(
        rect,
        CornerRadius::same(10),
        Stroke::new(2.5_f32, Color32::from_rgb(96, 165, 250)),
        StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        Align2::CENTER_CENTER,
        "Drop files, folder, or checksum .txt to verify",
        FontId::proportional(20.0),
        Color32::WHITE,
    );
}

fn build_batch_task(row: &mut BatchRow, kind: BatchTaskKind) -> Option<BatchTask> {
    let total_bytes = match std::fs::metadata(&row.path) {
        Ok(meta) if meta.is_file() => {
            row.size_bytes = meta.len();
            meta.len()
        }
        Ok(_) => {
            row.state = BatchRowState::Error("Path is not a regular file.".to_owned());
            return None;
        }
        Err(err) => {
            row.state = BatchRowState::Error(format!("Cannot access file: {err}"));
            return None;
        }
    };
    row.state = BatchRowState::Queued;
    Some(BatchTask {
        row_id: row.id,
        path: row.path.clone(),
        kind,
        total_bytes,
    })
}

struct ParsedStartupArgs {
    mode: StartupMode,
    algo: Option<AlgorithmChoice>,
    algo_error: Option<String>,
    positional_args: Vec<String>,
}

fn parse_startup_args<I>(args: I) -> ParsedStartupArgs
where
    I: IntoIterator<Item = String>,
{
    let raw_args: Vec<String> = args
        .into_iter()
        .map(|arg| strip_surrounding_quotes(&arg))
        .filter(|arg| !arg.is_empty())
        .collect();

    let mut mode = StartupMode::Normal;
    let mut algo = None;
    let mut algo_error = None;
    let mut positional_args = Vec::new();
    let mut after_double_dash = false;

    let mut arg_iter = raw_args.into_iter();
    while let Some(arg) = arg_iter.next() {
        if after_double_dash {
            positional_args.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => after_double_dash = true,
            "--verify" => mode = StartupMode::Verify,
            "--get-hash" => mode = StartupMode::GetHash,
            "--algo" => {
                if let Some(val) = arg_iter.next() {
                    match parse_algo_choice(&val) {
                        Some(choice) => algo = Some(choice),
                        None => algo_error = Some(format!("Unknown algorithm '{val}'.")),
                    }
                } else {
                    algo_error = Some("Missing value for --algo.".to_owned());
                }
            }
            _ if arg.starts_with("--algo=") => {
                let val = &arg["--algo=".len()..];
                match parse_algo_choice(val) {
                    Some(choice) => algo = Some(choice),
                    None => algo_error = Some(format!("Unknown algorithm '{val}'.")),
                }
            }
            _ => positional_args.push(arg),
        }
    }

    ParsedStartupArgs {
        mode,
        algo,
        algo_error,
        positional_args,
    }
}

fn parse_algo_choice(raw: &str) -> Option<AlgorithmChoice> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        Some(AlgorithmChoice::Auto)
    } else {
        HashAlgorithm::from_alias(trimmed).map(AlgorithmChoice::Specific)
    }
}

fn resolve_startup_pair(first: String, second: String) -> (String, String) {
    let first_path = Path::new(&first);
    let second_path = Path::new(&second);

    if !first_path.is_file() && second_path.is_file() && parse_digest_str(&first, None).is_ok() {
        return (second, first);
    }

    if first_path.is_file()
        && second_path.is_file()
        && is_small_regular_file(first_path)
        && is_text_or_checksum_extension(first_path)
        && !is_text_or_checksum_extension(second_path)
    {
        return (second, first);
    }

    (first, second)
}

fn unquote_pasted_path(raw: &str) -> Option<String> {
    raw.trim()
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .map(|inner| inner.trim().to_owned())
}

fn strip_surrounding_quotes(raw: &str) -> String {
    unquote_pasted_path(raw).unwrap_or_else(|| raw.trim().to_owned())
}

fn is_small_regular_file(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() <= MAX_HASH_FILE_BYTES)
}

#[allow(clippy::cast_precision_loss)]
fn bytes_to_mib(bytes: u64) -> f64 {
    bytes as f64 / BYTES_PER_MIB
}

#[allow(clippy::cast_precision_loss, clippy::cast_possible_truncation)]
fn progress_fraction(read: u64, total: u64) -> f32 {
    if total == 0 {
        return 1.0;
    }
    (read as f64 / total as f64).clamp(0.0, 1.0) as f32
}

#[allow(clippy::cast_precision_loss)]
fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let value = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if value < MIB {
        let kib = value / KIB;
        format!("{kib:.1} KiB")
    } else if value < GIB {
        let mib = value / MIB;
        format!("{mib:.2} MiB")
    } else {
        let gib = value / GIB;
        format!("{gib:.2} GiB")
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ActiveTab, AlgorithmChoice, AppOutcome, BatchExportMode, BatchRow, BatchRowState,
        BatchRunPurpose, HasherApp, JobFinishAction, PendingBatchConfirm, PendingBatchSave,
        PendingSingleSave, SaveNotice, SingleSaveMode, StartupMode, format_bytes,
        progress_fraction, strip_surrounding_quotes,
    };
    use hasher::algo::{HashAlgorithm, hash_bytes};
    use hasher::batch::{
        PARALLEL_LARGE_BATCH_BYTES, PARALLEL_WARN_FILE_COUNT, is_dedicated_checksum_extension,
        is_text_or_checksum_extension,
    };
    use hasher::verify::VerifyReport;
    use std::path::{Path, PathBuf};
    use tempfile::TempDir;

    #[test]
    fn quotes_stripped_cleanly() {
        assert_eq!(
            strip_surrounding_quotes(r#"  "C:\Users\me\archive.iso"  "#),
            r"C:\Users\me\archive.iso"
        );
        assert_eq!(strip_surrounding_quotes(r"C:\plain.bin"), r"C:\plain.bin");
        assert_eq!(strip_surrounding_quotes(r#""""#), "");
    }

    #[test]
    fn algorithm_choice_defaults_and_overrides() {
        assert_eq!(
            AlgorithmChoice::Auto.compute_algorithm(),
            HashAlgorithm::DEFAULT_COMPUTE_ALGORITHM
        );
        assert_eq!(AlgorithmChoice::Auto.to_override(), None);
        assert_eq!(
            AlgorithmChoice::Specific(HashAlgorithm::Blake3).compute_algorithm(),
            HashAlgorithm::Blake3
        );
        assert_eq!(
            AlgorithmChoice::Specific(HashAlgorithm::Blake3).to_override(),
            Some(HashAlgorithm::Blake3)
        );
    }

    #[test]
    fn dropdown_options_sync_with_picker_order() {
        let options: Vec<AlgorithmChoice> = AlgorithmChoice::dropdown_options().collect();
        let expected: Vec<AlgorithmChoice> = std::iter::once(AlgorithmChoice::Auto)
            .chain(
                HashAlgorithm::picker_order()
                    .iter()
                    .copied()
                    .map(AlgorithmChoice::Specific),
            )
            .collect();
        assert_eq!(options, expected);
        assert_eq!(options.len(), 1 + HashAlgorithm::picker_order().len());
    }

    #[test]
    fn progress_and_byte_formatting() {
        assert!((progress_fraction(0, 0) - 1.0).abs() < f32::EPSILON);
        assert!((progress_fraction(50, 100) - 0.5).abs() < f32::EPSILON);
        assert!((progress_fraction(150, 100) - 1.0).abs() < f32::EPSILON);
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MiB");
    }

    #[test]
    fn checksum_extensions_detected() {
        assert!(is_dedicated_checksum_extension(Path::new("file.SHA256")));
        assert!(!is_dedicated_checksum_extension(Path::new("notes.txt")));
        assert!(is_text_or_checksum_extension(Path::new("notes.txt")));
        assert!(!is_text_or_checksum_extension(Path::new("installer.exe")));
    }

    #[test]
    fn batch_folder_import_dedups_and_auto_loads_single_mixed_manifest() {
        let dir = TempDir::new().expect("tempdir");
        let f1 = dir.path().join("prog1.exe");
        let f2 = dir.path().join("prog2.exe");
        let f10 = dir.path().join("prog10.exe");
        std::fs::write(&f1, b"payload1").expect("write");
        std::fs::write(&f2, b"payload2").expect("write");
        std::fs::write(&f10, b"payload10").expect("write");

        let h1 = hash_bytes(b"payload1", HashAlgorithm::Sha256);
        let h2 = hash_bytes(b"payload2", HashAlgorithm::Md5);
        let h10 = hash_bytes(b"payload10", HashAlgorithm::Blake3);
        let manifest = dir.path().join("hashes.txt");
        std::fs::write(
            &manifest,
            format!("{h1} ./prog1.exe\n{h2} ./prog2.exe\nblake3:{h10} ./prog10.exe\n"),
        )
        .expect("write manifest");

        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        app.import_batch_folder(dir.path());

        assert_eq!(app.batch.rows.len(), 3);
        let names: Vec<&str> = app
            .batch
            .rows
            .iter()
            .map(|r| r.relative_label.as_str())
            .collect();
        assert_eq!(names, vec!["prog1.exe", "prog2.exe", "prog10.exe"]);
        assert_eq!(app.batch.rows[0].expected_input, h1);
        assert_eq!(app.batch.rows[0].algo_choice, AlgorithmChoice::Auto);
        assert_eq!(app.batch.rows[1].expected_input, h2);
        assert_eq!(
            app.batch.rows[2].algo_choice,
            AlgorithmChoice::Specific(HashAlgorithm::Blake3)
        );

        app.batch.rows[0].expected_input = "custom-edited".to_owned();
        app.import_batch_paths(&[f1], Some(dir.path()));
        assert_eq!(app.batch.rows.len(), 3);
        assert_eq!(app.batch.rows[0].expected_input, "custom-edited");
    }

    #[test]
    fn batch_preflight_warns_on_missing_hashes_and_large_parallel_batches() {
        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        let ctx = eframe::egui::Context::default();
        let per_file = (PARALLEL_LARGE_BATCH_BYTES / 5) + 1024;

        for idx in 0..PARALLEL_WARN_FILE_COUNT {
            let p = PathBuf::from(format!("missing_disk_payload_{idx}.bin"));
            app.batch.rows.push(BatchRow {
                id: u64::try_from(idx + 1).expect("id"),
                path: p.clone(),
                canonical_key: p,
                relative_label: format!("file_{idx}.bin"),
                size_bytes: per_file,
                expected_input: if idx == 0 {
                    String::new()
                } else {
                    "00000000".to_owned()
                },
                algo_choice: AlgorithmChoice::Auto,
                state: BatchRowState::Idle,
            });
        }

        app.request_check_all(&ctx);
        assert!(matches!(
            app.batch.pending_confirm,
            Some(PendingBatchConfirm::MissingHashes {
                missing_count: 1,
                filled_count: 4
            })
        ));

        app.batch.rows[0].expected_input = "00000000".to_owned();
        app.batch.pending_confirm = None;
        app.request_check_all(&ctx);
        assert!(matches!(
            app.batch.pending_confirm,
            Some(PendingBatchConfirm::LargeParallelBatch { file_count: 5, .. })
        ));
    }

    #[test]
    fn startup_directory_or_multi_file_args_open_batch_tab() {
        let dir = TempDir::new().expect("tempdir");
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, b"1").expect("write");
        std::fs::write(&b, b"2").expect("write");

        let dir_app = HasherApp::from_args([dir.path().display().to_string()]);
        assert_eq!(dir_app.active_tab, ActiveTab::BatchCheck);
        assert_eq!(dir_app.batch.rows.len(), 2);

        let multi_app = HasherApp::from_args([a.display().to_string(), b.display().to_string()]);
        assert_eq!(multi_app.active_tab, ActiveTab::BatchCheck);
        assert_eq!(multi_app.batch.rows.len(), 2);
    }

    #[test]
    fn single_save_writes_primary_prompts_mismatch_overwrite_and_fallback() {
        let dir = TempDir::new().expect("tempdir");
        let sample = dir.path().join("sample.mp4");
        std::fs::write(&sample, b"hello").expect("write");
        let sha256 = hash_bytes(b"hello", HashAlgorithm::Sha256);

        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        let ctx = eframe::egui::Context::default();
        app.set_target_file(&sample);
        app.outcome = Some(AppOutcome::Report(VerifyReport {
            status: "IDENTICAL".to_owned(),
            identical: true,
            algorithm: HashAlgorithm::Sha256.as_str().to_owned(),
            expected: Some(sha256.clone()),
            actual: sha256.clone(),
            file: sample.display().to_string(),
            bytes: 5,
            elapsed_ms: 1,
            throughput_mbps: 1.0,
        }));

        app.request_save_single_hash(SingleSaveMode::CustomHashFile, &ctx);
        let expected_primary = dir.path().join("samplemp4hash.sha256");
        assert!(matches!(
            app.single_save_notice,
            Some(SaveNotice::Saved { ref path }) if path == &expected_primary
        ));
        assert_eq!(
            std::fs::read_to_string(&expected_primary).expect("read"),
            format!("{sha256}  sample.mp4\n")
        );

        app.request_save_single_hash(SingleSaveMode::CustomHashFile, &ctx);
        assert!(matches!(
            app.pending_single_save,
            Some(PendingSingleSave::OverwriteConfirm(_))
        ));

        app.pending_single_save = None;
        app.outcome = Some(AppOutcome::Report(VerifyReport {
            status: "MISMATCH".to_owned(),
            identical: false,
            algorithm: HashAlgorithm::Sha256.as_str().to_owned(),
            expected: Some("0".repeat(64)),
            actual: sha256.clone(),
            file: sample.display().to_string(),
            bytes: 5,
            elapsed_ms: 1,
            throughput_mbps: 1.0,
        }));
        app.request_save_single_hash(SingleSaveMode::CustomHashFile, &ctx);
        assert!(matches!(
            app.pending_single_save,
            Some(PendingSingleSave::MismatchConfirm(_))
        ));

        let locked = dir.path().join("locked.bin");
        std::fs::write(&locked, b"locked").expect("write");
        let locked_hash = hash_bytes(b"locked", HashAlgorithm::Sha256);
        let blocker_primary = dir.path().join("lockedbinhash.sha256");
        std::fs::create_dir(&blocker_primary).expect("create blocking dir");
        app.set_target_file(&locked);
        app.single_save_notice = None;
        app.outcome = Some(AppOutcome::Report(VerifyReport {
            status: "COMPUTED".to_owned(),
            identical: true,
            algorithm: HashAlgorithm::Sha256.as_str().to_owned(),
            expected: None,
            actual: locked_hash.clone(),
            file: locked.display().to_string(),
            bytes: 6,
            elapsed_ms: 1,
            throughput_mbps: 1.0,
        }));
        app.request_save_single_hash(SingleSaveMode::CustomHashFile, &ctx);
        let fallback_txt = dir.path().join("lockedbinhash.txt");
        assert!(matches!(
            app.single_save_notice,
            Some(SaveNotice::FallbackWarning { ref path, .. }) if path == &fallback_txt
        ));
        assert_eq!(
            std::fs::read_to_string(&fallback_txt).expect("read"),
            format!("{locked_hash}  locked.bin\n")
        );
    }

    fn finished_report_state(
        file: &Path,
        algo: HashAlgorithm,
        expected: Option<String>,
        actual: String,
        identical: bool,
    ) -> BatchRowState {
        let status = match expected.as_deref() {
            None => "COMPUTED",
            Some(_) if identical => "IDENTICAL",
            Some(_) => "MISMATCH",
        };
        BatchRowState::Finished(VerifyReport {
            status: status.to_owned(),
            identical,
            algorithm: algo.as_str().to_owned(),
            expected,
            actual,
            file: file.display().to_string(),
            bytes: 4,
            elapsed_ms: 1,
            throughput_mbps: 1.0,
        })
    }

    #[test]
    fn batch_save_uniform_manifest_round_trips_and_prompts_overwrite() {
        let parent = TempDir::new().expect("tempdir");
        let release_dir = parent.path().join("release_dir");
        let sub = release_dir.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");

        let f1 = release_dir.join("a.bin");
        let f2 = sub.join("b.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        std::fs::write(&f2, b"beta").expect("write");

        let h1_sha = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let h2_sha = hash_bytes(b"beta", HashAlgorithm::Sha256);

        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        app.batch.include_subfolders = true;
        app.import_batch_folder(&release_dir);
        assert_eq!(
            app.batch.last_imported_folder.as_deref(),
            Some(release_dir.as_path())
        );
        assert_eq!(app.batch.rows.len(), 2);

        app.batch.rows[0].state =
            finished_report_state(&f1, HashAlgorithm::Sha256, None, h1_sha.clone(), true);
        app.batch.rows[1].state =
            finished_report_state(&f2, HashAlgorithm::Sha256, None, h2_sha.clone(), true);

        app.begin_batch_save_from_rows(BatchExportMode::CustomHashFile, false);
        let manifest_sha = release_dir.join("release_dirhash.sha256");
        assert!(matches!(
            app.batch.save_notice,
            Some(SaveNotice::Saved { ref path }) if path == &manifest_sha
        ));
        assert_eq!(
            std::fs::read_to_string(&manifest_sha).expect("read"),
            format!("{h1_sha} ./a.bin\n{h2_sha} ./sub/b.bin\n")
        );

        let mut reloaded = HasherApp::from_args(std::iter::empty::<String>());
        reloaded.batch.include_subfolders = true;
        reloaded.import_batch_folder(&release_dir);
        assert_eq!(reloaded.batch.rows[0].expected_input, h1_sha);
        assert_eq!(reloaded.batch.rows[1].expected_input, h2_sha);

        app.begin_batch_save_from_rows(BatchExportMode::CustomHashFile, false);
        assert!(matches!(
            app.batch.pending_save,
            Some(PendingBatchSave::OverwriteConfirm { .. })
        ));
    }

    #[test]
    fn batch_save_mixed_algos_mismatch_and_large_batch_guard() {
        let parent = TempDir::new().expect("tempdir");
        let release_dir = parent.path().join("release_dir");
        std::fs::create_dir_all(&release_dir).expect("mkdir");
        let f1 = release_dir.join("a.bin");
        let f2 = release_dir.join("b.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        std::fs::write(&f2, b"beta").expect("write");

        let h1_sha = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let h2_md5 = hash_bytes(b"beta", HashAlgorithm::Md5);

        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        app.import_batch_folder(&release_dir);
        app.batch.rows[0].state =
            finished_report_state(&f1, HashAlgorithm::Sha256, None, h1_sha.clone(), true);
        app.batch.rows[1].state =
            finished_report_state(&f2, HashAlgorithm::Md5, None, h2_md5.clone(), true);

        app.begin_batch_save_from_rows(BatchExportMode::CustomHashFile, false);
        let manifest_txt = release_dir.join("release_dirhash.txt");
        assert!(matches!(
            app.batch.save_notice,
            Some(SaveNotice::FallbackWarning { ref path, .. }) if path == &manifest_txt
        ));
        assert_eq!(
            std::fs::read_to_string(&manifest_txt).expect("read"),
            format!("{h1_sha} ./a.bin\n{h2_md5} ./b.bin\n")
        );

        app.batch.rows[0].state = finished_report_state(
            &f1,
            HashAlgorithm::Sha256,
            Some("0".repeat(64)),
            h1_sha,
            false,
        );
        app.begin_batch_save_from_rows(BatchExportMode::CustomHashFile, false);
        assert!(matches!(
            app.batch.pending_save,
            Some(PendingBatchSave::QualityWarning {
                mismatch_count: 1,
                incomplete_count: 0,
                ..
            })
        ));

        let mut large_app = HasherApp::from_args(std::iter::empty::<String>());
        let ctx = eframe::egui::Context::default();
        let per_file = (PARALLEL_LARGE_BATCH_BYTES / 5) + 1024;
        for idx in 0..PARALLEL_WARN_FILE_COUNT {
            let p = PathBuf::from(format!("large_payload_{idx}.bin"));
            large_app.batch.rows.push(BatchRow {
                id: u64::try_from(idx + 1).expect("id"),
                path: p.clone(),
                canonical_key: p,
                relative_label: format!("large_{idx}.bin"),
                size_bytes: per_file,
                expected_input: String::new(),
                algo_choice: AlgorithmChoice::Auto,
                state: BatchRowState::Idle,
            });
        }
        large_app.request_save_batch(BatchExportMode::CustomHashFile, &ctx);
        assert!(matches!(
            large_app.batch.pending_confirm,
            Some(PendingBatchConfirm::LargeParallelBatch {
                file_count: 5,
                purpose: BatchRunPurpose::SaveHashes(BatchExportMode::CustomHashFile),
                ..
            })
        ));
    }

    #[test]
    fn startup_flags_verify_get_hash_algo_and_double_dash() {
        let dir = TempDir::new().expect("tempdir");
        let file_a = dir.path().join("payload.bin");
        let file_b = dir.path().join("second.bin");
        let dashed = dir.path().join("--verify");
        std::fs::write(&file_a, b"alpha").expect("write");
        std::fs::write(&file_b, b"beta").expect("write");
        std::fs::write(&dashed, b"gamma").expect("write");

        let verify_single =
            HasherApp::from_args(["--verify".to_owned(), file_a.display().to_string()]);
        assert_eq!(verify_single.startup_mode, StartupMode::Verify);
        assert_eq!(verify_single.active_tab, ActiveTab::SingleFile);
        assert_eq!(verify_single.file_path, file_a.display().to_string());
        assert_eq!(verify_single.algo_choice, AlgorithmChoice::Auto);

        let get_hash_single = HasherApp::from_args([
            "--get-hash".to_owned(),
            "--algo".to_owned(),
            "blake3".to_owned(),
            "--".to_owned(),
            file_a.display().to_string(),
        ]);
        assert_eq!(get_hash_single.startup_mode, StartupMode::GetHash);
        assert_eq!(get_hash_single.active_tab, ActiveTab::SingleFile);
        assert_eq!(
            get_hash_single.algo_choice,
            AlgorithmChoice::Specific(HashAlgorithm::Blake3)
        );
        assert_eq!(get_hash_single.file_path, file_a.display().to_string());

        let after_dd = HasherApp::from_args([
            "--verify".to_owned(),
            "--".to_owned(),
            dashed.display().to_string(),
        ]);
        assert_eq!(after_dd.startup_mode, StartupMode::Verify);
        assert_eq!(after_dd.file_path, dashed.display().to_string());

        let batch_get = HasherApp::from_args([
            "--get-hash".to_owned(),
            "--algo=sha512".to_owned(),
            file_a.display().to_string(),
            file_b.display().to_string(),
        ]);
        assert_eq!(batch_get.startup_mode, StartupMode::GetHash);
        assert_eq!(batch_get.active_tab, ActiveTab::BatchCheck);
        assert_eq!(batch_get.batch.rows.len(), 2);
        assert!(
            batch_get
                .batch
                .rows
                .iter()
                .all(|r| r.algo_choice == AlgorithmChoice::Specific(HashAlgorithm::Sha512))
        );

        let bad_algo = HasherApp::from_args([
            "--verify".to_owned(),
            "--algo".to_owned(),
            "not-an-algo".to_owned(),
            file_a.display().to_string(),
        ]);
        assert!(matches!(bad_algo.outcome, Some(AppOutcome::Error(_))));
    }

    #[test]
    fn clipboard_prefill_parses_valid_digests_and_rejects_invalid() {
        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        let sha256 = hash_bytes(b"hello", HashAlgorithm::Sha256);
        assert!(app.try_prefill_expected_digest(&sha256, None));
        assert_eq!(app.expected_input, sha256);
        assert_eq!(app.algo_choice, AlgorithmChoice::Auto);

        let mut blake_app = HasherApp::from_args(std::iter::empty::<String>());
        let b3 = hash_bytes(b"hello", HashAlgorithm::Blake3);
        assert!(blake_app.try_prefill_expected_digest(&format!("blake3:{b3}"), None));
        assert_eq!(blake_app.expected_input, b3);
        assert_eq!(
            blake_app.algo_choice,
            AlgorithmChoice::Specific(HashAlgorithm::Blake3)
        );

        let mut multiline_b3_app = HasherApp::from_args(std::iter::empty::<String>());
        assert!(multiline_b3_app.try_prefill_expected_digest(&b3, Some(HashAlgorithm::Blake3)));
        assert_eq!(multiline_b3_app.expected_input, b3);
        assert_eq!(
            multiline_b3_app.algo_choice,
            AlgorithmChoice::Specific(HashAlgorithm::Blake3)
        );

        let mut invalid_app = HasherApp::from_args(std::iter::empty::<String>());
        invalid_app.expected_input = "keep-me".to_owned();
        assert!(!invalid_app.try_prefill_expected_digest("not a digest", None));
        assert!(!invalid_app.try_prefill_expected_digest("   ", None));
        assert_eq!(invalid_app.expected_input, "keep-me");
    }

    #[test]
    fn startup_mode_auto_starts_single_file_jobs() {
        let dir = TempDir::new().expect("tempdir");
        let f1 = dir.path().join("a.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        let h1 = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let ctx = eframe::egui::Context::default();

        let mut get_single = HasherApp::from_args([
            "--get-hash".to_owned(),
            "--algo".to_owned(),
            "blake3".to_owned(),
            f1.display().to_string(),
        ]);
        get_single.apply_startup_mode(&ctx);
        assert_eq!(
            get_single.running.as_ref().map(|j| j.finish_action),
            Some(JobFinishAction::CopyHash)
        );
        let b3_h1 = hash_bytes(b"alpha", HashAlgorithm::Blake3);
        for _ in 0..100 {
            get_single.poll_worker(&ctx);
            if get_single.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(
            get_single.outcome,
            Some(AppOutcome::Report(ref rep)) if rep.actual == b3_h1 && rep.expected.is_none()
        ));

        let single_manifest = dir.path().join("a.sha256");
        std::fs::write(&single_manifest, format!("{h1}  a.bin\n")).expect("write");
        let mut verify_single = HasherApp::from_args([
            "--verify".to_owned(),
            f1.display().to_string(),
            single_manifest.display().to_string(),
        ]);
        verify_single.apply_startup_mode(&ctx);
        assert!(verify_single.running.is_some());
        for _ in 0..100 {
            verify_single.poll_worker(&ctx);
            if verify_single.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(
            verify_single.outcome,
            Some(AppOutcome::Report(ref rep)) if rep.identical && rep.actual == h1
        ));
    }

    #[test]
    fn startup_mode_auto_starts_batch_jobs() {
        let dir = TempDir::new().expect("tempdir");
        let f1 = dir.path().join("a.bin");
        let f2 = dir.path().join("b.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        std::fs::write(&f2, b"beta").expect("write");
        let h1 = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let h2 = hash_bytes(b"beta", HashAlgorithm::Sha256);
        let ctx = eframe::egui::Context::default();

        let mut batch_no_manifest =
            HasherApp::from_args(["--verify".to_owned(), dir.path().display().to_string()]);
        batch_no_manifest.apply_startup_mode(&ctx);
        assert_eq!(batch_no_manifest.active_tab, ActiveTab::BatchCheck);
        assert!(batch_no_manifest.batch.running.is_none());

        let manifest = dir.path().join("hashes.sha256");
        std::fs::write(&manifest, format!("{h1} ./a.bin\n{h2} ./b.bin\n")).expect("write");
        let mut batch_verify =
            HasherApp::from_args(["--verify".to_owned(), dir.path().display().to_string()]);
        batch_verify.apply_startup_mode(&ctx);
        assert!(batch_verify.batch.running.is_some());
        for _ in 0..100 {
            batch_verify.poll_batch_worker(&ctx);
            if batch_verify.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            batch_verify.batch.rows.iter().all(|row| {
                matches!(row.state, BatchRowState::Finished(ref rep) if rep.identical)
            })
        );

        let mut batch_get = HasherApp::from_args([
            "--get-hash".to_owned(),
            f1.display().to_string(),
            f2.display().to_string(),
        ]);
        batch_get.apply_startup_mode(&ctx);
        assert!(batch_get.batch.running.is_some());
        for _ in 0..100 {
            batch_get.poll_batch_worker(&ctx);
            if batch_get.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(batch_get.batch.rows.iter().all(|row| {
            matches!(row.state, BatchRowState::Finished(ref rep) if rep.expected.is_none())
        }));

        let mut large_verify = HasherApp::from_args(std::iter::empty::<String>());
        large_verify.active_tab = ActiveTab::BatchCheck;
        large_verify.startup_mode = StartupMode::Verify;
        let per_file = (PARALLEL_LARGE_BATCH_BYTES / 5) + 1024;
        for idx in 0..PARALLEL_WARN_FILE_COUNT {
            let p = PathBuf::from(format!("large_verify_{idx}.bin"));
            large_verify.batch.rows.push(BatchRow {
                id: u64::try_from(idx + 1).expect("id"),
                path: p.clone(),
                canonical_key: p,
                relative_label: format!("large_verify_{idx}.bin"),
                size_bytes: per_file,
                expected_input: h1.clone(),
                algo_choice: AlgorithmChoice::Auto,
                state: BatchRowState::Idle,
            });
        }
        large_verify.apply_startup_mode(&ctx);
        assert!(matches!(
            large_verify.batch.pending_confirm,
            Some(PendingBatchConfirm::LargeParallelBatch {
                file_count: 5,
                purpose: BatchRunPurpose::CheckAll,
                ..
            })
        ));
    }

    #[test]
    fn gui_checksum_txt_single_auto_save_overwrite_source_skip_and_best_algo() {
        let dir = TempDir::new().expect("tempdir");
        let sample = dir.path().join("payload.bin");
        std::fs::write(&sample, b"hello").expect("write");
        let sha256 = hash_bytes(b"hello", HashAlgorithm::Sha256);
        let b3 = hash_bytes(b"hello", HashAlgorithm::Blake3);
        let ctx = eframe::egui::Context::default();

        // 1. Auto-save defaults ON and writes checksum.txt after Compute Only.
        let mut app = HasherApp::from_args([sample.display().to_string()]);
        assert!(app.auto_save_checksum);
        app.start_verification(&ctx);
        for _ in 0..100 {
            app.poll_worker(&ctx);
            if app.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let checksum_path = dir.path().join("checksum.txt");
        assert!(checksum_path.is_file());
        assert_eq!(
            std::fs::read_to_string(&checksum_path).expect("read"),
            format!("sha256:{sha256}  payload.bin\n")
        );

        // 2. Re-running auto-save when checksum.txt already exists prompts OverwriteConfirm.
        app.start_verification(&ctx);
        for _ in 0..100 {
            app.poll_worker(&ctx);
            if app.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(matches!(
            app.pending_single_save,
            Some(PendingSingleSave::OverwriteConfirm(ref p)) if p.primary_path == checksum_path
        ));

        // 3. Loading checksum.txt picks strongest algo (BLAKE3) and skips auto-save overwrite.
        std::fs::write(
            &checksum_path,
            format!("sha256:{sha256}  payload.bin\nblake3:{b3}  payload.bin\n"),
        )
        .expect("write multi");
        let mut verify_app = HasherApp::from_args([sample.display().to_string()]);
        verify_app.load_expected_from_file(&checksum_path);
        assert_eq!(
            verify_app.algo_choice,
            AlgorithmChoice::Specific(HashAlgorithm::Blake3)
        );
        verify_app.start_verification(&ctx);
        for _ in 0..100 {
            verify_app.poll_worker(&ctx);
            if verify_app.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(verify_app.pending_single_save.is_none());
        assert!(
            verify_app
                .info_message
                .as_deref()
                .is_some_and(|m| m.contains("Skipped auto-save checksum.txt"))
        );

        // 4. Mismatch never auto-saves.
        let mut mismatch_app = HasherApp::from_args([sample.display().to_string()]);
        mismatch_app.expected_input = "0".repeat(64);
        std::fs::remove_file(&checksum_path).expect("remove");
        mismatch_app.start_verification(&ctx);
        for _ in 0..100 {
            mismatch_app.poll_worker(&ctx);
            if mismatch_app.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(!checksum_path.exists());
    }

    #[test]
    fn gui_checksums_txt_batch_auto_save_unrelated_folders_and_source_skip() {
        let parent = TempDir::new().expect("tempdir");
        let folder = parent.path().join("bundle");
        let sub = folder.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let f1 = folder.join("a.bin");
        let f2 = sub.join("b.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        std::fs::write(&f2, b"beta").expect("write");
        let h1 = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let h2 = hash_bytes(b"beta", HashAlgorithm::Sha256);
        let ctx = eframe::egui::Context::default();

        // 1. Auto-save defaults ON and writes checksums.txt with SHA-256 and ./relative paths.
        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        assert!(app.batch.auto_save_checksums);
        app.active_tab = ActiveTab::BatchCheck;
        app.batch.include_subfolders = true;
        app.import_batch_folder(&folder);
        app.start_batch_compute_only(&ctx);
        for _ in 0..100 {
            app.poll_batch_worker(&ctx);
            if app.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let checksums_path = folder.join("checksums.txt");
        assert!(checksums_path.is_file());
        assert_eq!(
            std::fs::read_to_string(&checksums_path).expect("read"),
            format!("sha256:{h1} ./a.bin\nsha256:{h2} ./sub/b.bin\n")
        );

        // 2. Re-importing folder auto-loads checksums.txt and skips auto-save overwrite after verify.
        let mut verify_app = HasherApp::from_args(std::iter::empty::<String>());
        verify_app.active_tab = ActiveTab::BatchCheck;
        verify_app.batch.include_subfolders = true;
        verify_app.import_batch_folder(&folder);
        verify_app.request_check_all(&ctx);
        for _ in 0..100 {
            verify_app.poll_batch_worker(&ctx);
            if verify_app.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(verify_app.batch.pending_save.is_none());
        assert!(
            verify_app
                .batch
                .info_message
                .as_deref()
                .is_some_and(|m| m.contains("Skipped auto-save checksums.txt"))
        );

        // 3. Unrelated folders skip auto-save with notice instead of opening Save As dialog.
        let dir_x = parent.path().join("x");
        let dir_y = parent.path().join("y");
        std::fs::create_dir_all(&dir_x).expect("mkdir");
        std::fs::create_dir_all(&dir_y).expect("mkdir");
        let fx = dir_x.join("x.bin");
        let fy = dir_y.join("y.bin");
        std::fs::write(&fx, b"x").expect("write");
        std::fs::write(&fy, b"y").expect("write");

        let mut split_app = HasherApp::from_args([
            "--get-hash".to_owned(),
            fx.display().to_string(),
            fy.display().to_string(),
        ]);
        split_app.apply_startup_mode(&ctx);
        for _ in 0..100 {
            split_app.poll_batch_worker(&ctx);
            if split_app.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            split_app
                .batch
                .info_message
                .as_deref()
                .is_some_and(|m| m.contains("files span multiple folders"))
        );
    }

    fn drain_batch(app: &mut HasherApp, ctx: &eframe::egui::Context) {
        assert!(app.batch.running.is_some());
        for _ in 0..100 {
            app.poll_batch_worker(ctx);
            if app.batch.running.is_none() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(
            app.batch.running.is_none(),
            "batch worker did not finish in time"
        );
    }

    #[test]
    fn batch_check_without_hashes_creates_sha256_checksums_and_partial_fills_empty_rows() {
        let parent = TempDir::new().expect("tempdir");
        let folder = parent.path().join("batch_sha256");
        let sub = folder.join("sub");
        std::fs::create_dir_all(&sub).expect("mkdir");
        let f1 = folder.join("a.bin");
        let f2 = sub.join("b.bin");
        std::fs::write(&f1, b"alpha").expect("write");
        std::fs::write(&f2, b"beta").expect("write");
        let h1_sha256 = hash_bytes(b"alpha", HashAlgorithm::Sha256);
        let h2_sha256 = hash_bytes(b"beta", HashAlgorithm::Sha256);
        let h1_blake3 = hash_bytes(b"alpha", HashAlgorithm::Blake3);
        let h2_md5 = hash_bytes(b"beta", HashAlgorithm::Md5);
        let ctx = eframe::egui::Context::default();

        // 1. Dynamic primary button labels for empty, single, multi, and filled batches.
        let mut app = HasherApp::from_args(std::iter::empty::<String>());
        assert_eq!(app.batch_primary_button_label(), "Check All");
        app.import_batch_paths(std::slice::from_ref(&f1), Some(&folder));
        assert_eq!(app.batch_primary_button_label(), "Create checksum.txt");
        app.import_batch_paths(std::slice::from_ref(&f2), Some(&folder));
        app.batch.last_imported_folder = Some(folder.clone());
        assert_eq!(app.batch_primary_button_label(), "Create checksums.txt");

        // 2. 0-hash Check All forces SHA-256 on all rows and writes checksums.txt even with auto-save off.
        app.batch.auto_save_checksums = false;
        app.batch.rows[0].algo_choice = AlgorithmChoice::Specific(HashAlgorithm::Md5);
        app.batch.rows[1].algo_choice = AlgorithmChoice::Specific(HashAlgorithm::Blake3);
        app.batch.rows[1].state =
            finished_report_state(&f2, HashAlgorithm::Md5, None, h2_md5, true);
        app.request_check_all(&ctx);
        drain_batch(&mut app, &ctx);
        let checksums_path = folder.join("checksums.txt");
        assert!(checksums_path.is_file());
        assert_eq!(
            std::fs::read_to_string(&checksums_path).expect("read"),
            format!("sha256:{h1_sha256} ./a.bin\nsha256:{h2_sha256} ./sub/b.bin\n")
        );

        // 3. Partial-hash prompt -> verify filled row (BLAKE3) + SHA-256 empty row -> checksums.txt.
        std::fs::remove_file(&checksums_path).expect("remove");
        app.batch.rows[0].expected_input = h1_blake3.clone();
        app.batch.rows[0].algo_choice = AlgorithmChoice::Specific(HashAlgorithm::Blake3);
        app.batch.rows[0].state = BatchRowState::Idle;
        app.batch.rows[1].expected_input.clear();
        app.batch.rows[1].algo_choice = AlgorithmChoice::Specific(HashAlgorithm::Md5);
        app.batch.rows[1].state = BatchRowState::Idle;
        assert_eq!(app.batch_primary_button_label(), "Check All");

        app.request_check_all(&ctx);
        assert!(matches!(
            app.batch.pending_confirm,
            Some(PendingBatchConfirm::MissingHashes {
                missing_count: 1,
                filled_count: 1
            })
        ));
        app.request_create_batch_checksums_txt(&ctx);
        drain_batch(&mut app, &ctx);
        assert!(matches!(
            app.batch.rows[0].state,
            BatchRowState::Finished(ref rep) if rep.identical && rep.algorithm == "BLAKE3"
        ));
        assert!(matches!(
            app.batch.rows[1].state,
            BatchRowState::Finished(ref rep) if rep.expected.is_none() && rep.algorithm == "SHA-256"
        ));
        assert_eq!(
            std::fs::read_to_string(&checksums_path).expect("read"),
            format!("blake3:{h1_blake3} ./a.bin\nsha256:{h2_sha256} ./sub/b.bin\n")
        );

        // 4. Existing checksums.txt prompts overwrite; partial-hash mismatch triggers quality warning.
        app.request_create_batch_checksums_txt(&ctx);
        drain_batch(&mut app, &ctx);
        assert!(matches!(
            app.batch.pending_save,
            Some(PendingBatchSave::OverwriteConfirm { ref primary_path, .. })
                if primary_path == &checksums_path
        ));

        app.batch.rows[0].expected_input = "0".repeat(64);
        app.request_create_batch_checksums_txt(&ctx);
        drain_batch(&mut app, &ctx);
        assert!(matches!(
            app.batch.pending_save,
            Some(PendingBatchSave::QualityWarning {
                mismatch_count: 1,
                incomplete_count: 0,
                ..
            })
        ));
    }

    #[test]
    fn batch_check_without_hashes_triggers_large_parallel_warning() {
        let mut large_app = HasherApp::from_args(std::iter::empty::<String>());
        let ctx = eframe::egui::Context::default();
        let per_file = (PARALLEL_LARGE_BATCH_BYTES / 5) + 1024;
        for idx in 0..PARALLEL_WARN_FILE_COUNT {
            let p = PathBuf::from(format!("large_no_hash_{idx}.bin"));
            large_app.batch.rows.push(BatchRow {
                id: u64::try_from(idx + 1).expect("id"),
                path: p.clone(),
                canonical_key: p,
                relative_label: format!("large_no_hash_{idx}.bin"),
                size_bytes: per_file,
                expected_input: String::new(),
                algo_choice: AlgorithmChoice::Auto,
                state: BatchRowState::Idle,
            });
        }
        large_app.request_check_all(&ctx);
        assert!(matches!(
            large_app.batch.pending_confirm,
            Some(PendingBatchConfirm::LargeParallelBatch {
                file_count: 5,
                purpose: BatchRunPurpose::CreateSha256Checksums,
                ..
            })
        ));
    }
}
