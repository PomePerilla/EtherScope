use crate::AppState;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::UNIX_EPOCH,
};
use tauri::State;

const RECENT_LIMIT: usize = 20;

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CaptureFile {
    path: String,
    name: String,
    size: u64,
    modified_ms: u64,
}

impl CaptureFile {
    fn new(path: &Path, metadata: &fs::Metadata) -> Option<Self> {
        Some(Self {
            path: path.to_string_lossy().into_owned(),
            name: path.file_name()?.to_string_lossy().into_owned(),
            size: metadata.len(),
            modified_ms: metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |duration| duration.as_millis() as u64),
        })
    }
}

pub struct RecentCaptures {
    path: PathBuf,
    entries: Vec<CaptureFile>,
}

impl RecentCaptures {
    pub fn load(path: PathBuf) -> Self {
        let mut entries: Vec<CaptureFile> = fs::read(&path)
            .ok()
            .filter(|bytes| bytes.len() <= 1024 * 1024)
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        entries.truncate(RECENT_LIMIT);
        Self { path, entries }
    }

    pub fn remember(&mut self, path: &Path) -> Result<(), String> {
        let metadata = fs::metadata(path).map_err(|error| error.to_string())?;
        let Some(entry) = CaptureFile::new(path, &metadata) else {
            return Ok(());
        };
        self.remove_path(&entry.path);
        self.entries.insert(0, entry);
        self.entries.truncate(RECENT_LIMIT);
        self.save()
    }

    fn remove_path(&mut self, path: &str) {
        self.entries.retain(|entry| {
            if cfg!(windows) {
                !entry.path.eq_ignore_ascii_case(path)
            } else {
                entry.path != path
            }
        });
    }

    fn save(&self) -> Result<(), String> {
        fs::create_dir_all(self.path.parent().ok_or("Invalid settings path")?)
            .map_err(|error| error.to_string())?;
        let contents = serde_json::to_vec(&self.entries).map_err(|error| error.to_string())?;
        etherscope_core::file::write_bytes_atomic(&self.path, &contents, &AtomicBool::new(false))
            .map_err(|error| error.to_string())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordingDirectory {
    path: String,
    files: Vec<CaptureFile>,
    error: Option<String>,
}

fn list_recordings(directory: &Path) -> std::io::Result<Vec<CaptureFile>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(directory)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if !path.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("pcap") || extension.eq_ignore_ascii_case("pcapng")
        }) || !entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            continue;
        }
        if let Ok(metadata) = entry.metadata() {
            result.extend(CaptureFile::new(&path, &metadata));
        }
    }
    result.sort_by(|left, right| {
        right
            .modified_ms
            .cmp(&left.modified_ms)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(result)
}

#[tauri::command]
pub fn recent_captures(state: State<'_, AppState>) -> Result<Vec<CaptureFile>, String> {
    Ok(state
        .recent_captures
        .lock()
        .map_err(|_| "Capture history failed")?
        .entries
        .clone())
}

#[tauri::command]
pub async fn forget_recent_capture(
    state: State<'_, AppState>,
    path: String,
) -> Result<Vec<CaptureFile>, String> {
    let history = state.recent_captures.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let mut history = history.lock().map_err(|_| "Capture history failed")?;
        history.remove_path(&path);
        history.save()?;
        Ok(history.entries.clone())
    })
    .await
    .map_err(|error| error.to_string())?
}

#[tauri::command]
pub async fn recording_directory(state: State<'_, AppState>) -> Result<RecordingDirectory, String> {
    let path = state
        .settings
        .lock()
        .map_err(|_| "Settings unavailable")?
        .value
        .recording
        .directory
        .clone();
    tauri::async_runtime::spawn_blocking(move || {
        let (files, error) = if path.trim().is_empty() {
            (Vec::new(), None)
        } else {
            match list_recordings(Path::new(&path)) {
                Ok(files) => (files, None),
                Err(error) => (Vec::new(), Some(error.to_string())),
            }
        };
        RecordingDirectory { path, files, error }
    })
    .await
    .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    #[test]
    fn recent_captures_reload_and_directory_lists_only_completed_capture_files() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("pm-library-{}-{stamp}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let store = root.join("history.json");
        let a = root.join("a.PCAP");
        let b = root.join("b.pcapng");
        let partial = root.join("temporary.pcapng.partial");
        let folder = root.join("folder.pcapng");
        for path in [&a, &b, &partial] {
            fs::write(path, [0u8; 8]).unwrap();
        }
        fs::create_dir(&folder).unwrap();

        let mut history = RecentCaptures::load(store.clone());
        history.remember(&a).unwrap();
        history.remember(&b).unwrap();
        history.remember(&a).unwrap();
        let mut persisted = RecentCaptures::load(store.clone());
        assert_eq!(
            persisted
                .entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["a.PCAP", "b.pcapng"]
        );
        persisted.remove_path(a.to_str().unwrap());
        persisted.save().unwrap();
        assert!(a.is_file());
        assert_eq!(
            RecentCaptures::load(store.clone()).entries[0].name,
            "b.pcapng"
        );
        let mut names: Vec<_> = list_recordings(&root)
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        names.sort();
        assert_eq!(names, ["a.PCAP", "b.pcapng"]);

        for path in [a, b, partial, store] {
            fs::remove_file(path).unwrap();
        }
        fs::remove_dir(folder).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
