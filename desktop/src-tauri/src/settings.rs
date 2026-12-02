use etherscope_engine::{recording::RecordingSettings, session::DisplayFilter};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub version: u32,
    pub theme: String,
    pub language: String,
    pub device: String,
    pub bpf: String,
    pub filter: DisplayFilter,
    pub recording: RecordingSettings,
    pub paths: BTreeMap<String, String>,
    pub layout_v1: serde_json::Value,
    pub imported_from: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            version: 1,
            theme: "light".into(),
            language: "zh-CN".into(),
            device: String::new(),
            bpf: String::new(),
            filter: DisplayFilter::default(),
            recording: RecordingSettings {
                prefix: "Packet-Meridian".into(),
                ..RecordingSettings::default()
            },
            paths: BTreeMap::new(),
            layout_v1: serde_json::json!({}),
            imported_from: String::new(),
        }
    }
}
pub struct Store {
    pub value: Settings,
    path: PathBuf,
}
impl Store {
    pub fn load(path: PathBuf) -> Self {
        let mut value: Settings = std::fs::read(&path)
            .ok()
            .filter(|v| v.len() <= 1024 * 1024)
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default();
        if value
            .filter
            .application
            .as_ref()
            .is_some_and(|s| s.target.is_some())
        {
            value.filter.application = None;
        }
        Self { value, path }
    }
    pub fn save(&mut self, mut value: Settings) -> Result<(), String> {
        if !["dark", "light"].contains(&value.theme.as_str())
            || !["zh-CN", "zh-TW", "en"].contains(&value.language.as_str())
            || value.bpf.len() > 65535
            || value.device.len() > 65535
        {
            return Err("Invalid preview settings".into());
        }
        value
            .filter
            .addresses
            .validate()
            .map_err(|e| e.to_string())?;
        etherscope_core::filter::compile(&value.filter.expression).map_err(|e| e.to_string())?;
        if let Some(selection) = &value.filter.application {
            selection.validate().map_err(|e| e.to_string())?;
        }
        value.version = 1;
        let mut disk = value.clone();
        if disk
            .filter
            .application
            .as_ref()
            .is_some_and(|s| s.target.is_some())
        {
            disk.filter.application = None;
        }
        let bytes = serde_json::to_vec_pretty(&disk).map_err(|e| e.to_string())?;
        if bytes.len() > 1024 * 1024 {
            return Err("Preview settings exceed limit".into());
        }
        let dir = self.path.parent().ok_or("Invalid settings path")?;
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let temp = self.path.with_extension("json.tmp");
        use std::io::Write;
        let mut out = std::fs::File::create(&temp).map_err(|e| e.to_string())?;
        out.write_all(&bytes)
            .and_then(|_| out.sync_all())
            .map_err(|e| e.to_string())?;
        drop(out);
        std::fs::rename(&temp, &self.path).map_err(|e| e.to_string())?;
        self.value = value;
        Ok(())
    }
    pub fn import_previous(&mut self, path: &Path) -> Result<Settings, String> {
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            return self.import_ini(path);
        }
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if bytes.len() > 1024 * 1024 {
            return Err("Legacy settings exceed limit".into());
        }
        let old: Settings = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        let mut value = self.value.clone();
        value.theme = old.theme;
        value.language = old.language;
        value.device = old.device;
        value.bpf = old.bpf;
        value.filter = old.filter;
        value.filter.time_range = None;
        if value
            .filter
            .application
            .as_ref()
            .is_some_and(|s| s.target.is_some())
        {
            value.filter.application = None;
        }
        value.filter.addresses.conversation = None;
        value.recording = old.recording;
        value.imported_from = path.to_string_lossy().into_owned();
        self.save(value)?;
        Ok(self.value.clone())
    }
    pub fn import_ini(&mut self, path: &Path) -> Result<Settings, String> {
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if bytes.len() > 1024 * 1024 {
            return Err("Legacy settings exceed limit".into());
        }
        let text = String::from_utf8_lossy(&bytes);
        let mut section = String::new();
        let mut entries = BTreeMap::new();
        for line in text.trim_start_matches('\u{feff}').lines() {
            let line = line.trim();
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].into();
                continue;
            }
            if line.starts_with([';', '#']) {
                continue;
            }
            if let Some((key, val)) = line.split_once('=') {
                entries.insert(
                    format!("{section}/{}", key.trim().replace('\\', "/")),
                    unescape(val.trim().trim_matches('"')),
                );
            }
        }
        let mut value = self.value.clone();
        for (key, item) in &entries {
            match key.as_str() {
                "ui/dark" => value.theme = if item == "true" { "dark" } else { "light" }.into(),
                "ui/language" => {
                    value.language = match item.as_str() {
                        "zh_TW" | "zh-TW" => "zh-TW",
                        "en" | "en_US" => "en",
                        _ => "zh-CN",
                    }
                    .into()
                }
                "capture/device" => value.device = item.clone(),
                "capture/bpf" => value.bpf = item.clone(),
                "filter/mac" => value.filter.addresses.mac = item.clone(),
                "filter/ip" => value.filter.addresses.ip = item.clone(),
                "filter/protocol" => value.filter.addresses.protocol = item.clone(),
                "filter/expression" => value.filter.expression = item.clone(),
                "filter/icmpType" => value.filter.addresses.icmp_type = item.parse().ok(),
                "filter/macDirection" => value.filter.addresses.mac_direction = direction(item),
                "filter/ipDirection" => value.filter.addresses.ip_direction = direction(item),
                "recording/directory" => value.recording.directory = item.clone(),
                "recording/fileMiB" => {
                    value.recording.segment_mib = item.parse().unwrap_or(128).clamp(1, 4096)
                }
                key if key.starts_with("files/") => {
                    value.paths.insert(key[6..].into(), item.clone());
                }
                _ => {}
            }
        }
        value.imported_from = path.to_string_lossy().into_owned();
        self.save(value.clone())?;
        Ok(value)
    }
}
fn direction(text: &str) -> etherscope_core::filter::Direction {
    use etherscope_core::filter::Direction::*;
    match text {
        "1" => Source,
        "2" => Destination,
        _ => Either,
    }
}
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('\\') => out.push('\\'),
            Some('x') => {
                let mut hex = String::new();
                for _ in 0..4 {
                    if chars.peek().is_some_and(|c| c.is_ascii_hexdigit()) {
                        hex.push(chars.next().unwrap());
                    } else {
                        break;
                    }
                }
                if let Ok(n) = u32::from_str_radix(&hex, 16) {
                    if let Some(c) = char::from_u32(n) {
                        out.push(c);
                    }
                }
            }
            Some(c) => {
                out.push('\\');
                out.push(c);
            }
            None => out.push('\\'),
        }
    }
    out
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn import_is_read_only_and_preserves_qt_layout() {
        let dir =
            std::env::temp_dir().join(format!("etherscope-rust-settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("old.ini");
        let content="[ui]\ndark=false\nlanguage=en\ngeometry=@ByteArray(old)\n[capture]\nbpf=tcp port 80\n[filter]\nip=::1\nexpression=tcp\n";
        std::fs::write(&old, content).unwrap();
        let mut s = Store::load(dir.join("preview.json"));
        let v = s.import_ini(&old).unwrap();
        assert_eq!(v.theme, "light");
        assert_eq!(v.filter.addresses.ip, "::1");
        assert_eq!(std::fs::read_to_string(old).unwrap(), content);
    }
}
