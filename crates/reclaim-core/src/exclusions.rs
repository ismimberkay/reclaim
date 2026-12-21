use std::path::{Path, PathBuf};

use crate::models::ItemCategory;
use crate::path_safety::windows_long_path;

pub const DEFAULT_STEAM_SCREENSHOT_CAP_MB: u64 = 50;
pub const LARGE_BIN_EXCLUSION_BYTES: u64 = 50 * 1024 * 1024;

const AI_MODEL_DIR_NAMES: &[&str] = &[
    "models",
    "loras",
    "embeddings",
    "huggingface",
    ".lmstudio",
    "comfyui",
];

const AI_CHECKPOINT_CONTEXT_NAMES: &[&str] = &[
    "ai",
    "models",
    "loras",
    "embeddings",
    "huggingface",
    ".lmstudio",
    "comfyui",
    "ollama",
    "stable-diffusion",
    "pytorch",
    "transformers",
];

const EXCLUDED_DIR_NAMES: &[&str] = &[
    "cache",
    "code cache",
    "gpucache",
    "grshadercache",
    "shadercache",
    "service worker",
    "crashpad",
    "logs",
    "temp",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
];

const DEV_BUILD_DIR_NAMES: &[&str] = &["target", "dist", "build"];

const PROJECT_MARKER_FILES: &[&str] = &[
    "Cargo.toml",
    "package.json",
    "CMakeLists.txt",
    "pyproject.toml",
    "tsconfig.json",
    "Makefile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "setup.py",
    "meson.build",
    ".git",
];

const AI_MODEL_EXTENSIONS: &[&str] = &["safetensors", "gguf", "ckpt", "pt", "pth", "onnx"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionRules {
    pub steam_screenshot_cap_mb: u64,
    pub extra_patterns: Vec<String>,
}

impl Default for ExclusionRules {
    fn default() -> Self {
        Self {
            steam_screenshot_cap_mb: DEFAULT_STEAM_SCREENSHOT_CAP_MB,
            extra_patterns: Vec::new(),
        }
    }
}

impl ExclusionRules {
    pub fn with_screenshot_cap_mb(steam_screenshot_cap_mb: u64) -> Self {
        Self {
            steam_screenshot_cap_mb,
            extra_patterns: Vec::new(),
        }
    }

    pub fn with_extra_patterns(mut self, patterns: Vec<String>) -> Self {
        self.extra_patterns = patterns;
        self
    }

    pub fn steam_screenshot_cap_bytes(&self) -> u64 {
        self.steam_screenshot_cap_mb.saturating_mul(1024 * 1024)
    }

    pub fn exceeds_steam_screenshot_cap(&self, total_bytes: u64) -> bool {
        total_bytes > self.steam_screenshot_cap_bytes()
    }

    pub fn should_exclude(&self, path: &Path, is_dir: bool, size_bytes: u64) -> bool {
        self.should_exclude_with_patterns(path, is_dir, size_bytes, &[])
    }

    pub fn should_exclude_with_patterns(
        &self,
        path: &Path,
        is_dir: bool,
        size_bytes: u64,
        patterns: &[String],
    ) -> bool {
        let components = normalized_components(path);
        let dir_count = if is_dir {
            components.len()
        } else {
            components.len().saturating_sub(1)
        };

        for comp in &components[..dir_count] {
            if is_excluded_dir_name(comp) {
                return true;
            }
        }

        if path_has_dev_build_dir_with_marker(path, is_dir) {
            return true;
        }

        if !is_dir {
            if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                let lower = fold_case(ext);
                if AI_MODEL_EXTENSIONS.contains(&lower.as_str()) {
                    return true;
                }
                if lower == "bin"
                    && (size_bytes >= LARGE_BIN_EXCLUSION_BYTES
                        || is_inside_ai_model_dir(&components[..dir_count], false))
                {
                    return true;
                }
            }
        }

        if is_steam_screenshot_path(&components) && self.exceeds_steam_screenshot_cap(size_bytes) {
            return true;
        }

        for pattern in self.extra_patterns.iter().chain(patterns.iter()) {
            if matches_pattern(&components, pattern) {
                return true;
            }
        }

        false
    }

    pub fn should_exclude_in_context(
        &self,
        src_root: &Path,
        candidate_path: &Path,
        is_dir: bool,
        size_bytes: u64,
        patterns: &[String],
        category: ItemCategory,
    ) -> bool {
        let rel_path = match candidate_path.strip_prefix(src_root) {
            Ok(rel) if !rel.as_os_str().is_empty() => rel.to_path_buf(),
            _ => candidate_path
                .file_name()
                .map(PathBuf::from)
                .unwrap_or_else(|| candidate_path.to_path_buf()),
        };

        let rel_components = normalized_components(&rel_path);
        let rel_dir_count = if is_dir {
            rel_components.len()
        } else {
            rel_components.len().saturating_sub(1)
        };

        for comp in &rel_components[..rel_dir_count] {
            if is_excluded_dir_name(comp) {
                return true;
            }
        }

        let is_dev_ai = category == ItemCategory::DevAi;
        if rel_has_dev_build_dir(src_root, &rel_path, is_dir, is_dev_ai) {
            return true;
        }

        if !is_dir {
            if let Some(ext) = candidate_path.extension().and_then(|e| e.to_str()) {
                let lower = fold_case(ext);
                if AI_MODEL_EXTENSIONS.contains(&lower.as_str()) {
                    return true;
                }
                if lower == "bin" {
                    let full_components = normalized_components(candidate_path);
                    let full_dir_count = full_components.len().saturating_sub(1);
                    if size_bytes >= LARGE_BIN_EXCLUSION_BYTES
                        || is_inside_ai_model_dir(&rel_components[..rel_dir_count], is_dev_ai)
                        || is_inside_ai_model_dir(&full_components[..full_dir_count], is_dev_ai)
                    {
                        return true;
                    }
                }
            }
        }

        let full_components = normalized_components(candidate_path);
        if (is_steam_screenshot_path(&rel_components) || is_steam_screenshot_path(&full_components))
            && self.exceeds_steam_screenshot_cap(size_bytes)
        {
            return true;
        }

        for pattern in self.extra_patterns.iter().chain(patterns.iter()) {
            if matches_pattern(&rel_components, pattern) {
                return true;
            }
        }

        false
    }
}

fn fold_case(s: &str) -> String {
    s.to_lowercase().replace('\u{0307}', "")
}

fn normalized_components(path: &Path) -> Vec<String> {
    path.to_string_lossy()
        .split(['/', '\\'])
        .filter(|s| !s.is_empty())
        .map(fold_case)
        .collect()
}

fn has_project_marker(dir: &Path) -> bool {
    PROJECT_MARKER_FILES
        .iter()
        .any(|marker| windows_long_path(&dir.join(marker)).exists())
}

fn path_has_dev_build_dir_with_marker(path: &Path, is_dir: bool) -> bool {
    let mut dir_path = if is_dir {
        path.to_path_buf()
    } else {
        match path.parent() {
            Some(p) => p.to_path_buf(),
            None => return false,
        }
    };

    loop {
        if let Some(name) = dir_path.file_name().and_then(|n| n.to_str()) {
            let folded = fold_case(name);
            if DEV_BUILD_DIR_NAMES.contains(&folded.as_str()) {
                if let Some(parent) = dir_path.parent() {
                    if !parent.as_os_str().is_empty() && has_project_marker(parent) {
                        return true;
                    }
                }
            }
        }
        if !dir_path.pop() {
            break;
        }
    }

    false
}

fn rel_has_dev_build_dir(src_root: &Path, rel_path: &Path, is_dir: bool, is_dev_ai: bool) -> bool {
    let raw_parts: Vec<&str> = rel_path
        .to_str()
        .map(|s| s.split(['/', '\\']).filter(|p| !p.is_empty()).collect())
        .unwrap_or_default();
    let dir_count = if is_dir {
        raw_parts.len()
    } else {
        raw_parts.len().saturating_sub(1)
    };

    let mut parent_cursor = src_root.to_path_buf();
    for part in &raw_parts[..dir_count] {
        let folded = fold_case(part);
        if DEV_BUILD_DIR_NAMES.contains(&folded.as_str())
            && (is_dev_ai || has_project_marker(&parent_cursor))
        {
            return true;
        }
        parent_cursor.push(part);
    }

    false
}

fn is_inside_ai_model_dir(dir_components: &[String], is_dev_ai: bool) -> bool {
    if dir_components
        .iter()
        .any(|c| AI_MODEL_DIR_NAMES.contains(&c.as_str()))
    {
        return true;
    }

    if dir_components.iter().any(|c| c == "checkpoints") {
        if is_dev_ai {
            return true;
        }
        return dir_components
            .iter()
            .any(|c| AI_CHECKPOINT_CONTEXT_NAMES.contains(&c.as_str()));
    }

    false
}

fn is_excluded_dir_name(lower_name: &str) -> bool {
    if EXCLUDED_DIR_NAMES.contains(&lower_name) {
        return true;
    }
    lower_name.starts_with("dawn") && lower_name.ends_with("cache")
}

fn is_steam_screenshot_path(components: &[String]) -> bool {
    let has_screenshots = components.iter().any(|c| c == "screenshots");
    if !has_screenshots {
        return false;
    }
    components
        .iter()
        .any(|c| c == "userdata" || c == "760" || c == "steam")
}

fn matches_pattern(components: &[String], pattern: &str) -> bool {
    let cleaned = fold_case(
        pattern
            .trim()
            .replace('\\', "/")
            .trim_end_matches("/**")
            .trim_end_matches("/*")
            .trim_end_matches('/'),
    );

    if cleaned.is_empty() {
        return false;
    }

    if cleaned.contains('/') {
        let pat_segments: Vec<&str> = cleaned.split('/').filter(|s| !s.is_empty()).collect();
        if pat_segments.is_empty() {
            return false;
        }
        for start in 0..components.len() {
            if match_segments_prefix(&components[start..], &pat_segments) {
                return true;
            }
        }
        return false;
    }

    components.iter().any(|comp| wildcard_match(comp, &cleaned))
}

fn match_segments_prefix(components: &[String], patterns: &[&str]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    if patterns[0] == "**" {
        if match_segments_prefix(components, &patterns[1..]) {
            return true;
        }
        if !components.is_empty() {
            return match_segments_prefix(&components[1..], patterns);
        }
        return false;
    }
    if components.is_empty() {
        return false;
    }
    wildcard_match(&components[0], patterns[0])
        && match_segments_prefix(&components[1..], &patterns[1..])
}

fn wildcard_match(text: &str, pattern: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excludes_browser_and_app_caches() {
        let rules = ExclusionRules::default();
        let cache_paths = [
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\Cache\\data_0",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\Code Cache\\js\\a",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\GPUCache\\index",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\DawnCache\\a",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\DawnWebGPUCache\\a",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\GrShaderCache\\a",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\ShaderCache\\a",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\Service Worker\\db",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Crashpad\\reports\\a.dmp",
            "C:\\Users\\u\\AppData\\Roaming\\obs-studio\\logs\\2026.txt",
            "C:\\Users\\u\\AppData\\Local\\Temp\\tmp123.tmp",
        ];

        for p in cache_paths {
            assert!(
                rules.should_exclude(Path::new(p), false, 1024),
                "expected excluded: {p}"
            );
        }
    }

    #[test]
    fn excludes_dev_build_and_dependency_dirs() {
        let rules = ExclusionRules::default();
        let dep_dirs = [
            "C:\\dev\\app\\node_modules",
            "C:\\dev\\py\\.venv",
            "C:\\dev\\py\\venv",
            "C:\\dev\\py\\__pycache__",
        ];

        for d in dep_dirs {
            assert!(
                rules.should_exclude(Path::new(d), true, 0),
                "expected excluded dir: {d}"
            );
            let nested = format!("{d}\\nested\\file.txt");
            assert!(
                rules.should_exclude(Path::new(&nested), false, 100),
                "expected excluded nested file: {nested}"
            );
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let rust_proj = dir.path().join("rust_proj");
        let web_proj = dir.path().join("web_proj");
        let cpp_proj = dir.path().join("cpp_proj");
        std::fs::create_dir_all(rust_proj.join("target\\debug")).expect("mkdir rust");
        std::fs::create_dir_all(web_proj.join("dist")).expect("mkdir web");
        std::fs::create_dir_all(cpp_proj.join("build")).expect("mkdir cpp");
        std::fs::write(rust_proj.join("Cargo.toml"), b"[package]\n").expect("write cargo");
        std::fs::write(web_proj.join("package.json"), b"{}").expect("write pkg");
        std::fs::write(cpp_proj.join("CMakeLists.txt"), b"project(a)").expect("write cmake");

        for d in [
            rust_proj.join("target"),
            web_proj.join("dist"),
            cpp_proj.join("build"),
        ] {
            assert!(
                rules.should_exclude(&d, true, 0),
                "expected excluded project dir: {}",
                d.display()
            );
            let nested = d.join("nested\\file.txt");
            assert!(
                rules.should_exclude(&nested, false, 100),
                "expected excluded nested project file: {}",
                nested.display()
            );
        }

        let non_project_dirs = [
            "C:\\Users\\u\\Documents\\Studio 2024\\Projects\\Proj1\\Target\\translated.docx",
            "C:\\Users\\u\\Documents\\Build\\notes.txt",
            "C:\\Users\\u\\Documents\\Dist\\summary.pdf",
        ];
        for p in non_project_dirs {
            assert!(
                !rules.should_exclude(Path::new(p), false, 1024),
                "non-project user file must not be excluded: {p}"
            );
        }

        let docs_root = dir.path().join("Documents");
        let trados_target = docs_root.join("Studio 2024\\Target\\file.sdlxliff");
        std::fs::create_dir_all(trados_target.parent().unwrap()).expect("mkdir trados");
        assert!(!rules.should_exclude_in_context(
            &docs_root,
            &trados_target,
            false,
            2048,
            &[],
            ItemCategory::PersonalCloud,
        ));
        assert!(rules.should_exclude_in_context(
            dir.path(),
            &rust_proj.join("target\\debug\\app.exe"),
            false,
            2048,
            &[],
            ItemCategory::PersonalCloud,
        ));
        assert!(rules.should_exclude_in_context(
            dir.path(),
            &dir.path().join("dev_only\\target\\out.o"),
            false,
            2048,
            &[],
            ItemCategory::DevAi,
        ));
    }

    #[test]
    fn excludes_all_ai_model_extensions_case_insensitively() {
        let rules = ExclusionRules::default();
        let models = [
            "C:\\ai\\models\\flux.safetensors",
            "C:\\ai\\models\\FLUX.SAFETENSORS",
            "C:\\ai\\models\\llama.gguf",
            "C:\\ai\\models\\sdxl.ckpt",
            "C:\\ai\\models\\weights.pt",
            "C:\\ai\\models\\lora.pth",
            "C:\\ai\\models\\pytorch_model.bin",
            "C:\\ai\\models\\encoder.onnx",
        ];

        for m in models {
            assert!(
                rules.should_exclude(Path::new(m), false, 100),
                "expected AI model excluded: {m}"
            );
        }

        assert!(!rules.should_exclude(
            Path::new("C:\\ai\\ComfyUI\\user\\default\\workflows\\main.json"),
            false,
            4096
        ));
        assert!(!rules.should_exclude(
            Path::new("C:\\ai\\ComfyUI\\extra_model_paths.yaml"),
            false,
            512
        ));
    }

    #[test]
    fn enforces_configurable_steam_screenshot_cap() {
        let default_rules = ExclusionRules::default();
        let shot_dir = Path::new(
            "C:\\Program Files (x86)\\Steam\\userdata\\12345\\760\\remote\\730\\screenshots",
        );
        let under_cap = 49 * 1024 * 1024;
        let at_cap = 50 * 1024 * 1024;
        let over_cap = 51 * 1024 * 1024;

        assert!(!default_rules.should_exclude(shot_dir, true, under_cap));
        assert!(!default_rules.should_exclude(shot_dir, true, at_cap));
        assert!(default_rules.should_exclude(shot_dir, true, over_cap));

        let custom_rules = ExclusionRules::with_screenshot_cap_mb(100);
        assert!(!custom_rules.should_exclude(shot_dir, true, 80 * 1024 * 1024));
        assert!(custom_rules.should_exclude(shot_dir, true, 120 * 1024 * 1024));
    }

    #[test]
    fn allows_normal_config_and_save_files() {
        let rules = ExclusionRules::default();
        let allowed = [
            "C:\\Users\\u\\AppData\\Roaming\\Vencord\\settings\\settings.json",
            "C:\\Users\\u\\AppData\\Roaming\\obs-studio\\basic\\scenes\\Main.json",
            "C:\\Users\\u\\.ssh\\config",
            "C:\\dev\\project\\.env",
            "C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\Bookmarks",
        ];

        for p in allowed {
            assert!(
                !rules.should_exclude(Path::new(p), false, 2048),
                "expected allowed: {p}"
            );
        }
    }

    #[test]
    fn supports_recipe_extra_patterns() {
        let rules = ExclusionRules::default();
        let patterns = vec!["Everything.db".to_string(), "*.exe".to_string()];

        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\Users\\u\\AppData\\Roaming\\Everything\\Everything.db"),
            false,
            10_000,
            &patterns
        ));
        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\Program Files\\WinRAR\\WinRAR.exe"),
            false,
            500_000,
            &patterns
        ));
        assert!(!rules.should_exclude_with_patterns(
            Path::new("C:\\Program Files\\WinRAR\\rarreg.key"),
            false,
            512,
            &patterns
        ));
    }

    #[test]
    fn excludes_chromium_dawn_caches_without_blocking_dawn_game_folders() {
        let rules = ExclusionRules::default();

        assert!(rules.should_exclude(
            Path::new("C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\DawnCache\\a"),
            false,
            1024
        ));
        assert!(rules.should_exclude(
            Path::new("C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\DawnGraphiteCache\\a"),
            false,
            1024
        ));
        assert!(rules.should_exclude(
            Path::new("C:\\Users\\u\\AppData\\Local\\BraveSoftware\\Default\\DawnWebGPUCache\\a"),
            false,
            1024
        ));
        assert!(!rules.should_exclude(
            Path::new("C:\\Users\\u\\Documents\\My Games\\Dawn of War\\SaveGames\\save.dat"),
            false,
            4096
        ));
        assert!(!rules.should_exclude(
            Path::new("C:\\Users\\u\\Documents\\My Games\\Dawn of War"),
            true,
            0
        ));
    }

    #[test]
    fn bin_exclusion_allows_small_game_saves_and_blocks_large_or_ai_dir_bins() {
        let rules = ExclusionRules::default();

        assert!(!rules.should_exclude(
            Path::new("C:\\Users\\u\\Saved Games\\MyGame\\save.bin"),
            false,
            4096
        ));
        assert!(!rules.should_exclude(
            Path::new("C:\\Users\\u\\Documents\\My Games\\RPG\\profile.bin"),
            false,
            1024 * 1024
        ));
        assert!(!rules.should_exclude(
            Path::new("C:\\Users\\u\\Saved Games\\MyGame\\checkpoints\\autosave.bin"),
            false,
            4096
        ));
        assert!(rules.should_exclude_in_context(
            Path::new("C:\\tools\\sd"),
            Path::new("C:\\tools\\sd\\checkpoints\\model.bin"),
            false,
            128,
            &[],
            ItemCategory::DevAi,
        ));
        assert!(!rules.should_exclude_in_context(
            Path::new("C:\\Users\\u\\Saved Games\\MyGame"),
            Path::new("C:\\Users\\u\\Saved Games\\MyGame\\checkpoints\\autosave.bin"),
            false,
            4096,
            &[],
            ItemCategory::GameSaves,
        ));
        assert!(rules.should_exclude(
            Path::new("C:\\Users\\u\\Saved Games\\MyGame\\huge.bin"),
            false,
            LARGE_BIN_EXCLUSION_BYTES
        ));

        for ai_path in [
            "C:\\ai\\models\\weights.bin",
            "C:\\ai\\checkpoints\\model.bin",
            "C:\\ai\\loras\\style.bin",
            "C:\\ai\\embeddings\\emb.bin",
            "C:\\Users\\u\\.cache\\huggingface\\hub\\pytorch_model.bin",
            "C:\\Users\\u\\.lmstudio\\model.bin",
            "C:\\tools\\ComfyUI\\custom\\tensor.bin",
        ] {
            assert!(
                rules.should_exclude(Path::new(ai_path), false, 128),
                "expected AI dir .bin excluded: {ai_path}"
            );
        }
    }

    #[test]
    fn unicode_turkish_case_folding_matches_patterns() {
        let rules = ExclusionRules::default();
        let patterns = vec![
            "Masaüstü/Örnek".to_string(),
            "ŞABLON.TXT".to_string(),
            "istanbul".to_string(),
            "a/*/b/**".to_string(),
        ];

        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\Users\\u\\MASAÜSTÜ\\ÖRNEK\\dosya.txt"),
            false,
            100,
            &patterns
        ));
        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\Users\\u\\Belgeler\\şablon.txt"),
            false,
            100,
            &patterns
        ));
        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\Users\\u\\Belgeler\\İSTANBUL\\not.txt"),
            false,
            100,
            &patterns
        ));
        assert!(rules.should_exclude_with_patterns(
            Path::new("C:\\root\\a\\mid\\b\\nested\\file.txt"),
            false,
            100,
            &patterns
        ));
        assert!(!rules.should_exclude_with_patterns(
            Path::new("C:\\root\\a\\x\\y\\b\\file.txt"),
            false,
            100,
            &patterns
        ));
    }
}
