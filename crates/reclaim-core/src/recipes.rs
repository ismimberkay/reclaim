use std::fs;
use std::path::{Path, PathBuf};

use thiserror::Error;

use crate::models::Recipe;
use crate::path_safety::{read_bounded_string, windows_long_path, MAX_METADATA_ARTIFACT_BYTES};

const BUILTIN_RECIPES: &[(&str, &str)] = &[
    ("vencord", include_str!("../../../recipes/vencord.json")),
    (
        "obs-studio",
        include_str!("../../../recipes/obs-studio.json"),
    ),
    ("lghub", include_str!("../../../recipes/lghub.json")),
    ("windhawk", include_str!("../../../recipes/windhawk.json")),
    ("taskbarx", include_str!("../../../recipes/taskbarx.json")),
    (
        "qbittorrent",
        include_str!("../../../recipes/qbittorrent.json"),
    ),
    ("winrar", include_str!("../../../recipes/winrar.json")),
    (
        "msi-afterburner",
        include_str!("../../../recipes/msi-afterburner.json"),
    ),
    ("rtss", include_str!("../../../recipes/rtss.json")),
    ("powertoys", include_str!("../../../recipes/powertoys.json")),
    (
        "trados-studio",
        include_str!("../../../recipes/trados-studio.json"),
    ),
    (
        "everything",
        include_str!("../../../recipes/everything.json"),
    ),
    (
        "equalizer-apo",
        include_str!("../../../recipes/equalizer-apo.json"),
    ),
    (
        "ds4windows",
        include_str!("../../../recipes/ds4windows.json"),
    ),
    (
        "dualsensex",
        include_str!("../../../recipes/dualsensex.json"),
    ),
    ("flameshot", include_str!("../../../recipes/flameshot.json")),
    (
        "windows-terminal",
        include_str!("../../../recipes/windows-terminal.json"),
    ),
    (
        "sticky-notes",
        include_str!("../../../recipes/sticky-notes.json"),
    ),
];

#[derive(Debug, Error)]
pub enum RecipeError {
    #[error("failed to read recipes from {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse recipe {path}: {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

pub fn load_builtin_recipes() -> Vec<Recipe> {
    BUILTIN_RECIPES
        .iter()
        .map(|(name, raw)| {
            serde_json::from_str::<Recipe>(raw)
                .unwrap_or_else(|err| panic!("invalid builtin recipe {name}: {err}"))
        })
        .collect()
}

pub fn load_recipes_from_dir(dir: &Path) -> Result<Vec<Recipe>, RecipeError> {
    let entries = fs::read_dir(windows_long_path(dir)).map_err(|source| RecipeError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    let mut json_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| RecipeError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if windows_long_path(&path).is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            json_paths.push(path);
        }
    }

    json_paths.sort();

    let mut recipes = Vec::with_capacity(json_paths.len());
    for path in json_paths {
        let raw = read_bounded_string(&path, MAX_METADATA_ARTIFACT_BYTES).map_err(|source| {
            RecipeError::Io {
                path: path.clone(),
                source,
            }
        })?;
        let recipe = serde_json::from_str::<Recipe>(&raw).map_err(|source| RecipeError::Parse {
            path: path.clone(),
            source,
        })?;
        recipes.push(recipe);
    }

    Ok(recipes)
}

pub fn load_recipes_with_overrides(extra_dir: Option<&Path>) -> Result<Vec<Recipe>, RecipeError> {
    let mut recipes = load_builtin_recipes();

    if let Some(dir) = extra_dir {
        if windows_long_path(dir).exists() {
            let overrides = load_recipes_from_dir(dir)?;
            for override_recipe in overrides {
                if let Some(existing) = recipes.iter_mut().find(|r| r.id == override_recipe.id) {
                    *existing = override_recipe;
                } else {
                    recipes.push(override_recipe);
                }
            }
        }
    }

    Ok(recipes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ItemCategory, OsCompat};
    use tempfile::tempdir;

    #[test]
    fn loads_all_18_builtin_recipes_with_valid_metadata() {
        let recipes = load_builtin_recipes();
        assert_eq!(recipes.len(), 18);

        let expected_ids = [
            "vencord",
            "obs-studio",
            "lghub",
            "windhawk",
            "taskbarx",
            "qbittorrent",
            "winrar",
            "msi-afterburner",
            "rtss",
            "powertoys",
            "trados-studio",
            "everything",
            "equalizer-apo",
            "ds4windows",
            "dualsensex",
            "flameshot",
            "windows-terminal",
            "sticky-notes",
        ];

        for id in expected_ids {
            let recipe = recipes
                .iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("missing builtin recipe {id}"));
            assert!(!recipe.name.is_empty());
            assert!(!recipe.detect_paths.is_empty());
            assert_eq!(recipe.category, ItemCategory::AppSettingsMods);
        }

        let taskbarx = recipes.iter().find(|r| r.id == "taskbarx").unwrap();
        assert_eq!(taskbarx.os_compat, OsCompat::Win10Only);

        let windhawk = recipes.iter().find(|r| r.id == "windhawk").unwrap();
        assert!(windhawk.requires_admin);
        assert!(windhawk
            .registry_keys
            .iter()
            .any(|k| k == "HKLM\\SOFTWARE\\Windhawk"));

        let eq = recipes.iter().find(|r| r.id == "equalizer-apo").unwrap();
        assert!(eq.requires_admin);
    }

    #[test]
    fn every_recipe_json_on_disk_is_registered_in_builtin_recipes() {
        let recipes_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("recipes");
        let on_disk = load_recipes_from_dir(&recipes_dir).expect("load recipes dir");
        let builtins = load_builtin_recipes();

        assert_eq!(on_disk.len(), builtins.len());
        for disk_recipe in on_disk {
            assert!(
                builtins.iter().any(|b| b.id == disk_recipe.id),
                "recipe '{}' on disk is not registered in BUILTIN_RECIPES",
                disk_recipe.id
            );
        }
    }

    #[test]
    fn load_recipes_with_overrides_replaces_and_appends() {
        let dir = tempdir().expect("tempdir");

        let custom = r#"{
            "id": "custom-app",
            "name": "Custom App",
            "category": "app_settings_mods",
            "detect_paths": ["{APPDATA}\\CustomApp"],
            "include": ["config.json"],
            "exclude": ["logs/**"],
            "registry_keys": [],
            "os_compat": "common",
            "process_names": ["custom.exe"],
            "restore_notes": "Custom note"
        }"#;
        fs::write(dir.path().join("custom.json"), custom).expect("write custom");

        let override_vencord = r#"{
            "id": "vencord",
            "name": "Vencord Overridden",
            "category": "app_settings_mods",
            "detect_paths": ["{APPDATA}\\Vencord"],
            "include": ["settings/**"],
            "exclude": ["Cache"],
            "registry_keys": [],
            "os_compat": "common",
            "process_names": ["Discord.exe"],
            "restore_notes": "Overridden note"
        }"#;
        fs::write(dir.path().join("vencord.json"), override_vencord).expect("write override");
        fs::write(dir.path().join("ignored.txt"), "not json").expect("write txt");

        let merged = load_recipes_with_overrides(Some(dir.path())).expect("load with overrides");
        assert_eq!(merged.len(), 19);

        let vencord = merged.iter().find(|r| r.id == "vencord").unwrap();
        assert_eq!(vencord.name, "Vencord Overridden");

        let added = merged.iter().find(|r| r.id == "custom-app").unwrap();
        assert_eq!(added.name, "Custom App");
    }

    #[test]
    fn load_recipes_from_dir_errors_on_invalid_json() {
        let dir = tempdir().expect("tempdir");
        fs::write(dir.path().join("broken.json"), "{ invalid json").expect("write broken");
        let err = load_recipes_from_dir(dir.path()).unwrap_err();
        assert!(matches!(err, RecipeError::Parse { .. }));
    }
}
