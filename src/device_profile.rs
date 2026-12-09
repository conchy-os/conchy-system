//! DMI-based device profile discovery (`/sys/class/dmi/id` -> `device-profiles/<vendor>/<product>.kdl`).

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Hardware identity read from `/sys/class/dmi/id`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmiIdentity {
    pub sys_vendor: Option<String>,
    pub product_name: Option<String>,
    pub product_family: Option<String>,
    pub board_name: Option<String>,
}

/// Reads DMI identity fields under `<root>/sys/class/dmi/id`.
pub fn read_dmi_identity(root: &Path) -> DmiIdentity {
    let base = root.join("sys/class/dmi/id");
    DmiIdentity {
        sys_vendor: read_trimmed(&base.join("sys_vendor")),
        product_name: read_trimmed(&base.join("product_name")),
        product_family: read_trimmed(&base.join("product_family")),
        board_name: read_trimmed(&base.join("board_name")),
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Normalizes an arbitrary DMI string to a lowercase ASCII slug (`a-z`, `0-9`, `-`).
pub fn normalize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Normalizes a DMI vendor name by stripping common corporate suffixes (e.g. `Apple Inc.` -> `apple`).
pub fn normalize_vendor(raw: &str) -> String {
    let mut slug = normalize_slug(raw);
    const SUFFIXES: &[&str] = &[
        "-co-ltd",
        "-incorporated",
        "-corporation",
        "-computer",
        "-computers",
        "-limited",
        "-corp",
        "-inc",
        "-ltd",
        "-llc",
    ];
    for suffix in SUFFIXES {
        if let Some(stripped) = slug.strip_suffix(suffix)
            && !stripped.is_empty()
        {
            slug = stripped.to_string();
            break;
        }
    }
    slug
}

/// Extracts a leading alphabetic model-family prefix (e.g. `macbookpro16-1` -> `macbookpro`).
pub fn leading_alpha_prefix(slug: &str) -> Option<String> {
    let prefix: String = slug
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if prefix.len() >= 3 && prefix.len() < slug.len() {
        Some(prefix)
    } else {
        None
    }
}

/// Finds the best matching `<vendor>/<product>.kdl` device profile for `dmi` under `profiles_dir`.
pub fn find_matching_profile(profiles_dir: &Path, dmi: &DmiIdentity) -> Option<PathBuf> {
    if !profiles_dir.is_dir() {
        return None;
    }
    let raw_vendor = dmi.sys_vendor.as_deref()?;
    let mut vendors = Vec::new();
    let short_vendor = normalize_vendor(raw_vendor);
    let full_vendor = normalize_slug(raw_vendor);
    if !short_vendor.is_empty() {
        vendors.push(short_vendor);
    }
    if !full_vendor.is_empty() && !vendors.contains(&full_vendor) {
        vendors.push(full_vendor);
    }

    let mut products = Vec::new();
    if let Some(prod) = dmi.product_name.as_deref() {
        let slug = normalize_slug(prod);
        if !slug.is_empty() {
            products.push(slug.clone());
            if let Some(prefix) = leading_alpha_prefix(&slug)
                && !products.contains(&prefix)
            {
                products.push(prefix);
            }
        }
    }
    if let Some(family) = dmi.product_family.as_deref() {
        let slug = normalize_slug(family);
        if !slug.is_empty() && !products.contains(&slug) {
            products.push(slug);
        }
    }
    if let Some(board) = dmi.board_name.as_deref() {
        let slug = normalize_slug(board);
        if !slug.is_empty() && !products.contains(&slug) {
            products.push(slug);
        }
    }
    products.push("default".to_string());

    for vendor in &vendors {
        let vendor_dir = profiles_dir.join(vendor);
        if !vendor_dir.is_dir() {
            continue;
        }
        for product in &products {
            let candidate = vendor_dir.join(format!("{product}.kdl"));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}
