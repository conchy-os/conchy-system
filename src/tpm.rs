//! TPM2 + PIN LUKS2 sealing, unsealing, and token management for Conchy OS.
//!
//! Uses `tpm2-tools` (`tpm2_createprimary`, `tpm2_startauthsession`, `tpm2_policypcr`,
//! `tpm2_policyauthvalue`, `tpm2_create`, `tpm2_load`, `tpm2_unseal`, `tpm2_flushcontext`,
//! `tpm2_pcrread`) and `cryptsetup` to bind a random LUKS2 keyslot to both a TPM2 PCR
//! policy (default `sha256:7`) and a user-supplied PIN (`PolicyAuthValue`).
//!
//! The sealed TPM2 public/private blobs and metadata are stored inside the LUKS2 header
//! as a JSON token of type `conchy-tpm2`.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// LUKS2 token type stored in the LUKS2 header JSON area.
pub const TOKEN_TYPE: &str = "conchy-tpm2";
/// Default PCR bank.
pub const DEFAULT_PCR_BANK: &str = "sha256";
/// Default PCR list (PCR 7 = UEFI Secure Boot state and keys).
pub const DEFAULT_PCRS: &str = "7";
/// PBKDF2-HMAC-SHA256 iteration count for PIN derivation.
pub const PIN_PBKDF2_ITERATIONS: u32 = 10_000;
/// Default TPM2 resource manager device node.
pub const DEFAULT_TPM_DEVICE: &str = "/dev/tpmrm0";

/// JSON schema stored inside the LUKS2 token (`cryptsetup token import`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tpm2Token {
    #[serde(rename = "type")]
    pub token_type: String,
    pub keyslots: Vec<String>,
    pub version: u32,
    pub bank: String,
    pub pcrs: Vec<u32>,
    /// Hex-encoded 16-byte salt used for PBKDF2-HMAC-SHA256 PIN derivation.
    pub salt: String,
    /// Base64-encoded TPM2B_PUBLIC blob from `tpm2_create -u`.
    pub tpm2_pub: String,
    /// Base64-encoded TPM2B_PRIVATE blob from `tpm2_create -r`.
    pub tpm2_priv: String,
}

/// Machine-readable status reported by `conchy-system tpm status`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TpmStatus {
    pub tpm_device_present: bool,
    pub tpm_device: String,
    pub tpm2_tools_available: bool,
    pub cryptsetup_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pcr7_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    pub enrolled_tokens: Vec<EnrolledTokenInfo>,
}

/// Summary of an enrolled `conchy-tpm2` LUKS2 token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolledTokenInfo {
    pub token_id: u32,
    pub keyslots: Vec<String>,
    pub bank: String,
    pub pcrs: Vec<u32>,
}

/// Parameters for `conchy-system tpm enroll`.
#[derive(Debug, Clone)]
pub struct EnrollParams {
    pub device: PathBuf,
    pub pcrs: Vec<u32>,
    pub bank: String,
    pub pin: String,
    pub passphrase: String,
    pub wipe_existing: bool,
}

/// Parameters for `conchy-system tpm unseal`.
#[derive(Debug, Clone)]
pub struct UnsealParams {
    pub device: PathBuf,
    pub pin: String,
    pub unlock_name: Option<String>,
}

/// Parses a comma-separated PCR index list (e.g. `"7"` or `"0,7"`).
pub fn parse_pcr_list(raw: &str) -> Result<Vec<u32>> {
    let mut pcrs = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let idx: u32 = trimmed
            .parse()
            .with_context(|| format!("invalid PCR index '{trimmed}'"))?;
        if idx > 23 {
            bail!("PCR index {idx} out of valid range 0..=23");
        }
        if !pcrs.contains(&idx) {
            pcrs.push(idx);
        }
    }
    if pcrs.is_empty() {
        bail!("PCR list cannot be empty");
    }
    pcrs.sort_unstable();
    Ok(pcrs)
}

/// Formats PCR bank + indices for `tpm2-tools` `-l` flag (e.g. `sha256:0,7`).
pub fn format_pcr_spec(bank: &str, pcrs: &[u32]) -> String {
    let list = pcrs
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!("{bank}:{list}")
}

/// Derives a 32-byte TPM2 authValue from a user PIN and salt using PBKDF2-HMAC-SHA256.
pub fn derive_pin_auth(pin: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    pbkdf2_hmac_sha256_32(pin, salt, iterations)
}

/// Pure-Rust HMAC-SHA256.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Pure-Rust single-block (32-byte) PBKDF2-HMAC-SHA256 (RFC 2898).
fn pbkdf2_hmac_sha256_32(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut salt_block = Vec::with_capacity(salt.len() + 4);
    salt_block.extend_from_slice(salt);
    salt_block.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha256(password, &salt_block);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// Encodes bytes as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Decodes a hexadecimal string into bytes.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>> {
    let hex = hex.trim();
    if !hex.len().is_multiple_of(2) {
        bail!("hex string has odd length");
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[i..i + 2], 16)
            .with_context(|| format!("invalid hex byte at offset {i}"))?;
        out.push(byte);
    }
    Ok(out)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 Base64 encoder (with `=` padding).
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(B64_TABLE[(b0 >> 2) as usize] as char);
        out.push(B64_TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(B64_TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(B64_TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Standard RFC 4648 Base64 decoder.
pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(4) {
        bail!("invalid base64 length");
    }
    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let (chunks, _) = cleaned.as_chunks::<4>();
    for chunk in chunks {
        let mut vals = [0u8; 4];
        let mut pad = 0usize;
        for (idx, &ch) in chunk.iter().enumerate() {
            if ch == b'=' {
                pad += 1;
                vals[idx] = 0;
            } else if let Some(pos) = B64_TABLE.iter().position(|&c| c == ch) {
                vals[idx] = pos as u8;
            } else {
                bail!("invalid base64 character '{}'", ch as char);
            }
        }
        out.push((vals[0] << 2) | (vals[1] >> 4));
        if pad < 2 {
            out.push((vals[1] << 4) | (vals[2] >> 2));
        }
        if pad < 1 {
            out.push((vals[2] << 6) | vals[3]);
        }
    }
    Ok(out)
}

fn read_random_bytes(len: usize) -> Result<Vec<u8>> {
    let mut f = File::open("/dev/urandom").context("failed to open /dev/urandom")?;
    let mut buf = vec![0u8; len];
    f.read_exact(&mut buf)
        .context("failed to read random bytes from /dev/urandom")?;
    Ok(buf)
}

fn command_exists(bin: &str) -> bool {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return true;
            }
        }
    }
    false
}

fn run_checked(bin: &str, args: &[&str], stdin_data: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin_data.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }

    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn `{bin}`"))?;
    if let Some(input) = stdin_data
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin
            .write_all(input)
            .with_context(|| format!("failed writing stdin to `{bin}`"))?;
    }
    let output = child
        .wait_with_output()
        .with_context(|| format!("failed waiting on `{bin}`"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "`{bin} {}` failed (exit {:?}): {}",
            args.join(" "),
            output.status.code(),
            stderr.trim()
        );
    }
    Ok(output.stdout)
}

/// Guard that removes a temporary working directory on drop.
struct TempWorkDir(PathBuf);

impl TempWorkDir {
    fn new(prefix: &str) -> Result<Self> {
        let rand = hex_encode(&read_random_bytes(8)?);
        let dir = std::env::temp_dir().join(format!("{prefix}-{rand}"));
        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create temp dir {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Reads the current SHA-256 value of PCR 7 via `tpm2_pcrread`.
pub fn read_pcr7_sha256() -> Option<String> {
    let out = run_checked("tpm2_pcrread", &["sha256:7"], None).ok()?;
    let text = String::from_utf8_lossy(&out);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("7") {
            let val = rest.trim_start_matches([' ', ':', '\t']).trim();
            if val.starts_with("0x") || val.len() == 64 {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Inspects TPM2 hardware, tools, and optional LUKS2 device enrollment status.
pub fn tpm_status(device: Option<&Path>) -> Result<TpmStatus> {
    let tpm_present =
        Path::new(DEFAULT_TPM_DEVICE).exists() || std::env::var_os("TPM2TOOLS_TCTI").is_some();
    let tpm2_tools = command_exists("tpm2_createprimary") && command_exists("tpm2_unseal");
    let cryptsetup = command_exists("cryptsetup");
    let pcr7 = if tpm_present && tpm2_tools {
        read_pcr7_sha256()
    } else {
        None
    };

    let enrolled_tokens = if let Some(dev) = device
        && cryptsetup
    {
        list_conchy_tokens(dev)?
            .into_iter()
            .map(|(id, tok)| EnrolledTokenInfo {
                token_id: id,
                keyslots: tok.keyslots,
                bank: tok.bank,
                pcrs: tok.pcrs,
            })
            .collect()
    } else {
        Vec::new()
    };

    Ok(TpmStatus {
        tpm_device_present: tpm_present,
        tpm_device: DEFAULT_TPM_DEVICE.to_string(),
        tpm2_tools_available: tpm2_tools,
        cryptsetup_available: cryptsetup,
        pcr7_sha256: pcr7,
        device: device.map(|d| d.display().to_string()),
        enrolled_tokens,
    })
}

/// Lists all `conchy-tpm2` tokens present in a LUKS2 header.
pub fn list_conchy_tokens(device: &Path) -> Result<Vec<(u32, Tpm2Token)>> {
    let dev_str = device.to_string_lossy();
    let dump = run_checked(
        "cryptsetup",
        &["luksDump", "--dump-json-metadata", &dev_str],
        None,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&dump).context("failed to parse cryptsetup JSON metadata")?;
    let mut results = Vec::new();
    if let Some(tokens) = parsed.get("tokens").and_then(|t| t.as_object()) {
        for (id_str, val) in tokens {
            if val.get("type").and_then(|v| v.as_str()) == Some(TOKEN_TYPE)
                && let Ok(id) = id_str.parse::<u32>()
                && let Ok(tok) = serde_json::from_value::<Tpm2Token>(val.clone())
            {
                results.push((id, tok));
            }
        }
    }
    results.sort_by_key(|(id, _)| *id);
    Ok(results)
}

/// Lists occupied LUKS2 keyslot IDs on `device`.
fn list_luks_keyslots(device: &Path) -> Result<Vec<u32>> {
    let dev_str = device.to_string_lossy();
    let dump = run_checked(
        "cryptsetup",
        &["luksDump", "--dump-json-metadata", &dev_str],
        None,
    )?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&dump).context("failed to parse cryptsetup JSON metadata")?;
    let mut slots = Vec::new();
    if let Some(ks) = parsed.get("keyslots").and_then(|k| k.as_object()) {
        for id_str in ks.keys() {
            if let Ok(id) = id_str.parse::<u32>() {
                slots.push(id);
            }
        }
    }
    slots.sort_unstable();
    Ok(slots)
}

/// Seals a secret byte slice to the TPM2 chip with `PolicyPCR` + `PolicyAuthValue` (PIN).
/// Returns `(tpm2_pub_bytes, tpm2_priv_bytes)`.
pub fn seal_secret_to_tpm2(
    secret: &[u8],
    bank: &str,
    pcrs: &[u32],
    pin_auth_hex: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if !Path::new(DEFAULT_TPM_DEVICE).exists() && std::env::var_os("TPM2TOOLS_TCTI").is_none() {
        bail!("TPM2 device {DEFAULT_TPM_DEVICE} not found");
    }
    let work = TempWorkDir::new("conchy-tpm-seal")?;
    let primary = work.path().join("primary.ctx");
    let trial = work.path().join("trial.ctx");
    let policy_digest = work.path().join("policy.digest");
    let seal_pub = work.path().join("seal.pub");
    let seal_priv = work.path().join("seal.priv");

    let primary_s = primary.to_string_lossy();
    let trial_s = trial.to_string_lossy();
    let digest_s = policy_digest.to_string_lossy();
    let pub_s = seal_pub.to_string_lossy();
    let priv_s = seal_priv.to_string_lossy();
    let pcr_spec = format_pcr_spec(bank, pcrs);
    let auth_arg = format!("hex:{pin_auth_hex}");

    // Create fast ECC NIST-P256 Storage Root Key (SRK) in owner hierarchy.
    run_checked(
        "tpm2_createprimary",
        &["-Q", "-C", "o", "-G", "ecc", "-c", &primary_s],
        None,
    )?;

    // Build compounded policy digest: PolicyPCR + PolicyAuthValue.
    run_checked("tpm2_startauthsession", &["-Q", "-S", &trial_s], None)?;
    let policy_res = (|| -> Result<()> {
        run_checked(
            "tpm2_policypcr",
            &["-Q", "-S", &trial_s, "-l", &pcr_spec],
            None,
        )?;
        run_checked(
            "tpm2_policyauthvalue",
            &["-Q", "-S", &trial_s, "-L", &digest_s],
            None,
        )?;
        Ok(())
    })();
    let _ = run_checked("tpm2_flushcontext", &[&trial_s], None);
    policy_res?;

    // Seal secret without `userwithauth` so unsealing strictly requires BOTH PCR match and PIN.
    run_checked(
        "tpm2_create",
        &[
            "-Q",
            "-C",
            &primary_s,
            "-i",
            "-",
            "-L",
            &digest_s,
            "-a",
            "fixedtpm|fixedparent|adminwithpolicy",
            "-p",
            &auth_arg,
            "-u",
            &pub_s,
            "-r",
            &priv_s,
        ],
        Some(secret),
    )?;
    let _ = run_checked("tpm2_flushcontext", &["-t"], None);

    let pub_bytes = fs::read(&seal_pub).context("failed to read sealed TPM2 public blob")?;
    let priv_bytes = fs::read(&seal_priv).context("failed to read sealed TPM2 private blob")?;
    Ok((pub_bytes, priv_bytes))
}

/// Unseals a secret previously sealed with [`seal_secret_to_tpm2`].
pub fn unseal_secret_from_tpm2(
    pub_bytes: &[u8],
    priv_bytes: &[u8],
    bank: &str,
    pcrs: &[u32],
    pin_auth_hex: &str,
) -> Result<Vec<u8>> {
    if !Path::new(DEFAULT_TPM_DEVICE).exists() && std::env::var_os("TPM2TOOLS_TCTI").is_none() {
        bail!("TPM2 device {DEFAULT_TPM_DEVICE} not found");
    }
    let work = TempWorkDir::new("conchy-tpm-unseal")?;
    let primary = work.path().join("primary.ctx");
    let obj_ctx = work.path().join("seal.ctx");
    let session = work.path().join("policy.ctx");
    let seal_pub = work.path().join("seal.pub");
    let seal_priv = work.path().join("seal.priv");

    fs::write(&seal_pub, pub_bytes)?;
    fs::write(&seal_priv, priv_bytes)?;

    let primary_s = primary.to_string_lossy();
    let obj_s = obj_ctx.to_string_lossy();
    let session_s = session.to_string_lossy();
    let pub_s = seal_pub.to_string_lossy();
    let priv_s = seal_priv.to_string_lossy();
    let pcr_spec = format_pcr_spec(bank, pcrs);
    let unseal_auth = format!("session:{session_s}+hex:{pin_auth_hex}");

    let _ = run_checked("tpm2_flushcontext", &["-t"], None);
    run_checked(
        "tpm2_createprimary",
        &["-Q", "-C", "o", "-G", "ecc", "-c", &primary_s],
        None,
    )?;
    run_checked(
        "tpm2_load",
        &[
            "-Q", "-C", &primary_s, "-u", &pub_s, "-r", &priv_s, "-c", &obj_s,
        ],
        None,
    )?;
    // Free transient TPM object slots (critical on hardware TPMs with 3 slots or raw swtpm without RM).
    let _ = run_checked("tpm2_flushcontext", &["-t"], None);

    run_checked(
        "tpm2_startauthsession",
        &["-Q", "--policy-session", "-S", &session_s],
        None,
    )?;
    let unseal_res = (|| -> Result<Vec<u8>> {
        run_checked(
            "tpm2_policypcr",
            &["-Q", "-S", &session_s, "-l", &pcr_spec],
            None,
        )?;
        run_checked("tpm2_policyauthvalue", &["-Q", "-S", &session_s], None)?;
        run_checked("tpm2_unseal", &["-c", &obj_s, "-p", &unseal_auth], None)
    })();
    let _ = run_checked("tpm2_flushcontext", &[&session_s], None);
    let _ = run_checked("tpm2_flushcontext", &["-t"], None);

    unseal_res
}

/// Removes all existing `conchy-tpm2` tokens (and their dedicated keyslots) from a LUKS2 device.
pub fn wipe_tpm2_tokens(device: &Path) -> Result<usize> {
    let tokens = list_conchy_tokens(device)?;
    let dev_str = device.to_string_lossy();
    let mut removed = 0usize;
    for (token_id, tok) in tokens {
        let id_str = token_id.to_string();
        run_checked(
            "cryptsetup",
            &["token", "remove", "--token-id", &id_str, &dev_str],
            None,
        )?;
        for slot in &tok.keyslots {
            let _ = run_checked(
                "cryptsetup",
                &["luksKillSlot", "--batch-mode", &dev_str, slot],
                None,
            );
        }
        removed += 1;
    }
    Ok(removed)
}

/// Enrolls a new TPM2 + PIN keyslot and `conchy-tpm2` LUKS2 token on `params.device`.
pub fn enroll_tpm2_luks(params: &EnrollParams) -> Result<Tpm2Token> {
    if params.pin.is_empty() {
        bail!("TPM2 PIN cannot be empty");
    }
    if params.wipe_existing {
        let _ = wipe_tpm2_tokens(&params.device);
    }

    let before_slots = list_luks_keyslots(&params.device)?;
    let random_key_hex = hex_encode(&read_random_bytes(32)?);
    let salt_bytes = read_random_bytes(16)?;
    let salt_hex = hex_encode(&salt_bytes);
    let pin_auth = derive_pin_auth(params.pin.as_bytes(), &salt_bytes, PIN_PBKDF2_ITERATIONS);
    let pin_auth_hex = hex_encode(&pin_auth);

    // Seal the generated key to TPM2 before adding it to LUKS2 so a TPM error leaves LUKS untouched.
    let (pub_bytes, priv_bytes) = seal_secret_to_tpm2(
        random_key_hex.as_bytes(),
        &params.bank,
        &params.pcrs,
        &pin_auth_hex,
    )?;

    // Add the generated key to a new LUKS2 keyslot via temp key files.
    let work = TempWorkDir::new("conchy-luks-add")?;
    let existing_kf = work.path().join("existing.key");
    let new_kf = work.path().join("new.key");
    fs::write(&existing_kf, params.passphrase.as_bytes())?;
    fs::write(&new_kf, random_key_hex.as_bytes())?;

    let dev_str = params.device.to_string_lossy();
    let existing_s = existing_kf.to_string_lossy();
    let new_s = new_kf.to_string_lossy();
    run_checked(
        "cryptsetup",
        &[
            "luksAddKey",
            "--batch-mode",
            "--key-file",
            &existing_s,
            &dev_str,
            &new_s,
        ],
        None,
    )?;

    let after_slots = list_luks_keyslots(&params.device)?;
    let new_slot = after_slots
        .into_iter()
        .find(|s| !before_slots.contains(s))
        .context("failed to determine newly created LUKS2 keyslot")?;

    let token = Tpm2Token {
        token_type: TOKEN_TYPE.to_string(),
        keyslots: vec![new_slot.to_string()],
        version: 1,
        bank: params.bank.clone(),
        pcrs: params.pcrs.clone(),
        salt: salt_hex,
        tpm2_pub: base64_encode(&pub_bytes),
        tpm2_priv: base64_encode(&priv_bytes),
    };
    let token_json = serde_json::to_vec(&token)?;
    run_checked(
        "cryptsetup",
        &["token", "import", &dev_str],
        Some(&token_json),
    )?;

    Ok(token)
}

/// Unseals the `conchy-tpm2` token from `params.device` using `params.pin`.
/// When `params.unlock_name` is set, directly unlocks the LUKS2 device via `cryptsetup open`.
pub fn unseal_tpm2_luks(params: &UnsealParams) -> Result<Vec<u8>> {
    let tokens = list_conchy_tokens(&params.device)?;
    let (_, tok) = tokens.into_iter().next().with_context(|| {
        format!(
            "no `{TOKEN_TYPE}` token found on {}",
            params.device.display()
        )
    })?;

    let salt_bytes = hex_decode(&tok.salt).context("invalid salt in conchy-tpm2 token")?;
    let pub_bytes = base64_decode(&tok.tpm2_pub).context("invalid tpm2_pub in token")?;
    let priv_bytes = base64_decode(&tok.tpm2_priv).context("invalid tpm2_priv in token")?;
    let pin_auth = derive_pin_auth(params.pin.as_bytes(), &salt_bytes, PIN_PBKDF2_ITERATIONS);
    let pin_auth_hex = hex_encode(&pin_auth);

    let key =
        unseal_secret_from_tpm2(&pub_bytes, &priv_bytes, &tok.bank, &tok.pcrs, &pin_auth_hex)?;

    if let Some(name) = &params.unlock_name {
        let dev_str = params.device.to_string_lossy();
        run_checked(
            "cryptsetup",
            &["open", "--type", "luks2", "--key-file", "-", &dev_str, name],
            Some(&key),
        )?;
    }
    Ok(key)
}

/// Reads a secret from a file, environment variable, or stdin prompt (trimming trailing newlines).
pub fn read_secret_input(
    file: Option<&Path>,
    env_var: Option<&str>,
    prompt: &str,
) -> Result<String> {
    if let Some(p) = file {
        let raw = fs::read_to_string(p)
            .with_context(|| format!("failed to read secret file {}", p.display()))?;
        return Ok(raw.trim_end_matches(['\r', '\n']).to_string());
    }
    if let Some(var) = env_var {
        let val = std::env::var(var)
            .with_context(|| format!("environment variable `{var}` is not set"))?;
        return Ok(val.trim_end_matches(['\r', '\n']).to_string());
    }

    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("failed to read secret from stdin")?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_pcr_lists() {
        let pcrs = parse_pcr_list("7, 0, 7").unwrap();
        assert_eq!(pcrs, vec![0, 7]);
        assert_eq!(format_pcr_spec("sha256", &pcrs), "sha256:0,7");
        assert!(parse_pcr_list("").is_err());
        assert!(parse_pcr_list("24").is_err());
    }

    #[test]
    fn base64_and_hex_roundtrip() {
        for sample in [
            b"".as_slice(),
            b"a",
            b"ab",
            b"abc",
            b"conchy-tpm2-test-blob-12345",
        ] {
            let b64 = base64_encode(sample);
            assert_eq!(base64_decode(&b64).unwrap(), sample);
            let h = hex_encode(sample);
            assert_eq!(hex_decode(&h).unwrap(), sample);
        }
    }

    #[test]
    fn pbkdf2_rfc6070_sha256_vector() {
        // Known PBKDF2-HMAC-SHA256 vector: password="password", salt="salt", c=1
        // Expected: 120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b
        let dk = pbkdf2_hmac_sha256_32(b"password", b"salt", 1);
        assert_eq!(
            hex_encode(&dk),
            "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
        );
    }

    #[test]
    fn token_json_roundtrip() {
        let tok = Tpm2Token {
            token_type: TOKEN_TYPE.into(),
            keyslots: vec!["1".into()],
            version: 1,
            bank: "sha256".into(),
            pcrs: vec![7],
            salt: "00112233445566778899aabbccddeeff".into(),
            tpm2_pub: base64_encode(b"pubdata"),
            tpm2_priv: base64_encode(b"privdata"),
        };
        let json = serde_json::to_string(&tok).unwrap();
        let parsed: Tpm2Token = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, tok);
    }
}
