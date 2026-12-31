//! Pull passive emulator captures and recover keys locally.
use crate::{
    mfkey::{AuthTap, reader_has_key, recover_candidates},
    ui,
};
use chameleon_client::{
    ClassicCapture, Client, PicoPassMacCapture, RequestCancelled, Result, Type2PasswordCapture,
};
use clap::Args;
use nfc_native::dictionary;
use serde::Serialize;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

const MAX_DICTIONARY_KEYS: usize = 32_768;
const MAX_RECOVERY_PAIRS: usize = 2048;

#[derive(Args)]
pub struct Options {
    /// Local MIFARE Classic key dictionary (12 hex digits per line); repeatable.
    #[arg(long = "classic-dict", value_hint = clap::ValueHint::FilePath)]
    dictionaries: Vec<PathBuf>,
    /// Save captures and recovered keys to a new JSON report.
    #[arg(short, long, value_hint = clap::ValueHint::FilePath)]
    output: Option<PathBuf>,
    /// Write raw 24-byte PicoPass records (CSN||CC||NR||MAC) for loclass tools.
    #[arg(long, value_hint = clap::ValueHint::FilePath)]
    picopass_bin: Option<PathBuf>,
    /// Clear the device capture logs after a successful sync.
    #[arg(long)]
    clear: bool,
}

#[derive(Serialize)]
struct ClassicCaptureJson {
    block: u8,
    key_b: bool,
    nested: bool,
    uid: String,
    nt: String,
    nr: String,
    ar: String,
}

#[derive(Serialize)]
struct ClassicKeyJson {
    uid: String,
    sector: u8,
    key_b: bool,
    keys: Vec<String>,
}

#[derive(Serialize)]
struct PicoPassMacJson {
    csn: String,
    cc: String,
    nr: String,
    mac: String,
}

#[derive(Serialize)]
struct Report {
    version: u8,
    classic_captures: Vec<ClassicCaptureJson>,
    classic_keys: Vec<ClassicKeyJson>,
    type2_passwords: Vec<String>,
    picopass_macs: Vec<PicoPassMacJson>,
}

struct ClassicResult {
    uid: [u8; 4],
    sector: u8,
    key_b: bool,
    keys: Vec<[u8; 6]>,
    unresolved: usize,
    truncated: bool,
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sector_of(block: u8) -> u8 {
    if block < 128 {
        block / 4
    } else {
        32 + (block - 128) / 16
    }
}

fn required_votes(total: usize) -> usize {
    if total >= 3 {
        (total - 1).max(3)
    } else {
        total
    }
}

fn load_dictionaries(paths: &[PathBuf]) -> Result<Vec<[u8; 6]>> {
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for path in paths {
        let mut text = String::new();
        fs::File::open(path)?
            .take(1024 * 1024 + 1)
            .read_to_string(&mut text)?;
        if text.len() > 1024 * 1024 {
            return Err(format!("Dictionary {} exceeds 1 MiB", path.display()).into());
        }
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        for key in dictionary::parse(text, &path.display().to_string())? {
            if seen.insert(key) {
                keys.push(key);
                if keys.len() > MAX_DICTIONARY_KEYS {
                    return Err(format!(
                        "Dictionary keys exceed the {MAX_DICTIONARY_KEYS} key limit"
                    )
                    .into());
                }
            }
        }
    }
    Ok(keys)
}

fn recover_classic(
    captures: &[ClassicCapture],
    dictionary: &[[u8; 6]],
    cancelled: &AtomicBool,
) -> Result<Vec<ClassicResult>> {
    let mut groups: BTreeMap<([u8; 4], u8, bool), Vec<AuthTap>> = BTreeMap::new();
    for capture in captures {
        let tap = AuthTap::from_bytes(capture.uid, capture.nt, capture.nr, capture.ar);
        let taps = groups
            .entry((capture.uid, sector_of(capture.block), capture.key_b))
            .or_default();
        if !taps.contains(&tap) {
            taps.push(tap);
        }
    }
    let mut results = Vec::new();
    for ((uid, sector, key_b), taps) in groups {
        let required = required_votes(taps.len());
        let mut keys: Vec<[u8; 6]> = Vec::new();
        let mut covered = vec![false; taps.len()];

        for key in dictionary {
            if cancelled.load(Ordering::Relaxed) {
                return Err(RequestCancelled.into());
            }
            if keys.contains(key) {
                continue;
            }
            let hits: Vec<usize> = taps
                .iter()
                .enumerate()
                .filter(|(_, tap)| reader_has_key(**tap, key))
                .map(|(index, _)| index)
                .collect();
            if hits.len() >= required && !hits.is_empty() {
                keys.push(*key);
                for index in hits {
                    covered[index] = true;
                }
            }
        }

        let mut pairs = 0usize;
        let mut truncated = false;
        if covered.iter().any(|covered| !covered) {
            'search: for i in 0..taps.len() {
                for j in (i + 1)..taps.len() {
                    if covered[i] && covered[j] {
                        continue;
                    }
                    if taps[i].nt == taps[j].nt {
                        continue;
                    }
                    if cancelled.load(Ordering::Relaxed) {
                        return Err(RequestCancelled.into());
                    }
                    pairs += 1;
                    if pairs > MAX_RECOVERY_PAIRS {
                        truncated = true;
                        break 'search;
                    }
                    for key in recover_candidates(taps[i], taps[j]) {
                        if keys.contains(&key) {
                            continue;
                        }
                        let hits: Vec<usize> = taps
                            .iter()
                            .enumerate()
                            .filter(|(_, tap)| reader_has_key(**tap, &key))
                            .map(|(index, _)| index)
                            .collect();
                        if hits.len() >= required {
                            keys.push(key);
                            for index in hits {
                                covered[index] = true;
                            }
                        }
                    }
                    if !covered.iter().any(|covered| !covered) {
                        break 'search;
                    }
                }
            }
        }
        let unresolved = covered.iter().filter(|covered| !**covered).count();
        results.push(ClassicResult {
            uid,
            sector,
            key_b,
            keys,
            unresolved,
            truncated,
        });
    }
    Ok(results)
}

fn check_output(output: &Path) -> Result<()> {
    if output.try_exists()? {
        return Err("Capture report already exists; choose a new file".into());
    }
    if output
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("json"))
    {
        return Err("Choose a .json report file".into());
    }
    Ok(())
}

fn check_binary_output(output: &Path) -> Result<()> {
    if output.try_exists()? {
        return Err("PicoPass capture file already exists; choose a new file".into());
    }
    if output
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("bin"))
    {
        return Err("Choose a .bin PicoPass capture file".into());
    }
    Ok(())
}

fn write_picopass_bin(path: &Path, captures: &[PicoPassMacCapture]) -> Result<()> {
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path)?;
        for capture in captures {
            file.write_all(&capture.csn)?;
            file.write_all(&capture.cc)?;
            file.write_all(&capture.nr)?;
            file.write_all(&capture.mac)?;
        }
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn report(
    classic: &[ClassicCapture],
    keys: &[ClassicResult],
    type2: &[Type2PasswordCapture],
    picopass: &[PicoPassMacCapture],
) -> Report {
    Report {
        version: 1,
        classic_captures: classic
            .iter()
            .map(|capture| ClassicCaptureJson {
                block: capture.block,
                key_b: capture.key_b,
                nested: capture.nested,
                uid: hex_lower(&capture.uid),
                nt: hex_lower(&capture.nt),
                nr: hex_lower(&capture.nr),
                ar: hex_lower(&capture.ar),
            })
            .collect(),
        classic_keys: keys
            .iter()
            .map(|result| ClassicKeyJson {
                uid: hex_lower(&result.uid),
                sector: result.sector,
                key_b: result.key_b,
                keys: result.keys.iter().map(|key| hex_lower(key)).collect(),
            })
            .collect(),
        type2_passwords: {
            let mut seen = HashSet::new();
            type2
                .iter()
                .map(|entry| entry.password)
                .filter(|password| seen.insert(*password))
                .map(|password| hex_lower(&password))
                .collect()
        },
        picopass_macs: picopass
            .iter()
            .map(|mac| PicoPassMacJson {
                csn: hex_lower(&mac.csn),
                cc: hex_lower(&mac.cc),
                nr: hex_lower(&mac.nr),
                mac: hex_lower(&mac.mac),
            })
            .collect(),
    }
}

fn write_report(path: &Path, report: &Report) -> Result<()> {
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(path)?;
        serde_json::to_writer_pretty(&mut file, report)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

pub fn run(options: Options, port: Option<&str>, cancelled: Arc<AtomicBool>) -> Result<()> {
    if let Some(output) = &options.output {
        check_output(output)?;
    }
    if let Some(output) = &options.picopass_bin {
        check_binary_output(output)?;
    }
    let dictionary = load_dictionaries(&options.dictionaries)?;
    let stop = cancelled.clone();
    let mut client = Client::connect(port, cancelled)?;
    let classic = client.classic_detection_logs()?;
    let type2 = client.type2_detection_logs()?;
    let picopass = client.picopass_macs(false)?;
    let keys = recover_classic(&classic, &dictionary, &stop)?;
    let report = report(&classic, &keys, &type2, &picopass);

    ui::line(
        "Captures",
        &[
            format!("{} Classic", classic.len()),
            format!("{} Type 2", type2.len()),
            format!("{} PicoPass", picopass.len()),
        ],
    );
    for result in &keys {
        let label = format!(
            "Classic {} sector {:02} Key {}",
            hex_upper(&result.uid),
            result.sector,
            if result.key_b { 'B' } else { 'A' }
        );
        if result.keys.is_empty() {
            ui::line(&label, &["No key recovered".into()]);
        } else {
            ui::line(
                &label,
                &result
                    .keys
                    .iter()
                    .map(|key| hex_upper(key))
                    .collect::<Vec<_>>(),
            );
        }
        if result.unresolved > 0 {
            ui::warning(format!(
                "{label}: {} tap(s) not explained by recovered keys",
                result.unresolved
            ));
        }
        if result.truncated {
            ui::warning(format!(
                "{label}: stopped after {MAX_RECOVERY_PAIRS} unmatched candidate pairs"
            ));
        }
    }
    for password in &report.type2_passwords {
        ui::line("Type 2 PWD_AUTH", &[password.to_uppercase()]);
    }
    for mac in &report.picopass_macs {
        ui::line(
            "PicoPass reader MAC",
            &[format!(
                "CSN {} CC {} NR {} MAC {}",
                mac.csn.to_uppercase(),
                mac.cc.to_uppercase(),
                mac.nr.to_uppercase(),
                mac.mac.to_uppercase()
            )],
        );
    }
    if stop.load(Ordering::Relaxed) {
        return Err(RequestCancelled.into());
    }
    if let Some(output) = &options.output {
        write_report(output, &report)?;
        ui::result(
            true,
            format!("Saved capture report to {}", output.display()),
        );
    }
    if let Some(output) = &options.picopass_bin {
        write_picopass_bin(output, &picopass)?;
        ui::result(
            true,
            format!("Saved PicoPass captures to {}", output.display()),
        );
    }
    if options.clear {
        if stop.load(Ordering::Relaxed) {
            return Err(RequestCancelled.into());
        }
        client.clear_classic_detection_log()?;
        client.clear_type2_detection_log()?;
        let _ = client.picopass_macs(true)?;
        ui::result(true, "Cleared device capture logs");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capture(
        uid: [u8; 4],
        block: u8,
        key_b: bool,
        nt: [u8; 4],
        nr: [u8; 4],
        ar: [u8; 4],
    ) -> ClassicCapture {
        ClassicCapture {
            block,
            key_b,
            nested: false,
            uid,
            nt,
            nr,
            ar,
        }
    }

    fn synthetic_capture(key: &[u8; 6], uid: [u8; 4], nt: [u8; 4], nr: [u8; 4]) -> ClassicCapture {
        let mut state = nfc_native::crypto1::State::from_key_bytes(key);
        let uid_u32 = u32::from_be_bytes(uid);
        let nt_u32 = u32::from_be_bytes(nt);
        let nr_u32 = u32::from_be_bytes(nr);
        let _ = state.clock_word(uid_u32 ^ nt_u32, false);
        let _ = state.clock_word(nr_u32, true);
        let ks2 = state.clock_word(0, false);
        let ar_u32 = ks2 ^ nfc_native::crypto1::prng_successor(nt_u32, 64);
        capture(uid, 7, false, nt, nr, ar_u32.to_be_bytes())
    }

    fn stop() -> AtomicBool {
        AtomicBool::new(false)
    }

    #[test]
    fn recovers_classic_key_and_dictionary_hit_from_grouped_taps() {
        let key = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
        let uid = [0xDE, 0xAD, 0xBE, 0xEF];
        let captures = vec![
            synthetic_capture(&key, uid, [0x12, 0x34, 0x56, 0x78], [1, 2, 3, 4]),
            synthetic_capture(&key, uid, [0x9A, 0xBC, 0xDE, 0xF0], [5, 6, 7, 8]),
        ];
        let recovered = recover_classic(&captures, &[], &stop()).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].sector, 1);
        assert_eq!(recovered[0].keys, vec![key]);

        let other = [0x11; 6];
        let single = vec![captures[0]];
        let hits = recover_classic(&single, &[other], &stop()).unwrap();
        assert!(hits[0].keys.is_empty());
        let hits = recover_classic(&single, &[other, key], &stop()).unwrap();
        assert_eq!(hits[0].keys, vec![key]);
        let hits = recover_classic(&captures, &[other, key], &stop()).unwrap();
        assert_eq!(hits[0].keys, vec![key]);
    }

    #[test]
    fn groups_blocks_of_the_same_sector_together() {
        let key = [0x22; 6];
        let uid = [1, 2, 3, 4];
        let mut first = synthetic_capture(&key, uid, [0x11, 0x22, 0x33, 0x44], [1, 2, 3, 4]);
        let mut second = synthetic_capture(&key, uid, [0x55, 0x66, 0x77, 0x88], [5, 6, 7, 8]);
        first.block = 4;
        second.block = 7;
        let recovered = recover_classic(&[first, second], &[], &stop()).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].sector, 1);
        assert_eq!(recovered[0].keys, vec![key]);
        assert_eq!(sector_of(127), 31);
        assert_eq!(sector_of(128), 32);
        assert_eq!(sector_of(255), 39);
    }

    #[test]
    fn cancellation_stops_recovery() {
        let key = [0x33; 6];
        let uid = [4, 3, 2, 1];
        let captures = vec![
            synthetic_capture(&key, uid, [1, 2, 3, 4], [5, 6, 7, 8]),
            synthetic_capture(&key, uid, [9, 10, 11, 12], [13, 14, 15, 16]),
        ];
        let cancelled = AtomicBool::new(true);
        assert!(recover_classic(&captures, &[[0; 6]], &cancelled).is_err());
    }

    #[test]
    fn report_uses_hex_and_deduplicates_passwords() {
        let key = [0x11; 6];
        let uid = [1, 2, 3, 4];
        let classic = vec![
            synthetic_capture(&key, uid, [1, 2, 3, 4], [5, 6, 7, 8]),
            synthetic_capture(&key, uid, [9, 10, 11, 12], [13, 14, 15, 16]),
        ];
        let keys = recover_classic(&classic, &[], &stop()).unwrap();
        let type2 = vec![
            Type2PasswordCapture {
                password: [0xAA, 0xBB, 0xCC, 0xDD],
            },
            Type2PasswordCapture {
                password: [0xAA, 0xBB, 0xCC, 0xDD],
            },
        ];
        let mac = PicoPassMacCapture {
            csn: [1; 8],
            cc: [2; 8],
            nr: [3; 4],
            mac: [4; 4],
        };
        let report = report(&classic, &keys, &type2, &[mac]);
        assert_eq!(report.version, 1);
        assert_eq!(report.classic_captures[0].uid, "01020304");
        assert_eq!(report.classic_keys[0].keys, vec!["111111111111"]);
        assert_eq!(report.classic_keys[0].sector, 1);
        assert_eq!(report.type2_passwords, vec!["aabbccdd"]);
        assert_eq!(report.picopass_macs[0].mac, "04040404");
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"classic_keys\""));
        assert!(json.contains("aabbccdd"));
    }

    #[test]
    fn output_must_be_new_json() {
        let path = std::env::temp_dir().join(format!(
            "capture-report-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(check_output(&path).is_err());
        let json = path.with_extension("JSON");
        assert!(check_output(&json).is_ok());
        let report = Report {
            version: 1,
            classic_captures: vec![],
            classic_keys: vec![],
            type2_passwords: vec![],
            picopass_macs: vec![],
        };
        write_report(&json, &report).unwrap();
        assert!(check_output(&json).is_err());
        fs::remove_file(json).unwrap();
    }
}
