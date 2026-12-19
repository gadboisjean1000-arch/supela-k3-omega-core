use blake3::Hasher;
use ed25519_dalek::pkcs8::DecodePublicKey;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

const EXIT_VALID: u8 = 0;
const EXIT_INVALID: u8 = 1;
const EXIT_UNKNOWN: u8 = 2;
const SUPPORTED_SCHEMA: &str = "supela.proof.v1";
const FOND_0_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn verify_fond_0() -> bool {
    let digest = Sha256::digest(b"");
    hex::encode(digest) == FOND_0_SHA256
}

fn hash_file_blake3(path: &PathBuf) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("lecture impossible {}: {e}", path.display()))?;
    let mut hasher = Hasher::new();
    hasher.update(&bytes);
    Ok(hasher.finalize().to_hex().to_string())
}

fn verify_merkle(leaf_hex: &str, mut idx: u64, siblings: &[String], expected_root: &str) -> bool {
    let Ok(mut current) = hex::decode(leaf_hex) else {
        return false;
    };
    for sib_hex in siblings {
        let Ok(sib) = hex::decode(sib_hex) else {
            return false;
        };
        let mut hasher = Hasher::new();
        if idx % 2 == 0 {
            hasher.update(&current);
            hasher.update(&sib);
        } else {
            hasher.update(&sib);
            hasher.update(&current);
        }
        current = hasher.finalize().as_bytes().to_vec();
        idx /= 2;
    }
    hex::encode(current) == expected_root
}

fn run(bundle_path: PathBuf, pubkey_path: PathBuf, policy_path: PathBuf) -> (u8, String) {
    // 0. Étalon fond_0 (fail-closed -> INCONNU)
    if !verify_fond_0() {
        return (EXIT_UNKNOWN, "INCONNU: échec étalon fond_0 (sha256(b'') != attendu)".to_string());
    }

    // 1. Chargement fail-closed -> INCONNU (2)
    for p in [&bundle_path, &pubkey_path, &policy_path] {
        if !p.is_file() {
            return (EXIT_UNKNOWN, format!("INCONNU: fichier introuvable: {}", p.display()));
        }
    }

    let bundle_raw = match fs::read_to_string(&bundle_path) {
        Ok(s) => s,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: bundle illisible: {e}")),
    };
    let mut bundle: Value = match serde_json::from_str(&bundle_raw) {
        Ok(v) => v,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: JSON invalide: {e}")),
    };

    if bundle.get("schema").and_then(Value::as_str) != Some(SUPPORTED_SCHEMA) {
        return (EXIT_UNKNOWN, "INCONNU: schéma non supporté".to_string());
    }

    let pub_pem = match fs::read_to_string(&pubkey_path) {
        Ok(s) => s,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: clé publique illisible: {e}")),
    };
    let verifying_key = match VerifyingKey::from_public_key_pem(&pub_pem) {
        Ok(k) => k,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: clé Ed25519 invalide: {e}")),
    };

    // 2. INV-ND-04 : empreinte BLAKE3 du fichier Rego
    let actual_policy_hash = match hash_file_blake3(&policy_path) {
        Ok(h) => h,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: {e}")),
    };
    let claimed_policy_hash = bundle
        .pointer("/policy/bundle_blake3")
        .and_then(Value::as_str)
        .unwrap_or("");
    if actual_policy_hash != claimed_policy_hash {
        return (
            EXIT_INVALID,
            format!("INVALIDE: dérive politique Rego (attendu={claimed_policy_hash}, réel={actual_policy_hash})"),
        );
    }

    // 3. Signature Ed25519 sur JSON canonique (BTreeMap par défaut dans serde_json = clés triées sans espaces)
    let Some(obj) = bundle.as_object_mut() else {
        return (EXIT_INVALID, "INVALIDE: racine JSON non objet".to_string());
    };
    let Some(sig_block) = obj.remove("signature") else {
        return (EXIT_INVALID, "INVALIDE: bloc signature manquant".to_string());
    };
    if sig_block.get("alg").and_then(Value::as_str) != Some("Ed25519") {
        return (EXIT_INVALID, "INVALIDE: algorithme non Ed25519".to_string());
    }
    let key_id = sig_block.get("key_id").and_then(Value::as_str).unwrap_or("unknown");
    let sig_hex = sig_block.get("sig_hex").and_then(Value::as_str).unwrap_or("");
    let Ok(sig_bytes) = hex::decode(sig_hex) else {
        return (EXIT_INVALID, "INVALIDE: sig_hex malformé".to_string());
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return (EXIT_INVALID, "INVALIDE: longueur signature Ed25519 invalide".to_string());
    };

    let canonical_bytes = match serde_json::to_vec(&bundle) {
        Ok(b) => b,
        Err(e) => return (EXIT_UNKNOWN, format!("INCONNU: sérialisation canonique: {e}")),
    };
    if verifying_key.verify(&canonical_bytes, &sig).is_err() {
        return (EXIT_INVALID, "INVALIDE: signature Ed25519 rejetée".to_string());
    }

    // 4. Preuve d'inclusion Merkle BLAKE3
    let leaf_hex = bundle.get("payload_blake3").and_then(Value::as_str).unwrap_or("");
    let expected_root = bundle.get("state_root_blake3").and_then(Value::as_str).unwrap_or("");
    let leaf_index = bundle
        .pointer("/merkle_inclusion/leaf_index")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let siblings: Vec<String> = bundle
        .pointer("/merkle_inclusion/siblings")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();

    if !verify_merkle(leaf_hex, leaf_index, &siblings, expected_root) {
        return (EXIT_INVALID, "INVALIDE: racine Merkle incohérente".to_string());
    }

    let seq = bundle.get("seq").and_then(Value::as_u64).unwrap_or(0);
    (EXIT_VALID, format!("VALIDE: seq={seq} key_id={key_id}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let mut bundle = None;
    let mut pubkey = None;
    let mut policy = None;

    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--bundle" => bundle = Some(PathBuf::from(&args[i + 1])),
            "--pubkey" => pubkey = Some(PathBuf::from(&args[i + 1])),
            "--policy" => policy = Some(PathBuf::from(&args[i + 1])),
            _ => {}
        }
        i += 2;
    }

    let (Some(b), Some(k), Some(p)) = (bundle, pubkey, policy) else {
        eprintln!("Usage: supela-verify --bundle <path> --pubkey <path> --policy <path>");
        return ExitCode::from(EXIT_UNKNOWN);
    };

    let (code, msg) = run(b, k, p);
    println!("{msg}");
    ExitCode::from(code)
}
