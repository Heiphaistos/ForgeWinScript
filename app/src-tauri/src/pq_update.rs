//! Couche post-quantique de la mise à jour (modèle commun, copié dans chaque appli Tauri).
//!
//! Le plugin Tauri vérifie l'installeur avec minisign (Ed25519). On ajoute une SECONDE signature, ML-DSA-65 (FIPS 204) :
//! `latest.json` porte un champ `pq_signature` = signature ML-DSA du message canonique ci-dessous (version, et pour chaque
//! plateforme : url + signature minisign de l'installeur). Une mise à jour n'est acceptée que si les DEUX tiennent : un
//! ordinateur quantique qui casserait Ed25519 ne peut pas forger de mise à jour (il changerait la signature minisign du
//! manifeste, donc invaliderait la signature ML-DSA). Signature faite en CI (scripts/sign-update-pq.mjs).
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde_json::Value;

/// Clé publique ML-DSA-65 de cette appli (base64). La clé privée est le secret CI `UPDATE_SIGNING_KEY_PQ`.
const PUBLIC_KEY_B64: &str = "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";
/// Séparation de domaine : une signature d'une autre appli ou d'un autre usage ne passe pas.
const DOMAIN: &str = "forge update pq1|forgewinscript\n";

/// Message canonique signé : identique à scripts/sign-update-pq.mjs.
pub fn canonical_message(manifest: &Value) -> Option<String> {
    let version = manifest.get("version")?.as_str()?;
    let mut lines: Vec<String> = Vec::new();
    for (platform, entry) in manifest.get("platforms")?.as_object()? {
        lines.push(format!("{platform}|{}|{}", entry.get("url")?.as_str()?, entry.get("signature")?.as_str()?));
    }
    if lines.is_empty() {
        return None;
    }
    lines.sort();
    Some(format!("{DOMAIN}version:{version}\n{}\n", lines.join("\n")))
}

fn verify_with(public_key_b64: &str, message: &[u8], signature_b64: &str) -> Result<(), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let pk_bytes: [u8; ml_dsa_65::PK_LEN] = b64
        .decode(public_key_b64.trim())
        .map_err(|_| "clé publique post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "clé publique post-quantique de mauvaise taille".to_string())?;
    let sig: [u8; ml_dsa_65::SIG_LEN] = b64
        .decode(signature_b64.trim())
        .map_err(|_| "signature post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "signature post-quantique de mauvaise taille".to_string())?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| "clé publique post-quantique invalide".to_string())?;
    if pk.verify(message, &sig, &[]) { Ok(()) } else { Err("signature post-quantique invalide".to_string()) }
}

/// Vérifie le manifeste de mise à jour (tel que le plugin l'a reçu : `update.rawJson`) avec la clé embarquée.
pub fn verify_manifest(manifest: &Value) -> Result<(), String> {
    verify_manifest_with(PUBLIC_KEY_B64, manifest)
}

fn verify_manifest_with(public_key_b64: &str, manifest: &Value) -> Result<(), String> {
    let sig = manifest.get("pq_signature").and_then(Value::as_str).ok_or("signature post-quantique absente : mise à jour refusée")?;
    let message = canonical_message(manifest).ok_or("manifeste de mise à jour incomplet")?;
    verify_with(public_key_b64, message.as_bytes(), sig)
}

/// Vérifie un fichier isolé (ex. exe portable) : la signature couvre `DOMAIN + nom + SHA-256` (hex minuscule).
#[allow(dead_code)] // utilisée seulement par les applis qui ont un exécutable portable
pub fn verify_file(name: &str, sha256_hex: &str, signature_b64: &str) -> Result<(), String> {
    let message = format!("{DOMAIN}file:{name}\nsha256:{}\n", sha256_hex.to_ascii_lowercase());
    verify_with(PUBLIC_KEY_B64, message.as_bytes(), signature_b64)
}

/// Commande Tauri : à appeler depuis le front AVANT de proposer ou de télécharger la mise à jour.
#[tauri::command]
pub fn update_verify_pq(raw: Value) -> Result<(), String> {
    verify_manifest(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Signer;
    use serde_json::json;

    fn signed(manifest: &mut Value) -> String {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let msg = canonical_message(manifest).unwrap();
        let sig = sk.try_sign(msg.as_bytes(), &[]).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        manifest["pq_signature"] = json!(b64.encode(sig));
        b64.encode(pk.into_bytes())
    }

    fn sample() -> Value {
        json!({ "version": "1.2.3", "notes": "x", "platforms": {
            "windows-x86_64": { "url": "https://example.test/a.exe", "signature": "SIGA" },
            "linux-x86_64": { "url": "https://example.test/a.AppImage", "signature": "SIGB" } } })
    }

    #[test]
    fn accepts_a_signed_manifest_and_ignores_extra_fields() {
        let mut m = sample();
        let pk = signed(&mut m);
        m["notes"] = json!("changed notes are not covered");
        assert!(verify_manifest_with(&pk, &m).is_ok());
    }

    #[test]
    fn refuses_tampering() {
        let mut m = sample();
        let pk = signed(&mut m);
        for edit in [
            |v: &mut Value| v["version"] = json!("9.9.9"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["url"] = json!("https://evil.test/a.exe"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["signature"] = json!("EVIL"),
            |v: &mut Value| { v["platforms"]["mac"] = json!({"url": "u", "signature": "s"}); },
        ] {
            let mut t = m.clone();
            edit(&mut t);
            assert!(verify_manifest_with(&pk, &t).is_err());
        }
    }

    #[test]
    fn refuses_missing_wrong_or_garbage_signature() {
        let mut m = sample();
        let pk = signed(&mut m);
        let mut none = m.clone();
        none.as_object_mut().unwrap().remove("pq_signature");
        assert!(verify_manifest_with(&pk, &none).is_err());
        let mut junk = m.clone();
        junk["pq_signature"] = json!("not base64 !!");
        assert!(verify_manifest_with(&pk, &junk).is_err());
        let mut other = sample();
        let other_pk = signed(&mut other);
        assert!(verify_manifest_with(&other_pk, &m).is_err(), "signature d'une autre clé");
    }

    #[test]
    fn shipped_key_rejects_a_test_signature() {
        let mut m = sample();
        signed(&mut m);
        assert!(verify_manifest(&m).is_err());
    }
}
