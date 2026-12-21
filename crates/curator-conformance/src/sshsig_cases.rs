//! Native SSHSIG / Ed25519 source-trust vectors. Signatures are produced here with
//! real Ed25519 keys derived from pinned seeds, so every run is deterministic and
//! no external `ssh-keygen` or `git` is needed.
use crate::outcome::{Expect, check_outcome, outcome};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use curator_core as hc;
use curator_wire::{
    WireError,
    sshsig::{
        PublicKey, SshSig, parse_public_key, signed_data_blob, ssh_string, verify_git_commit,
        verify_git_tag,
    },
};

const OTHER_SEED: [u8; 32] = [7; 32];
const SIGNER_ALG: &[u8] = b"ssh-ed25519";

fn signing_key(seed_hex: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(seed_hex).map_err(|e| format!("seed is not hex: {e}"))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "seed must be 32 bytes".to_owned())?;
    Ok(SigningKey::from_bytes(&seed))
}

fn blob(name: &[u8], key: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut out = Vec::new();
    ssh_string(&mut out, name)?;
    ssh_string(&mut out, key)?;
    Ok(out)
}

fn armor(
    public_blob: &[u8],
    namespace: &str,
    hash_alg: &str,
    signature: &[u8],
) -> Result<String, WireError> {
    let mut sig = Vec::new();
    ssh_string(&mut sig, SIGNER_ALG)?;
    ssh_string(&mut sig, signature)?;
    let mut out = b"SSHSIG".to_vec();
    out.extend(1u32.to_be_bytes());
    for part in [
        public_blob,
        namespace.as_bytes(),
        b"",
        hash_alg.as_bytes(),
        &sig,
    ] {
        ssh_string(&mut out, part)?;
    }
    Ok(format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        STANDARD.encode(out)
    ))
}

fn sign(
    key: &SigningKey,
    message: &[u8],
    namespace: &str,
    hash_alg: &str,
) -> Result<String, WireError> {
    let data = signed_data_blob(message, namespace, hash_alg)?;
    let public = blob(SIGNER_ALG, &key.verifying_key().to_bytes())?;
    armor(&public, namespace, hash_alg, &key.sign(&data).to_bytes())
}

/// An SSHSIG envelope whose key algorithm is a reserved post-quantum identifier.
fn reserved_pq_armor() -> Result<String, WireError> {
    let public = blob(b"ssh-ml-dsa-65", &[0u8; 32])?;
    armor(&public, "git", "sha512", &[0u8; 64])
}

fn trusted(key: &SigningKey) -> Result<PublicKey, WireError> {
    let public = blob(SIGNER_ALG, &key.verifying_key().to_bytes())?;
    parse_public_key(&format!("ssh-ed25519 {}", STANDARD.encode(public)))
}

fn gpgsig_header(armor: &str) -> String {
    armor
        .lines()
        .enumerate()
        .map(|(i, l)| format!("{}{l}\n", if i == 0 { "gpgsig " } else { " " }))
        .collect()
}

const COMMIT_HEADERS: &str = "tree aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nauthor Example <example@example.invalid> 1700000000 +0000\ncommitter Example <example@example.invalid> 1700000000 +0000\n";
const COMMIT_MESSAGE: &str = "\nconformance commit\n";
const TARGET: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_COMMIT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn tag_payload(object_type: &str) -> String {
    format!(
        "object {TARGET}\ntype {object_type}\ntag v1\ntagger Example <example@example.invalid> 1700000000 +0000\n\nrelease\n"
    )
}

/// Builds and verifies one signed Git object; the inner `Result` is the verdict.
pub fn replay(
    seed_hex: &str,
    object: &str,
    trust: &str,
    mutation: &str,
    hash_alg: &str,
    expect: &Expect,
) -> Result<(), String> {
    let signer = signing_key(seed_hex)?;
    let keys = match trust {
        "signer" => vec![trusted(&signer).map_err(|e| e.code().to_owned())?],
        "other_key" => {
            vec![trusted(&SigningKey::from_bytes(&OTHER_SEED)).map_err(|e| e.code().to_owned())?]
        }
        "empty" => Vec::new(),
        other => return Err(format!("unknown trust {other:?}")),
    };
    let namespace = if mutation == "wrong_namespace" {
        "file"
    } else {
        "git"
    };
    let pq = mutation == "reserved_pq_envelope";
    let fixture = |payload: &str| -> Result<String, String> {
        let armor = if pq {
            reserved_pq_armor()
        } else {
            sign(&signer, payload.as_bytes(), namespace, hash_alg)
        };
        armor.map_err(|e| e.code().to_owned())
    };
    let mut cross_check = None;
    let result = match object {
        "commit" => {
            let payload = format!("{COMMIT_HEADERS}{COMMIT_MESSAGE}");
            let sig = fixture(&payload)?;
            let mut commit = format!("{COMMIT_HEADERS}{}{COMMIT_MESSAGE}", gpgsig_header(&sig));
            if mutation == "tamper_message" {
                commit = commit.replace("conformance commit", "forged commit");
            }
            verify_git_commit(commit.as_bytes(), &keys)
        }
        "tag" => {
            let payload = tag_payload(if mutation == "tag_of_tag" {
                "tag"
            } else {
                "commit"
            });
            let sig = fixture(&payload)?;
            let mut tag = format!("{payload}{sig}");
            let mut selected = TARGET;
            match mutation {
                "tag_target_other_commit" => selected = OTHER_COMMIT,
                "retarget_tag_object" => {
                    tag = tag.replacen(TARGET, OTHER_COMMIT, 1);
                    selected = OTHER_COMMIT;
                }
                _ => {}
            }
            let declared = tag
                .lines()
                .find_map(|l| l.strip_prefix("object "))
                .unwrap_or_default();
            let declared_type = tag
                .lines()
                .find_map(|l| l.strip_prefix("type "))
                .unwrap_or_default();
            // The binding holds only for a tag that names the selected object *and* is a commit.
            cross_check = Some(declared == selected && declared_type == "commit");
            verify_git_tag(tag.as_bytes(), selected, &keys)
        }
        other => return Err(format!("unknown object {other:?}")),
    };
    check_outcome(&outcome(&result), expect)?;
    if let (Some(matches), Err(WireError::TagCommitBindingMismatch)) = (cross_check, &result) {
        // The core binding rule must reach the same refusal from the same facts.
        if hc::check_tag_commit_binding(true, true, matches)
            != Err(hc::CoreError::TagCommitBindingMismatch)
        {
            return Err("core binding rule admitted a mismatched tag".into());
        }
    }
    if let (Some(true), Ok(())) = (cross_check, &result)
        && hc::check_tag_commit_binding(true, true, true).is_err()
    {
        return Err("core binding rule refused a matching tag".into());
    }
    Ok(())
}

/// A signature made by a real `ssh-keygen -Y sign`, verified natively.
pub fn openssh(
    key: &str,
    armor: &[String],
    message: &str,
    namespace: &str,
    expect: &Expect,
) -> Result<(), String> {
    let armor = format!("{}\n", armor.join("\n"));
    let result = parse_public_key(key)
        .and_then(|k| SshSig::parse_armor(&armor).map(|sig| (k, sig)))
        .and_then(|(k, sig)| sig.verify(message.as_bytes(), namespace, &[k]));
    check_outcome(&outcome(&result), expect)
}

pub fn key_line(line: &str, expect: &Expect) -> Result<(), String> {
    check_outcome(&outcome(&parse_public_key(line)), expect)
}
