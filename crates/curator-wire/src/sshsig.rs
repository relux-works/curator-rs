//! Native OpenSSH SSHSIG and Git object verification. Every Ed25519 path uses
//! verify_strict, including FIDO's application/flags/counter signed envelope.
use crate::{Result, WireError};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const ED: &str = "ssh-ed25519";
const SK: &str = "sk-ssh-ed25519@openssh.com";
const MAX_SIGNATURE_BYTES: usize = 65_536;
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerAlg {
    SshEd25519,
    SkSshEd25519,
    ReservedPq(u16),
    Unsupported(String),
}
impl SignerAlg {
    pub fn from_name(name: &str) -> Self {
        match name {
            ED => Self::SshEd25519,
            SK => Self::SkSshEd25519,
            _ if name.starts_with("ml-dsa") || name.starts_with("ssh-ml-dsa") || name.starts_with("reserved-pq") => {
                Self::ReservedPq(0)
            }
            _ => Self::Unsupported(name.into()),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    algorithm: SignerAlg,
    key: [u8; 32],
    application: Option<Vec<u8>>,
    blob: Vec<u8>,
}
impl PublicKey {
    pub fn algorithm(&self) -> &SignerAlg {
        &self.algorithm
    }
    pub fn blob(&self) -> &[u8] {
        &self.blob
    }
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&self.blob)))
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (front, rest) = self.0.split_at_checked(len).ok_or(WireError::InvalidSshSig)?;
        self.0 = rest;
        Ok(front)
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().map_err(|_| WireError::InvalidSshSig)?,
        ))
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let len = self.u32()? as usize;
        self.take(len)
    }
    fn done(&self) -> Result<()> {
        if self.0.is_empty() { Ok(()) } else { Err(WireError::InvalidSshSig) }
    }
}
pub fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len()).map_err(|_| WireError::InvalidSshSig)?;
    out.extend(len.to_be_bytes());
    out.extend(bytes);
    Ok(())
}
fn parse_key_blob(blob: &[u8]) -> Result<PublicKey> {
    let mut r = Reader(blob);
    let name = std::str::from_utf8(r.string()?).map_err(|_| WireError::InvalidSshSig)?;
    let algorithm = SignerAlg::from_name(name);
    let core_alg = match &algorithm {
        SignerAlg::SshEd25519 => curator_core::SigAlg::SshEd25519,
        SignerAlg::SkSshEd25519 => curator_core::SigAlg::SkSshEd25519,
        SignerAlg::ReservedPq(_) => curator_core::SigAlg::ReservedPq,
        SignerAlg::Unsupported(_) => curator_core::SigAlg::Unknown,
    };
    curator_core::sig::admit_sig_algorithm(curator_core::Posture::Hardened, core_alg)?;
    let key = r.string()?.try_into().map_err(|_| WireError::InvalidSshSig)?;
    let application = if matches!(algorithm, SignerAlg::SkSshEd25519) { Some(r.string()?.to_vec()) } else { None };
    r.done()?;
    Ok(PublicKey {
        algorithm,
        key,
        application,
        blob: blob.to_vec(),
    })
}
pub fn parse_public_key(line: &str) -> Result<PublicKey> {
    if line.len() > MAX_SIGNATURE_BYTES || line.contains(['\n', '\r', '\0']) {
        return Err(WireError::InvalidSshSig);
    }
    let mut fields = line.split_whitespace();
    let name = fields.next().ok_or(WireError::InvalidSshSig)?;
    let core_alg = match SignerAlg::from_name(name) {
        SignerAlg::SshEd25519 => curator_core::SigAlg::SshEd25519,
        SignerAlg::SkSshEd25519 => curator_core::SigAlg::SkSshEd25519,
        SignerAlg::ReservedPq(_) => curator_core::SigAlg::ReservedPq,
        SignerAlg::Unsupported(_) => curator_core::SigAlg::Unknown,
    };
    curator_core::sig::admit_sig_algorithm(curator_core::Posture::Hardened, core_alg)?;
    let blob = STANDARD.decode(fields.next().ok_or(WireError::InvalidSshSig)?).map_err(|_| WireError::InvalidSshSig)?;
    let key = parse_key_blob(&blob)?;
    if key.algorithm != SignerAlg::from_name(name) {
        return Err(WireError::InvalidSshSig);
    }
    Ok(key)
}
struct FidoEnvelope<'a> { app: &'a [u8], flags: &'a [u8], counter: &'a [u8] }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSig {
    pub public_key: PublicKey,
    pub namespace: String,
    pub hash_algorithm: String,
    signature: Vec<u8>,
}
impl SshSig {
    pub fn parse_armor(armor: &str) -> Result<Self> {
        if armor.len() > MAX_SIGNATURE_BYTES {
            return Err(WireError::InvalidSshSig);
        }
        let mut lines = armor.lines();
        if lines.next() != Some(BEGIN) {
            return Err(WireError::InvalidSshSig);
        }
        let mut body = String::new();
        let mut ended = false;
        for line in lines.by_ref() {
            if line == END {
                ended = true;
                break;
            }
            if line.is_empty() || line.chars().any(char::is_whitespace) {
                return Err(WireError::InvalidSshSig);
            }
            body.push_str(line);
        }
        if !ended || lines.next().is_some() {
            return Err(WireError::InvalidSshSig);
        }
        Self::parse_binary(&STANDARD.decode(body).map_err(|_| WireError::InvalidSshSig)?)
    }
    pub fn parse_binary(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_SIGNATURE_BYTES {
            return Err(WireError::InvalidSshSig);
        }
        let mut r = Reader(bytes);
        if r.take(6)? != b"SSHSIG" || r.u32()? != 1 {
            return Err(WireError::InvalidSshSig);
        }
        let public_key = parse_key_blob(r.string()?)?;
        let namespace = std::str::from_utf8(r.string()?).map_err(|_| WireError::InvalidSshSig)?.to_owned();
        // No successor envelope interpretation is silently admitted.
        if namespace.is_empty() || !r.string()?.is_empty() {
            return Err(WireError::InvalidSshSig);
        }
        let hash_algorithm = std::str::from_utf8(r.string()?).map_err(|_| WireError::InvalidSshSig)?.to_owned();
        if !["sha256", "sha512"].contains(&hash_algorithm.as_str()) {
            return Err(WireError::SignerAlgUnsupported);
        }
        let signature = r.string()?.to_vec();
        r.done()?;
        Ok(Self {
            public_key,
            namespace,
            hash_algorithm,
            signature,
        })
    }
    /// Validate namespace and inner SSHSIG signature structure before signer-allowlist checks.
    pub fn validate_envelope(&self, namespace: &str) -> Result<()> {
        if namespace != self.namespace { return Err(WireError::SshSigInvalidNamespace); }
        self.parse_signature_envelope(false).map(|_| ())
    }
    fn parse_signature_envelope(&self, require_uv: bool) -> Result<(Signature, Option<FidoEnvelope<'_>>)> {
        let mut r = Reader(&self.signature);
        let alg = std::str::from_utf8(r.string()?).map_err(|_| WireError::InvalidSshSig)?;
        if SignerAlg::from_name(alg) != self.public_key.algorithm { return Err(WireError::SignerAlgUnsupported); }
        let signature = Signature::from_slice(r.string()?).map_err(|_| WireError::InvalidSshSig)?;
        let fido = if let Some(app) = &self.public_key.application {
            let flags = r.take(1)?;
            if flags.first().is_some_and(|f| f & 0x80 != 0) { return Err(WireError::SignerAlgUnsupported); }
            if !flags.first().is_some_and(|f| f & 0x01 != 0 && (!require_uv || f & 0x04 != 0)) { return Err(WireError::SignatureInvalid); }
            Some(FidoEnvelope { app: app.as_slice(), flags, counter: r.take(4)? })
        } else { None };
        r.done()?;
        Ok((signature, fido))
    }
    pub fn verify(&self, message: &[u8], namespace: &str, trusted: &[PublicKey]) -> Result<()> {
        self.verify_with_user_verification(message, namespace, trusted, false)
    }
    /// Require FIDO user verification as well as mandatory user presence when requested.
    pub fn verify_with_user_verification(
        &self,
        message: &[u8],
        namespace: &str,
        trusted: &[PublicKey],
        require_uv: bool,
    ) -> Result<()> {
        if namespace != self.namespace {
            return Err(WireError::SshSigInvalidNamespace);
        }
        let (signature, fido) = self.parse_signature_envelope(require_uv)?;
        if !trusted.iter().any(|k| k.blob == self.public_key.blob) {
            return Err(WireError::SignerNotAuthorized);
        }
        let mut data = signed_data_blob(message, namespace, &self.hash_algorithm)?;
        if let Some(f) = fido {
            let mut fido_buf = Sha256::digest(f.app).to_vec();
            fido_buf.extend(f.flags);
            fido_buf.extend(f.counter);
            fido_buf.extend(Sha256::digest(&data));
            data = fido_buf;
        }
        let key = VerifyingKey::from_bytes(&self.public_key.key).map_err(|_| WireError::SignatureInvalid)?;
        key.verify_strict(&data, &signature).map_err(|_| WireError::SignatureInvalid)
    }
}
pub fn signed_data_blob(message: &[u8], namespace: &str, hash_alg: &str) -> Result<Vec<u8>> {
    if namespace.is_empty() {
        return Err(WireError::SshSigInvalidNamespace);
    }
    let digest = match hash_alg {
        "sha512" => Sha512::digest(message).to_vec(),
        "sha256" => Sha256::digest(message).to_vec(),
        _ => return Err(WireError::SignerAlgUnsupported),
    };
    let mut out = b"SSHSIG".to_vec();
    for bytes in [namespace.as_bytes(), b"", hash_alg.as_bytes(), &digest] {
        ssh_string(&mut out, bytes)?;
    }
    Ok(out)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSignedPayload {
    pub payload: Vec<u8>,
    pub signature: String,
}
/// Remove only the signature header and its space-prefixed continuation
/// lines; all other object bytes (including message and final LF) stay exact.
pub fn extract_git_commit_signed_payload(object: &[u8]) -> Result<GitSignedPayload> {
    if object.len() > crate::json_ccj::MAX_JSON_BYTES {
        return Err(WireError::ProviderResponseOverflow);
    }
    // Git object format is established by the tree object ID in the commit header.
    let tree = object
        .split(|b| *b == b'\n')
        .next()
        .and_then(|l| l.strip_prefix(b"tree "))
        .and_then(|v| std::str::from_utf8(v).ok())
        .filter(|v| object_id(v))
        .ok_or(WireError::InvalidSshSig)?;
    let signature_header: &[u8] = if tree.len() == 40 {
        b"gpgsig "
    } else {
        b"gpgsig-sha256 "
    };
    let mut payload = Vec::new();
    let mut signature = Vec::new();
    let mut in_sig = false;
    let mut in_headers = true;
    let mut found = false;
    for line in object.split_inclusive(|b| *b == b'\n') {
        if in_headers {
            if line == b"\n" {
                in_headers = false;
                in_sig = false;
            } else if let Some(rest) = line.strip_prefix(signature_header) {
                if found {
                    return Err(WireError::InvalidSshSig);
                }
                signature.extend(rest);
                in_sig = true;
                found = true;
                continue;
            } else if in_sig {
                if let Some(rest) = line.strip_prefix(b" ") {
                    signature.extend(rest);
                    continue;
                }
                in_sig = false;
            }
        }
        payload.extend(line);
    }
    if !found || in_headers {
        return Err(WireError::InvalidSshSig);
    }
    let signature = String::from_utf8(signature).map_err(|_| WireError::InvalidSshSig)?;
    SshSig::parse_armor(&signature)?;
    Ok(GitSignedPayload { payload, signature })
}
pub(crate) fn object_id(s: &str) -> bool {
    [40, 64].contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
/// Only locally supplied annotated objects whose signed target is the selected
/// commit are accepted. A tag-of-tag needs separately verified local peeling.
pub fn extract_git_tag_signed_payload_and_target(
    object: &[u8],
    selected_commit: &str,
) -> Result<(GitSignedPayload, String)> {
    let parts = extract_git_tag_parts(object)?;
    if parts.1 != selected_commit { return Err(WireError::TagCommitBindingMismatch); }
    Ok(parts)
}
/// Extract the signed bytes and the claimed target without trusting either one.
pub fn extract_git_tag_parts(object: &[u8]) -> Result<(GitSignedPayload, String)> {
    if object.len() > crate::json_ccj::MAX_JSON_BYTES {
        return Err(WireError::ProviderResponseOverflow);
    }
    let marker = format!("\n{BEGIN}\n");
    let position =
        object.windows(marker.len()).position(|w| w == marker.as_bytes()).ok_or(WireError::InvalidSshSig)? + 1;
    let (payload, armor) = object.split_at_checked(position).ok_or(WireError::InvalidSshSig)?;
    let mut target = None;
    let mut kind = None;
    let mut separator = false;
    let mut tag = None;
    let mut tagger = None;
    for line in payload.split(|b| *b == b'\n') {
        if line.is_empty() {
            separator = true;
            break;
        }
        for (prefix, slot) in [
            (b"tag ".as_slice(), &mut tag),
            (b"tagger ".as_slice(), &mut tagger),
        ] {
            if let Some(value) = line.strip_prefix(prefix)
                && slot.replace(value).is_some()
            {
                return Err(WireError::TagCommitBindingMismatch);
            }
        }
        if let Some(value) = line.strip_prefix(b"object ") {
            if target.is_some() {
                return Err(WireError::TagCommitBindingMismatch);
            }
            target = Some(std::str::from_utf8(value).map_err(|_| WireError::TagCommitBindingMismatch)?);
        }
        if let Some(value) = line.strip_prefix(b"type ") {
            if kind.is_some() {
                return Err(WireError::TagCommitBindingMismatch);
            }
            kind = Some(value);
        }
    }
    let target = target.ok_or(WireError::TagCommitBindingMismatch)?;
    if tag.is_none_or(|v| v.is_empty())
        || !separator
        || kind != Some(b"commit".as_slice())
        || !object_id(target)
    {
        return Err(WireError::TagCommitBindingMismatch);
    }
    let signature = std::str::from_utf8(armor).map_err(|_| WireError::InvalidSshSig)?.to_owned();
    SshSig::parse_armor(&signature)?;
    Ok((
        GitSignedPayload {
            payload: payload.to_vec(),
            signature,
        },
        target.to_owned(),
    ))
}
/// Bind both the requested tag name and independently selected commit to signed bytes.
pub fn extract_git_tag_signed_payload_for_tag(
    object: &[u8],
    expected_tag: &str,
    selected_commit: &str,
) -> Result<GitSignedPayload> {
    let (signed, _) = extract_git_tag_signed_payload_and_target(object, selected_commit)?;
    let tag = signed
        .payload
        .split(|b| *b == b'\n')
        .take_while(|l| !l.is_empty())
        .find_map(|l| l.strip_prefix(b"tag "));
    if expected_tag.is_empty() || tag != Some(expected_tag.as_bytes()) {
        return Err(WireError::TagCommitBindingMismatch);
    }
    Ok(signed)
}
pub fn verify_git_tag(object: &[u8], selected_commit: &str, trusted: &[PublicKey]) -> Result<()> {
    let (signed, target) = extract_git_tag_parts(object)?;
    SshSig::parse_armor(&signed.signature)?.verify(&signed.payload, "git", trusted)?;
    curator_core::sig::check_tag_commit_binding(true, true, target == selected_commit)?;
    Ok(())
}
pub fn verify_git_commit(object: &[u8], trusted: &[PublicKey]) -> Result<()> {
    let signed = extract_git_commit_signed_payload(object)?;
    SshSig::parse_armor(&signed.signature)?.verify(&signed.payload, "git", trusted)
}
