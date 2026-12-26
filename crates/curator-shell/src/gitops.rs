//! Bounded Git object reads. Trust decisions belong to the core and SSHSIG codec.
#![forbid(unsafe_code)]
use crate::profiles::{ProfileError, refusal};
use curator_core::{
    CoreError, PathStepKind, Posture, SigAlg, SourceTrustInput, evaluate_source_trust,
    path_confinement_step,
};
use curator_wire::{
    WireError,
    context::{SemVer, is_valid_git_ref_format, parse_semver, parse_semver_range, semver_satisfies},
    ident::{RepoRelPath, SourceId, repo_cache_key},
    sshsig::{self, PublicKey, SignerAlg, SshSig},
};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const OUTPUT_LIMIT: u64 = 64 * 1024 * 1024;

/// Own the process group until the child is reaped. Never signal a reused pgid.
struct GitChild {
    child: Child,
    live: bool,
    readers: Vec<thread::JoinHandle<Result<Vec<u8>, ProfileError>>>,
}
impl GitChild {
    fn stop(&mut self) {
        if self.live {
            #[cfg(unix)]
            if let Ok(pid) = i32::try_from(self.child.id()) {
                let _ = nix::sys::signal::killpg(
                    nix::unistd::Pid::from_raw(pid),
                    nix::sys::signal::Signal::SIGKILL,
                );
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
            self.live = false;
        }
    }
}
impl Drop for GitChild {
    fn drop(&mut self) {
        self.stop();
        for reader in self.readers.drain(..) {
            let _ = reader.join();
        }
    }
}
/// No user configuration, prompts, hooks, redirects or shell expansion.
/// CURATOR_GIT_TIMEOUT_SECS overrides the default 60 second budget.
fn git(repo: Option<&Path>, args: &[&str]) -> Result<Vec<u8>, ProfileError> {
    git_exec(repo, args, false, &[])
}
/// Read-only extraction of credential helpers and HTTP version from operator global gitconfig
/// for authenticated private HTTPS fetches. Never reads CWD/system config or ambient GIT_*.
fn https_transport_config() -> Vec<String> {
    let mut command = Command::new("git");
    command.current_dir("/").env_clear();
    for key in ["PATH", "HOME", "XDG_CONFIG_HOME"] {
        if let Some(value) = std::env::var_os(key) { command.env(key, value); }
    }
    command.envs([("GIT_CONFIG_NOSYSTEM", "1"), ("GIT_TERMINAL_PROMPT", "0"), ("LC_ALL", "C")]);
    command.args(["config", "--global", "--list", "--null"]);
    let Ok((status, stdout, _)) = crate::providers::run_bounded(command, &[], Duration::from_secs(5), 1_048_576, true) else { return Vec::new(); };
    if !status.success() { return Vec::new(); }
    let mut extra = Vec::new();
    for entry in stdout.split(|b| *b == 0).filter(|e| !e.is_empty()) {
        let Some((key, value)) = std::str::from_utf8(entry).ok().and_then(|t| t.split_once('\n')) else { continue; };
        if key.contains(['=', '\0', '\n', '\r']) || value.contains(['\0', '\n', '\r']) { continue; }
        let allowed = key == "credential.helper"
            || (key.starts_with("credential.") && key.ends_with(".helper"))
            || (key == "http.version" && matches!(value, "HTTP/1.1" | "HTTP/2"));
        if allowed { extra.extend(["-c".into(), format!("{key}={value}")]); }
    }
    extra
}
/// Network clone/fetch lane: keeps GIT_CONFIG_GLOBAL=/dev/null so insteadOf/hooks/remote
/// rewrites never execute, while passing safe transport env and HTTPS credential helpers.
fn git_network(
    repo: Option<&Path>,
    fetch_url: &str,
    args: &[&str],
) -> Result<Vec<u8>, ProfileError> {
    let extra = if fetch_url.starts_with("https://") {
        https_transport_config()
    } else {
        Vec::new()
    };
    git_exec(repo, args, true, &extra)
}
fn git_exec(
    repo: Option<&Path>,
    args: &[&str],
    network: bool,
    extra_config: &[String],
) -> Result<Vec<u8>, ProfileError> {
    let mut command = Command::new("git");
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command.env_clear();
    let allow_env: &[&str] = if network {
        &[
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "SSH_AUTH_SOCK",
            "GIT_ASKPASS",
            "XDG_CONFIG_HOME",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ]
    } else {
        &["PATH", "SSH_AUTH_SOCK"]
    };
    for key in allow_env {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command.envs([
        ("GIT_TERMINAL_PROMPT", "0"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_NO_REPLACE_OBJECTS", "1"),
        ("GIT_OPTIONAL_LOCKS", "0"),
        ("LC_ALL", "C"),
    ]);
    command.args([
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "protocol.allow=never",
        "-c",
        "protocol.https.allow=always",
        "-c",
        "protocol.ssh.allow=always",
        "-c",
        if network {
            "protocol.file.allow=never"
        } else {
            "protocol.file.allow=user"
        },
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.sslVerify=true",
        "-c",
        "core.fsmonitor=false",
    ]);
    command.args(extra_config);
    if let Some(repo) = repo {
        command.arg("-C").arg(repo);
    }
    let timeout = match std::env::var("CURATOR_GIT_TIMEOUT_SECS") {
        Ok(value) => Duration::from_secs(
            value
                .parse::<u64>()
                .ok()
                .filter(|n| *n > 0)
                .ok_or(ProfileError::Invalid("git timeout configuration"))?,
        ),
        Err(std::env::VarError::NotPresent) => Duration::from_secs(60),
        Err(_) => return Err(ProfileError::Invalid("git timeout configuration")),
    };
    let child = command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = GitChild {
        child,
        live: true,
        readers: Vec::new(),
    };
    let stdout = guard
        .child
        .stdout
        .take()
        .ok_or(ProfileError::Invalid("git stdout"))?;
    let stderr = guard
        .child
        .stderr
        .take()
        .ok_or(ProfileError::Invalid("git stderr"))?;
    guard
        .readers
        .push(thread::spawn(move || bounded_pipe(stdout)));
    guard
        .readers
        .push(thread::spawn(move || bounded_pipe(stderr)));
    let start = Instant::now();
    let status = loop {
        // Keep the child unreaped while descendants may still hold its pipes.
        if guard.readers.iter().all(thread::JoinHandle::is_finished)
            && let Some(status) = guard.child.try_wait()?
        {
            guard.live = false;
            break status;
        }
        if start.elapsed() > timeout {
            guard.stop();
            return Err(refusal(CoreError::EvidenceUnavailable, "git timeout"));
        }
        thread::sleep(Duration::from_millis(5));
    };
    let mut results = Vec::new();
    for reader in guard.readers.drain(..) {
        results.push(
            reader
                .join()
                .map_err(|_| ProfileError::Invalid("git reader"))
                .and_then(|result| result),
        );
    }
    let mut results = results.into_iter();
    if !status.success() {
        let stderr = results.nth(1).and_then(Result::ok).unwrap_or_default();
        let code = status.code().map_or_else(|| "signal".into(), |c| c.to_string());
        let detail = format!("git failed (exit {code}): {}", sanitize_git_stderr(&stderr));
        return Err(refusal(CoreError::EvidenceUnavailable, detail.trim_end_matches([':', ' '])));
    }
    let stdout = results
        .next()
        .ok_or(ProfileError::Invalid("git stdout"))??;
    results
        .next()
        .ok_or(ProfileError::Invalid("git stderr"))??;
    Ok(stdout)
}
/// A URL word without its `?query`/`#fragment` and with any userinfo, found by the last `@`
/// before the query (a password may hold an unencoded `/`), replaced by `***`. The URL ends at a
/// quote or angle bracket, which is kept.
fn redact_url(scheme: &str, rest: &str) -> String {
    let trimmed = rest.trim_end_matches(['\'', '"', '<', '>', '`', ':', ';', ',', ')', ']']);
    let suffix = rest.strip_prefix(trimmed).unwrap_or_default();
    let url = trimmed.split(['?', '#']).next().unwrap_or_default();
    match url.rsplit_once('@') {
        Some((_, host)) => {
            let host = host.trim_end_matches(['\'', '"', '<', '>', '`', ':', ';', ',', ')', ']']);
            format!("{scheme}://***@{host}{suffix}")
        }
        None => format!("{scheme}://{url}{suffix}"),
    }
}
/// `HW-PARITY-007` (`P2`): Git stderr reduced to at most 240 printable ASCII characters, with URL
/// userinfo, query and fragment, `Authorization` values (with or without a space after the colon),
/// bearer values and token-shaped words redacted before it reaches any diagnostic.
pub fn sanitize_git_stderr(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    // Words still to redact after an authorization header or credential scheme word.
    let mut pending = 0u8;
    let words: Vec<String> = text
        .split_whitespace()
        .map(|word| {
            let lower = word.to_ascii_lowercase();
            let bare = lower.trim_start_matches(['\'', '"', '(', '<']);
            let after = pending > 0;
            pending = pending.saturating_sub(1);
            if let Some((_, value)) = bare.split_once("authorization:") {
                // `Authorization: <scheme> <credential>`, or `Authorization:<scheme> <credential>`.
                pending = if value.is_empty() { 2 } else { 1 };
                return "[redacted]".into();
            }
            if ["bearer", "basic", "token"].contains(&bare) {
                pending = pending.max(1);
            }
            if let Some((scheme, rest)) = word.split_once("://") {
                return if after { "[redacted]".into() } else { redact_url(scheme, rest) };
            }
            let token_shaped = word.len() >= 32
                && !word.contains('/')
                && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_=+.".contains(&b));
            let secret_prefix = ["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "x-access-token"]
                .iter()
                .any(|prefix| bare.starts_with(prefix));
            let secret_pair = ["token=", "password=", "passwd=", "secret=", "sig=", "signature=", "key="].iter().any(|k| bare.contains(k));
            if after || token_shaped || secret_prefix || secret_pair { "[redacted]".into() } else { word.to_owned() }
        })
        .collect();
    words.join(" ").chars().filter(|c| matches!(c, ' '..='~')).take(240).collect()
}
fn bounded_pipe(reader: impl Read) -> Result<Vec<u8>, ProfileError> {
    let mut bytes = Vec::new();
    reader.take(OUTPUT_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > OUTPUT_LIMIT {
        return Err(ProfileError::Invalid("git output limit"));
    }
    Ok(bytes)
}
fn text(bytes: Vec<u8>) -> Result<String, ProfileError> {
    String::from_utf8(bytes)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| ProfileError::Invalid("git UTF-8"))
}
fn oid(value: &str) -> Result<(), ProfileError> {
    if [40, 64].contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        Ok(())
    } else {
        Err(ProfileError::Invalid("git object id"))
    }
}
pub fn repo_cache_dir(home: &Path, source: &SourceId) -> PathBuf {
    home.join("repos").join(repo_cache_key(source))
}
pub fn is_local_source(raw: &str) -> bool {
    Path::new(raw).is_absolute() || raw.starts_with("./") || raw.starts_with("../")
}
pub fn is_local_git_repo(raw: &str) -> bool {
    let p = Path::new(raw);
    let ok = |c: PathBuf| c.to_str().is_some_and(|s| git(None, &["rev-parse", "--resolve-git-dir", s]).is_ok());
    ok(p.join(".git")) || ok(p.to_path_buf())
}
pub fn local_cache_dir(home: &Path, raw: &str) -> Result<PathBuf, ProfileError> {
    let canonical = std::fs::canonicalize(raw)?;
    let path = canonical
        .to_str()
        .ok_or(ProfileError::Invalid("local git path"))?;
    Ok(home
        .join("local-repos")
        .join(curator_wire::json_ccj::sha256_hex(
            format!("local:{path}").as_bytes(),
        )))
}
pub fn verify_cached_origin(repo_dir: &Path, expected_canonical: &SourceId) -> Result<(), ProfileError> {
    verify_cached_origin_inner(repo_dir, expected_canonical, None)
}
fn verify_cached_origin_inner(
    repo_dir: &Path,
    expected_canonical: &SourceId,
    known_source: Option<&str>,
) -> Result<(), ProfileError> {
    let source = match known_source {
        Some(value) => value.to_owned(),
        None => text(
            git(Some(repo_dir), &["config", "--get", "curator.sourceId"])
                .or_else(|_| git(Some(repo_dir), &["config", "--get", "haligward.sourceId"]))?,
        )?,
    };
    if SourceId::parse(&source)? != *expected_canonical {
        return Err(ProfileError::Invalid("cached source mismatch"));
    }
    let origin = text(git(Some(repo_dir), &["config", "--get", "remote.origin.url"])?)?;
    if is_local_source(&origin) {
        let canonical = std::fs::canonicalize(&origin)?;
        let local = text(
            git(Some(repo_dir), &["config", "--get", "curator.localPath"])
                .or_else(|_| git(Some(repo_dir), &["config", "--get", "haligward.localPath"]))?,
        )?;
        if canonical != Path::new(&local) {
            return Err(ProfileError::Invalid("cached local origin mismatch"));
        }
        let home = repo_dir.parent().and_then(Path::parent).ok_or(ProfileError::Invalid("cache parent"))?;
        if local_cache_dir(home, &local)? != repo_dir {
            return Err(ProfileError::Invalid("local cache namespace mismatch"));
        }
    } else if SourceId::parse(&origin)? != *expected_canonical {
        return Err(ProfileError::Invalid("cached origin mismatch"));
    }
    Ok(())
}
fn verify_origin(repo: &Path) -> Result<SourceId, ProfileError> {
    let source = text(
        git(Some(repo), &["config", "--get", "curator.sourceId"])
            .or_else(|_| git(Some(repo), &["config", "--get", "haligward.sourceId"]))?,
    )?;
    let id = SourceId::parse(&source)?;
    verify_cached_origin_inner(repo, &id, Some(&source))?;
    Ok(id)
}
/// Network admission and local signer requirements are checked by the caller.
/// Explicit local paths always use a separate canonical-path cache.
pub fn fetch_or_open_repo(
    cache_dir: &Path,
    raw_url: &str,
    canonical_id: &SourceId,
) -> Result<PathBuf, ProfileError> {
    let local = is_local_source(raw_url);
    let home = cache_dir
        .parent()
        .and_then(Path::parent)
        .ok_or(ProfileError::Invalid("cache parent"))?;
    let destination = if local {
        local_cache_dir(home, raw_url)?
    } else {
        cache_dir.to_owned()
    };
    let cache_dir = destination.as_path();
    let fetch_url = if local {
        std::fs::canonicalize(raw_url)?
            .to_str()
            .ok_or(ProfileError::Invalid("local git path"))?
            .to_owned()
    } else {
        if SourceId::parse(raw_url)? != *canonical_id {
            return Err(ProfileError::Invalid("source identity mismatch"));
        }
        if raw_url.contains("://")
            || raw_url
                .split_once(':')
                .is_some_and(|(host, _)| !host.contains('/'))
        {
            raw_url.to_owned()
        } else {
            format!("https://{canonical_id}")
        }
    };
    crate::profiles::reject_symlinks(cache_dir)?;
    if cache_dir.try_exists()? {
        verify_cached_origin(cache_dir, canonical_id)?;
        let origin = text(git(
            Some(cache_dir),
            &["config", "--get", "remote.origin.url"],
        )?)?;
        if local && origin != fetch_url {
            return Err(ProfileError::Invalid("cached local origin mismatch"));
        }
        let fetch_args = [
            "fetch",
            "--quiet",
            "--force",
            "--prune",
            "--prune-tags",
            "--no-recurse-submodules",
            "--",
            &fetch_url,
            "+refs/heads/*:refs/heads/*",
            "+refs/tags/*:refs/tags/*",
        ];
        if local {
            git(Some(cache_dir), &fetch_args)?;
        } else {
            git_network(Some(cache_dir), &fetch_url, &fetch_args)?;
        }
    } else {
        let parent = cache_dir
            .parent()
            .ok_or(ProfileError::Invalid("cache parent"))?;
        crate::profiles::private_dir(parent)?;
        let stage = tempfile::tempdir_in(parent)?;
        let repo = stage.path().join("repo");
        let destination = repo.to_str().ok_or(ProfileError::Invalid("cache path"))?;
        let mut args = Vec::new();
        if local {
            args.extend(["-c", "protocol.file.allow=always"]);
        }
        args.extend([
            "clone",
            "--quiet",
            "--mirror",
            "--no-local",
            "--no-hardlinks",
            "--",
            &fetch_url,
            destination,
        ]);
        if local {
            git(None, &args)?;
        } else {
            git_network(None, &fetch_url, &args)?;
        }
        git(
            Some(&repo),
            &["config", "curator.sourceId", canonical_id.as_str()],
        )?;
        if local {
            git(Some(&repo), &["config", "curator.localPath", &fetch_url])?;
        }
        crate::profiles::durable_rename(&repo, cache_dir)?;
    }
    verify_cached_origin(cache_dir, canonical_id)?;
    Ok(cache_dir.to_owned())
}
#[derive(Debug, Clone)]
pub struct ResolvedGitRef {
    pub commit: String,
    pub object: String,
    pub is_tag: bool,
    pub expected_tag: Option<String>,
    pub raw_object: Vec<u8>,
}
fn object_headers(raw: &[u8]) -> Result<&[u8], ProfileError> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .ok_or(ProfileError::Invalid("git object headers"))?;
    Ok(raw
        .split_at_checked(end)
        .ok_or(ProfileError::Invalid("git object headers"))?
        .0)
}
fn tag_target<'a>(raw: &'a [u8], expected_tag: Option<&str>) -> Result<&'a str, ProfileError> {
    let mut headers = BTreeMap::new();
    for line in object_headers(raw)?.split(|b| *b == b'\n') {
        let (name, value) = line
            .split_at_checked(
                line.iter()
                    .position(|b| *b == b' ')
                    .ok_or(ProfileError::Invalid("tag headers"))?,
            )
            .ok_or(ProfileError::Invalid("tag headers"))?;
        let value = value
            .strip_prefix(b" ")
            .ok_or(ProfileError::Invalid("tag headers"))?;
        if ![b"object".as_slice(), b"type", b"tag", b"tagger"].contains(&name)
            || value.is_empty()
            || headers.insert(name, value).is_some()
        {
            return Err(ProfileError::Invalid("tag headers"));
        }
    }
    let name = headers
        .get(b"tag".as_slice())
        .ok_or(ProfileError::Invalid("tag headers"))?;
    if let Some(expected) = expected_tag
        && *name != expected.as_bytes()
    {
        return Err(ProfileError::Invalid("tag name binding mismatch"));
    }
    if headers.get(b"type".as_slice()).copied() != Some(b"commit".as_slice()) {
        return Err(ProfileError::Invalid("tag target type"));
    }
    let target = std::str::from_utf8(
        headers
            .get(b"object".as_slice())
            .ok_or(ProfileError::Invalid("tag headers"))?,
    )
    .map_err(|_| ProfileError::Invalid("tag target"))?;
    oid(target)?;
    Ok(target)
}
pub fn resolve_commit(repo_dir: &Path, ref_spec: &str) -> Result<ResolvedGitRef, ProfileError> {
    verify_origin(repo_dir)?;
    let expected_tag = if let Some(name) = ref_spec.strip_prefix("refs/tags/") {
        if !is_valid_git_ref_format(ref_spec) { return Err(ProfileError::Invalid("invalid git ref format")); }
        git(None, &["check-ref-format", ref_spec])?;
        Some(name.to_owned())
    } else if ref_spec.starts_with("refs/heads/") {
        if !is_valid_git_ref_format(ref_spec) { return Err(ProfileError::Invalid("invalid git ref format")); }
        git(None, &["check-ref-format", ref_spec])?;
        None
    } else {
        oid(ref_spec)?;
        None
    };
    let object = text(git(
        Some(repo_dir),
        &["rev-parse", "--verify", "--end-of-options", ref_spec],
    )?)?;
    oid(&object)?;
    if !ref_spec.starts_with("refs/") && object != ref_spec {
        return Err(ProfileError::Invalid("abbreviated git object id refused"));
    }
    let kind = text(git(Some(repo_dir), &["cat-file", "-t", &object])?)?;
    if ref_spec.starts_with("refs/heads/") && kind != "commit" {
        return Err(ProfileError::Invalid("branch ref is not a commit"));
    }
    if !["commit", "tag"].contains(&kind.as_str()) {
        return Err(ProfileError::Invalid("ref is not a commit or tag"));
    }
    let commit = text(git(
        Some(repo_dir),
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{object}^{{commit}}"),
        ],
    )?)?;
    oid(&commit)?;
    let raw_object = git(Some(repo_dir), &["cat-file", &kind, &object])?;
    if kind == "tag" {
        tag_target(&raw_object, expected_tag.as_deref())?;
    }
    Ok(ResolvedGitRef {
        commit,
        object,
        is_tag: kind == "tag",
        expected_tag,
        raw_object,
    })
}
/// `InstallRequest::ref_spec` and `requires.*.range` spelling of a SemVer selector (`HW-PARITY-006`).
pub const RANGE_PREFIX: &str = "range:";
/// Exact references resolve as before; `range:<expr>` selects the highest satisfying SemVer tag.
pub fn resolve_reference(repo_dir: &Path, reference: &str) -> Result<ResolvedGitRef, ProfileError> {
    match reference.strip_prefix(RANGE_PREFIX) {
        Some(range) => resolve_semver_range(repo_dir, range),
        None => resolve_commit(repo_dir, reference),
    }
}
/// `HW-PARITY-006` (`P1-2`): the highest tag (optional `v`, preferred on a tie) satisfying
/// `range`, pinned through `resolve_commit` so the lock records its exact commit and signed tags
/// keep their name binding. `latest` alone falls back to the default branch when the repository
/// carries no SemVer tag at all; any other unmatched range refuses.
pub fn resolve_semver_range(repo_dir: &Path, range: &str) -> Result<ResolvedGitRef, ProfileError> {
    verify_origin(repo_dir)?;
    let printable: String = range.chars().filter(|c| matches!(c, ' '..='~')).take(80).collect();
    let parsed = parse_semver_range(range)
        .ok_or_else(|| refusal(CoreError::InvalidKnobValue, format!("invalid semver range '{printable}'")))?;
    let listing = text(git(Some(repo_dir), &["tag", "--list"])?)?;
    let mut tagged = false;
    let mut best: Option<(SemVer, bool, &str)> = None;
    for tag in listing.lines() {
        let Some(version) = parse_semver(tag.strip_prefix('v').unwrap_or(tag)) else {
            continue;
        };
        tagged = true;
        let prefixed = tag.starts_with('v');
        if semver_satisfies(&parsed, &version) && best.as_ref().is_none_or(|(v, p, _)| (&version, prefixed) > (v, *p)) {
            best = Some((version, prefixed, tag));
        }
    }
    match best {
        Some((_, _, tag)) => resolve_commit(repo_dir, &format!("refs/tags/{tag}")),
        None if range == "latest" && !tagged => {
            let head = text(git(Some(repo_dir), &["symbolic-ref", "--quiet", "HEAD"])?)?;
            resolve_commit(repo_dir, &head)
        }
        None => Err(refusal(
            CoreError::InvalidKnobValue,
            format!("range_conflict: no version tag satisfies '{printable}'"),
        )),
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum SourcePolicyOutcome { PermissiveUnsigned, Verified }
#[derive(Debug)]
pub struct VerifiedObjectProof { source: SourceId, commit: String, repo: PathBuf }
impl VerifiedObjectProof {
    pub fn matches(&self, source: &str, commit: &str) -> bool {
        self.source.as_str() == source && self.commit == commit
    }
    pub(crate) fn repo(&self) -> &Path { &self.repo }
}
#[derive(Debug)]
pub struct SourceTrustReceipt {
    pub outcome: SourcePolicyOutcome,
    proof: Option<VerifiedObjectProof>,
}
impl SourceTrustReceipt {
    pub fn into_proof(self) -> Option<VerifiedObjectProof> { self.proof }
}
pub fn verify_git_object_trust(
    repo_dir: &Path,
    resolved: &ResolvedGitRef,
    posture: Posture,
    source_allowed: bool,
    require_signers: bool,
    trusted_signers: &[PublicKey],
) -> Result<SourceTrustReceipt, ProfileError> {
    verify_git_object_trust_with_waiver(
        repo_dir, resolved, posture, source_allowed, require_signers,
        crate::config_store::SystemSignersWaiver::inactive(), trusted_signers,
    )
}
pub(crate) fn verify_git_object_trust_with_waiver(
    repo_dir: &Path,
    resolved: &ResolvedGitRef,
    posture: Posture,
    source_allowed: bool,
    require_signers: bool,
    waiver: crate::config_store::SystemSignersWaiver,
    trusted_signers: &[PublicKey],
) -> Result<SourceTrustReceipt, ProfileError> {
    let source = verify_origin(repo_dir)?;
    oid(&resolved.object)?;
    oid(&resolved.commit)?;
    let kind = text(git(Some(repo_dir), &["cat-file", "-t", &resolved.object])?)?;
    if resolved.is_tag != (kind == "tag") || !["commit", "tag"].contains(&kind.as_str()) {
        return Err(ProfileError::Invalid("object type mismatch"));
    }
    let raw = git(Some(repo_dir), &["cat-file", &kind, &resolved.object])?;
    if raw != resolved.raw_object || !resolved.is_tag && resolved.object != resolved.commit {
        return Err(ProfileError::Invalid("object changed"));
    }
    let headers = object_headers(&raw)?;
    let lines: Vec<_> = headers.split(|b| *b == b'\n').collect();
    let is_tag_ref = resolved.is_tag || resolved.expected_tag.is_some();
    let mut binding = !is_tag_ref || (!resolved.is_tag && resolved.object == resolved.commit);
    // A configured signer policy for the source demands a verified signature even when the
    // posture and `require_source_signers` leave signatures optional.
    let require_signers = require_signers || !trusted_signers.is_empty();
    let verifying = require_signers || (matches!(posture, Posture::Hardened) && !waiver.is_active());
    const SSH_ARMOR: &[u8] = b"-----BEGIN SSH SIGNATURE-----";
    const NON_SSH: [&[u8]; 4] = [
        b"-----BEGIN PGP SIGNATURE-----", b"-----BEGIN SIGNED MESSAGE-----",
        b"-----BEGIN X509 SIGNATURE-----", b"-----BEGIN PKCS7-----",
    ];
    enum SigKind { Absent, NonSsh, Ssh, Malformed }
    let has_line = |m: &[u8]| raw.windows(m.len() + 2).any(|w| w.strip_prefix(b"\n").and_then(|w| w.strip_suffix(b"\n")) == Some(m));
    let sig_kind = if resolved.is_tag {
        binding = tag_target(&raw, resolved.expected_tag.as_deref())? == resolved.commit;
        if has_line(SSH_ARMOR) { SigKind::Ssh }
        else if NON_SSH.iter().any(|m| has_line(m)) { SigKind::NonSsh }
        else if raw.windows(b"-----BEGIN ".len()).any(|w| w == b"-----BEGIN ") { SigKind::Malformed }
        else { SigKind::Absent }
    } else if resolved.expected_tag.is_some() {
        // Lightweight tag: carries no signed tag object (`SPEC-021 HW-CORE-007`).
        SigKind::Absent
    } else {
        let signatures: Vec<_> = lines.iter().filter_map(|l| l.split(|b| *b == b' ').next()).filter(|n| *n == b"gpgsig" || *n == b"gpgsig-sha256").collect();
        let expected = if resolved.object.len() == 40 { b"gpgsig".as_slice() } else { b"gpgsig-sha256".as_slice() };
        if !signatures.is_empty() && (signatures.len() != 1 || signatures.first().copied() != Some(expected)) {
            return Err(WireError::UnsupportedSignatureFormat.into());
        }
        if signatures.is_empty() {
            SigKind::Absent
        } else {
            match lines.iter().find_map(|l| l.strip_prefix(expected).and_then(|v| v.strip_prefix(b" "))) {
                Some(a) if a == SSH_ARMOR => SigKind::Ssh,
                Some(a) if NON_SSH.contains(&a) => SigKind::NonSsh,
                _ => SigKind::Malformed,
            }
        }
    };
    let signed = match (posture, verifying, sig_kind) {
        (Posture::Permissive, false, _) | (_, _, SigKind::Absent) | (Posture::Hardened, false, SigKind::NonSsh) => None,
        (_, _, SigKind::NonSsh | SigKind::Malformed) => return Err(WireError::UnsupportedSignatureFormat.into()),
        (_, _, SigKind::Ssh) => if resolved.is_tag {
            let (signed, target) = sshsig::extract_git_tag_parts(&raw)?;
            binding = target == resolved.commit;
            Some(signed)
        } else { Some(sshsig::extract_git_commit_signed_payload(&raw)?) },
    };
    let (mut algorithm, mut authorized, mut verified) = (SigAlg::Unsigned, false, false);
    if let Some(signed) = &signed {
        let signature = SshSig::parse_armor(&signed.signature)?;
        signature.validate_envelope("git")?;
        algorithm = match signature.public_key.algorithm() {
            SignerAlg::SshEd25519 => SigAlg::SshEd25519,
            SignerAlg::SkSshEd25519 => SigAlg::SkSshEd25519,
            SignerAlg::ReservedPq(_) => SigAlg::ReservedPq,
            SignerAlg::Unsupported(_) => SigAlg::Unknown,
        };
        authorized = trusted_signers.iter().any(|key| key.blob() == signature.public_key.blob());
        verified = !trusted_signers.is_empty() && signature.verify(&signed.payload, "git", trusted_signers).is_ok();
    }
    evaluate_source_trust(SourceTrustInput {
        posture, source_allowed, require_signers, system_locked_waiver: waiver.is_active(),
        signer_configured: !trusted_signers.is_empty(), signer_in_allowlist: authorized,
        alg: algorithm, sig_verified: verified, is_tag: is_tag_ref, tag_target_matches: binding,
    })?;
    let proof = verified.then(|| VerifiedObjectProof { source, commit: resolved.commit.clone(), repo: repo_dir.into() });
    let outcome = if verified { SourcePolicyOutcome::Verified } else { SourcePolicyOutcome::PermissiveUnsigned };
    Ok(SourceTrustReceipt { outcome, proof })
}
/// Immutable files, with executable bits retained for the skill guards.
pub(crate) fn tree_files(
    repo: &Path,
    commit: &str,
    subdir: &str,
) -> Result<BTreeMap<RepoRelPath, (Vec<u8>, bool)>, ProfileError> {
    verify_origin(repo)?;
    oid(commit)?;
    if !subdir.is_empty() {
        RepoRelPath::parse(subdir)?;
    }
    let listing = git(Some(repo), &["ls-tree", "-r", "-z", "--full-tree", commit])?;
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    let mut folded = BTreeMap::new();
    let prefix = format!("{subdir}/");
    for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        let (header, path) = record
            .split_at_checked(
                record
                    .iter()
                    .position(|b| *b == b'\t')
                    .ok_or(ProfileError::Invalid("tree entry"))?,
            )
            .ok_or(ProfileError::Invalid("tree entry"))?;
        let path = path
            .strip_prefix(b"\t")
            .ok_or(ProfileError::Invalid("tree entry"))?;
        let path = if subdir.is_empty() {
            path
        } else if let Some(path) = path.strip_prefix(prefix.as_bytes()) {
            path
        } else {
            continue;
        };
        let path = std::str::from_utf8(path).map_err(|_| ProfileError::Invalid("tree UTF-8"))?;
        let header =
            std::str::from_utf8(header).map_err(|_| ProfileError::Invalid("tree header"))?;
        // Directory prefixes also collide: A/x and a/y cannot share a safe tree.
        let mut prefix = String::new();
        for part in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let lower = prefix.to_lowercase();
            if folded
                .get(&lower)
                .is_some_and(|original| original != &prefix)
            {
                return Err(ProfileError::Invalid(
                    "git tree case-fold collision refused",
                ));
            }
            folded.insert(lower, prefix.clone());
        }
        let mut depth = 0;
        for part in path.split('/') {
            let step = if part.contains(['\\', '\0']) {
                PathStepKind::ForbiddenByte
            } else if part.starts_with('/') {
                PathStepKind::Absolute
            } else if part == ".." {
                PathStepKind::DotDot
            } else if part == "." {
                PathStepKind::Dot
            } else {
                PathStepKind::Normal
            };
            depth = path_confinement_step(depth, step)?;
        }
        let path = RepoRelPath::parse(path)?;
        let mut fields = header.split_whitespace();
        let mode = fields.next().ok_or(ProfileError::Invalid("tree mode"))?;
        let kind = fields.next().ok_or(ProfileError::Invalid("tree kind"))?;
        let object = fields.next().ok_or(ProfileError::Invalid("tree object"))?;
        if !["100644", "100755"].contains(&mode) || kind != "blob" || fields.next().is_some() {
            return Err(ProfileError::Invalid("symlink or submodule refused"));
        }
        oid(object)?;
        let bytes = git(Some(repo), &["cat-file", "blob", object])?;
        total = total
            .checked_add(bytes.len())
            .ok_or(ProfileError::Invalid("tree budget"))?;
        if total > OUTPUT_LIMIT as usize || files.len() >= 16384 {
            return Err(ProfileError::Invalid("tree budget"));
        }
        files.insert(path, (bytes, mode == "100755"));
    }
    Ok(files)
}
pub fn extract_tree_files(
    repo_dir: &Path,
    commit: &str,
    subdir: &str,
) -> Result<BTreeMap<RepoRelPath, Vec<u8>>, ProfileError> {
    Ok(tree_files(repo_dir, commit, subdir)?
        .into_iter()
        .map(|(path, (bytes, _))| (path, bytes))
        .collect())
}
