use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signer, SigningKey};
use curator_core::types::{Harness, PlacementRule, VerdictKind, WinnerRule};
use curator_wire::{
    WireError, agentquery,
    config::{MachineConfig, SystemConfig},
    context::*,
    ident::*,
    json_ccj,
    knob::*,
    providers_wire::*,
    skill::*,
    sshsig::*,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
type TestResult = Result<(), Box<dyn std::error::Error>>;
fn bytes(v: &Value) -> Result<Vec<u8>, WireError> {
    json_ccj::canonical(v)
}
macro_rules! machine {
    ($doc:expr) => { MachineConfig::parse(&bytes($doc)?) };
}
fn lock_value(version: u16) -> Value {
    let mut v = json!({"schema_version":version,"root":"root","members":[{"kind":"context","name":"root","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}]});
    if let Some(o) = v.as_object_mut() {
        if version != 1 {
            o.insert("hash_version".into(), json!(2));
        }
        if version >= 4 {
            o.insert("precedence".into(), json!({"winner":"higher-weight","placement":"winner-last"}));
            o.insert("codex_settings".into(), json!({}));
            o.insert("codex_settings_contributions".into(), json!([]));
        }
        if version == 6 {
            o.insert("skill_integrity".into(), json!([]));
        }
    }
    v
}
fn set(v: &mut Value, path: &str, next: Value) -> TestResult {
    *v.pointer_mut(path).ok_or(WireError::InvalidKnobValue)? = next;
    Ok(())
}
#[test]
fn strict_json_rejects_duplicate_keys_at_any_depth() {
    for input in [
        r#"{"a":1,"a":2}"#,
        r#"{"x":[{"a":1,"\u0061":2}]}"#,
        r#"{"x":{"y":{"z":0,"z":1}}}"#,
    ] {
        assert_eq!(json_ccj::parse(input.as_bytes()), Err(WireError::DuplicateKey));
    }
}
#[test]
fn strict_json_rejects_bad_syntax_unicode_and_trailing_data() {
    for input in [
        "{\"x\":\"\n\"}",
        "{} true",
        "[1,]",
        "{\"x\":0,}",
        "\u{feff}{}",
        r#""\ud800""#,
        r#""\udc00""#,
        r#""\x41""#,
    ] {
        assert!(json_ccj::validate(input.as_bytes()).is_err(), "{input}");
    }
    assert!(json_ccj::parse(&[0xff]).is_err());
}
#[test]
fn ccj_numbers_are_safe_shortest_integers() -> TestResult {
    for n in [
        "9007199254740992",
        "-9007199254740992",
        "1.0",
        "1e2",
        "01",
        "-0",
        "+1",
        "NaN",
        "Infinity",
        "18446744073709551615",
    ] {
        assert!(json_ccj::parse(n.as_bytes()).is_err(), "{n}");
    }
    for n in ["0", "9007199254740991", "-9007199254740991"] {
        assert_eq!(json_ccj::canonical(&json_ccj::parse(n.as_bytes())?)?, n.as_bytes());
    }
    assert!(json_ccj::canonical(&1.5).is_err());
    Ok(())
}
#[test]
fn ccj_depth_limit_counts_containers() -> TestResult {
    let allowed = format!("{}0{}", "[".repeat(64), "]".repeat(64));
    json_ccj::validate(allowed.as_bytes())?;
    let denied = format!("[{allowed}]");
    assert_eq!(json_ccj::validate(denied.as_bytes()), Err(WireError::DepthExceeded));
    Ok(())
}
#[test]
fn ccj_matches_go_escapes_and_bytewise_unicode_order() -> TestResult {
    let v = json!({"😀":"</>&\u{2028}","\u{e000}":"\u{0000}\u{0008}\u{000c}\n\r\t\\\""});
    assert_eq!(
        String::from_utf8(bytes(&v)?)?,
        "{\"\u{e000}\":\"\\u0000\\b\\f\\n\\r\\t\\\\\\\"\",\"😀\":\"</>&\u{2028}\"}"
    );
    assert!(json_ccj::require_canonical(b"{\"a\":1}\n").is_err());
    Ok(())
}
#[test]
fn json_payload_bound() {
    assert_eq!(json_ccj::parse(&vec![b' '; json_ccj::MAX_JSON_BYTES + 1]), Err(WireError::ProviderResponseOverflow));
}
#[test]
fn tree_hash_v2_is_length_framed_and_v1_refuses_nul() -> TestResult {
    let files = BTreeMap::from([("a".into(), b"x\0b\0y".to_vec())]);
    assert!(json_ccj::tree_hash(&files, 1).is_err());
    let split = BTreeMap::from([("a".into(), b"x".to_vec()), ("b".into(), b"y".to_vec())]);
    assert_ne!(json_ccj::tree_hash(&files, 2)?, json_ccj::tree_hash(&split, 2)?);
    let mut framing = b"curator-content-v2\0F".to_vec();
    framing.extend(1u64.to_be_bytes());
    framing.extend(b"a");
    framing.extend(5u64.to_be_bytes());
    framing.extend(b"x\0b\0y");
    assert_eq!(json_ccj::tree_hash(&files, 2)?, format!("sha256:{}", json_ccj::sha256_hex(&framing)));
    assert_eq!(
        json_ccj::tree_hash(&BTreeMap::new(), 1)?,
        "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    Ok(())
}
#[test]
fn source_identity_normalizes_all_go_transports_and_nested_paths() -> TestResult {
    for s in [
        "https://GITHUB.COM/example-org/repo.git/",
        "ssh://git@GITHUB.COM/example-org/repo.git",
        "git@github.com:example-org/repo.git",
        "github.com:example-org/repo",
        "git://github.com/example-org/repo",
        "github.com/example-org/repo",
    ] {
        assert_eq!(SourceId::parse(s)?.as_str(), "github.com/example-org/repo");
    }
    assert_eq!(SourceId::parse("git@gitlab.example.net:a/b/c.git")?.as_str(), "gitlab.example.net/a/b/c");
    assert_eq!(SourceId::parse("https://h/A/B")?.as_str(), "h/A/B");
    Ok(())
}
#[test]
fn source_identity_refuses_network_bypasses() {
    for s in [
        "https://github.com:443/example-org/repo",
        "https://u:p@github.com/example-org/repo",
        "https://github.com/a%2fb/c",
        "github.com/a/../b",
        "github.com/a b/c",
        "https://github.com/a/b?x=1",
        "https://github.com/a/b#x",
        "ftp://github.com/a/b",
        "/tmp/repo",
        "C:/repo",
        "file:///repo",
        "github.com/a//b",
        "github.com/a/NUL",
        "github.com/a/b.",
        "github.com/a/CON.txt",
    ] {
        assert!(SourceId::parse(s).is_err(), "{s}");
    }
    assert!(SourceId::parse(&format!("h/{}", "a".repeat(4095))).is_err());
}
#[test]
fn identity_prefix_is_segment_aware() {
    assert!(matches_prefix("h/a/b", "h/a"));
    assert!(matches_prefix("h/a", " h/a/ "));
    assert!(!matches_prefix("h/a-evil", "h/a"));
    assert!(!matches_prefix("h/a", ""));
}
#[test]
fn seats_and_slots_refuse_invalid_components_semantically() -> TestResult {
    for name in ["CON", "con.txt", "prn", "AuX", "nul", "com9.x", "lPt1", "foo.", "a..b", "", &"x".repeat(65)] {
        assert_eq!(SeatName::parse(name), Err(WireError::InvalidKnobValue));
        let dto = json!({"version":"launch-spec/v1","seat":name,"harness":"codex_cli"});
        assert_eq!(LaunchSpec::parse(&bytes(&dto)?), Err(WireError::InvalidKnobValue));
    }
    for name in ["haligward-lead", "seat_1.dev"] { assert_eq!(SeatName::parse(name)?.as_str(), name); }
    assert!(AttachmentSlot::parse("slot_1").is_ok());
    assert_eq!(AttachmentSlot::parse("Bad"), Err(WireError::InvalidKnobValue));
    Ok(())
}
#[test]
fn portable_paths_and_profile_ids_are_atomic() -> TestResult {
    for p in [
        "../a", "a/../b", "/a", "a\\b", "C:a", "a\0b", "a//b", "a/.", "a/COM1", "a/b ",
    ] {
        assert!(RepoRelPath::parse(p).is_err(), "{p}");
    }
    RepoRelPath::parse("references/文書.md")?;
    assert_eq!(ProfileId::parse("team.prod")?.as_str(), "team.prod");
    Ok(())
}
#[test]
fn cache_key_is_domain_separated_and_collision_resistant() -> TestResult {
    let a = SourceId::parse("github.com/a_b/c")?;
    let b = SourceId::parse("github.com/a/b_c")?;
    assert_ne!(repo_cache_key(&a), repo_cache_key(&b));
    assert_eq!(repo_cache_key(&a), json_ccj::sha256_hex(b"hw-repo-cache-v1:github.com/a_b/c"));
    Ok(())
}
#[test]
fn source_signer_knobs_do_not_split_dns_or_repo_segments() -> TestResult {
    for s in ["github.com/example-org/repo", "gitlab.example.net/a/b/c"] {
        let k = parse_knob_string(&format!("source_signers.{s}"))?;
        assert_eq!(k, KnobAddress::SourceSignersFor { source: SourceId::parse(s)? });
        assert_eq!(parse_knob_path(&render_knob_path(&k))?, k);
    }
    Ok(())
}
#[test]
fn dotted_profile_arrays_roundtrip_and_ambiguous_strings_refuse() -> TestResult {
    for path in [
        vec!["permissions", "team.prod"],
        vec!["overlays", "team.prod"],
        vec!["isolation", "team.prod", "codex_cli"],
        vec!["credential_store", "team.prod", "codex_cli"],
    ] {
        let path: Vec<String> = path.into_iter().map(str::to_owned).collect();
        let k = parse_knob_path(&path)?;
        assert_eq!(render_knob_path(&k), path);
        assert_eq!(parse_knob_string(&path.join(".")), Err(WireError::AmbiguousKnobAddress));
    }
    Ok(())
}
#[test]
fn star_isolation_and_all_harness_aliases_normalize() -> TestResult {
    assert_eq!(
        parse_knob_string("isolation.*.codex_cli")?,
        KnobAddress::Isolation {
            profile: ProfileSel::Default,
            harness: Harness::CodexCli
        }
    );
    for (alias, canonical) in [
        ("agy", "antigravity"),
        ("claude", "claude_code"),
        ("codex", "codex_cli"),
        ("kimi", "kimi_code"),
        ("pi", "pi"),
    ] {
        for prefix in ["native_home", "credential_store", "runtimes", "isolation.*"] {
            assert_eq!(
                parse_knob_string(&format!("{prefix}.{alias}"))?,
                parse_knob_string(&format!("{prefix}.{canonical}"))?
            );
        }
    }
    for h in ["muse", "opencode", "pi-native", "cursor", "gemini", "windsurf"] {
        assert_eq!(Harness::parse(h), Err(WireError::UnsupportedHarness));
    }
    Ok(())
}
#[test]
fn knob_values_never_sniff_or_coerce() -> TestResult {
    assert_eq!(parse_knob_value(&KnobAddress::CurrentProfile, json!("2024"))?, KnobValue::String("2024".into()));
    for v in [json!("banana"), json!("false"), json!(0), Value::Null] {
        assert_eq!(parse_knob_value(&KnobAddress::RequireSourceSigners, v), Err(WireError::InvalidKnobValue));
    }
    assert!(parse_knob_value(&KnobAddress::CurrentProfile, json!(2024)).is_err());
    assert_eq!(parse_knob_value(&KnobAddress::RequireSourceSigners, json!(false))?, KnobValue::Boolean(false));
    Ok(())
}
fn config7() -> Value {
    json!({"schema_version":7,"skills_root":"/opt/example/skills","adapter_mode":"copy","security_posture":"hardened","allowed_sources":["github.com/example-org"],"default_agents":["codex_cli"],"projects":{},"extensions":{"claude_auth":{"type":"oauth","store":{"type":"keychain","service":"example-auth","account":"example-account"}},"grant_service":{"endpoint":"https://grants.example.net/v1"},"proxy":{"profile":"example"}},"environments":{"current_profile":"team.prod","passable_env_names":null,"credential_store":{"*":{"codex_cli":"native"}},"isolation":{"team.prod":{"codex_cli":"isolated"}},"overlays":{"team.prod":[]},"permissions":{"team.prod":"native"},"source_signers":{},"require_source_signers":true,"provider_directories":["/opt/example/providers"],"overlays_allowed":false,"forms":{"team.prod":"referenced"},"precedence":{"winner":"higher-weight","placement":"winner-last"},"secret_material_waivers":[{"pin":"a".repeat(64),"hash_version":2,"file":"example.txt","span":[0,1],"reason":"fixture"}]},"runtimes":{"codex_cli":{"enabled":true,"binary":"codex","credential_store":"native","allowed_models":[{"id":"2024","tiers":["fast"],"reasoning":["high"]}]}},"providers":{"runtime_provider":{"executable":"example-runtime","args":[],"env":{},"enabled":false,"timeout_seconds":30}}})
}
#[test]
fn live_shaped_v7_config_is_lossless_including_extensions() -> TestResult {
    let v = config7();
    let c = machine!(&v)?;
    assert_eq!(c.raw(), &v);
    assert_eq!(json_ccj::parse(&c.canonical()?)?, v);
    let serde: MachineConfig = serde_json::from_slice(&bytes(&v)?)?;
    assert_eq!(serde, c);
    Ok(())
}
#[test]
fn all_config_carriers_and_waivers_on_11_12_roundtrip() -> TestResult {
    for schema in [1, 2, 3, 5, 7, 11, 12] {
        let v = json!({"schema_version":schema,"skills_root":"skills","projects":{}});
        assert_eq!(machine!(&v)?.raw(), &v);
    }
    let waiver = json!({"pin":"p","file":"file","span":[1,2],"reason":"test","hash_version":2});
    let v = json!({"schema_version":2,"projects":{},"skills_root":"skills","environments":{"secret_material_waivers":[waiver]}});
    assert_eq!(machine!(&v), Err(WireError::Core(curator_core::CoreError::InvalidKnobValue)));
    for schema in [11, 12] {
        let mut v = config7();
        set(&mut v, "/schema_version", json!(schema))?;
        assert_eq!(machine!(&v)?.raw(), &v);
    }
    for schema in [0, 4, 6, 8, 9, 10, 13] {
        assert!(MachineConfig::parse(&bytes(&json!({"schema_version":schema}))?).is_err());
    }
    Ok(())
}
#[test]
fn config_closed_sections_reject_unknown_fields_and_duplicates() -> TestResult {
    for pointer in [
        "",
        "/extensions",
        "/extensions/claude_auth",
        "/extensions/claude_auth/store",
        "/environments",
        "/runtimes/codex_cli",
        "/providers/runtime_provider",
    ] {
        let mut v = config7();
        v.pointer_mut(pointer)
            .and_then(Value::as_object_mut)
            .ok_or(WireError::InvalidKnobValue)?
            .insert("surprise".into(), json!(true));
        assert!(machine!(&v).is_err(), "{pointer}");
    }
    assert!(serde_json::from_str::<MachineConfig>(r#"{"schema_version":7,"schema_version":12}"#).is_err());
    Ok(())
}
#[test]
fn system_schema12_preserves_provider_and_environment_locks() -> TestResult {
    let v = json!({"schema_version":12,"security_posture":"hardened","providers":{"runtime_provider":{"executable":"example-provider"}},"environments":{"require_source_signers":true},"locked":["security_posture","providers.runtime_provider","environments.require_source_signers"]});
    assert_eq!(SystemConfig::parse(&bytes(&v)?)?.raw(), &v);
    assert!(machine!(&v).is_err());
    Ok(())
}
#[test]
fn provider_entries_are_closed_typed_and_bounded() -> TestResult {
    for timeout in [0, 301, -1] {
        let p: ProviderEntry =
            serde_json::from_value(json!({"executable":"example","timeout_seconds":timeout}))?;
        assert_eq!(p.validate(), Err(WireError::ProviderTimeoutOutOfBounds));
    }
    for exe in ["", "../x", "x;whoami", "/opt/../x", "x$(id)"] {
        let p: ProviderEntry = serde_json::from_value(json!({"executable":exe}))?;
        assert!(p.validate().is_err());
    }
    let p: ProviderEntry = serde_json::from_value(json!({"executable":"example"}))?;
    p.validate()?;
    assert!(p.is_enabled());
    assert_eq!(p.effective_timeout_seconds(), 30);
    assert!(serde_json::from_value::<ProviderEntry>(json!({"executable":"example","enabled":"banana"})).is_err());
    Ok(())
}
#[test]
fn launch_snapshot_compile_and_home_dtos_roundtrip() -> TestResult {
    let launch = json!({"version":"launch-spec/v1","seat":"example","harness":"codex_cli","environment":"example","workspaces":[],"permissions":"native","backend":"native"});
    let spec = LaunchSpec::parse(&bytes(&launch)?)?;
    assert_eq!(serde_json::to_value(&spec)?, launch);
    let snapshot = json!({"version":"seat-runtime/v1","seat":"example","started_at":"2026-12-04T10:00:00Z","exit_status":0});
    let rt = RuntimeSnapshot::parse(&bytes(&snapshot)?)?;
    assert_eq!(serde_json::to_value(&rt)?, snapshot);
    let compile = json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":"codex","argv":["--help"],"env":[],"env_overlay":{}});
    let c = LaunchCompileResult::parse(&bytes(&compile)?)?;
    assert_eq!(serde_json::to_value(c)?, compile);
    let home = json!({"protocol":"runtime-provider/v1","harness":"codex_cli","op":"home","result":{"environment":"CODEX_HOME","paths":["."],"parent_valued":false}});
    let h: HomePlanResult = json_ccj::decode(&bytes(&home)?)?;
    assert_eq!(serde_json::to_value(h)?, home);
    Ok(())
}
#[test]
fn launch_rejects_unknown_shell_fields_removed_harness_and_traversal() -> TestResult {
    for v in [
        json!({"version":"launch-spec/v1","seat":"x","harness":"codex_cli","shell":"sh"}),
        json!({"version":"launch-spec/v1","seat":"../x","harness":"codex_cli"}),
        json!({"version":"launch-spec/v1","seat":"x","harness":"muse"}),
    ] {
        assert!(LaunchSpec::parse(&bytes(&v)?).is_err());
    }
    Ok(())
}
fn key_blob(key: &[u8; 32], sk: bool) -> Result<Vec<u8>, WireError> {
    let mut blob = Vec::new();
    ssh_string(
        &mut blob,
        if sk {
            b"sk-ssh-ed25519@openssh.com"
        } else {
            b"ssh-ed25519"
        },
    )?;
    ssh_string(&mut blob, key)?;
    if sk {
        ssh_string(&mut blob, b"ssh:example")?;
    }
    Ok(blob)
}
fn armor(
    blob: &[u8],
    ns: &str,
    alg: &str,
    signature: &[u8],
    sk: bool,
) -> Result<String, WireError> {
    let mut sig = Vec::new();
    ssh_string(
        &mut sig,
        if sk {
            b"sk-ssh-ed25519@openssh.com"
        } else {
            b"ssh-ed25519"
        },
    )?;
    ssh_string(&mut sig, signature)?;
    if sk {
        sig.push(1);
        sig.extend(7u32.to_be_bytes());
    }
    let mut out = b"SSHSIG".to_vec();
    out.extend(1u32.to_be_bytes());
    for v in [blob, ns.as_bytes(), b"", alg.as_bytes(), &sig] {
        ssh_string(&mut out, v)?;
    }
    Ok(format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        STANDARD.encode(out)
    ))
}
fn signed(msg: &[u8], ns: &str, alg: &str, sk: bool) -> Result<(String, PublicKey), WireError> {
    let signer = SigningKey::from_bytes(&[42; 32]);
    let blob = key_blob(&signer.verifying_key().to_bytes(), sk)?;
    let mut data = signed_data_blob(msg, ns, alg)?;
    if sk {
        let mut fido = Sha256::digest(b"ssh:example").to_vec();
        fido.push(1);
        fido.extend(7u32.to_be_bytes());
        fido.extend(Sha256::digest(&data));
        data = fido;
    }
    let signature = signer.sign(&data);
    let key = parse_public_key(&format!(
        "{} {} fixture",
        if sk {
            "sk-ssh-ed25519@openssh.com"
        } else {
            "ssh-ed25519"
        },
        STANDARD.encode(&blob)
    ))?;
    Ok((armor(&blob, ns, alg, &signature.to_bytes(), sk)?, key))
}
#[test]
fn real_ed25519_sshsig_roundtrip_sha256_and_sha512() -> TestResult {
    for alg in ["sha256", "sha512"] {
        let (armor, key) = signed(b"example message\0\n", "git", alg, false)?;
        let sig = SshSig::parse_armor(&armor)?;
        sig.verify(b"example message\0\n", "git", &[key])?;
    }
    Ok(())
}
#[test]
fn real_security_key_ed25519_roundtrip() -> TestResult {
    let (armor, key) = signed(b"message", "git", "sha256", true)?;
    assert_eq!(key.algorithm(), &SignerAlg::SkSshEd25519);
    SshSig::parse_armor(&armor)?.verify(b"message", "git", &[key])?;
    Ok(())
}
#[test]
fn signature_rejects_wrong_namespace_tamper_and_untrusted_key() -> TestResult {
    let (armor, key) = signed(b"message", "git", "sha512", false)?;
    let sig = SshSig::parse_armor(&armor)?;
    assert_eq!(sig.verify(b"message", "file", std::slice::from_ref(&key)), Err(WireError::SshSigInvalidNamespace));
    assert_eq!(sig.verify(b"tampered", "git", &[key]), Err(WireError::SignatureInvalid));
    assert_eq!(sig.verify(b"message", "git", &[]), Err(WireError::SignerNotAuthorized));
    Ok(())
}
#[test]
fn strict_verification_refuses_small_order_key_and_signature() -> TestResult {
    let mut identity = [0u8; 32];
    if let Some(b) = identity.first_mut() {
        *b = 1;
    }
    let blob = key_blob(&identity, false)?;
    let key = parse_public_key(&format!("ssh-ed25519 {}", STANDARD.encode(&blob)))?;
    let mut sig = [0u8; 64];
    if let Some(b) = sig.first_mut() {
        *b = 1;
    }
    let sig = SshSig::parse_armor(&armor(&blob, "git", "sha512", &sig, false)?)?;
    assert_eq!(sig.verify(b"anything", "git", &[key]), Err(WireError::SignatureInvalid));
    Ok(())
}
#[test]
fn strict_verification_refuses_noncanonical_scalar() -> TestResult {
    let signer = SigningKey::from_bytes(&[42; 32]);
    let blob = key_blob(&signer.verifying_key().to_bytes(), false)?;
    let key = parse_public_key(&format!("ssh-ed25519 {}", STANDARD.encode(&blob)))?;
    let mut sig = signer
        .sign(&signed_data_blob(b"message", "git", "sha512")?)
        .to_bytes();
    if let Some(tail) = sig.get_mut(32..) {
        tail.fill(255);
    }
    assert_eq!(
        SshSig::parse_armor(&armor(&blob, "git", "sha512", &sig, false)?)?.verify(
            b"message",
            "git",
            &[key]
        ),
        Err(WireError::SignatureInvalid)
    );
    Ok(())
}
#[test]
fn sshsig_rejects_truncation_trailing_data_and_unsupported_algorithms() -> TestResult {
    let (a, _) = signed(b"x", "git", "sha512", false)?;
    assert!(SshSig::parse_armor(&format!("{a}junk")).is_err());
    let sig = STANDARD.decode(a.lines().nth(1).ok_or(WireError::InvalidSshSig)?)?;
    for n in 0..sig.len() {
        assert!(SshSig::parse_binary(sig.get(..n).ok_or(WireError::InvalidSshSig)?).is_err());
    }
    let mut tail = sig;
    tail.push(0);
    assert!(SshSig::parse_binary(&tail).is_err());
    for name in ["ssh-rsa", "reserved-pq-1", "ssh-ml-dsa-65"] {
        assert_eq!(parse_public_key(&format!("{name} AAAA")), Err(WireError::SignerAlgUnsupported));
    }
    assert!(matches!(SignerAlg::from_name("reserved-pq-1"), SignerAlg::ReservedPq(_)));
    Ok(())
}
#[test]
fn git_commit_extraction_preserves_exact_signed_bytes() -> TestResult {
    let tree = format!("tree {}\n", "a".repeat(40));
    let body = "author Example\ncommitter Example\n\nmessage\n continuation in body\n";
    let payload = format!("{tree}{body}");
    let (armor, key) = signed(payload.as_bytes(), "git", "sha512", false)?;
    let header = armor
        .lines()
        .enumerate()
        .map(|(i, l)| format!("{}{l}\n", if i == 0 { "gpgsig " } else { " " }))
        .collect::<String>();
    let commit = format!("{tree}{header}{body}");
    let extracted = extract_git_commit_signed_payload(commit.as_bytes())?;
    assert_eq!(extracted.payload, payload.as_bytes());
    verify_git_commit(commit.as_bytes(), &[key])?;
    Ok(())
}
#[test]
fn signed_tag_is_bound_to_local_immutable_commit_target() -> TestResult {
    let target = "a".repeat(40);
    let payload = format!("object {target}\ntype commit\ntag v1\ntagger Example\n\nrelease\n");
    let (armor, key) = signed(payload.as_bytes(), "git", "sha512", false)?;
    let tag = format!("{payload}{armor}");
    verify_git_tag(tag.as_bytes(), &target, std::slice::from_ref(&key))?;
    assert_eq!(
        verify_git_tag(tag.as_bytes(), &"b".repeat(40), std::slice::from_ref(&key)),
        Err(WireError::TagCommitBindingMismatch)
    );
    let substituted = tag.replacen(&target, &"b".repeat(40), 1);
    assert_eq!(verify_git_tag(substituted.as_bytes(), &"b".repeat(40), &[key]), Err(WireError::SignatureInvalid));
    assert!(extract_git_tag_signed_payload_and_target(tag.replace("type commit", "type tag").as_bytes(), &target).is_err());
    Ok(())
}
#[test]
fn lock_readers_v1_v2_v4_v6_write_only_v6() -> TestResult {
    for version in [1, 2, 4, 6] {
        let lock = ContextLock::parse(&bytes(&lock_value(version))?)?;
        assert_eq!(json_ccj::parse(&lock.canonical()?)?, lock_value(version));
        let current = ContextLock::parse(&lock.canonical_v6(vec![])?)?;
        assert_eq!(current.schema_version, 6);
        assert_eq!(current.hash_version, Some(2));
        assert_eq!(current.skill_integrity, Some(vec![]));
    }
    Ok(())
}
#[test]
fn go_v5_lock_plan_fixture_is_byte_and_digest_compatible() -> TestResult {
    let lock = ContextLock::parse(include_bytes!("fixtures/lock5.json"))?;
    assert_eq!(
        lock.skill_plan_sha256.as_deref(),
        Some("sha256:6dc77f7c3464e7c41bce08b6c6a3eb5e4373081ec099eafe47b00067908ff076")
    );
    assert_eq!(json_ccj::parse(&lock.canonical()?)?, json_ccj::parse(include_bytes!("fixtures/lock5.json"))?);
    assert!(lock.canonical_v6(vec![]).is_err());
    Ok(())
}
#[test]
fn lock_refuses_successor_fields_wrong_hash_version_and_tampered_plan() -> TestResult {
    for version in [0, 3, 7] {
        assert!(ContextLock::parse(&bytes(&lock_value(version))?).is_err());
    }
    let mut lock = lock_value(2);
    set(&mut lock, "/hash_version", json!(1))?;
    assert!(ContextLock::parse(&bytes(&lock)?).is_err());
    let mut v = json_ccj::parse(include_bytes!("fixtures/lock5.json"))?;
    set(
        &mut v,
        "/skill_plan/nodes/0/content_sha256",
        json!("c".repeat(64)),
    )?;
    assert_eq!(ContextLock::parse(&bytes(&v)?), Err(WireError::LockDigestMismatch));
    Ok(())
}
fn member_fixture(name: &str, weight: i64, required_by: &[&str]) -> LockMember {
    LockMember {
        kind: "context".into(),
        name: name.into(),
        source: String::new(),
        directory: String::new(),
        version: "1.0.0".into(),
        commit: String::new(),
        state_sha256: "a".repeat(64),
        weight,
        required_by: required_by.iter().map(|s| (*s).into()).collect(),
        overlay: false,
    }
}
#[test]
fn emitted_order_weights_take_priority_over_topology() -> TestResult {
    let members = vec![member_fixture("dependency", 100, &["root"]), member_fixture("root", 0, &[])];
    let ordered = emitted_order(&members, WinnerRule::HigherWeight, PlacementRule::WinnerLast)?;
    assert_eq!(ordered.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), vec!["root", "dependency"]);
    for (w, p) in [
        (WinnerRule::HigherWeight, PlacementRule::WinnerFirst),
        (WinnerRule::LowerWeight, PlacementRule::WinnerLast),
    ] {
        assert_eq!(emitted_order(&members, w, p)?.first().map(|m| m.name.as_str()), Some("dependency"));
    }
    Ok(())
}
#[test]
fn emitted_order_equal_weights_keep_kahn_lexical_ties() -> TestResult {
    let members = vec![member_fixture("z", 0, &[]), member_fixture("b", 0, &["a"]), member_fixture("a", 0, &[])];
    let expected = vec!["b", "a", "z"];
    for (w, p) in [
        (WinnerRule::HigherWeight, PlacementRule::WinnerLast),
        (WinnerRule::LowerWeight, PlacementRule::WinnerFirst),
    ] {
        assert_eq!(emitted_order(&members, w, p)?.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), expected);
    }
    let mut reverse = members.clone();
    reverse.reverse();
    assert_eq!(
        emitted_order(
            &members,
            WinnerRule::HigherWeight,
            PlacementRule::WinnerLast
        )?,
        emitted_order(
            &reverse,
            WinnerRule::HigherWeight,
            PlacementRule::WinnerLast
        )?
    );
    Ok(())
}
#[test]
fn emitted_order_cycles_and_budgets_fail_closed() {
    let cycle = vec![member_fixture("a", 0, &["b"]), member_fixture("b", 0, &["a"])];
    assert_eq!(
        emitted_order(&cycle, WinnerRule::HigherWeight, PlacementRule::WinnerLast),
        Err(WireError::ClosureCycleDetected)
    );
    assert_eq!(
        emitted_order(
            &vec![member_fixture("a", 0, &[]); 257],
            WinnerRule::HigherWeight,
            PlacementRule::WinnerLast
        ),
        Err(WireError::ClosureBudgetExceeded)
    );
}
#[test]
fn exact_go_root_header_and_integrity_binding() -> TestResult {
    let lock = ContextLock::parse(&bytes(&lock_value(6))?)?;
    let hash = lock.hash()?;
    let pin = format!("state sha256:{}", "a".repeat(64));
    assert_eq!(
        render_root_context_v2(&lock, &hash, &Precedence::default())?,
        format!(
            "<!--\ncurator-root-context-v2\nroot: root 1.0.0 {pin}\nmember: root 1.0.0 {pin} weight 0\nprecedence: winner=higher-weight placement=winner-last\nlock: {hash}\ngenerated: Curator environments revision 1 (.spec/SPEC-COMPILED.md)\nnotice: generated file; direct edits are unsupported and are detected as drift; update the source profile repository or its composed profiles instead\n-->\n"
        )
    );
    assert_eq!(render_root_context_v2(&lock, "sha256:bad", &Precedence::default()), Err(WireError::LockDigestMismatch));
    Ok(())
}
#[test]
fn manifest_relative_requirements_and_nonroot_weights() -> TestResult {
    let manifest = json!({"schema_version":5,"name":"example","version":"1.0.0","weights":{"base":7},"context":{"modules":[{"path":"context/root.md","class":"root","environments":["codex_cli"]}]},"requires":{"contexts":{"base":{"directory":"profiles/base","git":"self","revision":"self"}},"skills":{"helper":{"directory":"skills/helper","mode":"context","files":{"include":["SKILL.md","references/**"]}}}}});
    let parsed = ContextManifest::parse(&bytes(&manifest)?)?;
    parsed.validate_root(true)?;
    assert_eq!(parsed.validate_root(false), Err(WireError::NonRootWeightsForbidden));
    let mut escaped = manifest;
    set(
        &mut escaped,
        "/requires/contexts/base/directory",
        json!("../base"),
    )?;
    assert!(ContextManifest::parse(&bytes(&escaped)?).is_err());
    Ok(())
}
// Claim: valid legacy v1/v6/v7/v8 and agents/runtime.json manifests normalize without a parse-time
// 1284, withholding roots and script paths and reporting typed command diagnostics; bind needs the
// declared roots in the tree. Limit: build_repositories git grammar is exercised for one HTTPS URL.
#[test]
fn legacy_skill_manifests_normalize_inert_with_withheld_roots() -> TestResult {
    let v6 = json!({"schema_version":6,"capabilities":{"network":["crates.io"],"env_read":["HOME"]},"build_roots":["src"],"commands":{"cli":{"type":"build","driver":"go-v1","source_dir":"src/cmd/cli"},"fmt":{"type":"system","command":"gofmt","hint":"install Go"}}});
    let spec = SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&v6)?)?;
    assert_eq!(spec.withheld, vec![RepoRelPath::parse("src")?]);
    let row = |d: &CommandDiag| (d.command.clone(), d.kind, d.driver, d.binary.clone(), d.status);
    let diags: Vec<_> = spec.command_diags("tool", SkillInstallMode::Full).iter().map(row).collect();
    assert_eq!(diags, vec![("cli".into(), "compiled", Some("go-v1"), None, "external_path_expected"), ("fmt".into(), "system", None, Some("gofmt".into()), "external_path_expected")]);
    assert!(spec.command_diags("tool", SkillInstallMode::Context).iter().all(|d| d.status == "not_requested"));
    let tree = |paths: &[&str]| paths.iter().map(|p| (p.to_string(), skill_file("x"))).collect::<BTreeMap<_, _>>();
    assert_eq!(spec.bind(&tree(&["SKILL.md"])), Err(WireError::InvalidKnobValue));
    spec.bind(&tree(&["SKILL.md", "src/cmd/cli/main.go"]))?;
    let v8 = json!({"schema_version":8,"capabilities":{},"runtime_roots":["bin"],"commands":{"run":{"type":"script","unix_path":"bin/run.py","execution_policy":"script-worker-v1","interpreter":"python3-v1"}}});
    let spec = SkillRuntimeSpec::parse(ManifestSource::LegacyCsk, &bytes(&v8)?)?;
    assert_eq!(spec.withheld, vec![RepoRelPath::parse("bin")?, RepoRelPath::parse("bin/run.py")?]);
    let diag = spec.command_diags("tool", SkillInstallMode::Runtime);
    assert_eq!(diag.first().map(|d| (d.driver, d.interpreter)), Some((Some("script-worker-v1"), Some("python3-v1"))));
    let lock = json!({"object_format":"sha1","hex":"a".repeat(40)});
    let v7 = json!({"schema_version":7,"capabilities":{},"build_repositories":{"tools":{"git":"https://example.com/team/tools.git","locked_commit":lock}},"commands":{"t":{"type":"build","driver":"go-repository-v1","repository":"tools","target":"t"}}});
    SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&v7)?)?;
    let runtime = SkillRuntimeSpec::parse(ManifestSource::RuntimeJson, br#"{"commands":{"run":"scripts/run.sh","win":"scripts/run.cmd"}}"#)?;
    assert_eq!((runtime.withheld.len(), runtime.commands.len()), (2, 2));
    let open = SkillRuntimeSpec::parse(ManifestSource::AgentSkill, br#"{"schema_version":1,"legacy":true,"build_roots":["x"]}"#)?;
    assert!(open.withheld.is_empty() && open.commands.is_empty());
    Ok(())
}
// Claim: Go-invalid or out-of-band manifests are refused with the grammar code, never 1284;
// the positive controls are the valid rows of the test above.
#[test]
fn legacy_skill_manifests_refuse_out_of_band_fields_by_schema() {
    let repo = json!({"git":"https://example.com/team/tools.git","locked_commit":{"object_format":"sha1","hex":"a".repeat(40)}});
    for (v, code) in [
        (json!({"schema_version":6,"capabilities":{},"commands":{"x":{"type":"build","driver":"go-v1"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":8,"capabilities":{},"commands":{"x":{"type":"script","execution_policy":"script-worker-v1"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":8,"capabilities":{},"commands":{"x":{"type":"script","unix_path":"a.sh","execution_policy":"script-worker-v1","interpreter":"bash-v1"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":7,"capabilities":{},"commands":{"x":{"type":"script","unix_path":"a.sh","execution_policy":"script-worker-v1","interpreter":"sh-v1"}}}), WireError::UnknownField),
        (json!({"schema_version":5,"capabilities":{},"commands":{"x":{"type":"build","driver":"go-v1","source_dir":"src"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":6,"capabilities":{},"commands":{"x":{"type":"build","driver":"go-repository-v1","repository":"r","target":"t"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":7,"capabilities":{},"build_repositories":{"unused":repo}}), WireError::InvalidKnobValue),
        (json!({"schema_version":6,"capabilities":{},"build_roots":["src"]}), WireError::InvalidKnobValue),
        (json!({"schema_version":2,"runtime_roots":["bin"],"commands":{"x":{"type":"script","unix_path":"lib/x.sh"}}}), WireError::InvalidKnobValue),
        (json!({"schema_version":2,"build_roots":["src"]}), WireError::UnknownField),
        (json!({"schema_version":2,"build_repositories":{}}), WireError::UnknownField),
        (json!({"schema_version":2,"execution_policy":"script-worker-v1"}), WireError::UnknownField),
        (json!({"schema_version":1,"dependencies":{}}), WireError::InvalidKnobValue),
        (json!({"schema_version":3,"capabilities":{},"dependencies":{"skills":{}}}), WireError::UnknownField),
        (json!({"schema_version":3}), WireError::InvalidKnobValue),
        (json!({"schema_version":3,"capabilities":{"sandbox":true}}), WireError::UnknownField),
        (json!({"schema_version":3,"capabilities":{"env_read":["1BAD"]}}), WireError::InvalidKnobValue),
        (json!({"schema_version":2,"files":{"include":["a"]},"include":["b"]}), WireError::InvalidKnobValue),
        (json!({"schema_version":10}), WireError::UnsupportedSchemaVersion),
    ] {
        assert_eq!(bytes(&v).and_then(|b| SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &b)).err(), Some(code), "{v}");
    }
}
// Claim: agent-context `codex_settings` is `{}`-only from v2 (v1 presence is unknown_field), weights
// keys are identifiers, and skill requirements enforce mode/commands coupling, files XOR include
// and the capability grammar; each refusal has an adjacent accepted row.
#[test]
fn context_manifest_codex_settings_weights_and_skill_requirements() -> TestResult {
    let skill = |r: Value| json!({"requires":{"skills":{"helper":r}}});
    for (extra, expected) in [
        (json!({"codex_settings":{}}), Ok(())),
        (json!({"codex_settings":{"model":"x"}}), Err(WireError::InvalidKnobValue)),
        (json!({"schema_version":1,"codex_settings":{}}), Err(WireError::UnknownField)),
        (json!({"weights":{"helper":1}}), Ok(())),
        (json!({"weights":{"bad key":1}}), Err(WireError::InvalidKnobValue)),
        (skill(json!({"directory":"d","mode":"runtime","commands":["run"]})), Ok(())),
        (skill(json!({"directory":"d","commands":["run"]})), Err(WireError::InvalidKnobValue)),
        (skill(json!({"directory":"d","mode":"runtime","commands":[]})), Err(WireError::InvalidKnobValue)),
        (skill(json!({"directory":"d","files":{"include":["a"]},"include":["b"]})), Err(WireError::InvalidKnobValue)),
        (skill(json!({"directory":"d","capabilities":{"exec":["git"]}})), Ok(())),
        (skill(json!({"directory":"d","capabilities":{"exec":["/bin/git"]}})), Err(WireError::InvalidKnobValue)),
    ] {
        let mut v = json!({"schema_version":4,"name":"example","version":"1.0.0"});
        if let (Some(base), Some(extra)) = (v.as_object_mut(), extra.as_object()) {
            base.extend(extra.clone());
        }
        assert_eq!(ContextManifest::parse(&bytes(&v)?).map(drop), expected, "{v}");
    }
    Ok(())
}
fn marker_value(version: u16) -> Value {
    let mut v = json!({"version":version,"profile":{"name":"example","root":"root","kind":"local","lock_sha256":"a".repeat(64)},"members":[{"name":"root","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false}],"precedence":{"winner":"higher-weight","placement":"winner-last"},"mode":"copied","surfaces":{"root-context":{"paths":["AGENTS.md"],"form":"monolithic","content_sha256":format!("sha256:{}","b".repeat(64))}}});
    if version >= 3
        && let Some(o) = v.as_object_mut()
    {
        o.insert("hash_version".into(), json!(2));
    }
    v
}
#[test]
fn requested_marker_v1_through_v4_read_and_current_write() -> TestResult {
    for version in [1, 2, 3, 4, 7] {
        let v = marker_value(version);
        let marker = EnvMarker::parse(&bytes(&v)?)?;
        assert_eq!(marker.raw(), &v);
        if version >= 3 {
            let current = EnvMarker::parse(&marker.write_v4()?)?;
            assert_eq!(current.raw().get("version"), Some(&json!(4)));
        } else {
            assert_eq!(marker.write_v4(), Err(WireError::EvidenceUnavailable));
        }
    }
    let mut v7 = marker_value(7);
    if let Some(obj) = v7.as_object_mut() {
        obj.insert("mode".into(), json!("managed-home"));
        obj.insert("passthrough".into(), json!([]));
        obj.insert("seeds".into(), json!([]));
        obj.insert("codex_seed_record".into(), json!({"revision": "C", "native_mcp_servers": []}));
        obj.insert("codex_settings".into(), json!({}));
        obj.insert("credential_source".into(), json!({"mode": "per-home"}));
    }
    if let Some(rc) = v7
        .pointer_mut("/surfaces/root-context")
        .and_then(Value::as_object_mut)
    {
        rc.insert("copies".into(), json!([]));
    }
    assert!(EnvMarker::parse(&bytes(&v7)?).is_ok());
    for version in [0, 5, 6, 8] {
        assert!(EnvMarker::parse(&bytes(&marker_value(version))?).is_err());
    }
    Ok(())
}
#[test]
fn marker_paths_and_nested_fields_are_closed() -> TestResult {
    let mut v = marker_value(3);
    set(&mut v, "/surfaces/root-context/paths", json!(["../escape"]))?;
    assert!(EnvMarker::parse(&bytes(&v)?).is_err());
    let mut v = marker_value(3);
    v.pointer_mut("/profile")
        .and_then(Value::as_object_mut)
        .ok_or(WireError::InvalidKnobValue)?
        .insert("unknown".into(), json!(true));
    assert!(EnvMarker::parse(&bytes(&v)?).is_err());
    Ok(())
}
fn skill_file(s: &str) -> SkillFile {
    SkillFile {
        bytes: s.as_bytes().to_vec(),
        executable: false,
        symlink: false,
    }
}
#[test]
fn two_level_skill_filters_preserve_producer_exclusions() -> TestResult {
    let files = BTreeMap::from([
        ("SKILL.md".into(), skill_file("guide")),
        ("references/a.md".into(), skill_file("a")),
        ("references/private.md".into(), skill_file("private")),
        ("tests/fixture.md".into(), skill_file("test")),
    ]);
    let f = SkillFilter {
        producer: FileSelection {
            include: vec![],
            exclude: vec!["references/private.md".into()],
        },
        consumer: FileSelection {
            include: vec!["references/**".into()],
            exclude: vec![],
        },
        withheld: vec![],
    };
    assert_eq!(f.select(&files)?, vec!["SKILL.md", "references/a.md"]);
    Ok(())
}
// Claim: withheld roots and their descendants stay out even when producer and consumer include
// them; a sibling sharing the prefix and the unwithheld filter (positive control) are selected.
#[test]
fn withheld_roots_cannot_be_resurrected_by_includes() -> TestResult {
    let files = BTreeMap::from([("SKILL.md".into(), skill_file("guide")), ("scripts/run.sh".into(), skill_file("#!/bin/sh\n")), ("scriptsx/a.md".into(), skill_file("a"))]);
    let include = FileSelection { include: vec!["scripts/**".into(), "scriptsx".into()], exclude: vec![] };
    let mut f = SkillFilter { producer: include.clone(), consumer: include, withheld: vec![] };
    assert_eq!(f.select(&files)?, vec!["SKILL.md", "scripts/run.sh", "scriptsx/a.md"]);
    f.withheld = vec!["scripts".into()];
    assert_eq!(f.select(&files)?, vec!["SKILL.md", "scriptsx/a.md"]);
    Ok(())
}
#[test]
fn skill_filters_reject_symlinks_traversal_and_protected_exclusion() -> TestResult {
    let mut files = BTreeMap::from([("SKILL.md".into(), skill_file("guide"))]);
    files
        .get_mut("SKILL.md")
        .ok_or(WireError::RequiredSkillFileMissing)?
        .symlink = true;
    assert_eq!(SkillFilter::default().select(&files), Err(WireError::PathEscapeRefused));
    assert!(FileSelection { include: vec!["../**".into()], exclude: vec![] }.validate().is_err());
    assert!(FileSelection { include: vec![], exclude: vec!["SKILL.md".into()] }.validate().is_err());
    Ok(())
}
#[test]
fn all_four_skill_guards_emit_stable_diagnostics() -> TestResult {
    let mut text =
        "[missing](references/missing.md)\n\u{200b}\n-----BEGIN PRIVATE KEY-----\n".to_owned();
    text.push_str(&"x".repeat(24577));
    let files = BTreeMap::from([
        ("SKILL.md".into(), skill_file(&text)),
        ("scripts/example.sh".into(), skill_file("echo example\n")),
    ]);
    let issues = SkillFilter::default().check(&files)?;
    for code in [
        "skill.broken_relative_reference",
        "skill.skill_md_size_exceeded",
        "skill.hidden_unicode_injection",
        "skill.secret_detected",
        "skill.script_missing_shebang",
        "skill.script_not_executable",
    ] {
        assert!(issues.iter().any(|i| i.code == code), "{code}");
    }
    // Inert authors are never coerced into committing `+x`: both script guards only warn.
    assert!(issues.iter().filter(|i| i.code.starts_with("skill.script_")).all(|i| i.severity == "warn"));
    Ok(())
}
#[test]
fn codex_quick_validate_frontmatter_and_closed_exit_codes() {
    assert_eq!(
        quick_validate(b"---\nname: example-skill\ndescription: Useful guidance\n---\nGuide"),
        QuickValidateExit::Valid
    );
    for md in [
        "no frontmatter",
        "---\nname: Wrong_Name\ndescription: text\n---\n",
        "---\nname: example\ndescription: 2024\n---\n",
    ] {
        assert_eq!(quick_validate(md.as_bytes()), QuickValidateExit::Invalid);
    }
    assert_eq!(QuickValidateExit::Usage as u8, 2);
    assert_eq!(QuickValidateExit::Unavailable as u8, 3);
}
#[test]
fn agentquery_discovery_batch_projection_and_roundtrip() -> TestResult {
    let q =
        agentquery::parse("; guide(); schema(); runtimes(enabled=true) { id, binary models id };")?;
    assert_eq!(q.statements.len(), 3);
    assert_eq!(q.statements.last().map(|s| s.fields.clone()), Some(vec!["id".into(), "binary".into(), "models".into()]));
    assert_eq!(agentquery::parse(&agentquery::render(&q)?)?, q);
    Ok(())
}
#[test]
fn agentquery_values_escapes_arrays_objects_and_semicolon_data() -> TestResult {
    let q = agentquery::parse(
        r#"set_env(path=["permissions", "team.prod"], value="2024"); example(obj={name:"a; b", n:-7, ok:true, values:[1,null]}, text="line\n\t\"\\")"#,
    )?;
    assert_eq!(agentquery::parse(&agentquery::render(&q)?)?, q);
    let normalized = q
        .statements
        .first()
        .ok_or(WireError::QuerySyntax)?
        .normalize_arguments(&[], &[])?;
    assert_eq!(normalized.get("value"), Some(&json!("2024")));
    Ok(())
}
#[test]
fn agentquery_duplicate_arguments_and_invalid_booleans_refuse() {
    assert_eq!(agentquery::parse("op(x=1,x=2)"), Err(WireError::DuplicateArgument));
    for q in [
        "op(enabled=banana)",
        "op(enabled=\"false\")",
        "op(confirm=0)",
    ] {
        assert_eq!(agentquery::parse(q), Err(WireError::InvalidKnobValue));
    }
    assert_eq!(agentquery::parse("op(x={a:1,a:2})"), Err(WireError::DuplicateKey));
}
#[test]
fn agentquery_positional_named_collisions_are_detected() -> TestResult {
    let q = agentquery::parse("op(true, enabled=false)")?;
    assert_eq!(
        q.statements
            .first()
            .ok_or(WireError::QuerySyntax)?
            .normalize_arguments(&["enabled"], &["enabled"]),
        Err(WireError::DuplicateArgument)
    );
    Ok(())
}
#[test]
fn agentquery_is_bounded_and_rejects_malformed_input() {
    for q in [
        "",
        "op(",
        "op(x=[1,])",
        "op(x={a:1,})",
        "op(x=1.5)",
        "op(x=\"\\q\")",
        "op() trailing",
        "op(x=\"unterminated)",
    ] {
        assert!(agentquery::parse(q).is_err(), "{q}");
    }
    assert_eq!(agentquery::parse(&"x".repeat(agentquery::MAX_QUERY_BYTES + 1)), Err(WireError::QueryBudgetExceeded));
    assert_eq!(agentquery::parse(&"guide();".repeat(65)), Err(WireError::QueryBudgetExceeded));
    assert_eq!(
        agentquery::parse(&format!("op(x={}0{})", "[".repeat(40), "]".repeat(40))),
        Err(WireError::QueryBudgetExceeded)
    );
}
#[test]
fn refusal_and_closure_codes_are_stable() {
    assert_eq!(WireError::AmbiguousKnobAddress.code(), "ambiguous_knob_address");
    assert_eq!(WireError::NonRootWeightsForbidden.code(), "non_root_weights");
    assert_eq!(WireError::CcjNumberOutOfBounds.code(), "ccj1_invalid_number");
    assert_eq!(WireError::SignerAlgUnsupported.verdict_kind(), VerdictKind::Close);
    assert_eq!(WireError::TagCommitBindingMismatch.verdict_kind(), VerdictKind::Refuse);
}
#[test]
fn compact_renderer_matches_go_newlines_projection_csv_and_json_fallback() -> TestResult {
    use agentquery::{OutputFormat::Compact, render_output, render_output_fields};
    assert_eq!(render_output(&json!({"a":"line\nnext","b":null}), Compact)?, "a:line\\nnext\nb:\n");
    assert_eq!(
        render_output_fields(
            &json!([{"a":"x,y","b":2},{"b":3}]),
            Compact,
            &["b".into(), "a".into()]
        )?,
        "b,a\n2,\"x,y\"\n3,\n"
    );
    assert_eq!(render_output(&json!([]), Compact)?, "\n");
    assert_eq!(render_output(&json!([1, "x"]), Compact)?, "[1,\"x\"]");
    assert_eq!(render_output(&json!({"error":"failed"}), Compact)?, "{\"error\":\"failed\"}");
    Ok(())
}
#[test]
fn configs_validate_legacy_targets_and_closed_credential_references() -> TestResult {
    let v = json!({"schema_version":7,"skills_root":"skills","projects":{},"environments":{"targets":{"codex_cli":{"participation":"auto","consented":true}}},"build_ssh":{"github.com/example-org":{"agent":true}},"build_https":{"github.com/example-org":{"token_env":"EXAMPLE_TOKEN"}}});
    assert_eq!(machine!(&v)?.raw(), &v);
    assert!(MachineConfig::parse(br#"{"schema_version":7}"#).is_err());
    Ok(())
}
#[test]
fn context_versions_prevent_header_injection() -> TestResult {
    for version in ["1.0.0\ninjected", "01.0.0", "1.0.0+build", "1.0.0-01"] {
        let mut v = lock_value(6);
        set(&mut v, "/members/0/version", json!(version))?;
        assert!(ContextLock::parse(&bytes(&v)?).is_err());
    }
    Ok(())
}
proptest::proptest! {
    #[test]
    fn arbitrary_strings_and_safe_integers_ccj_roundtrip(s in ".{0,200}", n in -9_007_199_254_740_991i64..=9_007_199_254_740_991i64) {
        let value = json!({"text":s,"number":n});
        let encoded = json_ccj::canonical(&value);
        proptest::prop_assert!(encoded.is_ok());
        if let Ok(encoded) = encoded { proptest::prop_assert_eq!(json_ccj::parse(&encoded),Ok(value)); }
    }
    #[test]
    fn arbitrary_bounded_query_input_never_panics(s in ".{0,512}") { let _ = agentquery::parse(&s); }
}
#[test]
fn openssh_generated_signature_interoperates_with_native_verifier() -> TestResult {
    let key = parse_public_key(include_str!("fixtures/openssh-key.pub").trim())?;
    SshSig::parse_armor(include_str!("fixtures/openssh-message.sig"))?.verify(
        include_bytes!("fixtures/openssh-message.txt"),
        "git",
        &[key],
    )?;
    Ok(())
}
#[test]
fn v6_skill_evidence_hash_identity_and_declaration_are_bound() -> TestResult {
    let declaration = json!({"schema_version":3,"commands":{},"capabilities":{}});
    let manifest = json!({"schema":"curator.skill-integrity/1","name":"guide","source":"github.com/example-org/guide","commit":"b".repeat(40),"directory":"skills/guide","state_sha256":"","manifest_kind":"agent-skill","declaration_path":"agent-skill.json","declaration":declaration,"declaration_sha256":format!("sha256:{}",json_ccj::sha256_hex(&bytes(&declaration)?)),"hash_version":2,"content_sha256":format!("sha256:{}","c".repeat(64)),"files":[{"path":"SKILL.md","size":4,"executable":false,"sha256":format!("sha256:{}",json_ccj::sha256_hex(b"text"))}]});
    let evidence = json!({"manifest":manifest,"manifest_sha256":format!("sha256:{}",json_ccj::sha256_hex(&bytes(&manifest)?))});
    let mut lock = lock_value(6);
    lock.get_mut("members").and_then(Value::as_array_mut).ok_or(WireError::InvalidKnobValue)?.push(json!({"kind":"skill","name":"guide","source":"github.com/example-org/guide","commit":"b".repeat(40),"directory":"skills/guide","weight":0,"required_by":["root"],"overlay":false}));
    set(&mut lock, "/skill_integrity", json!([evidence]))?;
    ContextLock::parse(&bytes(&lock)?)?;
    // Claim: the optional `allow_exec` provenance bool keeps v6 locks readable; a non-bool is refused.
    for (flag, readable) in [(json!(true), true), (json!("yes"), false)] {
        let mut m = manifest.clone();
        m.as_object_mut().ok_or(WireError::InvalidKnobValue)?.insert("allow_exec".into(), flag);
        let mut l = lock.clone();
        set(&mut l, "/skill_integrity", json!([{"manifest":m,"manifest_sha256":format!("sha256:{}",json_ccj::sha256_hex(&bytes(&m)?))}]))?;
        assert_eq!(ContextLock::parse(&bytes(&l)?).is_ok(), readable);
    }
    set(
        &mut lock,
        "/skill_integrity/0/manifest/files/0/size",
        json!(5),
    )?;
    assert_eq!(ContextLock::parse(&bytes(&lock)?), Err(WireError::LockDigestMismatch));
    Ok(())
}
#[test]
fn home_plan_probe_optional_fields_and_null_go_arrays() -> TestResult {
    HomePlanResult::parse(&bytes(
        &json!({"protocol":"runtime-provider/v1","harness":"codex_cli","op":"release_probe","result":{"executable":"codex","timeout_ms":5000}}),
    )?)?;
    let v = json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":"codex","argv":null,"env":null});
    assert_eq!(serde_json::to_value(LaunchCompileResult::parse(&bytes(&v)?)?)?, v);
    Ok(())
}

#[test]
fn review_tag_binding_duplicates_and_commit_signature_algorithm() -> TestResult {
    let target = "a".repeat(40);
    let payload = format!("object {target}\ntype commit\ntag v1\ntagger Example\n\nrelease\n");
    let (armor, _) = signed(payload.as_bytes(), "git", "sha512", false)?;
    let tag = format!("{payload}{armor}");
    extract_git_tag_signed_payload_for_tag(tag.as_bytes(), "v1", &target)?;
    assert!(extract_git_tag_signed_payload_for_tag(tag.as_bytes(), "v2", &target).is_err());
    for (old, new) in [
        ("tag v1", "tag v1\ntag v1"),
        ("tagger Example", "tagger Example\ntagger Example"),
    ] {
        let duplicate = tag.replace(old, new);
        assert!(extract_git_tag_signed_payload_and_target(duplicate.as_bytes(), &target).is_err());
    }
    for size in [40, 64] {
        for header in ["gpgsig", "gpgsig-sha256"] {
            let tree = format!("tree {}\n", "a".repeat(size));
            let body = "author Example\ncommitter Example\n\nmessage\n";
            let (armor, _) = signed(format!("{tree}{body}").as_bytes(), "git", "sha512", false)?;
            let sig = armor
                .lines()
                .enumerate()
                .map(|(i, l)| {
                    if i == 0 {
                        format!("{header} {l}\n")
                    } else {
                        format!(" {l}\n")
                    }
                })
                .collect::<String>();
            assert_eq!(
                extract_git_commit_signed_payload(format!("{tree}{sig}{body}").as_bytes()).is_ok(),
                (size == 40) == (header == "gpgsig")
            );
        }
    }
    Ok(())
}
#[test]
fn review_security_key_requires_presence_and_optional_verification() -> TestResult {
    let signer = SigningKey::from_bytes(&[42; 32]);
    let blob = key_blob(&signer.verifying_key().to_bytes(), true)?;
    let key = parse_public_key(&format!("sk-ssh-ed25519@openssh.com {}", STANDARD.encode(&blob)))?;
    for flags in [0u8, 1, 5] {
        let mut data = Sha256::digest(b"ssh:example").to_vec();
        data.push(flags);
        data.extend(7u32.to_be_bytes());
        data.extend(Sha256::digest(signed_data_blob(b"message", "git", "sha256")?));
        let armor = armor(&blob, "git", "sha256", &signer.sign(&data).to_bytes(), true)?;
        let mut raw = STANDARD.decode(armor.lines().nth(1).ok_or("missing armor")?)?;
        let offset = raw.len().checked_sub(5).ok_or("missing flags")?;
        *raw.get_mut(offset).ok_or("missing flags")? = flags;
        let sig = SshSig::parse_binary(&raw)?;
        assert_eq!(sig.verify(b"message", "git", std::slice::from_ref(&key)).is_ok(), flags != 0);
        assert_eq!(
            sig.verify_with_user_verification(b"message", "git", std::slice::from_ref(&key), true)
                .is_ok(),
            flags == 5
        );
    }
    Ok(())
}
#[test]
fn review_extensions_and_schema_one_reject_invalid_carriers() -> TestResult {
    for field in ["environments", "security_posture"] {
        let mut v = json!({"schema_version":1,"skills_root":"/tmp/skills","projects":{}});
        v.as_object_mut().ok_or("object")?.insert(
            field.into(),
            if field == "environments" {
                json!({})
            } else {
                json!("permissive")
            },
        );
        assert_eq!(machine!(&v), Err(WireError::UnsupportedSchemaVersion));
        v.as_object_mut()
            .ok_or("object")?
            .insert(field.into(), Value::Null);
        assert_eq!(machine!(&v), Err(WireError::UnsupportedSchemaVersion));
    }
    for extensions in [
        json!({"proxy":{"profile":""}}),
        json!({"proxy":{"profile":" x"}}),
        json!({"proxy":{"profile":"x\n"}}),
        json!({"proxy":{"profile":"x".repeat(4097)}}),
        json!({"claude_auth":{"type":"oauth","store":{"type":"file","path":"/tmp/../x"}}}),
        json!({"claude_auth":{"type":"oauth","store":{"type":"file","path":"/tmp//x"}}}),
        json!({"claude_auth":{"type":"oauth","store":{"type":"keychain","service":"","account":"x"}}}),
        json!({"claude_auth":{"type":"oauth","store":{"type":"keychain","service":"x","account":"x\n"}}}),
    ] {
        let v = json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{},"extensions":extensions});
        assert!(machine!(&v).is_err());
    }
    for (endpoint, valid) in [
        ("https:///../x", false),
        ("https://example..net/x", false),
        ("https://example-.net/x", false),
        ("https://example.net:0/x", false),
        ("https://example.net:65536", false),
        ("https://example.net:", false),
        ("https://example.net/./x", false),
        ("https://example.net/%2e%2e/x", false),
        ("https://example.net/%00", false),
        ("https://example.net:443/x", true),
        ("https://[::1]:443/x", true),
    ] {
        let v = json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{},"extensions":{"grant_service":{"endpoint":endpoint}}});
        assert_eq!(machine!(&v).is_ok(), valid, "{endpoint}");
    }
    Ok(())
}
#[test]
fn review_network_manifest_and_provider_output_boundaries() -> TestResult {
    SourceId::parse("example.net/a/b")?;
    assert!(SourceId::parse_network_uri("example.net/a/b").is_err());
    for git in [
        "example.net/a/b",
        "https://example.net/a/b",
        "git@example.net:a/b",
    ] {
        let manifest = json!({"schema_version":5,"name":"example","version":"1.0.0","requires":{"skills":{"helper":{"git":git,"tag":"v1"}}}});
        assert_eq!(ContextManifest::parse(&bytes(&manifest)?).is_ok(), git.contains(':'));
    }
    for overlay in [
        json!({"argv":["bad\u{0}"]}),
        json!({"env":["missing_equals"]}),
        json!({"env":["1KEY=x"]}),
        json!({"env":["A-B=x"]}),
        json!({"env":["OK=x\u{0}"]}),
        json!({"home":"relative"}),
        json!({"env_overlay":{"BAD=KEY":"x"}}),
    ] {
        let mut v = json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":"codex"});
        v.as_object_mut()
            .ok_or("object")?
            .extend(overlay.as_object().ok_or("object")?.clone());
        assert!(LaunchCompileResult::parse(&bytes(&v)?).is_err());
    }
    for key in [
        "DYLD_INSERT_LIBRARIES",
        "LD_PRELOAD",
        "HALIGWARD_RUNTIME_PROVIDER",
        "ARCHON_HOME",
        "CURATOR_CONFIG",
    ] {
        for field in ["env", "env_overlay"] {
            let mut v =
                json!({"protocol":"runtime-provider/v1","system":"codex_cli","binary":"codex"});
            v.as_object_mut().ok_or("object")?.insert(
                field.into(),
                if field == "env" {
                    json!([format!("{key}=x")])
                } else {
                    json!({key:"x"})
                },
            );
            assert!(LaunchCompileResult::parse(&bytes(&v)?).is_err(), "{field} {key}");
        }
    }
    Ok(())
}
#[test]
fn review_invalid_json_projection_csv_and_frontmatter() -> TestResult {
    for input in ["", "nul", "banana"] {
        assert_eq!(json_ccj::parse(input.as_bytes()), Err(WireError::InvalidJson));
    }
    use agentquery::{OutputFormat::Compact, render_output_fields};
    assert_eq!(render_output_fields(&json!([{"secret":1}]), Compact, &["typo".into()]), Err(WireError::UnknownField));
    assert_eq!(render_output_fields(&json!([{"a,b":1}]), Compact, &[])?, "\"a,b\"\n1\n");
    assert_eq!(render_output_fields(&json!({"a,b":1}), Compact, &[])?, "\"a,b\":1\n");
    for yaml in [
        "name: example\ndescription:\n  first\n  second",
        "name: example # comment\ndescription: text # comment\nallowed-tools:\n- tool",
        "name: example\ndescription: \"text # preserved\" # removed",
        "name: rust-testing-tools\ndescription: Verify Rust lanes.\ntriggers:\n  - rust testing\n  - cargo nextest",
        "name: scoped-skill\ndescription: Valid metadata keys.\nversion: 1.0.0\ntools:\n  - cargo\nglobs:\n  - \"*.rs\"",
    ] {
        assert_eq!(quick_validate(format!("---\n{yaml}\n---\n").as_bytes()), QuickValidateExit::Valid, "{yaml}");
    }
    assert_eq!(quick_validate(b"---\nname: example\ndescription: text\nextra: yes\n---\n"), QuickValidateExit::Invalid);
    Ok(())
}
fn compose_lock(deep_required_by: &[&str]) -> Result<ContextLock, Box<dyn std::error::Error>> {
    let member = |name: &str, weight: i64, by: &[&str], overlay: bool| {
        json!({"kind":"context","name":name,"version":"1.0.0","state_sha256":"a".repeat(64),"weight":weight,"required_by":by,"overlay":overlay})
    };
    let mut v = lock_value(6);
    set(
        &mut v,
        "/members",
        json!([
            member("base", 5, &["root"], false),
            member("deep", 1, deep_required_by, false),
            member("over", 3, &["root"], true),
            member("root", 0, &[], false)
        ]),
    )?;
    Ok(ContextLock::parse(&bytes(&v)?)?)
}
fn module(path: &str, class: &str, environments: &[&str], text: &str) -> ContextModule {
    ContextModule {
        path: path.into(),
        class: class.into(),
        environments: environments.iter().map(|e| (*e).to_owned()).collect(),
        bytes: text.as_bytes().to_vec(),
    }
}
fn compose_packages() -> BTreeMap<String, ContextPackage> {
    let pkg = |modules| ContextPackage { has_context: true, modules };
    BTreeMap::from([
        ("root".to_owned(), pkg(vec![module("root.md", "", &[], "R\n"), module("root-system.md", "system", &[], "RS\n")])),
        ("deep".to_owned(), pkg(vec![module("deep.md", "root", &["codex_cli"], "D\n"), module("deep-system.md", "system", &["claude_code"], "DS\n")])),
        ("over".to_owned(), pkg(vec![module("over-system.md", "system", &[], "OS\n")])),
        ("base".to_owned(), pkg(vec![module("b2.md", "", &[], "B2\n"), module("b1.md", "", &["claude_code"], "B1\n")])),
    ])
}
// Claim: module bytes follow Go `ValidateModuleBytes` exactly, including the single-LF boundary.
#[test]
fn module_bytes_follow_go_validate_module_bytes() {
    for ok in [&b"a\n"[..], b"\n", b"x\ny\n", "\u{e9}\n".as_bytes()] {
        assert_eq!(validate_module_bytes(ok), Ok(()), "{ok:?}");
    }
    for bad in [&b""[..], b"a", b"a\n\n", b"\n\n", b"a\r\n", b"a\rb\n", &[0xff, b'\n']] {
        assert_eq!(validate_module_bytes(bad), Err(WireError::InvalidKnobValue), "{bad:?}");
    }
}
// Claim: chapter parts are the Go `ChapterPart` bytes, prerelease versions included.
#[test]
fn chapter_part_matches_go_bytes() -> TestResult {
    let lock = compose_lock(&["base"])?;
    let member = lock.members.first().ok_or("member")?;
    assert_eq!(chapter_part(member), b"---\n\n## Context: base 1.0.0\n");
    let pre = LockMember { version: "2.0.0-rc.1".into(), ..member.clone() };
    assert_eq!(chapter_part(&pre), b"---\n\n## Context: base 2.0.0-rc.1\n");
    Ok(())
}
// Claim: `applicable_modules` filters by class (empty means root) and exact harness ids, keeping
// manifest order; an alias spelling selects nothing, as in Go `Applies`.
#[test]
fn applicable_modules_filter_class_and_exact_harness_ids() {
    let packages = compose_packages();
    let paths = |name: &str, class: &str, h: Harness| {
        packages.get(name).map(|p| applicable_modules(p, class, h).iter().map(|m| m.path.clone()).collect::<Vec<_>>()).unwrap_or_default()
    };
    assert_eq!(paths("base", "root", Harness::ClaudeCode), ["b2.md", "b1.md"]);
    assert_eq!(paths("base", "", Harness::CodexCli), ["b2.md"]);
    assert_eq!(paths("root", "system", Harness::KimiCode), ["root-system.md"]);
    assert_eq!(paths("deep", "root", Harness::ClaudeCode), Vec::<String>::new());
    assert_eq!(paths("deep", "system", Harness::ClaudeCode), ["deep-system.md"]);
    let alias = ContextPackage { has_context: true, modules: vec![module("a.md", "", &["codex"], "A\n")] };
    assert!(applicable_modules(&alias, "root", Harness::CodexCli).is_empty());
}
// Claim: the monolithic render is header + per-member chapter + selected root modules joined by
// one LF; members without selected root modules and every system module contribute no bytes,
// and the bytes differ per harness.
#[test]
fn monolithic_render_matches_go_join_per_harness() -> TestResult {
    let lock = compose_lock(&["base"])?;
    let hash = lock.hash()?;
    let header = render_root_context_v2(&lock, &hash, &Precedence::default())?;
    let render = |h| render_monolithic_for_harness(&lock, &hash, &Precedence::default(), h, &compose_packages());
    let claude = format!("{header}\n---\n\n## Context: root 1.0.0\n\nR\n\n---\n\n## Context: base 1.0.0\n\nB2\n\nB1\n");
    let codex = format!("{header}\n---\n\n## Context: root 1.0.0\n\nR\n\n---\n\n## Context: deep 1.0.0\n\nD\n\n---\n\n## Context: base 1.0.0\n\nB2\n");
    assert_eq!(render(Harness::ClaudeCode)?, Some(claude.into_bytes()));
    assert_eq!(render(Harness::CodexCli)?, Some(codex.into_bytes()));
    let lower = Precedence { winner: "lower-weight".into(), placement: "winner-last".into() };
    let reversed = render_monolithic_for_harness(&lock, &hash, &lower, Harness::KimiCode, &compose_packages())?.ok_or("document")?;
    let tail = "\n---\n\n## Context: base 1.0.0\n\nB2\n\n---\n\n## Context: root 1.0.0\n\nR\n";
    assert!(String::from_utf8(reversed)?.ends_with(tail));
    Ok(())
}
// Claim: an umbrella root writes no document; a missing package closes; a wrong lock hash and
// invalid bytes of a selected module refuse, while invalid bytes of an unselected module do not.
#[test]
fn monolithic_render_refusals_and_no_document() -> TestResult {
    let lock = compose_lock(&["base"])?;
    let (hash, prec) = (lock.hash()?, Precedence::default());
    let mut packages = compose_packages();
    packages.insert("root".into(), ContextPackage::default());
    assert_eq!(render_monolithic_for_harness(&lock, &hash, &prec, Harness::ClaudeCode, &packages)?, None);
    for missing in ["root", "deep"] {
        let mut packages = compose_packages();
        packages.remove(missing);
        assert_eq!(render_monolithic_for_harness(&lock, &hash, &prec, Harness::ClaudeCode, &packages), Err(WireError::EvidenceUnavailable));
    }
    let wrong = format!("sha256:{}", "0".repeat(64));
    assert_eq!(render_monolithic_for_harness(&lock, &wrong, &prec, Harness::ClaudeCode, &compose_packages()), Err(WireError::LockDigestMismatch));
    let mut packages = compose_packages();
    if let Some(base) = packages.get_mut("base").and_then(|p| p.modules.get_mut(1)) {
        base.bytes = b"B1\r\n".to_vec();
    }
    assert_eq!(render_monolithic_for_harness(&lock, &hash, &prec, Harness::ClaudeCode, &packages), Err(WireError::InvalidKnobValue));
    assert!(render_monolithic_for_harness(&lock, &hash, &prec, Harness::CodexCli, &packages)?.is_some());
    Ok(())
}
// Claim: E2 admission matches Go `ClassifySystemModules`: only applicable system modules of
// transitive, unwaived members are dropped (drop), refused (error) or admitted (allow); the root,
// overlays and their direct requirements are never reported.
#[test]
fn transitive_system_modules_drop_error_allow_and_waivers() -> TestResult {
    let (lock, prec, packages) = (compose_lock(&["base"])?, Precedence::default(), compose_packages());
    let check = |h, policy| check_system_modules(&lock, &prec, h, &packages, policy);
    let dropped = vec![("deep".to_owned(), "deep-system.md".to_owned())];
    assert_eq!(check(Harness::ClaudeCode, TransitiveSystemPolicy::Drop)?, dropped);
    assert_eq!(check(Harness::ClaudeCode, TransitiveSystemPolicy::Error), Err(WireError::InvalidKnobValue));
    assert_eq!(check(Harness::ClaudeCode, TransitiveSystemPolicy::Allow)?, Vec::new());
    assert_eq!(check(Harness::CodexCli, TransitiveSystemPolicy::Error)?, Vec::new());
    let waived = |name: &str| std::collections::BTreeSet::from([name.to_owned()]);
    let with = |w| check_system_modules_with_waivers(&lock, &prec, Harness::ClaudeCode, &packages, TransitiveSystemPolicy::Error, &w);
    assert_eq!(with(waived("deep"))?, Vec::new());
    assert_eq!(with(waived("base")), Err(WireError::InvalidKnobValue));
    for direct in [&["root"][..], &["over"]] {
        let lock = compose_lock(direct)?;
        assert_eq!(check_system_modules(&lock, &prec, Harness::ClaudeCode, &packages, TransitiveSystemPolicy::Error)?, Vec::new());
    }
    let mut partial = compose_packages();
    partial.remove("over");
    assert_eq!(check_system_modules(&lock, &prec, Harness::ClaudeCode, &partial, TransitiveSystemPolicy::Drop), Err(WireError::EvidenceUnavailable));
    Ok(())
}
// Claim: the policy reader accepts exactly Go's `drop`/`error` with the posture default, refuses
// `allow` and per-profile objects in both the reader and config validation, and reads waivers.
#[test]
fn transitive_policy_reads_go_config_spellings() -> TestResult {
    let cfg = |env: Value, posture: &str| json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{},"security_posture":posture,"environments":env});
    assert_eq!(TransitiveSystemPolicy::from_config(&cfg(json!({}), "permissive"))?, TransitiveSystemPolicy::Drop);
    assert_eq!(TransitiveSystemPolicy::from_config(&cfg(json!({}), "hardened"))?, TransitiveSystemPolicy::Error);
    for (spelling, want) in [("drop", TransitiveSystemPolicy::Drop), ("error", TransitiveSystemPolicy::Error)] {
        let v = cfg(json!({"transitive_system_modules":spelling}), "hardened");
        assert_eq!(TransitiveSystemPolicy::from_config(&v)?, want);
        machine!(&v)?;
    }
    for bad in [json!("allow"), json!("Drop"), json!({"team.prod":"error"}), Value::Null] {
        let v = cfg(json!({"transitive_system_modules":bad}), "permissive");
        assert_eq!(TransitiveSystemPolicy::from_config(&v), Err(WireError::InvalidKnobValue));
        assert!(machine!(&v).is_err(), "{bad}");
    }
    let v = cfg(json!({"system_module_waivers":[{"package":"deep","reason":"reviewed"}]}), "permissive");
    machine!(&v)?;
    assert_eq!(system_module_waivers(&v), std::collections::BTreeSet::from(["deep".to_owned()]));
    Ok(())
}
// Claim: a declared module selector is non-empty and unique (Go `identifierList(raw, true)`), and
// `from_manifest` keeps manifest order, defaults the class and closes on missing module bytes.
#[test]
fn manifest_modules_feed_compose_packages() -> TestResult {
    let manifest = |modules: Value| json!({"schema_version":1,"name":"base","version":"1.0.0","context":{"modules":modules}});
    for bad in [json!([]), json!(["codex_cli", "codex_cli"])] {
        let v = manifest(json!([{"path":"a.md","environments":bad}]));
        assert_eq!(ContextManifest::parse(&bytes(&v)?), Err(WireError::InvalidKnobValue));
    }
    let v = manifest(json!([{"path":"z.md","environments":["codex_cli"]},{"path":"a.md","class":"system"}]));
    let m = ContextManifest::parse(&bytes(&v)?)?;
    let pkg = ContextPackage::from_manifest(&m, |p| Some(format!("{p}\n").into_bytes()))?;
    assert_eq!(pkg, ContextPackage { has_context: true, modules: vec![module("z.md", "root", &["codex_cli"], "z.md\n"), module("a.md", "system", &[], "a.md\n")] });
    assert_eq!(ContextPackage::from_manifest(&m, |_| None), Err(WireError::EvidenceUnavailable));
    let umbrella = ContextManifest::parse(br#"{"schema_version":1,"name":"base","version":"1.0.0"}"#)?;
    assert_eq!(ContextPackage::from_manifest(&umbrella, |_| None)?, ContextPackage::default());
    Ok(())
}
// Claim: the managed-home marker writer prefers v3, or v7 for a Codex seed home; v7 stays readable.
#[test]
fn marker_writer_prefers_v3_or_v7() {
    assert_eq!(preferred_marker_version(false), 3);
    assert_eq!(preferred_marker_version(true), 7);
}
// Claim: unwired config knobs fail closed when active, while their empty or null legacy carriers
// (and an empty `projects`) stay readable.
#[test]
fn unwired_config_knobs_fail_closed_when_active() -> TestResult {
    let base = || json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{}});
    let with = |key: &str, value: Value| {
        let mut v = base();
        let (head, value) = match key.split_once('/') {
            Some((head, tail)) => (head, json!({ tail: value })),
            None => (key, value),
        };
        if let Some(o) = v.as_object_mut() {
            o.insert(head.into(), value);
        }
        v
    };
    for (key, active, idle) in [
        ("audit_registries", json!([{"name":"x","url":"https://registry.example.net"}]), vec![json!([]), Value::Null]),
        ("disable_builtin_registries", json!(true), vec![json!(false)]),
        ("audit/source_policy", json!({"default_class":"public"}), vec![json!({}), Value::Null]),
        ("execution", json!({"mode":"provider"}), vec![json!({}), Value::Null]),
        ("script_diagnostics_dir", json!("/tmp/diagnostics"), vec![json!(""), Value::Null]),
        ("projects", json!({"example":{"path":"/tmp/project"}}), vec![json!({})]),
    ] {
        assert_eq!(MachineConfig::parse(&bytes(&with(key, active))?), Err(WireError::InvalidKnobValue), "{key}");
        for idle in idle {
            MachineConfig::parse(&bytes(&with(key, idle))?)?;
        }
    }
    let system = json!({"schema_version":12,"disable_builtin_registries":true});
    assert_eq!(SystemConfig::parse(&bytes(&system)?), Err(WireError::InvalidKnobValue));
    SystemConfig::parse(&bytes(&json!({"schema_version":12,"audit_registries":[],"locked":["audit_registries"]}))?)?;
    Ok(())
}
// Claim: `audit.revocations` follows the Go schema (`[sha256:]<64 hex>` or `source:<pattern>`) and
// the live-shaped audit, build and extension sections still load next to it.
#[test]
fn audit_revocations_follow_go_schema() -> TestResult {
    let cfg = |revocations: Value| json!({"schema_version":7,"skills_root":"/tmp/skills","projects":{},"audit":{"enabled":true,"mode":"strict","backends":{},"grants":[],"revocations":revocations},"build_ssh":{"git.example.net":{"agent":true}},"build_https":{"git.example.net":{"token_env":"EXAMPLE_TOKEN"}},"script_interpreters":{"sh-v1":"/bin/sh"},"extensions":{"proxy":{"profile":"example"}}});
    let ok = [format!("sha256:{}", "a".repeat(64)), "AB".repeat(32), "source:github.com/example-org/*".into(), "source: x".into()];
    let v = cfg(json!(ok));
    assert_eq!(machine!(&v)?.raw(), &v);
    for bad in [json!("sha256:abc"), json!("source:"), json!("source:   "), json!(format!("md5:{}", "a".repeat(64))), json!("a".repeat(65)), json!("g".repeat(64)), json!(1)] {
        assert_eq!(MachineConfig::parse(&bytes(&cfg(json!([bad.clone()])))?), Err(WireError::InvalidKnobValue), "{bad}");
    }
    Ok(())
}
// Claim: a legacy `"commands": []` declares no commands (top level, runtime.json and dependency
// commands), while non-empty or non-object command carriers stay refused and consumer
// requirement `commands: []` keeps its refusal.
#[test]
fn legacy_empty_commands_array_declares_nothing() -> TestResult {
    let caps = json!({"network":"none","filesystem":"repo","exec":"none","secrets":"none","env_read":"none"});
    for v in [
        json!({"schema_version":1,"commands":[]}),
        json!({"schema_version":2,"commands":[],"dependencies":{"commands":[]}}),
        json!({"schema_version":3,"commands":[],"capabilities":caps}),
    ] {
        let spec = SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&v)?)?;
        assert!(spec.commands.is_empty() && spec.dependency_commands.is_empty() && spec.withheld.is_empty());
        SkillManifest::parse(&bytes(&v)?)?;
    }
    assert!(SkillRuntimeSpec::parse(ManifestSource::RuntimeJson, br#"{"commands":[]}"#)?.commands.is_empty());
    for bad in [json!(["run"]), json!([{}]), json!("run"), json!(true)] {
        let v = json!({"schema_version":2,"commands":bad});
        assert_eq!(SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&v)?), Err(WireError::InvalidKnobValue), "{bad}");
        let deps = json!({"schema_version":2,"dependencies":{"commands":bad}});
        assert_eq!(SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&deps)?), Err(WireError::InvalidKnobValue), "{bad}");
    }
    assert_eq!(SkillRequirement::parse(&json!({"mode":"runtime","commands":[]})), Err(WireError::InvalidKnobValue));
    let declared = json!({"schema_version":2,"commands":{"run":{"type":"system","command":"run"}}});
    assert_eq!(SkillRuntimeSpec::parse(ManifestSource::AgentSkill, &bytes(&declared)?)?.commands.len(), 1);
    Ok(())
}

#[test]
fn operator_catalog_spans_roundtrip_and_empty_unlink() -> TestResult {
    use curator_wire::catalog_toml::*;
    let manual = r#"# operator
schema_version = 1
[[effort_scale]]
name = "custom#scale"
[vendors.example.models."manual"]
effort = { support = "none" } # retain
"#;
    let mut row = OperatorModelUpsert {
        vendor: "example".into(), id: "future.v2".into(), description: "text #1".into(),
        systems: vec!["codex".into(), "claude-code".into()], accepts: vec!["low".into(), "high".into()],
        recommended: Some("high".into()), context_window: Some(200000),
    };
    let text = upsert_operator_model(Some(manual), &row)?;
    assert!(text.starts_with(manual));
    assert_eq!(upsert_operator_model(Some(&text), &row)?, text);
    let multiline = text.replace(r#"["codex","claude-code"]"#, "[\n'codex', # first\n'claude-code' # last\n]");
    let edited = upsert_operator_model(Some(&multiline), &row)?;
    assert!(edited.contains("# first\n# last\n"));
    assert_eq!(upsert_operator_model(Some(&edited), &row)?, edited);
    assert!(parse_operator_models(&text)?.first().is_some_and(|r| r.has_effort_only && !r.has_systems));
    assert_eq!(remove_operator_model_full(&text, "example", "manual")?.as_deref(), Some(text.as_str()));
    let one = remove_operator_model_system(&text, "example", &row.id, "codex")?.ok_or("missing")?;
    assert_eq!(parse_operator_models(&one)?.last().ok_or("row")?.systems, ["claude-code"]);
    assert_eq!(remove_operator_model_full(&one, "example", &row.id)?.as_deref(), Some(manual));
    row.systems.truncate(1);
    row.context_window = None;
    let updated = upsert_operator_model(Some(&text), &row)?;
    assert!(updated.contains("context_window = 200000"));
    let plain = upsert_operator_model(None, &row)?;
    assert_eq!(remove_operator_model_system(&plain, "example", &row.id, "codex")?, None);
    for bad in ["", "schema_version = 2", "schema_version = 1\n[broken", "schema_version=1\nx=[1,,2]", "schema_version=1\n[vendors.openai]\n",
        "schema_version = 1\n[vendors.openai.models]\nfoo = { systems = [\"codex\"] }\n", "schema_version = 1\n[vendors.openai.models.\"x\".extra]\na = 1\n"] {
        assert!(upsert_operator_model(Some(bad), &row).is_err() && parse_operator_models(bad).is_err());
    }
    let nested = "schema_version = 1\n[vendors.moonshot]\n[vendors.moonshot.models.\"kimi-c\"]\ndescription = \"custom\"\nsystems = [\"kimi\"]\n[vendors.moonshot.models.\"kimi-c\".effort]\nsupport = \"none\"\n# keep\n";
    let parsed = parse_operator_models(nested)?;
    assert_eq!(parsed[0].effort_support.as_deref(), Some("none"));
    let updated_nested = upsert_operator_model(Some(nested), &OperatorModelUpsert {
        vendor: "moonshot".into(), id: "kimi-c".into(), description: "kimi-c".into(),
        systems: vec!["kimi".into()], accepts: vec!["low".into()], recommended: Some("low".into()), context_window: None,
    })?;
    assert!(!updated_nested.contains(".effort]") && updated_nested.contains("description = \"custom\"") && updated_nested.contains("# keep"));
    let removed_nested = remove_operator_model_full(nested, "moonshot", "kimi-c")?.ok_or("comment")?;
    assert!(!removed_nested.contains("vendors.moonshot") && !removed_nested.contains("kimi-c") && removed_nested.contains("# keep"));
    assert_eq!(remove_operator_model_full(&nested.replace("# keep\n", ""), "moonshot", "kimi-c")?, None);
    assert!(upsert_operator_model(Some(&format!("schema_version=1\n#{}", "x".repeat(1_048_540))), &row).is_err());
    Ok(())
}
#[test]
fn model_vocabulary_provider_alias_and_complete_render_budget() -> TestResult {
    use agentquery::{OutputFormat::*, render_output_fields};
    assert_eq!(parse_provider_system("claude-code")?, Harness::ClaudeCode);
    assert!(Harness::parse("claude-code").is_err());
    for m in [json!({"id":"m","tiers":["mid","mid"]}), json!({"id":"m","reasoning":["high","high"]})] {
        assert!(curator_wire::config::validate_runtime(&json!({"allowed_models":[m]})).is_err());
    }
    curator_wire::config::validate_runtime(&json!({"allowed_models":[{"id":"m","reasoning":["none","high"]}]}))?;
    assert_eq!(render_output_fields(&json!([{"ok":true},{"path":"p"}]), Compact, &[])?, "ok,path\ntrue,\n,p\n");
    let large = json!([{"a":"a".repeat(530000)},{"b":"b".repeat(530000)}]);
    for format in [Json, Compact] { assert!(render_output_fields(&large, format, &[]).is_err()); }
    assert!(render_output_fields(&json!([{"v":"\"".repeat(530000)}]), Compact, &[]).is_err());
    Ok(())
}

#[test]
fn agent_context_runtime_compaction_and_zero_byte_prompt_parity() -> TestResult {
    use curator_wire::context::{CompactionPolicy, ContextPackage, render_monolithic_for_harness};

    // 1. Schema acceptance and closed compaction_policy() resolution.
    let base_doc = |extra: Value| -> Result<Value, Box<dyn std::error::Error>> {
        let mut v = json!({"schema_version":2,"name":"role-a","version":"1.0.0","context":{"modules":[{"path":"ROLE.md"}]}});
        if let (Some(o), Some(e)) = (v.as_object_mut(), extra.as_object()) { o.extend(e.clone()); }
        Ok(v)
    };
    let m_none = ContextManifest::parse(&bytes(&base_doc(json!({}))?)?)?;
    let m_empty = ContextManifest::parse(&bytes(&base_doc(json!({"runtime":{}}))?)?)?;
    let m_manual = ContextManifest::parse(&bytes(&base_doc(json!({"runtime":{"compaction":"manual"}}))?)?)?;
    let m_after = ContextManifest::parse(&bytes(&base_doc(json!({"runtime":{"compaction":"after_goal"}}))?)?)?;
    assert_eq!(m_none.compaction_policy(), CompactionPolicy::Manual);
    assert_eq!(m_empty.compaction_policy(), CompactionPolicy::Manual);
    assert_eq!(m_manual.compaction_policy(), CompactionPolicy::Manual);
    assert_eq!(m_after.compaction_policy(), CompactionPolicy::AfterGoal);

    // 2. Fail-closed rejections: v1 schema, null, wrong types, deferred values, unknown keys.
    for (extra, expected) in [
        (json!({"schema_version":1,"runtime":{"compaction":"manual"}}), WireError::UnknownField),
        (json!({"runtime":null}), WireError::InvalidKnobValue),
        (json!({"runtime":"after_goal"}), WireError::InvalidKnobValue),
        (json!({"runtime":{"compaction":null}}), WireError::InvalidKnobValue),
        (json!({"runtime":{"compaction":""}}), WireError::InvalidKnobValue),
        (json!({"runtime":{"compaction":"after_turns"}}), WireError::InvalidKnobValue),
        (json!({"runtime":{"compaction":"AFTER_GOAL"}}), WireError::InvalidKnobValue),
        (json!({"runtime":{"compaction":"manual","extra":1}}), WireError::UnknownField),
    ] {
        assert_eq!(ContextManifest::parse(&bytes(&base_doc(extra)?)?).map(drop), Err(expected));
    }

    // 3. Strictly 0 B emitted into compiled LLM prompt files across ALL 5 harnesses.
    let lock = ContextLock::parse(&bytes(&json!({
        "schema_version": 6, "hash_version": 2, "root": "role-a",
        "members": [{"kind":"context","name":"role-a","version":"1.0.0","state_sha256":"a".repeat(64),"weight":0,"overlay":false,"required_by":[]}],
        "precedence": {"winner":"higher-weight","placement":"winner-last"},
        "codex_settings": {}, "codex_settings_contributions": [], "skill_integrity": []
    }))?)?;
    let lock_hash = lock.hash()?;
    let prec = Precedence::default();
    let body = b"# Role Instructions\nDo work cleanly.\n".to_vec();
    for harness in [Harness::Antigravity, Harness::ClaudeCode, Harness::CodexCli, Harness::KimiCode, Harness::Pi] {
        let render = |m: &ContextManifest| -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let pkg = ContextPackage::from_manifest(m, |p| (p == "ROLE.md").then(|| body.clone()))?;
            let pkgs = BTreeMap::from([("role-a".to_owned(), pkg)]);
            Ok(render_monolithic_for_harness(&lock, &lock_hash, &prec, harness, &pkgs)?.ok_or("missing prompt")?)
        };
        let p_none = render(&m_none)?;
        let p_manual = render(&m_manual)?;
        let p_after = render(&m_after)?;
        assert_eq!(p_none, p_manual, "runtime=manual changed prompt on {harness:?}");
        assert_eq!(p_none, p_after, "runtime=after_goal changed prompt on {harness:?}");
        let text = String::from_utf8(p_after)?;
        assert!(!text.contains("after_goal") && !text.contains("compaction") && !text.contains("\"runtime\""));
    }
    Ok(())
}

#[test]
fn launch_spec_compaction_mixed_version_and_frozen_compile_result() -> TestResult {
    use curator_wire::context::CompactionPolicy;
    use curator_wire::providers_wire::{CompactionAction, LaunchCompaction, LaunchCompileResult};
    // 1. Old launch.json omits compaction; new variants (incl. prerelease+build, 64B limits, >4 KiB whitespace padding, exact 256 KiB cap) parse cleanly.
    let old = LaunchSpec::parse(br#"{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","backend":"native"}"#)?;
    assert_eq!(old.compaction, None);
    assert!(!String::from_utf8(json_ccj::canonical(&old)?)?.contains("compaction"));
    let native = LaunchSpec::parse(br#"{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","backend":"native","compaction":{"policy":"manual","action":"native_slash","adapter_id":"antigravity.native-slash.v1","verified_release":"1.5.21"}}"#)?;
    assert_eq!(native.compaction, Some(LaunchCompaction { policy: Some(CompactionPolicy::Manual), action: Some(CompactionAction::NativeSlash), adapter_id: Some("antigravity.native-slash.v1".into()), verified_release: Some("1.5.21".into()) }));
    let headless = LaunchSpec::parse(br#"{"version":"launch-spec/v1","seat":"lead","harness":"codex_cli","mode":"headless","compaction":{"policy":"after_goal","action":"session_rotate","adapter_id":"managed-headless.v1","verified_release":"v0.179.0-rc.1+build.4"}}"#)?;
    assert_eq!(headless.compaction.as_ref().and_then(|c| c.action), Some(CompactionAction::SessionRotate));
    let (ws, id64, rel64) = (" ".repeat(5000), format!("a{}", "b".repeat(63)), format!("1{}", "0".repeat(63)));
    let padded = format!(r#"{{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","backend":"native","compaction":{{{ws}"policy":"manual","action":"native_slash","adapter_id":"{id64}","verified_release":"{rel64}"{ws}}}}}"#);
    let exact_base = r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"manual"}}"#;
    let mut exact256 = exact_base.as_bytes().to_vec(); exact256.resize(262_144, b' ');
    for valid in [r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"after_goal"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"manual","action":"unsupported"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{}}"#, &padded] { LaunchSpec::parse(valid.as_bytes())?; }
    LaunchSpec::parse(&exact256)?; exact256.push(b' '); assert!(LaunchSpec::parse(&exact256).is_err(), "256 KiB + 1 must refuse");
    // 2. Object-only LaunchSpec & LaunchCompaction, string-only enums, duplicate/miscased enclosing keys, release grammar, headless delivery & 65B caps.
    let arr19 = br#"["launch-spec/v1","lead",null,"antigravity",null,null,null,null,null,null,null,null,null,null,null,null,null,{},{"policy":"manual"}]"#;
    LaunchSpec::parse(br#"{"version":"launch-spec/v1","seat":"lead","harness":"antigravity","ui":{},"compaction":{"policy":"manual"}}"#)?;
    assert!(LaunchSpec::parse(arr19).is_err() && serde_json::from_str::<CompactionPolicy>(r#"{"manual":null}"#).is_err() && serde_json::from_str::<CompactionAction>(r#"{"native_slash":null}"#).is_err());
    assert!(serde_json::from_str::<LaunchCompaction>("[]").is_err() && serde_json::from_str::<LaunchCompaction>(r#"["manual",null,null,null]"#).is_err());
    assert!(LaunchCompaction { policy: Some(CompactionPolicy::AfterGoal), action: Some(CompactionAction::SessionRotate), adapter_id: Some("m.v1".into()), verified_release: Some("0.179.0".into()) }.validate_for(Some("headless"), None, Some(""), false).is_err());
    let (id65, rel65) = (format!(r#"{{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{{"action":"native_slash","adapter_id":"{id64}x","verified_release":"1.0.0"}}}}"#), format!(r#"{{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{{"action":"native_slash","adapter_id":"a.v1","verified_release":"{rel64}0"}}}}"#));
    for bad in [
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":null}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":[]}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":["manual",null,null,null]}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":{"manual":null}}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":{"native_slash":null}}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"manual"},"compaction":{"policy":"after_goal"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","Compaction":{"policy":"manual"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":"after_goal"}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"command":"/compact"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"after_turns"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":null}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"adapter_id":""}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"unsupported","adapter_id":"a.v1"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"policy":"after_goal","verified_release":"1.0.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","verified_release":"1.0.0"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","adapter_id":"/compact","verified_release":"1.0.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"/compact"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"-1.0.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"1.0..2"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"Schematic"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","backend":"tmux","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.179.0"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","backend":"acp","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.179.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","backend":"native","interactive_delivery":"wait_only","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.179.0"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","compaction":{"action":"native_slash","adapter_id":"a.v1","verified_release":"0.179.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"interactive","backend":"native","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.179.0"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","interactive_delivery":"wait_only","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.179.0"}}"#,
        r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","interactive_delivery":"auto","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.179.0"}}"#, r#"{"version":"launch-spec/v1","seat":"s","harness":"codex_cli","mode":"headless","interactive_delivery":"","compaction":{"action":"session_rotate","adapter_id":"m.v1","verified_release":"0.179.0"}}"#, &id65, &rel65,
    ] { assert!(LaunchSpec::parse(bad.as_bytes()).is_err(), "expected refusal for {bad}"); }
    let plugins = curator_wire::PluginsConfig::from_config_value(&json!({"plugins":{"harnesses":{"example-cli":{"binary":"/usr/bin/true","sha256":"a".repeat(64)}}}}))?;
    assert!(LaunchSpec::parse_with_plugins(arr19, &plugins).is_err(), "parse_with_plugins must reject positional array");
    LaunchSpec::parse_with_plugins(br#"{"version":"launch-spec/v1","seat":"e1","harness":"example-cli","backend":"native","compaction":{"policy":"manual","action":"native_slash","adapter_id":"example-cli.v1","verified_release":"1.0.0"}}"#, &plugins)?;
    assert!(LaunchSpec::parse_with_plugins(br#"{"version":"launch-spec/v1","seat":"e1","harness":"example-cli","mode":"headless","compaction":{"policy":"after_goal","action":"session_rotate","adapter_id":"m.v1","verified_release":"1.0.0"}}"#, &plugins).is_err());
    assert!(LaunchCompileResult::parse(br#"{"protocol":"runtime-provider/v1","system":"antigravity","binary":"/usr/bin/true","argv":[],"env":[],"compaction":{"action":"native_slash"}}"#).is_err());
    Ok(())
}
