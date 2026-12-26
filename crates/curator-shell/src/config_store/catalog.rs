//! One lock, two independently durable files. Validate the visible intermediate state first.
use super::*;
use crate::{ShellError, providers::{ProviderCallError, ProviderFingerprint, ProviderRunner, TempCatalogOracle}};
use curator_wire::{catalog_toml::*, providers_wire::{CompiledModel, parse_provider_system}, WireError::InvalidKnobValue as Invalid};
use std::{collections::BTreeSet, fs};

#[derive(Debug, Clone)]
pub struct ModelEdit {
    pub harness: Harness, pub id: String, pub remove: bool, pub vendor: Option<String>,
    pub tiers: Option<Vec<String>>, pub reasoning: Vec<String>, pub recommended: Option<String>,
    pub notes: Option<String>, pub window: Option<u64>,
}
fn names(h: Harness) -> (&'static str, &'static str) {
    match h {
        Harness::CodexCli => ("codex", "openai"), Harness::ClaudeCode => ("claude-code", "anthropic"),
        Harness::Antigravity => ("antigravity", "google"), Harness::KimiCode => ("kimi", "moonshot"),
        Harness::Pi => ("pi", "local"),
    }
}
fn models(raw: &Value, h: Harness) -> &[Value] {
    raw.pointer(&format!("/runtimes/{}/allowed_models", h.canonical())).and_then(Value::as_array)
        .map(Vec::as_slice).unwrap_or_default()
}
fn model_effort_support(m: &CompiledModel) -> Option<&str> {
    m.effort.get("support").and_then(Value::as_str).or(m.effort.as_str()).or(m.effort_support.as_deref())
}
fn matches_compiled_id(m: &CompiledModel, id: &str) -> bool {
    m.id == id || m.alias_of == id || m.aliases.iter().any(|a| a == id)
}
fn cap_owns_any(cap: &CompiledCatalog, id: &str) -> bool {
    cap.compiled_models.iter().any(|m| matches_compiled_id(m, id))
        || cap.runtime_declarations.iter().flat_map(|r| &r.models).any(|m| matches_compiled_id(m, id))
}
fn compiled_for_system<'a>(cap: &'a CompiledCatalog, system: &str, id: &str) -> Option<&'a CompiledModel> {
    cap.compiled_models.iter().find(|r| r.id == id && r.systems.iter().any(|s| s == system))
        .or_else(|| cap.runtime_declarations.iter()
            .flat_map(|d| d.models.iter().map(move |r| (&d.system, r)))
            .find(|(ds, r)| r.id == id && (*ds == system || r.systems.iter().any(|s| s == system)))
            .map(|(_, r)| r))
}
fn state_compatible(raw: &Value, op_rows: &[OperatorModelRow], cap: Option<&CompiledCatalog>,
    affected: &BTreeSet<&str>, other: &Value, all_op_ids: &BTreeSet<&str>) -> bool {
    for h in crate::homes::CATALOG {
        if h == Harness::Pi { continue; }
        let sys = names(h).0;
        for m in models(raw, h) {
            let Some(id) = m.get("id").and_then(Value::as_str) else { return false; };
            let unchanged = models(other, h).contains(m);
            if !affected.contains(id) && unchanged { continue; }
            let efforts: Vec<&str> = m.get("reasoning").and_then(Value::as_array)
                .into_iter().flatten().filter_map(Value::as_str).collect();
            let req: Vec<&str> = efforts.iter().copied().filter(|e| *e != "none").collect();
            let has_none = efforts.contains(&"none");
            let op = op_rows.iter().find(|r| r.has_systems && r.systems.iter().any(|s| s == sys)
                && (r.id == id || r.aliases.iter().any(|a| a == id)));
            let compiled = cap.and_then(|c| compiled_for_system(c, sys, id));
            if let Some(op) = op {
                if compiled.is_some()
                    || cap.is_some_and(|c| cap_owns_any(c, &op.id) || op.aliases.iter().any(|a| cap_owns_any(c, a))) {
                    return false;
                }
                let support = op.effort_support.as_deref();
                if !req.is_empty() && (support != Some("required") || !req.iter().all(|e| op.effort_accepts.iter().any(|a| a == e))) {
                    return false;
                }
                if has_none && support == Some("required") { return false; }
            } else if let Some(c) = compiled {
                let support = model_effort_support(c);
                let canonical = if c.alias_of.is_empty() { c.id.as_str() } else { c.alias_of.as_str() };
                let in_family = |rid: &str| rid == canonical
                    || cap.is_some_and(|cat| cat.compiled_models.iter().any(|m|
                        m.vendor == c.vendor && m.id == rid && (m.id == canonical || m.alias_of == canonical)));
                let ext_ok = |e: &str| op_rows.iter().any(|r| r.has_effort_only && r.vendor == c.vendor
                    && in_family(&r.id) && r.effort_accepts.iter().any(|a| a == e));
                if !req.is_empty() && (support != Some("required")
                    || !req.iter().all(|e| c.vocabulary.iter().any(|v| v == e) || ext_ok(e))) {
                    return false;
                }
                if has_none && support == Some("required") { return false; }
            } else if cap.is_none() && unchanged && !all_op_ids.contains(id) {
                continue;
            } else {
                return false;
            }
        }
    }
    true
}
fn is_admission_code(code: &str) -> bool {
    matches!(code, "effort_not_in_vocabulary" | "effort_not_transportable" | "effort_missing"
        | "catalog_conflicting" | "model_not_supported" | "unknown_model")
}
fn map_probe_err(err: ProviderCallError) -> ShellError {
    match err {
        ProviderCallError::Domain(e) if is_admission_code(&e.code) => Invalid.into(),
        ProviderCallError::Domain(_) => ShellError::ProviderExecFailed,
        ProviderCallError::Shell(e) => e,
    }
}
fn probe_intermediate(compatible: bool, probes: &Probes<'_>, oracle: &TempCatalogOracle<'_>) -> Result<bool> {
    if !compatible { return Ok(false); }
    match probes.validate(oracle) {
        Ok(()) => Ok(true),
        Err(ProviderCallError::Domain(e)) if is_admission_code(&e.code) => Ok(false),
        Err(e) => Err(map_probe_err(e)),
    }
}
impl ModelEdit {
    pub(super) fn runtime(&self, loaded: &LoadedConfig) -> Result<(KnobAddress, Option<Value>)> {
        let a = KnobAddress::Runtime { harness: self.harness };
        let mut entry = at(&loaded.user_raw, &address_path(&a)).cloned();
        let mut list = models(loaded.effective.raw(), self.harness).to_vec();
        let matches = |v: &Value| v.get("id").and_then(Value::as_str) == Some(self.id.as_str());
        if self.id.is_empty() || self.id.chars().count() > 128 || self.id.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Invalid.into());
        }
        if self.remove {
            if !list.iter().any(matches) { return Ok((a, entry)); }
            list.retain(|m| !matches(m));
        } else {
            if self.reasoning.len() > 1 && self.reasoning.iter().any(|r| r == "none") { return Err(Invalid.into()); }
            let mut model = list.iter().find(|m| matches(m)).cloned().unwrap_or_else(|| json!({"id":self.id}));
            if let Some(t) = &self.tiers { put(&mut model, &segments(&["tiers"]), Some(json!(t)))?; }
            if let Some(n) = &self.notes { put(&mut model, &segments(&["notes"]), Some(json!(n)))?; }
            put(&mut model, &segments(&["reasoning"]), Some(json!(self.reasoning)))?;
            if let Some(m) = list.iter_mut().find(|m| matches(m)) { *m = model; } else { list.push(model); }
        }
        let raw = entry.get_or_insert_with(|| json!({}));
        let keep = !list.is_empty() || !models(&loaded.system_raw, self.harness).is_empty();
        put(raw, &segments(&["allowed_models"]), keep.then(|| json!(list)))?;
        Ok((a, entry.filter(|e| e.as_object().is_some_and(|o| !o.is_empty()))))
    }
}
fn read_catalog(store: &ConfigStore, loaded: &LoadedConfig) -> Result<Option<String>> {
    let home = &store.paths.home_dir;
    let legacy_present = ["catalog.toml", "runtimes.toml", "engines.toml"].iter().any(|name| {
        !matches!(fs::symlink_metadata(home.join(".haligward").join(name)), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    });
    let raw = store.paths.raw_home_dir.as_deref().unwrap_or(home);
    if store.paths.user_override().is_some() || !home.is_absolute()
        || std::env::var("HOME").ok().as_deref() != Some(path_text(raw)?)
        || loaded.source_path.as_ref().is_some_and(|p| *p != home.join(".curator/config.json"))
        || legacy_present {
        return Err(CoreError::PolicyPathUntrusted.into());
    }
    fs_safe::read_private_regular_file_bounded(&home.join(".curator/catalog.toml"), json_ccj::MAX_JSON_BYTES)?
        .map(|bytes| String::from_utf8(bytes).map_err(|_| Invalid.into())).transpose()
}
pub(super) struct Plan {
    runner: ProviderRunner, initial_provider: Option<ProviderFingerprint>, final_provider: Option<ProviderFingerprint>,
    cap: Option<CompiledCatalog>, old: Option<String>, pub new: Option<String>, catalog_first: bool,
}
impl Plan {
    pub fn catalog_changed(&self) -> bool { self.old != self.new }
    pub fn is_catalog_first(&self) -> bool { self.catalog_first }
    pub fn old_catalog(&self) -> Option<&str> { self.old.as_deref() }
    pub fn verify_replay_catalog(&self, starting: Option<&str>, edits: &[(ConfigOp, bool, bool)]) -> Result<()> {
        let mut next = starting.map(str::to_owned);
        for (op, ..) in edits {
            if let ConfigOp::Model(m) = op { next = m.update(next, self.cap.as_ref())?; }
        }
        if next != self.new { return Err(Invalid.into()); }
        Ok(())
    }
    pub fn check(&self, loaded: &LoadedConfig) -> Result<()> {
        if self.old != read_catalog(&self.runner.store, loaded)? || self.initial_provider != self.runner.fingerprint(loaded)? {
            return Err(CoreError::ConfigPreimageChanged.into());
        }
        Ok(())
    }
    pub fn publish(&self, loaded: &LoadedConfig, last: &EditOutcome) -> Result<()> {
        let path = &last.source_path;
        let catalog = path.with_file_name("catalog.toml");
        let bytes = json_ccj::canonical(&last.user_raw)?;
        self.runner.store.verify_preimages(loaded)?;
        self.check(loaded)?;
        let config_changed = loaded.user_raw != last.user_raw;
        let catalog_changed = self.new != self.old;
        if !config_changed && !catalog_changed {
            return fs_safe::sync_dir(path.parent().ok_or(Invalid)?).map_err(|_| ShellError::CatalogCommitIncomplete);
        }
        let config_write = || fs_safe::atomic_write_file_split(path, &bytes, 0o600);
        let catalog_write = || match &self.new {
            Some(s) => fs_safe::atomic_write_file_split(&catalog, s.as_bytes(), 0o600),
            None => fs_safe::remove_private_file_split(&catalog, &json_ccj::sha256_hex(self.old.as_ref().ok_or(Invalid)?.as_bytes())),
        };
        if !catalog_changed { return config_write(); }
        if !config_changed { return catalog_write(); }
        if self.catalog_first { catalog_write()?; } else { config_write()?; }
        let finish = || -> Result<()> {
            let current = self.runner.store.load_effective()?;
            let expected_provider = if self.catalog_first { &self.initial_provider } else { &self.final_provider };
            if expected_provider != &self.runner.fingerprint(&current)? { return Err(CoreError::ConfigPreimageChanged.into()); }
            if self.catalog_first {
                self.runner.store.verify_preimages(loaded)?;
                if read_catalog(&self.runner.store, &current)? != self.new { return Err(CoreError::ConfigPreimageChanged.into()); }
                config_write()
            } else {
                if current.user_raw != last.user_raw || current.effective != last.effective || read_catalog(&self.runner.store, &current)? != self.old {
                    return Err(CoreError::ConfigPreimageChanged.into());
                }
                catalog_write()
            }
        };
        finish().map_err(|_| ShellError::CatalogCommitIncomplete)
    }
    pub fn prepare(store: &ConfigStore, loaded: &LoadedConfig, last: &EditOutcome, edits: &[(ConfigOp, bool, bool)]) -> Result<Option<Self>> {
        let edits: Vec<_> = edits.iter().filter_map(|(op, ..)| match op { ConfigOp::Model(m) => Some(m), _ => None }).collect();
        if edits.is_empty() { return Ok(None); }
        let old = read_catalog(store, loaded)?;
        let original = rows(old.as_deref())?;
        let runner = ProviderRunner::new(store.clone());
        let initial_provider = runner.fingerprint(loaded)?;
        let candidate = LoadedConfig { effective: last.effective.clone(), user_raw: last.user_raw.clone(), ..loaded.clone() };
        let final_provider = runner.fingerprint(&candidate)?;
        let promoted = loaded.user_raw.get("security_posture").is_none()
            && loaded.system_raw.get("security_posture").is_none()
            && last.user_raw.get("security_posture").is_none()
            && loaded.user_raw.get("schema_version").and_then(Value::as_u64).is_some_and(|v| v < 2);
        let same_provider = match (&initial_provider, &final_provider) {
            (Some(a), Some(b)) => a.entry == b.entry && a.digest == b.digest && (a.posture == b.posture || promoted),
            (None, None) => true,
            _ => false,
        };
        if !same_provider { return Err(CoreError::ConfigPreimageChanged.into()); }
        let cap = initial_provider.as_ref().map(|p| -> Result<CompiledCatalog> {
            let v = TempCatalogOracle::new(&runner, &p.entry, None)?.capabilities()?;
            let catalog = v.get("model_catalog").ok_or(WireError::ProviderInvalidResponse)?;
            let cap: CompiledCatalog = serde_json::from_value(catalog.clone()).map_err(|_| WireError::ProviderInvalidResponse)?;
            if cap.schema_version != 1 { return Err(WireError::UnsupportedSchemaVersion.into()); }
            Ok(cap)
        }).transpose()?;
        let mut new = old.clone();
        for edit in &edits { new = edit.update(new, cap.as_ref())?; }
        let final_rows = rows(new.as_deref())?;
        let (before, after) = (loaded.effective.raw(), last.effective.raw());
        let mut affected: BTreeSet<&str> = edits.iter().filter(|e| e.harness != Harness::Pi).map(|e| e.id.as_str()).collect();
        for r in original.iter().filter(|r| r.has_systems) {
            let next = final_rows.iter().find(|n| n.vendor == r.vendor && n.id == r.id);
            if affected.contains(r.id.as_str()) { affected.extend(r.aliases.iter().map(String::as_str)); }
            for h in crate::homes::CATALOG {
                if h == Harness::Pi { continue; }
                if next.is_some_and(|n| n.systems.iter().any(|s| s == names(h).0)) { continue; }
                if next.is_some() && !r.systems.iter().any(|s| s == names(h).0) { continue; }
                if models(after, h).iter().filter_map(|m| m.get("id")?.as_str())
                    .any(|id| r.aliases.iter().any(|a| a == id)) { return Err(Invalid.into()); }
            }
        }
        let all_op_ids: BTreeSet<&str> = original.iter().chain(&final_rows)
            .flat_map(|r| std::iter::once(r.id.as_str()).chain(r.aliases.iter().map(String::as_str))).collect();
        if !state_compatible(after, &final_rows, cap.as_ref(), &affected, before, &all_op_ids) {
            return Err(Invalid.into());
        }
        let two_file = loaded.user_raw != last.user_raw && old != new;
        let cat_first_compat = !two_file || state_compatible(before, &final_rows, cap.as_ref(), &affected, after, &all_op_ids);
        let cfg_first_compat = !two_file || state_compatible(after, &original, cap.as_ref(), &affected, before, &all_op_ids);
        let mut catalog_first = cat_first_compat;
        if let (Some(p), Some(cap)) = (&initial_provider, &cap) {
            let baselines: Vec<Harness> = crate::homes::CATALOG.iter().copied()
                .filter(|h| edits.iter().any(|e| e.harness == *h) || models(before, *h) != models(after, *h))
                .collect();
            let non_pi_baselines: Vec<Harness> = baselines.iter().copied().filter(|h| *h != Harness::Pi).collect();
            let has_pi = baselines.contains(&Harness::Pi);
            let prior_baselines: Vec<Harness> = if non_pi_baselines.is_empty() {
                vec![cap.runtime_declarations.iter().find_map(|d| parse_provider_system(&d.system).ok()).unwrap_or(Harness::CodexCli)]
            } else {
                non_pi_baselines
            };
            let proposed = TempCatalogOracle::new(&runner, &p.entry, new.as_deref())?;
            let final_state = Probes::collect(after, before, &affected, cap, &final_rows)?;
            for h in &baselines { proposed.probe(*h, "", None).map_err(map_probe_err)?; }
            final_state.validate(&proposed).map_err(map_probe_err)?;
            if two_file {
                let before_on_proposed = Probes::collect(before, after, &affected, cap, &final_rows)?;
                catalog_first = probe_intermediate(cat_first_compat, &before_on_proposed, &proposed)?;
            }
            if old != new {
                let prior = TempCatalogOracle::new(&runner, &p.entry, old.as_deref())?;
                let mut prior_conflict: Option<Option<String>> = None;
                for h in &prior_baselines {
                    match prior.probe(*h, "", None) {
                        Ok(_) => {}
                        Err(ProviderCallError::Domain(e)) if e.code == "catalog_conflicting" => { prior_conflict = Some(e.subject); break; }
                        Err(e) => return Err(map_probe_err(e)),
                    }
                }
                if let Some(subject) = prior_conflict {
                    let subject = subject.ok_or(Invalid)?;
                    let mut repaired = old.clone();
                    let mut authenticated = false;
                    for r in original.iter().filter(|r| r.has_systems && cap.compiled_models.iter().any(|m| m.vendor == r.vendor && m.id == r.id)) {
                        if final_rows.iter().any(|n| n.vendor == r.vendor && n.id == r.id) { return Err(Invalid.into()); }
                        authenticated |= subject == r.id || subject == format!("{}/{}", r.vendor, r.id);
                        repaired = remove_operator_model_full(repaired.as_deref().ok_or(Invalid)?, &r.vendor, &r.id)?;
                    }
                    if !authenticated || !catalog_first { return Err(Invalid.into()); }
                    let rep_oracle = TempCatalogOracle::new(&runner, &p.entry, repaired.as_deref())?;
                    for h in &prior_baselines { rep_oracle.probe(*h, "", None).map_err(map_probe_err)?; }
                } else if two_file {
                    let pi_prior_ok = if has_pi {
                        match prior.probe(Harness::Pi, "", None) {
                            Ok(_) => true,
                            Err(ProviderCallError::Domain(e)) if is_admission_code(&e.code) => false,
                            Err(e) => return Err(map_probe_err(e)),
                        }
                    } else { true };
                    let after_on_prior = Probes::collect(after, before, &affected, cap, &original)?;
                    let config_first = pi_prior_ok && probe_intermediate(cfg_first_compat, &after_on_prior, &prior)?;
                    if !catalog_first && !config_first { return Err(Invalid.into()); }
                }
            }
        } else if two_file && !cat_first_compat && !cfg_first_compat {
            return Err(Invalid.into());
        }
        Ok(Some(Self { runner, initial_provider, final_provider, cap, old, new, catalog_first }))
    }
}
/// Expected launch identity and window belong to the catalog being probed.
struct Probe<'a> { harness: Harness, id: &'a str, launch_id: String, effort: Option<&'a str>, window: Option<u64> }
struct Probes<'a>(Vec<Probe<'a>>);
impl<'a> Probes<'a> {
    fn collect(raw: &'a Value, other: &Value, affected: &BTreeSet<&str>, cap: &CompiledCatalog,
        expected: &[OperatorModelRow]) -> Result<Self> {
        let mut probes = Vec::new();
        for h in crate::homes::CATALOG {
            if h == Harness::Pi { continue; }
            let sys = names(h).0;
            for m in models(raw, h) {
                let id = m.get("id").and_then(Value::as_str).ok_or(Invalid)?;
                if !affected.contains(id) && models(other, h).contains(m) { continue; }
                let efforts = m.get("reasoning").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
                let compiled_row = compiled_for_system(cap, sys, id);
                let op_row = expected.iter().find(|r| r.has_systems && r.systems.iter().any(|s| s == sys)
                    && (r.id == id || r.aliases.iter().any(|a| a == id)));
                let launch_id = compiled_row.and_then(|r| (!r.alias_of.is_empty()).then(|| r.alias_of.clone()))
                    .or_else(|| op_row.map(|r| r.id.clone())).unwrap_or_else(|| id.to_owned());
                let window = compiled_row.map(|r| r.context_window)
                    .or_else(|| op_row.and_then(|r| r.context_window)).filter(|n| *n > 0);
                for effort in efforts.iter().map(Value::as_str).chain(efforts.is_empty().then_some(None)) {
                    probes.push(Probe { harness: h, id, launch_id: launch_id.clone(), effort, window });
                }
            }
        }
        Ok(Self(probes))
    }
    fn validate(&self, oracle: &TempCatalogOracle<'_>) -> std::result::Result<(), ProviderCallError> {
        for Probe { harness, id, launch_id, effort, window } in &self.0 {
            let launch = oracle.probe(*harness, id, *effort)?;
            let argv = launch.argv.as_deref().unwrap_or_default();
            let mut ids = argv.iter().enumerate().filter_map(|(i, flag)| match flag.as_str() {
                "--model" | "-m" => argv.get(i + 1).map(String::as_str),
                flag => flag.strip_prefix("--model="),
            });
            let key = "CLAUDE_CODE_AUTO_COMPACT_WINDOW";
            let ov = launch.env_overlay.as_ref().and_then(|m| m.get(key)).map(String::as_str);
            let ev = launch.env.iter().flatten().rev().filter_map(|s| s.split_once('='))
                .find(|(k, _)| *k == key).map(|(_, v)| v);
            if ov.is_some() && ev.is_some() && ov != ev {
                return Err(ShellError::from(WireError::ProviderInvalidResponse).into());
            }
            let actual = ev.or(ov);
            if ids.next() != Some(launch_id.as_str()) || ids.next().is_some()
                || (*harness == Harness::ClaudeCode && actual != window.map(|n| n.to_string()).as_deref()) {
                return Err(ShellError::from(WireError::ProviderInvalidResponse).into());
            }
        }
        Ok(())
    }
}
fn rows(text: Option<&str>) -> Result<Vec<OperatorModelRow>> {
    Ok(text.map(parse_operator_models).transpose()?.unwrap_or_default())
}
impl ModelEdit {
    fn update(&self, text: Option<String>, cap: Option<&CompiledCatalog>) -> Result<Option<String>> {
        if self.harness == Harness::Pi {
            if self.vendor.is_some() || self.window.is_some() || self.recommended.is_some()
                || self.reasoning.iter().any(|r| r != "none")
            {
                return Err(Invalid.into());
            }
            return Ok(text);
        }
        let (system, default) = names(self.harness);
        let operator = rows(text.as_deref())?;
        let id = &self.id;
        if !self.remove && operator.iter().any(|r| r.aliases.contains(id)) { return Err(Invalid.into()); }
        let compiled = cap.into_iter().flat_map(|c| &c.compiled_models);
        let runtime = cap.into_iter().flat_map(|c| &c.runtime_declarations);
        let matches_id = |m: &CompiledModel| m.id == *id || m.alias_of == *id || m.aliases.contains(id);
        let rt_matches: Vec<_> = runtime.clone()
            .flat_map(|r| r.models.iter().map(move |m| (&r.system, m)))
            .filter(|(_, m)| matches_id(m)).collect();
        let compiled_matches: Vec<_> = compiled.clone().filter(|m| matches_id(m)).collect();
        if !self.remove {
            if !rt_matches.is_empty() && !rt_matches.iter().any(|(rs, m)| *rs == system || m.systems.iter().any(|s| s == system)) {
                return Err(Invalid.into());
            }
            if !compiled_matches.is_empty() && !compiled_matches.iter().any(|m| m.systems.iter().any(|s| s == system)) {
                return Err(Invalid.into());
            }
        }
        let owners = compiled_matches.iter().filter(|m| !m.vendor.is_empty()).map(|m| &m.vendor)
            .chain(rt_matches.iter().filter(|(_, m)| !m.vendor.is_empty()).map(|(_, m)| &m.vendor))
            .chain(operator.iter().filter(|r| r.id == *id || r.aliases.contains(id)).map(|r| &r.vendor))
            .collect::<BTreeSet<_>>();
        if owners.len() > 1 { return Err(Invalid.into()); }
        let mut defaults: BTreeSet<_> = runtime.clone().filter(|r| r.system == system && !r.vendor.is_empty()).map(|r| &r.vendor).collect();
        if defaults.is_empty() {
            defaults.extend(compiled.clone().filter(|m| m.systems.iter().any(|s| s == system)).map(|m| &m.vendor));
        }
        let vendorless_builtin = rt_matches.iter().find(|(_, m)| m.vendor.is_empty()).map(|(_, m)| *m);
        let vendor = match (owners.first(), self.vendor.as_ref()) {
            (Some(&owner), hint) if hint.is_none_or(|v| v == owner) => owner.clone(),
            (None, None) if vendorless_builtin.is_some() => String::new(),
            (None, Some(v)) if vendorless_builtin.is_none() => v.clone(),
            (None, None) if cap.is_none() => default.into(),
            (None, None) if defaults.len() == 1 => defaults.into_iter().next().ok_or(Invalid)?.clone(),
            _ => return Err(Invalid.into()),
        };
        if vendorless_builtin.is_none() && (vendor.is_empty() || !vendor.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))) {
            return Err(Invalid.into());
        }
        let existing = operator.iter().find(|r| &r.id == id && r.vendor == vendor);
        let builtin = vendorless_builtin
            .or_else(|| compiled_matches.iter().copied().find(|m| m.id == *id && m.vendor == vendor))
            .or_else(|| rt_matches.iter().map(|(_, m)| *m).find(|m| m.id == *id && m.vendor == vendor));
        if self.remove || builtin.is_some() {
            if !self.remove && let Some(m) = builtin {
                let owns_system = m.systems.iter().any(|s| s == system)
                    || rt_matches.iter().any(|(rs, x)| *rs == system && x.id == *id);
                let support = model_effort_support(m);
                if !owns_system || self.window.is_some_and(|n| m.context_window == 0 || n != m.context_window)
                    || match support {
                        Some("none") => self.reasoning.iter().any(|r| r != "none") || self.recommended.is_some(),
                        Some("required") => self.reasoning.iter().any(|r| r == "none") || self.recommended.as_ref().is_some_and(|r| !self.reasoning.contains(r)),
                        _ => true,
                    } { return Err(Invalid.into()); }
            }
            let Some(s) = &text else { return Ok(None); };
            if vendor.is_empty() { return Ok(text); }
            return Ok(if builtin.is_some() { remove_operator_model_full(s, &vendor, id)? }
                else { remove_operator_model_system(s, &vendor, id, system)? });
        }
        if !self.remove && let Some(c) = cap && existing.is_some_and(|r| r.aliases.iter().any(|a| cap_owns_any(c, a))) {
            return Err(Invalid.into());
        }
        let accepts: Vec<_> = self.reasoning.iter().filter(|s| *s != "none").cloned().collect();
        let system_requires_effort = cap.is_some_and(|c|
            c.compiled_models.iter().chain(c.runtime_declarations.iter().flat_map(|r| &r.models))
                .any(|m| m.systems.iter().any(|s| s == system) && model_effort_support(m) == Some("required")));
        let mut systems = existing.map(|r| r.systems.clone()).unwrap_or_default();
        if !systems.iter().any(|s| s == system) { systems.push(system.into()); }
        let effective_window = self.window.or_else(|| existing.and_then(|r| r.context_window));
        if self.recommended.as_ref().is_some_and(|r| !accepts.contains(r))
            || effective_window.is_some_and(|w| !(1..=100_000_000).contains(&w)
                || (systems.iter().any(|s| s == "claude-code") && !(100_000..=1_000_000).contains(&w)))
            || (system_requires_effort && self.reasoning.is_empty()) {
            return Err(Invalid.into());
        }
        Ok(Some(upsert_operator_model(text.as_deref(), &OperatorModelUpsert {
            vendor, id: id.clone(), description: id.clone(), systems, accepts,
            recommended: self.recommended.clone(), context_window: self.window,
        })?))
    }
}
