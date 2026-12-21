//! Result accounting and the only code that prints `VECTOR` / `SUMMARY` lines.
//!
//! Every line carries an explicit backend tag (`SCARS` `HAR-06`) because a green
//! line from one backend must never be read as evidence about another.
use std::collections::BTreeMap;

/// The system a vector was executed against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Backend {
    /// `haligward-core` + `haligward-wire` + `haligward-shell` in-process.
    RustCore,
    /// Live Go-vs-Rust configurator comparison.
    DifferentialGo,
    /// Executable mock providers behind `ProviderRunner`.
    MockProviders,
}

impl Backend {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::RustCore => "[backend=rust-core]",
            Self::DifferentialGo => "[backend=differential-go]",
            Self::MockProviders => "[backend=mock-providers]",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Fail,
    /// The lane was not requested (for example the optional live differential).
    Skip,
}

impl Status {
    const fn label(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Skip => "SKIP",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VectorResult {
    pub backend: Backend,
    pub suite: String,
    pub id: String,
    pub status: Status,
    pub detail: String,
}

#[derive(Debug, Default, Clone)]
pub struct Report {
    pub results: Vec<VectorResult>,
}

impl Report {
    pub fn record(&mut self, backend: Backend, suite: &str, id: &str, outcome: Result<(), String>) {
        let (status, detail) = match outcome {
            Ok(()) => (Status::Pass, String::new()),
            Err(detail) => (Status::Fail, detail),
        };
        self.results.push(VectorResult {
            backend,
            suite: suite.to_owned(),
            id: id.to_owned(),
            status,
            detail,
        });
    }

    /// A passing result that carries an informational note.
    pub fn pass_with_note(&mut self, backend: Backend, suite: &str, id: &str, note: &str) {
        self.results.push(VectorResult {
            backend,
            suite: suite.to_owned(),
            id: id.to_owned(),
            status: Status::Pass,
            detail: note.to_owned(),
        });
    }

    pub fn skip(&mut self, backend: Backend, suite: &str, id: &str, why: &str) {
        self.results.push(VectorResult {
            backend,
            suite: suite.to_owned(),
            id: id.to_owned(),
            status: Status::Skip,
            detail: why.to_owned(),
        });
    }

    pub fn extend(&mut self, other: Report) {
        self.results.extend(other.results);
    }

    pub fn count(&self, status: Status) -> usize {
        self.results.iter().filter(|r| r.status == status).count()
    }

    pub fn failed(&self) -> usize {
        self.count(Status::Fail)
    }

    pub fn passed(&self) -> usize {
        self.count(Status::Pass)
    }

    /// One tagged `VECTOR` line per result, then one tagged `SUMMARY` per backend.
    pub fn render(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .results
            .iter()
            .map(|r| {
                let mut line = format!(
                    "VECTOR {} suite={} id={} status={}",
                    r.backend.tag(),
                    r.suite,
                    r.id,
                    r.status.label()
                );
                if !r.detail.is_empty() {
                    line.push_str(&format!(" detail={}", one_line(&r.detail)));
                }
                line
            })
            .collect();
        let mut per: BTreeMap<Backend, [usize; 3]> = BTreeMap::new();
        for r in &self.results {
            let counts = per.entry(r.backend).or_default();
            let slot = match r.status {
                Status::Pass => 0,
                Status::Fail => 1,
                Status::Skip => 2,
            };
            if let Some(n) = counts.get_mut(slot) {
                *n += 1;
            }
        }
        for (backend, counts) in per {
            let [pass, fail, skip] = counts;
            lines.push(format!(
                "SUMMARY {} total={} passed={} failed={} skipped={}",
                backend.tag(),
                pass + fail + skip,
                pass,
                fail,
                skip
            ));
        }
        lines
    }
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
