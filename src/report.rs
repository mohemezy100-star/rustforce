use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity { Info, Warning, Error }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub evidence: Option<String>,
}

impl Finding {
    pub fn new(r: impl Into<String>, s: Severity, m: impl Into<String>) -> Self {
        Self { rule: r.into(), severity: s, message: m.into(),
               file: None, line: None, evidence: None }
    }
    pub fn at(mut self, f: impl Into<String>, l: Option<usize>) -> Self {
        self.file = Some(f.into()); self.line = l; self
    }
    pub fn ev(mut self, e: impl Into<String>) -> Self {
        self.evidence = Some(e.into()); self
    }
}

#[macro_export]
macro_rules! finding {
    ($rule:expr, $sev:ident, $msg:expr) => {
        $crate::report::Finding::new($rule, $crate::report::Severity::$sev, $msg)
    };
}
