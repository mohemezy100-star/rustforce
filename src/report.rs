use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity { Info, Warning, Error }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule: String,
    pub severity: Severity,
    pub message: String,
    pub file: Option<String>,
    pub line: Option<usize>,
    pub evidence: Option<String>,
}

impl Finding {
    pub fn new(rule: impl Into<String>, severity: Severity, message: impl Into<String>) -> Self {
        Self { rule: rule.into(), severity, message: message.into(), file: None, line: None, evidence: None }
    }
    pub fn at(mut self, file: impl Into<String>, line: Option<usize>) -> Self {
        self.file = Some(file.into()); self.line = line; self
    }
    pub fn ev(mut self, evidence: impl Into<String>) -> Self { self.evidence = Some(evidence.into()); self }
}

#[macro_export]
macro_rules! finding {
    ($rule:expr, $severity:ident, $message:expr) => {
        $crate::report::Finding::new($rule, $crate::report::Severity::$severity, $message)
    };
}
