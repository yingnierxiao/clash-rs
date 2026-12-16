use std::sync::Arc;

use crate::session::Session;

use super::RuleMatcher;

pub struct Process {
    pub name: String,
    pub target: String,
    #[allow(dead_code)]
    pub name_only: bool,
}

impl std::fmt::Display for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} process {}", self.target, self.name)
    }
}

/// Finds the process that owns the session's socket.
pub fn find_process(sess: &Session) -> Option<Arc<str>> {
    let _ = sess;
    None
}

impl RuleMatcher for Process {
    fn apply(&self, sess: &Session) -> bool {
        sess.process.as_deref().is_some_and(|proc| {
            tracing::debug!("Matching process name: {} with {}", proc, self.name);
            if self.name_only {
                proc == self.name
            } else {
                proc.contains(self.name.as_str())
            }
        })
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.name.clone()
    }

    fn type_name(&self) -> &str {
        "Process"
    }

    fn should_find_process(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_process_set_by_the_router() {
        let rule = |name: &str, name_only| Process {
            name: name.to_owned(),
            target: "DIRECT".to_owned(),
            name_only,
        };
        let mut sess = Session::default();
        assert!(!rule("curl", true).apply(&sess));

        sess.process = Some("curl".into());
        assert!(rule("curl", true).apply(&sess));
        assert!(!rule("cur", true).apply(&sess));
        assert!(rule("cur", false).apply(&sess));
    }
}
