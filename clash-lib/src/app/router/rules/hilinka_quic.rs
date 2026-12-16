use super::RuleMatcher;
use crate::session::{Network, Session};
pub struct QuicRule {
    pub target: String,
}
impl std::fmt::Display for QuicRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PROTOCOL,quic,{}", self.target)
    }
}
impl RuleMatcher for QuicRule {
    fn apply(&self, sess: &Session) -> bool {
        sess.network == Network::Udp && sess.hilinka_quic
    }
    fn target(&self) -> &str {
        &self.target
    }
    fn payload(&self) -> String {
        "quic".to_owned()
    }
    fn type_name(&self) -> &str {
        "PROTOCOL"
    }
}
