use rustguard_core::flow::{BlockReason, FlowDecision, FlowId, RedirectTarget};
use std::net::IpAddr;

/// Lightweight synchronous classification hook invoked on WFP/WinDivert flow setup.
pub trait FlowPolicyEvaluator: Send + Sync {
    /// Evaluate whether a new connection flow should be permitted, blocked, or redirected.
    fn evaluate_flow(&self, ctx: &FlowClassifyInput) -> ClassifyAction;
}

/// Flow metadata extracted at connection setup time.
#[derive(Debug, Clone)]
pub struct FlowClassifyInput {
    /// Flow identifier.
    pub flow_id: FlowId,
    /// Process ID.
    pub pid: u32,
    /// Full process image path if known.
    pub app_exe: String,
    /// Protocol (`6` = TCP, `17` = UDP).
    pub protocol: u8,
    /// Source IP.
    pub src_ip: IpAddr,
    /// Source port.
    pub src_port: u16,
    /// Remote IP.
    pub dst_ip: IpAddr,
    /// Remote port.
    pub dst_port: u16,
}

/// Action returned by the flow classifier.
#[derive(Debug, Clone, PartialEq)]
pub enum ClassifyAction {
    /// Allow flow directly.
    Permit,
    /// Block flow with reason.
    Block(BlockReason),
    /// Redirect flow to local proxy/target.
    Redirect(RedirectTarget),
    /// Hold briefly pending interactive Ask-mode user decision.
    AskPending,
}

impl From<FlowDecision> for ClassifyAction {
    fn from(decision: FlowDecision) -> Self {
        match decision {
            FlowDecision::Allow | FlowDecision::Bypass(_) | FlowDecision::Modify(_) => {
                ClassifyAction::Permit
            }
            FlowDecision::Block(r) => ClassifyAction::Block(r),
            FlowDecision::Redirect(t) => ClassifyAction::Redirect(t),
        }
    }
}
