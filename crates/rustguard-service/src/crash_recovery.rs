use crate::error::{ServiceError, ServiceResult};
use rustguard_wfp::wfp_session::WfpSession;
use tracing::info;

/// Sweep any orphaned RustGuard WFP filters from a prior crash.
pub fn recover_orphaned_wfp() -> ServiceResult<usize> {
    let removed = WfpSession::reset_all_rustguard_filters().map_err(ServiceError::Wfp)?;
    if removed > 0 {
        info!("Crash recovery swept {} orphaned WFP filters", removed);
    }
    Ok(removed)
}
