//! The end of the program from outside.

/// Waits until somebody asks this program to end.
#[cfg(unix)]
pub(crate) async fn stop_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    // Without the last one, closing the terminal would end the program before it has removed its files.
    if let (Ok(mut t), Ok(mut h)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::hangup()),
    ) {
        tokio::select! {
            _ = t.recv() => {}
            _ = h.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    } else {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Waits until somebody asks this program to end.
#[cfg(not(unix))]
pub(crate) async fn stop_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
