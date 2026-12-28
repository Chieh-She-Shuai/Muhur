use std::{
    sync::Arc,
    thread::{self, JoinHandle},
};

use eframe::egui::Context;
use muhur_core::Progress;

/// Work running on its own thread, so the window stays responsive.
pub struct Job<T> {
    pub progress: Arc<Progress>,
    thread: Option<JoinHandle<T>>,
}

impl<T: Send + 'static> Job<T> {
    pub fn start(ctx: &Context, work: impl FnOnce(&Progress) -> T + Send + 'static) -> Self {
        let progress = Arc::new(Progress::default());
        let (shared, ctx) = (Arc::clone(&progress), ctx.clone());
        let thread = thread::spawn(move || {
            let result = work(&shared);
            ctx.request_repaint();
            result
        });
        Self { progress, thread: Some(thread) }
    }

    /// The result, once, when the work is done.
    pub fn poll(&mut self) -> Option<T> {
        if !self.thread.as_ref()?.is_finished() {
            return None;
        }
        match self.thread.take()?.join() {
            Ok(result) => Some(result),
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

impl<T> Drop for Job<T> {
    /// Closing the window waits for the partial output to be removed.
    fn drop(&mut self) {
        self.progress.cancel();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
