use etherscope_core::{Error, Result};
use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver},
        Arc,
    },
    thread::{self, JoinHandle},
};
pub struct Job<T> {
    pub cancel: Arc<AtomicBool>,
    pub progress: Arc<AtomicU64>,
    receiver: Receiver<Result<T>>,
    worker: Option<JoinHandle<()>>,
}
impl<T: Send + 'static> Job<T> {
    pub fn start(
        name: &str,
        work: impl FnOnce(&AtomicBool, &AtomicU64) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicU64::new(0));
        let (tx, receiver) = mpsc::sync_channel(1);
        let c = cancel.clone();
        let p = progress.clone();
        let worker = thread::Builder::new().name(name.into()).spawn(move || {
            let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&c, &p)))
                .unwrap_or_else(|_| Err(Error::Invalid("Background task failed".into())));
            let _ = tx.send(value);
        })?;
        Ok(Self {
            cancel,
            progress,
            receiver,
            worker: Some(worker),
        })
    }
    pub fn poll(&mut self) -> Option<Result<T>> {
        match self.receiver.try_recv() {
            Ok(v) => {
                if let Some(w) = self.worker.take() {
                    let _ = w.join();
                }
                Some(v)
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Err(Error::Invalid("Background task ended".into())))
            }
            Err(_) => None,
        }
    }
    pub fn stop(&self) {
        self.cancel.store(true, Ordering::Release);
    }
    pub fn wait(&mut self) {
        self.stop();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
impl<T> Drop for Job<T> {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}
