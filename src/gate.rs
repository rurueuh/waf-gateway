use crate::proxy::status_response;
use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::Full;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use waf_core::{Phase, Program};

const MIB: usize = 1024 * 1024;
const PERMIT_BYTES: usize = 1024;
const WAIT: Duration = Duration::from_secs(5);
const DIRECT_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub body_budget: usize,
    pub decode_budget: usize,
    pub parallel: usize,
    pub shared: bool,
}

impl Limits {
    pub fn one_application() -> Self {
        Self {
            body_budget: 32 * MIB,
            decode_budget: 60 * MIB,
            parallel: half_of_the_cores(),
            shared: false,
        }
    }

    pub fn several_projects() -> Self {
        Self {
            body_budget: 128 * MIB,
            decode_budget: 224 * MIB,
            parallel: half_of_the_cores(),
            shared: true,
        }
    }
}

fn half_of_the_cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).max(1))
}

pub(crate) struct Share {
    bodies: Arc<Semaphore>,
    decode: Arc<Semaphore>,
    slots: Arc<Semaphore>,
}

pub(crate) struct Gate {
    total: Share,
    bodies: usize,
    decode: usize,
    slots: usize,
    decode_total: usize,
}

pub(crate) type Held = [OwnedSemaphorePermit; 2];

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    #[error("too many requests at once")]
    Overloaded,
    #[error("body too large for these rules")]
    TooLarge,
    #[error("inspection failed")]
    Failed,
}

impl Refused {
    pub(crate) fn response(&self) -> Response<Full<Bytes>> {
        let (status, body) = match self {
            Refused::Overloaded => (
                StatusCode::SERVICE_UNAVAILABLE,
                "{\"error\":\"overloaded\"}\n",
            ),
            Refused::TooLarge => (
                StatusCode::PAYLOAD_TOO_LARGE,
                "{\"error\":\"body too large for these rules\"}\n",
            ),
            Refused::Failed => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "{\"error\":\"internal\"}\n",
            ),
        };
        status_response(status, body)
    }
}

fn permits(bytes: usize) -> usize {
    bytes
        .div_ceil(PERMIT_BYTES)
        .clamp(1, Semaphore::MAX_PERMITS.min(u32::MAX as usize))
}

async fn both(own: &Arc<Semaphore>, all: &Arc<Semaphore>, need: [usize; 2]) -> Option<Held> {
    let own = own.clone().acquire_many_owned(need[0] as u32).await.ok()?;
    let all = all.clone().acquire_many_owned(need[1] as u32).await.ok()?;
    Some([own, all])
}

impl Gate {
    pub(crate) fn new(limits: Limits) -> Self {
        let bodies = permits(limits.body_budget);
        let decode = permits(limits.decode_budget);
        let slots = limits.parallel.max(1);
        let part = |total: usize, parts: usize| {
            if limits.shared {
                (total / parts).max(1)
            } else {
                total
            }
        };
        Self {
            total: Share {
                bodies: Arc::new(Semaphore::new(bodies)),
                decode: Arc::new(Semaphore::new(decode)),
                slots: Arc::new(Semaphore::new(slots)),
            },
            bodies: part(bodies, 4),
            decode: part(decode, 2),
            slots: part(slots, 4),
            decode_total: decode,
        }
    }

    pub(crate) fn share(&self) -> Share {
        Share {
            bodies: Arc::new(Semaphore::new(self.bodies)),
            decode: Arc::new(Semaphore::new(self.decode)),
            slots: Arc::new(Semaphore::new(self.slots)),
        }
    }

    pub(crate) fn largest_body(&self, program: &Program) -> usize {
        self.decode_total * PERMIT_BYTES / (program.decode_factor(Phase::Body) + 1)
    }

    pub(crate) async fn hold_body(
        &self,
        share: &Share,
        bytes: usize,
    ) -> Result<Option<Held>, Refused> {
        if bytes <= DIRECT_BYTES {
            return Ok(None);
        }
        let need = permits(bytes).min(self.bodies);
        let wait = both(&share.bodies, &self.total.bodies, [need, need]);
        match tokio::time::timeout(WAIT, wait).await {
            Ok(Some(held)) => Ok(Some(held)),
            _ => Err(Refused::Overloaded),
        }
    }

    pub(crate) async fn run<T: Send + 'static>(
        &self,
        share: &Share,
        memory: usize,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        let need = permits(memory);
        let need = [need.min(self.decode), need.min(self.decode_total)];
        let wait = async {
            let slot = both(&share.slots, &self.total.slots, [1, 1]).await?;
            let decode = both(&share.decode, &self.total.decode, need).await?;
            Some((slot, decode))
        };
        let Ok(Some(held)) = tokio::time::timeout(WAIT, wait).await else {
            return Err(Refused::Overloaded);
        };
        let work = tokio::task::spawn_blocking(move || {
            let result = work();
            drop(held);
            result
        });
        work.await.map_err(|err| {
            tracing::error!(error = %err, "inspection failed");
            Refused::Failed
        })
    }

    pub(crate) async fn inspect<T: Send + 'static>(
        &self,
        share: &Share,
        (program, phase): (&Program, Phase),
        size: usize,
        copied: usize,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        if size + copied <= DIRECT_BYTES {
            return Ok(work());
        }
        let memory = program.scratch_limit(phase, size).saturating_add(copied);
        self.run(share, memory, work).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn gate(shared: bool) -> Gate {
        Gate::new(Limits {
            body_budget: 64 * 1024,
            decode_budget: 64 * 1024,
            parallel: 4,
            shared,
        })
    }

    #[tokio::test(start_paused = true)]
    async fn one_project_cannot_take_the_memory_of_the_others() {
        let gate = gate(true);
        let noisy = gate.share();
        let quiet = gate.share();
        let held = gate.hold_body(&noisy, 20 * 1024).await;
        assert!(matches!(held, Ok(Some(_))));
        assert!(gate.hold_body(&noisy, 20 * 1024).await.is_err());
        assert!(matches!(gate.hold_body(&noisy, 1024).await, Ok(None)));
        assert!(gate.hold_body(&quiet, 20 * 1024).await.is_ok());
        drop(held);
        assert!(gate.hold_body(&noisy, 1024 * 1024).await.is_ok());
    }

    #[tokio::test]
    async fn one_project_cannot_take_every_slot() {
        let gate = Arc::new(gate(true));
        let noisy = Arc::new(gate.share());
        let running = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let (gate, noisy) = (gate.clone(), noisy.clone());
            let (running, most) = (running.clone(), most.clone());
            tasks.push(tokio::spawn(async move {
                gate.run(&noisy, 1, move || {
                    most.fetch_max(running.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(30));
                    running.fetch_sub(1, Ordering::SeqCst);
                })
                .await
            }));
        }
        let quiet = gate.share();
        assert_eq!(gate.run(&quiet, 1, || 7).await, Ok(7));
        assert!(running.load(Ordering::SeqCst) > 0 || most.load(Ordering::SeqCst) == 0);
        for task in tasks {
            assert_eq!(task.await.unwrap(), Ok(()));
        }
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn memory_is_held_until_the_work_ends() {
        let gate = Arc::new(gate(false));
        let share = Arc::new(gate.share());
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (begun, started) = tokio::sync::oneshot::channel();
        let task = {
            let (gate, share) = (gate.clone(), share.clone());
            tokio::spawn(async move {
                gate.run(&share, 60 * 1024, move || {
                    let _ = begun.send(());
                    let _ = blocked.recv();
                })
                .await
            })
        };
        started.await.unwrap();
        task.abort();
        let _ = task.await;
        assert_eq!(gate.total.decode.available_permits(), 4);
        release.send(()).unwrap();
        assert_eq!(gate.run(&share, 1024 * 1024, || 1).await, Ok(1));
    }

    #[tokio::test]
    async fn a_crash_gives_the_slot_back() {
        let gate = gate(false);
        let share = gate.share();
        for _ in 0..8 {
            let crashed = gate.run(&share, 64 * 1024, || panic!("test")).await;
            assert_eq!(crashed.map(|()| 0), Err(Refused::Failed));
        }
        assert_eq!(gate.run(&share, 64 * 1024, || 1).await, Ok(1));
    }
}
