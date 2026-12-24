//! Sessions on their way to `vaultwarden-mcp connect`. The server keeps its own hold on each one until `connect` says that it is in the
//! browser. When that does not happen, for whatever reason, the server signs the session out.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

use crate::error::{AgentError, Result};
use crate::guard::Guard;
use crate::odoo;
use crate::site::Site;

/// Sessions at the same time that nobody has kept yet.
const MAX: u32 = 16;
/// For signing one out.
const LEAVE: Duration = Duration::from_secs(10);

/// Whether to keep the session, and where to say that it was done.
type Order = (bool, oneshot::Sender<()>);
type Held = Arc<Mutex<HashMap<String, mpsc::Sender<Order>>>>;

pub struct Handovers {
    held: Held,
    room: Arc<Semaphore>,
    /// How many tasks look after a session, also after a kept one.
    tasks: watch::Sender<usize>,
    stopping: watch::Receiver<bool>,
    limit: Duration,
}

impl Handovers {
    /// `limit` is how long a session waits for an answer.
    #[must_use]
    pub fn new(stopping: watch::Receiver<bool>, limit: Duration) -> Self {
        Handovers {
            held: Held::default(),
            room: Arc::new(Semaphore::new(MAX as usize)),
            tasks: watch::Sender::new(0),
            stopping,
            limit,
        }
    }

    /// Waits for a place. To be done before a secret is used.
    ///
    /// # Errors
    /// [`AgentError::Stopped`].
    pub async fn place(&self) -> Result<OwnedSemaphorePermit> {
        let place = Arc::clone(&self.room).acquire_owned().await;
        place.map_err(|_| AgentError::Stopped)
    }

    /// Takes charge of a session and returns the ticket for it. The item is only for the log.
    ///
    /// # Errors
    /// [`AgentError::Stopped`] when the system gives no random numbers. The session is ended then too.
    pub fn hold(&self, item: &str, site: Site, place: OwnedSemaphorePermit) -> Result<String> {
        let mut random = [0u8; 16];
        let made = getrandom::fill(&mut random);
        let ticket: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let (tx, rx) = mpsc::channel(4);
        if made.is_ok() {
            self.held
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(ticket.clone(), tx);
        } // else the task sees at once that nobody can send to it
        let one = One {
            held: Arc::clone(&self.held),
            ticket: ticket.clone(),
            item: item.to_owned(),
            site,
            place: Some(place),
            _task: Task::new(&self.tasks),
        };
        tokio::spawn(one.wait(rx, self.stopping.clone(), self.limit));
        made.map(|()| ticket).map_err(|_| AgentError::Stopped)
    }

    /// Keeps a session or ends it, and returns when that is done. Until the time is over this can be repeated, and a kept session can
    /// still be ended: `connect` does so when it does not hear the answer.
    ///
    /// # Errors
    /// [`AgentError::HandoverOver`].
    pub async fn settle(&self, ticket: &str, keep: bool) -> Result<()> {
        let to = self
            .held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ticket)
            .cloned();
        let over = AgentError::HandoverOver;
        let (done, wait) = oneshot::channel();
        to.ok_or(over)?.send((keep, done)).await.map_err(|_| over)?;
        wait.await.map_err(|_| over)
    }

    /// Waits until no session is held any more, and none is being signed out.
    pub async fn finished(&self) {
        let _ = self.room.acquire_many(MAX).await;
        let _ = self.tasks.subscribe().wait_for(|n| *n == 0).await;
    }
}

/// Counts for as long as it exists.
struct Task(watch::Sender<usize>);

impl Task {
    fn new(count: &watch::Sender<usize>) -> Self {
        count.send_modify(|n| *n += 1);
        Task(count.clone())
    }
}

impl Drop for Task {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

/// One session.
struct One {
    held: Held,
    ticket: String,
    item: String,
    site: Site,
    /// Given back as soon as the session is kept.
    place: Option<OwnedSemaphorePermit>,
    _task: Task,
}

impl One {
    async fn wait(
        mut self,
        mut orders: mpsc::Receiver<Order>,
        mut stopping: watch::Receiver<bool>,
        limit: Duration,
    ) {
        let end = tokio::time::sleep(limit);
        tokio::pin!(end);
        let mut kept = false;
        let mut told = None;
        loop {
            tokio::select! {
                biased;
                _ = stopping.wait_for(|s| *s) => break,
                o = orders.recv() => match o {
                    Some((true, done)) => {
                        if !kept {
                            self.log("kept");
                        }
                        kept = true;
                        self.place = None;
                        let _ = done.send(());
                    }
                    Some((false, done)) => {
                        kept = false;
                        told = Some(done);
                        break;
                    }
                    None => break,
                },
                () = &mut end => break,
            }
        }
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.ticket);
        drop(orders); // whoever comes now hears that it is over
        if !kept {
            let _ = tokio::time::timeout(LEAVE, odoo::leave(&mut self.site)).await;
            self.log("ended");
        }
        if let Some(t) = told {
            let _ = t.send(());
        }
    }

    fn log(&self, result: &str) {
        Guard::new().log("session", json!({"item": self.item, "result": result}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use vwclient::testkit::{Resp, Server};

    const LIMIT: Duration = Duration::from_millis(400);

    struct World {
        h: Handovers,
        stop: watch::Sender<bool>,
        left: Arc<AtomicUsize>,
        site: Server,
    }

    impl World {
        async fn new() -> Self {
            let left = Arc::new(AtomicUsize::new(0));
            let l = Arc::clone(&left);
            let site = Server::start(move |r| {
                assert_eq!(r.path, "/web/session/destroy");
                l.fetch_add(1, Ordering::SeqCst);
                Resp::empty(200)
            })
            .await;
            let stop = watch::Sender::new(false);
            World {
                h: Handovers::new(stop.subscribe(), LIMIT),
                stop,
                left,
                site,
            }
        }
        async fn hold(&self) -> String {
            let at = self.site.url.replace("127.0.0.1", "localhost");
            let at = url::Url::parse(&at).unwrap();
            let site = Site::new(&at, Vec::new(), None).await.unwrap();
            let place = self.h.place().await.unwrap();
            self.h.hold("item", site, place).unwrap()
        }
        async fn left(&self) -> usize {
            self.h.finished().await;
            self.left.load(Ordering::SeqCst)
        }
    }

    #[tokio::test]
    async fn only_a_kept_session_stays() {
        let over = Err(AgentError::HandoverOver);
        // nobody says anything
        let w = World::new().await;
        let t = w.hold().await;
        assert_eq!(w.h.settle("0", true).await, over);
        assert_eq!(w.left().await, 1);
        assert_eq!(w.h.settle(&t, true).await, over);
        // kept, also twice
        let w = World::new().await;
        let t = w.hold().await;
        assert_eq!(w.h.settle(&t, true).await, Ok(()));
        assert_eq!(w.h.settle(&t, true).await, Ok(()));
        assert_eq!(w.left().await, 0);
        // given back, at once or after all
        let w = World::new().await;
        let t = w.hold().await;
        assert_eq!(w.h.settle(&t, false).await, Ok(()));
        assert_eq!(w.left.load(Ordering::SeqCst), 1);
        assert_eq!(w.h.settle(&t, true).await, over);
        let t = w.hold().await;
        assert_eq!(w.h.settle(&t, true).await, Ok(()));
        assert_eq!(w.h.settle(&t, false).await, Ok(()));
        assert_eq!(w.left().await, 2);
        // a kept one takes no place, and is still ended when it is given back
        let w = World::new().await;
        let mut kept = String::new();
        for _ in 0..=MAX {
            kept = tokio::time::timeout(LIMIT / 2, w.hold()).await.unwrap();
            assert_eq!(w.h.settle(&kept, true).await, Ok(()));
        }
        assert_eq!(w.h.room.available_permits(), MAX as usize);
        let (r, left) = tokio::join!(w.h.settle(&kept, false), w.left());
        assert_eq!((r, left), (Ok(()), 1));
        // the program ends, with one kept and one not
        let w = World::new().await;
        let (t, _) = (w.hold().await, w.hold().await);
        assert_eq!(w.h.settle(&t, true).await, Ok(()));
        w.stop.send_replace(true);
        let begin = std::time::Instant::now();
        assert_eq!(w.left().await, 1);
        assert!(begin.elapsed() < LIMIT);
        assert!(w.h.held.lock().unwrap().is_empty());
    }
}
