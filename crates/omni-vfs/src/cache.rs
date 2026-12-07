use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{watch, OnceCell};

use crate::backend::VfsBackend;
use crate::sha256::{hex_lower, Sha256};
use crate::tree::Resource;

pub const TTL: Duration = Duration::from_secs(30);
pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 256;
const MAX_WATCHED: usize = 8;

pub type ReadInterests = watch::Receiver<VecDeque<Arc<str>>>;

#[derive(Clone, Debug)]
pub struct Data {
    pub bytes: Arc<[u8]>,
    pub mime: Option<String>,
    pub ttl: Duration,
    pub digest: [u8; 32],
    pub fetched: FetchTime,
}

#[derive(Clone, Copy, Debug)]
pub struct FetchTime {
    pub started: Instant,
    pub timestamp: SystemTime,
}

impl FetchTime {
    pub fn now() -> Self {
        Self {
            started: Instant::now(),
            timestamp: SystemTime::now(),
        }
    }
}

impl Data {
    fn retained_bytes(&self) -> usize {
        self.bytes.len() + self.mime.as_ref().map_or(0, String::capacity)
    }
}

#[derive(Debug)]
struct Entry {
    resource: Resource,
    data: Data,
    expires: Instant,
}

#[derive(Debug, Default)]
struct State {
    ready: VecDeque<Entry>,
    ready_bytes: usize,
    pending: HashMap<Resource, Arc<OnceCell<Data>>>,
}

impl State {
    fn cached(&mut self, resource: &Resource, now: Instant) -> Option<Data> {
        let index = self
            .ready
            .iter()
            .rposition(|entry| &entry.resource == resource)?;
        let entry = self.ready.remove(index)?;
        if now >= entry.expires {
            self.ready_bytes -= entry.data.retained_bytes();
            return None;
        }
        let data = entry.data.clone();
        self.ready.push_back(entry);
        Some(data)
    }

    fn insert(&mut self, resource: Resource, data: &Data, now: Instant) {
        let size = data.retained_bytes();
        if data.ttl.is_zero() || size > MAX_BYTES {
            return;
        }
        let entry = Entry {
            resource,
            data: data.clone(),
            expires: now + data.ttl.min(TTL),
        };
        let size = entry.data.retained_bytes();
        while self.ready.len() >= MAX_ENTRIES || self.ready_bytes + size > MAX_BYTES {
            if let Some(evicted) = self.ready.pop_front() {
                self.ready_bytes -= evicted.data.retained_bytes();
            } else {
                break;
            }
        }
        self.ready_bytes += size;
        self.ready.push_back(entry);
    }
}

/// Private to a server session. Aliases with the same integrity requirements share reads.
#[derive(Clone, Debug, Default)]
pub struct Cache {
    state: Arc<Mutex<State>>,
    interests: Arc<OnceLock<watch::Sender<VecDeque<Arc<str>>>>>,
}

impl Cache {
    pub fn clear(&self) {
        let stale = std::mem::take(&mut *self.state.lock().unwrap());
        drop(stale);
    }

    pub fn invalidate(&self, uri: &str) {
        let mut state = self.state.lock().unwrap();
        state.pending.retain(|resource, _| resource.uri != uri);
        let mut removed = 0;
        state.ready.retain(|entry| {
            if entry.resource.uri == uri {
                removed += entry.data.retained_bytes();
                false
            } else {
                true
            }
        });
        state.ready_bytes -= removed;
    }

    pub fn track_reads(&self) -> ReadInterests {
        self.interests
            .get_or_init(|| watch::Sender::new(VecDeque::new()))
            .subscribe()
    }

    fn record_read(&self, uri: &str, data: &Data) {
        let Some(interests) = self.interests.get() else {
            return;
        };
        if data.ttl.is_zero() || data.retained_bytes() > MAX_BYTES || interests.is_closed() {
            return;
        }
        interests.send_if_modified(|recent| {
            if let Some(index) = recent.iter().position(|key| key.as_ref() == uri) {
                let key = recent.remove(index).unwrap();
                recent.push_back(key);
                return false;
            }
            if recent.len() == MAX_WATCHED {
                recent.pop_front();
            }
            recent.push_back(Arc::from(uri));
            true
        });
    }

    pub async fn read(
        &self,
        backend: &dyn VfsBackend,
        resource: &Resource,
    ) -> Result<Data, String> {
        let data = self
            .get(resource, async {
                let fetched = FetchTime::now();
                let payload = backend.read_resource(&resource.uri).await?;
                if let Some(expected_size) = resource.expected_size {
                    if payload.bytes.len() as u64 != expected_size {
                        return Err(format!(
                            "resource '{}' size mismatch: expected {}, got {}",
                            resource.uri,
                            expected_size,
                            payload.bytes.len()
                        ));
                    }
                }
                let digest: [u8; 32] = Sha256::digest(&payload.bytes);
                if let Some(expected_digest) = &resource.digest {
                    let actual_hex = format!("sha256:{}", hex_lower(&digest));
                    let expected_norm = if expected_digest.starts_with("sha256:") {
                        expected_digest.clone()
                    } else {
                        format!("sha256:{expected_digest}")
                    };
                    if !actual_hex.eq_ignore_ascii_case(&expected_norm) {
                        return Err(format!(
                            "resource '{}' digest mismatch: expected {}, got {}",
                            resource.uri, expected_norm, actual_hex
                        ));
                    }
                }
                Ok(Data {
                    bytes: payload.bytes.into(),
                    mime: payload.mime,
                    ttl: payload.ttl.unwrap_or(TTL),
                    digest,
                    fetched,
                })
            })
            .await?;
        self.record_read(&resource.uri, &data);
        Ok(data)
    }

    pub async fn get(
        &self,
        resource: &Resource,
        load: impl Future<Output = Result<Data, String>>,
    ) -> Result<Data, String> {
        let slot = {
            let mut state = self.state.lock().unwrap();
            if let Some(data) = state.cached(resource, Instant::now()) {
                return Ok(data);
            }
            if let Some(slot) = state.pending.get(resource) {
                slot.clone()
            } else {
                let slot = Arc::new(OnceCell::new());
                state.pending.insert(resource.clone(), slot.clone());
                slot
            }
        };
        let result = slot.get_or_try_init(|| load).await.cloned();
        let mut state = self.state.lock().unwrap();
        let is_same_slot = state
            .pending
            .get(resource)
            .map(|p| Arc::ptr_eq(p, &slot))
            .unwrap_or(false);
        if is_same_slot && (result.is_ok() || Arc::strong_count(&slot) == 2) {
            let (resource, _) = state.pending.remove_entry(resource).unwrap();
            if let Ok(data) = &result {
                state.insert(resource, data, Instant::now());
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Notify;

    fn sample_resource(uri: &str) -> Resource {
        Resource {
            uri: uri.to_string(),
            digest: None,
            expected_size: None,
        }
    }

    fn sample_data(bytes: &[u8]) -> Data {
        Data {
            bytes: bytes.to_vec().into(),
            mime: Some("text/plain".into()),
            ttl: TTL,
            digest: Sha256::digest(bytes),
            fetched: FetchTime::now(),
        }
    }

    #[tokio::test]
    async fn single_flight_coalesces_concurrent_reads_and_invalidation_detaches() {
        let cache = Cache::default();
        let res = sample_resource("file:///a.txt");
        let calls = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Notify::new());

        let c1 = cache.clone();
        let r1 = res.clone();
        let calls1 = calls.clone();
        let gate1 = gate.clone();
        let t1 = tokio::spawn(async move {
            c1.get(&r1, async move {
                calls1.fetch_add(1, Ordering::SeqCst);
                gate1.notified().await;
                Ok(sample_data(b"hello"))
            })
            .await
        });

        let c2 = cache.clone();
        let r2 = res.clone();
        let calls2 = calls.clone();
        let t2 = tokio::spawn(async move {
            c2.get(&r2, async move {
                calls2.fetch_add(1, Ordering::SeqCst);
                Ok(sample_data(b"other"))
            })
            .await
        });

        tokio::task::yield_now().await;
        gate.notify_waiters();
        let d1 = t1.await.unwrap().unwrap();
        let d2 = t2.await.unwrap().unwrap();
        assert_eq!(d1.bytes.as_ref(), b"hello");
        assert_eq!(d2.bytes.as_ref(), b"hello");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        cache.invalidate("file:///a.txt");
        let d3 = cache
            .get(&res, async {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(sample_data(b"updated"))
            })
            .await
            .unwrap();
        assert_eq!(d3.bytes.as_ref(), b"updated");
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}
