use anyhow::{Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha224, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
};
use tokio_util::sync::CancellationToken;

#[derive(Deserialize)]
pub struct Snapshot {
    users: Vec<Record>,
}
#[derive(Deserialize)]
struct Record {
    id: u64,
    uuid: String,
    device_limit: Option<i64>,
    alive_ip: Option<i64>,
}

#[derive(Default)]
struct Devices {
    baseline: usize,
    active: HashMap<IpAddr, usize>,
    previous: HashSet<IpAddr>,
    current: HashSet<IpAddr>,
    added: usize,
}
#[derive(Default)]
pub struct Meter {
    pub up: AtomicU64,
    pub down: AtomicU64,
    devices: Mutex<Devices>,
}
impl Meter {
    pub fn take_bytes(&self) -> [u64; 2] {
        [self.up.swap(0, Relaxed), self.down.swap(0, Relaxed)]
    }
    pub fn drain(&self) -> ([u64; 2], Vec<IpAddr>) {
        let bytes = self.take_bytes();
        let mut devices = self.devices.lock().unwrap();
        let mut online = std::mem::take(&mut devices.current);
        online.extend(devices.active.keys().copied());
        devices.previous = online;
        devices.added = 0;
        (bytes, devices.previous.iter().copied().collect())
    }
    pub fn restore(&self, bytes: [u64; 2]) {
        self.up.fetch_add(bytes[0], Relaxed);
        self.down.fetch_add(bytes[1], Relaxed);
    }
    pub fn empty(&self) -> bool {
        self.up.load(Relaxed) == 0 && self.down.load(Relaxed) == 0
    }
}

pub struct User {
    pub generation: u64,
    pub id: u64,
    pub uuid: [u8; 16],
    hash: [u8; 32],
    limit: usize,
    pub meter: Arc<Meter>,
    pub revoke: CancellationToken,
}
pub struct Device {
    meter: Arc<Meter>,
    ip: IpAddr,
}
impl Drop for Device {
    fn drop(&mut self) {
        let mut devices = self.meter.devices.lock().unwrap();
        if let Some(active) = devices.active.get_mut(&self.ip) {
            *active -= 1;
            if *active == 0 {
                devices.active.remove(&self.ip);
            }
        }
    }
}
impl User {
    pub fn admit(&self, ip: IpAddr) -> Option<Device> {
        let mut d = self.meter.devices.lock().unwrap();
        if !d.current.contains(&ip) && !d.previous.contains(&ip) && !d.active.contains_key(&ip) {
            // Panel counts include previously reported IPs. A stale zero
            // baseline must still account for established local sessions.
            let known = d.baseline.max(d.previous.len());
            if self.limit > 0 && known.saturating_add(d.added) >= self.limit {
                return None;
            }
            d.added += 1;
        }
        d.current.insert(ip);
        *d.active.entry(ip).or_default() += 1;
        Some(Device {
            meter: self.meter.clone(),
            ip,
        })
    }
}

#[derive(Default)]
pub struct Users {
    pub by_id: HashMap<u64, Arc<User>>,
    pub vless: HashMap<[u8; 16], Arc<User>>,
    pub anytls: HashMap<[u8; 32], Arc<User>>,
    pub trojan: HashMap<[u8; 56], Arc<User>>,
}
pub type Counts = HashMap<u64, i64>;
impl Users {
    pub fn build(
        &self,
        snapshot: Snapshot,
        local_limit: usize,
        meters: &HashMap<u64, Arc<Meter>>,
    ) -> Result<(Self, Option<Counts>)> {
        let count = snapshot.users.len();
        let mut next = Self {
            by_id: HashMap::with_capacity(count),
            trojan: HashMap::with_capacity(count),
            vless: HashMap::with_capacity(count),
            anytls: HashMap::with_capacity(count),
        };
        let mut counts = None;
        for r in snapshot.users {
            let id = r.id;
            ensure!(
                id > 0 && !next.by_id.contains_key(&id),
                "invalid or duplicate uid"
            );
            let uuid = uuid::Uuid::parse_str(&r.uuid)
                .map_err(|_| anyhow::anyhow!("invalid UUID for uid {id}"))?
                .into_bytes();
            ensure!(
                !next.vless.contains_key(&uuid),
                "duplicate UUID in panel snapshot"
            );
            let hash: [u8; 32] = Sha256::digest(r.uuid.as_bytes()).into();
            let mut trojan = [0; 56];
            hex::encode_to_slice(Sha224::digest(r.uuid.as_bytes()), &mut trojan)?;
            if let Some(n) = r.alive_ip {
                counts.get_or_insert_with(Counts::new).insert(id, n);
            }
            let limit = if local_limit > 0 {
                local_limit
            } else {
                r.device_limit.unwrap_or_default().max(0) as usize
            };
            let user = self
                .by_id
                .get(&id)
                .filter(|old| old.hash == hash && old.limit == limit)
                .cloned()
                .unwrap_or_else(|| {
                    Arc::new(User {
                        generation: next_generation(),
                        id,
                        uuid,
                        hash,
                        limit,
                        meter: meters.get(&id).cloned().unwrap_or_default(),
                        revoke: CancellationToken::new(),
                    })
                });
            next.vless.insert(uuid, user.clone());
            next.anytls.insert(hash, user.clone());
            next.trojan.insert(trojan, user.clone());
            next.by_id.insert(id, user);
        }
        Ok((next, counts))
    }
    pub fn set_counts(&self, alive: &Counts) {
        for (id, u) in &self.by_id {
            u.meter.devices.lock().unwrap().baseline =
                alive.get(id).copied().unwrap_or(0).max(0) as usize;
        }
    }
    pub fn retire(&self, next: &Users) {
        for (id, old) in &self.by_id {
            if !next.by_id.get(id).is_some_and(|u| Arc::ptr_eq(u, old)) {
                old.revoke.cancel()
            }
        }
    }
}
fn next_generation() -> u64 {
    static SERIAL: AtomicU64 = AtomicU64::new(1);
    SERIAL.fetch_add(1, Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    const ID: &str = "12345678-abcd-40cb-8e05-0123456789ab";
    fn snapshot(items: serde_json::Value) -> Snapshot {
        serde_json::from_value(json!({"users":items})).unwrap()
    }
    #[test]
    fn duplicate_uuid_does_not_retire_valid_user() {
        let mut users = Users::default();
        (users, _) = users
            .build(snapshot(json!([{"id":1,"uuid":ID}])), 0, &HashMap::new())
            .unwrap();
        let old = &users.by_id[&1];
        let invalid = snapshot(json!([{"id":1,"uuid":ID},{"id":2,"uuid":ID.to_uppercase()}]));
        assert!(users.build(invalid, 0, &HashMap::new()).is_err());
        assert!(!old.revoke.is_cancelled());
        let (next, _) = users
            .build(snapshot(json!([])), 0, &HashMap::new())
            .unwrap();
        users.retire(&next);
        assert!(old.revoke.is_cancelled());
        assert!(next.trojan.is_empty() && next.vless.is_empty() && next.anytls.is_empty());
        for malformed in ["{}", r#"{"users":null}"#, r#"{"users":[null]}"#] {
            assert!(serde_json::from_str::<Snapshot>(malformed).is_err());
        }
    }
    #[test]
    fn device_limit_is_atomic_and_reuses_active_addresses() {
        let data = snapshot(json!([{"id":7,"uuid":ID,"device_limit":3,"alive_ip":2}]));
        let (users, counts) = Users::default().build(data, 0, &HashMap::new()).unwrap();
        users.set_counts(&counts.unwrap());
        let user = &users.by_id[&7];
        let handles = std::thread::scope(|scope| {
            (1..=32)
                .map(|i| scope.spawn(move || user.admit([10, 0, 0, i].into())))
                .collect::<Vec<_>>()
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(handles.len(), 1);
        let ip = handles[0].ip;
        assert_eq!(user.meter.drain().1, vec![ip]);
        assert_eq!(user.meter.drain().1, vec![ip]);
        users.set_counts(&Counts::from([(7, 3)]));
        assert!(user.admit(ip).is_some());
        assert!(user.admit([10, 0, 0, 44].into()).is_none());
    }
    #[test]
    fn retry_keeps_concurrent_traffic() {
        let meter = Meter::default();
        meter.up.store(21, Relaxed);
        let (failed, _) = meter.drain();
        meter.up.fetch_add(3, Relaxed);
        meter.down.fetch_add(4, Relaxed);
        meter.restore(failed);
        assert_eq!(meter.drain().0, [24, 4]);
        assert!(meter.empty());
    }
}
