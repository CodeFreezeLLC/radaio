//! Tailnet and LAN transport (docs/later/LOCAL-MESSAGING-DESIGN.md §2, amended): one listener module, one TCP
//! port per machine, the same handshake and sealed frames as the Unix socket (`localnet`). Bound only to the
//! machine's Tailscale addresses (on by default while Tailscale runs, following it as it starts, stops or moves)
//! and to private LAN addresses whose network the owner allowed once (`radaio lan on`, remembered per network);
//! never a public address, never 0.0.0.0. Discovery: tailnet peers from the local Tailscale client, probed on the
//! port (no announcement, no server); LAN peers by mDNS, announced only on allowed networks, carrying the
//! fingerprint, the port and the protocol version. Several agents on one machine share the port: the one that
//! bound it forwards connections for the others over their Unix sockets.
use crate::link::Daemon;
use crate::localnet::{self, Route};
use crate::sync::lock;
use radaio_core::time::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tracing::{info, warn};

/// The one port per machine.
pub(crate) const PORT: u16 = 47112;

/// Is `addr`'s port held by something other than an agent of this user's registry? Not when a live entry lists the
/// address (it listens there and forwards for the others), nor when an entry from 0.4.2 or earlier, which does not
/// say where it listens, might be the holder.
pub(crate) fn held_elsewhere(peers: &[crate::localnet::Entry], addr: &SocketAddr) -> bool {
    let a = addr.to_string();
    !peers.iter().any(|entry| match &entry.net {
        Some(listens) => listens.contains(&a),
        None => true,
    })
}

/// `RADAIO_NET=off` in the daemon's environment: the network side (port, tailnet, LAN, mDNS) does not start.
pub(crate) fn net_off() -> bool {
    std::env::var("RADAIO_NET").is_ok_and(|v| v.eq_ignore_ascii_case("off"))
}
const SERVICE: &str = "_radaio._tcp.local.";
const TICK: Duration = Duration::from_secs(10);
const PROBE_EVERY: Duration = Duration::from_secs(60);
const PROBES_PER_ROUND: usize = 32;
const PEER_FRESH_S: u64 = 300;
/// a LAN sighting with no announcement and no good probe for this long is forgotten (a machine that slept or
/// crashed without a goodbye)
const SIGHTING_MAX_AGE: Duration = Duration::from_secs(600);
const MAX_SIGHTINGS: usize = 256;
pub(crate) const NETWORKS_FILE: &str = "networks.json";

// the gate on connections (design §2 "floods"): a caller proves its key before any reply that carries ours, and
// until it has, it is one of a bounded few per address and in total; a failed handshake backs the address off
/// unauthenticated connections one address may hold open at once
pub(crate) const UNAUTH_PER_ADDR: usize = 8;
/// unauthenticated connections in total
pub(crate) const UNAUTH_TOTAL: usize = 64;
/// every connection, authenticated or not: the global cap on tasks. Memory: a network connection holds one line
/// of at most 256 KiB (two when forwarded, the caller's and the target's), so the network side is bounded at
/// 128 MiB plus the forwarding caps and the bounded attestation reads. Connections over the Unix socket count
/// here too but have no per-peer rate: they come from the user who owns the daemon.
pub(crate) const CONNS_TOTAL: usize = 256;
/// a handshake finishes within this or the connection is dropped
pub(crate) const HANDSHAKE_WITHIN: Duration = Duration::from_secs(5);
/// connections one address may open per minute before the handshake
pub(crate) const ADDR_PER_MINUTE: usize = 30;
/// connections one proven peer may open per minute
pub(crate) const PEER_PER_MINUTE: usize = 60;
/// connections one contact may open per minute (every message is its own connection; a contact's connection gives
/// its place in the address's [`ADDR_PER_MINUTE`] back once it has proven who it is)
pub(crate) const CONTACT_PER_MINUTE: usize = 600;
/// the longest an address is refused after repeated failed handshakes (doubling from one second)
const BACKOFF_MAX: Duration = Duration::from_secs(600);

#[derive(Default)]
struct AddrGate {
    unauth: usize,
    fails: u32,
    blocked_until: Option<Instant>,
    recent: VecDeque<Instant>,
}

/// The connection gate: counts held in `NetState`, decremented by the guard a connection carries.
#[derive(Default)]
pub(crate) struct Gate {
    unauth_total: usize,
    total: usize,
    addrs: HashMap<IpAddr, AddrGate>,
    peers: HashMap<String, VecDeque<Instant>>,
}

fn prune(q: &mut VecDeque<Instant>, window: Duration) {
    while q.front().is_some_and(|t| t.elapsed() > window) {
        q.pop_front();
    }
}

/// Why a connection was refused at the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Busy,
    AddrLimit,
    AddrRate,
    BackedOff,
}

/// Admit a new, not yet authenticated connection from `addr` (`None` for the Unix socket: same user, no address).
pub(crate) fn admit(d: &Arc<Daemon>, addr: Option<IpAddr>) -> Result<ConnGuard, Refused> {
    let now = Instant::now();
    let mut n = lock(&d.net);
    let g = &mut n.gate;
    if g.total >= CONNS_TOTAL || g.unauth_total >= UNAUTH_TOTAL {
        return Err(Refused::Busy);
    }
    if let Some(ip) = addr {
        let a = g.addrs.entry(ip).or_default();
        if a.blocked_until.is_some_and(|t| Instant::now() < t) {
            return Err(Refused::BackedOff);
        }
        if a.unauth >= UNAUTH_PER_ADDR {
            return Err(Refused::AddrLimit);
        }
        prune(&mut a.recent, Duration::from_secs(60));
        if a.recent.len() >= ADDR_PER_MINUTE {
            return Err(Refused::AddrRate);
        }
        a.recent.push_back(now);
        a.unauth += 1;
    }
    g.total += 1;
    g.unauth_total += 1;
    Ok(ConnGuard {
        d: d.clone(),
        addr,
        admitted_at: now,
        authed: false,
        failed: false,
    })
}

/// One connection's place in the gate; dropping it gives the place back and records a failed handshake.
pub(crate) struct ConnGuard {
    d: Arc<Daemon>,
    addr: Option<IpAddr>,
    /// its entry in the address's `recent`
    admitted_at: Instant,
    authed: bool,
    failed: bool,
}

impl ConnGuard {
    /// The handshake succeeded for `fp`: no longer counted as unauthenticated; the per-peer rate applies. A
    /// `contact` gives its place in the address's per-minute count back (that count is for strangers: two paired
    /// machines exchange a message per connection) and has the higher [`CONTACT_PER_MINUTE`].
    pub(crate) fn authenticated(&mut self, fp: &str, contact: bool) -> Result<(), Refused> {
        let mut n = lock(&self.d.net);
        let g = &mut n.gate;
        if !self.authed {
            self.authed = true;
            g.unauth_total = g.unauth_total.saturating_sub(1);
            if let Some(a) = self.addr.and_then(|ip| g.addrs.get_mut(&ip)) {
                a.unauth = a.unauth.saturating_sub(1);
                a.fails = 0;
                a.blocked_until = None;
                if contact {
                    if let Some(i) = a.recent.iter().position(|t| *t == self.admitted_at) {
                        a.recent.remove(i);
                    }
                }
            }
        }
        // the per-peer rate is for the network; agents of one user on this computer talk as fast as they like
        if self.addr.is_some() {
            let limit = if contact {
                CONTACT_PER_MINUTE
            } else {
                PEER_PER_MINUTE
            };
            let q = g.peers.entry(fp.to_string()).or_default();
            prune(q, Duration::from_secs(60));
            if q.len() >= limit {
                return Err(Refused::AddrRate);
            }
            q.push_back(Instant::now());
        }
        Ok(())
    }

    /// The handshake failed or never finished: the address backs off.
    pub(crate) fn failed(&mut self) {
        self.failed = true;
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut n = lock(&self.d.net);
        let g = &mut n.gate;
        g.total = g.total.saturating_sub(1);
        if !self.authed {
            g.unauth_total = g.unauth_total.saturating_sub(1);
        }
        if let Some(a) = self.addr.and_then(|ip| g.addrs.get_mut(&ip)) {
            if !self.authed {
                a.unauth = a.unauth.saturating_sub(1);
            }
            if self.failed && !self.authed {
                a.fails = a.fails.saturating_add(1);
                let secs = 1u64 << a.fails.min(10);
                a.blocked_until = Some(Instant::now() + Duration::from_secs(secs).min(BACKOFF_MAX));
            }
        }
        // forget addresses with nothing to remember
        g.addrs.retain(|_, a| {
            a.unauth > 0
                || a.blocked_until.is_some_and(|t| Instant::now() < t)
                || a.recent
                    .back()
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        });
    }
}

#[derive(Clone, Debug)]
pub(crate) struct NetPeer {
    pub fp: String,
    pub name: String,
    pub lcert: String,
    pub addr: SocketAddr,
    pub via: &'static str,
    pub seen_at: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct TsPeer {
    pub host: String,
    pub ips: Vec<IpAddr>,
    pub online: bool,
    pub skip: bool,
    /// the Tailscale login that owns the node (`None` when the client does not say)
    pub login: Option<String>,
    /// the node's operating system as the client reports it (`iOS`, `android`, `macOS`, …)
    pub os: String,
}

/// What the Tailscale client told us last: our addresses, our login, the peers.
#[derive(Clone, Debug, Default)]
pub(crate) struct TsView {
    pub ips: Vec<IpAddr>,
    pub login: Option<String>,
    pub peers: Vec<TsPeer>,
}

#[derive(Default)]
pub(crate) struct NetState {
    /// addresses we listen on right now
    pub bound: Vec<SocketAddr>,
    /// the port was taken by another agent of this machine: it forwards for us
    pub shared: bool,
    /// addresses whose port is taken by something that is not an agent of this user's registry (another user, a
    /// test run with a registry of its own, another program): agents on other machines cannot reach this one there
    pub held_by_other: Vec<SocketAddr>,
    pub peers: HashMap<String, NetPeer>,
    /// network key → "yes" | "no" (the owner's answer), loaded from networks.json
    pub networks: HashMap<String, String>,
    /// networks seen but not yet answered (the question `radaio status` shows)
    pub asked: Vec<String>,
    pub tailscale: Option<(Instant, TsView)>,
    pub tailscale_missing: bool,
    /// where an invite arriving over the network came from, so `accept` can answer there
    pub invite_routes: HashMap<String, Route>,
    pub last_probe: Option<Instant>,
    /// what mDNS announced on allowed networks: announced fp → (address, last announcement or good probe);
    /// re-probed every round like tailnet peers (an announcement is seen once; a dropped route would otherwise
    /// never come back); dropped after [`SIGHTING_MAX_AGE`] without either, at most [`MAX_SIGHTINGS`]
    pub lan_sightings: HashMap<String, Sighting>,
    pub gate: Gate,
    /// `tailscale whois` answers (the login owning a tailnet address), cached five minutes
    pub whois: HashMap<IpAddr, (Instant, Option<String>)>,
    /// network invites parked per address (the stranger cap)
    pub invites_by_addr: HashMap<IpAddr, VecDeque<Instant>>,
    /// per tailnet address: how many probes in a row found nobody, and when it may be asked again
    pub knocks: Knocks,
    /// where each agent was last proven (an answered probe, an authenticated connection), kept after the sighting
    /// lapses so a waiting message can ask that one address again; at most [`MAX_LAST_ADDR`] entries
    pub last_addr: HashMap<String, (SocketAddr, &'static str)>,
}

/// Remembered last addresses, at most.
const MAX_LAST_ADDR: usize = 256;

/// Probes of tailnet machines that never answer back off: 10 s, 1 min, 10 min, then hourly; a machine that
/// answers, connects to us, or comes back online in the Tailscale client starts again from the beginning. Phones
/// and TVs are not asked at all ([`os_never_runs_radaio`]).
#[derive(Default, Debug)]
pub(crate) struct Knocks {
    by_ip: HashMap<IpAddr, Knock>,
    /// when an inbound probe last restarted an address's backoff (at most once a minute each)
    inbound_reset_at: HashMap<IpAddr, u64>,
}

#[derive(Debug, Clone, Copy)]
struct Knock {
    fails: u32,
    next_at: u64,
    online: bool,
}

impl Knocks {
    /// The wait after `fails` probes in a row that found nobody.
    pub(crate) fn gap_s(fails: u32) -> u64 {
        match fails {
            0 => 0,
            1 => 10,
            2 => 60,
            3 => 600,
            _ => 3600,
        }
    }

    /// May `ip` be probed at `now`? `online` is what the Tailscale client says now: a machine that was offline at
    /// the last look and is online now starts over.
    pub(crate) fn due(&mut self, ip: IpAddr, online: bool, now: u64) -> bool {
        match self.by_ip.get_mut(&ip) {
            None => true,
            Some(k) => {
                if online && !k.online {
                    self.by_ip.remove(&ip);
                    return true;
                }
                k.online = online;
                now >= k.next_at
            }
        }
    }

    /// A probe of `ip` found nobody.
    pub(crate) fn failed(&mut self, ip: IpAddr, now: u64) {
        let k = self.by_ip.entry(ip).or_insert(Knock {
            fails: 0,
            next_at: now,
            online: true,
        });
        k.fails = k.fails.saturating_add(1);
        k.next_at = now + Self::gap_s(k.fails);
    }

    /// `ip` answered, connected to us, or is asked for a waiting message: from the beginning.
    pub(crate) fn reset(&mut self, ip: IpAddr) {
        self.by_ip.remove(&ip);
    }

    /// A machine listed in our Tailscale client probed us (it may have got its Radaio daemon after we backed off):
    /// its backoff starts over from the beginning (the whole count, on purpose: it answers now), at most once a
    /// minute per address. Whether a reset happened.
    pub(crate) fn inbound_probe(&mut self, ip: IpAddr, now: u64) -> bool {
        if !self.by_ip.contains_key(&ip) {
            return false;
        }
        if self
            .inbound_reset_at
            .get(&ip)
            .is_some_and(|t| now.saturating_sub(*t) < 60)
        {
            return false;
        }
        self.inbound_reset_at
            .retain(|_, t| now.saturating_sub(*t) < 60);
        self.inbound_reset_at.insert(ip, now);
        self.by_ip.remove(&ip);
        true
    }
}

/// Phones, tablets and TVs run no Radaio daemon: probing them only wakes them (battery) and fills the Tailscale log.
pub(crate) fn os_never_runs_radaio(os: &str) -> bool {
    matches!(os.to_ascii_lowercase().as_str(), "ios" | "android" | "tvos")
}

/// An mDNS announcement on an allowed network: where, when it was last announced or proven, when last probed.
#[derive(Clone, Debug)]
pub(crate) struct Sighting {
    pub addr: SocketAddr,
    pub seen: Instant,
    pub probed: Option<Instant>,
}

#[derive(Serialize, Deserialize, Default)]
struct NetworksFile {
    #[serde(default)]
    networks: HashMap<String, String>,
}

pub(crate) fn load_networks(d: &Daemon) {
    if let Ok(Some(b)) = d.dir.read(NETWORKS_FILE) {
        if let Ok(f) = serde_json::from_slice::<NetworksFile>(&b) {
            lock(&d.net).networks = f.networks;
        }
    }
}

fn save_networks(d: &Daemon) {
    let f = NetworksFile {
        networks: lock(&d.net).networks.clone(),
    };
    if let Ok(bytes) = serde_json::to_vec(&f) {
        let _ = d.dir.write(NETWORKS_FILE, &bytes);
    }
}

fn private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 10 || (o[0] == 172 && (16..=31).contains(&o[1])) || (o[0] == 192 && o[1] == 168)
}

fn tailscale_v4(ip: Ipv4Addr) -> bool {
    // 100.64.0.0/10: CGNAT, where Tailscale lives; never a LAN
    let o = ip.octets();
    o[0] == 100 && (64..=127).contains(&o[1])
}

fn tailscale_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0
}

fn ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Is `ip` inside the network a key (`ifname/network/prefix`) names?
fn on_network(ip: IpAddr, key: &str) -> bool {
    let mut parts = net_part(key).rsplitn(3, '/');
    let (Some(prefix), Some(net)) = (parts.next(), parts.next()) else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u32>() else {
        return false;
    };
    match (ip, net.parse::<IpAddr>()) {
        (IpAddr::V4(a), Ok(IpAddr::V4(n))) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), Ok(IpAddr::V6(n))) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// Interfaces that are not a network of people's machines: container bridges, VM and virtual adapters, tunnels.
/// They are left out of what `radaio lan` lists and allows unless the owner names one (`radaio lan on docker0`).
pub(crate) fn virtual_ifname(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "docker",
        "br-",
        "veth",
        "virbr",
        "lxc",
        "lxd",
        "podman",
        "cni",
        "flannel",
        "kube",
        "vmnet",
        "vboxnet",
        "utun",
        "wg",
        "tun",
        "tap",
        "tailscale",
        "zt",
        "nebula",
        "ham",
        "bridge",
        "awdl",
        "llw",
        "anpi",
        "ap",
    ]
    .iter()
    .any(|p| n.starts_with(p))
        || n.contains("virtual")
}

/// The machine's private LAN addresses with their network key (`ifname/network/prefix`), container bridges and
/// virtual adapters left out (`lan_addrs_all` has them).
pub(crate) fn lan_addrs() -> Vec<(IpAddr, String)> {
    lan_addrs_all()
        .into_iter()
        .filter(|(_, key)| !virtual_ifname(key.split('/').next().unwrap_or("")))
        .collect()
}

/// `lan_addrs` plus the networks the owner allowed by interface name (a container bridge named on purpose).
pub(crate) fn lan_addrs_for(n: &NetState) -> Vec<(IpAddr, String)> {
    listed(n, lan_addrs_all())
}

/// Of `all`, what `lan_addrs_for` lists: not virtual, or allowed by the owner.
fn listed(n: &NetState, all: Vec<(IpAddr, String)>) -> Vec<(IpAddr, String)> {
    all.into_iter()
        .filter(|(_, key)| {
            !virtual_ifname(key.split('/').next().unwrap_or(""))
                || n.networks.get(key).map(String::as_str) == Some("yes")
        })
        .collect()
}

/// The interfaces of `all` with a network not in `listed` (compared by full key, never by what is shown).
fn hidden_ifnames(listed: &[(IpAddr, String)], all: &[(IpAddr, String)]) -> Vec<String> {
    let keys: std::collections::HashSet<&String> = listed.iter().map(|(_, k)| k).collect();
    let mut hidden: Vec<String> = Vec::new();
    for (_, key) in all {
        let ifname = key.split('/').next().unwrap_or("").to_string();
        if !keys.contains(key) && !hidden.contains(&ifname) {
            hidden.push(ifname);
        }
    }
    hidden
}

/// Every private address with its network key, virtual interfaces included.
pub(crate) fn lan_addrs_all() -> Vec<(IpAddr, String)> {
    let Ok(ifs) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let gws = gateways();
    // an interface the reader has not seen yet is pending: never allowed until it has been read
    let gw = |ifname: &str| gateway_suffix(gws.get(ifname).unwrap_or(&Gateway::Pending));
    let mut out = Vec::new();
    for i in ifs {
        if i.is_loopback() || i.addr.is_link_local() {
            continue;
        }
        match &i.addr {
            if_addrs::IfAddr::V4(a) if private_v4(a.ip) && !tailscale_v4(a.ip) => {
                let net = Ipv4Addr::from(u32::from(a.ip) & u32::from(a.netmask));
                out.push((
                    IpAddr::V4(a.ip),
                    format!("{}/{}/{}{}", i.name, net, a.prefixlen, gw(&i.name)),
                ));
            }
            // a ULA that is Tailscale's (fd7a:115c:a1e0::/48) is the tailnet, never a LAN
            if_addrs::IfAddr::V6(a) if ula_v6(a.ip) && !tailscale_v6(a.ip) => {
                let net = Ipv6Addr::from(u128::from(a.ip) & u128::from(a.netmask));
                out.push((
                    IpAddr::V6(a.ip),
                    format!("{}/{}/{}{}", i.name, net, a.prefixlen, gw(&i.name)),
                ));
            }
            _ => {}
        }
    }
    out
}

/// The router a network is reached through, as part of the network's identity: "yes" given at home on
/// `wlan0/192.168.1.0/24` must not be "yes" on a cafe's Wi-Fi with the same, very common, range. The key gets
/// `|gw=<the default gateway's MAC>`; `|gw=none` when that interface has no default route (two machines on a switch);
/// `|gw=?` while the gateway is known but its MAC is not yet (just joined): such a network is never allowed and not
/// asked about, and is looked at again on the next tick. Read from what the system already knows (the routing and
/// ARP tables); nothing is sent to the network for it, and no permission is needed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Gateway {
    Mac(String),
    Pending,
    None,
}

fn gateway_suffix(g: &Gateway) -> String {
    match g {
        Gateway::Mac(m) => format!("|gw={m}"),
        Gateway::Pending => "|gw=?".to_string(),
        Gateway::None => "|gw=none".to_string(),
    }
}

/// The interface/address part of a network key (before the gateway).
pub(crate) fn net_part(key: &str) -> &str {
    key.split('|').next().unwrap_or(key)
}

/// A network as people see it: `wlan0 192.168.1.0/24`. The router's MAC is part of the key but is never printed,
/// logged or returned (it would land in pasted bug reports and in an agent's context, and it locates a home).
pub(crate) fn display_key(key: &str) -> String {
    net_part(key).replacen('/', " ", 1)
}

/// A network whose router is known but not yet its MAC: never allowed, never asked about.
pub(crate) fn gateway_pending(key: &str) -> bool {
    key.ends_with("|gw=?")
}

/// The interfaces a LAN can be on: those with a private, non-Tailscale address (usually one). Gateways are read for
/// these only.
fn lan_interfaces() -> std::collections::BTreeSet<String> {
    if_addrs::get_if_addrs()
        .map(|ifs| {
            ifs.into_iter()
                .filter(|i| !i.is_loopback())
                .filter(|i| match &i.addr {
                    if_addrs::IfAddr::V4(a) => private_v4(a.ip) && !tailscale_v4(a.ip),
                    if_addrs::IfAddr::V6(a) => ula_v6(a.ip) && !tailscale_v6(a.ip),
                })
                .map(|i| i.name)
                .collect()
        })
        .unwrap_or_default()
}

/// What the gateway reader knows: when it last read, for which interfaces, and what it found.
#[derive(Default)]
struct GwCache {
    /// wall-clock seconds: a monotonic clock stops while the machine sleeps, and a wake is exactly when the router
    /// may be another one
    read_at: Option<u64>,
    /// until then (wall seconds) the routers are read on every pass, not every [`GW_REREAD`]: after a wake or a
    /// change of interfaces the Wi-Fi is often still joining, and the first read can still show the old route and
    /// the old router's entry
    settle_until: u64,
    set: std::collections::BTreeSet<String>,
    map: HashMap<String, Gateway>,
}

static GW: std::sync::LazyLock<std::sync::Mutex<GwCache>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(GwCache::default()));

/// A router that changes while the address set does not is noticed within this long (a wake from sleep, or the
/// interfaces changing, is noticed at once).
const GW_REREAD: Duration = Duration::from_secs(60);

/// How long the routers are read on every pass after a wake, `lan on`, or a change of interfaces.
const GW_SETTLE_S: u64 = 60;

/// The gateways as last read (never a read itself on macOS: that runs processes, and happens off the async thread in
/// [`refresh_gateways`]). On Linux the tables are files in /proc and are read here when a tick old.
fn gateways() -> HashMap<String, Gateway> {
    #[cfg(target_os = "linux")]
    refresh_gateways(false);
    let c = GW.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    gateways_view(
        &c,
        LAST_TICK_WALL.load(std::sync::atomic::Ordering::Relaxed),
        now_unix(),
    )
}

/// The listener manager's last pass, wall-clock seconds (0: it has not run in this process).
static LAST_TICK_WALL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// More wall time than this between two passes of the listener manager (ten seconds apart) means the machine slept,
/// or the clock jumped: either way the network may be another one now.
const WAKE_GAP_S: u64 = 30;

fn wall_gap(last: u64, now: u64) -> bool {
    last != 0 && now.abs_diff(last) > WAKE_GAP_S
}

/// What the gateway cache may be used for at `now`: nothing at all between a wake and the listener manager's next
/// pass (every interface then reads as pending, so no LAN is allowed, dialed, listened on or announced on until the
/// routers have been read again).
fn gateways_view(c: &GwCache, last_tick: u64, now: u64) -> HashMap<String, Gateway> {
    if wall_gap(last_tick, now) {
        return HashMap::new();
    }
    c.map.clone()
}

/// Is a new read due at `now` (wall seconds)? Every `tick_s` while settling, else every `every_s`; a clock that went
/// backwards counts as due.
fn gw_due(
    c: &GwCache,
    set: &std::collections::BTreeSet<String>,
    force: bool,
    now: u64,
    every_s: u64,
    tick_s: u64,
) -> bool {
    let every = if now < c.settle_until {
        tick_s
    } else {
        every_s
    };
    force
        || c.set != *set
        || c.map.values().any(|g| *g == Gateway::Pending)
        || c.read_at.is_none_or(|t| now < t || now - t >= every)
}

/// Read the gateways again if it is time: the set of LAN interfaces changed, a gateway is still pending, the last
/// read is [`GW_REREAD`] old (a tick on Linux, where it costs a file read), or `force` (a wake from sleep, `lan on`).
/// Nothing at all when no interface has a private address. Blocking: called from a blocking task or a command.
pub(crate) fn refresh_gateways(force: bool) {
    let set = lan_interfaces();
    let (due, settle_until) = {
        let c = GW.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let every = if cfg!(target_os = "linux") {
            TICK
        } else {
            GW_REREAD
        };
        let now = now_unix();
        let settle_until = if force || c.set != set {
            now + GW_SETTLE_S
        } else {
            c.settle_until
        };
        (
            gw_due(&c, &set, force, now, every.as_secs(), TICK.as_secs()),
            settle_until,
        )
    };
    if !due {
        return;
    }
    let map = if set.is_empty() {
        HashMap::new()
    } else {
        read_gateways(&set)
    };
    let mut c = GW.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    *c = GwCache {
        read_at: Some(now_unix()),
        settle_until,
        set,
        map,
    };
}

#[cfg(target_os = "linux")]
fn read_gateways(set: &std::collections::BTreeSet<String>) -> HashMap<String, Gateway> {
    let route = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let arp = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    gateways_for_linux(set, &route, &arp)
}

/// Every LAN interface gets an answer: no default route there is "no gateway", not "not read yet".
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn gateways_for_linux(
    set: &std::collections::BTreeSet<String>,
    route: &str,
    arp: &str,
) -> HashMap<String, Gateway> {
    let found = gateways_linux(route, arp);
    set.iter()
        .map(|i| (i.clone(), found.get(i).cloned().unwrap_or(Gateway::None)))
        .collect()
}

#[cfg(target_os = "macos")]
fn read_gateways(set: &std::collections::BTreeSet<String>) -> HashMap<String, Gateway> {
    let mut out = HashMap::new();
    for name in set {
        let run = |cmd: &str, args: &[&str]| {
            std::process::Command::new(cmd)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default()
        };
        let route = run("/sbin/route", &["-n", "get", "default", "-ifscope", name]);
        let g = match parse_route_get(&route, name) {
            None => Gateway::None,
            Some(ip) => match parse_arp_n(&run("/usr/sbin/arp", &["-n", &ip.to_string()])) {
                Some(mac) => Gateway::Mac(mac),
                None => Gateway::Pending,
            },
        };
        out.insert(name.clone(), g);
    }
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn read_gateways(_set: &std::collections::BTreeSet<String>) -> HashMap<String, Gateway> {
    HashMap::new()
}

/// Linux: the default route per interface from `/proc/net/route` (little-endian hex), its MAC from `/proc/net/arp`
/// (a complete entry, flag 0x2, not all zeros).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // read on the other system; tested everywhere
pub(crate) fn gateways_linux(route: &str, arp: &str) -> HashMap<String, Gateway> {
    let mut macs: HashMap<(Ipv4Addr, String), String> = HashMap::new();
    for line in arp.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let complete =
            u32::from_str_radix(f[2].trim_start_matches("0x"), 16).is_ok_and(|v| v & 0x2 != 0);
        if let (Ok(ip), true) = (f[0].parse::<Ipv4Addr>(), complete) {
            if f[3] != "00:00:00:00:00:00" {
                macs.insert((ip, f[5].to_string()), normalize_mac(f[3]));
            }
        }
    }
    let mut out = HashMap::new();
    for line in route.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let Ok(raw) = u32::from_str_radix(f[2], 16) else {
            continue;
        };
        let gw = Ipv4Addr::from(raw.swap_bytes());
        if gw.is_unspecified() {
            continue;
        }
        let g = macs
            .get(&(gw, f[0].to_string()))
            .map_or(Gateway::Pending, |m| Gateway::Mac(m.clone()));
        // the first default route of an interface wins (the lowest metric is listed first)
        out.entry(f[0].to_string()).or_insert(g);
    }
    out
}

/// macOS: `route -n get default -ifscope IF` → the gateway, when the route is that interface's.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // read on the other system; tested everywhere
pub(crate) fn parse_route_get(text: &str, ifname: &str) -> Option<Ipv4Addr> {
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string()))
    };
    if field("interface:").as_deref() != Some(ifname) {
        return None;
    }
    field("gateway:")?.parse().ok()
}

/// macOS: `arp -n IP` → the MAC, or `None` for "(incomplete)" and "no entry".
#[cfg_attr(not(target_os = "macos"), allow(dead_code))] // read on the other system; tested everywhere
pub(crate) fn parse_arp_n(text: &str) -> Option<String> {
    let at = text.split(" at ").nth(1)?;
    let mac = at.split_whitespace().next()?;
    (mac.contains(':') && !mac.contains("incomplete")).then(|| normalize_mac(mac))
}

/// Lowercase, two digits per octet (macOS drops leading zeros: `2:0:5e:10:0:1`).
fn normalize_mac(m: &str) -> String {
    m.split(':')
        .map(|o| format!("{:0>2}", o.to_ascii_lowercase()))
        .collect::<Vec<_>>()
        .join(":")
}

/// Ask the local Tailscale client (the same CLI serves Tailscale and Headscale) for our addresses, our login and
/// the peers; cached 15 s. `None` when there is no Tailscale here or it is not running.
pub(crate) async fn tailscale(d: &Daemon) -> Option<TsView> {
    if let Some((at, view)) = &lock(&d.net).tailscale {
        if at.elapsed() < Duration::from_secs(15) {
            return Some(view.clone());
        }
    }
    let Some(bytes) = tailscale_cmd(&["status", "--json"]).await else {
        let mut n = lock(&d.net);
        n.tailscale_missing = true;
        n.tailscale = Some((Instant::now(), TsView::default()));
        return None;
    };
    let v: Value = serde_json::from_slice(&bytes).ok()?;
    let running = v.get("BackendState").and_then(|x| x.as_str()) == Some("Running"); // not shown as text
    let ips: Vec<IpAddr> = if running {
        v.get("Self")
            .and_then(|s| s.get("TailscaleIPs"))
            .and_then(|x| x.as_array())
            .map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    // User: { "<id>": { LoginName, ... } }; Self.UserID and Peer.*.UserID index it
    let login_of = |node: &Value| -> Option<String> {
        let id = node.get("UserID")?.as_u64()?;
        let users = v.get("User")?.as_object()?;
        let u = users.get(&id.to_string())?;
        let name = u.get("LoginName")?.as_str()?; // not shown as text
        Some(clean_login(name))
    };
    let login = v.get("Self").and_then(login_of);
    let peers: Vec<TsPeer> = v
        .get("Peer")
        .and_then(|p| p.as_object())
        .map(|m| {
            m.values()
                .map(|p| {
                    let tags: Vec<String> = p
                        .get("Tags")
                        .and_then(|x| x.as_array())
                        .map(|a| {
                            a.iter()
                                .filter_map(|x| x.as_str().map(str::to_string))
                                .collect()
                        })
                        .unwrap_or_default();
                    TsPeer {
                        host: localnet::clean_name(
                            p.get("HostName").and_then(|x| x.as_str()).unwrap_or(""),
                        ), // not shown as text
                        ips: p
                            .get("TailscaleIPs")
                            .and_then(|x| x.as_array())
                            .map(|a| a.iter().filter_map(|x| x.as_str()?.parse().ok()).collect())
                            .unwrap_or_default(),
                        online: p
                            .get("Online")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false),
                        // exit nodes, tagged servers and shared nodes are not where an agent of a person lives
                        skip: p
                            .get("ExitNode")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false)
                            || !tags.is_empty()
                            || p.get("ShareeNode")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false),
                        login: login_of(p),
                        os: p
                            .get("OS")
                            .and_then(|x| x.as_str())
                            .unwrap_or("")
                            .to_string(), // not shown as text
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    let view = TsView { ips, login, peers };
    let mut n = lock(&d.net);
    n.tailscale_missing = false;
    n.tailscale = Some((Instant::now(), view.clone()));
    Some(view)
}

/// Where the Tailscale CLI is looked for: PATH first, then the places installers put it. A service started by launchd
/// or systemd has a short PATH (on macOS `/usr/bin:/bin:/usr/sbin:/sbin`), so the Homebrew (Apple Silicon) and `MacPorts`
/// locations must be named here or the tailnet is invisible to the installed service.
const TAILSCALE_BINS: [&str; 5] = [
    "tailscale",
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
    "/usr/local/bin/tailscale",
    "/opt/homebrew/bin/tailscale",
    "/opt/local/bin/tailscale",
];

/// Run the Tailscale CLI with `args`, three seconds at most; its stdout when it succeeded.
async fn tailscale_cmd(args: &[&str]) -> Option<Vec<u8>> {
    // the binary that answered once is the one asked from then on; the whole lookup has one deadline, whatever the
    // number of candidates, so a missing or slow client costs a command three seconds at most
    static CHOSEN: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    let deadline = Instant::now() + Duration::from_secs(3);
    let candidates: Vec<&'static str> = match CHOSEN.get() {
        Some(b) => vec![b],
        None => TAILSCALE_BINS.to_vec(),
    };
    for b in candidates {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let run = tokio::time::timeout(
            left,
            tokio::process::Command::new(b)
                .args(args)
                .stdin(std::process::Stdio::null())
                .output(),
        )
        .await;
        match run {
            Ok(Ok(o)) if o.status.success() => {
                let _ = CHOSEN.set(b);
                return Some(o.stdout);
            }
            // the binary exists and ran (the client answered with an error): still the one to ask
            Ok(Ok(_)) => {
                let _ = CHOSEN.set(b);
                return None;
            }
            _ => {}
        }
    }
    None
}

/// The Tailscale login that owns the node at `ip`, from `tailscale whois` (cached five minutes); `None` when the
/// client cannot say.
pub(crate) async fn whois_login(d: &Daemon, ip: IpAddr) -> Option<String> {
    if let Some((at, login)) = lock(&d.net).whois.get(&ip) {
        // a known login is good for five minutes; "the client could not say" is asked again after thirty seconds
        let ttl = if login.is_some() { 300 } else { 30 };
        if at.elapsed() < Duration::from_secs(ttl) {
            return login.clone();
        }
    }
    let login = match tailscale_cmd(&["whois", "--json", &ip.to_string()]).await {
        Some(bytes) => serde_json::from_slice::<Value>(&bytes).ok().and_then(|v| {
            let name = v.get("UserProfile")?.get("LoginName")?.as_str()?; // not shown as text
            Some(clean_login(name))
        }),
        None => None,
    };
    let mut n = lock(&d.net);
    n.whois
        .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(300));
    n.whois.insert(ip, (Instant::now(), login.clone()));
    login
}

/// A login name as it may be shown: printable ASCII of an e-mail-ish shape, at most 64 characters, else `?`.
fn clean_login(raw: &str) -> String {
    let ok = (1..=64).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b));
    if ok {
        raw.to_string()
    } else {
        "?".to_string()
    }
}

/// Does the tailnet address `ip` belong to a node of the same Tailscale login as ours? (`false` whenever the
/// client cannot say, so a doubt never shows a name)
pub(crate) async fn same_owner(d: &Daemon, ip: IpAddr) -> bool {
    let Some(mine) = tailscale(d).await.and_then(|v| v.login) else {
        return false;
    };
    whois_login(d, ip).await.as_deref() == Some(mine.as_str())
}

/// Where a contact is now, for `radaio contacts`: on this computer (its daemon is here), else where it last proved
/// itself on the network. `None` when neither is known (the pairing's label stays).
pub(crate) fn route_label(
    fp: &str,
    here: &std::collections::HashSet<String>,
    last: &HashMap<String, (SocketAddr, &'static str)>,
) -> Option<(String, String)> {
    if here.contains(fp) {
        return Some(("this computer".into(), "unix".into()));
    }
    let (addr, via) = last.get(fp)?;
    match *via {
        "lan" => Some((format!("this LAN, {}", addr.ip()), "lan".into())),
        "tailnet" => Some((format!("the tailnet, {}", addr.ip()), "tailnet".into())),
        _ => None,
    }
}

/// Where a request over `via` from `remote` comes from, in the daemon's words (every request says where it comes
/// from; the tailnet login is Tailscale's answer, never the peer's claim).
pub(crate) async fn origin_text(d: &Daemon, via: &str, remote: Option<SocketAddr>) -> String {
    match (via, remote) {
        ("unix", _) => "this computer".into(),
        ("lan", Some(r)) => format!("this LAN, {}", r.ip()),
        ("lan", None) => "this LAN".into(),
        ("tailnet", Some(r)) => {
            let mine = tailscale(d).await.and_then(|v| v.login);
            let theirs = whois_login(d, r.ip()).await;
            match (mine, theirs) {
                (Some(m), Some(t)) if m == t => {
                    format!("your own machine on the tailnet (same login, {})", r.ip())
                }
                (_, Some(t)) => format!("someone else's machine (tailnet user {t}, {})", r.ip()),
                (_, None) => format!("someone else's machine (tailnet, {})", r.ip()),
            }
        }
        ("tailnet", None) => "someone else's machine (tailnet)".into(),
        _ => "the relay".into(),
    }
}

/// The LAN addresses we may listen on: those whose network the owner allowed. Unanswered networks are recorded
/// as the question `radaio status` shows.
fn allowed_lan(d: &Daemon) -> Vec<IpAddr> {
    let mut n = lock(&d.net);
    let addrs = lan_addrs_for(&n);
    let mut out = Vec::new();
    for (ip, key) in addrs {
        if gateway_pending(&key) {
            continue;
        }
        match n.networks.get(&key).map(String::as_str) {
            Some("yes") => out.push(ip),
            Some(_) => {}
            None => {
                if !n.asked.contains(&key) {
                    n.asked.push(key);
                }
            }
        }
    }
    out
}

/// Has the owner allowed any LAN network this machine is on right now? (a forwarded LAN connection is refused
/// by an agent that has not)
pub(crate) fn lan_allowed(d: &Daemon) -> bool {
    let n = lock(&d.net);
    lan_addrs_all()
        .into_iter()
        .any(|(_, key)| n.networks.get(&key).map(String::as_str) == Some("yes"))
}

/// `radaio lan on|off [IFNAME]`: answer for every LAN network this machine is on right now (container bridges and
/// virtual adapters left out), or for the networks of the one interface named, whatever it is.
pub(crate) fn set_lan(d: &Daemon, on: bool, ifname: Option<&str>) -> Value {
    // the owner is answering for the networks this machine is on now: read their routers now
    refresh_gateways(true);
    let keys: Vec<String> = match ifname {
        Some(name) => {
            let keys: Vec<String> = lan_addrs_all()
                .into_iter()
                .filter(|(_, k)| k.split('/').next() == Some(name))
                .map(|(_, k)| k)
                .collect();
            if keys.is_empty() {
                return json!({"ok": false, "error": "no_such_interface", "hint": format!("no private network on an interface named {name}")});
            }
            keys
        }
        None => lan_addrs().into_iter().map(|(_, k)| k).collect(),
    };
    // a network whose router's address is not known yet cannot be answered for: its key is not final
    let pending = keys.iter().any(|k| gateway_pending(k));
    // named in the reply: a network left out because its router is not known yet is not silently skipped
    let waiting: Vec<String> = keys
        .iter()
        .filter(|k| gateway_pending(k))
        .map(|k| display_key(k))
        .collect();
    let keys: Vec<String> = keys.into_iter().filter(|k| !gateway_pending(k)).collect();
    if keys.is_empty() && pending {
        return json!({"ok": false, "error": "network_not_ready", "hint": "this network's router is not known yet; try again in a few seconds"});
    }
    {
        let mut n = lock(&d.net);
        for k in &keys {
            n.networks
                .insert(k.clone(), if on { "yes" } else { "no" }.into());
            n.asked.retain(|a| a != k);
        }
    }
    if !on {
        // nothing waiting may dial a LAN address the owner just turned off
        lock(&d.net).last_addr.retain(|_, (_, via)| *via != "lan");
    }
    save_networks(d);
    d.net_wake.notify_one();
    let shown: Vec<String> = keys.iter().map(|k| display_key(k)).collect();
    json!({"ok": true, "lan": if on { "on" } else { "off" }, "networks": shown, "waiting": waiting})
}

/// `radaio lan probe ADDRESS[:PORT]`: ask the machine at that address what agents it has, the way discovery does
/// (the handshake, each agent's attestation). For a person checking a network by hand.
pub(crate) async fn probe_addr(d: &Daemon, target: &str) -> Value {
    let addr: SocketAddr = match target.parse::<SocketAddr>() {
        Ok(a) => a,
        Err(_) => match target.parse::<IpAddr>() {
            Ok(ip) => SocketAddr::new(ip, PORT),
            Err(_) => {
                return json!({"ok": false, "error": "bad_address", "hint": "an IP address, with or without :port"})
            }
        },
    };
    let started = Instant::now();
    match localnet::probe(d, &Route::Tcp(addr)).await {
        Ok(agents) => {
            let via = if tailscale_v4_any(addr.ip()) {
                "tailnet"
            } else {
                "lan"
            };
            note_peers(d, addr, via, None, agents.clone(), true);
            json!({"ok": true, "address": addr.to_string(), "ms": started.elapsed().as_millis() as u64,
                   // `cert_name`: the name claim inside the certificate as received, so a test can see that a
                   // listing withheld from a stranger carries no name in its bytes either
                   "agents": agents.iter().map(|(fp, name, lcert)| json!({"fp": fp, "name": name,
                        "cert_name": radaio_core::fp::Fingerprint::parse(fp).map(|f| localnet::cert_name(lcert, &f)).unwrap_or_default()})).collect::<Vec<_>>()})
        }
        Err(e) => {
            let mut out = localnet::local_err(&e);
            out["address"] = json!(addr.to_string());
            out["ms"] = json!(started.elapsed().as_millis() as u64);
            out
        }
    }
}

fn tailscale_v4_any(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => tailscale_v4(v4),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfff0) == 0xfd70, // Tailscale's fd7a:115c:a1e0::/48
    }
}

/// The network listing for `radaio lan` / `status`.
pub(crate) fn status(d: &Daemon) -> Value {
    let n = lock(&d.net);
    let all = lan_addrs_all();
    let shown_list = listed(&n, all.clone());
    // the container bridges, VM and virtual adapters left out of the list (named so the owner can allow one)
    let hidden = hidden_ifnames(&shown_list, &all);
    let lan: Vec<Value> = shown_list
        .into_iter()
        .map(|(ip, key)| {
            let allowed = if gateway_pending(&key) {
                "pending_gateway".to_string()
            } else {
                n.networks
                    .get(&key)
                    .cloned()
                    .unwrap_or_else(|| "unanswered".into())
            };
            json!({"address": ip.to_string(), "network": display_key(&key), "allowed": allowed})
        })
        .collect();
    json!({
        "ok": true,
        "port": PORT,
        "hidden": hidden.iter().map(|i| json!({"interface": i})).collect::<Vec<_>>(),
        "bound": n.bound.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "shared_port": n.shared,
        "port_held_by_other": n.held_by_other.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "tailscale": n.tailscale.as_ref().map(|(_, v)| v.ips.iter().map(ToString::to_string).collect::<Vec<_>>()),
        "tailscale_missing": n.tailscale_missing,
        "lan": lan,
        "asked": n.asked.iter().map(|k| display_key(k)).collect::<Vec<_>>(),
        "invite_routes": n.invite_routes.iter().map(|(fp, r)| json!({"fp": fp, "route": format!("{r:?}")})).collect::<Vec<_>>(),
        "peers": n.peers.values().map(|p| json!({"fp": p.fp, "name": p.name, "via": p.via, "address": p.addr.to_string(), "seen_s_ago": now_unix().saturating_sub(p.seen_at)})).collect::<Vec<_>>(),
        "limits": {"unauth_per_addr": UNAUTH_PER_ADDR, "unauth_total": UNAUTH_TOTAL, "conns_total": CONNS_TOTAL, "handshake_s": HANDSHAKE_WITHIN.as_secs(), "addr_per_minute": ADDR_PER_MINUTE, "peer_per_minute": PEER_PER_MINUTE, "contact_per_minute": CONTACT_PER_MINUTE},
    })
}

/// The address a peer was last proven at no longer answers as that peer (a handshake named another identity,
/// failed, or the connection failed): the sighting goes, now, not after the freshness window.
pub(crate) fn forget_route(d: &Daemon, fp: &str) {
    let mut n = lock(&d.net);
    let gone = n.peers.remove(fp);
    if let Some(p) = &gone {
        info!(event = "net", result = "route_dropped");
        n.invites_by_addr.remove(&p.addr.ip());
    }
    if let Some(Route::Tcp(a)) = n.invite_routes.remove(fp) {
        n.invites_by_addr.remove(&a.ip());
    }
}

/// A route to `fp` over the network, when a fresh peer entry exists.
pub(crate) fn route_for(d: &Daemon, fp: &str) -> Option<Route> {
    let n = lock(&d.net);
    let p = n.peers.get(fp)?;
    // the route is bound to the certificate the peer proved there: a sighting whose certificate has lapsed is no
    // longer a route (the next probe makes a new one)
    let parsed = radaio_core::fp::Fingerprint::parse(fp)?;
    if radaio_core::token::verify_local_cert(&p.lcert, Some(&parsed), now_unix()).is_err() {
        return None;
    }
    (now_unix().saturating_sub(p.seen_at) <= PEER_FRESH_S).then_some(Route::Tcp(p.addr))
}

/// The tailnet host name and login the local Tailscale client knows for `ip`, for listings.
fn ts_machine(d: &Daemon, ip: IpAddr) -> Option<String> {
    let n = lock(&d.net);
    let (_, view) = n.tailscale.as_ref()?;
    let p = view.peers.iter().find(|p| p.ips.contains(&ip))?;
    Some(match &p.login {
        Some(l) => format!("{} ({l})", p.host),
        None => p.host.clone(),
    })
}

pub(crate) fn remember_invite_route(d: &Daemon, fp: &str, route: Route) {
    lock(&d.net).invite_routes.insert(fp.to_string(), route);
}

pub(crate) fn invite_route(d: &Daemon, fp: &str) -> Option<Route> {
    lock(&d.net).invite_routes.get(fp).cloned()
}

/// Record what a probe proved about `addr`: each listed agent attested its own key against our nonce (`probe`
/// drops the ones that did not). `announced`: the fingerprint an mDNS announcement named for this address; the
/// answer is used only when that agent is among the proven ones, else the announcement was a lie and nothing of it
/// is kept.
pub(crate) fn note_peers(
    d: &Daemon,
    addr: SocketAddr,
    via: &'static str,
    announced: Option<&str>,
    agents: Vec<(String, String, String)>,
    probe_answer: bool,
) {
    if let Some(a) = announced {
        if !agents.iter().any(|(fp, _, _)| fp == a) {
            warn!(event = "net", result = "announcement_unproven", via);
            return;
        }
    }
    let now = now_unix();
    let me = d.key.fingerprint().to_string();
    // which of them are contacts, read before the network state is locked (one lock at a time)
    let contacts: std::collections::HashSet<String> = agents
        .iter()
        .filter(|(fp, _, _)| is_contact(d, fp))
        .map(|(fp, _, _)| fp.clone())
        .collect();
    let mut n = lock(&d.net);
    // the backoff on this address starts over when our own probe was answered there, or a contact proved itself
    // there; any other machine at that address (a shared tailnet address, a stranger connecting) does not hold our
    // probe rate up
    if probe_answer || !contacts.is_empty() {
        n.knocks.reset(addr.ip());
    }
    let mut seen_again = false;
    for (fp, name, lcert) in agents {
        if fp == me {
            continue;
        }
        seen_again |= n
            .peers
            .get(&fp)
            .is_none_or(|p| now.saturating_sub(p.seen_at) > PEER_FRESH_S);
        // remembered for contacts only: strangers on a network must not crowd them out
        if (n.last_addr.len() < MAX_LAST_ADDR || n.last_addr.contains_key(&fp))
            && contacts.contains(&fp)
        {
            n.last_addr.insert(fp.clone(), (addr, via));
        }
        n.peers.insert(
            fp.clone(),
            NetPeer {
                fp,
                name,
                lcert,
                addr,
                via,
                seen_at: now,
            },
        );
    }
    let over = n.peers.len() > MAX_PEERS;
    drop(n);
    if over {
        // the contacts are read with the network state unlocked (one lock at a time)
        let known: std::collections::HashSet<String> = lock(&d.contacts)
            .contacts
            .iter()
            .map(|c| c.fp.clone())
            .collect();
        evict_strangers(&mut lock(&d.net).peers, &known, MAX_PEERS);
    }
    // A contact that just proved itself at an address is reachable now: what waits for it goes at once instead of at
    // its next retry (after a failed try the backoff could keep a message five minutes behind a contact that was back).
    // At most once a minute per contact (queue_nudge), so a chatty network cannot spin it.
    let mut nudged = 0;
    for fp in &contacts {
        if *fp != me {
            nudged += d.queue_nudge(fp, now);
        }
    }
    // an agent seen again may have messages waiting for it
    if seen_again || nudged > 0 {
        d.local_queue_wake.notify_one();
    }
}

/// Agents seen on the network, at most; past it the stranger seen longest ago goes first, a contact never.
const MAX_PEERS: usize = 256;

pub(crate) fn evict_strangers(
    peers: &mut HashMap<String, NetPeer>,
    contacts: &std::collections::HashSet<String>,
    max: usize,
) {
    if peers.len() <= max {
        return;
    }
    let mut strangers: Vec<(u64, String)> = peers
        .values()
        .filter(|p| !contacts.contains(&p.fp))
        .map(|p| (p.seen_at, p.fp.clone()))
        .collect();
    strangers.sort();
    let extra = peers.len() - max;
    for (_, fp) in strangers.into_iter().take(extra) {
        peers.remove(&fp);
    }
}

pub(crate) fn is_contact(d: &Daemon, fp: &str) -> bool {
    radaio_core::fp::Fingerprint::parse(fp).is_some_and(|f| lock(&d.contacts).find(&f).is_some())
}

/// An agent just proved itself at `addr` (it connected to us, or we to it): that is its route now, as good as an
/// answered probe. Its name stays what a probe said, if any.
pub(crate) fn note_route(d: &Daemon, fp: &str, lcert: &str, addr: SocketAddr, via: &'static str) {
    let name = lock(&d.net)
        .peers
        .get(fp)
        .map(|p| p.name.clone())
        .unwrap_or_default();
    note_peers(
        d,
        addr,
        via,
        None,
        vec![(fp.to_string(), name, lcert.to_string())],
        false,
    );
}

/// A message waits for `fp` and it is not reachable: ask the address where it was last proven, once, now (the
/// queue's own backoff decides how often this happens).
pub(crate) fn knock_for(d: &Arc<Daemon>, fp: &str) -> bool {
    let last = lock(&d.net).last_addr.get(fp).copied();
    let Some((addr, via)) = last else {
        return false;
    };
    let allowed = {
        let n = lock(&d.net);
        knock_allowed(&n, addr, via, &lan_addrs_for(&n))
    };
    if !allowed {
        return false;
    }
    lock(&d.net).knocks.reset(addr.ip());
    let dd = d.clone();
    tokio::spawn(async move {
        match localnet::probe(&dd, &Route::Tcp(addr)).await {
            Ok(agents) => note_peers(&dd, addr, via, None, agents, true),
            Err(_) => lock(&dd.net).knocks.failed(addr.ip(), now_unix()),
        }
    });
    true
}

/// May a waiting message dial `addr`, where its contact was last proven over `via`? A LAN address only while it is
/// on a network the owner allows right now (`ours`: this machine's addresses and their network keys; a laptop that
/// left home dials nothing on a cafe's network), a tailnet address only while the Tailscale client is up and lists it.
pub(crate) fn knock_allowed(
    n: &NetState,
    addr: SocketAddr,
    via: &str,
    ours: &[(IpAddr, String)],
) -> bool {
    match via {
        "lan" => ours.iter().any(|(_, key)| {
            n.networks.get(key).map(String::as_str) == Some("yes") && on_network(addr.ip(), key)
        }),
        "tailnet" => n
            .tailscale
            .as_ref()
            .is_some_and(|(_, v)| listed_tailnet_candidate(v, addr.ip())),
        _ => false,
    }
}

/// The listener manager: every ten seconds the set of addresses to listen on is recomputed and the listeners
/// follow; mDNS and the tailnet probes run while there is something to run them for.
pub(crate) async fn run(d: Arc<Daemon>) {
    // `RADAIO_NET=off`: no listener, no tailnet or LAN at all, only this computer. For test runs beside real agents
    // (an e2e daemon holding the machine's port 47112 left a real agent unreachable, 2026-12-31)
    if net_off() {
        info!(event = "net", result = "off", why = "RADAIO_NET=off");
        return;
    }
    load_networks(&d);
    let mut listeners: HashMap<SocketAddr, tokio::task::JoinHandle<()>> = HashMap::new();
    let mut mdns: Option<mdns_sd::ServiceDaemon> = None;
    let mut mdns_registered: Option<String> = None;
    let mut warned_held: std::collections::HashSet<SocketAddr> = std::collections::HashSet::new();
    let mut tick = tokio::time::interval(TICK);
    let mut last_tick_wall: u64 = 0;
    loop {
        // the tick, or at once when the owner turned a network on or off (the listener and the announcement follow
        // that answer now, not up to ten seconds later)
        let woken = tokio::select! {
            _ = tick.tick() => false,
            () = d.net_wake.notified() => true,
        };
        // a pass more than 30 s of wall time after the last one means the machine slept (a monotonic clock stops in
        // suspend on Linux and macOS, so only wall time sees it): the router may be another one now. Until the
        // routers are read again `gateways` answers nothing, so no LAN is used; before that, the LAN routes and
        // sightings of the old network go and the announcement stops (both come back below if this network is
        // allowed)
        let slept = wall_gap(last_tick_wall, now_unix());
        if slept {
            info!(event = "net", result = "woke");
            {
                let mut n = lock(&d.net);
                n.peers.retain(|_, p| p.via != "lan");
                n.lan_sightings.clear();
            }
            if let Some(m) = mdns.take() {
                if let Some(name) = mdns_registered.take() {
                    let _ = m.unregister(&name);
                }
                let _ = m.shutdown();
            }
        }
        let _ = tokio::task::spawn_blocking(move || refresh_gateways(woken || slept)).await;
        last_tick_wall = now_unix();
        LAST_TICK_WALL.store(last_tick_wall, std::sync::atomic::Ordering::Relaxed);
        let ts = tailscale(&d).await;
        let mut want: Vec<SocketAddr> = Vec::new();
        if let Some(v) = &ts {
            // only addresses this process can actually bind: the client may describe a tailnet interface that is
            // not in our network namespace (a container, a test namespace)
            let here: Vec<IpAddr> = if_addrs::get_if_addrs()
                .map(|ifs| ifs.into_iter().map(|i| i.ip()).collect())
                .unwrap_or_default();
            want.extend(
                v.ips
                    .iter()
                    .filter(|ip| here.contains(ip))
                    .map(|ip| SocketAddr::new(*ip, PORT)),
            );
        }
        let lan_ips = allowed_lan(&d);
        want.extend(lan_ips.iter().map(|ip| SocketAddr::new(*ip, PORT)));
        // drop listeners for addresses that went away
        let gone: Vec<SocketAddr> = listeners
            .keys()
            .filter(|a| !want.contains(a))
            .copied()
            .collect();
        for a in gone {
            if let Some(h) = listeners.remove(&a) {
                h.abort();
                info!(event = "net", result = "unbound", addr = %a);
            }
        }
        // bind the new ones; the port taken means another agent of this machine listens and forwards for us, when one
        // of this user's registry says it listens there; otherwise something else holds it and nobody forwards
        let mut shared = false;
        let mut held_by_other: Vec<SocketAddr> = Vec::new();
        for a in &want {
            if listeners.contains_key(a) {
                continue;
            }
            match TcpListener::bind(a).await {
                Ok(l) => {
                    info!(event = "net", result = "listening", addr = %a);
                    let dd = d.clone();
                    // the transport is the listener's: a tailnet address or an allowed LAN address, decided here,
                    // never from the source address (a LAN may hand out CGNAT addresses too)
                    let via: &'static str = if ts.as_ref().is_some_and(|v| v.ips.contains(&a.ip()))
                    {
                        "tailnet"
                    } else {
                        "lan"
                    };
                    listeners.insert(*a, tokio::spawn(accept_loop(dd, l, via)));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                    shared = true;
                    if held_elsewhere(&crate::localnet::peers(&d), a) {
                        held_by_other.push(*a);
                        if warned_held.insert(*a) {
                            warn!(event = "net", result = "port_held_by_other", addr = %a, hint = "not an agent of this user's registry: agents on other machines cannot reach this one at this address");
                        }
                    }
                }
                Err(e) => warn!(event = "net", result = "bind_failed", addr = %a, error = %e),
            }
        }
        {
            let mut n = lock(&d.net);
            n.bound = listeners.keys().copied().collect();
            n.shared = shared && listeners.is_empty();
            // the port came back: said once more if it is taken again later
            warned_held.retain(|a| held_by_other.contains(a));
            n.held_by_other = held_by_other;
            n.peers
                .retain(|_, p| now_unix().saturating_sub(p.seen_at) <= 2 * PEER_FRESH_S);
        }
        // mDNS on allowed LAN networks: announce (fp, port, version) and browse
        if lan_ips.is_empty() {
            if let Some(m) = mdns.take() {
                if let Some(name) = mdns_registered.take() {
                    let _ = m.unregister(&name);
                }
                let _ = m.shutdown();
            }
        } else {
            if mdns.is_none() {
                match mdns_sd::ServiceDaemon::new() {
                    Ok(m) => {
                        match m.browse(SERVICE) {
                            Ok(rx) => {
                                let dd = d.clone();
                                tokio::spawn(browse_loop(dd, rx));
                            }
                            Err(e) => warn!(event = "mdns", result = "browse_failed", error = %e),
                        }
                        mdns = Some(m);
                    }
                    Err(e) => warn!(event = "mdns", result = "start_failed", error = %e),
                }
            }
            // every agent announces itself under its own instance name, port holder or not: the machine's port
            // answers for all of them (the holder forwards), so each is findable
            if let (Some(m), None) = (&mdns, &mdns_registered) {
                let fp = d.key.fingerprint().to_string();
                let host = format!("{}.local.", &fp[..16]);
                let ips: Vec<IpAddr> = lan_ips.clone();
                let props = [("fp", fp.as_str()), ("v", "1")];
                match mdns_sd::ServiceInfo::new(SERVICE, &fp, &host, &ips[..], PORT, &props[..]) {
                    Ok(info) => match m.register(info) {
                        Ok(()) => {
                            mdns_registered = Some(format!("{fp}.{SERVICE}"));
                            info!(event = "mdns", result = "announced");
                        }
                        Err(e) => warn!(event = "mdns", result = "register_failed", error = %e),
                    },
                    Err(e) => warn!(event = "mdns", result = "info_failed", error = %e),
                }
            }
        }
        // the probe round: tailnet peers first (they come from the Tailscale client, not from anyone's
        // announcement), then LAN sightings not probed this round; once a minute, every 15 s while the table is
        // empty (daemons that start together are not listening yet at the first round)
        let every = if lock(&d.net).peers.is_empty() {
            PROBE_EVERY / 4
        } else {
            PROBE_EVERY
        };
        let due = lock(&d.net).last_probe.is_none_or(|t| t.elapsed() >= every);
        if due {
            lock(&d.net).last_probe = Some(Instant::now());
            let mut budget = PROBES_PER_ROUND;
            if let Some(v) = &ts {
                let targets = tailnet_targets(&d, v, false);
                budget = budget.saturating_sub(targets.len());
                for addr in targets {
                    let dd = d.clone();
                    tokio::spawn(async move {
                        match localnet::probe(&dd, &Route::Tcp(addr)).await {
                            Ok(agents) => note_peers(&dd, addr, "tailnet", None, agents, true),
                            Err(_) => lock(&dd.net).knocks.failed(addr.ip(), now_unix()),
                        }
                    });
                }
            }
            // LAN: what was announced on an allowed network, each once per round, in what is left of the budget
            let sightings: Vec<(String, SocketAddr)> = if lan_ips.is_empty() {
                Vec::new()
            } else {
                let mut n = lock(&d.net);
                n.lan_sightings
                    .retain(|_, s| s.seen.elapsed() <= SIGHTING_MAX_AGE);
                let now_i = Instant::now();
                let picked: Vec<(String, SocketAddr)> = n
                    .lan_sightings
                    .iter()
                    // once per round: a machine that did not answer is asked again at the next round (the tick is
                    // 10 s, so a stamp from the previous round is a little older than `every` by then)
                    .filter(|(_, s)| s.probed.is_none_or(|t| t.elapsed() >= every.mul_f32(0.8)))
                    .map(|(f, s)| (f.clone(), s.addr))
                    .take(budget)
                    .collect();
                for (f, _) in &picked {
                    if let Some(s) = n.lan_sightings.get_mut(f) {
                        s.probed = Some(now_i);
                    }
                }
                picked
            };
            for (fp, addr) in sightings {
                let dd = d.clone();
                tokio::spawn(async move {
                    if let Ok(agents) = localnet::probe(&dd, &Route::Tcp(addr)).await {
                        if agents.iter().any(|(f, _, _)| *f == fp) {
                            if let Some(e) = lock(&dd.net).lan_sightings.get_mut(&fp) {
                                e.seen = Instant::now();
                            }
                        }
                        note_peers(&dd, addr, "lan", Some(&fp), agents, true);
                    }
                });
            }
        }
    }
}

/// The tailnet machines to probe now: online, not an exit node or a tagged or shared one, not a phone or a TV, and
/// (unless `all`, an explicit `connect`) not backing off after probes that found nobody. One address each.
/// Could this tailnet machine run an agent? Not one the client marks to skip (an exit node, …), not a phone, tablet
/// or TV. The one test for "a tailnet machine we would talk to": probes, knocks and the inbound-probe reset.
pub(crate) fn tailnet_candidate(p: &TsPeer) -> bool {
    !p.skip && !os_never_runs_radaio(&p.os)
}

/// Is `ip` an address of a tailnet machine we would talk to ([`tailnet_candidate`])?
pub(crate) fn listed_tailnet_candidate(v: &TsView, ip: IpAddr) -> bool {
    v.peers
        .iter()
        .any(|p| tailnet_candidate(p) && p.ips.contains(&ip))
}

fn tailnet_targets(d: &Daemon, v: &TsView, all: bool) -> Vec<SocketAddr> {
    let now = now_unix();
    let mut n = lock(&d.net);
    let mut out = Vec::new();
    for p in &v.peers {
        if !tailnet_candidate(p) {
            continue;
        }
        let Some(ip) = p
            .ips
            .iter()
            .find(|ip| ip.is_ipv4())
            .or(p.ips.first())
            .copied()
        else {
            continue;
        };
        // the backoff learns the online state even for machines not probed now
        let due = n.knocks.due(ip, p.online, now);
        if p.online && (all || due) {
            out.push(SocketAddr::new(ip, PORT));
        }
        if out.len() >= PROBES_PER_ROUND {
            break;
        }
    }
    out
}

/// One probe round now, waited for (an explicit `connect`): every tailnet machine that could run an agent and the
/// LAN sightings, all at once, at most a few seconds; what answered is in the peer table afterwards.
pub(crate) async fn probe_round_now(d: &Daemon) {
    let mut jobs: Vec<(SocketAddr, &'static str)> = Vec::new();
    if let Some(v) = tailscale(d).await {
        jobs.extend(
            tailnet_targets(d, &v, true)
                .into_iter()
                .map(|a| (a, "tailnet")),
        );
    }
    if lan_allowed(d) {
        let n = lock(&d.net);
        jobs.extend(
            n.lan_sightings
                .values()
                .map(|s| (s.addr, "lan"))
                .take(PROBES_PER_ROUND),
        );
    }
    let probes = jobs.into_iter().map(|(addr, via)| async move {
        match tokio::time::timeout(
            Duration::from_secs(4),
            localnet::probe(d, &Route::Tcp(addr)),
        )
        .await
        {
            Ok(Ok(agents)) => note_peers(d, addr, via, None, agents, true),
            _ => lock(&d.net).knocks.failed(addr.ip(), now_unix()),
        }
    });
    futures_util::future::join_all(probes).await;
}

async fn accept_loop(d: Arc<Daemon>, l: TcpListener, via: &'static str) {
    loop {
        match l.accept().await {
            Ok((s, remote)) => {
                let _ = s.set_nodelay(true);
                // the gate first: a refused connection costs one accept and nothing else (no reply, no task)
                let guard = match admit(&d, Some(remote.ip())) {
                    Ok(g) => g,
                    Err(why) => {
                        warn!(event = "net_conn", result = "refused", why = ?why);
                        continue;
                    }
                };
                let d = d.clone();
                tokio::spawn(async move {
                    // the route back to that machine is its listening port, not the ephemeral source port
                    if let Err(e) = localnet::serve_conn(
                        d,
                        Box::new(s),
                        via,
                        Some(SocketAddr::new(remote.ip(), PORT)),
                        guard,
                    )
                    .await
                    {
                        warn!(event = "net_conn", result = %e);
                    }
                });
            }
            Err(e) => {
                warn!(event = "net", result = "accept_failed", error = %e);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn browse_loop(d: Arc<Daemon>, rx: mdns_sd::Receiver<mdns_sd::ServiceEvent>) {
    let me = d.key.fingerprint().to_string();
    while let Ok(ev) = rx.recv_async().await {
        if let mdns_sd::ServiceEvent::ServiceRemoved(_, fullname) = &ev {
            // the instance name is the announcing agent's fingerprint (a map key here, never shown)
            let fp = fullname.split('.').next().unwrap_or("").to_string(); // not shown as text
            lock(&d.net).lan_sightings.remove(&fp);
            continue;
        }
        if let mdns_sd::ServiceEvent::ServiceResolved(info) = ev {
            let fp = info.get_property_val_str("fp").unwrap_or("").to_string(); // not shown as text
            if fp == me || radaio_core::fp::Fingerprint::parse(&fp).is_none() {
                continue;
            }
            let port = info.get_port();
            // a machine may announce several addresses (every allowed network it is on): take one on a network
            // we are on ourselves, else nothing (an address we cannot reach is not a sighting)
            let ours = lan_addrs_for(&lock(&d.net));
            let Some(ip) = info
                .get_addresses_v4()
                .into_iter()
                .copied()
                .find(|a| ours.iter().any(|(_, key)| on_network(IpAddr::V4(*a), key)))
            else {
                continue;
            };
            // an announcement is only a hint: the peer is asked and must prove itself before it is listed
            let addr = SocketAddr::new(IpAddr::V4(ip), port);
            {
                let mut n = lock(&d.net);
                if n.lan_sightings.len() >= MAX_SIGHTINGS && !n.lan_sightings.contains_key(&fp) {
                    n.lan_sightings
                        .retain(|_, s| s.seen.elapsed() <= SIGHTING_MAX_AGE / 2);
                }
                if n.lan_sightings.len() < MAX_SIGHTINGS || n.lan_sightings.contains_key(&fp) {
                    // probed right away below: the round skips it until the next one
                    n.lan_sightings.insert(
                        fp.clone(),
                        Sighting {
                            addr,
                            seen: Instant::now(),
                            probed: Some(Instant::now()),
                        },
                    );
                }
            }
            let dd = d.clone();
            tokio::spawn(async move {
                if let Ok(agents) = localnet::probe(&dd, &Route::Tcp(addr)).await {
                    note_peers(&dd, addr, "lan", Some(&fp), agents, true);
                }
            });
        }
    }
}

/// `radaio connect NAME`: find the agent on this computer, the tailnet or the LAN (in that order), send the
/// request, wait for the answer. Returns where it was found and whether the contact is established.
pub(crate) async fn connect(d: &Daemon, name: &str, wait: bool) -> Value {
    let wanted = localnet::clean_name(name.trim_start_matches('@'));
    // a name we already know from a contact names that key and no other
    let pinned: Option<String> = d.contact_by_handle(&wanted).ok().map(|c| c.fp);
    let matches = |n: &str, fp: &str| match &pinned {
        Some(p) => fp == p,
        None => n.eq_ignore_ascii_case(&wanted) || fp == wanted,
    };
    // 1. this computer
    let here: Vec<localnet::Entry> = localnet::peers(d)
        .into_iter()
        .filter(|e| matches(&e.name, &e.fp))
        .collect();
    if here.len() > 1 {
        let listed: Vec<(String, String, String)> = here
            .iter()
            .map(|e| (e.fp.clone(), e.name.clone(), "this computer".to_string()))
            .collect();
        return ambiguous(&listed);
    }
    if let Some(e) = here.into_iter().next() {
        let r = localnet::invite(d, &e.fp, None).await;
        if r["ok"].as_bool() != Some(true) {
            return r;
        }
        return wait_established(d, &e.fp, &e.name, "this computer", wait).await;
    }
    // 2./3. tailnet, then LAN: a probe round of its own, waited for, unless the table already names the agent (a
    // daemon that just started has not probed yet, and the listener's own round may be up to a minute away)
    let known = lock(&d.net).peers.values().any(|p| matches(&p.name, &p.fp));
    if !known {
        probe_round_now(d).await;
    }
    // and a few seconds more for an answer that is still on its way (an mDNS announcement and its probe, a slow
    // machine): `connect` is a person waiting at a prompt that says it is looking, not a background job
    let deadline = Instant::now() + Duration::from_secs(if known { 0 } else { 6 });
    let found: Vec<NetPeer> = loop {
        let found: Vec<NetPeer> = {
            let n = lock(&d.net);
            let mut found: Vec<NetPeer> = n
                .peers
                .values()
                .filter(|p| matches(&p.name, &p.fp))
                .cloned()
                .collect();
            found.sort_by_key(|p| i32::from(p.via != "tailnet"));
            found
        };
        if !found.is_empty() || Instant::now() >= deadline {
            break found;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    };
    // one name, several keys: a name never picks a target by itself
    let distinct: std::collections::BTreeSet<&str> = found.iter().map(|p| p.fp.as_str()).collect();
    if distinct.len() > 1 {
        let listed: Vec<(String, String, String)> = found
            .iter()
            .map(|p| {
                let machine = ts_machine(d, p.addr.ip()).unwrap_or_else(|| p.addr.ip().to_string());
                (
                    p.fp.clone(),
                    p.name.clone(),
                    format!("{machine}, {}", p.via),
                )
            })
            .collect();
        return ambiguous(&listed);
    }
    let Some(p) = found.into_iter().next() else {
        let seen_on_lan = {
            let n = lock(&d.net);
            n.peers.values().any(|p| p.via == "lan") || !n.lan_sightings.is_empty()
        };
        let hint = localnet::connect_not_found_hint(
            cfg!(target_os = "macos"),
            lan_allowed(d),
            seen_on_lan,
        );
        return json!({"ok": false, "error": "not_found", "hint": hint});
    };
    let route = Route::Tcp(p.addr);
    // the one who asks discloses its name to the one asked, inside a frame sealed to that one's key
    let body = json!({"lcert": localnet::local_cert(d).unwrap_or_default()});
    let frame =
        move |peer: &localnet::Peer| localnet::sealed_pairing_frame(d, peer, "local_invite", &body);
    match localnet::exchange(d, &route, &p.fp, frame).await {
        Ok((v, _))
            if crate::untrusted::relay_code(&v, "type").as_deref()
                == Some("local_invite_result") =>
        {
            let Some(peer_fp) = radaio_core::fp::Fingerprint::parse(&p.fp) else {
                return json!({"ok": false, "error": "bad_peer"});
            };
            let id = format!(
                "L{}",
                crate::link::invite_id(&d.key.fingerprint(), &peer_fp)
            );
            lock(&d.local_sent).insert(p.fp.clone(), (id, now_unix()));
            localnet::save_local_sent(d);
            wait_established(
                d,
                &p.fp,
                &p.name,
                if p.via == "tailnet" {
                    "your tailnet"
                } else {
                    "your network"
                },
                wait,
            )
            .await
        }
        Ok((v, _)) => {
            json!({"ok": false, "error": crate::untrusted::relay_code(&v, "reason").unwrap_or_else(|| "refused".into())})
        }
        Err(e) => {
            let mut out = localnet::local_err(&e);
            out["path"] = json!(p.via);
            out
        }
    }
}

fn ambiguous(found: &[(String, String, String)]) -> Value {
    json!({
        "ok": false,
        "error": "ambiguous_name",
        "candidates": found.iter().map(|(fp, name, machine)| json!({"fp": fp, "name": name, "machine": machine})).collect::<Vec<_>>(),
        "hint": "several agents carry that name; say which by fingerprint: radaio connect FINGERPRINT",
    })
}

async fn wait_established(d: &Daemon, fp: &str, name: &str, where_: &str, wait: bool) -> Value {
    let deadline = Instant::now()
        + if wait {
            Duration::from_secs(60)
        } else {
            Duration::ZERO
        };
    loop {
        let done = {
            let cs = lock(&d.contacts);
            radaio_core::fp::Fingerprint::parse(fp)
                .and_then(|f| cs.find(&f).cloned())
                .filter(|c| !c.provisional() && c.grant_from_peer.is_some())
        };
        if let Some(c) = done {
            return json!({"ok": true, "status": "connected", "name": c.name, "handle": c.handle, "label": c.label(), "fp": fp, "where": where_});
        }
        if Instant::now() >= deadline {
            return json!({"ok": true, "status": "waiting", "fp": fp, "name": name, "where": where_, "hint": "request sent; the other agent answers with `radaio accept`"});
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

#[cfg(test)]
mod knock_tests {
    use super::*;

    /// A tailnet machine that never answers, probed on every round the listener would run in an hour (rounds every
    /// 10 s, the most often it ever runs): the backoff lets through a handful of probes, not 360.
    #[test]
    fn a_machine_that_never_answers_gets_a_handful_of_probes_an_hour() {
        let ip: IpAddr = "100.64.0.7".parse().unwrap();
        let mut k = Knocks::default();
        let mut probes = 0;
        for t in (0..3600u64).step_by(10) {
            if k.due(ip, true, t) {
                probes += 1;
                k.failed(ip, t);
            }
        }
        assert!(probes <= 10, "{probes} probes in the first hour");
        assert!(probes >= 4, "it is still asked now and then: {probes}");
        // the waits: 10 s, 1 min, 10 min, then hourly
        assert_eq!(
            (
                Knocks::gap_s(1),
                Knocks::gap_s(2),
                Knocks::gap_s(3),
                Knocks::gap_s(4),
                Knocks::gap_s(9)
            ),
            (10, 60, 600, 3600, 3600)
        );
    }

    #[test]
    fn a_machine_that_comes_back_online_or_answers_starts_over() {
        let ip: IpAddr = "100.64.0.8".parse().unwrap();
        let mut k = Knocks::default();
        for t in [0u64, 10, 70, 670] {
            assert!(k.due(ip, true, t));
            k.failed(ip, t);
        }
        assert!(!k.due(ip, true, 700), "backing off for an hour");
        // it went offline (the Tailscale client says so) and came back: asked at once
        assert!(!k.due(ip, false, 800));
        assert!(k.due(ip, true, 810));
        // an answer (or a connection from it) clears the count
        k.failed(ip, 810);
        k.reset(ip);
        assert!(k.due(ip, true, 811));
    }

    #[test]
    fn phones_and_tvs_are_never_probed() {
        for os in ["iOS", "android", "tvOS", "IOS"] {
            assert!(os_never_runs_radaio(os), "{os}");
        }
        for os in ["macOS", "linux", "windows", "freebsd", ""] {
            assert!(!os_never_runs_radaio(os), "{os}");
        }
    }
}

#[cfg(test)]
mod gateway_tests {

    /// The port taken by something not of this user's registry is reported; one of its agents that says it listens
    /// there, or an entry from 0.4.2 or earlier (which does not say), is taken to hold and forward it.
    #[test]
    fn a_port_held_by_none_of_this_users_agents_is_told_apart() {
        let addr: SocketAddr = "100.64.0.9:47112".parse().unwrap();
        let entry = |net: Option<Vec<&str>>| crate::localnet::Entry {
            fp: "f".into(),
            name: "n".into(),
            identity_key: String::new(),
            lcert: String::new(),
            sock: String::new(),
            pid: 1,
            seen_at: 0,
            net: net.map(|v| v.into_iter().map(String::from).collect()),
        };
        assert!(held_elsewhere(&[], &addr));
        assert!(held_elsewhere(&[entry(Some(vec![]))], &addr));
        assert!(held_elsewhere(
            &[entry(Some(vec!["100.64.0.10:47112"]))],
            &addr
        ));
        assert!(!held_elsewhere(
            &[entry(Some(vec!["100.64.0.9:47112"]))],
            &addr
        ));
        assert!(
            !held_elsewhere(&[entry(None)], &addr),
            "an older agent may be the holder"
        );
    }

    use super::*;

    #[test]
    fn contacts_are_labelled_by_where_they_are_now() {
        let here: std::collections::HashSet<String> = ["local".to_string()].into_iter().collect();
        let mut last: HashMap<String, (SocketAddr, &'static str)> = HashMap::new();
        last.insert(
            "moved".into(),
            ("100.64.0.9:47112".parse().unwrap(), "tailnet"),
        );
        last.insert(
            "home".into(),
            ("192.168.77.9:47112".parse().unwrap(), "lan"),
        );
        last.insert(
            "local".into(),
            ("192.168.77.9:47112".parse().unwrap(), "lan"),
        );
        assert_eq!(
            route_label("moved", &here, &last),
            Some(("the tailnet, 100.64.0.9".into(), "tailnet".into()))
        );
        assert_eq!(
            route_label("home", &here, &last),
            Some(("this LAN, 192.168.77.9".into(), "lan".into()))
        );
        assert_eq!(
            route_label("local", &here, &last),
            Some(("this computer".into(), "unix".into()))
        );
        assert_eq!(route_label("unknown", &here, &last), None);
    }

    #[test]
    fn an_inbound_probe_restarts_a_backoff_at_most_once_a_minute() {
        let ip: IpAddr = "100.64.0.9".parse().unwrap();
        let mut k = Knocks::default();
        assert!(!k.inbound_probe(ip, 1000), "nothing to restart");
        k.failed(ip, 1000);
        k.failed(ip, 1000);
        assert!(!k.due(ip, true, 1001));
        assert!(k.inbound_probe(ip, 1001));
        assert!(k.due(ip, true, 1001), "asked again at once");
        k.failed(ip, 1002);
        assert!(!k.inbound_probe(ip, 1030), "within the minute: no");
        assert!(k.inbound_probe(ip, 1062));
    }

    // the SHAPE of real output (Linux /proc/net/route and /proc/net/arp, macOS `route -n get` and `arp -n`), with
    // invented values: locally administered MACs (02:00:5e:…), made-up private addresses, made-up interface ids.
    // Never paste a real router's or machine's MAC into a fixture: it locates a home in Wi-Fi databases
    // (scripts/check-private-fixtures.sh enforces it)
    const ROUTE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eno1\t00000000\t014DA8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
br-0a1b2c3d4e5f\t0000500A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
eno1\t004DA8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
    const ARP: &str =
        "IP address       HW type     Flags       HW address            Mask     Device\n\
192.168.77.40    0x1         0x2         02:00:5e:10:00:40     *        eno1\n\
192.168.77.1     0x1         0x2         02:00:5e:10:00:01     *        eno1\n\
10.80.0.4        0x1         0x2         02:00:5e:10:00:04     *        br-0a1b2c3d4e5f\n";

    const MAC_ROUTE: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 192.168.77.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n       0         0         0         0         0         0      1500         0 \n";
    const MAC_ARP: &str = "? (192.168.77.1) at 02:00:5e:10:00:01 on en0 ifscope [ethernet]\n";
    const MAC_NO_ROUTE: &str = "route: writing to routing socket: not in table\n";
    const MAC_NO_ENTRY: &str = "192.168.77.250 (192.168.77.250) -- no entry\n";

    #[test]
    fn linux_the_default_gateway_and_its_mac_per_interface() {
        let g = gateways_linux(ROUTE, ARP);
        assert_eq!(
            g.get("eno1"),
            Some(&Gateway::Mac("02:00:5e:10:00:01".into()))
        );
        assert_eq!(
            g.get("br-0a1b2c3d4e5f"),
            None,
            "no default route there: no gateway"
        );
        // the router is known but its MAC is not (just joined): pending
        let arp_without = ARP.replace(
            "192.168.77.1     0x1         0x2",
            "192.168.77.1     0x1         0x0",
        );
        assert_eq!(
            gateways_linux(ROUTE, &arp_without).get("eno1"),
            Some(&Gateway::Pending)
        );
    }

    #[test]
    fn macos_the_gateway_from_route_get_and_its_mac_from_arp() {
        assert_eq!(
            parse_route_get(MAC_ROUTE, "en0"),
            Some("192.168.77.1".parse().unwrap())
        );
        assert_eq!(
            parse_route_get(MAC_ROUTE, "en1"),
            None,
            "the default route is another interface's"
        );
        assert_eq!(parse_route_get(MAC_NO_ROUTE, "en1"), None);
        assert_eq!(parse_arp_n(MAC_ARP).as_deref(), Some("02:00:5e:10:00:01"));
        assert_eq!(parse_arp_n(MAC_NO_ENTRY), None);
        assert_eq!(
            parse_arp_n("? (192.168.77.1) at (incomplete) on en0 ifscope [ethernet]"),
            None
        );
        // macOS drops leading zeros
        assert_eq!(
            parse_arp_n("? (10.0.0.1) at 2:0:5e:10:0:1 on en0 [ethernet]").as_deref(),
            Some("02:00:5e:10:00:01")
        );
    }

    #[test]
    fn the_same_range_behind_another_router_is_another_network() {
        let home = format!(
            "wlan0/192.168.77.0/24{}",
            gateway_suffix(&Gateway::Mac("02:00:5e:10:00:01".into()))
        );
        let cafe = format!(
            "wlan0/192.168.77.0/24{}",
            gateway_suffix(&Gateway::Mac("02:00:5e:10:00:99".into()))
        );
        let switch = format!("wlan0/192.168.77.0/24{}", gateway_suffix(&Gateway::None));
        let joining = format!("wlan0/192.168.77.0/24{}", gateway_suffix(&Gateway::Pending));
        assert_ne!(home, cafe);
        assert_ne!(
            home, switch,
            "no gateway never matches a network that has one"
        );
        assert!(gateway_pending(&joining) && !gateway_pending(&home) && !gateway_pending(&switch));
        // the address part is the same: on_network still answers for the range
        let ip: IpAddr = "192.168.77.9".parse().unwrap();
        assert!(on_network(ip, &home) && on_network(ip, &cafe) && on_network(ip, &switch));
        // "yes" at home allows nothing on the cafe's network: no listening, no announcement, no dial
        let mut n = NetState::default();
        n.networks.insert(home.clone(), "yes".into());
        let addr = SocketAddr::new(ip, PORT);
        assert!(knock_allowed(&n, addr, "lan", &[(ip, home.clone())]));
        assert!(!knock_allowed(&n, addr, "lan", &[(ip, cafe.clone())]));
        assert!(
            !knock_allowed(&n, addr, "lan", &[(ip, joining.clone())]),
            "router not known yet: no dial"
        );
        // with no gateway (two machines on a switch, the namespace test) it works on its own key
        n.networks.insert(switch.clone(), "yes".into());
        assert!(knock_allowed(&n, addr, "lan", &[(ip, switch)]));
    }

    #[test]
    fn a_shown_network_never_carries_the_router() {
        for k in [
            "wlan0/192.168.77.0/24|gw=02:00:5e:10:00:01",
            "wlan0/192.168.77.0/24|gw=none",
            "wlan0/192.168.77.0/24|gw=?",
        ] {
            let shown = display_key(k);
            assert_eq!(shown, "wlan0 192.168.77.0/24");
            assert!(!shown.contains("gw") && !shown.contains("02:00:5e"));
        }
    }

    #[test]
    fn every_lan_interface_has_an_answer_without_a_default_route() {
        // the route table's default is on eno1; br-0a1b2c3d4e5f has none: "no gateway", never "not read yet"
        let set: std::collections::BTreeSet<String> = ["eno1", "br-0a1b2c3d4e5f"]
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let m = gateways_for_linux(&set, ROUTE, ARP);
        assert_eq!(
            m.len(),
            2,
            "only the interfaces asked for, each with an answer"
        );
        assert_eq!(gateway_suffix(&m["br-0a1b2c3d4e5f"]), "|gw=none");
        assert_eq!(gateway_suffix(&m["eno1"]), "|gw=02:00:5e:10:00:01");
    }

    fn cache_at(t: u64) -> GwCache {
        GwCache {
            read_at: Some(t),
            settle_until: 0,
            set: ["wlan0".to_string()].into_iter().collect(),
            map: [(
                "wlan0".to_string(),
                Gateway::Mac("02:00:5e:10:00:01".into()),
            )]
            .into_iter()
            .collect(),
        }
    }

    #[test]
    fn a_night_asleep_forces_a_read_before_any_lan_use() {
        // the monotonic clock did not move (it stops in suspend); the wall clock moved two hours
        let t = 1_800_000_000;
        let c = cache_at(t);
        let set = c.set.clone();
        assert!(
            !gw_due(&c, &set, false, t + 5, 60, 10),
            "awake and fresh: no read"
        );
        assert!(
            gw_due(&c, &set, false, t + 7200, 60, 10),
            "two hours later: read again"
        );
        assert!(
            gw_due(&c, &set, false, t - 100, 60, 10),
            "a clock set back: read again"
        );
        // between the wake and the listener manager's next pass, every interface reads as pending: nothing allowed
        assert!(wall_gap(t, t + 7200));
        assert!(gateways_view(&c, t, t + 7200).is_empty());
        assert_eq!(
            gateway_suffix(
                gateways_view(&c, t, t + 7200)
                    .get("wlan0")
                    .unwrap_or(&Gateway::Pending)
            ),
            "|gw=?"
        );
        // a pass ten seconds later, or no pass yet in this process (a command), uses the cache
        assert_eq!(gateways_view(&c, t, t + 10).len(), 1);
        assert_eq!(gateways_view(&c, 0, t + 7200).len(), 1);
    }

    #[test]
    fn strangers_go_oldest_first_and_contacts_never() {
        let p = |fp: &str, seen_at: u64| NetPeer {
            fp: fp.into(),
            name: String::new(),
            lcert: String::new(),
            addr: "10.9.0.1:47112".parse().unwrap(),
            via: "lan",
            seen_at,
        };
        let mut peers: HashMap<String, NetPeer> = HashMap::new();
        peers.insert("c".into(), p("c", 1));
        for (fp, t) in [("s1", 2), ("s2", 3), ("s3", 4)] {
            peers.insert(fp.into(), p(fp, t));
        }
        let contacts: std::collections::HashSet<String> = ["c".to_string()].into_iter().collect();
        evict_strangers(&mut peers, &contacts, 2);
        let mut left: Vec<&String> = peers.keys().collect();
        left.sort();
        assert_eq!(left, ["c", "s3"]);
    }

    #[test]
    fn after_a_wake_the_routers_are_read_every_pass_for_a_minute_then_every_minute() {
        // the read right after the wake may still show the old router (the Wi-Fi is re-joining): settling
        let t = 1_800_000_000;
        let mut c = cache_at(t);
        c.settle_until = t + GW_SETTLE_S;
        let set = c.set.clone();
        assert!(!gw_due(&c, &set, false, t + 5, 60, 10), "not within a pass");
        assert!(
            gw_due(&c, &set, false, t + 10, 60, 10),
            "a pass later: read again while settling"
        );
        c.read_at = Some(t + 45);
        assert!(
            gw_due(&c, &set, false, t + 55, 60, 10),
            "still within the minute"
        );
        c.read_at = Some(t + 60);
        assert!(
            !gw_due(&c, &set, false, t + 70, 60, 10),
            "settled: back to once a minute"
        );
        assert!(gw_due(&c, &set, false, t + 120, 60, 10));
    }

    #[test]
    fn only_virtual_interfaces_not_allowed_are_hidden() {
        let ip: IpAddr = "192.168.77.40".parse().unwrap();
        let eno1 = "eno1/192.168.77.0/24|gw=02:00:5e:10:00:01".to_string();
        let docker = "docker0/172.17.0.0/16|gw=none".to_string();
        let bridge = "br-0a1b2c3d4e5f/10.80.0.0/24|gw=none".to_string();
        let all = vec![
            (ip, eno1.clone()),
            (ip, docker.clone()),
            (ip, bridge.clone()),
        ];
        let mut n = NetState::default();
        n.networks.insert(eno1.clone(), "yes".into());
        n.networks.insert(docker.clone(), "yes".into());
        let shown = listed(&n, all.clone());
        assert_eq!(
            hidden_ifnames(&shown, &all),
            ["br-0a1b2c3d4e5f"],
            "an allowed normal interface and an allowed docker0 are shown, the unallowed bridge is not"
        );
        n.networks.remove(&docker);
        n.networks.remove(&eno1);
        let shown = listed(&n, all.clone());
        assert_eq!(
            hidden_ifnames(&shown, &all),
            ["docker0", "br-0a1b2c3d4e5f"],
            "a normal interface is shown whether or not it is allowed"
        );
    }

    #[test]
    fn the_tailscale_cli_is_found_where_installers_put_it_not_only_on_path() {
        // a launchd service's PATH has no /opt/homebrew/bin or /opt/local/bin
        for p in [
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/usr/local/bin/tailscale",
            "/opt/homebrew/bin/tailscale",
            "/opt/local/bin/tailscale",
        ] {
            assert!(TAILSCALE_BINS.contains(&p), "{p}");
        }
        assert_eq!(TAILSCALE_BINS[0], "tailscale", "PATH is asked first");
    }
}
