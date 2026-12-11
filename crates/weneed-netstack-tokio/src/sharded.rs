// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::collections::VecDeque;
use std::future::Future;
use std::hash::Hash;
use std::num::NonZeroU64;
use std::io::{Error, ErrorKind, Result};
use std::sync::{Arc, Mutex, PoisonError};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use bytes::Bytes;
use rustc_hash::{FxHashMap, FxHashSet};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use weneed_netstack_proto::budget::{MemoryCharge, MemoryGovernor, MemoryLease, NetstackBudgetConfig};
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig, ShardEvent};
use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, TcpFlowError, TcpState};
use weneed_netstack_proto::wire::compact_bytes;
use weneed_netstack_proto::wire::ip::{IpAddress, IpVersion};
use super::credit_reclaim::{CreditPool, WorkerCredit};
use super::finish_cleanup;
use super::device_signals::{self, Registry as DeviceSignalRegistry, Subscription};
use super::datagram::{
    Datagram, DatagramActivity, DatagramSendContext, DatagramState, IcmpIngress, IcmpMetadata, IcmpPacketOut,
    NetstackIcmpChannel, NetstackUdpChannel, UdpIngress, send_icmp_datagram, send_udp_datagram,
    send_udp_datagram_batch,
};
use super::device::{DeviceMtu, Packet, PacketBatch, PacketDevice, PacketParts, PacketPartsBatch};
use super::ingress::{ForwardedFrame, IngressFrame, QueueGroup, TcpRoute};
use weneed_netstack_proto::wire::ip::IpPacket;
use super::stream_state::{AcceptState, ConnectError, ConsumeBackpressure, ReadQueueActivity, StreamState};
use super::tcp_stream::{
    NetstackTcpListener, NetstackTcpStream, STREAM_READ_BUFFER_BYTES, STREAM_WRITE_BUFFER_BYTES, WRITE_COMMAND_OVERHEAD,
};

static NEXT_STACK_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

const WORKER_BATCH_FRAMES: u8 = 128;
pub(super) const WORKER_BATCH_SIZE: usize = WORKER_BATCH_FRAMES as usize;
const RETAINED_FLOW_SLOTS: usize = 64;
const INBOUND_PACKETS_PER_OUTPUT_CHECK: usize = 8;
pub(super) const PACKET_STORAGE_IDLE_MS: u64 = 250;
const WORKER_COMMANDS_PER_PASS: usize = 32;
const MAX_EINTR_RETRIES: usize = 8;

#[derive(Clone, Copy)]
pub(crate) struct DetachOptions {
    generation: u64,
    graceful: bool,
    discard_receive: bool,
    consume: bool,
}

// A registration lives continuously from command submission through installation. An
// unpolled worker, a discarded batch, and a normal worker exit all drop their own share.
pub(crate) enum RegistrationOwner {
    Tcp(Arc<AcceptState>),
    Udp(Arc<DatagramState<UdpIngress>>),
    Icmp(Arc<DatagramState<IcmpIngress>>),
}

impl Drop for RegistrationOwner {
    fn drop(&mut self) {
        match self {
            Self::Tcp(state) => state.close(),
            Self::Udp(state) => state.close(false),
            Self::Icmp(state) => state.close(false),
        }
    }
}

pub(crate) enum ShardCommand {
    Ingress(ForwardedFrame),
    Listen { endpoint: IpEndpoint, profile: TcpFingerprintProfile, state: Arc<AcceptState>, owner: Arc<RegistrationOwner> },
    Unlisten { endpoint: IpEndpoint, state: Arc<AcceptState> },
    ListenTransparent { profile: TcpFingerprintProfile, state: Arc<AcceptState>, owner: Arc<RegistrationOwner> },
    UnlistenTransparent { state: Arc<AcceptState> },
    Connect { local: IpEndpoint, remote: IpEndpoint, profile: Option<Arc<TcpFingerprintProfile>>,
        completion: ConnectCompletion, route: Option<Arc<TcpRoute>>, pending_memory: MemoryCharge },
    Send { flow: FlowTuple, generation: u64, data: Bytes, memory: MemoryCharge },
    Consume { flow: FlowTuple, generation: u64 },
    Close { flow: FlowTuple, generation: u64 },
    Detach { flow: FlowTuple, generation: u64, graceful: bool, discard_receive: bool, consume: bool },
    CloseUnclaimed { flow: FlowTuple, state: Arc<StreamState> },
    UdpBind { endpoint: IpEndpoint, state: Arc<DatagramState<UdpIngress>>, owner: Arc<RegistrationOwner> },
    UdpUnbind { endpoint: IpEndpoint, state: Arc<DatagramState<UdpIngress>> },
    UdpBindTransparent { state: Arc<DatagramState<UdpIngress>>, owner: Arc<RegistrationOwner> },
    UdpUnbindTransparent { state: Arc<DatagramState<UdpIngress>> },
    UdpSend { flow: FlowTuple, payload: Bytes, memory: MemoryCharge },
    UdpSendBatch(super::datagram::UdpCommandBatch),
    IcmpBind { local: IpAddress, state: Arc<DatagramState<IcmpIngress>>, owner: Arc<RegistrationOwner> },
    IcmpUnbind { state: Arc<DatagramState<IcmpIngress>> },
    IcmpBindTransparent { state: Arc<DatagramState<IcmpIngress>>, owner: Arc<RegistrationOwner> },
    IcmpUnbindTransparent { state: Arc<DatagramState<IcmpIngress>> },
    IcmpSend { source: IpAddress, destination: IpAddress, message_type: u8, code: u8,
        rest_of_header: [u8; 4], payload: Bytes, memory: MemoryCharge },
    QueryFlows { response: oneshot::Sender<usize> },
    QueryFlowStates { response: oneshot::Sender<Vec<(FlowTuple, TcpState)>> },
    QueryFlowDiagnostics { response: oneshot::Sender<Vec<String>> },
    DeviceReady(Arc<AtomicU8>),
    RefreshFragmentTimer,
    UpdateWriteCredit(Arc<StreamState>),
    ReclaimWriteCredit,
    Shutdown,
}

// A stopped or unwinding batch still owns commands that can notify application
// tasks. Finish each remaining command independently before propagating an unwind.
struct CommandDrain<'a>(std::vec::Drain<'a, ShardCommand>);

impl Iterator for CommandDrain<'_> {
    type Item = ShardCommand;

    fn next(&mut self) -> Option<Self::Item> { self.0.next() }
}

impl Drop for CommandDrain<'_> {
    fn drop(&mut self) {
        let mut first_unwind = None;
        for command in self.0.by_ref() {
            finish_cleanup(&mut first_unwind, || drop(command));
        }
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }
}

pub(crate) struct ConnectCompletion {
    state: Option<Arc<StreamState>>,
}

impl ConnectCompletion {
    fn take(&mut self) -> Option<Arc<StreamState>> {
        self.state.take()
    }
}

impl Drop for ConnectCompletion {
    fn drop(&mut self) {
        if let Some(state) = self.state.take() {
            state.finish_connect(Err(ConnectError::WorkerStopped));
        }
    }
}

struct PendingConnect<'a> {
    commands: &'a mpsc::UnboundedSender<ShardCommand>,
    flow: FlowTuple,
    state: Option<&'a Arc<StreamState>>,
}

impl Drop for PendingConnect<'_> {
    fn drop(&mut self) {
        if let Some(state) = self.state {
            let mut first_unwind = None;
            finish_cleanup(&mut first_unwind, || state.clear_connect_waiter());
            let _ = self.commands.send(ShardCommand::CloseUnclaimed { flow: self.flow, state: Arc::clone(state) });
            if let Some(payload) = first_unwind && !std::thread::panicking() {
                std::panic::resume_unwind(payload);
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct RegistrationTable {
    pub tcp: FxHashSet<IpEndpoint>,
    pub tcp_transparent: bool,
    pub udp: FxHashSet<IpEndpoint>,
    pub udp_transparent: bool,
    pub udp_transparent_shards: FxHashSet<usize>,
    pub icmp_transparent: bool,
}
#[derive(Default)]
pub(crate) struct BindingRegistry {
    table: Mutex<RegistrationTable>,
    published: AtomicU64,
}

pub(crate) type SharedRegistrations = Arc<BindingRegistry>;

impl BindingRegistry {
    pub(crate) fn published_change(&self) {
        self.published.fetch_add(1, Ordering::Release);
    }
}

struct IngressRegistrationOrder {
    seen: u64,
    commands_remaining: usize,
    memory: MemoryLease,
}

impl IngressRegistrationOrder {
    fn hold_batch(&mut self, batch: &mut PacketBatch, shard: &NetstackShard) {
        batch.retain_mut(|packet| {
            if packet.has_offload() {
                shard.reject_offload_packet();
                return false;
            }
            let required = self.memory.reserved().checked_add(packet.bytes.len());
            if required.is_none_or(|size| self.memory.resize(size).is_err()) {
                shard.note_ingress_queue_drop();
                return false;
            }
            // Device frames may be narrow views of a much larger shared RX slab.
            packet.bytes = compact_bytes(std::mem::take(&mut packet.bytes));
            true
        });
    }
}

impl RegistrationTable {
    pub(crate) fn remove_endpoint(set: &mut FxHashSet<IpEndpoint>, endpoint: &IpEndpoint) {
        remove_sparse_set_entry(set, endpoint);
    }

    pub(crate) fn lock(this: &SharedRegistrations) -> std::sync::MutexGuard<'_, Self> {
        this.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct ShardedNetstack {
    governor: MemoryGovernor,
    workers: Arc<Vec<mpsc::UnboundedSender<ShardCommand>>>,
    worker_mtus: Arc<Vec<DeviceMtu>>,
    queue_groups: Vec<Option<Arc<QueueGroup>>>,
    handoff_limit: usize,
    reclaim_write_credit: bool,
    shutdown_requested: bool,
    joins: Vec<JoinHandle<()>>,
    max_queued_write: usize,
    max_queued_datagrams: usize,
    fragment_oversized_udp: bool,
    default_tcp_profile: TcpFingerprintProfile,
    recent_connect_profile: Mutex<Option<Arc<TcpFingerprintProfile>>>,
    registrations: SharedRegistrations,
    routing: Arc<NetifRouting>,
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NetifId(pub u64);

/// A packet device and the source addresses owned by its netif.
/// Multiple devices may share one netif to form its queue set.
pub struct NetifDevice<D: PacketDevice> {
    pub netif: NetifId,
    pub addresses: Vec<IpAddress>,
    pub device: D,
}
impl<D: PacketDevice> NetifDevice<D> {
    #[must_use]
    pub fn new(netif: NetifId, addresses: Vec<IpAddress>, device: D) -> Self {
        Self { netif, addresses, device }
    }
}

#[derive(Debug)]
struct NetifGroup {
    addresses: FxHashSet<IpAddress>,
    workers: Vec<usize>,
}
#[derive(Debug)]
pub(crate) struct NetifRouting {
    pub(crate) stack_id: u64,
    groups: Vec<NetifGroup>,
    wildcard: bool,
}
impl NetifRouting {
    pub(crate) fn wildcard(workers: usize) -> Self {
        Self { stack_id: 0, groups: vec![NetifGroup { addresses: FxHashSet::default(), workers: (0..workers).collect() }], wildcard: true }
    }

    #[inline]
    pub(crate) fn workers_for_address(&self, address: IpAddress) -> Result<&[usize]> {
        if self.wildcard { return Ok(&self.groups[0].workers); }
        self.groups.iter().find(|group| group.addresses.contains(&address))
            .map(|group| group.workers.as_slice())
            .ok_or_else(|| Error::new(ErrorKind::AddrNotAvailable, "source address is not assigned to a netif"))
    }

    fn workers_for_binding(&self, address: IpAddress) -> Result<Vec<usize>> {
        if !address.is_unspecified() || self.wildcard {
            return self.workers_for_address(address).map(<[usize]>::to_vec);
        }
        let workers: Vec<_> = self.groups.iter()
            .filter(|group| group.addresses.iter().any(|ip| ip.version() == address.version()))
            .flat_map(|group| group.workers.iter().copied())
            .collect();
        if workers.is_empty() {
            Err(Error::new(ErrorKind::AddrNotAvailable, "no netif for listener address family"))
        } else {
            Ok(workers)
        }
    }

    #[inline]
    pub(crate) fn live_worker_for_flow(&self, flow: FlowTuple, senders: &[mpsc::UnboundedSender<ShardCommand>]) -> Result<usize> {
        let workers = self.workers_for_address(flow.local.address)?;
        let first = worker_index(flow, workers.len());
        workers[first..].iter().chain(&workers[..first]).copied().find(|&index| !senders[index].is_closed())
            .ok_or_else(|| Error::from(ErrorKind::BrokenPipe))
    }
}

impl ShardedNetstack {
    /// Creates a single-netif stack whose devices are independent queue shards.
    /// The current Tokio runtime must have its time driver enabled.
    ///
    /// # Errors
    /// Returns `InvalidInput` for zero shards or an unusable device MTU, or
    /// `NotConnected` when called outside a Tokio runtime context.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "Public constructor takes ShardConfig by value for an ergonomic owned builder-style API."
    )]
    pub fn from_devices<D: PacketDevice>(config: ShardConfig, devices: Vec<D>) -> Result<Self> {
        let routing = NetifRouting::wildcard(devices.len());
        Self::start(&config, devices, routing)
    }

    /// Creates a multi-netif stack. Source addresses must be nonempty and unique
    /// across different netifs so active operations cannot select an ambiguous interface.
    /// The current Tokio runtime must have its time driver enabled.
    ///
    /// # Errors
    /// Returns `InvalidInput` for invalid device groups or an unusable device MTU, or
    /// `NotConnected` when called outside a Tokio runtime context.
    #[allow(
        clippy::needless_pass_by_value,
        reason = "Public constructor takes ShardConfig by value for an ergonomic owned builder-style API."
    )]
    pub fn from_netifs<D: PacketDevice>(config: ShardConfig, devices: Vec<NetifDevice<D>>) -> Result<Self> {
        if devices.is_empty() { return Err(Error::new(ErrorKind::InvalidInput, "at least one netif device is required")); }
        let mut groups: Vec<NetifGroup> = Vec::new();
        let mut group_indices: FxHashMap<NetifId, usize> = FxHashMap::default();
        let mut owners: FxHashMap<IpAddress, NetifId> = FxHashMap::default();
        for (worker, item) in devices.iter().enumerate() {
            if item.addresses.is_empty() {
                return Err(Error::new(ErrorKind::InvalidInput, "every netif device needs at least one source address"));
            }
            let group = *group_indices.entry(item.netif).or_insert_with(|| {
                groups.push(NetifGroup { addresses: FxHashSet::default(), workers: Vec::new() });
                groups.len() - 1
            });
            groups[group].workers.push(worker);
            for &address in &item.addresses {
                if owners.insert(address, item.netif).is_some_and(|owner| owner != item.netif) {
                    return Err(Error::new(ErrorKind::InvalidInput, "one source address cannot belong to multiple netifs"));
                }
                groups[group].addresses.insert(address);
            }
        }
        let devices = devices.into_iter().map(|item| item.device).collect::<Vec<_>>();
        Self::start(&config, devices, NetifRouting { stack_id: 0, groups, wildcard: false })
    }

    fn start<D: PacketDevice>(config: &ShardConfig, devices: Vec<D>, mut routing: NetifRouting) -> Result<Self> {
        if devices.is_empty() { return Err(Error::new(ErrorKind::InvalidInput, "at least one shard device is required")); }
        let runtime = tokio::runtime::Handle::try_current();
        // In a runtime, arm before reading the validated snapshot to cover initial edges.
        // Outside one, preserve MTU validation without invoking an async device registration.
        let (mtu_notifiers, initial_mtus): (Vec<_>, Vec<_>) = devices.iter().map(|device| {
            let notifier = if runtime.is_ok() { device.mtu_notifier() } else { None };
            (notifier, device.mtu())
        }).unzip();
        if initial_mtus.iter().flatten().any(|&mtu| mtu < NetstackShard::MIN_TCP_LINK_MTU) {
            return Err(Error::new(ErrorKind::InvalidInput, "device MTU cannot carry TCP headers and payload"));
        }
        let runtime = runtime.map_err(|error| Error::new(ErrorKind::NotConnected, error))?;
        // Copyable reply metadata can outlive a stack. Never recycle an instance's route namespace.
        routing.stack_id = NEXT_STACK_ID.try_update(
            std::sync::atomic::Ordering::Relaxed, std::sync::atomic::Ordering::Relaxed, |id| id.checked_add(1),
        ).map_err(|_| Error::other("stack route identifiers exhausted"))?;
        let total = config.budget.max_total_memory_bytes;
        let handoff_limit = if routing.groups.iter().any(|group| group.workers.len() > 1) {
            let frame_bytes = initial_mtus.iter().map(|mtu| usize::from(mtu.unwrap_or(1500))).max().unwrap_or(1500);
            let one_frame = frame_bytes.saturating_add(std::mem::size_of::<ShardCommand>());
            (total / 16).max(one_frame.min(total / 4)).min(1024 * 1024)
        } else { 0 };
        let (governor, handoff_memory) = if handoff_limit > 0 {
            MemoryGovernor::partition(total, handoff_limit)
        } else { (MemoryGovernor::new(total), MemoryGovernor::new(0)) };
        let mut max_queued_write = config.budget.per_flow_max_tx_bytes.min(STREAM_WRITE_BUFFER_BYTES);
        let retained_per_flow = config.budget.per_flow_initial_rx_bytes
            .saturating_add(config.budget.per_flow_initial_tx_bytes.div_ceil(2));
        if retained_per_flow != 0 && config.budget.max_total_memory_bytes <= NetstackBudgetConfig::mobile().max_total_memory_bytes {
            max_queued_write = max_queued_write.min(retained_per_flow);
        }
        let (workers, receivers): (Vec<_>, Vec<_>) = devices.iter().map(|_| mpsc::unbounded_channel()).unzip();
        let weak_workers = Arc::new(workers.iter().map(mpsc::UnboundedSender::downgrade).collect::<Vec<_>>());
        // A separate bounded mailbox lets ACKs drain already admitted streams under memory pressure.
        let mut queue_groups = vec![None; devices.len()];
        for group in &routing.groups {
            if group.workers.len() < 2 { continue; }
            let queues = Arc::new(QueueGroup::new(group.workers.clone(), Arc::clone(&weak_workers), handoff_memory.clone(), governor.clone(), config));
            for &worker in &group.workers { queue_groups[worker] = Some(Arc::clone(&queues)); }
        }
        let worker_mtus: Arc<Vec<_>> = Arc::new(initial_mtus.into_iter().map(DeviceMtu::new).collect());
        let registrations = SharedRegistrations::default();
        let shared_signals = DeviceSignalRegistry::for_queues(&workers);
        let reclaim_idle_storage = config.budget.max_total_memory_bytes <= NetstackBudgetConfig::mobile().max_total_memory_bytes;
        let credit_pool = reclaim_idle_storage.then(|| CreditPool::new(Arc::clone(&weak_workers)));
        let mut joins = Vec::with_capacity(devices.len());
        for (shard_index, ((device, receiver), mtu_notifier)) in devices.into_iter().zip(receivers).zip(mtu_notifiers).enumerate() {
            let config = config.clone();
            let governor = governor.clone();
            let membership = queue_groups[shard_index].as_ref().map(|group| group.membership(shard_index));
            let device_mtus = Arc::clone(&worker_mtus);
            let bindings = Arc::clone(&registrations);
            let signals = Subscription::new(shared_signals.clone(), shard_index);
            let credit = credit_pool.clone().map(WorkerCredit::new);
            joins.push(runtime.spawn(async move {
                let queue_group = membership.as_ref().map(|member| Arc::clone(&member.group));
                let mut worker = Worker::new(shard_index, config, device, receiver, &governor, queue_group, device_mtus);
                worker.credit = credit;
                run_worker(worker, &governor, &bindings, reclaim_idle_storage, signals, mtu_notifier).await;
                drop(membership);
            }));
        }
        Ok(Self {
            governor, workers: Arc::new(workers), worker_mtus, queue_groups, handoff_limit, joins, reclaim_write_credit: reclaim_idle_storage, shutdown_requested: false, max_queued_write,
            max_queued_datagrams: config.max_queued_datagrams,
            fragment_oversized_udp: config.fragment_oversized_udp,
            default_tcp_profile: config.default_profile, recent_connect_profile: Mutex::new(None),
            registrations, routing: Arc::new(routing),
        })
    }
    #[must_use] pub fn shard_count(&self) -> usize { self.workers.len() }

    /// Registers a TCP listener on a specific `ip:port`, a per-family wildcard (`0.0.0.0:port` or
    /// `[::]:port`), or a per-family transparent catch-all (`0.0.0.0:0` or `[::]:0`).
    ///
    /// # Errors
    /// Returns `InvalidInput` for a specific IP with port 0, `AddrInUse` for duplicate listeners,
    /// `AddrNotAvailable` for unassigned multi-netif addresses, or `BrokenPipe` when workers stopped.
    pub fn listen(&self, endpoint: IpEndpoint, profile: TcpFingerprintProfile) -> Result<NetstackTcpListener> {
        if !endpoint.address.is_unspecified() && endpoint.port == 0 {
            return Err(Error::new(ErrorKind::InvalidInput, "TCP listener port must be non-zero for a specific address"));
        }
        let worker_indices = self.routing.workers_for_binding(endpoint.address)?;
        let state = Arc::new(AcceptState::default());
        let owner = Arc::new(RegistrationOwner::Tcp(Arc::clone(&state)));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if !registrations.tcp.insert(endpoint) {
            return Err(Error::new(ErrorKind::AddrInUse, "TCP endpoint already has a listener"));
        }
        if let Err(error) = self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || ShardCommand::Listen {
            endpoint, profile, owner: Arc::clone(&owner), state: Arc::clone(&state),
        }) {
            RegistrationTable::remove_endpoint(&mut registrations.tcp, &endpoint);
            return Err(error);
        }
        drop(registrations);
        Ok(NetstackTcpListener { endpoint, transparent: false, profile, state, workers: self.workers.clone(),
            max_queued_write: u32::try_from(self.max_queued_write).unwrap_or(u32::MAX),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations), worker_indices })
    }

    /// Registers a dual-stack transparent catch-all TCP listener for TUN proxy interception.
    /// Accepted streams retain the original destination in `local_endpoint()` / `local_addr()`.
    ///
    /// # Errors
    /// Returns `AddrInUse` if a transparent listener is already active or `BrokenPipe` when workers stopped.
    pub fn listen_transparent(&self, profile: TcpFingerprintProfile) -> Result<NetstackTcpListener> {
        let worker_indices: Vec<usize> = (0..self.workers.len()).collect();
        let state = Arc::new(AcceptState::default());
        let owner = Arc::new(RegistrationOwner::Tcp(Arc::clone(&state)));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if registrations.tcp_transparent {
            return Err(Error::new(ErrorKind::AddrInUse, "transparent TCP listener already active"));
        }
        registrations.tcp_transparent = true;
        if let Err(error) = self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || {
            ShardCommand::ListenTransparent { profile, owner: Arc::clone(&owner), state: Arc::clone(&state) }
        }) {
            registrations.tcp_transparent = false;
            return Err(error);
        }
        drop(registrations);
        Ok(NetstackTcpListener {
            endpoint: IpEndpoint::new(IpAddress::V4([0, 0, 0, 0]), 0), transparent: true, profile, state,
            workers: self.workers.clone(),
            max_queued_write: u32::try_from(self.max_queued_write).unwrap_or(u32::MAX),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations), worker_indices,
        })
    }

    /// Returns once the local active-open state is installed. Stream I/O waits for the handshake.
    /// Dropping the pending future releases an unclaimed connection.
    ///
    /// # Errors
    /// Returns an I/O error if endpoints, admission, queueing, or worker startup fail.
    pub async fn connect(&self, local: IpEndpoint, remote: IpEndpoint, profile: TcpFingerprintProfile) -> Result<NetstackTcpStream> {
        if local.address.version() != remote.address.version() {
            return Err(Error::new(ErrorKind::InvalidInput, "TCP endpoint address families must match"));
        }
        let flow = FlowTuple::new(local, remote);
        if !flow.has_usable_tcp_addresses() {
            return Err(Error::new(ErrorKind::AddrNotAvailable, "TCP endpoints must use usable unicast addresses"));
        }
        let nominal = self.routing.live_worker_for_flow(flow, &self.workers)?;
        let setup_bytes = std::mem::size_of::<ShardCommand>() + std::mem::size_of::<StreamState>()
            + std::mem::size_of::<TcpRoute>();
        let pending_memory = self.governor.try_charge(setup_bytes).map_err(|_| Error::from(ErrorKind::WouldBlock))?;
        let route = self.queue_groups[nominal].as_ref().map(|group| group.claim(flow, nominal));
        let index = route.as_ref().map_or(nominal, |owner| owner.worker);
        let commands = &self.workers[index];
        let state = Arc::new(StreamState::new(&self.governor).with_credit_reclaim(self.reclaim_write_credit));
        let completion = ConnectCompletion { state: Some(Arc::clone(&state)) };
        let profile = self.shared_connect_profile(profile);
        commands.send(ShardCommand::Connect { local, remote, profile, completion, route, pending_memory })
            .map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
        let mut pending = PendingConnect { commands, flow, state: Some(&state) };
        std::future::poll_fn(|context| state.poll_connect(context)).await.map_err(|error| match error {
            ConnectError::WorkerStopped => Error::from(ErrorKind::BrokenPipe),
            ConnectError::Rejected(error) => Error::new(ErrorKind::ConnectionRefused, error.to_string()),
        })?;
        pending.state = None;
        drop(pending);
        Ok(NetstackTcpStream {
            flow, generation: state.generation(), state, commands: commands.clone(), governor: self.governor.clone(), memory_wait: None,
            max_queued_write: u32::try_from(self.max_queued_write).unwrap_or(u32::MAX), shutdown: false,
            bulk_write_limit: 0, consumed_since_notify: 0, read_backpressured: false, peer_eof: false,
        })
    }

    fn shared_connect_profile(&self, profile: TcpFingerprintProfile) -> Option<Arc<TcpFingerprintProfile>> {
        if profile == self.default_tcp_profile { return None; }
        let mut recent = self.recent_connect_profile.lock().unwrap_or_else(PoisonError::into_inner);
        if recent.as_deref() != Some(&profile) {
            *recent = Some(Arc::new(profile));
        }
        recent.clone()
    }

    /// Binds a UDP channel on a specific `ip:port`, a per-family wildcard (`0.0.0.0:port` or
    /// `[::]:port`), or a per-family transparent catch-all (`0.0.0.0:0` or `[::]:0`).
    ///
    /// # Errors
    /// Returns `InvalidInput` for a specific IP with port 0, `AddrInUse` for duplicate bindings,
    /// `AddrNotAvailable` for unassigned multi-netif addresses, or `BrokenPipe` when workers stopped.
    pub fn bind_udp(&self, local: IpEndpoint) -> Result<NetstackUdpChannel> {
        if !local.address.is_unspecified() && local.port == 0 {
            return Err(Error::new(ErrorKind::InvalidInput, "UDP bind port must be non-zero for a specific address"));
        }
        let worker_indices = self.routing.workers_for_binding(local.address)?;
        let state = Arc::new(DatagramState::with_capacity(&self.governor, self.max_queued_datagrams));
        let owner = Arc::new(RegistrationOwner::Udp(Arc::clone(&state)));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if !registrations.udp.insert(local) {
            return Err(Error::new(ErrorKind::AddrInUse, "UDP endpoint already has a binding"));
        }
        if let Err(error) = self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || ShardCommand::UdpBind {
            endpoint: local, owner: Arc::clone(&owner), state: Arc::clone(&state),
        }) {
            RegistrationTable::remove_endpoint(&mut registrations.udp, &local);
            return Err(error);
        }
        drop(registrations);
        Ok(NetstackUdpChannel {
            local, transparent: false, transparent_shard: None, fragment_oversized_udp: self.fragment_oversized_udp,
            state, workers: self.workers.clone(), worker_mtus: self.worker_mtus.clone(),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations),
            routing: Arc::clone(&self.routing), worker_indices,
        })
    }

    /// Binds a dual-stack transparent catch-all UDP channel for TUN NAT capture.
    /// Call `recv_with_destination()` to obtain `(payload, src, dst)` and `send_udp_from()` (or
    /// `channel.send_from()`) to reply using the original destination endpoint as source.
    ///
    /// # Errors
    /// Returns `AddrInUse` if a transparent UDP binding is already active or `BrokenPipe` when workers stopped.
    pub fn bind_udp_transparent(&self) -> Result<NetstackUdpChannel> {
        let worker_indices: Vec<usize> = (0..self.workers.len()).collect();
        let state = Arc::new(DatagramState::with_capacity(&self.governor, self.max_queued_datagrams));
        let owner = Arc::new(RegistrationOwner::Udp(Arc::clone(&state)));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if registrations.udp_transparent {
            return Err(Error::new(ErrorKind::AddrInUse, "transparent UDP binding already active"));
        }
        registrations.udp_transparent = true;
        if let Err(error) = self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || {
            ShardCommand::UdpBindTransparent { owner: Arc::clone(&owner), state: Arc::clone(&state) }
        }) {
            registrations.udp_transparent = false;
            return Err(error);
        }
        drop(registrations);
        Ok(NetstackUdpChannel {
            local: IpEndpoint::new(IpAddress::V4([0, 0, 0, 0]), 0), transparent: true, transparent_shard: None,
            fragment_oversized_udp: self.fragment_oversized_udp, state,
            workers: self.workers.clone(), worker_mtus: self.worker_mtus.clone(),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations),
            routing: Arc::clone(&self.routing), worker_indices,
        })
    }

    /// Binds one dedicated dual-stack transparent UDP channel per worker shard, eliminating
    /// cross-worker queue lock contention on multi-shard TUN deployments.
    ///
    /// # Errors
    /// Returns `AddrInUse` if a transparent UDP binding is already active or `BrokenPipe` when workers stopped.
    pub fn bind_udp_transparent_sharded(&self) -> Result<Vec<NetstackUdpChannel>> {
        let shard_count = self.workers.len();
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if registrations.udp_transparent {
            return Err(Error::new(ErrorKind::AddrInUse, "transparent UDP binding already active"));
        }
        self.ensure_registration_targets_open(0..shard_count)?;
        let states: Vec<_> = (0..shard_count).map(|_| {
            Arc::new(DatagramState::with_capacity(&self.governor, self.max_queued_datagrams))
        }).collect();
        let owners: Vec<_> = states.iter().map(|state| Arc::new(RegistrationOwner::Udp(Arc::clone(state)))).collect();
        // These new queues are private. Hold their gates across publication so a failed
        // bind cannot accept traffic or run its payload/credit callbacks during rollback.
        let mut guards: Vec<_> = states.iter().map(|state| state.lock()).collect();
        for (index, state) in states.iter().enumerate() {
            self.workers[index].send(ShardCommand::UdpBindTransparent {
                owner: Arc::clone(&owners[index]), state: Arc::clone(state),
            }).map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
        }
        for guard in &mut guards { guard.registration_committed = true; }
        self.registrations.published_change();
        drop(guards);
        registrations.udp_transparent = true;
        registrations.udp_transparent_shards = (0..shard_count).collect();
        drop(registrations);
        let mut channels = Vec::with_capacity(shard_count);
        for (index, state) in states.into_iter().enumerate() {
            channels.push(NetstackUdpChannel {
                local: IpEndpoint::new(IpAddress::V4([0, 0, 0, 0]), 0),
                transparent: true,
                transparent_shard: Some(index),
                fragment_oversized_udp: self.fragment_oversized_udp,
                state,
                workers: self.workers.clone(),
                worker_mtus: self.worker_mtus.clone(),
                governor: self.governor.clone(),
                registrations: Arc::clone(&self.registrations),
                routing: Arc::clone(&self.routing),
                worker_indices: vec![index],
            });
        }
        Ok(channels)
    }

    /// Sends a UDP datagram from an explicit source endpoint to a destination endpoint (for TUN NAT replies).
    ///
    /// # Errors
    /// Returns `AddrNotAvailable` for unspecified or unassigned addresses or a multicast/broadcast source, `InvalidInput` on address-family
    /// mismatch or MTU/size overflow, `WouldBlock` when the shared memory budget is exhausted, or `BrokenPipe`
    /// when the selected worker has stopped.
    pub fn send_udp_from(&self, source: IpEndpoint, destination: IpEndpoint, payload: Bytes) -> Result<()> {
        send_udp_datagram(self.datagram_send_context(), source, destination, payload)
    }

    /// Enqueues a batch of UDP datagrams with explicit `(source, destination, payload)` tuples.
    ///
    /// # Errors
    /// Validates all items upfront and returns an error on invalid endpoints/sizes, budget exhaustion, or stopped workers.
    pub fn send_udp_from_batch<I>(&self, packets: I) -> Result<usize>
    where
        I: IntoIterator<Item = (IpEndpoint, IpEndpoint, Bytes)>,
    {
        send_udp_datagram_batch(self.datagram_send_context(), packets)
    }

    /// # Errors
    /// Returns an I/O error when a worker command or response fails.
    pub fn bind_icmp(&self, local: IpAddress) -> Result<NetstackIcmpChannel> {
        let worker_indices = self.routing.workers_for_binding(local)?;
        let state = Arc::new(DatagramState::with_capacity(&self.governor, self.max_queued_datagrams));
        let owner = Arc::new(RegistrationOwner::Icmp(Arc::clone(&state)));
        self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || ShardCommand::IcmpBind {
            local, owner: Arc::clone(&owner), state: Arc::clone(&state),
        })?;
        Ok(NetstackIcmpChannel {
            local, transparent: false, state, workers: self.workers.clone(), worker_mtus: self.worker_mtus.clone(),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations),
            routing: Arc::clone(&self.routing), worker_indices,
        })
    }

    /// Binds a dual-stack transparent catch-all ICMP/ICMPv6 channel for TUN ping and error handling.
    ///
    /// # Errors
    /// Returns `AddrInUse` if a transparent ICMP binding is already active or `BrokenPipe` when workers stopped.
    pub fn bind_icmp_transparent(&self) -> Result<NetstackIcmpChannel> {
        let worker_indices: Vec<usize> = (0..self.workers.len()).collect();
        let state = Arc::new(DatagramState::with_capacity(&self.governor, self.max_queued_datagrams));
        let owner = Arc::new(RegistrationOwner::Icmp(Arc::clone(&state)));
        let mut registrations = RegistrationTable::lock(&self.registrations);
        if registrations.icmp_transparent {
            return Err(Error::new(ErrorKind::AddrInUse, "transparent ICMP binding already active"));
        }
        registrations.icmp_transparent = true;
        if let Err(error) = self.commit_registration(&worker_indices, &mut state.lock().registration_committed, || {
            ShardCommand::IcmpBindTransparent { owner: Arc::clone(&owner), state: Arc::clone(&state) }
        }) {
            registrations.icmp_transparent = false;
            return Err(error);
        }
        drop(registrations);
        Ok(NetstackIcmpChannel {
            local: IpAddress::V4([0, 0, 0, 0]), transparent: true, state,
            workers: self.workers.clone(), worker_mtus: self.worker_mtus.clone(),
            governor: self.governor.clone(), registrations: Arc::clone(&self.registrations),
            routing: Arc::clone(&self.routing), worker_indices,
        })
    }

    /// Sends an ICMP/ICMPv6 message from an explicit unicast source address (for TUN ping/reject replies).
    ///
    /// # Errors
    /// Returns `AddrNotAvailable` for unusable addresses, `InvalidInput` on family/size/MTU violations,
    /// `WouldBlock` on budget exhaustion, or `BrokenPipe` when the selected worker has stopped.
    pub fn send_icmp_from(
        &self,
        source: IpAddress,
        destination: IpAddress,
        message_type: u8,
        code: u8,
        rest_of_header: [u8; 4],
        payload: Bytes,
    ) -> Result<()> {
        send_icmp_datagram(
            self.datagram_send_context(),
            IcmpPacketOut { source, destination, message_type, code, rest_of_header, payload },
        )
    }

    fn datagram_send_context(&self) -> DatagramSendContext<'_> {
        DatagramSendContext {
            workers: &self.workers,
            worker_mtus: &self.worker_mtus,
            governor: &self.governor,
            routing: &self.routing,
            fragment_oversized_udp: self.fragment_oversized_udp,
        }
    }

    // A known stopped target makes the whole registration impossible. Do not
    // accumulate provisional commands on other workers if the caller retries.
    fn ensure_registration_targets_open(&self, mut targets: impl Iterator<Item = usize>) -> Result<()> {
        if targets.any(|index| self.workers[index].is_closed()) {
            return Err(Error::from(ErrorKind::BrokenPipe));
        }
        Ok(())
    }

    // Callers hold the state lock across submission. Each worker checks the flag under that lock.
    fn commit_registration(&self, worker_indices: &[usize], committed: &mut bool, command: impl Fn() -> ShardCommand) -> Result<()> {
        self.ensure_registration_targets_open(worker_indices.iter().copied())?;
        for &index in worker_indices {
            self.workers[index].send(command()).map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
        }
        *committed = true;
        self.registrations.published_change();
        Ok(())
    }

    /// # Errors
    /// Returns an I/O error when a worker command or response fails.
    pub async fn active_flow_count(&self) -> Result<usize> {
        let mut total = 0_usize;
        for worker in self.workers.iter() {
            let (response, result) = oneshot::channel();
            worker.send(ShardCommand::QueryFlows { response }).map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            total = total.saturating_add(result.await.map_err(|_| Error::from(ErrorKind::BrokenPipe))?);
        }
        Ok(total)
    }

    /// # Errors
    /// Returns `BrokenPipe` if any worker stops before reporting its flow states.
    pub async fn flow_states(&self) -> Result<Vec<(FlowTuple, TcpState)>> {
        let mut states = Vec::new();
        for worker in self.workers.iter() {
            let (response, rx) = oneshot::channel();
            worker.send(ShardCommand::QueryFlowStates { response }).map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            let mut worker_states = rx.await.map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            states.append(&mut worker_states);
        }
        Ok(states)
    }

    /// # Errors
    /// Returns `BrokenPipe` if any worker stops before reporting diagnostics.
    pub async fn flow_diagnostics(&self) -> Result<Vec<String>> {
        let mut diagnostics = Vec::new();
        for worker in self.workers.iter() {
            let (response, rx) = oneshot::channel();
            worker.send(ShardCommand::QueryFlowDiagnostics { response }).map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            let mut worker_diagnostics = rx.await.map_err(|_| Error::from(ErrorKind::BrokenPipe))?;
            diagnostics.append(&mut worker_diagnostics);
        }
        Ok(diagnostics)
    }

    /// # Errors
    /// Returns an I/O error if any worker budget query fails.
    pub fn budget_snapshot(&self) -> Result<(usize, usize)> {
        Ok(self.governor.combined_usage())
    }

    /// Part of the configured total reserved for packets handed between queues of one netif.
    #[must_use]
    pub fn ingress_handoff_limit(&self) -> usize { self.handoff_limit }

    fn request_shutdown(&mut self) {
        if self.shutdown_requested { return; }
        self.shutdown_requested = true;
        for worker in self.workers.iter() { let _ = worker.send(ShardCommand::Shutdown); }
    }

    /// Requests all workers to stop and waits for them to release their devices.
    /// A cancelled wait can be resumed by calling `shutdown` again.
    pub async fn shutdown(&mut self) {
        self.request_shutdown();
        while let Some(join) = self.joins.last_mut() {
            let _ = join.await;
            self.joins.pop();
        }
    }
}
impl Drop for ShardedNetstack {
    fn drop(&mut self) { self.request_shutdown(); }
}

struct PendingWrites {
    chunks: VecDeque<Bytes>,
    device_waiter: Option<NonZeroU64>,
    memory: MemoryLease,
}

struct DeviceWriteWaiters {
    entries: VecDeque<(FlowTuple, NonZeroU64)>,
    next: NonZeroU64,
}

impl DeviceWriteWaiters {
    fn new() -> Self {
        Self { entries: VecDeque::new(), next: NonZeroU64::MIN }
    }

    fn push(&mut self, flow: FlowTuple) -> NonZeroU64 {
        let waiter = self.next;
        self.next = NonZeroU64::new(waiter.get().wrapping_add(1)).unwrap_or(NonZeroU64::MIN);
        self.entries.push_back((flow, waiter));
        waiter
    }

    fn reclaim_cancelled(&mut self, pending: &FxHashMap<FlowTuple, PendingWrites>) {
        let limit = 2 * pending.len().max(WORKER_BATCH_SIZE);
        if self.entries.len() <= limit { return; }
        self.entries.retain(|(flow, waiter)| {
            pending.get(flow).is_some_and(|writes| writes.device_waiter == Some(*waiter))
        });
        if self.entries.capacity() > 2 * limit {
            self.entries.shrink_to(limit);
        }
    }
}

struct DatagramOutputCharge {
    last_packet: u64,
    bytes_per_packet: u32,
    packets: u32,
}

#[derive(Default)]
struct PacketStorageReclaim {
    deadline: Option<u64>,
    receive_deadline: Option<u64>,
    transmit_deadline: Option<u64>,
    last_output_sequence: u64,
}

impl PacketStorageReclaim {
    fn update<D: PacketDevice>(&mut self, worker: &mut Worker<D>, now: u64, made_progress: bool) {
        if let Some(credit) = &mut worker.credit {
            credit.service(&mut worker.shard, worker.device_send_blocked, made_progress, now);
        }
        let receive_activity = std::mem::replace(&mut worker.receive_activity, DatagramActivity::Idle);
        let idle_at = now.saturating_add(PACKET_STORAGE_IDLE_MS);
        if receive_activity == DatagramActivity::Active {
            self.receive_deadline = Some(idle_at);
        }
        if worker.sent_packet_sequence != self.last_output_sequence {
            self.last_output_sequence = worker.sent_packet_sequence;
            self.transmit_deadline = Some(idle_at);
        } else if worker.command_batch.capacity() > 1 {
            // A link change can invalidate a whole batch before it emits a packet.
            self.transmit_deadline.get_or_insert(idle_at);
        }

        // Keep the TX deadline while blocked, but only wake for TX maintenance once
        // the device and protocol queues have drained. RX can become idle independently.
        let transmit_idle = self.transmit_deadline.is_some() && !worker.device_send_blocked && worker.outgoing.is_empty()
            && worker.shard.pending_outbound_packets() == 0;
        let transmit_due = transmit_idle && self.transmit_deadline.is_some_and(|at| now >= at);
        let receive_due = self.receive_deadline.is_some_and(|at| now >= at);
        if transmit_due {
            worker.release_idle_transmit_storage();
            self.transmit_deadline = None;
        }
        if receive_due || (transmit_due && self.receive_deadline.is_none()) {
            worker.release_idle_receive_storage();
            self.receive_deadline = None;
        }
        // A device batch can be consumed without delivering to a local socket or sending
        // a reply. Reclaim its physical storage on its own last-use clock.
        let batch_deadline = if worker.incoming.is_empty() && worker.incoming.has_excess_storage() {
            let at = worker.last_device_receive_ms.saturating_add(PACKET_STORAGE_IDLE_MS);
            if now >= at {
                worker.incoming.release_idle_storage();
                None
            } else {
                Some(at)
            }
        } else {
            None
        };
        self.deadline = self.receive_deadline.into_iter().chain(batch_deadline)
            .chain(self.transmit_deadline.filter(|_| transmit_idle)).min();
    }
}

impl DatagramOutputCharge {
    fn fully_accepted(&self, sent_through: u64) -> bool {
        sent_through.wrapping_sub(self.last_packet) < (1_u64 << 63)
    }

    fn accepted_packets(&self, sent_through: u64) -> u32 {
        if self.fully_accepted(sent_through) {
            return self.packets;
        }
        let pending = u32::try_from(self.last_packet.wrapping_sub(sent_through)).unwrap_or(u32::MAX);
        self.packets.saturating_sub(pending)
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct Ipv4StreamKey {
    local: [u8; 4],
    remote: [u8; 4],
    local_port: u16,
    remote_port: u16,
}

impl Ipv4StreamKey {
    fn from_flow(flow: &FlowTuple) -> Option<Self> {
        let (IpAddress::V4(local), IpAddress::V4(remote)) = (flow.local.address, flow.remote.address)
            else { return None };
        Some(Self { local, remote, local_port: flow.local.port, remote_port: flow.remote.port })
    }
}

#[derive(Default)]
struct StreamTable {
    ipv4: FxHashMap<Ipv4StreamKey, Arc<StreamState>>,
    other: FxHashMap<FlowTuple, Arc<StreamState>>,
}

impl StreamTable {
    fn get(&self, flow: &FlowTuple) -> Option<&Arc<StreamState>> {
        match Ipv4StreamKey::from_flow(flow) {
            Some(key) => self.ipv4.get(&key),
            None => self.other.get(flow),
        }
    }

    fn contains_key(&self, flow: &FlowTuple) -> bool { self.get(flow).is_some() }

    fn insert(&mut self, flow: FlowTuple, state: Arc<StreamState>) {
        match Ipv4StreamKey::from_flow(&flow) {
            Some(key) => self.ipv4.insert(key, state),
            None => self.other.insert(flow, state),
        };
    }

    fn remove(&mut self, flow: &FlowTuple) {
        match Ipv4StreamKey::from_flow(flow) {
            Some(key) => self.ipv4.remove(&key),
            None => self.other.remove(flow),
        };
    }

    fn values(&self) -> impl Iterator<Item = &Arc<StreamState>> + '_ {
        self.ipv4.values().chain(self.other.values())
    }

    fn drain(&mut self) -> impl Iterator<Item = (FlowTuple, Arc<StreamState>)> + '_ {
        self.ipv4.drain().map(|(key, state)| {
            let local = IpEndpoint::new(IpAddress::V4(key.local), key.local_port);
            let remote = IpEndpoint::new(IpAddress::V4(key.remote), key.remote_port);
            (FlowTuple::new(local, remote), state)
        }).chain(self.other.drain())
    }

    fn shrink_excess(&mut self) {
        shrink_split_maps(&mut self.ipv4, &mut self.other);
    }
}

// A long-lived binding or connection can keep an index nonempty across traffic bursts.
pub(super) fn sparse_index_target(live: usize, capacity: usize, retained: usize) -> Option<usize> {
    (capacity > retained.saturating_mul(2) && live <= capacity / 4)
        .then(|| live.saturating_mul(2).max(retained))
}

fn remove_sparse_set_entry<K: Eq + Hash>(set: &mut FxHashSet<K>, key: &K) -> bool {
    let removed = set.remove(key);
    if removed && let Some(target) = sparse_index_target(set.len(), set.capacity(), RETAINED_FLOW_SLOTS) {
        set.shrink_to(target);
    }
    removed
}

pub(super) fn remove_index_entry<K: Eq + Hash, V>(map: &mut FxHashMap<K, V>, key: &K, retained: usize) {
    if map.remove(key).is_some() && let Some(target) = sparse_index_target(map.len(), map.capacity(), retained) {
        map.shrink_to(target);
    }
}

fn shrink_split_maps<K: Eq + Hash, L: Eq + Hash, V>(ipv4: &mut FxHashMap<K, V>, other: &mut FxHashMap<L, V>) {
    let count = ipv4.len() + other.len();
    let target = count.max(RETAINED_FLOW_SLOTS);
    let (ipv4_capacity, other_capacity) = (ipv4.capacity(), other.capacity());
    if ipv4_capacity + other_capacity <= target.saturating_mul(2) { return; }

    let spare = target - count;
    let ipv4_spare = if ipv4_capacity >= other_capacity { spare } else { 0 };
    ipv4.shrink_to(ipv4.len() + ipv4_spare);
    other.shrink_to(other.len() + spare - ipv4_spare);
}

type UdpBinding = Arc<DatagramState<UdpIngress>>;

#[derive(Default)]
struct UdpBindings {
    ipv4: FxHashMap<u64, UdpBinding>,
    ipv6: FxHashMap<([u8; 16], u16), UdpBinding>,
}

impl UdpBindings {
    fn ipv4_key(address: [u8; 4], port: u16) -> u64 {
        (u64::from(u32::from_ne_bytes(address)) << 16) | u64::from(port)
    }

    fn is_empty(&self) -> bool { self.ipv4.is_empty() && self.ipv6.is_empty() }

    fn len(&self) -> usize { self.ipv4.len() + self.ipv6.len() }

    fn get(&self, endpoint: &IpEndpoint) -> Option<&UdpBinding> {
        match endpoint.address {
            IpAddress::V4(address) => self.ipv4.get(&Self::ipv4_key(address, endpoint.port)),
            IpAddress::V6(address) => self.ipv6.get(&(address, endpoint.port)),
        }
    }

    fn insert(&mut self, endpoint: IpEndpoint, state: UdpBinding) {
        match endpoint.address {
            IpAddress::V4(address) => self.ipv4.insert(Self::ipv4_key(address, endpoint.port), state),
            IpAddress::V6(address) => self.ipv6.insert((address, endpoint.port), state),
        };
    }

    fn remove(&mut self, endpoint: &IpEndpoint) {
        match endpoint.address {
            IpAddress::V4(address) => remove_index_entry(&mut self.ipv4, &Self::ipv4_key(address, endpoint.port), RETAINED_FLOW_SLOTS),
            IpAddress::V6(address) => remove_index_entry(&mut self.ipv6, &(address, endpoint.port), RETAINED_FLOW_SLOTS),
        }
    }

    fn values(&self) -> impl Iterator<Item = &UdpBinding> + '_ {
        self.ipv4.values().chain(self.ipv6.values())
    }

    fn shrink_excess(&mut self) {
        shrink_split_maps(&mut self.ipv4, &mut self.ipv6);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeviceReadState { Ready, FullBatch, DrainingAfterWriteFailure(u8), DrainingFinalBatch, SettlingIngress }

impl DeviceReadState {
    fn output_stopped(self) -> bool {
        matches!(self, Self::DrainingAfterWriteFailure(_) | Self::DrainingFinalBatch | Self::SettlingIngress)
    }
}

enum WorkerOutgoing {
    Contiguous(PacketBatch),
    Parts(PacketPartsBatch),
}

impl WorkerOutgoing {
    fn new(scatter: bool, reclaim_idle_storage: bool, capacity: usize) -> Self {
        match (scatter, reclaim_idle_storage) {
            (false, true) => Self::Contiguous(PacketBatch::with_deferred_storage(capacity)),
            (false, false) => Self::Contiguous(PacketBatch::with_capacity(capacity)),
            (true, true) => Self::Parts(PacketPartsBatch::with_deferred_storage(capacity)),
            (true, false) => Self::Parts(PacketPartsBatch::with_capacity(capacity)),
        }
    }

    fn len(&self) -> usize {
        match self {
            Self::Contiguous(batch) => batch.len(),
            Self::Parts(batch) => batch.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Contiguous(batch) => batch.is_empty(),
            Self::Parts(batch) => batch.is_empty(),
        }
    }

    fn remaining_capacity(&self) -> usize {
        match self {
            Self::Contiguous(batch) => batch.remaining_capacity(),
            Self::Parts(batch) => batch.remaining_capacity(),
        }
    }

    fn poll_one(&mut self, shard: &mut NetstackShard) -> Option<(u64, Option<MemoryLease>)> {
        match self {
            Self::Contiguous(batch) => {
                let (packet, sequence, memory) = shard.poll_outbound_for_device()?;
                let _ = batch.push(Packet::new(packet));
                Some((sequence, memory))
            }
            Self::Parts(batch) => {
                let (head, payload, sequence, memory) = shard.poll_outbound_parts_for_device()?;
                let _ = batch.push(PacketParts::new_split(head, payload));
                Some((sequence, memory))
            }
        }
    }

    fn send_with_mtu<D: PacketDevice>(&mut self, device: &mut D, link_mtu: Option<u16>, recheck: usize) -> Option<Result<usize>> {
        let queued = self.len();
        match (self, link_mtu) {
            // Below the TCP engine's supported MTU even newly generated segments can be too large.
            (Self::Contiguous(batch), Some(limit)) if limit < NetstackShard::MIN_TCP_LINK_MTU =>
                batch.send_revalidated(device, limit, queued),
            (Self::Contiguous(batch), Some(limit)) if recheck != 0 =>
                batch.send_revalidated(device, limit, recheck),
            (Self::Contiguous(batch), _) => Some(batch.send_to_device(device)),
            (Self::Parts(batch), Some(limit)) if limit < NetstackShard::MIN_TCP_LINK_MTU =>
                batch.send_revalidated(device, limit, queued),
            (Self::Parts(batch), Some(limit)) if recheck != 0 =>
                batch.send_revalidated(device, limit, recheck),
            (Self::Parts(batch), _) => Some(batch.send_to_device(device)),
        }
    }

    fn pop_oversized(&mut self) -> Option<(Bytes, Bytes)> {
        match self {
            Self::Contiguous(batch) => batch.pop().map(|packet| (packet.bytes, Bytes::new())),
            Self::Parts(batch) => batch.pop().map(|parts| (parts.head, parts.payload)),
        }
    }

    fn release_idle_storage(&mut self) {
        match self {
            Self::Contiguous(batch) => batch.release_idle_storage(),
            Self::Parts(batch) => batch.release_idle_storage(),
        }
    }
}

struct Worker<D: PacketDevice> {
    shard_index: usize,
    queue_group: Option<Arc<QueueGroup>>,
    shard: NetstackShard,
    default_tcp_profile: TcpFingerprintProfile,
    device: D,
    datagram_link_mtu: Option<u16>,
    mtu_recheck_packets: usize,
    device_mtus: Arc<Vec<DeviceMtu>>,
    commands: mpsc::UnboundedReceiver<ShardCommand>,
    command_batch: Vec<ShardCommand>,
    streams: StreamTable,
    registration_owners: FxHashMap<usize, Arc<RegistrationOwner>>,
    listeners: FxHashMap<IpEndpoint, Arc<AcceptState>>,
    wildcard_listeners: FxHashMap<(IpVersion, u16), Arc<AcceptState>>,
    transparent_v4_listener: Option<Arc<AcceptState>>,
    transparent_v6_listener: Option<Arc<AcceptState>>,
    transparent_listener: Option<Arc<AcceptState>>,
    udp: UdpBindings,
    wildcard_udp: FxHashMap<(IpVersion, u16), UdpBinding>,
    transparent_v4_udp: Option<UdpBinding>,
    transparent_v6_udp: Option<UdpBinding>,
    transparent_udp: Option<UdpBinding>,
    icmp: Vec<(IpAddress, Arc<DatagramState<IcmpIngress>>)>,
    transparent_icmp: Option<Arc<DatagramState<IcmpIngress>>>,
    running: bool,
    incoming: PacketBatch,
    outgoing: WorkerOutgoing,
    outgoing_sequences: VecDeque<u64>,
    credit: Option<WorkerCredit>,
    device_read: DeviceReadState,
    device_send_blocked: bool,
    next_device_probe_ms: u64,
    next_mtu_check_ms: Option<u64>,
    pending_writes: FxHashMap<FlowTuple, PendingWrites>,
    write_retry_flows: Vec<FlowTuple>,
    device_write_waiters: DeviceWriteWaiters,
    budget_retry_start: usize,
    budget_blocked: FxHashSet<FlowTuple>,
    peer_close_pending: FxHashSet<FlowTuple>,
    received_datagrams: Vec<Datagram<UdpIngress>>,
    datagram_output_memory: VecDeque<DatagramOutputCharge>,
    device_datagram_lease: MemoryLease,
    sent_packet_sequence: u64,
    last_device_receive_ms: u64,
    receive_activity: DatagramActivity,
}

const MTU_REFRESH_MS: u64 = 5_000;

async fn run_worker<D: PacketDevice>(mut worker: Worker<D>, governor: &MemoryGovernor, bindings: &BindingRegistry, reclaim_idle_storage: bool, mut signals: Subscription, mut mtu_notifier: Option<Arc<Notify>>) {
    let start = worker.queue_group.as_ref().map_or_else(Instant::now, |group| group.epoch);
    let shard_index = worker.shard_index;
    let mut ingress_order = IngressRegistrationOrder { seen: 0, commands_remaining: 0, memory: governor.empty_lease() };
    worker.next_mtu_check_ms = (mtu_notifier.is_some() || worker.device_mtus[shard_index].get().is_some())
        .then_some(MTU_REFRESH_MS);
    if signals.register_initial_mtu(mtu_notifier.as_ref()) { worker.next_mtu_check_ms = Some(0); }
    let mut busy_mtu_passes = 0_u8;
    let mut write_poll_ms = 1_u64;
    let mut read_poll_ms = 1_u64;
    let mut storage_reclaim = PacketStorageReclaim::default();
    let mut rechecking = None;
    while worker.running {
        let received_at = Instant::now();
        let now = elapsed_ms(start, received_at);
        // A device can first disclose its MTU on a message-size error.
        if worker.next_mtu_check_ms.is_none() && worker.device_mtus[shard_index].get().is_some() {
            worker.next_mtu_check_ms = Some(now.saturating_add(MTU_REFRESH_MS));
        }
        worker.refresh_due_mtu(now, &mut mtu_notifier, &mut signals);
        if !worker.device_send_blocked
            && (!worker.budget_blocked.is_empty() || worker.shard.has_memory_blocked_windows())
            && governor.available() != 0
        {
            worker.shard.reopen_memory_blocked_windows(now);
            worker.retry_budget_writes(now);
        }
        let made_progress = std::future::poll_fn(|context| {
            Poll::Ready(worker.step(now, received_at, context, bindings, &mut ingress_order))
        }).await;
        let waiting_to_send = worker.device_send_blocked;
        if reclaim_idle_storage && worker.running {
            storage_reclaim.update(&mut worker, now, made_progress);
        }
        if made_progress {
            rechecking = None;
            if !waiting_to_send { signals.register(device_signals::WRITE, None); }
            if worker.busy_mtu_changed(mtu_notifier.as_ref(), &mut busy_mtu_passes, &signals) {
                worker.next_mtu_check_ms = Some(0);
            }
            read_poll_ms = 1;
            write_poll_ms = 1;
            tokio::task::consume_budget().await;
            continue;
        }
        // Keep the very same registration across its initial recheck. An adapter may arm a
        // new notification object on each query; querying again here could skip sleeping forever.
        let (notifier, write_notifier) = match rechecking.take() {
            Some((read, write, blocked)) if blocked == waiting_to_send => (read, write),
            _ => (worker.device.rx_notifier(), waiting_to_send.then(|| worker.device.tx_notifier()).flatten()),
        };
        let flags = signals.register_io(notifier.as_ref(), write_notifier.as_ref(), mtu_notifier.as_ref());
        if flags != 0 {
            if flags & (1 << device_signals::WRITE) != 0 { worker.next_device_probe_ms = 0; }
            if flags & (1 << device_signals::MTU) != 0 { worker.next_mtu_check_ms = Some(0); }
            rechecking = Some((notifier, write_notifier, waiting_to_send));
            continue;
        }
        let poll_write = waiting_to_send && write_notifier.is_none();
        if !poll_write { write_poll_ms = 1; }
        // Polling-only devices need a deadline to make progress even while the protocol is idle.
        let rx_probe = notifier.is_none().then(|| now.saturating_add(read_poll_ms));
        let deadline = worker.shard.next_timer_deadline().into_iter().chain(worker.next_mtu_check_ms).chain(rx_probe)
            .chain(poll_write.then(|| now.saturating_add(write_poll_ms)))
            .chain(worker.queue_group.as_ref().and_then(|group| group.next_fragment_deadline()))
            .chain(storage_reclaim.deadline)
            .chain(worker.credit.as_ref().and_then(|credit| credit.deadline)).min();
        let (ready, command) = tokio::select! {
            command = worker.commands.recv() => {
                if command.is_none() { worker.running = false; }
                (None, command)
            }
            signal = wait_for_device(notifier.as_deref()) => (Some(signal), None),
            signal = wait_for_device(mtu_notifier.as_deref()), if mtu_notifier.is_some() => (Some(signal), None),
            signal = wait_for_device(write_notifier.as_deref()), if waiting_to_send => (Some(signal), None),
            () = wait_for_deadline(start, deadline, now) => {
                if rx_probe.is_some() && rx_probe == deadline { read_poll_ms = (read_poll_ms * 2).min(32); }
                if poll_write { write_poll_ms = (write_poll_ms * 2).min(8); }
                (None, None)
            }
            () = governor.wait_for_release(),
                if !waiting_to_send
                    && (!worker.budget_blocked.is_empty() || worker.shard.has_memory_blocked_windows()) => (None, None),
        };
        worker.observe_idle_signals(&signals, ready, mtu_notifier.as_deref(), write_notifier.as_deref());
        if let Some(command) = command {
            let received_at = Instant::now();
            let now = elapsed_ms(start, received_at);
            worker.refresh_due_mtu(now, &mut mtu_notifier, &mut signals);
            worker.handle(command, now, received_at);
        }
    }
    if worker.device_read == DeviceReadState::SettlingIngress {
        worker.settle_accepted_ingress(start).await;
    }
    worker.stop();
}

struct ConnectRequest {
    local: IpEndpoint,
    remote: IpEndpoint,
    profile: Option<Arc<TcpFingerprintProfile>>,
    completion: ConnectCompletion,
    route: Option<Arc<TcpRoute>>,
}

impl<D: PacketDevice> Worker<D> {
    fn new(shard_index: usize, config: ShardConfig, device: D,
        commands: mpsc::UnboundedReceiver<ShardCommand>, governor: &MemoryGovernor,
        queue_group: Option<Arc<QueueGroup>>, device_mtus: Arc<Vec<DeviceMtu>>,
    ) -> Self {
        let reclaim_idle_storage = config.budget.max_total_memory_bytes <= NetstackBudgetConfig::mobile().max_total_memory_bytes;
        let device_batch: fn(usize) -> PacketBatch = if reclaim_idle_storage {
            PacketBatch::with_deferred_storage
        } else {
            PacketBatch::with_capacity
        };
        let scatter_output = device.supports_send_parts();
        let default_tcp_profile = config.default_profile;
        let mut shard = NetstackShard::with_governor(config, governor.clone()).use_read_ready_edges();
        if scatter_output {
            shard.set_split_tcp_output(true);
        }
        let datagram_link_mtu = device_mtus[shard_index].get();
        if let Some(mtu) = datagram_link_mtu {
            let configured = shard.set_tcp_link_mtu(mtu);
            debug_assert!(configured);
        }
        Self {
            shard_index, queue_group,
            shard, default_tcp_profile, device, datagram_link_mtu, mtu_recheck_packets: 0, device_mtus, commands, command_batch: Vec::new(), streams: StreamTable::default(),
            registration_owners: FxHashMap::default(),
            listeners: FxHashMap::default(), wildcard_listeners: FxHashMap::default(),
            transparent_v4_listener: None, transparent_v6_listener: None, transparent_listener: None,
            udp: UdpBindings::default(), wildcard_udp: FxHashMap::default(),
            transparent_v4_udp: None, transparent_v6_udp: None, transparent_udp: None,
            icmp: Vec::new(), transparent_icmp: None, running: true,
            incoming: device_batch(WORKER_BATCH_SIZE),
            outgoing: WorkerOutgoing::new(scatter_output, reclaim_idle_storage, WORKER_BATCH_SIZE),
            outgoing_sequences: VecDeque::new(),
            credit: None, device_read: DeviceReadState::Ready, device_send_blocked: false, next_device_probe_ms: 0, next_mtu_check_ms: None,
            pending_writes: FxHashMap::default(), write_retry_flows: Vec::new(), device_write_waiters: DeviceWriteWaiters::new(), budget_retry_start: 0,
            budget_blocked: FxHashSet::default(),
            peer_close_pending: FxHashSet::default(), received_datagrams: Vec::new(),
            datagram_output_memory: VecDeque::new(), device_datagram_lease: governor.empty_lease(), sent_packet_sequence: 0, last_device_receive_ms: 0, receive_activity: DatagramActivity::Idle,
        }
    }
}

impl<D: PacketDevice> Worker<D> {
    fn observe_idle_signals(&mut self, signals: &Subscription, ready: Option<&Notify>, mtu_notifier: Option<&Notify>,
        write_notifier: Option<&Notify>,
    ) {
        // A command or another readiness source may win select while an MTU
        // change is already pending. Service its retained permit before
        // decoding the command against the old size.
        let retained = mtu_notifier.filter(|mtu| {
            ready.is_none_or(|signal| !std::ptr::eq(signal, *mtu))
                && std::pin::pin!(mtu.notified()).enable()
        });
        for signal in ready.into_iter().chain(retained) {
            signals.forward(signal);
            // A device may share one Notify between RX, TX, and MTU changes.
            if mtu_notifier.is_some_and(|mtu| std::ptr::eq(mtu, signal)) { self.next_mtu_check_ms = Some(0); }
            if write_notifier.is_some_and(|tx| std::ptr::eq(tx, signal)) { self.next_device_probe_ms = 0; }
        }
        // A physical MTU permit may already belong to a different sleeping
        // queue. A command, device retry timer, or memory refund can resume
        // transmission before that queue relays the edge.
        if signals.shared_mtu() && self.next_mtu_check_ms != Some(0) {
            self.refresh_mtu();
        }
    }

    fn refresh_due_mtu(&mut self, now: u64, mtu_notifier: &mut Option<Arc<Notify>>, signals: &mut Subscription) {
        if self.next_mtu_check_ms.is_some_and(|deadline| now >= deadline) {
            // A link handoff can notify the old handle after installing a replacement.
            // Subscribe before sampling so a second change remains observable.
            *mtu_notifier = self.device.mtu_notifier();
            signals.register(device_signals::MTU, mtu_notifier.as_ref());
            self.refresh_mtu();
            self.next_mtu_check_ms = Some(now.saturating_add(MTU_REFRESH_MS));
        }
    }

    fn read_device_mtu(&mut self) -> Option<u16> {
        let mtu = self.device.mtu().filter(|&limit| limit != 0)?;
        // While below the engine minimum, TCP can still have prepared frames against
        // the last supported limit. Revalidate that backlog when the link recovers.
        if self.datagram_link_mtu.is_none_or(|old| mtu < old
            || (old < NetstackShard::MIN_TCP_LINK_MTU && mtu >= NetstackShard::MIN_TCP_LINK_MTU)) {
            self.mtu_recheck_packets = self.outgoing.len().saturating_add(self.shard.pending_outbound_packets());
        }
        self.datagram_link_mtu = Some(mtu);
        self.device_mtus[self.shard_index].observe(mtu);
        Some(mtu)
    }

    // Sustained work can bypass the idle select. Consume an actual MTU permit at a
    // bounded interval, without resetting the backoff of a distinct writable notifier.
    fn busy_mtu_changed(&mut self, changed: Option<&Arc<Notify>>, passes: &mut u8, signals: &Subscription) -> bool {
        let Some(changed) = changed else { return false };
        *passes += 1;
        if *passes < 16 { return false; }
        *passes = 0;
        if !std::pin::pin!(changed.notified()).enable() { return false; }
        signals.forward(changed);
        if self.device_send_blocked && self.device.tx_notifier().as_ref().is_some_and(|tx| Arc::ptr_eq(tx, changed)) {
            self.next_device_probe_ms = 0;
        }
        true
    }

    fn update_write_credit(&mut self, state: &StreamState) {
        let update = state.lock().credit_interest.as_mut().map(super::credit_reclaim::CreditInterest::take_update);
        if let (Some(credit), Some(update)) = (&mut self.credit, update) { credit.update(update); }
    }

    fn handle_forwarded_device_signal(&mut self, flags: u8) {
        if flags & (1 << device_signals::MTU) != 0 {
            self.refresh_mtu();
            self.next_mtu_check_ms = Some(0);
        }
        if flags & (1 << device_signals::WRITE) != 0 { self.next_device_probe_ms = 0; }
        // The next worker step checks RX. Forward only physical edges, never relayed commands.
    }

    fn refresh_mtu(&mut self) -> Option<u16> {
        let mtu = self.read_device_mtu()?;
        self.shard.set_tcp_link_mtu(mtu);
        Some(mtu)
    }

    fn step(&mut self, now: u64, received_at: Instant, context: &mut Context<'_>,
        bindings: &BindingRegistry, order: &mut IngressRegistrationOrder,
    ) -> bool {
        let mut worked = false;
        if let Some(group) = &self.queue_group { group.expire_fragments(now); }
        if self.device_send_blocked && now >= self.next_device_probe_ms {
            let sent_before = self.sent_packet_sequence;
            worked |= self.flush_device_output(now);
            if !self.running { return true; }
            if self.device_send_blocked {
                // RX wakeups may be much more frequent than the device can make write progress.
                if self.sent_packet_sequence == sent_before {
                    self.next_device_probe_ms = now.saturating_add(1);
                }
            } else {
                worked |= self.retry_device_writes(now);
                if !self.running { return true; }
            }
        }
        let command_limit = if self.device_read == DeviceReadState::FullBatch {
            WORKER_COMMANDS_PER_PASS / 2
        } else {
            WORKER_COMMANDS_PER_PASS
        };
        let holding_batch = order.commands_remaining != 0;
        let limit = if holding_batch { command_limit.min(order.commands_remaining) } else { command_limit };
        let handled = self.process_commands(now, received_at, context, limit);
        worked |= handled != 0;
        if !self.running { return true; }
        if holding_batch {
            order.commands_remaining -= handled;
        } else if self.device_read != DeviceReadState::DrainingFinalBatch {
            let Some(received) = self.recv_device_batch() else { return true };
            if let DeviceReadState::DrainingAfterWriteFailure(remaining) = self.device_read {
                let received = u8::try_from(self.incoming.len()).unwrap_or(remaining);
                self.device_read = if received == 0 || received >= remaining {
                    DeviceReadState::DrainingFinalBatch
                } else {
                    DeviceReadState::DrainingAfterWriteFailure(remaining - received)
                };
            }
            worked |= received;
            if !self.incoming.is_empty() {
                // A synchronous bind or unbind may have completed during recv_batch.
                // Finish only the FIFO prefix visible after the read, in bounded passes.
                let published = bindings.published.load(Ordering::Acquire);
                if order.seen != published {
                    order.seen = published;
                    order.commands_remaining = self.commands.len();
                    if order.commands_remaining != 0 {
                        order.hold_batch(&mut self.incoming, &self.shard);
                    }
                }
            }
        }
        let batch_datagrams = order.commands_remaining == 0 && self.incoming.len() > 1;
        if order.commands_remaining == 0 {
            worked |= if holding_batch {
                // Return just this frame's credit before protocol admission. The rest of
                // the held batch stays charged until its turn, including across callbacks.
                self.dispatch_device_batch(now, received_at, batch_datagrams, |packet| {
                    order.memory.shrink_to(order.memory.reserved() - packet.bytes.len());
                })
            } else {
                self.dispatch_device_batch(now, received_at, batch_datagrams, |_| {})
            };
        } else {
            worked = true;
        }
        if !self.running { return true; }
        self.shard.advance_time(now);
        if self.shard.has_pending_reset() { self.process_events(now, received_at, batch_datagrams); }
        if !self.device_send_blocked {
            worked |= self.flush_device_output(now);
        }
        self.process_events(now, received_at, batch_datagrams);
        if self.device_read == DeviceReadState::DrainingFinalBatch && order.commands_remaining == 0 {
            self.end_device_input();
            return true;
        }
        // A send can have failed after the receive check in this pass.
        worked || matches!(self.device_read, DeviceReadState::DrainingAfterWriteFailure(_))
    }

    fn process_commands(&mut self, now: u64, received_at: Instant, context: &mut Context<'_>, command_limit: usize) -> usize {
        let mut handled = 0;
        if let Ok(first) = self.commands.try_recv() {
            let batch_datagrams = matches!(&first, ShardCommand::UdpSend { .. } | ShardCommand::IcmpSend { .. });
            self.handle(first, now, received_at);
            handled += 1;
            if !self.running { return handled; }
            if !self.device_send_blocked && self.shard.pending_outbound_packets() >= WORKER_BATCH_SIZE {
                self.flush_device_output(now);
                if !self.running { return handled; }
            }
            if batch_datagrams {
                let mut commands = std::mem::take(&mut self.command_batch);
                // Count the whole datagram pass once when the outer loop yields cooperatively.
                let receive = std::future::poll_fn(|context| self.commands.poll_recv_many(context, &mut commands, command_limit - 1));
                let _ = std::pin::pin!(tokio::task::unconstrained(receive)).poll(context);
                for command in CommandDrain(commands.drain(..)) {
                    self.handle(command, now, received_at);
                    handled += 1;
                    if !self.running { break; }
                    if !self.device_send_blocked && self.shard.pending_outbound_packets() >= WORKER_BATCH_SIZE {
                        self.flush_device_output(now);
                        if !self.running { break; }
                    }
                }
                self.command_batch = commands;
            } else {
                // Short TCP lifecycles avoid an intermediate Vec and retain direct receive order.
                for _ in 1..command_limit {
                    let Ok(command) = self.commands.try_recv() else { break };
                    self.handle(command, now, received_at);
                    handled += 1;
                    if !self.running { break; }
                    if !self.device_send_blocked && self.shard.pending_outbound_packets() >= WORKER_BATCH_SIZE {
                        self.flush_device_output(now);
                        if !self.running { break; }
                    }
                }
            }
        }
        handled
    }

    fn dispatch_device_batch(&mut self, now: u64, received_at: Instant, batch_datagrams: bool,
        mut before_packet: impl FnMut(&Packet),
    ) -> bool {
        let mut worked = false;
        if !self.device_read.output_stopped() {
            self.device_read = if self.incoming.remaining_capacity() == 0 { DeviceReadState::FullBatch } else { DeviceReadState::Ready };
        }
        let mut incoming = std::mem::take(&mut self.incoming);
        if !incoming.is_empty() { self.last_device_receive_ms = now; }
        let batch_timers = incoming.len() > 1;
        if batch_timers { self.shard.begin_receive_batch(); }
        for (index, packet) in incoming.drain().enumerate() {
            before_packet(&packet);
            if packet.has_offload() {
                self.shard.reject_offload_packet();
                continue;
            }
            self.receive_wire(packet.bytes, now);
            // Retire unaccepted output before a later packet in this batch reuses the tuple.
            if self.shard.has_pending_reset() { self.process_events(now, received_at, batch_datagrams); }
            worked = true;
            if (index + 1).is_multiple_of(INBOUND_PACKETS_PER_OUTPUT_CHECK)
                && !self.device_send_blocked
                && self.shard.pending_outbound_packets() >= WORKER_BATCH_SIZE
            {
                worked |= self.flush_device_output(now);
                if !self.running { break; }
            }
        }
        self.incoming = incoming;
        if batch_timers { self.shard.finish_receive_batch(); }
        worked
    }

    fn receive_wire(&mut self, raw: Bytes, now: u64) {
        let Some(group) = self.queue_group.as_ref() else {
            self.shard.handle_packet_bytes(raw, now);
            return;
        };
        if let Some(flow) = NetstackShard::fast_local_tcp_flow(&raw)
            && self.shard.has_local_tcp_route(&flow)
        {
            self.shard.handle_packet_bytes(raw, now);
            return;
        }
        let Some(packet) = IpPacket::parse(&raw) else {
            self.shard.handle_packet_bytes(raw, now);
            return;
        };
        if packet.is_fragment() {
            let completed = group.reassemble(&self.shard, &packet, raw.len(), now);
            if let Some((header, payload)) = completed
                && let Some((header, payload)) = self.shard.resolve_reassembled_transport(header, payload)
            {
                let key = NetstackShard::tcp_dispatch_key(&header, &payload);
                self.route_transport(IngressFrame::Reassembled(header, payload), key, now);
            }
        } else {
            let key = NetstackShard::tcp_dispatch_key(&packet.header, packet.payload);
            self.route_transport(IngressFrame::Wire(raw), key, now);
        }
    }

    fn route_transport(&mut self, frame: IngressFrame, key: Option<(FlowTuple, bool)>, now: u64) {
        if let Some((flow, false)) = key
            && self.shard.has_local_tcp_route(&flow)
        {
            self.deliver_transport(frame, None, now);
            return;
        }
        let route = self.queue_group.as_ref().and_then(|group| key.and_then(|(flow, syn)| {
            if syn { Some(group.claim(flow, self.shard_index)) } else { group.lookup(&flow) }
        }));
        if let (Some(group), Some(owner)) = (&self.queue_group, &route)
            && owner.worker != self.shard_index
        {
            if !group.forward(self.shard_index, owner.worker, frame, route) { self.shard.note_ingress_queue_drop(); }
            return;
        }
        self.deliver_transport(frame, route, now);
    }

    fn deliver_transport(&mut self, frame: IngressFrame, route: Option<Arc<TcpRoute>>, now: u64) {
        match frame {
            IngressFrame::Wire(bytes) => self.shard.handle_packet_bytes(bytes, now),
            IngressFrame::Reassembled(header, payload) => self.shard.handle_reassembled_transport(&header, payload, now),
        }
        if let Some(owner) = route {
            let flow = owner.flow;
            self.shard.hold_tcp_route(&flow, owner);
        }
    }

    fn recv_device_batch(&mut self) -> Option<bool> {
        self.incoming.clear();
        let limit = match self.device_read {
            DeviceReadState::DrainingAfterWriteFailure(remaining) => usize::from(remaining),
            _ => WORKER_BATCH_SIZE,
        };
        let mut eintr_retries = 0;
        loop {
            match self.incoming.recv_from_device(&mut self.device, limit) {
                Ok(count) => return Some(count > 0),
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    if !self.incoming.is_empty() { return Some(true); }
                    eintr_retries += 1;
                    if eintr_retries >= MAX_EINTR_RETRIES { return Some(true); }
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Some(!self.incoming.is_empty()),
                Err(_) => {
                    self.device_read = DeviceReadState::DrainingFinalBatch;
                    if !self.incoming.is_empty() { return Some(true); }
                    self.end_device_input();
                    return None;
                }
            }
        }
    }

    fn end_device_input(&mut self) {
        self.running = false;
        if self.queue_group.is_some() {
            self.commands.close();
            self.device_read = DeviceReadState::SettlingIngress;
        }
    }

    async fn settle_accepted_ingress(&mut self, start: Instant) {
        // The closed mailbox still owns frames accepted from sibling queues. Preserve
        // the order of receiver changes and packet delivery before closing the streams.
        let mut batch = std::mem::take(&mut self.command_batch);
        while self.commands.recv_many(&mut batch, WORKER_COMMANDS_PER_PASS).await != 0 {
            let received_at = Instant::now();
            let now = elapsed_ms(start, received_at);
            for command in CommandDrain(batch.drain(..)) {
                match command {
                    ShardCommand::Shutdown => return,
                    ShardCommand::Ingress(_) | ShardCommand::Consume { .. } | ShardCommand::Detach { .. }
                    | ShardCommand::CloseUnclaimed { .. } | ShardCommand::Listen { .. } | ShardCommand::Unlisten { .. }
                    | ShardCommand::ListenTransparent { .. } | ShardCommand::UnlistenTransparent { .. }
                    | ShardCommand::UdpBind { .. } | ShardCommand::UdpUnbind { .. }
                    | ShardCommand::UdpBindTransparent { .. } | ShardCommand::UdpUnbindTransparent { .. }
                    | ShardCommand::IcmpBind { .. } | ShardCommand::IcmpUnbind { .. }
                    | ShardCommand::IcmpBindTransparent { .. } | ShardCommand::IcmpUnbindTransparent { .. } => {
                        self.handle(command, now, received_at);
                    }
                    // The physical device cannot accept new output. Dropping commands
                    // refunds their charges and resolves pending connect/query replies.
                    _ => {}
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn flush_device_output(&mut self, now: u64) -> bool {
        if self.device_read.output_stopped() { return false; }
        let mut worked = false;
        let was_blocked = self.device_send_blocked;
        let mut accepted_any = false;
        self.device_send_blocked = false;
        let mut eintr_retries = 0;
        loop {
            let use_stack = self.outgoing_sequences.is_empty() && self.outgoing.is_empty();
            let mut stack_sequences = [0_u64; WORKER_BATCH_SIZE];
            let mut stack_len = 0_usize;
            while self.outgoing.remaining_capacity() > 0 {
                let Some((sequence, memory)) = self.outgoing.poll_one(&mut self.shard) else { break };
                if let Some(memory) = memory { self.hold_datagram_memory(memory, sequence); }
                if use_stack {
                    stack_sequences[stack_len] = sequence;
                    stack_len += 1;
                } else {
                    self.outgoing_sequences.push_back(sequence);
                }
                worked = true;
            }
            if self.outgoing.is_empty() { break; }
            let queued = self.outgoing.len();
            let result = self.outgoing.send_with_mtu(&mut self.device, self.datagram_link_mtu, self.mtu_recheck_packets);
            let accepted = queued.saturating_sub(self.outgoing.len());
            self.mtu_recheck_packets = self.mtu_recheck_packets.saturating_sub(accepted);
            accepted_any |= accepted != 0;
            if use_stack {
                if accepted != 0 {
                    self.sent_packet_sequence = stack_sequences[accepted - 1];
                    if !self.datagram_output_memory.is_empty() {
                        self.release_sent_datagrams_through(self.sent_packet_sequence);
                    }
                }
                if accepted < stack_len {
                    self.outgoing_sequences.extend(&stack_sequences[accepted..stack_len]);
                }
            } else {
                self.release_sent_datagrams(accepted);
            }
            let result = match result {
                Some(Err(error)) if is_packet_size_error(&error) => None,
                other => other,
            };
            match result {
                None if self.outgoing.len() <= queued => {
                    // The accepted prefix has already been retired. A live device MTU can
                    // reduce the size of subsequent TCP retransmissions on this connection.
                    if let Some((head, payload)) = self.outgoing.pop_oversized() {
                        self.release_sent_datagrams(1);
                        self.mtu_recheck_packets = self.mtu_recheck_packets.saturating_sub(1);
                        let mtu = self.read_device_mtu();
                        if mtu.is_some() { self.next_mtu_check_ms = Some(0); }
                        self.shard.on_device_packet_parts_too_big(&head, &payload, mtu, now);
                    }
                    worked = true;
                    eintr_retries = 0;
                }
                Some(Ok(0)) if self.outgoing.len() == queued => {
                    self.device_send_blocked = true;
                    break;
                }
                Some(Ok(sent)) if sent != 0 && sent == accepted => {
                    worked = true;
                    eintr_retries = 0;
                }
                Some(Err(error)) if error.kind() == ErrorKind::Interrupted && self.outgoing.len() <= queued => {
                    worked |= accepted != 0;
                    if accepted != 0 {
                        eintr_retries = 0;
                    } else {
                        eintr_retries += 1;
                        if eintr_retries >= MAX_EINTR_RETRIES {
                            worked = true;
                            break;
                        }
                    }
                }
                Some(Err(error)) if error.kind() == ErrorKind::WouldBlock && self.outgoing.len() <= queued => {
                    worked |= accepted != 0;
                    if self.outgoing.is_empty() { continue; }
                    self.device_send_blocked = true;
                    break;
                }
                _ => {
                    // The peer may have queued input before closing its side of the link.
                    // Drain at most one worker batch across short reads. A permanently
                    // readable or interrupted RX cannot keep failed writers waiting.
                    self.device_read = DeviceReadState::DrainingAfterWriteFailure(WORKER_BATCH_FRAMES);
                    self.device_send_blocked = true;
                    break;
                }
            }
        }
        // A delayed ACK may release the write backing an unaccepted retry. Only the
        // suffix left by the device waits across this return. A second stall reuses it.
        if let WorkerOutgoing::Parts(batch) = &mut self.outgoing && !batch.is_empty() {
            batch.compact_waiting_payloads(&self.shard);
        }
        if self.running && (was_blocked != self.device_send_blocked || (self.device_send_blocked && accepted_any)) {
            self.shard.note_device_output_state(self.device_send_blocked, now);
        }
        worked
    }

    fn retry_device_writes(&mut self, now: u64) -> bool {
        let mut worked = false;
        while let Some((flow, waiter)) = self.device_write_waiters.entries.pop_front() {
            self.flush_writes(flow, now, Some(waiter));
            if self.shard.pending_outbound_packets() >= WORKER_BATCH_SIZE {
                worked |= self.flush_device_output(now);
                if self.device_send_blocked || !self.running { break; }
            }
        }
        if self.running && !self.device_send_blocked { worked |= self.flush_device_output(now); }
        let waiters = &mut self.device_write_waiters.entries;
        if let Some(target) = sparse_index_target(waiters.len(), waiters.capacity(), WORKER_BATCH_SIZE) {
            waiters.shrink_to(target);
        }
        worked
    }

    #[inline]
    fn handle_connect(&mut self, request: ConnectRequest, now: u64, received_at: Instant) {
        let ConnectRequest { local, remote, profile, mut completion, route } = request;
        let Some(state) = completion.take() else { return };
        let profile = profile.map_or(self.default_tcp_profile, |custom| *custom);
        match self.shard.connect(local, remote, profile, now) {
            Ok(flow) => {
                debug_assert_eq!(flow, FlowTuple::new(local, remote));
                if let Some(owner) = route { self.shard.hold_tcp_route(&flow, owner); }
                let Some(generation) = self.shard.flow_generation(&flow) else {
                    state.finish_connect(Err(ConnectError::WorkerStopped));
                    self.process_events(now, received_at, false);
                    return;
                };
                state.set_generation(generation);
                self.retire_previous_stream(flow, generation);
                remove_sparse_set_entry(&mut self.peer_close_pending, &flow);
                self.streams.insert(flow, Arc::clone(&state));
                state.finish_connect(Ok(()));
            }
            Err(error) => state.finish_connect(Err(ConnectError::Rejected(error))),
        }
        self.process_events(now, received_at, false);
    }

    fn handle_detach(&mut self, flow: FlowTuple, options: DetachOptions, now: u64, received_at: Instant) {
        if options.consume { self.handle(ShardCommand::Consume { flow, generation: options.generation }, now, received_at); }
        if options.graceful {
            if let Some(state) = self.streams.get(&flow) {
                state.mark_detached();
            }
            self.shard.mark_orphaned(&flow, now);
            if self.shard.flow_state(&flow).is_none_or(|state| matches!(state, TcpState::Closed | TcpState::TimeWait)) {
                self.release_generation(flow, options.generation);
            } else if options.discard_receive {
                if let Some(state) = self.streams.get(&flow) { state.abandon_receive(); }
                self.shard.discard_readable(&flow, now);
            }
        } else {
            self.abort_stream_generation(flow, options.generation, now);
        }
    }

    fn register_listener(&mut self, endpoint: IpEndpoint, profile: TcpFingerprintProfile, state: Arc<AcceptState>) {
        if !state.lock().registration_committed || !self.shard.listen_with_owner(endpoint, profile, Some(state.clone())) { return; }
        if endpoint.address.is_unspecified() {
            if endpoint.port == 0 {
                match endpoint.address {
                    IpAddress::V4(_) => self.transparent_v4_listener = Some(state),
                    IpAddress::V6(_) => self.transparent_v6_listener = Some(state),
                }
            } else {
                self.wildcard_listeners.insert((endpoint.address.version(), endpoint.port), state);
            }
        } else {
            self.listeners.insert(endpoint, state);
        }
    }

    fn unregister_listener(&mut self, endpoint: IpEndpoint, state: &Arc<AcceptState>) {
        let removed = if endpoint.address.is_unspecified() {
            if endpoint.port == 0 {
                let slot = match endpoint.address {
                    IpAddress::V4(_) => &mut self.transparent_v4_listener,
                    IpAddress::V6(_) => &mut self.transparent_v6_listener,
                };
                if slot.as_ref().is_some_and(|current| Arc::ptr_eq(current, state)) {
                    *slot = None;
                    true
                } else {
                    false
                }
            } else {
                let key = (endpoint.address.version(), endpoint.port);
                if self.wildcard_listeners.get(&key).is_some_and(|current| Arc::ptr_eq(current, state)) {
                    remove_index_entry(&mut self.wildcard_listeners, &key, RETAINED_FLOW_SLOTS);
                    true
                } else {
                    false
                }
            }
        } else if self.listeners.get(&endpoint).is_some_and(|current| Arc::ptr_eq(current, state)) {
            remove_index_entry(&mut self.listeners, &endpoint, RETAINED_FLOW_SLOTS);
            true
        } else {
            false
        };
        if removed {
            self.cancel_listener(Some(endpoint));
        }
    }

    fn cancel_listener(&mut self, endpoint: Option<IpEndpoint>) {
        if let Some(cancelled) = self.shard.unlisten_for_adapter(endpoint) && !cancelled.is_empty() {
            self.retain_device_packets(|packet, sequence| cancelled.retain_packet(packet, sequence));
        }
    }

    #[cold]
    fn track_registration_owner<T>(&mut self, state: &Arc<T>, owner: Arc<RegistrationOwner>) {
        self.registration_owners.insert(Arc::as_ptr(state) as usize, owner);
    }

    #[cold]
    fn release_registration_owner<T>(&mut self, state: &Arc<T>) {
        remove_index_entry(&mut self.registration_owners, &(Arc::as_ptr(state) as usize), RETAINED_FLOW_SLOTS);
    }

    #[inline]
    fn handle_consume(&mut self, flow: FlowTuple, now: u64) {
        let retained = self.streams.get(&flow).map_or(0, |state| state.lock().total_receive_bytes());
        self.shard.consume_staged(&flow, retained, now);
        if let Some(state) = self.streams.get(&flow)
            && let Some(cap) = self.shard.flow_receive_capacity(&flow)
        {
            state.set_receive_capacity_hint(cap);
        }
        let _ = self.pump_stream(flow, now, false);
    }

    #[inline]
    fn handle_ingress(&mut self, forwarded: ForwardedFrame, now: u64, received_at: Instant) {
        let (frame, route, ingress_worker) = forwarded.into_parts();
        self.process_events(now, received_at, false);
        self.deliver_transport(frame, route, now);
        if let Some(event) = self.poll_worker_event() {
            // A forwarded ICMP path-MTU update belongs to this TCP owner, but
            // the application reply handle must use the queue that received it.
            self.process_pending_events(event, now, received_at, false, ingress_worker);
        }
    }

    #[cold]
    fn handle_unlisten_transparent(&mut self, state: &Arc<AcceptState>) {
        self.release_registration_owner(state);
        if self.transparent_listener.as_ref().is_some_and(|current| Arc::ptr_eq(current, state)) {
            self.transparent_listener = None;
            self.cancel_listener(None);
        }
    }

    #[cold]
    fn handle_unbind_transparent_udp(&mut self, state: &UdpBinding) {
        self.release_registration_owner(state);
        if self.transparent_udp.as_ref().is_some_and(|current| Arc::ptr_eq(current, state)) {
            self.transparent_udp = None;
        }
    }

    #[cold]
    fn handle_bind_transparent_icmp(&mut self, state: Arc<DatagramState<IcmpIngress>>, owner: Arc<RegistrationOwner>) {
        if state.lock().registration_committed {
            self.track_registration_owner(&state, owner);
            if self.transparent_icmp.is_none() {
                self.transparent_icmp = Some(state);
            }
        }
    }

    #[cold]
    fn handle_unbind_transparent_icmp(&mut self, state: &Arc<DatagramState<IcmpIngress>>) {
        self.release_registration_owner(state);
        if self.transparent_icmp.as_ref().is_some_and(|current| Arc::ptr_eq(current, state)) {
            self.transparent_icmp = None;
        }
    }

    fn handle(&mut self, command: ShardCommand, now: u64, received_at: Instant) {
        let stale_command = match &command {
            ShardCommand::Send { flow, generation, .. } | ShardCommand::Consume { flow, generation }
            | ShardCommand::Close { flow, generation } | ShardCommand::Detach { flow, generation, .. } => {
                !self.stream_command_is_current(*flow, *generation)
            }
            _ => false,
        };
        if stale_command {
            self.process_events(now, received_at, false);
            return;
        }
        match command {
            ShardCommand::Listen { endpoint, profile, state, owner } => {
                if state.lock().registration_committed {
                    self.track_registration_owner(&state, owner);
                    self.register_listener(endpoint, profile, state);
                }
            }
            ShardCommand::Unlisten { endpoint, state } => {
                self.unregister_listener(endpoint, &state);
                self.release_registration_owner(&state);
            }
            ShardCommand::ListenTransparent { profile, state, owner } => {
                if state.lock().registration_committed && self.shard.listen_transparent_with_owner(profile, Some(state.clone())) {
                    self.track_registration_owner(&state, owner);
                    self.transparent_listener = Some(state);
                }
            }
            ShardCommand::UnlistenTransparent { state } => self.handle_unlisten_transparent(&state),
            ShardCommand::Connect { local, remote, profile, completion, route, pending_memory } => {
                drop(pending_memory);
                self.handle_connect(ConnectRequest { local, remote, profile, completion, route }, now, received_at);
            }
            ShardCommand::Ingress(forwarded) => return self.handle_ingress(forwarded, now, received_at),
            ShardCommand::Send { flow, data, memory, .. } => self.handle_tcp_write(flow, data, memory, now),
            ShardCommand::Consume { flow, .. } => self.handle_consume(flow, now),
            ShardCommand::Close { flow, .. } => {
                if let Some(state) = self.streams.get(&flow) { state.set_close_deferred(true); }
                self.try_finish_shutdown(flow, now);
            }
            ShardCommand::Detach { flow, generation, graceful, discard_receive, consume, .. } => {
                self.handle_detach(flow, DetachOptions { generation, graceful, discard_receive, consume }, now, received_at);
            }
            ShardCommand::CloseUnclaimed { flow, state } => {
                if self.streams.get(&flow).is_some_and(|current| Arc::ptr_eq(current, &state)) {
                    self.abort_stream_generation(flow, state.generation(), now);
                }
            }
            ShardCommand::UdpBind { endpoint, state, owner } => {
                if state.lock().registration_committed {
                    self.track_registration_owner(&state, owner);
                    self.register_udp(endpoint, state);
                }
            }
            ShardCommand::UdpUnbind { endpoint, state } => {
                self.unregister_udp(endpoint, &state);
                self.release_registration_owner(&state);
            }
            ShardCommand::UdpBindTransparent { state, owner } => {
                if state.lock().registration_committed {
                    self.track_registration_owner(&state, owner);
                    self.register_transparent_udp(state);
                }
            }
            ShardCommand::UdpUnbindTransparent { state } => self.handle_unbind_transparent_udp(&state),
            ShardCommand::UdpSend { flow, payload, mut memory } => {
                self.refresh_udp_fragment_credit(&mut memory, std::iter::once((flow.local.address, payload.len())));
                self.shard.send_udp_precharged_with_mtu(flow, &payload, self.datagram_link_mtu, memory);
            }
            ShardCommand::UdpSendBatch(command) => self.handle_udp_batch(command),
            ShardCommand::IcmpBind { local, state, owner } => {
                if state.lock().registration_committed {
                    self.track_registration_owner(&state, owner);
                    self.icmp.push((local, state));
                }
            }
            ShardCommand::IcmpUnbind { state } => {
                self.icmp.retain(|(_, current)| !Arc::ptr_eq(current, &state));
                if let Some(target) = sparse_index_target(self.icmp.len(), self.icmp.capacity(), RETAINED_FLOW_SLOTS) {
                    self.icmp.shrink_to(target);
                }
                self.release_registration_owner(&state);
            }
            ShardCommand::IcmpBindTransparent { state, owner } => self.handle_bind_transparent_icmp(state, owner),
            ShardCommand::IcmpUnbindTransparent { state } => self.handle_unbind_transparent_icmp(&state),
            ShardCommand::IcmpSend { source, destination, message_type, code, rest_of_header, payload, memory } => {
                if super::datagram::validate_icmp_size(source, message_type, code, rest_of_header, payload.len(), self.datagram_link_mtu).is_ok() {
                    self.shard.send_icmp_precharged(source, destination, message_type, code, rest_of_header, &payload, memory);
                }
            }
            ShardCommand::QueryFlows { response } => { let _ = response.send(self.shard.active_flow_count()); }
            ShardCommand::QueryFlowStates { response } => { let _ = response.send(self.shard.flow_states()); }
            ShardCommand::QueryFlowDiagnostics { response } => { let _ = response.send(self.shard.flow_diagnostics()); }
            ShardCommand::UpdateWriteCredit(state) => self.update_write_credit(&state),
            ShardCommand::ReclaimWriteCredit => if let Some(credit) = &mut self.credit { credit.notified(self.shard_index, now); },
            ShardCommand::RefreshFragmentTimer => {}
            ShardCommand::DeviceReady(pending) => self.handle_forwarded_device_signal(pending.swap(0, Ordering::AcqRel)),
            ShardCommand::Shutdown => self.running = false,
        }
        self.process_events(now, received_at, false);
    }

    fn register_udp(&mut self, endpoint: IpEndpoint, state: UdpBinding) {
        let mut registration = state.lock();
        if !registration.registration_committed { return; }
        // A burst across many new channels can retain device buffers before the readers run.
        if self.udp.len() >= WORKER_BATCH_SIZE {
            registration.require_compact_first_batch();
        }
        drop(registration);
        if endpoint.address.is_unspecified() {
            if endpoint.port == 0 {
                let slot = match endpoint.address {
                    IpAddress::V4(_) => &mut self.transparent_v4_udp,
                    IpAddress::V6(_) => &mut self.transparent_v6_udp,
                };
                if slot.is_none() { *slot = Some(state); }
            } else {
                self.wildcard_udp.entry((endpoint.address.version(), endpoint.port)).or_insert(state);
            }
        } else if self.udp.get(&endpoint).is_none() {
            self.udp.insert(endpoint, state);
        }
    }

    fn register_transparent_udp(&mut self, state: UdpBinding) {
        if !state.lock().registration_committed { return; }
        if self.transparent_udp.is_none() {
            self.transparent_udp = Some(state);
        }
    }

    fn unregister_udp(&mut self, endpoint: IpEndpoint, state: &UdpBinding) {
        if endpoint.address.is_unspecified() {
            if endpoint.port == 0 {
                let slot = match endpoint.address {
                    IpAddress::V4(_) => &mut self.transparent_v4_udp,
                    IpAddress::V6(_) => &mut self.transparent_v6_udp,
                };
                if slot.as_ref().is_some_and(|current| Arc::ptr_eq(current, state)) {
                    *slot = None;
                }
            } else {
                let key = (endpoint.address.version(), endpoint.port);
                if self.wildcard_udp.get(&key).is_some_and(|current| Arc::ptr_eq(current, state)) {
                    remove_index_entry(&mut self.wildcard_udp, &key, RETAINED_FLOW_SLOTS);
                }
            }
        } else if self.udp.get(&endpoint).is_some_and(|current| Arc::ptr_eq(current, state)) {
            self.udp.remove(&endpoint);
        }
    }

    fn handle_udp_batch(&mut self, command: super::datagram::UdpCommandBatch) {
        let Some(mut batch) = command.into_batch() else { return };
        self.refresh_udp_fragment_credit(&mut batch.memory,
            batch.packets.iter().map(|(flow, payload)| (flow.local.address, payload.len())));
        let _ = self.shard.send_udp_batch_precharged(&batch.packets, self.datagram_link_mtu, batch.memory);
    }

    // A lower link MTU can add fragment headers after a send handle reserved its credit.
    fn refresh_udp_fragment_credit(&self, memory: &mut MemoryCharge, datagrams: impl Iterator<Item = (IpAddress, usize)>) {
        if !self.shard.fragments_oversized_udp() { return; }
        let Some(mtu) = self.datagram_link_mtu else { return };
        let required = datagrams.filter_map(|(source, len)| {
            NetstackShard::udp_send_charge_bytes(source, len, Some(mtu), true)
        }).fold(0_usize, usize::saturating_add);
        if required > memory.reserved() {
            let additional = (required - memory.reserved()).min(self.shard.governor().available());
            // Other workers can consume this headroom first. The encoder will still try
            // each datagram against the credit that was actually obtained.
            let _ = memory.try_grow(additional);
        }
    }

    fn handle_tcp_write(&mut self, flow: FlowTuple, data: Bytes, mut memory: MemoryCharge, now: u64) {
        let amount = data.len();
        if !self.pending_writes.is_empty()
            && let Some(pending) = self.pending_writes.get_mut(&flow)
        {
            if memory.transfer_to(&mut pending.memory).is_err() {
                if let Some(state) = self.streams.get(&flow) {
                    state.failed(ErrorKind::BrokenPipe);
                    state.write_completed(amount);
                }
                return;
            }
            pending.chunks.push_back(data);
            return;
        }
        if self.device_send_blocked {
            if self.streams.contains_key(&flow) {
                let mut lease = self.shard.governor().empty_lease();
                if memory.transfer_to(&mut lease).is_err() {
                    if let Some(state) = self.streams.get(&flow) {
                        state.failed(ErrorKind::BrokenPipe);
                        state.write_completed(amount);
                    }
                    return;
                }
                let waiter = self.device_write_waiters.push(flow);
                let pending = PendingWrites { chunks: VecDeque::from([data]), device_waiter: Some(waiter), memory: lease };
                self.pending_writes.insert(flow, pending);
            }
            return;
        }
        if let Some(state) = self.streams.get(&flow) {
            match self.shard.send_precharged_charge(&flow, data, &mut memory, now) {
                Ok((written, None)) => {
                    state.write_completed(written);
                }
                Ok((written, Some(remaining))) => {
                    let mut lease = self.shard.governor().empty_lease();
                    if memory.transfer_to(&mut lease).is_err() {
                        state.failed(ErrorKind::BrokenPipe);
                        state.write_completed(amount);
                        return;
                    }
                    self.pending_writes.insert(flow, PendingWrites {
                        chunks: VecDeque::from([remaining]), device_waiter: None, memory: lease,
                    });
                    self.budget_blocked.insert(flow);
                    state.write_completed(written);
                }
                Err((error @ (TcpFlowError::WouldBlock | TcpFlowError::Budget), data)) => {
                    let mut lease = self.shard.governor().empty_lease();
                    if memory.transfer_to(&mut lease).is_err() {
                        state.failed(ErrorKind::BrokenPipe);
                        state.write_completed(amount);
                        return;
                    }
                    self.pending_writes.insert(flow, PendingWrites {
                        chunks: VecDeque::from([data]), device_waiter: None, memory: lease,
                    });
                    if error == TcpFlowError::Budget { self.budget_blocked.insert(flow); }
                }
                Err(_) => {
                    state.failed(ErrorKind::BrokenPipe);
                    state.write_completed(amount);
                }
            }
        }
    }

    #[inline]
    fn process_events(&mut self, now: u64, received_at: Instant, batch_datagrams: bool) {
        if let Some(event) = self.poll_worker_event() {
            self.process_pending_events(event, now, received_at, batch_datagrams, self.shard_index);
        }
    }

    fn poll_worker_event(&mut self) -> Option<ShardEvent> {
        let (event, output) = self.shard.poll_event_for_adapter()?;
        if let (ShardEvent::Reset(id), Some(output)) = (&event, output) {
            self.retain_device_packets(|packet, sequence| output.retain_packet(packet, sequence, &id.flow));
        }
        Some(event)
    }

    fn stream_matches(&self, flow: FlowTuple, generation: u64) -> bool {
        self.streams.get(&flow).is_some_and(|state| state.generation() == generation)
    }

    fn stream_command_is_current(&mut self, flow: FlowTuple, generation: u64) -> bool {
        if !self.stream_matches(flow, generation) { return false; }
        // A passive SYN installs a protocol generation before accept creates its stream.
        if let Some(current) = self.shard.flow_generation(&flow) && current != generation {
            self.retire_previous_stream(flow, current);
            return false;
        }
        true
    }

    fn retire_previous_stream(&mut self, flow: FlowTuple, generation: u64) {
        if let Some(previous) = self.streams.get(&flow)
            && previous.generation() != generation
        {
            previous.retire_on_reuse();
            self.release_stream_state(flow);
        }
    }

    fn release_generation(&mut self, flow: FlowTuple, generation: u64) {
        self.shard.release_generation(&flow, generation);
        self.release_stream_state_generation(flow, generation);
    }

    fn abort_stream_generation(&mut self, flow: FlowTuple, generation: u64, now: u64) {
        self.shard.abort_generation(&flow, generation, now);
        self.release_stream_state_generation(flow, generation);
    }

    fn release_stream_state_generation(&mut self, flow: FlowTuple, generation: u64) {
        if self.streams.get(&flow).is_none_or(|state| state.generation() == generation) {
            self.release_stream_state(flow);
        }
    }

    fn try_finish_shutdown(&mut self, flow: FlowTuple, now: u64) {
        let Some(state) = self.streams.get(&flow) else { return };
        if !state.close_is_deferred()
            || (!self.pending_writes.is_empty() && self.pending_writes.get(&flow).is_some_and(|pending| !pending.chunks.is_empty()))
        {
            return;
        }
        let generation = state.generation();
        match self.shard.try_shutdown_write_generation(&flow, generation, now) {
            Ok(true) => {
                state.set_close_deferred(false);
                state.finish_shutdown();
            }
            Ok(false) => {}
            Err(_) => {
                state.set_close_deferred(false);
                state.failed(ErrorKind::BrokenPipe);
            }
        }
    }

    fn handle_connected_event(&mut self, flow: FlowTuple, generation: u64, now: u64) {
        self.retire_previous_stream(flow, generation);
        remove_sparse_set_entry(&mut self.peer_close_pending, &flow);
        let write_segment_hint = if self.shard.governor().limit() <= NetstackBudgetConfig::mobile().max_total_memory_bytes {
            self.shard.send_segment_size_hint(&flow).unwrap_or_default()
        } else {
            0
        };
        let receive_capacity = self.shard.flow_receive_capacity(&flow).unwrap_or(0);
        if let Some(state) = self.streams.get(&flow).filter(|state| state.generation() == generation) {
            state.finish_connect(Ok(()));
            state.set_receive_capacity_hint(receive_capacity);
            state.connected(write_segment_hint);
            self.try_finish_shutdown(flow, now);
        } else if let Some(listener) = self.shard.take_passive_listener_owner(&flow, generation)
            .and_then(|owner| owner.downcast::<AcceptState>().ok())
        {
            let governor = self.shard.governor();
            let state = Arc::new(StreamState::new_accepted(
                governor, generation, write_segment_hint, receive_capacity, Arc::downgrade(&listener),
            ).with_credit_reclaim(self.credit.is_some()));
            self.streams.insert(flow, Arc::clone(&state));
            if !listener.push(flow, self.shard_index, state, governor) {
                self.abort_stream_generation(flow, generation, now);
            }
        } else {
            self.abort_stream_generation(flow, generation, now);
        }
    }

    #[inline(never)]
    fn process_pending_events(&mut self, mut event: ShardEvent, now: u64, received_at: Instant,
        batch_datagrams: bool, ingress_worker: usize,
    ) {
        loop {
            match event {
                ShardEvent::Connected(event) => self.handle_connected_event(event.flow, event.generation, now),
                ShardEvent::ReadReady(event) => {
                    if self.stream_matches(event.flow, event.generation) { let _ = self.pump_stream(event.flow, now, true); }
                }
                ShardEvent::WriteReady(event) => {
                    if self.device_send_blocked && let WorkerOutgoing::Parts(batch) = &mut self.outgoing {
                        batch.compact_waiting_payloads(&self.shard);
                    }
                    if self.stream_matches(event.flow, event.generation) { self.flush_writes(event.flow, now, None); }
                }
                ShardEvent::FlowError(_, _) => {}
                ShardEvent::PeerClosed(event) => {
                    if self.stream_matches(event.flow, event.generation) {
                        self.peer_close_pending.insert(event.flow);
                        let _ = self.pump_stream(event.flow, now, false);
                    }
                }
                ShardEvent::Reset(event) => {
                    let (flow, generation) = (event.flow, event.generation);
                    if let Some(state) = self.streams.get(&flow).filter(|state| state.generation() == generation) {
                        if state.connect_is_pending() {
                            state.failed(ErrorKind::ConnectionRefused);
                        } else {
                            state.failed(ErrorKind::ConnectionReset);
                        }
                    }
                    self.shard.release_after_reset_generation(&flow, generation);
                    self.release_stream_state_generation(flow, generation);
                }
                ShardEvent::Closed(event) => {
                    let (flow, generation) = (event.flow, event.generation);
                    if self.streams.get(&flow).is_none_or(|state| state.generation() == generation) {
                        self.peer_close_pending.insert(flow);
                        let detached = self.pump_stream(flow, now, false).is_some_and(StreamState::is_detached);
                        if detached { self.release_generation(flow, generation); }
                    }
                }
                ShardEvent::Udp { flow, payload } => {
                    self.receive_activity = DatagramActivity::Active;
                    if batch_datagrams {
                        self.receive_datagrams(flow, payload, received_at);
                    } else if let Some(state) = lookup_udp(
                        &self.udp, &self.wildcard_udp,
                        self.transparent_v4_udp.as_ref(), self.transparent_v6_udp.as_ref(), self.transparent_udp.as_ref(),
                        flow.local,
                    ) {
                        state.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload), received_at);
                    }
                }
                ShardEvent::Icmp { source, destination, message_type, code, rest_of_header, ttl, body } => {
                    self.receive_activity = DatagramActivity::Active;
                    let metadata = IcmpMetadata { source, destination, message_type, code, rest_of_header, ttl };
                    let ingress = IcmpIngress { metadata, worker: ingress_worker };
                    let mut delivered = false;
                    for (local, state) in &self.icmp {
                        if *local == destination.address
                            || (local.is_unspecified() && local.version() == destination.address.version())
                        {
                            state.push(Datagram::new(ingress.clone(), body.clone()), received_at);
                            delivered = true;
                        }
                    }
                    if !delivered && let Some(state) = &self.transparent_icmp {
                        state.push(Datagram::new(ingress, body), received_at);
                    }
                }
            }
            let Some(next) = self.poll_worker_event() else { break; };
            event = next;
        }
    }

    fn receive_datagrams(&mut self, flow: FlowTuple, payload: Bytes, received_at: Instant) {
        let udp = &self.udp;
        let wildcard_udp = &self.wildcard_udp;
        let transparent_v4 = self.transparent_v4_udp.as_ref();
        let transparent_v6 = self.transparent_v6_udp.as_ref();
        let transparent = self.transparent_udp.as_ref();
        let Some(state) = lookup_udp(udp, wildcard_udp, transparent_v4, transparent_v6, transparent, flow.local) else {
            return;
        };
        let first = Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload);
        let no_wildcard_or_family = wildcard_udp.is_empty() && transparent_v4.is_none() && transparent_v6.is_none();
        if no_wildcard_or_family && transparent.is_none() {
            let destination = flow.local;
            let same_destination = |event: &ShardEvent| matches!(event, ShardEvent::Udp { flow, .. } if flow.local == destination);
            let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(same_destination) else {
                state.push(first, received_at);
                return;
            };
            self.received_datagrams.push(first);
            self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
            while self.received_datagrams.len() < WORKER_BATCH_SIZE {
                let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(same_destination) else { break };
                self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
            }
            state.push_batch(&mut self.received_datagrams, received_at);
            return;
        }
        if no_wildcard_or_family && udp.is_empty() {
            let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(|e| matches!(e, ShardEvent::Udp { .. })) else {
                state.push(first, received_at);
                return;
            };
            self.received_datagrams.push(first);
            self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
            while self.received_datagrams.len() < WORKER_BATCH_SIZE {
                let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(|e| matches!(e, ShardEvent::Udp { .. })) else { break };
                self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
            }
            state.push_batch(&mut self.received_datagrams, received_at);
            return;
        }
        let first_local = flow.local;
        let same_target = |event: &ShardEvent| matches!(event, ShardEvent::Udp { flow, .. }
            if flow.local == first_local
                || lookup_udp(udp, wildcard_udp, transparent_v4, transparent_v6, transparent, flow.local)
                    .is_some_and(|candidate| Arc::ptr_eq(candidate, state)));
        let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(same_target) else {
            state.push(first, received_at);
            return;
        };
        self.received_datagrams.push(first);
        self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
        while self.received_datagrams.len() < WORKER_BATCH_SIZE {
            let Some(ShardEvent::Udp { flow, payload }) = self.shard.poll_event_if(same_target) else { break };
            self.received_datagrams.push(Datagram::new(UdpIngress { flow, worker: self.shard_index }, payload));
        }
        state.push_batch(&mut self.received_datagrams, received_at);
    }

    fn pump_stream(&mut self, flow: FlowTuple, now: u64, nonempty_only: bool) -> Option<&StreamState> {
        let Some(state) = self.streams.get(&flow) else {
            remove_sparse_set_entry(&mut self.peer_close_pending, &flow);
            return None;
        };
        let state = state.as_ref();
        if self.shard.flow_generation(&flow).is_some_and(|current| current != state.generation()) {
            // An older close from the same batch can still deliver EOF. Its protocol queue
            // was drained before the tuple became reusable, so only staged bytes remain.
            if remove_sparse_set_entry(&mut self.peer_close_pending, &flow) {
                let mut inner = state.lock();
                inner.mark_peer_closed();
                let waker = inner.read_waker.take();
                drop(inner);
                if let Some(waker) = waker { waker.wake(); }
            }
            return Some(state);
        }
        loop {
            let mut guard = state.lock();
            let inner = &mut *guard;
            if inner.consume_backpressured == ConsumeBackpressure::Abandoned {
                drop(guard);
                self.shard.discard_readable(&flow, now);
                remove_sparse_set_entry(&mut self.peer_close_pending, &flow);
                return Some(state);
            }
            if inner.read_error().is_some() { return Some(state); }
            let allowance = STREAM_READ_BUFFER_BYTES.saturating_sub(inner.total_receive_bytes());
            let requested = allowance.min(65_536);
            let checked_out = inner.checked_out_bytes;
            let staged = self.shard.prepare_readable_for_adapter(
                &flow, requested, &mut inner.incoming, &mut inner.receive_memory,
                checked_out, now, requested == allowance, nonempty_only,
            );
            let Ok((delivery, finish)) = staged else {
                drop(guard);
                state.failed(ErrorKind::BrokenPipe);
                return Some(state);
            };
            let Some(delivery) = delivery else {
                drop(guard);
                drop(finish);
                return Some(state);
            };
            let drained = delivery.drained;
            let complete = drained || inner.total_receive_bytes() >= STREAM_READ_BUFFER_BYTES;
            let mut notify = delivery.bytes != 0;
            if notify {
                inner.read_queue_activity = ReadQueueActivity::Active;
                if state.compact_read_queue {
                    self.receive_activity = DatagramActivity::Active;
                }
            }
            if complete {
                inner.consume_backpressured = if delivery.window_update_pending { ConsumeBackpressure::Pending } else { ConsumeBackpressure::Open };
                if drained && remove_sparse_set_entry(&mut self.peer_close_pending, &flow) {
                    inner.mark_peer_closed();
                    notify = true;
                }
            }
            let retired = inner.compact_small_chunks();
            let waker = if notify { inner.read_waker.take() } else { None };
            drop(guard);
            let wake = crate::WakeOnDrop::new(waker.into_iter());
            drop(finish);
            drop(retired);
            drop(wake);
            if complete { return Some(state); }
        }
    }

    fn flush_writes(&mut self, flow: FlowTuple, now: u64, from_device_queue: Option<NonZeroU64>) {
        let Some(pending) = self.pending_writes.get_mut(&flow) else { return };
        let Some(state) = self.streams.get(&flow) else { return };
        if self.shard.flow_generation(&flow).is_some_and(|current| current != state.generation()) {
            self.remove_pending_writes(flow);
            self.budget_blocked.remove(&flow);
            return;
        }
        if let Some(waiter) = from_device_queue {
            if pending.device_waiter != Some(waiter) { return; }
            pending.device_waiter = None;
        }
        if self.device_send_blocked {
            if pending.device_waiter.is_none() {
                pending.device_waiter = Some(self.device_write_waiters.push(flow));
            }
            return;
        }
        let queue = &mut pending.chunks;
        let charge = &mut pending.memory;
        self.budget_blocked.remove(&flow);
        let mut completed = 0;
        while let Some(data) = queue.pop_front() {
            match self.shard.send_precharged(&flow, data, charge, now) {
                Ok((written, None)) => {
                    completed += written;
                    charge.shrink_to(charge.reserved().saturating_sub(WRITE_COMMAND_OVERHEAD));
                }
                Ok((written, Some(remaining))) => {
                    queue.push_front(remaining);
                    self.budget_blocked.insert(flow);
                    completed += written;
                    break;
                }
                Err((error @ (TcpFlowError::WouldBlock | TcpFlowError::Budget), data)) => {
                    queue.push_front(data);
                    if error == TcpFlowError::Budget { self.budget_blocked.insert(flow); }
                    break;
                }
                Err(_) => {
                    state.failed(ErrorKind::BrokenPipe);
                    self.remove_pending_writes(flow);
                    return;
                }
            }
        }
        if completed != 0 { state.write_completed(completed); }
        if queue.is_empty() {
            self.remove_pending_writes(flow);
            self.try_finish_shutdown(flow, now);
        } else if completed != 0 {
            // A flow waiting for its next ACK can keep a single command from a much larger burst.
            let target = queue.len().max(WORKER_COMMANDS_PER_PASS);
            if queue.capacity() > target.saturating_mul(2) { queue.shrink_to(target); }
        }
    }

    fn retry_budget_writes(&mut self, now: u64) {
        if self.budget_blocked.is_empty() { return; }
        let mut pending = std::mem::take(&mut self.write_retry_flows);
        pending.extend(self.budget_blocked.iter().copied());
        let slots = pending.len();
        let start = self.budget_retry_start % slots;
        let mut examined = 0;
        for &flow in pending[start..].iter().chain(&pending[..start]) {
            if self.shard.governor().available() == 0 { break; }
            self.flush_writes(flow, now, None);
            examined += 1;
        }
        self.budget_retry_start = (start + examined) % slots;
        pending.clear();
        if self.budget_blocked.is_empty() {
            if pending.capacity() > 2 * WORKER_BATCH_SIZE { pending.shrink_to(WORKER_BATCH_SIZE); }
            if self.budget_blocked.capacity() > 2 * WORKER_BATCH_SIZE {
                self.budget_blocked.shrink_to(WORKER_BATCH_SIZE);
            }
        }
        self.write_retry_flows = pending;
    }

    fn hold_datagram_memory(&mut self, mut memory: MemoryLease, packet: u64) {
        let bytes = memory.reserved();
        let transferred = memory.transfer_to(&mut self.device_datagram_lease, bytes);
        debug_assert!(transferred);
        // Successful IP encoding already bounds payload length to 16 bits.
        let Ok(bytes) = u32::try_from(bytes) else {
            let remaining = self.device_datagram_lease.reserved().saturating_sub(bytes);
            self.device_datagram_lease.shrink_to(remaining);
            return;
        };
        if let Some(charge) = self.datagram_output_memory.back_mut()
            && charge.bytes_per_packet == bytes
            && charge.last_packet.wrapping_add(1) == packet
            && charge.packets != u32::MAX
        {
            charge.last_packet = packet;
            charge.packets += 1;
            return;
        }
        self.datagram_output_memory.push_back(DatagramOutputCharge { last_packet: packet, bytes_per_packet: bytes, packets: 1 });
    }

    fn retain_device_packets(&mut self, keep: impl Fn(&[u8], u64) -> bool) {
        match &mut self.outgoing {
            WorkerOutgoing::Contiguous(batch) => {
                for _ in 0..batch.len() {
                    let Some(packet) = batch.pop() else { break };
                    let Some(sequence) = self.outgoing_sequences.pop_front() else {
                        self.running = false;
                        return;
                    };
                    if keep(&packet.bytes, sequence) {
                        batch.push(packet);
                        self.outgoing_sequences.push_back(sequence);
                    }
                }
            }
            WorkerOutgoing::Parts(batch) => {
                for _ in 0..batch.len() {
                    let Some(parts) = batch.pop() else { break };
                    let Some(sequence) = self.outgoing_sequences.pop_front() else {
                        self.running = false;
                        return;
                    };
                    if keep(&parts.head, sequence) {
                        batch.push(parts);
                        self.outgoing_sequences.push_back(sequence);
                    }
                }
            }
        }
    }

    fn release_sent_datagrams(&mut self, accepted: usize) {
        if accepted == 0 { return; }
        // Queue IDs can have gaps after cancellation or when a shard discards older output.
        let Some(&last) = self.outgoing_sequences.get(accepted - 1) else {
            self.running = false;
            return;
        };
        self.sent_packet_sequence = last;
        self.outgoing_sequences.drain(..accepted);
        if !self.datagram_output_memory.is_empty() {
            self.release_sent_datagrams_through(last);
        }
    }

    fn release_sent_datagrams_through(&mut self, sent_through: u64) {
        if self.datagram_output_memory.back().is_some_and(|charge| charge.fully_accepted(sent_through)) {
            self.datagram_output_memory.clear();
            self.device_datagram_lease.clear();
            return;
        }
        let mut released = 0_usize;
        while let Some(charge) = self.datagram_output_memory.front_mut() {
            let accepted_packets = charge.accepted_packets(sent_through);
            released = released.saturating_add(accepted_packets as usize * charge.bytes_per_packet as usize);
            if accepted_packets < charge.packets {
                charge.packets -= accepted_packets;
                break;
            }
            self.datagram_output_memory.pop_front();
        }
        if released != 0 {
            let remaining = self.device_datagram_lease.reserved().saturating_sub(released);
            self.device_datagram_lease.shrink_to(remaining);
        }
    }

    #[cfg(test)]
    fn release_idle_storage(&mut self) {
        self.incoming.release_idle_storage();
        self.release_idle_transmit_storage();
        self.release_idle_receive_storage();
    }

    fn release_idle_transmit_storage(&mut self) {
        self.shard.release_idle_packet_storage();
        self.outgoing.release_idle_storage();
        if self.outgoing_sequences.is_empty() && self.outgoing_sequences.capacity() > 2 * WORKER_BATCH_SIZE {
            self.outgoing_sequences.shrink_to(WORKER_BATCH_SIZE);
        }
        self.command_batch.shrink_to(1);
        if self.datagram_output_memory.is_empty() && self.datagram_output_memory.capacity() > 2 * WORKER_BATCH_SIZE {
            self.datagram_output_memory.shrink_to(WORKER_BATCH_SIZE);
        }
        self.udp.shrink_excess();
        self.reclaim_stream_indexes();
    }

    fn reclaim_stream_indexes(&mut self) {
        self.streams.shrink_excess();
        let write_target = self.pending_writes.len().max(RETAINED_FLOW_SLOTS);
        if self.pending_writes.capacity() > write_target.saturating_mul(2) {
            self.pending_writes.shrink_to(write_target);
        }
    }

    fn release_idle_receive_storage(&mut self) {
        self.received_datagrams.shrink_to(1);
        for state in self.streams.values() { state.release_idle_read_storage(); }
        for state in self.udp.values().chain(self.wildcard_udp.values())
            .chain(&self.transparent_v4_udp).chain(&self.transparent_v6_udp).chain(&self.transparent_udp)
        {
            state.release_idle_queue();
        }
        for state in self.icmp.iter().map(|(_, state)| state).chain(&self.transparent_icmp) {
            state.release_idle_queue();
        }
    }

    fn release_stream_state(&mut self, flow: FlowTuple) {
        self.streams.remove(&flow);
        self.remove_pending_writes(flow);
        self.budget_blocked.remove(&flow);
        remove_sparse_set_entry(&mut self.peer_close_pending, &flow);
        // A busy device can outlive an entire burst of streams. A later write or
        // idle deadline is not guaranteed after the last application handle drops.
        if self.device_send_blocked {
            self.reclaim_stream_indexes();
        }
    }

    fn remove_pending_writes(&mut self, flow: FlowTuple) {
        if self.pending_writes.remove(&flow).is_some_and(|pending| pending.device_waiter.is_some()) {
            self.device_write_waiters.reclaim_cancelled(&self.pending_writes);
        }
    }

    fn stop(&mut self) {
        self.commands.close();
        let mut first_unwind = None;
        finish_cleanup(&mut first_unwind, || drop(CommandDrain(self.command_batch.drain(..))));
        while let Ok(command) = self.commands.try_recv() {
            finish_cleanup(&mut first_unwind, || drop(command));
        }
        let device_failed = self.device_read.output_stopped();
        for (flow, state) in self.streams.drain() {
            let fin = self.peer_close_pending.remove(&flow);
            finish_cleanup(&mut first_unwind, || {
                if (device_failed || fin) && self.shard.flow_generation(&flow) == Some(state.generation()) {
                    let mut guard = state.lock();
                    let inner = &mut *guard;
                    // The retiring shard must hand off its already-charged contiguous tail,
                    // including bytes beyond the live staging limit. It sends no window update.
                    if inner.read_error().is_none() && inner.consume_backpressured != ConsumeBackpressure::Abandoned {
                        let checkout = inner.checked_out_bytes;
                        if let Ok((stage, finish)) = self.shard.prepare_readable_for_adapter(
                            &flow, usize::MAX, &mut inner.incoming, &mut inner.receive_memory, checkout, 0, false, false,
                        ) {
                            inner.peer_closed |= fin && stage.is_some_and(|read| read.drained);
                            drop(guard);
                            drop(finish);
                        }
                    }
                }
            });
            // A staging refund or an earlier stream's task may return an unwind.
            // Complete this state and every remaining state before propagating it.
            finish_cleanup(&mut first_unwind, || state.worker_stopped(device_failed));
            finish_cleanup(&mut first_unwind, || drop(state));
        }
        self.peer_close_pending.clear();
        // Each last owner closes an independent registration and can wake its
        // application tasks. One callback must not skip the remaining owners.
        for (_, owner) in self.registration_owners.drain() {
            finish_cleanup(&mut first_unwind, || drop(owner));
        }
        if let Some(payload) = first_unwind && !std::thread::panicking() {
            std::panic::resume_unwind(payload);
        }
    }

}

fn lookup_udp<'a>(
    udp: &'a UdpBindings,
    wildcard_udp: &'a FxHashMap<(IpVersion, u16), UdpBinding>,
    transparent_v4: Option<&'a UdpBinding>,
    transparent_v6: Option<&'a UdpBinding>,
    transparent: Option<&'a UdpBinding>,
    local: IpEndpoint,
) -> Option<&'a UdpBinding> {
    if let Some(state) = udp.get(&local) {
        return Some(state);
    }
    if !wildcard_udp.is_empty()
        && let Some(state) = wildcard_udp.get(&(local.address.version(), local.port))
    {
        return Some(state);
    }
    let family = match local.address {
        IpAddress::V4(_) => transparent_v4,
        IpAddress::V6(_) => transparent_v6,
    };
    family.or(transparent)
}

impl<D: PacketDevice> Drop for Worker<D> {
    fn drop(&mut self) { self.stop(); }
}

fn is_packet_size_error(error: &Error) -> bool {
    #[cfg(unix)]
    { error.raw_os_error() == Some(libc::EMSGSIZE) }
    #[cfg(windows)]
    { error.raw_os_error() == Some(10040) } // WSAEMSGSIZE
    #[cfg(not(any(unix, windows)))]
    { let _ = error; false }
}

fn elapsed_ms(start: Instant, now: Instant) -> u64 {
    u64::try_from(now.saturating_duration_since(start).as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn worker_index(flow: FlowTuple, workers: usize) -> usize {
    let modulus = u64::try_from(workers).unwrap_or(u64::MAX).max(1);
    usize::try_from(flow.symmetric_hash() % modulus).unwrap_or(0)
}


async fn wait_for_device(notifier: Option<&Notify>) -> &Notify {
    if let Some(notifier) = notifier {
        notifier.notified().await;
        notifier
    } else {
        std::future::pending().await
    }
}

async fn wait_for_deadline(start: Instant, deadline: Option<u64>, pass_ms: u64) {
    // Time spent processing the pass is already part of the wait. Retain one
    // tick for deadlines that were due when this pass began.
    let wake = deadline.and_then(|at| start.checked_add(Duration::from_millis(at.max(pass_ms.saturating_add(1)))));
    if let Some(wake) = wake {
        tokio::time::sleep_until(wake).await;
    } else {
        std::future::pending::<()>().await;
    }
}

#[cfg(all(test, panic = "unwind"))]
mod reader_refund_unwind_tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::AtomicUsize;
    use std::task::{Wake, Waker};
    use tokio::io::{AsyncRead, ReadBuf};

    struct Task {
        calls: Arc<AtomicUsize>,
        unwind: bool,
    }

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.calls.fetch_add(1, Ordering::Relaxed);
            assert!(!self.unwind, "refund observer unwinds");
        }
    }

    fn exchange(left: &mut NetstackShard, right: &mut NetstackShard, now: u64) {
        for tick in now..now + 8 {
            left.advance_time(tick);
            right.advance_time(tick);
            while let Some(raw) = left.poll_outbound() {
                right.handle_packet_bytes(raw, tick);
            }
            while let Some(raw) = right.poll_outbound() {
                left.handle_packet_bytes(raw, tick);
            }
        }
    }

    fn after_refund_and_worker_stop(local_closes_first: bool, stop_directly: bool) -> usize {
        let config = ShardConfig { local_no_control: true, ..ShardConfig::default() };
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let (commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, config.clone(), devices.pop().unwrap(), receiver,
            &governor, None, Arc::new(vec![DeviceMtu::new(None)]));
        let mut peer = NetstackShard::new(config);
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 43_610);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let flow = worker.shard.connect(local, remote, profile, 0).unwrap();
        exchange(&mut worker.shard, &mut peer, 1);
        assert_eq!(worker.shard.flow_state(&flow), Some(TcpState::Established));
        let state = Arc::new(StreamState::new(&governor));
        state.set_generation(worker.shard.flow_generation(&flow).unwrap());
        worker.streams.insert(flow, Arc::clone(&state));
        let mut stream = NetstackTcpStream {
            flow, generation: state.generation(), state: Arc::clone(&state), commands,
            governor: governor.clone(), memory_wait: None, max_queued_write: 4096,
            bulk_write_limit: 0, shutdown: false, consumed_since_notify: 0,
            read_backpressured: false, peer_eof: false,
        };
        let read_calls = Arc::new(AtomicUsize::new(0));
        let reader = Waker::from(Arc::new(Task { calls: Arc::clone(&read_calls), unwind: false }));
        let mut buffer = [0; 4];
        assert!(AsyncRead::poll_read(Pin::new(&mut stream), &mut Context::from_waker(&reader),
            &mut ReadBuf::new(&mut buffer)).is_pending());
        if local_closes_first {
            worker.shard.close(&flow, 12).unwrap();
            exchange(&mut worker.shard, &mut peer, 13);
        }
        peer.send(&flow.reversed(), Bytes::from_static(b"tail"), 25).unwrap();
        peer.close(&flow.reversed(), 26).unwrap();
        exchange(&mut worker.shard, &mut peer, 27);
        if !local_closes_first {
            worker.shard.close(&flow, 40).unwrap();
            exchange(&mut worker.shard, &mut peer, 41);
        }
        assert_eq!(worker.shard.flow_state(&flow),
            Some(if local_closes_first { TcpState::TimeWait } else { TcpState::Closed }));
        let held = governor.try_charge(governor.available()).unwrap();
        let refund_calls = Arc::new(AtomicUsize::new(0));
        let refund = Waker::from(Arc::new(Task { calls: Arc::clone(&refund_calls), unwind: true }));
        let mut wait = std::pin::pin!(governor.wait_for_release());
        assert!(wait.as_mut().poll(&mut Context::from_waker(&refund)).is_pending());
        worker.peer_close_pending.insert(flow);
        let mut worker = Some(worker);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if stop_directly {
                drop(worker.take());
            } else {
                worker.as_mut().unwrap().pump_stream(flow, 60, false);
            }
        }));
        assert!(result.is_err());
        assert_eq!(refund_calls.load(Ordering::Relaxed), 1);
        assert!(!state.inner.is_poisoned());
        drop(worker);
        assert_eq!(state.lock().incoming.front().unwrap().as_ref(), b"tail");
        assert_eq!(governor.used(), held.reserved() + 4);
        read_calls.load(Ordering::Relaxed)
    }

    #[test]
    fn removed_reader_is_notified_when_terminal_staging_refund_unwinds() {
        assert_eq!([false, true].map(|first| after_refund_and_worker_stop(first, false)), [1, 1]);
    }

    #[test]
    fn worker_stop_finishes_reader_after_terminal_credit_return() {
        assert_eq!([false, true].map(|first| after_refund_and_worker_stop(first, true)), [1, 1]);
    }

    fn check_stopped_readers(all_callbacks_fail: bool, outer_exception: bool) {
        let config = ShardConfig::default();
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, config, devices.pop().unwrap(), receiver,
            &governor, None, Arc::new(vec![DeviceMtu::new(None)]));
        let readers: Vec<_> = (0..3_u16).map(|index| {
            let flow = FlowTuple::new(
                IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 44_000 + index),
                IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
            let state = Arc::new(StreamState::new(&governor));
            worker.streams.insert(flow, Arc::clone(&state));
            (state, Arc::new(AtomicUsize::new(0)))
        }).collect();
        let first = Arc::clone(worker.streams.values().next().unwrap());
        for (state, calls) in &readers {
            state.lock().read_waker = Some(Waker::from(Arc::new(Task {
                calls: Arc::clone(calls), unwind: all_callbacks_fail || Arc::ptr_eq(state, &first),
            })));
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if outer_exception {
                let _worker = worker;
                std::panic::panic_any(99_u8);
            }
            drop(worker);
        }));
        assert!(result.is_err());
        if outer_exception {
            assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), 99);
        }
        let calls: Vec<_> = readers.iter().map(|(_, calls)| calls.load(Ordering::Relaxed)).collect();
        assert_eq!(calls, vec![1; 3]);
        assert!(readers.iter().all(|(state, _)| state.lock().read_error().is_some()));
    }

    #[test]
    fn worker_stop_notifies_each_registered_reader() {
        for all in [false, true] { check_stopped_readers(all, false); }
    }

    #[test]
    fn worker_stop_preserves_an_active_exception_and_notifies_readers() {
        check_stopped_readers(true, true);
    }

    #[test]
    fn worker_stop_finishes_remaining_readers_after_last_state_owner_refund() {
        let config = ShardConfig::default();
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, config, devices.pop().unwrap(), receiver,
            &governor, None, Arc::new(vec![DeviceMtu::new(None)]));
        let mut readers: Vec<_> = (0..3_u16).map(|index| {
            let flow = FlowTuple::new(
                IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 45_000 + index),
                IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
            let state = Arc::new(StreamState::new(&governor));
            worker.streams.insert(flow, Arc::clone(&state));
            (state, Arc::new(AtomicUsize::new(0)))
        }).collect();
        let first_index = readers.iter().position(|(state, _)| {
            Arc::ptr_eq(state, worker.streams.values().next().unwrap())
        }).unwrap();
        let (first, _) = readers.swap_remove(first_index);
        let first_weak = Arc::downgrade(&first);
        {
            let mut inner = first.lock();
            inner.peer_closed = true;
            inner.receive_memory.resize(4).unwrap();
            inner.incoming.push_back(Bytes::from_static(b"tail"));
        }
        // A dropped application handle can leave its Detach command queued, so
        // the table owns the final Arc while a completed read tail remains.
        drop(first);
        assert_eq!(first_weak.strong_count(), 1);
        for (state, calls) in &readers {
            state.lock().read_waker = Some(Waker::from(Arc::new(Task {
                calls: Arc::clone(calls), unwind: false,
            })));
        }
        let held = governor.try_charge(governor.available()).unwrap();
        let refund_calls = Arc::new(AtomicUsize::new(0));
        let refund = Waker::from(Arc::new(Task { calls: Arc::clone(&refund_calls), unwind: true }));
        let mut wait = std::pin::pin!(governor.wait_for_release());
        assert!(wait.as_mut().poll(&mut Context::from_waker(&refund)).is_pending());
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(worker)));
        let calls: Vec<_> = readers.iter().map(|(_, calls)| calls.load(Ordering::Relaxed)).collect();
        let terminal: Vec<_> = readers.iter().map(|(state, _)| state.lock().read_error().is_some()).collect();
        eprintln!("last-owner refund: unwind={}, refund_calls={}, first_dropped={}, used={}, held={}, reader_calls={calls:?}, terminal={terminal:?}",
            result.is_err(), refund_calls.load(Ordering::Relaxed), first_weak.upgrade().is_none(),
            governor.used(), held.reserved());
        assert!(result.is_err());
        assert_eq!(refund_calls.load(Ordering::Relaxed), 1);
        assert!(first_weak.upgrade().is_none());
        assert_eq!(governor.used(), held.reserved());
        assert_eq!(calls, vec![1; readers.len()]);
        assert_eq!(terminal, vec![true; readers.len()]);
        assert!(readers.iter().all(|(state, _)| !state.inner.is_poisoned()));
        drop(held);
        assert_eq!(governor.used(), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_dedicated_udp_channels_retires_the_shared_shard_index() {
        let (devices, _peers) = crate::MemoryPacketDevice::channels(64);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let mut channels = stack.bind_udp_transparent_sharded().unwrap();
        let survivor = channels.swap_remove(19);
        drop(channels);
        let (remaining, capacity) = {
            let index = RegistrationTable::lock(&stack.registrations);
            (index.udp_transparent_shards.len(), index.udp_transparent_shards.capacity())
        };
        assert_eq!(remaining, 1);
        assert_eq!(stack.bind_udp_transparent().err().unwrap().kind(), ErrorKind::AddrInUse);
        drop(survivor);
        let empty_capacity = RegistrationTable::lock(&stack.registrations).udp_transparent_shards.capacity();
        let replacement = stack.bind_udp_transparent().unwrap();
        drop(replacement);
        stack.shutdown().await;
        assert!(capacity <= 8 && empty_capacity == 0,
            "one and zero dedicated channels retained {capacity} and {empty_capacity} shard slots");
    }

    #[tokio::test]
    async fn terminal_handoffs_observe_binding_changes_and_the_shutdown_boundary_in_fifo_order() {
        use weneed_netstack_proto::wire::{ip::IpHeader, transport::write_udp_ip_packet};

        let (devices, peers) = crate::MemoryPacketDevice::channels(2);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 5300);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 41000);
        let wildcard = stack.bind_udp(IpEndpoint::new(IpAddress::V4([0; 4]), local.port)).unwrap();
        stack.active_flow_count().await.unwrap();
        let group = stack.queue_groups[0].as_ref().unwrap();
        let owner = group.claim(FlowTuple::new(local, remote), 0);
        let submit = |body: &[u8]| {
            let raw = write_udp_ip_packet(&IpHeader {
                source: remote.address, destination: local.address, protocol: 17, hop_limit: 64,
                traffic_class: 0, identification: 0, dont_fragment: true, flow_label: 0,
            }, remote.port, local.port, body).unwrap();
            assert!(group.forward(1, 0, IngressFrame::Wire(raw), Some(Arc::clone(&owner))));
        };
        let destination = (40000..40100).map(|port| IpEndpoint::new(remote.address, port))
            .find(|&peer| worker_index(FlowTuple::new(local, peer), 2) == 0).unwrap();
        for _ in 0..3 * WORKER_COMMANDS_PER_PASS {
            stack.send_udp_from(local, destination, Bytes::from_static(b"queued")).unwrap();
        }
        submit(b"wild first");
        let exact = stack.bind_udp(local).unwrap();
        submit(b"exact");
        // Queue the same withdrawal the application handle submits, keeping the handle to
        // inspect the data that arrived before withdrawal. The wildcard becomes visible again.
        stack.workers[0].send(ShardCommand::UdpUnbind { endpoint: local, state: Arc::clone(&exact.state) }).unwrap();
        submit(b"wild last");
        stack.workers[0].send(ShardCommand::Shutdown).unwrap();
        submit(b"after stop");
        drop(peers);
        stack.shutdown().await;
        assert_eq!(wildcard.recv_from().await.unwrap().0.as_ref(), b"wild first");
        assert_eq!(wildcard.recv_from().await.unwrap().0.as_ref(), b"wild last");
        assert_eq!(exact.recv_from().await.unwrap().0.as_ref(), b"exact");
        assert_eq!(wildcard.recv_from().await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(exact.recv_from().await.unwrap_err().kind(), ErrorKind::BrokenPipe);
        assert_eq!(stack.budget_snapshot().unwrap().0, 0);
    }

    #[tokio::test]
    async fn unbinding_a_burst_reclaims_shared_and_worker_registration_indexes() {
        let (devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![tx]));
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let mut worker = Worker::new(0, ShardConfig::default(), devices.pop().unwrap(), rx,
            &stack.governor, None, Arc::clone(&stack.worker_mtus));
        let pump = |worker: &mut Worker<crate::MemoryPacketDevice>| {
            while let Ok(command) = worker.commands.try_recv() { worker.handle(command, 0, Instant::now()); }
        };
        let mut holders = Vec::new();
        for port in 20_000..21_024 {
            let exact = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
            let wildcard = IpEndpoint::new(IpAddress::V4([0; 4]), port);
            holders.push((stack.listen(exact, TcpFingerprintProfile::default()).unwrap(),
                stack.listen(wildcard, TcpFingerprintProfile::default()).unwrap(),
                stack.bind_udp(exact).unwrap(), stack.bind_udp(wildcard).unwrap(),
                stack.bind_icmp(exact.address).unwrap()));
            pump(&mut worker);
        }
        holders.truncate(1);
        pump(&mut worker);
        let capacities = {
            let registrations = RegistrationTable::lock(&stack.registrations);
            let survivor = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 20_000);
            assert!(registrations.tcp.contains(&survivor));
            assert!(registrations.udp.contains(&survivor));
            assert!(Arc::ptr_eq(worker.listeners.get(&survivor).unwrap(), &holders[0].0.state));
            assert!(Arc::ptr_eq(worker.udp.get(&survivor).unwrap(), &holders[0].2.state));
            assert_eq!(worker.icmp.len(), 1);
            assert_eq!(worker.registration_owners.len(), 5);
            [registrations.tcp.capacity(), registrations.udp.capacity(), worker.listeners.capacity(),
                worker.wildcard_listeners.capacity(), worker.udp.ipv4.capacity(), worker.wildcard_udp.capacity(),
                worker.icmp.capacity(), worker.registration_owners.capacity()]
        };
        assert!(capacities.iter().all(|&cap| cap <= 256), "sparse binding capacities {capacities:?}");
        drop(holders);
        pump(&mut worker);
        assert!(worker.registration_owners.is_empty());
        stack.workers = original;
        stack.shutdown().await;
    }



    #[test]
    fn staging_the_last_bytes_refunds_flow_credit_after_unlocking_the_reader() {
        use std::sync::atomic::{AtomicU8, Ordering};
        use std::task::{Wake, Waker};

        struct Observer { stream: Arc<StreamState>, observed: AtomicU8 }
        impl Wake for Observer {
            fn wake(self: Arc<Self>) {
                self.observed.store(if self.stream.inner.try_lock().is_ok() { 1 } else { 2 }, Ordering::Relaxed);
            }
        }
        fn exchange(left: &mut NetstackShard, right: &mut NetstackShard, now: u64) {
            for tick in now..now + 8 {
                left.advance_time(tick);
                right.advance_time(tick);
                while let Some(raw) = left.poll_outbound() { right.handle_packet_bytes(raw, tick); }
                while let Some(raw) = right.poll_outbound() { left.handle_packet_bytes(raw, tick); }
            }
        }

        for local_closes_first in [false, true] {
            let cfg = ShardConfig { local_no_control: true, ..ShardConfig::default() };
            let governor = MemoryGovernor::new(cfg.budget.max_total_memory_bytes);
            let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
            let (_tx, rx) = mpsc::unbounded_channel();
            let mut worker = Worker::new(0, cfg.clone(), devices.pop().unwrap(), rx, &governor, None, Arc::new(vec![DeviceMtu::new(None)]));
            let mut peer = NetstackShard::new(cfg);
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 43600);
            let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
            peer.listen(remote, TcpFingerprintProfile::default());
            let flow = worker.shard.connect(local, remote, TcpFingerprintProfile::default(), 0).unwrap();
            exchange(&mut worker.shard, &mut peer, 1);
            assert_eq!(worker.shard.flow_state(&flow), Some(TcpState::Established));
            let state = Arc::new(StreamState::new(&governor));
            state.set_generation(worker.shard.flow_generation(&flow).unwrap());
            worker.streams.insert(flow, Arc::clone(&state));
            if local_closes_first {
                worker.shard.close(&flow, 12).unwrap();
                exchange(&mut worker.shard, &mut peer, 13);
            }
            peer.send(&flow.reversed(), Bytes::from_static(b"tail"), 25).unwrap();
            peer.close(&flow.reversed(), 26).unwrap();
            exchange(&mut worker.shard, &mut peer, 27);
            if !local_closes_first {
                worker.shard.close(&flow, 40).unwrap();
                exchange(&mut worker.shard, &mut peer, 41);
            }
            let terminal = if local_closes_first { TcpState::TimeWait } else { TcpState::Closed };
            assert_eq!(worker.shard.flow_state(&flow), Some(terminal));
            let _held = governor.try_charge(governor.available()).unwrap();
            let obs = Arc::new(Observer { stream: Arc::clone(&state), observed: AtomicU8::new(0) });
            let waker = Waker::from(Arc::clone(&obs));
            let mut wait = Box::pin(governor.wait_for_release());
            assert!(wait.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
            worker.peer_close_pending.insert(flow);
            worker.pump_stream(flow, 60, false);
            assert_eq!(obs.observed.load(Ordering::Relaxed), 1, "retiring {terminal:?} refunded credit while reader locked");
            let inner = state.lock();
            assert!(inner.peer_closed);
            assert_eq!(inner.incoming.front().unwrap().as_ref(), b"tail");
            assert_eq!(inner.receive_memory.reserved(), 4);
            assert!(worker.shard.flow_state(&flow).is_none());
        }
    }

    #[tokio::test]
    async fn restarting_cancelled_shutdown_keeps_one_command_per_worker() {
        let (devices, _peers) = crate::MemoryPacketDevice::channels(2);
        let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), devices).unwrap();
        let (temporary, mut receivers): (Vec<_>, Vec<_>) = (0..2).map(|_| mpsc::unbounded_channel()).unzip();
        let real = std::mem::replace(&mut stack.workers, Arc::new(temporary));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        for _ in 0..32 {
            assert!(std::pin::pin!(stack.shutdown()).poll(&mut cx).is_pending());
        }
        for (i, rx) in receivers.iter_mut().enumerate() {
            assert_eq!(rx.len(), 1, "cancelled wait duplicated the shutdown command");
            let command = rx.try_recv().unwrap();
            assert!(matches!(command, ShardCommand::Shutdown));
            assert!(real[i].send(command).is_ok());
        }
        stack.shutdown().await;
        assert!(stack.joins.is_empty());
        assert!(receivers.iter().all(mpsc::UnboundedReceiver::is_empty));
    }
    #[tokio::test]
    async fn queued_udp_reprices_fragment_credit_after_observed_mtu_decrease() {
        use weneed_netstack_proto::wire::{FragmentReassembler, FragmentReassemblyConfig, IpPacket, UdpDatagram};
        struct Link(u16);
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.0) }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
        }
        let config = ShardConfig { fragment_oversized_udp: true, ..ShardConfig::default() };
        let mut stack = ShardedNetstack::from_devices(config.clone(), vec![Link(1500)]).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![tx]));
        let mut worker = Worker::new(0, config, Link(1500), rx, &stack.governor, None,
            Arc::clone(&stack.worker_mtus));
        let mut outcomes = Vec::new();
        for (a, b) in [(IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])),
                (IpAddress::V6([1; 16]), IpAddress::V6([2; 16]))] {
            let source = IpEndpoint::new(a, 42_000);
            let dest = IpEndpoint::new(b, 5353);
            for batched in [false, true] {
                for ample_credit in [false, true] {
                    worker.device.0 = 1500;
                    worker.refresh_mtu();
                    let bodies = [Bytes::from(vec![0x40; 32_000]), Bytes::from(vec![0x41; 32_000])];
                    if batched {
                        assert_eq!(stack.send_udp_from_batch(bodies.iter().map(|p| (source, dest, p.clone()))).unwrap(), 2);
                    } else {
                        stack.send_udp_from(source, dest, bodies[0].clone()).unwrap();
                    }
                    let held = (!ample_credit).then(|| stack.governor.try_charge(stack.governor.available()).unwrap());
                    worker.device.0 = 1280;
                    worker.refresh_mtu();
                    while let Ok(command) = worker.commands.try_recv() { worker.handle(command, 1, Instant::now()); }
                    let mut received = Vec::new();
                    let mut reassembly = FragmentReassembler::new(FragmentReassemblyConfig::default());
                    while let Some(packet) = worker.shard.poll_outbound() {
                        assert!(packet.len() <= 1280);
                        let ip = IpPacket::parse(&packet).unwrap();
                        if let Some(body) = reassembly.ingest(&ip, 1).unwrap() {
                            let udp = UdpDatagram::parse(a, b, &body, true).unwrap();
                            assert_eq!((udp.source_port, udp.destination_port), (source.port, dest.port));
                            received.push(Bytes::copy_from_slice(udp.payload));
                        }
                    }
                    let wanted = usize::from(batched) + usize::from(ample_credit);
                    assert_eq!(received.as_slice(), &bodies[..received.len()]);
                    outcomes.push((a.version(), batched, ample_credit, received.len(), wanted));
                    drop(held);
                    assert_eq!(stack.governor.used(), 0);
                }
            }
        }
        stack.workers = original;
        stack.shutdown().await;
        assert!(outcomes.iter().all(|&(_, _, _, got, expected)| got == expected), "{outcomes:?}");
    }

    #[test]
    fn queued_udp_rechecks_a_device_mtu_below_the_tcp_minimum() {
        struct Link(u16);
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.0) }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _batch: &mut PacketBatch) -> Result<usize> { Ok(0) }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(), Link(1500), receiver, &governor, None, Arc::clone(&mtus));
        let flow = FlowTuple::new(IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 45_000),
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 5353));
        let payload = Bytes::from(vec![7; 100]);
        let queued = ShardCommand::UdpSend { flow, memory: governor.try_charge(
            payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap(), payload };
        worker.device.0 = 68;
        assert_eq!(worker.refresh_mtu(), Some(68));
        assert_eq!(mtus[0].get(), Some(68));
        worker.handle(queued, 1, Instant::now());
        assert_eq!(worker.shard.metrics_snapshot().packets_tx, 0);
        assert_eq!(governor.used(), 0);
    }


    #[test]
    fn tcp_output_created_after_a_subminimum_link_change_obeys_the_device_and_recovers() {
        struct Link { mtu: u16, accepted: Vec<Bytes> }
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.mtu) }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let count = batch.len();
                self.accepted.extend(batch.drain().map(|packet| packet.bytes));
                Ok(count)
            }
        }
        let governor = MemoryGovernor::new(4 * 1024 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, ShardConfig::default(), Link { mtu: 1500, accepted: Vec::new() },
            receiver, &governor, None, Arc::new(vec![DeviceMtu::new(Some(1500))]));
        let mut peer = NetstackShard::new(ShardConfig::default());
        let profile = TcpFingerprintProfile::default();
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 41_000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        assert!(peer.listen(remote, profile));
        let flow = worker.shard.connect(local, remote, profile, 0).unwrap();
        peer.handle_packet_bytes(worker.shard.poll_outbound().unwrap(), 1);
        worker.shard.handle_packet_bytes(peer.poll_outbound().unwrap(), 2);
        peer.handle_packet_bytes(worker.shard.poll_outbound().unwrap(), 3);
        worker.device.mtu = 96;
        assert_eq!(worker.refresh_mtu(), Some(96));
        assert_eq!(worker.shard.pending_outbound_packets(), 0);
        let body = Bytes::from(vec![0x61; 780]);
        worker.shard.send(&flow, body.clone(), 4).unwrap();
        worker.flush_device_output(4);
        for packet in worker.device.accepted.drain(..) {
            assert!(packet.len() <= 96, "observed link limit 96, offered {} bytes", packet.len());
            peer.handle_packet_bytes(packet, 5);
        }
        worker.device.mtu = 1280;
        assert_eq!(worker.refresh_mtu(), Some(1280));
        let mut delivered_bytes = Vec::new();
        for now in (6..=5000).step_by(10) {
            while let Some(ack) = peer.poll_outbound() { worker.shard.handle_packet_bytes(ack, now); }
            worker.shard.advance_time(now);
            worker.flush_device_output(now);
            for packet in worker.device.accepted.drain(..) { peer.handle_packet_bytes(packet, now); }
            while let Some(bytes) = peer.read(&flow.reversed(), body.len(), now) { delivered_bytes.extend_from_slice(&bytes); }
            if delivered_bytes.len() == body.len() { break; }
            peer.advance_time(now);
        }
        assert_eq!(delivered_bytes, body);
    }


    #[test]
    fn recovery_from_subminimum_mtu_rechecks_newly_queued_packets_at_the_restored_limit() {
        struct Link { mtu: u16, sizes: Vec<usize> }
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.mtu) }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let count = batch.len();
                self.sizes.extend(batch.drain().map(|packet| packet.bytes.len()));
                Ok(count)
            }
        }
        let governor = MemoryGovernor::new(4 * 1024 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, ShardConfig::default(), Link { mtu: 1500, sizes: Vec::new() },
            receiver, &governor, None, Arc::new(vec![DeviceMtu::new(Some(1500))]));
        let mut peer = NetstackShard::new(ShardConfig::default());
        let profile = TcpFingerprintProfile::default();
        let a = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 41000);
        let b = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        assert!(peer.listen(b, profile));
        let flow = worker.shard.connect(a, b, profile, 0).unwrap();
        peer.handle_packet_bytes(worker.shard.poll_outbound().unwrap(), 1);
        worker.shard.handle_packet_bytes(peer.poll_outbound().unwrap(), 2);
        peer.handle_packet_bytes(worker.shard.poll_outbound().unwrap(), 3);
        worker.device.mtu = 96;
        worker.refresh_mtu();
        worker.shard.send(&flow, Bytes::from(vec![9; 1448]), 4).unwrap();
        assert!(worker.shard.pending_outbound_packets() > 0);
        worker.device.mtu = 1280;
        worker.refresh_mtu();
        worker.flush_device_output(5);
        assert!(worker.device.sizes.iter().all(|&n| n <= 1280), "recovery batch {:?}", worker.device.sizes);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn shared_mtu_is_current_on_a_timer_only_device_retry() {
        use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
        struct Link {
            limit: Arc<AtomicU16>, changed: Arc<Notify>, rx: Arc<Notify>, blocked: Arc<AtomicBool>,
            tried: Arc<Notify>, accepted: mpsc::UnboundedSender<usize>,
        }
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.limit.load(Ordering::Acquire)) }
            fn mtu_notifier(&self) -> Option<Arc<Notify>> { Some(self.changed.clone()) }
            fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.rx.clone()) }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                if self.blocked.load(Ordering::Acquire) {
                    self.tried.notify_one();
                    return Err(ErrorKind::WouldBlock.into());
                }
                let len = batch.len();
                for packet in batch.drain() { self.accepted.send(packet.bytes.len()).unwrap(); }
                Ok(len)
            }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (tx, rx) = mpsc::unbounded_channel();
        let (peer_tx, _peer_rx) = mpsc::unbounded_channel();
        let registry = DeviceSignalRegistry::for_queues(&[tx.clone(), peer_tx]);
        let changed = Arc::new(Notify::new());
        let mut peer = Subscription::new(registry.clone(), 1);
        peer.register(device_signals::MTU, Some(&changed));
        let mut peer_edge = std::pin::pin!(changed.notified());
        assert!(!peer_edge.as_mut().enable());
        let (accepted, mut sizes) = mpsc::unbounded_channel();
        let limit = Arc::new(AtomicU16::new(1500));
        let blocked = Arc::new(AtomicBool::new(true));
        let tried = Arc::new(Notify::new());
        let link = Link { limit: limit.clone(), changed: changed.clone(), rx: Arc::new(Notify::new()),
            blocked: blocked.clone(), tried: tried.clone(), accepted };
        let mut worker = Worker::new(0, ShardConfig::default(), link, rx, &governor, None,
            Arc::new(vec![DeviceMtu::new(Some(1500))]));
        for size in [1428, 128] {
            let payload = Bytes::from(vec![1; size - 28]);
            let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
            worker.handle(ShardCommand::IcmpSend { source: IpAddress::V4([192, 0, 2, 1]),
                destination: IpAddress::V4([192, 0, 2, 2]), message_type: 8, code: 0,
                rest_of_header: [0; 4], payload, memory }, 0, Instant::now());
        }
        let budget = governor.clone();
        let worker_signal = changed.clone();
        let task = tokio::spawn(async move { run_worker(worker, &budget, &BindingRegistry::default(),
            false, Subscription::new(registry, 0), Some(worker_signal)).await; });
        tried.notified().await;
        assert!(peer.shared_mtu());
        limit.store(1280, Ordering::Release);
        changed.notify_one();
        peer_edge.await;
        // The other queue owns the edge but has not yet relayed it. Only the TX retry timer wakes us.
        blocked.store(false, Ordering::Release);
        let mut sent = Vec::new();
        while let Some(size) = sizes.recv().await {
            sent.push(size);
            if size == 128 { break; }
        }
        tx.send(ShardCommand::Shutdown).unwrap();
        task.await.unwrap();
        assert_eq!(governor.used(), 0);
        assert_eq!(sent, [128]);
    }

    #[test]
    fn mtu_decrease_revalidates_staged_and_protocol_queued_frames_in_order() {
        struct Link { mtu: u16, blocked: bool, accepted: Vec<usize> }
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.mtu) }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                if self.blocked { return Err(ErrorKind::WouldBlock.into()); }
                // Partial progress exercises sequence and credit retirement.
                if let Some(packet) = batch.pop() {
                    self.accepted.push(packet.bytes.len());
                    Ok(1)
                } else { Ok(0) }
            }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(),
            Link { mtu: 1500, blocked: true, accepted: Vec::new() }, receiver, &governor, None, mtus);
        let source = IpAddress::V4([192, 0, 2, 1]);
        let destination = IpAddress::V4([192, 0, 2, 2]);
        let make = |size: usize| {
            let payload = Bytes::from(vec![1; size - 28]);
            let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
            ShardCommand::IcmpSend { source, destination, message_type: 8, code: 0,
                rest_of_header: [0; 4], payload, memory }
        };
        for size in [199, 201, 198] { worker.handle(make(size), 1, Instant::now()); }
        worker.flush_device_output(1);
        assert!(worker.device_send_blocked);
        assert_eq!(worker.outgoing.len(), 3);
        for size in [202, 200] { worker.handle(make(size), 2, Instant::now()); }
        worker.device.mtu = 200;
        assert_eq!(worker.refresh_mtu(), Some(200));
        worker.device.blocked = false;
        worker.flush_device_output(3);
        assert_eq!(worker.device.accepted, [199, 198, 200]);
        assert!(worker.running);
        assert!(worker.outgoing_sequences.is_empty());
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn queued_icmp_honors_the_observed_link_mtu_when_the_device_accepts_packets() {
        struct Link { mtu: u16, accepted: Vec<usize> }
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.mtu) }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                let count = batch.len();
                self.accepted.extend(batch.drain().map(|packet| packet.bytes.len()));
                Ok(count)
            }
        }
        let a4 = IpAddress::V4([192, 0, 2, 1]);
        let b4 = IpAddress::V4([192, 0, 2, 2]);
        let a6 = IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let b6 = IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut accepted = Vec::new();
        for (source, destination, request_type, limit, overhead) in [(a4, b4, 8, 68_u16, 28), (a6, b6, 128, 1280, 48)] {
            let governor = MemoryGovernor::new(64 * 1024);
            let (_commands, receiver) = mpsc::unbounded_channel();
            let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
            let device = Link { mtu: 1500, accepted: Vec::new() };
            let mut worker = Worker::new(0, ShardConfig::default(), device, receiver, &governor, None, mtus);
            // Both Echo bodies fit at enqueue; when processed only the second still fits.
            let commands = [limit + 1, limit].map(|size| {
                let payload = Bytes::from(vec![7; usize::from(size - overhead)]);
                let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
                ShardCommand::IcmpSend { source, destination, message_type: request_type, code: 0,
                    rest_of_header: [0, 1, 0, 1], payload, memory }
            });
            worker.device.mtu = limit;
            assert_eq!(worker.refresh_mtu(), Some(limit));
            for command in commands { worker.handle(command, 1, Instant::now()); }
            worker.flush_device_output(1);
            assert!(worker.running);
            assert_eq!(governor.used(), 0);
            accepted.push(std::mem::take(&mut worker.device.accepted));
        }
        assert_eq!(accepted, [vec![68], vec![1280]]);
    }

    #[tokio::test]
    async fn mtu_change_before_first_send_reclaims_drained_command_batch() {
        struct Link(u16);
        impl PacketDevice for Link {
            fn mtu(&self) -> Option<u16> { Some(self.0) }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
        }
        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (tx, rx) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, config, Link(1500), rx, &governor, None,
            Arc::new(vec![DeviceMtu::new(Some(1500))]));
        let source = IpAddress::V4([192, 0, 2, 1]);
        let destination = IpAddress::V4([192, 0, 2, 2]);
        for _ in 0..WORKER_COMMANDS_PER_PASS {
            let payload = Bytes::from_static(&[0; 1300]);
            let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
            assert!(tx.send(ShardCommand::IcmpSend { source, destination, message_type: 8, code: 0,
                rest_of_header: [0; 4], payload, memory }).is_ok());
        }
        worker.device.0 = 1280;
        assert_eq!(worker.refresh_mtu(), Some(1280));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert_eq!(worker.process_commands(0, Instant::now(), &mut cx, WORKER_COMMANDS_PER_PASS),
            WORKER_COMMANDS_PER_PASS);
        assert!(worker.command_batch.capacity() >= WORKER_COMMANDS_PER_PASS - 1);
        assert_eq!(worker.shard.pending_outbound_packets(), 0);
        assert_eq!(worker.sent_packet_sequence, 0);
        assert_eq!(governor.used(), 0);
        let mut maintenance = PacketStorageReclaim::default();
        maintenance.update(&mut worker, 0, true);
        assert_eq!(maintenance.deadline, Some(PACKET_STORAGE_IDLE_MS));
        maintenance.update(&mut worker, PACKET_STORAGE_IDLE_MS, false);
        assert!(worker.command_batch.capacity() <= 1);
        maintenance.update(&mut worker, PACKET_STORAGE_IDLE_MS + 1, false);
        assert!(maintenance.deadline.is_none());
    }

    #[test]
    fn dropping_an_unprocessed_connect_completes_its_waiter() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Wake, Waker};

        struct ObservedWake(AtomicBool);
        impl Wake for ObservedWake {
            fn wake(self: Arc<Self>) { self.0.store(true, Ordering::Relaxed); }
        }

        let endpoint = IpEndpoint::new(IpAddress::V4([0; 4]), 0);
        let flow = FlowTuple::new(endpoint, endpoint);
        for cancelled in [false, true] {
            let governor = MemoryGovernor::new(0);
            let state = Arc::new(StreamState::new(&governor));
            let (commands, _receiver) = mpsc::unbounded_channel();
            let pending = cancelled.then(|| PendingConnect { commands: &commands, flow, state: Some(&state) });
            let completion = ConnectCompletion { state: Some(Arc::clone(&state)) };
            let observed = Arc::new(ObservedWake(AtomicBool::new(false)));
            let waker = Waker::from(Arc::clone(&observed));
            let mut context = Context::from_waker(&waker);
            assert!(state.poll_connect(&mut context).is_pending());
            drop(pending);
            drop(completion);
            assert_eq!(observed.0.load(Ordering::Relaxed), !cancelled);
            assert!(matches!(state.poll_connect(&mut context), Poll::Ready(Err(ConnectError::WorkerStopped))));
        }
    }

    #[test]
    fn datagram_charges_follow_the_accepted_prefix_across_sequence_wrap() {
        let mut charge = DatagramOutputCharge { last_packet: 1, bytes_per_packet: 100, packets: 4 };
        for (through, accepted) in [(u64::MAX - 2, 0), (u64::MAX - 1, 1), (u64::MAX, 2), (0, 3), (1, 4), (2, 4)] {
            assert_eq!(charge.accepted_packets(through), accepted);
            assert_eq!(charge.fully_accepted(through), accepted == 4);
        }
        charge.packets -= charge.accepted_packets(u64::MAX);
        assert_eq!(charge.accepted_packets(u64::MAX), 0);
        assert_eq!(charge.accepted_packets(0), 1);
        assert_eq!(charge.accepted_packets(1), 2);
    }

    #[test]
    fn scatter_worker_mtu_decrease_revalidates_split_tcp_and_datagrams_in_order() {
        struct ScatterLink {
            mtu: u16,
            blocked: bool,
            accepted_lens: Vec<usize>,
            split_accepted: usize,
            send_batch_calls: usize,
        }
        impl PacketDevice for ScatterLink {
            fn mtu(&self) -> Option<u16> { Some(self.mtu) }
            fn supports_send_parts(&self) -> bool { true }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _batch: &mut PacketBatch) -> Result<usize> {
                self.send_batch_calls += 1;
                Ok(0)
            }
            fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
                if self.blocked { return Err(ErrorKind::WouldBlock.into()); }
                if let Some(parts) = batch.pop() {
                    if parts.is_split() { self.split_accepted += 1; }
                    self.accepted_lens.push(parts.len());
                    Ok(1)
                } else { Ok(0) }
            }
        }
        let governor = MemoryGovernor::new(512 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(),
            ScatterLink { mtu: 1500, blocked: true, accepted_lens: Vec::new(), split_accepted: 0, send_batch_calls: 0 },
            receiver, &governor, None, mtus);
        assert!(matches!(worker.outgoing, WorkerOutgoing::Parts(_)));

        // Establish a real TCP flow directly on worker.shard + a peer shard.
        let mut peer = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 22_000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let flow = worker.shard.connect(local, remote, profile, 1).expect("connect");
        while let Some(frame) = worker.shard.poll_outbound() { peer.handle_packet(&frame, 2); }
        while let Some(frame) = peer.poll_outbound() { worker.shard.handle_packet(&frame, 3); }
        while let Some(frame) = worker.shard.poll_outbound() { peer.handle_packet(&frame, 4); }
        while worker.shard.poll_event().is_some() {}

        // Enqueue a small ICMP (<= 1280), then a large split TCP segment (> 1280), then another small ICMP.
        let make_icmp = |size: usize| {
            let payload = Bytes::from(vec![3; size - 28]);
            let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
            ShardCommand::IcmpSend {
                source: local.address, destination: remote.address, message_type: 8, code: 0,
                rest_of_header: [0; 4], payload, memory,
            }
        };
        worker.handle(make_icmp(199), 5, Instant::now());
        worker.shard.send(&flow, Bytes::from(vec![0x55; 2048]), 5).expect("tcp send");
        worker.handle(make_icmp(198), 5, Instant::now());
        worker.flush_device_output(5);
        assert!(worker.device_send_blocked);
        assert!(worker.outgoing.len() >= 3);

        // Decrease MTU to 1280 and unblock: small ICMP passes, oversized split TCP triggers
        // zero-join on_device_packet_parts_too_big, retransmits <= 1280 split segments, and drains cleanly.
        worker.device.mtu = 1280;
        assert_eq!(worker.refresh_mtu(), Some(1280));
        worker.device.blocked = false;
        worker.flush_device_output(6);
        assert!(worker.running);
        assert_eq!(worker.device.send_batch_calls, 0, "scatter worker must never invoke send_batch");
        assert!(worker.device.split_accepted >= 1, "retransmitted TCP segments must remain split");
        assert!(worker.device.accepted_lens.iter().all(|&len| len <= 1280),
            "every accepted packet after MTU drop must fit 1280: {:?}", worker.device.accepted_lens);
        assert!(worker.device.accepted_lens.contains(&199) && worker.device.accepted_lens.contains(&198));
        assert!(worker.outgoing_sequences.is_empty());
        assert_eq!(worker.device_datagram_lease.reserved(), 0);
        worker.release_idle_storage();
        assert!(worker.outgoing.is_empty());
    }

    #[test]
    fn scatter_worker_reset_filters_staged_split_tcp_without_dropping_udp() {
        struct BlockedScatter {
            blocked: bool,
            received: Vec<Vec<u8>>,
        }
        impl PacketDevice for BlockedScatter {
            fn supports_send_parts(&self) -> bool { true }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _batch: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
                if self.blocked { return Err(ErrorKind::WouldBlock.into()); }
                let mut count = 0;
                while let Some(parts) = batch.pop() {
                    let mut buf = vec![0_u8; parts.len()];
                    let _ = parts.copy_into_slice(&mut buf);
                    self.received.push(buf);
                    count += 1;
                }
                Ok(count)
            }
        }
        for (src, dst) in [
            (IpAddress::V4([192, 0, 2, 1]), IpAddress::V4([192, 0, 2, 2])),
            (IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
             IpAddress::V6([0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])),
        ] {
            let governor = MemoryGovernor::new(512 * 1024);
            let (_commands, receiver) = mpsc::unbounded_channel();
            let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
            let mut worker = Worker::new(0, ShardConfig::default(),
                BlockedScatter { blocked: true, received: Vec::new() }, receiver, &governor, None, mtus);
            let mut peer = NetstackShard::new(ShardConfig::default());
            let local = IpEndpoint::new(src, 24_000);
            let remote = IpEndpoint::new(dst, 443);
            let profile = TcpFingerprintProfile::default();
            assert!(peer.listen(remote, profile));
            let flow = worker.shard.connect(local, remote, profile, 1).expect("connect");
            while let Some(frame) = worker.shard.poll_outbound() { peer.handle_packet(&frame, 2); }
            while let Some(frame) = peer.poll_outbound() { worker.shard.handle_packet(&frame, 3); }
            while let Some(frame) = worker.shard.poll_outbound() { peer.handle_packet(&frame, 4); }
            while worker.shard.poll_event().is_some() {}

            // Stage split TCP frames + a UDP datagram sharing the exact same (src, dst, ports) tuple.
            worker.shard.send(&flow, Bytes::from(vec![0xab; 2048]), 10).expect("send");
            let udp_body = Bytes::from_static(b"keep-udp");
            let udp_mem = governor.try_charge(udp_body.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
            worker.handle(ShardCommand::UdpSend { flow, payload: udp_body, memory: udp_mem }, 10, Instant::now());
            worker.flush_device_output(10);
            assert!(worker.device_send_blocked);
            let staged_before = worker.outgoing.len();
            assert!(staged_before >= 2);

            // Peer resets the connection -> Reset event cancels queued split TCP packets in worker.outgoing
            // while preserving the UDP datagram.
            peer.abort(&flow.reversed(), 11);
            let rst = peer.poll_outbound().expect("peer rst");
            worker.shard.handle_packet(&rst, 12);
            while worker.poll_worker_event().is_some() {}
            assert_eq!(worker.outgoing.len(), 1, "only UDP datagram should remain staged after TCP reset");

            worker.device.blocked = false;
            worker.flush_device_output(13);
            assert_eq!(worker.device.received.len(), 1);
            let ip = IpPacket::parse(&worker.device.received[0]).expect("valid IP");
            assert_eq!(ip.header.protocol, 17, "remaining frame must be UDP");
            assert_eq!(worker.device_datagram_lease.reserved(), 0);
            assert!(worker.outgoing_sequences.is_empty());
        }
    }


    #[test]
    fn acked_write_storage_is_released_while_a_retry_waits_for_the_device() {
        struct Link { frames: Vec<Bytes>, blocked: bool }
        impl PacketDevice for Link {
            fn supports_send_parts(&self) -> bool { true }
            fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Err(ErrorKind::Unsupported.into()) }
            fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
                if self.blocked { return Err(ErrorKind::WouldBlock.into()); }
                let n = batch.len();
                self.frames.extend(batch.drain().map(|p| p.into_packet().bytes));
                Ok(n)
            }
        }
        let governor = MemoryGovernor::new(512 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Worker::new(0, ShardConfig::default(), Link { frames: Vec::new(), blocked: false },
            receiver, &governor, None, Arc::new(vec![DeviceMtu::new(Some(1500))]));
        let mut peer = NetstackShard::new(ShardConfig::default());
        let local = IpEndpoint::new(IpAddress::V4([192,0,2,1]), 6001);
        let remote = IpEndpoint::new(IpAddress::V4([192,0,2,2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let flow = worker.shard.connect(local, remote, profile, 0).unwrap();
        while let Some(x) = worker.shard.poll_outbound() { peer.handle_packet(&x, 1); }
        while let Some(x) = peer.poll_outbound() { worker.shard.handle_packet(&x, 2); }
        while let Some(x) = worker.shard.poll_outbound() { peer.handle_packet(&x, 3); }
        while worker.shard.poll_event().is_some() {}
        worker.shard.send(&flow, Bytes::from(vec![31; 8192]), 10).unwrap();
        worker.flush_device_output(10);
        for x in worker.device.frames.drain(..) { peer.handle_packet(&x, 11); }
        peer.advance_time(601);
        let mut acks = Vec::new();
        while let Some(x) = peer.poll_outbound() { acks.push(x); }
        assert_ne!(acks.len(), 0);
        let mut now = 12;
        for _ in 0..12 {
            now = worker.shard.next_timer_deadline().unwrap().max(now);
            worker.shard.advance_time(now);
            if worker.shard.pending_outbound_packets() > 0 { break; }
            now += 1;
        }
        worker.device.blocked = true;
        worker.flush_device_output(now);
        assert!(worker.device_send_blocked);
        assert_eq!(worker.outgoing.len(), 1, "one unsent timer retry");
        for ack in acks { worker.shard.handle_packet(&ack, now + 1); }
        assert_eq!(worker.shard.flow_delivered_bytes(&flow), Some(8192));
        worker.process_events(now + 1, Instant::now(), false);

        let WorkerOutgoing::Parts(batch) = &worker.outgoing else { panic!("scatter worker") };
        let previous = batch.front().unwrap();
        assert!(previous.is_split());
        let previous = (previous.head.as_ptr(), previous.payload.as_ptr());
        worker.flush_device_output(now + 2);
        let WorkerOutgoing::Parts(batch) = &mut worker.outgoing else { panic!("scatter worker") };
        let p = batch.pop().unwrap();
        assert_eq!((p.head.as_ptr(), p.payload.as_ptr()), previous, "repeat stall replaced the frame");
        let frame = p.len();
        let backing = if p.payload.is_empty() {
            assert!(p.head.is_unique());
            Vec::<u8>::from(p.head).capacity()
        } else {
            assert!(p.payload.is_unique());
            p.head.len() + Vec::<u8>::from(p.payload).capacity()
        };
        assert_eq!(backing, frame, "unaccepted retry retained its ACKed write");
    }

    #[test]
    fn scatter_worker_samples_supports_send_parts_once_at_init() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct FlippingDevice { flag: AtomicBool, parts_calls: usize, batch_calls: usize }
        impl PacketDevice for FlippingDevice {
            fn supports_send_parts(&self) -> bool { self.flag.swap(false, Ordering::AcqRel) }
            fn recv_batch(&mut self, _out: &mut PacketBatch) -> Result<usize> { Ok(0) }
            fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
                self.batch_calls += 1;
                Ok(batch.drain().count())
            }
            fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
                self.parts_calls += 1;
                Ok(batch.drain().count())
            }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(),
            FlippingDevice { flag: AtomicBool::new(true), parts_calls: 0, batch_calls: 0 },
            receiver, &governor, None, mtus);
        assert!(!worker.device.supports_send_parts(), "device flipped to false after init");
        assert!(matches!(worker.outgoing, WorkerOutgoing::Parts(_)));
        let payload = Bytes::from_static(b"ping");
        let memory = governor.try_charge(payload.len() + NetstackShard::DATAGRAM_SEND_OVERHEAD).unwrap();
        worker.handle(ShardCommand::IcmpSend {
            source: IpAddress::V4([192, 0, 2, 1]), destination: IpAddress::V4([192, 0, 2, 2]),
            message_type: 8, code: 0, rest_of_header: [0; 4], payload, memory,
        }, 1, Instant::now());
        worker.flush_device_output(1);
        assert_eq!(worker.device.parts_calls, 1);
        assert_eq!(worker.device.batch_calls, 0);
        assert_eq!(governor.used(), 0);
    }
    struct ExchangeDevice { next_capacity: usize }
    impl PacketDevice for ExchangeDevice {
        fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }

        fn send_batch(&mut self, batch: &mut PacketBatch) -> Result<usize> {
            let completed = std::mem::replace(batch, PacketBatch::with_capacity(self.next_capacity));
            Ok(completed.len())
        }

        fn supports_send_parts(&self) -> bool { true }

        fn send_parts_batch(&mut self, batch: &mut PacketPartsBatch) -> Result<usize> {
            let completed = std::mem::replace(batch, PacketPartsBatch::with_capacity(self.next_capacity));
            Ok(completed.len())
        }
    }

    fn queue_test_frame(outgoing: &mut WorkerOutgoing, body: &'static [u8]) {
        let head = Bytes::from_static(body);
        match outgoing {
            WorkerOutgoing::Parts(batch) => assert!(batch.push(PacketParts::new(head))),
            WorkerOutgoing::Contiguous(batch) => assert!(batch.push(Packet::new(head))),
        }
    }

    #[test]
    fn exchanged_device_storage_keeps_worker_batch_budget_independent_of_device_capacity() {
        for scatter in [false, true] {
            let mut device = ExchangeDevice { next_capacity: WORKER_BATCH_SIZE * 2 };
            let mut outgoing = WorkerOutgoing::new(scatter, true, WORKER_BATCH_SIZE);
            queue_test_frame(&mut outgoing, b"first");
            assert_eq!(outgoing.send_with_mtu(&mut device, None, 0).unwrap().unwrap(), 1);
            assert!(outgoing.is_empty());
            assert_eq!(outgoing.remaining_capacity(), WORKER_BATCH_SIZE);
            queue_test_frame(&mut outgoing, b"next");
            assert_eq!(outgoing.remaining_capacity(), WORKER_BATCH_SIZE - 1);
        }
    }

    #[test]
    fn smaller_exchange_during_mtu_recheck_keeps_room_for_reattached_suffix() {
        for scatter in [false, true] {
            let mut device = ExchangeDevice { next_capacity: 1 };
            let mut outgoing = WorkerOutgoing::new(scatter, true, WORKER_BATCH_SIZE);
            for tag in [&b"a"[..], b"large", b"b", b"c"] { queue_test_frame(&mut outgoing, tag); }
            assert_eq!(outgoing.send_with_mtu(&mut device, Some(1), 4).unwrap().unwrap(), 1);
            assert_eq!(outgoing.len(), 3);
            assert_eq!(outgoing.remaining_capacity(), WORKER_BATCH_SIZE - 3);
            for expected in [&b"large"[..], b"b", b"c"] {
                let (head, payload) = outgoing.pop_oversized().unwrap();
                assert_eq!(head.as_ref(), expected);
                assert!(payload.is_empty());
            }
        }
    }

    #[test]
    fn device_only_ipv6_receives_release_idle_packet_batch_storage() {
        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (mut devices, mut peers) = crate::MemoryPacketDevice::channels(1);
        let (_tx, rx) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(None)]);
        let mut worker = Worker::new(0, config, devices.pop().unwrap(), rx, &governor, None, mtus);
        let mut peer = peers.pop().unwrap();
        let mut maintenance = PacketStorageReclaim::default();
        let mut order = IngressRegistrationOrder { seen: 0, commands_remaining: 0, memory: governor.empty_lease() };
        let bindings = BindingRegistry::default();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut ipv6 = [0_u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 59; // No Next Header.
        ipv6[7] = 64;
        ipv6[8..12].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ipv6[24..28].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ipv6[23] = 1;
        ipv6[39] = 2;
        let packet = Packet::new(Bytes::copy_from_slice(&ipv6));
        for (now, count) in [(50_u64, 16), (200, 1)] {
            let mut burst = PacketBatch::with_capacity(count);
            for _ in 0..count { assert!(burst.push(packet.clone())); }
            assert_eq!(peer.send_batch(&mut burst).unwrap(), count);
            assert!(worker.step(now, Instant::now(), &mut cx, &bindings, &mut order));
            assert!(worker.incoming.is_empty());
            assert!(worker.incoming.has_excess_storage());
            assert_eq!(worker.sent_packet_sequence, 0);
            maintenance.update(&mut worker, now, true);
        }
        let idle_at = 200 + PACKET_STORAGE_IDLE_MS;
        maintenance.update(&mut worker, idle_at - 1, false);
        assert!(worker.incoming.has_excess_storage());
        assert_eq!(maintenance.deadline, Some(idle_at));
        maintenance.update(&mut worker, idle_at, false);
        assert!(!worker.incoming.has_excess_storage());
        assert_eq!(worker.incoming.remaining_capacity(), WORKER_BATCH_SIZE);
        assert_eq!(maintenance.deadline, None);
    }

    #[test]
    fn receive_buffer_exchange_preserves_the_next_worker_poll_quota() {
        struct PreloadedRx { capacities: Vec<usize> }
        impl PacketDevice for PreloadedRx {
            fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
                let available = out.remaining_capacity();
                self.capacities.push(available);
                let offered = if self.capacities.len() == 1 { 1 } else { available };
                let mut ready = PacketBatch::with_capacity(2 * WORKER_BATCH_SIZE);
                for _ in 0..offered { assert!(ready.push(Packet::new(Bytes::from_static(b"received")))); }
                std::mem::swap(out, &mut ready);
                Ok(offered)
            }
            fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(), PreloadedRx { capacities: Vec::new() },
            receiver, &governor, None, mtus);
        assert_eq!(worker.recv_device_batch(), Some(true));
        assert_eq!(worker.incoming.pop().unwrap().bytes.as_ref(), b"received");
        assert_eq!(worker.recv_device_batch(), Some(true));
        assert_eq!(worker.incoming.len(), WORKER_BATCH_SIZE);
        assert_eq!(worker.device.capacities, [WORKER_BATCH_SIZE; 2]);
    }

    #[test]
    fn excess_receive_replacement_drains_only_the_permitted_prefix_before_stop() {
        struct Overfull;
        impl PacketDevice for Overfull {
            fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
                let mut replacement = PacketBatch::with_capacity(WORKER_BATCH_SIZE + 1);
                for _ in 0..WORKER_BATCH_SIZE { assert!(replacement.push(Packet::new(Bytes::from_static(b"within")))); }
                assert!(replacement.push(Packet::new(Bytes::from_static(b"excess"))));
                *out = replacement;
                Ok(WORKER_BATCH_SIZE + 1)
            }
            fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
        }
        let governor = MemoryGovernor::new(64 * 1024);
        let (_commands, receiver) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(Some(1500))]);
        let mut worker = Worker::new(0, ShardConfig::default(), Overfull, receiver, &governor, None, mtus);
        assert_eq!(worker.recv_device_batch(), Some(true));
        assert_eq!(worker.incoming.len(), WORKER_BATCH_SIZE);
        assert!(worker.incoming.drain().all(|packet| packet.bytes.as_ref() == b"within"));
        assert!(worker.device_read == DeviceReadState::DrainingFinalBatch);
    }

}

#[cfg(test)]
#[path = "udp_publication_tests.rs"]
mod udp_publication_tests;

#[cfg(test)]
mod peer_close_index_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn exchange(receiver: &mut NetstackShard, sender: &mut NetstackShard, now: &mut u64) {
        for _ in 0..22 {
            *now += 2;
            receiver.advance_time(*now);
            sender.advance_time(*now);
            while let Some(frame) = receiver.poll_outbound() {
                sender.handle_packet_bytes(frame, *now);
            }
            while let Some(frame) = sender.poll_outbound() {
                receiver.handle_packet_bytes(frame, *now);
            }
            while sender.poll_event().is_some() {}
        }
    }

    #[tokio::test]
    async fn final_peer_close_index_tracks_the_surviving_slow_reader() {
        let mut cfg = ShardConfig { local_no_control: true, ..ShardConfig::default() };
        cfg.budget.per_flow_initial_rx_bytes = STREAM_READ_BUFFER_BYTES + 64 * 1024;
        cfg.budget.max_total_memory_bytes = 1024 * 1024 * 1024;
        let governor = MemoryGovernor::new(cfg.budget.max_total_memory_bytes);
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let (commands, rx) = mpsc::unbounded_channel();
        let mut worker = Worker::new(
            0,
            cfg.clone(),
            devices.pop().unwrap(),
            rx,
            &governor,
            None,
            Arc::new(vec![DeviceMtu::new(None)]),
        );
        let mut peer = NetstackShard::new(cfg);
        worker.shard.set_tcp_link_mtu(32_768);
        peer.set_tcp_link_mtu(32_768);
        let profile = TcpFingerprintProfile { mss: 32_000, ..TcpFingerprintProfile::default() };
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        peer.listen(remote, profile);
        let payload = Bytes::from(vec![0x61; STREAM_READ_BUFFER_BYTES + 1]);
        let mut readers = Vec::new();
        let mut now = 1;
        for port in 42_000..42_260 {
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
            let flow = worker.shard.connect(local, remote, profile, now).unwrap();
            let generation = worker.shard.flow_generation(&flow).unwrap();
            let state = Arc::new(StreamState::new(&governor));
            state.set_generation(generation);
            worker.streams.insert(flow, Arc::clone(&state));
            readers.push(NetstackTcpStream {
                flow,
                generation,
                state,
                commands: commands.clone(),
                governor: governor.clone(),
                memory_wait: None,
                max_queued_write: 65_536,
                bulk_write_limit: 0,
                shutdown: false,
                consumed_since_notify: 0,
                read_backpressured: false,
                peer_eof: false,
            });
            exchange(&mut worker.shard, &mut peer, &mut now);
            assert_eq!(worker.shard.flow_state(&flow), Some(TcpState::Established));
            peer.send(&flow.reversed(), payload.clone(), now).unwrap();
            peer.close(&flow.reversed(), now).unwrap();
            exchange(&mut worker.shard, &mut peer, &mut now);
            if let Some(event) = worker.poll_worker_event() {
                worker.process_pending_events(event, now, Instant::now(), false, worker.shard_index);
            }
            assert_eq!(worker.shard.flow_state(&flow), Some(TcpState::CloseWait));
            assert!(
                worker.peer_close_pending.contains(&flow),
                "slow reader should have one byte behind staged data"
            );
        }
        let peak = worker.peer_close_pending.capacity();
        let mut read = vec![0; STREAM_READ_BUFFER_BYTES];
        for stream in readers.iter_mut().skip(1) {
            stream.read_exact(&mut read).await.unwrap();
            assert_eq!(read[0], 0x61);
            while let Ok(command) = worker.commands.try_recv() {
                worker.handle(command, now, Instant::now());
            }
            let mut tail = Vec::new();
            stream.read_to_end(&mut tail).await.unwrap();
            assert_eq!(&tail, &[0x61]);
        }
        assert_eq!(worker.peer_close_pending.len(), 1);
        worker.release_idle_storage();
        let retained = worker.peer_close_pending.capacity();
        assert!(worker.peer_close_pending.contains(&readers[0].flow));
        eprintln!("peer_close_pending peak={peak} retained={retained} live=1");
        assert!(peak >= readers.len());
        assert!(retained <= 2 * RETAINED_FLOW_SLOTS, "peak {peak}, retained {retained}, live 1");
    }
}

#[cfg(test)]
mod blocked_stream_indexes {
    use super::*;
    use crate::{MemoryPacketDevice, PacketBatch, PacketDevice};
    use std::task::Waker;
    use tokio::io::AsyncWriteExt;

    #[derive(Default)]
    struct Sink {
        busy: bool,
        accepted: VecDeque<Bytes>,
    }
    impl PacketDevice for Sink {
        fn recv_batch(&mut self, _: &mut PacketBatch) -> std::io::Result<usize> {
            Ok(0)
        }
        fn send_batch(&mut self, frames: &mut PacketBatch) -> std::io::Result<usize> {
            if self.busy {
                return Err(ErrorKind::WouldBlock.into());
            }
            let count = frames.len();
            self.accepted.extend(frames.drain().map(|p| p.bytes));
            Ok(count)
        }
    }
    fn process_commands(worker: &mut Worker<Sink>, now: u64) {
        while let Ok(command) = worker.commands.try_recv() {
            worker.handle(command, now, Instant::now());
        }
    }
    fn exchange(worker: &mut Worker<Sink>, peer: &mut NetstackShard, now: u64) {
        for _ in 0..8 {
            worker.flush_device_output(now);
            while let Some(frame) = worker.device.accepted.pop_front() {
                peer.handle_packet_bytes(frame, now);
            }
            while let Some(frame) = peer.poll_outbound() {
                worker.receive_wire(frame, now);
            }
            worker.process_events(now, Instant::now(), false);
        }
    }

    #[tokio::test]
    async fn a_second_device_stall_keeps_only_the_remaining_flow_waiters() {
        let config = ShardConfig {
            budget: NetstackBudgetConfig { delayed_ack_ms: 0, ..NetstackBudgetConfig::mobile() },
            ..ShardConfig::default()
        };
        let (devices, _peers) = MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(config.clone(), devices).unwrap();
        let (sender, receiver) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![sender]));
        let mut worker = Worker::new(0, config.clone(), Sink::default(), receiver, &stack.governor, None, Arc::clone(&stack.worker_mtus));
        let mut peer = NetstackShard::new(config);
        let address = IpAddress::V4([192, 0, 2, 1]);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let mut streams = Vec::new();
        for i in 0..=2 * WORKER_BATCH_SIZE {
            let local = IpEndpoint::new(address, 40_000 + u16::try_from(i).unwrap());
            let mut open = Box::pin(stack.connect(local, remote, profile));
            assert!(open.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
            process_commands(&mut worker, i as u64);
            exchange(&mut worker, &mut peer, i as u64);
            let stream = open.await.unwrap();
            assert_eq!(worker.shard.flow_state(&stream.flow()), Some(TcpState::Established));
            streams.push(stream);
        }
        worker.device.busy = true;
        stack.send_udp_from(IpEndpoint::new(address, 51000), remote, Bytes::from_static(b"ready")).unwrap();
        process_commands(&mut worker, 300);
        worker.flush_device_output(300);
        assert!(worker.device_send_blocked);
        for (i, stream) in streams.iter_mut().enumerate() {
            stream.write_all(&u16::try_from(i).unwrap().to_be_bytes()).await.unwrap();
            process_commands(&mut worker, 301);
        }
        let peak = worker.device_write_waiters.entries.capacity();
        assert_eq!(worker.device_write_waiters.entries.len(), streams.len());
        // Each brief ready interval accepts the device's previously offered batch.
        // Subsequent newly offered data encounters device backpressure again.
        for now in [302, 303] {
            worker.device.busy = false;
            worker.flush_device_output(now);
            assert!(!worker.device_send_blocked);
            worker.device.busy = true;
            worker.retry_device_writes(now);
            assert!(worker.device_send_blocked);
        }
        let waiters = &worker.device_write_waiters.entries;
        let remaining = waiters.capacity();
        assert_eq!(waiters.len(), 1);
        assert_eq!(waiters.front().unwrap().0, streams.last().unwrap().flow());
        worker.device.busy = false;
        worker.flush_device_output(304);
        worker.retry_device_writes(304);
        exchange(&mut worker, &mut peer, 305);
        for (i, stream) in streams.iter().enumerate() {
            assert_eq!(peer.read(&stream.flow().reversed(), 16, 306).unwrap().as_ref(), &u16::try_from(i).unwrap().to_be_bytes());
        }
        eprintln!("device_flow_waiters peak={peak} live=1 retained={remaining} completed={}", streams.len());
        assert!(remaining <= WORKER_BATCH_SIZE, "device retry queue retains its full burst");
        stack.workers = original;
        stack.shutdown().await;
    }

    #[tokio::test]
    async fn pending_write_tail_releases_drained_command_slots() {
        let config = ShardConfig {
            budget: NetstackBudgetConfig {
                per_flow_max_tx_bytes: 512,
                per_flow_initial_rx_bytes: 128 * 1024,
                delayed_ack_ms: 0,
                ..NetstackBudgetConfig::mobile()
            },
            ..ShardConfig::default()
        };
        let (devices, _peers) = MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(config.clone(), devices).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![tx]));
        let mut worker = Worker::new(0, config.clone(), Sink::default(), rx, &stack.governor, None, Arc::clone(&stack.worker_mtus));
        let mut peer = NetstackShard::new(config);
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40500);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let mut open = Box::pin(stack.connect(local, remote, profile));
        assert!(open.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        process_commands(&mut worker, 1);
        exchange(&mut worker, &mut peer, 2);
        let mut stream = open.await.unwrap();
        let flow = stream.flow();
        assert_eq!(worker.shard.flow_state(&flow), Some(TcpState::Established));
        worker.device.busy = true;
        stream.write_all(b"H").await.unwrap();
        process_commands(&mut worker, 3);
        worker.flush_device_output(3);
        assert!(worker.device_send_blocked);
        let burst: Vec<u8> = (0..512).map(|i| u8::try_from(i % 251).unwrap()).collect();
        for byte in &burst {
            stream.write_all(std::slice::from_ref(byte)).await.unwrap();
            process_commands(&mut worker, 4);
        }
        let peak = worker.pending_writes[&flow].chunks.capacity();
        assert_eq!(worker.pending_writes[&flow].chunks.len(), burst.len());
        worker.device.busy = false;
        worker.flush_device_output(5);
        worker.retry_device_writes(5);
        worker.release_idle_storage();
        let chunks = &worker.pending_writes[&flow].chunks;
        eprintln!("pending chunks: peak={peak} live={} retained={}", chunks.len(), chunks.capacity());
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks.front().unwrap().as_ref(), &burst[511..]);
        assert!(chunks.capacity() <= 2 * WORKER_COMMANDS_PER_PASS, "sparse pending write storage");
        for now in 6..120 {
            worker.shard.advance_time(now);
            peer.advance_time(now);
            exchange(&mut worker, &mut peer, now);
        }
        assert!(!worker.pending_writes.contains_key(&flow));
        let mut received = Vec::new();
        while let Some(part) = peer.read(&flow.reversed(), 1024, 120) {
            assert!(!part.is_empty());
            received.extend_from_slice(&part);
        }
        assert_eq!(received, [b"H".as_slice(), burst.as_slice()].concat());
        stack.workers = original;
        stack.shutdown().await;
    }

    #[tokio::test]
    async fn continuing_udp_receives_allow_idle_transmit_storage_to_shrink() {
        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let (devices, _peers) = MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(config.clone(), devices).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![tx]));
        let mut worker = Worker::new(0, config.clone(), Sink::default(), rx, &stack.governor, None,
            Arc::clone(&stack.worker_mtus));
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 48000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 7100);
        let receiver = stack.bind_udp(local).unwrap();
        process_commands(&mut worker, 0);
        for _ in 0..WORKER_COMMANDS_PER_PASS {
            stack.send_udp_from(local, remote, Bytes::from_static(b"out")).unwrap();
        }
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(worker.process_commands(0, Instant::now(), &mut cx, WORKER_COMMANDS_PER_PASS),
            WORKER_COMMANDS_PER_PASS);
        assert!(worker.flush_device_output(0));
        assert_eq!(worker.device.accepted.len(), WORKER_COMMANDS_PER_PASS);
        assert!(worker.command_batch.capacity() >= WORKER_COMMANDS_PER_PASS - 1);
        let mut maintenance = PacketStorageReclaim::default();
        maintenance.update(&mut worker, 0, true);

        let mut peer = NetstackShard::new(config);
        for now in [100, 200, 300] {
            for byte in 0..4 {
                assert!(peer.send_udp(FlowTuple::new(remote, local), &[byte]));
                worker.receive_wire(peer.poll_outbound().unwrap(), now);
            }
            worker.process_events(now, Instant::now(), true);
            maintenance.update(&mut worker, now, true);
            for byte in 0..4 {
                let (body, from) = receiver.recv_from().await.unwrap();
                assert_eq!((body.as_ref(), from), ([byte].as_slice(), remote));
            }
        }
        assert!(worker.command_batch.capacity() <= 1);
        assert!(worker.received_datagrams.capacity() >= 4);
        maintenance.update(&mut worker, 300 + PACKET_STORAGE_IDLE_MS, false);
        assert!(worker.received_datagrams.capacity() <= 1);
        assert!(maintenance.deadline.is_none());
        drop(receiver);
        stack.workers = original;
        stack.shutdown().await;
    }

    #[tokio::test]
    async fn withdrawn_last_handshake_allows_overdue_transmit_storage_reclaim() {
        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (tx, rx) = mpsc::unbounded_channel();
        let mtus = Arc::new(vec![DeviceMtu::new(None)]);
        let mut worker = Worker::new(0, config.clone(), Sink::default(), rx, &governor, None, mtus);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 7100);
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 48002);
        let flow = FlowTuple::new(local, remote);
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..WORKER_COMMANDS_PER_PASS {
            let payload = Bytes::from_static(b"x");
            let memory = governor.try_charge(NetstackShard::DATAGRAM_SEND_OVERHEAD + payload.len()).unwrap();
            assert!(tx.send(ShardCommand::UdpSend { flow, payload, memory }).is_ok());
        }
        assert_eq!(worker.process_commands(0, Instant::now(), &mut cx, WORKER_COMMANDS_PER_PASS),
                   WORKER_COMMANDS_PER_PASS);
        let before = worker.command_batch.capacity();
        assert!(before >= WORKER_COMMANDS_PER_PASS - 1);
        assert!(worker.flush_device_output(0));
        assert_eq!(worker.device.accepted.len(), WORKER_COMMANDS_PER_PASS);
        worker.device.accepted.clear();
        let mut maintenance = PacketStorageReclaim::default();
        maintenance.update(&mut worker, 0, true);
        assert_eq!(maintenance.deadline, Some(PACKET_STORAGE_IDLE_MS));

        let mut peer = NetstackShard::new(config);
        let profile = TcpFingerprintProfile::default();
        assert!(worker.shard.listen(remote, profile));
        peer.connect(local, remote, profile, 1).unwrap();
        worker.receive_wire(peer.poll_outbound().unwrap(), 2);
        worker.device.busy = true;
        worker.flush_device_output(2);
        assert!(worker.device_send_blocked);
        assert_eq!(worker.outgoing.len(), 1);
        let accepted = worker.sent_packet_sequence;
        maintenance.update(&mut worker, PACKET_STORAGE_IDLE_MS, false);
        assert!(maintenance.deadline.is_none());
        assert_eq!(worker.command_batch.capacity(), before);

        worker.cancel_listener(Some(remote));
        assert!(worker.outgoing.is_empty());
        assert_eq!(worker.shard.pending_outbound_packets(), 0);
        worker.device.busy = false;
        worker.flush_device_output(PACKET_STORAGE_IDLE_MS + 1);
        assert!(!worker.device_send_blocked);
        maintenance.update(&mut worker, PACKET_STORAGE_IDLE_MS + 1, false);
        maintenance.update(&mut worker, PACKET_STORAGE_IDLE_MS * 2 + 1, false);
        assert_eq!(worker.sent_packet_sequence, accepted);
        assert!(worker.device.accepted.is_empty());
        assert!(maintenance.deadline.is_none());
        let after = worker.command_batch.capacity();
        eprintln!("withdrawn output: command_capacity={before}->{after}, accepted stays {accepted}");
        assert!(after <= 1);
    }

    #[tokio::test]
    async fn dropping_writers_reclaims_sparse_worker_indexes_while_device_stays_busy() {
        let config = ShardConfig { budget: NetstackBudgetConfig::mobile(), ..ShardConfig::default() };
        let (placeholder_devices, _peers) = MemoryPacketDevice::channels(1);
        let mut stack = ShardedNetstack::from_devices(config.clone(), placeholder_devices).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let original = std::mem::replace(&mut stack.workers, Arc::new(vec![tx]));
        let mut worker =
            Worker::new(0, config.clone(), Sink::default(), rx, &stack.governor, None, Arc::clone(&stack.worker_mtus));
        let mut peer = NetstackShard::new(config);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let profile = TcpFingerprintProfile::default();
        assert!(peer.listen(remote, profile));
        let mut streams = Vec::new();
        for port in 41000..41260 {
            let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), port);
            let mut open = Box::pin(stack.connect(local, remote, profile));
            let mut cx = Context::from_waker(Waker::noop());
            assert!(open.as_mut().poll(&mut cx).is_pending());
            let now = u64::from(port - 41000) * 2;
            process_commands(&mut worker, now);
            exchange(&mut worker, &mut peer, now + 1);
            let stream = open.await.unwrap();
            assert_eq!(worker.shard.flow_state(&stream.flow()), Some(TcpState::Established));
            streams.push(stream);
        }
        worker.device.busy = true;
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 52000);
        stack.send_udp_from(local, remote, Bytes::from_static(b"queued")).unwrap();
        process_commands(&mut worker, 600);
        worker.flush_device_output(600);
        assert!(worker.device_send_blocked);
        for stream in &mut streams {
            stream.write_all(b"x").await.unwrap();
            process_commands(&mut worker, 601);
        }
        assert_eq!(worker.pending_writes.len(), 260);
        let peaks = (worker.streams.ipv4.capacity(), worker.pending_writes.capacity());
        assert!(peaks.0 >= 260 && peaks.1 >= 260);
        let mut reclaim = PacketStorageReclaim::default();
        reclaim.update(&mut worker, 601, true);
        reclaim.update(&mut worker, 901, false);
        assert!(reclaim.deadline.is_none());
        let survivor = streams.pop().unwrap();
        for stream in streams {
            drop(stream);
            process_commands(&mut worker, 902);
        }
        assert_eq!((worker.streams.ipv4.len(), worker.pending_writes.len()), (1, 1));
        // The prior mobile sweep already ran. Retirement alone must not depend
        // on a new receive, write, or idle deadline to bound the surviving maps.
        for t in [903, 1203, 1503, 1803] {
            reclaim.update(&mut worker, t, false);
        }
        let now = (worker.streams.ipv4.capacity(), worker.pending_writes.capacity());
        eprintln!("peaks={peaks:?} busy_survivor={now:?}");
        assert!(now.0 <= 2 * RETAINED_FLOW_SLOTS && now.1 <= 2 * RETAINED_FLOW_SLOTS);
        worker.device.busy = false;
        worker.flush_device_output(1804);
        worker.retry_device_writes(1804);
        exchange(&mut worker, &mut peer, 1805);
        assert_eq!(peer.read(&survivor.flow().reversed(), 16, 1806).as_deref(), Some(&b"x"[..]));
        stack.workers = original;
        stack.shutdown().await;
    }
}

#[cfg(test)]
mod command_batch_cleanup_unwind_tests {
    use super::*;
    use std::pin::Pin;
    use std::process::Command;
    use std::task::{Wake, Waker};

    const CHILD_ENV: &str = "WENEED_COMMAND_CLEANUP_CHILD";
    const OUTER: u8 = 250;

    #[derive(Clone, Copy, Debug)]
    enum Mode { Shutdown, Settling, Stored, Handler, Outer }

    struct Task {
        id: u8,
        unwind: bool,
        order: Arc<Mutex<Vec<u8>>>,
    }

    impl Wake for Task {
        fn wake(self: Arc<Self>) {
            self.order.lock().unwrap().push(self.id);
            if self.unwind { std::panic::panic_any(self.id); }
        }
    }

    enum Waiting {
        Connect(Arc<StreamState>),
        Query(Option<oneshot::Receiver<usize>>),
    }

    // A separate test process keeps the original implementation's incomplete
    // cleanup from preventing the other named regression results from running.
    fn isolated(name: &str, body: impl FnOnce()) {
        let full = format!("sharded::command_batch_cleanup_unwind_tests::{name}");
        if std::env::var(CHILD_ENV).ok().as_deref() == Some(full.as_str()) {
            std::panic::set_hook(Box::new(|_| {}));
            eprintln!("COMMAND_CLEANUP_CHILD_ENTER {full}");
            body();
            eprintln!("COMMAND_CLEANUP_CHILD_DONE {full}");
            return;
        }
        let executable = std::env::current_exe().unwrap();
        let runner_name = if cfg!(all(target_os = "linux", target_env = "musl", target_arch = "x86")) {
            Some("CARGO_TARGET_I686_UNKNOWN_LINUX_MUSL_RUNNER")
        } else if cfg!(all(target_os = "linux", target_env = "musl", target_arch = "aarch64")) {
            Some("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER")
        } else {
            None
        };
        let mut child = match runner_name.and_then(std::env::var_os) {
            Some(runner) => {
                let mut command = Command::new(runner);
                command.arg(&executable);
                command
            }
            None => Command::new(&executable),
        };
        let output = child.args(["--exact", &full, "--test-threads=1", "--nocapture"])
            .env(CHILD_ENV, &full).env("RUST_BACKTRACE", "0").output().unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        let entered = stderr.contains(&format!("COMMAND_CLEANUP_CHILD_ENTER {full}"));
        assert!(entered, "local lifecycle child did not enter its fixture: {:?}", output.status);
        assert!(output.status.success(),
            "local lifecycle child did not complete: {:?}; fixture_entered={entered}", output.status);
        assert!(stderr.contains(&format!("COMMAND_CLEANUP_CHILD_DONE {full}")));
    }

    fn check_waiters(waiting: Vec<Waiting>) {
        for state in waiting {
            match state {
                Waiting::Connect(state) => {
                    assert!(matches!(state.poll_connect(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(ConnectError::WorkerStopped))));
                    assert!(!state.inner.is_poisoned());
                }
                Waiting::Query(Some(mut receiver)) => {
                    assert!(matches!(Pin::new(&mut receiver).poll(&mut Context::from_waker(Waker::noop())),
                        Poll::Ready(Err(_))));
                }
                Waiting::Query(None) => {}
            }
        }
    }

    fn scenario(mode: Mode, queries: &[bool], cancelled: &[bool], unwind: &[bool]) {
        let count = queries.len();
        assert_eq!(cancelled.len(), count);
        assert_eq!(unwind.len(), count);
        assert!((2..=12).contains(&count));
        let config = ShardConfig::default();
        let governor = MemoryGovernor::new(config.budget.max_total_memory_bytes);
        let (mut devices, _peers) = crate::MemoryPacketDevice::channels(1);
        let (commands, receiver) = mpsc::unbounded_channel();
        let mut worker = Some(Worker::new(0, config, devices.pop().unwrap(), receiver,
            &governor, None, Arc::new(vec![DeviceMtu::new(None)])));
        let local = IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 40_000);
        let remote = IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443);
        let order = Arc::new(Mutex::new(Vec::new()));
        if matches!(mode, Mode::Shutdown | Mode::Handler) {
            assert!(commands.send(ShardCommand::UdpSend {
                flow: FlowTuple::new(local, remote), payload: Bytes::from_static(b"x"),
                memory: governor.try_charge(128).unwrap(),
            }).is_ok());
        }
        let mut leader = if matches!(mode, Mode::Handler) {
            let (response, mut receiver) = oneshot::channel();
            let waker = Waker::from(Arc::new(Task { id: 0, unwind: true, order: order.clone() }));
            assert!(Pin::new(&mut receiver).poll(&mut Context::from_waker(&waker)).is_pending());
            assert!(commands.send(ShardCommand::QueryFlows { response }).is_ok());
            Some(receiver)
        } else {
            if matches!(mode, Mode::Shutdown | Mode::Settling) {
                assert!(commands.send(ShardCommand::Shutdown).is_ok());
            }
            None
        };
        let mut waiting = Vec::new();
        for index in 0..count {
            let id = u8::try_from(index + 1).unwrap();
            let waker = Waker::from(Arc::new(Task { id, unwind: unwind[index], order: order.clone() }));
            if queries[index] {
                let (response, mut receiver) = oneshot::channel();
                assert!(Pin::new(&mut receiver).poll(&mut Context::from_waker(&waker)).is_pending());
                assert!(commands.send(ShardCommand::QueryFlows { response }).is_ok());
                waiting.push(Waiting::Query(if cancelled[index] { drop(receiver); None } else { Some(receiver) }));
            } else {
                let state = Arc::new(StreamState::new(&governor));
                assert!(state.poll_connect(&mut Context::from_waker(&waker)).is_pending());
                assert!(commands.send(ShardCommand::Connect {
                    local: IpEndpoint::new(local.address, local.port + u16::from(id)), remote,
                    profile: None, completion: ConnectCompletion { state: Some(state.clone()) },
                    route: None, pending_memory: governor.try_charge(64 + index * 17).unwrap(),
                }).is_ok());
                if cancelled[index] { state.clear_connect_waiter(); }
                waiting.push(Waiting::Connect(state));
            }
        }
        if matches!(mode, Mode::Stored | Mode::Outer) {
            let worker = worker.as_mut().unwrap();
            while let Ok(command) = worker.commands.try_recv() { worker.command_batch.push(command); }
            assert_eq!(worker.command_batch.len(), count);
        }
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            match mode {
                Mode::Shutdown | Mode::Handler => {
                    let handled = worker.as_mut().unwrap().process_commands(
                        0, Instant::now(), &mut Context::from_waker(Waker::noop()), WORKER_COMMANDS_PER_PASS);
                    assert_eq!(handled, 2);
                }
                Mode::Settling => {
                    let worker = worker.as_mut().unwrap();
                    worker.running = false;
                    worker.commands.close();
                    let future = worker.settle_accepted_ingress(Instant::now());
                    assert!(std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())).is_ready());
                }
                Mode::Stored => worker.as_mut().unwrap().stop(),
                Mode::Outer => {
                    let _worker = worker.take().unwrap();
                    std::panic::panic_any(OUTER);
                }
            }
        }));
        let expected = match mode {
            Mode::Outer => Some(OUTER),
            Mode::Handler => Some(0),
            _ => (0..count).find(|&index| !cancelled[index] && unwind[index])
                .map(|index| u8::try_from(index + 1).unwrap()),
        };
        match expected {
            Some(id) => assert_eq!(*result.unwrap_err().downcast::<u8>().unwrap(), id),
            None => assert!(result.is_ok()),
        }
        let mut expected_order = Vec::new();
        if matches!(mode, Mode::Handler) { expected_order.push(0); }
        expected_order.extend((0..count).filter(|&index| !cancelled[index]).map(|index| u8::try_from(index + 1).unwrap()));
        assert_eq!(*order.lock().unwrap(), expected_order, "mode={mode:?}");
        if let Some(receiver) = leader.as_mut() { assert_eq!(receiver.try_recv(), Ok(0)); }
        check_waiters(waiting);
        drop(worker);
        assert_eq!(governor.used(), 0);
    }

    #[test]
    fn normal_command_tail_closes_every_waiter() {
        isolated("normal_command_tail_closes_every_waiter", || {
            for mode in [Mode::Shutdown, Mode::Settling, Mode::Stored] {
                scenario(mode, &[false, true, false, true], &[false, true, true, false], &[false; 4]);
            }
        });
    }

    #[test]
    fn datagram_batch_drop_finishes_each_connect_callback() {
        isolated("datagram_batch_drop_finishes_each_connect_callback", || {
            scenario(Mode::Shutdown, &[false; 3], &[false; 3], &[true; 3]);
        });
    }

    #[test]
    fn datagram_batch_drop_finishes_each_query_callback() {
        isolated("datagram_batch_drop_finishes_each_query_callback", || {
            scenario(Mode::Shutdown, &[true; 3], &[false; 3], &[true; 3]);
        });
    }

    #[test]
    fn settling_batch_drop_finishes_each_callback() {
        isolated("settling_batch_drop_finishes_each_callback", || {
            scenario(Mode::Settling, &[false, true, false], &[false; 3], &[true; 3]);
        });
    }

    #[test]
    fn stored_batch_cleanup_preserves_first_unwind() {
        isolated("stored_batch_cleanup_preserves_first_unwind", || {
            scenario(Mode::Stored, &[true, false, true], &[false; 3], &[true; 3]);
        });
    }

    #[test]
    fn command_tail_cleanup_preserves_outer_unwind() {
        isolated("command_tail_cleanup_preserves_outer_unwind", || {
            for mode in [Mode::Handler, Mode::Outer] {
                scenario(mode, &[false, true, false], &[false; 3], &[true; 3]);
            }
        });
    }

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = self.0;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ (value >> 31)
        }
    }

    #[test]
    fn seeded_command_cleanup_matches_waiters_and_budget() {
        isolated("seeded_command_cleanup_matches_waiters_and_budget", || {
            let seed = std::env::var("AUDIT_SEED").map_or(0x524f_554e_4439_4153_u64, |value| {
                u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap()
            });
            let mut rng = Rng(seed);
            for case in 0..32 {
                let count = 2 + usize::try_from(rng.next() % 11).unwrap();
                let mode = if case == 0 { Mode::Shutdown } else {
                    [Mode::Shutdown, Mode::Settling, Mode::Stored, Mode::Handler, Mode::Outer]
                        [usize::try_from(rng.next() % 5).unwrap()]
                };
                let queries: Vec<_> = (0..count).map(|_| rng.next() & 1 != 0).collect();
                let mut cancelled: Vec<_> = (0..count).map(|_| rng.next().is_multiple_of(3)).collect();
                let mut unwind: Vec<_> = (0..count).map(|_| rng.next() & 1 != 0).collect();
                if case == 0 {
                    cancelled[0] = false;
                    cancelled[1] = false;
                    unwind[0] = true;
                    unwind[1] = true;
                }
                scenario(mode, &queries, &cancelled, &unwind);
            }
        });
    }
}
