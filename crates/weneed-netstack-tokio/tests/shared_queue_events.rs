#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use std::io::Result;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use bytes::Bytes;
use tokio::sync::Notify;
use weneed_netstack_proto::{IpEndpoint, ShardConfig};
use weneed_netstack_proto::wire::{IpAddress,ip::write_ipv4_fragment,transport::write_udp};
use weneed_netstack_tokio::{Packet,PacketBatch,PacketDevice,ShardedNetstack};

struct Queue {
    edge: Arc<Notify>,
    pending: Arc<Mutex<Option<Bytes>>>,
}
impl PacketDevice for Queue {
    fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(self.edge.clone()) }
    fn recv_batch(&mut self, out: &mut PacketBatch) -> Result<usize> {
        if out.remaining_capacity()!=0 && let Some(packet)=self.pending.lock().unwrap().take() {
            assert!(out.push(Packet::new(packet)));
            return Ok(1);
        }
        Ok(0)
    }
    fn send_batch(&mut self, out: &mut PacketBatch) -> Result<usize> { Ok(out.drain().count()) }
}
#[tokio::test(flavor="current_thread")]
async fn sparse_udp_on_either_queue_uses_single_shared_input_edge() {
    let mut stacks = Vec::new();
    let mut receivers = Vec::new();
    let mut inputs = Vec::new();
    let src = IpEndpoint::new(IpAddress::V4([192,0,2,1]),1234);
    let dst = IpEndpoint::new(IpAddress::V4([192,0,2,2]),4567);
    for n in 0..24u8 {
        let edge=Arc::new(Notify::new());
        let rings=[Arc::new(Mutex::new(None)),Arc::new(Mutex::new(None))];
        let devices=rings.iter().map(|r| Queue { edge:edge.clone(),pending:r.clone() }).collect();
        let stack=ShardedNetstack::from_devices(ShardConfig::default(),devices).unwrap();
        let chan=stack.bind_udp(dst).unwrap();
        receivers.push(tokio::spawn(async move {
            let (bytes,peer)=chan.recv_from().await.unwrap();
            assert_eq!(bytes.as_ref(),&[n]);
            assert_eq!(peer,src);
        }));
        let data=write_udp(src.address,dst.address,src.port,dst.port,&[n]).unwrap();
        let packet=write_ipv4_fragment([192,0,2,1],[192,0,2,2],1,17,0,false,&data).unwrap();
        inputs.push((edge,rings[usize::from(n % 2)].clone(),Bytes::from(packet)));
        stacks.push(stack);
    }
    for stack in &stacks { stack.flow_states().await.unwrap(); }
    for _ in 0..4 { tokio::task::yield_now().await; }
    for (edge,ring,packet) in inputs {
        *ring.lock().unwrap()=Some(packet);
        edge.notify_one();
    }
    let deadline=tokio::time::Instant::now()+Duration::from_secs(1);
    let mut completed=0;
    for task in &mut receivers {
        if let Ok(join)=tokio::time::timeout_at(deadline,task).await { join.unwrap(); completed+=1; }
    }
    println!("shared signal, separate RX queues: {completed}/{} sparse tagged packets delivered",stacks.len());
    for task in receivers { task.abort(); }
    for mut stack in stacks { stack.shutdown().await; assert_eq!(stack.budget_snapshot().unwrap().0,0); }
    assert_eq!(completed,24);
}

struct RearmingQueue {
    latest: Arc<Mutex<Option<Arc<Notify>>>>,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    pending: Arc<Mutex<Option<Bytes>>>,
}
impl PacketDevice for RearmingQueue {
    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let fresh=Arc::new(Notify::new());
        *self.latest.lock().unwrap()=Some(fresh.clone());
        Some(fresh)
    }
    fn recv_batch(&mut self,out:&mut PacketBatch)->Result<usize>{
        if out.remaining_capacity()!=0 && let Some(packet)=self.pending.lock().unwrap().take(){
            assert!(out.push(Packet::new(packet)));
            return Ok(1);
        }
        Ok(0)
    }
    fn send_batch(&mut self,out:&mut PacketBatch)->Result<usize>{Ok(out.drain().count())}
}

#[tokio::test(flavor="multi_thread",worker_threads=3)]
async fn changing_per_queue_sources_sleep_and_release_all_registrations() {
    use std::sync::atomic::{AtomicUsize,Ordering};
    let latest=std::array::from_fn::<_,2,_>(|_| Arc::new(Mutex::new(None)));
    let rings=std::array::from_fn::<_,2,_>(|_| Arc::new(Mutex::new(None)));
    let counts=std::array::from_fn::<_,2,_>(|_| Arc::new(AtomicUsize::new(0)));
    let devices=(0..2).map(|i| RearmingQueue{latest:latest[i].clone(),calls:counts[i].clone(), pending:rings[i].clone()}).collect();
    let mut stack=ShardedNetstack::from_devices(ShardConfig::default(),devices).unwrap();
    let dst=IpEndpoint::new(IpAddress::V4([192,0,2,2]),4567);
    let chan=stack.bind_udp(dst).unwrap();
    stack.flow_states().await.unwrap();
    for n in 0..12u8 {
        tokio::time::sleep(Duration::from_millis(10)).await;
        let i=usize::from(n%2);
        let udp=write_udp(IpAddress::V4([192,0,2,1]),dst.address,1234,dst.port,&[n]).unwrap();
        *rings[i].lock().unwrap()=Some(write_ipv4_fragment([192,0,2,1],[192,0,2,2],1,17,0,false,&udp).unwrap().into());
        latest[i].lock().unwrap().as_ref().unwrap().notify_one();
        let (body,_)=tokio::time::timeout(Duration::from_secs(1),chan.recv_from()).await.unwrap().unwrap();
        assert_eq!(body.as_ref(),&[n]);
    }
    let calls=counts.iter().map(|c|c.load(Ordering::Relaxed)).sum::<usize>();
    assert!(calls<160,"idle queues repeatedly rearmed their changing notifier: {calls}");
    drop(chan);
    stack.shutdown().await;
    for last in latest { assert_eq!(Arc::strong_count(last.lock().unwrap().as_ref().unwrap()),1); }
    println!("12 tagged UDP deliveries across 2 rearming adapters; RX notifier getter sampled {calls} times; no retained interest");
}

struct SwitchingQueue {
    source: Arc<Notify>,
    old: Arc<Notify>,
    other: bool,
    control: Arc<SwitchingControl>,
}
struct SwitchingControl {
    switch: std::sync::atomic::AtomicBool,
    state: Mutex<u8>,
    changed: std::sync::Condvar,
    pending: Mutex<Option<Bytes>>,
    frame: Bytes,
}
impl PacketDevice for SwitchingQueue {
    fn rx_notifier(&self) -> Option<Arc<Notify>> {
        if self.other { return Some(self.source.clone()); }
        if !self.control.switch.load(std::sync::atomic::Ordering::Acquire) { return Some(self.old.clone()); }
        let mut state=self.control.state.lock().unwrap();
        if *state==0 {
            // RX just returned empty on this worker. A different worker still owns the
            // sole waiter on the new signal and acknowledges consuming it before we return.
            *self.control.pending.lock().unwrap()=Some(self.control.frame.clone());
            *state=1;
            let source = self.source.clone();
            std::thread::spawn(move || source.notify_one()).join().unwrap();
            let (state,timeout)=self.control.changed.wait_timeout_while(state,Duration::from_secs(2),|s|*s==1).unwrap();
            assert!(!timeout.timed_out() && *state==2,"first worker did not observe the device event");
        }
        Some(self.source.clone())
    }
    fn recv_batch(&mut self,out:&mut PacketBatch)->Result<usize>{
        if self.other {
            let mut state=self.control.state.lock().unwrap();
            if *state==1 { *state=2; self.control.changed.notify_one(); }
        } else if out.remaining_capacity()!=0 && let Some(packet)=self.control.pending.lock().unwrap().take(){
            assert!(out.push(Packet::new(packet)));
            return Ok(1);
        }
        Ok(0)
    }
    fn send_batch(&mut self,out:&mut PacketBatch)->Result<usize>{Ok(out.drain().count())}
}

#[tokio::test(flavor="multi_thread",worker_threads=4)]
async fn registering_after_another_worker_took_the_only_edge_rechecks_the_ring() {
    use std::sync::atomic::{AtomicBool,Ordering};
    let shared=Arc::new(Notify::new());
    let old=Arc::new(Notify::new());
    let dst=IpEndpoint::new(IpAddress::V4([192,0,2,2]),4567);
    let udp=write_udp(IpAddress::V4([192,0,2,1]),dst.address,1234,dst.port,b"handoff").unwrap();
    let control=Arc::new(SwitchingControl{
        switch:AtomicBool::new(false), state:Mutex::new(0),changed:std::sync::Condvar::new(),
        pending:Mutex::new(None),frame:write_ipv4_fragment([192,0,2,1],[192,0,2,2],1,17,0,false,&udp).unwrap().into(),
    });
    let devices=[true,false].map(|other| SwitchingQueue{other,source:shared.clone(),old:old.clone(),control:control.clone()});
    let mut stack=ShardedNetstack::from_devices(ShardConfig::default(),Vec::from(devices)).unwrap();
    let chan=stack.bind_udp(dst).unwrap();
    stack.flow_states().await.unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    control.switch.store(true,Ordering::Release);
    old.notify_one();
    let (bytes,_)=tokio::time::timeout(Duration::from_secs(3),chan.recv_from()).await.unwrap().unwrap();
    assert_eq!(bytes.as_ref(),b"handoff");
    assert_eq!(*control.state.lock().unwrap(),2);
    drop(chan);
    stack.shutdown().await;
    assert_eq!(stack.budget_snapshot().unwrap().0,0);
    assert_eq!(Arc::strong_count(&shared),1);
    assert_eq!(Arc::strong_count(&old),1);
}

mod retiring_owner {
    use bytes::Bytes;
    use std::future::Future;
    use std::io::Result;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Wake, Waker};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use tokio::sync::Notify;
    use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
    use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint, TcpState};
    use weneed_netstack_proto::wire::{IpAddress, IpPacket, TcpFlags, TcpSegment};
    use weneed_netstack_proto::{NetstackShard, ShardConfig};
    use weneed_netstack_tokio::{MemoryPacketDevice, Packet, PacketBatch, PacketDevice, ShardedNetstack};

    type BeforeRead = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

    struct ReadHook {
        inner: MemoryPacketDevice,
        hook: BeforeRead,
    }
    impl PacketDevice for ReadHook {
        fn rx_notifier(&self) -> Option<Arc<Notify>> {
            self.inner.rx_notifier()
        }
        fn tx_notifier(&self) -> Option<Arc<Notify>> {
            self.inner.tx_notifier()
        }
        fn recv_batch(&mut self, b: &mut PacketBatch) -> Result<usize> {
            let n = self.inner.recv_batch(b)?;
            if n > 0 {
                let action = self.hook.lock().unwrap().take();
                if let Some(f) = action {
                    f();
                }
            }
            Ok(n)
        }
        fn send_batch(&mut self, b: &mut PacketBatch) -> Result<usize> {
            self.inner.send_batch(b)
        }
    }
    struct Marker {
        hit: AtomicBool,
        close: bool,
        peers: Arc<Mutex<Vec<MemoryPacketDevice>>>,
        server: Arc<ShardedNetstack>,
        charge: AtomicUsize,
    }
    impl Wake for Marker {
        fn wake(self: Arc<Self>) {
            self.charge.store(self.server.budget_snapshot().unwrap().0, Ordering::Release);
            // The ingress worker has already handed off every preceding TCP frame in this batch.
            if self.close {
                self.peers.lock().unwrap().clear();
            }
            self.hit.store(true, Ordering::Release);
        }
    }
    fn endpoint(last: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddress::V4([192, 0, 2, last]), port)
    }
    fn send_all(peer: &mut NetstackShard, wire: &mut MemoryPacketDevice) -> (usize, bool) {
        let mut b = PacketBatch::with_capacity(128);
        let mut tcp_bytes = 0;
        let mut fin = false;
        while let Some(raw) = peer.poll_outbound() {
            let ip = IpPacket::parse(&raw).unwrap();
            if ip.header.protocol == 6 {
                let tcp = TcpSegment::parse(ip.header.source, ip.header.destination, ip.payload, true).unwrap();
                tcp_bytes += tcp.payload.len();
                fin |= tcp.flags.contains(TcpFlags::FIN);
            }
            assert!(b.push(Packet::new(raw)));
        }
        let n = b.len();
        if n > 0 {
            assert_eq!(wire.send_batch(&mut b).unwrap(), n);
        }
        (tcp_bytes, fin)
    }

    #[tokio::test]
    async fn a_retiring_queue_delivers_previously_handed_off_tcp_data_and_fin() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut marker_only = 0;
            for (close, send_tail) in [(true, false), (false, true), (true, true)] {
                let (mut devices, mut peers) = MemoryPacketDevice::channels(2);
                let hook: BeforeRead = Arc::default();
                let cfg = ShardConfig { local_no_control: true, ..ShardConfig::default() };
                let mut peer = NetstackShard::new(cfg.clone());
                let stack = Arc::new(
                    ShardedNetstack::from_devices(
                        cfg,
                        vec![
                            ReadHook { inner: devices.remove(0), hook: Arc::default() },
                            ReadHook { inner: devices.remove(0), hook: hook.clone() },
                        ],
                    )
                    .unwrap(),
                );
                let profile = TcpFingerprintProfile::default();
                let src = endpoint(1, 48400);
                let dst = endpoint(2, 443);
                let mark = endpoint(2, 5300);
                let udp = Arc::new(stack.bind_udp(mark).unwrap());
                let listener = stack.listen(dst, profile).unwrap();
                let tcp = peer.connect(src, dst, profile, 0).unwrap();
                send_all(&mut peer, &mut peers[0]);
                while peer.flow_state(&tcp) != Some(TcpState::Established) {
                    let mut reply = PacketBatch::with_capacity(128);
                    peers[0].recv_batch(&mut reply).unwrap();
                    for packet in reply.drain() {
                        peer.handle_packet_bytes(packet.bytes, 1);
                    }
                    send_all(&mut peer, &mut peers[0]);
                    tokio::task::yield_now().await;
                }
                let mut stream = listener.accept().await.unwrap();
                let peers = Arc::new(Mutex::new(peers));
                let ready = Arc::new(Marker {
                    hit: false.into(),
                    close,
                    peers: peers.clone(),
                    server: stack.clone(),
                    charge: 0.into(),
                });
                let mut delivery = Box::pin(udp.recv_from());
                assert!(delivery.as_mut().poll(&mut Context::from_waker(&Waker::from(ready.clone()))).is_pending());
                let before = Arc::new(AtomicUsize::new(0));
                let tx = udp.clone();
                let ctl = stack.clone();
                let measured = before.clone();
                // The single-thread runtime cannot run the owner between this receive and the marker.
                // Ordinary queued writes place the handed-off frames beyond the first command pass.
                *hook.lock().unwrap() = Some(Box::new(move || {
                    let queue_zero_peer = (20000..20100)
                        .map(|port| endpoint(1, port))
                        .find(|&to| FlowTuple::new(mark, to).symmetric_hash().is_multiple_of(2))
                        .unwrap();
                    for _ in 0..96 {
                        tx.send_to(queue_zero_peer, Bytes::from_static(b"queued")).unwrap();
                    }
                    measured.store(ctl.budget_snapshot().unwrap().0, Ordering::Release);
                }));
                let body = b"TCP delivered by the second physical queue";
                if send_tail {
                    peer.send(&tcp, Bytes::from_static(body), 2).unwrap();
                    peer.close(&tcp, 3).unwrap();
                }
                assert!(peer.send_udp(FlowTuple::new(src, mark), b"processed"));
                assert_eq!(
                    send_all(&mut peer, &mut peers.lock().unwrap()[1]),
                    (if send_tail { body.len() } else { 0 }, send_tail)
                );
                while !ready.hit.load(Ordering::Acquire) {
                    tokio::task::yield_now().await;
                }
                assert_eq!(delivery.await.unwrap().0.as_ref(), b"processed");
                let mut observed = Vec::new();
                let result = stream.read_to_end(&mut observed).await;
                let charge = ready.charge.load(Ordering::Acquire) - before.load(Ordering::Acquire);
                eprintln!(
                    "close={close} send_tail={send_tail} publication_charge={charge} tcp_bytes={} result={result:?}",
                    observed.len()
                );
                if send_tail {
                    assert!(
                        charge > marker_only + body.len(),
                        "TCP frames were handed to the owner's mailbox before the marker"
                    );
                    assert_eq!(observed.as_slice(), body);
                    assert_eq!(result.unwrap(), body.len());
                } else {
                    marker_only = charge;
                    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);
                    assert_eq!(observed.as_slice(), b"");
                }
                drop((stream, ready, udp, listener));
                peers.lock().unwrap().clear();
                let mut stack = Arc::try_unwrap(stack).ok().unwrap();
                stack.shutdown().await;
            }
        })
        .await
        .unwrap();
    }
}
