#![forbid(unsafe_code)]
// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use std::io::{ErrorKind,Result};
use std::sync::{Arc,Mutex,atomic::{AtomicU16, Ordering}};
use std::time::Duration;
use tokio::sync::Notify;
use weneed_netstack_proto::{IpEndpoint,ShardConfig,wire::IpAddress};
use weneed_netstack_tokio::{PacketBatch,PacketDevice,ShardedNetstack};

struct Link {
    mtu: AtomicU16,
    sampled: AtomicU16,
    sampled_event: Notify,
    mtu_change: Mutex<Arc<Notify>>,
    readable: Arc<Notify>,
}
struct Interface(Arc<Link>);
impl PacketDevice for Interface {
    fn mtu(&self)->Option<u16> {
        let v=self.0.mtu.load(Ordering::Acquire);
        self.0.sampled.store(v,Ordering::Release);
        self.0.sampled_event.notify_one();
        Some(v)
    }
    fn mtu_notifier(&self)->Option<Arc<Notify>> {Some(self.0.mtu_change.lock().unwrap().clone())}
    fn rx_notifier(&self)->Option<Arc<Notify>> {Some(self.0.readable.clone())}
    fn recv_batch(&mut self,_:&mut PacketBatch)->Result<usize> {Ok(0)}
    fn send_batch(&mut self,packets:&mut PacketBatch)->Result<usize> {Ok(packets.drain().count())}
}
async fn observed(link:&Link,mtu:u16) -> bool {
    tokio::time::timeout(Duration::from_millis(500),async{
        while link.sampled.load(Ordering::Acquire)!=mtu { link.sampled_event.notified().await; }
    }).await.is_ok()
}
#[tokio::test]
async fn second_link_change_on_the_replacement_mtu_signal_is_observed_promptly() {
    let link=Arc::new(Link{mtu:1500.into(),sampled:0.into(),sampled_event:Notify::new(),mtu_change:Mutex::new(Arc::new(Notify::new())),readable:Arc::new(Notify::new())});
    let config=ShardConfig{fragment_oversized_udp:false,..ShardConfig::default()};
    let mut stack=ShardedNetstack::from_devices(config,vec![Interface(link.clone())]).unwrap();
    stack.active_flow_count().await.unwrap();
    let local=IpEndpoint::new(IpAddress::V4([192,0,2,10]),49000);
    let dst=IpEndpoint::new(IpAddress::V4([192,0,2,20]),5300);
    let body=Bytes::from(vec![0x28;1300]);
    stack.send_udp_from(local,dst,body.clone()).unwrap();

    // The interface publishes its successor wait handle, then wakes the old
    // subscription. The worker can resubscribe immediately on this old-handle wake.
    let new_edge=Arc::new(Notify::new());
    let old_edge=std::mem::replace(&mut *link.mtu_change.lock().unwrap(),new_edge.clone());
    link.mtu.store(1280,Ordering::Release);old_edge.notify_one();
    assert!(observed(&link,1280).await);
    stack.active_flow_count().await.unwrap();
    assert_eq!(stack.send_udp_from(local,dst,body.clone()).unwrap_err().kind(),ErrorKind::InvalidInput);
    link.mtu.store(1500,Ordering::Release);new_edge.notify_one();
    let seen=observed(&link,1500).await;
    let send=stack.send_udp_from(local,dst,body);
    println!("transition=1500/1280/1500 old_sampled=true replacement_sampled={seen} restored_udp={send:?}");
    stack.shutdown().await;
    assert!(seen && send.is_ok(),"restored interface signaled its current MTU handle");
}

struct BackloggedInterface {
    index: usize,
    mtu:AtomicU16,
    history:std::sync::atomic::AtomicU8,
    edge:Arc<Notify>,
    readable:Arc<Notify>,
    done:Option<tokio::sync::oneshot::Sender<u8>>,
    packet:Bytes,
}
impl PacketDevice for BackloggedInterface {
    fn mtu(&self)->Option<u16> {
        let size=self.mtu.load(Ordering::Acquire);
        if size==1280 {self.history.fetch_or(1,Ordering::AcqRel);}
        if size==1500 && self.history.load(Ordering::Acquire)&1!=0 {self.history.fetch_or(2,Ordering::AcqRel);}
        Some(size)
    }
    fn mtu_notifier(&self)->Option<Arc<Notify>> {Some(self.edge.clone())}
    fn rx_notifier(&self)->Option<Arc<Notify>> {Some(self.readable.clone())}
    fn recv_batch(&mut self,out:&mut PacketBatch)->Result<usize> {
        match self.index {
            16=>{
                self.mtu.store(1280,Ordering::Release);
                let old=std::mem::replace(&mut self.edge,Arc::new(Notify::new()));
                old.notify_one();
            }
            80=>{self.mtu.store(1500,Ordering::Release);self.edge.notify_one();}
            160=>{
                if let Some(tx)=self.done.take(){let _=tx.send(self.history.load(Ordering::Acquire));}
                return Ok(0);
            }
            _=>{}
        }
        self.index+=1;
        assert!(out.push(weneed_netstack_tokio::Packet::new(self.packet.clone())));
        Ok(1)
    }
    fn send_batch(&mut self,packets:&mut PacketBatch)->Result<usize> {Ok(packets.drain().count())}
}
#[tokio::test]
async fn continuous_ingress_observes_both_mtu_edges_before_going_idle() {
    use weneed_netstack_proto::wire::{ip::write_ipv4_fragment,transport::write_udp};
    let (src,dst)=([192,0,2,10],[198,51,100,5]);
    let udp=write_udp(IpAddress::V4(src),IpAddress::V4(dst),51820,53,b"one ordinary datagram").unwrap();
    let packet=Bytes::from(write_ipv4_fragment(src,dst,1,17,0,false,&udp).unwrap());
    let (tx,rx)=tokio::sync::oneshot::channel();
    let dev=BackloggedInterface{index:0,mtu:1500.into(),history:0.into(),edge:Arc::new(Notify::new()),readable:Arc::new(Notify::new()),done:Some(tx),packet};
    let mut stack=ShardedNetstack::from_devices(ShardConfig::default(), vec![dev]).unwrap();
    let flags=tokio::time::timeout(Duration::from_secs(2),rx).await.unwrap().unwrap();
    stack.shutdown().await;
    println!("active_ingress=160 first_MTU_observed={} restored_MTU_before_idle={}",flags&1!=0,flags&2!=0);
    assert_eq!(flags,3,"both link changes should be observed while ingress is active");
}

#[tokio::test(start_paused = true)]
async fn elapsed_poll_time_does_not_postpone_an_existing_worker_deadline() {
    use tokio::time::Instant;
    struct TimedDevice {
        polls: usize,
        rx: Arc<Notify>,
        snapshots: tokio::sync::mpsc::UnboundedSender<Instant>,
    }
    impl PacketDevice for TimedDevice {
        fn mtu(&self) -> Option<u16> {
            self.snapshots.send(Instant::now()).unwrap();
            Some(1500)
        }
        fn rx_notifier(&self) -> Option<Arc<Notify>> { Some(Arc::clone(&self.rx)) }
        fn recv_batch(&mut self, _: &mut PacketBatch) -> Result<usize> {
            self.polls += 1;
            if self.polls == 2 {
                // Queue registration causes an immediate I/O recheck. Model time passing
                // during that final empty poll, before the worker goes to sleep.
                let runtime = tokio::runtime::Handle::current();
                std::thread::scope(|scope| {
                    scope.spawn(|| runtime.block_on(tokio::time::advance(Duration::from_secs(2)))).join().unwrap();
                });
            }
            Ok(0)
        }
        fn send_batch(&mut self, _: &mut PacketBatch) -> Result<usize> { Ok(0) }
    }
    let (tx, mut snapshots) = tokio::sync::mpsc::unbounded_channel();
    let device = TimedDevice { polls: 0, rx: Arc::new(Notify::new()), snapshots: tx };
    let mut stack = ShardedNetstack::from_devices(ShardConfig::default(), vec![device]).unwrap();
    let initial = snapshots.recv().await.unwrap();
    let refresh = snapshots.recv().await.unwrap();
    stack.shutdown().await;
    assert_eq!(refresh.duration_since(initial), Duration::from_secs(5));
}
