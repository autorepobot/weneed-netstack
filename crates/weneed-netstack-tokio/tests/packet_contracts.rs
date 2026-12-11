// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use bytes::Bytes;
use std::time::Duration;
use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard,ShardConfig};
use weneed_netstack_proto::tcp::IpEndpoint;
use weneed_netstack_proto::wire::ip::{IpAddress, IpHeader, IpPacket, write_ip_packet};
use weneed_netstack_proto::wire::transport::{UdpDatagram,write_udp};
use weneed_netstack_tokio::{Packet,PacketBatch,PacketDevice,MemoryPacketDevice,OffloadMeta,ShardedNetstack};
fn v4(x:u8)->IpAddress {IpAddress::V4([192,0,2,x])}
fn header(src:IpAddress,dst:IpAddress,protocol:u8)->IpHeader{
    IpHeader{source:src,destination:dst,protocol,hop_limit:64,traffic_class:0,identification:0,dont_fragment:false,flow_label:0}
}
fn udp(port:u16,b:u8)->Bytes{
    let h=header(v4(1),v4(2),17);
    write_ip_packet(&h,&write_udp(h.source,h.destination,port,6002,&[b]).unwrap()).unwrap().into()
}

#[test]
fn valid_termination_and_unhandled_ip_are_accounted_separately_from_corruption() {
    let mut shard=NetstackShard::new(ShardConfig::default());
    let v6src=IpAddress::V6([0x21;16]); let v6dst=IpAddress::V6([0x22;16]);
    let h=header(v6src,v6dst,59);
    let empty=write_ip_packet(&h,&[]).unwrap();
    let with_padding=write_ip_packet(&h,&[0x33;8]).unwrap();
    let mut extended=h; extended.protocol=60;
    let inside_options=write_ip_packet(&extended,&[59,0,1,4,0,0,0,0]).unwrap();
    // Unimplemented but well-formed IPv4-in-IPv4 carrying the same local UDP.
    let tunnel=write_ip_packet(&header(v4(3),v4(4),4),&udp(5001,9)).unwrap();
    for (name,raw) in [("v6_none",empty),("v6_none_trailing",with_padding),("v6_options_none",inside_options),("v4_in_v4",tunnel)] {
        let parsed=IpPacket::parse(&raw).unwrap();
        let start=shard.metrics_snapshot();
        shard.handle_packet(&raw,0);
        let end=shard.metrics_snapshot();
        let event=shard.poll_event().is_some();
        assert_eq!(end.packets_rx,start.packets_rx+1); assert!(!event);
        println!("IP_ACCOUNT {name} protocol={} bytes={} malformed_delta={} resource_delta={} app_event={event}",parsed.header.protocol,raw.len(),end.malformed_dropped-start.malformed_dropped,end.resource_dropped-start.resource_dropped);
        assert_eq!((end.malformed_dropped,end.resource_dropped),(start.malformed_dropped,start.resource_dropped));
    }
}

#[tokio::test(flavor="current_thread")]
async fn offload_metadata_default_and_omitted_are_compared_on_identical_udp_frames() {
    let (dev,mut peers)=MemoryPacketDevice::channels(1);
    let mut stack=ShardedNetstack::from_devices(ShardConfig::default(),dev).unwrap();
    let rx=stack.bind_udp(IpEndpoint::new(v4(2),6002)).unwrap();
    let mut tx=peers.pop().unwrap();
    let mut batch=PacketBatch::with_capacity(3);
    for (i,marks) in [None,Some(OffloadMeta::default()),None].into_iter().enumerate(){
        assert!(batch.push(Packet{bytes:udp(5001,u8::try_from(i).unwrap()),offload:marks}));
    }
    assert_eq!(tx.send_batch(&mut batch).unwrap(),3);
    let mut tags=Vec::new();
    while let Ok(Ok((packet,_)))=tokio::time::timeout(Duration::from_millis(150),rx.recv_from()).await {tags.push(packet[0]);}
    println!("METADATA expected_plain=0 explicit_no_gso_no_gro=1 plain_barrier=2 received={tags:?}");
    assert_eq!(tags, [0, 1, 2]);
    stack.shutdown().await;
}

#[tokio::test(flavor="current_thread")]
async fn source_port_zero_metadata_has_no_automatic_reply_destination() {
    let (dev,mut peers)=MemoryPacketDevice::channels(1);
    let mut stack=ShardedNetstack::from_devices(ShardConfig::default(),dev).unwrap();
    let rx=stack.bind_udp(IpEndpoint::new(v4(2),6002)).unwrap();
    let mut tx=peers.pop().unwrap();
    let mut batch=PacketBatch::with_capacity(6);
    for (i,port) in [0u16,0,0,5050,5050,5050].into_iter().enumerate(){assert!(batch.push(Packet::new(udp(port,u8::try_from(i).unwrap()))));}
    assert_eq!(tx.send_batch(&mut batch).unwrap(),6);
    for i in 0..6 {
        let result=match i%3{
            0=>{let(b,r)=tokio::time::timeout(Duration::from_secs(2),rx.recv_with_reply()).await.unwrap().unwrap(); assert_eq!(b[0],i);r.send(b)}
            1=>{let(b,m)=tokio::time::timeout(Duration::from_secs(2),rx.recv_with_meta()).await.unwrap().unwrap();assert_eq!(b[0],i);rx.reply(m,b)}
            _=>{let(b,m)=tokio::time::timeout(Duration::from_secs(2),rx.recv_with_meta()).await.unwrap().unwrap();assert_eq!(b[0],i);rx.reply_batch([(m,b)]).map(|_|())}
        };
        println!("AUTO_REPLY case={i} source={} result={:?}",if i<3 {0}else{5050},result.as_ref().err().map(std::io::Error::kind));
        if i>=3 { result.unwrap(); } else { assert_eq!(result.unwrap_err().kind(),std::io::ErrorKind::InvalidInput); }
    }
    let ready = tx.rx_notifier().unwrap();
    let mut seen=Vec::new();
    loop{
        while tx.recv_batch(&mut batch).unwrap()>0{
            for p in batch.drain(){let ip=IpPacket::parse(&p.bytes).unwrap(); let d=UdpDatagram::parse(ip.header.source,ip.header.destination,ip.payload,true).unwrap(); seen.push((d.payload[0],d.destination_port));}
        }
        if seen.iter().any(|p|p.0==5){break;}
        tokio::time::timeout(Duration::from_secs(2),ready.notified()).await.unwrap();
    }
    println!("AUTO_REPLY_WIRE {seen:?}");
    assert_eq!(seen,[(3,5050),(4,5050),(5,5050)]);
    stack.shutdown().await;
}

#[tokio::test(flavor="current_thread")]
async fn sparse_packets_retained_by_the_normal_memory_device_after_six_idle_intervals(){
    let(dev,mut peers)=MemoryPacketDevice::channels(1);
    let mut stack=ShardedNetstack::from_devices(ShardConfig{budget:NetstackBudgetConfig{max_total_memory_bytes:65536,..NetstackBudgetConfig::mobile()},..ShardConfig::default()},dev).unwrap();
    let mut other=peers.pop().unwrap();
    let ready=other.rx_notifier().unwrap();
    for i in 0..6u8{
        stack.send_icmp_from(v4(1),v4(2),8,0,[0,0,0,i],Bytes::copy_from_slice(&[i])).unwrap();
        tokio::time::timeout(Duration::from_secs(2),ready.notified()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(320)).await;
    }
    let mut batch=PacketBatch::with_capacity(6);
    assert_eq!(other.recv_batch(&mut batch).unwrap(),6);
    let mut capacity=0;let mut length=0;
    for (i,p) in batch.drain().enumerate(){
        assert!(p.bytes.is_unique()); let before=p.bytes.as_ptr();
        let buf=Vec::<u8>::from(p.bytes);
        assert_eq!(before,buf.as_ptr());assert_eq!(buf.last(),Some(&u8::try_from(i).unwrap()));
        length+=buf.len();capacity+=buf.capacity();
    }
    println!("NORMAL_DEVICE sparse_mobile_icmp frames=6 ip_bytes={length} independently_owned_capacity={capacity}");
    assert_eq!(capacity,length);
    stack.shutdown().await;
}
