// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

use weneed_netstack_proto::budget::NetstackBudgetConfig;
use weneed_netstack_proto::engine::{NetstackShard, ShardConfig};
use weneed_netstack_proto::tcp::{FlowTuple, IpEndpoint};
use weneed_netstack_proto::wire::ip::{IpAddress, IpPacket};

#[test]
fn sparse_output_frames_have_identifiable_backing_at_the_driver_boundary() {
    for (family,src,dst) in [(4,IpAddress::V4([192,0,2,1]),IpAddress::V4([192,0,2,2])),
        (6,IpAddress::V6([0x21;16]),IpAddress::V6([0x22;16]))] {
        for kind in ["udp", "icmp"] {
            let mut shard=NetstackShard::new(ShardConfig { budget: NetstackBudgetConfig {
                max_total_memory_bytes: 65536, ..NetstackBudgetConfig::mobile()
            }, ..ShardConfig::default() });
            let mut kept=Vec::new();
            let mut charge=0;
            let mut visible=0;
            for round in 0..32 {
                let body=[round];
                if kind=="udp" {
                    assert!(shard.send_udp(FlowTuple::new(IpEndpoint::new(src,12001),IpEndpoint::new(dst,12002)),&body));
                } else {
                    assert!(shard.send_icmp(src,dst,if family==4 {8} else {128},0,[0,1,0,round],&body));
                }
                let (packet,_,lease)=shard.poll_outbound_for_device().unwrap();
                let lease=lease.unwrap();
                charge+=lease.reserved();
                visible+=packet.len();
                kept.push((packet,lease));
                // Represents the supported idle-maintenance boundary, including while the
                // driver holds a previously accepted or staged packet.
                shard.release_idle_packet_storage();
            }
            assert_eq!(shard.governor().used(),charge);
            let mut allocation=0;
            for (round,(packet,lease)) in kept.into_iter().enumerate() {
                assert!(packet.is_unique());
                let pointer=packet.as_ptr();
                let memory=Vec::<u8>::from(packet);
                assert_eq!(memory.as_ptr(), pointer, "same allocation, no copy");
                allocation+=memory.capacity();
                let ip=IpPacket::parse(&memory).unwrap();
                assert_eq!(ip.payload.last(),Some(&u8::try_from(round).unwrap()));
                drop(lease);
            }
            assert_eq!(shard.governor().used(),0);
            println!("OUTPUT family={family} kind={kind} frames=32 visible={visible} lease={charge} underlying_capacity={allocation} configured_normal_pool=65536");
            assert!(allocation >= visible && allocation <= charge, "retained pool capacity must fit the driver leases");
        }
    }
}
