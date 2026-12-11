// SPDX-FileCopyrightText: 2026 Cherry, autorepobot (Duhs), and xujiegb
// SPDX-License-Identifier: BSD-3-Clause

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use weneed_netstack_proto::budget::{MemoryGovernor, NetstackBudgetConfig};
    use weneed_netstack_proto::engine::CongestionAlgorithm;
    use weneed_netstack_proto::fingerprint::TcpFingerprintProfile;
    use weneed_netstack_proto::tcp::{recovery::RackTlp, FlowTuple, IpEndpoint, SeqNum, TcpFlow, TcpState, TcpTransmit};
    use weneed_netstack_proto::wire::ip::IpAddress;
    use weneed_netstack_proto::wire::transport::{TcpFlags, TcpSegment};

    #[test]
    fn reordered_delivery_refreshes_rack_rtt_without_regressing_reference() {
        let mut rack = RackTlp::default();
        assert!(!rack.note_acked(SeqNum(400), 30, 40, 0));
        assert_eq!(rack.rack_xmit_ms, Some(30));
        assert_eq!(rack.rack_end_seq, Some(SeqNum(400)));
        assert_eq!(rack.rack_rtt_ms, Some(10));
        assert!(rack.note_acked(SeqNum(300), 20, 45, 0));
        assert_eq!(rack.rack_xmit_ms, Some(30));
        assert_eq!(rack.rack_end_seq, Some(SeqNum(400)));
        assert_eq!(rack.rack_rtt_ms, Some(25));
    }

    fn drain(flow: &mut TcpFlow) -> Vec<TcpTransmit> {
        let mut out = Vec::new();
        flow.drain_transmits_into(&mut out);
        out
    }
    fn ack(flow: &TcpFlow) -> TcpSegment<'static> {
        TcpSegment { source_port: 443, destination_port: 18000,
            sequence: flow.next_acknowledgment().0, acknowledgment: flow.next_sequence().0,
            flags: TcpFlags::ACK, window: 32000, urgent_pointer: 0, options: &[], payload: &[] }
    }
    fn sack(left: SeqNum, right: SeqNum) -> [u8; 12] {
        let mut options = [0; 12];
        options[..2].copy_from_slice(&[5, 10]);
        options[2..6].copy_from_slice(&left.0.to_be_bytes());
        options[6..10].copy_from_slice(&right.0.to_be_bytes());
        options
    }
    fn connected() -> TcpFlow { connected_at(SeqNum(0), 0, 40) }

    fn connected_at(initial: SeqNum, origin: u64, handshake_rtt: u64) -> TcpFlow {
        let budget = NetstackBudgetConfig::desktop_server();
        let governor = MemoryGovernor::new(budget.max_total_memory_bytes);
        let tuple = FlowTuple::new(
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 1]), 18000),
            IpEndpoint::new(IpAddress::V4([192, 0, 2, 2]), 443));
        let mut flow = TcpFlow::new_active(tuple, TcpFingerprintProfile::default(), initial,
            budget, &governor, CongestionAlgorithm::Cubic, origin).unwrap();
        drain(&mut flow);
        let mut syn_ack = ack(&flow);
        syn_ack.sequence = 100;
        syn_ack.flags = TcpFlags::SYN.union(TcpFlags::ACK);
        syn_ack.options = &[2, 4, 5, 180, 4, 2, 0, 0];
        flow.on_segment(&syn_ack, origin + handshake_rtt).unwrap();
        assert_eq!(flow.state(), TcpState::Established);
        drain(&mut flow);
        assert_eq!(flow.reorder_window(), (handshake_rtt / 4).max(2));
        flow
    }

    #[test]
    fn earlier_original_ack_delays_pending_rack_repair() {
        let mut flow = connected();
        let start = flow.next_sequence();
        for now in [100, 101, 102] {
            flow.queue_send(Bytes::from(vec![0x5a; 100])).unwrap();
            flow.pump(now);
            let output = drain(&mut flow);
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].payload.len(), 100);
        }
        let options = sack(start.advance(200), start.advance(300));
        let mut selective = ack(&flow);
        selective.acknowledgment = start.0;
        selective.options = &options;
        flow.on_segment(&selective, 142).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 100);
        assert!(!flow.is_recovering());
        let mut cumulative = ack(&flow);
        cumulative.acknowledgment = start.advance(100).0;
        cumulative.options = &options;
        flow.on_segment(&cumulative, 145).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        assert_eq!(flow.reorder_window(), 10);
        assert!(!flow.is_recovering());
        println!("after reordered acknowledgment: {}", flow.diagnostic());
        flow.on_timer(151);
        let output = drain(&mut flow);
        println!("timer at 151ms returned {} packets; {}", output.len(), flow.diagnostic());
        assert!(output.iter().all(|packet| packet.payload.is_empty()),
            "the earlier original segment measured RTT45ms; the remaining packet sent at101ms plus reorder10ms is not lost before156ms");
    }

    fn send_three(flow: &mut TcpFlow) -> SeqNum {
        let start = flow.next_sequence();
        for now in [100, 101, 102] {
            flow.queue_send(Bytes::from(vec![0x5a; 100])).unwrap();
            flow.pump(now);
            let output = drain(flow);
            assert_eq!(output.len(), 1);
            assert_eq!(output[0].payload.len(), 100);
        }
        start
    }

    #[test]
    fn earlier_selective_ack_delays_pending_rack_repair() {
        let mut flow = connected();
        let start = send_three(&mut flow);
        let last = sack(start.advance(200), start.advance(300));
        let mut selective = ack(&flow);
        selective.acknowledgment = start.0;
        selective.options = &last;
        flow.on_segment(&selective, 142).unwrap();
        assert!(drain(&mut flow).is_empty());
        let combined = sack(start.advance(100), start.advance(300));
        selective.options = &combined;
        flow.on_segment(&selective, 146).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        assert_eq!(flow.reorder_window(), 10);
        println!("after reordered selective acknowledgment: {}", flow.diagnostic());
        flow.on_timer(150);
        let output = drain(&mut flow);
        assert!(output.iter().all(|packet| packet.payload.is_empty()),
            "new SACK RTT45ms moves remaining original deadline to155ms");
    }

    #[test]
    fn repeated_sack_is_not_a_new_rtt_sample() {
        let mut flow = connected();
        let start = send_three(&mut flow);
        let options = sack(start.advance(200), start.advance(300));
        let mut selective = ack(&flow);
        selective.acknowledgment = start.0;
        selective.options = &options;
        for now in [142, 143, 144] {
            flow.on_segment(&selective, now).unwrap();
            assert!(drain(&mut flow).is_empty());
            assert_eq!(flow.delivered_bytes(), 100);
            assert!(flow.diagnostic().contains("rack_rtt=Some(40)"));
            assert_eq!(flow.next_deadline(), Some(151));
        }
    }

    #[test]
    fn mixed_ack_uses_latest_valid_transmission_from_that_ack() {
        let mut flow = connected();
        let start = send_three(&mut flow);
        flow.on_timer(182);
        let probe = drain(&mut flow);
        assert_eq!(probe.len(), 1);
        assert_eq!(probe[0].sequence, start.advance(200));
        let options = sack(start.advance(200), start.advance(300));
        let mut mixed = ack(&flow);
        mixed.acknowledgment = start.advance(100).0;
        mixed.options = &options;
        flow.on_segment(&mixed, 222).unwrap();
        let repair = drain(&mut flow);
        assert!(flow.diagnostic().contains("rack_rtt=Some(40)"), "{}", flow.diagnostic());
        assert_eq!(repair.len(), 1, "the TLP sent at182 is newer than the cumulatively acknowledged original at100");
        assert_eq!(repair[0].sequence, start.advance(100));
    }

    #[test]
    fn cumulative_ack_order_does_not_replace_newest_retransmission_sample() {
        let mut flow = connected();
        let start = send_three(&mut flow);
        flow.on_timer(182);
        let probe = drain(&mut flow);
        assert_eq!(probe.len(), 1);
        assert_eq!(probe[0].sequence, start.advance(200));
        flow.on_timer(382);
        let timeout = drain(&mut flow);
        assert_eq!(timeout.len(), 1);
        assert_eq!(timeout[0].sequence, start);
        let final_ack = ack(&flow);
        flow.on_segment(&final_ack, 422).unwrap();
        assert_eq!(flow.earliest_unacked_sequence(), None);
        assert_eq!(flow.delivered_bytes(), 300);
        assert!(flow.diagnostic().contains("rack_rtt=Some(40)"), "{}", flow.diagnostic());
    }

    #[test]
    fn a_too_fast_retransmission_cannot_refresh_rack_timing() {
        let mut rack = RackTlp::default();
        rack.note_acked(SeqNum(400), 30, 40, 0);
        rack.note_acked(SeqNum(500), 50, 55, 1);
        assert_eq!(rack.rack_rtt_ms, Some(10));
        assert_eq!(rack.rack_xmit_ms, Some(30));
        assert_eq!(rack.rack_end_seq, Some(SeqNum(400)));
        rack.note_acked(SeqNum(500), 50, 70, 1);
        assert_eq!(rack.rack_rtt_ms, Some(20));
        assert_eq!(rack.rack_xmit_ms, Some(50));
    }

    fn after_timeout_tail_repair() -> (TcpFlow, SeqNum) {
        let mut flow = connected();
        let start = send_three(&mut flow);
        let tail = sack(start.advance(200), start.advance(300));
        let mut selective = ack(&flow);
        selective.acknowledgment = start.0;
        selective.options = &tail;
        flow.on_segment(&selective, 142).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 100);
        flow.on_timer(151);
        let first_repair = drain(&mut flow);
        assert_eq!(first_repair.len(), 2);
        assert_eq!(first_repair[0].sequence, start);
        assert_eq!(first_repair[1].sequence, start.advance(100));
        // Both repairs are lost, and the receiver discards its out-of-order tail.
        flow.on_timer(351);
        let timeout = drain(&mut flow);
        assert_eq!(timeout.len(), 1);
        assert_eq!(timeout[0].sequence, start);
        let mut first_ack = ack(&flow);
        first_ack.acknowledgment = start.advance(100).0;
        flow.on_segment(&first_ack, 391).unwrap();
        let next_repair = drain(&mut flow);
        assert_eq!(next_repair.len(), 2);
        assert_eq!(next_repair[0].sequence, start.advance(100));
        assert_eq!(next_repair[1].sequence, start.advance(200));
        assert_eq!(flow.delivered_bytes(), 200);
        (flow, start)
    }

    #[test]
    fn post_timeout_sack_refreshes_timing_without_double_delivery_credit() {
        let (mut flow, start) = after_timeout_tail_repair();
        let tail = sack(start.advance(200), start.advance(300));
        // Only the repaired tail arrives. It is a new confirmation after RTO,
        // but those application bytes were already credited before the timeout.
        let mut renewed = ack(&flow);
        renewed.acknowledgment = start.advance(100).0;
        renewed.options = &tail;
        flow.on_segment(&renewed, 431).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        println!("after post-timeout re-confirmation: {}", flow.diagnostic());
        assert_eq!(flow.next_deadline(), Some(441));
        flow.on_segment(&renewed, 432).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        assert_eq!(flow.next_deadline(), Some(441));
        flow.on_timer(441);
        let final_repair = drain(&mut flow);
        assert_eq!(final_repair.len(), 1, "the newly confirmed tail sent at391 must supply RACK timing without counting its payload twice");
        assert_eq!(final_repair[0].sequence, start.advance(100));
    }

    #[test]
    fn partial_post_timeout_sack_waits_for_complete_confirmation() {
        let (mut flow, start) = after_timeout_tail_repair();
        let first_half = sack(start.advance(200), start.advance(250));
        let last_half = sack(start.advance(250), start.advance(300));
        let mut renewed = ack(&flow);
        renewed.acknowledgment = start.advance(100).0;
        renewed.options = &first_half;
        flow.on_segment(&renewed, 431).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        assert_eq!(flow.next_deadline(), Some(791));
        renewed.options = &last_half;
        flow.on_segment(&renewed, 432).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.delivered_bytes(), 200);
        assert_eq!(flow.next_deadline(), Some(442));
        flow.on_segment(&renewed, 433).unwrap();
        assert!(drain(&mut flow).is_empty());
        assert_eq!(flow.next_deadline(), Some(442));
        flow.on_timer(441);
        assert!(drain(&mut flow).is_empty());
        flow.on_timer(442);
        let repair = drain(&mut flow);
        assert_eq!(repair.len(), 1);
        assert_eq!(repair[0].sequence, start.advance(100));
        assert_eq!(flow.delivered_bytes(), 200);
    }

    struct Random(u64);
    impl Random {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut value = self.0;
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ (value >> 31)
        }
        fn below(&mut self, ceiling: u64) -> u64 { self.next() % ceiling }
    }

    fn audit_seed() -> u64 {
        std::env::var("AUDIT_SEED").map_or(0xdec9_2026_aaba_a301, |raw| {
            let raw = raw.trim();
            raw.strip_prefix("0x").map_or_else(
                || raw.parse().expect("AUDIT_SEED must be u64"),
                |hex| u64::from_str_radix(hex, 16).expect("AUDIT_SEED must be hex u64"),
            )
        })
    }

    #[derive(Debug)]
    struct TimingCase {
        initial: SeqNum,
        origin: u64,
        rtt: u64,
        lengths: [usize; 3],
        ack_delay: u64,
    }
    impl TimingCase {
        fn send(&self, flow: &mut TcpFlow) -> (SeqNum, u64) {
            let start = flow.next_sequence();
            let base = self.origin + self.rtt + 60;
            let mut offset = 0;
            for (index, length) in self.lengths.into_iter().enumerate() {
                flow.queue_send(Bytes::from(vec![0x5a; length])).unwrap();
                flow.pump(base + u64::try_from(index).unwrap());
                let sent = drain(flow);
                assert_eq!(sent.len(), 1, "{self:?}");
                assert_eq!(sent[0].sequence, start.advance(offset), "{self:?}");
                assert_eq!(sent[0].payload.len(), length, "{self:?}");
                offset += length;
            }
            (start, base)
        }

        fn check_reordered_ack(&self, cumulative: bool) {
            let mut flow = connected_at(self.initial, self.origin, self.rtt);
            let (start, base) = self.send(&mut flow);
            let [first, middle, tail] = self.lengths;
            let tail_options = sack(start.advance(first + middle), start.advance(first + middle + tail));
            let mut selective = ack(&flow);
            selective.acknowledgment = start.0;
            selective.options = &tail_options;
            let tail_ack = base + 2 + self.rtt;
            flow.on_segment(&selective, tail_ack).unwrap();
            assert!(drain(&mut flow).is_empty(), "{self:?}");
            let combined = sack(start.advance(first), start.advance(first + middle + tail));
            if cumulative {
                selective.acknowledgment = start.advance(first).0;
            } else {
                selective.options = &combined;
            }
            flow.on_segment(&selective, tail_ack + self.ack_delay).unwrap();
            assert!(drain(&mut flow).is_empty(), "{self:?}");
            let reo = self.rtt / 4;
            let remaining_sent_at = base + u64::from(cumulative);
            let sample_sent_at = base + u64::from(!cumulative);
            let sample_rtt = tail_ack + self.ack_delay - sample_sent_at;
            let expected = remaining_sent_at + sample_rtt + reo;
            // The oracle uses the chosen transmission/arrival schedule, not the
            // implementation's diagnostics or RTT/deadline calculations.
            assert_eq!(flow.next_deadline(), Some(expected), "{self:?}, cumulative={cumulative}");
            let credited = if cumulative { first + tail } else { middle + tail };
            assert_eq!(flow.delivered_bytes(), u64::try_from(credited).unwrap(), "{self:?}");
            let window = flow.congestion_window();
            flow.on_timer(remaining_sent_at + self.rtt + reo);
            assert!(drain(&mut flow).is_empty(), "{self:?}, premature retransmission");
            assert!(!flow.is_recovering(), "{self:?}");
            assert_eq!(flow.congestion_window(), window, "{self:?}");
            flow.on_timer(expected);
            let repair = drain(&mut flow);
            assert_eq!(repair.len(), 1, "{self:?}");
            assert_eq!(repair[0].sequence, if cumulative { start.advance(first) } else { start }, "{self:?}");
            assert_eq!(repair[0].payload.len(), if cumulative { middle } else { first }, "{self:?}");
        }

        fn check_post_timeout_confirmation(&self) {
            let mut flow = connected_at(self.initial, self.origin, self.rtt);
            let (start, base) = self.send(&mut flow);
            let [first, middle, tail] = self.lengths;
            let tail_options = sack(start.advance(first + middle), start.advance(first + middle + tail));
            let mut selective = ack(&flow);
            selective.acknowledgment = start.0;
            selective.options = &tail_options;
            flow.on_segment(&selective, base + 2 + self.rtt).unwrap();
            assert!(drain(&mut flow).is_empty(), "{self:?}");
            let reo = self.rtt / 4;
            let first_repair_at = base + 1 + self.rtt + reo;
            flow.on_timer(first_repair_at);
            let repair = drain(&mut flow);
            assert_eq!(repair.len(), 2, "{self:?}");
            assert_eq!(repair[0].sequence, start, "{self:?}");
            assert_eq!(repair[1].sequence, start.advance(first), "{self:?}");
            let timeout_at = first_repair_at + 200;
            flow.on_timer(timeout_at);
            let timeout = drain(&mut flow);
            assert_eq!(timeout.len(), 1, "{self:?}");
            assert_eq!(timeout[0].sequence, start, "{self:?}");
            let head_ack_at = timeout_at + self.rtt;
            let mut first_ack = ack(&flow);
            first_ack.acknowledgment = start.advance(first).0;
            flow.on_segment(&first_ack, head_ack_at).unwrap();
            let repair = drain(&mut flow);
            assert_eq!(repair.len(), 2, "{self:?}");
            assert_eq!(repair[0].sequence, start.advance(first), "{self:?}");
            assert_eq!(repair[1].sequence, start.advance(first + middle), "{self:?}");
            selective.acknowledgment = start.advance(first).0;
            let tail_ack_at = head_ack_at + self.rtt;
            flow.on_segment(&selective, tail_ack_at).unwrap();
            assert!(drain(&mut flow).is_empty(), "{self:?}");
            let credited = u64::try_from(first + tail).unwrap();
            assert_eq!(flow.delivered_bytes(), credited, "{self:?}");
            assert_eq!(flow.next_deadline(), Some(tail_ack_at + reo), "{self:?}");
            // Repeating the same confirmation must not create a fresh sample.
            flow.on_segment(&selective, tail_ack_at + 1).unwrap();
            assert!(drain(&mut flow).is_empty(), "{self:?}");
            assert_eq!(flow.delivered_bytes(), credited, "{self:?}");
            assert_eq!(flow.next_deadline(), Some(tail_ack_at + reo), "{self:?}");
            flow.on_timer(tail_ack_at + reo);
            let repair = drain(&mut flow);
            assert_eq!(repair.len(), 1, "{self:?}");
            assert_eq!(repair[0].sequence, start.advance(first), "{self:?}");
            assert_eq!(repair[0].payload.len(), middle, "{self:?}");
            let final_ack = ack(&flow);
            flow.on_segment(&final_ack, tail_ack_at + reo + self.rtt).unwrap();
            assert_eq!(flow.delivered_bytes(), u64::try_from(first + middle + tail).unwrap(), "{self:?}");
            assert_eq!(flow.earliest_unacked_sequence(), None, "{self:?}");
        }
    }

    #[test]
    fn seeded_rack_delivery_timing_model() {
        let seed = audit_seed();
        let mut random = Random(seed ^ 0x5241_434b_7274_7437);
        for index in 0..32 {
            let lengths = std::array::from_fn(|_| usize::try_from(1 + random.below(600)).unwrap());
            let initial = if index % 2 == 0 {
                SeqNum(u32::MAX - u32::try_from(lengths[0] + lengths[1]).unwrap())
            } else {
                let bytes = random.next().to_le_bytes();
                SeqNum(u32::from_le_bytes(bytes[..4].try_into().unwrap()))
            };
            let origin = match index % 3 {
                0 => random.below(10_000),
                1 => u64::from(u32::MAX) - 100,
                _ => (1_u64 << 48) + random.below(10_000),
            };
            let rtt = 20 + random.below(41);
            let case = TimingCase { initial, origin, rtt, lengths, ack_delay: 1 + random.below(rtt / 4 - 3) };
            case.check_reordered_ack(true);
            case.check_reordered_ack(false);
            case.check_post_timeout_confirmation();
        }
    }
}
