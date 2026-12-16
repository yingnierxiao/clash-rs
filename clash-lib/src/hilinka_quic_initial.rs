//! QUIC 初始包识别，供 TUN UDP 入口区分代理 QUIC 与普通 UDP。

pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 1200 || payload[0] & 0xc0 != 0xc0 {
        return false;
    }
    let version = u32::from_be_bytes(payload[1..5].try_into().unwrap());
    let packet_type = (payload[0] >> 4) & 3;
    ((version == 1 || version == 0xff00001d) && packet_type == 0)
        || (version == 0x6b3343cf && packet_type == 1)
}

#[cfg(test)]
mod tests {
    use super::is_quic_initial;

    #[test]
    fn only_recognizes_initials_not_game_udp_or_short_quic_packets() {
        let mut packet = vec![0; 1200];
        packet[0] = 0xc0;
        packet[4] = 1;
        assert!(is_quic_initial(&packet));
        packet[1..5].copy_from_slice(&0xff00001d_u32.to_be_bytes());
        assert!(is_quic_initial(&packet));
        packet[0] = 0xe0;
        assert!(!is_quic_initial(&packet));
        packet[0] = 0xc0;
        assert!(!is_quic_initial(&packet[..1199]));
        assert!(!is_quic_initial(b"game datagram"));
    }
}
