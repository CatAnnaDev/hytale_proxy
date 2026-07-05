const CHAT_MESSAGE_ID: u32 = 211;

fn write_varint(out: &mut Vec<u8>, mut value: u32) {
    loop {
        if value & !0x7F == 0 {
            out.push(value as u8);
            return;
        }
        out.push(((value & 0x7F) | 0x80) as u8);
        value >>= 7;
    }
}

pub fn chat_frame(message: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(message.len() + 4);
    payload.push(0x01);
    write_varint(&mut payload, message.len() as u32);
    payload.extend_from_slice(message.as_bytes());
    let mut frame = Vec::with_capacity(8 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&CHAT_MESSAGE_ID.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

const CLIENT_MOVEMENT_ID: u32 = 108;
const MOVEMENT_PAYLOAD_LEN: usize = 155;
const ABS_POSITION_BIT: u8 = 0x04;
const ABS_X_OFFSET: usize = 31;

pub fn movement_frame(x: f64, y: f64, z: f64) -> Vec<u8> {
    let mut payload = vec![0u8; MOVEMENT_PAYLOAD_LEN];
    payload[0] = ABS_POSITION_BIT;
    payload[ABS_X_OFFSET..ABS_X_OFFSET + 8].copy_from_slice(&x.to_le_bytes());
    payload[ABS_X_OFFSET + 8..ABS_X_OFFSET + 16].copy_from_slice(&y.to_le_bytes());
    payload[ABS_X_OFFSET + 16..ABS_X_OFFSET + 24].copy_from_slice(&z.to_le_bytes());
    let mut frame = Vec::with_capacity(8 + MOVEMENT_PAYLOAD_LEN);
    frame.extend_from_slice(&(MOVEMENT_PAYLOAD_LEN as u32).to_le_bytes());
    frame.extend_from_slice(&CLIENT_MOVEMENT_ID.to_le_bytes());
    frame.extend_from_slice(&payload);
    frame
}

pub fn parse_abs_pos(payload: &[u8]) -> Option<[f64; 3]> {
    if payload.len() < MOVEMENT_PAYLOAD_LEN || payload[0] & ABS_POSITION_BIT == 0 {
        return None;
    }
    let rd = |o: usize| f64::from_le_bytes(payload[o..o + 8].try_into().unwrap());
    Some([rd(ABS_X_OFFSET), rd(ABS_X_OFFSET + 8), rd(ABS_X_OFFSET + 16)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn movement_frame_roundtrip() {
        let frame = movement_frame(10000.0, 64.0, -2048.5);
        let id = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        let len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
        assert_eq!(id, CLIENT_MOVEMENT_ID);
        assert_eq!(len, MOVEMENT_PAYLOAD_LEN);
        let payload = &frame[8..];
        assert_eq!(payload.len(), MOVEMENT_PAYLOAD_LEN);
        assert_eq!(payload[0], ABS_POSITION_BIT);
        assert_eq!(parse_abs_pos(payload), Some([10000.0, 64.0, -2048.5]));
    }

    #[test]
    fn chat_frame_layout() {
        let frame = chat_frame("/op FelineCraft");
        let len = u32::from_le_bytes(frame[0..4].try_into().unwrap()) as usize;
        let id = u32::from_le_bytes(frame[4..8].try_into().unwrap());
        assert_eq!(id, CHAT_MESSAGE_ID);
        assert_eq!(len, frame.len() - 8);
        let payload = &frame[8..];
        assert_eq!(payload[0], 0x01);
        assert_eq!(payload[1] as usize, "/op FelineCraft".len());
        assert_eq!(&payload[2..], b"/op FelineCraft");
    }
}
