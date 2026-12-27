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

const CLIENT_PLACE_BLOCK_ID: u32 = 117;
const MOUSE_INTERACTION_ID: u32 = 111;

fn frame(id: u32, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(8 + payload.len());
    f.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    f.extend_from_slice(&id.to_le_bytes());
    f.extend_from_slice(payload);
    f
}

pub fn place_block_frame(x: i32, y: i32, z: i32, block_id: i32) -> Vec<u8> {
    let mut p = vec![0u8; 23];
    p[0] = 0x03;
    p[1..5].copy_from_slice(&x.to_le_bytes());
    p[5..9].copy_from_slice(&y.to_le_bytes());
    p[9..13].copy_from_slice(&z.to_le_bytes());
    p[16..20].copy_from_slice(&block_id.to_le_bytes());
    p[20] = 1;
    p[22] = 1;
    frame(CLIENT_PLACE_BLOCK_ID, &p)
}

pub fn mouse_interaction_frame(
    x: i32,
    y: i32,
    z: i32,
    active_slot: i32,
    timestamp_ms: i64,
    pressed: bool,
) -> Vec<u8> {
    let mut p = vec![0u8; 52];
    p[0] = 0x03;
    p[1..9].copy_from_slice(&timestamp_ms.to_le_bytes());
    p[9..13].copy_from_slice(&active_slot.to_le_bytes());
    p[22] = if pressed { 0 } else { 1 };
    p[23] = 1;
    p[24] = 0x01;
    p[25..29].copy_from_slice(&(-1i32).to_le_bytes());
    p[29..33].copy_from_slice(&x.to_le_bytes());
    p[33..37].copy_from_slice(&y.to_le_bytes());
    p[37..41].copy_from_slice(&z.to_le_bytes());
    p[44..48].copy_from_slice(&(-1i32).to_le_bytes());
    p[48..52].copy_from_slice(&(-1i32).to_le_bytes());
    frame(MOUSE_INTERACTION_ID, &p)
}

pub fn parse_chat(payload: &[u8]) -> Option<String> {
    if payload.first().copied()? & 0x01 == 0 {
        return None;
    }
    let mut pos = 1usize;
    let mut len = 0u32;
    let mut shift = 0;
    loop {
        let b = *payload.get(pos)?;
        pos += 1;
        len |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift >= 32 {
            return None;
        }
    }
    let end = pos.checked_add(len as usize)?;
    let bytes = payload.get(pos..end)?;
    String::from_utf8(bytes.to_vec()).ok()
}

pub fn parse_active_slot(payload: &[u8]) -> Option<i32> {
    payload
        .get(0..4)
        .map(|b| i32::from_le_bytes(b.try_into().unwrap()))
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
