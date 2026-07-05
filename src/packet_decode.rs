use std::collections::BTreeMap;
use std::path::PathBuf;

use serde_json::{json, Value};

use hytale_client::packets::{
    AddToServerPlayerList, Asset, AssetInitialize, AuthGrant, EntityUpdates, FormattedMessage,
    JoinWorld, ParamValue, Ping, RemoveFromServerPlayerList, ServerAuthToken, ServerDisconnect,
    ServerInfo, ServerMessage, ServerTags, UpdateServerPlayerList, UpdateServerPlayerListPing,
    parse_formatted_message_id,
};
use hytale_client::registry::PacketInfo;

pub fn override_decode(id: u32, payload: &[u8]) -> Option<Value> {
    match id {
        217 => Some(json!({ "_packet": "CustomHud", "fields": extract_strings(payload) })),
        210 => Some(json!({ "_packet": "ServerMessage", "strings": extract_strings(payload) })),
        238 => Some(json!({ "_packet": "CommandTreeSync", "nodes": extract_strings(payload) })),
        239 => Some(json!({ "_packet": "ArgValuesRequest", "strings": extract_strings(payload) })),
        247 => Some(json!({ "_packet": "ArgValuesResponse", "strings": extract_strings(payload) })),
        _ => None,
    }
}

fn extract_strings(payload: &[u8]) -> Vec<Value> {
    let mut fields: Vec<Value> = Vec::new();
    let mut i = 0usize;
    while i < payload.len() {
        if let Some((len, adv)) = read_varint_opt(payload, i) {
            let start = i + adv;
            let end = start.saturating_add(len as usize);
            if (2..=65536).contains(&len) && end <= payload.len() && printable_ratio(&payload[start..end]) > 0.9 {
                let raw = String::from_utf8_lossy(&payload[start..end]).into_owned();
                let val = serde_json::from_str::<Value>(raw.trim()).unwrap_or(Value::String(raw));
                fields.push(val);
                i = end;
                continue;
            }
        }
        i += 1;
    }
    fields
}

fn read_varint_opt(p: &[u8], pos: usize) -> Option<(u32, usize)> {
    let mut result: u32 = 0;
    let mut consumed = 0usize;
    for shift in (0..32).step_by(7) {
        let b = *p.get(pos + consumed)?;
        consumed += 1;
        result |= ((b & 0x7f) as u32) << shift;
        if b & 0x80 == 0 {
            return Some((result, consumed));
        }
    }
    None
}

fn printable_ratio(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let ok = bytes
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\t' || (0x20..=0x7e).contains(&b))
        .count();
    ok as f32 / bytes.len() as f32
}

pub fn decode_to_json(info: PacketInfo, payload: &[u8]) -> Option<Value> {
    match info.id {
        0 => Some(simple_blob(payload, "Connect (client→server, raw)")),
        1 => Some(json!({
            "reason": payload.first().copied(),
            "disconnect_type": payload.get(1).copied(),
        })),
        2 => ServerDisconnect::parse(payload).ok().map(|d| {
            json!({
                "kind": format!("{:?}", d.kind),
                "reason_render": d.reason_raw.as_deref().and_then(FormattedMessage::parse).map(|m| m.render()),
                "reason_id": d.reason_raw.as_deref().and_then(parse_formatted_message_id),
            })
        }),
        3 => Ping::parse(payload).ok().map(|p| {
            json!({
                "id": p.id,
                "time": p.time.map(|t| json!({ "seconds": t.seconds, "nanos": t.nanos })),
            })
        }),
        4 => decode_pong(payload),
        11 => AuthGrant::parse(payload).ok().map(|g| {
            json!({
                "authorization_grant": g.authorization_grant.as_deref().map(jwt_summary_or_str),
                "server_identity_token": g.server_identity_token.as_deref().map(jwt_summary_or_str),
            })
        }),
        13 => ServerAuthToken::parse(payload).ok().map(|t| {
            json!({
                "server_access_token": t.server_access_token.as_deref().map(jwt_summary_or_str),
                "password_challenge_len": t.password_challenge.as_ref().map(|c| c.len()),
            })
        }),
        14 => Some(json!({ "note": "ConnectAccept (server→client)", "len": payload.len() })),

        20 => Some(json!({ "note": "WorldSettings — large compressed blob, see .bin", "len": payload.len() })),
        21 => decode_world_load_progress(payload),
        22 => Some(json!({ "note": "WorldLoadFinished" })),
        24 => AssetInitialize::parse(payload).ok().map(|a| {
            json!({
                "size": a.size,
                "asset": { "hash": a.asset.hash, "name": a.asset.name },
            })
        }),
        25 => decode_asset_part(payload),
        26 => Some(json!({ "note": "AssetFinalize" })),
        29 => Some(json!({ "update_rate_hz": read_f32(payload, 0) })),
        30 => Some(json!({ "time_dilation": read_f32(payload, 0) })),
        32 => Some(json!({ "view_radius": read_i32(payload, 0) })),
        34 => ServerTags::parse(payload).ok().map(|t| {
            json!({ "tags": t.tags })
        }),

        100 => Some(json!({ "client_id": read_i32(payload, 0) })),
        101 => Some(json!({ "game_mode": payload.first().copied() })),
        102 => Some(json!({ "movement_states_lo": payload.first().copied(), "movement_states_hi": payload.get(1).copied() })),
        104 => JoinWorld::parse(payload).ok().map(|j| {
            json!({
                "clear_world": j.clear_world,
                "fade_in_out": j.fade_in_out,
                "world_uuid": j.world_uuid.to_string(),
            })
        }),
        135 => Some(json!({
            "chunk_x": read_i32(payload, 0),
            "chunk_z": read_i32(payload, 4),
        })),
        140 => decode_server_set_block(payload),
        144 => decode_block_damage(payload),
        146 => decode_update_time(payload),
        149 => decode_update_weather(payload),
        161 => EntityUpdates::parse(payload).ok().map(entity_updates_json),
        103 => Some(json!({ "block_placement_override": payload.first().copied() })),
        109 => decode_client_teleport(payload),
        113 => Some(json!({ "event_index": read_i32(payload, 0) })),
        118 => Some(json!({ "memories_feature_status": payload.first().copied() })),
        131 => decode_set_chunk(payload),
        132 => decode_chunk_subset(payload, "heightmap"),
        133 => decode_chunk_subset(payload, "tintmap"),
        134 => decode_chunk_subset(payload, "environments"),
        136 => decode_chunk_subset(payload, "fluids"),
        141 => decode_server_set_blocks(payload),
        142 => decode_server_set_fluid(payload),
        143 => decode_server_set_blocks(payload),
        145 => decode_update_time_settings(payload),
        151 => Some(json!({ "music_id": read_i32(payload, 0) })),
        152 => decode_spawn_particle_system(payload),
        153 => decode_spawn_block_particle_system(payload),
        162 => decode_play_animation(payload),
        163 => decode_velocity_change(payload, "ChangeVelocity"),
        164 => decode_velocity_change(payload, "ApplyKnockback"),
        166 => decode_mount_movement(payload),
        167 => decode_play_emote(payload),
        170 => Some(json!({
            "note": "UpdatePlayerInventory (compressed map of slot→ItemStack)",
            "decompressed_len": payload.len(),
        })),
        177 => Some(json!({
            "inventory_section_id": read_i32(payload, 0),
            "active_slot": read_i32(payload, 4),
        })),
        27 => decode_remove_assets(payload),
        28 => Some(json!({ "note": "RequestCommonAssetsRebuild" })),
        31 => Some(json!({
            "note": "UpdateFeatures (Map<ClientFeature,Boolean>)",
            "len": payload.len(),
        })),

        16 => Some(json!({ "note": "PasswordAccepted" })),
        17 => Some(json!({
            "attempts_remaining": read_i32(payload, 1),
            "challenge_present": payload.first().copied().unwrap_or(0) & 1 != 0,
        })),
        18 => Some(json!({ "note": "ClientReferral", "len": payload.len(), "null_bits": payload.first().copied() })),

        110 => Some(json!({
            "note": "UpdateMovementSettings (250+ bytes — full MovementSettings struct)",
            "len": payload.len(),
        })),
        112 => decode_damage_info(payload),
        114 => decode_display_debug(payload),
        115 => Some(json!({ "note": "ClearDebugShapes" })),
        116 => decode_sync_player_preferences(payload),
        117 => decode_client_place_block(payload),
        119 => Some(json!({ "note": "RemoveMapMarker", "null_bits": payload.first().copied() })),

        147 => decode_editor_time_override(payload),
        148 => Some(json!({ "note": "ClearEditorTimeOverride" })),
        150 => Some(json!({ "weather_index": read_i32(payload, 0) })),
        154 => decode_play_sound_2d(payload),
        155 => decode_play_sound_3d(payload),
        156 => decode_play_sound_entity(payload),
        157 => decode_update_sleep_state(payload),
        158 => Some(json!({ "paused": payload.first().copied().map(|b| b != 0) })),
        159 => Some(json!({ "server_paused": payload.first().copied().map(|b| b != 0) })),
        160 => Some(json!({ "entity_seed": read_i32(payload, 0) })),
        165 => Some(json!({
            "entity_id": read_i32(payload, 0),
            "model_particle_idx": payload.get(4).copied(),
        })),

        171 => Some(json!({ "creative_item_id": read_i32(payload, 0), "count": read_i32(payload, 4), "tail": payload.get(8).copied() })),
        172 => Some(json!({ "note": "DropCreativeItem" })),
        173 => Some(json!({ "note": "SmartGiveCreativeItem", "len": payload.len() })),
        174 => Some(json!({ "stack_id": read_i32(payload, 0), "count": read_i32(payload, 4), "tail_i32": read_i32(payload, 8) })),
        175 => Some(json!({
            "from_section": read_i32(payload, 0),
            "from_slot": read_i32(payload, 4),
            "to_section": read_i32(payload, 8),
            "to_slot": read_i32(payload, 12),
            "count_or_flags": read_i32(payload, 16),
        })),
        176 => Some(json!({ "note": "SmartMoveItemStack", "head_i32": (0..3).map(|i| read_i32(payload, i*4)).collect::<Vec<_>>() })),
        178 => Some(json!({ "block_set": payload.first().copied() })),
        179 => Some(json!({ "action_type": payload.first().copied(), "extra_i32": read_i32(payload, 1) })),

        200 => Some(json!({ "note": "OpenWindow", "head_i32": read_i32(payload, 1) })),
        201 => Some(json!({ "note": "UpdateWindow", "len": payload.len() })),
        202 => Some(json!({ "window_id": read_i32(payload, 0) })),
        203 => Some(json!({ "window_id": read_i32(payload, 0), "len": payload.len() })),
        204 => Some(json!({ "note": "ClientOpenWindow", "len": payload.len() })),
        212 => Some(json!({
            "note": "Notification",
            "type_byte": payload.get(1).copied(),
            "null_bits": payload.first().copied(),
        })),
        213 => Some(json!({ "note": "KillFeedMessage", "len": payload.len() })),
        214 => Some(json!({
            "note": "ShowEventTitle",
            "duration_secs": read_f32(payload, 1),
            "fade_in_secs": read_f32(payload, 5),
            "fade_out_secs": read_f32(payload, 9),
        })),
        215 => Some(json!({ "note": "HideEventTitle", "transition_secs": read_f32(payload, 0) })),
        216 => Some(json!({ "page_index": payload.first().copied() })),
        217 => Some(json!({ "note": "CustomHud", "len": payload.len() })),
        218 => Some(json!({ "note": "CustomPage", "page_id": read_i32(payload, 0) })),
        219 => Some(json!({ "note": "CustomPageEvent", "len": payload.len() })),
        222 => Some(json!({ "note": "EditorBlocksChange", "len": payload.len() })),
        228 => Some(json!({ "note": "UpdateKnownRecipes", "len": payload.len() })),
        229 => Some(json!({ "note": "UpdatePortal", "head_i32": (0..1).map(|i| read_i32(payload, i*4 + 1)).collect::<Vec<_>>() })),
        230 => Some(json!({ "note": "UpdateVisibleHudComponents", "len": payload.len() })),
        231 => Some(json!({ "note": "ResetUserInterfaceState" })),
        232 => Some(json!({ "note": "UpdateLanguage", "len": payload.len() })),
        233 => Some(json!({ "note": "WorldSavingStatus", "saving": payload.first().copied().map(|b| b != 0) })),
        234 => Some(json!({ "note": "OpenChatWithCommand", "len": payload.len() })),
        235 => Some(json!({ "note": "UpdateAnchorUI", "len": payload.len() })),

        240 => Some(json!({ "note": "UpdateWorldMapSettings", "len": payload.len() })),
        241 => Some(json!({ "note": "UpdateWorldMap", "len": payload.len() })),
        242 => Some(json!({ "note": "ClearWorldMap" })),
        243 => Some(json!({ "visible": payload.first().copied().map(|b| b != 0) })),
        244 => Some(json!({ "note": "TeleportToWorldMapMarker", "len": payload.len() })),
        245 => Some(json!({
            "x": read_i32(payload, 0),
            "z": read_i32(payload, 4),
        })),
        246 => Some(json!({
            "note": "CreateUserMarker",
            "x": read_f32(payload, 1),
            "z": read_f32(payload, 5),
            "kind": payload.get(9).copied(),
        })),

        250 => Some(json!({ "world_index": payload.first().copied(), "extra": read_i32(payload, 1) })),
        251 => Some(json!({ "access_state": payload.first().copied(), "result": payload.get(1).copied() })),
        252 => Some(json!({ "access_state": payload.first().copied(), "result": payload.get(1).copied() })),

        260 => Some(json!({ "note": "RequestMachinimaActorModel", "len": payload.len() })),
        261 => Some(json!({ "note": "SetMachinimaActorModel", "len": payload.len() })),
        262 => Some(json!({ "note": "UpdateMachinimaScene", "len": payload.len() })),
        280 => Some(json!({ "note": "SetServerCamera (157 bytes — full camera transform + settings)", "len": payload.len() })),
        281 => Some(json!({
            "intensity": read_f32(payload, 0),
            "duration_secs": read_f32(payload, 4),
            "kind": payload.get(8).copied(),
        })),
        282 => Some(json!({ "note": "RequestFlyCameraMode", "enabled": payload.first().copied().map(|b| b != 0) })),
        283 => Some(json!({ "note": "SetFlyCameraMode", "enabled": payload.first().copied().map(|b| b != 0) })),
        290 => Some(json!({ "note": "SyncInteractionChains" })),
        291 => Some(json!({ "note": "CancelInteractionChain", "chain_id": read_i32(payload, 0) })),
        292 => Some(json!({ "note": "PlayInteractionFor", "len": payload.len() })),
        293 => Some(json!({ "note": "MountNPC", "uuid_present": !payload.is_empty() })),
        294 => Some(json!({ "note": "DismountNPC" })),

        360 => Some(json!({ "note": "UpdateSunSettings", "tail_f32": (0..2).map(|i| read_f32(payload, i*4)).collect::<Vec<_>>() })),
        361 => Some(json!({ "note": "UpdatePostFxSettings", "len": payload.len() })),
        362 => Some(json!({ "note": "PlaySoundEventLocalPlayer", "sound_index": read_i32(payload, 0) })),

        300 => Some(json!({ "note": "FailureReply", "request_id": read_i32(payload, 0) })),
        301 => Some(json!({ "note": "SuccessReply", "request_id": read_i32(payload, 0) })),
        302 => Some(json!({ "note": "AssetEditorInitialize" })),

        450 => Some(json!({ "note": "VoiceData", "len": payload.len() })),
        451 => Some(json!({ "note": "RelayedVoiceData", "len": payload.len(), "src_uuid_high": read_i64(payload, 0) })),
        452 => Some(json!({ "note": "VoiceConfig", "len": payload.len() })),

        460 => Some(json!({ "note": "StreamOpen", "stream_id": read_i32(payload, 1) })),
        461 => Some(json!({ "note": "StreamOpenResponse", "stream_id": read_i32(payload, 1), "result": payload.get(0).copied() })),

        40..=86 => decode_registry_packet(info, payload),

        210 => ServerMessage::parse(payload).ok().map(|m| {
            json!({
                "chat_type": m.chat_type,
                "message_id": m.message.as_ref().and_then(|fm| fm.message_id.clone()),
                "rendered": m.message.as_ref().map(|fm| fm.render()),
                "raw_text": m.message.as_ref().and_then(|fm| fm.raw_text.clone()),
                "params": m.message.as_ref().map(|fm| params_json(&fm.params)),
                "children": m.message.as_ref().map(|fm| {
                    fm.children.iter().map(formatted_message_json).collect::<Vec<_>>()
                }),
            })
        }),
        211 => decode_chat_message(payload),
        223 => ServerInfo::parse(payload).ok().map(|s| {
            json!({
                "server_name": s.server_name,
                "motd": s.motd,
                "max_players": s.max_players,
                "fallback_server": s.fallback_server.as_ref().map(|h| {
                    json!({ "host": h.host, "port": h.port })
                }),
            })
        }),
        224 => AddToServerPlayerList::parse(payload).ok().map(|a| {
            json!({
                "players": a.players.iter().map(|p| json!({
                    "uuid": p.uuid.to_string(),
                    "world_uuid": p.world_uuid.map(|u| u.to_string()),
                    "username": p.username,
                    "ping_ms": p.ping,
                })).collect::<Vec<_>>()
            })
        }),
        225 => RemoveFromServerPlayerList::parse(payload).ok().map(|r| {
            json!({ "players": r.players.iter().map(|u| u.to_string()).collect::<Vec<_>>() })
        }),
        226 => UpdateServerPlayerList::parse(payload).ok().map(|u| {
            json!({
                "players": u.players.iter().map(|(uuid, world)| json!({
                    "uuid": uuid.to_string(),
                    "world_uuid": world.to_string(),
                })).collect::<Vec<_>>()
            })
        }),
        227 => UpdateServerPlayerListPing::parse(payload).ok().map(|p| {
            json!({
                "players": p.players.iter().map(|(uuid, ping)| json!({
                    "uuid": uuid.to_string(),
                    "ping_ms": ping,
                })).collect::<Vec<_>>()
            })
        }),

        _ => Some(unknown_with_grid(info, payload)),
    }
}

fn unknown_with_grid(info: PacketInfo, payload: &[u8]) -> Value {
    let mut v = json!({
        "_packet": info.name,
        "_id": info.id,
        "_len": payload.len(),
        "_head_hex": payload
            .iter()
            .take(64)
            .map(|b| format!("{:02x}", b))
            .collect::<Vec<_>>()
            .join(" "),
    });
    if let Some(grid) = fallback_scalar_grid(payload) {
        if let Value::Object(grid) = grid {
            if let Some(words) = grid.get("words").cloned() {
                v.as_object_mut().unwrap().insert("words".into(), words);
            }
        }
    }
    v
}

fn fallback_scalar_grid(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() || payload.len() > 256 || payload.len() % 4 != 0 {
        return None;
    }
    let words: Vec<Value> = payload
        .chunks_exact(4)
        .enumerate()
        .map(|(i, chunk)| {
            let arr: [u8; 4] = chunk.try_into().unwrap();
            json!({
                "offset": i * 4,
                "i32": i32::from_le_bytes(arr),
                "u32": u32::from_le_bytes(arr),
                "f32": f32::from_le_bytes(arr),
                "hex": format!("{:02x} {:02x} {:02x} {:02x}", arr[0], arr[1], arr[2], arr[3]),
            })
        })
        .collect();
    Some(json!({
        "_fallback": "scalar_grid",
        "len": payload.len(),
        "words": words,
    }))
}

fn read_i32(p: &[u8], off: usize) -> Option<i32> {
    p.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map(i32::from_le_bytes)
}
fn read_i64(p: &[u8], off: usize) -> Option<i64> {
    p.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map(i64::from_le_bytes)
}
fn read_f32(p: &[u8], off: usize) -> Option<f32> {
    p.get(off..off + 4)
        .and_then(|s| s.try_into().ok())
        .map(f32::from_le_bytes)
}

fn jwt_summary_or_str(s: &str) -> Value {
    if s.matches('.').count() == 2 {
        let parts: Vec<&str> = s.split('.').collect();
        let header = decode_jwt_part(parts[0]);
        let payload = decode_jwt_part(parts[1]);
        json!({
            "kind": "jwt",
            "header": header,
            "payload": payload,
            "signature_len": parts[2].len(),
            "raw_len": s.len(),
        })
    } else {
        json!({ "kind": "string", "len": s.len(), "value": s })
    }
}

fn decode_jwt_part(b64: &str) -> Value {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    match URL_SAFE_NO_PAD.decode(b64) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(v) => v,
            Err(_) => Value::String(String::from_utf8_lossy(&bytes).to_string()),
        },
        Err(_) => Value::String(format!("<undecodable {} chars>", b64.len())),
    }
}

fn decode_pong(payload: &[u8]) -> Option<Value> {
    if payload.len() < 20 {
        return None;
    }
    let null_bits = payload[0];
    let id = read_i32(payload, 1)?;
    let time = if null_bits & 1 != 0 {
        Some(json!({
            "seconds": read_i64(payload, 5)?,
            "nanos": read_i32(payload, 13)?,
        }))
    } else {
        None
    };
    Some(json!({
        "id": id,
        "time": time,
        "pong_type": payload[17],
        "queue_size": i16::from_le_bytes(payload[18..20].try_into().ok()?),
    }))
}

fn decode_chat_message(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() {
        return None;
    }
    let null_bits = payload[0];
    if null_bits & 1 == 0 {
        return Some(json!({ "message": null }));
    }
    let mut cursor = &payload[1..];
    let len = hytale_client::varint::read_unsigned(&mut cursor).ok()? as usize;
    if cursor.len() < len {
        return None;
    }
    let text = String::from_utf8_lossy(&cursor[..len]).to_string();
    Some(json!({ "message": text }))
}

fn decode_world_load_progress(payload: &[u8]) -> Option<Value> {
    if payload.len() < 9 {
        return None;
    }
    Some(json!({
        "phase": payload[0],
        "progress": read_f64(payload, 1),
    }))
}

fn read_f64(p: &[u8], off: usize) -> Option<f64> {
    p.get(off..off + 8)
        .and_then(|s| s.try_into().ok())
        .map(f64::from_le_bytes)
}

fn decode_asset_part(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() {
        return Some(json!({ "part_bytes": 0 }));
    }
    if payload[0] & 1 == 0 {
        return Some(json!({ "part_bytes": 0 }));
    }
    let mut cursor = &payload[1..];
    let len = hytale_client::varint::read_unsigned(&mut cursor).ok()?;
    Some(json!({ "part_bytes": len }))
}

fn decode_server_set_block(payload: &[u8]) -> Option<Value> {
    if payload.len() < 19 {
        return None;
    }
    Some(json!({
        "x": read_i32(payload, 0),
        "y": read_i32(payload, 4),
        "z": read_i32(payload, 8),
        "block_id": read_i32(payload, 12),
        "trailing_bytes": &payload[16..19],
    }))
}

fn decode_block_damage(payload: &[u8]) -> Option<Value> {
    if payload.len() < 21 {
        return None;
    }
    Some(json!({
        "x": read_i32(payload, 0),
        "y": read_i32(payload, 4),
        "z": read_i32(payload, 8),
        "tail": payload[12..21].iter().copied().collect::<Vec<_>>(),
    }))
}

fn decode_update_time(payload: &[u8]) -> Option<Value> {
    if payload.len() < 13 {
        return None;
    }
    Some(json!({ "tail": payload.iter().copied().collect::<Vec<_>>() }))
}

fn decode_update_weather(payload: &[u8]) -> Option<Value> {
    if payload.len() < 8 {
        return None;
    }
    Some(json!({
        "a": read_f32(payload, 0),
        "b": read_f32(payload, 4),
    }))
}

fn decode_client_teleport(payload: &[u8]) -> Option<Value> {
    if payload.len() < 52 {
        return None;
    }
    Some(json!({
        "teleport_id": payload[0] as i8,
        "reset_velocity": payload[1] != 0,
        "position": [read_f64(payload, 2), read_f64(payload, 10), read_f64(payload, 18)],
        "tail_hex": payload[26..].iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "),
    }))
}

fn decode_set_chunk(payload: &[u8]) -> Option<Value> {
    if payload.len() < 25 {
        return None;
    }
    let null_bits = payload[0];
    let var_block = 25usize;

    let read_var_array_len = |bit: u8, slot_off: usize| -> Option<(usize, usize)> {
        if null_bits & bit == 0 {
            return None;
        }
        let off = read_i32(payload, slot_off)?;
        if off < 0 {
            return None;
        }
        let pos = var_block + off as usize;
        if pos >= payload.len() {
            return None;
        }
        let mut cursor = &payload[pos..];
        let count = hytale_client::varint::read_unsigned(&mut cursor).ok()? as usize;
        let header = (payload.len() - pos) - cursor.len();
        Some((pos + header, count))
    };

    let local_light = read_var_array_len(1, 13);
    let global_light = read_var_array_len(2, 17);
    let data = read_var_array_len(4, 21);

    Some(json!({
        "chunk": { "x": read_i32(payload, 1), "y": read_i32(payload, 5), "z": read_i32(payload, 9) },
        "local_light_bytes": local_light.map(|(_, n)| n),
        "global_light_bytes": global_light.map(|(_, n)| n),
        "data_bytes": data.map(|(_, n)| n),
        "decompressed_total": payload.len(),
    }))
}

fn decode_chunk_subset(payload: &[u8], kind: &str) -> Option<Value> {
    if payload.len() < 9 {
        return None;
    }
    Some(json!({
        "chunk_x": read_i32(payload, 0),
        "chunk_z": read_i32(payload, 4),
        "kind": kind,
        "rest_len": payload.len() - 8,
    }))
}

fn decode_server_set_blocks(payload: &[u8]) -> Option<Value> {
    if payload.len() < 12 {
        return None;
    }
    Some(json!({
        "chunk_x": read_i32(payload, 0),
        "chunk_y": read_i32(payload, 4),
        "chunk_z": read_i32(payload, 8),
        "data_len": payload.len() - 12,
    }))
}

fn decode_server_set_fluid(payload: &[u8]) -> Option<Value> {
    if payload.len() < 17 {
        return None;
    }
    Some(json!({
        "x": read_i32(payload, 0),
        "y": read_i32(payload, 4),
        "z": read_i32(payload, 8),
        "fluid_id": read_i32(payload, 12),
        "level": payload[16],
    }))
}

fn decode_update_time_settings(payload: &[u8]) -> Option<Value> {
    if payload.len() < 10 {
        return None;
    }
    Some(json!({
        "daytime_duration_seconds": read_i32(payload, 0),
        "nighttime_duration_seconds": read_i32(payload, 4),
        "total_moon_phases": payload[8],
        "time_paused": payload[9] != 0,
    }))
}

fn decode_velocity_change(payload: &[u8], name: &str) -> Option<Value> {
    if payload.len() < 16 {
        return None;
    }
    Some(json!({
        "kind": name,
        "entity_id": read_i32(payload, 0),
        "x": read_f32(payload, 4),
        "y": read_f32(payload, 8),
        "z": read_f32(payload, 12),
        "tail_len": payload.len().saturating_sub(16),
    }))
}

fn decode_play_animation(payload: &[u8]) -> Option<Value> {
    if payload.len() < 6 {
        return None;
    }
    let null_bits = payload[0];
    let entity_id = read_i32(payload, 1);
    let mut item_anim_id: Option<String> = None;
    let mut animation_id: Option<String> = None;
    if payload.len() >= 13 {
        let var_block = 13;
        if null_bits & 1 != 0 {
            let off = read_i32(payload, 5).unwrap_or(-1);
            if off >= 0 {
                item_anim_id = read_var_str_at(payload, var_block + off as usize);
            }
        }
        if null_bits & 2 != 0 {
            let off = read_i32(payload, 9).unwrap_or(-1);
            if off >= 0 {
                animation_id = read_var_str_at(payload, var_block + off as usize);
            }
        }
    }
    Some(json!({
        "entity_id": entity_id,
        "item_animations_id": item_anim_id,
        "animation_id": animation_id,
    }))
}

fn decode_play_emote(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() {
        return None;
    }
    if payload[0] & 1 == 0 {
        return Some(json!({ "emote_id": null }));
    }
    Some(json!({ "emote_id": read_var_str_at(payload, 5) }))
}

fn decode_mount_movement(payload: &[u8]) -> Option<Value> {
    if payload.len() < 60 {
        return None;
    }
    Some(json!({
        "note": "MountMovement (60 bytes — bit-packed entity link + transform delta)",
        "head_words_i32": (0..15).map(|i| read_i32(payload, i * 4)).collect::<Vec<_>>(),
    }))
}

fn decode_spawn_particle_system(payload: &[u8]) -> Option<Value> {
    if payload.len() < 44 {
        return None;
    }
    Some(json!({
        "particle_id": read_i32(payload, 0),
        "position": [read_f32(payload, 4), read_f32(payload, 8), read_f32(payload, 12)],
        "direction": [read_f32(payload, 16), read_f32(payload, 20), read_f32(payload, 24)],
        "scale": read_f32(payload, 28),
        "duration_ms": read_i32(payload, 32),
        "tail": &payload[36..44],
    }))
}

fn decode_spawn_block_particle_system(payload: &[u8]) -> Option<Value> {
    if payload.len() < 30 {
        return None;
    }
    Some(json!({
        "particle_id": read_i32(payload, 0),
        "block_x": read_i32(payload, 4),
        "block_y": read_i32(payload, 8),
        "block_z": read_i32(payload, 12),
        "extra_i32": (4..7).map(|i| read_i32(payload, i * 4)).collect::<Vec<_>>(),
    }))
}

fn decode_damage_info(payload: &[u8]) -> Option<Value> {
    if payload.len() < 29 {
        return None;
    }
    let null_bits = payload[0];
    let pos = if null_bits & 1 != 0 {
        Some([
            read_f64(payload, 1),
            read_f64(payload, 9),
            read_f64(payload, 17),
        ])
    } else {
        None
    };
    Some(json!({
        "damage_source_position": pos,
        "damage_amount": read_f32(payload, 25),
        "cause_present": null_bits & 2 != 0,
    }))
}

fn decode_display_debug(payload: &[u8]) -> Option<Value> {
    if payload.len() < 23 {
        return None;
    }
    let null_bits = payload[0];
    let color = if null_bits & 1 != 0 {
        Some([read_f32(payload, 2), read_f32(payload, 6), read_f32(payload, 10)])
    } else {
        None
    };
    Some(json!({
        "shape": payload[1],
        "color": color,
        "time_secs": read_f32(payload, 14),
        "flags": payload[18],
        "opacity": read_f32(payload, 19),
        "matrix_array_present": null_bits & 2 != 0,
    }))
}

fn decode_sync_player_preferences(payload: &[u8]) -> Option<Value> {
    if payload.len() < 12 {
        return None;
    }
    Some(json!({
        "show_entity_markers": payload[0] != 0,
        "armor_pickup_loc": payload[1],
        "weapon_tool_pickup_loc": payload[2],
        "usable_pickup_loc": payload[3],
        "solid_block_pickup_loc": payload[4],
        "misc_pickup_loc": payload[5],
        "allow_npc_detection": payload[6] != 0,
        "respond_to_hit": payload[7] != 0,
        "hide_helmet": payload[8] != 0,
        "hide_cuirass": payload[9] != 0,
        "hide_gauntlets": payload[10] != 0,
        "hide_pants": payload[11] != 0,
    }))
}

fn decode_client_place_block(payload: &[u8]) -> Option<Value> {
    if payload.len() < 21 {
        return None;
    }
    let null_bits = payload[0];
    Some(json!({
        "position": if null_bits & 1 != 0 {
            Some([read_i32(payload, 1), read_i32(payload, 5), read_i32(payload, 9)])
        } else { None },
        "rotation": if null_bits & 2 != 0 {
            Some([payload[13], payload[14], payload[15]])
        } else { None },
        "placed_block_id": read_i32(payload, 16),
        "quick_replace": payload[20] != 0,
    }))
}

fn decode_editor_time_override(payload: &[u8]) -> Option<Value> {
    if payload.len() < 14 {
        return None;
    }
    let null_bits = payload[0];
    let game_time = if null_bits & 1 != 0 {
        Some(json!({
            "seconds": read_i64(payload, 1),
            "nanos": read_i32(payload, 9),
        }))
    } else {
        None
    };
    Some(json!({
        "game_time": game_time,
        "paused": payload[13] != 0,
    }))
}

fn decode_play_sound_2d(payload: &[u8]) -> Option<Value> {
    if payload.len() < 13 {
        return None;
    }
    Some(json!({
        "sound_event_index": read_i32(payload, 0),
        "volume": read_f32(payload, 4),
        "pitch": read_f32(payload, 8),
        "extra": payload[12],
    }))
}

fn decode_play_sound_3d(payload: &[u8]) -> Option<Value> {
    if payload.len() < 38 {
        return None;
    }
    Some(json!({
        "sound_event_index": read_i32(payload, 0),
        "position": [read_f64(payload, 4), read_f64(payload, 12), read_f64(payload, 20)],
        "volume": read_f32(payload, 28),
        "pitch": read_f32(payload, 32),
    }))
}

fn decode_play_sound_entity(payload: &[u8]) -> Option<Value> {
    if payload.len() < 16 {
        return None;
    }
    Some(json!({
        "sound_event_index": read_i32(payload, 0),
        "entity_id": read_i32(payload, 4),
        "volume": read_f32(payload, 8),
        "pitch": read_f32(payload, 12),
    }))
}

fn decode_update_sleep_state(payload: &[u8]) -> Option<Value> {
    if payload.len() < 36 {
        return None;
    }
    Some(json!({
        "note": "UpdateSleepState (36 bytes — sleeping flags + clock state)",
        "head_bytes": &payload[..16.min(payload.len())],
    }))
}

const REGISTRY_LAYOUT: &[(u32, &str, &str, usize, Option<usize>, &str)] = &[
    (40, "UpdateBlockTypes",        "i32",    8, Some(2), "block types"),
    (41, "UpdateBlockHitboxes",     "string", 4, Some(2), "block hitboxes"),
    (42, "UpdateBlockSoundSets",    "string", 4, Some(2), "block sound sets"),
    (43, "UpdateItemSoundSets",     "string", 4, Some(2), "item sound sets"),
    (44, "UpdateBlockParticleSets", "string", 0, None,    "block particle sets"),
    (45, "UpdateBlockBreakingDecals","string",0, None,    "block breaking decals"),
    (46, "UpdateBlockSets",         "string", 0, None,    "block sets"),
    (47, "UpdateWeathers",          "string", 4, Some(2), "weathers"),
    (48, "UpdateTrails",            "string", 0, None,    "trails"),
    (49, "UpdateParticleSystems",   "string", 0, None,    "particle systems"),
    (50, "UpdateParticleSpawners",  "string", 0, None,    "particle spawners"),
    (51, "UpdateEntityEffects",     "string", 4, Some(2), "entity effects"),
    (52, "UpdateItemPlayerAnimations","string",0,None,    "item player animations"),
    (53, "UpdateModelvfxs",         "string", 4, Some(2), "model vfxs"),
    (54, "UpdateItems",             "string", 2, Some(4), "items"),
    (55, "UpdateItemQualities",     "string", 4, Some(2), "item qualities"),
    (56, "UpdateItemCategories",    "string", 0, None,    "item categories"),
    (57, "UpdateItemReticles",      "string", 4, Some(2), "item reticles"),
    (58, "UpdateFieldcraftCategories","string",0,None,    "fieldcraft categories"),
    (59, "UpdateResourceTypes",     "string", 0, None,    "resource types"),
    (60, "UpdateRecipes",           "string", 0, Some(2), "recipes"),
    (61, "UpdateEnvironments",      "string", 5, Some(3), "environments"),
    (62, "UpdateAmbienceFX",        "string", 4, Some(2), "ambience fx"),
    (63, "UpdateFluidFX",           "string", 4, Some(2), "fluid fx"),
    (64, "UpdateTranslations",      "string", 0, None,    "translations"),
    (65, "UpdateSoundEvents",       "string", 4, Some(2), "sound events"),
    (66, "UpdateInteractions",      "string", 4, Some(2), "interactions"),
    (67, "UpdateRootInteractions",  "string", 4, Some(2), "root interactions"),
    (68, "UpdateUnarmedInteractions","string",0, None,    "unarmed interactions"),
    (72, "UpdateEntityStatTypes",   "string", 4, Some(2), "entity stat types"),
    (73, "UpdateEntityUIComponents","string", 4, Some(2), "entity UI components"),
    (74, "UpdateHitboxCollisionConfig","string",4,Some(2),"hitbox collision configs"),
    (75, "UpdateRepulsionConfig",   "string", 4, Some(2), "repulsion configs"),
    (76, "UpdateViewBobbing",       "string", 0, None,    "view bobbing"),
    (77, "UpdateCameraShake",       "string", 0, None,    "camera shake"),
    (78, "UpdateBlockGroups",       "string", 0, None,    "block groups"),
    (79, "UpdateSoundSets",         "string", 4, Some(2), "sound sets"),
    (80, "UpdateAudioCategories",   "string", 4, Some(2), "audio categories"),
    (81, "UpdateReverbEffects",     "string", 4, Some(2), "reverb effects"),
    (82, "UpdateEqualizerEffects",  "string", 4, Some(2), "equalizer effects"),
    (83, "UpdateFluids",            "string", 4, Some(2), "fluids"),
    (84, "UpdateTagPatterns",       "string", 4, Some(2), "tag patterns"),
    (85, "UpdateProjectileConfigs", "string", 0, None,    "projectile configs"),
    (86, "UpdateEmotes",            "string", 4, Some(2), "emotes"),
];

const UPDATE_TYPE_NAMES: &[&str] = &["Init", "Reset", "Update", "Remove"];

fn decode_registry_packet(info: PacketInfo, payload: &[u8]) -> Option<Value> {
    if payload.len() < 2 {
        return None;
    }
    let null_bits = payload[0];
    let update_type = payload[1];
    let update_type_name = UPDATE_TYPE_NAMES
        .get(update_type as usize)
        .copied()
        .unwrap_or("?");

    let layout = REGISTRY_LAYOUT.iter().find(|r| r.0 == info.id);

    let mut keys: Option<Vec<Value>> = None;
    let mut count: Option<usize> = None;

    if let Some(&(_, _, key_kind, flag_bytes, offset_slot, _)) = layout {
        if null_bits & 1 != 0 {
            let _ = offset_slot;
            let map_pos = if offset_slot.is_some() {
                let var_block_start = 2 + flag_bytes + 4;
                read_i32(payload, 2 + flag_bytes)
                    .filter(|v| *v >= 0)
                    .map(|v| var_block_start + v as usize)
            } else {
                Some(2 + flag_bytes)
            };
            if let Some(pos) = map_pos {
                if let Some((c, ks)) = read_registry_keys(payload, pos, key_kind) {
                    count = Some(c);
                    keys = Some(ks);
                }
            }
        }
    }

    Some(json!({
        "_kind": "registry",
        "_packet": info.name,
        "update_type": update_type_name,
        "null_bits": null_bits,
        "flag_bytes": layout.map(|l| &payload[2..2 + l.3.min(payload.len() - 2)]),
        "entry_count": count,
        "keys_preview": keys.as_ref().map(|k| {
            k.iter().take(64).cloned().collect::<Vec<_>>()
        }),
        "keys_total": keys.as_ref().map(|k| k.len()),
        "decompressed_len": payload.len(),
    }))
}

fn read_registry_keys(
    payload: &[u8],
    start: usize,
    key_kind: &str,
) -> Option<(usize, Vec<Value>)> {
    if start >= payload.len() {
        return None;
    }
    let mut cursor = &payload[start..];
    let count = hytale_client::varint::read_unsigned(&mut cursor).ok()? as usize;
    let mut pos = start + ((payload.len() - start) - cursor.len());
    if count > 4_000_000 {
        return None;
    }
    let _ = pos;
    let mut keys = Vec::new();
    if count > 0 {
        let mut c = &payload[(payload.len() - cursor.len())..];
        let _ = &mut c;
        let mut c2 = &payload[(payload.len() - cursor.len())..];
        match key_kind {
            "string" => {
                let key_len = hytale_client::varint::read_unsigned(&mut c2).ok()? as usize;
                if c2.len() >= key_len {
                    let key = String::from_utf8_lossy(&c2[..key_len]).into_owned();
                    keys.push(Value::String(key));
                }
            }
            "i32" => {
                let key = hytale_client::varint::read_unsigned(&mut c2).ok()?;
                keys.push(Value::Number(key.into()));
            }
            _ => return None,
        }
    }
    Some((count, keys))
}

fn decode_remove_assets(payload: &[u8]) -> Option<Value> {
    if payload.is_empty() {
        return None;
    }
    if payload[0] & 1 == 0 {
        return Some(json!({ "hashes": [] }));
    }
    let mut cursor = &payload[1..];
    let count = hytale_client::varint::read_unsigned(&mut cursor).ok()? as usize;
    let mut pos = payload.len() - cursor.len();
    let mut hashes = Vec::with_capacity(count);
    for _ in 0..count {
        if pos + 64 > payload.len() {
            break;
        }
        let raw = &payload[pos..pos + 64];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(64);
        if let Ok(s) = std::str::from_utf8(&raw[..end]) {
            hashes.push(s.to_string());
        }
        pos += 64;
    }
    Some(json!({ "hashes": hashes }))
}

fn read_var_str_at(payload: &[u8], pos: usize) -> Option<String> {
    if pos >= payload.len() {
        return None;
    }
    let mut cursor = &payload[pos..];
    let len = hytale_client::varint::read_unsigned(&mut cursor).ok()? as usize;
    if cursor.len() < len {
        return None;
    }
    String::from_utf8(cursor[..len].to_vec()).ok()
}

fn entity_updates_json(eu: EntityUpdates) -> Value {
    json!({
        "removed": eu.removed,
        "updates": eu.updates.iter().map(|u| json!({
            "network_id": u.network_id,
            "spawned": u.spawned,
            "nameplate": u.nameplate,
            "position": u.position,
            "movement_summary": u.movement.as_ref().map(|m| m.summary()),
            "partial": u.partial,
        })).collect::<Vec<_>>(),
    })
}

fn formatted_message_json(fm: &FormattedMessage) -> Value {
    json!({
        "raw_text": fm.raw_text,
        "message_id": fm.message_id,
        "rendered": fm.render(),
        "params": params_json(&fm.params),
        "children": fm.children.iter().map(formatted_message_json).collect::<Vec<_>>(),
    })
}

fn params_json(map: &std::collections::BTreeMap<String, ParamValue>) -> Value {
    let mut out = serde_json::Map::new();
    for (k, v) in map {
        let entry = match v {
            ParamValue::String(Some(s)) => json!({ "type": "string", "value": s }),
            ParamValue::String(None) => json!({ "type": "string", "value": null }),
            ParamValue::Bool(b) => json!({ "type": "bool", "value": b }),
            ParamValue::Double(d) => json!({ "type": "double", "value": d }),
            ParamValue::Int(i) => json!({ "type": "int", "value": i }),
            ParamValue::Long(l) => json!({ "type": "long", "value": l }),
        };
        out.insert(k.clone(), entry);
    }
    Value::Object(out)
}

fn simple_blob(payload: &[u8], note: &str) -> Value {
    json!({
        "note": note,
        "len": payload.len(),
        "head_hex": payload.iter().take(32).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "),
    })
}

fn hex_dump(payload: &[u8]) -> String {
    const MAX: usize = 4096;
    let len = payload.len();
    let view = &payload[..len.min(MAX)];
    let mut out = String::with_capacity(view.len() * 4);
    for (i, chunk) in view.chunks(16).enumerate() {
        use std::fmt::Write as _;
        let _ = write!(out, "{:08x}  ", i * 16);
        for j in 0..16 {
            if let Some(b) = chunk.get(j) {
                let _ = write!(out, "{:02x} ", b);
            } else {
                out.push_str("   ");
            }
            if j == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..0x7f).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push_str("|\n");
    }
    if len > MAX {
        out.push_str(&format!("\n... {} more bytes truncated\n", len - MAX));
    }
    out
}

fn sanitize_path(name: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in name.split(['/', '\\']) {
        match part {
            "" | "." | ".." => continue,
            p => out.push(p),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("unnamed.bin");
    }
    out
}
