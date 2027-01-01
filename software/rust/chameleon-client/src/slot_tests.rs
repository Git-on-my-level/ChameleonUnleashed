//! Serial contracts for selection, cancellation and HF/LF isolation.
use crate::{Sense, SlotImage, test_support::device as mock_device};
use std::sync::atomic::Ordering;
fn device(exchanges: Vec<Exchange>) -> (crate::Client, std::thread::JoinHandle<()>) {
    let (mut client, worker) = mock_device(exchanges);
    client.capabilities = (0..=6000).collect();
    (client, worker)
}
type Exchange = (u16, Vec<u8>, u16, Vec<u8>);
fn reply(id: u16, payload: &[u8], bytes: &[u8]) -> Exchange {
    (id, payload.to_vec(), 0x68, bytes.to_vec())
}
fn slots(slot2_lf: u16) -> Vec<Exchange> {
    let mut types = vec![0; 32];
    types[6..8].copy_from_slice(&slot2_lf.to_be_bytes());
    // Keep a preexisting HF image in the destination slot.
    types[4..6].copy_from_slice(&1001u16.to_be_bytes());
    let mut enabled = vec![0; 16];
    enabled[2] = 1;
    enabled[3] = 1;
    let mut requests = vec![reply(1019, &[], &types), reply(1023, &[], &enabled)];
    for number in 0..8 {
        for sense in [2, 1] {
            requests.push(reply(1045, &[number, sense], &[]));
        }
    }
    requests
}
#[test]
fn initialize_selects_destination_and_restores_previous_without_touching_hf() {
    let mut requests = vec![
        reply(1002, &[], &[1]),
        reply(1018, &[], &[0]),
        reply(1003, &[1], &[]),
        reply(1018, &[], &[1]),
        reply(1004, &[1, 0, 100], &[]),
        reply(1005, &[1, 0, 100], &[]),
        reply(1006, &[1, 1, 1], &[]),
        reply(1009, &[], &[]),
    ];
    requests.extend(slots(100));
    requests.push(reply(5001, &[], &[0, 100, 1, 2, 3, 4, 5]));
    requests.extend([
        reply(1018, &[], &[1]),
        reply(1003, &[0], &[]),
        reply(1018, &[], &[0]),
        reply(1009, &[], &[]),
    ]);
    let (mut client, worker) = device(requests);
    client.initialize_slot(2, 100).unwrap();
    drop(client);
    worker.join().unwrap();
}
#[test]
fn cancellation_during_action_still_restores_selection_and_flag() {
    let (mut client, worker) = device(vec![
        reply(1002, &[], &[1]),
        reply(1018, &[], &[0]),
        reply(1003, &[1], &[]),
        reply(1018, &[], &[1]),
        reply(1018, &[], &[1]),
        reply(1003, &[0], &[]),
        reply(1018, &[], &[0]),
    ]);
    let result: crate::Result<()> = client.with_slot(2, false, |client| {
        client.cancelled.store(true, Ordering::Relaxed);
        Err(crate::RequestCancelled.into())
    });
    assert!(result.unwrap_err().is::<crate::RequestCancelled>());
    assert!(client.cancelled.load(Ordering::Relaxed));
    drop(client);
    worker.join().unwrap();
}
#[test]
fn invalid_slots_images_and_names_are_rejected_before_serial_io() {
    let (mut client, worker) = device(vec![]);
    assert!(client.select_slot(0).is_err());
    assert!(client.select_slot(9).is_err());
    assert!(client.rename_slot(1, Sense::Hf, "bad\nname").is_err());
    let image = SlotImage {
        version: 1,
        tag_type: 1001,
        identity: vec![],
        options: vec![],
        memory: vec![0; 1024],
    };
    assert!(client.load_slot_image(1, &image).is_err());
    drop(client);
    worker.join().unwrap();
}
#[test]
fn active_emulation_blocks_slot_mutation() {
    let (mut client, worker) = device(vec![reply(1002, &[], &[0]), reply(1033, &[], &[0])]);
    assert!(
        client
            .clear_slot(2, Sense::Lf)
            .unwrap_err()
            .to_string()
            .contains("slot stop")
    );
    drop(client);
    worker.join().unwrap();
}

#[test]
fn legacy_image_reads_keep_the_idle_requirement_and_restore_selection() {
    for idle in [false, true] {
        let mut requests = slots(100);
        requests.push(reply(1002, &[], &[u8::from(idle)]));
        if !idle {
            requests.push(reply(1033, &[], &[0]));
        } else {
            requests.extend([
                reply(1018, &[], &[0]),
                reply(1003, &[1], &[]),
                reply(1018, &[], &[1]),
                reply(5001, &[], &[0, 100, 1, 2, 3, 4, 5]),
                reply(1018, &[], &[1]),
                reply(1003, &[0], &[]),
                reply(1018, &[], &[0]),
            ]);
        }
        let (mut client, worker) = device(requests);
        client.capabilities.remove(&crate::command::SLOT_SNAPSHOT);
        let result = client.read_slot_image(2, Sense::Lf);
        if idle {
            assert_eq!(result.unwrap().memory, [1, 2, 3, 4, 5]);
        } else {
            assert!(result.unwrap_err().to_string().contains("slot stop"));
        }
        drop(client);
        worker.join().unwrap();
    }
}
#[test]
fn slot_list_preserves_separate_sides_and_missing_names() {
    let (mut client, worker) = device(slots(100));
    let values = client.slots().unwrap();
    assert_eq!(values[1].hf.tag_type, 1001);
    assert_eq!(values[1].lf.tag_type, 100);
    assert!(values[1].hf.enabled);
    assert!(values[1].lf.name.is_empty());
    drop(client);
    worker.join().unwrap();
}
#[test]
fn all_image_shapes_reject_truncation_and_unknown_versions() {
    for &(id, _) in crate::SLOT_TYPES {
        let (unit, count, extra) = crate::slot_image::geometry(id).unwrap();
        let mut image = SlotImage {
            version: 1,
            tag_type: id,
            identity: vec![],
            options: vec![],
            memory: vec![0; unit * (count + extra)],
        };
        if (1000..=1003).contains(&id) {
            image.identity = vec![4, 1, 2, 3, 4, 4, 0, 8, 0];
            image.options = vec![0, 0, 0, 0, 0, 0, 1];
        }
        if (1100..=1108).contains(&id) {
            image.identity = vec![7, 4, 1, 2, 3, 4, 5, 6, 0x44, 0, 0, 0];
            image.options = vec![0, 0, 0];
        }
        if id == 2000 {
            image.memory[5..8].copy_from_slice(&[0x33, 2, 0xd0]);
        }
        if id == 1300 {
            image.memory = vec![
                7, 4, 1, 2, 3, 4, 5, 6, 0, 10, 0, 0, b'D', b'F', b'U', b'1', 0x44, 3, 0x20, 2, 2,
                0, 0, 0,
            ];
        }
        if matches!(id, 1500 | 1501) {
            image.memory[..3].copy_from_slice(&[0xe0, 4, if id == 1500 { 3 } else { 1 }]);
            if id == 1501 {
                image.memory[3] = 0x10;
            }
        }
        image
            .validate_load()
            .unwrap_or_else(|error| panic!("{id}: {error}"));
        image.version = 2;
        assert!(image.validate().is_err());
        image.version = 1;
        image.memory.pop();
        assert!(image.validate().is_err());
    }
}

#[test]
fn cancellation_between_selection_and_verification_restores_previous_slot() {
    use std::sync::{Arc, atomic::AtomicBool};
    let flag = Arc::new(AtomicBool::new(false));
    let hook_flag = flag.clone();
    let mut selected = false;
    let (mut client, worker) = crate::test_support::device_with_hook(
        vec![
            reply(1002, &[], &[1]),
            reply(1018, &[], &[0]),
            reply(1003, &[1], &[]),
            reply(1018, &[], &[1]),
            reply(1003, &[0], &[]),
            reply(1018, &[], &[0]),
        ],
        move |id| {
            if id == 1003 && !selected {
                selected = true;
                hook_flag.store(true, Ordering::Relaxed);
            }
        },
    );
    client.cancelled = flag;
    client.capabilities = (0..=6000).collect();
    let result: crate::Result<()> = client.with_slot(2, false, |_| {
        panic!("Cancelled selection must not run the action")
    });
    assert!(result.unwrap_err().is::<crate::RequestCancelled>());
    assert!(client.cancelled.load(Ordering::Relaxed));
    drop(client);
    worker.join().unwrap();
}
#[test]
fn disabling_an_inactive_slot_restores_selection_after_firmware_auto_advance() {
    let mut requests = vec![
        reply(1002, &[], &[1]),
        reply(1018, &[], &[0]),
        reply(1003, &[1], &[]),
        reply(1018, &[], &[1]),
        reply(1006, &[1, 1, 0], &[]),
        reply(1009, &[], &[]),
    ];
    let mut snapshot = slots(100);
    snapshot[0].3[4..6].fill(0);
    snapshot[1].3[2..4].fill(0);
    requests.extend(snapshot);
    requests.extend([
        reply(1018, &[], &[2]),
        reply(1003, &[0], &[]),
        reply(1018, &[], &[0]),
        reply(1009, &[], &[]),
    ]);
    let (mut client, worker) = device(requests);
    client.enable_slot(2, Sense::Lf, false).unwrap();
    drop(client);
    worker.join().unwrap();
}

#[test]
fn missing_import_capability_rejects_image_before_any_serial_command() {
    let (mut client, worker) = device(vec![]);
    client.capabilities.remove(&4041);
    let image = SlotImage {
        version: 1,
        tag_type: 1001,
        identity: vec![4, 1, 2, 3, 4, 4, 0, 8, 0],
        options: vec![0, 0, 0, 0, 0, 0, 1],
        memory: vec![0; 1024],
    };
    let error = client.load_slot_image(2, &image).unwrap_err().to_string();
    assert!(error.contains("4041"), "{error}");
    drop(client);
    worker.join().unwrap();
}
#[test]
fn missing_initialization_getter_rejects_before_factory_replacement() {
    let (mut client, worker) = device(vec![]);
    client.capabilities.remove(&4040);
    let error = client.initialize_slot(2, 1001).unwrap_err().to_string();
    assert!(error.contains("4040"), "{error}");
    drop(client);
    worker.join().unwrap();
}

#[test]
fn slot_transfer_in_tag_mode_requires_explicit_lite_model() {
    for (model, allowed) in [(1, true), (2, false)] {
        let (mut client, worker) = device(vec![reply(1002, &[], &[0]), reply(1033, &[], &[model])]);
        assert_eq!(client.require_slot_idle().is_ok(), allowed);
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn restore_requires_checked_firmware_and_propagates_flash_failure() {
    let image = SlotImage {
        version: 1,
        tag_type: 100,
        identity: vec![],
        options: vec![],
        memory: vec![1, 2, 3, 4, 5],
    };
    let expected = crate::SlotSide {
        legacy_empty_name: false,
        tag_type: 100,
        enabled: true,
        name: "old".into(),
    };
    for fail in [false, true] {
        let mut requests = vec![
            reply(1044, &[0, 1, 1, 0, 100, 0, 100], &[0, 0, 0, 3]),
            reply(1044, &[1, 1, 1, 0, 14, 0, 0, 0, 3], &[0, 0, 0, 4]),
            reply(
                1044,
                &[
                    2, 0, 0, 0, 4, 0, 0, 1, 0, 100, 5, 0, 5, 0, 0, 0, 1, 2, 3, 4, 5,
                ],
                &[],
            ),
            (
                1044,
                vec![3, 0, 0, 0, 4, 0, 0],
                if fail { 0x70 } else { 0x68 },
                vec![],
            ),
        ];
        if !fail {
            requests.extend([
                reply(1043, &[1, 1], &[0, 0, 0, 5, 0, 14]),
                reply(
                    1043,
                    &[0, 0, 0, 5, 0, 0, 0, 14],
                    &[1, 0, 100, 5, 0, 5, 0, 0, 0, 1, 2, 3, 4, 5],
                ),
                reply(1043, &[0, 0, 0, 5], &[]),
            ]);
            let mut disabled = slots(100);
            disabled[1].3[3] = 0;
            requests.extend(disabled);
        }
        let (mut client, worker) = device(requests);
        client.capabilities.remove(&1044);
        assert!(
            client
                .prepare_slot_restore(2, &image, "", false, &expected)
                .is_err()
        );
        client.capabilities.insert(1044);
        let item = client
            .prepare_slot_restore(2, &image, "", false, &expected)
            .unwrap();
        assert_eq!(client.restore_slot_side(&item).is_err(), fail);
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn legacy_factory_refusal_stops_before_enable_and_restores_selection() {
    for refused in [1004, 1005] {
        let mut exchanges = vec![
            reply(1002, &[], &[1]),
            reply(1018, &[], &[0]),
            reply(1003, &[1], &[]),
            reply(1018, &[], &[1]),
        ];
        if refused == 1005 {
            exchanges.push(reply(1004, &[1, 0, 100], &[]));
        }
        exchanges.push((
            refused,
            vec![1, 0, 100],
            if refused == 1004 { 0x71 } else { 0x72 },
            vec![],
        ));
        exchanges.extend([
            reply(1018, &[], &[1]),
            reply(1003, &[0], &[]),
            reply(1018, &[], &[0]),
            reply(1009, &[], &[]),
        ]);
        let (mut client, worker) = device(exchanges);
        assert!(client.initialize_slot(2, 100).is_err());
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn legacy_slot_vacancy_refuses_readable_nicknames_even_when_empty() {
    for checked_names in [false, true] {
        for (status, name, expected) in [
            (0x68, b"saved".as_slice(), Some(false)),
            (0x68, b"", Some(false)),
            (0, b"", Some(false)),
            (0x71, b"", None),
        ] {
            let (mut client, worker) = device(vec![(1008, vec![1, 1], status, name.to_vec())]);
            client.capabilities.remove(&1046);
            if !checked_names {
                client.capabilities.remove(&1045);
            }
            assert_eq!(client.slot_vacant(2, Sense::Lf).unwrap(), expected);
            drop(client);
            worker.join().unwrap();
        }
    }
}

#[test]
fn checked_clear_requires_physical_vacancy_and_disabled_empty_metadata() {
    for missing in [1045, 1046] {
        let (mut client, worker) = device(vec![]);
        client.capabilities.remove(&missing);
        assert!(
            client
                .clear_slot(2, Sense::Lf)
                .unwrap_err()
                .to_string()
                .contains(&missing.to_string())
        );
        drop(client);
        worker.join().unwrap();
    }
    for fault in 0..=7 {
        let mut requests = vec![reply(1002, &[], &[1]), reply(1046, &[1, 1, 1], &[])];
        if fault == 1 {
            requests[1].2 = 0x70;
        } else {
            let vacant = match fault {
                2 => 0,
                3 => 2,
                _ => 1,
            };
            requests.push(reply(1046, &[1, 1, 0], &[vacant]));
            if vacant == 1 {
                let mut metadata = slots(if fault == 4 { 100 } else { 0 });
                metadata[1].3[3] = u8::from(fault == 5);
                if fault == 6 {
                    metadata[5].3 = b"leftover".to_vec();
                }
                if fault == 7 {
                    metadata.truncate(6);
                    metadata[5].2 = 0x71;
                }
                requests.extend(metadata);
            }
        }
        let (mut client, worker) = device(requests);
        assert_eq!(client.clear_slot(2, Sense::Lf).is_ok(), fault == 0);
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn named_and_unnamed_restore_clear_restore_reuses_the_same_side() {
    let image = SlotImage {
        version: 1,
        tag_type: 100,
        identity: vec![],
        options: vec![],
        memory: vec![1, 2, 3, 4, 5],
    };
    let expected = crate::SlotSide {
        legacy_empty_name: false,
        tag_type: 0,
        enabled: false,
        name: String::new(),
    };
    let names = ["", "test", ""];
    let mut exchanges = Vec::new();
    for name in names {
        let mut commit = vec![3, 0, 0, 0, 4, 1, name.len() as u8];
        commit.extend(name.as_bytes());
        let bytes = [1, 0, 100, 5, 0, 5, 0, 0, 0, 1, 2, 3, 4, 5];
        let mut chunk = vec![2, 0, 0, 0, 4, 0, 0];
        chunk.extend(bytes);
        exchanges.extend([
            reply(1044, &[0, 1, 1, 0, 0, 0, 100], &[0, 0, 0, 3]),
            reply(1044, &[1, 1, 1, 0, 14, 0, 0, 0, 3], &[0, 0, 0, 4]),
            reply(1044, &chunk, &[]),
            reply(1044, &commit, &[]),
            reply(1043, &[1, 1], &[0, 0, 0, 5, 0, 14]),
            reply(1043, &[0, 0, 0, 5, 0, 0, 0, 14], &bytes),
            reply(1043, &[0, 0, 0, 5], &[]),
        ]);
        let mut metadata = slots(100);
        metadata[5].3 = name.as_bytes().to_vec();
        exchanges.extend(metadata);
        exchanges.extend([
            reply(1002, &[], &[1]),
            reply(1046, &[1, 1, 1], &[]),
            reply(1046, &[1, 1, 0], &[1]),
        ]);
        let mut cleared = slots(0);
        cleared[1].3[3] = 0;
        exchanges.extend(cleared);
    }
    let (mut client, worker) = device(exchanges);
    for name in names {
        let plan = client
            .prepare_slot_restore(2, &image, name, true, &expected)
            .unwrap();
        client.restore_slot_side(&plan).unwrap();
        client.clear_slot(2, Sense::Lf).unwrap();
    }
    drop(client);
    worker.join().unwrap();
}

#[test]
fn activation_ats_limit_is_checked_before_serial_io() {
    let (mut client, worker) = device(vec![]);
    let mut image = SlotImage {
        version: 1,
        tag_type: 1103,
        identity: vec![4, 1, 2, 3, 4, 0, 0, 0, 254],
        options: vec![0; 3],
        memory: vec![0; 64],
    };
    image.identity.resize(9 + 254, 0);
    image.validate_load().unwrap();
    image.identity[8] = 255;
    image.identity.push(0);
    assert!(client.load_slot_image(1, &image).is_err());
    drop(client);
    worker.join().unwrap();
}

#[test]
fn backup_rejects_ambiguous_legacy_names_without_reading_slots() {
    let (mut client, worker) = device(vec![]);
    client.capabilities.remove(&1045);
    assert!(
        client
            .backup_slots()
            .unwrap_err()
            .to_string()
            .contains("1045")
    );
    drop(client);
    worker.join().unwrap();
}

#[test]
fn checked_nickname_absence_and_read_failure_are_distinct_on_both_passes() {
    for second_pass in [false, true] {
        let mut exchanges = Vec::new();
        if second_pass {
            let mut first = slots(100);
            first[4] = reply(1045, &[1, 2], b"saved");
            exchanges.extend(first);
        }
        let mut failed = slots(100);
        failed.truncate(6);
        failed[5].2 = 0x71;
        exchanges.extend(failed);
        let (mut client, worker) = device(exchanges);
        if second_pass {
            let metadata = client.backup_slots().unwrap();
            assert_eq!(metadata[1].hf.name, "saved");
            assert!(metadata[1].lf.name.is_empty());
        }
        assert!(
            client
                .backup_slots()
                .unwrap_err()
                .to_string()
                .contains("slot 2 Lf nickname")
        );
        drop(client);
        worker.join().unwrap();
    }
}

#[test]
fn legacy_empty_slot_name_survives_a_later_unknown_probe() {
    let mut requests = slots(0);
    for request in &mut requests[2..] {
        request.0 = 1008;
        if request.1 != [1, 1] {
            request.2 = 0x71;
        }
    }
    requests.push((1008, vec![1, 1], 0x71, vec![]));
    let (mut client, worker) = device(requests);
    client.capabilities.remove(&1045);
    client.capabilities.remove(&1046);
    let listing = client.slots().unwrap();
    let probe = client.slot_vacant(2, Sense::Lf).unwrap();
    assert_eq!(probe, None);
    assert_eq!(listing[1].lf.factory_vacancy(probe), Some(false));
    assert_eq!(listing[0].lf.factory_vacancy(None), None);
    drop(client);
    worker.join().unwrap();
}

#[test]
fn ordinary_slot_listing_still_accepts_legacy_missing_names() {
    let mut requests = slots(100);
    for request in &mut requests[2..] {
        request.0 = 1008;
        request.2 = 0x71;
    }
    let (mut client, worker) = device(requests);
    client.capabilities.remove(&1045);
    assert!(client.slots().unwrap()[1].lf.name.is_empty());
    drop(client);
    worker.join().unwrap();
}

#[test]
fn checked_type2_restore_preserves_counter_flags_and_checks_readback() {
    // Type 1105 has 20 user pages, three counters and ten extra pages.
    let mut memory = vec![0; 132];
    for (i, flag) in [0x80, 0x01, 0x83].into_iter().enumerate() {
        memory[83 + 4 * i] = flag;
    }
    let mut wire = vec![
        1, 4, 81, 4, 0, 132, 4, 0, 5, 1, 2, 3, 4, 0x44, 0, 0, 1, 2, 0, 0, 20,
    ];
    wire.extend(&memory);
    let snapshot = |slot, token, payload: &[u8]| {
        [
            reply(1043, &[slot, 2], &[0, 0, 0, token, 0, 153]),
            reply(1043, &[0, 0, 0, token, 0, 0, 0, 153], payload),
            reply(1043, &[0, 0, 0, token], &[]),
        ]
    };
    for corrupt in [false, true] {
        let mut requests = snapshot(0, 1, &wire).to_vec();
        let mut upload = vec![2, 0, 0, 0, 3, 0, 0];
        upload.extend(&wire);
        requests.extend([
            reply(1044, &[0, 1, 2, 0, 0, 4, 81], &[0, 0, 0, 2]),
            reply(1044, &[1, 1, 2, 0, 153, 0, 0, 0, 2], &[0, 0, 0, 3]),
            reply(1044, &upload, &[]),
            reply(1044, &[3, 0, 0, 0, 3, 1, 0], &[]),
        ]);
        let mut readback = wire.clone();
        if corrupt {
            readback[21 + 87] = 0;
        }
        requests.extend(snapshot(1, 4, &readback));
        if !corrupt {
            let mut metadata = slots(100);
            metadata[0].3[4..6].copy_from_slice(&1105u16.to_be_bytes());
            requests.extend(metadata);
        }
        let (mut client, worker) = device(requests);
        let image = client.read_frozen_slot_image(1, Sense::Hf).unwrap();
        assert_eq!(image.memory, memory);
        image.validate().unwrap();
        assert!(image.validate_load().is_err());
        assert!(client.load_slot_image(2, &image).is_err());
        let empty = crate::SlotSide {
            legacy_empty_name: false,
            tag_type: 0,
            enabled: false,
            name: String::new(),
        };
        let plan = client
            .prepare_slot_restore(2, &image, "", true, &empty)
            .unwrap();
        let result = client.restore_slot_side(&plan);
        if corrupt {
            assert!(result.unwrap_err().to_string().contains("image differs"));
        } else {
            result.unwrap();
        }
        drop(client);
        worker.join().unwrap();
    }
}
