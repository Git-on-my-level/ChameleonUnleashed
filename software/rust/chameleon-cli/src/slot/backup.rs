//! A self-contained backup keeps file names and paths out of the restore plan.
use super::*;
use chameleon_client::{SlotImage, SlotSide, validate_name};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::{Read, Write},
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Backup {
    version: u8,
    sides: Vec<SavedSide>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedSide {
    slot: u8,
    sense: Sense,
    name: String,
    enabled: bool,
    image: SlotImage,
}

#[derive(Clone)]
pub(super) struct Mapping {
    source: u8,
    sense: Option<Sense>,
    destination: u8,
}

pub(super) fn mapping(value: &str) -> std::result::Result<Mapping, String> {
    let error = "Use SOURCE:DEST with slots 1–8, e.g. 1:5, 2hf:6 or 3lf:6";
    let number = |s: &str| {
        s.parse::<u8>()
            .ok()
            .filter(|n| (1..=8).contains(n))
            .ok_or(error)
    };
    let (source, destination) = value.split_once(':').ok_or(error)?;
    let (source, sense) = if let Some(n) = source.strip_suffix("hf") {
        (n, Some(Sense::Hf))
    } else if let Some(n) = source.strip_suffix("lf") {
        (n, Some(Sense::Lf))
    } else {
        (source, None)
    };
    Ok(Mapping {
        source: number(source)?,
        sense,
        destination: number(destination)?,
    })
}

pub(super) struct WriteSide<'a> {
    destination: u8,
    saved: &'a SavedSide,
}

impl WriteSide<'_> {
    fn label(&self) -> String {
        format!("slot {} {:?}", self.destination, self.saved.sense)
    }

    fn current<'a>(&self, slots: &'a [Slot]) -> &'a SlotSide {
        slots[usize::from(self.destination - 1)].side(self.saved.sense)
    }
}

impl Backup {
    fn validate(&self) -> Result<()> {
        if self.version != 1 {
            return Err("Unsupported slot backup version".into());
        }
        for (i, side) in self.sides.iter().enumerate() {
            if !(1..=8).contains(&side.slot)
                || side.image.sense()? != side.sense
                || self.sides[..i]
                    .iter()
                    .any(|s| (s.slot, s.sense) == (side.slot, side.sense))
            {
                return Err(format!(
                    "Invalid or duplicate backup side {} {:?}",
                    side.slot, side.sense
                )
                .into());
            }
            if !side.name.is_empty() {
                validate_name(&side.name)?;
            }
            side.image
                .validate()
                .map_err(|e| format!("Backup slot {} {:?}: {e}", side.slot, side.sense))?;
        }
        Ok(())
    }

    pub(super) fn read(file: &Path) -> Result<Self> {
        const LIMIT: u64 = 1024 * 1024;
        let mut bytes = Vec::new();
        fs::File::open(file)?
            .take(LIMIT + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err("Slot backup exceeds 1 MiB".into());
        }
        let backup: Self = serde_json::from_slice(&bytes)?;
        backup.validate()?;
        Ok(backup)
    }

    fn write_checked(
        &self,
        output: &Path,
        before: &[Slot],
        after: Result<Vec<Slot>>,
    ) -> Result<()> {
        if after? != before {
            return Err("Slot metadata changed during backup. Retry with the device idle".into());
        }
        self.validate()?;
        let bytes = serde_json::to_vec_pretty(self)?;
        let mut options = fs::OpenOptions::new();
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.write(true).create_new(true).open(output)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        Ok(())
    }

    pub(super) fn plan(&self, mappings: &[Mapping]) -> Result<Vec<WriteSide<'_>>> {
        let mut plan = Vec::new();
        if mappings.is_empty() {
            for saved in &self.sides {
                plan.push(WriteSide {
                    destination: saved.slot,
                    saved,
                });
            }
        }
        for map in mappings {
            let before = plan.len();
            for saved in self
                .sides
                .iter()
                .filter(|s| s.slot == map.source && map.sense.is_none_or(|sense| s.sense == sense))
            {
                if plan
                    .iter()
                    .any(|w| w.saved.slot == saved.slot && w.saved.sense == saved.sense)
                {
                    return Err(
                        format!("Repeated source slot {} {:?}", saved.slot, saved.sense).into(),
                    );
                }
                let write = WriteSide {
                    destination: map.destination,
                    saved,
                };
                if plan
                    .iter()
                    .any(|w| w.destination == map.destination && w.saved.sense == saved.sense)
                {
                    return Err(format!("Multiple mappings target {}", write.label()).into());
                }
                plan.push(write);
            }
            if before == plan.len() {
                return Err(
                    format!("Requested image missing from backup slot {}", map.source).into(),
                );
            }
        }
        for write in &plan {
            write
                .saved
                .image
                .validate()
                .map_err(|e| format!("Cannot restore {}: {e}", write.label()))?;
        }
        Ok(plan)
    }
}

pub(super) fn check_output(output: &Path) -> Result<()> {
    if output.try_exists()? {
        return Err("Backup already exists; choose a new file".into());
    }
    if output.extension().is_none_or(|ext| ext != "json") {
        return Err("Choose a .json backup file".into());
    }
    Ok(())
}

fn collect(slots: &[Slot], mut read: impl FnMut(u8, Sense) -> Result<SlotImage>) -> Result<Backup> {
    let mut sides = Vec::new();
    for slot in slots {
        for sense in [Sense::Hf, Sense::Lf] {
            let side = slot.side(sense);
            if side.tag_type == 0 {
                continue;
            }
            let image = read(slot.number, sense)
                .map_err(|e| format!("Backup slot {} {sense:?}: {e}", slot.number))?;
            if image.tag_type != side.tag_type {
                return Err(format!("Slot {} {sense:?} changed during backup", slot.number).into());
            }
            sides.push(SavedSide {
                slot: slot.number,
                sense,
                name: side.name.clone(),
                enabled: side.enabled,
                image,
            });
        }
    }
    Ok(Backup { version: 1, sides })
}

pub(super) fn save(client: &mut Client, output: &Path) -> Result<()> {
    let slots = client.backup_slots()?;
    let backup = collect(&slots, |n, s| client.read_frozen_slot_image(n, s))?;
    backup.write_checked(output, &slots, client.backup_slots())?;
    ui::result(
        true,
        format!("Saved {} sides to {}", backup.sides.len(), output.display()),
    );
    Ok(())
}

fn replacements(plan: &[WriteSide], slots: &[Slot], replace: bool) -> Result<Vec<String>> {
    let occupied: Vec<_> = plan
        .iter()
        .filter(|w| w.current(slots).tag_type != 0)
        .map(WriteSide::label)
        .collect();
    if !replace && !occupied.is_empty() {
        return Err(format!(
            "Occupied: {}. Choose other slots or use --replace",
            occupied.join(", ")
        )
        .into());
    }
    Ok(occupied)
}

fn apply(plan: &[WriteSide], mut write: impl FnMut(usize) -> Result<()>) -> Result<()> {
    let mut completed = Vec::new();
    for (index, item) in plan.iter().enumerate() {
        if let Err(error) = write(index) {
            let done = if completed.is_empty() {
                "none".into()
            } else {
                completed.join(", ")
            };
            return Err(format!(
                "Restore stopped at {} (may be partially changed): {error}. Already restored and verified: {done}",
                item.label()
            ).into());
        }
        completed.push(item.label());
    }
    Ok(())
}

pub(super) fn restore(
    client: &mut Client,
    plan: &[WriteSide],
    replace: bool,
    yes: bool,
    allowed: bool,
) -> Result<()> {
    let slots = client.slots()?;
    let occupied = replacements(plan, &slots, replace)?;
    if plan.is_empty() {
        ui::line("Backup", &["No occupied sides".into()]);
        return Ok(());
    }
    if !occupied.is_empty() && !allowed && !yes {
        return Err("Replacing occupied sides requires --replace --yes outside the console".into());
    }
    client.require_slot_idle()?;
    let mut prepared = Vec::new();
    for item in plan {
        let s = item.saved;
        prepared.push(
            client
                .prepare_slot_restore(
                    item.destination,
                    &s.image,
                    &s.name,
                    s.enabled,
                    item.current(&slots),
                )
                .map_err(|e| format!("Cannot restore {}: {e}", item.label()))?,
        );
    }
    ui::warning(
        "Serial restore is not atomic. Keep the device connected and avoid other slot changes",
    );
    if !occupied.is_empty()
        && !selection::confirm(&format!("Replace {}?", occupied.join(", ")), yes, allowed)?
    {
        return Ok(());
    }
    apply(plan, |index| client.restore_slot_side(&prepared[index]))?;
    ui::result(true, format!("Restored and verified {} sides", plan.len()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn slots() -> Vec<Slot> {
        let empty = SlotSide {
            legacy_empty_name: false,
            tag_type: 0,
            name: String::new(),
            enabled: false,
        };
        let mut slots: Vec<_> = (1..=8)
            .map(|number| Slot {
                number,
                hf: empty.clone(),
                lf: empty.clone(),
            })
            .collect();
        slots[0].hf = SlotSide {
            legacy_empty_name: false,
            tag_type: 1103,
            name: "Card α".into(),
            enabled: true,
        };
        slots[0].lf = SlotSide {
            legacy_empty_name: false,
            tag_type: 100,
            name: String::new(),
            enabled: false,
        };
        slots[7].lf = SlotSide {
            legacy_empty_name: false,
            tag_type: 100,
            name: "Other".into(),
            enabled: true,
        };
        slots
    }

    fn backup() -> Backup {
        collect(&slots(), |number, sense| {
            Ok(match sense {
                Sense::Hf => SlotImage {
                    version: 1,
                    tag_type: 1103,
                    identity: vec![4, 1, 2, 3, 4, 5, 6, 7, 0],
                    options: vec![1, 2, 0],
                    memory: (0..64).collect(),
                },
                Sense::Lf => SlotImage {
                    version: 1,
                    tag_type: 100,
                    identity: vec![],
                    options: vec![],
                    memory: vec![number; 5],
                },
            })
        })
        .unwrap()
    }

    #[test]
    fn mixed_backup_round_trips_all_occupied_sides_and_never_clobbers() {
        let backup = backup();
        assert_eq!(backup.sides.len(), 3);
        let path = std::env::temp_dir().join(format!(
            "slot-backup-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let before = slots();
        assert!(
            backup
                .write_checked(&path, &before, Err("nickname read failed".into()))
                .is_err()
        );
        assert!(!path.exists());
        let mut changed = slots();
        changed[0].hf.name.clear();
        assert!(backup.write_checked(&path, &before, Ok(changed)).is_err());
        assert!(!path.exists());
        backup.write_checked(&path, &before, Ok(slots())).unwrap();
        assert!(check_output(&path).is_err());
        assert!(
            Backup {
                version: 1,
                sides: vec![]
            }
            .write_checked(&path, &before, Ok(slots()))
            .is_err()
        );
        let restored = Backup::read(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert_eq!(
            serde_json::to_value(&backup).unwrap(),
            serde_json::to_value(&restored).unwrap()
        );
        assert_eq!(restored.sides[0].name, "Card α");
        assert!(!restored.sides[1].enabled);
        assert_eq!(restored.sides[2].image.memory, [8; 5]);
        assert_eq!(restored.plan(&[]).unwrap()[2].destination, 8);
    }

    #[test]
    fn invalid_version_slot_sense_name_or_payload_is_rejected() {
        let mut b = backup();
        b.version = 2;
        assert!(b.validate().is_err());
        b.version = 1;
        b.sides[2].slot = 1;
        assert!(b.validate().is_err());
        b.sides[2].slot = 0;
        assert!(b.validate().is_err());
        b.sides[2].slot = 8;
        b.sides[2].sense = Sense::Hf;
        assert!(b.validate().is_err());
        b.sides[2].sense = Sense::Lf;
        b.sides[2].name = "invalid\n".into();
        assert!(b.validate().is_err());
        b.sides[2].name.clear();
        b.sides[2].image.memory.pop();
        assert!(b.validate().is_err());
        let wrong_side = b.sides.remove(1).image;
        assert!(collect(&slots(), |_, _| Ok(wrong_side.clone())).is_err());
    }

    #[test]
    fn ats_limits_are_checked_even_when_only_the_other_side_is_selected() {
        let mut b = backup();
        b.sides[0].image.identity[8] = 254;
        b.sides[0].image.identity.resize(9 + 254, 0);
        b.validate().unwrap();
        assert!(b.plan(&[mapping("1lf:2").unwrap()]).is_ok());
        b.sides[0].image.identity[8] = 255;
        b.sides[0].image.identity.push(0);
        assert!(b.validate().is_err());
    }

    #[test]
    fn checked_restore_plan_keeps_type2_counter_flags_from_json() {
        let mut backup = backup();
        let image = &mut backup.sides[0].image;
        image.tag_type = 1100;
        image.memory.resize(224, 0);
        image.memory[183] = 0x81;
        assert!(image.validate_load().is_err());
        let bytes = serde_json::to_vec(&backup).unwrap();
        let saved: Backup = serde_json::from_slice(&bytes).unwrap();
        saved.validate().unwrap();
        let plan = saved.plan(&[mapping("1hf:4").unwrap()]).unwrap();
        assert_eq!(plan[0].saved.image.memory[183], 0x81);
        assert_eq!(plan[0].destination, 4);
    }

    #[test]
    fn mappings_respect_sides_conflicts_and_disabled_occupancy() {
        let backup = backup();
        for invalid in ["0:1", "9:2", "1:9", "hf:2", "1", "3:2lf"] {
            assert!(mapping(invalid).is_err());
        }
        assert!(
            backup
                .plan(&[mapping("1:2").unwrap(), mapping("1hf:3").unwrap()])
                .is_err()
        );
        assert!(backup.plan(&[mapping("8hf:3").unwrap()]).is_err());
        assert!(
            backup
                .plan(&[mapping("1:3").unwrap(), mapping("8:3").unwrap()])
                .is_err()
        );
        let plan = backup
            .plan(&[mapping("1hf:8").unwrap(), mapping("8lf:1").unwrap()])
            .unwrap();
        assert!(
            replacements(&plan[..1], &slots(), false)
                .unwrap()
                .is_empty()
        );
        assert!(replacements(&plan, &slots(), false).is_err());
        assert_eq!(replacements(&plan, &slots(), true).unwrap(), ["slot 1 Lf"]);
        let args = [
            "chameleon",
            "slot",
            "restore",
            "one.json",
            "--map",
            "1:3",
            "--yes",
        ];
        assert!(crate::Cli::try_parse_from(args).is_err());
        assert!(crate::Cli::try_parse_from(args.into_iter().chain(["--replace"])).is_ok());
    }

    #[test]
    fn later_failure_names_only_completed_destinations_and_stops() {
        let b = backup();
        let plan = b
            .plan(&[mapping("1:5").unwrap(), mapping("8:6").unwrap()])
            .unwrap();
        let mut calls = 0;
        let result = apply(&plan, |_| {
            calls += 1;
            if calls == 2 {
                return Err("disconnect".into());
            }
            Ok(())
        });
        let message = result.unwrap_err().to_string();
        assert_eq!(calls, 2);
        assert!(message.contains("slot 5 Lf") && message.contains("disconnect"));
        assert!(message.ends_with("verified: slot 5 Hf"));
    }
}
