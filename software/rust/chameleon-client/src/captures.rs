//! Passive emulator capture logs: Classic auth taps, Type 2 passwords and
//! PicoPass reader MACs. These records feed offline recovery on the host.
use crate::{Client, Result, command::*};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(3);
const CLASSIC_RECORD: usize = 18;
const TYPE2_RECORD: usize = 4;
const PICOPASS_RECORD: usize = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassicCapture {
    pub block: u8,
    pub key_b: bool,
    pub nested: bool,
    pub uid: [u8; 4],
    pub nt: [u8; 4],
    pub nr: [u8; 4],
    pub ar: [u8; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Type2PasswordCapture {
    pub password: [u8; 4],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PicoPassMacCapture {
    pub csn: [u8; 8],
    pub cc: [u8; 8],
    pub nr: [u8; 4],
    pub mac: [u8; 4],
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("validated capture record length")
}

fn be_u32(bytes: &[u8]) -> Result<u32> {
    let bytes: [u8; 4] = bytes
        .try_into()
        .map_err(|_| "Invalid detection count reply")?;
    Ok(u32::from_be_bytes(bytes))
}

fn decode_classic(data: &[u8]) -> Result<Vec<ClassicCapture>> {
    if data.is_empty() || !data.len().is_multiple_of(CLASSIC_RECORD) {
        return Err("Invalid Classic detection log reply".into());
    }
    Ok(data
        .chunks_exact(CLASSIC_RECORD)
        .map(|record| ClassicCapture {
            block: record[0],
            key_b: record[1] & 0x01 != 0,
            nested: record[1] & 0x02 != 0,
            uid: array(&record[2..6]),
            nt: array(&record[6..10]),
            nr: array(&record[10..14]),
            ar: array(&record[14..18]),
        })
        .collect())
}

fn decode_type2(data: &[u8]) -> Result<Vec<Type2PasswordCapture>> {
    if data.is_empty() || !data.len().is_multiple_of(TYPE2_RECORD) {
        return Err("Invalid Type 2 detection log reply".into());
    }
    Ok(data
        .chunks_exact(TYPE2_RECORD)
        .map(|record| Type2PasswordCapture {
            password: array(record),
        })
        .collect())
}

fn decode_picopass(data: &[u8]) -> Result<Vec<PicoPassMacCapture>> {
    let count = *data.first().ok_or("Invalid PicoPass MAC reply")? as usize;
    if data.len() != 1 + count * PICOPASS_RECORD {
        return Err("Invalid PicoPass MAC reply".into());
    }
    Ok(data[1..]
        .chunks_exact(PICOPASS_RECORD)
        .map(|record| PicoPassMacCapture {
            csn: array(&record[0..8]),
            cc: array(&record[8..16]),
            nr: array(&record[16..20]),
            mac: array(&record[20..24]),
        })
        .collect())
}

impl Client {
    pub fn classic_detection_count(&mut self) -> Result<u32> {
        be_u32(&self.command(GET_CLASSIC_DETECTION_COUNT, &[], TIMEOUT)?)
    }

    pub fn classic_detection_enabled(&mut self) -> Result<bool> {
        match self
            .command(GET_CLASSIC_DETECTION_ENABLE, &[], TIMEOUT)?
            .as_slice()
        {
            [value] => Ok(*value != 0),
            _ => Err("Invalid Classic detection enable reply".into()),
        }
    }

    pub fn classic_detection_logs(&mut self) -> Result<Vec<ClassicCapture>> {
        let count = self.classic_detection_count()?;
        let mut logs = Vec::new();
        let mut index = 0u32;
        while index < count {
            let data = self.command(GET_CLASSIC_DETECTION_LOG, &index.to_be_bytes(), TIMEOUT)?;
            let chunk = decode_classic(&data)?;
            if chunk.len() as u32 > count - index {
                return Err("Classic detection log exceeds reported count".into());
            }
            index = index
                .checked_add(chunk.len() as u32)
                .ok_or("Classic detection log index overflow")?;
            logs.extend(chunk);
            if logs.len() > 100_000 {
                return Err("Classic detection log too large".into());
            }
        }
        Ok(logs)
    }

    /// Clear the retained Classic log without changing the active slot config.
    pub fn clear_classic_detection_log(&mut self) -> Result<()> {
        self.command(CLEAR_CLASSIC_DETECTION_LOG, &[], TIMEOUT)?;
        Ok(())
    }

    pub fn type2_detection_count(&mut self) -> Result<u32> {
        be_u32(&self.command(GET_TYPE2_DETECTION_COUNT, &[], TIMEOUT)?)
    }

    pub fn type2_detection_enabled(&mut self) -> Result<bool> {
        match self
            .command(GET_TYPE2_DETECTION_ENABLE, &[], TIMEOUT)?
            .as_slice()
        {
            [value] => Ok(*value != 0),
            _ => Err("Invalid Type 2 detection enable reply".into()),
        }
    }

    pub fn type2_detection_logs(&mut self) -> Result<Vec<Type2PasswordCapture>> {
        let count = self.type2_detection_count()?;
        let mut logs = Vec::new();
        let mut index = 0u32;
        while index < count {
            let data = self.command(GET_TYPE2_DETECTION_LOG, &index.to_be_bytes(), TIMEOUT)?;
            let chunk = decode_type2(&data)?;
            if chunk.len() as u32 > count - index {
                return Err("Type 2 detection log exceeds reported count".into());
            }
            index = index
                .checked_add(chunk.len() as u32)
                .ok_or("Type 2 detection log index overflow")?;
            logs.extend(chunk);
            if logs.len() > 100_000 {
                return Err("Type 2 detection log too large".into());
            }
        }
        Ok(logs)
    }

    /// Clear the retained Type 2 password log without changing the slot config.
    pub fn clear_type2_detection_log(&mut self) -> Result<()> {
        self.command(CLEAR_TYPE2_DETECTION_LOG, &[], TIMEOUT)?;
        Ok(())
    }

    pub fn picopass_macs(&mut self, clear: bool) -> Result<Vec<PicoPassMacCapture>> {
        let data = if clear {
            self.command(GET_PICOPASS_MACS, &[1], TIMEOUT)?
        } else {
            self.command(GET_PICOPASS_MACS, &[], TIMEOUT)?
        };
        decode_picopass(&data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::device;

    #[test]
    fn detection_records_decode_known_wire_bytes() {
        let mut record = [0u8; CLASSIC_RECORD];
        record[0] = 7;
        record[1] = 0x03;
        record[2..6].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        record[6..10].copy_from_slice(&[1, 2, 3, 4]);
        record[10..14].copy_from_slice(&[5, 6, 7, 8]);
        record[14..18].copy_from_slice(&[9, 10, 11, 12]);
        let parsed = decode_classic(&record).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].block, 7);
        assert!(parsed[0].key_b && parsed[0].nested);
        assert_eq!(parsed[0].uid, [0xDE, 0xAD, 0xBE, 0xEF]);
        assert!(decode_classic(&record[..17]).is_err());

        let password = decode_type2(&[0x11, 0x22, 0x33, 0x44]).unwrap();
        assert_eq!(password[0].password, [0x11, 0x22, 0x33, 0x44]);
        assert!(decode_type2(&[0x11, 0x22]).is_err());

        let mut macs = vec![1u8];
        macs.extend_from_slice(&[0xAA; 24]);
        let parsed = decode_picopass(&macs).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].csn, [0xAA; 8]);
        assert_eq!(parsed[0].mac, [0xAA; 4]);
        assert!(decode_picopass(&macs[..20]).is_err());
    }

    #[test]
    fn client_reads_and_clears_all_capture_logs_with_expected_wire_ids() {
        let mut classic = vec![0u8; CLASSIC_RECORD * 2];
        classic[0] = 5;
        classic[1] = 0x01;
        classic[2..6].copy_from_slice(&[1, 2, 3, 4]);
        classic[CLASSIC_RECORD] = 8;
        classic[CLASSIC_RECORD + 1] = 0x02;
        classic[CLASSIC_RECORD + 2..CLASSIC_RECORD + 6].copy_from_slice(&[1, 2, 3, 4]);
        let mut macs = vec![1u8];
        macs.extend_from_slice(&[0x5A; 24]);
        let (mut client, worker) = device(vec![
            (
                GET_CLASSIC_DETECTION_COUNT,
                vec![],
                0,
                2u32.to_be_bytes().to_vec(),
            ),
            (
                GET_CLASSIC_DETECTION_LOG,
                0u32.to_be_bytes().to_vec(),
                0,
                classic,
            ),
            (
                GET_TYPE2_DETECTION_COUNT,
                vec![],
                0,
                1u32.to_be_bytes().to_vec(),
            ),
            (
                GET_TYPE2_DETECTION_LOG,
                0u32.to_be_bytes().to_vec(),
                0,
                vec![0xAA, 0xBB, 0xCC, 0xDD],
            ),
            (GET_PICOPASS_MACS, vec![], 0, macs),
            (CLEAR_CLASSIC_DETECTION_LOG, vec![], 0, vec![]),
            (CLEAR_TYPE2_DETECTION_LOG, vec![], 0, vec![]),
            (GET_PICOPASS_MACS, vec![1], 0, vec![0]),
        ]);
        let logs = client.classic_detection_logs().unwrap();
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].block, 5);
        assert!(logs[0].key_b && !logs[0].nested);
        assert_eq!(logs[1].block, 8);
        assert!(logs[1].nested && !logs[1].key_b);
        let type2 = client.type2_detection_logs().unwrap();
        assert_eq!(type2[0].password, [0xAA, 0xBB, 0xCC, 0xDD]);
        let mac_captures = client.picopass_macs(false).unwrap();
        assert_eq!(mac_captures[0].csn, [0x5A; 8]);
        client.clear_classic_detection_log().unwrap();
        client.clear_type2_detection_log().unwrap();
        assert_eq!(client.picopass_macs(true).unwrap().len(), 0);
        drop(client);
        worker.join().unwrap();
    }
}
