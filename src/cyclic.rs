//! The real-time class 1 cyclic frame, IEC 61158-6-10 clause 4.7: a `FrameID`
//! in the class's range, the IO data, and the APDU status trailer — cycle
//! counter, data status, transfer status. Every cycle, whether or not
//! anything changed.
//!
//! The IO data is what the application layer laid out; here it carries one
//! chunk of a Stream under a four-byte prologue — the chunk's length, and a
//! flag on the last — so a Stream rides across as many cycles as it takes
//! and the far end knows where it ends.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use net::ceiling;
use transport::error::{Result, protocol_error};

use crate::declaration::{RT_CLASS_1_FIRST, RT_CLASS_1_LAST};

/// The IO data one cycle carries: the smallest `C_SDU` the class allows.
const IO_DATA: usize = 40;
/// One cycle's payload: the `FrameID`, the IO data, and the APDU status.
const FRAME: usize = 2 + IO_DATA + 4;
/// The length, the flag and two reserved bytes before a chunk.
const PROLOGUE: usize = 4;
/// The bytes of a Stream one cycle carries.
pub const CHUNK: usize = IO_DATA - PROLOGUE;

/// How far the cycle counter moves each cycle: a send clock of one
/// millisecond in units of 31.25 microseconds.
pub const CYCLE_STEP: u16 = 32;

/// A data status that says primary, valid, run, and nothing to report.
const DATA_STATUS_GOOD: u8 = 0x35;

/// One cyclic frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cyclic {
    pub frame_id: u16,
    pub io_data: Vec<u8>,
    pub cycle_counter: u16,
    pub data_status: u8,
    pub transfer_status: u8,
}

impl Cyclic {
    /// The frame's payload: `FrameID`, IO data padded to one cycle's, APDU
    /// status.
    ///
    /// # Errors
    /// IO data longer than one cycle carries.
    pub fn encode(&self) -> Result<Vec<u8>> {
        ceiling::within(self.io_data.len(), IO_DATA, "one cycle's IO data carries")?;
        let mut out = Vec::with_capacity(FRAME);
        out.u16_be(self.frame_id).bytes(&self.io_data);
        out.resize(2 + IO_DATA, 0);
        out.u16_be(self.cycle_counter)
            .byte(self.data_status)
            .byte(self.transfer_status);
        Ok(out)
    }

    /// The cyclic frame `payload` carries.
    ///
    /// # Errors
    /// A `FrameID` outside class 1, or a length that is not one cycle's.
    pub fn decode(payload: &[u8]) -> Result<Self> {
        if payload.len() != FRAME {
            return Err(protocol_error(format!(
                "{} bytes is not one cycle of {IO_DATA} bytes of IO data",
                payload.len()
            )));
        }
        let mut frame = Cursor::new(payload);
        let frame_id = frame.u16_be()?;
        if !(RT_CLASS_1_FIRST..=RT_CLASS_1_LAST).contains(&frame_id) {
            return Err(protocol_error(format!(
                "FrameID {frame_id:#06x} is not real-time class 1"
            )));
        }
        let io_data = frame.take(IO_DATA)?.to_vec();
        let cycle_counter = frame.u16_be()?;
        let data_status = frame.byte()?;
        let transfer_status = frame.byte()?;
        Ok(Self {
            frame_id,
            io_data,
            cycle_counter,
            data_status,
            transfer_status,
        })
    }

    /// The chunk of a Stream this cycle's IO data carries, and whether it
    /// is the last.
    ///
    /// # Errors
    /// IO data shorter than its prologue, or a prologue naming more than the
    /// IO data holds.
    pub fn chunk(&self) -> Result<(&[u8], bool)> {
        let mut io_data = Cursor::new(&self.io_data);
        let length = usize::from(io_data.u16_be()?);
        let last = io_data.byte()? & 0x01 != 0;
        io_data.skip(1)?;
        let chunk = io_data
            .take(length)
            .map_err(|short| protocol_error(format!("a chunk longer than the IO data: {short}")))?;
        Ok((chunk, last))
    }

    /// The cycle carrying `chunk` of a Stream at `cycle_counter`, flagged
    /// when it is the `last`.
    ///
    /// # Errors
    /// A chunk longer than its prologue's length says.
    fn carrying(frame_id: u16, chunk: &[u8], last: bool, cycle_counter: u16) -> Result<Self> {
        let length = u16::try_from(chunk.len()).map_err(|wide| {
            protocol_error(format!(
                "a chunk of {} bytes is more than its prologue says: {wide}",
                chunk.len()
            ))
        })?;
        let mut io_data = Vec::with_capacity(IO_DATA);
        io_data
            .u16_be(length)
            .byte(u8::from(last))
            .byte(0)
            .bytes(chunk);
        io_data.resize(IO_DATA, 0);
        Ok(Self {
            frame_id,
            io_data,
            cycle_counter,
            data_status: DATA_STATUS_GOOD,
            transfer_status: 0,
        })
    }
}

/// `payload` as the cycles that carry it under `frame_id`, counting from
/// `first_counter` a step a cycle, modulo the counter's sixteen bits: at
/// least one, so an empty Stream is one empty cycle with the last flag set.
///
/// # Errors
/// A chunk longer than its prologue says, which [`CHUNK`] keeps from
/// happening.
pub fn cycles(frame_id: u16, payload: &[u8], first_counter: u16) -> Result<Vec<Cyclic>> {
    let mut chunks = payload.chunks(CHUNK).peekable();
    let mut run = Vec::with_capacity(payload.len().div_ceil(CHUNK).max(1));
    let mut counter = first_counter;
    loop {
        // An empty Stream has no chunk: its one cycle carries none.
        let chunk = chunks.next().unwrap_or_default();
        let last = chunks.peek().is_none();
        run.push(Cyclic::carrying(frame_id, chunk, last, counter)?);
        if last {
            return Ok(run);
        }
        counter = counter.wrapping_add(CYCLE_STEP);
    }
}

/// The Stream a run of cycles carries, put together as each comes and
/// checked for continuity: each cycle counter one step past the last.
#[derive(Debug, Default)]
pub struct Assembly {
    bytes: Vec<u8>,
    /// The counter the next cycle carries, once one has come.
    expected: Option<u16>,
}

impl Assembly {
    /// This run with `cycle` after it, `most` bytes at most.
    ///
    /// # Errors
    /// A cycle missed, a data status that is not good, a chunk longer than
    /// its IO data, or a Stream over `most`.
    pub fn with(mut self, cycle: &Cyclic, most: usize) -> Result<Self> {
        if self
            .expected
            .is_some_and(|counter| cycle.cycle_counter != counter)
        {
            return Err(protocol_error("a cycle was missed"));
        }
        if cycle.data_status != DATA_STATUS_GOOD {
            return Err(protocol_error(format!(
                "a data status of {:#04x} is not good",
                cycle.data_status
            )));
        }
        let (chunk, _) = cycle.chunk()?;
        let gathered = self.bytes.len().saturating_add(chunk.len());
        ceiling::within(gathered, most, "Xmip reads in one run of cycles")?;
        self.bytes.extend_from_slice(chunk);
        self.expected = Some(cycle.cycle_counter.wrapping_add(CYCLE_STEP));
        Ok(self)
    }

    /// The Stream, once the cycle flagged last is in it.
    #[must_use]
    pub fn whole(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use net::MAX_BODY;

    /// What `run` carries, up to its cycle flagged last.
    fn assemble(run: Vec<Cyclic>) -> Result<Vec<u8>> {
        let mut assembly = Assembly::default();
        for cycle in run {
            assembly = assembly.with(&cycle, MAX_BODY)?;
            if cycle.chunk()?.1 {
                return Ok(assembly.whole());
            }
        }
        Err(protocol_error("the cycles ended before the last flag"))
    }

    #[test]
    fn a_stream_rides_as_many_cycles_as_it_takes_and_assembles_back() {
        let payload: Vec<u8> = (0..100u8).collect();
        let run = cycles(0x8000, &payload, 64).expect("cycles");
        assert_eq!(run.len(), 3, "36 + 36 + 28");
        assert_eq!(run[0].cycle_counter, 64);
        assert_eq!(run[2].cycle_counter, 128);
        assert_eq!(run[2].chunk().expect("chunk"), (&payload[72..], true));
        assert!(!run[0].chunk().expect("chunk").1);
        let wire = run[0].encode().expect("encode");
        assert_eq!(wire.len(), 46);
        assert_eq!(&wire[..2], &[0x80, 0x00]);
        assert_eq!(&wire[42..], &[0, 64, DATA_STATUS_GOOD, 0]);
        assert_eq!(Cyclic::decode(&wire).expect("decode"), run[0]);
        assert_eq!(assemble(run).expect("assemble"), payload);
        let empty = cycles(0x8001, &[], 0).expect("cycles");
        assert_eq!(empty.len(), 1);
        assert_eq!(assemble(empty).expect("empty"), Vec::<u8>::new());
    }

    #[test]
    fn a_missed_cycle_a_bad_status_and_no_end_are_refused() {
        let payload = [7u8; 80];
        let mut run = cycles(0x8000, &payload, 0).expect("cycles");
        run.remove(1);
        assert!(assemble(run).is_err(), "a cycle was missed");
        let mut run = cycles(0x8000, &payload, 0).expect("cycles");
        run[0].data_status = 0x15;
        assert!(assemble(run).is_err(), "not valid");
        let mut run = cycles(0x8000, &payload, 0).expect("cycles");
        run.pop();
        assert!(assemble(run).is_err(), "no end");
        let mut lying = cycles(0x8000, &[1], 0).expect("cycles");
        lying[0].io_data[1] = 200;
        assert!(assemble(lying).is_err(), "a chunk longer than the IO data");
        let mut cut = cycles(0x8000, &[1], 0).expect("cycles");
        cut[0].io_data.truncate(3);
        assert!(assemble(cut).is_err(), "IO data shorter than its prologue");
        let mut over = cycles(0x8000, &[1], 0).expect("cycles");
        over[0].io_data.push(0);
        assert!(over[0].encode().is_err(), "more than one cycle carries");
    }

    #[test]
    fn a_run_longer_than_the_counter_counts_steps_on_through_its_wrap() {
        let payload = vec![7u8; CHUNK * 65_538];
        let run = cycles(0x8000, &payload, 0).expect("cycles");
        assert_eq!(run[65_537].cycle_counter, CYCLE_STEP);
        assert_eq!(assemble(run).expect("past the wrap"), payload);
    }

    #[test]
    fn what_is_not_a_class_1_cycle_is_refused() {
        assert!(Cyclic::decode(&[0x80, 0x00, 1]).is_err(), "short");
        let mut wire = cycles(0x8000, &[], 0).expect("cycles")[0]
            .encode()
            .expect("encode");
        wire[0] = 0xc0;
        assert!(Cyclic::decode(&wire).is_err(), "class 3");
        wire[0] = 0xfe;
        wire[1] = 0xfe;
        assert!(Cyclic::decode(&wire).is_err(), "DCP");
    }
}
