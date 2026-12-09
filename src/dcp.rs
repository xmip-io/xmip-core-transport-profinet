//! The discovery and configuration protocol, IEC 61158-6-10 clause 4.3:
//! how a controller finds the devices on the wire and gives each its name,
//! before any cyclic frame goes.
//!
//! An identify request goes to the DCP multicast address under `FrameID`
//! `0xfefe`; every device answers under `0xfeff` with the blocks the
//! selector asked for, its name of station among them. A get or set goes
//! to one device under `0xfefd`. Every DCP frame is a service, a request or
//! a response, a transaction identifier the response echoes, and blocks of
//! option, suboption, length and data, each padded to an even length.

use codec::cursor::Cursor;
use codec::writer::ByteWriter;
use ethernet::Mac;
use transport::TransportError;
use transport::error::{Result, protocol_error};

/// The `EtherType` every PROFINET frame carries, DCP and cyclic alike.
pub const ETHERTYPE: u16 = 0x8892;

/// The multicast address an identify request goes to.
pub const MULTICAST: Mac = Mac([0x01, 0x0e, 0xcf, 0x00, 0x00, 0x00]);

/// The `FrameID` of an identify request, of an identify response, and of a
/// get or set and its response.
const IDENTIFY_REQUEST: u16 = 0xfefe;
const IDENTIFY_RESPONSE: u16 = 0xfeff;
const GET_SET: u16 = 0xfefd;

/// The device properties option, and its name of station suboption.
pub const OPTION_DEVICE: u8 = 0x02;
pub const SUBOPTION_NAME: u8 = 0x02;
/// The all selector: every option, every suboption.
const OPTION_ALL: u8 = 0xff;

/// What a DCP frame asks or answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Get = 3,
    Set = 4,
    Identify = 5,
}

/// The service a code names.
impl TryFrom<u8> for Service {
    type Error = TransportError;

    /// # Errors
    /// A code that is not one of the three.
    fn try_from(code: u8) -> Result<Self> {
        match code {
            3 => Ok(Self::Get),
            4 => Ok(Self::Set),
            5 => Ok(Self::Identify),
            other => Err(protocol_error(format!("DCP service {other} is not one"))),
        }
    }
}

/// One block: an option, a suboption, and its data — the block info of a
/// response or the qualifier of a set included, where the block has one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub option: u8,
    pub suboption: u8,
    pub data: Vec<u8>,
}

impl Block {
    /// The bytes the block takes in a frame: its option, suboption and
    /// length, its data, and the pad to an even length.
    fn on_wire(&self) -> Option<usize> {
        self.data
            .len()
            .checked_add(4)?
            .checked_add(usize::from(!self.data.len().is_multiple_of(2)))
    }
}

/// One DCP frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dcp {
    pub service: Service,
    pub response: bool,
    pub xid: u32,
    pub blocks: Vec<Block>,
}

impl Dcp {
    /// An identify request for everything, under `xid`.
    #[must_use]
    pub fn identify_all(xid: u32) -> Self {
        Self {
            service: Service::Identify,
            response: false,
            xid,
            blocks: vec![Block {
                option: OPTION_ALL,
                suboption: OPTION_ALL,
                data: Vec::new(),
            }],
        }
    }

    /// A set of the name of station to `name`, permanently, under `xid`.
    #[must_use]
    pub fn set_name(xid: u32, name: &str) -> Self {
        let mut data = vec![0x00, 0x01];
        data.extend_from_slice(name.as_bytes());
        Self {
            service: Service::Set,
            response: false,
            xid,
            blocks: vec![Block {
                option: OPTION_DEVICE,
                suboption: SUBOPTION_NAME,
                data,
            }],
        }
    }

    /// The response to this request carrying `blocks`.
    #[must_use]
    pub fn answered_with(&self, blocks: Vec<Block>) -> Self {
        Self {
            service: self.service,
            response: true,
            xid: self.xid,
            blocks,
        }
    }

    /// The name of station this frame carries, past its info or qualifier.
    #[must_use]
    pub fn name(&self) -> Option<String> {
        self.blocks
            .iter()
            .find(|block| block.option == OPTION_DEVICE && block.suboption == SUBOPTION_NAME)
            .and_then(|block| block.data.get(2..))
            .map(|name| String::from_utf8_lossy(name).into_owned())
    }

    /// The frame's payload: `FrameID`, header, blocks.
    ///
    /// # Errors
    /// A block, or the blocks together, longer than a DCP length says.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let length = self
            .blocks
            .iter()
            .try_fold(0usize, |length, block| length.checked_add(block.on_wire()?))
            .ok_or_else(|| protocol_error("DCP blocks longer than a length can count"))?;
        let frame_id = match (self.service, self.response) {
            (Service::Identify, false) => IDENTIFY_REQUEST,
            (Service::Identify, true) => IDENTIFY_RESPONSE,
            _ => GET_SET,
        };
        let mut out = Vec::with_capacity(length.saturating_add(12));
        out.u16_be(frame_id)
            .byte(self.service as u8)
            .byte(u8::from(self.response))
            .u32_be(self.xid)
            .u16_be(0)
            .u16_be(sixteen_bits(length)?);
        for block in &self.blocks {
            out.byte(block.option)
                .byte(block.suboption)
                .u16_be(sixteen_bits(block.data.len())?)
                .bytes(&block.data);
            if !block.data.len().is_multiple_of(2) {
                out.byte(0);
            }
        }
        Ok(out)
    }

    /// The DCP frame `payload` carries, or `None` where the `FrameID` is not
    /// DCP's — a cyclic frame, say.
    ///
    /// # Errors
    /// A DCP frame shorter than its header, a service that is not one of
    /// the three, or a block length past the end.
    pub fn decode(payload: &[u8]) -> Result<Option<Self>> {
        let mut cursor = Cursor::new(payload);
        let frame_id = cursor
            .u16_be()
            .map_err(|short| protocol_error(format!("shorter than a FrameID: {short}")))?;
        if !matches!(frame_id, IDENTIFY_REQUEST | IDENTIFY_RESPONSE | GET_SET) {
            return Ok(None);
        }
        let mut head = Cursor::new(cursor.take(10).map_err(|short| {
            protocol_error(format!("a DCP frame shorter than its header: {short}"))
        })?);
        let service = Service::try_from(head.byte()?)?;
        let response = head.byte()? == 1;
        let xid = head.u32_be()?;
        // The response delay a multicast request carries, reserved otherwise.
        head.skip(2)?;
        let length = usize::from(head.u16_be()?);
        let mut body =
            Cursor::new(cursor.take(length).map_err(|short| {
                protocol_error(format!("a DCP data length past the end: {short}"))
            })?);
        let mut blocks = Vec::new();
        while !body.is_empty() {
            let mut fixed = Cursor::new(body.take(4).map_err(|short| {
                protocol_error(format!("a DCP block shorter than its header: {short}"))
            })?);
            let option = fixed.byte()?;
            let suboption = fixed.byte()?;
            let len = usize::from(fixed.u16_be()?);
            let data = body.take(len).map_err(|short| {
                protocol_error(format!("a DCP block length past the end: {short}"))
            })?;
            blocks.push(Block {
                option,
                suboption,
                data: data.to_vec(),
            });
            body.advance(usize::from(!len.is_multiple_of(2)));
        }
        Ok(Some(Self {
            service,
            response,
            xid,
            blocks,
        }))
    }
}

/// `length` as the sixteen bits a DCP length has.
fn sixteen_bits(length: usize) -> Result<u16> {
    u16::try_from(length).map_err(|wide| {
        protocol_error(format!(
            "{length} bytes is more than a DCP length says: {wide}"
        ))
    })
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test reads the frames it built at known places"
)]
mod tests {
    use super::*;

    #[test]
    fn an_identify_request_and_its_response_round_trip() {
        let request = Dcp::identify_all(0x0102_0304);
        let payload = request.encode().expect("encode");
        assert_eq!(&payload[..2], &[0xfe, 0xfe]);
        assert_eq!(&payload[2..12], &[5, 0, 1, 2, 3, 4, 0, 0, 0, 4]);
        assert_eq!(&payload[12..], &[0xff, 0xff, 0, 0]);
        assert_eq!(
            Dcp::decode(&payload).expect("decode"),
            Some(request.clone())
        );
        let mut data = vec![0, 0];
        data.extend_from_slice(b"valve");
        let response = request.answered_with(vec![Block {
            option: OPTION_DEVICE,
            suboption: SUBOPTION_NAME,
            data,
        }]);
        let payload = response.encode().expect("encode");
        assert_eq!(&payload[..2], &[0xfe, 0xff]);
        assert_eq!(payload.len(), 12 + 4 + 8, "padded to even");
        let back = Dcp::decode(&payload).expect("decode").expect("dcp");
        assert_eq!(back, response);
        assert_eq!(back.name().as_deref(), Some("valve"));
        assert!(request.name().is_none());
    }

    #[test]
    fn a_set_names_the_station_and_a_cyclic_frame_is_not_dcp() {
        let set = Dcp::set_name(7, "drive-1");
        let payload = set.encode().expect("encode");
        assert_eq!(&payload[..2], &[0xfe, 0xfd]);
        assert_eq!(&payload[12..16], &[2, 2, 0, 9]);
        assert_eq!(&payload[16..18], &[0, 1], "permanent");
        assert_eq!(
            Dcp::decode(&payload)
                .expect("decode")
                .expect("dcp")
                .name()
                .as_deref(),
            Some("drive-1")
        );
        assert_eq!(Dcp::decode(&[0x80, 0x00, 1, 2]).expect("cyclic"), None);
        let long = Dcp::set_name(7, &"n".repeat(usize::from(u16::MAX)));
        assert!(
            long.encode().is_err(),
            "a block longer than its length says"
        );
    }

    #[test]
    fn what_is_not_dcp_is_refused() {
        assert!(Dcp::decode(&[0xfe]).is_err(), "no FrameID");
        assert!(Dcp::decode(&[0xfe, 0xfe, 5, 0]).is_err(), "short header");
        assert!(
            Dcp::decode(&[0xfe, 0xfe, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0]).is_err(),
            "service 9"
        );
        assert!(
            Dcp::decode(&[0xfe, 0xfe, 5, 0, 0, 0, 0, 0, 0, 0, 0, 8]).is_err(),
            "past the end"
        );
        assert!(
            Dcp::decode(&[0xfe, 0xfe, 5, 0, 0, 0, 0, 0, 0, 0, 0, 4, 2, 2, 0, 9]).is_err(),
            "block past"
        );
    }
}
