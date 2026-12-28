#![forbid(unsafe_code)]
// A wire parser: what the wire says is counted and indexed checked
// (learn-rust-design.md rule 13).
#![cfg_attr(
    not(test),
    warn(clippy::arithmetic_side_effects, clippy::indexing_slicing)
)]

//! Streams that ride PROFINET's cyclic IO data. One Stream is a run of
//! real-time class 1 frames: a chunk in each cycle's IO data, the cycle
//! counter stepping, the last cycle flagged, as many cycles as it takes.
//!
//! PROFINET is the process industry's Ethernet: the real-time classes
//! bypass IP altogether, a controller and a device exchanging one frame
//! each per cycle under `EtherType` `0x8892`, and DCP finding and naming
//! the devices before any cycle runs. What is here is DCP identify and set
//! ([`dcp`]), the cyclic frame with its APDU status trailer ([`cyclic`]),
//! a controller that speaks both, and [`Device`] — an IO device on an
//! in-process link that answers DCP and mirrors the outputs it is sent back
//! as its inputs, for tests and the loopback. The carrier is
//! `xmip-core-transport-ethernet`: this crate rides its [`Link`] and
//! [`Frame`] rather than knowing a wire of its own.
//!
//! The origin URI names the link, the device and the `FrameID`:
//! `profinet://<link>/<device mac>?frame=0x8000`. A target may name the
//! device, `profinet://<link>/<mac>`, or nothing for the configured one.
//!
//! **Acceptance is at-most-once here** ([`AT_MOST_ONCE`]): cyclic IO data
//! is process data, sent again every cycle and acknowledged by nobody, so
//! the run is off the wire as it is read. Each Stream arrives whole, its
//! cycles assembled.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`]. The real-time class 1 `FrameID`s a Location's `frame_id`
//! is held to and the wait it takes unless it says are declared there with
//! it.

#[cfg(feature = "default")]
mod configured;
#[cfg(feature = "default")]
pub mod cyclic;
#[cfg(feature = "default")]
pub mod dcp;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
mod device;

#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use cyclic::Cyclic;
#[cfg(feature = "default")]
pub use dcp::{Block, Dcp, Service};
#[cfg(feature = "default")]
pub use device::Device;
#[cfg(feature = "default")]
use ethernet::{Frame, Link, Mac};
#[cfg(feature = "default")]
use net::{MAX_BODY, Target};
#[cfg(feature = "default")]
use transport::ArrivalIdentity;
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::held::Held;
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Transport};

#[cfg(feature = "default")]
use crate::cyclic::{Assembly, CYCLE_STEP};
#[cfg(feature = "default")]
use crate::dcp::{ETHERTYPE, MULTICAST};
#[cfg(feature = "default")]
use crate::declaration::{DEFAULT_TIMEOUT, RT_CLASS_1_FIRST};

/// Why a PROFINET Stream cannot be acknowledged after the receive cycle.
#[cfg(feature = "default")]
pub const AT_MOST_ONCE: &str = "PROFINET cyclic IO data is acknowledged by nobody: each cycle \
                                is process data, off the wire as it is read";

/// The controller's side of one link, exchanging cycles with one device.
#[cfg(feature = "default")]
#[derive(Clone, Debug)]
pub struct ProfinetTransport {
    link: Arc<dyn Link>,
    controller: Mac,
    device: Mac,
    frame_id: u16,
    timeout: Duration,
    cycle: Arc<AtomicU16>,
    xid: Arc<AtomicU32>,
}

#[cfg(feature = "default")]
impl ProfinetTransport {
    /// A controller at `controller` on `link`, cycling with `device` under
    /// the first class 1 `FrameID`.
    #[must_use]
    pub fn new(link: Arc<dyn Link>, controller: Mac, device: Mac) -> Self {
        Self {
            link,
            controller,
            device,
            frame_id: RT_CLASS_1_FIRST,
            timeout: DEFAULT_TIMEOUT,
            cycle: Arc::new(AtomicU16::new(0)),
            xid: Arc::new(AtomicU32::new(1)),
        }
    }

    /// Cycle under another class 1 `FrameID`.
    #[must_use]
    pub const fn under(mut self, frame_id: u16) -> Self {
        self.frame_id = frame_id;
        self
    }

    /// `profinet://<link>/<mac>?frame=0x<frame id>`.
    #[must_use]
    pub fn origin(&self, device: Mac) -> String {
        format!(
            "profinet://{}/{device}?frame={:#06x}",
            self.link.name(),
            self.frame_id
        )
    }

    /// Who is on the wire: every device that answers an identify, with
    /// its name of station, until the link is quiet or the wait is over.
    ///
    /// # Errors
    /// Where the link could not be written or read.
    pub fn identify(&self) -> Result<Vec<(Mac, String)>> {
        let request = Dcp::identify_all(self.xid.fetch_add(1, Ordering::Relaxed));
        self.link.transmit(&Frame::new(
            MULTICAST,
            self.controller,
            ETHERTYPE,
            &request.encode()?,
        )?)?;
        let mut found = Vec::new();
        // A quiet link and the deadline both end the gathering; a busy one
        // no longer holds it open.
        self.link.awaiting(self.timeout, |frame| {
            let Some(frame) = frame else {
                return Ok(Some(()));
            };
            if let Ok(Some(answer)) = Dcp::decode(&frame.payload)
                && answer.response
                && answer.xid == request.xid
            {
                found.push((frame.source, answer.name().unwrap_or_default()));
            }
            Ok(None)
        })?;
        Ok(found)
    }

    /// Name the device at `device` `name`, and wait for it to say so.
    ///
    /// # Errors
    /// A device that does not answer, or the link could not be used.
    pub fn set_name(&self, device: Mac, name: &str) -> Result<()> {
        let request = Dcp::set_name(self.xid.fetch_add(1, Ordering::Relaxed), name);
        self.link.transmit(&Frame::new(
            device,
            self.controller,
            ETHERTYPE,
            &request.encode()?,
        )?)?;
        let answered = self.link.awaiting(self.timeout, |frame| {
            // A frame that is not a DCP answer to this request is not ours.
            Ok(frame
                .and_then(|frame| Dcp::decode(&frame.payload).ok().flatten())
                .filter(|answer| answer.response && answer.xid == request.xid))
        })?;
        match answered {
            Some(_) => Ok(()),
            None => Err(protocol_error("the device did not answer the set")),
        }
    }

    /// `bytes` to `device` as cycles of output data.
    ///
    /// # Errors
    /// Where the link refused a frame.
    fn cycle_out(&self, device: Mac, bytes: &[u8]) -> Result<()> {
        let first = self.cycle.load(Ordering::Relaxed);
        let run = cyclic::cycles(self.frame_id, bytes, first)?;
        // The next run counts on one step past this one's last cycle,
        // however long it was, modulo the counter's sixteen bits.
        let last = run.last().map_or(first, |cycle| cycle.cycle_counter);
        self.cycle.fetch_add(
            last.wrapping_sub(first).wrapping_add(CYCLE_STEP),
            Ordering::Relaxed,
        );
        for cycle in run {
            self.link.transmit(&Frame::new(
                device,
                self.controller,
                ETHERTYPE,
                &cycle.encode()?,
            )?)?;
        }
        Ok(())
    }

    /// The next Stream the cycles on the link carry to this controller, or
    /// `None` when the link is quiet. Acceptance is at-most-once
    /// ([`AT_MOST_ONCE`]).
    ///
    /// # Errors
    /// A run of cycles that misses one, never ends or carries more than
    /// [`MAX_BODY`], or a link that could not be read.
    fn cycle_in(&self) -> Result<Option<Arrived>> {
        self.cycles_within(MAX_BODY)
    }

    /// [`Self::cycle_in`], under `most` bytes. A run refused is read on to
    /// its last cycle, none of it held, so the next run is read from its
    /// first.
    fn cycles_within(&self, most: usize) -> Result<Option<Arrived>> {
        let mut run: Option<Result<Assembly>> = None;
        // `Some(from)` is the run's last cycle and the device it came from,
        // `Some(None)` a quiet link before any cycle came.
        let heard = self.link.awaiting(self.timeout, |frame| match frame {
            Some(frame)
                if frame.ethertype == ETHERTYPE
                    && frame.destination == self.controller
                    && let Ok(cycle) = Cyclic::decode(&frame.payload) =>
            {
                let last = cycle.chunk()?.1;
                let so_far = run.take().unwrap_or_else(|| Ok(Assembly::default()));
                run = Some(so_far.and_then(|gathered| gathered.with(&cycle, most)));
                Ok(last.then_some(Some(frame.source)))
            }
            None if run.is_none() => Ok(Some(None)),
            Some(_) | None => Ok(None),
        })?;
        let from = match heard {
            Some(Some(from)) => from,
            // Nothing for this controller, on a quiet link or a busy one.
            Some(None) => return Ok(None),
            None if run.is_none() => return Ok(None),
            None => return Err(protocol_error("the cycles stopped before the last")),
        };
        let assembled = run.ok_or_else(|| protocol_error("no cycle came"))??;
        let origin = self.origin(from);
        Ok(Some(
            Arrived::whole(
                origin,
                assembled.whole(),
                Acknowledgement::at_most_once(AT_MOST_ONCE),
            )
            .observing_peer_mac(&from),
        ))
    }
}

#[cfg(feature = "default")]
impl Transport for ProfinetTransport {
    fn name(&self) -> &'static str {
        "profinet"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Ordered("one line or bus, answered in the order it speaks")
    }

    fn waiting(&self) -> transport::Waiting {
        transport::Waiting::Waits("a read of the link waits for a cycle or its timeout")
    }

    /// Nothing on the link is not an error: an empty vector. Acceptance is at-most-once here:
    /// cyclic IO data has no acknowledgement to defer ([`AT_MOST_ONCE`]).
    fn receive_up_to(&self, _most: usize) -> Result<Vec<Arrived>> {
        Ok(self.cycle_in()?.into_iter().collect())
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one record write carries the whole body")
    }

    fn taking(&self) -> transport::Taking {
        transport::Taking::Whole("a body is put together from its cycles before it is handed over")
    }

    /// `target` may name a device, `profinet://eth0/02:00:00:00:00:02`,
    /// overriding the transport's.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        let device = match Target::under(Self::SCHEMES, target).map(|named| named.path()) {
            Some(mac) if !mac.is_empty() => mac.parse()?,
            _ => self.device,
        };
        self.cycle_out(device, bytes)
    }
}

#[cfg(feature = "default")]
impl ProfinetTransport {
    /// Both ends on one in-process link: a controller and one device named
    /// `loopback`, the loopback timeout on the controller.
    #[must_use]
    pub fn loopback() -> Self {
        let device = Mac([0x02, 0, 0, 0, 0, 2]);
        Self::new(
            Arc::new(Device::new(device, "loopback".to_owned())),
            Mac([0x02, 0, 0, 0, 0, 1]),
            device,
        )
        .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

/// A Stream of any length rides as many cycles as it takes: no ceiling is a
/// fact of the protocol.
#[cfg(feature = "default")]
impl Loopback for ProfinetTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::PEER_MAC
    }

    /// The device mirroring the outputs it was sent, until they are read back
    /// as its inputs.
    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let controller = self.clone();
        Ok(Box::new(Held::new(
            format!("profinet://{}/{}", self.link.name(), self.device),
            move || {
                controller
                    .cycle_in()?
                    .ok_or_else(|| protocol_error("no cycle came back from the device"))?
                    .taken()
            },
        )))
    }

    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        self.send(address, payload)
    }

    /// In order on one thread: the device mirrors as the controller
    /// transmits, so the cycles go out first and the read-back takes them.
    fn exchanges_in_order(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use transport::payload::edge_payloads;

    #[test]
    fn a_loopback_round_cycles_a_stream_out_and_mirrors_it_back() {
        let loopback = ProfinetTransport::loopback();
        let arrived = loopback.round(b"one cycle").expect("round");
        assert_eq!(arrived.bytes, b"one cycle");
        assert_eq!(
            arrived.origin_uri,
            "profinet://loopback/02:00:00:00:00:02?frame=0x8000"
        );
        let long = vec![0x2a; 1000];
        assert_eq!(loopback.round(&long).expect("28 cycles").bytes, long);
        assert!(loopback.ceiling().is_none());
        assert!(loopback.refuses(&long).is_none());
        assert_eq!(loopback.name(), "profinet");
        assert!(loopback.claims().is_none());
    }

    #[test]
    fn a_run_over_the_ceiling_is_refused_and_the_next_is_read_whole() {
        let loopback = ProfinetTransport::loopback();
        loopback.send("", &[7; 200]).expect("a long run");
        loopback.send("", b"after").expect("a short one");
        let refused = loopback.cycles_within(100).expect_err("over the ceiling");
        assert!(refused.message.contains("over the 100"), "{refused}");
        assert!(!refused.retryable, "{refused}");
        let next = loopback.cycle_in().expect("read").expect("one");
        assert_eq!(next.taken().expect("taken").bytes, b"after");
    }

    #[test]
    fn the_loopback_returns_the_edges_whole() {
        let loopback = ProfinetTransport::loopback();
        for (name, bytes) in edge_payloads() {
            let arrived = loopback
                .round(&bytes)
                .unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(arrived.bytes, bytes, "{name}");
        }
    }

    #[test]
    fn dcp_finds_the_device_and_names_it() {
        let device = Arc::new(Device::new(Mac([2, 0, 0, 0, 0, 9]), "unnamed".to_owned()));
        let controller = ProfinetTransport::new(
            Arc::clone(&device) as Arc<dyn Link>,
            Mac([2, 0, 0, 0, 0, 1]),
            Mac([2, 0, 0, 0, 0, 9]),
        )
        .timing_out_after(Duration::from_millis(100));
        assert_eq!(
            controller.identify().expect("identify"),
            vec![(Mac([2, 0, 0, 0, 0, 9]), "unnamed".to_string())]
        );
        controller
            .set_name(Mac([2, 0, 0, 0, 0, 9]), "valve-7")
            .expect("set");
        assert_eq!(device.name(), "valve-7");
        assert_eq!(
            controller.identify().expect("again").first(),
            Some(&(Mac([2, 0, 0, 0, 0, 9]), "valve-7".to_string()))
        );
        let error = controller
            .set_name(Mac([2, 0, 0, 0, 0, 8]), "nobody")
            .expect_err("another device");
        assert!(error.message.contains("did not answer"), "{error}");
        assert!(controller.receive().expect("quiet").is_empty());
    }

    /// `work` on a thread, the test failing rather than hanging when it
    /// has not ended within five seconds.
    fn ends<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
        let (done, ended) = std::sync::mpsc::channel();
        // A test that stopped waiting dropped the receiver: nobody is left
        // to tell.
        std::thread::spawn(move || drop(done.send(work())));
        ended
            .recv_timeout(Duration::from_secs(5))
            .expect("the wait ended")
    }

    #[test]
    fn a_busy_link_ends_identify_and_a_wait_for_cycles_at_the_deadline() {
        // Until 2026-12-09 both read a link that never fell quiet forever.
        let controller = ProfinetTransport::new(
            Arc::new(ethernet::Busy),
            Mac([2, 0, 0, 0, 0, 1]),
            Mac([2, 0, 0, 0, 0, 9]),
        )
        .timing_out_after(Duration::from_millis(20));
        let identifying = controller.clone();
        let found = ends(move || identifying.identify()).expect("identify");
        assert!(found.is_empty(), "{found:?}");
        let arrived = ends(move || controller.cycle_in()).expect("cycles");
        assert!(arrived.is_none(), "nothing for this controller");
    }

    #[test]
    fn a_target_names_the_device_and_a_broken_run_is_refused() {
        let device = Arc::new(Device::new(Mac([2, 0, 0, 0, 0, 2]), "d".to_owned()));
        let controller = ProfinetTransport::new(
            Arc::clone(&device) as Arc<dyn Link>,
            Mac([2, 0, 0, 0, 0, 1]),
            Mac([2, 0, 0, 0, 0, 3]),
        )
        .under(0x8010)
        .timing_out_after(Duration::from_millis(50));
        controller
            .send("profinet://loopback/02:00:00:00:00:02", &[1, 2, 3])
            .expect("named");
        let arrived = controller.cycle_in().expect("in").expect("one");
        assert!(!arrived.defers(), "cyclic IO data is at-most-once");
        let arrived = arrived.taken().expect("taken");
        assert_eq!(arrived.bytes, [1, 2, 3]);
        assert_eq!(
            arrived.origin_uri,
            "profinet://loopback/02:00:00:00:00:02?frame=0x8010"
        );
        controller
            .send("", &[4])
            .expect("the configured device, which is not there");
        assert!(controller.cycle_in().expect("quiet").is_none());
        assert!(controller.send("profinet://loopback/nope", &[]).is_err());
        // Two cycles of a run, the last never sent: the read-back times out.
        let run = cyclic::cycles(0x8010, &[9; 100], 0).expect("cycles");
        for cycle in run.iter().take(2) {
            device
                .transmit(
                    &Frame::new(
                        Mac([2, 0, 0, 0, 0, 2]),
                        Mac([2, 0, 0, 0, 0, 1]),
                        ETHERTYPE,
                        &cycle.encode().expect("encode"),
                    )
                    .expect("f"),
                )
                .expect("t");
        }
        assert!(controller.cycle_in().is_err(), "stopped before the last");
    }
}
