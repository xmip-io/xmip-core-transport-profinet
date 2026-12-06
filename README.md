# xmip-core-transport-profinet

PROFINET transport: IEC 61158 real-time class 1 over raw Ethernet, `EtherType` `0x8892`, below IP. One Stream is a run of cyclic frames: a chunk in each cycle's input and output (IO) data, the cycle counter stepping, the last cycle flagged, as many cycles as it takes, each frame with its `FrameID` and the APDU (application protocol data unit) status trailer. A Receive Location is the controller and takes the run a device cycles to it; a Send Location cycles a Stream out to one IO device. The Discovery and Configuration Protocol's (DCP) identify and set, which find and name the devices, are here too (`dcp`). A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

## The link and the target

A Location's address names the Ethernet interface the cycles go on, which the ethernet technology opens; this crate rides that technology's `Link` and `Frame` and has no wire of its own. The kernel's raw socket is Linux's alone, so `xmip-service` links this transport on Linux alone (`kernel_transports`). `Device` is an IO device on an in-process link that answers DCP and mirrors the outputs it is sent back as its inputs, for tests and the loopback.

A send target may name another device, `profinet://eth0/02:00:00:00:00:02`, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net). The origin URI names the link, the device and the `FrameID`: `profinet://<link>/<device mac>?frame=0x8000`.

## Acknowledgement

Acceptance is at-most-once here. PROFINET's cyclic IO data is process data,
sent again every cycle and acknowledged by nobody, so a run of cycles is off
the wire as it is read and nobody is left to tell how the receive cycle ended.
Each Stream arrives whole, its cycles assembled.

## Security

- **The wire.** The host's, both ways: the Ethernet segment the machine is wired to.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** PROFINET's Security Classes (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `profinet`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The first and last real-time class 1 `FrameID`, which `frame_id` is held between, and the wait `timeout` defaults to are declared there too, `RT_CLASS_1_FIRST`, `RT_CLASS_1_LAST` and `DEFAULT_TIMEOUT`, and the code reads them from there. The declaration is the same on every operating system, those without the kernel's raw socket among them.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `controller` | both | required | this controller's MAC (media access control) address |
| `device` | send | required | the IO device's MAC address where the target names none |
| `frame_id` | both | `0x8000` | the real-time class 1 `FrameID`, `0x8000` to `0xbbff` |
| `timeout` | receive | 1 s | how long a receive waits on a device that stops cycling |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
