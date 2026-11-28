// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

// On Windows it starts at sign-in in the background, so it has no console window. Its output goes to
// whatever stderr it was given (redirected, or --log).
#![cfg_attr(windows, windows_subsystem = "windows")]

//! Relays Passport Prime's QL USB interface to a QL session that runs elsewhere. Each record
//! crosses the link as a 4-byte big-endian length and the record. The records are QL's encrypted
//! wire records: this process has no QL identity, no session keys and no QL code, so it can't read
//! or forge what it carries. USB handling follows KeyOS' ql-host `usb.rs`.
//!
//! The session end can be this process's stdio (for example when reached over SSH), an outbound
//! TCP connection (`--connect host:port`, which redials after every session), or, when the
//! session computer cannot be dialed, one TCP listener (`--listen addr:port`) that only binds a
//! Tailscale or loopback address. Without `--once`, `--connect` and `--listen` keep running and
//! carry one session after another; the USB interface is claimed per session and released after.
//! When the box is not reachable on the tailnet, both sides can dial Jarvis and
//! `ql-byte-splice.py` joins the two connections. Jarvis forwards opaque bytes only.
//!
//! One kind of record is not QL's and never reaches USB: a pairing code the session computer asks
//! this computer to show (`ql-usb-relay-show-qr:` and a `QL:` invite code). The user scans it here
//! with the Prime, so the code doesn't have to survive a chat window. Only well-formed QL invite
//! codes are shown, as a QR code in a local page opened in the default browser.
//!
//! On Windows, KeyOS already advertises this interface as WinUSB (Microsoft OS 2.0, GUID
//! {167F35F9-05C2-4AC7-96B3-D30C1020627F}), so Windows should bind a driver without a third-party
//! installer. Stdio is set to binary mode so record framing is not rewritten.
//!
//! Only the Windows account in use can reach the Prime, and only one program can hold the port. So
//! on Windows a listening helper holds its port only while its own session is the active console
//! session; in another account's session it lets go and waits, and the helper of the account in use
//! takes over. With `--tailnet-serve` it asks Tailscale to forward the tailnet port to it each time
//! it takes the port.
//!
//! An agent can ask a listening helper whether it can reach the Prime: a `ql-usb-relay-probe`
//! record is answered with `ql-usb-relay-status:` and `ok: ...` or `error: ...`, and the
//! connection ends. Nothing reaches the Prime.

use std::{
    io::{self, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use rusb::{DeviceHandle, GlobalContext};

const PASSPORT: (u16, u16) = (0x1307, 0x0165);
const QL_CLASS: (u8, u8, u8) = (0xff, 0x51, 0x01);
const MAX_RECORD_LEN: usize = 8 * 1024;
const MAX_FRAMED_RECORD: usize = 64 * 1024;
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const READ_TIMEOUT: Duration = Duration::from_millis(500);
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);
const DIAL_TEST: &[u8] = b"ql-usb-relay-dial-test";
/// Prefix of a record asking this computer to show a pairing code instead of passing it to USB
const SHOW_QR: &[u8] = b"ql-usb-relay-show-qr:";
/// How long a claim on the USB interface is retried when another process still holds it
const CLAIM_PATIENCE: Duration = Duration::from_secs(10);
/// An agent's question: can this helper reach the Prime? Answered, never passed to USB.
const PROBE: &[u8] = b"ql-usb-relay-probe";
const STATUS: &[u8] = b"ql-usb-relay-status:";
/// How often a helper checks whether its Windows session is the one in use
const SESSION_POLL: Duration = Duration::from_secs(2);
/// How often a failed `tailscale serve` is tried again (Tailscale may still be starting at sign-in)
const SERVE_RETRY: Duration = Duration::from_secs(15);
const REDIAL_MIN: Duration = Duration::from_secs(1);
const REDIAL_MAX: Duration = Duration::from_secs(30);

struct Endpoints {
    interface: u8,
    out: u8,
    max_packet_out: usize,
    input: u8,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("ql-usb-relay: {error}");
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    set_stdio_binary();
    let mut probe = false;
    let mut list = false;
    let mut dial_only = false;
    let mut once = false;
    let mut connect = None;
    let mut listen = None;
    let mut tailnet_serve = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--probe" => probe = true,
            "--list" => list = true,
            "--dial-only" => dial_only = true,
            "--once" => once = true,
            "--tailnet-serve" => tailnet_serve = true,
            "--log" => {
                let file = args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--log needs a file")
                })?;
                log_to(Path::new(&file))?;
            }
            "--connect" => {
                connect = Some(args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--connect needs host:port")
                })?);
            }
            "--listen" => {
                listen = Some(args.next().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--listen needs address:port")
                })?);
            }
            "-h" | "--help" => {
                eprint_usage();
                return Ok(());
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown argument: {other}"),
                ));
            }
        }
    }
    if connect.is_some() && listen.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--connect and --listen are alternatives: pick one",
        ));
    }
    if tailnet_serve && listen.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tailnet-serve goes with --listen 127.0.0.1:port",
        ));
    }
    if list {
        return list_devices();
    }
    if dial_only {
        return match (connect, listen) {
            (Some(address), None) => dial_test(dial(&address)?),
            (None, Some(address)) => {
                let listener = listen_on(&address)?;
                // A bare reachability probe (a port check) connects and leaves; keep waiting
                // until a real test record has made the round trip.
                loop {
                    let (stream, from) = listener.accept()?;
                    eprintln!("ql-usb-relay: connection from {from}");
                    match dial_test(stream) {
                        Ok(()) => return Ok(()),
                        Err(error) => eprintln!("ql-usb-relay: that connection was not a test ({error}); still waiting"),
                    }
                }
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--dial-only needs --connect host:port or --listen address:port",
            )),
        };
    }
    if probe {
        let (_handle, endpoints) = claim_prime()?;
        eprintln!(
            "ql-usb-relay: claimed Passport Prime QL interface {} (out {:#04x}, in {:#04x})",
            endpoints.interface, endpoints.out, endpoints.input
        );
        return Ok(());
    }

    if let Some(address) = connect {
        let mut wait = REDIAL_MIN;
        loop {
            match dial(&address) {
                Ok(stream) => {
                    let started = Instant::now();
                    match carry(stream) {
                        Ok(()) => eprintln!("ql-usb-relay: session ended"),
                        Err(error) => eprintln!("ql-usb-relay: session ended: {error}"),
                    }
                    // A session that lasted is followed by a quick redial; one that failed at
                    // once (no Prime, busy USB) backs off like a failed dial.
                    if started.elapsed() > Duration::from_secs(10) {
                        wait = REDIAL_MIN;
                    }
                }
                Err(error) => eprintln!("ql-usb-relay: could not dial {address}: {error}"),
            }
            if once {
                return Ok(());
            }
            eprintln!("ql-usb-relay: dialing again in {}s", wait.as_secs());
            std::thread::sleep(wait);
            wait = (wait * 2).min(REDIAL_MAX);
        }
    }

    if let Some(address) = listen {
        if once {
            let listener = listen_on(&address)?;
            let (stream, from) = listener.accept()?;
            eprintln!("ql-usb-relay: connection from {from}");
            return carry(stream);
        }
        return keep_listening(&address, tailnet_serve);
    }

    let (handle, endpoints) = claim_prime()?;
    eprintln!(
        "ql-usb-relay: claimed Passport Prime QL interface {} (out {:#04x}, in {:#04x})",
        endpoints.interface, endpoints.out, endpoints.input
    );
    let handle = Arc::new(handle);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let handle = handle.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            let result = usb_to_writer(&handle, endpoints.input, io::stdout().lock(), &stop);
            // Nothing can read the records any more: end the process, as the session is gone.
            if result.is_err() || !stop.load(Ordering::Relaxed) {
                std::process::exit(if result.is_err() { 1 } else { 0 });
            }
        })
    };
    // stdin closing (the session ended or SSH dropped) ends the relay.
    let result = reader_to_usb(
        &handle,
        endpoints.out,
        endpoints.max_packet_out,
        io::stdin().lock(),
    );
    stop.store(true, Ordering::Relaxed);
    reader.join().ok();
    result.map(drop)
}

/// Carries one session after another on `address`. On Windows the port is held only while this
/// helper's session is the one in use, so the helper of whichever account is signed in gets it.
fn keep_listening(address: &str, tailnet_serve: bool) -> io::Result<()> {
    let port = address
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse::<u16>().ok())
        .unwrap_or(0);
    // Each state is reported once when it starts, not every poll.
    let mut said = "";
    let say = |said: &mut &'static str, what: &'static str, text: &str| {
        if *said != what {
            eprintln!("ql-usb-relay: {text}");
            *said = what;
        }
    };
    loop {
        if !session_is_active() {
            say(&mut said, "inactive", "another Windows account is in use, so this helper leaves the port to that account's helper; it takes the port again when this account is back in use");
            std::thread::sleep(SESSION_POLL);
            continue;
        }
        let listener = match listen_on(address) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                say(&mut said, "busy", &format!("{address} is still held by another program (another account's helper lets go within seconds); trying again"));
                std::thread::sleep(SESSION_POLL);
                continue;
            }
            Err(error) => return Err(error),
        };
        said = "";
        listener.set_nonblocking(true)?;
        let mut published = !tailnet_serve;
        let mut next_publish = Instant::now();
        // The newest connection wins: a session computer that came back (it restarted, or its
        // old connection died silently) must not wait behind a dead session that still holds
        // the USB interface.
        let mut active: Option<(TcpStream, std::thread::JoinHandle<()>)> = None;
        let end = |active: &mut Option<(TcpStream, std::thread::JoinHandle<()>)>| {
            if let Some((old, running)) = active.take() {
                old.shutdown(std::net::Shutdown::Both).ok();
                running.join().ok();
            }
        };
        loop {
            if !published && Instant::now() >= next_publish {
                published = publish_on_tailnet(port);
                next_publish = Instant::now() + SERVE_RETRY;
            }
            match listener.accept() {
                Ok((stream, from)) => {
                    stream.set_nonblocking(false)?;
                    eprintln!("ql-usb-relay: connection from {from}");
                    if active.as_ref().is_some_and(|(_, running)| !running.is_finished()) {
                        eprintln!("ql-usb-relay: replacing the earlier session");
                    }
                    end(&mut active);
                    let handle = stream.try_clone()?;
                    let running = std::thread::spawn(move || {
                        match carry(stream) {
                            Ok(()) => eprintln!("ql-usb-relay: session ended"),
                            Err(error) => eprintln!("ql-usb-relay: session ended: {error}"),
                        }
                        eprintln!("ql-usb-relay: waiting for the next connection");
                    });
                    active = Some((handle, running));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if !session_is_active() {
                        end(&mut active);
                        eprintln!("ql-usb-relay: another Windows account is in use now: let go of {address}");
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                Err(error) => return Err(error),
            }
        }
    }
}

/// Is this helper's session the one in use? Only that session's helper can reach the Prime.
#[cfg(windows)]
fn session_is_active() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn WTSGetActiveConsoleSessionId() -> u32;
        fn ProcessIdToSessionId(process: u32, session: *mut u32) -> i32;
        fn GetCurrentProcessId() -> u32;
    }
    unsafe {
        let active = WTSGetActiveConsoleSessionId();
        let mut mine = 0u32;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut mine) == 0 {
            return true;
        }
        active != u32::MAX && mine == active
    }
}

/// Elsewhere there is one session. For tests, QL_USB_RELAY_TEST_INACTIVE_IF names a file whose
/// presence stands for "another Windows account is in use".
#[cfg(not(windows))]
fn session_is_active() -> bool {
    std::env::var_os("QL_USB_RELAY_TEST_INACTIVE_IF").is_none_or(|file| !Path::new(&file).exists())
}

/// Asks this computer's Tailscale to forward tailnet port `port` to the helper on loopback
/// (tailnet only, never the internet). The forward stays when the helper stops: it points at a
/// loopback port only a helper holds, and the next helper to start renews it.
fn publish_on_tailnet(port: u16) -> bool {
    let target = format!("tcp://127.0.0.1:{port}");
    let tailscale = tailscale_command();
    let run = |args: &[&str]| {
        let mut command = Command::new(&tailscale);
        command.args(args).stdin(Stdio::null());
        no_window(&mut command);
        command.output()
    };
    match run(&["serve", "--bg", "--tcp", &port.to_string(), &target]) {
        Ok(out) if out.status.success() => {
            eprintln!("ql-usb-relay: your Tailscale forwards tailnet port {port} to this helper (tailnet only)");
            true
        }
        Ok(out) => {
            let text = String::from_utf8_lossy(&[out.stderr, out.stdout].concat()).trim().replace('\n', " ");
            eprintln!("ql-usb-relay: tailscale serve failed ({text}); trying again in {}s", SERVE_RETRY.as_secs());
            false
        }
        Err(error) => {
            eprintln!("ql-usb-relay: could not run Tailscale ({error}): is it installed? Trying again in {}s", SERVE_RETRY.as_secs());
            false
        }
    }
}

fn tailscale_command() -> PathBuf {
    #[cfg(windows)]
    for base in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(dir) = std::env::var_os(base) {
            let exe = PathBuf::from(dir).join("Tailscale").join("tailscale.exe");
            if exe.exists() {
                return exe;
            }
        }
    }
    PathBuf::from("tailscale")
}

/// A program started from a helper without a console must not open a console window.
fn no_window(command: &mut Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(not(windows))]
    let _ = command;
}

/// Sends this process's own output (stderr) to `file`. Started at sign-in it has nowhere else to go.
#[cfg(windows)]
fn log_to(file: &Path) -> io::Result<()> {
    use std::os::windows::io::IntoRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn SetStdHandle(which: u32, handle: *mut std::ffi::c_void) -> i32;
    }
    const STD_ERROR_HANDLE: u32 = -12i32 as u32;
    // Keep one earlier run's lines, but don't let the log grow without end.
    let fresh = std::fs::metadata(file).map(|m| m.len() > 1 << 20).unwrap_or(true);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .append(!fresh)
        .truncate(fresh)
        .open(file)?;
    if unsafe { SetStdHandle(STD_ERROR_HANDLE, log.into_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    eprintln!("ql-usb-relay: started (version {})", env!("CARGO_PKG_VERSION"));
    Ok(())
}

#[cfg(not(windows))]
fn log_to(_file: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "--log is for Windows, where the helper has no console; elsewhere redirect stderr",
    ))
}

/// Carries one session over `stream`: claims the USB interface for its duration and releases it
/// after, so the next session starts clean, and nothing stays claimed while no session runs.
fn carry(stream: TcpStream) -> io::Result<()> {
    // Close the connection when the session ends, whoever else still holds a copy of it.
    let closer = stream.try_clone()?;
    let result = carry_session(stream);
    closer.shutdown(std::net::Shutdown::Both).ok();
    result
}

fn carry_session(stream: TcpStream) -> io::Result<()> {
    stream.set_nodelay(true)?;
    keepalive(&stream);
    let (handle, endpoints) = match claim_prime() {
        Ok(claimed) => claimed,
        Err(error) => {
            // An agent asking whether the Prime can be reached gets the reason, not just a closed
            // connection. A bridge simply sees the connection end, as before.
            answer_probe(&stream, &format!("error: {error}"));
            return Err(error);
        }
    };
    eprintln!(
        "ql-usb-relay: claimed Passport Prime QL interface {} (out {:#04x}, in {:#04x})",
        endpoints.interface, endpoints.out, endpoints.input
    );
    let handle = Arc::new(handle);
    let stop = Arc::new(AtomicBool::new(false));
    let reader = {
        let handle = handle.clone();
        let stop = stop.clone();
        let outgoing = stream.try_clone()?;
        let unblock = stream.try_clone()?;
        std::thread::spawn(move || {
            let result = usb_to_writer(&handle, endpoints.input, outgoing, &stop);
            // A USB failure or a dead peer must also end the blocked read on the other side.
            unblock.shutdown(std::net::Shutdown::Both).ok();
            result
        })
    };
    let mut replies = stream.try_clone()?;
    let result = reader_to_usb(&handle, endpoints.out, endpoints.max_packet_out, stream);
    if let Ok(true) = result {
        let text = format!("ok: Passport Prime is on USB and this helper can reach it (QL interface {})", endpoints.interface);
        write_record(&mut replies, &[STATUS, text.as_bytes()].concat()).ok();
        eprintln!("ql-usb-relay: answered a check: the Prime is reachable");
    }
    let result = result.map(drop);
    stop.store(true, Ordering::Relaxed);
    let usb_result = reader.join().unwrap_or(Ok(()));
    // Dropping the last handle releases the interface.
    drop(handle);
    result.and(usb_result)
}

/// Reads one record (briefly) and, if it is a probe, answers it with `text`.
fn answer_probe(stream: &TcpStream, text: &str) {
    let mut stream = stream;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
    let mut length = [0; 4];
    if stream.read_exact(&mut length).is_err() || u32::from_be_bytes(length) as usize != PROBE.len() {
        return;
    }
    let mut record = vec![0; PROBE.len()];
    if stream.read_exact(&mut record).is_ok() && record == PROBE {
        write_record(&mut stream, &[STATUS, text.as_bytes()].concat()).ok();
        eprintln!("ql-usb-relay: answered a check: {text}");
    }
}

fn write_record(writer: &mut impl Write, record: &[u8]) -> io::Result<()> {
    writer.write_all(&(record.len() as u32).to_be_bytes())?;
    writer.write_all(record)?;
    writer.flush()
}

/// Waits for connections on `address`, which must be a Tailscale address or loopback.
fn listen_on(address: &str) -> io::Result<TcpListener> {
    let address: SocketAddr = address.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--listen needs an address and port, like 100.x.y.z:19876",
        )
    })?;
    if !allowed_listen_ip(address.ip()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to listen on {}: only a Tailscale address (100.64.0.0/10, fd7a:115c:a1e0::/48) or loopback",
                address.ip()
            ),
        ));
    }
    let listener = TcpListener::bind(address)?;
    eprintln!(
        "ql-usb-relay: listening on {address} (Tailscale or loopback only); it carries encrypted records for your Passport Prime and nothing else. Ctrl+C, or ending the ql-usb-relay process, stops it."
    );
    Ok(listener)
}

fn allowed_listen_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || tailscale_v4(ip),
        IpAddr::V6(ip) => ip.is_loopback() || tailscale_v6(ip),
    }
}

fn tailscale_v4(ip: Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

fn tailscale_v6(ip: Ipv6Addr) -> bool {
    ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
}

fn keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive).ok();
}

/// Opens the Prime's QL interface. Another process may still hold it (an earlier relay that did
/// not exit): that is retried for a while, then reported with the likely cause.
fn claim_prime() -> io::Result<(DeviceHandle<GlobalContext>, Endpoints)> {
    let deadline = Instant::now() + CLAIM_PATIENCE;
    let mut reported = false;
    loop {
        match try_claim() {
            Ok(claimed) => return Ok(claimed),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(error),
            Err(error) if Instant::now() >= deadline => {
                return Err(io::Error::other(format!(
                    "Passport Prime's USB interface stays busy ({error}); another ql-usb-relay, or another app using the Prime over USB, probably still holds it. Close it and retry"
                )));
            }
            Err(error) => {
                if !reported {
                    eprintln!("ql-usb-relay: USB interface busy ({error}); retrying for up to {}s", CLAIM_PATIENCE.as_secs());
                    reported = true;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn check_usb_available() -> io::Result<()> {
    // GlobalContext panics when libusb cannot start; ask first so that is an ordinary error.
    rusb::Context::new()
        .map(drop)
        .map_err(|error| io::Error::new(io::ErrorKind::NotFound, format!("USB is not available here: {error}")))
}

fn try_claim() -> io::Result<(DeviceHandle<GlobalContext>, Endpoints)> {
    check_usb_available()?;
    let device = rusb::devices()
        .map_err(io::Error::other)?
        .iter()
        .find(|device| {
            device
                .device_descriptor()
                .map(|desc| (desc.vendor_id(), desc.product_id()) == PASSPORT)
                .unwrap_or(false)
        })
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no Passport Prime on USB"))?;
    let handle = device.open().map_err(io::Error::other)?;
    let endpoints = find_ql_interface(&handle)?;
    handle.detach_kernel_driver(endpoints.interface).ok();
    handle
        .claim_interface(endpoints.interface)
        .map_err(io::Error::other)?;
    // A session that ended badly can leave stalled endpoints and unread records behind; start clean.
    handle.clear_halt(endpoints.out).ok();
    handle.clear_halt(endpoints.input).ok();
    let mut scratch = vec![0; MAX_RECORD_LEN];
    let mut drained = 0;
    while let Ok(length) = handle.read_bulk(endpoints.input, &mut scratch, Duration::from_millis(100)) {
        if length == 0 {
            break;
        }
        drained += 1;
        if drained >= 64 {
            break;
        }
    }
    if drained > 0 {
        eprintln!("ql-usb-relay: dropped {drained} stale record(s) left from an earlier session");
    }
    Ok((handle, endpoints))
}

fn eprint_usage() {
    eprintln!(
        "ql-usb-relay: moves opaque QL records between Passport Prime's QL USB interface and a session\n\
         usage: ql-usb-relay [--list | --probe | --dial-only (--connect host:port | --listen addr:port) | --connect host:port | --listen addr:port [--tailnet-serve]] [--once] [--log file]\n\
           --list                   list USB devices and Prime's QL interface, without claiming it\n\
           --probe                  claim the QL interface and exit\n\
           --connect host:port      dial out, and redial after every session (does not listen)\n\
           --listen addr:port       wait for the session computer to dial in; only a Tailscale address\n\
                                    (100.64.0.0/10, fd7a:115c:a1e0::/48) or loopback is accepted\n\
           --once                   with --connect or --listen: stop after one session\n\
           --tailnet-serve          with --listen 127.0.0.1:port: have Tailscale forward the tailnet port here\n\
           --log file               (Windows) write this helper's output to file\n\
           --dial-only              check the network path only: no USB, no Prime prompt"
    );
}

fn set_stdio_binary() {
    #[cfg(windows)]
    {
        extern "C" {
            fn _setmode(fd: i32, mode: i32) -> i32;
        }
        const O_BINARY: i32 = 0x8000;
        unsafe {
            _setmode(0, O_BINARY);
            _setmode(1, O_BINARY);
        }
    }
}

fn dial(address: &str) -> io::Result<TcpStream> {
    // Names resolve too, so a Tailscale name like grok-bot-box:19876 works.
    let target = address
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "address did not resolve"))?;
    let stream = TcpStream::connect_timeout(&target, DIAL_TIMEOUT)?;
    stream.set_nodelay(true)?;
    keepalive(&stream);
    eprintln!("ql-usb-relay: connected to {address}");
    Ok(stream)
}

/// Sends one framed test record and expects the same bytes back. Does not open USB.
fn dial_test(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(DIAL_TIMEOUT))?;
    stream.write_all(&(DIAL_TEST.len() as u32).to_be_bytes())?;
    stream.write_all(DIAL_TEST)?;
    stream.flush()?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    if length != DIAL_TEST.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("dial-test reply was {length} bytes"),
        ));
    }
    let mut record = vec![0; length];
    stream.read_exact(&mut record)?;
    if record != DIAL_TEST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "dial-test reply did not match",
        ));
    }
    eprintln!("ql-usb-relay: dial-test ok, the path to the session computer is open");
    Ok(())
}

fn list_devices() -> io::Result<()> {
    check_usb_available()?;
    let devices = rusb::devices().map_err(io::Error::other)?;
    let mut found_prime = false;
    let mut found_ql = false;
    for device in devices.iter() {
        let desc = device.device_descriptor().map_err(io::Error::other)?;
        let vid = desc.vendor_id();
        let pid = desc.product_id();
        let mut name = String::new();
        if let Ok(handle) = device.open() {
            if let Ok(langs) = handle.read_languages(Duration::from_secs(1)) {
                if let Some(lang) = langs.first() {
                    if let Ok(product) =
                        handle.read_product_string(*lang, &desc, Duration::from_secs(1))
                    {
                        name = product;
                    }
                }
            }
        }
        let is_prime = (vid, pid) == PASSPORT;
        if is_prime {
            found_prime = true;
        }
        let label = if name.is_empty() {
            String::new()
        } else {
            format!(" {name}")
        };
        let mark = if is_prime { "  Passport Prime" } else { "" };
        eprintln!(
            "ql-usb-relay: {vid:04x}:{pid:04x}{label}{mark}  bus {} addr {}",
            device.bus_number(),
            device.address()
        );
        if !is_prime {
            continue;
        }
        for index in 0..desc.num_configurations() {
            let config = device.config_descriptor(index).map_err(io::Error::other)?;
            for descriptor in config
                .interfaces()
                .flat_map(|interface| interface.descriptors())
            {
                let class = (
                    descriptor.class_code(),
                    descriptor.sub_class_code(),
                    descriptor.protocol_code(),
                );
                let ql = class == QL_CLASS;
                if ql {
                    found_ql = true;
                }
                let bulk: Vec<_> = descriptor
                    .endpoint_descriptors()
                    .filter(|endpoint| endpoint.transfer_type() == rusb::TransferType::Bulk)
                    .map(|endpoint| format!("{:#04x}", endpoint.address()))
                    .collect();
                eprintln!(
                    "  interface {}  class {:02x}/{:02x}/{:02x}{}  endpoints {}",
                    descriptor.interface_number(),
                    class.0,
                    class.1,
                    class.2,
                    if ql { "  QL" } else { "" },
                    bulk.join(" ")
                );
            }
        }
    }
    if !found_prime {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no Passport Prime on USB",
        ));
    }
    if !found_ql {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Passport Prime has no QL interface",
        ));
    }
    Ok(())
}

fn reader_to_usb(
    handle: &DeviceHandle<GlobalContext>,
    endpoint: u8,
    max_packet: usize,
    mut reader: impl Read,
) -> io::Result<bool> {
    let mut record = Vec::new();
    loop {
        let mut length = [0; 4];
        match reader.read_exact(&mut length) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(error),
        }
        let length = u32::from_be_bytes(length) as usize;
        if length > MAX_FRAMED_RECORD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "record too long",
            ));
        }
        record.resize(length, 0);
        reader.read_exact(&mut record)?;
        if record == PROBE {
            return Ok(true);
        }
        if record.starts_with(SHOW_QR) {
            match pairing_code(&record).map(show_pairing_code) {
                Some(Ok(path)) => eprintln!("ql-usb-relay: showing the pairing code: {}", path.display()),
                Some(Err(error)) => eprintln!("ql-usb-relay: could not show the pairing code: {error}"),
                None => eprintln!("ql-usb-relay: ignored a request to show something that is not a QuantumLink code"),
            }
            continue;
        }
        handle
            .write_bulk(endpoint, &record, WRITE_TIMEOUT)
            .map_err(io::Error::other)?;
        // A record filling its last packet needs a zero length one to end the transfer.
        if record.len() % max_packet == 0 {
            handle
                .write_bulk(endpoint, &[], WRITE_TIMEOUT)
                .map_err(io::Error::other)?;
        }
    }
}

fn usb_to_writer(
    handle: &DeviceHandle<GlobalContext>,
    endpoint: u8,
    mut writer: impl Write,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut buffer = vec![0; MAX_RECORD_LEN];
    while !stop.load(Ordering::Relaxed) {
        match handle.read_bulk(endpoint, &mut buffer, READ_TIMEOUT) {
            Ok(0) | Err(rusb::Error::Timeout) => {}
            Ok(length) => {
                // The session side went away: not an error, the session simply ended.
                let written = writer
                    .write_all(&(length as u32).to_be_bytes())
                    .and_then(|()| writer.write_all(&buffer[..length]))
                    .and_then(|()| writer.flush());
                if written.is_err() {
                    return Ok(());
                }
            }
            Err(error) => {
                return Err(io::Error::other(format!("USB read failed: {error}")));
            }
        }
    }
    Ok(())
}

/// The QL invite code in a show-code record: `QL:`, a transport letter, `:`, upper case hex
fn pairing_code(record: &[u8]) -> Option<&str> {
    let code = std::str::from_utf8(record.strip_prefix(SHOW_QR)?).ok()?;
    let (transport, hex) = code.strip_prefix("QL:")?.split_once(':')?;
    let hex_ok = (2..=512).contains(&hex.len())
        && hex.len() % 2 == 0
        && hex.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    (matches!(transport, "U" | "R" | "A") && hex_ok).then_some(code)
}

/// The page that shows `code`: a QR code big enough to scan from the screen, how to scan it, and the
/// QID of the computer it pairs with, which the agent's status also shows.
fn pairing_page(code: &str) -> io::Result<String> {
    let qr = qrcode::QrCode::with_error_correction_level(code, qrcode::EcLevel::L)
        .map_err(|error| io::Error::other(format!("{error:?}")))?;
    let svg = qr
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(480, 480)
        .quiet_zone(true)
        .build();
    let svg = &svg[svg.find("<svg").unwrap_or(0)..];
    // The invite is a version byte, the inviting computer's 16-byte QID, then a one-time token.
    let qid = code[5..]
        .get(2..34)
        .map(|hex| {
            let hex = hex.to_ascii_lowercase();
            hex.as_bytes()
                .chunks(8)
                .map(|group| String::from_utf8_lossy(group).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    Ok(format!(
        "<!doctype html><meta charset=utf-8><title>Passport Prime pairing code</title>\n\
         <body style=\"font:16px system-ui,sans-serif;background:#fff;color:#111;text-align:center;margin:24px\">\n\
         <h1 style=\"font-size:22px\">Scan this with your Passport Prime</h1>\n\
         <p>On the Prime: Settings &rsaquo; Quantum Link &rsaquo; Connect new peer &rsaquo; Scan a code.</p>\n\
         <div>{svg}</div>\n\
         <p>It pairs the Prime with the computer whose QID is <b>{qid}</b>. Your agent shows the same QID.<br>\
         It works once and lapses after 10 minutes.</p>\n\
         <p>If you didn't just ask your agent to pair with your Prime, close this page and don't scan it.</p>\n"
    ))
}

/// Writes the page for `code` to the temp folder and opens it in the default browser.
fn show_pairing_code(code: &str) -> io::Result<PathBuf> {
    let path = std::env::temp_dir().join("passport-prime-pairing-code.html");
    std::fs::write(&path, pairing_page(code)?)?;
    open_in_browser(&path)?;
    Ok(path)
}

fn open_in_browser(path: &Path) -> io::Result<()> {
    #[cfg(windows)]
    let mut command = Command::new("explorer.exe");
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
}

fn find_ql_interface(handle: &DeviceHandle<GlobalContext>) -> io::Result<Endpoints> {
    let config = handle
        .device()
        .active_config_descriptor()
        .map_err(io::Error::other)?;
    for descriptor in config
        .interfaces()
        .flat_map(|interface| interface.descriptors())
    {
        if (
            descriptor.class_code(),
            descriptor.sub_class_code(),
            descriptor.protocol_code(),
        ) != QL_CLASS
        {
            continue;
        }
        let bulk = || {
            descriptor
                .endpoint_descriptors()
                .filter(|endpoint| endpoint.transfer_type() == rusb::TransferType::Bulk)
        };
        let out = bulk().find(|endpoint| endpoint.direction() == rusb::Direction::Out);
        let input = bulk().find(|endpoint| endpoint.direction() == rusb::Direction::In);
        if let (Some(out), Some(input)) = (out, input) {
            return Ok(Endpoints {
                interface: descriptor.interface_number(),
                out: out.address(),
                max_packet_out: usize::from(out.max_packet_size()),
                input: input.address(),
            });
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "Passport Prime has no QL interface",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(text: &str) -> bool {
        allowed_listen_ip(text.parse().unwrap())
    }

    fn show(code: &str) -> Vec<u8> {
        [SHOW_QR, code.as_bytes()].concat()
    }

    #[test]
    fn shows_only_quantum_link_codes() {
        let code = format!("QL:U:01{}{}", "AB".repeat(16), "0F".repeat(16));
        assert_eq!(pairing_code(&show(&code)), Some(code.as_str()));
        for bad in ["https://example.com", "QL:X:AB", "QL:U:ab", "QL:U:ABC", "QL:U:", "QL:U:AB<script>"] {
            assert_eq!(pairing_code(&show(bad)), None, "{bad}");
        }
        assert_eq!(pairing_code(code.as_bytes()), None);
    }

    #[test]
    fn the_page_has_the_code_and_the_inviters_qid() {
        let code = format!("QL:U:01{}{}", "C78D6FA1702FB76F4AD17F4B5536CD88", "0F".repeat(16));
        let page = pairing_page(&code).unwrap();
        assert!(page.contains("<svg"));
        assert!(page.contains("c78d6fa1 702fb76f 4ad17f4b 5536cd88"));
        assert!(!page.contains("<?xml"));
    }

    #[test]
    fn listens_only_on_tailscale_or_loopback() {
        assert!(allowed("100.102.157.94"));
        assert!(allowed("100.64.0.1"));
        assert!(allowed("100.127.255.254"));
        assert!(allowed("fd7a:115c:a1e0::6e36:5947"));
        assert!(allowed("127.0.0.1"));
        assert!(allowed("::1"));
        assert!(!allowed("0.0.0.0"));
        assert!(!allowed("::"));
        assert!(!allowed("192.168.1.20"));
        assert!(!allowed("100.63.255.255"));
        assert!(!allowed("100.128.0.1"));
        assert!(!allowed("10.0.0.5"));
    }
}
