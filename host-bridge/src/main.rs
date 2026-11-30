// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Bridges the Passwords browser extension to the Passwords app on Passport Prime.
//!
//! The extension already speaks the Vaults Bridge JSON protocol over a loopback WebSocket (its
//! simulator transport). This process runs next to the browser, listens on that WebSocket and
//! carries each JSON message to the Passwords app over a QLv2 session it holds itself. Passport's
//! USB port can be on another computer. `--relay` runs `ql-usb-relay` there (over SSH), or
//! `--accept addr:port` waits for the USB relay to dial in over Tailscale (bound to a Tailscale or
//! loopback address only), `--connect host:port` dials a USB relay that listens on its own
//! Tailscale address, or a rendezvous that the relay also dials (a keyless splice on Jarvis, a
//! stand-in for when neither side can be dialed). The process on the USB computer holds no keys and
//! only moves encrypted records. Releases are also
//! sealed to the extension's own session, and this process doesn't log message contents.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    process::Stdio,
    rc::Rc,
    time::Duration,
};

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use futures_util::{SinkExt, StreamExt};
use ql_codec::{Decode, Encode};
use ql_common::ResetCode;
use ql_host::{PeerBundle, QlIdentity, Session, StreamOptions, Transport};
use ql_runtime::{QlStreamError, ResetOrigin};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::{
    handshake::server::{ErrorResponse as HandshakeError, Request as HandshakeRequest},
    Message,
};
use vaults_bridge_ql::{BridgeFrame, RequestBridgeFrame, APP_ID, MAX_FRAME_BYTES};

/// Default USB relay command. Override with `--relay` when the helper is not on PATH.
const DEFAULT_RELAY: &str = "ql-usb-relay";

/// Chromium's ID for an unpacked extension is derived from its directory path.
/// This is the ID of this repo's `extension/` directory when loaded unpacked.
const DEFAULT_EXTENSION_ORIGIN: &str = "chrome-extension://hmhfapggphalabfmcdkkocjgbggbhilf";

/// Prefix of the record that asks the USB relay to show a pairing code (see ql-usb-relay)
const SHOW_QR: &[u8] = b"ql-usb-relay-show-qr:";

/// How long a shown invite stays usable
const INVITE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Parser)]
#[command(
    about = "Carries the Passwords extension's WebSocket to the Passwords app on Passport Prime over QLv2, through a USB relay"
)]
struct Cli {
    /// This computer's QL identity and the Passports it paired with (holds a private key)
    #[arg(long, global = true, default_value = "ql-host.state")]
    state: PathBuf,
    /// Shell command whose stdio reaches Passport's QL USB interface (`ql-usb-relay`)
    #[arg(long, global = true, default_value = DEFAULT_RELAY)]
    relay: String,
    /// Outbound `host:port` to a rendezvous (for example Jarvis running ql-byte-splice.py) that
    /// the USB relay also dials. When set, this is used instead of spawning `--relay`.
    #[arg(long, global = true)]
    connect: Option<String>,
    /// Wait for the USB relay to dial in at this `addr:port`, which must be a Tailscale address
    /// (100.64.0.0/10, fd7a:115c:a1e0::/48) or loopback. Used instead of `--relay`.
    #[arg(long, global = true, conflicts_with = "connect")]
    accept: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate this computer's QL identity, which Passport shows as `name`.
    Init {
        #[arg(long)]
        name: String,
    },
    /// Show a code for Passport to scan (Settings > Quantum Link > Connect new peer > Scan a code),
    /// and pair once it did. The USB relay opens the code in a browser on its computer.
    Invite {
        /// Where to write the code as a QR image, to show to Passport
        #[arg(long, default_value = "pairing-qr.png")]
        qr_png: PathBuf,
    },
    /// Check that the relay reaches Passport's QL USB interface, without a session.
    Probe,
    /// Check the outbound rendezvous path only: no USB, no Passport prompt.
    DialTest,
    /// Serve the extension.
    Serve {
        /// The paired Passport to use, as its QID or the start of it, when there are several
        #[arg(long)]
        peer: Option<String>,
        /// Loopback address the extension connects to
        #[arg(long, default_value = "127.0.0.1:9876")]
        listen: String,
        /// The only WebSocket Origin accepted. Defaults to this repo's extension
        /// loaded unpacked (its ID follows from the `extension/` path).
        #[arg(long, default_value = DEFAULT_EXTENSION_ORIGIN)]
        allowed_origin: String,
    },
}

/// What the `ql-host` CLI's state file holds; the same layout as its `State`
#[derive(ql_codec::Codec)]
struct State {
    identity: QlIdentity,
    peers: Vec<PeerBundle>,
}

fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info"))
        .format_timestamp_millis()
        .init();
    let cli = Cli::parse();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    tokio::task::LocalSet::new().block_on(&runtime, run(cli))
}

async fn run(cli: Cli) -> Result<()> {
    let Cli {
        state: path,
        relay,
        connect,
        accept,
        command,
    } = cli;
    let acceptor = match accept.as_deref() {
        Some(address) => Some(Rc::new(Acceptor::bind(address).await?)),
        None => None,
    };
    match command {
        Command::Init { name } => {
            if path.exists() {
                bail!("{} exists already", path.display());
            }
            let identity = ql_host::generate_identity(&name);
            save(
                &path,
                &State {
                    identity: identity.clone(),
                    peers: Vec::new(),
                },
            )?;
            println!("generated the identity {name:?}");
            println!("QID {}", grouped_qid(&identity.qid.to_string()));
            println!(
                "Passport shows this QID on the new peer's page once paired: check it matches."
            );
            Ok(())
        }
        Command::Invite { qr_png } => {
            invite(
                &path,
                &relay,
                connect.as_deref(),
                acceptor.as_deref(),
                &qr_png,
            )
            .await
        }
        Command::Probe => probe(&relay, connect.as_deref(), acceptor.is_some()).await,
        Command::DialTest => dial_test(&relay, connect.as_deref(), acceptor.as_deref()).await,
        Command::Serve {
            peer,
            listen,
            allowed_origin,
        } => {
            let state = load(&path)?;
            let peer = select_peer(&state.peers, peer.as_deref())?.clone();
            let link = Link {
                identity: state.identity,
                peer,
                relay,
                connect,
                acceptor: acceptor,
                allowed_origin,
                session: RefCell::new(None),
            };
            serve(Rc::new(link), &listen).await
        }
    }
}

/// Shows an invite as a QR image and pairs once Passport scanned it. Any failure ends this
/// invite for good: it may mean someone else raced for it, so the user starts over with a new one.
async fn invite(
    path: &Path,
    relay: &str,
    connect: Option<&str>,
    acceptor: Option<&Acceptor>,
    qr_png: &Path,
) -> Result<()> {
    let mut state = load(path)?;
    let transport = open_transport(relay, connect, acceptor).await?;
    let plain = transport.plain_sender();
    let (code, pairing) = Session::invite(transport, state.identity.clone());
    write_qr_png(&code, qr_png)?;
    println!("Pairing QR written to {}", qr_png.display());
    // The USB relay runs on the computer the Prime is plugged into: it opens the code there in a
    // browser, so the user scans it from that screen.
    plain.try_send([SHOW_QR, code.as_bytes()].concat()).ok();
    println!("Asked the USB relay to show the code on its computer.");
    println!(
        "On Passport: Settings > Quantum Link > Connect new peer > Scan a code, then scan it."
    );
    println!(
        "This computer is {:?}, QID {}",
        state.identity.name,
        grouped_qid(&state.identity.qid.to_string())
    );
    let result = tokio::time::timeout(INVITE_TIMEOUT, pairing).await;
    // The invite is single use either way: take its image down.
    std::fs::remove_file(qr_png).ok();
    match result {
        Ok(Ok((session, peer))) => {
            state.peers.retain(|known| known.qid != peer.qid);
            state.peers.push(peer.clone());
            save(path, &state)?;
            println!("paired with {:?}, QID {}", peer.name, grouped_qid(&peer.qid.to_string()));
            println!("Accept it on Passport if asked, and check Passport lists this computer's QID above.");
            session.close().await;
            Ok(())
        }
        Ok(Err(error)) => bail!(
            "pairing failed ({error}). Treat it as possible interference: this invite is void. On Passport, \
             forget any new peer it added in Settings > Quantum Link, then run `invite` again for a new code."
        ),
        Err(_) => bail!(
            "no pairing within {} minutes; the invite is void. Run `invite` again for a new code.",
            INVITE_TIMEOUT.as_secs() / 60
        ),
    }
}

fn write_qr_png(code: &str, path: &Path) -> Result<()> {
    // Low error correction: the smallest code, with the biggest modules, for a screen or a chat.
    let qr = qrcode::QrCode::with_error_correction_level(code.as_bytes(), qrcode::EcLevel::L)
        .context("encoding the invite as a QR code")?;
    let image = qr
        .render::<image::Luma<u8>>()
        .min_dimensions(600, 600)
        .quiet_zone(true)
        .build();
    image
        .save(path)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// A QID in the groups of 8 Passport shows it in
fn grouped_qid(qid: &str) -> String {
    qid.as_bytes()
        .chunks(8)
        .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

async fn serve(link: Rc<Link>, listen: &str) -> Result<()> {
    ensure_loopback(listen)?;
    let listener = TcpListener::bind(listen)
        .await
        .with_context(|| format!("listening on {listen}"))?;
    log::info!(
        "listening on ws://{listen} for the Passwords extension; Passport is {}",
        link.peer.name
    );

    // Connect up front, so the access prompt shows on Passport before the first fill.
    if let Err(error) = link.session().await {
        log::warn!("Passport not reached yet, will retry on the first request: {error:#}");
    }

    loop {
        let (stream, address) = listener.accept().await?;
        log::info!("extension connected from {address}");
        let link = link.clone();
        tokio::task::spawn_local(async move {
            if let Err(error) = serve_client(stream, &link).await {
                log::warn!("extension connection ended: {error:#}");
            }
            log::info!("extension disconnected");
        });
    }
}

/// Starts the relay (or dials, or takes the helper's dial) and returns a transport over it.
async fn open_transport(
    relay: &str,
    connect: Option<&str>,
    acceptor: Option<&Acceptor>,
) -> Result<Transport> {
    if let Some(acceptor) = acceptor {
        let stream = acceptor.next().await?;
        let (reader, writer) = stream.into_split();
        return Ok(Transport::framed(reader, writer));
    }
    if let Some(address) = connect {
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .with_context(|| format!("dialing the USB relay at {address}"))?;
        stream.set_nodelay(true)?;
        keepalive(&stream);
        log::info!("connected to the USB relay at {address}");
        let (reader, writer) = stream.into_split();
        return Ok(Transport::framed(reader, writer));
    }
    open_relay(relay)
}

/// How long to wait for the USB relay to dial in
const HELPER_WAIT: Duration = Duration::from_secs(60);
/// How long one request may take. Longer than the Passwords app's 5-minute prompt, so a prompt the
/// user doesn't tap ends with the app's own "Timed out", not with a dropped session.
const CALL_TIMEOUT: Duration = Duration::from_secs(5 * 60 + 30);

/// Takes the USB relay's outbound connection. It listens on a Tailscale or loopback address only,
/// and a stranger on the tailnet who connects first gains nothing: the QL handshake needs the
/// paired Passport's keys, so that attempt fails and the next connection is taken.
struct Acceptor {
    listener: TcpListener,
}

impl Acceptor {
    async fn bind(address: &str) -> Result<Acceptor> {
        let address: std::net::SocketAddr = address
            .parse()
            .context("--accept must be an IP address and port, like 100.x.y.z:19876")?;
        if !allowed_listen_ip(address.ip()) {
            bail!(
                "refusing to listen on {}: only a Tailscale address (100.64.0.0/10, fd7a:115c:a1e0::/48) or loopback",
                address.ip()
            );
        }
        let listener = TcpListener::bind(address)
            .await
            .with_context(|| format!("listening on {address}"))?;
        log::info!("waiting for the USB relay to dial in at {address}");
        Ok(Acceptor { listener })
    }

    /// The newest waiting connection: a relay that redialed leaves older ones dead behind it.
    async fn next(&self) -> Result<TcpStream> {
        let (mut stream, mut from) = tokio::time::timeout(HELPER_WAIT, self.listener.accept())
            .await
            .context("no USB relay dialed in; start `ql-usb-relay --connect` on the computer the Passport is plugged into")??;
        loop {
            let pending =
                tokio::time::timeout(Duration::from_millis(200), self.listener.accept()).await;
            match pending {
                Ok(Ok((newer, newer_from))) => {
                    log::info!("USB relay redialed from {newer_from}; dropping the older connection from {from}");
                    stream = newer;
                    from = newer_from;
                }
                _ => break,
            }
        }
        stream.set_nodelay(true)?;
        keepalive(&stream);
        log::info!("USB relay dialed in from {from}");
        Ok(stream)
    }
}

fn allowed_listen_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            ip.is_loopback() || (ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]))
        }
        std::net::IpAddr::V6(ip) => {
            ip.is_loopback() || ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0]
        }
    }
}

fn keepalive(stream: &TcpStream) {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    socket2::SockRef::from(stream)
        .set_tcp_keepalive(&keepalive)
        .ok();
}

fn open_relay(relay: &str) -> Result<Transport> {
    let mut child = tokio::process::Command::new("sh")
        .args(["-c", relay])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("starting the USB relay")?;
    let stdin = child.stdin.take().context("relay stdin")?;
    let stdout = child.stdout.take().context("relay stdout")?;
    // The relay exits when its stdin closes, which happens when the session drops the transport.
    tokio::spawn(async move {
        match child.wait().await {
            Ok(status) => log::info!("USB relay exited: {status}"),
            Err(error) => log::warn!("USB relay: {error}"),
        }
    });
    Ok(Transport::framed(stdout, stdin))
}

async fn probe(relay: &str, connect: Option<&str>, accepting: bool) -> Result<()> {
    if connect.is_some() || accepting {
        bail!("probe over --connect would claim the Prime's USB interface; use dial-test for a path check");
    }
    let status = tokio::process::Command::new("sh")
        .args(["-c", &format!("{relay} --probe")])
        .stdin(Stdio::null())
        .status()
        .await
        .context("starting the USB relay")?;
    if !status.success() {
        bail!("the relay didn't reach Passport's QL interface ({status})");
    }
    // The same relay, as a transport: open it, check it stays up, and close it.
    let transport = open_transport(relay, None, None).await?;
    tokio::time::sleep(Duration::from_secs(3)).await;
    drop(transport);
    tokio::time::sleep(Duration::from_millis(500)).await;
    println!("the box reaches Passport's QL USB interface through the relay");
    Ok(())
}

/// Echoes one framed record from the USB relay over the rendezvous, without a QL session.
async fn dial_test(relay: &str, connect: Option<&str>, acceptor: Option<&Acceptor>) -> Result<()> {
    if let Some(acceptor) = acceptor {
        let (reader, writer) = acceptor.next().await?.into_split();
        echo_dial_test(reader, writer).await?;
        println!("dial-test ok: echoed a record for the USB relay that dialed in");
        return Ok(());
    }
    if let Some(address) = connect {
        let stream = tokio::net::TcpStream::connect(address)
            .await
            .with_context(|| format!("dialing the USB relay rendezvous at {address}"))?;
        stream.set_nodelay(true)?;
        let (reader, writer) = stream.into_split();
        echo_dial_test(reader, writer).await?;
        println!("dial-test ok: echoed a record through the rendezvous at {address}");
        return Ok(());
    }
    let mut child = tokio::process::Command::new("sh")
        .args(["-c", relay])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("starting the rendezvous relay")?;
    let writer = child.stdin.take().context("relay stdin")?;
    let reader = child.stdout.take().context("relay stdout")?;
    echo_dial_test(reader, writer).await?;
    println!("dial-test ok: echoed a record through --relay");
    Ok(())
}

async fn echo_dial_test(
    mut reader: impl AsyncReadExt + Unpin,
    mut writer: impl AsyncWriteExt + Unpin,
) -> Result<()> {
    let mut length = [0; 4];
    tokio::time::timeout(Duration::from_secs(30), reader.read_exact(&mut length))
        .await
        .context("waiting for the USB relay's dial-test record")?
        .context("the rendezvous closed before the dial-test record")?;
    let n = u32::from_be_bytes(length) as usize;
    if n == 0 || n > 64 * 1024 {
        bail!("dial-test record length {n} is not valid");
    }
    let mut record = vec![0; n];
    reader
        .read_exact(&mut record)
        .await
        .context("reading the dial-test record")?;
    writer.write_all(&length).await?;
    writer.write_all(&record).await?;
    writer.flush().await?;
    Ok(())
}

fn load(path: &Path) -> Result<State> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading {} (run `init` first)", path.display()))?;
    State::decode_bytes(bytes.as_slice())
        .map_err(|error| anyhow::anyhow!("corrupt {}: {error:?}", path.display()))
}

/// Replaces the file at `path` with `state`, readable only by its owner, as it holds a private key.
fn save(path: &Path, state: &State) -> Result<()> {
    use std::io::Write;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("writing {}", temporary.display()))?;
    file.write_all(&state.encode_vec())?;
    file.sync_all()?;
    std::fs::rename(&temporary, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// The QLv2 session to Passport, opened on demand and replaced once it is gone
struct Link {
    identity: QlIdentity,
    peer: PeerBundle,
    relay: String,
    connect: Option<String>,
    acceptor: Option<Rc<Acceptor>>,
    allowed_origin: String,
    session: RefCell<Option<Live>>,
}

/// A connected session, and a watch that marks it gone when Passport or the link drops it
struct Live {
    session: Rc<Session>,
    up: Rc<std::cell::Cell<bool>>,
    watch: tokio::task::JoinHandle<()>,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.watch.abort();
    }
}

/// Shown to the extension and the agent when the Passwords app isn't running on Passport
const OPEN_THE_APP: &str = "Open the Passwords app on your Passport Prime, then try again";

/// Why a request to the Passwords app failed, and what that means for the session
#[derive(Debug, PartialEq)]
enum Failure {
    /// Passport has no Passwords app running to take the request. The session is fine.
    AppNotOpen,
    /// Passport refused the request: this computer may not reach the Passwords app (any more).
    Refused,
    /// The session was gone, or went while the request waited.
    NoSession,
    /// Anything else, after which the session can't be trusted.
    Lost(String),
}

fn classify(error: &ql_rpc::RpcError<QlStreamError>) -> Failure {
    match error {
        ql_rpc::RpcError::Transport(QlStreamError::StreamReset {
            code,
            origin: ResetOrigin::Peer,
        }) if *code == ResetCode::UNKNOWN_ROUTE => Failure::AppNotOpen,
        ql_rpc::RpcError::Transport(QlStreamError::StreamReset {
            code,
            origin: ResetOrigin::Peer,
        }) if *code == ResetCode::REFUSED => Failure::Refused,
        ql_rpc::RpcError::Transport(QlStreamError::NoSession) => Failure::NoSession,
        other => Failure::Lost(format!("{other:?}")),
    }
}

impl Link {
    async fn session(&self) -> Result<Rc<Session>> {
        if let Some(live) = self.session.borrow().as_ref() {
            if live.up.get() {
                return Ok(live.session.clone());
            }
        }
        if self.session.borrow_mut().take().is_some() {
            log::info!(
                "the session to {} is gone; connecting again",
                self.peer.name
            );
        }
        log::info!("connecting to {} through the USB relay", self.peer.name);
        let transport = open_transport(
            &self.relay,
            self.connect.as_deref(),
            self.acceptor.as_deref(),
        )
        .await?;
        let session = Session::connect(transport, self.identity.clone(), self.peer.clone())
            .await
            .context("connecting to Passport")?;
        // Passport asks its user the first time; it answers once they decided.
        log::info!(
            "asking Passport for access to the Passwords app (approve it on Passport if asked)"
        );
        session
            .request_access(&[APP_ID])
            .await
            .context("asking for access to the Passwords app")?;
        log::info!("connected, with access to the Passwords app");
        let session = Rc::new(session);
        let up = Rc::new(std::cell::Cell::new(true));
        let watch = tokio::task::spawn_local({
            let (session, up) = (session.clone(), up.clone());
            async move {
                loop {
                    match session.next_status().await {
                        Some(ql_host::PeerStatus::Connected)
                        | Some(ql_host::PeerStatus::Initiator) => {}
                        status => {
                            log::info!("Passport session ended ({status:?}); the next request connects again");
                            up.set(false);
                            return;
                        }
                    }
                }
            }
        });
        *self.session.borrow_mut() = Some(Live {
            session: session.clone(),
            up,
            watch,
        });
        Ok(session)
    }

    fn drop_session(&self) {
        self.session.borrow_mut().take();
    }

    /// Carries one JSON request to the Passwords app, and returns its JSON response. A failed
    /// request is not sent again: it may have reached Passport (a release prompt) before the link
    /// went. The next request connects again if the session is gone.
    async fn call(&self, json: String) -> Result<String> {
        let id = request_id(&json);
        let method = request_method(&json);
        let session = self.session().await.context("Passport not connected")?;
        log::info!("request {id} ({method}) sent to Passport");
        let result = session
            .rpc()
            .request::<RequestBridgeFrame>(&BridgeFrame { json }, StreamOptions::default())
            .await;
        let error = match result {
            Ok(response) => return Ok(response.json),
            Err(error) => error,
        };
        match classify(&error) {
            // The session stays: the next request goes through once the app is open.
            Failure::AppNotOpen => bail!(OPEN_THE_APP),
            Failure::Refused => {
                // Asking again on the next connect lets the user allow it on Passport.
                self.drop_session();
                bail!("Passport refused: allow this computer to use the Passwords app on Passport, then try again")
            }
            Failure::NoSession | Failure::Lost(_) => {
                self.drop_session();
                bail!("Passport not connected ({error}), try again")
            }
        }
    }
}

async fn serve_client(stream: TcpStream, link: &Link) -> Result<()> {
    let allowed = link.allowed_origin.as_str();
    let ws = tokio_tungstenite::accept_hdr_async(stream, |request: &HandshakeRequest, response| {
        check_origin(request, allowed).map(|()| response)
    })
    .await
    .context("WebSocket handshake")?;
    let (mut sink, mut source) = ws.split();
    while let Some(message) = source.next().await {
        let text = match message? {
            Message::Text(text) => text,
            Message::Close(_) => break,
            Message::Ping(data) => {
                sink.send(Message::Pong(data)).await?;
                continue;
            }
            _ => continue,
        };
        let id = request_id(&text);
        let reply = if text.len() > MAX_FRAME_BYTES {
            error_reply(&id, 1, "request too large")
        } else {
            let started = std::time::Instant::now();
            match tokio::time::timeout(CALL_TIMEOUT, link.call(text)).await {
                Ok(Ok(reply)) => {
                    log::info!("request {id} answered in {:.1?}", started.elapsed());
                    reply
                }
                Ok(Err(error)) => {
                    log::warn!("request {id} failed: {error:#}");
                    error_reply(&id, 99, &format!("{error:#}"))
                }
                Err(_) => {
                    link.drop_session();
                    error_reply(&id, 5, "Passport not connected: no answer in time")
                }
            }
        };
        sink.send(Message::Text(reply)).await?;
    }
    Ok(())
}

/// Accepts a WebSocket handshake only from the Passwords extension's Origin. Web pages and other
/// extensions get 403, so they can't drive the bridge from the same browser.
fn check_origin(request: &HandshakeRequest, allowed: &str) -> Result<(), HandshakeError> {
    let origin = request
        .headers()
        .get("origin")
        .and_then(|value| value.to_str().ok());
    if origin == Some(allowed) {
        return Ok(());
    }
    log::warn!("refused a WebSocket handshake from origin {origin:?}");
    let mut refusal = HandshakeError::new(Some("origin not allowed".into()));
    *refusal.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::FORBIDDEN;
    Err(refusal)
}

/// The request's `id`, which a reply the bridge makes up itself has to echo
fn request_id(json: &str) -> String {
    // A full JSON parser isn't worth a dependency: ids are short decimal strings the extension makes.
    json.split_once("\"id\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(id, _)| id)
        .filter(|id| {
            id.len() <= 32
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        .unwrap_or("0")
        .to_string()
}

/// The request's `method`, for the log (a name from the extension's protocol, never a value)
fn request_method(json: &str) -> String {
    json.split_once("\"method\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(method, _)| method)
        .filter(|method| {
            method.len() <= 40 && method.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        })
        .unwrap_or("unknown")
        .to_string()
}

fn error_reply(id: &str, code: i32, message: &str) -> String {
    let message: String = message
        .chars()
        .filter(|c| *c != '"' && *c != '\\' && !c.is_control())
        .take(200)
        .collect();
    format!("{{\"id\":\"{id}\",\"error\":{{\"code\":{code},\"message\":\"{message}\"}}}}")
}

fn select_peer<'a>(peers: &'a [PeerBundle], filter: Option<&str>) -> Result<&'a PeerBundle> {
    let mut matching = peers
        .iter()
        .filter(|peer| filter.is_none_or(|filter| peer.qid.to_string().starts_with(filter)));
    match (matching.next(), matching.next()) {
        (Some(peer), None) => Ok(peer),
        (None, _) if peers.is_empty() => bail!("no paired Passport: run `invite` first"),
        (None, _) => bail!("no paired Passport matches --peer"),
        (Some(_), Some(_)) => bail!("several paired Passports: pick one with --peer"),
    }
}

/// The extension runs on this computer; the bridge must not listen anywhere but loopback.
fn ensure_loopback(address: &str) -> Result<()> {
    let address: std::net::SocketAddr = address
        .parse()
        .context("--listen must be an IP address and port")?;
    if !address.ip().is_loopback() {
        bail!("--listen must be a loopback address");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the stand-in Passport does with the next request to the Passwords app
    #[derive(Clone, Copy)]
    enum Answer {
        /// Reset it as KeyOS does when the Passwords app isn't running
        AppNotOpen,
        /// Answer it, echoing the request
        Echo,
        /// Drop the link to the bridge, as when the helper or the USB cable goes
        DropLink,
    }

    /// A stand-in Passport behind a stand-in USB helper on 127.0.0.1: it takes the bridge's
    /// connections, grants access to the Passwords app, and answers requests from `script`.
    /// Returns the helper's address, the bridge's identity and the peer bundle it paired with,
    /// and a count of the connections the helper took.
    async fn stand_in_passport(
        script: Vec<Answer>,
    ) -> (String, QlIdentity, PeerBundle, Rc<std::cell::Cell<usize>>) {
        let bridge = ql_host::generate_identity("bridge under test");
        let passport = ql_host::generate_identity("stand-in Passport");
        // Pair once over an in-memory link, as `invite` does over the helper.
        let (a, b) = tokio::io::duplex(64 * 1024);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        let (code, invited) = Session::invite(Transport::framed(ar, aw), passport.clone());
        let pairing = Session::pair(Transport::framed(br, bw), bridge.clone(), &code);
        let ((passport_side, bridge_bundle), (bridge_side, passport_bundle)) = {
            let (x, y) = tokio::join!(invited, pairing);
            (x.unwrap(), y.unwrap())
        };
        passport_side.close().await;
        bridge_side.close().await;

        let helper = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = helper.local_addr().unwrap().to_string();
        let connections = Rc::new(std::cell::Cell::new(0));
        let script = Rc::new(RefCell::new(std::collections::VecDeque::from(script)));
        let count = connections.clone();
        tokio::task::spawn_local(async move {
            loop {
                let (stream, _) = helper.accept().await.unwrap();
                count.set(count.get() + 1);
                let (reader, writer) = stream.into_split();
                let session = Session::connect(
                    Transport::framed(reader, writer),
                    passport.clone(),
                    bridge_bundle.clone(),
                )
                .await
                .unwrap();
                let script = script.clone();
                tokio::task::spawn_local(async move {
                    let access = {
                        let mut key = Vec::new();
                        ql_rpc::RpcRouteKey::encode(
                            &<system_rpc::RequestPeerPermissions as ql_rpc::Route>::key(),
                            &mut key,
                        );
                        key
                    };
                    while let Some((info, mut stream)) = session.next_incoming().await {
                        let mut request = Vec::new();
                        loop {
                            let chunk = stream.reader.read().await.unwrap();
                            if chunk.is_empty() {
                                break;
                            }
                            request.extend_from_slice(&chunk);
                        }
                        let response = if *info.header == *access {
                            system_rpc::PeerPermissionsResponse::Updated.encode_vec()
                        } else {
                            match script.borrow_mut().pop_front().unwrap_or(Answer::Echo) {
                                Answer::AppNotOpen => {
                                    stream.writer.reset(ResetCode::UNKNOWN_ROUTE);
                                    continue;
                                }
                                Answer::DropLink => return session.close().await,
                                Answer::Echo => {
                                    let frame =
                                        BridgeFrame::decode_bytes(request.as_slice()).unwrap();
                                    BridgeFrame { json: frame.json }.encode_vec()
                                }
                            }
                        };
                        stream
                            .writer
                            .write(bytes::Bytes::from(response))
                            .await
                            .unwrap();
                        stream.writer.finish().await.ok();
                    }
                });
            }
        });
        (address, bridge, passport_bundle, connections)
    }

    fn link_to(address: String, identity: QlIdentity, peer: PeerBundle) -> Link {
        Link {
            identity,
            peer,
            relay: String::new(),
            connect: Some(address),
            acceptor: None,
            allowed_origin: DEFAULT_EXTENSION_ORIGIN.into(),
            session: RefCell::new(None),
        }
    }

    const REQUEST: &str = r#"{"id":"7","method":"release_credential","params":{}}"#;

    #[test]
    fn app_not_open_keeps_the_session_and_the_next_request_goes_through() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let (address, bridge, passport, connections) =
                stand_in_passport(vec![Answer::AppNotOpen, Answer::Echo]).await;
            let link = link_to(address, bridge, passport);

            let error = link.call(REQUEST.into()).await.unwrap_err();
            assert_eq!(format!("{error:#}"), OPEN_THE_APP);
            // What the extension (and the agent) is told
            assert_eq!(
                error_reply("7", 99, &format!("{error:#}")),
                format!(r#"{{"id":"7","error":{{"code":99,"message":"{OPEN_THE_APP}"}}}}"#)
            );

            assert_eq!(link.call(REQUEST.into()).await.unwrap(), REQUEST);
            assert_eq!(connections.get(), 1, "the session should have stayed up");
        });
    }

    #[test]
    fn a_lost_link_is_replaced_on_the_next_request() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        tokio::task::LocalSet::new().block_on(&runtime, async {
            let (address, bridge, passport, connections) =
                stand_in_passport(vec![Answer::Echo, Answer::DropLink, Answer::Echo]).await;
            let link = link_to(address, bridge, passport);

            assert_eq!(link.call(REQUEST.into()).await.unwrap(), REQUEST);
            let error = link.call(REQUEST.into()).await.unwrap_err();
            assert!(
                format!("{error:#}").contains("Passport not connected"),
                "{error:#}"
            );
            assert_eq!(link.call(REQUEST.into()).await.unwrap(), REQUEST);
            assert_eq!(connections.get(), 2);
        });
    }

    #[test]
    fn tells_the_reset_reasons_apart() {
        let reset = |code| {
            ql_rpc::RpcError::Transport(QlStreamError::StreamReset {
                code,
                origin: ResetOrigin::Peer,
            })
        };
        assert_eq!(
            classify(&reset(ResetCode::UNKNOWN_ROUTE)),
            Failure::AppNotOpen
        );
        assert_eq!(classify(&reset(ResetCode::REFUSED)), Failure::Refused);
        assert_eq!(
            classify(&ql_rpc::RpcError::Transport(QlStreamError::NoSession)),
            Failure::NoSession
        );
        assert!(matches!(
            classify(&reset(ResetCode::DISCONNECTED)),
            Failure::Lost(_)
        ));
    }

    #[test]
    fn logs_the_method_name_only() {
        assert_eq!(request_method(REQUEST), "release_credential");
        assert_eq!(
            request_method(r#"{"id":"1","method":"x\"; secret"}"#),
            "unknown"
        );
    }

    #[test]
    fn finds_the_request_id() {
        assert_eq!(request_id(r#"{"id":"17","method":"ping"}"#), "17");
        assert_eq!(request_id(r#"{"method":"ping","id": "abc"}"#), "abc");
        assert_eq!(request_id(r#"{"method":"ping"}"#), "0");
        assert_eq!(request_id(r#"{"id":"a\"b"}"#), "0");
    }

    #[test]
    fn error_reply_is_json_the_extension_reads() {
        let reply = error_reply("3", 99, "Passport not connected: \"x\"\n");
        assert_eq!(
            reply,
            r#"{"id":"3","error":{"code":99,"message":"Passport not connected: x"}}"#
        );
    }

    async fn handshake(origin: Option<&str>) -> bool {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_hdr_async(stream, |request: &HandshakeRequest, response| {
                check_origin(request, DEFAULT_EXTENSION_ORIGIN).map(|()| response)
            })
            .await
            .is_ok()
        });
        let mut request = format!("ws://{address}/").into_client_request().unwrap();
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert("origin", origin.parse().unwrap());
        }
        let client = tokio_tungstenite::connect_async(request).await.is_ok();
        let server = server.await.unwrap();
        assert_eq!(client, server);
        client
    }

    #[tokio::test]
    async fn accepts_only_the_extension_origin() {
        assert!(handshake(Some(DEFAULT_EXTENSION_ORIGIN)).await);
        assert!(!handshake(Some("http://127.0.0.1:8081")).await);
        assert!(!handshake(Some("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")).await);
        assert!(!handshake(Some("null")).await);
        assert!(!handshake(None).await);
    }

    #[test]
    fn writes_a_scannable_size_qr_png() {
        let path = std::env::temp_dir().join("passwords-ql-bridge-test-qr.png");
        write_qr_png("not a real invite", &path).unwrap();
        let image = image::open(&path).unwrap();
        std::fs::remove_file(&path).ok();
        assert!(image.width() >= 600 && image.width() == image.height());
    }

    #[test]
    fn groups_the_qid_like_passport() {
        assert_eq!(grouped_qid("0123456789abcdefXY"), "01234567 89abcdef XY");
    }

    #[test]
    fn accepts_only_on_tailscale_or_loopback() {
        for ok in ["100.102.157.94", "127.0.0.1", "::1", "fd7a:115c:a1e0::1"] {
            assert!(allowed_listen_ip(ok.parse().unwrap()), "{ok}");
        }
        for bad in ["0.0.0.0", "::", "192.168.1.20", "100.128.0.1", "100.63.0.1"] {
            assert!(!allowed_listen_ip(bad.parse().unwrap()), "{bad}");
        }
    }

    #[test]
    fn refuses_non_loopback() {
        assert!(ensure_loopback("127.0.0.1:9876").is_ok());
        assert!(ensure_loopback("0.0.0.0:9876").is_err());
    }
}
