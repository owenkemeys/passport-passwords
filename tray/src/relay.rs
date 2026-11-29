// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Runs the unchanged USB helper (ql-usb-relay) as a child of the tray, starts it again if it stops,
//! and follows its log and the USB bus to keep the tray's status current.

use crate::status::{self, Helper};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const PORT: u16 = 19876;
const PASSPORT: (u16, u16) = (0x1307, 0x0165);
const LOG_LIMIT: u64 = 1 << 20;
const RESTART_MIN: Duration = Duration::from_secs(2);
const RESTART_MAX: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Shared {
    pub helper: Helper,
    pub prime_on_usb: bool,
}

pub struct Relay {
    pub log: PathBuf,
    state: Arc<Mutex<Shared>>,
    child: Arc<Mutex<Option<Child>>>,
    stopping: Arc<AtomicBool>,
}

impl Relay {
    /// Starts the helper and the threads that watch it. `changed` is called whenever the status
    /// changes, from a background thread.
    pub fn start(
        dir: &Path,
        changed: impl Fn(Shared) + Send + Sync + 'static,
    ) -> io::Result<Relay> {
        let exe = dir.join(if cfg!(windows) {
            "ql-usb-relay.exe"
        } else {
            "ql-usb-relay"
        });
        if !exe.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is missing", exe.display()),
            ));
        }
        let log = dir.join("ql-usb-relay.log");
        // Keep earlier runs' lines for troubleshooting, but not without end.
        if std::fs::metadata(&log)
            .map(|m| m.len() > LOG_LIMIT)
            .unwrap_or(false)
        {
            File::create(&log)?;
        }
        let relay = Relay {
            log: log.clone(),
            state: Arc::new(Mutex::new(Shared {
                helper: Helper::Starting,
                prime_on_usb: prime_on_usb(),
            })),
            child: Arc::new(Mutex::new(None)),
            stopping: Arc::new(AtomicBool::new(false)),
        };
        let changed = Arc::new(changed);
        let offset = std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0);
        {
            let (state, changed, stopping) =
                (relay.state.clone(), changed.clone(), relay.stopping.clone());
            let log = log.clone();
            std::thread::spawn(move || watch(&log, offset, &state, &*changed, &stopping));
        }
        {
            let (state, child, stopping) = (
                relay.state.clone(),
                relay.child.clone(),
                relay.stopping.clone(),
            );
            std::thread::spawn(move || supervise(&exe, &log, &state, &child, &*changed, &stopping));
        }
        Ok(relay)
    }

    pub fn current(&self) -> Shared {
        self.state.lock().unwrap().clone()
    }

    /// Stops the helper for good (Quit).
    pub fn stop(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        if let Some(mut child) = self.child.lock().unwrap().take() {
            child.kill().ok();
            child.wait().ok();
        }
    }
}

fn update(state: &Mutex<Shared>, changed: &dyn Fn(Shared), edit: impl FnOnce(&mut Shared)) {
    let mut guard = state.lock().unwrap();
    let before = (guard.helper.clone(), guard.prime_on_usb);
    edit(&mut guard);
    if (guard.helper.clone(), guard.prime_on_usb) != before {
        let now = guard.clone();
        drop(guard);
        changed(now);
    }
}

fn supervise(
    exe: &Path,
    log: &Path,
    state: &Mutex<Shared>,
    child: &Mutex<Option<Child>>,
    changed: &dyn Fn(Shared),
    stopping: &AtomicBool,
) {
    let job = job::create();
    let mut wait = RESTART_MIN;
    while !stopping.load(Ordering::SeqCst) {
        let started = Instant::now();
        let reason = match spawn(exe, log) {
            Ok(running) => {
                job::assign(job, &running);
                *child.lock().unwrap() = Some(running);
                update(state, changed, |s| s.helper = Helper::Starting);
                loop {
                    std::thread::sleep(Duration::from_millis(300));
                    let mut guard = child.lock().unwrap();
                    let Some(running) = guard.as_mut() else {
                        break String::new();
                    };
                    match running.try_wait() {
                        Ok(Some(exit)) => {
                            guard.take();
                            break format!("the helper stopped ({exit})");
                        }
                        Ok(None) => {}
                        Err(error) => break format!("the helper could not be watched ({error})"),
                    }
                }
            }
            Err(error) => format!("the helper did not start ({error})"),
        };
        if stopping.load(Ordering::SeqCst) {
            break;
        }
        if started.elapsed() > Duration::from_secs(60) {
            wait = RESTART_MIN;
        }
        update(state, changed, |s| s.helper = Helper::Stopped(reason));
        std::thread::sleep(wait);
        wait = (wait * 2).min(RESTART_MAX);
    }
}

fn spawn(exe: &Path, log: &Path) -> io::Result<Child> {
    let output = OpenOptions::new().create(true).append(true).open(log)?;
    let mut command = Command::new(exe);
    command
        .args(["--listen", &format!("127.0.0.1:{PORT}"), "--tailnet-serve"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(output));
    if let Some(dir) = exe.parent() {
        command.current_dir(dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    command.spawn()
}

/// Follows the log from `offset`, and the USB bus every couple of seconds.
fn watch(
    log: &Path,
    mut offset: u64,
    state: &Mutex<Shared>,
    changed: &dyn Fn(Shared),
    stopping: &AtomicBool,
) {
    let mut last_usb = Instant::now() - Duration::from_secs(10);
    let mut partial = String::new();
    while !stopping.load(Ordering::SeqCst) {
        if let Ok(mut file) = File::open(log) {
            let length = file.metadata().map(|m| m.len()).unwrap_or(0);
            if length < offset {
                offset = 0; // the log was started over
            }
            if length > offset && file.seek(SeekFrom::Start(offset)).is_ok() {
                let mut reader = BufReader::new(file);
                let mut line = String::new();
                while let Ok(read) = reader.read_line(&mut line) {
                    if read == 0 {
                        break;
                    }
                    offset += read as u64;
                    if !line.ends_with('\n') {
                        partial.push_str(&line); // finish it on the next pass
                    } else {
                        let whole = std::mem::take(&mut partial) + line.trim_end();
                        update(state, changed, |s| {
                            s.helper = status::apply(&s.helper, &whole)
                        });
                    }
                    line.clear();
                }
            }
        }
        if last_usb.elapsed() >= Duration::from_secs(2) {
            last_usb = Instant::now();
            let present = prime_on_usb();
            update(state, changed, |s| s.prime_on_usb = present);
        }
        std::thread::sleep(Duration::from_millis(400));
    }
}

/// Is a Passport Prime on USB? Lists devices only; never opens or claims one, so it can't get in
/// the way of a session.
pub fn prime_on_usb() -> bool {
    rusb::devices()
        .map(|list| {
            list.iter().any(|device| {
                device
                    .device_descriptor()
                    .map(|d| (d.vendor_id(), d.product_id()) == PASSPORT)
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

/// On Windows the helper belongs to a job that ends it when the tray ends, however the tray ends.
#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    #[derive(Clone, Copy)]
    pub struct Job(HANDLE);
    unsafe impl Send for Job {}

    pub fn create() -> Option<Job> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            // The handle stays open for the tray's life; Windows closes it when the tray ends.
            Some(Job(job))
        }
    }

    pub fn assign(job: Option<Job>, child: &Child) {
        if let Some(Job(job)) = job {
            unsafe {
                AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE);
            }
        }
    }
}

/// Elsewhere the tray stops the helper on Quit; a crashed tray leaves it to the next start.
#[cfg(not(windows))]
mod job {
    pub fn create() -> Option<()> {
        None
    }
    pub fn assign(_: Option<()>, _: &std::process::Child) {}
}
