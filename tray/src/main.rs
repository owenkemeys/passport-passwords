// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! Passport Prime Helper: a tray app that runs the USB helper (ql-usb-relay) while the user can see
//! it. The tray shows whether the Prime is plugged in and whether an agent is connected; its menu
//! has "Start with Windows" (off until the user ticks it), the log, and Quit. Quitting stops the
//! helper. Bluetooth is planned; that code is parked in `parked-bluetooth/` and not built.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod relay;
mod startup;
mod status;

use std::path::PathBuf;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIconBuilder};

enum UserEvent {
    Status(relay::Shared),
    Menu(MenuEvent),
}

fn icon(which: status::Icon) -> Icon {
    let rgba: &[u8] = match which {
        status::Icon::Ready => include_bytes!("../assets/tray-ready.rgba"),
        status::Icon::Active => include_bytes!("../assets/tray-active.rgba"),
        status::Icon::Attention => include_bytes!("../assets/tray-attention.rgba"),
    };
    Icon::from_rgba(rgba.to_vec(), 32, 32).expect("tray icon")
}

fn main() {
    let Some(_only) = single::claim() else {
        return; // already running for this account: its tray icon is there
    };
    let exe = std::env::current_exe().expect("own path");
    let dir: PathBuf = exe.parent().expect("own folder").to_path_buf();
    #[cfg(not(windows))]
    startup::add_to_applications_menu(&exe).ok();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    // The proxy goes behind a lock: the handlers must be Sync and are called from other threads.
    let proxy = std::sync::Mutex::new(event_loop.create_proxy());
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event| {
        proxy
            .lock()
            .unwrap()
            .send_event(UserEvent::Menu(event))
            .ok();
    })));

    let prime_line = MenuItem::new("Passport Prime: checking…", false, None);
    let helper_line = MenuItem::new("Starting…", false, None);
    let start_with = CheckMenuItem::new(startup::LABEL, true, startup::enabled(), None);
    let open_log = MenuItem::new("Open log", true, None);
    let bluetooth = MenuItem::new("Bluetooth: coming later", false, None);
    let quit = MenuItem::new("Quit", true, None);
    let menu = Menu::new();
    menu.append_items(&[
        &prime_line,
        &helper_line,
        &PredefinedMenuItem::separator(),
        &start_with,
        &open_log,
        &bluetooth,
        &PredefinedMenuItem::separator(),
        &quit,
    ])
    .expect("tray menu");

    let proxy = std::sync::Mutex::new(event_loop.create_proxy());
    let relay = relay::Relay::start(&dir, move |now| {
        proxy
            .lock()
            .unwrap()
            .send_event(UserEvent::Status(now))
            .ok();
    });

    let mut tray = None;
    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        let show = |tray: &Option<tray_icon::TrayIcon>, now: &relay::Shared| {
            let view = status::view(&now.helper, now.prime_on_usb);
            prime_line.set_text(&view.prime);
            helper_line.set_text(&view.helper);
            if let Some(tray) = tray {
                tray.set_icon(Some(icon(view.icon))).ok();
                tray.set_tooltip(Some(&view.tooltip)).ok();
            }
        };
        match event {
            // The tray is made once the event loop runs (Linux needs GTK going first).
            Event::NewEvents(StartCause::Init) => {
                tray = TrayIconBuilder::new()
                    .with_menu(Box::new(menu.clone()))
                    .with_icon(icon(status::Icon::Attention))
                    .with_tooltip("Passport Prime Helper")
                    .build()
                    .ok();
                match &relay {
                    Ok(relay) => show(&tray, &relay.current()),
                    Err(error) => {
                        helper_line
                            .set_text(format!("Can't start: {error}. Run the setup line again."));
                    }
                }
            }
            Event::UserEvent(UserEvent::Status(now)) => show(&tray, &now),
            Event::UserEvent(UserEvent::Menu(event)) => {
                if event.id == quit.id() {
                    if let Ok(relay) = &relay {
                        relay.stop();
                    }
                    tray.take();
                    *control_flow = ControlFlow::Exit;
                } else if event.id == start_with.id() {
                    let wanted = start_with.is_checked();
                    if startup::set(wanted, &exe).is_err() {
                        start_with.set_checked(startup::enabled());
                    }
                } else if event.id == open_log.id() {
                    if let Ok(relay) = &relay {
                        open(&relay.log);
                    }
                }
            }
            _ => {}
        }
    });
}

fn open(file: &std::path::Path) {
    #[cfg(windows)]
    let mut command = std::process::Command::new("notepad.exe");
    #[cfg(not(windows))]
    let mut command = std::process::Command::new("xdg-open");
    command.arg(file).spawn().ok();
}

/// One tray per account: a second start (Start menu, sign-in) leaves the running one in charge.
mod single {
    #[cfg(windows)]
    pub fn claim() -> Option<impl Sized> {
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
        use windows_sys::Win32::System::Threading::CreateMutexW;
        let name: Vec<u16> = "Local\\PassportPrimeHelper\0".encode_utf16().collect();
        unsafe {
            let mutex = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if mutex.is_null() || GetLastError() == ERROR_ALREADY_EXISTS {
                return None;
            }
            Some(mutex as usize) // held until the tray exits
        }
    }

    #[cfg(target_os = "linux")]
    pub fn claim() -> Option<impl Sized> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::net::{SocketAddr, UnixListener};
        let user = std::env::var("USER").unwrap_or_default();
        let name = format!("passport-prime-helper-{user}");
        let address = SocketAddr::from_abstract_name(name.as_bytes()).ok()?;
        UnixListener::bind_addr(&address).ok()
    }
}
