// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! "Start with Windows" / "Start when I log in": off unless the user ticks it in the tray menu.

use std::io;
use std::path::Path;

#[cfg(windows)]
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const VALUE: &str = "Passport Prime Helper";

#[cfg(windows)]
pub const LABEL: &str = "Start with Windows";
#[cfg(not(windows))]
pub const LABEL: &str = "Start when I log in";

/// Is the tray set to start at sign-in (for this account)?
#[cfg(windows)]
pub fn enabled() -> bool {
    winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|key| key.get_value::<String, _>(VALUE))
        .is_ok()
}

#[cfg(windows)]
pub fn set(on: bool, exe: &Path) -> io::Result<()> {
    let (key, _) =
        winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER).create_subkey(RUN_KEY)?;
    if on {
        key.set_value(VALUE, &format!("\"{}\"", exe.display()))
    } else {
        match key.delete_value(VALUE) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

#[cfg(not(windows))]
fn entry() -> Option<std::path::PathBuf> {
    let config = std::env::var_os("XDG_CONFIG_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".config")))?;
    Some(
        config
            .join("autostart")
            .join("passport-prime-helper.desktop"),
    )
}

#[cfg(not(windows))]
pub fn enabled() -> bool {
    entry().is_some_and(|file| file.exists())
}

#[cfg(not(windows))]
pub fn set(on: bool, exe: &Path) -> io::Result<()> {
    let file = entry().ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home folder"))?;
    if on {
        std::fs::create_dir_all(file.parent().unwrap())?;
        std::fs::write(&file, desktop_entry(exe))
    } else {
        match std::fs::remove_file(&file) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// The freedesktop entry used both for the applications menu and for autostart. Its icon is the
/// Foundation logo, written next to the program.
#[cfg(not(windows))]
pub fn desktop_entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Passport Prime Helper\nComment=Lets your agent reach your Passport Prime over USB\nExec=\"{}\"\nIcon={}\nTerminal=false\nCategories=Utility;\n",
        exe.display(),
        exe.with_file_name("passport-prime-helper.png").display()
    )
}

/// Puts Passport Prime Helper in the applications menu, so the user can start it like any other
/// app. Done at every start, so a moved or updated program keeps a working entry.
#[cfg(not(windows))]
pub fn add_to_applications_menu(exe: &Path) -> io::Result<()> {
    std::fs::write(
        exe.with_file_name("passport-prime-helper.png"),
        include_bytes!("../assets/foundation.png"),
    )?;
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/share")))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home folder"))?;
    let dir = data.join("applications");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("passport-prime-helper.desktop"),
        desktop_entry(exe),
    )?;
    // An autostart entry the user ticked earlier follows the program too.
    if enabled() {
        set(true, exe)?;
    }
    Ok(())
}
