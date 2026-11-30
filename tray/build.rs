// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

fn main() {
    // The Foundation logo as the program's own icon (Explorer, Start menu, Task Manager).
    #[cfg(windows)]
    {
        let mut resource = winresource::WindowsResource::new();
        resource.set_icon("assets/foundation.ico");
        resource.set("FileDescription", "Passport Prime Helper");
        resource.set("ProductName", "Passport Prime Helper");
        resource.compile().expect("Windows resources");
    }
}
