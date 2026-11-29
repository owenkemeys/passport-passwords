// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! What the tray shows, worked out from the helper's log lines and whether the Prime is on USB.

/// Where the helper (ql-usb-relay) stands, from the last line of its log that says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Helper {
    Starting,
    /// Listening; no agent connected right now.
    Waiting,
    /// An agent's computer is connected through this helper.
    AgentConnected,
    /// Another Windows account is in use; its helper has the port.
    OtherAccount,
    /// Tailscale is missing, signed out, or refused to forward the port.
    Tailscale(String),
    /// The helper stopped; the tray starts it again.
    Stopped(String),
}

/// Applies one log line to the current state. Lines that say nothing about the state keep it.
pub fn apply(state: &Helper, line: &str) -> Helper {
    let text = line.strip_prefix("ql-usb-relay: ").unwrap_or(line);
    if text.starts_with("listening on") || text.starts_with("waiting for the next connection") {
        Helper::Waiting
    } else if text.starts_with("connection from") || text.starts_with("claimed Passport Prime") {
        Helper::AgentConnected
    } else if text.starts_with("another Windows account is in use") {
        Helper::OtherAccount
    } else if text.starts_with("tailscale serve failed")
        || text.starts_with("could not run Tailscale")
    {
        Helper::Tailscale(short(text))
    } else if text.starts_with("your Tailscale forwards") {
        match state {
            Helper::Tailscale(_) => Helper::Waiting,
            other => other.clone(),
        }
    } else {
        state.clone()
    }
}

/// The tray's two status lines and its tooltip.
pub struct View {
    pub prime: String,
    pub helper: String,
    pub tooltip: String,
    pub icon: Icon,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Ready,
    Active,
    Attention,
}

pub fn view(helper: &Helper, prime_on_usb: bool) -> View {
    let prime = if prime_on_usb {
        "Passport Prime: plugged in"
    } else {
        "Passport Prime: not plugged in"
    };
    let (line, icon) = match helper {
        Helper::Starting => ("Starting…".to_string(), Icon::Attention),
        Helper::Waiting if prime_on_usb => ("Ready for your agent".to_string(), Icon::Ready),
        Helper::Waiting => (
            "Ready once your Prime is plugged in and unlocked".to_string(),
            Icon::Attention,
        ),
        Helper::AgentConnected => ("Your agent is connected".to_string(), Icon::Active),
        Helper::OtherAccount => (
            "Paused: another Windows account is in use".to_string(),
            Icon::Attention,
        ),
        Helper::Tailscale(why) => (format!("Tailscale problem: {why}"), Icon::Attention),
        Helper::Stopped(why) => (format!("Restarting: {why}"), Icon::Attention),
    };
    let tooltip = format!("Passport Prime Helper\n{prime}\n{line}");
    View {
        prime: prime.to_string(),
        helper: line,
        tooltip: clip(&tooltip, 120),
        icon,
    }
}

fn short(text: &str) -> String {
    clip(text, 80)
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(lines: &[&str]) -> Helper {
        lines
            .iter()
            .fold(Helper::Starting, |state, line| apply(&state, line))
    }

    #[test]
    fn follows_a_session() {
        let listening =
            "ql-usb-relay: listening on 127.0.0.1:19876 (Tailscale or loopback only); it carries";
        assert_eq!(run(&[listening]), Helper::Waiting);
        assert_eq!(
            run(&[listening, "ql-usb-relay: connection from 127.0.0.1:5000"]),
            Helper::AgentConnected
        );
        assert_eq!(
            run(&[
                listening,
                "ql-usb-relay: connection from 127.0.0.1:5000",
                "ql-usb-relay: session ended",
                "ql-usb-relay: waiting for the next connection"
            ]),
            Helper::Waiting
        );
    }

    #[test]
    fn tailscale_trouble_clears_when_the_forward_works() {
        let failed = run(&[
            "ql-usb-relay: listening on 127.0.0.1:19876",
            "ql-usb-relay: tailscale serve failed (not running); trying again in 15s",
        ]);
        assert!(matches!(failed, Helper::Tailscale(_)));
        assert_eq!(apply(&failed, "ql-usb-relay: your Tailscale forwards tailnet port 19876 to this helper (tailnet only)"), Helper::Waiting);
        // A forward renewed during a session doesn't end the session.
        assert_eq!(
            apply(
                &Helper::AgentConnected,
                "ql-usb-relay: your Tailscale forwards tailnet port 19876"
            ),
            Helper::AgentConnected
        );
    }

    #[test]
    fn other_account_and_unrelated_lines() {
        let paused = run(&[
            "ql-usb-relay: another Windows account is in use, so this helper leaves the port",
        ]);
        assert_eq!(paused, Helper::OtherAccount);
        assert_eq!(
            apply(&paused, "ql-usb-relay: started (version 0.4.0)"),
            Helper::OtherAccount
        );
    }

    #[test]
    fn the_view_says_what_to_do() {
        assert_eq!(view(&Helper::Waiting, true).icon, Icon::Ready);
        let unplugged = view(&Helper::Waiting, false);
        assert_eq!(unplugged.icon, Icon::Attention);
        assert!(unplugged.helper.contains("plugged in"));
        assert_eq!(view(&Helper::AgentConnected, true).icon, Icon::Active);
        assert!(
            view(&Helper::Tailscale("x".repeat(500)), true)
                .tooltip
                .chars()
                .count()
                <= 120
        );
    }
}
