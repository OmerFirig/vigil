// SPDX-License-Identifier: Apache-2.0
//! Colours of the TUI: a night watch. On a true-colour terminal Vigil paints
//! its own ink-blue ground, so contrast does not depend on the terminal's
//! theme; elsewhere it uses the terminal's own 16 colours and ground.

use crate::glance::{Level, Tone};
use ratatui::style::{Color, Modifier, Style};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub ground: Color,
    pub raised: Color,
    pub line: Color,
    pub text: Color,
    pub muted: Color,
    /// The lamp: brand, selection, keys.
    pub amber: Color,
    /// Shadow mode, notes, information.
    pub moon: Color,
    pub crimson: Color,
    pub sage: Color,
    /// Text on a filled colour.
    pub ink: Color,
    /// No colour at all (`NO_COLOR`): state is shown by reverse and bold.
    pub plain: bool,
}

impl Theme {
    pub const NIGHT: Theme = Theme {
        ground: Color::Rgb(0x1B, 0x25, 0x30),
        raised: Color::Rgb(0x2A, 0x39, 0x49),
        line: Color::Rgb(0x3A, 0x4D, 0x61),
        text: Color::Rgb(0xE9, 0xE4, 0xD6),
        muted: Color::Rgb(0x93, 0xA3, 0xB3),
        amber: Color::Rgb(0xE8, 0xB0, 0x4B),
        moon: Color::Rgb(0x8F, 0xB8, 0xD6),
        crimson: Color::Rgb(0xEC, 0x6A, 0x5E),
        sage: Color::Rgb(0x8C, 0xC0, 0x94),
        ink: Color::Rgb(0x16, 0x1E, 0x27),
        plain: false,
    };

    pub const ANSI: Theme = Theme {
        ground: Color::Reset,
        raised: Color::Reset,
        line: Color::DarkGray,
        text: Color::Reset,
        muted: Color::Gray,
        amber: Color::Yellow,
        moon: Color::Cyan,
        crimson: Color::LightRed,
        sage: Color::Green,
        ink: Color::Black,
        plain: false,
    };

    pub const PLAIN: Theme = Theme {
        ground: Color::Reset,
        raised: Color::Reset,
        line: Color::Reset,
        text: Color::Reset,
        muted: Color::Reset,
        amber: Color::Reset,
        moon: Color::Reset,
        crimson: Color::Reset,
        sage: Color::Reset,
        ink: Color::Reset,
        plain: true,
    };

    /// `NO_COLOR`, then `COLORTERM` (truecolor or 24bit), else 16 colours.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Theme {
        if get("NO_COLOR").is_some_and(|v| !v.is_empty()) {
            Theme::PLAIN
        } else if get("COLORTERM").is_some_and(|v| v == "truecolor" || v == "24bit") {
            Theme::NIGHT
        } else {
            Theme::ANSI
        }
    }

    pub fn base(&self) -> Style {
        Style::default().fg(self.text).bg(self.ground)
    }

    pub fn bold(&self) -> Style {
        Style::default().fg(self.text).add_modifier(Modifier::BOLD)
    }

    pub fn muted(&self) -> Style {
        Style::default().fg(self.muted)
    }

    pub fn fg(&self, c: Color) -> Style {
        Style::default().fg(c)
    }

    /// Text on a filled block of `c`.
    pub fn fill(&self, c: Color) -> Style {
        let s = Style::default().add_modifier(Modifier::BOLD);
        if self.plain { s.add_modifier(Modifier::REVERSED) } else { s.fg(self.ink).bg(c) }
    }

    /// The selected row of a list.
    pub fn selected(&self) -> Style {
        let s = Style::default().add_modifier(Modifier::BOLD);
        if self.raised == Color::Reset { s.add_modifier(Modifier::REVERSED) } else { s.bg(self.raised) }
    }

    pub fn severity(&self, s: &str) -> Color {
        match s {
            "critical" => self.crimson,
            "high" => self.amber,
            "medium" | "low" => self.moon,
            _ => self.text,
        }
    }

    pub fn level(&self, l: Level) -> Color {
        match l {
            Level::Quiet => self.line,
            Level::Noted => self.moon,
            Level::Attention => self.amber,
            Level::Critical => self.crimson,
        }
    }

    pub fn tone(&self, t: Tone) -> Color {
        match t {
            Tone::Calm => self.sage,
            Tone::Attention => self.amber,
            Tone::Alarm => self.crimson,
            Tone::Off => self.muted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_terminal_decides_the_colours() {
        let env = |pairs: &'static [(&'static str, &'static str)]| move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| v.to_string());
        assert_eq!(Theme::from_env(env(&[("COLORTERM", "truecolor")])), Theme::NIGHT);
        assert_eq!(Theme::from_env(env(&[("COLORTERM", "")])), Theme::ANSI);
        assert_eq!(Theme::from_env(env(&[("COLORTERM", "24bit"), ("NO_COLOR", "1")])), Theme::PLAIN);
    }
}
