// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Alice
//! The one format choice a person meets: a plain named list.
//!
//! The eight presets, in the order they trade time for size, under the names the
//! website and `cat --profile` use. The enum variants keep the profiles' original
//! identifiers so that saved settings and the library mapping stay stable:
//! [`ProfileChoice::Fast`] is now shown as "Extra fast", `FastPlus` as "Fast",
//! `MidFast` as "Medium", `Mid` as "High", `Max` as "Extra high" and `Ultra` as
//! "Max".

use catformat::Profile;

/// A profile as the Add dialog presents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileChoice {
    Fastest,
    /// Formerly `fast`; shown as "Extra fast".
    Fast,
    /// Formerly `fastplus`; shown as "Fast".
    FastPlus,
    Balanced,
    /// Formerly `midfast`; shown as "Medium".
    MidFast,
    /// Formerly `mid`; shown as "High".
    Mid,
    /// Formerly `max`; shown as "Extra high".
    Max,
    /// Formerly `ultra`; shown as "Max".
    Ultra,
}

/// Every choice, cheapest first: the order the combo box is filled in.
pub const ALL: [ProfileChoice; 8] = [
    ProfileChoice::Fastest,
    ProfileChoice::Fast,
    ProfileChoice::FastPlus,
    ProfileChoice::Balanced,
    ProfileChoice::MidFast,
    ProfileChoice::Mid,
    ProfileChoice::Max,
    ProfileChoice::Ultra,
];

impl ProfileChoice {
    /// The name on the list: the preset's public name, with the first letter
    /// capitalised for the dialog.
    pub fn label(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "Fastest",
            ProfileChoice::Fast => "Extra fast",
            ProfileChoice::FastPlus => "Fast",
            ProfileChoice::Balanced => "Balanced",
            ProfileChoice::MidFast => "Medium",
            ProfileChoice::Mid => "High",
            ProfileChoice::Max => "Extra high",
            ProfileChoice::Ultra => "Max",
        }
    }

    /// The library profile behind the name.
    pub fn profile(self) -> Profile {
        match self {
            ProfileChoice::Fastest => Profile::Fastest,
            ProfileChoice::Fast => Profile::Fast,
            ProfileChoice::FastPlus => Profile::FastPlus,
            ProfileChoice::Balanced => Profile::Balanced,
            ProfileChoice::MidFast => Profile::MidFast,
            ProfileChoice::Mid => Profile::Mid,
            ProfileChoice::Max => Profile::Max,
            ProfileChoice::Ultra => Profile::Ultra,
        }
    }

    /// What the name means, in the Add dialog's one-line description.
    pub fn description(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "Fastest: token stream, no entropy stage.",
            ProfileChoice::Fast => "Extra fast: short chain parse and the order-1 stage.",
            ProfileChoice::FastPlus => "Fast: balanced's lane with a cheap chain parse.",
            ProfileChoice::Balanced => "Balanced: LZ lane and the coder; the default.",
            ProfileChoice::MidFast => "Medium: high's model with a 24-bit table cap.",
            ProfileChoice::Mid => "High: LZ against context mixing, per block.",
            ProfileChoice::Max => "Extra high: context mixing offered to binaries too.",
            ProfileChoice::Ultra => "Max: every candidate the format has, PAQ included.",
        }
    }

    /// The same choice for a saved settings file. These are stable storage keys
    /// (the profiles' original identifiers), not the labels shown in the dialog.
    pub fn key(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "fastest",
            ProfileChoice::Fast => "fast",
            ProfileChoice::FastPlus => "fastplus",
            ProfileChoice::Balanced => "balanced",
            ProfileChoice::MidFast => "midfast",
            ProfileChoice::Mid => "mid",
            ProfileChoice::Max => "max",
            ProfileChoice::Ultra => "ultra",
        }
    }

    pub fn from_key(s: &str) -> Option<ProfileChoice> {
        ALL.iter().copied().find(|c| c.key() == s)
    }

    /// A rough archive-to-input fraction, used only to give the Add dialog's
    /// progress bar a denominator before any bytes exist. The bar's own number
    /// (bytes written) is exact; this only decides where the bar's end is, and
    /// it is re-estimated as bytes arrive. See the earlier notes.
    pub(crate) fn expected_fraction(self) -> f64 {
        match self {
            ProfileChoice::Fastest => 0.62,
            ProfileChoice::Fast => 0.46,
            ProfileChoice::FastPlus => 0.36,
            ProfileChoice::Balanced => 0.36,
            ProfileChoice::MidFast => 0.31,
            ProfileChoice::Mid => 0.28,
            ProfileChoice::Max => 0.24,
            ProfileChoice::Ultra => 0.24,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eight_names_in_ladder_order() {
        let labels: Vec<&str> = ALL.iter().map(|c| c.label()).collect();
        assert_eq!(
            labels,
            [
                "Fastest",
                "Extra fast",
                "Fast",
                "Balanced",
                "Medium",
                "High",
                "Extra high",
                "Max"
            ]
        );
    }

    #[test]
    fn the_window_offers_every_profile_once_in_order() {
        let profiles: Vec<Profile> = ALL.iter().map(|c| c.profile()).collect();
        assert_eq!(
            profiles,
            [
                Profile::Fastest,
                Profile::Fast,
                Profile::FastPlus,
                Profile::Balanced,
                Profile::MidFast,
                Profile::Mid,
                Profile::Max,
                Profile::Ultra
            ]
        );
        for pair in profiles.windows(2) {
            assert_ne!(pair[0], pair[1]);
        }
    }

    #[test]
    fn keys_round_trip_and_survive_a_typo() {
        for c in ALL {
            assert_eq!(ProfileChoice::from_key(c.key()), Some(c));
        }
        assert_eq!(
            ProfileChoice::from_key("fastplus"),
            Some(ProfileChoice::FastPlus)
        );
        assert_eq!(ProfileChoice::from_key("ultra"), Some(ProfileChoice::Ultra));
        assert_eq!(ProfileChoice::from_key(""), None);
    }

    #[test]
    fn estimates_fall_as_the_ladder_gets_denser() {
        for pair in ALL.windows(2) {
            assert!(pair[0].expected_fraction() >= pair[1].expected_fraction());
        }
        assert!(ALL[0].expected_fraction() > ALL[ALL.len() - 1].expected_fraction());
    }
}
