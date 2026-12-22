//! The one format choice a person meets: a plain named list.
//!
//! `catformat` has eight profiles. The command line offers all of them; a
//! window over the format may not, because a ladder a person has to read is a
//! ladder they stop reading. Six names, in the order they trade time for size,
//! and `ultra` stays on the command line where its price (two or three model
//! passes per block, a gigabyte of tables) is a decision someone typed.
//!
//! `fastplus` is a real library profile and is deliberately not here: it sits
//! between `fast` and `balanced` at a point this list already covers, and adding
//! it would make the list a lookup table instead of a choice.

use catformat::Profile;

/// A profile as the Add dialog presents it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProfileChoice {
    Fastest,
    Fast,
    Balanced,
    MidFast,
    Mid,
    Max,
}

/// Every choice, cheapest first: the order the combo box is filled in.
pub const ALL: [ProfileChoice; 6] = [
    ProfileChoice::Fastest,
    ProfileChoice::Fast,
    ProfileChoice::Balanced,
    ProfileChoice::MidFast,
    ProfileChoice::Mid,
    ProfileChoice::Max,
];

impl ProfileChoice {
    /// The name on the list. One word, capitalised, no adjectives: the label is
    /// the profile, and the tooltip says what it costs.
    pub fn label(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "Fastest",
            ProfileChoice::Fast => "Fast",
            ProfileChoice::Balanced => "Balanced",
            ProfileChoice::MidFast => "Midfast",
            ProfileChoice::Mid => "Mid",
            ProfileChoice::Max => "Max",
        }
    }

    /// The library profile behind the name.
    pub fn profile(self) -> Profile {
        match self {
            ProfileChoice::Fastest => Profile::Fastest,
            ProfileChoice::Fast => Profile::Fast,
            ProfileChoice::Balanced => Profile::Balanced,
            ProfileChoice::MidFast => Profile::MidFast,
            ProfileChoice::Mid => Profile::Mid,
            ProfileChoice::Max => Profile::Max,
        }
    }

    /// What the name means, in the Add dialog's one-line description.
    pub fn description(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "Fastest: token stream, no entropy stage.",
            ProfileChoice::Fast => "Fast: short chain parse and the order-1 stage.",
            ProfileChoice::Balanced => "Balanced: LZ lane and the coder; the default.",
            ProfileChoice::MidFast => "Midfast: the balanced lane with a cheap parse.",
            ProfileChoice::Mid => "Mid: LZ against context mixing, per block.",
            ProfileChoice::Max => "Max: every candidate the format has, largest tables.",
        }
    }

    /// The same choice for a saved settings file.
    pub fn key(self) -> &'static str {
        match self {
            ProfileChoice::Fastest => "fastest",
            ProfileChoice::Fast => "fast",
            ProfileChoice::Balanced => "balanced",
            ProfileChoice::MidFast => "midfast",
            ProfileChoice::Mid => "mid",
            ProfileChoice::Max => "max",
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
            ProfileChoice::Balanced => 0.36,
            ProfileChoice::MidFast => 0.31,
            ProfileChoice::Mid => 0.28,
            ProfileChoice::Max => 0.24,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn six_names_in_ladder_order() {
        let labels: Vec<&str> = ALL.iter().map(|c| c.label()).collect();
        assert_eq!(labels, ["Fastest", "Fast", "Balanced", "Midfast", "Mid", "Max"]);
    }

    #[test]
    fn no_ultra_no_fastplus_in_a_window() {
        assert!(ALL.iter().all(|c| c.profile() != Profile::Ultra));
        assert!(ALL.iter().all(|c| c.profile() != Profile::FastPlus));
    }

    #[test]
    fn keys_round_trip_and_survive_a_typo() {
        for c in ALL {
            assert_eq!(ProfileChoice::from_key(c.key()), Some(c));
        }
        assert_eq!(ProfileChoice::from_key("ultra"), None);
        assert_eq!(ProfileChoice::from_key(""), None);
    }

    #[test]
    fn estimates_fall_as_the_ladder_gets_denser() {
        for pair in ALL.windows(2) {
            assert!(pair[0].expected_fraction() > pair[1].expected_fraction());
        }
    }
}
