#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    NotLoaded,
    Locked,
    Unlocked,
}

impl VaultState {
    pub fn label(self) -> &'static str {
        match self {
            VaultState::NotLoaded => "not-loaded",
            VaultState::Locked => "locked",
            VaultState::Unlocked => "unlocked",
        }
    }
}
