use super::profile::Profile;

pub fn find<'a>(profiles: &'a [Profile], id: &str) -> Option<&'a Profile> {
    profiles.iter().find(|p| p.id == id)
}

pub fn find_by_identifier<'a>(profiles: &'a [Profile], identifier: &str) -> Option<&'a Profile> {
    profiles.iter().find(|p| p.identifier == identifier)
}

pub fn find_mut<'a>(profiles: &'a mut [Profile], id: &str) -> Option<&'a mut Profile> {
    profiles.iter_mut().find(|p| p.id == id)
}

pub fn remove(profiles: &mut Vec<Profile>, id: &str) -> bool {
    let before = profiles.len();
    profiles.retain(|p| p.id != id);
    profiles.len() != before
}

/// A profile may only be removed if another recovery path remains. MASTERKEYS
/// always count as a recovery path.
pub fn can_remove(profiles: &[Profile], id: &str, master_present: bool) -> bool {
    if master_present {
        return true;
    }
    profiles.iter().any(|p| p.id != id && p.enabled)
}
