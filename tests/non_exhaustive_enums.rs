//! The public enums that can gain variants are `#[non_exhaustive]`, so adding
//! one is not a breaking change.
//!
//! This is an external crate, so for an exhaustive enum the wildcard arm below
//! would be unreachable, and `deny(unreachable_patterns)` would fail the build.

#![deny(unreachable_patterns)]

use lamzfs::{EntryKind, Error, LabelReason, Location};

#[test]
fn a_downstream_match_needs_a_wildcard_arm() {
    let error = match Error::NoValidUberblock {
        Error::Io { .. }
        | Error::BadLabel(_)
        | Error::NoValidUberblock
        | Error::UnsupportedFeature(_)
        | Error::UnsupportedTopology(_)
        | Error::Unsupported(_)
        | Error::ChecksumMismatch { .. }
        | Error::Inconsistent { .. }
        | Error::UnsupportedCompression { .. }
        | Error::BadCompression { .. }
        | Error::NotFound { .. }
        | Error::NotARegularFile
        | Error::NotADirectory
        | Error::NotASymlink
        | Error::FileTooLarge { .. }
        | Error::OutOfMemory { .. } => "known",
        _ => "future",
    };
    let label = match LabelReason::BadMagic {
        LabelReason::BadMagic
        | LabelReason::BadChecksum
        | LabelReason::NoLabels
        | LabelReason::PoolGuidMismatch
        | LabelReason::NotAZfsMember
        | LabelReason::MemberMissing
        | LabelReason::DuplicateMember => "known",
        _ => "future",
    };
    let location = match Location::Uberblock {
        Location::Vdev { .. }
        | Location::Uberblock
        | Location::Mos
        | Location::Dsl { .. }
        | Location::Dnode { .. }
        | Location::Indirect { .. }
        | Location::Zap { .. }
        | Location::Zpl { .. } => "known",
        _ => "future",
    };
    let kind = match EntryKind::Regular {
        EntryKind::Regular | EntryKind::Directory | EntryKind::Symlink | EntryKind::Other => {
            "known"
        }
        _ => "future",
    };
    assert_eq!(
        (error, label, location, kind),
        ("known", "known", "known", "known")
    );
}
