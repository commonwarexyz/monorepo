//! Choosing the IAM instance profile a deployment's instances download with
//!
//! `create` reads the profile from [INSTANCE_PROFILE_ENV] and records it in the deployment's
//! [Metadata]. `update` and `profile` read it back from there, so every command of a deployment
//! uses the download mode its instances were launched for.

use crate::aws::{Error, INSTANCE_PROFILE_ENV, Metadata};
use std::{ffi::OsStr, path::Path};
use tracing::{info, warn};

/// Maximum length of an IAM instance profile name
const MAX_NAME_LENGTH: usize = 128;

/// Returns the instance profile `create` launches a deployment with, read from
/// [INSTANCE_PROFILE_ENV] (see [parse]).
pub(crate) fn from_env() -> Result<Option<String>, Error> {
    parse(std::env::var_os(INSTANCE_PROFILE_ENV).as_deref())
}

/// Parses `value`, the value of [INSTANCE_PROFILE_ENV].
///
/// An unset or empty variable names no profile, so instances download through pre-signed URLs.
/// Any other value must be a valid IAM instance profile name (`[A-Za-z0-9+=,.@_-]{1,128}`).
fn parse(value: Option<&OsStr>) -> Result<Option<String>, Error> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    value
        .to_str()
        .filter(|name| {
            name.len() <= MAX_NAME_LENGTH
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        })
        .map(|name| Some(name.to_string()))
        .ok_or_else(|| Error::InvalidInstanceProfile(value.to_string_lossy().into_owned()))
}

/// Returns the instance profile a created deployment's instances were launched with, as recorded
/// in `tag_directory/metadata.yaml`.
///
/// If `metadata.yaml` is missing (for example, a deployment created before metadata was
/// persisted), logs a warning and defaults to `None` (pre-signed URLs). I/O and parse errors
/// on an existing file are still returned.
pub(crate) fn deployed(tag_directory: &Path, tag: &str) -> Result<Option<String>, Error> {
    match Metadata::load(tag_directory, tag) {
        Ok(metadata) => Ok(metadata.instance_profile),
        Err(Error::MetadataNotFound(_)) => {
            warn!(
                tag,
                "deployment metadata not found, defaulting to pre-signed URLs"
            );
            Ok(None)
        }
        Err(err) => Err(err),
    }
}

/// Logs how the instances of a deployment using `instance_profile` download their files.
pub(crate) fn log(instance_profile: Option<&str>) {
    match instance_profile {
        Some(name) => info!(
            instance_profile = name,
            "instances download with the instance profile's role"
        ),
        None => info!("no instance profile, instances download through pre-signed URLs"),
    }
}

#[cfg(test)]
mod tests {
    use super::{deployed, parse};
    use crate::aws::{Error, INSTANCE_PROFILE_ENV, METADATA_FILE_NAME, Metadata};
    use std::ffi::OsStr;

    #[test]
    fn parse_validates_the_variable() {
        // An unset or empty variable names no profile.
        assert_eq!(parse(None).unwrap(), None);
        assert_eq!(parse(Some(OsStr::new(""))).unwrap(), None);

        let longest = "a".repeat(128);
        for name in ["A-z0+=,.@_9", &longest] {
            assert_eq!(
                parse(Some(OsStr::new(name))).unwrap().as_deref(),
                Some(name)
            );
        }

        let too_long = "a".repeat(129);
        for name in [
            "has space",
            "slash/name",
            "colon:name",
            "na\u{ef}ve",
            "a\n",
            &too_long,
        ] {
            let error = parse(Some(OsStr::new(name))).unwrap_err();
            assert!(
                matches!(&error, Error::InvalidInstanceProfile(invalid) if invalid == name),
                "{name:?}: {error}"
            );
            assert!(error.to_string().contains(INSTANCE_PROFILE_ENV), "{error}");
        }

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt as _;

            let value = OsStr::from_bytes(b"profile\xff");
            assert!(matches!(
                parse(Some(value)),
                Err(Error::InvalidInstanceProfile(_))
            ));
        }
    }

    #[test]
    fn metadata_round_trips_the_instance_profile() {
        // Metadata written by deployers that predate the field reads as pre-signed, and writing
        // it back does not add the field.
        const OLD: &str = "tag: tag\ncreated_at: 1\nregions:\n- us-east-1\ninstance_count: 1\n";
        let old: Metadata = serde_yaml::from_str(OLD).unwrap();
        assert_eq!(old.instance_profile, None);
        assert_eq!(serde_yaml::to_string(&old).unwrap(), OLD);

        let created = Metadata {
            instance_profile: Some("created".to_string()),
            ..old
        };
        let yaml = serde_yaml::to_string(&created).unwrap();
        assert_eq!(yaml, format!("{OLD}instance_profile: created\n"));
        let parsed: Metadata = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.instance_profile.as_deref(), Some("created"));
    }

    #[test]
    fn deployments_read_the_profile_from_their_metadata_file() {
        let directory = std::env::temp_dir().join(format!(
            "commonware-deployer-metadata-test-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join(METADATA_FILE_NAME);

        // A deployment created with a role keeps it.
        std::fs::write(
            &path,
            "tag: tag\ncreated_at: 1\nregions: []\ninstance_count: 0\ninstance_profile: created\n",
        )
        .unwrap();
        assert_eq!(
            deployed(&directory, "tag").unwrap().as_deref(),
            Some("created")
        );

        // A deployment created without a role, or by an older deployer, stays on pre-signed URLs.
        std::fs::write(
            &path,
            "tag: tag\ncreated_at: 1\nregions: []\ninstance_count: 0\n",
        )
        .unwrap();
        assert_eq!(deployed(&directory, "tag").unwrap(), None);

        // Corrupt metadata still fails instead of silently falling back to pre-signed URLs.
        std::fs::write(&path, "not: [valid: yaml").unwrap();
        assert!(matches!(deployed(&directory, "tag"), Err(Error::Yaml(_))));

        // A missing metadata.yaml falls back to pre-signed URLs for backward compatibility.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            Metadata::load(&directory, "tag"),
            Err(Error::MetadataNotFound(tag)) if tag == "tag"
        ));
        assert_eq!(deployed(&directory, "tag").unwrap(), None);

        // A non-file at metadata.yaml returns an error rather than being treated as missing.
        std::fs::create_dir(&path).unwrap();
        assert!(deployed(&directory, "tag").is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }
}
