//! Choosing the IAM instance profile a deployment's instances download with
//!
//! `create` resolves the profile from the configuration or [INSTANCE_PROFILE_ENV] and records the
//! result in the deployment's [Metadata]. `update` and `profile` read it back from there, so every
//! command of a deployment uses the download mode its instances were launched for.

use crate::aws::{Error, INSTANCE_PROFILE_ENV, Metadata};
use std::{ffi::OsStr, fmt, path::Path};
use tracing::{info, warn};

/// Maximum length of an IAM instance profile name
const MAX_NAME_LENGTH: usize = 128;

/// Where an instance profile name came from
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceProfileSource {
    /// The deployment configuration's `instance_profile` field
    Config,
    /// The [INSTANCE_PROFILE_ENV] environment variable
    Environment,
    /// The metadata `create` recorded for the deployment
    Metadata,
}

impl fmt::Display for InstanceProfileSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "config",
            Self::Environment => INSTANCE_PROFILE_ENV,
            Self::Metadata => "deployment metadata",
        })
    }
}

/// An IAM instance profile name and where it came from
#[derive(Debug, PartialEq, Eq)]
pub struct InstanceProfile {
    pub name: String,
    pub source: InstanceProfileSource,
}

impl InstanceProfile {
    /// Resolves the instance profile `create` launches a deployment with.
    ///
    /// The configuration's `instance_profile` wins over `env`, the value of
    /// [INSTANCE_PROFILE_ENV]. An unset or empty variable names no profile. Either name must be a
    /// valid IAM instance profile name. `None` means instances download through pre-signed URLs.
    pub fn resolve(config: Option<&str>, env: Option<&OsStr>) -> Result<Option<Self>, Error> {
        if let Some(name) = config {
            return Self::validated(name, InstanceProfileSource::Config).map(Some);
        }
        let Some(env) = env.filter(|value| !value.is_empty()) else {
            return Ok(None);
        };
        let Some(name) = env.to_str() else {
            return Err(Error::InvalidInstanceProfile {
                name: env.to_string_lossy().into_owned(),
                origin: InstanceProfileSource::Environment,
            });
        };
        Self::validated(name, InstanceProfileSource::Environment).map(Some)
    }

    /// Resolves the instance profile `create` launches a deployment with, reading
    /// [INSTANCE_PROFILE_ENV] from the process environment (see [Self::resolve]).
    pub fn for_create(config: Option<&str>) -> Result<Option<Self>, Error> {
        Self::resolve(config, std::env::var_os(INSTANCE_PROFILE_ENV).as_deref())
    }

    /// Returns the instance profile a created deployment's instances were launched with, which
    /// later commands must use whatever their configuration and environment say.
    ///
    /// `metadata` is `None` when the deployment has no `metadata.yaml`, which defaults to
    /// pre-signed URLs. Warns when `config` or `env` (resolved as by [Self::resolve]) names a
    /// different profile than the deployment's, or is invalid.
    pub fn deployed(
        metadata: Option<&Metadata>,
        config: Option<&str>,
        env: Option<&OsStr>,
    ) -> Option<Self> {
        let deployed = metadata.and_then(|m| m.instance_profile.as_deref());
        match Self::resolve(config, env) {
            Ok(Some(requested)) if Some(requested.name.as_str()) != deployed => warn!(
                requested = requested.name.as_str(),
                source = %requested.source,
                deployed = deployed.unwrap_or("none (pre-signed URLs)"),
                "ignoring instance profile that differs from the one the deployment was created with"
            ),
            Ok(_) => {}
            Err(err) => warn!(
                error = %err,
                "ignoring invalid instance profile, using the one the deployment was created with"
            ),
        }
        deployed.map(|name| Self {
            name: name.to_string(),
            source: InstanceProfileSource::Metadata,
        })
    }

    /// Loads the instance profile a created deployment's instances were launched with from
    /// `tag_directory/metadata.yaml`, reading [INSTANCE_PROFILE_ENV] from the process environment.
    ///
    /// If `metadata.yaml` is missing (for example, a deployment created before metadata was
    /// persisted), logs a warning and defaults to `None` (pre-signed URLs). I/O and parse errors
    /// on an existing file are still returned.
    pub fn for_deployment(
        tag_directory: &Path,
        tag: &str,
        config: Option<&str>,
    ) -> Result<Option<Self>, Error> {
        Self::load_deployed(
            tag_directory,
            tag,
            config,
            std::env::var_os(INSTANCE_PROFILE_ENV).as_deref(),
        )
    }

    fn load_deployed(
        tag_directory: &Path,
        tag: &str,
        config: Option<&str>,
        env: Option<&OsStr>,
    ) -> Result<Option<Self>, Error> {
        let metadata = match Metadata::load(tag_directory, tag) {
            Ok(metadata) => Some(metadata),
            Err(Error::MetadataNotFound(_)) => {
                warn!(
                    tag,
                    "deployment metadata not found, defaulting to pre-signed URLs"
                );
                None
            }
            Err(err) => return Err(err),
        };
        Ok(Self::deployed(metadata.as_ref(), config, env))
    }

    /// Logs how the instances of a deployment using `profile` download their files.
    pub fn log(profile: Option<&Self>) {
        match profile {
            Some(profile) => info!(
                instance_profile = profile.name.as_str(),
                source = %profile.source,
                "instances download with the instance profile's role"
            ),
            None => info!("no instance profile, instances download through pre-signed URLs"),
        }
    }

    /// Checks that `name` is a valid IAM instance profile name (`[A-Za-z0-9+=,.@_-]{1,128}`).
    fn validated(name: &str, source: InstanceProfileSource) -> Result<Self, Error> {
        let valid = (1..=MAX_NAME_LENGTH).contains(&name.len())
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b));
        if !valid {
            return Err(Error::InvalidInstanceProfile {
                name: name.to_string(),
                origin: source,
            });
        }
        Ok(Self {
            name: name.to_string(),
            source,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{InstanceProfile, InstanceProfileSource};
    use crate::aws::{Error, METADATA_FILE_NAME, Metadata};
    use std::ffi::OsStr;

    fn resolve(config: Option<&str>, env: Option<&str>) -> Result<Option<InstanceProfile>, Error> {
        InstanceProfile::resolve(config, env.map(OsStr::new))
    }

    fn profile(name: &str, source: InstanceProfileSource) -> Option<InstanceProfile> {
        Some(InstanceProfile {
            name: name.to_string(),
            source,
        })
    }

    fn metadata(instance_profile: Option<&str>) -> Metadata {
        Metadata {
            tag: "tag".to_string(),
            created_at: 1,
            regions: vec!["us-east-1".to_string()],
            instance_count: 1,
            instance_profile: instance_profile.map(str::to_string),
        }
    }

    #[test]
    fn config_wins_over_environment() {
        assert_eq!(
            resolve(Some("from-config"), Some("from-env")).unwrap(),
            profile("from-config", InstanceProfileSource::Config)
        );
        assert_eq!(
            resolve(Some("from-config"), None).unwrap(),
            profile("from-config", InstanceProfileSource::Config)
        );
        // An invalid variable does not matter when the configuration names a profile.
        assert_eq!(
            resolve(Some("from-config"), Some("not valid")).unwrap(),
            profile("from-config", InstanceProfileSource::Config)
        );
    }

    #[test]
    fn environment_applies_when_config_sets_none() {
        assert_eq!(
            resolve(None, Some("from-env")).unwrap(),
            profile("from-env", InstanceProfileSource::Environment)
        );
    }

    #[test]
    fn no_profile_means_presigned() {
        assert_eq!(resolve(None, None).unwrap(), None);
        // An empty variable counts as unset.
        assert_eq!(resolve(None, Some("")).unwrap(), None);
    }

    #[test]
    fn invalid_names_are_errors() {
        assert!(resolve(None, Some("A-z0+=,.@_9")).unwrap().is_some());
        assert!(resolve(None, Some(&"a".repeat(128))).unwrap().is_some());

        let too_long = "a".repeat(129);
        for name in [
            "has space",
            "slash/name",
            "colon:name",
            "na\u{ef}ve",
            "a\n",
            &too_long,
        ] {
            let error = resolve(None, Some(name)).unwrap_err();
            assert!(
                matches!(
                    &error,
                    Error::InvalidInstanceProfile {
                        name: invalid,
                        origin: InstanceProfileSource::Environment,
                    } if invalid == name
                ),
                "{name:?}: {error}"
            );
        }

        // The configured name is checked the same way, and an empty one is not ignored.
        for name in ["", "has space"] {
            assert!(matches!(
                resolve(Some(name), None),
                Err(Error::InvalidInstanceProfile {
                    origin: InstanceProfileSource::Config,
                    ..
                })
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_environment_is_an_error() {
        use std::os::unix::ffi::OsStrExt as _;

        let value = OsStr::from_bytes(b"profile\xff");
        assert!(matches!(
            InstanceProfile::resolve(None, Some(value)),
            Err(Error::InvalidInstanceProfile {
                origin: InstanceProfileSource::Environment,
                ..
            })
        ));
    }

    #[test]
    fn metadata_round_trips_the_instance_profile() {
        // Metadata written by deployers that predate the field reads as pre-signed, and writing
        // it back does not add the field.
        const OLD: &str = "tag: tag\ncreated_at: 1\nregions:\n- us-east-1\ninstance_count: 1\n";
        let old: Metadata = serde_yaml::from_str(OLD).unwrap();
        assert_eq!(old.instance_profile, None);
        assert_eq!(serde_yaml::to_string(&old).unwrap(), OLD);

        let yaml = serde_yaml::to_string(&metadata(Some("created"))).unwrap();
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

        // A deployment created with a role keeps it even when the config names none.
        std::fs::write(
            &path,
            serde_yaml::to_string(&metadata(Some("created"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            InstanceProfile::load_deployed(&directory, "tag", None, None).unwrap(),
            profile("created", InstanceProfileSource::Metadata)
        );

        // A deployment created by an older deployer stays on pre-signed URLs.
        std::fs::write(
            &path,
            "tag: tag\ncreated_at: 1\nregions: []\ninstance_count: 0\n",
        )
        .unwrap();
        assert_eq!(
            InstanceProfile::load_deployed(
                &directory,
                "tag",
                Some("other"),
                Some(OsStr::new("other")),
            )
            .unwrap(),
            None
        );

        // Corrupt metadata still fails instead of silently falling back to pre-signed URLs.
        std::fs::write(&path, "not: [valid: yaml").unwrap();
        assert!(matches!(
            InstanceProfile::load_deployed(&directory, "tag", None, None),
            Err(Error::Yaml(_))
        ));

        // A missing metadata.yaml falls back to pre-signed URLs for backward compatibility.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            Metadata::load(&directory, "tag"),
            Err(Error::MetadataNotFound(tag)) if tag == "tag"
        ));
        assert_eq!(
            InstanceProfile::load_deployed(
                &directory,
                "tag",
                Some("other"),
                Some(OsStr::new("other")),
            )
            .unwrap(),
            None
        );

        // A non-file at metadata.yaml returns an error rather than being treated as missing.
        std::fs::create_dir(&path).unwrap();
        assert!(InstanceProfile::load_deployed(&directory, "tag", None, None).is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }

    #[test]
    fn deployments_keep_the_profile_they_were_created_with() {
        let env = |value| Some(OsStr::new(value));
        let created_with_role = metadata(Some("created"));
        let created_presigned = metadata(None);

        // Whatever the configuration or environment name now, the metadata decides.
        for (config, env) in [
            (None, None),
            (Some("created"), None),
            (Some("other"), None),
            (None, env("created")),
            (None, env("other")),
            (None, env("")),
            (None, env("not valid")),
            (Some("other"), env("another")),
        ] {
            assert_eq!(
                InstanceProfile::deployed(Some(&created_with_role), config, env),
                profile("created", InstanceProfileSource::Metadata)
            );
            assert_eq!(
                InstanceProfile::deployed(Some(&created_presigned), config, env),
                None
            );
            assert_eq!(InstanceProfile::deployed(None, config, env), None);
        }
    }
}
