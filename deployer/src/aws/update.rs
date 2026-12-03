//! `update` subcommand for `ec2`

use crate::aws::{
    CREATED_FILE_NAME, Config, DESTROYED_FILE_NAME, Error, InstanceConfig, MONITORING_NAME,
    MONITORING_REGION, Metadata, deployer_directory,
    ec2::{self, *},
    instance_profile::InstanceProfile,
    s3::{self, *},
    utils::*,
};
use aws_sdk_ec2::types::Filter;
use commonware_utils::futures::try_join_all;
use futures::stream::{self, StreamExt, TryStreamExt};
use std::{collections::HashMap, fs::File, path::PathBuf};
use tracing::{error, info};

/// Updates the binary and configuration on all binary nodes
pub async fn update(config_path: &PathBuf, concurrency: usize) -> Result<(), Error> {
    // Load config
    let config: Config = {
        let config_file = File::open(config_path)?;
        serde_yaml::from_reader(config_file)?
    };
    let tag = &config.tag;
    info!(tag = tag.as_str(), "loaded configuration");

    // Ensure created file exists
    let tag_directory = deployer_directory(Some(tag));
    let created_file = tag_directory.join(CREATED_FILE_NAME);
    if !created_file.exists() {
        return Err(Error::DeploymentNotComplete(tag.clone()));
    }

    // Ensure destroyed file does not exist
    let destroyed_file = tag_directory.join(DESTROYED_FILE_NAME);
    if destroyed_file.exists() {
        return Err(Error::DeploymentAlreadyDestroyed(tag.clone()));
    }

    // Construct private key path (assumes it exists from create command)
    let private_key_path = tag_directory.join(format!("id_rsa_{tag}"));
    if !private_key_path.exists() {
        return Err(Error::PrivateKeyNotFound);
    }

    // Download the way the instances were launched for, whatever the config says now
    let metadata = Metadata::load(&tag_directory, tag)?;
    let instance_profile =
        InstanceProfile::for_deployment(&metadata, config.instance_profile.as_deref());
    InstanceProfile::log(instance_profile.as_ref());
    let access = ObjectAccess::for_instance_profile(instance_profile.as_ref());

    // Create a map from instance name to InstanceConfig for lookup
    let instance_map: HashMap<String, InstanceConfig> = config
        .instances
        .iter()
        .map(|i| (i.name.clone(), i.clone()))
        .collect();

    // Upload updated binaries and configs to S3 and get their download URLs
    // Uses digest-based deduplication to avoid re-uploading identical files
    let bucket_name = get_bucket_name();
    let s3_client = s3::create_client(Region::new(MONITORING_REGION)).await;
    access.check_bucket(&s3_client, &bucket_name).await?;

    // Upload unique binaries and configs (deduplicated by digest)
    info!("uploading unique binaries and configs to S3");
    let instance_file_urls =
        s3::upload_instance_files(&s3_client, &bucket_name, tag, &config.instances, access).await?;
    let instance_binary_urls = instance_file_urls.binary_urls;
    let instance_config_urls = instance_file_urls.config_urls;
    info!("uploaded all updated binaries and configs");

    // Determine all regions (binary + monitoring)
    let mut regions = config
        .instances
        .iter()
        .map(|i| i.region.clone())
        .collect::<std::collections::HashSet<_>>();
    regions.insert(MONITORING_REGION.to_string());

    // Collect all binary instances across regions (in parallel)
    let region_futures = regions.iter().map(|region| {
        let region = region.clone();
        let tag = tag.clone();
        async move {
            let ec2_client = ec2::create_client(Region::new(region.clone())).await;
            let resp = ec2_client
                .describe_instances()
                .filters(Filter::builder().name("tag:deployer").values(&tag).build())
                .send()
                .await
                .map_err(|err| err.into_service_error())?;
            let mut instances = Vec::new();
            for reservation in resp.reservations.unwrap_or_default() {
                for instance in reservation.instances.unwrap_or_default() {
                    if let Some(tags) = &instance.tags {
                        if let Some(name_tag) =
                            tags.iter().find(|t| t.key.as_deref() == Some("name"))
                        {
                            if name_tag.value.as_deref() != Some(MONITORING_NAME) {
                                if let Some(public_ip) = &instance.public_ip_address {
                                    let name = name_tag.value.clone().unwrap();
                                    info!(
                                        region = region.as_str(),
                                        name = name.as_str(),
                                        ip = public_ip.as_str(),
                                        "found instance"
                                    );
                                    instances.push((name, public_ip.clone()));
                                }
                            }
                        }
                    }
                }
            }
            Ok::<_, Error>(instances)
        }
    });
    let binary_instances: Vec<(String, String)> = try_join_all(region_futures)
        .await?
        .into_iter()
        .flatten()
        .collect();

    // Update each binary instance with limited concurrency to avoid SSH overload
    let private_key = private_key_path.to_str().unwrap();
    stream::iter(binary_instances.into_iter().filter_map(|(name, ip)| {
        if instance_map.contains_key(&name) {
            let binary_url = instance_binary_urls[&name].clone();
            let config_url = instance_config_urls[&name].clone();
            Some(async move {
                update_instance(private_key, &ip, &binary_url, &config_url, access).await?;
                info!(name, ip, "updated instance");
                Ok::<(), Error>(())
            })
        } else {
            error!(name, "instance config not found in config file");
            None
        }
    }))
    .buffer_unordered(concurrency)
    .try_collect::<Vec<_>>()
    .await?;
    info!("update complete");
    Ok(())
}

/// Updates a single instance with new binary and config downloaded from S3
async fn update_instance(
    private_key: &str,
    ip: &str,
    binary_url: &str,
    config_url: &str,
    access: ObjectAccess,
) -> Result<(), Error> {
    // Download the latest binary and config next to the running ones first, so a failed download
    // leaves the instance running its current version
    ssh_execute(
        private_key,
        ip,
        &download_cmd(binary_url, config_url, access),
    )
    .await?;

    // Stop the binary service
    ssh_execute(private_key, ip, "sudo systemctl stop binary").await?;

    // Wait for the service to become inactive
    poll_service_inactive(private_key, ip, "binary").await?;

    // Replace the binary and config with the downloaded copies
    ssh_execute(private_key, ip, INSTALL_CMD).await?;

    // Restart the binary service
    ssh_execute(private_key, ip, "sudo systemctl start binary").await?;

    // Verify the service is active (optional but recommended for reliability)
    poll_service_active(private_key, ip, "binary").await?;
    Ok(())
}

/// Returns a command that downloads the binary and config to staging paths
/// (`<file>.update`), verifies them, and makes the staged binary executable
fn download_cmd(binary_url: &str, config_url: &str, access: ObjectAccess) -> String {
    let setup = access.download_setup();
    let download = access.download_command();
    format!(
        r#"{setup}rm -f /home/ubuntu/binary.update /home/ubuntu/config.conf.update
pids=
{download} /home/ubuntu/binary.update '{binary_url}' & pids="$pids $!"
{download} /home/ubuntu/config.conf.update '{config_url}' & pids="$pids $!"
{WAIT_FOR_DOWNLOADS}

# Verify the downloaded files (a binary is never empty, but a config may be)
if [ ! -s /home/ubuntu/binary.update ] || [ ! -f /home/ubuntu/config.conf.update ]; then
    echo "ERROR: Failed to download the binary or config" >&2
    exit 1
fi

# Ensure the binary is executable
chmod +x /home/ubuntu/binary.update"#
    )
}

/// Moves the staged binary and config into place.
///
/// Rerunning it after a partial failure (the SSH command is retried) finishes the remaining moves,
/// treating a missing staged file as already moved. That holds only while no other update of the
/// deployment runs, which the `aws update` documentation requires.
const INSTALL_CMD: &str = r#"set -e
for f in binary config.conf; do
    if [ -f "/home/ubuntu/$f.update" ]; then
        mv -f "/home/ubuntu/$f.update" "/home/ubuntu/$f"
    fi
done"#;

#[cfg(test)]
mod tests {
    use super::download_cmd;
    use crate::aws::s3::{ObjectAccess, WGET, fake_downloads};
    use std::{fs, os::unix::fs::PermissionsExt as _, process::Command};

    #[test]
    fn download_cmd_fails_when_a_download_fails() {
        for access in [ObjectAccess::Presigned, ObjectAccess::InstanceProfile] {
            // A failed download can leave an empty or partial file behind.
            for (binary, config) in [("binary", "fail-empty"), ("fail-partial", "config")] {
                let run = fake_downloads::run(
                    &format!("update-{binary}-{config}"),
                    &download_cmd(binary, config, access),
                );
                assert!(!run.success, "{access:?} {binary} {config}: {}", run.stderr);
                assert!(
                    run.stderr
                        .contains("ERROR: Failed to download files from S3")
                );
            }

            // A config may legitimately be empty.
            let run = fake_downloads::run("update-ok", &download_cmd("binary", "empty", access));
            assert!(run.success, "{access:?}: {}", run.stderr);
            let config = run.home.join("config.conf.update");
            assert_eq!(fs::read_to_string(config).unwrap(), "");
            let binary = fs::metadata(run.home.join("binary.update")).unwrap();
            assert_ne!(binary.permissions().mode() & 0o111, 0);
        }
    }

    #[test]
    fn download_cmd_uses_the_configured_access() {
        let presigned = download_cmd("binary-url", "config-url", ObjectAccess::Presigned);
        assert!(presigned.contains(&format!(
            "\n{WGET} -O /home/ubuntu/binary.update 'binary-url' & pids=\"$pids $!\"\n{WGET} -O /home/ubuntu/config.conf.update 'config-url' & pids=\"$pids $!\"\n"
        )));
        assert!(!presigned.contains("s3_download"));

        let role = download_cmd("binary-url", "config-url", ObjectAccess::InstanceProfile);
        assert!(role.contains("s3_download() {"));
        assert!(role.contains(
            "\ns3_download /home/ubuntu/binary.update 'binary-url' & pids=\"$pids $!\"\n"
        ));
        assert!(role.contains(
            "\ns3_download /home/ubuntu/config.conf.update 'config-url' & pids=\"$pids $!\"\n"
        ));
        assert!(!role.contains("wget"));

        for script in [presigned, role] {
            let status = Command::new("bash")
                .args(["-n", "-c", &script])
                .status()
                .unwrap();
            assert!(status.success(), "{script}");
        }
    }
}
