//! `clean` subcommand for `ec2`

use crate::aws::{
    Error, MONITORING_REGION,
    s3::{self, Bucket, delete_bucket_config, get_bucket_name_if_exists, is_no_such_bucket_error},
};
use aws_config::Region;
use tracing::info;

/// Deletes the shared deployer caches and their contents.
pub async fn clean() -> Result<(), Error> {
    // Use the persisted name only: minting a fresh one here would overwrite the pointer to the
    // real bucket and orphan it.
    let Some(name) = get_bucket_name_if_exists() else {
        info!("no bucket config found, nothing to clean");
        return Ok(());
    };

    // Create S3 client in the monitoring region (where bucket is located)
    let bucket = Bucket::new(
        s3::create_client(Region::new(MONITORING_REGION)).await,
        name,
    );
    info!(bucket = bucket.name(), "cleaning S3 bucket");

    // Delete all objects and the bucket itself
    match bucket.delete().await {
        Ok(()) => {
            info!(bucket = bucket.name(), "cleaned S3 bucket");
        }
        Err(e) => {
            if is_no_such_bucket_error(&e) {
                info!(
                    bucket = bucket.name(),
                    "bucket does not exist, nothing to clean"
                );
            } else {
                return Err(e);
            }
        }
    }

    // Delete the config file so a new bucket name is generated on next use
    delete_bucket_config();
    info!(bucket = bucket.name(), "deleted bucket config");

    Ok(())
}
