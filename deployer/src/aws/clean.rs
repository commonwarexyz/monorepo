//! `clean` subcommand for `ec2`

use crate::aws::{
    Error,
    s3::{Bucket, delete_bucket_config, get_bucket_name_if_exists, is_no_such_bucket_error},
};
use tracing::info;

/// Deletes the shared deployer caches and their contents.
pub async fn clean() -> Result<(), Error> {
    // Use the persisted name only: minting a fresh one here would overwrite the pointer to the
    // real bucket and orphan it.
    let Some(name) = get_bucket_name_if_exists() else {
        info!("no bucket config found, nothing to clean");
        return Ok(());
    };

    // Open the bucket in the monitoring region (where it is located)
    let bucket = Bucket::open(name).await;
    info!(%bucket, "cleaning S3 bucket");

    // Delete all objects and the bucket itself
    match bucket.delete().await {
        Ok(()) => {
            info!(%bucket, "cleaned S3 bucket");
        }
        Err(e) => {
            if is_no_such_bucket_error(&e) {
                info!(
                    %bucket,
                    "bucket does not exist, nothing to clean"
                );
            } else {
                return Err(e);
            }
        }
    }

    // Delete the config file so a new bucket name is generated on next use
    delete_bucket_config();
    info!(%bucket, "deleted bucket config");

    Ok(())
}
