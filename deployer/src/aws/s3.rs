//! AWS S3 SDK function wrappers for caching deployer artifacts

use crate::aws::{
    Error, INSTANCE_PROFILE_ENV, InstanceConfig, MONITORING_REGION, Metadata, deployer_directory,
    utils::{MAX_SDK_ATTEMPTS, SDK_INITIAL_BACKOFF, SDK_MAX_BACKOFF},
};
use aws_config::BehaviorVersion;
pub use aws_config::Region;
use aws_sdk_s3::{
    Client as S3Client,
    client::Waiters as _,
    config::retry::ReconnectMode,
    error::{ProvideErrorMetadata as _, SdkError},
    operation::{RequestId as _, head_object::HeadObjectError, put_object::PutObjectError},
    presigning::PresigningConfig,
    primitives::ByteStream,
    types::{BucketLocationConstraint, CreateBucketConfiguration, Delete, ObjectIdentifier},
};
use commonware_cryptography::{Hasher as _, Sha256};
use commonware_utils::futures::try_join_all;
use futures::stream::{self, StreamExt, TryStreamExt};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ffi::OsStr,
    fmt::{self, Write as _},
    io::Read,
    path::Path,
    time::Duration,
};
use tracing::{debug, info, warn};

/// File name for the bucket config (stores the S3 bucket name).
const BUCKET_CONFIG_FILE: &str = "bucket";

/// Returns the persisted bucket name without generating one.
///
/// Reads ~/.commonware_deployer/bucket and returns its contents if present and non-empty.
/// Cleanup paths (`clean`, `destroy`) must use this rather than [`get_bucket_name`] so a missing
/// config never silently mints a new name that points at no real bucket or cached data.
pub fn get_bucket_name_if_exists() -> Option<String> {
    let path = deployer_directory(None).join(BUCKET_CONFIG_FILE);
    let contents = std::fs::read_to_string(&path).ok()?;
    let name = contents.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Gets the bucket name, generating one if it doesn't exist.
/// The bucket name is stored in ~/.commonware_deployer/bucket.
pub fn get_bucket_name() -> String {
    if let Some(name) = get_bucket_name_if_exists() {
        return name;
    }

    let path = deployer_directory(None).join(BUCKET_CONFIG_FILE);
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..16];
    let bucket_name = format!("commonware-deployer-{suffix}");

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("failed to create deployer directory");
    }
    std::fs::write(&path, &bucket_name).expect("failed to write bucket config");

    bucket_name
}

/// Deletes the bucket config file so a new bucket name is generated on next use.
pub fn delete_bucket_config() {
    let path = deployer_directory(None).join(BUCKET_CONFIG_FILE);

    // If the bucket config file doesn't exist yet, do nothing (clean may have been run
    // out-of-order)
    let _ = std::fs::remove_file(path);
}

/// Prefix for tool binaries and packages: tools/binaries/{tool}/{version}/{platform}/{filename}
pub const TOOLS_BINARIES_PREFIX: &str = "tools/binaries";

/// Prefix for tool configs: tools/configs/{deployer_version}/{component}/{file}
pub const TOOLS_CONFIGS_PREFIX: &str = "tools/configs";

/// Prefix for per-deployment data
pub const DEPLOYMENTS_PREFIX: &str = "deployments";

/// Maximum buffer size for file hashing (32MB)
pub const MAX_HASH_BUFFER_SIZE: usize = 32 * 1024 * 1024;

/// Maximum number of concurrent file hash operations
pub const MAX_CONCURRENT_HASHES: usize = 8;

/// Duration for pre-signed URLs (6 hours)
pub const PRESIGN_DURATION: Duration = Duration::from_secs(6 * 60 * 60);

/// Maximum time to wait for a newly created bucket to become visible to HeadBucket
const BUCKET_EXISTS_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Common wget prefix with retry settings for S3 downloads
///
/// Retries on connection failures and HTTP errors:
/// - 404: Not Found (S3 eventual consistency)
/// - 408: Request Timeout
/// - 429: Too Many Requests (rate limiting)
/// - 500: Internal Server Error
/// - 502: Bad Gateway
/// - 503: Service Unavailable
/// - 504: Gateway Timeout
pub const WGET: &str = "wget -q --tries=10 --retry-connrefused --retry-on-http-error=404,408,429,500,502,503,504 --waitretry=5";

/// Shell lines that wait for every download a script started in the background, recording each
/// job's PID with `pids="$pids $!"`, and exit 1 if any failed.
///
/// A bare `wait` succeeds whatever its jobs returned, and `wget -O` creates its file before the
/// response arrives, so a failed download can leave an empty or partial file that passes a
/// presence check. Every job is reaped before the script exits.
pub(crate) const WAIT_FOR_DOWNLOADS: &str = r#"failed=0
for pid in $pids; do
    wait "$pid" || failed=1
done
if [ "$failed" -ne 0 ]; then
    echo "ERROR: Failed to download files from S3" >&2
    exit 1
fi"#;

/// Shell function that downloads an object with the instance role's credentials.
///
/// `s3_download <path> <url>` reads the credentials of the instance profile's role from IMDSv2
/// and signs a GET for `<url>` (a virtual-hosted-style regional S3 URL) with curl's SigV4
/// support. Credentials reach curl on stdin (`-K -`), never on a command line, and every curl
/// call starts with `-q` so a `~/.curlrc` (for example one enabling `trace`) cannot log them.
/// Like [WGET], it makes up to 10 attempts 5 seconds apart, retrying connection failures, stalled
/// transfers (under 1 byte/s for 300 seconds), and HTTP 404, 408, 429, 500, 502, 503, and 504.
/// Missing role credentials are retried too, since they can appear only after an instance boots.
/// Errors report the HTTP status and S3's error code but never the response body, which can
/// echo the request's credentials. On failure it leaves no file at `<path>` and returns 1.
///
/// The credential values are written into curl's config syntax unescaped, which is safe because
/// AWS access keys, secret keys, and session tokens contain no quotes or backslashes.
const S3_DOWNLOAD_FUNCTION: &str = r#"
s3_download() {
    local path="$1" url="$2"
    local imds=http://169.254.169.254/latest
    local host="${url#https://}"
    host="${host%%/*}"
    local region="${host##*.s3.}"
    region="${region%.amazonaws.com}"
    local attempt=1 reason token role creds key_id secret session status code
    while :; do
        rm -f "$path"
        if ! token=$(curl -q -sf --noproxy '*' --connect-timeout 2 --max-time 10 -X PUT \
            -H 'X-aws-ec2-metadata-token-ttl-seconds: 300' "$imds/api/token"); then
            reason="IMDSv2 did not issue a session token"
        elif ! role=$(printf 'header = "X-aws-ec2-metadata-token: %s"\n' "$token" |
            curl -q -sf --noproxy '*' --connect-timeout 2 --max-time 10 -K - \
                "$imds/meta-data/iam/security-credentials/") || [ -z "$role" ]; then
            reason="IMDSv2 has no IAM role credentials (is the instance profile attached?)"
        elif ! creds=$(printf 'header = "X-aws-ec2-metadata-token: %s"\n' "$token" |
            curl -q -sf --noproxy '*' --connect-timeout 2 --max-time 10 -K - \
                "$imds/meta-data/iam/security-credentials/$role"); then
            reason="IMDSv2 did not return credentials for role $role"
        else
            key_id=$(printf '%s\n' "$creds" | sed -n 's/.*"AccessKeyId"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
            secret=$(printf '%s\n' "$creds" | sed -n 's/.*"SecretAccessKey"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
            session=$(printf '%s\n' "$creds" | sed -n 's/.*"Token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
            if [ -z "$key_id" ] || [ -z "$secret" ] || [ -z "$session" ]; then
                reason="IMDSv2 returned incomplete credentials for role $role"
            elif status=$(printf 'user = "%s:%s"\nheader = "x-amz-security-token: %s"\n' \
                "$key_id" "$secret" "$session" |
                curl -q -sS -K - --aws-sigv4 "aws:amz:$region:s3" \
                    --connect-timeout 10 --speed-limit 1 --speed-time 300 \
                    -H 'x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' \
                    -o "$path" -w '%{http_code}' "$url"); then
                if [ "$status" = 200 ]; then
                    return 0
                fi
                # Error bodies can echo the request's credentials, so only S3's error code is shown.
                code=$(head -c 4096 "$path" 2>/dev/null | tr -d '\n' |
                    sed -n 's:.*<Code>\([A-Za-z]*\)</Code>.*:\1:p')
                rm -f "$path"
                case "$status" in
                    404 | 408 | 429 | 500 | 502 | 503 | 504) reason="HTTP $status${code:+ ($code)}" ;;
                    *)
                        echo "s3_download: failed to download $url: HTTP $status${code:+ ($code)}" >&2
                        return 1
                        ;;
                esac
            else
                reason="request failed (curl exit code $?)"
            fi
        fi
        rm -f "$path"
        if [ "$attempt" -ge 10 ]; then
            echo "s3_download: failed to download $url after $attempt attempts: $reason" >&2
            return 1
        fi
        echo "s3_download: attempt $attempt for $url failed ($reason), retrying in 5s" >&2
        attempt=$((attempt + 1))
        sleep 5
    done
}
"#;

/// Maximum length of an IAM instance profile name
const MAX_PROFILE_NAME_LENGTH: usize = 128;

/// How instances authenticate their downloads from the deployer's bucket
///
/// `create` reads the instance profile from [INSTANCE_PROFILE_ENV] and records it in the
/// deployment's [Metadata]. `update` and `profile` read it back from there, so every command of a
/// deployment uses the download mode its instances were launched for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectAccess {
    /// The deployer pre-signs each URL with its own credentials for [PRESIGN_DURATION], and
    /// instances fetch it with [WGET].
    Presigned,
    /// The deployer hands out plain object URLs, and each instance signs its requests with the
    /// credentials of its instance profile's role (see [super::INSTANCE_PROFILE_ENV]). Holds the
    /// profile's name.
    InstanceProfile(String),
}

impl ObjectAccess {
    /// Returns the access of the instances `create` launches, read from [INSTANCE_PROFILE_ENV]
    /// (see [Self::parse]).
    pub(crate) fn from_env() -> Result<Self, Error> {
        Self::parse(std::env::var_os(INSTANCE_PROFILE_ENV).as_deref())
    }

    /// Parses `value`, the value of [INSTANCE_PROFILE_ENV].
    ///
    /// An unset or empty variable names no profile, so instances download through pre-signed URLs.
    /// Any other value must be a valid IAM instance profile name (`[A-Za-z0-9+=,.@_-]{1,128}`).
    fn parse(value: Option<&OsStr>) -> Result<Self, Error> {
        let Some(value) = value.filter(|value| !value.is_empty()) else {
            return Ok(Self::Presigned);
        };
        value
            .to_str()
            .filter(|name| {
                name.len() <= MAX_PROFILE_NAME_LENGTH
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
            })
            .map(|name| Self::InstanceProfile(name.to_string()))
            .ok_or_else(|| Error::InvalidInstanceProfile(value.to_string_lossy().into_owned()))
    }

    /// Returns the access of a created deployment's instances, from the instance profile they were
    /// launched with as recorded in `tag_directory/metadata.yaml`.
    ///
    /// If `metadata.yaml` is missing (for example, a deployment created before metadata was
    /// persisted), logs a warning and defaults to [Self::Presigned]. I/O and parse errors on an
    /// existing file are still returned.
    pub(crate) fn deployed(tag_directory: &Path, tag: &str) -> Result<Self, Error> {
        match Metadata::load(tag_directory, tag) {
            Ok(metadata) => Ok(metadata
                .instance_profile
                .map_or(Self::Presigned, Self::InstanceProfile)),
            Err(Error::MetadataNotFound(_)) => {
                warn!(
                    tag,
                    "deployment metadata not found, defaulting to pre-signed URLs"
                );
                Ok(Self::Presigned)
            }
            Err(err) => Err(err),
        }
    }

    /// Returns the name of the instance profile the instances launch with, or `None` when they
    /// download through pre-signed URLs.
    pub(crate) fn instance_profile(&self) -> Option<&str> {
        match self {
            Self::Presigned => None,
            Self::InstanceProfile(name) => Some(name),
        }
    }

    /// Returns the shell command that, followed by `<path> '<url>'`, downloads the URL to the path.
    pub(crate) fn download_command(&self) -> String {
        match self {
            Self::Presigned => format!("{WGET} -O"),
            Self::InstanceProfile(_) => "s3_download".to_string(),
        }
    }

    /// Returns the shell definitions a script needs before its first [Self::download_command].
    pub(crate) const fn download_setup(&self) -> &'static str {
        match self {
            Self::Presigned => "",
            Self::InstanceProfile(_) => S3_DOWNLOAD_FUNCTION,
        }
    }
}

/// Returns the region a deployer S3 client sends requests to.
fn client_region(client: &S3Client) -> &str {
    client
        .config()
        .region()
        .expect("deployer S3 clients are created with a region")
        .as_ref()
}

/// Returns the virtual-hosted-style URL of an object, with the key percent-encoded as SigV4
/// canonicalizes S3 paths (every byte except unreserved characters and `/`).
fn object_url(bucket: &str, region: &str, key: &str) -> String {
    let mut url = format!("https://{bucket}.s3.{region}.amazonaws.com/");
    for byte in key.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            url.push(char::from(byte));
        } else {
            write!(url, "%{byte:02X}").expect("writing to a String cannot fail");
        }
    }
    url
}

/// Creates an S3 client for the specified AWS region
async fn create_client(region: Region) -> S3Client {
    let retry = aws_config::retry::RetryConfig::adaptive()
        .with_max_attempts(MAX_SDK_ATTEMPTS)
        .with_initial_backoff(SDK_INITIAL_BACKOFF)
        .with_max_backoff(SDK_MAX_BACKOFF)
        .with_reconnect_mode(ReconnectMode::ReconnectOnTransientError);
    let config = aws_config::defaults(BehaviorVersion::v2026_01_12())
        .region(region)
        .retry_config(retry)
        .load()
        .await;
    S3Client::new(&config)
}

/// The S3 bucket that caches the deployer's artifacts
///
/// Every deployment launched from this machine shares the bucket named by [get_bucket_name].
/// A bucket displays as its name.
#[derive(Clone, Debug)]
pub struct Bucket {
    client: S3Client,
    name: String,
}

impl fmt::Display for Bucket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

impl Bucket {
    /// Returns the bucket `name`, reached through a client for the monitoring region.
    ///
    /// Makes no request, so a bucket that does not exist fails at its first operation.
    pub async fn open(name: String) -> Self {
        Self {
            client: create_client(Region::new(MONITORING_REGION)).await,
            name,
        }
    }

    /// Ensures the S3 bucket exists, creating it in the client's region if necessary
    async fn ensure(&self) -> Result<(), Error> {
        // The bucket belongs in the region the client signs its requests for
        let region = client_region(&self.client);

        // Check if bucket exists by trying to get its location
        match self.client.head_bucket().bucket(&self.name).send().await {
            Ok(_) => {
                info!(bucket = %self, "bucket already exists");
                return Ok(());
            }
            Err(e) => {
                // Check HTTP status and region header before consuming the error
                let status = e.raw_response().map(|r| r.status().as_u16());
                let bucket_region = e
                    .raw_response()
                    .and_then(|r| r.headers().get("x-amz-bucket-region"))
                    .map(|s| s.to_string());

                let service_err = e.into_service_error();
                if service_err.is_not_found() {
                    // 404: bucket doesn't exist, we need to create it
                    debug!(bucket = %self, "bucket not found, will create");
                } else if status == Some(403) {
                    // 403 Forbidden (even when x-amz-bucket-region is present): access denied
                    return Err(Error::S3BucketForbidden {
                        bucket: self.name.clone(),
                        reason: super::BucketForbiddenReason::AccessDenied,
                    });
                } else if let Some(bucket_region) = bucket_region.filter(|r| r != region) {
                    // Non-403 redirect (e.g. 301) naming another region: bucket exists in a
                    // different region, so proceed with cross-region access
                    info!(
                        bucket = %self,
                        bucket_region = bucket_region.as_str(),
                        client_region = region,
                        "bucket exists in different region, using cross-region access"
                    );
                    return Ok(());
                } else {
                    // Other error without a cross-region redirect: access denied
                    return Err(Error::S3BucketForbidden {
                        bucket: self.name.clone(),
                        reason: super::BucketForbiddenReason::AccessDenied,
                    });
                }
            }
        }

        // Create the bucket (us-east-1 must not have a location constraint)
        let mut request = self.client.create_bucket().bucket(&self.name);
        if region != "us-east-1" {
            let location_constraint = BucketLocationConstraint::from(region);
            let bucket_config = CreateBucketConfiguration::builder()
                .location_constraint(location_constraint)
                .build();
            request = request.create_bucket_configuration(bucket_config);
        }

        match request.send().await {
            Ok(_) => {
                info!(
                    bucket = %self,
                    region = region,
                    "created bucket"
                );
                self.client
                    .wait_until_bucket_exists()
                    .bucket(&self.name)
                    .wait(BUCKET_EXISTS_WAIT_TIMEOUT)
                    .await
                    .map_err(|e| Error::AwsS3 {
                        bucket: self.name.clone(),
                        operation: super::S3Operation::HeadBucket,
                        source: Box::new(aws_sdk_s3::Error::from(e)),
                    })?;
            }
            Err(e) => {
                let service_err = e.into_service_error();
                let s3_err = aws_sdk_s3::Error::from(service_err);
                match &s3_err {
                    aws_sdk_s3::Error::BucketAlreadyExists(_)
                    | aws_sdk_s3::Error::BucketAlreadyOwnedByYou(_) => {
                        info!(bucket = %self, "bucket already exists");
                    }
                    _ => {
                        return Err(Error::AwsS3 {
                            bucket: self.name.clone(),
                            operation: super::S3Operation::CreateBucket,
                            source: Box::new(s3_err),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Checks if an object exists in S3
    pub async fn exists(&self, key: &str) -> Result<bool, Error> {
        match self
            .client
            .head_object()
            .bucket(&self.name)
            .key(key)
            .send()
            .await
        {
            Ok(_) => Ok(true),
            Err(e) => {
                let service_err = e.into_service_error();
                if matches!(service_err, HeadObjectError::NotFound(_)) {
                    Ok(false)
                } else {
                    Err(Error::AwsS3 {
                        bucket: self.name.clone(),
                        operation: super::S3Operation::HeadObject,
                        source: Box::new(aws_sdk_s3::Error::from(service_err)),
                    })
                }
            }
        }
    }

    /// Uploads a ByteStream to S3, retrying transient failures without limit.
    ///
    /// Takes a closure that produces the ByteStream, allowing re-creation on retry. Connection
    /// failures, timeouts, throttling (`429`, `503 SlowDown`), and other `5xx` responses are
    /// retried. Any other refusal (such as `AccessDenied`, `SignatureDoesNotMatch`, or a checksum
    /// mismatch) cannot succeed on retry, so it is returned.
    async fn upload<F, Fut>(&self, key: &str, make_body: F) -> Result<(), Error>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<ByteStream, Error>>,
    {
        let mut attempt = 0u32;
        loop {
            let body = make_body().await?;
            let error = match self
                .client
                .put_object()
                .bucket(&self.name)
                .key(key)
                .body(body)
                .send()
                .await
            {
                Ok(_) => {
                    debug!(bucket = %self, key = key, "uploaded to S3");
                    return Ok(());
                }
                Err(e) => e,
            };
            if !is_retryable_upload_error(&error) {
                // Like the other S3 operations, keep only the modeled error (code, message, and
                // request IDs); the raw response, which can echo the request, is dropped.
                return Err(Error::AwsS3 {
                    bucket: self.name.clone(),
                    operation: super::S3Operation::PutObject,
                    source: Box::new(aws_sdk_s3::Error::from(error.into_service_error())),
                });
            }
            attempt = attempt.saturating_add(1);
            let backoff = Duration::from_millis(500 * (1 << attempt.min(10)));
            warn!(
                bucket = %self,
                key = key,
                attempt,
                ?backoff,
                error = %describe_upload_error(&error),
                "upload failed, retrying"
            );
            tokio::time::sleep(backoff).await;
        }
    }

    /// Generates a pre-signed URL for downloading an object from S3
    #[must_use = "the pre-signed URL should be used to download the object"]
    pub async fn presign(&self, key: &str, expires_in: Duration) -> Result<String, Error> {
        let presigning_config = PresigningConfig::expires_in(expires_in)?;

        let presigned_request = self
            .client
            .get_object()
            .bucket(&self.name)
            .key(key)
            .presigned(presigning_config)
            .await?;

        Ok(presigned_request.uri().to_string())
    }

    /// Deletes all objects under a prefix in S3 using batch delete (up to 1000 objects per request)
    pub async fn delete_prefix(&self, prefix: &str) -> Result<(), Error> {
        let mut continuation_token: Option<String> = None;
        let mut deleted_count = 0;

        loop {
            let mut request = self
                .client
                .list_objects_v2()
                .bucket(&self.name)
                .prefix(prefix);

            if let Some(token) = continuation_token {
                request = request.continuation_token(token);
            }

            let response = request.send().await.map_err(|e| Error::AwsS3 {
                bucket: self.name.clone(),
                operation: super::S3Operation::ListObjects,
                source: Box::new(aws_sdk_s3::Error::from(e.into_service_error())),
            })?;

            // Collect object identifiers for batch delete
            if let Some(objects) = response.contents {
                let identifiers: Vec<ObjectIdentifier> = objects
                    .into_iter()
                    .filter_map(|obj| obj.key)
                    .map(|key| ObjectIdentifier::builder().key(key).build())
                    .collect::<Result<Vec<_>, _>>()?;

                if !identifiers.is_empty() {
                    let count = identifiers.len();
                    let delete = Delete::builder().set_objects(Some(identifiers)).build()?;

                    self.client
                        .delete_objects()
                        .bucket(&self.name)
                        .delete(delete)
                        .send()
                        .await
                        .map_err(|e| Error::AwsS3 {
                            bucket: self.name.clone(),
                            operation: super::S3Operation::DeleteObjects,
                            source: Box::new(aws_sdk_s3::Error::from(e.into_service_error())),
                        })?;

                    deleted_count += count;
                }
            }

            if response.is_truncated == Some(true) {
                continuation_token = response.next_continuation_token;
            } else {
                break;
            }
        }

        info!(
            bucket = %self,
            prefix = prefix,
            count = deleted_count,
            "deleted objects from S3"
        );
        Ok(())
    }

    /// Deletes all objects in the bucket and then the bucket itself
    pub async fn delete(&self) -> Result<(), Error> {
        // First delete all objects (no prefix means all objects)
        self.delete_prefix("").await?;

        // Then delete the bucket
        self.client
            .delete_bucket()
            .bucket(&self.name)
            .send()
            .await
            .map_err(|e| Error::AwsS3 {
                bucket: self.name.clone(),
                operation: super::S3Operation::DeleteBucket,
                source: Box::new(aws_sdk_s3::Error::from(e.into_service_error())),
            })?;
        info!(bucket = %self, "deleted bucket");
        Ok(())
    }
}

/// S3 error codes for refusals that may succeed if the upload is sent again
///
/// `ExpiredToken` is among them because the credential provider refreshes expired credentials.
const RETRYABLE_UPLOAD_ERROR_CODES: &[&str] = &[
    "RequestTimeout",
    "RequestTimeoutException",
    "OperationAborted",
    "SlowDown",
    "Throttling",
    "ThrottlingException",
    "InternalError",
    "ExpiredToken",
];

/// Returns whether a failed PutObject may succeed if sent again.
fn is_retryable_upload_error(error: &SdkError<PutObjectError>) -> bool {
    match error {
        SdkError::DispatchFailure(_) | SdkError::TimeoutError(_) | SdkError::ResponseError(_) => {
            true
        }
        SdkError::ServiceError(context) => {
            let status = context.raw().status();
            status.is_server_error()
                || status.as_u16() == 429
                || context
                    .err()
                    .code()
                    .is_some_and(|code| RETRYABLE_UPLOAD_ERROR_CODES.contains(&code))
        }
        _ => false,
    }
}

/// Describes a failed upload for logs.
///
/// The full error (its `Display` with context, or its `Debug`) includes the raw response, whose
/// body can echo the request's credentials, and the server's message is free text. This keeps the
/// failure's category, the HTTP status, and S3's error code and request ID when they are plain
/// identifiers.
fn describe_upload_error(error: &SdkError<PutObjectError>) -> String {
    match error {
        SdkError::ConstructionFailure(_) => "request construction failed".to_string(),
        SdkError::DispatchFailure(failure) => match failure.as_connector_error() {
            Some(err) if err.is_timeout() => "request dispatch failed (timeout)".to_string(),
            Some(err) if err.is_io() => "request dispatch failed (io)".to_string(),
            Some(err) if err.is_user() => "request dispatch failed (user)".to_string(),
            Some(err) if err.is_other() => "request dispatch failed (other)".to_string(),
            _ => "request dispatch failed".to_string(),
        },
        SdkError::TimeoutError(_) => "request timed out".to_string(),
        SdkError::ResponseError(context) => {
            format!(
                "unreadable response (HTTP {})",
                context.raw().status().as_u16()
            )
        }
        SdkError::ServiceError(context) => {
            let mut description = format!("HTTP {}", context.raw().status().as_u16());
            let code = context
                .err()
                .code()
                .filter(|code| !code.is_empty() && code.bytes().all(|b| b.is_ascii_alphabetic()));
            if let Some(code) = code {
                write!(description, " {code}").expect("writing to a String cannot fail");
            }
            let request_id = context
                .err()
                .request_id()
                .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()));
            if let Some(request_id) = request_id {
                write!(description, " (request ID {request_id})")
                    .expect("writing to a String cannot fail");
            }
            description
        }
        _ => "unknown failure".to_string(),
    }
}

/// Source for S3 upload
pub enum UploadSource<'a> {
    File(&'a Path),
    Static(&'static [u8]),
}

/// Computes the SHA256 hash of a file and returns it as a hex string.
/// Uses spawn_blocking internally to avoid blocking the async runtime.
pub async fn hash_file(path: &Path) -> Result<String, Error> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let mut file = std::fs::File::open(&path)?;
        let file_size = file.metadata()?.len() as usize;
        let buffer_size = file_size.min(MAX_HASH_BUFFER_SIZE);
        let mut hasher = Sha256::default();
        let mut buffer = vec![0u8; buffer_size];
        loop {
            let bytes_read = file.read(&mut buffer)?;
            if bytes_read == 0 {
                break;
            }
            hasher.update(&buffer[..bytes_read]);
        }
        let (_, digest) = hasher.finalize();
        Ok(digest.to_string())
    })
    .await
    .map_err(|e| Error::Io(std::io::Error::other(e)))?
}

/// Computes SHA256 hashes for multiple files concurrently.
/// Returns a map from file path to hex-encoded digest.
pub async fn hash_files(
    paths: impl IntoIterator<Item = String, IntoIter: Send> + Send,
) -> Result<HashMap<String, String>, Error> {
    stream::iter(paths.into_iter().map(|path| async move {
        let digest = hash_file(Path::new(&path)).await?;
        Ok::<_, Error>((path, digest))
    }))
    .buffer_unordered(MAX_CONCURRENT_HASHES)
    .try_collect()
    .await
}

/// Checks if an error is a "bucket does not exist" error
pub fn is_no_such_bucket_error(error: &Error) -> bool {
    match error {
        Error::AwsS3 { source, .. } => {
            matches!(source.as_ref(), aws_sdk_s3::Error::NoSuchBucket(_))
        }
        _ => false,
    }
}

/// Result of uploading instance files to S3
pub struct InstanceFileUrls {
    /// Map from instance name to binary download URL
    pub binary_urls: HashMap<String, String>,
    /// Map from instance name to config download URL
    pub config_urls: HashMap<String, String>,
}

/// A [Bucket] and how one deployment's instances download from it
#[derive(Clone, Debug)]
pub struct Downloads {
    bucket: Bucket,
    access: ObjectAccess,
}

impl Downloads {
    /// Returns the downloads of instances that fetch from the deployer's bucket with `access`,
    /// creating the bucket in the monitoring region if it does not exist.
    ///
    /// Fails if the instances could not use the URLs it hands out. In
    /// [ObjectAccess::InstanceProfile] mode, instances sign each request for the region in its
    /// URL, which is the bucket client's region, so the bucket must be in that region. Pre-signed
    /// URLs carry their own signature, so [ObjectAccess::Presigned] mode checks nothing.
    pub async fn create(access: ObjectAccess) -> Result<Self, Error> {
        let bucket = Bucket::open(get_bucket_name()).await;
        info!(%bucket, "setting up S3 bucket");
        bucket.ensure().await?;
        Self::new(bucket, access).await
    }

    /// Like [Self::create], for a bucket that already exists. The bucket is not created.
    pub async fn open(access: ObjectAccess) -> Result<Self, Error> {
        Self::new(Bucket::open(get_bucket_name()).await, access).await
    }

    /// Pairs `bucket` with `access` once the bucket's region is checked.
    async fn new(bucket: Bucket, access: ObjectAccess) -> Result<Self, Error> {
        let downloads = Self { bucket, access };
        downloads.check_region().await?;
        Ok(downloads)
    }

    /// Returns how the instances authenticate their downloads.
    pub const fn access(&self) -> &ObjectAccess {
        &self.access
    }

    /// Checks if an object exists in the bucket
    pub async fn exists(&self, key: &str) -> Result<bool, Error> {
        self.bucket.exists(key).await
    }

    /// Checks the bucket's region against the region instances sign their downloads for.
    async fn check_region(&self) -> Result<(), Error> {
        if self.access == ObjectAccess::Presigned {
            return Ok(());
        }
        let Bucket { client, name } = &self.bucket;
        let client_region = client_region(client);
        match client.head_bucket().bucket(name).send().await {
            Ok(output) => match output.bucket_region() {
                Some(bucket_region) if bucket_region != client_region => {
                    Err(Error::BucketRegionMismatch {
                        bucket: name.clone(),
                        bucket_region: bucket_region.to_string(),
                        client_region: client_region.to_string(),
                    })
                }
                _ => Ok(()),
            },
            Err(e) => {
                let status = e.raw_response().map(|response| response.status().as_u16());
                if status == Some(403) {
                    return Err(Error::S3BucketForbidden {
                        bucket: name.clone(),
                        reason: super::BucketForbiddenReason::AccessDenied,
                    });
                }
                // S3 names the bucket's region on wrong-region redirects (e.g. 301).
                let bucket_region = e
                    .raw_response()
                    .and_then(|response| response.headers().get("x-amz-bucket-region"))
                    .map(str::to_string);
                match bucket_region {
                    Some(bucket_region) if bucket_region != client_region => {
                        Err(Error::BucketRegionMismatch {
                            bucket: name.clone(),
                            bucket_region,
                            client_region: client_region.to_string(),
                        })
                    }
                    _ => Err(Error::AwsS3 {
                        bucket: name.clone(),
                        operation: super::S3Operation::HeadBucket,
                        source: Box::new(aws_sdk_s3::Error::from(e.into_service_error())),
                    }),
                }
            }
        }
    }

    /// Returns the URL an instance downloads `key` from.
    pub async fn url(&self, key: &str) -> Result<String, Error> {
        match self.access {
            ObjectAccess::Presigned => self.bucket.presign(key, PRESIGN_DURATION).await,
            ObjectAccess::InstanceProfile(_) => Ok(object_url(
                &self.bucket.name,
                client_region(&self.bucket.client),
                key,
            )),
        }
    }

    /// Caches content to S3 if it doesn't exist, then returns the URL instances download it from
    #[must_use = "the URL should be used to download the content"]
    pub async fn cache(&self, key: &str, source: UploadSource<'_>) -> Result<String, Error> {
        if !self.bucket.exists(key).await? {
            debug!(key = key, "not in S3, uploading");
            match source {
                UploadSource::File(path) => {
                    let path = path.to_path_buf();
                    self.bucket
                        .upload(key, || {
                            let path = path.clone();
                            async move {
                                ByteStream::from_path(path)
                                    .await
                                    .map_err(|e| Error::Io(std::io::Error::other(e)))
                            }
                        })
                        .await?;
                }
                UploadSource::Static(content) => {
                    self.bucket
                        .upload(key, || async { Ok(ByteStream::from_static(content)) })
                        .await?;
                }
            }
        }
        self.url(key).await
    }

    /// Uploads binary and config files for instances to S3 with digest-based deduplication.
    ///
    /// This function:
    /// 1. Collects unique binary and config paths across all instances
    /// 2. Computes SHA256 digests for deduplication
    /// 3. Uploads unique files to S3 concurrently
    /// 4. Returns download URLs (see [ObjectAccess]) mapped by instance name
    ///
    /// Files with identical content are uploaded only once, reducing bandwidth and storage.
    pub async fn upload_instance_files(
        &self,
        tag: &str,
        instances: &[InstanceConfig],
    ) -> Result<InstanceFileUrls, Error> {
        // Collect unique binary and config paths (dedup before hashing)
        let mut unique_binary_paths: BTreeSet<String> = BTreeSet::new();
        let mut unique_config_paths: BTreeSet<String> = BTreeSet::new();
        for instance in instances {
            unique_binary_paths.insert(instance.binary.clone());
            unique_config_paths.insert(instance.config.clone());
        }

        // Compute digests concurrently for unique files only
        let unique_paths = unique_binary_paths
            .iter()
            .chain(unique_config_paths.iter())
            .cloned();
        info!(
            count = unique_binary_paths.len() + unique_config_paths.len(),
            "computing file digests"
        );
        let path_to_digest = hash_files(unique_paths).await?;

        // Build dedup maps from digests
        let mut binary_digests: BTreeMap<String, String> = BTreeMap::new(); // digest -> path
        let mut config_digests: BTreeMap<String, String> = BTreeMap::new(); // digest -> path
        let mut instance_binary_digest: HashMap<String, String> = HashMap::new(); // instance -> digest
        let mut instance_config_digest: HashMap<String, String> = HashMap::new(); // instance -> digest
        for instance in instances {
            let binary_digest = path_to_digest[&instance.binary].clone();
            let config_digest = path_to_digest[&instance.config].clone();
            binary_digests.insert(binary_digest.clone(), instance.binary.clone());
            config_digests.insert(config_digest.clone(), instance.config.clone());
            instance_binary_digest.insert(instance.name.clone(), binary_digest);
            instance_config_digest.insert(instance.name.clone(), config_digest);
        }

        // Upload unique binaries and configs to S3 (deduplicated by digest)
        let (binary_digest_to_url, config_digest_to_url): (
            HashMap<String, String>,
            HashMap<String, String>,
        ) = tokio::try_join!(
            async {
                Ok::<_, Error>(
                    try_join_all(binary_digests.iter().map(|(digest, path)| {
                        let downloads = self.clone();
                        let digest = digest.clone();
                        let key = super::services::binary_s3_key(tag, &digest);
                        let path = path.clone();
                        async move {
                            let url = downloads
                                .cache(&key, UploadSource::File(path.as_ref()))
                                .await?;
                            Ok::<_, Error>((digest, url))
                        }
                    }))
                    .await?
                    .into_iter()
                    .collect(),
                )
            },
            async {
                Ok::<_, Error>(
                    try_join_all(config_digests.iter().map(|(digest, path)| {
                        let downloads = self.clone();
                        let digest = digest.clone();
                        let key = super::services::config_s3_key(tag, &digest);
                        let path = path.clone();
                        async move {
                            let url = downloads
                                .cache(&key, UploadSource::File(path.as_ref()))
                                .await?;
                            Ok::<_, Error>((digest, url))
                        }
                    }))
                    .await?
                    .into_iter()
                    .collect(),
                )
            },
        )?;

        // Map instance names to URLs via their digests
        let mut binary_urls: HashMap<String, String> = HashMap::new();
        let mut config_urls: HashMap<String, String> = HashMap::new();
        for instance in instances {
            let binary_digest = &instance_binary_digest[&instance.name];
            let config_digest = &instance_config_digest[&instance.name];
            binary_urls.insert(
                instance.name.clone(),
                binary_digest_to_url[binary_digest].clone(),
            );
            config_urls.insert(
                instance.name.clone(),
                config_digest_to_url[config_digest].clone(),
            );
        }

        Ok(InstanceFileUrls {
            binary_urls,
            config_urls,
        })
    }
}

/// Runs generated download scripts against fake downloaders.
#[cfg(test)]
pub(crate) mod fake_downloads {
    use std::{fs, path::PathBuf, process::Command};

    /// Stands in for `sudo`, `sleep`, `wget`, and `curl` (IMDSv2 and S3). A URL containing
    /// `fail-empty` leaves an empty file and fails as `wget` does on an HTTP error (exit 8), one
    /// containing `fail-partial` leaves a partial file and fails as on a dropped connection (wget
    /// exit 4, curl exit 18), and one containing `empty` downloads an empty object.
    const FAKES: &str = r#"
sudo() { :; }
sleep() { :; }
fetch() {
    case "$2" in
        *fail-empty*) : >"$1"; return 8 ;;
        *fail-partial*) printf partial >"$1"; return 4 ;;
        *empty*) : >"$1" ;;
        *) printf 'contents of %s' "$2" >"$1" ;;
    esac
}
wget() {
    local arg prev= out=
    for arg in "$@"; do
        [ "$prev" = -O ] && out="$arg"
        prev="$arg"
    done
    fetch "$out" "$arg"
}
curl() {
    local arg prev= out=
    for arg in "$@"; do
        [ "$prev" = -o ] && out="$arg"
        prev="$arg"
    done
    case "$arg" in
        */api/token) echo imds-token ;;
        */security-credentials/) echo role ;;
        */security-credentials/role)
            printf '{"AccessKeyId" : "ASIAKEY", "SecretAccessKey" : "secret", "Token" : "token"}\n' ;;
        *)
            cat >/dev/null
            fetch "$out" "$arg"
            case $? in
                0) printf 200 ;;
                *) return 18 ;;
            esac ;;
    esac
}
"#;

    /// Result of running a script
    pub(crate) struct Run {
        pub(crate) success: bool,
        pub(crate) stderr: String,
        /// Directory that stood in for `/home/ubuntu`
        pub(crate) home: PathBuf,
    }

    /// Runs `script` with the fakes, with `/home/ubuntu` replaced by a fresh directory.
    pub(crate) fn run(name: &str, script: &str) -> Run {
        let home = std::env::temp_dir().join(format!(
            "commonware-deployer-fake-downloads-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(&home).unwrap();
        let script = script.replace("/home/ubuntu", home.to_str().unwrap());
        let output = Command::new("bash")
            .args(["-c", &format!("{FAKES}{script}")])
            .output()
            .unwrap();
        Run {
            success: output.status.success(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            home,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Bucket, ByteStream, Downloads, ObjectAccess, S3_DOWNLOAD_FUNCTION, S3Client,
        describe_upload_error, object_url,
    };
    use crate::aws::{
        BucketForbiddenReason, Error, INSTANCE_PROFILE_ENV, METADATA_FILE_NAME, Metadata,
        S3Operation,
    };
    use aws_config::{BehaviorVersion, Region, retry::RetryConfig};
    use aws_sdk_s3::{
        config::{AsyncSleep, Credentials, Sleep},
        error::{ConnectorError, DisplayErrorContext, SdkError},
        operation::put_object::PutObjectError,
    };
    use aws_smithy_runtime_api::{
        client::{
            http::{HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn},
            orchestrator::{HttpRequest, HttpResponse},
        },
        http::StatusCode,
    };
    use commonware_utils::sync::{Mutex, Once};
    use std::{
        cell::RefCell,
        ffi::OsStr,
        fs, io,
        path::PathBuf,
        process::Command,
        sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    const BUCKET: &str = "commonware-deployer-0123456789abcdef";
    const KEY: &str = "deployments/tag/binaries/abc123";

    fn config() -> aws_sdk_s3::config::Builder {
        aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::v2026_01_12())
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new(
                "access-key",
                "secret-key",
                None,
                None,
                "test",
            ))
    }

    fn client() -> S3Client {
        S3Client::from_conf(config().build())
    }

    fn instance_profile() -> ObjectAccess {
        ObjectAccess::InstanceProfile("instance-profile".to_string())
    }

    fn bucket(client: S3Client) -> Bucket {
        Bucket {
            client,
            name: BUCKET.to_string(),
        }
    }

    #[derive(Clone, Debug)]
    struct InstantSleep;

    impl AsyncSleep for InstantSleep {
        fn sleep(&self, _duration: Duration) -> Sleep {
            Sleep::new(std::future::ready(()))
        }
    }

    /// Answers every request with `status` and an optional `x-amz-bucket-region` header, as S3
    /// answers HeadBucket.
    #[derive(Clone, Debug)]
    struct BucketRegion {
        status: u16,
        region: Option<&'static str>,
    }

    impl HttpConnector for BucketRegion {
        fn call(&self, _request: HttpRequest) -> HttpConnectorFuture {
            let mut response =
                HttpResponse::new(StatusCode::try_from(self.status).unwrap(), "".into());
            if let Some(region) = self.region {
                response.headers_mut().insert("x-amz-bucket-region", region);
            }
            HttpConnectorFuture::new(async move { Ok(response) })
        }
    }

    fn bucket_with_region(status: u16, region: Option<&'static str>) -> Bucket {
        let connector = BucketRegion { status, region };
        let http_client = http_client_fn(move |_, _| SharedHttpConnector::new(connector.clone()));
        let client = S3Client::from_conf(
            config()
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .sleep_impl(InstantSleep)
                .build(),
        );
        bucket(client)
    }

    async fn check(
        access: ObjectAccess,
        status: u16,
        region: Option<&'static str>,
    ) -> Result<(), Error> {
        Downloads::new(bucket_with_region(status, region), access)
            .await
            .map(|_| ())
    }

    /// Answers requests with `statuses` in order and counts them.
    #[derive(Clone, Debug)]
    struct Replay {
        statuses: Arc<Vec<(u16, &'static str)>>,
        requests: Arc<AtomicUsize>,
    }

    impl HttpConnector for Replay {
        fn call(&self, _request: HttpRequest) -> HttpConnectorFuture {
            let index = self.requests.fetch_add(1, Ordering::Relaxed);
            let (status, body) = self.statuses[index];
            let response = HttpResponse::new(StatusCode::try_from(status).unwrap(), body.into());
            HttpConnectorFuture::new(async move { Ok(response) })
        }
    }

    async fn upload(statuses: Vec<(u16, &'static str)>) -> (Result<(), Error>, usize) {
        let connector = Replay {
            statuses: Arc::new(statuses),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let http_client = http_client_fn({
            let connector = connector.clone();
            move |_, _| SharedHttpConnector::new(connector.clone())
        });
        let client = S3Client::from_conf(
            config()
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .build(),
        );
        let result = bucket(client)
            .upload(KEY, || async {
                Ok(ByteStream::from_static(b"object bytes"))
            })
            .await;
        (result, connector.requests.load(Ordering::Relaxed))
    }

    /// Appears only in raw error bodies, outside the parsed code and message.
    const BODY_MARKER: &str = "BODYMARKER";

    const REQUEST_TIMEOUT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>RequestTimeout</Code><Message>Your socket connection to the server was not read from or written to within the timeout period.</Message></Error>"#;
    const OPERATION_ABORTED: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>OperationAborted</Code><Message>A conflicting conditional operation is currently in progress against this resource.</Message></Error>"#;
    const ACCESS_DENIED: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>"#;
    const INTERNAL_ERROR_WITH_MARKER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>InternalError</Code><Message>We encountered an internal error.</Message><CanonicalRequest>BODYMARKER</CanonicalRequest><RequestId>REQ123</RequestId></Error>"#;
    const SIGNATURE_ERROR_WITH_MARKER: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message><CanonicalRequest>BODYMARKER</CanonicalRequest></Error>"#;

    const CHECKSUM_MISMATCH: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>XAmzContentChecksumMismatch</Code><Message>The provided 'x-amz-checksum' header does not match what was computed.</Message></Error>"#;
    const INTERNAL_ERROR: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>InternalError</Code><Message>We encountered an internal error.</Message></Error>"#;

    #[tokio::test]
    async fn upload_returns_refusals_without_retrying() {
        let (result, requests) = upload(vec![(400, CHECKSUM_MISMATCH)]).await;
        let error = result.unwrap_err();
        assert!(
            matches!(
                &error,
                Error::AwsS3 { operation: S3Operation::PutObject, bucket, .. } if bucket == BUCKET
            ),
            "{error}"
        );
        assert!(
            format!("{}", DisplayErrorContext(&error)).contains("XAmzContentChecksumMismatch"),
            "{}",
            DisplayErrorContext(&error)
        );
        assert_eq!(requests, 1);
    }

    #[tokio::test]
    async fn upload_retries_server_errors() {
        let (result, requests) = upload(vec![(500, INTERNAL_ERROR), (200, "")]).await;
        result.unwrap();
        assert_eq!(requests, 2);
    }

    #[tokio::test]
    async fn upload_retries_transient_error_codes() {
        for body in [REQUEST_TIMEOUT, OPERATION_ABORTED] {
            let status = if body == REQUEST_TIMEOUT { 400 } else { 409 };
            let (result, requests) = upload(vec![(status, body), (200, "")]).await;
            result.unwrap();
            assert_eq!(requests, 2);
        }

        let (result, requests) = upload(vec![(403, ACCESS_DENIED)]).await;
        assert!(matches!(
            result.unwrap_err(),
            Error::AwsS3 {
                operation: S3Operation::PutObject,
                ..
            }
        ));
        assert_eq!(requests, 1);
    }

    /// Collects formatted log lines emitted on the current thread.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<u8>>>);

    thread_local! {
        static TEST_LOGS: RefCell<Option<Logs>> = const { RefCell::new(None) };
    }

    struct ThreadLogWriter(Option<Logs>);

    impl io::Write for ThreadLogWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(logs) = &self.0 {
                logs.0.lock().extend_from_slice(bytes);
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct LogCaptureGuard;

    impl Drop for LogCaptureGuard {
        fn drop(&mut self) {
            TEST_LOGS.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Installs one global test subscriber backed by a per-thread sink so sibling parallel tests
    /// never register callsites against `NoSubscriber` and cache `Interest::never()`.
    fn capture_thread_logs() -> (Logs, LogCaptureGuard) {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_writer(|| ThreadLogWriter(TEST_LOGS.with(|slot| slot.borrow().clone())))
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
        });
        let logs = Logs::default();
        TEST_LOGS.with(|slot| *slot.borrow_mut() = Some(logs.clone()));
        (logs, LogCaptureGuard)
    }

    #[tokio::test]
    async fn upload_errors_omit_response_bodies() {
        let (logs, _guard) = capture_thread_logs();

        let (result, requests) = upload(vec![
            (500, INTERNAL_ERROR_WITH_MARKER),
            (400, SIGNATURE_ERROR_WITH_MARKER),
        ])
        .await;
        assert_eq!(requests, 2);

        // The retried 500 is logged by status, code, and request ID only.
        let logs = String::from_utf8(logs.0.lock().clone()).unwrap();
        assert!(logs.contains("upload failed, retrying"), "{logs}");
        assert!(logs.contains("HTTP 500 InternalError"), "{logs}");
        assert!(!logs.contains(BODY_MARKER), "{logs}");
        assert!(!logs.contains("internal error"), "{logs}");

        // The returned 400 carries S3's code but not the raw body, however it is printed.
        let error = result.unwrap_err();
        for printed in [
            format!("{error:?}"),
            format!("{error}"),
            format!("{}", DisplayErrorContext(&error)),
        ] {
            assert!(!printed.contains(BODY_MARKER), "{printed}");
        }
        assert!(
            format!("{error:?}").contains("SignatureDoesNotMatch"),
            "{error:?}"
        );
    }

    #[test]
    fn describe_upload_error_reports_dispatch_failure_kind() {
        let secret = || io::Error::other(BODY_MARKER).into();
        let cases = [
            (
                ConnectorError::timeout(secret()),
                "request dispatch failed (timeout)",
            ),
            (ConnectorError::io(secret()), "request dispatch failed (io)"),
            (
                ConnectorError::user(secret()),
                "request dispatch failed (user)",
            ),
            (
                ConnectorError::other(secret(), None),
                "request dispatch failed (other)",
            ),
        ];
        for (connector_err, expected) in cases {
            let sdk_err: SdkError<PutObjectError> = SdkError::dispatch_failure(connector_err);
            let description = describe_upload_error(&sdk_err);
            assert_eq!(description, expected);
            assert!(!description.contains(BODY_MARKER), "{description}");
        }
    }

    #[tokio::test]
    async fn instance_profile_requires_the_bucket_in_the_signing_region() {
        check(instance_profile(), 200, Some("us-east-1"))
            .await
            .unwrap();

        // HeadBucket reports the bucket's region on success and on a wrong-region redirect.
        for status in [200, 301] {
            let error = check(instance_profile(), status, Some("eu-west-1"))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    &error,
                    Error::BucketRegionMismatch { bucket_region, client_region, .. }
                        if bucket_region == "eu-west-1" && client_region == "us-east-1"
                ),
                "{error}"
            );
        }

        // 403 Forbidden is always AccessDenied, even when x-amz-bucket-region matches or differs.
        for region in [Some("us-east-1"), Some("eu-west-1"), None] {
            let error = check(instance_profile(), 403, region).await.unwrap_err();
            assert!(
                matches!(
                    &error,
                    Error::S3BucketForbidden {
                        bucket,
                        reason: BucketForbiddenReason::AccessDenied,
                    } if bucket == BUCKET
                ),
                "region={region:?}: {error}"
            );
        }

        // Pre-signed downloads are left as they were.
        check(ObjectAccess::Presigned, 301, Some("eu-west-1"))
            .await
            .unwrap();
        check(ObjectAccess::Presigned, 403, Some("us-east-1"))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ensure_distinguishes_forbidden_from_cross_region_redirect() {
        // 403 Forbidden must fail even when S3 includes x-amz-bucket-region.
        for region in [Some("us-east-1"), Some("eu-west-1"), None] {
            let error = bucket_with_region(403, region).ensure().await.unwrap_err();
            assert!(
                matches!(
                    &error,
                    Error::S3BucketForbidden {
                        bucket,
                        reason: BucketForbiddenReason::AccessDenied,
                    } if bucket == BUCKET
                ),
                "region={region:?}: {error}"
            );
        }

        // A 301 redirect naming another region succeeds for cross-region access.
        bucket_with_region(301, Some("eu-west-1"))
            .ensure()
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn ensure_waits_after_creating_bucket() {
        // 1: initial HeadBucket -> 404 (not found)
        // 2: CreateBucket -> 200
        // 3: waiter HeadBucket -> 404 (eventual consistency)
        // 4: waiter HeadBucket -> 200 (bucket visible)
        let connector = Replay {
            statuses: Arc::new(vec![(404, ""), (200, ""), (404, ""), (200, "")]),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let http_client = http_client_fn({
            let connector = connector.clone();
            move |_, _| SharedHttpConnector::new(connector.clone())
        });
        let client = S3Client::from_conf(
            config()
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .sleep_impl(InstantSleep)
                .build(),
        );
        bucket(client).ensure().await.unwrap();
        assert_eq!(connector.requests.load(Ordering::Relaxed), 4);

        // If the waiter fails (e.g. 403), ensure returns Error::AwsS3.
        let connector = Replay {
            statuses: Arc::new(vec![(404, ""), (200, ""), (403, "")]),
            requests: Arc::new(AtomicUsize::new(0)),
        };
        let http_client = http_client_fn({
            let connector = connector.clone();
            move |_, _| SharedHttpConnector::new(connector.clone())
        });
        let client = S3Client::from_conf(
            config()
                .http_client(http_client)
                .retry_config(RetryConfig::disabled())
                .sleep_impl(InstantSleep)
                .build(),
        );
        let error = bucket(client).ensure().await.unwrap_err();
        assert!(
            matches!(
                &error,
                Error::AwsS3 {
                    bucket,
                    operation: S3Operation::HeadBucket,
                    ..
                } if bucket == BUCKET
            ),
            "{error}"
        );
        assert_eq!(connector.requests.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn object_url_encodes_keys_like_sigv4() {
        assert_eq!(
            object_url(BUCKET, "us-east-1", KEY),
            format!("https://{BUCKET}.s3.us-east-1.amazonaws.com/{KEY}")
        );
        assert_eq!(
            object_url("bucket", "eu-west-1", "a b/c+d~e_f.g-h"),
            "https://bucket.s3.eu-west-1.amazonaws.com/a%20b/c%2Bd~e_f.g-h"
        );
    }

    #[tokio::test]
    async fn instance_profile_urls_are_not_presigned() {
        let downloads = Downloads {
            bucket: bucket(client()),
            access: instance_profile(),
        };
        let url = downloads.url(KEY).await.unwrap();
        assert_eq!(
            url,
            format!("https://{BUCKET}.s3.us-east-1.amazonaws.com/{KEY}")
        );

        let downloads = Downloads {
            bucket: bucket(client()),
            access: ObjectAccess::Presigned,
        };
        let url = downloads.url(KEY).await.unwrap();
        assert!(url.contains("X-Amz-Signature="), "{url}");
        assert!(url.contains("X-Amz-Expires=21600"), "{url}");
    }

    /// Stands in for curl in [run_download]: serves IMDSv2 (role credentials appear after
    /// `$ROLE_AFTER` lookups) and answers the S3 request with `$STATUS` and `$BODY`. It records
    /// every command line in `$DIR/argv`, the S3 request's stdin in `$DIR/stdin`, and counts
    /// calls.
    const FAKE_CURL: &str = r#"
sleep() { :; }
count() { local n; n=$(( $(cat "$DIR/$1" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$DIR/$1"; echo "$n"; }
curl() {
    local arg prev= out= url=
    for arg in "$@"; do
        [ "$prev" = -o ] && out="$arg"
        prev="$arg"
        url="$arg"
    done
    printf '%s\n' "$*" >>"$DIR/argv"
    case "$url" in
        */api/token) echo imds-token ;;
        */security-credentials/)
            [ "$(count role)" -gt "$ROLE_AFTER" ] || return 22
            echo role ;;
        */security-credentials/role)
            printf '{\n  "Code" : "Success",\n  "AccessKeyId" : "ASIAKEY",\n  "SecretAccessKey" : "secret/key+",\n  "Token" : "session-token",\n  "Expiration" : "2026-12-03T00:00:00Z"\n}\n' ;;
        *)
            count s3 >/dev/null
            cat >"$DIR/stdin"
            printf '%s' "$BODY" >"$out"
            printf '%s' "$STATUS" ;;
    esac
}
"#;

    struct Download {
        success: bool,
        stderr: String,
        dir: PathBuf,
    }

    impl Download {
        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.dir.join(name)).unwrap_or_default()
        }
    }

    /// Runs the generated download helper against [FAKE_CURL].
    fn run_download(name: &str, role_after: u32, status: u16, body: &str) -> Download {
        let dir = std::env::temp_dir().join(format!(
            "commonware-deployer-s3-download-{}-{name}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let script = format!(
            "{FAKE_CURL}{S3_DOWNLOAD_FUNCTION}\ns3_download \"$DIR/out\" 'https://{BUCKET}.s3.us-east-1.amazonaws.com/{KEY}'\n"
        );
        let output = Command::new("bash")
            .args(["-c", &script])
            .env("DIR", &dir)
            .env("ROLE_AFTER", role_after.to_string())
            .env("STATUS", status.to_string())
            .env("BODY", body)
            .output()
            .unwrap();
        Download {
            success: output.status.success(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            dir,
        }
    }

    #[test]
    fn download_waits_for_role_credentials_and_keeps_them_off_command_lines() {
        let download = run_download("late", 2, 200, "object bytes");
        assert!(download.success, "{}", download.stderr);
        assert_eq!(download.read("out"), "object bytes");
        assert_eq!(download.read("role"), "3\n");
        assert_eq!(download.read("s3"), "1\n");
        assert!(download.stderr.contains("no IAM role credentials"));

        // The request is signed for the bucket's region with the role's session credentials,
        // which reach curl on stdin rather than on a command line.
        let stdin = download.read("stdin");
        assert!(stdin.contains("user = \"ASIAKEY:secret/key+\""), "{stdin}");
        assert!(stdin.contains("header = \"x-amz-security-token: session-token\""));
        let argv = download.read("argv");
        assert!(argv.contains("--aws-sigv4 aws:amz:us-east-1:s3"), "{argv}");
        assert!(argv.contains(
            "x-amz-content-sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
        for secret in ["imds-token", "secret/key+", "session-token"] {
            assert!(!argv.contains(secret), "{argv}");
        }

        // A `~/.curlrc` (for example one enabling `trace`) is never read.
        for line in argv.lines() {
            assert!(line.starts_with("-q "), "{line}");
        }
    }

    #[test]
    fn download_retries_missing_objects_then_fails() {
        let body =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>NoSuchKey</Code></Error>";
        let download = run_download("missing", 0, 404, body);
        assert!(!download.success);
        assert_eq!(download.read("s3"), "10\n");
        assert!(!download.dir.join("out").exists());
        assert!(
            download
                .stderr
                .contains("after 10 attempts: HTTP 404 (NoSuchKey)"),
            "{}",
            download.stderr
        );
    }

    /// An S3 `SignatureDoesNotMatch` body echoes the access key and the canonical request,
    /// including the session token.
    const SIGNATURE_ERROR: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided.</Message><AWSAccessKeyId>ASIAKEY</AWSAccessKeyId><CanonicalRequest>GET
/deployments/tag/binaries/abc123

host:bucket.s3.us-east-1.amazonaws.com
x-amz-security-token:session-token
</CanonicalRequest><RequestId>REQUESTID</RequestId></Error>"#;

    #[test]
    fn download_fails_fast_without_printing_error_bodies() {
        let download = run_download("denied", 0, 403, SIGNATURE_ERROR);
        assert!(!download.success);
        assert_eq!(download.read("s3"), "1\n");
        assert!(!download.dir.join("out").exists());
        assert!(
            download.stderr.contains("HTTP 403 (SignatureDoesNotMatch)"),
            "{}",
            download.stderr
        );
        for secret in ["ASIAKEY", "session-token", "calculated", "REQUESTID"] {
            assert!(!download.stderr.contains(secret), "{}", download.stderr);
        }

        // An error code that is not a plain word is dropped rather than echoed.
        let body = SIGNATURE_ERROR.replace(
            "<Code>SignatureDoesNotMatch</Code>",
            "<Code>Denied ASIAKEY</Code>",
        );
        let download = run_download("odd-code", 0, 403, &body);
        assert!(!download.success);
        assert!(
            download.stderr.ends_with(": HTTP 403\n"),
            "{}",
            download.stderr
        );
        assert!(!download.stderr.contains("ASIAKEY"), "{}", download.stderr);
    }

    #[test]
    fn parse_validates_the_variable() {
        // An unset or empty variable names no profile.
        assert_eq!(ObjectAccess::parse(None).unwrap(), ObjectAccess::Presigned);
        assert_eq!(
            ObjectAccess::parse(Some(OsStr::new(""))).unwrap(),
            ObjectAccess::Presigned
        );

        let longest = "a".repeat(128);
        for name in ["A-z0+=,.@_9", &longest] {
            assert_eq!(
                ObjectAccess::parse(Some(OsStr::new(name))).unwrap(),
                ObjectAccess::InstanceProfile(name.to_string())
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
            let error = ObjectAccess::parse(Some(OsStr::new(name))).unwrap_err();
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
                ObjectAccess::parse(Some(value)),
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
            ObjectAccess::deployed(&directory, "tag").unwrap(),
            ObjectAccess::InstanceProfile("created".to_string())
        );

        // A deployment created without a role, or by an older deployer, stays on pre-signed URLs.
        std::fs::write(
            &path,
            "tag: tag\ncreated_at: 1\nregions: []\ninstance_count: 0\n",
        )
        .unwrap();
        assert_eq!(
            ObjectAccess::deployed(&directory, "tag").unwrap(),
            ObjectAccess::Presigned
        );

        // Corrupt metadata still fails instead of silently falling back to pre-signed URLs.
        std::fs::write(&path, "not: [valid: yaml").unwrap();
        assert!(matches!(
            ObjectAccess::deployed(&directory, "tag"),
            Err(Error::Yaml(_))
        ));

        // A missing metadata.yaml falls back to pre-signed URLs for backward compatibility.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            Metadata::load(&directory, "tag"),
            Err(Error::MetadataNotFound(tag)) if tag == "tag"
        ));
        assert_eq!(
            ObjectAccess::deployed(&directory, "tag").unwrap(),
            ObjectAccess::Presigned
        );

        // A non-file at metadata.yaml returns an error rather than being treated as missing.
        std::fs::create_dir(&path).unwrap();
        assert!(ObjectAccess::deployed(&directory, "tag").is_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::remove_dir(&directory).unwrap();
    }
}
