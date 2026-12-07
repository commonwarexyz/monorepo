//! AWS EC2 deployer
//!
//! Deploy a custom binary (and configuration) to any number of EC2 instances across multiple regions. View metrics and logs
//! from all instances with Grafana.
//!
//! # Features
//!
//! * Automated creation, update, and destruction of EC2 instances across multiple regions
//! * Provide a unique name, instance type, region, binary, and configuration for each deployed instance
//! * Collect metrics, profiles (when enabled), and logs from all deployed instances on a long-lived monitoring instance
//!   (accessible only to the deployer's IP)
//!
//! # Architecture
//!
//! ```txt
//!                    Deployer's Machine (Public IP)
//!                                  |
//!                                  |
//!                                  v
//!               +-----------------------------------+
//!               | Monitoring VPC (us-east-1)        |
//!               |  - Monitoring Instance            |
//!               |    - Prometheus                   |
//!               |    - Loki                         |
//!               |    - Pyroscope                    |
//!               |    - Tempo                        |
//!               |    - Grafana                      |
//!               |    - Tracer                       |
//!               |  - Security Group                 |
//!               |    - All: Deployer IP             |
//!               |    - 3100: Binary VPCs            |
//!               |    - 4040: Binary VPCs            |
//!               |    - 4318: Binary VPCs            |
//!               +-----------------------------------+
//!                     ^                       ^
//!                (Telemetry)             (Telemetry)
//!                     |                       |
//!                     |                       |
//! +------------------------------+  +------------------------------+
//! | Binary VPC 1                 |  | Binary VPC 2                 |
//! |  - Binary Instance           |  |  - Binary Instance           |
//! |    - Binary A                |  |    - Binary B                |
//! |    - Promtail                |  |    - Promtail                |
//! |    - Node Exporter           |  |    - Node Exporter           |
//! |    - Pyroscope Agent         |  |    - Pyroscope Agent         |
//! |  - Security Group            |  |  - Security Group            |
//! |    - All: Deployer IP        |  |    - All: Deployer IP        |
//! |    - 9090: Monitoring IP     |  |    - 9090: Monitoring IP     |
//! |    - 9100: Monitoring IP     |  |    - 9100: Monitoring IP     |
//! |    - 8012: 0.0.0.0/0         |  |    - 8765: 12.3.7.9/32       |
//! +------------------------------+  +------------------------------+
//! ```
//!
//! ## Instances
//!
//! ### Monitoring
//!
//! * Deployed in `us-east-1` with a configurable instance type (e.g., `t4g.small` for ARM64, `t3.small` for x86_64) and storage (e.g., 10GB gp2). Architecture is auto-detected from the instance type.
//! * Runs:
//!     * **Prometheus**: Scrapes binary metrics at `:9090` and system metrics from all instances at `:9100`.
//!     * **Loki**: Listens at `:3100`, storing logs in `/loki/chunks` with a TSDB index at `/loki/index`.
//!     * **Pyroscope**: Listens at `:4040`, storing profiles in `/var/lib/pyroscope`.
//!     * **Tempo**: Listens at `:4318`, storing traces in `/tempo`.
//!     * **Grafana**: Hosted at `:3000`, provisioned with Prometheus, Loki, and Tempo datasources and a custom dashboard.
//!     * **Tracer**: Hosted at `:8080`, rendering multi-instance trace flamegraphs from the local Tempo.
//! * Ingress:
//!     * Allows deployer IP access (TCP 0-65535).
//!     * Binary instance traffic to Loki (TCP 3100) and Tempo (TCP 4318).
//!
//! ### Binary
//!
//! * Deployed in user-specified regions with configurable ARM64 or AMD64 instance types and storage.
//!   Instances whose type includes EC2 NVMe instance store automatically mount it at `/home/ubuntu`.
//! * Run:
//!     * **Custom Binary**: Executes with `--hosts=/home/ubuntu/hosts.yaml --config=/home/ubuntu/config.conf`, exposing metrics at `:9090`.
//!       The binary uses the default allocator on the target Linux platform.
//!     * **Promtail**: Forwards `/var/log/binary.log` to Loki on the monitoring instance.
//!     * **Node Exporter**: Exposes system metrics at `:9100`.
//!     * **Pyroscope Agent**: Forwards `perf` profiles to Pyroscope on the monitoring instance.
//! * Ingress:
//!     * Deployer IP access (TCP 0-65535).
//!     * Monitoring IP access to `:9090` and `:9100` for Prometheus.
//!     * User-defined ports from the configuration.
//!
//! _For allocator-sensitive workloads, consider compiling the binary with `jemalloc` or
//! `mimalloc`._
//!
//! ## Networking
//!
//! ### VPCs
//!
//! One per region with CIDR `10.<region-index>.0.0/16` (e.g., `10.0.0.0/16` for `us-east-1`).
//!
//! ### Subnets
//!
//! One subnet per availability zone that supports any required instance type in the region
//! (e.g., `10.<region-index>.<az-index>.0/24`), linked to a shared route table with an internet gateway.
//! Each instance is placed in an AZ that supports its instance type, distributed round-robin across
//! eligible AZs, with automatic fallback to other AZs on capacity errors.
//! Instances that set the same `availability_zone_group` and region are launched in one
//! mutually-supported AZ.
//!
//! ### VPC Peering
//!
//! Connects the monitoring VPC to each binary VPC, with routes added to route tables for private communication.
//!
//! ### Security Groups
//!
//! Separate for monitoring (tag) and binary instances (`{tag}-binary`), dynamically configured for deployer and inter-instance traffic.
//!
//! # Workflow
//!
//! ## Lifecycle
//!
//! Deployments are managed through `aws create`, `aws update`, and `aws destroy`. Stopping,
//! starting, or rebooting EC2 instances outside this lifecycle is not supported. Deployment
//! metadata, generated host files, security group rules, monitoring scrape targets, and service
//! configuration are derived from the instance addresses observed during `aws create`.
//! Additionally, instance types with EC2 NVMe instance store use ephemeral storage mounted at
//! `/home/ubuntu`.
//!
//! ## `aws create`
//!
//! 1. Validates configuration and generates an SSH key pair, stored in `$HOME/.commonware_deployer/{tag}/id_rsa_{tag}`.
//! 2. Persists deployment metadata (tag, regions, instance names) to `$HOME/.commonware_deployer/{tag}/metadata.yaml`.
//!    This enables `destroy --tag` cleanup if creation fails.
//! 3. Ensures the shared S3 bucket exists and caches tools if not already present.
//! 4. Caches required container images as `docker save` tarballs in S3 (one per architecture) if not already present.
//! 5. Uploads deployment-specific files (binaries, configs) to S3.
//! 6. Creates VPCs, subnets, internet gateways, route tables, and security groups per region (concurrently).
//! 7. Establishes VPC peering between the monitoring region and binary regions.
//! 8. Launches the monitoring instance.
//! 9. Launches binary instances.
//! 10. Caches all static config files and uploads per-instance configs (hosts.yaml, Promtail, Pyroscope) to S3.
//! 11. Configures monitoring and binary instances in parallel via SSH (BBR, service installation, service startup).
//! 12. Updates the monitoring security group to allow telemetry traffic from binary instances.
//! 13. Marks completion with `$HOME/.commonware_deployer/{tag}/created`.
//!
//! ## `aws update`
//!
//! Performs rolling updates across all binary instances:
//!
//! 1. Uploads the latest binary and configuration to S3.
//! 2. For each instance (up to `--concurrency` at a time, default 128):
//!    a. Downloads the updated files from S3 (see [Instance Downloads](#instance-downloads)) next
//!    to the current ones, so a failed download leaves the instance running.
//!    b. Stops the `binary` service.
//!    c. Moves the downloaded files into place.
//!    d. Restarts the `binary` service.
//!    e. Waits for the service to become active before proceeding.
//!
//! _Use `--concurrency 1` for fully sequential updates that wait for each instance to be healthy
//! before updating the next._
//!
//! Do not run two updates of the same deployment at once: they download to the same staging files
//! on each instance (`/home/ubuntu/binary.update` and `/home/ubuntu/config.conf.update`).
//!
//! ## `aws authorize`
//!
//! 1. Obtains the deployer's current public IP address (or parses the one provided).
//! 2. For each security group in the deployment, adds an ingress rule for the IP (if it doesn't already exist).
//!
//! ## `aws destroy`
//!
//! Can be invoked with either `--config <path>` or `--tag <tag>`. When using `--tag`, the command
//! reads regions from the persisted `metadata.yaml` file, allowing destruction without the original
//! config file.
//!
//! 1. Terminates all instances across regions.
//! 2. Deletes security groups, subnets, route tables, VPC peering connections, internet gateways, key pairs, and VPCs in dependency order.
//! 3. Deletes deployment-specific data from S3 (cached tools and images remain for future deployments).
//! 4. Marks destruction with `$HOME/.commonware_deployer/{tag}/destroyed`, retaining the directory to prevent tag reuse.
//!
//! ## `aws clean`
//!
//! 1. Deletes the shared S3 bucket and all its contents (cached tools, image tarballs, and any remaining deployment data).
//! 2. Use this to fully clean up when you no longer need the deployer cache.
//!
//! ## `aws list`
//!
//! Lists all active deployments (created but not destroyed). For each deployment, displays the tag,
//! creation timestamp, regions, and number of instances.
//!
//! ## `aws profile`
//!
//! 1. Loads the deployment configuration and locates the specified instance.
//! 2. Caches the samply binary in S3 if not already present.
//! 3. SSHes to the instance, downloads samply, and records a CPU profile of the running binary for the specified duration.
//! 4. Downloads the profile locally via SCP.
//! 5. Opens Firefox Profiler with symbols resolved from your local debug binary.
//!
//! # Profiling
//!
//! The deployer supports two profiling modes:
//!
//! ## Continuous Profiling (Pyroscope)
//!
//! Enable continuous CPU profiling by setting `profiling: true` in your instance config. This runs
//! Pyroscope in the background, continuously collecting profiles that are viewable in the Grafana
//! dashboard on the monitoring instance.
//!
//! For best results, build and deploy your binary with debug symbols and frame pointers:
//!
//! ```bash
//! CARGO_PROFILE_RELEASE_DEBUG=true RUSTFLAGS="-C force-frame-pointers=yes" cargo build --release
//! ```
//!
//! ## On-Demand Profiling (samply)
//!
//! To generate an on-demand CPU profile (viewable in the Firefox Profiler UI), run the
//! following:
//!
//! ```bash
//! deployer aws profile --config config.yaml --instance <name> --binary <path-to-binary-with-debug>
//! ```
//!
//! This captures a 30-second profile (configurable with `--duration`) using samply on the remote
//! instance, downloads it, and opens it in Firefox Profiler. Unlike Continuous Profiling, this mode
//! does not require deploying a binary with debug symbols (reducing deployment time).
//!
//! Like above, build your binary with debug symbols (but not frame pointers):
//!
//! ```bash
//! CARGO_PROFILE_RELEASE_DEBUG=true cargo build --release
//! ```
//!
//! Now, strip symbols and deploy via `aws create` (preserve the original binary for profile symbolication
//! when you run the `aws profile` command shown above):
//!
//! ```bash
//! cp target/release/my-binary target/release/my-binary-debug
//! strip target/release/my-binary
//! ```
//!
//! # Persistence
//!
//! * A directory `$HOME/.commonware_deployer/{tag}` stores:
//!   * SSH private key (`id_rsa_{tag}`)
//!   * Deployment metadata (`metadata.yaml`) containing tag, creation timestamp, regions, and instance names
//!   * Status files (`created`, `destroyed`)
//! * The deployment state is tracked via these files, ensuring operations respect prior create/destroy actions.
//! * The `metadata.yaml` file enables `aws destroy --tag` and `aws list` to work without the original config file.
//!
//! ## S3 Caching
//!
//! A shared S3 cache avoids repeated downloads from upstream sources. The cache name is stored in
//! `$HOME/.commonware_deployer/bucket` and reused by later deployments.
//!
//! 1. **Faster deployments**: Tools are downloaded from upstream sources once and cached in S3.
//!    Required container images are saved (via `docker save`) as per-architecture tarballs once and
//!    `docker load`ed during instance setup, so instances never authenticate against a registry.
//!
//! 2. **Reduced bandwidth**: Instead of requiring the deployer to push binaries to each instance,
//!    unique binaries are uploaded once to S3 and then pulled from there.
//!
//! Per-deployment data (binaries, configs, hosts files) is isolated under `deployments/{tag}/` to prevent
//! conflicts between concurrent deployments.
//!
//! The bucket stores:
//!   * `tools/binaries/{tool}/{version}/{platform}/{filename}` - Tool binaries and packages
//!   * `tools/binaries/images/{image}/{platform}/image.tar.gz` - Cached container image tarballs
//!   * `tools/configs/{deployer-version}/{component}/{file}` - Static configs and service files
//!   * `deployments/{tag}/{kind}/{digest}` - Deployment-specific files, deduplicated by content
//!     digest (kinds: `binaries`, `configs`, `hosts`, `promtail`, `pyroscope`, `monitoring`)
//!
//! Cached packages and images are namespaced by version and platform. Static configs are namespaced
//! by deployer version to ensure cache invalidation when the deployer is updated.
//!
//! ## Instance Downloads
//!
//! Instances download everything they install from the bucket. By default, the deployer pre-signs
//! each object URL with its own credentials (valid for 6 hours) and instances fetch it with `wget`.
//!
//! Pre-signed URLs only work when the deployer's local credentials are the ones AWS checks. When
//! they are not (for example, when an egress proxy re-signs the deployer's AWS requests and the
//! machine holds only placeholder keys), name an existing IAM instance profile. Every instance
//! (monitoring and binary) is then launched with that profile, the deployer hands out plain object
//! URLs, and each instance signs its downloads with its role's temporary credentials, which it
//! reads from the instance metadata service (IMDSv2, so it works when IMDSv1 is disabled).
//!
//! `aws create` takes the profile from the configuration's `instance_profile` or, when that is
//! unset, from the `COMMONWARE_DEPLOYER_INSTANCE_PROFILE` environment variable, so machines that
//! need this mode can announce a profile once for every deployment. Dale machines set the
//! variable. An empty variable counts as unset, and a name that is not a valid IAM instance
//! profile name (`[A-Za-z0-9+=,.@_-]{1,128}`) fails `aws create`. It logs which profile it uses
//! and where the name came from, or that instances download through pre-signed URLs.
//!
//! This mode needs:
//!
//! * An instance profile that already exists and has propagated. EC2 rejects an unknown or
//!   newly created profile with `InvalidParameterValue`, which fails `aws create`.
//! * `iam:PassRole` on the profile's role for the identity running the deployer (in addition to
//!   `ec2:RunInstances`).
//! * A role that trusts `ec2.amazonaws.com` and allows `s3:GetObject` on
//!   `arn:aws:s3:::<bucket>/*`, where `<bucket>` is the name in
//!   `$HOME/.commonware_deployer/bucket` (`commonware-deployer-*`). Add `s3:ListBucket` on the
//!   bucket if missing objects should be retried as `404` rather than fail as `403`.
//! * The bucket in `us-east-1`, the region instances sign their requests for. The deployer
//!   checks this before using the bucket.
//! * The instance metadata service enabled on the instances (the default; IMDSv1 may be
//!   disabled) with a hop limit of at least 1.
//! * A `curl` that signs custom headers such as the session token. This is verified with Ubuntu
//!   24.04's curl 8.5.0, which the deployer's AMIs ship.
//!
//! `aws create` records the profile it used (or that it used none) in the deployment's
//! `metadata.yaml`, and `aws update` and `aws profile` use that record, so a deployment keeps the
//! download mode its instances were launched for whatever the configuration or environment say
//! later. When they name a different profile, those commands warn and use the recorded one.
//! Deployments created by a deployer that predates the record (or without `metadata.yaml`) use
//! pre-signed URLs.
//!
//! # Example Configuration
//!
//! ```yaml
//! tag: ffa638a0-991c-442c-8ec4-aa4e418213a5
//! monitoring:
//!   instance_type: t4g.small  # ARM64 (Graviton)
//!   storage_size: 10
//!   storage_class: gp2
//!   # storage_iops: 3000  # Required for io1/io2, optional for gp3.
//!   # storage_throughput: 125  # Optional for gp3.
//!   # bandwidth_weighting: vpc-1  # Optional: default, vpc-1, or ebs-1.
//!   dashboard: /path/to/dashboard.json
//! instances:
//!   - name: node1
//!     region: us-east-1
//!     instance_type: t4g.small  # ARM64 (Graviton)
//!     storage_size: 10
//!     storage_class: gp2
//!     # storage_iops: 3000
//!     # storage_throughput: 125
//!     # bandwidth_weighting: vpc-1
//!     binary: /path/to/binary-arm64
//!     config: /path/to/config.conf
//!     profiling: true
//!   - name: node2
//!     region: us-west-2
//!     instance_type: t3.small  # x86_64 (Intel/AMD)
//!     storage_size: 10
//!     storage_class: gp2
//!     # storage_iops: 3000
//!     # storage_throughput: 125
//!     binary: /path/to/binary-x86
//!     config: /path/to/config2.conf
//!     profiling: false
//! ports:
//!   - protocol: tcp
//!     port: 4545
//!     cidr: 0.0.0.0/0
//! # instance_profile: deployer-instance  # Optional: see Instance Downloads.
//! ```

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

cfg_if::cfg_if! {
    if #[cfg(feature = "aws")] {
        use std::{
            fs::File,
            path::{Path, PathBuf},
        };
        use thiserror::Error;

        /// CPU architecture for EC2 instances
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum Architecture {
            Arm64,
            X86_64,
        }

        impl Architecture {
            /// Returns the architecture string used in AMI names, download URLs, and labels
            pub const fn as_str(&self) -> &'static str {
                match self {
                    Self::Arm64 => "arm64",
                    Self::X86_64 => "amd64",
                }
            }
        }

        impl std::fmt::Display for Architecture {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        /// Metadata persisted during deployment creation
        #[derive(Serialize, Deserialize)]
        pub struct Metadata {
            pub tag: String,
            pub created_at: u64,
            pub regions: Vec<String>,
            pub instance_count: usize,
            /// Instance profile every instance was launched with, which `update` and `profile`
            /// use instead of the configuration and environment.
            ///
            /// `None` means instances download through pre-signed URLs, including for metadata
            /// written by deployers that predate the field.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub instance_profile: Option<String>,
        }

        impl Metadata {
            /// Reads the metadata `create` wrote to a deployment's directory.
            fn load(tag_directory: &Path, tag: &str) -> Result<Self, Error> {
                let path = tag_directory.join(METADATA_FILE_NAME);
                let file = match File::open(&path) {
                    Ok(file) => file,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(Error::MetadataNotFound(tag.to_string()));
                    }
                    Err(err) => return Err(err.into()),
                };
                Ok(serde_yaml::from_reader(file)?)
            }
        }

        mod create;
        pub mod ec2;
        mod images;
        mod instance_profile;
        pub use instance_profile::InstanceProfileSource;
        pub mod services;
        pub use create::create;
        mod update;
        pub use update::update;
        mod authorize;
        pub use authorize::authorize;
        mod destroy;
        pub use destroy::destroy;
        mod clean;
        pub use clean::clean;
        mod profile;
        pub use profile::profile;
        mod attach;
        pub use attach::attach;
        mod list;
        pub use list::list;
        pub mod s3;
        pub mod utils;

        /// Name of the monitoring instance
        const MONITORING_NAME: &str = "monitoring";

        /// AWS region where monitoring instances are deployed
        const MONITORING_REGION: &str = "us-east-1";

        /// File name that indicates the deployment completed
        const CREATED_FILE_NAME: &str = "created";

        /// File name that indicates the deployment was destroyed
        const DESTROYED_FILE_NAME: &str = "destroyed";

        /// File name for deployment metadata
        const METADATA_FILE_NAME: &str = "metadata.yaml";

        /// Environment variable naming the instance profile `create` uses when the
        /// configuration sets no `instance_profile` (see Instance Downloads)
        pub const INSTANCE_PROFILE_ENV: &str = "COMMONWARE_DEPLOYER_INSTANCE_PROFILE";

        /// Port on instance where system metrics are exposed
        const SYSTEM_PORT: u16 = 9100;

        /// Port on monitoring where logs are pushed
        const LOGS_PORT: u16 = 3100;

        /// Port on monitoring where profiles are pushed
        const PROFILES_PORT: u16 = 4040;

        /// Maximum instances to manipulate at one time
        pub const DEFAULT_CONCURRENCY: &str = "128";

        /// Subcommand name
        pub const CMD: &str = "aws";

        /// Create subcommand name
        pub const CREATE_CMD: &str = "create";

        /// Update subcommand name
        pub const UPDATE_CMD: &str = "update";

        /// Authorize subcommand name
        pub const AUTHORIZE_CMD: &str = "authorize";

        /// Destroy subcommand name
        pub const DESTROY_CMD: &str = "destroy";

        /// Clean subcommand name
        pub const CLEAN_CMD: &str = "clean";

        /// Profile subcommand name
        pub const PROFILE_CMD: &str = "profile";

        /// Attach subcommand name
        pub const ATTACH_CMD: &str = "attach";

        /// List subcommand name
        pub const LIST_CMD: &str = "list";

        /// Directory where deployer files are stored
        fn deployer_directory(tag: Option<&str>) -> PathBuf {
            let base_dir = std::env::var("HOME").expect("$HOME is not configured");
            let path = PathBuf::from(base_dir).join(".commonware_deployer");
            match tag {
                Some(tag) => path.join(tag),
                None => path,
            }
        }

        /// S3 operations that can fail
        #[derive(Debug, Clone, Copy)]
        pub enum S3Operation {
            CreateBucket,
            HeadBucket,
            DeleteBucket,
            HeadObject,
            PutObject,
            ListObjects,
            DeleteObjects,
        }

        /// Reasons why accessing a bucket may be forbidden
        #[derive(Debug, Clone, Copy)]
        pub enum BucketForbiddenReason {
            /// Access denied (missing s3:ListBucket permission or bucket owned by another account)
            AccessDenied,
        }

        impl std::fmt::Display for BucketForbiddenReason {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    Self::AccessDenied => write!(
                        f,
                        "access denied (check IAM permissions or bucket ownership)"
                    ),
                }
            }
        }

        impl std::fmt::Display for S3Operation {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    Self::CreateBucket => write!(f, "CreateBucket"),
                    Self::HeadBucket => write!(f, "HeadBucket"),
                    Self::DeleteBucket => write!(f, "DeleteBucket"),
                    Self::HeadObject => write!(f, "HeadObject"),
                    Self::PutObject => write!(f, "PutObject"),
                    Self::ListObjects => write!(f, "ListObjects"),
                    Self::DeleteObjects => write!(f, "DeleteObjects"),
                }
            }
        }

        /// Errors that can occur when deploying infrastructure on AWS
        #[derive(Error, Debug)]
        pub enum Error {
            #[error("AWS EC2 error: {0}")]
            AwsEc2(#[from] aws_sdk_ec2::Error),
            #[error("AWS security group ingress error: {0}")]
            AwsSecurityGroupIngress(#[from] aws_sdk_ec2::operation::authorize_security_group_ingress::AuthorizeSecurityGroupIngressError),
            #[error("AWS describe instances error: {0}")]
            AwsDescribeInstances(
                #[from] aws_sdk_ec2::operation::describe_instances::DescribeInstancesError,
            ),
            #[error("S3 operation failed: {operation} on bucket '{bucket}'")]
            AwsS3 {
                bucket: String,
                operation: S3Operation,
                #[source]
                source: Box<aws_sdk_s3::Error>,
            },
            #[error("S3 bucket '{bucket}' forbidden: {reason}")]
            S3BucketForbidden {
                bucket: String,
                reason: BucketForbiddenReason,
            },
            #[error(
                "S3 bucket '{bucket}' is in {bucket_region}, but instance profile downloads are signed for {client_region}"
            )]
            BucketRegionMismatch {
                bucket: String,
                bucket_region: String,
                client_region: String,
            },
            #[error("IO error: {0}")]
            Io(#[from] std::io::Error),
            #[error("YAML error: {0}")]
            Yaml(#[from] serde_yaml::Error),
            #[error("creation already attempted")]
            CreationAttempted,
            #[error("invalid tag (must match [A-Za-z0-9_-]+): {0}")]
            InvalidTag(String),
            #[error("invalid instance name (must match [A-Za-z0-9_-]+ and not be `monitoring`): {0}")]
            InvalidInstanceName(String),
            #[error("invalid instance profile name from {origin} (must match [A-Za-z0-9+=,.@_-]{{1,128}}): {name:?}")]
            InvalidInstanceProfile {
                name: String,
                origin: InstanceProfileSource,
            },
            #[error("invalid storage class for {target}: {storage_class}")]
            InvalidStorageClass {
                target: String,
                storage_class: String,
            },
            #[error("storage_iops is required for {target} when storage_class is {storage_class}")]
            MissingStorageIops {
                target: String,
                storage_class: String,
            },
            #[error(
                "storage_iops for {target} is invalid for storage_class {storage_class}: {storage_iops}"
            )]
            InvalidStorageIops {
                target: String,
                storage_class: String,
                storage_iops: i32,
            },
            #[error(
                "storage_throughput is only supported for {target} when storage_class is gp3: {storage_class}"
            )]
            UnsupportedStorageThroughput {
                target: String,
                storage_class: String,
            },
            #[error(
                "storage_throughput for {target} must be between 125 and 2000 MiB/s: {storage_throughput}"
            )]
            InvalidStorageThroughput {
                target: String,
                storage_throughput: i32,
            },
            #[error("reqwest error: {0}")]
            Reqwest(#[from] reqwest::Error),
            #[error(
                "SSH failed (if your public IP changed, e.g. after pausing/resuming a cloud machine, run `aws authorize` to update the security group)"
            )]
            SshFailed,
            #[error("keygen failed")]
            KeygenFailed,
            #[error("service timeout({0}): {1}")]
            ServiceTimeout(String, String),
            #[error("deployment does not exist: {0}")]
            DeploymentDoesNotExist(String),
            #[error("deployment is not complete: {0}")]
            DeploymentNotComplete(String),
            #[error("deployment already destroyed: {0}")]
            DeploymentAlreadyDestroyed(String),
            #[error("private key not found")]
            PrivateKeyNotFound,
            #[error("invalid IP address: {0}")]
            IpAddrParse(#[from] std::net::AddrParseError),
            #[error("IP address is not IPv4: {0}")]
            IpAddrNotV4(std::net::IpAddr),
            #[error("download failed: {0}")]
            DownloadFailed(String),
            #[error("command failed: {command}: {stderr}")]
            CommandFailed { command: String, stderr: String },
            #[error("S3 presigning config error: {0}")]
            S3PresigningConfig(#[from] aws_sdk_s3::presigning::PresigningConfigError),
            #[error("S3 presigning failed: {0}")]
            S3PresigningFailed(
                Box<aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::get_object::GetObjectError>>,
            ),
            #[error("S3 builder error: {0}")]
            S3Builder(#[from] aws_sdk_s3::error::BuildError),
            #[error("duplicate instance name: {0}")]
            DuplicateInstanceName(String),
            #[error("instance not found: {0}")]
            InstanceNotFound(String),
            #[error("symbolication failed: {0}")]
            Symbolication(String),
            #[error("no subnet supports instance type: {0}")]
            UnsupportedInstanceType(String),
            #[error("no subnets available")]
            NoSubnetsAvailable,
            #[error(
                "availability zone group '{group}' in region '{region}' has no mutually-supported AZ for instance types {instance_types:?}"
            )]
            AvailabilityZoneGroupUnsupported {
                region: String,
                group: String,
                instance_types: Vec<String>,
            },
            #[error("metadata not found for deployment: {0}")]
            MetadataNotFound(String),
            #[error("must specify either --config or --tag")]
            MissingTagOrConfig,
            #[error("regions not enabled: {0:?}")]
            RegionsNotEnabled(Vec<String>),
        }

        impl From<aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::get_object::GetObjectError>>
            for Error
        {
            fn from(
                err: aws_sdk_s3::error::SdkError<aws_sdk_s3::operation::get_object::GetObjectError>,
            ) -> Self {
                Self::S3PresigningFailed(Box::new(err))
            }
        }
    }
}

/// Port on binary where metrics are exposed
pub const METRICS_PORT: u16 = 9090;

/// Port on monitoring where traces are pushed
pub const TRACES_PORT: u16 = 4318;

/// Host deployment information
#[derive(Serialize, Deserialize, Clone)]
pub struct Host {
    /// Name of the host
    pub name: String,

    /// Region where the host is deployed
    pub region: String,

    /// Public IP address of the host
    pub ip: IpAddr,
}

/// Instance IP addresses.
#[derive(Serialize, Deserialize, Clone)]
pub struct Ips {
    /// Public IP address of the instance.
    pub public: IpAddr,

    /// Private IP address of the instance.
    pub private: IpAddr,
}

/// List of hosts
#[derive(Serialize, Deserialize, Clone)]
pub struct Hosts {
    /// Public and private IP addresses of the monitoring instance.
    pub monitoring: Ips,

    /// Hosts deployed across all regions
    pub hosts: Vec<Host>,
}

/// Port configuration
#[derive(Serialize, Deserialize, Clone)]
pub struct PortConfig {
    /// Protocol (e.g., "tcp")
    pub protocol: String,

    /// Port number
    pub port: u16,

    /// CIDR block
    pub cidr: String,
}

/// How a Nitro instance splits its fixed card bandwidth between networking and EBS.
///
/// Supported on eighth-generation and newer instance families. The combined budget does not
/// change, so favoring one side lowers the other side's baseline by the same amount. Multi-flow
/// traffic through an internet gateway is capped at a share of the configured networking
/// baseline, so [Self::Vpc1] also raises that cap.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BandwidthWeighting {
    /// The instance type's standard split.
    #[default]
    #[serde(rename = "default")]
    Default,
    /// More networking baseline, less EBS baseline.
    #[serde(rename = "vpc-1")]
    Vpc1,
    /// More EBS baseline, less networking baseline.
    #[serde(rename = "ebs-1")]
    Ebs1,
}

impl BandwidthWeighting {
    /// Whether this is the instance type's standard split, which serializes as absent.
    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Default)
    }
}

/// Instance configuration
#[derive(Serialize, Deserialize, Clone)]
pub struct InstanceConfig {
    /// Name of the instance.
    ///
    /// Must be unique ignoring case, must not be `monitoring`, and must match `[A-Za-z0-9_-]+`.
    pub name: String,

    /// AWS region where the instance is deployed
    pub region: String,

    /// Optional group whose instances in the same region must launch in the same availability zone.
    ///
    /// The same group name may be reused in different regions, but each region is resolved
    /// independently and the group will not span regions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone_group: Option<String>,

    /// Instance type (e.g., `t4g.small` for ARM64, `t3.small` for x86_64)
    pub instance_type: String,

    /// Storage size in GB
    pub storage_size: i32,

    /// Storage class (e.g., "gp2")
    pub storage_class: String,

    /// Provisioned IOPS for volumes that support it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_iops: Option<i32>,

    /// Provisioned throughput in MiB/s for volumes that support it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_throughput: Option<i32>,

    /// Split of the instance's bandwidth between networking and EBS
    #[serde(default, skip_serializing_if = "BandwidthWeighting::is_default")]
    pub bandwidth_weighting: BandwidthWeighting,

    /// Path to the binary to deploy
    pub binary: String,

    /// Path to the binary configuration file
    pub config: String,

    /// Whether to enable profiling
    pub profiling: bool,
}

/// Monitoring configuration
#[derive(Serialize, Deserialize, Clone)]
pub struct MonitoringConfig {
    /// Instance type (e.g., `t4g.small` for ARM64, `t3.small` for x86_64)
    pub instance_type: String,

    /// Storage size in GB
    pub storage_size: i32,

    /// Storage class (e.g., "gp2")
    pub storage_class: String,

    /// Provisioned IOPS for volumes that support it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_iops: Option<i32>,

    /// Provisioned throughput in MiB/s for volumes that support it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_throughput: Option<i32>,

    /// Split of the instance's bandwidth between networking and EBS
    #[serde(default, skip_serializing_if = "BandwidthWeighting::is_default")]
    pub bandwidth_weighting: BandwidthWeighting,

    /// Path to a custom dashboard file that is automatically
    /// uploaded to grafana
    pub dashboard: String,
}

/// Deployer configuration
#[derive(Serialize, Deserialize, Clone)]
pub struct Config {
    /// Unique tag for the deployment.
    ///
    /// Must match `[A-Za-z0-9_-]+`.
    pub tag: String,

    /// Monitoring instance configuration
    pub monitoring: MonitoringConfig,

    /// Instance configurations
    pub instances: Vec<InstanceConfig>,

    /// Ports open on all instances
    pub ports: Vec<PortConfig>,

    /// Name of an existing IAM instance profile to launch every instance with.
    ///
    /// When set, instances download artifacts from the deployer's S3 bucket with the credentials
    /// of the profile's role (read from IMDSv2) and the deployer pre-signs no URLs. When unset,
    /// `create` uses the `COMMONWARE_DEPLOYER_INSTANCE_PROFILE` environment variable if it is set
    /// and non-empty (Dale machines set it), and otherwise launches instances without an IAM role
    /// that download through URLs pre-signed by the deployer. The name must match
    /// `[A-Za-z0-9+=,.@_-]{1,128}`.
    ///
    /// Only `create` reads this field: it records the profile it used in the deployment's
    /// metadata, which `update` and `profile` follow instead (warning when this field names a
    /// different profile). See the module documentation's Instance Downloads section for the IAM
    /// permissions this mode requires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_profile: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::{BandwidthWeighting, Config};

    #[test]
    fn bandwidth_weighting_uses_aws_names_and_defaults_when_absent() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Holder {
            #[serde(default, skip_serializing_if = "BandwidthWeighting::is_default")]
            bandwidth_weighting: BandwidthWeighting,
        }

        // Configs use the AWS identifiers so they read the same as the console and CLI.
        let parsed: Holder = serde_yaml::from_str("bandwidth_weighting: vpc-1\n").unwrap();
        assert_eq!(parsed.bandwidth_weighting, BandwidthWeighting::Vpc1);
        let parsed: Holder = serde_yaml::from_str("bandwidth_weighting: ebs-1\n").unwrap();
        assert_eq!(parsed.bandwidth_weighting, BandwidthWeighting::Ebs1);
        assert!(serde_yaml::from_str::<Holder>("bandwidth_weighting: Vpc1\n").is_err());

        // Existing configs omit the field and keep the instance type's standard split.
        let parsed: Holder = serde_yaml::from_str("{}\n").unwrap();
        assert_eq!(parsed.bandwidth_weighting, BandwidthWeighting::Default);

        // Writing a config back omits the standard split, so round trips do not add the field.
        let holder = Holder {
            bandwidth_weighting: BandwidthWeighting::Default,
        };
        assert_eq!(serde_yaml::to_string(&holder).unwrap().trim(), "{}");
    }

    #[test]
    fn instance_profile_is_optional() {
        const CONFIG: &str = r#"
tag: tag
monitoring:
  instance_type: t4g.small
  storage_size: 10
  storage_class: gp3
  dashboard: dashboard.json
instances: []
ports: []
"#;

        // Existing configs omit the field, and writing them back does not add it.
        let config: Config = serde_yaml::from_str(CONFIG).unwrap();
        assert_eq!(config.instance_profile, None);
        assert!(
            !serde_yaml::to_string(&config)
                .unwrap()
                .contains("instance_profile")
        );

        let config: Config =
            serde_yaml::from_str(&format!("{CONFIG}instance_profile: deployer-instance\n"))
                .unwrap();
        assert_eq!(
            config.instance_profile.as_deref(),
            Some("deployer-instance")
        );
    }
}
