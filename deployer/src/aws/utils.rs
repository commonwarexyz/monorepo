//! Utility functions for interacting with EC2 instances

use crate::aws::Error;
use std::{net::IpAddr, path::Path, process::Stdio};
use tokio::{
    fs::File,
    io::AsyncWriteExt,
    process::Command,
    time::{Duration, sleep},
};
use tracing::{info, warn};

/// Maximum number of SSH connection attempts before failing
pub const MAX_SSH_ATTEMPTS: usize = 30;

/// Maximum number of polling attempts for service status
pub const MAX_POLL_ATTEMPTS: usize = 30;

/// Interval between retries
pub const RETRY_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum attempts the AWS SDK makes per EC2 or S3 request.
///
/// With [SDK_INITIAL_BACKOFF] doubling up to [SDK_MAX_BACKOFF], this retries throttled or failing
/// requests for over two hours.
pub const MAX_SDK_ATTEMPTS: u32 = 256;

/// Backoff before the first AWS SDK retry (doubles on each subsequent retry)
pub const SDK_INITIAL_BACKOFF: Duration = Duration::from_millis(500);

/// Upper bound on the backoff between AWS SDK retries
pub const SDK_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// Protocol for deployer ingress
pub const DEPLOYER_PROTOCOL: &str = "tcp";

/// Minimum port for deployer ingress
pub const DEPLOYER_MIN_PORT: i32 = 0;

/// Maximum port for deployer ingress
pub const DEPLOYER_MAX_PORT: i32 = 65535;

fn scp_host(ip: &str) -> String {
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(ip)) => format!("[{ip}]"),
        _ => ip.to_string(),
    }
}

fn ssh_target(ip: &str) -> String {
    format!("ubuntu@{ip}")
}

fn scp_target(ip: &str, remote_path: &str) -> String {
    format!("ubuntu@{}:{remote_path}", scp_host(ip))
}

const fn ssh_attach_code_ok(code: Option<i32>) -> bool {
    matches!(code, Some(0 | 130))
}

/// Fetch the current machine's public IPv4 address
///
/// The request bypasses any HTTP proxy configured in the environment (`HTTPS_PROXY` and friends):
/// security groups admit this address for SSH, which leaves the machine directly, so the lookup
/// must see the machine's own address rather than the proxy's.
pub async fn get_public_ip() -> Result<String, Error> {
    let client = reqwest::Client::builder().no_proxy().build()?;
    // icanhazip.com is maintained by Cloudflare as of 6/6/2021 (https://major.io/p/a-new-future-for-icanhazip/)
    let result = client
        .get("https://ipv4.icanhazip.com")
        .send()
        .await?
        .text()
        .await?
        .trim()
        .to_string();
    Ok(result)
}

/// Executes a command on a remote instance via SSH with retries
pub async fn ssh_execute(key_file: &str, ip: &str, command: &str) -> Result<(), Error> {
    for _ in 0..MAX_SSH_ATTEMPTS {
        let output = Command::new("ssh")
            .arg("-i")
            .arg(key_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("ServerAliveInterval=600")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg(ssh_target(ip))
            .arg(command)
            .output()
            .await?;
        if output.status.success() {
            return Ok(());
        }
        warn!(ip, stderr = ?String::from_utf8_lossy(&output.stderr), stdout = ?String::from_utf8_lossy(&output.stdout), "SSH command failed");
        sleep(RETRY_INTERVAL).await;
    }
    Err(Error::SshFailed)
}

/// Opens an interactive SSH session to a remote instance
pub async fn ssh_attach(key_file: &str, ip: &str) -> Result<(), Error> {
    let status = Command::new("ssh")
        .arg("-i")
        .arg(key_file)
        .arg("-o")
        .arg("IdentitiesOnly=yes")
        .arg("-o")
        .arg("ServerAliveInterval=600")
        .arg("-o")
        .arg("StrictHostKeyChecking=no")
        .arg(ssh_target(ip))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .await?;
    if ssh_attach_code_ok(status.code()) {
        return Ok(());
    }
    Err(Error::SshFailed)
}

/// Polls the status of a systemd service on a remote instance until active
pub async fn poll_service_active(key_file: &str, ip: &str, service: &str) -> Result<(), Error> {
    for _ in 0..MAX_POLL_ATTEMPTS {
        let output = Command::new("ssh")
            .arg("-i")
            .arg(key_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("ServerAliveInterval=600")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg(ssh_target(ip))
            .arg(format!("systemctl is-active {service}"))
            .output()
            .await?;
        let parsed = String::from_utf8_lossy(&output.stdout);
        let parsed = parsed.trim();
        if parsed == "active" {
            return Ok(());
        }
        if service == "binary" && parsed == "failed" {
            warn!(service, "service failed to start (check logs and update)");
            return Ok(());
        }
        warn!(status = parsed, service, "service not yet active");
        sleep(RETRY_INTERVAL).await;
    }
    Err(Error::ServiceTimeout(ip.to_string(), service.to_string()))
}

/// Polls the status of a systemd service on a remote instance until it becomes inactive
pub async fn poll_service_inactive(key_file: &str, ip: &str, service: &str) -> Result<(), Error> {
    for _ in 0..MAX_POLL_ATTEMPTS {
        let output = Command::new("ssh")
            .arg("-i")
            .arg(key_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("ServerAliveInterval=600")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg(ssh_target(ip))
            .arg(format!("systemctl is-active {service}"))
            .output()
            .await?;
        let parsed = String::from_utf8_lossy(&output.stdout);
        let parsed = parsed.trim();
        if parsed == "inactive" {
            return Ok(());
        }
        if service == "binary" && parsed == "failed" {
            warn!(service, "service was never active");
            return Ok(());
        }
        warn!(status = parsed, service, "service not yet inactive");
        sleep(RETRY_INTERVAL).await;
    }
    Err(Error::ServiceTimeout(ip.to_string(), service.to_string()))
}

/// Downloads a file from a remote instance via SCP with retries
pub async fn scp_download(
    key_file: &str,
    ip: &str,
    remote_path: &str,
    local_path: &str,
) -> Result<(), Error> {
    for _ in 0..MAX_SSH_ATTEMPTS {
        let output = Command::new("scp")
            .arg("-i")
            .arg(key_file)
            .arg("-o")
            .arg("IdentitiesOnly=yes")
            .arg("-o")
            .arg("ServerAliveInterval=600")
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg(scp_target(ip, remote_path))
            .arg(local_path)
            .output()
            .await?;
        if output.status.success() {
            return Ok(());
        }
        warn!(error = ?String::from_utf8_lossy(&output.stderr), "SCP failed");
        sleep(RETRY_INTERVAL).await;
    }
    Err(Error::SshFailed)
}

/// Converts an IP address to a CIDR block
pub fn exact_cidr(ip: &str) -> String {
    format!("{ip}/32")
}

/// Maximum number of download attempts before failing
pub const MAX_DOWNLOAD_ATTEMPTS: usize = 10;

/// Downloads a file from a URL to a local path with retries
pub async fn download_file(url: &str, dest: &Path) -> Result<(), Error> {
    for attempt in 1..=MAX_DOWNLOAD_ATTEMPTS {
        match download_file_once(url, dest).await {
            Ok(()) => {
                info!(url = url, dest = ?dest, "downloaded file");
                return Ok(());
            }
            Err(e) => {
                warn!(
                    url = url,
                    attempt = attempt,
                    error = ?e,
                    "download attempt failed"
                );
                if attempt < MAX_DOWNLOAD_ATTEMPTS {
                    sleep(RETRY_INTERVAL).await;
                }
            }
        }
    }
    Err(Error::DownloadFailed(url.to_string()))
}

async fn download_file_once(url: &str, dest: &Path) -> Result<(), Error> {
    let response = reqwest::get(url).await?;
    if !response.status().is_success() {
        return Err(Error::DownloadFailed(format!(
            "HTTP {}: {}",
            response.status(),
            url
        )));
    }

    let bytes = response.bytes().await?;

    // Create parent directory if it doesn't exist
    if let Some(parent) = dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }

    let mut file = File::create(dest).await?;
    file.write_all(&bytes).await?;
    file.flush().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{scp_target, ssh_attach_code_ok, ssh_target};
    use crate::aws::Error;

    #[test]
    fn test_ssh_target_ipv4() {
        assert_eq!(ssh_target("1.2.3.4"), "ubuntu@1.2.3.4");
    }

    #[test]
    fn test_ssh_target_ipv6() {
        assert_eq!(ssh_target("2001:db8::1"), "ubuntu@2001:db8::1");
    }

    #[test]
    fn test_scp_target_ipv6() {
        assert_eq!(
            scp_target("2001:db8::1", "/tmp/profile.json"),
            "ubuntu@[2001:db8::1]:/tmp/profile.json"
        );
    }

    #[test]
    fn test_ssh_attach_code_ok() {
        assert!(ssh_attach_code_ok(Some(0)));
        assert!(ssh_attach_code_ok(Some(130)));
        assert!(!ssh_attach_code_ok(Some(1)));
        assert!(!ssh_attach_code_ok(Some(255)));
        assert!(!ssh_attach_code_ok(None));
    }

    #[test]
    fn ssh_failed_message_hints_aws_authorize() {
        let message = Error::SshFailed.to_string();
        assert!(message.contains("SSH failed"), "{message}");
        assert!(message.contains("aws authorize"), "{message}");
    }
}
