//! SSRF-safe fetch-and-persist cache for remote images on a Laravel for Rust disk.
//!
//! `warm(key, url)` fetches the image through [`laravel_rust_ssrf_guard`] (public IPs only, DNS
//! pinned per hop, every redirect re-checked, size capped while streaming), refuses anything that
//! isn't `image/*`, and stores it content-addressed: the body once under `<prefix>/blobs/<sha256>`,
//! a tiny JSON pointer under `<prefix>/<key>`. Failed fetches leave a `<key>.failed` marker so a
//! dead upstream isn't hit on every request.

use std::collections::HashSet;
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use laravel::axum::body::Body;
use laravel::axum::http::{HeaderValue, header};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::Response;
use laravel::storage::{Bytes, Disk, NotFound, TooLarge};
use laravel::stream::StreamExt;
use laravel_rust_ssrf_guard::{SafeResponse, SsrfError, SsrfGuard, SsrfGuardConfig};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Package config, read from `IMAGE_CACHE_*` env vars.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageCacheConfig {
    /// `IMAGE_CACHE_TIMEOUT` (seconds per hop), default 8.
    pub timeout: Duration,
    /// `IMAGE_CACHE_MAX_REDIRECTS`, default 3.
    pub max_redirects: usize,
    /// `IMAGE_CACHE_FAILURE_TTL` (seconds) for transient failures (timeout, 5xx, 403, 429...),
    /// default 3600. 0 = retry every time, and ignore `Retry-After`.
    pub failure_ttl: u64,
    /// `IMAGE_CACHE_PERMANENT_FAILURE_TTL` (seconds) for 404, 410, non-image or oversized,
    /// default 7 days. 0 = retry every time.
    pub permanent_failure_ttl: u64,
    /// `IMAGE_CACHE_MAX_BYTES`, default 10 MiB, 0 = no limit.
    pub max_bytes: usize,
    /// `SSRF_GUARD_ALLOW_PRIVATE` (local development only), default false.
    pub allow_private: bool,
}

impl Default for ImageCacheConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(8),
            max_redirects: 3,
            failure_ttl: 3600,
            permanent_failure_ttl: 7 * 86400,
            max_bytes: 10 * 1024 * 1024,
            allow_private: false,
        }
    }
}

/// Why `warm` didn't store an image. Any existing (stale) copy stays in place.
#[derive(Debug)]
pub enum ImageCacheError {
    /// An earlier fetch failed and its negative-cache window (unix seconds) hasn't run out.
    RecentlyFailed { until: u64 },
    /// The URL is not allowed or doesn't resolve to public addresses only. No marker is written.
    Blocked(SsrfError),
    /// Transport failure, blocked redirect, too many redirects or an oversized body.
    Fetch(SsrfError),
    /// The upstream answered with a non-2xx status.
    Status(u16),
    /// The upstream answered with a `Content-Type` that isn't `image/*`.
    NotImage(String),
    /// The disk failed.
    Storage(laravel::Error),
}

impl fmt::Display for ImageCacheError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecentlyFailed { until } => {
                write!(f, "image fetch failed recently, retrying after {until}")
            }
            Self::Blocked(error) | Self::Fetch(error) => error.fmt(f),
            Self::Status(status) => write!(f, "image fetch failed with status {status}"),
            Self::NotImage(kind) => write!(f, "upstream is not an image: {kind:?}"),
            Self::Storage(error) => write!(f, "image cache storage failed: {error}"),
        }
    }
}

impl std::error::Error for ImageCacheError {}

impl From<laravel::Error> for ImageCacheError {
    fn from(error: laravel::Error) -> Self {
        Self::Storage(error)
    }
}

/// A cached image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    pub body: Bytes,
    pub content_type: String,
}

#[derive(Serialize, Deserialize)]
struct Pointer {
    blob: String,
    #[serde(rename = "type")]
    content_type: String,
}

/// A 1x1 transparent GIF.
const PLACEHOLDER: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x21\xf9\x04\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x01\x44\x00\x3b";

/// One cache: a disk, a path prefix and a freshness TTL. Build one per use site.
#[derive(Debug, Clone)]
pub struct ImageCache {
    disk: String,
    prefix: String,
    ttl: u64,
    config: Option<ImageCacheConfig>,
}

impl ImageCache {
    /// Cache on the named disk under `prefix`, fresh for 24 hours.
    pub fn new(disk: impl Into<String>, prefix: impl Into<String>) -> Self {
        Self {
            disk: disk.into(),
            prefix: prefix.into(),
            ttl: 86400,
            config: None,
        }
    }

    /// How long a stored image stays fresh.
    #[must_use]
    pub fn ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl.as_secs();
        self
    }

    /// Use this config instead of the one [`ImageCacheServiceProvider`] read from the env.
    #[must_use]
    pub fn with_config(mut self, config: ImageCacheConfig) -> Self {
        self.config = Some(config);
        self
    }

    fn config(&self) -> ImageCacheConfig {
        self.config.clone().unwrap_or_else(|| {
            laravel::config::config()
                .get::<ImageCacheConfig>()
                .cloned()
                .unwrap_or_default()
        })
    }

    fn disk(&self) -> laravel::Result<Disk> {
        laravel::storage::disk(&self.disk)
    }

    /// The disk path a key is stored under.
    pub fn path(&self, key: &str) -> String {
        format!("{}/{key}", self.prefix.trim_end_matches('/'))
    }

    fn blob(&self, hash: &str) -> String {
        self.path(&format!("blobs/{hash}"))
    }

    /// Whether the key is stored and not older than the TTL.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn is_fresh(&self, key: &str) -> laravel::Result<bool> {
        let modified = modified(&self.disk()?, &self.path(key)).await?;
        Ok(modified > 0 && modified + self.ttl >= now())
    }

    /// Fetch and store the image unless the stored copy is still fresh (then a no-op).
    ///
    /// # Errors
    /// See [`ImageCacheError`]. A failure never touches an existing copy, so callers can still
    /// serve it: yesterday's image beats an error.
    pub async fn warm(&self, key: &str, url: &str) -> Result<(), ImageCacheError> {
        let config = self.config();
        let disk = self.disk()?;
        let path = self.path(key);
        let modified = modified(&disk, &path).await?;
        if modified > 0 && modified + self.ttl >= now() {
            return Ok(());
        }
        let failed_until = failed_until(&disk, &path, &config).await?;
        if failed_until > now() {
            return Err(ImageCacheError::RecentlyFailed {
                until: failed_until,
            });
        }

        let guard = SsrfGuard::new(SsrfGuardConfig {
            timeout: config.timeout,
            max_redirects: config.max_redirects,
            allow_private: config.allow_private,
            max_response_size: config.max_bytes,
            ..SsrfGuardConfig::default()
        });
        let image = match check(guard.get(url).await, &config) {
            Ok(image) => image,
            Err((error, ttl)) => {
                if ttl > 0 {
                    disk.put(&format!("{path}.failed"), format!("until:{}", now() + ttl))
                        .await?;
                }
                return Err(error);
            }
        };

        // Content-addressed: the same image behind several URLs is stored once.
        let hash = hex::encode(Sha256::digest(&image.body));
        disk.put(&self.blob(&hash), image.body).await?;
        let pointer = Pointer {
            blob: hash,
            content_type: image.content_type,
        };
        disk.put(
            &path,
            serde_json::to_string(&pointer).map_err(laravel::Error::from)?,
        )
        .await?;
        if failed_until > 0 {
            disk.delete(&format!("{path}.failed")).await?;
        }
        Ok(())
    }

    /// Whether the key's last fetch failed and its negative-cache window hasn't run out.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn recently_failed(&self, key: &str) -> laravel::Result<bool> {
        Ok(failed_until(&self.disk()?, &self.path(key), &self.config()).await? > now())
    }

    /// The stored image, or `None` when the key was never warmed. A pointer whose blob is gone
    /// is deleted, so the next `warm` fetches again.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn get(&self, key: &str) -> laravel::Result<Option<Image>> {
        let disk = self.disk()?;
        let Some(pointer) = read_pointer(&disk, &self.path(key)).await? else {
            return Ok(None);
        };
        match read(&disk, &self.blob(&pointer.blob), u64::MAX).await? {
            Some(body) => Ok(Some(Image {
                body,
                content_type: pointer.content_type,
            })),
            None => {
                disk.delete(&self.path(key)).await?;
                Ok(None)
            }
        }
    }

    /// The disk path of the key's blob (`<prefix>/blobs/<sha256>`), without reading the blob.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn blob_path(&self, key: &str) -> laravel::Result<Option<String>> {
        let pointer = read_pointer(&self.disk()?, &self.path(key)).await?;
        Ok(pointer.map(|p| self.blob(&p.blob)))
    }

    /// Public URL of the key's blob, `None` when not warmed or the disk has no URLs, so apps
    /// can redirect to a bucket/CDN instead of streaming the bytes.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn url(&self, key: &str) -> laravel::Result<Option<String>> {
        let Some(blob) = self.blob_path(key).await? else {
            return Ok(None);
        };
        Ok(self.disk()?.url(&blob).await.ok())
    }

    /// The stored image as a `200` response with its type and `nosniff`, `None` when not warmed.
    ///
    /// # Errors
    /// When the disk can't be read.
    pub async fn response(&self, key: &str) -> laravel::Result<Option<Response>> {
        Ok(self
            .get(key)
            .await?
            .map(|image| image_response(image.body, &image.content_type)))
    }

    /// A 1x1 transparent GIF, for an `<img>` you'd rather not answer with a 404.
    pub fn placeholder() -> Response {
        image_response(Bytes::from_static(PLACEHOLDER), "image/gif")
    }

    /// Delete blobs no key points at, older than an hour (so an in-flight `warm` isn't raced).
    /// Scans the whole prefix: schedule it, don't call it per request.
    ///
    /// # Errors
    /// When the disk can't be read or written.
    pub async fn prune(&self) -> laravel::Result<usize> {
        self.prune_older_than(Duration::from_secs(3600)).await
    }

    /// [`prune`](Self::prune) with a custom minimum age.
    ///
    /// # Errors
    /// When the disk can't be read or written.
    pub async fn prune_older_than(&self, age: Duration) -> laravel::Result<usize> {
        let disk = self.disk()?;
        let blob_dir = self.path("blobs");
        let mut referenced = HashSet::new();
        let mut files = disk.all_files(self.prefix.trim_end_matches('/'));
        while let Some(file) = files.next().await {
            let file = file?;
            if !file.starts_with(&format!("{blob_dir}/"))
                && !file.ends_with(".failed")
                && let Some(pointer) = read_pointer(&disk, &file).await?
            {
                referenced.insert(pointer.blob);
            }
        }

        let mut deleted = 0;
        let mut blobs = disk.files(&blob_dir);
        while let Some(blob) = blobs.next().await {
            let blob = blob?;
            let name = blob.rsplit('/').next().unwrap_or_default();
            if !referenced.contains(name) && modified(&disk, &blob).await? + age.as_secs() <= now()
            {
                disk.delete(&blob).await?;
                deleted += 1;
            }
        }
        Ok(deleted)
    }
}

/// The image, or the error plus how many seconds to negative-cache it (0 = no marker).
fn check(
    result: Result<SafeResponse, SsrfError>,
    config: &ImageCacheConfig,
) -> Result<Image, (ImageCacheError, u64)> {
    let response = match result {
        Ok(response) => response,
        Err(error @ SsrfError::BlockedHost(_)) => return Err((ImageCacheError::Blocked(error), 0)),
        Err(error @ SsrfError::ResponseTooLarge { .. }) => {
            return Err((ImageCacheError::Fetch(error), config.permanent_failure_ttl));
        }
        Err(error) => return Err((ImageCacheError::Fetch(error), config.failure_ttl)),
    };
    let header = |name: &str| {
        response
            .headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    };
    let status = response.status.as_u16();
    if !response.status.is_success() {
        let ttl = match status {
            404 | 410 => config.permanent_failure_ttl,
            429 | 503 => retry_after_ttl(&header("retry-after"), config),
            _ => config.failure_ttl,
        };
        return Err((ImageCacheError::Status(status), ttl));
    }
    // Usually proxied verbatim from our origin: text/html here would be stored XSS.
    let content_type = header("content-type");
    if !content_type.starts_with("image/") {
        return Err((
            ImageCacheError::NotImage(content_type),
            config.permanent_failure_ttl,
        ));
    }
    Ok(Image {
        body: response.body,
        content_type,
    })
}

/// `failure_ttl`, raised to the upstream's `Retry-After` (seconds or HTTP date), capped at
/// `permanent_failure_ttl` so a hostile header can't park a key forever.
fn retry_after_ttl(header: &str, config: &ImageCacheConfig) -> u64 {
    let ttl = config.failure_ttl;
    if ttl == 0 || header.is_empty() {
        return ttl;
    }
    let retry_after = if header.bytes().all(|b| b.is_ascii_digit()) {
        header.parse().unwrap_or(0)
    } else {
        httpdate::parse_http_date(header)
            .ok()
            .and_then(|at| at.duration_since(SystemTime::now()).ok())
            .map_or(0, |d| d.as_secs())
    };
    ttl.max(retry_after.min(ttl.max(config.permanent_failure_ttl)))
}

fn image_response(body: Bytes, content_type: &str) -> Response {
    let mut response = laravel::axum::http::Response::new(Body::from(body));
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    Response::from_http(response)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Unix seconds, 0 when missing (or the disk doesn't report it).
async fn modified(disk: &Disk, path: &str) -> laravel::Result<u64> {
    match disk.last_modified(path).await {
        Ok(at) => Ok(at
            .and_then(|at| at.duration_since(UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs())),
        Err(error) if error.is::<NotFound>() => Ok(0),
        Err(error) => Err(error),
    }
}

/// One read, `None` when missing or over `limit`.
async fn read(disk: &Disk, path: &str, limit: u64) -> laravel::Result<Option<Bytes>> {
    match disk.get_with_limit(path, limit).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.is::<NotFound>() || error.is::<TooLarge>() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Pointers are tiny JSON; a bigger file or anything else isn't one.
async fn read_pointer(disk: &Disk, path: &str) -> laravel::Result<Option<Pointer>> {
    let Some(bytes) = read(disk, path, 512).await? else {
        return Ok(None);
    };
    Ok(serde_json::from_slice::<Pointer>(&bytes).ok().filter(|p| {
        p.blob.len() == 64
            && p.blob
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }))
}

async fn failed_until(disk: &Disk, path: &str, config: &ImageCacheConfig) -> laravel::Result<u64> {
    if config.failure_ttl == 0 && config.permanent_failure_ttl == 0 {
        return Ok(0);
    }
    let marker = read(disk, &format!("{path}.failed"), 64).await?;
    Ok(marker
        .and_then(|m| {
            std::str::from_utf8(&m)
                .ok()?
                .strip_prefix("until:")?
                .parse()
                .ok()
        })
        .unwrap_or(0))
}

/// Reads `IMAGE_CACHE_*` (and `SSRF_GUARD_ALLOW_PRIVATE`) into [`ImageCacheConfig`].
pub struct ImageCacheServiceProvider;

impl ServiceProvider for ImageCacheServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let defaults = ImageCacheConfig::default();
        config.set(ImageCacheConfig {
            timeout: env
                .get::<u64>("IMAGE_CACHE_TIMEOUT")
                .map_or(defaults.timeout, Duration::from_secs),
            max_redirects: env
                .get("IMAGE_CACHE_MAX_REDIRECTS")
                .unwrap_or(defaults.max_redirects),
            failure_ttl: env
                .get("IMAGE_CACHE_FAILURE_TTL")
                .unwrap_or(defaults.failure_ttl),
            permanent_failure_ttl: env
                .get("IMAGE_CACHE_PERMANENT_FAILURE_TTL")
                .unwrap_or(defaults.permanent_failure_ttl),
            max_bytes: env
                .get("IMAGE_CACHE_MAX_BYTES")
                .unwrap_or(defaults.max_bytes),
            allow_private: env
                .get("SSRF_GUARD_ALLOW_PRIVATE")
                .unwrap_or(defaults.allow_private),
        });
    }

    fn register(&self, _app: &mut Registrar) {}
}
