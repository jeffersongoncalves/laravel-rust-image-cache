![Laravel Rust Image Cache](banners/laravel-rust-image-cache.png)

# Laravel Rust Image Cache

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-image-cache?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-image-cache/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-image-cache/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-image-cache/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-image-cache?style=flat-square)](LICENSE.md)

Re-serve a third-party image (an `og:image`, a README image, an avatar) from your own [Laravel for Rust](https://laravel.com/rust) origin without the usual traps:

- **SSRF-safe fetch.** It goes through [laravel-rust-ssrf-guard](https://github.com/jeffersongoncalves/laravel-rust-ssrf-guard): public IPs only, DNS pinned for each hop, every redirect checked again, and the size capped while the body streams.
- **Images only.** Anything that isn't `image/*` is refused, so an upstream can't turn your origin into a stored-XSS host.
- **Content-addressed storage on a disk.** The body is stored once at `<prefix>/blobs/<sha256>`. Each key is a tiny JSON pointer at `<prefix>/<key>`.
- **TTL freshness plus a negative cache.** A dead upstream isn't hit on every request.

Rust port of [jeffersongoncalves/laravel-image-cache](https://github.com/jeffersongoncalves/laravel-image-cache).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-image-cache = { git = "https://github.com/jeffersongoncalves/laravel-rust-image-cache" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_image_cache::ImageCacheServiceProvider);
    })
```

## Configuration

| Env | Default | Meaning |
|---|---|---|
| `IMAGE_CACHE_TIMEOUT` | `8` | Seconds per hop |
| `IMAGE_CACHE_MAX_REDIRECTS` | `3` | Every hop is re-checked by the SSRF guard |
| `IMAGE_CACHE_FAILURE_TTL` | `3600` | Seconds a transient failure (timeout, 5xx, 403, 429...) is remembered. A longer `Retry-After` on a 429/503 wins, capped at the permanent TTL. `0` = retry every time and ignore `Retry-After` |
| `IMAGE_CACHE_PERMANENT_FAILURE_TTL` | `604800` | Seconds a 404, 410, non-image or oversized response is remembered (`0` = retry every time) |
| `IMAGE_CACHE_MAX_BYTES` | `10485760` | Largest image stored (`0` = no limit) |
| `SSRF_GUARD_ALLOW_PRIVATE` | `false` | Local development only |

`ImageCache::with_config(ImageCacheConfig { .. })` overrides the env for one cache.

## Usage

```rust
use laravel_rust_image_cache::ImageCache;
use std::time::Duration;

let cache = ImageCache::new("public", "og-images").ttl(Duration::from_secs(86400));

// Fetch unless the stored copy is still fresh.
if let Err(error) = cache.warm("project-42", &untrusted_url).await {
    tracing::warn!(%error, "og image not refreshed"); // the stale copy, if any, stays
}

// Serve it, or a 1x1 transparent GIF.
let response = cache.response("project-42").await?.unwrap_or_else(ImageCache::placeholder);
```

The cache doesn't decide which URL belongs to a key or which hosts are allowed. Those are your app's choices. It guards where the URL you chose actually resolves to.

Other methods:

- `get(key)` returns `Option<Image { body, content_type }>`.
- `is_fresh(key)` and `recently_failed(key)` report the key's state.
- `blob_path(key)` returns the blob's disk path. `url(key)` returns its public URL when the disk has URLs, so you can redirect to a bucket or CDN instead of streaming the bytes yourself.
- `prune()` deletes blobs that no key points at, keeping any younger than an hour so an in-flight `warm` is never raced. It scans the whole prefix, so run it on a schedule (for example daily with `app.schedule().call(..)`), not on every request.

## Errors

The PHP `warm()` returns `false` and logs a warning. Here `warm` returns `Err(ImageCacheError)` instead, and still never deletes an existing copy:

- `RecentlyFailed { until }`: inside the negative-cache window.
- `Blocked`: the URL isn't allowed or resolves to non-public addresses. Nothing is remembered.
- `Fetch`: transport failure, a blocked redirect, too many redirects, or an oversized body.
- `Status(u16)`: the upstream answered with a non-2xx status.
- `NotImage(content_type)`: the response wasn't an image.
- `Storage`: the disk failed.

## Differences from the PHP package

- Freshness is read from the disk (the pointer's modification time). The PHP package also kept that state in the Laravel cache to save round trips on S3/R2; there is no `IMAGE_CACHE_STORE` here.
- The legacy `<key>` + `<key>.type` layout isn't read.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
