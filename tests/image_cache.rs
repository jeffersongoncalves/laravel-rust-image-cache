use std::time::Duration;

use laravel::config::Env;
use laravel::testing::prelude::*;
use laravel_rust_image_cache::{
    ImageCache, ImageCacheConfig, ImageCacheError, ImageCacheServiceProvider,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A tiny HTTP server on 127.0.0.1 (allowed through `SSRF_GUARD_ALLOW_PRIVATE`).
async fn upstream() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let image = format!("{base}/a.png");
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let image = image.clone();
            tokio::spawn(async move {
                let mut buf = vec![0; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let path = request.split_whitespace().nth(1).unwrap_or("/");
                let (status, headers, body) = match path {
                    "/a.png" => (
                        "200 OK",
                        "Content-Type: image/png\r\n".to_owned(),
                        "PNGDATA",
                    ),
                    "/page" => (
                        "200 OK",
                        "Content-Type: text/html\r\n".to_owned(),
                        "alert(1)",
                    ),
                    "/missing" => ("404 Not Found", String::new(), ""),
                    "/busy" => (
                        "429 Too Many Requests",
                        "Retry-After: 7200\r\n".to_owned(),
                        "",
                    ),
                    "/redirect" => ("302 Found", format!("Location: {image}\r\n"), ""),
                    _ => ("500 Internal Server Error", String::new(), ""),
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    base
}

fn app() -> Application {
    Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            ("SSRF_GUARD_ALLOW_PRIVATE", "true"),
            ("IMAGE_CACHE_FAILURE_TTL", "60"),
        ]))
        .with_providers(|providers| {
            providers.add(ImageCacheServiceProvider);
        })
        .create()
}

#[tokio::test]
async fn warms_serves_and_dedupes() -> laravel::Result<()> {
    let base = upstream().await;
    app()
        .scope(async || {
            let disk = laravel::storage::fake("local")?;
            let cache = ImageCache::new("local", "og-images/");
            assert!(!cache.is_fresh("one").await?);
            assert_eq!(cache.get("one").await?, None);

            cache.warm("one", &format!("{base}/a.png")).await.unwrap();
            assert!(cache.is_fresh("one").await?);
            let image = cache.get("one").await?.expect("warmed");
            assert_eq!(&image.body[..], b"PNGDATA");
            assert_eq!(image.content_type, "image/png");

            // Fresh: no refetch even for a URL that would now fail.
            cache.warm("one", &format!("{base}/missing")).await.unwrap();

            // Same bytes through a redirect: one blob, two pointers.
            cache
                .warm("two", &format!("{base}/redirect"))
                .await
                .unwrap();
            let blob = cache.blob_path("one").await?.expect("pointer");
            assert!(blob.starts_with("og-images/blobs/"), "{blob}");
            assert_eq!(cache.blob_path("two").await?, Some(blob.clone()));
            disk.assert_contents(&blob, "PNGDATA").await;

            let response = cache.response("one").await?.expect("warmed").into_http();
            assert_eq!(response.status(), 200);
            assert_eq!(response.headers()["content-type"], "image/png");
            assert_eq!(response.headers()["x-content-type-options"], "nosniff");
            let placeholder = ImageCache::placeholder().into_http();
            assert_eq!(placeholder.headers()["content-type"], "image/gif");

            // Orphan blobs go, referenced ones stay.
            let orphan = format!("og-images/blobs/{}", "a".repeat(64));
            disk.put(&orphan, "old").await?;
            assert_eq!(cache.prune().await?, 0, "younger than an hour");
            assert_eq!(cache.prune_older_than(Duration::ZERO).await?, 1);
            disk.assert_missing(&orphan).await;
            disk.assert_exists(&blob).await;

            // A pointer whose blob vanished is dropped, so the next warm refetches.
            disk.delete(&blob).await?;
            assert_eq!(cache.get("one").await?, None);
            disk.assert_missing("og-images/one").await;
            Ok::<(), laravel::Error>(())
        })
        .await
}

#[tokio::test]
async fn failures_are_negative_cached_and_private_hosts_blocked() -> laravel::Result<()> {
    let base = upstream().await;
    app()
        .scope(async || {
            let disk = laravel::storage::fake("local")?;
            let cache = ImageCache::new("local", "img");

            let error = cache
                .warm("page", &format!("{base}/page"))
                .await
                .unwrap_err();
            assert!(
                matches!(&error, ImageCacheError::NotImage(t) if t == "text/html"),
                "{error}"
            );
            assert!(cache.recently_failed("page").await?);
            let error = cache
                .warm("page", &format!("{base}/a.png"))
                .await
                .unwrap_err();
            assert!(
                matches!(error, ImageCacheError::RecentlyFailed { .. }),
                "{error}"
            );

            let error = cache
                .warm("gone", &format!("{base}/missing"))
                .await
                .unwrap_err();
            assert!(matches!(error, ImageCacheError::Status(404)), "{error}");

            // Retry-After (7200) beats failure_ttl (60).
            let error = cache
                .warm("busy", &format!("{base}/busy"))
                .await
                .unwrap_err();
            assert!(matches!(error, ImageCacheError::Status(429)), "{error}");
            let marker = disk.get("img/busy.failed").await?;
            let until: u64 = std::str::from_utf8(&marker).unwrap()["until:".len()..]
                .parse()
                .unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            assert!(until >= now + 7100, "{until} vs {now}");

            // Without SSRF_GUARD_ALLOW_PRIVATE, 127.0.0.1 is refused and nothing is remembered.
            let strict = ImageCache::new("local", "img").with_config(ImageCacheConfig::default());
            let error = strict
                .warm("local", &format!("{base}/a.png"))
                .await
                .unwrap_err();
            assert!(matches!(error, ImageCacheError::Blocked(_)), "{error}");
            assert!(!strict.recently_failed("local").await?);
            disk.assert_missing("img/local.failed").await;
            Ok::<(), laravel::Error>(())
        })
        .await
}
