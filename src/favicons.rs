//! Cached, privacy-aware website favicon fetcher and GPU-friendly `64×64` texture manager.
//!
//! Design choices for low GPU & network overhead:
//! - Every favicon is normalized to at most `64×64` RGBA (<= 16 KiB) so Rune packs all site
//!   icons onto shared fixed-size GPU atlas pages rather than allocating standalone textures.
//! - Private/local hosts (`localhost`, `*.local`, `*.lan`, raw IPs) are never queried over the
//!   network.
//! - Icons are cached on disk in `~/.cache/passwords/favicons/<host>.png` (30-day TTL) with
//!   a 24-hour `.miss` cache for unreachable domains, fetched by at most 4 background workers.
//! - Each decoded icon is classified once (`FullBleed`, `LightPlate`, `NeutralPlate`) so dark
//!   brand marks stay crisp in Dark Mode while opaque square icons render full-bleed.

use cupertino_kit::media::ThumbnailCache;
use std::cell::RefCell;
use std::collections::{HashSet, VecDeque};
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use cupertino_kit::{IconBackdrop, classify_icon_backdrop};
use image::imageops::FilterType;
use rune::{Pixels, Waker};

const MAX_ICON_PX: u32 = 64;
const MIN_ICON_PX: u32 = 16;
const MAX_DOWNLOAD_BYTES: usize = 256 * 1024;
const MAX_WORKERS: usize = 4;
const CACHE_TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const MISS_TTL: Duration = Duration::from_secs(24 * 3600);

#[derive(Clone)]
pub struct CachedFavicon {
    pub pixels: Pixels,
    pub backdrop: IconBackdrop,
}

const ICON_BUDGET: usize = 4 * 1024 * 1024;
const MAX_PENDING: usize = 128;
const BATCH_DELAY: Duration = Duration::from_millis(32);

// Include the plate in the key so it is evicted with the pixels. Probe the three
// possible variants with cheap Arc clones instead of maintaining a second map.
type Host = Arc<str>;
type Icons = ThumbnailCache<(Host, u8)>;
const PLATES: [IconBackdrop; 3] = [
    IconBackdrop::NeutralPlate,
    IconBackdrop::FullBleed,
    IconBackdrop::LightPlate,
];

fn lookup(icons: &mut Icons, host: &Host) -> Option<CachedFavicon> {
    PLATES.into_iter().find_map(|backdrop| {
        let pixels = icons
            .get((host.clone(), backdrop as u8), MAX_ICON_PX)?
            .clone();
        Some(CachedFavicon { pixels, backdrop })
    })
}

#[derive(Default)]
struct Jobs {
    waiting: VecDeque<Host>,
    active: HashSet<Host>,
    completed: Vec<(Host, Option<CachedFavicon>)>,
    workers: usize,
    wake_pending: bool,
    generation: u64,
}

impl Jobs {
    /// The first result owns the delayed wake. Other workers just add to the batch.
    fn complete(&mut self, host: Host, icon: Option<CachedFavicon>) -> bool {
        self.active.remove(&host);
        self.completed.push((host, icon));
        self.completed.len() == 1 && !std::mem::replace(&mut self.wake_pending, true)
    }

    fn finish_batch(&mut self) -> bool {
        self.wake_pending = false;
        !self.completed.is_empty()
    }
}

pub struct FaviconStore {
    cache_dir: Option<PathBuf>,
    icons: RefCell<Icons>,
    jobs: Arc<Mutex<Jobs>>,
    waker: Option<Waker>,
}

impl FaviconStore {
    pub fn new() -> Self {
        Self {
            cache_dir: dirs::cache_dir().map(|d| d.join("passwords/favicons")),
            icons: RefCell::new(ThumbnailCache::new(ICON_BUDGET)),
            jobs: Default::default(),
            waker: None,
        }
    }

    pub fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    pub fn get(&self, raw_domain: &str) -> Option<CachedFavicon> {
        let host = normalize_favicon_host(raw_domain)?;
        lookup(&mut self.icons.borrow_mut(), &host.into())
    }

    pub fn trim_for_rest(&mut self) {
        self.jobs.lock().unwrap().waiting.clear();
        self.icons.get_mut().trim_for_rest();
    }

    pub fn clear(&mut self) {
        // Reject late completions without starting a second pool after re-enabling.
        let mut jobs = self.jobs.lock().unwrap();
        jobs.generation = jobs.generation.wrapping_add(1);
        jobs.waiting.clear();
        jobs.active.clear();
        jobs.completed.clear();
        self.icons.get_mut().clear();
    }

    pub fn drain(&mut self) -> bool {
        let mut jobs = self.jobs.lock().unwrap();
        let mut changed = false;
        for (host, icon) in jobs.completed.drain(..) {
            let icons = self.icons.get_mut();
            if let Some(icon) = icon {
                changed |= icons.insert((host, icon.backdrop as u8), MAX_ICON_PX, icon.pixels);
            } else {
                icons.mark_missing(
                    (host, IconBackdrop::NeutralPlate as u8),
                    MAX_ICON_PX,
                    MISS_TTL,
                );
            }
        }
        changed
    }

    /// Replace stale scroll requests, keeping only the selected and visible hosts.
    pub fn prefetch<'a>(&mut self, domains: impl Iterator<Item = &'a str>, allow_network: bool) {
        let mut jobs = self.jobs.lock().unwrap();
        jobs.waiting.clear();
        let icons = self.icons.get_mut();
        for host in domains.filter_map(normalize_favicon_host).map(Host::from) {
            if jobs.waiting.len() + jobs.completed.len() + jobs.active.len() >= MAX_PENDING {
                break;
            }
            if lookup(icons, &host).is_none()
                && !icons.is_missing(
                    (host.clone(), IconBackdrop::NeutralPlate as u8),
                    MAX_ICON_PX,
                )
                && !jobs.active.contains(&host)
                && !jobs.waiting.contains(&host)
                && !jobs.completed.iter().any(|(h, _)| h == &host)
            {
                jobs.waiting.push_back(host);
            }
        }
        let start = jobs.waiting.len().min(MAX_WORKERS - jobs.workers);
        jobs.workers += start;
        drop(jobs);

        for _ in 0..start {
            let shared = self.jobs.clone();
            let cache_dir = self.cache_dir.clone();
            let waker = self.waker.clone();
            std::thread::spawn(move || {
                let mut client = None;
                loop {
                    let (host, generation) = {
                        let mut jobs = shared.lock().unwrap();
                        let Some(host) = jobs.waiting.pop_front() else {
                            jobs.workers -= 1;
                            return;
                        };
                        jobs.active.insert(host.clone());
                        (host, jobs.generation)
                    };
                    let dir = cache_dir.as_deref();
                    let icon = match dir.map(|d| read_disk_cache(d, &host)) {
                        Some(DiskLookup::Hit(icon)) => Some(icon),
                        Some(DiskLookup::Miss) => None,
                        _ if allow_network => client
                            .get_or_insert_with(http_client)
                            .as_ref()
                            .and_then(|c| fetch_and_cache_icon(c, dir, &host)),
                        _ => None,
                    };
                    let notify = {
                        let mut jobs = shared.lock().unwrap();
                        jobs.generation == generation && jobs.complete(host, icon)
                    };
                    if notify {
                        std::thread::sleep(BATCH_DELAY);
                        let ready = shared.lock().unwrap().finish_batch();
                        if ready && let Some(wake) = &waker {
                            wake();
                        }
                    }
                }
            });
        }
    }
}

fn http_client() -> Option<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(3))
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15")
        .build()
        .ok()
}

/// Normalizes a domain/URL into a safe public hostname suitable for favicon lookup & caching.
/// Returns `None` for empty strings, raw IP addresses, or private/local hostnames.
pub fn normalize_favicon_host(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some((_, rest)) = s.split_once("://") {
        s = rest.to_string();
    }
    if let Some((before_slash, _)) = s.split_once('/') {
        s = before_slash.to_string();
    }
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at.to_string();
    }
    if s.starts_with('[') {
        return None; // IPv6 literal
    }
    if let Some((host, _)) = s.split_once(':') {
        s = host.to_string();
    }
    let host = s.trim_start_matches("www.").trim_end_matches('.');
    if host.is_empty() || host.len() > 180 || !host.contains('.') {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return None;
    }
    if host.contains("..") || host.starts_with('.') || host.starts_with('-') {
        return None;
    }
    const PRIVATE_TLDS: &[&str] = &[
        ".local",
        ".lan",
        ".home",
        ".internal",
        ".localhost",
        ".arpa",
        ".localdomain",
    ];
    if PRIVATE_TLDS.iter().any(|tld| host.ends_with(tld)) {
        return None;
    }
    Some(host.to_string())
}

enum DiskLookup {
    Hit(CachedFavicon),
    Miss,
    Absent,
}

fn read_disk_cache(dir: &Path, host: &str) -> DiskLookup {
    let png_path = dir.join(format!("{host}.png"));
    if is_fresh(&png_path, CACHE_TTL)
        && let Ok(bytes) = std::fs::read(&png_path)
        && let Some(icon) = decode_favicon_bytes(&bytes)
    {
        return DiskLookup::Hit(icon);
    }

    let miss_path = dir.join(format!("{host}.miss"));
    if is_fresh(&miss_path, MISS_TTL) {
        return DiskLookup::Miss;
    }

    DiskLookup::Absent
}

fn is_fresh(path: &Path, ttl: Duration) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|age| age < ttl)
        .unwrap_or(false)
}

fn fetch_and_cache_icon(
    client: &reqwest::blocking::Client,
    cache_dir: Option<&Path>,
    host: &str,
) -> Option<CachedFavicon> {
    // Only the site itself is contacted: no third-party icon service learns
    // which domains are stored in the vault.
    let candidates = [
        format!("https://{host}/apple-touch-icon.png"),
        format!("https://{host}/favicon.ico"),
    ];

    for (idx, url) in candidates.iter().enumerate() {
        let Some(bytes) = download_limited(client, url) else {
            continue;
        };
        let Some((w, h, rgba, backdrop)) = decode_and_normalize(&bytes) else {
            continue;
        };
        // Skip a tiny touch icon: favicon.ico may hold a larger one.
        if idx == 0 && w.max(h) < 32 {
            continue;
        }
        if let Some(dir) = cache_dir {
            save_disk_png(dir, host, w, h, &rgba);
        }
        return Some(CachedFavicon {
            pixels: Pixels::from_rgba(w, h, rgba),
            backdrop,
        });
    }

    if let Some(dir) = cache_dir {
        let _ = std::fs::create_dir_all(dir);
        let _ = std::fs::write(dir.join(format!("{host}.miss")), b"");
    }
    None
}

fn download_limited(client: &reqwest::blocking::Client, url: &str) -> Option<Vec<u8>> {
    let resp = client.get(url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut buf = Vec::with_capacity(8192);
    let mut limited = resp.take((MAX_DOWNLOAD_BYTES + 1) as u64);
    limited.read_to_end(&mut buf).ok()?;
    if buf.is_empty() || buf.len() > MAX_DOWNLOAD_BYTES {
        return None;
    }
    Some(buf)
}

fn decode_favicon_bytes(bytes: &[u8]) -> Option<CachedFavicon> {
    let (w, h, rgba, backdrop) = decode_and_normalize(bytes)?;
    Some(CachedFavicon {
        pixels: Pixels::from_rgba(w, h, rgba),
        backdrop,
    })
}

fn decode_and_normalize(bytes: &[u8]) -> Option<(u32, u32, Vec<u8>, IconBackdrop)> {
    let img = image::load_from_memory(bytes).ok()?;
    let (w, h) = (img.width(), img.height());
    if w < MIN_ICON_PX || h < MIN_ICON_PX || w > 2048 || h > 2048 {
        return None;
    }
    let img = if w > MAX_ICON_PX || h > MAX_ICON_PX {
        img.resize(MAX_ICON_PX, MAX_ICON_PX, FilterType::Lanczos3)
    } else {
        img
    };
    let rgba = img.to_rgba8();
    let (nw, nh) = rgba.dimensions();
    let raw = rgba.into_raw();
    let backdrop = classify_icon_backdrop(nw, nh, &raw);
    Some((nw, nh, raw, backdrop))
}

fn save_disk_png(dir: &Path, host: &str, w: u32, h: u32, rgba: &[u8]) {
    if std::fs::create_dir_all(dir).is_err() {
        return;
    }
    let Some(img) = image::RgbaImage::from_raw(w, h, rgba.to_vec()) else {
        return;
    };
    let tmp = dir.join(format!(".{host}.tmp"));
    let dest = dir.join(format!("{host}.png"));
    if img.save_with_format(&tmp, image::ImageFormat::Png).is_ok() {
        let _ = std::fs::rename(&tmp, &dest);
        let _ = std::fs::remove_file(dir.join(format!("{host}.miss")));
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completions_share_a_wake_until_drained_and_preserve_backdrops() {
        let mut store = FaviconStore::new();
        let mut jobs = store.jobs.lock().unwrap();
        for i in 0..12 {
            let icon = CachedFavicon {
                pixels: Pixels::from_rgba(1, 1, vec![255; 4]),
                backdrop: PLATES[i % PLATES.len()],
            };
            assert_eq!(
                jobs.complete(format!("{i}.example.org").into(), Some(icon)),
                i == 0
            );
        }
        assert!(jobs.finish_batch());
        drop(jobs);
        assert!(store.drain());
        assert!(!store.drain());
        for i in 0..12 {
            assert_eq!(
                store.get(&format!("{i}.example.org")).unwrap().backdrop,
                PLATES[i % PLATES.len()]
            );
        }
        assert!(
            store
                .jobs
                .lock()
                .unwrap()
                .complete("absent.example.org".into(), None)
        );
        assert!(!store.drain());
        store.clear();
        assert!(store.get("0.example.org").is_none());
    }

    #[test]
    fn viewport_replaces_pending_requests_and_rest_cancels_them() {
        let mut store = FaviconStore::new();
        // Simulate a full pool to inspect queued work without disk or network I/O.
        store.jobs.lock().unwrap().workers = MAX_WORKERS;
        let hosts: Vec<_> = (0..500).map(|i| format!("{i}.example.org")).collect();
        store.prefetch(hosts.iter().map(String::as_str), false);
        assert_eq!(store.jobs.lock().unwrap().waiting.len(), MAX_PENDING);
        store.prefetch(
            ["example.org", "www.example.org", "localhost"].into_iter(),
            false,
        );
        assert_eq!(
            store.jobs.lock().unwrap().waiting,
            [Host::from("example.org")]
        );
        store.trim_for_rest();
        assert!(store.jobs.lock().unwrap().waiting.is_empty());
    }

    #[test]
    fn normalize_host_filters_private_and_extracts_public() {
        assert_eq!(
            normalize_favicon_host("https://www.GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            normalize_favicon_host("console.aws.amazon.com:443/iam").as_deref(),
            Some("console.aws.amazon.com")
        );
        assert_eq!(normalize_favicon_host("localhost:8080"), None);
        assert_eq!(normalize_favicon_host("192.168.1.1"), None);
        assert_eq!(normalize_favicon_host("router.local"), None);
        assert_eq!(normalize_favicon_host("../etc/passwd"), None);
    }

    #[test]
    #[ignore = "live network test that warms ~/.cache/passwords/favicons/ for demo sites"]
    fn warm_mock_favicons_cache() {
        let dir = dirs::cache_dir()
            .expect("cache_dir")
            .join("passwords")
            .join("favicons");
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(6))
            .connect_timeout(Duration::from_secs(4))
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15")
            .build()
            .unwrap();
        let hosts = [
            "icloud.com",
            "aws.amazon.com",
            "cloudflare.com",
            "github.com",
            "linear.app",
            "netflix.com",
            "stripe.com",
        ];
        for host in hosts {
            let icon = fetch_and_cache_icon(&client, Some(&dir), host);
            println!(
                "{host:18} -> {}",
                match &icon {
                    Some(c) => format!("{:?} {:?}", c.pixels.size(), c.backdrop),
                    None => "MISS".into(),
                }
            );
            assert!(icon.is_some(), "expected favicon for {host}");
        }
    }
}
