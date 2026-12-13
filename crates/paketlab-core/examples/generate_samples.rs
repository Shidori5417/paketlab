//! `web/public/samples/` altına sentetik `.pcap` ve `.pcapng` örnek dosyalarını üretir.

use std::fs;
use std::path::Path;

use paketlab_core::samples::{build_mixed_pcapng, build_web_session_pcap};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = Path::new("web/public/samples");
    fs::create_dir_all(dir)?;

    let web_session = build_web_session_pcap();
    fs::write(dir.join("web-session.pcap"), &web_session)?;
    println!(
        "Yazıldı: web/public/samples/web-session.pcap ({} bayt)",
        web_session.len()
    );

    let mixed = build_mixed_pcapng();
    fs::write(dir.join("ipv6-and-mixed.pcapng"), &mixed)?;
    println!(
        "Yazıldı: web/public/samples/ipv6-and-mixed.pcapng ({} bayt)",
        mixed.len()
    );
    Ok(())
}
