# PaketLab — Durum Raporu

- **Repo URL'si:** https://github.com/Shidori5417/paketlab (PRIVATE)
- **Kod Commit SHA:** `53ca781a0f8007fdc1710fd2fa951f9c56a1b8e3`

## Ne Çalışıyor?

- **`crates/paketlab-core` (saf Rust, edition 2024, G/Ç'siz):**
  - Artımlı `.pcap` (LE/BE, mikrosaniye/nanosaniye) ve `.pcapng` (SHB/IDB/EPB/OPB/SPB) ayrıştırıcısı + saf bellek içi yazıcılar.
  - Protokol çözücüler ve bayt aralıklı katman ağacı: Ethernet II/802.3, 802.1Q/802.1ad VLAN, ARP, IPv4 (başlık checksum + seçenekler), IPv6 (uzantı başlıkları), ICMP, ICMPv6 (Echo + NDP), TCP (bayraklar + MSS/WS/SACK/Timestamps), UDP, DNS (UDP/TCP 53, mDNS, ad sıkıştırma), HTTP/1.x, TLS (kayıt katmanı, `ClientHello` SNI/ALPN/Supported Versions, `ServerHello`).
  - Wireshark sözdizimli display filter (`ip.addr`, `tcp.port`, `udp.port`, `tls.sni`, `tcp.stream`, CIDR, `contains`, `&&`, `||`, `!`, parantez, yazım hatası önerisi).
  - TCP konuşma tablosu ve **Follow TCP Stream** (sıra numarasına göre yeniden birleştirme, tekrar gönderim tekilleştirme, ASCII/Hex).
  - Protokol hiyerarşisi ve en çok konuşan IP istatistikleri.
  - Sentetik örnek yakalama üreticisi (`web/public/samples/web-session.pcap`, `web/public/samples/ipv6-and-mixed.pcapng`; yalnızca RFC 5737 / RFC 3849 belgeleme adresleri).
- **`crates/paketlab-wasm` (`wasm32-unknown-unknown` + `wasm-bindgen`):**
  - Artımlı `push_chunk` / `finish`, sayfalı paket listesi (`get_packets`), paket detayı (`get_packet_detail`), filtre uygulama/doğrulama (`set_filter`, `validate_filter`), TCP akışları (`get_tcp_streams`, `follow_tcp_stream`) ve istatistikler (`get_stats`).
  - Üretilen `paketlab_wasm_bg.wasm` boyutu: ~448 KB (sıkıştırılmamış).
- **`web/` (Next.js 15 statik dışa aktarım + TypeScript strict + Tailwind CSS):**
  - Sürükle-bırak + dosya seçici + sentetik örnek seçici + gizlilik uyarısı (*"Dosya cihazından çıkmaz; yalnızca kendi veya izinli yakalamalarını yükle."*).
  - Web Worker içinde WASM çalıştırma, sanallaştırılmış paket tablosu (No, Zaman, Kaynak, Hedef, Protokol, Uzunluk, Bilgi), katman ağacı + alan-bayt vurgulu Hex/ASCII görünümü, canlı doğrulamalı filtre çubuğu, Follow TCP Stream paneli, TCP Akışları ve İstatistikler sekmeleri.

### Doğrulama Komutları

- `cargo fmt --all -- --check` → geçti
- `cargo clippy --workspace --all-targets -- -D warnings` → geçti (0 uyarı)
- `cargo test --workspace` → 12/12 test geçti (5 birim + 7 entegrasyon testi; tüm çözücü fixture'ları, kesme taramaları, artımlı pcap/pcapng, filtre, TCP birleştirme, istatistikler)
- `powershell -ExecutionPolicy Bypass -File .\scripts\build-wasm.ps1` → `web/public/wasm/paketlab_wasm_bg.wasm` + `paketlab_wasm.js` üretildi
- Node.js ESM duman testi (`paketlab_wasm.js` + `web-session.pcap` üzerinde 128 baytlık parçalarla) → 21 paket, TLS SNI filtresi, Follow TCP Stream ve istatistikler çalışma zamanında doğrulandı
- `pnpm typecheck`, `pnpm lint`, `pnpm build` (`web/` içinde) → 0 hata, 0 uyarı, statik çıktı `web/out/` içinde (`out/wasm/` ve `out/samples/` dahil)

## Testler / CI Durumu

- Yerel: Tüm Rust birim/entegrasyon testleri, Clippy, WASM derlemesi + çalışma zamanı testi, TypeScript tip denetimi, ESLint ve Next.js statik build geçti.
- GitHub Actions CI (`.github/workflows/ci.yml`): `Rust (fmt, clippy, test)` ve `WASM + Next.js Web (lint, build)` işleri yeşil.

## Ne Eksik?

- Ek uygulama katmanı çözücüleri (QUIC, DHCP, MQTT, SSH, NTP) henüz eklenmedi.
- Filtre çubuğunda alan adı otomatik tamamlama açılır listesi yok (`paketlab-core::filter::complete` çekirdekte hazır, arayüze bağlanmadı).
- Çok büyük yakalamalar (yüzlerce MiB) için OPFS/indeks destekli bellek azaltma ve filtrelenmiş paketleri `.pcap` olarak dışa aktarma henüz yok.
- IPv4/IPv6 parçalanmış paket (IP fragmentation) yeniden birleştirmesi yok.

## Bir Sonraki 3 Adım

1. **Filtre otomatik tamamlama ve hata vurgulama:** Çekirdekteki `filter::complete` API'sini `paketlab-wasm`'a açıp `FilterBar` bileşenine klavyeyle gezilebilir alan öneri listesi eklemek.
2. **Ek protokol çözücüleri:** `pakiz` referansındaki saf çözücülerden QUIC, DHCP, SSH ve MQTT'yi `paketlab-core`'a (bayt fixture testleriyle birlikte) eklemek.
3. **Büyük dosya optimizasyonu + dışa aktarma:** Filtrelenmiş paketleri veya Follow TCP Stream çıktısını tarayıcıdan `.pcap`/`.txt` olarak indirme ve büyük dosyalarda indeks tabanlı parça okuma eklemek.
