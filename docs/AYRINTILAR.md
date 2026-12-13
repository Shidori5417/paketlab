# PaketLab — ayrıntılı belge

> Client-side `.pcap` / `.pcapng` packet analyzer running entirely in your browser via Rust → WebAssembly and Next.js.
> Inspect protocol layers, hex/ASCII byte ranges, Wireshark-style display filters, Follow TCP Stream, and traffic statistics without uploading captures to any server.

**PaketLab**, `.pcap` ve `.pcapng` ağ yakalama dosyalarını hiçbir sunucuya yüklemeden doğrudan tarayıcı içinde inceleyen hafif bir Wireshark alternatifidir. Ayrıştırma, filtreleme, TCP akış birleştirme ve istatistik hesaplama mantığı saf Rust ile (`paketlab-core`) yazılmıştır ve Web Worker içinde çalışan WebAssembly (`paketlab-wasm`) modülü üzerinden Next.js arayüzüne bağlanır.

> **Gizlilik uyarısı:** Dosya cihazından çıkmaz; yalnızca kendi veya izinli yakalamalarını yükle.

## Durum

İlk çalışan MVP dilimi tamamlandı:

- **Çalışanlar:**
  - Artımlı (parça parça beslenebilen) klasik `.pcap` (LE/BE, mikrosaniye/nanosaniye) ve `.pcapng` (SHB/IDB/EPB/OPB/SPB) ayrıştırıcısı.
  - Protokol çözücüler: Ethernet II/802.3, 802.1Q/802.1ad VLAN, ARP, IPv4 (başlık sağlama doğrulaması + seçenekler), IPv6 (uzantı başlıkları), ICMP, ICMPv6 (Echo + temel NDP), TCP (bayraklar + MSS/WS/SACK/Timestamps seçenekleri), UDP, DNS (UDP/TCP 53, mDNS, ad sıkıştırma), HTTP/1.x (istek/yanıt satırı + temel başlıklar), TLS (kayıt katmanı, `ClientHello` SNI/ALPN/Supported Versions, `ServerHello`).
  - Wireshark sözdizimli display filter (`ip.addr == 198.51.100.42`, `tcp.port == 443`, `dns`, `http`, `tls.sni contains "paketlab"`, `tcp.stream == 0`, `&&`, `||`, `!`, parantez, CIDR, tip denetimi ve yazım hatası önerisi).
  - TCP konuşma tablosu ve **Follow TCP Stream** (sıra numarasına göre yeniden birleştirme, tekrar gönderim tekilleştirme, ASCII/Hex görünümü).
  - Protokol hiyerarşisi ve en çok konuşan IP uç noktaları istatistikleri.
  - Next.js + TypeScript + Tailwind statik arayüz: sürükle-bırak, Web Worker içinde WASM, sanallaştırılmış paket tablosu, katman ağacı + alan-bayt vurgulu Hex/ASCII görünümü, yerleşik sentetik örnek dosyalar.
- **Henüz yapılmayanlar / sınırlamalar:**
  - Canlı ağ yakalama yoktur (tarayıcı sandbox sınırı nedeniyle yalnızca dosya inceleme).
  - HTTP/2, QUIC, DHCP, MQTT, SSH çözücüleri henüz `paketlab-core`'a taşınmadı.
  - IPv4/IPv6 parçalanmış paket (IP fragmentation) yeniden birleştirmesi ve TLS şifre çözme (SSLKEYLOGFILE) henüz desteklenmiyor.
  - Çok büyük yakalamalar (yüzlerce MiB) için disk önbellekleme / OPFS henüz eklenmedi; paket verisi Worker belleğinde tutulur.

## Mimari

```text
paketlab/
├── crates/
│   ├── paketlab-core/   # G/Ç'siz saf Rust çekirdek (&[u8]): pcap/pcapng, çözücüler,
│   │                    # katman ağacı, display filter, TCP akış birleştirme, istatistik
│   └── paketlab-wasm/   # wasm-bindgen API (parça besleme, sayfalı liste, detay, filtre, akış)
├── web/                 # Next.js (statik export) + TypeScript strict + Tailwind
│   ├── public/samples/  # Sentetik örnek yakalamalar (gerçek trafik içermez)
│   ├── public/wasm/     # wasm-bindgen çıktıları (derleme sırasında üretilir)
│   └── src/
│       ├── workers/     # Web Worker (WASM oturumunu ana iş parçacığı dışında çalıştırır)
│       ├── lib/         # Worker istemcisi ve biçimlendirme yardımcıları
│       └── components/  # Sanallaştırılmış paket tablosu, katman ağacı, hex, follow stream, istatistik
├── scripts/             # WASM derleme betikleri (sh / ps1)
└── docs/                # Proje durum raporu
```

## Kurulum ve Derleme

### Gereksinimler

- Rust (edition 2024, `rustup target add wasm32-unknown-unknown`)
- `wasm-bindgen-cli` (`Cargo.lock` içindeki `wasm-bindgen` sürümüyle eşleşen)
- Node.js 20+ ve pnpm

### 1. Rust testleri ve lint

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. WebAssembly modülünü derleme

Linux / macOS:

```bash
rustup target add wasm32-unknown-unknown
./scripts/build-wasm.sh
```

Windows (PowerShell):

```powershell
rustup target add wasm32-unknown-unknown
powershell -ExecutionPolicy Bypass -File .\scripts\build-wasm.ps1
```

Bu adım `target/wasm32-unknown-unknown/release/paketlab_wasm.wasm` ikilisini derler ve `wasm-bindgen --target web --out-dir web/public/wasm` ile tarayıcının yükleyeceği JS/WASM dosyalarını üretir.

### 3. Web arayüzünü çalıştırma / statik derleme

```bash
cd web
pnpm install
pnpm dev      # geliştirme sunucusu
pnpm lint     # ESLint
pnpm build    # statik dışa aktarım (web/out/)
```

### Sentetik örnek yakalamaları yeniden üretme

`web/public/samples/` içindeki örnek dosyalar gerçek trafik içermez; RFC 5737 / RFC 3849 belgeleme IP adresleriyle saf Rust kodundan üretilir:

```bash
cargo run -p paketlab-core --example generate_samples
```

## Kullanım

1. Uygulamayı açtığında `.pcap` veya `.pcapng` dosyanı pencereye sürükleyip bırak veya yerleşik sentetik örneklerden birini (`web-session.pcap`, `ipv6-and-mixed.pcapng`) seç.
2. **Filtre çubuğu** ile Wireshark benzeri ifadeler yaz:
   - `dns || http`
   - `ip.addr == 198.51.100.42 && tcp.port == 80`
   - `tls.sni contains "paketlab"`
   - `tcp.stream == 0 && !tcp.flags.syn`
3. Tablodan bir paket seçerek alt bölmedeki **Katman Ağacı**'ndan herhangi bir alana tıkla; sağdaki **Hex / ASCII** görünümünde ilgili bayt aralığı otomatik vurgulanır.
4. Bir TCP paketine çift tıklayarak veya **TCP Akışları** sekmesinden **Follow TCP Stream** görünümünü aç.
5. **İstatistikler** sekmesinde protokol hiyerarşisini ve en çok trafik üreten IP'leri incele; satıra tıklayarak doğrudan filtrele.

## Yol Haritası

- Ek protokol çözücüler (QUIC, DHCP, SSH, MQTT, NTP)
- Filtre çubuğunda alan adı otomatik tamamlama açılır listesi
- Büyük yakalamalar için OPFS / indeks tabanlı bellek optimizasyonu
- Filtrelenmiş paketleri tarayıcıdan `.pcap` olarak dışa aktarma

## Lisans

Bu proje **MIT** veya **Apache-2.0** lisanslarından biri altında çift lisanslıdır (`LICENSE-MIT`, `LICENSE-APACHE`).
