# PaketLab

**Tarayıcıda çalışan, sunucusuz `.pcap` / `.pcapng` çözümleyici.** Hafif bir Wireshark alternatifi.

*A client-side packet capture analyzer: Rust → WebAssembly in a Web Worker. Captures never leave your device.*

![PaketLab ekran görüntüsü](docs/ekran.png)

## Ne yapar?

- `.pcap` ve `.pcapng` dosyalarını tarayıcıda açar; hiçbir şey sunucuya yüklenmez.
- Ethernet, VLAN, ARP, IPv4/IPv6, ICMP, TCP, UDP, DNS, HTTP/1.x ve TLS (SNI, ALPN) katmanlarını çözer.
- Katman ağacında bir alana tıklayınca ilgili baytlar Hex/ASCII görünümünde vurgulanır.
- Wireshark söz dizimiyle filtre: `ip.addr == 198.51.100.42`, `tcp.port == 443`, `tls.sni contains "x"`, `&&`, `||`, `!`.
- Follow TCP Stream, konuşma tablosu ve protokol istatistikleri.
- Hemen denemek için iki sentetik örnek yakalama içerir.

## Kullanım

[Releases](../../releases) sayfasından `paketlab-web-*.zip` dosyasını indir, aç ve bir statik sunucuyla çalıştır:

```bash
npx serve paketlab-web
```

Kaynaktan derlemek için Rust, `wasm-bindgen-cli` ve pnpm gerekir. Adımlar [docs/AYRINTILAR.md](docs/AYRINTILAR.md#kurulum-ve-derleme) içinde.

> Yalnızca kendine ait ya da izinli yakalamaları yükle.

## Durum

İlk çalışan sürüm (v0.1). Canlı yakalama yok (tarayıcı izin vermiyor). HTTP/2, QUIC, DHCP ve MQTT çözücüleri, IP parça birleştirme ve TLS şifre çözme henüz yok.

Mimari ve ayrıntılar: [docs/AYRINTILAR.md](docs/AYRINTILAR.md) · [docs/DURUM.md](docs/DURUM.md)

## Lisans

[MIT](LICENSE-MIT) veya [Apache-2.0](LICENSE-APACHE).
