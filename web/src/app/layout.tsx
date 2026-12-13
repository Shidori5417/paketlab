import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "PaketLab — Tarayıcı İçi PCAP / PCAPNG Paket Analizörü",
  description:
    "PCAP ve PCAPNG yakalama dosyalarını sunucuya yüklemeden, Rust + WebAssembly ile tarayıcıda inceleyin.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="tr" className="dark">
      <body className="bg-slate-950 text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
