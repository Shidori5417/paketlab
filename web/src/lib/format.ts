export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function formatRelTime(secs: number): string {
  return secs.toFixed(6);
}

export function protocolBadgeClass(protocol: string): string {
  switch (protocol.toUpperCase()) {
    case "HTTP":
      return "bg-emerald-500/20 text-emerald-300 border-emerald-500/40";
    case "TLS":
      return "bg-violet-500/20 text-violet-300 border-violet-500/40";
    case "DNS":
    case "MDNS":
      return "bg-cyan-500/20 text-cyan-300 border-cyan-500/40";
    case "TCP":
      return "bg-sky-500/20 text-sky-300 border-sky-500/40";
    case "UDP":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    case "ICMP":
    case "ICMPV6":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "ARP":
      return "bg-orange-500/20 text-orange-300 border-orange-500/40";
    case "IPV6":
      return "bg-indigo-500/20 text-indigo-300 border-indigo-500/40";
    default:
      return "bg-slate-600/30 text-slate-300 border-slate-500/40";
  }
}

export function protocolRowTint(protocol: string): string {
  switch (protocol.toUpperCase()) {
    case "HTTP":
      return "hover:bg-emerald-950/40";
    case "TLS":
      return "hover:bg-violet-950/40";
    case "DNS":
    case "MDNS":
      return "hover:bg-cyan-950/40";
    case "ICMP":
    case "ICMPV6":
      return "hover:bg-rose-950/40";
    case "ARP":
      return "hover:bg-orange-950/40";
    default:
      return "hover:bg-slate-800/70";
  }
}
