using System.Globalization;
using System.Net;
using System.Text;
using BijouShare.Shared;

namespace BijouShare.Server;

internal sealed record VpnStatusMember(uint Address, string Name, string Fingerprint, long ConnectedSeconds);

// Self-contained so the virtual router never needs to expose the management console or its assets.
internal static class VpnStatusPage
{
    internal static byte[] Render(VpnGrant grant, uint address, IReadOnlyList<VpnStatusMember> members)
    {
        var subnet = grant.Subnet;
        var title = WebUtility.HtmlEncode(grant.Name);
        var timestamp = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", CultureInfo.InvariantCulture);
        var html = new StringBuilder(8192 + members.Count * 320);
        html.Append($"""
            <!doctype html>
            <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
            <title>{title} · BijouShare VPN</title><style>{Styles}</style></head>
            <body><header><div class="wrap">
              <svg width="32" height="32" viewBox="0 0 40 40" aria-hidden="true">
                <path fill="#9bccff" d="M3 15 11 5h7l-6 10z"/><path fill="#ffffff" d="m14 15 6-10 6 10z"/>
                <path fill="#cfeaff" d="m22 5 7 0 8 10h-9z"/><path fill="#629fff" d="M3 17h9l6.6 17.5z"/>
                <path fill="#ebf8ff" d="M14 17h12l-6 18z"/><path fill="#3780fb" d="M28 17h9L21.4 34.5z"/>
              </svg>
              <strong>BijouShare</strong><span>VPN status</span>
              <a href="/"><svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" aria-hidden="true">
                <path d="M14 7A6 6 0 1 0 13 11M14 2v5H9"/></svg>Refresh</a>
            </div></header>
            <main class="wrap">
              <div class="heading"><h1><bdi>{title}</bdi></h1><p>Updated {timestamp}</p></div>
              <section class="panel" aria-label="VPN network">
                <div class="topology">
                  <div><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M12 17v4m-5 0h10"/></svg>
                    <b>Your device</b><code>{VpnSubnet.Format(address)}</code></div>
                  <div><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="2" y="12" width="20" height="8" rx="2"/><path d="M5 12V5m14 7V5M6 16h.2m3.8 0h.2"/></svg>
                    <b>Virtual router</b><code>{VpnSubnet.Format(subnet.Gateway)}</code></div>
                  <div><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M12 8v4m-7 4v-4h14v4"/></svg>
                    <b>Network</b><code>{subnet}</code></div>
                </div>
                <dl>
                  <div><dt>Subnet mask</dt><dd>{VpnSubnet.Format(subnet.Mask)}</dd></div>
                  <div><dt>Broadcast</dt><dd>{VpnSubnet.Format(subnet.Broadcast)}</dd></div>
                  <div><dt>MTU</dt><dd>{VpnPacket.Mtu} bytes</dd></div>
                </dl>
              </section>
              <div class="heading"><h2 id="devices">Connected devices <span>{members.Count}</span></h2>
              </div>
              <div class="panel"><table aria-labelledby="devices">
                <thead><tr><th>Device</th><th>IP address</th><th>Fingerprint</th><th>Connected for</th></tr></thead>
                <tbody>
            """);
        foreach (var member in members.OrderBy(m => m.Address))
        {
            var own = member.Address == address;
            html.Append(own ? "<tr class=own>" : "<tr>");
            html.Append("<th scope=row><bdi>").Append(WebUtility.HtmlEncode(member.Name)).Append("</bdi>");
            if (own) html.Append(" <span>You</span>");
            html.Append("</th><td><code>").Append(VpnSubnet.Format(member.Address)).Append("</code></td>")
                .Append("<td><code>").Append(WebUtility.HtmlEncode(member.Fingerprint)).Append("</code></td>")
                .Append("<td>").Append(Duration(member.ConnectedSeconds)).Append("</td></tr>");
        }
        html.Append($"""
                </tbody></table></div>
              <p class="note">Device names can repeat. Compare the full fingerprint to identify a device.</p>
              <div class="heading"><h2 id="rules">Your active rules <span>{grant.ActiveRules.Count}</span></h2></div>
              <div class="panel rules"><table aria-labelledby="rules">
                <thead><tr><th>Rule</th><th>Protocol</th><th>Source port</th><th>Destination port</th><th>UDP broadcasts</th></tr></thead>
                <tbody>
            """);
        foreach (var rule in grant.ActiveRules.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase))
        {
            var protocol = rule.Protocol switch
            {
                NetworkServiceProtocol.Tcp => "TCP",
                NetworkServiceProtocol.Udp => "UDP",
                NetworkServiceProtocol.Both => "TCP + UDP",
                _ => throw new InvalidDataException("Invalid VPN rule protocol.")
            };
            html.Append("<tr><th scope=row><bdi>").Append(WebUtility.HtmlEncode(rule.Name)).Append("</bdi></th>")
                .Append("<td data-label=\"Protocol\">").Append(protocol).Append("</td>")
                .Append("<td data-label=\"Source port\">").Append(Port(rule.SourcePort)).Append("</td>")
                .Append("<td data-label=\"Destination port\">").Append(Port(rule.DestinationPort)).Append("</td>")
                .Append(rule.Broadcast ? "<td class=allowed data-label=\"UDP broadcasts\">Enabled" : "<td data-label=\"UDP broadcasts\">Disabled").Append("</td></tr>");
        }
        html.Append("""
                </tbody></table></div>
              <p class="note">Both devices need matching permissions. Replies are allowed automatically. Ping and router status are available to all members.</p>
            </main></body></html>
            """);
        return Encoding.UTF8.GetBytes(html.ToString());
    }

    private static string Port(int? port) => port?.ToString(CultureInfo.InvariantCulture) ?? "Any";

    private static string Duration(long seconds) => seconds switch
    {
        >= 86400 => $"{seconds / 86400}d {seconds / 3600 % 24}h",
        >= 3600 => $"{seconds / 3600}h {seconds / 60 % 60}m",
        >= 60 => $"{seconds / 60}m {seconds % 60}s",
        _ => $"{seconds}s"
    };

    private const string Styles = """
        :root{color-scheme:dark;background:#0c1016;color:#f2f6fd;font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;
          --muted:#a9b6ca;--line:#2d3746;--mono:"Cascadia Mono",Consolas,ui-monospace,monospace}
        *{box-sizing:border-box}body,h1,h2,p,dd{margin:0}.wrap{width:min(1160px,92%);margin:auto}
        header{background:#10151d;border-bottom:1px solid var(--line)}
        header .wrap,.heading,a{display:flex;align-items:center;gap:10px}header .wrap{min-height:66px}
        strong{font-size:20px;letter-spacing:-.05em}header span{border-left:1px solid #555;padding-left:12px;color:var(--muted)}
        a{margin-left:auto;gap:7px;font-size:13px;color:inherit;text-decoration:none;padding:7px 12px;border:1px solid #394659;border-radius:7px}
        a:hover,a:focus-visible{background:#273345}.heading{justify-content:space-between;flex-wrap:wrap;margin:34px 0 14px}
        h1{font-size:clamp(24px,3vw,29px);letter-spacing:-.045em;line-height:1.2;overflow-wrap:anywhere}
        h2{font-size:17px;letter-spacing:-.02em}p,dt,thead{color:var(--muted);font-size:13px}
        code,dd{font:14px/1.5 var(--mono);user-select:all}p code{color:#fff;font-size:16px;margin-left:6px}
        .panel{background:#151b24;border:1px solid var(--line);border-radius:12px;overflow:hidden}
        .topology,dl{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));text-align:center;gap:8px;padding:19px 10px}
        .topology div{position:relative;display:grid;justify-items:center;gap:4px;color:#8abaff}
        .topology div:nth-child(2){color:#63d9b7}.topology div:last-child{color:#b8a8fa}
        .topology div+div:before{content:"";position:absolute;right:65%;width:70%;top:21px;border-top:1px dashed #516684}
        .topology svg{width:42px;height:42px;stroke:currentColor;stroke-width:1.7;fill:none;stroke-linecap:round;
          padding:9px;border-radius:10px;background:color-mix(in srgb,currentColor 10%,transparent);margin-bottom:4px}
        .topology b{color:#f2f6fd}.topology code{overflow-wrap:anywhere}
        dl{margin:0;border-top:1px solid var(--line);padding-block:12px;background:#111721}
        dd{margin-top:4px}.own th span{background:#143d35;border-color:#22584b;color:#83e9cb}
        table{border-collapse:collapse;width:100%;table-layout:fixed;text-align:left}
        th,td{padding:14px 16px;overflow-wrap:anywhere}th{font-weight:600}thead th{font-weight:500;background:#1c2431}
        th:first-child{width:21%}th:nth-child(2){width:172px}th:last-child{width:140px}
        tbody tr{border-top:1px solid var(--line)}.own{background:#18283f}
        main span{display:inline-block;vertical-align:middle;border:1px solid #305282;color:#b9d6ff;background:#1d3557;border-radius:6px;
          font:12px/1.5 var(--mono);letter-spacing:0;padding:1px 6px;margin-left:4px}
        td:nth-child(3) code{display:block;color:#c1d1e9;font-size:12px}
        td:last-child{font-variant-numeric:tabular-nums}.note{margin:12px 0 34px}
        .rules th:first-child{width:32%}.rules th:not(:first-child){width:17%}
        .rules td{font-variant-numeric:tabular-nums}.rules td:nth-child(2){color:#b8a8fa}.rules td.allowed{color:#63d9b7}
        .rules td:last-child:not(.allowed){color:var(--muted)}
        @media(max-width:900px){
          thead{position:absolute;clip-path:inset(50%);width:1px;height:1px;overflow:hidden}
          tbody tr{display:grid;grid-template-columns:1fr auto;padding:14px;gap:6px 12px}
          tbody tr:first-child{border-top:0}tbody th:first-child,td{width:auto;padding:0}
          td:nth-child(2){text-align:right}td:nth-child(3),td:last-child{grid-column:1/-1}
          td:last-child{font-size:12px;color:var(--muted)}td:last-child::before{content:"Connected for "}
          .rules tbody tr{grid-template-columns:repeat(4,1fr);gap:10px}
          .rules tbody th:first-child{grid-column:1/-1;width:auto}
          .rules td{grid-column:auto;text-align:left;font-size:14px;color:inherit}
          .rules td::before{content:attr(data-label);display:block;color:var(--muted);font-size:12px}}
        @media(max-width:520px){header span{display:none}dl,.topology{grid-template-columns:1fr;text-align:left;gap:12px;padding:14px}
          dl div{display:flex;align-items:baseline;justify-content:space-between;gap:8px}
          .topology div{grid-template-columns:42px 1fr;justify-items:start;gap:0 13px}
          .topology svg{grid-row:span 2;margin:0}.topology div+div:before{display:none}
          dd{font-size:12px;overflow-wrap:anywhere}.heading{margin-top:24px}tbody tr{grid-template-columns:1fr}
          td:nth-child(2){text-align:left}table[aria-labelledby=devices] td:nth-child(3)::before{content:"Fingerprint";font-size:12px;color:var(--muted)}
          .rules tbody tr{grid-template-columns:1fr 1fr}}
        """;
}
