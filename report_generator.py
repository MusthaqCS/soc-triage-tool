from datetime import datetime
from config import ANALYST_NAME, ORGANISATION

COLORS = {"Critical":"#ef4444","High":"#f97316","Medium":"#eab308","Low":"#22c55e"}

def generate_html_report(alerts, output_path):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev = {"Critical":0,"High":0,"Medium":0,"Low":0}
    for a in alerts:
        s = a.get("severity","Low")
        if s in sev: sev[s] += 1

    rows = ""
    for i, a in enumerate(alerts, 1):
        s     = a.get("severity","Low")
        color = COLORS.get(s,"#6b7280")
        intel = a.get("threat_intel",{})
        rows += f"""<tr style="border-bottom:1px solid #1e293b">
          <td style="padding:10px;color:#94a3b8">{i}</td>
          <td style="padding:10px;color:#cbd5e1;font-size:12px">{a.get('timestamp','')}</td>
          <td style="padding:10px"><span style="background:{color};color:#fff;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700">{s}</span></td>
          <td style="padding:10px;color:#e2e8f0;font-weight:600">{a.get('type','')}</td>
          <td style="padding:10px"><code style="background:#1e3a5f;color:#7dd3fc;padding:2px 8px;border-radius:4px;font-size:12px">{a.get('source_ip','')}</code></td>
          <td style="padding:10px;color:#cbd5e1;font-size:13px">{a.get('detail','')}</td>
          <td style="padding:10px;color:{color};font-weight:600">{intel.get('reputation','Unknown')}</td>
          <td style="padding:10px;color:#f1f5f9;text-align:center">{intel.get('risk_score',0)}/100</td>
          <td style="padding:10px;color:#94a3b8;font-size:12px">{a.get('category','')}</td>
        </tr>"""

    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8">
<title>SOC Incident Report</title>
<style>*{{margin:0;padding:0;box-sizing:border-box}}body{{font-family:'Segoe UI',sans-serif;background:#020617;color:#e2e8f0;padding:32px}}table{{width:100%;border-collapse:collapse;background:#0f172a;border-radius:10px;overflow:hidden}}th{{background:#0f172a;color:#60a5fa;padding:12px;text-align:left;font-size:11px;text-transform:uppercase;border-bottom:2px solid #1e3a5f}}tr:hover td{{background:#0f2040}}</style>
</head><body>
<div style="background:#0f172a;border-left:4px solid #3b82f6;border-radius:10px;padding:20px 28px;margin-bottom:28px;display:flex;justify-content:space-between;align-items:center">
  <div><div style="font-size:22px;font-weight:700;color:#60a5fa">🛡️ SOC Incident Report</div>
  <div style="font-size:13px;color:#94a3b8;margin-top:4px">{ORGANISATION} · Analyst: {ANALYST_NAME} · {now}</div></div>
  <div style="display:flex;gap:12px">
    <div style="text-align:center;background:#450a0a;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#ef4444">{sev['Critical']}</div><div style="font-size:11px;color:#94a3b8">CRITICAL</div></div>
    <div style="text-align:center;background:#431407;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#f97316">{sev['High']}</div><div style="font-size:11px;color:#94a3b8">HIGH</div></div>
    <div style="text-align:center;background:#422006;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#eab308">{sev['Medium']}</div><div style="font-size:11px;color:#94a3b8">MEDIUM</div></div>
    <div style="text-align:center;background:#052e16;padding:12px 20px;border-radius:8px"><div style="font-size:28px;font-weight:800;color:#22c55e">{sev['Low']}</div><div style="font-size:11px;color:#94a3b8">LOW</div></div>
  </div>
</div>
<table><thead><tr><th>#</th><th>Timestamp</th><th>Severity</th><th>Alert Type</th><th>Source IP</th><th>Detail</th><th>Reputation</th><th>Risk</th><th>Category</th></tr></thead>
<tbody>{rows}</tbody></table>
<div style="margin-top:24px;color:#334155;font-size:12px;text-align:center">SOC Log Analysis Tool · Built by {ANALYST_NAME}</div>
</body></html>"""

    import os
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w") as f:
        f.write(html)
    print(f"  [✓] Report saved → {output_path}")
