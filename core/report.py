"""
ECHO Report Generation Module

Generates human-readable reports from findings in multiple formats.

Formats supported:
- Text (console output)
- Markdown
- HTML
- JSON (raw findings export)
"""

from pathlib import Path
from typing import Optional
from datetime import datetime

from core.findings import Findings, FindingsManager


class ReportGenerator:
    """
    Generates reports from findings in various formats
    """
    
    def __init__(self):
        self.manager = FindingsManager()
    
    def generate_text_report(self, findings: Findings) -> str:
        """
        Generate plain text report
        
        Args:
            findings: Findings object
            
        Returns:
            Text report string
        """
        lines = []
        lines.append("=" * 80)
        lines.append("ECHO VAPT TOOLKIT - SECURITY ASSESSMENT REPORT")
        lines.append("=" * 80)
        lines.append("")
        
        # Header
        lines.append(f"Scan ID: {findings.scan_id}")
        lines.append(f"Target: {findings.target}")
        lines.append(f"Target IPs: {', '.join(findings.target_ips)}")
        lines.append(f"Timestamp: {findings.timestamp}")
        lines.append(f"Phase: {findings.phase}")
        if findings.scan_duration_seconds:
            lines.append(f"Duration: {findings.scan_duration_seconds:.2f}s")
        lines.append("")
        
        # Summary
        lines.append("-" * 80)
        lines.append("EXECUTIVE SUMMARY")
        lines.append("-" * 80)
        lines.append(f"Open Ports: {len(findings.open_ports)}")
        lines.append(f"Web Services Checked: {len(findings.web_checks)}")
        lines.append(f"Vulnerabilities Found: {len(findings.vulnerabilities)}")
        lines.append("")
        
        # Vulnerability summary by severity
        if findings.vulnerabilities:
            by_severity = {}
            for vuln in findings.vulnerabilities:
                sev = vuln.severity
                by_severity[sev] = by_severity.get(sev, 0) + 1
            
            lines.append("Vulnerability Breakdown:")
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                if sev in by_severity:
                    lines.append(f"  {sev.capitalize()}: {by_severity[sev]}")
        lines.append("")
        
        # Open Ports
        if findings.open_ports:
            lines.append("-" * 80)
            lines.append("OPEN PORTS")
            lines.append("-" * 80)
            for port in findings.open_ports:
                service_info = f"{port.port}/{port.protocol} - {port.service}"
                if port.product:
                    service_info += f" ({port.product}"
                    if port.version:
                        service_info += f" {port.version}"
                    service_info += ")"
                lines.append(f"  {service_info}")
                if port.banner:
                    lines.append(f"    Banner: {port.banner[:100]}...")
            lines.append("")
        
        # Web Security Checks
        if findings.web_checks:
            lines.append("-" * 80)
            lines.append("WEB SECURITY ANALYSIS")
            lines.append("-" * 80)
            for url, web_check in findings.web_checks.items():
                lines.append(f"\n{url}")
                if web_check.error:
                    lines.append(f"  Error: {web_check.error}")
                    continue
                
                lines.append(f"  Status: {web_check.status_code}")
                if web_check.server:
                    lines.append(f"  Server: {web_check.server}")
                
                # Security headers
                missing = [h for h in web_check.security_headers if not h.present]
                if missing:
                    lines.append(f"\n  Missing Security Headers ({len(missing)}):")
                    for header in missing:
                        lines.append(f"    - {header.header_name} ({header.severity})")
                
                # SSL issues
                if web_check.ssl_info and web_check.ssl_info.issues:
                    lines.append(f"\n  SSL/TLS Issues:")
                    for issue in web_check.ssl_info.issues:
                        lines.append(f"    - {issue}")
            lines.append("")
        
        # Vulnerabilities
        if findings.vulnerabilities:
            lines.append("-" * 80)
            lines.append("VULNERABILITIES")
            lines.append("-" * 80)
            
            # Group by severity
            by_severity = {}
            for vuln in findings.vulnerabilities:
                sev = vuln.severity
                if sev not in by_severity:
                    by_severity[sev] = []
                by_severity[sev].append(vuln)
            
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                if sev not in by_severity:
                    continue
                
                lines.append(f"\n{sev.upper()} SEVERITY:")
                for vuln in by_severity[sev]:
                    lines.append(f"\n  [{vuln.vuln_id}] {vuln.name}")
                    if vuln.cve_id:
                        lines.append(f"  CVE: {vuln.cve_id}")
                    lines.append(f"  Port: {vuln.port} ({vuln.service})")
                    lines.append(f"  Product: {vuln.product} {vuln.version}")
                    if vuln.cvss_score:
                        lines.append(f"  CVSS Score: {vuln.cvss_score}/10.0")
                    if vuln.description:
                        lines.append(f"  Description: {vuln.description}")
                    if vuln.exploitable:
                        lines.append(f"  Exploitable: YES")
                    if vuln.references:
                        lines.append(f"  References:")
                        for ref in vuln.references[:3]:
                            lines.append(f"    {ref}")
        
        lines.append("")
        lines.append("=" * 80)
        lines.append("END OF REPORT")
        lines.append("=" * 80)
        
        return "\n".join(lines)
    
    def generate_markdown_report(self, findings: Findings) -> str:
        """
        Generate Markdown report
        
        Args:
            findings: Findings object
            
        Returns:
            Markdown report string
        """
        lines = []
        lines.append("# ECHO VAPT Security Assessment Report")
        lines.append("")
        lines.append(f"**Scan ID:** `{findings.scan_id}`  ")
        lines.append(f"**Target:** {findings.target}  ")
        lines.append(f"**Target IPs:** {', '.join(findings.target_ips)}  ")
        lines.append(f"**Timestamp:** {findings.timestamp}  ")
        lines.append(f"**Phase:** {findings.phase}  ")
        if findings.scan_duration_seconds:
            lines.append(f"**Duration:** {findings.scan_duration_seconds:.2f}s  ")
        lines.append("")
        
        # Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"- **Open Ports:** {len(findings.open_ports)}")
        lines.append(f"- **Web Services Checked:** {len(findings.web_checks)}")
        lines.append(f"- **Vulnerabilities Found:** {len(findings.vulnerabilities)}")
        lines.append("")
        
        if findings.vulnerabilities:
            by_severity = {}
            for vuln in findings.vulnerabilities:
                sev = vuln.severity
                by_severity[sev] = by_severity.get(sev, 0) + 1
            
            lines.append("### Vulnerability Breakdown")
            lines.append("")
            lines.append("| Severity | Count |")
            lines.append("|----------|-------|")
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                if sev in by_severity:
                    lines.append(f"| {sev.capitalize()} | {by_severity[sev]} |")
            lines.append("")
        
        # Open Ports
        if findings.open_ports:
            lines.append("## Open Ports")
            lines.append("")
            lines.append("| Port | Protocol | Service | Product | Version |")
            lines.append("|------|----------|---------|---------|---------|")
            for port in findings.open_ports:
                product = port.product or "-"
                version = port.version or "-"
                lines.append(f"| {port.port} | {port.protocol} | {port.service} | {product} | {version} |")
            lines.append("")
        
        # Web Security
        if findings.web_checks:
            lines.append("## Web Security Analysis")
            lines.append("")
            for url, wc in findings.web_checks.items():
                lines.append(f"### {url}")
                lines.append("")
                if wc.error:
                    lines.append(f"**Error:** {wc.error}")
                    lines.append("")
                    continue
                
                lines.append(f"- **Status Code:** {wc.status_code}")
                if wc.server:
                    lines.append(f"- **Server:** {wc.server}")
                lines.append("")
                
                missing = [h for h in wc.security_headers if not h.present]
                if missing:
                    lines.append("**Missing Security Headers:**")
                    lines.append("")
                    for h in missing:
                        lines.append(f"- `{h.header_name}` ({h.severity})")
                    lines.append("")
        
        # Vulnerabilities
        if findings.vulnerabilities:
            lines.append("## Vulnerabilities")
            lines.append("")
            
            by_severity = {}
            for vuln in findings.vulnerabilities:
                sev = vuln.severity
                if sev not in by_severity:
                    by_severity[sev] = []
                by_severity[sev].append(vuln)
            
            for sev in ['critical', 'high', 'medium', 'low', 'info']:
                if sev not in by_severity:
                    continue
                
                lines.append(f"### {sev.upper()} Severity")
                lines.append("")
                
                for vuln in by_severity[sev]:
                    lines.append(f"#### [{vuln.vuln_id}] {vuln.name}")
                    lines.append("")
                    if vuln.cve_id:
                        lines.append(f"**CVE:** {vuln.cve_id}  ")
                    lines.append(f"**Port:** {vuln.port} ({vuln.service})  ")
                    lines.append(f"**Product:** {vuln.product} {vuln.version}  ")
                    if vuln.cvss_score:
                        lines.append(f"**CVSS Score:** {vuln.cvss_score}/10.0  ")
                    if vuln.description:
                        lines.append(f"**Description:** {vuln.description}  ")
                    if vuln.exploitable:
                        lines.append(f"**Exploitable:** YES  ")
                    if vuln.references:
                        lines.append(f"**References:**")
                        for ref in vuln.references:
                            lines.append(f"- {ref}")
                    lines.append("")
        
        lines.append("---")
        lines.append("*Report generated by ECHO VAPT Toolkit*")
        
        return "\n".join(lines)
    
    def generate_html_report(self, findings: Findings) -> str:
        """
        Generate HTML report with CSS styling
        
        Args:
            findings: Findings object
            
        Returns:
            HTML report string
        """
        # Simple HTML template
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>ECHO Security Assessment Report - {findings.target}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
        h1 {{ color: #333; border-bottom: 3px solid #007bff; padding-bottom: 10px; }}
        h2 {{ color: #555; border-bottom: 2px solid #ccc; padding-bottom: 5px; margin-top: 30px; }}
        h3 {{ color: #666; }}
        .meta {{ background: #f8f9fa; padding: 15px; border-left: 4px solid #007bff; margin: 20px 0; }}
        .meta p {{ margin: 5px 0; }}
        .summary {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 20px 0; }}
        .summary-box {{ background: #e9ecef; padding: 20px; text-align: center; border-radius: 5px; }}
        .summary-box h3 {{ margin: 0 0 10px 0; font-size: 2em; color: #007bff; }}
        .summary-box p {{ margin: 0; color: #666; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: #007bff; color: white; }}
        .critical {{ color: #dc3545; font-weight: bold; }}
        .high {{ color: #fd7e14; font-weight: bold; }}
        .medium {{ color: #ffc107; font-weight: bold; }}
        .low {{ color: #17a2b8; }}
        .vuln-box {{ background: #f8f9fa; padding: 15px; margin: 10px 0; border-left: 4px solid #dc3545; }}
        .vuln-box.high {{ border-left-color: #fd7e14; }}
        .vuln-box.medium {{ border-left-color: #ffc107; }}
        .vuln-box.low {{ border-left-color: #17a2b8; }}
        .badge {{ display: inline-block; padding: 5px 10px; border-radius: 3px; font-size: 0.9em; }}
        .badge-critical {{ background: #dc3545; color: white; }}
        .badge-high {{ background: #fd7e14; color: white; }}
        .badge-medium {{ background: #ffc107; color: black; }}
        .badge-low {{ background: #17a2b8; color: white; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>ECHO VAPT Security Assessment Report</h1>
        
        <div class="meta">
            <p><strong>Scan ID:</strong> {findings.scan_id}</p>
            <p><strong>Target:</strong> {findings.target}</p>
            <p><strong>Target IPs:</strong> {', '.join(findings.target_ips)}</p>
            <p><strong>Timestamp:</strong> {findings.timestamp}</p>
            <p><strong>Phase:</strong> {findings.phase}</p>
            {'<p><strong>Duration:</strong> ' + f'{findings.scan_duration_seconds:.2f}s</p>' if findings.scan_duration_seconds else ''}
        </div>
        
        <div class="summary">
            <div class="summary-box">
                <h3>{len(findings.open_ports)}</h3>
                <p>Open Ports</p>
            </div>
            <div class="summary-box">
                <h3>{len(findings.web_checks)}</h3>
                <p>Web Services</p>
            </div>
            <div class="summary-box">
                <h3>{len(findings.vulnerabilities)}</h3>
                <p>Vulnerabilities</p>
            </div>
        </div>
"""
        
        # Open ports table
        if findings.open_ports:
            html += """
        <h2>Open Ports</h2>
        <table>
            <tr>
                <th>Port</th>
                <th>Protocol</th>
                <th>Service</th>
                <th>Product</th>
                <th>Version</th>
            </tr>
"""
            for port in findings.open_ports:
                html += f"""            <tr>
                <td>{port.port}</td>
                <td>{port.protocol}</td>
                <td>{port.service}</td>
                <td>{port.product or '-'}</td>
                <td>{port.version or '-'}</td>
            </tr>
"""
            html += "        </table>\n"
        
        # Vulnerabilities
        if findings.vulnerabilities:
            html += "        <h2>Vulnerabilities</h2>\n"
            
            by_severity = {}
            for vuln in findings.vulnerabilities:
                sev = vuln.severity
                if sev not in by_severity:
                    by_severity[sev] = []
                by_severity[sev].append(vuln)
            
            for sev in ['critical', 'high', 'medium', 'low']:
                if sev not in by_severity:
                    continue
                
                html += f"        <h3>{sev.upper()} Severity</h3>\n"
                
                for vuln in by_severity[sev]:
                    html += f'        <div class="vuln-box {sev}">\n'
                    html += f'            <h4>[{vuln.vuln_id}] {vuln.name} <span class="badge badge-{sev}">{sev.upper()}</span></h4>\n'
                    if vuln.cve_id:
                        html += f'            <p><strong>CVE:</strong> {vuln.cve_id}</p>\n'
                    html += f'            <p><strong>Port:</strong> {vuln.port} ({vuln.service})</p>\n'
                    html += f'            <p><strong>Product:</strong> {vuln.product} {vuln.version}</p>\n'
                    if vuln.cvss_score:
                        html += f'            <p><strong>CVSS Score:</strong> {vuln.cvss_score}/10.0</p>\n'
                    if vuln.description:
                        html += f'            <p><strong>Description:</strong> {vuln.description}</p>\n'
                    if vuln.exploitable:
                        html += f'            <p><strong>Exploitable:</strong> <span class="critical">YES</span></p>\n'
                    html += "        </div>\n"
        
        html += """    </div>
</body>
</html>"""
        
        return html
    
    def save_report(
        self,
        scan_id: str,
        output_format: str = 'text',
        output_path: Optional[Path] = None
    ) -> Path:
        """
        Generate and save report to file
        
        Args:
            scan_id: Scan ID
            output_format: Format (text, markdown, html, json)
            output_path: Output file path (default: auto-generated)
            
        Returns:
            Path to saved report
        """
        # Load findings
        findings = self.manager.load_findings(scan_id)
        
        # Generate report
        if output_format == 'text':
            content = self.generate_text_report(findings)
            ext = 'txt'
        elif output_format == 'markdown':
            content = self.generate_markdown_report(findings)
            ext = 'md'
        elif output_format == 'html':
            content = self.generate_html_report(findings)
            ext = 'html'
        elif output_format == 'json':
            import json
            content = json.dumps(findings.to_dict(include_hmac=False), indent=2)
            ext = 'json'
        else:
            raise ValueError(f"Unknown format: {output_format}")
        
        # Determine output path
        if not output_path:
            output_path = Path.cwd() / f"{scan_id}_report.{ext}"
        
        # Write report
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(content)
        
        return output_path
