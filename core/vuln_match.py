"""
ECHO Vulnerability Matching Module

Matches discovered services and versions to known CVEs and vulnerabilities.

Security requirements:
- Read-only CVE database lookups
- No automatic exploitation
- Clear severity reporting
- Audit all vulnerability matches
"""

import json
from pathlib import Path
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass

from core.findings import Findings, VulnerabilityFinding, FindingsManager
from core import audit


# Simplified CVE database (in production, load from external file or API)
CVE_DATABASE = {
    "apache": {
        "2.4.49": [
            {
                "cve_id": "CVE-2021-41773",
                "name": "Apache HTTP Server Path Traversal",
                "severity": "critical",
                "cvss_score": 7.5,
                "description": "Path traversal and remote code execution vulnerability",
                "exploitable": True,
                "exploit_available": True,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
                    "https://httpd.apache.org/security/vulnerabilities_24.html"
                ]
            }
        ],
        "2.4.50": [
            {
                "cve_id": "CVE-2021-42013",
                "name": "Apache HTTP Server Path Traversal (Incomplete Fix)",
                "severity": "critical",
                "cvss_score": 9.8,
                "description": "Path traversal and RCE (incomplete fix for CVE-2021-41773)",
                "exploitable": True,
                "exploit_available": True,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2021-42013"
                ]
            }
        ]
    },
    "openssh": {
        "7.4": [
            {
                "cve_id": "CVE-2018-15473",
                "name": "OpenSSH User Enumeration",
                "severity": "medium",
                "cvss_score": 5.3,
                "description": "Username enumeration via timing attack",
                "exploitable": False,
                "exploit_available": True,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2018-15473"
                ]
            }
        ]
    },
    "vsftpd": {
        "2.3.4": [
            {
                "cve_id": "CVE-2011-2523",
                "name": "vsftpd Backdoor",
                "severity": "critical",
                "cvss_score": 10.0,
                "description": "Backdoor command execution (smiley face backdoor)",
                "exploitable": True,
                "exploit_available": True,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2011-2523",
                    "https://www.rapid7.com/db/modules/exploit/unix/ftp/vsftpd_234_backdoor/"
                ]
            }
        ]
    },
    "mysql": {
        "5.5": [
            {
                "cve_id": "CVE-2016-6662",
                "name": "MySQL Configuration File Injection",
                "severity": "high",
                "cvss_score": 9.0,
                "description": "Configuration file injection leading to privilege escalation",
                "exploitable": True,
                "exploit_available": False,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2016-6662"
                ]
            }
        ]
    },
    "nginx": {
        "1.3.9-1.4.0": [
            {
                "cve_id": "CVE-2013-2028",
                "name": "Nginx Chunked Encoding Stack Buffer Overflow",
                "severity": "high",
                "cvss_score": 7.5,
                "description": "Stack buffer overflow in chunked encoding",
                "exploitable": True,
                "exploit_available": False,
                "references": [
                    "https://nvd.nist.gov/vuln/detail/CVE-2013-2028"
                ]
            }
        ]
    }
}


@dataclass
class VulnerabilityMatch:
    """Result of vulnerability matching"""
    port: int
    service: str
    product: str
    version: str
    vulnerabilities: List[Dict]


class VulnerabilityMatcher:
    """
    Matches services to known CVEs
    
    Features:
    - Service version matching
    - CVE database lookups
    - Severity assessment
    - Exploitability flagging
    """
    
    def __init__(self, cve_database: Optional[Dict] = None):
        """
        Initialize vulnerability matcher
        
        Args:
            cve_database: Custom CVE database (default: built-in database)
        """
        self.cve_database = cve_database or CVE_DATABASE
    
    def match_findings(self, findings: Findings) -> Findings:
        """
        Match findings against CVE database
        
        Args:
            findings: Findings object with port scan results
            
        Returns:
            Updated Findings object with vulnerability findings
        """
        audit.log_event('vuln_match_start', {
            'scan_id': findings.scan_id,
            'target': findings.target,
            'open_ports': len(findings.open_ports)
        })
        
        vulnerabilities = []
        vuln_id_counter = 1
        
        # Match each open port
        for port_finding in findings.open_ports:
            if not port_finding.product or not port_finding.version:
                continue
            
            # Normalize product name
            product_normalized = self._normalize_product_name(port_finding.product)
            
            # Look up in CVE database
            matches = self._lookup_cves(
                product_normalized,
                port_finding.version
            )
            
            for cve in matches:
                vuln = VulnerabilityFinding(
                    vuln_id=f"VULN-{vuln_id_counter:03d}",
                    cve_id=cve.get('cve_id'),
                    name=cve.get('name', 'Unknown Vulnerability'),
                    severity=cve.get('severity', 'unknown'),
                    cvss_score=cve.get('cvss_score'),
                    port=port_finding.port,
                    service=port_finding.service,
                    product=port_finding.product,
                    version=port_finding.version,
                    description=cve.get('description'),
                    exploitable=cve.get('exploitable', False),
                    exploit_available=cve.get('exploit_available', False),
                    references=cve.get('references', [])
                )
                
                vulnerabilities.append(vuln)
                vuln_id_counter += 1
                
                # Audit log the match
                audit.log_event('vulnerability_matched', {
                    'scan_id': findings.scan_id,
                    'cve_id': cve.get('cve_id'),
                    'severity': cve.get('severity'),
                    'port': port_finding.port,
                    'service': port_finding.service
                })
        
        # Update findings
        findings.vulnerabilities = vulnerabilities
        
        audit.log_event('vuln_match_complete', {
            'scan_id': findings.scan_id,
            'vulnerabilities_found': len(vulnerabilities)
        })
        
        return findings
    
    def _normalize_product_name(self, product: str) -> str:
        """
        Normalize product name for database lookup
        
        Args:
            product: Raw product name from banner
            
        Returns:
            Normalized product name
        """
        product_lower = product.lower()
        
        # Common normalizations
        if 'apache' in product_lower and 'httpd' in product_lower:
            return 'apache'
        elif 'openssh' in product_lower:
            return 'openssh'
        elif 'vsftpd' in product_lower or 'vsftp' in product_lower:
            return 'vsftpd'
        elif 'mysql' in product_lower:
            return 'mysql'
        elif 'nginx' in product_lower:
            return 'nginx'
        elif 'microsoft-iis' in product_lower or 'iis' in product_lower:
            return 'iis'
        
        return product_lower
    
    def _lookup_cves(self, product: str, version: str) -> List[Dict]:
        """
        Look up CVEs for a product version
        
        Args:
            product: Normalized product name
            version: Version string
            
        Returns:
            List of CVE records
        """
        if product not in self.cve_database:
            return []
        
        product_cves = self.cve_database[product]
        matches = []
        
        # Exact version match
        if version in product_cves:
            matches.extend(product_cves[version])
        
        # Range match (e.g., "1.3.9-1.4.0")
        for version_range, cves in product_cves.items():
            if '-' in version_range:
                if self._version_in_range(version, version_range):
                    matches.extend(cves)
        
        return matches
    
    def _version_in_range(self, version: str, version_range: str) -> bool:
        """
        Check if version is in a range
        
        Args:
            version: Version to check (e.g., "1.3.10")
            version_range: Range string (e.g., "1.3.9-1.4.0")
            
        Returns:
            True if version is in range
        """
        try:
            start, end = version_range.split('-')
            
            # Simple string comparison (works for most versions)
            # In production, use proper version comparison library
            return start <= version <= end
        except:
            return False
    
    def load_cve_database_from_file(self, filepath: Path) -> bool:
        """
        Load CVE database from JSON file
        
        Args:
            filepath: Path to CVE database JSON file
            
        Returns:
            True if loaded successfully
        """
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                self.cve_database = json.load(f)
            
            audit.log_event('cve_database_loaded', {
                'filepath': str(filepath),
                'products': len(self.cve_database)
            })
            
            return True
        except Exception as e:
            audit.log_security_error(
                'cve_database_load_error',
                f"Failed to load CVE database from {filepath}: {e}",
                severity='medium'
            )
            return False


def match_vulnerabilities(scan_id: str) -> Tuple[bool, Optional[Findings]]:
    """
    Convenience function to match vulnerabilities for a scan
    
    Args:
        scan_id: Scan ID to match vulnerabilities for
        
    Returns:
        Tuple of (success, updated_findings)
    """
    try:
        # Load findings
        manager = FindingsManager()
        findings = manager.load_findings(scan_id)
        
        # Verify integrity first
        if not manager.verify_integrity(scan_id):
            audit.log_security_error(
                'vuln_match_integrity_failed',
                f"Cannot match vulnerabilities: findings {scan_id} failed integrity check",
                severity='high'
            )
            return False, None
        
        # Match vulnerabilities
        matcher = VulnerabilityMatcher()
        updated_findings = matcher.match_findings(findings)
        
        # Save updated findings
        findings_file = manager.save_findings(updated_findings)
        
        return True, updated_findings
        
    except Exception as e:
        audit.log_security_error(
            'vuln_match_error',
            f"Error matching vulnerabilities for {scan_id}: {e}",
            severity='medium'
        )
        return False, None


def export_cve_database_template(filepath: Path):
    """
    Export template CVE database to file
    
    Args:
        filepath: Path to export template
    """
    template = {
        "product_name": {
            "version": [
                {
                    "cve_id": "CVE-YYYY-XXXXX",
                    "name": "Vulnerability Name",
                    "severity": "critical|high|medium|low|info",
                    "cvss_score": 0.0,
                    "description": "Description of vulnerability",
                    "exploitable": False,
                    "exploit_available": False,
                    "references": [
                        "https://nvd.nist.gov/vuln/detail/CVE-YYYY-XXXXX"
                    ]
                }
            ]
        }
    }
    
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(template, f, indent=2)
