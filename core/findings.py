"""
ECHO Findings Aggregation Module

Aggregates scan results (recon, web checks, vulnerabilities) into findings.json
with HMAC integrity protection.

Security requirements:
- HMAC-SHA256 signature for integrity
- Structured JSON format
- Timestamp all findings
- Link to authorized targets
- Never include secrets in findings
"""

import json
import hmac
import hashlib
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any
from datetime import datetime, timezone

from core.config import Config
from core import audit


@dataclass
class PortFinding:
    """Port scan finding"""
    port: int
    protocol: str  # tcp, udp
    state: str  # open, closed, filtered
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    banner: Optional[str] = None
    response_time_ms: Optional[float] = None


@dataclass
class SecurityHeaderFinding:
    """Security header finding"""
    header_name: str
    present: bool
    value: Optional[str] = None
    severity: str = 'low'
    issues: List[str] = field(default_factory=list)
    recommendation: Optional[str] = None


@dataclass
class SSLFinding:
    """SSL/TLS certificate finding"""
    cert_valid: bool
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_expires: Optional[str] = None  # ISO format string
    days_until_expiry: Optional[int] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    self_signed: bool = False
    hostname_mismatch: bool = False
    expired: bool = False
    issues: List[str] = field(default_factory=list)


@dataclass
class WebCheckFinding:
    """Web security check finding"""
    url: str
    status_code: Optional[int] = None
    server: Optional[str] = None
    powered_by: Optional[str] = None
    redirect_chain: List[str] = field(default_factory=list)
    security_headers: List[SecurityHeaderFinding] = field(default_factory=list)
    ssl_info: Optional[SSLFinding] = None
    allowed_methods: List[str] = field(default_factory=list)
    insecure_cookies: List[Dict[str, str]] = field(default_factory=list)
    response_time_ms: Optional[float] = None
    error: Optional[str] = None


@dataclass
class VulnerabilityFinding:
    """Vulnerability finding"""
    vuln_id: str  # Internal ID (e.g., VULN-001)
    cve_id: Optional[str] = None  # CVE identifier
    name: str = "Unknown Vulnerability"
    severity: str = 'unknown'  # critical, high, medium, low, info
    cvss_score: Optional[float] = None
    port: Optional[int] = None
    service: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    description: Optional[str] = None
    exploitable: bool = False
    exploit_available: bool = False
    references: List[str] = field(default_factory=list)


@dataclass
class Findings:
    """Complete findings from a scan"""
    scan_id: str
    target: str  # Original target (IP or hostname)
    target_ips: List[str]  # Resolved IPs
    timestamp: str  # ISO format
    phase: str  # 'scan' or 'exploit'
    
    # Recon findings
    open_ports: List[PortFinding] = field(default_factory=list)
    
    # Web check findings
    web_checks: Dict[str, WebCheckFinding] = field(default_factory=dict)
    
    # Vulnerability findings
    vulnerabilities: List[VulnerabilityFinding] = field(default_factory=list)
    
    # Metadata
    scan_duration_seconds: Optional[float] = None
    scanner_version: str = "1.0.0"
    
    # HMAC signature (computed separately)
    hmac: Optional[str] = None
    
    def to_dict(self, include_hmac: bool = False) -> Dict[str, Any]:
        """
        Convert findings to dictionary
        
        Args:
            include_hmac: Whether to include HMAC field (default: False for signing)
            
        Returns:
            Dictionary representation
        """
        data = {
            'scan_id': self.scan_id,
            'target': self.target,
            'target_ips': self.target_ips,
            'timestamp': self.timestamp,
            'phase': self.phase,
            'open_ports': [asdict(p) for p in self.open_ports],
            'web_checks': {
                url: self._web_check_to_dict(wc) 
                for url, wc in self.web_checks.items()
            },
            'vulnerabilities': [asdict(v) for v in self.vulnerabilities],
            'scan_duration_seconds': self.scan_duration_seconds,
            'scanner_version': self.scanner_version
        }
        
        if include_hmac and self.hmac:
            data['hmac'] = self.hmac
        
        return data
    
    def _web_check_to_dict(self, wc: WebCheckFinding) -> Dict[str, Any]:
        """Convert WebCheckFinding to dict (handles nested dataclasses)"""
        result = {
            'url': wc.url,
            'status_code': wc.status_code,
            'server': wc.server,
            'powered_by': wc.powered_by,
            'redirect_chain': wc.redirect_chain,
            'security_headers': [asdict(h) for h in wc.security_headers],
            'ssl_info': asdict(wc.ssl_info) if wc.ssl_info else None,
            'allowed_methods': wc.allowed_methods,
            'insecure_cookies': wc.insecure_cookies,
            'response_time_ms': wc.response_time_ms,
            'error': wc.error
        }
        return result
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'Findings':
        """
        Create Findings from dictionary
        
        Args:
            data: Dictionary data
            
        Returns:
            Findings object
        """
        # Parse open ports
        open_ports = [PortFinding(**p) for p in data.get('open_ports', [])]
        
        # Parse web checks
        web_checks = {}
        for url, wc_data in data.get('web_checks', {}).items():
            # Parse security headers
            headers = [SecurityHeaderFinding(**h) for h in wc_data.get('security_headers', [])]
            
            # Parse SSL info
            ssl_info = None
            if wc_data.get('ssl_info'):
                ssl_info = SSLFinding(**wc_data['ssl_info'])
            
            web_checks[url] = WebCheckFinding(
                url=wc_data['url'],
                status_code=wc_data.get('status_code'),
                server=wc_data.get('server'),
                powered_by=wc_data.get('powered_by'),
                redirect_chain=wc_data.get('redirect_chain', []),
                security_headers=headers,
                ssl_info=ssl_info,
                allowed_methods=wc_data.get('allowed_methods', []),
                insecure_cookies=wc_data.get('insecure_cookies', []),
                response_time_ms=wc_data.get('response_time_ms'),
                error=wc_data.get('error')
            )
        
        # Parse vulnerabilities
        vulnerabilities = [VulnerabilityFinding(**v) for v in data.get('vulnerabilities', [])]
        
        return cls(
            scan_id=data['scan_id'],
            target=data['target'],
            target_ips=data['target_ips'],
            timestamp=data['timestamp'],
            phase=data['phase'],
            open_ports=open_ports,
            web_checks=web_checks,
            vulnerabilities=vulnerabilities,
            scan_duration_seconds=data.get('scan_duration_seconds'),
            scanner_version=data.get('scanner_version', '1.0.0'),
            hmac=data.get('hmac')
        )


class FindingsManager:
    """
    Manages findings storage, retrieval, and integrity verification
    """
    
    def __init__(self, findings_dir: Optional[Path] = None):
        """
        Initialize findings manager
        
        Args:
            findings_dir: Directory to store findings (default: ~/.echo/findings/)
        """
        self.config = Config()
        
        if findings_dir:
            self.findings_dir = Path(findings_dir)
        else:
            self.findings_dir = self.config.CONFIG_DIR / 'findings'
        
        self.findings_dir.mkdir(parents=True, exist_ok=True)
    
    def save_findings(self, findings: Findings) -> Path:
        """
        Save findings to disk with HMAC signature
        
        Args:
            findings: Findings object to save
            
        Returns:
            Path to saved findings file
            
        Raises:
            ValueError: If findings validation fails
        """
        # Validate scan_id
        if not findings.scan_id:
            raise ValueError("Findings must have a scan_id")
        
        # Generate HMAC signature
        hmac_key = self.config.load_hmac_key(findings.scan_id)
        
        # Serialize findings without HMAC
        findings_dict = findings.to_dict(include_hmac=False)
        findings_json = json.dumps(findings_dict, sort_keys=True, indent=2)
        
        # Compute HMAC
        signature = hmac.new(
            hmac_key,
            findings_json.encode('utf-8'),
            hashlib.sha256
        ).hexdigest()
        
        # Add HMAC to findings
        findings.hmac = signature
        findings_dict['hmac'] = signature
        
        # Save to file
        findings_file = self.findings_dir / f"{findings.scan_id}.json"
        
        with open(findings_file, 'w', encoding='utf-8') as f:
            json.dump(findings_dict, f, indent=2)
        
        # Audit log
        audit.log_scan_complete(
            scan_id=findings.scan_id,
            target=findings.target,
            findings_count=len(findings.open_ports) + len(findings.vulnerabilities),
            status='success'
        )
        
        return findings_file
    
    def load_findings(self, scan_id: str) -> Findings:
        """
        Load findings from disk
        
        Args:
            scan_id: Scan ID
            
        Returns:
            Findings object
            
        Raises:
            FileNotFoundError: If findings file doesn't exist
        """
        findings_file = self.findings_dir / f"{scan_id}.json"
        
        if not findings_file.exists():
            raise FileNotFoundError(f"Findings file not found: {findings_file}")
        
        with open(findings_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        return Findings.from_dict(data)
    
    def verify_integrity(self, scan_id: str) -> bool:
        """
        Verify HMAC integrity of findings
        
        Args:
            scan_id: Scan ID
            
        Returns:
            True if integrity verified, False otherwise
        """
        try:
            findings = self.load_findings(scan_id)
            
            if not findings.hmac:
                audit.log_security_error(
                    'findings_missing_hmac',
                    f"Findings {scan_id} missing HMAC signature",
                    severity='high'
                )
                return False
            
            # Load HMAC key
            hmac_key = self.config.load_hmac_key(scan_id)
            
            # Recompute HMAC
            findings_dict = findings.to_dict(include_hmac=False)
            findings_json = json.dumps(findings_dict, sort_keys=True, indent=2)
            
            expected_signature = hmac.new(
                hmac_key,
                findings_json.encode('utf-8'),
                hashlib.sha256
            ).hexdigest()
            
            # Compare signatures (constant-time comparison)
            valid = hmac.compare_digest(findings.hmac, expected_signature)
            
            # Audit log
            audit.log_integrity_verification(
                scan_id=scan_id,
                valid=valid,
                reason='HMAC verification' if valid else 'HMAC mismatch - possible tampering'
            )
            
            if not valid:
                audit.log_security_error(
                    'findings_integrity_violation',
                    f"Findings {scan_id} failed HMAC verification - possible tampering",
                    severity='critical'
                )
            
            return valid
            
        except Exception as e:
            audit.log_security_error(
                'findings_verification_error',
                f"Error verifying findings {scan_id}: {e}",
                severity='high'
            )
            return False
    
    def list_findings(self) -> List[str]:
        """
        List all available findings
        
        Returns:
            List of scan IDs
        """
        findings_files = self.findings_dir.glob('*.json')
        scan_ids = [f.stem for f in findings_files]
        return sorted(scan_ids)
    
    def delete_findings(self, scan_id: str) -> bool:
        """
        Delete findings and associated HMAC key
        
        Args:
            scan_id: Scan ID
            
        Returns:
            True if deleted, False if not found
        """
        findings_file = self.findings_dir / f"{scan_id}.json"
        
        if not findings_file.exists():
            return False
        
        # Delete findings file
        findings_file.unlink()
        
        # Delete HMAC key
        try:
            key_file = self.config.KEYS_DIR / f"{scan_id}.key"
            if key_file.exists():
                key_file.unlink()
        except Exception as e:
            audit.log_security_error(
                'key_deletion_error',
                f"Error deleting HMAC key for {scan_id}: {e}",
                severity='medium'
            )
        
        audit.log_event('findings_deleted', {'scan_id': scan_id})
        
        return True


def create_findings_from_scan(
    scan_id: str,
    target: str,
    target_ips: List[str],
    port_results: List[Any] = None,
    web_results: Dict[str, Any] = None,
    vuln_results: List[Any] = None,
    scan_duration: Optional[float] = None
) -> Findings:
    """
    Convenience function to create Findings object from scan results
    
    Args:
        scan_id: Unique scan identifier
        target: Original target (IP or hostname)
        target_ips: List of resolved IP addresses
        port_results: List of PortScanResult objects from recon
        web_results: Dict of URL -> WebCheckResult objects
        vuln_results: List of vulnerability findings
        scan_duration: Scan duration in seconds
        
    Returns:
        Findings object ready to be saved
    """
    # Convert port results
    open_ports = []
    if port_results:
        for pr in port_results:
            open_ports.append(PortFinding(
                port=pr.port,
                protocol=pr.protocol,
                state=pr.state,
                service=pr.service,
                product=pr.product,
                version=pr.version,
                banner=pr.banner,
                response_time_ms=pr.response_time_ms
            ))
    
    # Convert web check results
    web_checks = {}
    if web_results:
        for url, wr in web_results.items():
            # Convert security headers
            headers = []
            for h in wr.security_headers:
                headers.append(SecurityHeaderFinding(
                    header_name=h.header_name,
                    present=h.present,
                    value=h.value,
                    severity=h.severity,
                    issues=h.issues,
                    recommendation=h.recommendation
                ))
            
            # Convert SSL info
            ssl_info = None
            if wr.ssl_info:
                s = wr.ssl_info
                ssl_info = SSLFinding(
                    cert_valid=s.cert_valid,
                    cert_subject=s.cert_subject,
                    cert_issuer=s.cert_issuer,
                    cert_expires=s.cert_expires.isoformat() if s.cert_expires else None,
                    days_until_expiry=s.days_until_expiry,
                    tls_version=s.tls_version,
                    cipher_suite=s.cipher_suite,
                    self_signed=s.self_signed,
                    hostname_mismatch=s.hostname_mismatch,
                    expired=s.expired,
                    issues=s.issues
                )
            
            web_checks[url] = WebCheckFinding(
                url=wr.url,
                status_code=wr.status_code,
                server=wr.server,
                powered_by=wr.powered_by,
                redirect_chain=wr.redirect_chain,
                security_headers=headers,
                ssl_info=ssl_info,
                allowed_methods=wr.allowed_methods,
                insecure_cookies=wr.insecure_cookies,
                response_time_ms=wr.response_time_ms,
                error=wr.error
            )
    
    # Convert vulnerability results
    vulnerabilities = []
    if vuln_results:
        for vr in vuln_results:
            vulnerabilities.append(VulnerabilityFinding(**vr))
    
    return Findings(
        scan_id=scan_id,
        target=target,
        target_ips=target_ips,
        timestamp=datetime.now(timezone.utc).isoformat(),
        phase='scan',
        open_ports=open_ports,
        web_checks=web_checks,
        vulnerabilities=vulnerabilities,
        scan_duration_seconds=scan_duration
    )
