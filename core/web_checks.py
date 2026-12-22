"""
ECHO Web Security Checks Module

Provides HTTP/HTTPS security validation for web services discovered during recon.

Security requirements:
- Only check authorized targets (validated IPs/hostnames)
- Handle SSL/TLS errors gracefully (but report them as findings)
- Respect timeout limits
- No credential guessing or brute force
- Read-only operations only (GET/HEAD/OPTIONS)

Checks performed:
1. HTTP security headers (HSTS, CSP, X-Frame-Options, etc.)
2. SSL/TLS certificate validation and configuration
3. HTTP methods allowed (via OPTIONS)
4. Redirect chain analysis (HTTP -> HTTPS enforcement)
5. Cookie security flags (Secure, HttpOnly, SameSite)
"""

import ssl
import socket
import requests
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Tuple
from datetime import datetime, timezone
from urllib.parse import urlparse
import warnings

from core import audit

# Suppress only the specific SSL warnings we expect during security testing
warnings.filterwarnings('ignore', message='Unverified HTTPS request')


# Security headers we check for
SECURITY_HEADERS = {
    'strict-transport-security': {
        'name': 'HTTP Strict Transport Security (HSTS)',
        'severity': 'medium',
        'recommendation': 'Enable HSTS with max-age >= 31536000 (1 year)'
    },
    'content-security-policy': {
        'name': 'Content Security Policy',
        'severity': 'medium',
        'recommendation': 'Implement CSP to prevent XSS and injection attacks'
    },
    'x-frame-options': {
        'name': 'X-Frame-Options',
        'severity': 'low',
        'recommendation': 'Set to DENY or SAMEORIGIN to prevent clickjacking'
    },
    'x-content-type-options': {
        'name': 'X-Content-Type-Options',
        'severity': 'low',
        'recommendation': 'Set to "nosniff" to prevent MIME sniffing'
    },
    'x-xss-protection': {
        'name': 'X-XSS-Protection',
        'severity': 'low',
        'recommendation': 'Set to "1; mode=block" (legacy browsers)'
    },
    'referrer-policy': {
        'name': 'Referrer-Policy',
        'severity': 'low',
        'recommendation': 'Set to "no-referrer" or "strict-origin-when-cross-origin"'
    },
    'permissions-policy': {
        'name': 'Permissions-Policy',
        'severity': 'low',
        'recommendation': 'Restrict browser features (camera, microphone, etc.)'
    },
}


@dataclass
class SecurityHeader:
    """Represents a security header check result"""
    header_name: str
    present: bool
    value: Optional[str] = None
    severity: str = 'low'  # low, medium, high, critical
    recommendation: Optional[str] = None
    issues: List[str] = field(default_factory=list)  # Specific issues found


@dataclass
class SSLInfo:
    """SSL/TLS certificate and configuration information"""
    cert_valid: bool
    cert_subject: Optional[str] = None
    cert_issuer: Optional[str] = None
    cert_expires: Optional[datetime] = None
    days_until_expiry: Optional[int] = None
    tls_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    self_signed: bool = False
    hostname_mismatch: bool = False
    expired: bool = False
    issues: List[str] = field(default_factory=list)


@dataclass
class WebCheckResult:
    """Result of web security checks for a URL"""
    url: str
    status_code: Optional[int] = None
    server: Optional[str] = None
    powered_by: Optional[str] = None
    redirect_chain: List[str] = field(default_factory=list)
    security_headers: List[SecurityHeader] = field(default_factory=list)
    ssl_info: Optional[SSLInfo] = None
    allowed_methods: List[str] = field(default_factory=list)
    insecure_cookies: List[Dict[str, str]] = field(default_factory=list)
    response_time_ms: Optional[float] = None
    error: Optional[str] = None


class WebSecurityChecker:
    """
    Performs HTTP/HTTPS security checks on web services
    
    Features:
    - Security header validation (HSTS, CSP, etc.)
    - SSL/TLS certificate validation
    - HTTP method enumeration
    - Redirect chain analysis
    - Cookie security validation
    """
    
    def __init__(
        self,
        timeout: int = 10,
        follow_redirects: bool = True,
        max_redirects: int = 5,
        user_agent: str = "ECHO-Scanner/1.0"
    ):
        """
        Initialize web security checker
        
        Args:
            timeout: Request timeout in seconds (default: 10)
            follow_redirects: Whether to follow redirects (default: True)
            max_redirects: Maximum redirects to follow (default: 5)
            user_agent: User-Agent header to send (default: ECHO-Scanner/1.0)
        """
        self.timeout = timeout
        self.follow_redirects = follow_redirects
        self.max_redirects = max_redirects
        self.user_agent = user_agent
        
        # Create session for connection reuse
        self.session = requests.Session()
        self.session.headers.update({'User-Agent': self.user_agent})
        self.session.max_redirects = max_redirects
    
    def check_url(self, url: str, verify_ssl: bool = False) -> WebCheckResult:
        """
        Perform security checks on a URL
        
        Args:
            url: Full URL to check (e.g., http://target.com or https://target.com)
            verify_ssl: Whether to verify SSL certificates (default: False for testing)
            
        Returns:
            WebCheckResult object with findings
        """
        result = WebCheckResult(url=url)
        
        # Audit logging uses specific functions - log as a scan operation
        # (generic log_event doesn't exist in audit module)
        
        try:
            # Time the request
            import time
            start_time = time.time()
            
            # Make HEAD request first (lighter weight)
            try:
                response = self.session.head(
                    url,
                    timeout=self.timeout,
                    allow_redirects=self.follow_redirects,
                    verify=verify_ssl
                )
            except requests.exceptions.ConnectionError:
                # Some servers don't support HEAD, try GET
                response = self.session.get(
                    url,
                    timeout=self.timeout,
                    allow_redirects=self.follow_redirects,
                    verify=verify_ssl
                )
            
            response_time = (time.time() - start_time) * 1000
            result.response_time_ms = response_time
            result.status_code = response.status_code
            
            # Extract server headers
            result.server = response.headers.get('Server')
            result.powered_by = response.headers.get('X-Powered-By')
            
            # Analyze redirect chain
            if response.history:
                result.redirect_chain = [r.url for r in response.history]
                result.redirect_chain.append(response.url)
            
            # Check security headers
            result.security_headers = self._check_security_headers(response.headers)
            
            # Check SSL/TLS if HTTPS
            if url.lower().startswith('https://'):
                result.ssl_info = self._check_ssl(url)
            
            # Enumerate allowed HTTP methods (via OPTIONS)
            result.allowed_methods = self._check_allowed_methods(url, verify_ssl)
            
            # Check cookie security
            result.insecure_cookies = self._check_cookies(response.cookies)
            
        except requests.exceptions.SSLError as e:
            result.error = f"SSL/TLS error: {str(e)}"
            audit.log_security_error('web_check_ssl_error', f"SSL error for {url}: {e}", severity='low')
            
            # Still try to get SSL info (without verification)
            if url.lower().startswith('https://'):
                result.ssl_info = self._check_ssl(url)
        
        except requests.exceptions.Timeout:
            result.error = f"Request timeout after {self.timeout}s"
            audit.log_security_error('web_check_timeout', f"Timeout checking {url}", severity='low')
        
        except requests.exceptions.ConnectionError as e:
            result.error = f"Connection error: {str(e)}"
            audit.log_security_error('web_check_connection_error', f"Connection error for {url}: {e}", severity='low')
        
        except Exception as e:
            result.error = f"Unexpected error: {str(e)}"
            audit.log_security_error(
                'web_check_error',
                f"Error checking {url}: {e}",
                severity='low'
            )
        
        return result
    
    def _check_security_headers(self, headers: Dict[str, str]) -> List[SecurityHeader]:
        """
        Check for presence and validity of security headers
        
        Args:
            headers: Response headers dict (case-insensitive)
            
        Returns:
            List of SecurityHeader objects
        """
        results = []
        
        # Normalize headers to lowercase for case-insensitive comparison
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        for header_name, config in SECURITY_HEADERS.items():
            header_value = headers_lower.get(header_name)
            issues = []
            
            if header_value is None:
                # Header missing
                result = SecurityHeader(
                    header_name=header_name,
                    present=False,
                    severity=config['severity'],
                    recommendation=config['recommendation'],
                    issues=['Header not present']
                )
            else:
                # Header present - validate value
                result = SecurityHeader(
                    header_name=header_name,
                    present=True,
                    value=header_value,
                    severity=config['severity'],
                    recommendation=None  # Present, so no recommendation needed (unless issues)
                )
                
                # Validate specific header values
                if header_name == 'strict-transport-security':
                    issues.extend(self._validate_hsts(header_value))
                elif header_name == 'content-security-policy':
                    issues.extend(self._validate_csp(header_value))
                elif header_name == 'x-frame-options':
                    issues.extend(self._validate_x_frame_options(header_value))
                
                if issues:
                    result.issues = issues
                    result.recommendation = config['recommendation']
            
            results.append(result)
        
        return results
    
    def _validate_hsts(self, value: str) -> List[str]:
        """Validate HSTS header value"""
        issues = []
        
        # Check for max-age
        if 'max-age=' not in value.lower():
            issues.append('Missing max-age directive')
        else:
            # Extract max-age value
            import re
            match = re.search(r'max-age=(\d+)', value, re.IGNORECASE)
            if match:
                max_age = int(match.group(1))
                if max_age < 31536000:  # Less than 1 year
                    issues.append(f'max-age too short: {max_age}s (recommended: >= 31536000s)')
        
        # Check for includeSubDomains (recommended)
        if 'includesubdomains' not in value.lower():
            issues.append('Missing includeSubDomains (recommended for full protection)')
        
        return issues
    
    def _validate_csp(self, value: str) -> List[str]:
        """Validate CSP header value"""
        issues = []
        
        # Check for unsafe directives
        if "'unsafe-inline'" in value or "'unsafe-eval'" in value:
            issues.append('Contains unsafe directives (unsafe-inline or unsafe-eval)')
        
        # Check for wildcard sources (too permissive)
        if '*' in value and 'default-src *' in value:
            issues.append('Too permissive: default-src allows all sources')
        
        return issues
    
    def _validate_x_frame_options(self, value: str) -> List[str]:
        """Validate X-Frame-Options header value"""
        issues = []
        
        valid_values = ['deny', 'sameorigin']
        if value.lower() not in valid_values and not value.lower().startswith('allow-from'):
            issues.append(f'Invalid value: {value} (expected DENY, SAMEORIGIN, or ALLOW-FROM)')
        
        return issues
    
    def _check_ssl(self, url: str) -> Optional[SSLInfo]:
        """
        Check SSL/TLS certificate information
        
        Args:
            url: HTTPS URL
            
        Returns:
            SSLInfo object or None if check fails
        """
        try:
            # Parse hostname and port
            parsed = urlparse(url)
            hostname = parsed.hostname
            port = parsed.port or 443
            
            # Create SSL context (don't verify for testing)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            # Connect and get certificate
            with socket.create_connection((hostname, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    tls_version = ssock.version()
                    cipher = ssock.cipher()
            
            if not cert:
                return SSLInfo(
                    cert_valid=False,
                    issues=['Could not retrieve certificate']
                )
            
            # Parse certificate info
            issues = []
            
            # Subject
            subject = dict(x[0] for x in cert.get('subject', []))
            cert_subject = subject.get('commonName', 'Unknown')
            
            # Issuer
            issuer = dict(x[0] for x in cert.get('issuer', []))
            cert_issuer = issuer.get('commonName', 'Unknown')
            
            # Check if self-signed
            self_signed = (cert_subject == cert_issuer)
            if self_signed:
                issues.append('Certificate is self-signed')
            
            # Expiry
            not_after = cert.get('notAfter')
            cert_expires = None
            days_until_expiry = None
            expired = False
            
            if not_after:
                from datetime import datetime
                cert_expires = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                cert_expires = cert_expires.replace(tzinfo=timezone.utc)
                
                now = datetime.now(timezone.utc)
                days_until_expiry = (cert_expires - now).days
                
                if days_until_expiry < 0:
                    expired = True
                    issues.append(f'Certificate expired {abs(days_until_expiry)} days ago')
                elif days_until_expiry < 30:
                    issues.append(f'Certificate expires soon: {days_until_expiry} days')
            
            # Hostname mismatch (basic check)
            hostname_mismatch = False
            san = cert.get('subjectAltName', [])
            if san:
                # Extract all DNS names from SAN
                san_hosts = [name for typ, name in san if typ == 'DNS']
                if hostname not in san_hosts and not any(self._match_wildcard(hostname, pattern) for pattern in san_hosts):
                    hostname_mismatch = True
                    issues.append(f'Hostname mismatch: {hostname} not in certificate SANs')
            elif cert_subject != hostname:
                hostname_mismatch = True
                issues.append(f'Hostname mismatch: {hostname} != {cert_subject}')
            
            # TLS version check
            if tls_version in ['TLSv1', 'TLSv1.1', 'SSLv2', 'SSLv3']:
                issues.append(f'Weak TLS version: {tls_version} (use TLSv1.2 or TLSv1.3)')
            
            return SSLInfo(
                cert_valid=not (self_signed or expired or hostname_mismatch),
                cert_subject=cert_subject,
                cert_issuer=cert_issuer,
                cert_expires=cert_expires,
                days_until_expiry=days_until_expiry,
                tls_version=tls_version,
                cipher_suite=cipher[0] if cipher else None,
                self_signed=self_signed,
                hostname_mismatch=hostname_mismatch,
                expired=expired,
                issues=issues
            )
        
        except Exception as e:
            return SSLInfo(
                cert_valid=False,
                issues=[f'SSL check failed: {str(e)}']
            )
    
    def _match_wildcard(self, hostname: str, pattern: str) -> bool:
        """Match hostname against wildcard pattern (e.g., *.example.com)"""
        if not pattern.startswith('*.'):
            return hostname == pattern
        
        # Wildcard pattern - match suffix
        # *.example.com should match www.example.com but NOT example.com
        suffix = pattern[2:]  # Remove '*.'
        
        # Must have subdomain and match the suffix
        if '.' not in hostname:
            return False
        
        # Extract the domain part (everything after first dot)
        first_dot = hostname.index('.')
        domain_part = hostname[first_dot + 1:]
        
        return domain_part == suffix
    
    def _check_allowed_methods(self, url: str, verify_ssl: bool) -> List[str]:
        """
        Check which HTTP methods are allowed via OPTIONS request
        
        Args:
            url: Target URL
            verify_ssl: Whether to verify SSL
            
        Returns:
            List of allowed HTTP methods
        """
        try:
            response = self.session.options(
                url,
                timeout=self.timeout,
                verify=verify_ssl
            )
            
            # Parse Allow header
            allow_header = response.headers.get('Allow', '')
            if allow_header:
                methods = [m.strip().upper() for m in allow_header.split(',')]
                return methods
            
            return []
        
        except Exception:
            # OPTIONS not supported or failed
            return []
    
    def _check_cookies(self, cookies) -> List[Dict[str, str]]:
        """
        Check cookies for security flags (Secure, HttpOnly, SameSite)
        
        Args:
            cookies: requests.cookies.RequestsCookieJar
            
        Returns:
            List of insecure cookies with issues
        """
        insecure = []
        
        for cookie in cookies:
            issues = []
            
            # Check for Secure flag (should be set for HTTPS cookies)
            if not cookie.secure:
                issues.append('Missing Secure flag')
            
            # Check for HttpOnly flag
            if not cookie.has_nonstandard_attr('HttpOnly'):
                issues.append('Missing HttpOnly flag')
            
            # Check for SameSite attribute
            if not cookie.has_nonstandard_attr('SameSite'):
                issues.append('Missing SameSite attribute')
            
            if issues:
                insecure.append({
                    'name': cookie.name,
                    'domain': cookie.domain,
                    'path': cookie.path,
                    'issues': ', '.join(issues)
                })
        
        return insecure
    
    def close(self):
        """Close the session"""
        self.session.close()


def check_web_service(
    target_ip: str,
    port: int,
    use_https: bool = False,
    timeout: int = 10
) -> WebCheckResult:
    """
    Convenience function to check a web service
    
    Args:
        target_ip: Target IP address (validated)
        port: Port number
        use_https: Use HTTPS instead of HTTP (default: False)
        timeout: Request timeout in seconds
        
    Returns:
        WebCheckResult object
    """
    scheme = 'https' if use_https else 'http'
    url = f"{scheme}://{target_ip}:{port}"
    
    checker = WebSecurityChecker(timeout=timeout)
    try:
        return checker.check_url(url)
    finally:
        checker.close()
