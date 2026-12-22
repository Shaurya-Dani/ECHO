"""
ECHO Reconnaissance Module

Provides TCP port scanning, banner grabbing, and service detection.
Pure Python implementation - no external dependencies like nmap.

Security requirements:
- Only scan authorized targets (validated IPs)
- Respect timeout and concurrency limits
- Handle interruption gracefully (Ctrl+C)
- Log all scan operations
"""

import socket
import select
import time
import threading
from dataclasses import dataclass
from typing import List, Optional, Dict, Tuple
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from core import audit


# Common service signatures for banner-based detection
SERVICE_SIGNATURES = {
    'ssh': [b'SSH-', b'OpenSSH'],
    'ftp': [b'220', b'FTP', b'ProFTPD', b'vsftpd', b'FileZilla'],
    'http': [b'HTTP/', b'Server:', b'Apache', b'nginx', b'IIS'],
    'https': [b'HTTP/', b'Server:'],  # May get HTTP response on HTTPS port
    'smtp': [b'220', b'SMTP', b'ESMTP', b'Postfix', b'Sendmail'],
    'pop3': [b'POP3', b'+OK'],
    'imap': [b'IMAP', b'* OK'],
    'mysql': [b'mysql', b'MariaDB'],
    'postgresql': [b'PostgreSQL'],
    'redis': [b'Redis'],
    'mongodb': [b'MongoDB'],
    'telnet': [b'login:', b'Password:', b'Telnet'],
    'vnc': [b'RFB'],
    'rdp': [b'RDP'],
}

# Well-known ports for common services
COMMON_PORTS = {
    21: 'ftp',
    22: 'ssh',
    23: 'telnet',
    25: 'smtp',
    53: 'dns',
    80: 'http',
    110: 'pop3',
    111: 'rpcbind',
    135: 'msrpc',
    139: 'netbios-ssn',
    143: 'imap',
    443: 'https',
    445: 'microsoft-ds',
    465: 'smtps',
    587: 'submission',
    993: 'imaps',
    995: 'pop3s',
    1433: 'ms-sql-s',
    1521: 'oracle',
    3306: 'mysql',
    3389: 'ms-wbt-server',
    5432: 'postgresql',
    5900: 'vnc',
    6379: 'redis',
    8080: 'http-proxy',
    8443: 'https-alt',
    27017: 'mongodb',
}


@dataclass
class PortScanResult:
    """Result of scanning a single port"""
    port: int
    state: str  # 'open', 'closed', 'filtered'
    protocol: str  # 'tcp' (udp future)
    service: Optional[str] = None  # Detected service name
    product: Optional[str] = None  # Product name (e.g., 'Apache httpd')
    version: Optional[str] = None  # Version string
    banner: Optional[str] = None  # Raw banner (truncated)
    response_time_ms: Optional[float] = None


class PortScanner:
    """
    TCP port scanner with banner grabbing and service detection
    
    Features:
    - Pure Python socket-based scanning
    - Configurable timeout and concurrency
    - Banner grabbing for open ports
    - Service detection via banner analysis
    - Graceful handling of interruptions
    """
    
    def __init__(
        self,
        timeout: int = 5,
        max_threads: int = 10,
        banner_timeout: int = 3
    ):
        """
        Initialize port scanner
        
        Args:
            timeout: Connection timeout in seconds (default: 5)
            max_threads: Maximum concurrent threads (default: 10)
            banner_timeout: Banner grab timeout in seconds (default: 3)
        """
        self.timeout = timeout
        self.max_threads = max_threads
        self.banner_timeout = banner_timeout
        self._stop_event = threading.Event()
    
    def scan_ports(
        self,
        target_ip: str,
        ports: List[int],
        grab_banners: bool = True
    ) -> List[PortScanResult]:
        """
        Scan multiple ports on a target
        
        Args:
            target_ip: IP address to scan (must be validated)
            ports: List of port numbers to scan
            grab_banners: Whether to attempt banner grabbing (default: True)
            
        Returns:
            List of PortScanResult objects
        """
        results = []
        
        audit.log_scan_start(
            scan_id='port_scan',  # Will be replaced with actual scan_id from caller
            target=target_ip,
            resolved_ips=[target_ip]
        )
        
        # Use thread pool for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # Submit all port scan tasks
            future_to_port = {
                executor.submit(self._scan_single_port, target_ip, port, grab_banners): port
                for port in ports
            }
            
            # Collect results as they complete
            for future in as_completed(future_to_port):
                if self._stop_event.is_set():
                    # Interruption requested, stop processing
                    break
                
                try:
                    result = future.result()
                    if result:
                        results.append(result)
                except Exception as e:
                    # Log error but continue scanning other ports
                    port = future_to_port[future]
                    audit.log_security_error(
                        'port_scan_error',
                        f'Error scanning port {port} on {target_ip}: {e}',
                        severity='low'
                    )
        
        return sorted(results, key=lambda r: r.port)
    
    def _scan_single_port(
        self,
        target_ip: str,
        port: int,
        grab_banner: bool
    ) -> Optional[PortScanResult]:
        """
        Scan a single port
        
        Args:
            target_ip: IP address
            port: Port number
            grab_banner: Whether to grab banner
            
        Returns:
            PortScanResult if port responds, None otherwise
        """
        if self._stop_event.is_set():
            return None
        
        start_time = time.time()
        
        # Attempt TCP connection
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        
        try:
            # Try to connect
            result = sock.connect_ex((target_ip, port))
            response_time = (time.time() - start_time) * 1000  # milliseconds
            
            if result == 0:
                # Port is open
                service = COMMON_PORTS.get(port, 'unknown')
                banner_text = None
                product = None
                version = None
                
                if grab_banner and not self._stop_event.is_set():
                    banner_text, product, version = self._grab_banner(sock, port)
                
                return PortScanResult(
                    port=port,
                    state='open',
                    protocol='tcp',
                    service=service,
                    product=product,
                    version=version,
                    banner=banner_text,
                    response_time_ms=response_time
                )
            else:
                # Port closed or filtered
                # For now, we treat connection refused as 'closed'
                # Timeout or other errors would be 'filtered', but we don't return those
                return None
                
        except socket.timeout:
            # Timeout - port likely filtered or host down
            return None
        except socket.error as e:
            # Connection refused or other error - port closed
            return None
        finally:
            sock.close()
    
    def _grab_banner(
        self,
        sock: socket.socket,
        port: int
    ) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """
        Attempt to grab banner from open port
        
        Args:
            sock: Connected socket
            port: Port number (for context)
            
        Returns:
            Tuple of (banner_text, product_name, version)
        """
        try:
            # Set shorter timeout for banner grab
            sock.settimeout(self.banner_timeout)
            
            # Some services send banner immediately (FTP, SSH, SMTP)
            # Others require a request (HTTP)
            
            # First, try to receive without sending anything
            banner_data = b''
            try:
                # Use select to check if data is available
                ready = select.select([sock], [], [], 1.0)
                if ready[0]:
                    banner_data = sock.recv(1024)
            except:
                pass
            
            # If no banner received, try sending a probe
            if not banner_data:
                probe = self._get_probe_for_port(port)
                if probe:
                    try:
                        sock.sendall(probe)
                        banner_data = sock.recv(1024)
                    except:
                        pass
            
            if banner_data:
                # Decode banner (handle encoding errors)
                try:
                    banner_text = banner_data.decode('utf-8', errors='replace')
                except:
                    banner_text = banner_data.decode('latin-1', errors='replace')
                
                # Truncate long banners
                if len(banner_text) > 500:
                    banner_text = banner_text[:500] + '...[truncated]'
                
                # Detect product and version
                product, version = self._parse_banner(banner_text, banner_data)
                
                return banner_text, product, version
            
            return None, None, None
            
        except Exception as e:
            # Banner grab failed, but that's okay
            return None, None, None
    
    def _get_probe_for_port(self, port: int) -> Optional[bytes]:
        """
        Get appropriate probe data for a port
        
        Args:
            port: Port number
            
        Returns:
            Probe bytes to send, or None
        """
        if port == 80 or port == 8080:
            # HTTP probe
            return b'GET / HTTP/1.0\r\n\r\n'
        elif port == 443 or port == 8443:
            # HTTPS - don't probe (requires TLS handshake)
            return None
        elif port == 25:
            # SMTP - send EHLO
            return b'EHLO echo\r\n'
        elif port == 110:
            # POP3 - send nothing, wait for greeting
            return None
        elif port == 143:
            # IMAP - send nothing, wait for greeting
            return None
        else:
            # Generic probe - just newline
            return b'\r\n'
    
    def _parse_banner(
        self,
        banner_text: str,
        banner_data: bytes
    ) -> Tuple[Optional[str], Optional[str]]:
        """
        Parse banner to detect product and version
        
        Args:
            banner_text: Decoded banner string
            banner_data: Raw banner bytes
            
        Returns:
            Tuple of (product_name, version)
        """
        product = None
        version = None
        
        # Check against known service signatures
        for service, signatures in SERVICE_SIGNATURES.items():
            for sig in signatures:
                if sig in banner_data:
                    # Try to extract product name and version
                    if service == 'ssh':
                        # SSH banner format: SSH-2.0-OpenSSH_7.4
                        if b'OpenSSH' in banner_data:
                            product = 'OpenSSH'
                            # Extract version
                            parts = banner_text.split('_')
                            if len(parts) > 1:
                                version = parts[1].split()[0]
                    
                    elif service == 'ftp':
                        # FTP banner format: 220 (vsFTPd 3.0.3)
                        if b'vsftpd' in banner_data or b'vsFTPd' in banner_data:
                            product = 'vsftpd'
                            # Extract version
                            import re
                            match = re.search(r'vsftpd?\s+([\d.]+)', banner_text, re.IGNORECASE)
                            if match:
                                version = match.group(1)
                        elif b'ProFTPD' in banner_data:
                            product = 'ProFTPD'
                            match = re.search(r'ProFTPD\s+([\d.]+)', banner_text, re.IGNORECASE)
                            if match:
                                version = match.group(1)
                        elif b'FileZilla' in banner_data:
                            product = 'FileZilla Server'
                    
                    elif service == 'http':
                        # HTTP Server header: Server: Apache/2.4.41 (Ubuntu)
                        import re
                        match = re.search(r'Server:\s*([^\r\n]+)', banner_text, re.IGNORECASE)
                        if match:
                            server_line = match.group(1)
                            # Parse Apache
                            if 'Apache' in server_line:
                                product = 'Apache httpd'
                                ver_match = re.search(r'Apache/([\d.]+)', server_line)
                                if ver_match:
                                    version = ver_match.group(1)
                            # Parse nginx
                            elif 'nginx' in server_line:
                                product = 'nginx'
                                ver_match = re.search(r'nginx/([\d.]+)', server_line)
                                if ver_match:
                                    version = ver_match.group(1)
                            # Parse IIS
                            elif 'IIS' in server_line or 'Microsoft-IIS' in server_line:
                                product = 'Microsoft IIS'
                                ver_match = re.search(r'IIS/([\d.]+)', server_line)
                                if ver_match:
                                    version = ver_match.group(1)
                    
                    elif service == 'mysql':
                        # MySQL banner contains version
                        import re
                        match = re.search(r'([\d.]+)-', banner_text)
                        if match:
                            product = 'MySQL'
                            version = match.group(1)
                    
                    # If we found a match, stop checking
                    if product:
                        break
            if product:
                break
        
        return product, version
    
    def stop(self):
        """Signal scanner to stop (for graceful interruption)"""
        self._stop_event.set()
    
    def parse_port_range(self, port_range: str) -> List[int]:
        """
        Parse port range string into list of ports
        
        Formats supported:
        - Single port: "80"
        - Range: "1-1000"
        - List: "22,80,443"
        - Mixed: "22,80-85,443"
        
        Args:
            port_range: Port range string
            
        Returns:
            List of port numbers
            
        Raises:
            ValueError: If port range is invalid
        """
        ports = set()
        
        for part in port_range.split(','):
            part = part.strip()
            
            if '-' in part:
                # Range
                try:
                    start, end = part.split('-')
                    start = int(start.strip())
                    end = int(end.strip())
                    
                    if start < 1 or end > 65535 or start > end:
                        raise ValueError(f"Invalid port range: {part}")
                    
                    ports.update(range(start, end + 1))
                except ValueError as e:
                    raise ValueError(f"Invalid port range format: {part}")
            else:
                # Single port
                try:
                    port = int(part)
                    if port < 1 or port > 65535:
                        raise ValueError(f"Invalid port number: {port}")
                    ports.add(port)
                except ValueError:
                    raise ValueError(f"Invalid port number: {part}")
        
        return sorted(list(ports))


def scan_target(
    target_ip: str,
    port_range: str = "1-1000",
    timeout: int = 5,
    max_threads: int = 10
) -> List[PortScanResult]:
    """
    Convenience function to scan a target
    
    Args:
        target_ip: Validated IP address to scan
        port_range: Port range string (default: "1-1000")
        timeout: Connection timeout in seconds
        max_threads: Maximum concurrent threads
        
    Returns:
        List of PortScanResult objects for open ports
    """
    scanner = PortScanner(timeout=timeout, max_threads=max_threads)
    ports = scanner.parse_port_range(port_range)
    return scanner.scan_ports(target_ip, ports, grab_banners=True)
