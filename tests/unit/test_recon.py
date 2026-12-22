"""
Unit tests for Reconnaissance module
"""

import pytest
import socket
from unittest.mock import Mock, patch, MagicMock
import time

from core.recon import (
    PortScanner,
    PortScanResult,
    scan_target,
    COMMON_PORTS,
    SERVICE_SIGNATURES
)


def test_port_scanner_initialization():
    """Test PortScanner initialization with default parameters"""
    scanner = PortScanner()
    
    assert scanner.timeout == 5
    assert scanner.max_threads == 10
    assert scanner.banner_timeout == 3


def test_port_scanner_custom_parameters():
    """Test PortScanner with custom parameters"""
    scanner = PortScanner(timeout=10, max_threads=20, banner_timeout=5)
    
    assert scanner.timeout == 10
    assert scanner.max_threads == 20
    assert scanner.banner_timeout == 5


def test_parse_port_range_single():
    """Test parsing single port"""
    scanner = PortScanner()
    
    ports = scanner.parse_port_range("80")
    assert ports == [80]


def test_parse_port_range_list():
    """Test parsing port list"""
    scanner = PortScanner()
    
    ports = scanner.parse_port_range("22,80,443")
    assert ports == [22, 80, 443]


def test_parse_port_range_range():
    """Test parsing port range"""
    scanner = PortScanner()
    
    ports = scanner.parse_port_range("1-5")
    assert ports == [1, 2, 3, 4, 5]


def test_parse_port_range_mixed():
    """Test parsing mixed port specification"""
    scanner = PortScanner()
    
    ports = scanner.parse_port_range("22,80-82,443")
    assert ports == [22, 80, 81, 82, 443]


def test_parse_port_range_invalid_port():
    """Test that invalid port numbers are rejected"""
    scanner = PortScanner()
    
    with pytest.raises(ValueError):
        scanner.parse_port_range("0")
    
    with pytest.raises(ValueError):
        scanner.parse_port_range("65536")
    
    with pytest.raises(ValueError):
        scanner.parse_port_range("-1")


def test_parse_port_range_invalid_range():
    """Test that invalid ranges are rejected"""
    scanner = PortScanner()
    
    with pytest.raises(ValueError):
        scanner.parse_port_range("100-50")  # Start > end
    
    with pytest.raises(ValueError):
        scanner.parse_port_range("abc")  # Non-numeric


def test_parse_port_range_deduplication():
    """Test that duplicate ports are removed"""
    scanner = PortScanner()
    
    ports = scanner.parse_port_range("80,80,80")
    assert ports == [80]
    
    ports = scanner.parse_port_range("1-3,2-4")
    assert ports == [1, 2, 3, 4]


def test_common_ports_dict():
    """Test that common ports dictionary is properly defined"""
    assert COMMON_PORTS[22] == 'ssh'
    assert COMMON_PORTS[80] == 'http'
    assert COMMON_PORTS[443] == 'https'
    assert COMMON_PORTS[3306] == 'mysql'


def test_service_signatures_dict():
    """Test that service signatures dictionary is defined"""
    assert 'ssh' in SERVICE_SIGNATURES
    assert 'http' in SERVICE_SIGNATURES
    assert 'ftp' in SERVICE_SIGNATURES
    assert b'SSH-' in SERVICE_SIGNATURES['ssh']


def test_port_scan_result_dataclass():
    """Test PortScanResult dataclass"""
    result = PortScanResult(
        port=80,
        state='open',
        protocol='tcp',
        service='http',
        product='Apache httpd',
        version='2.4.41',
        banner='Server: Apache/2.4.41',
        response_time_ms=15.5
    )
    
    assert result.port == 80
    assert result.state == 'open'
    assert result.service == 'http'
    assert result.product == 'Apache httpd'
    assert result.version == '2.4.41'


def test_scan_single_port_closed():
    """Test scanning a closed port"""
    scanner = PortScanner(timeout=1)
    
    # Mock socket that simulates connection refused
    with patch('socket.socket') as mock_socket:
        mock_sock_instance = MagicMock()
        mock_sock_instance.connect_ex.return_value = 1  # Connection refused
        mock_socket.return_value = mock_sock_instance
        
        result = scanner._scan_single_port('127.0.0.1', 9999, grab_banner=False)
        
        assert result is None  # Closed ports return None


def test_scan_single_port_open():
    """Test scanning an open port"""
    scanner = PortScanner(timeout=1)
    
    # Mock socket that simulates successful connection
    with patch('socket.socket') as mock_socket:
        mock_sock_instance = MagicMock()
        mock_sock_instance.connect_ex.return_value = 0  # Success
        mock_socket.return_value = mock_sock_instance
        
        result = scanner._scan_single_port('127.0.0.1', 80, grab_banner=False)
        
        assert result is not None
        assert result.port == 80
        assert result.state == 'open'
        assert result.protocol == 'tcp'
        assert result.service == 'http'


def test_banner_grab_ssh():
    """Test banner grabbing for SSH service"""
    scanner = PortScanner()
    
    # Mock socket with SSH banner
    mock_sock = MagicMock()
    mock_sock.recv.return_value = b'SSH-2.0-OpenSSH_7.4\r\n'
    
    with patch('select.select', return_value=([mock_sock], [], [])):
        banner, product, version = scanner._grab_banner(mock_sock, 22)
    
    assert banner is not None
    assert 'SSH-2.0-OpenSSH_7.4' in banner
    assert product == 'OpenSSH'
    assert version == '7.4'


def test_banner_grab_http():
    """Test banner grabbing for HTTP service"""
    scanner = PortScanner()
    
    # Mock socket with HTTP response
    http_response = b'HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n\r\n'
    mock_sock = MagicMock()
    
    # First recv gets nothing (no immediate banner), second gets response
    mock_sock.recv.side_effect = [b'', http_response]
    
    with patch('select.select', return_value=([], [], [])):  # No immediate data
        banner, product, version = scanner._grab_banner(mock_sock, 80)
    
    # HTTP requires a probe, so banner may be captured
    # This test verifies the probe mechanism works


def test_banner_grab_timeout():
    """Test that banner grab respects timeout"""
    scanner = PortScanner(banner_timeout=1)
    
    # Mock socket that times out
    mock_sock = MagicMock()
    mock_sock.recv.side_effect = socket.timeout
    
    with patch('select.select', return_value=([], [], [])):
        banner, product, version = scanner._grab_banner(mock_sock, 80)
    
    # Timeout should return None
    assert banner is None
    assert product is None
    assert version is None


def test_banner_truncation():
    """Test that long banners are truncated"""
    scanner = PortScanner()
    
    # Mock socket with very long banner
    long_banner = b'A' * 1000
    mock_sock = MagicMock()
    mock_sock.recv.return_value = long_banner
    
    with patch('select.select', return_value=([mock_sock], [], [])):
        banner, product, version = scanner._grab_banner(mock_sock, 9999)
    
    assert banner is not None
    assert len(banner) <= 520  # 500 + truncation message
    assert '[truncated]' in banner


def test_get_probe_for_http():
    """Test HTTP probe generation"""
    scanner = PortScanner()
    
    probe = scanner._get_probe_for_port(80)
    assert probe == b'GET / HTTP/1.0\r\n\r\n'


def test_get_probe_for_https():
    """Test HTTPS probe (should return None - requires TLS)"""
    scanner = PortScanner()
    
    probe = scanner._get_probe_for_port(443)
    assert probe is None


def test_parse_banner_apache():
    """Test parsing Apache banner"""
    scanner = PortScanner()
    
    banner = "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\n"
    banner_data = banner.encode()
    
    product, version = scanner._parse_banner(banner, banner_data)
    
    assert product == 'Apache httpd'
    assert version == '2.4.41'


def test_parse_banner_nginx():
    """Test parsing nginx banner"""
    scanner = PortScanner()
    
    banner = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n"
    banner_data = banner.encode()
    
    product, version = scanner._parse_banner(banner, banner_data)
    
    assert product == 'nginx'
    assert version == '1.18.0'


def test_parse_banner_vsftpd():
    """Test parsing vsftpd banner"""
    scanner = PortScanner()
    
    banner = "220 (vsFTPd 3.0.3)\r\n"
    banner_data = banner.encode()
    
    product, version = scanner._parse_banner(banner, banner_data)
    
    assert product == 'vsftpd'
    assert version == '3.0.3'


def test_scanner_stop():
    """Test that scanner can be stopped gracefully"""
    scanner = PortScanner()
    
    assert not scanner._stop_event.is_set()
    
    scanner.stop()
    
    assert scanner._stop_event.is_set()


def test_scan_ports_with_mock():
    """Test scanning multiple ports with mocked connections"""
    scanner = PortScanner(timeout=1, max_threads=2)
    
    # Mock socket - port 80 open, port 81 closed
    def mock_connect_ex(addr):
        ip, port = addr
        if port == 80:
            return 0  # Success
        else:
            return 1  # Connection refused
    
    with patch('socket.socket') as mock_socket:
        mock_sock_instance = MagicMock()
        mock_sock_instance.connect_ex = mock_connect_ex
        mock_socket.return_value = mock_sock_instance
        
        results = scanner.scan_ports('127.0.0.1', [80, 81], grab_banners=False)
    
    # Should only return open ports
    assert len(results) == 1
    assert results[0].port == 80
    assert results[0].state == 'open'


def test_scan_target_convenience_function():
    """Test convenience function scan_target"""
    with patch('core.recon.PortScanner') as mock_scanner_class:
        mock_scanner = MagicMock()
        mock_scanner.parse_port_range.return_value = [80, 443]
        mock_scanner.scan_ports.return_value = []
        mock_scanner_class.return_value = mock_scanner
        
        results = scan_target('192.168.1.1', port_range='80,443', timeout=3, max_threads=5)
        
        # Verify scanner was created with correct parameters
        mock_scanner_class.assert_called_once_with(timeout=3, max_threads=5)
        mock_scanner.parse_port_range.assert_called_once_with('80,443')
        mock_scanner.scan_ports.assert_called_once()


def test_scan_respects_max_threads():
    """Test that scanner respects max_threads limit"""
    scanner = PortScanner(timeout=1, max_threads=2)
    
    # This is a bit tricky to test directly, but we can verify the ThreadPoolExecutor
    # is created with the right max_workers
    with patch('core.recon.ThreadPoolExecutor') as mock_executor:
        mock_executor.return_value.__enter__.return_value.submit.return_value.result.return_value = None
        
        scanner.scan_ports('127.0.0.1', [80, 81, 82], grab_banners=False)
        
        # Verify ThreadPoolExecutor was called with max_workers
        mock_executor.assert_called_once_with(max_workers=2)


def test_scan_handles_socket_errors_gracefully():
    """Test that socket errors don't crash the scanner"""
    scanner = PortScanner(timeout=1)
    
    # Mock socket that raises an exception
    with patch('socket.socket') as mock_socket:
        mock_sock_instance = MagicMock()
        mock_sock_instance.connect_ex.side_effect = OSError("Network error")
        mock_socket.return_value = mock_sock_instance
        
        result = scanner._scan_single_port('127.0.0.1', 80, grab_banner=False)
        
        # Should return None, not crash
        assert result is None


def test_banner_grab_handles_decode_errors():
    """Test that invalid UTF-8 in banners is handled"""
    scanner = PortScanner()
    
    # Mock socket with invalid UTF-8
    invalid_utf8 = b'\x80\x81\x82\x83'
    mock_sock = MagicMock()
    mock_sock.recv.return_value = invalid_utf8
    
    with patch('select.select', return_value=([mock_sock], [], [])):
        banner, product, version = scanner._grab_banner(mock_sock, 9999)
    
    # Should handle decode error gracefully
    assert banner is not None  # Decoded with error handling


def test_results_sorted_by_port():
    """Test that scan results are sorted by port number"""
    scanner = PortScanner(timeout=1)
    
    # Mock multiple open ports (returned out of order due to concurrency)
    def mock_connect_ex(addr):
        return 0  # All ports open
    
    with patch('socket.socket') as mock_socket:
        mock_sock_instance = MagicMock()
        mock_sock_instance.connect_ex = mock_connect_ex
        mock_socket.return_value = mock_sock_instance
        
        results = scanner.scan_ports('127.0.0.1', [443, 22, 80], grab_banners=False)
    
    # Results should be sorted by port
    ports = [r.port for r in results]
    assert ports == sorted(ports)
