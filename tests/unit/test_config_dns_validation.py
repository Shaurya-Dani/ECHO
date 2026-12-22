"""
Unit tests for Config DNS resolution and validation
"""

import pytest
import socket
from unittest.mock import patch, MagicMock
import tempfile
import shutil
from pathlib import Path

from core.config import (
    Config,
    UnauthorizedTargetError,
    DNSResolutionError
)


@pytest.fixture
def temp_config():
    """Create temporary config directory for testing"""
    temp_dir = Path(tempfile.mkdtemp())
    
    original_config_dir = Config.CONFIG_DIR
    original_config_file = Config.CONFIG_FILE
    original_keys_dir = Config.KEYS_DIR
    
    Config.CONFIG_DIR = temp_dir / ".echo"
    Config.CONFIG_FILE = Config.CONFIG_DIR / "config.json"
    Config.KEYS_DIR = Config.CONFIG_DIR / "keys"
    
    config = Config()
    
    yield config
    
    Config.CONFIG_DIR = original_config_dir
    Config.CONFIG_FILE = original_config_file
    Config.KEYS_DIR = original_keys_dir
    shutil.rmtree(temp_dir)


def test_resolve_authorized_hostname_all_ips_valid(temp_config):
    """Test hostname resolution when all IPs are authorized"""
    temp_config.add_authorized_target('dvwa.local')
    temp_config.add_authorized_target('192.168.1.100')
    
    # Mock DNS resolution
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('dvwa.local')
        
        assert authorized is True
        assert result.target_type == 'hostname'
        assert '192.168.1.100' in result.resolved_ips


def test_resolve_hostname_one_ip_unauthorized(temp_config):
    """Test hostname resolution fails when one IP is unauthorized"""
    temp_config.add_authorized_target('dvwa.local')
    temp_config.add_authorized_target('192.168.1.100')
    # Note: 8.8.8.8 is NOT authorized
    
    # Mock DNS resolution returning two IPs
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('8.8.8.8', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('dvwa.local')
        
        assert authorized is False
        assert '8.8.8.8' in result.reason


def test_reject_hostname_not_in_allowlist_even_if_ip_authorized(temp_config):
    """Test hostname must be in allow-list even if resolved IP is authorized"""
    # Add IP but NOT hostname
    temp_config.add_authorized_target('192.168.1.100')
    
    # Mock DNS resolution
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('malicious.com')
        
        assert authorized is False
        assert 'not in authorized hostnames' in result.reason


def test_dns_resolution_failure(temp_config):
    """Test DNS resolution failure is handled properly"""
    temp_config.add_authorized_target('nonexistent.local')
    
    # Mock DNS failure
    with patch('socket.getaddrinfo', side_effect=socket.gaierror("Name or service not known")):
        authorized, result = temp_config.is_target_authorized('nonexistent.local')
        
        assert authorized is False
        assert 'DNS resolution failed' in result.reason


def test_ipv6_dns_support(temp_config):
    """Test IPv6 DNS resolution support"""
    temp_config.add_authorized_target('ipv6.local')
    temp_config.add_authorized_target('::1')
    temp_config.add_authorized_target('fe80::1')
    
    # Mock DNS returning IPv6 addresses
    mock_addr_info = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fe80::1', 0, 0, 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('ipv6.local')
        
        assert authorized is True
        assert '::1' in result.resolved_ips
        assert 'fe80::1' in result.resolved_ips


def test_direct_ip_bypasses_dns(temp_config):
    """Test direct IP authorization bypasses DNS resolution"""
    temp_config.add_authorized_target('192.168.1.100')
    
    # Should not call getaddrinfo for direct IP
    with patch('socket.getaddrinfo') as mock_getaddrinfo:
        authorized, result = temp_config.is_target_authorized('192.168.1.100')
        
        assert authorized is True
        assert result.target_type == 'ip'
        # DNS resolution should NOT have been called
        mock_getaddrinfo.assert_not_called()


def test_resolve_and_validate_success(temp_config):
    """Test resolve_and_validate_target on successful authorization"""
    temp_config.add_authorized_target('dvwa.local')
    temp_config.add_authorized_target('192.168.1.100')
    
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        resolved = temp_config.resolve_and_validate_target('dvwa.local')
        
        assert resolved.hostname == 'dvwa.local'
        assert '192.168.1.100' in resolved.ips
        assert resolved.all_authorized is True
        assert resolved.timestamp  # Should have timestamp


def test_resolve_and_validate_raises_on_unauthorized(temp_config):
    """Test resolve_and_validate_target raises exception on unauthorized target"""
    # Don't add target to allow-list
    
    with pytest.raises(UnauthorizedTargetError):
        temp_config.resolve_and_validate_target('unauthorized.com')


def test_mixed_ipv4_ipv6_resolution(temp_config):
    """Test hostname resolving to both IPv4 and IPv6"""
    temp_config.add_authorized_target('dual-stack.local')
    temp_config.add_authorized_target('192.168.1.100')
    temp_config.add_authorized_target('::1')
    
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 0, 0, 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('dual-stack.local')
        
        assert authorized is True
        assert '192.168.1.100' in result.resolved_ips
        assert '::1' in result.resolved_ips


def test_hostname_resolves_to_cidr_authorized_ip(temp_config):
    """Test hostname resolving to IP within authorized CIDR range"""
    temp_config.add_authorized_target('internal.local')
    temp_config.add_authorized_target('10.0.0.0/24')
    
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('10.0.0.50', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        authorized, result = temp_config.is_target_authorized('internal.local')
        
        assert authorized is True
        assert '10.0.0.50' in result.resolved_ips


def test_empty_dns_response(temp_config):
    """Test handling of empty DNS response"""
    temp_config.add_authorized_target('empty.local')
    
    # Mock empty response
    with patch('socket.getaddrinfo', return_value=[]):
        authorized, result = temp_config.is_target_authorized('empty.local')
        
        assert authorized is False
        assert 'DNS resolution failed' in result.reason
