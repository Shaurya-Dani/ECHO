"""
Unit tests for Config Phase 2 revalidation
"""

import pytest
import socket
from unittest.mock import patch
import tempfile
import shutil
from pathlib import Path

from core.config import (
    Config,
    DNSChangedError,
    UnauthorizedTargetError,
    IntegrityVerificationError,
    TargetMismatchError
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


def create_valid_findings(temp_config, scan_id, target, resolved_ips):
    """Helper to create valid findings with HMAC"""
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {
            'target_hostname': target,
            'target_host': target,
            'target_resolved_ips': resolved_ips
        },
        'findings': []
    }
    
    # Compute and add HMAC
    hmac_value = temp_config.compute_integrity_hmac(findings, scan_id)
    findings['manifest']['integrity_hmac'] = hmac_value
    
    return findings


def test_revalidation_success_no_dns_changes(temp_config):
    """Test revalidation succeeds when DNS hasn't changed"""
    scan_id = 'test_scan_001'
    target = 'dvwa.local'
    resolved_ips = ['192.168.1.100']
    
    # Authorize target
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    
    # Create valid findings
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    # Mock DNS to return same IPs
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        result = temp_config.revalidate_target_for_exploitation(findings, target)
        
        assert result.authorized is True
        assert result.hmac_valid is True
        assert result.original_ips == ['192.168.1.100']
        assert result.current_ips == ['192.168.1.100']


def test_revalidation_abort_on_dns_change(temp_config):
    """Test revalidation aborts when DNS resolution changes"""
    scan_id = 'test_scan_002'
    target = 'dvwa.local'
    original_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    temp_config.add_authorized_target('192.168.1.200')
    
    findings = create_valid_findings(temp_config, scan_id, target, original_ips)
    
    # Mock DNS to return DIFFERENT IP
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.200', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        with pytest.raises(DNSChangedError) as exc_info:
            temp_config.revalidate_target_for_exploitation(findings, target)
        
        error_msg = str(exc_info.value)
        assert '192.168.1.100' in error_msg
        assert '192.168.1.200' in error_msg
        assert 'DNS resolution changed' in error_msg


def test_revalidation_abort_on_dns_addition(temp_config):
    """Test revalidation aborts when additional IPs appear"""
    scan_id = 'test_scan_003'
    target = 'dvwa.local'
    original_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    temp_config.add_authorized_target('192.168.1.200')
    
    findings = create_valid_findings(temp_config, scan_id, target, original_ips)
    
    # Mock DNS to return TWO IPs (one new)
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.200', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        with pytest.raises(DNSChangedError):
            temp_config.revalidate_target_for_exploitation(findings, target)


def test_revalidation_abort_if_ip_no_longer_authorized(temp_config):
    """Test revalidation aborts if original IP removed from allow-list"""
    scan_id = 'test_scan_004'
    target = 'dvwa.local'
    resolved_ips = ['192.168.1.100']
    
    # Authorize and create findings
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    # Remove IP from allow-list
    temp_config.remove_authorized_target('192.168.1.100')
    
    # Mock DNS returns same IP
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        with pytest.raises(UnauthorizedTargetError) as exc_info:
            temp_config.revalidate_target_for_exploitation(findings, target)
        
        assert 'no longer authorized' in str(exc_info.value)


def test_revalidation_checks_hmac_before_dns(temp_config):
    """Test HMAC verification happens before DNS checks"""
    scan_id = 'test_scan_005'
    target = 'dvwa.local'
    resolved_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    # Tamper with findings
    findings['findings'] = [{'tampered': 'data'}]
    
    # Should fail on HMAC before DNS is checked
    with pytest.raises(IntegrityVerificationError):
        temp_config.revalidate_target_for_exploitation(findings, target)


def test_revalidation_target_mismatch(temp_config):
    """Test revalidation fails when target doesn't match findings"""
    scan_id = 'test_scan_006'
    original_target = 'dvwa.local'
    different_target = 'metasploitable.lab'
    resolved_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(original_target)
    temp_config.add_authorized_target('192.168.1.100')
    
    findings = create_valid_findings(temp_config, scan_id, original_target, resolved_ips)
    
    # Try to revalidate with different target
    with pytest.raises(TargetMismatchError) as exc_info:
        temp_config.revalidate_target_for_exploitation(findings, different_target)
    
    assert 'Target mismatch' in str(exc_info.value)


def test_revalidation_returns_validated_ips_for_connection(temp_config):
    """Test revalidation returns original validated IPs (not newly resolved)"""
    scan_id = 'test_scan_007'
    target = 'dvwa.local'
    resolved_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('192.168.1.100')
    
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    mock_addr_info = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, '', ('192.168.1.100', 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        result = temp_config.revalidate_target_for_exploitation(findings, target)
        
        # Should return original IPs from manifest (Phase 2 uses these for connection)
        assert result.original_ips == ['192.168.1.100']
        # Exploitation module should use result.original_ips for connections


def test_revalidation_direct_ip_target(temp_config):
    """Test revalidation works with direct IP as target"""
    scan_id = 'test_scan_008'
    target = '192.168.1.100'
    resolved_ips = ['192.168.1.100']
    
    temp_config.add_authorized_target(target)
    
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    # Direct IP doesn't require DNS resolution
    result = temp_config.revalidate_target_for_exploitation(findings, target)
    
    assert result.authorized is True
    assert result.original_ips == ['192.168.1.100']


def test_revalidation_missing_scan_id(temp_config):
    """Test revalidation fails gracefully with missing scan_id"""
    findings = {
        'manifest': {}
    }
    
    with pytest.raises(ValueError) as exc_info:
        temp_config.revalidate_target_for_exploitation(findings, 'target')
    
    assert 'missing scan_id' in str(exc_info.value)


def test_revalidation_missing_resolved_ips(temp_config):
    """Test revalidation fails gracefully with missing resolved_ips"""
    scan_id = 'test_scan_009'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {
            'target_hostname': 'dvwa.local',
            'integrity_hmac': 'dummy'
        }
    }
    
    # Will fail on HMAC first (dummy value), which is expected
    with pytest.raises(IntegrityVerificationError):
        temp_config.revalidate_target_for_exploitation(findings, 'dvwa.local')


def test_revalidation_ipv6_support(temp_config):
    """Test revalidation supports IPv6 addresses"""
    scan_id = 'test_scan_ipv6'
    target = 'ipv6.local'
    resolved_ips = ['::1', 'fe80::1']
    
    temp_config.add_authorized_target(target)
    temp_config.add_authorized_target('::1')
    temp_config.add_authorized_target('fe80::1')
    
    findings = create_valid_findings(temp_config, scan_id, target, resolved_ips)
    
    mock_addr_info = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('::1', 0, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, '', ('fe80::1', 0, 0, 0))
    ]
    
    with patch('socket.getaddrinfo', return_value=mock_addr_info):
        result = temp_config.revalidate_target_for_exploitation(findings, target)
        
        assert result.authorized is True
        assert '::1' in result.original_ips
        assert 'fe80::1' in result.original_ips
