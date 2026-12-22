"""
Unit tests for Config allow-list management
"""

import pytest
import json
import tempfile
import shutil
from pathlib import Path

from core.config import Config, UnauthorizedTargetError


@pytest.fixture
def temp_config():
    """Create temporary config directory for testing"""
    temp_dir = Path(tempfile.mkdtemp())
    
    # Monkey-patch Config to use temp directory
    original_config_dir = Config.CONFIG_DIR
    original_config_file = Config.CONFIG_FILE
    original_keys_dir = Config.KEYS_DIR
    
    Config.CONFIG_DIR = temp_dir / ".echo"
    Config.CONFIG_FILE = Config.CONFIG_DIR / "config.json"
    Config.KEYS_DIR = Config.CONFIG_DIR / "keys"
    
    config = Config()
    
    yield config
    
    # Cleanup
    Config.CONFIG_DIR = original_config_dir
    Config.CONFIG_FILE = original_config_file
    Config.KEYS_DIR = original_keys_dir
    shutil.rmtree(temp_dir)


def test_config_initialization(temp_config):
    """Test that config directory and default config are created"""
    assert temp_config.CONFIG_DIR.exists()
    assert temp_config.CONFIG_FILE.exists()
    assert temp_config.KEYS_DIR.exists()
    
    # Verify default config structure
    with open(temp_config.CONFIG_FILE) as f:
        config_data = json.load(f)
    
    assert config_data['config_version'] == '1.0'
    assert 'allow_list' in config_data
    assert config_data['allow_list']['authorized_ips'] == []
    assert config_data['allow_list']['authorized_hostnames'] == []


def test_add_authorized_ip_success(temp_config):
    """Test adding valid IP to allow-list"""
    result = temp_config.add_authorized_target('192.168.1.100')
    assert result is True
    
    targets = temp_config.list_authorized_targets()
    assert '192.168.1.100' in targets['ips']
    
    # Verify persistence
    config2 = Config()
    targets2 = config2.list_authorized_targets()
    assert '192.168.1.100' in targets2['ips']


def test_add_authorized_ip_duplicate(temp_config):
    """Test adding duplicate IP returns False"""
    temp_config.add_authorized_target('192.168.1.100')
    result = temp_config.add_authorized_target('192.168.1.100')
    assert result is False


def test_add_authorized_hostname_success(temp_config):
    """Test adding valid hostname to allow-list"""
    result = temp_config.add_authorized_target('dvwa.local')
    assert result is True
    
    targets = temp_config.list_authorized_targets()
    assert 'dvwa.local' in targets['hostnames']


def test_add_authorized_cidr_range(temp_config):
    """Test adding CIDR range to allow-list"""
    result = temp_config.add_authorized_target('10.0.0.0/24')
    assert result is True
    
    targets = temp_config.list_authorized_targets()
    assert '10.0.0.0/24' in targets['ips']


def test_remove_authorized_ip(temp_config):
    """Test removing IP from allow-list"""
    temp_config.add_authorized_target('192.168.1.100')
    result = temp_config.remove_authorized_target('192.168.1.100')
    assert result is True
    
    targets = temp_config.list_authorized_targets()
    assert '192.168.1.100' not in targets['ips']


def test_remove_nonexistent_target(temp_config):
    """Test removing non-existent target returns False"""
    result = temp_config.remove_authorized_target('192.168.1.100')
    assert result is False


def test_authorize_ip_in_cidr_range(temp_config):
    """Test that IP within CIDR range is authorized"""
    temp_config.add_authorized_target('10.0.0.0/24')
    
    # Test IP within range
    assert temp_config._is_ip_authorized('10.0.0.50', ['10.0.0.0/24']) is True
    assert temp_config._is_ip_authorized('10.0.0.1', ['10.0.0.0/24']) is True
    assert temp_config._is_ip_authorized('10.0.0.254', ['10.0.0.0/24']) is True
    
    # Test IP outside range
    assert temp_config._is_ip_authorized('10.0.1.50', ['10.0.0.0/24']) is False
    assert temp_config._is_ip_authorized('192.168.1.1', ['10.0.0.0/24']) is False


def test_reject_unauthorized_ip(temp_config):
    """Test that unauthorized IP is rejected"""
    temp_config.add_authorized_target('192.168.1.100')
    
    authorized, result = temp_config.is_target_authorized('8.8.8.8')
    assert authorized is False
    assert result.target_type == 'ip'
    assert '8.8.8.8' not in temp_config.list_authorized_targets()['ips']


def test_ipv6_support(temp_config):
    """Test IPv6 address support"""
    # Add IPv6 address
    result = temp_config.add_authorized_target('::1')
    assert result is True
    
    # Verify authorization
    authorized, auth_result = temp_config.is_target_authorized('::1')
    assert authorized is True
    assert auth_result.target_type == 'ip'


def test_ipv6_cidr_support(temp_config):
    """Test IPv6 CIDR range support"""
    temp_config.add_authorized_target('fe80::/64')
    
    # Test IP within range
    assert temp_config._is_ip_authorized('fe80::1', ['fe80::/64']) is True
    
    # Test IP outside range
    assert temp_config._is_ip_authorized('fe81::1', ['fe80::/64']) is False


def test_list_authorized_targets_empty(temp_config):
    """Test listing targets when allow-list is empty"""
    targets = temp_config.list_authorized_targets()
    assert targets['ips'] == []
    assert targets['hostnames'] == []


def test_list_authorized_targets_multiple(temp_config):
    """Test listing multiple authorized targets"""
    temp_config.add_authorized_target('192.168.1.100')
    temp_config.add_authorized_target('10.0.0.0/24')
    temp_config.add_authorized_target('dvwa.local')
    temp_config.add_authorized_target('metasploitable.lab')
    
    targets = temp_config.list_authorized_targets()
    assert len(targets['ips']) == 2
    assert len(targets['hostnames']) == 2
    assert '192.168.1.100' in targets['ips']
    assert 'dvwa.local' in targets['hostnames']
