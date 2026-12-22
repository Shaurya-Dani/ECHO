"""
Unit tests for Config HMAC integrity verification
"""

import pytest
import os
import tempfile
import shutil
import json
from pathlib import Path

from core.config import (
    Config,
    InvalidScanIDError,
    KeyPermissionError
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


def test_validate_scan_id_valid(temp_config):
    """Test valid scan ID formats"""
    # These should not raise
    temp_config._validate_scan_id('echo_20261219_143052_a3f8b2')
    temp_config._validate_scan_id('test_scan_001')
    temp_config._validate_scan_id('scan-with-dashes')
    temp_config._validate_scan_id('MixedCase123')


def test_validate_scan_id_path_traversal(temp_config):
    """Test scan ID validation rejects path traversal attempts"""
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('../../../etc/passwd')
    
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('..\\..\\windows\\system32')
    
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('valid/../traversal')


def test_validate_scan_id_invalid_chars(temp_config):
    """Test scan ID validation rejects invalid characters"""
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('scan@id')
    
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('scan id')
    
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('scan/id')


def test_validate_scan_id_empty(temp_config):
    """Test scan ID validation rejects empty string"""
    with pytest.raises(InvalidScanIDError):
        temp_config._validate_scan_id('')


def test_generate_key_creates_file(temp_config):
    """Test key generation creates file with correct format"""
    scan_id = 'test_scan_001'
    key_path = temp_config.generate_scan_key(scan_id)
    
    assert Path(key_path).exists()
    assert Path(key_path).name == f'{scan_id}.key'
    
    # Verify key content is hex-encoded 32 bytes (64 hex chars)
    key_hex = Path(key_path).read_text().strip()
    assert len(key_hex) == 64
    assert all(c in '0123456789abcdef' for c in key_hex)


@pytest.mark.skipif(os.name == 'nt', reason="Permission checks only on Unix")
def test_generate_key_correct_permissions_unix(temp_config):
    """Test key file has correct permissions (0600) on Unix"""
    scan_id = 'test_scan_002'
    key_path = temp_config.generate_scan_key(scan_id)
    
    stat_info = Path(key_path).stat()
    mode = stat_info.st_mode & 0o777
    
    assert mode == 0o600


def test_generate_key_duplicate_raises(temp_config):
    """Test generating key for existing scan_id raises error"""
    scan_id = 'test_scan_003'
    temp_config.generate_scan_key(scan_id)
    
    with pytest.raises(FileExistsError):
        temp_config.generate_scan_key(scan_id)


def test_compute_hmac_deterministic(temp_config):
    """Test HMAC computation is deterministic"""
    scan_id = 'test_scan_004'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'target': '192.168.1.100',
        'findings': []
    }
    
    hmac1 = temp_config.compute_integrity_hmac(findings, scan_id)
    hmac2 = temp_config.compute_integrity_hmac(findings, scan_id)
    
    assert hmac1 == hmac2
    assert len(hmac1) == 64  # SHA-256 produces 64 hex chars


def test_compute_hmac_changes_with_data_modification(temp_config):
    """Test HMAC changes when findings are modified"""
    scan_id = 'test_scan_005'
    temp_config.generate_scan_key(scan_id)
    
    findings1 = {
        'scan_id': scan_id,
        'target': '192.168.1.100',
        'findings': []
    }
    
    findings2 = {
        'scan_id': scan_id,
        'target': '192.168.1.200',  # Changed
        'findings': []
    }
    
    hmac1 = temp_config.compute_integrity_hmac(findings1, scan_id)
    hmac2 = temp_config.compute_integrity_hmac(findings2, scan_id)
    
    assert hmac1 != hmac2


def test_verify_hmac_success(temp_config):
    """Test HMAC verification succeeds for valid document"""
    scan_id = 'test_scan_006'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {},
        'findings': []
    }
    
    # Compute and store HMAC
    hmac_value = temp_config.compute_integrity_hmac(findings, scan_id)
    findings['manifest']['integrity_hmac'] = hmac_value
    
    # Verify
    assert temp_config.verify_integrity_hmac(findings, scan_id) is True


def test_verify_hmac_failure_on_tampering(temp_config):
    """Test HMAC verification fails when data is tampered with"""
    scan_id = 'test_scan_007'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {},
        'statistics': {'total_findings': 0}
    }
    
    # Compute and store HMAC
    hmac_value = temp_config.compute_integrity_hmac(findings, scan_id)
    findings['manifest']['integrity_hmac'] = hmac_value
    
    # Tamper with data
    findings['statistics']['total_findings'] = 999
    
    # Verify should fail
    assert temp_config.verify_integrity_hmac(findings, scan_id) is False


def test_hmac_excludes_integrity_field(temp_config):
    """Test HMAC computation excludes the integrity_hmac field itself"""
    scan_id = 'test_scan_008'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {'integrity_hmac': 'dummy_value'},
        'findings': []
    }
    
    hmac1 = temp_config.compute_integrity_hmac(findings, scan_id)
    
    # Change the integrity_hmac value
    findings['manifest']['integrity_hmac'] = 'different_dummy_value'
    hmac2 = temp_config.compute_integrity_hmac(findings, scan_id)
    
    # HMACs should be identical (integrity_hmac excluded)
    assert hmac1 == hmac2


def test_missing_key_file_raises_error(temp_config):
    """Test that missing key file raises appropriate error"""
    scan_id = 'nonexistent_scan'
    
    findings = {'scan_id': scan_id}
    
    with pytest.raises(FileNotFoundError):
        temp_config.compute_integrity_hmac(findings, scan_id)


def test_load_key_validates_scan_id(temp_config):
    """Test _load_key validates scan_id format"""
    with pytest.raises(InvalidScanIDError):
        temp_config._load_key('../../../etc/passwd')


@pytest.mark.skipif(os.name == 'nt', reason="Permission checks only on Unix")
def test_load_key_checks_permissions_unix(temp_config):
    """Test _load_key rejects keys with insecure permissions"""
    scan_id = 'test_scan_009'
    key_path = Path(temp_config.generate_scan_key(scan_id))
    
    # Make key world-readable (insecure)
    os.chmod(key_path, 0o644)
    
    with pytest.raises(KeyPermissionError):
        temp_config._load_key(scan_id)


def test_get_key_path_validates_scan_id(temp_config):
    """Test get_key_path validates scan_id before constructing path"""
    with pytest.raises(InvalidScanIDError):
        temp_config.get_key_path('../etc/passwd')


def test_key_uniqueness(temp_config):
    """Test each generated key is unique"""
    keys = []
    for i in range(5):
        scan_id = f'test_scan_{i}'
        key_path = temp_config.generate_scan_key(scan_id)
        key_hex = Path(key_path).read_text().strip()
        keys.append(key_hex)
    
    # All keys should be unique
    assert len(keys) == len(set(keys))


def test_hmac_with_unicode_data(temp_config):
    """Test HMAC computation handles Unicode data correctly"""
    scan_id = 'test_scan_unicode'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'target': 'тест.local',  # Cyrillic
        'description': '测试数据'  # Chinese
    }
    
    # Should not raise
    hmac_value = temp_config.compute_integrity_hmac(findings, scan_id)
    assert len(hmac_value) == 64


def test_verify_hmac_missing_field(temp_config):
    """Test verify_hmac handles missing integrity_hmac field"""
    scan_id = 'test_scan_missing'
    temp_config.generate_scan_key(scan_id)
    
    findings = {
        'scan_id': scan_id,
        'manifest': {}  # No integrity_hmac
    }
    
    assert temp_config.verify_integrity_hmac(findings, scan_id) is False


@pytest.mark.skipif(os.name != 'nt', reason="Windows-only test")
def test_generate_key_sets_windows_acl(temp_config):
    """Test key generation sets Windows ACL on Windows"""
    from core.windows_acl import is_windows_acl_supported, verify_owner_only_acl
    
    if not is_windows_acl_supported():
        pytest.skip("pywin32 not available")
    
    scan_id = 'test_scan_windows_acl'
    key_path = Path(temp_config.generate_scan_key(scan_id))
    
    # Verify ACL was set
    assert verify_owner_only_acl(key_path) is True
