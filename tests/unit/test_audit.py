"""
Unit tests for Audit logging
"""

import pytest
import json
import tempfile
import shutil
from pathlib import Path

from core.audit import (
    AuditLogger,
    get_audit_logger,
    log_authorization_check,
    log_scan_start,
    log_hmac_key_generated,
    log_integrity_verification,
    log_dns_change_detected,
    log_config_change,
    AUDIT_LOG_DIR,
    AUDIT_LOG_FILE
)


@pytest.fixture
def temp_audit_dir(monkeypatch):
    """Create temporary audit log directory"""
    temp_dir = Path(tempfile.mkdtemp())
    test_log_file = temp_dir / "audit.log"
    
    # Monkey-patch audit log location BEFORE importing
    import core.audit as audit_module
    monkeypatch.setattr(audit_module, 'AUDIT_LOG_DIR', temp_dir)
    monkeypatch.setattr(audit_module, 'AUDIT_LOG_FILE', test_log_file)
    
    # Reset singleton to force re-initialization with new paths
    audit_module.AuditLogger._instance = None
    audit_module._audit_logger = None
    
    yield temp_dir, test_log_file
    
    # Cleanup
    shutil.rmtree(temp_dir, ignore_errors=True)
    # Reset singleton after test
    audit_module.AuditLogger._instance = None
    audit_module._audit_logger = None


def read_audit_log(log_file: Path) -> list:
    """Read audit log and parse JSON lines"""
    if not log_file.exists():
        return []
    
    events = []
    with open(log_file, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass  # Skip malformed lines
    return events


def test_audit_logger_singleton(temp_audit_dir):
    """Test that audit logger is a singleton"""
    logger1 = get_audit_logger()
    logger2 = get_audit_logger()
    
    assert logger1 is logger2


def test_log_authorization_check(temp_audit_dir):
    """Test logging authorization checks"""
    temp_dir, log_file = temp_audit_dir
    
    log_authorization_check('192.168.1.100', True, 'IP authorized', 'ip')
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    event = events[0]
    assert event['event_type'] == 'authorization_check'
    assert event['target'] == '192.168.1.100'
    assert event['authorized'] is True
    assert event['reason'] == 'IP authorized'
    assert event['target_type'] == 'ip'
    assert 'timestamp' in event


def test_log_scan_start(temp_audit_dir):
    """Test logging scan start"""
    temp_dir, log_file = temp_audit_dir
    
    log_scan_start('scan_001', '192.168.1.100', ['192.168.1.100'])
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    event = events[0]
    assert event['event_type'] == 'scan_start'
    assert event['scan_id'] == 'scan_001'
    assert event['target'] == '192.168.1.100'
    assert event['resolved_ips'] == ['192.168.1.100']


def test_log_hmac_key_generated(temp_audit_dir):
    """Test logging HMAC key generation (should not log key value)"""
    temp_dir, log_file = temp_audit_dir
    
    log_hmac_key_generated('scan_001', '/path/to/key.key')
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    event = events[0]
    assert event['event_type'] == 'hmac_key_generated'
    assert event['scan_id'] == 'scan_001'
    assert event['key_path'] == '/path/to/key.key'
    # Ensure no 'key' or 'secret' field with actual key value
    assert 'key' not in event or event.get('key') == '[redacted]'


def test_log_integrity_verification(temp_audit_dir):
    """Test logging integrity verification"""
    temp_dir, log_file = temp_audit_dir
    
    log_integrity_verification('scan_001', True, 'Valid')
    log_integrity_verification('scan_002', False, 'HMAC mismatch')
    
    events = read_audit_log(log_file)
    assert len(events) == 2
    
    assert events[0]['valid'] is True
    assert events[1]['valid'] is False


def test_log_dns_change_detected(temp_audit_dir):
    """Test logging DNS change detection"""
    temp_dir, log_file = temp_audit_dir
    
    log_dns_change_detected('dvwa.local', ['192.168.1.100'], ['192.168.1.200'])
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    event = events[0]
    assert event['event_type'] == 'dns_change_detected'
    assert event['target'] == 'dvwa.local'
    assert event['original_ips'] == ['192.168.1.100']
    assert event['current_ips'] == ['192.168.1.200']
    assert event['severity'] == 'high'


def test_log_config_change(temp_audit_dir):
    """Test logging configuration changes"""
    temp_dir, log_file = temp_audit_dir
    
    log_config_change('add_target', '192.168.1.100', True)
    log_config_change('remove_target', '192.168.1.200', False)
    
    events = read_audit_log(log_file)
    assert len(events) == 2
    
    assert events[0]['action'] == 'add_target'
    assert events[0]['success'] is True
    assert events[1]['action'] == 'remove_target'
    assert events[1]['success'] is False


def test_sensitive_field_sanitization(temp_audit_dir):
    """Test that sensitive fields are sanitized"""
    temp_dir, log_file = temp_audit_dir
    
    logger = get_audit_logger()
    
    # Try to log event with sensitive fields
    logger._log_event(
        'test_event',
        password='secret123',
        key='hmackey456',
        hmac_value='a' * 64,
        normal_field='normal_value'
    )
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    event = events[0]
    # Sensitive fields should be redacted
    assert event['password'] == '[redacted]'
    assert event['key'] == '[redacted]'
    # HMAC value should be partially redacted (first 8 chars kept)
    assert event['hmac_value'].startswith('aaaaaaaa')
    assert '[redacted]' in event['hmac_value']
    # Normal field should not be redacted
    assert event['normal_field'] == 'normal_value'


def test_audit_log_file_created(temp_audit_dir):
    """Test that audit log file is created"""
    temp_dir, log_file = temp_audit_dir
    
    log_authorization_check('test', True, 'test', 'ip')
    
    assert log_file.exists()


def test_multiple_events_logged(temp_audit_dir):
    """Test that multiple events are logged correctly"""
    temp_dir, log_file = temp_audit_dir
    
    for i in range(5):
        log_config_change(f'action_{i}', f'target_{i}', True)
    
    events = read_audit_log(log_file)
    assert len(events) == 5
    
    for i, event in enumerate(events):
        assert event['action'] == f'action_{i}'
        assert event['target'] == f'target_{i}'


def test_audit_logging_failure_does_not_crash(temp_audit_dir):
    """Test that audit logging failures don't crash the application"""
    temp_dir, log_file = temp_audit_dir
    
    # Make log directory read-only (Unix) or remove it (Windows)
    import os
    if os.name != 'nt':
        try:
            os.chmod(temp_dir, 0o444)  # Read-only
        except:
            pass
    else:
        # On Windows, we can't easily make it read-only, so just test with valid dir
        pass
    
    # This should not raise an exception
    try:
        log_authorization_check('test', True, 'test', 'ip')
    except Exception as e:
        pytest.fail(f"Audit logging failure caused crash: {e}")
    
    # Restore permissions
    if os.name != 'nt':
        try:
            os.chmod(temp_dir, 0o755)
        except:
            pass


def test_json_format_valid(temp_audit_dir):
    """Test that all log entries are valid JSON"""
    temp_dir, log_file = temp_audit_dir
    
    log_authorization_check('192.168.1.100', True, 'test', 'ip')
    log_scan_start('scan_001', '192.168.1.100', ['192.168.1.100'])
    log_dns_change_detected('dvwa.local', ['1.1.1.1'], ['2.2.2.2'])
    
    # All events should parse as valid JSON
    events = read_audit_log(log_file)
    assert len(events) == 3
    
    for event in events:
        assert isinstance(event, dict)
        assert 'timestamp' in event
        assert 'event_type' in event


def test_timestamp_format(temp_audit_dir):
    """Test that timestamps are in ISO 8601 format"""
    temp_dir, log_file = temp_audit_dir
    
    log_authorization_check('test', True, 'test', 'ip')
    
    events = read_audit_log(log_file)
    assert len(events) == 1
    
    timestamp = events[0]['timestamp']
    # Should be ISO 8601 format (contains T and Z or timezone)
    assert 'T' in timestamp
    # Should be parseable
    from datetime import datetime
    parsed = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
    assert parsed is not None
