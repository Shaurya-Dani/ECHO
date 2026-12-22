"""
ECHO Audit Logging Module

Provides structured audit logging for security-relevant events.
Logs authorization attempts, scan operations, integrity verification,
and exploitation actions.

Security requirements:
- Never log secrets, credentials, or HMAC keys
- Structured JSON format with timestamps
- Safe handling of logging failures
- Protection against unauthorized modification where possible
"""

import json
import logging
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Dict, Any
from logging.handlers import RotatingFileHandler

# Audit log location
AUDIT_LOG_DIR = Path.home() / ".echo"
AUDIT_LOG_FILE = AUDIT_LOG_DIR / "audit.log"

# Maximum audit log size (10 MB)
MAX_LOG_SIZE = 10 * 1024 * 1024

# Number of backup files to keep
BACKUP_COUNT = 5


class AuditLogger:
    """
    Structured audit logger for ECHO security events
    
    Logs to ~/.echo/audit.log with automatic rotation.
    All events are JSON-formatted with timestamps.
    """
    
    _instance: Optional['AuditLogger'] = None
    _logger: Optional[logging.Logger] = None
    
    def __new__(cls):
        """Singleton pattern to ensure single audit logger instance"""
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialize()
        return cls._instance
    
    def _initialize(self):
        """Initialize audit logger with rotating file handler"""
        try:
            # Ensure audit log directory exists
            AUDIT_LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
            
            # Create logger
            self._logger = logging.getLogger('echo.audit')
            self._logger.setLevel(logging.INFO)
            
            # Remove any existing handlers
            self._logger.handlers = []
            
            # Create rotating file handler
            handler = RotatingFileHandler(
                AUDIT_LOG_FILE,
                maxBytes=MAX_LOG_SIZE,
                backupCount=BACKUP_COUNT,
                encoding='utf-8'
            )
            
            # Simple format - we'll add structure in JSON
            formatter = logging.Formatter('%(message)s')
            handler.setFormatter(formatter)
            
            self._logger.addHandler(handler)
            
            # Set permissions on log file (Unix)
            if os.name != 'nt' and AUDIT_LOG_FILE.exists():
                try:
                    os.chmod(AUDIT_LOG_FILE, 0o600)
                except Exception:
                    pass  # Best effort
            
            # Windows ACL if available
            if os.name == 'nt' and AUDIT_LOG_FILE.exists():
                try:
                    from core.windows_acl import set_owner_only_acl, is_windows_acl_supported
                    if is_windows_acl_supported():
                        set_owner_only_acl(AUDIT_LOG_FILE)
                except Exception:
                    pass  # Best effort
            
        except Exception as e:
            # If audit logging fails to initialize, we can't log the failure
            # Print to stderr as last resort
            import sys
            print(f"WARNING: Failed to initialize audit logging: {e}", file=sys.stderr)
            # Create null logger to prevent crashes
            self._logger = logging.getLogger('echo.audit.null')
            self._logger.addHandler(logging.NullHandler())
    
    def _log_event(self, event_type: str, **kwargs):
        """
        Internal method to log a structured audit event
        
        Args:
            event_type: Type of event (e.g., "authorization_check", "scan_start")
            **kwargs: Additional event fields
        """
        try:
            # Build structured event
            event = {
                'timestamp': datetime.now(timezone.utc).isoformat(),
                'event_type': event_type,
                **kwargs
            }
            
            # Sanitize sensitive fields
            event = self._sanitize_event(event)
            
            # Log as JSON
            self._logger.info(json.dumps(event, ensure_ascii=False))
            
        except Exception as e:
            # Logging failure should not crash the application
            # Try to log the error itself
            try:
                error_event = {
                    'timestamp': datetime.now(timezone.utc).isoformat(),
                    'event_type': 'audit_logging_error',
                    'error': str(e),
                    'original_event_type': event_type
                }
                self._logger.error(json.dumps(error_event))
            except:
                pass  # Last resort: silent failure
    
    def _sanitize_event(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Remove sensitive data from event before logging
        
        Never logs:
        - HMAC keys
        - Passwords or credentials
        - Full HMAC values (only first 8 chars for correlation)
        """
        sanitized = event.copy()
        
        # Redact known sensitive fields
        sensitive_fields = ['key', 'password', 'secret', 'credential', 'token', 'hmac_value']
        
        for field in sensitive_fields:
            if field in sanitized:
                if field == 'hmac_value' and isinstance(sanitized[field], str):
                    # Keep first 8 chars for correlation, redact rest
                    sanitized[field] = sanitized[field][:8] + '...[redacted]'
                else:
                    sanitized[field] = '[redacted]'
        
        return sanitized
    
    # Public audit logging methods
    
    def log_authorization_check(self, target: str, authorized: bool, reason: str, target_type: str):
        """Log target authorization attempt"""
        self._log_event(
            'authorization_check',
            target=target,
            authorized=authorized,
            reason=reason,
            target_type=target_type
        )
    
    def log_scan_start(self, scan_id: str, target: str, resolved_ips: list):
        """Log scan initiation"""
        self._log_event(
            'scan_start',
            scan_id=scan_id,
            target=target,
            resolved_ips=resolved_ips
        )
    
    def log_scan_complete(self, scan_id: str, target: str, findings_count: int, status: str):
        """Log scan completion"""
        self._log_event(
            'scan_complete',
            scan_id=scan_id,
            target=target,
            findings_count=findings_count,
            status=status
        )
    
    def log_hmac_key_generated(self, scan_id: str, key_path: str):
        """Log HMAC key generation (never logs the key value)"""
        self._log_event(
            'hmac_key_generated',
            scan_id=scan_id,
            key_path=key_path
        )
    
    def log_event(self, event_type: str, data: dict):
        """
        Public method to log generic event
        
        Args:
            event_type: Event type
            data: Event data dictionary
        """
        self._log_event(event_type, **data)
    
    def log_integrity_verification(self, scan_id: str, valid: bool, reason: Optional[str] = None):
        """Log HMAC integrity verification result"""
        self._log_event(
            'integrity_verification',
            scan_id=scan_id,
            valid=valid,
            reason=reason
        )
    
    def log_phase2_revalidation(self, target: str, scan_id: str, success: bool, reason: str):
        """Log Phase 2 target revalidation"""
        self._log_event(
            'phase2_revalidation',
            target=target,
            scan_id=scan_id,
            success=success,
            reason=reason
        )
    
    def log_exploitation_approval(self, finding_id: str, approved: bool, operator: str = 'operator'):
        """Log exploitation test approval/rejection"""
        self._log_event(
            'exploitation_approval',
            finding_id=finding_id,
            approved=approved,
            operator=operator
        )
    
    def log_exploitation_attempt(self, finding_id: str, test_id: str, result: str, details: str):
        """Log exploitation test execution and result"""
        self._log_event(
            'exploitation_attempt',
            finding_id=finding_id,
            test_id=test_id,
            result=result,
            details=details
        )
    
    def log_dns_resolution(self, hostname: str, resolved_ips: list, success: bool):
        """Log DNS resolution attempt"""
        self._log_event(
            'dns_resolution',
            hostname=hostname,
            resolved_ips=resolved_ips if success else [],
            success=success
        )
    
    def log_dns_change_detected(self, target: str, original_ips: list, current_ips: list):
        """Log DNS change detection (security event)"""
        self._log_event(
            'dns_change_detected',
            target=target,
            original_ips=original_ips,
            current_ips=current_ips,
            severity='high'
        )
    
    def log_config_change(self, action: str, target: str, success: bool):
        """Log configuration changes (add/remove authorized target)"""
        self._log_event(
            'config_change',
            action=action,
            target=target,
            success=success
        )
    
    def log_security_error(self, error_type: str, details: str, severity: str = 'medium'):
        """Log security-related errors"""
        self._log_event(
            'security_error',
            error_type=error_type,
            details=details,
            severity=severity
        )
    
    def log_permission_error(self, file_path: str, operation: str, details: str):
        """Log file permission errors"""
        self._log_event(
            'permission_error',
            file_path=file_path,
            operation=operation,
            details=details
        )


# Global audit logger instance
_audit_logger: Optional[AuditLogger] = None


def get_audit_logger() -> AuditLogger:
    """Get singleton audit logger instance"""
    global _audit_logger
    if _audit_logger is None:
        _audit_logger = AuditLogger()
    return _audit_logger


# Convenience functions for direct access
def log_authorization_check(target: str, authorized: bool, reason: str, target_type: str):
    """Log target authorization attempt"""
    get_audit_logger().log_authorization_check(target, authorized, reason, target_type)


def log_scan_start(scan_id: str, target: str, resolved_ips: list):
    """Log scan initiation"""
    get_audit_logger().log_scan_start(scan_id, target, resolved_ips)


def log_scan_complete(scan_id: str, target: str, findings_count: int, status: str):
    """Log scan completion"""
    get_audit_logger().log_scan_complete(scan_id, target, findings_count, status)


def log_hmac_key_generated(scan_id: str, key_path: str):
    """Log HMAC key generation"""
    get_audit_logger().log_hmac_key_generated(scan_id, key_path)


def log_integrity_verification(scan_id: str, valid: bool, reason: Optional[str] = None):
    """Log HMAC integrity verification"""
    get_audit_logger().log_integrity_verification(scan_id, valid, reason)


def log_phase2_revalidation(target: str, scan_id: str, success: bool, reason: str):
    """Log Phase 2 revalidation"""
    get_audit_logger().log_phase2_revalidation(target, scan_id, success, reason)


def log_exploitation_approval(finding_id: str, approved: bool, operator: str = 'operator'):
    """Log exploitation approval"""
    get_audit_logger().log_exploitation_approval(finding_id, approved, operator)


def log_exploitation_attempt(finding_id: str, test_id: str, result: str, details: str):
    """Log exploitation attempt"""
    get_audit_logger().log_exploitation_attempt(finding_id, test_id, result, details)


def log_dns_resolution(hostname: str, resolved_ips: list, success: bool):
    """Log DNS resolution"""
    get_audit_logger().log_dns_resolution(hostname, resolved_ips, success)


def log_dns_change_detected(target: str, original_ips: list, current_ips: list):
    """Log DNS change detection"""
    get_audit_logger().log_dns_change_detected(target, original_ips, current_ips)


def log_config_change(action: str, target: str, success: bool):
    """Log configuration change"""
    get_audit_logger().log_config_change(action, target, success)


def log_security_error(error_type: str, details: str, severity: str = 'medium'):
    """Log security error"""
    get_audit_logger().log_security_error(error_type, details, severity)


def log_permission_error(file_path: str, operation: str, details: str):
    """Log permission error"""
    get_audit_logger().log_permission_error(file_path, operation, details)


def log_event(event_type: str, data: Dict[str, Any]):
    """
    Log generic audit event
    
    Args:
        event_type: Type of event
        data: Event data dictionary
    """
    logger = get_audit_logger()
    logger.log_event(event_type, data)

