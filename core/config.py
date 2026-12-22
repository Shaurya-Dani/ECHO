"""
ECHO Configuration and Security Module

Responsibilities:
- Target authorization management (allow-list)
- DNS resolution with validation
- HMAC-SHA256 integrity verification
- Secure key management

Security guarantees:
- All resolved IPs validated against authorized scope
- DNS rebinding prevention through IP caching and revalidation
- Tamper detection via HMAC with secret keys
- Restrictive filesystem permissions on sensitive files
"""

import os
import re
import json
import hmac
import socket
import hashlib
import secrets
import ipaddress
from pathlib import Path
from typing import Optional, List, Dict, Tuple, Union
from dataclasses import dataclass
from datetime import datetime, timezone

# Windows ACL support
from core.windows_acl import (
    set_owner_only_acl,
    verify_owner_only_acl,
    is_windows_acl_supported,
    WindowsACLError
)

# Audit logging
from core import audit


# Custom exceptions
class UnauthorizedTargetError(Exception):
    """Target is not in the authorized allow-list"""
    pass


class DNSResolutionError(Exception):
    """Failed to resolve hostname"""
    pass


class DNSChangedError(Exception):
    """DNS resolution changed between scan and exploitation phases"""
    pass


class IntegrityVerificationError(Exception):
    """HMAC integrity check failed"""
    pass


class TargetMismatchError(Exception):
    """Target in findings file does not match supplied target"""
    pass


class InvalidScanIDError(Exception):
    """Scan ID format is invalid or contains path traversal"""
    pass


class KeyPermissionError(Exception):
    """HMAC key file has insecure permissions"""
    pass


@dataclass
class ResolvedTarget:
    """Result of DNS resolution and authorization validation"""
    hostname: Optional[str]  # None if target was direct IP
    ips: List[str]  # All resolved and validated IPs
    all_authorized: bool  # True if all IPs are authorized
    timestamp: str  # ISO 8601 timestamp of resolution


@dataclass
class AuthorizationResult:
    """Result of target authorization check"""
    authorized: bool
    reason: str
    target_type: str  # "ip" or "hostname"
    resolved_ips: List[str]


@dataclass
class ExploitationAuthorizationResult:
    """Result of Phase 2 target revalidation"""
    authorized: bool
    reason: str
    original_ips: List[str]
    current_ips: List[str]
    hmac_valid: bool


class Config:
    """
    ECHO configuration management
    
    Handles:
    - Allow-list storage and validation
    - DNS resolution with authorization checks
    - HMAC key generation and verification
    - Phase 2 target revalidation
    """
    
    CONFIG_DIR = Path.home() / ".echo"
    CONFIG_FILE = CONFIG_DIR / "config.json"
    KEYS_DIR = CONFIG_DIR / "keys"
    
    # Scan ID must be alphanumeric with underscores/hyphens only
    SCAN_ID_PATTERN = re.compile(r'^[a-zA-Z0-9_-]+$')
    
    def __init__(self):
        """Initialize config, create directories if needed"""
        self._ensure_config_exists()
    
    def _ensure_config_exists(self):
        """Create config directory and default config file if they don't exist"""
        # Create directories with restrictive permissions
        self.CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.KEYS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        
        # Set Windows ACL on directories if on Windows
        if os.name == 'nt' and is_windows_acl_supported():
            try:
                set_owner_only_acl(self.CONFIG_DIR)
                set_owner_only_acl(self.KEYS_DIR)
            except WindowsACLError as e:
                # Log warning but don't fail - directory may still have inherited protection
                import warnings
                warnings.warn(
                    f"Could not set strict Windows ACL on config directory: {e}. "
                    "Keys may be accessible to administrators and SYSTEM accounts.",
                    RuntimeWarning
                )
        
        # Create default config if it doesn't exist
        if not self.CONFIG_FILE.exists():
            default_config = {
                "config_version": "1.0",
                "allow_list": {
                    "authorized_ips": [],
                    "authorized_hostnames": [],
                    "policy": "strict_all_ips_must_match"
                },
                "settings": {
                    "default_timeout": 5,
                    "default_max_threads": 10,
                    "hmac_key_directory": str(self.KEYS_DIR)
                },
                "metadata": {
                    "last_updated": datetime.now(timezone.utc).isoformat(),
                    "echo_version": "0.1.0"
                }
            }
            self._save_config(default_config)
    
    def _load_config(self) -> dict:
        """Load configuration from disk"""
        try:
            with open(self.CONFIG_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError) as e:
            raise RuntimeError(f"Failed to load config: {e}")
    
    def _save_config(self, config: dict):
        """Save configuration to disk atomically"""
        # Check for symlink before writing
        if self.CONFIG_FILE.exists():
            self._check_symlink(self.CONFIG_FILE, "Config file write")
        
        # Write to temporary file first
        temp_file = self.CONFIG_FILE.with_suffix('.tmp')
        
        # Also check temp file location
        if temp_file.exists():
            self._check_symlink(temp_file, "Config temp file write")
        
        try:
            with open(temp_file, 'w') as f:
                json.dump(config, f, indent=2)
            
            # Set restrictive permissions before atomic rename
            if os.name != 'nt':
                # Unix: chmod 0600
                os.chmod(temp_file, 0o600)
            else:
                # Windows: Set ACL if supported
                if is_windows_acl_supported():
                    try:
                        set_owner_only_acl(temp_file)
                    except WindowsACLError as e:
                        # Warn but continue - file may have inherited protection
                        import warnings
                        warnings.warn(f"Could not set Windows ACL on config file: {e}", RuntimeWarning)
            
            # Final symlink check before atomic rename
            if self.CONFIG_FILE.exists():
                self._check_symlink(self.CONFIG_FILE, "Config file atomic rename")
            
            # Atomic rename
            temp_file.replace(self.CONFIG_FILE)
                
        except Exception as e:
            # Clean up temp file on failure
            if temp_file.exists():
                temp_file.unlink()
            raise RuntimeError(f"Failed to save config: {e}")
    
    def _validate_scan_id(self, scan_id: str):
        """
        Validate scan ID format to prevent path traversal
        
        Raises InvalidScanIDError if scan_id is invalid
        """
        if not scan_id:
            raise InvalidScanIDError("Scan ID cannot be empty")
        
        if not self.SCAN_ID_PATTERN.match(scan_id):
            raise InvalidScanIDError(
                f"Invalid scan ID format: {scan_id}. "
                "Must contain only alphanumeric characters, underscores, and hyphens."
            )
        
        # Additional check: reject anything that looks like path traversal
        if '..' in scan_id or '/' in scan_id or '\\' in scan_id:
            raise InvalidScanIDError(f"Scan ID contains invalid characters: {scan_id}")
    
    def _check_symlink(self, path: Path, operation: str):
        """
        Check if path is a symlink and reject if it is
        
        Args:
            path: Path to check
            operation: Description of operation for error message
            
        Raises:
            SecurityError: If path is a symlink or reparse point
        """
        # Check for symlink
        if path.is_symlink():
            error_msg = f"Security error: {operation} target is a symlink: {path}"
            audit.log_security_error('symlink_detected', error_msg, severity='high')
            raise RuntimeError(error_msg)
        
        # On Windows, also check for reparse points (junctions, etc.)
        if os.name == 'nt':
            try:
                import win32api
                import win32file
                # Get file attributes
                attrs = win32api.GetFileAttributes(str(path))
                # Check for reparse point flag
                if attrs & win32file.FILE_ATTRIBUTE_REPARSE_POINT:
                    error_msg = f"Security error: {operation} target is a reparse point: {path}"
                    audit.log_security_error('reparse_point_detected', error_msg, severity='high')
                    raise RuntimeError(error_msg)
            except ImportError:
                # pywin32 not available, skip reparse point check
                pass
            except Exception:
                # File doesn't exist yet or other error, allow to proceed
                pass
    
    def _is_ip_authorized(self, ip_str: str, authorized_ips: List[str]) -> bool:
        """
        Check if IP is in authorized list (supports CIDR notation)
        
        Args:
            ip_str: IP address to check (IPv4 or IPv6)
            authorized_ips: List of authorized IPs/CIDRs
        
        Returns:
            True if IP is authorized
        """
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        
        for authorized in authorized_ips:
            try:
                # Try as network (CIDR)
                if '/' in authorized:
                    network = ipaddress.ip_network(authorized, strict=False)
                    if ip in network:
                        return True
                # Try as exact IP
                else:
                    if ip == ipaddress.ip_address(authorized):
                        return True
            except ValueError:
                # Invalid entry in authorized list, skip
                continue
        
        return False
    
    def _resolve_hostname(self, hostname: str) -> List[str]:
        """
        Resolve hostname to IP addresses (IPv4 and IPv6)
        
        Returns list of IP address strings
        Raises DNSResolutionError on failure
        """
        try:
            # getaddrinfo returns both IPv4 and IPv6
            addr_info = socket.getaddrinfo(hostname, None)
            
            # Extract unique IPs (family, socktype, proto, canonname, sockaddr)
            ips = set()
            for family, _, _, _, sockaddr in addr_info:
                ip = sockaddr[0]
                # Validate it's a proper IP
                try:
                    ipaddress.ip_address(ip)
                    ips.add(ip)
                except ValueError:
                    continue
            
            if not ips:
                raise DNSResolutionError(f"No valid IPs resolved for {hostname}")
            
            return sorted(list(ips))
            
        except socket.gaierror as e:
            raise DNSResolutionError(f"DNS resolution failed for {hostname}: {e}")
        except Exception as e:
            raise DNSResolutionError(f"Unexpected error resolving {hostname}: {e}")
    
    def add_authorized_target(self, target: str) -> bool:
        """
        Add target (IP or hostname) to allow-list
        
        Returns True on success, False if already exists
        """
        config = self._load_config()
        
        # Determine if target is IP/CIDR or hostname
        is_ip = False
        try:
            # Try as single IP
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            # Try as network/CIDR
            try:
                ipaddress.ip_network(target, strict=False)
                is_ip = True
            except ValueError:
                is_ip = False
        
        if is_ip:
            if target not in config["allow_list"]["authorized_ips"]:
                config["allow_list"]["authorized_ips"].append(target)
            else:
                audit.log_config_change('add_target', target, success=False)
                return False
        else:
            if target not in config["allow_list"]["authorized_hostnames"]:
                config["allow_list"]["authorized_hostnames"].append(target)
            else:
                audit.log_config_change('add_target', target, success=False)
                return False
        
        config["metadata"]["last_updated"] = datetime.now(timezone.utc).isoformat()
        self._save_config(config)
        audit.log_config_change('add_target', target, success=True)
        return True
    
    def remove_authorized_target(self, target: str) -> bool:
        """
        Remove target from allow-list
        
        Returns True on success, False if not found
        """
        config = self._load_config()
        removed = False
        
        if target in config["allow_list"]["authorized_ips"]:
            config["allow_list"]["authorized_ips"].remove(target)
            removed = True
        
        if target in config["allow_list"]["authorized_hostnames"]:
            config["allow_list"]["authorized_hostnames"].remove(target)
            removed = True
        
        if removed:
            config["metadata"]["last_updated"] = datetime.now(timezone.utc).isoformat()
            self._save_config(config)
            audit.log_config_change('remove_target', target, success=True)
        else:
            audit.log_config_change('remove_target', target, success=False)
        
        return removed
    
    def list_authorized_targets(self) -> Dict[str, List[str]]:
        """
        Get current allow-list
        
        Returns dict with 'ips' and 'hostnames' keys
        """
        config = self._load_config()
        return {
            "ips": config["allow_list"]["authorized_ips"],
            "hostnames": config["allow_list"]["authorized_hostnames"]
        }
    
    def is_target_authorized(self, target: str) -> Tuple[bool, AuthorizationResult]:
        """
        Check if target is authorized (Phase 1 validation)
        
        For IPs: checks directly against authorized_ips
        For hostnames: checks hostname list AND all resolved IPs
        
        Returns (bool, AuthorizationResult)
        """
        config = self._load_config()
        authorized_ips = config["allow_list"]["authorized_ips"]
        authorized_hostnames = config["allow_list"]["authorized_hostnames"]
        
        # Determine target type
        try:
            ipaddress.ip_address(target)
            is_ip = True
        except ValueError:
            is_ip = False
        
        if is_ip:
            # Direct IP check
            if self._is_ip_authorized(target, authorized_ips):
                result = AuthorizationResult(
                    authorized=True,
                    reason="IP address is in authorized list",
                    target_type="ip",
                    resolved_ips=[target]
                )
                audit.log_authorization_check(target, True, result.reason, "ip")
                return True, result
            else:
                result = AuthorizationResult(
                    authorized=False,
                    reason=f"IP address {target} is not in authorized list",
                    target_type="ip",
                    resolved_ips=[target]
                )
                audit.log_authorization_check(target, False, result.reason, "ip")
                return False, result
        else:
            # Hostname check
            # Step 1: Hostname must be in authorized_hostnames
            if target not in authorized_hostnames:
                result = AuthorizationResult(
                    authorized=False,
                    reason=f"Hostname '{target}' is not in authorized hostnames list",
                    target_type="hostname",
                    resolved_ips=[]
                )
                audit.log_authorization_check(target, False, result.reason, "hostname")
                return False, result
            
            # Step 2: Resolve hostname
            try:
                resolved_ips = self._resolve_hostname(target)
                audit.log_dns_resolution(target, resolved_ips, success=True)
            except DNSResolutionError as e:
                audit.log_dns_resolution(target, [], success=False)
                result = AuthorizationResult(
                    authorized=False,
                    reason=f"DNS resolution failed: {e}",
                    target_type="hostname",
                    resolved_ips=[]
                )
                audit.log_authorization_check(target, False, result.reason, "hostname")
                return False, result
            
            # Step 3: ALL resolved IPs must be authorized
            unauthorized_ips = []
            for ip in resolved_ips:
                if not self._is_ip_authorized(ip, authorized_ips):
                    unauthorized_ips.append(ip)
            
            if unauthorized_ips:
                result = AuthorizationResult(
                    authorized=False,
                    reason=f"Hostname '{target}' resolves to unauthorized IPs: {', '.join(unauthorized_ips)}",
                    target_type="hostname",
                    resolved_ips=resolved_ips
                )
                audit.log_authorization_check(target, False, result.reason, "hostname")
                return False, result
            
            result = AuthorizationResult(
                authorized=True,
                reason=f"Hostname and all resolved IPs are authorized",
                target_type="hostname",
                resolved_ips=resolved_ips
            )
            audit.log_authorization_check(target, True, result.reason, "hostname")
            return True, result
    
    def resolve_and_validate_target(self, target: str) -> ResolvedTarget:
        """
        Resolve target and validate authorization (Phase 1 use)
        
        Raises UnauthorizedTargetError if not authorized
        Returns ResolvedTarget with validated IPs
        """
        authorized, result = self.is_target_authorized(target)
        
        if not authorized:
            raise UnauthorizedTargetError(result.reason)
        
        return ResolvedTarget(
            hostname=target if result.target_type == "hostname" else None,
            ips=result.resolved_ips,
            all_authorized=True,
            timestamp=datetime.now(timezone.utc).isoformat()
        )
    
    # HMAC Integrity Management
    
    def generate_scan_key(self, scan_id: str) -> str:
        """
        Generate and securely store HMAC key for a scan
        
        Returns path to key file
        Raises InvalidScanIDError if scan_id is invalid
        """
        self._validate_scan_id(scan_id)
        
        # Generate 256-bit (32-byte) cryptographically secure key
        key_bytes = secrets.token_bytes(32)
        key_hex = key_bytes.hex()
        
        # Construct key path
        key_path = self.KEYS_DIR / f"{scan_id}.key"
        
        # Check if key already exists
        if key_path.exists():
            # Check for symlink
            self._check_symlink(key_path, "Key file generation")
            raise FileExistsError(f"Key already exists for scan {scan_id}")
        
        # Write atomically using temp file
        temp_path = key_path.with_suffix('.tmp')
        
        # Check temp path for symlink
        if temp_path.exists():
            self._check_symlink(temp_path, "Key temp file generation")
        
        try:
            temp_path.write_text(key_hex)
            
            # Set restrictive permissions before moving
            if os.name != 'nt':
                # Unix: chmod 0600
                os.chmod(temp_path, 0o600)
            else:
                # Windows: Set ACL if supported
                if is_windows_acl_supported():
                    try:
                        set_owner_only_acl(temp_path)
                    except WindowsACLError as e:
                        # Clean up and fail - key security is critical
                        temp_path.unlink()
                        raise RuntimeError(
                            f"Failed to set secure permissions on key file: {e}. "
                            "HMAC keys require owner-only access. "
                            "On Windows, ensure pywin32 is installed: pip install pywin32"
                        )
                else:
                    # Windows without ACL support - warn and fail
                    temp_path.unlink()
                    raise RuntimeError(
                        "Cannot create secure key file on Windows without ACL support. "
                        "Install pywin32: pip install pywin32"
                    )
            
            # Final symlink check before atomic rename
            if key_path.exists():
                self._check_symlink(key_path, "Key file atomic rename")
            
            # Atomic rename
            temp_path.replace(key_path)
            
            # Log key generation (never log the key value)
            audit.log_hmac_key_generated(scan_id, str(key_path))
            
            return str(key_path)
            
        except Exception as e:
            # Clean up temp file on failure
            if temp_path.exists():
                temp_path.unlink()
            # Re-raise if already a RuntimeError with our message
            if isinstance(e, RuntimeError) and ("secure permissions" in str(e) or "symlink" in str(e).lower()):
                raise
            raise RuntimeError(f"Failed to create key file: {e}")
    
    def get_key_path(self, scan_id: str) -> str:
        """Get path to key file for scan_id (validates format first)"""
        self._validate_scan_id(scan_id)
        return str(self.KEYS_DIR / f"{scan_id}.key")
    
    def _load_key(self, scan_id: str) -> bytes:
        """
        Load HMAC key for scan_id
        
        Validates permissions before loading
        Returns key as bytes
        """
        self._validate_scan_id(scan_id)
        
        key_path = self.KEYS_DIR / f"{scan_id}.key"
        
        if not key_path.exists():
            raise FileNotFoundError(
                f"HMAC key not found for scan {scan_id}. "
                f"Key file should be at: {key_path}"
            )
        
        # Check for symlink before loading
        self._check_symlink(key_path, "Key file load")
        
        # Check permissions based on OS
        if os.name != 'nt':
            # Unix: Check file mode
            stat_info = key_path.stat()
            mode = stat_info.st_mode & 0o777
            
            # Key must be readable only by owner (0600 or 0400)
            if mode & 0o077:  # Group or others have any permission
                raise KeyPermissionError(
                    f"Key file has insecure permissions: {oct(mode)}. "
                    f"Expected 0600 or 0400. Fix with: chmod 600 {key_path}"
                )
        else:
            # Windows: Check ACL if supported
            if is_windows_acl_supported():
                try:
                    if not verify_owner_only_acl(key_path):
                        raise KeyPermissionError(
                            f"Key file has insecure Windows permissions. "
                            f"File should be accessible only to owner and SYSTEM. "
                            f"Key file: {key_path}"
                        )
                except WindowsACLError as e:
                    # Could not verify - fail closed
                    raise KeyPermissionError(
                        f"Could not verify key file permissions: {e}. "
                        f"Refusing to load key for security."
                    )
            else:
                # Windows without ACL support - warn but allow (degraded security)
                import warnings
                warnings.warn(
                    f"Cannot verify key permissions on Windows without pywin32. "
                    f"Key file may be accessible to other users. "
                    f"Install pywin32 for secure key protection: pip install pywin32",
                    RuntimeWarning
                )
        
        # Load key
        try:
            key_hex = key_path.read_text().strip()
            return bytes.fromhex(key_hex)
        except Exception as e:
            raise RuntimeError(f"Failed to load key for scan {scan_id}: {e}")
    
    def compute_integrity_hmac(self, findings_dict: dict, scan_id: str) -> str:
        """
        Compute HMAC-SHA256 over canonicalized findings document
        
        The integrity_hmac field itself is excluded from computation
        Returns hex-encoded HMAC
        """
        # Load key
        key_bytes = self._load_key(scan_id)
        
        # Create copy and remove integrity_hmac field
        findings_copy = json.loads(json.dumps(findings_dict))  # Deep copy
        if "manifest" in findings_copy and "integrity_hmac" in findings_copy["manifest"]:
            del findings_copy["manifest"]["integrity_hmac"]
        
        # Canonicalize: deterministic JSON (sorted keys, no whitespace)
        canonical_json = json.dumps(
            findings_copy,
            sort_keys=True,
            separators=(',', ':'),
            ensure_ascii=False
        )
        document_bytes = canonical_json.encode('utf-8')
        
        # Compute HMAC
        hmac_obj = hmac.new(key_bytes, document_bytes, hashlib.sha256)
        return hmac_obj.hexdigest()
    
    def verify_integrity_hmac(self, findings_dict: dict, scan_id: str) -> bool:
        """
        Verify HMAC integrity of findings document
        
        Uses constant-time comparison to prevent timing attacks
        Returns True if valid, False otherwise
        """
        try:
            # Extract stored HMAC
            stored_hmac = findings_dict.get("manifest", {}).get("integrity_hmac", "")
            if not stored_hmac:
                audit.log_integrity_verification(scan_id, False, "No HMAC found in findings")
                return False
            
            # Compute expected HMAC
            computed_hmac = self.compute_integrity_hmac(findings_dict, scan_id)
            
            # Constant-time comparison
            valid = hmac.compare_digest(stored_hmac, computed_hmac)
            audit.log_integrity_verification(scan_id, valid, "Valid" if valid else "HMAC mismatch")
            return valid
            
        except Exception as e:
            audit.log_integrity_verification(scan_id, False, f"Verification failed: {e}")
            return False
    
    def revalidate_target_for_exploitation(
        self,
        findings_dict: dict,
        target: str
    ) -> ExploitationAuthorizationResult:
        """
        Phase 2 target revalidation before exploitation
        
        Performs:
        1. HMAC integrity verification
        2. Target match verification
        3. DNS re-resolution
        4. IP comparison (abort if changed)
        5. Re-authorization check
        
        Raises appropriate exceptions on failure
        Returns ExploitationAuthorizationResult on success
        """
        manifest = findings_dict.get("manifest", {})
        scan_id = findings_dict.get("scan_id", "")
        
        if not scan_id:
            raise ValueError("Findings file missing scan_id")
        
        # Step 1: Verify HMAC integrity
        if not self.verify_integrity_hmac(findings_dict, scan_id):
            raise IntegrityVerificationError(
                "Findings file failed HMAC integrity verification. "
                "File may have been tampered with or key is incorrect."
            )
        
        # Step 2: Verify target match
        original_hostname = manifest.get("target_hostname", "")
        original_host = manifest.get("target_host", "")
        
        # Accept match against either hostname or host field
        if target not in [original_hostname, original_host]:
            raise TargetMismatchError(
                f"Target mismatch. Findings file is for '{original_hostname or original_host}', "
                f"but you specified '{target}'"
            )
        
        # Step 3: Extract original IPs
        original_ips = manifest.get("target_resolved_ips", [])
        if not original_ips:
            raise ValueError("Findings file missing target_resolved_ips")
        
        # Step 4: Re-resolve target (if hostname)
        try:
            ipaddress.ip_address(target)
            is_ip = True
            current_ips = [target]
        except ValueError:
            is_ip = False
            try:
                current_ips = self._resolve_hostname(target)
            except DNSResolutionError as e:
                raise DNSResolutionError(
                    f"Cannot re-resolve target '{target}': {e}"
                )
        
        # Step 5: Compare IPs (must match exactly)
        original_set = set(original_ips)
        current_set = set(current_ips)
        
        if original_set != current_set:
            # Log DNS change detection (security event)
            audit.log_dns_change_detected(target, list(original_set), list(current_set))
            
            raise DNSChangedError(
                f"DNS resolution changed for target '{target}'\n"
                f"Original IPs (at scan time): {', '.join(sorted(original_ips))}\n"
                f"Current IPs (now):            {', '.join(sorted(current_ips))}\n\n"
                f"This may indicate:\n"
                f"- DNS record was updated\n"
                f"- DNS rebinding attack\n"
                f"- Network configuration change\n\n"
                f"Exploitation cannot proceed with changed target.\n\n"
                f"To continue:\n"
                f"1. Verify the new IPs are under your control\n"
                f"2. Add new IPs to allow-list: echo config add <ip>\n"
                f"3. Run fresh scan: echo scan {target}\n"
                f"4. Use new findings file for exploitation"
            )
        
        # Step 6: Re-validate authorization against current allow-list
        config = self._load_config()
        authorized_ips = config["allow_list"]["authorized_ips"]
        
        unauthorized_ips = []
        for ip in original_ips:
            if not self._is_ip_authorized(ip, authorized_ips):
                unauthorized_ips.append(ip)
        
        if unauthorized_ips:
            raise UnauthorizedTargetError(
                f"Target IPs no longer authorized: {', '.join(unauthorized_ips)}\n"
                f"These IPs may have been removed from allow-list since scan.\n"
                f"Add them back with: echo config add <ip>"
            )
        
        # All checks passed
        audit.log_phase2_revalidation(target, scan_id, True, "All validation checks passed")
        return ExploitationAuthorizationResult(
            authorized=True,
            reason="Target revalidation successful",
            original_ips=original_ips,
            current_ips=current_ips,
            hmac_valid=True
        )
