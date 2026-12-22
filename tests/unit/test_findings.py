"""
Unit tests for core.findings module

Tests findings aggregation, storage, and HMAC integrity verification.
"""

import pytest
import json
import tempfile
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timezone

from core.findings import (
    Findings,
    FindingsManager,
    PortFinding,
    WebCheckFinding,
    SecurityHeaderFinding,
    SSLFinding,
    VulnerabilityFinding,
    create_findings_from_scan
)


class TestFindingsDataclasses:
    """Test findings dataclass structures"""
    
    def test_port_finding_creation(self):
        """Should create PortFinding correctly"""
        pf = PortFinding(
            port=80,
            protocol='tcp',
            state='open',
            service='http',
            product='Apache',
            version='2.4.41'
        )
        
        assert pf.port == 80
        assert pf.protocol == 'tcp'
        assert pf.state == 'open'
        assert pf.service == 'http'
    
    def test_security_header_finding(self):
        """Should create SecurityHeaderFinding correctly"""
        hf = SecurityHeaderFinding(
            header_name='strict-transport-security',
            present=True,
            value='max-age=31536000',
            severity='medium'
        )
        
        assert hf.header_name == 'strict-transport-security'
        assert hf.present
        assert hf.severity == 'medium'
    
    def test_vulnerability_finding(self):
        """Should create VulnerabilityFinding correctly"""
        vf = VulnerabilityFinding(
            vuln_id='VULN-001',
            cve_id='CVE-2021-44228',
            name='Log4Shell',
            severity='critical',
            cvss_score=10.0,
            port=8080,
            exploitable=True
        )
        
        assert vf.vuln_id == 'VULN-001'
        assert vf.cve_id == 'CVE-2021-44228'
        assert vf.severity == 'critical'
        assert vf.exploitable


class TestFindingsObject:
    """Test Findings object"""
    
    def test_findings_creation(self):
        """Should create Findings object"""
        findings = Findings(
            scan_id='test-scan-001',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase='scan'
        )
        
        assert findings.scan_id == 'test-scan-001'
        assert findings.target == '192.168.1.100'
        assert findings.phase == 'scan'
        assert len(findings.open_ports) == 0
    
    def test_findings_with_ports(self):
        """Should handle port findings"""
        pf1 = PortFinding(port=80, protocol='tcp', state='open', service='http')
        pf2 = PortFinding(port=443, protocol='tcp', state='open', service='https')
        
        findings = Findings(
            scan_id='test-scan-002',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            timestamp=datetime.now(timezone.utc).isoformat(),
            phase='scan',
            open_ports=[pf1, pf2]
        )
        
        assert len(findings.open_ports) == 2
        assert findings.open_ports[0].port == 80
        assert findings.open_ports[1].port == 443
    
    def test_findings_to_dict(self):
        """Should convert findings to dictionary"""
        findings = Findings(
            scan_id='test-scan-003',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            timestamp='2024-01-01T00:00:00Z',
            phase='scan'
        )
        
        data = findings.to_dict(include_hmac=False)
        
        assert data['scan_id'] == 'test-scan-003'
        assert data['target'] == '192.168.1.100'
        assert data['phase'] == 'scan'
        assert 'hmac' not in data
    
    def test_findings_to_dict_with_hmac(self):
        """Should include HMAC when requested"""
        findings = Findings(
            scan_id='test-scan-004',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            timestamp='2024-01-01T00:00:00Z',
            phase='scan',
            hmac='abc123'
        )
        
        data = findings.to_dict(include_hmac=True)
        
        assert data['hmac'] == 'abc123'
    
    def test_findings_from_dict(self):
        """Should create findings from dictionary"""
        data = {
            'scan_id': 'test-scan-005',
            'target': '192.168.1.100',
            'target_ips': ['192.168.1.100'],
            'timestamp': '2024-01-01T00:00:00Z',
            'phase': 'scan',
            'open_ports': [
                {
                    'port': 80,
                    'protocol': 'tcp',
                    'state': 'open',
                    'service': 'http',
                    'product': None,
                    'version': None,
                    'banner': None,
                    'response_time_ms': None
                }
            ],
            'web_checks': {},
            'vulnerabilities': [],
            'scan_duration_seconds': 10.5,
            'scanner_version': '1.0.0'
        }
        
        findings = Findings.from_dict(data)
        
        assert findings.scan_id == 'test-scan-005'
        assert len(findings.open_ports) == 1
        assert findings.open_ports[0].port == 80


class TestFindingsManager:
    """Test FindingsManager"""
    
    @pytest.fixture
    def temp_findings_dir(self):
        """Create temporary findings directory"""
        with tempfile.TemporaryDirectory() as tmpdir:
            yield Path(tmpdir)
    
    @pytest.fixture
    def mock_config(self):
        """Mock Config object"""
        config = Mock()
        config.CONFIG_DIR = Path(tempfile.gettempdir()) / 'echo_test'
        config.CONFIG_DIR.mkdir(exist_ok=True)
        config.KEYS_DIR = config.CONFIG_DIR / 'keys'
        config.KEYS_DIR.mkdir(exist_ok=True)
        return config
    
    @patch('core.findings.Config')
    def test_manager_initialization(self, mock_config_class, temp_findings_dir):
        """Should initialize FindingsManager"""
        mock_config_class.return_value = Mock(CONFIG_DIR=temp_findings_dir)
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        assert manager.findings_dir == temp_findings_dir
        assert manager.findings_dir.exists()
    
    @patch('core.findings.Config')
    @patch('core.findings.audit')
    def test_save_findings(self, mock_audit, mock_config_class, temp_findings_dir):
        """Should save findings with HMAC"""
        # Setup mock config
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config.load_hmac_key.return_value = b'test_key_1234567890123456'
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        findings = Findings(
            scan_id='test-save-001',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            timestamp='2024-01-01T00:00:00Z',
            phase='scan'
        )
        
        # Save findings
        saved_path = manager.save_findings(findings)
        
        # Verify file created
        assert saved_path.exists()
        assert saved_path.name == 'test-save-001.json'
        
        # Verify HMAC was set
        assert findings.hmac is not None
        
        # Verify audit log called
        mock_audit.log_scan_complete.assert_called_once()
    
    @patch('core.findings.Config')
    def test_load_findings(self, mock_config_class, temp_findings_dir):
        """Should load findings from file"""
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        # Create test findings file
        findings_data = {
            'scan_id': 'test-load-001',
            'target': '192.168.1.100',
            'target_ips': ['192.168.1.100'],
            'timestamp': '2024-01-01T00:00:00Z',
            'phase': 'scan',
            'open_ports': [],
            'web_checks': {},
            'vulnerabilities': [],
            'scan_duration_seconds': None,
            'scanner_version': '1.0.0',
            'hmac': 'test_hmac'
        }
        
        findings_file = temp_findings_dir / 'test-load-001.json'
        with open(findings_file, 'w') as f:
            json.dump(findings_data, f)
        
        # Load findings
        findings = manager.load_findings('test-load-001')
        
        assert findings.scan_id == 'test-load-001'
        assert findings.hmac == 'test_hmac'
    
    @patch('core.findings.Config')
    def test_load_nonexistent_findings(self, mock_config_class, temp_findings_dir):
        """Should raise FileNotFoundError for missing findings"""
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        with pytest.raises(FileNotFoundError):
            manager.load_findings('nonexistent')
    
    @patch('core.findings.Config')
    @patch('core.findings.audit')
    def test_verify_integrity_valid(self, mock_audit, mock_config_class, temp_findings_dir):
        """Should verify valid HMAC"""
        import hmac
        import hashlib
        
        # Setup mock config
        hmac_key = b'test_key_1234567890123456'
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config.load_hmac_key.return_value = hmac_key
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        # Create findings with valid HMAC
        findings_data = {
            'scan_id': 'test-verify-001',
            'target': '192.168.1.100',
            'target_ips': ['192.168.1.100'],
            'timestamp': '2024-01-01T00:00:00Z',
            'phase': 'scan',
            'open_ports': [],
            'web_checks': {},
            'vulnerabilities': [],
            'scan_duration_seconds': None,
            'scanner_version': '1.0.0'
        }
        
        # Compute HMAC
        findings_json = json.dumps(findings_data, sort_keys=True, indent=2)
        signature = hmac.new(hmac_key, findings_json.encode('utf-8'), hashlib.sha256).hexdigest()
        findings_data['hmac'] = signature
        
        # Save to file
        findings_file = temp_findings_dir / 'test-verify-001.json'
        with open(findings_file, 'w') as f:
            json.dump(findings_data, f)
        
        # Verify integrity
        valid = manager.verify_integrity('test-verify-001')
        
        assert valid
        mock_audit.log_integrity_verification.assert_called_once()
    
    @patch('core.findings.Config')
    @patch('core.findings.audit')
    def test_verify_integrity_invalid(self, mock_audit, mock_config_class, temp_findings_dir):
        """Should detect invalid HMAC"""
        # Setup mock config
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config.load_hmac_key.return_value = b'test_key_1234567890123456'
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        # Create findings with invalid HMAC
        findings_data = {
            'scan_id': 'test-verify-002',
            'target': '192.168.1.100',
            'target_ips': ['192.168.1.100'],
            'timestamp': '2024-01-01T00:00:00Z',
            'phase': 'scan',
            'open_ports': [],
            'web_checks': {},
            'vulnerabilities': [],
            'scan_duration_seconds': None,
            'scanner_version': '1.0.0',
            'hmac': 'invalid_hmac_signature'
        }
        
        # Save to file
        findings_file = temp_findings_dir / 'test-verify-002.json'
        with open(findings_file, 'w') as f:
            json.dump(findings_data, f)
        
        # Verify integrity
        valid = manager.verify_integrity('test-verify-002')
        
        assert not valid
        # Should log security error for tampering
        assert mock_audit.log_security_error.called
    
    @patch('core.findings.Config')
    def test_list_findings(self, mock_config_class, temp_findings_dir):
        """Should list all findings"""
        mock_config = Mock()
        mock_config.CONFIG_DIR = temp_findings_dir
        mock_config_class.return_value = mock_config
        
        manager = FindingsManager(findings_dir=temp_findings_dir)
        
        # Create some test findings files
        (temp_findings_dir / 'scan1.json').touch()
        (temp_findings_dir / 'scan2.json').touch()
        (temp_findings_dir / 'scan3.json').touch()
        
        findings_list = manager.list_findings()
        
        assert len(findings_list) == 3
        assert 'scan1' in findings_list
        assert 'scan2' in findings_list
        assert 'scan3' in findings_list


class TestCreateFindingsFromScan:
    """Test convenience function for creating findings"""
    
    def test_create_from_port_results(self):
        """Should create findings from port scan results"""
        # Mock port scan result
        port_result = Mock()
        port_result.port = 80
        port_result.protocol = 'tcp'
        port_result.state = 'open'
        port_result.service = 'http'
        port_result.product = 'Apache'
        port_result.version = '2.4.41'
        port_result.banner = 'Apache/2.4.41'
        port_result.response_time_ms = 50.5
        
        findings = create_findings_from_scan(
            scan_id='test-create-001',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            port_results=[port_result]
        )
        
        assert findings.scan_id == 'test-create-001'
        assert len(findings.open_ports) == 1
        assert findings.open_ports[0].port == 80
        assert findings.open_ports[0].product == 'Apache'
    
    def test_create_with_web_results(self):
        """Should create findings from web check results"""
        # Mock web check result
        web_result = Mock()
        web_result.url = 'http://192.168.1.100'
        web_result.status_code = 200
        web_result.server = 'Apache/2.4.41'
        web_result.powered_by = None
        web_result.redirect_chain = []
        web_result.security_headers = []
        web_result.ssl_info = None
        web_result.allowed_methods = ['GET', 'POST']
        web_result.insecure_cookies = []
        web_result.response_time_ms = 100.0
        web_result.error = None
        
        findings = create_findings_from_scan(
            scan_id='test-create-002',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            web_results={'http://192.168.1.100': web_result}
        )
        
        assert len(findings.web_checks) == 1
        assert 'http://192.168.1.100' in findings.web_checks
        wc = findings.web_checks['http://192.168.1.100']
        assert wc.status_code == 200
        assert wc.server == 'Apache/2.4.41'
