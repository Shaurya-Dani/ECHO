"""
Integration tests for ECHO full workflow

Tests the complete scan → web → vuln → report pipeline
"""

import pytest
import tempfile
import shutil
from pathlib import Path

from core.config import Config
from core.findings import FindingsManager, create_findings_from_scan, PortFinding
from core.vuln_match import VulnerabilityMatcher
from core.report import ReportGenerator


class TestFullWorkflow:
    """Test complete ECHO workflow"""
    
    @pytest.fixture
    def temp_config_dir(self):
        """Create temporary config directory"""
        tmpdir = Path(tempfile.mkdtemp())
        yield tmpdir
        # Cleanup
        if tmpdir.exists():
            shutil.rmtree(tmpdir)
    
    def test_full_scan_workflow(self, temp_config_dir):
        """Test: config add → scan → save findings → vuln match → report"""
        
        # Step 1: Create config and authorize target
        config = Config()
        config.CONFIG_DIR = temp_config_dir
        config.CONFIG_FILE = temp_config_dir / 'config.json'
        config.KEYS_DIR = temp_config_dir / 'keys'
        config.KEYS_DIR.mkdir(exist_ok=True)
        
        # Authorize a target
        config.add_authorized_target('127.0.0.1')
        assert config.is_target_authorized('127.0.0.1')[0]
        
        # Step 2: Create mock scan results
        port_findings = [
            PortFinding(
                port=22,
                protocol='tcp',
                state='open',
                service='ssh',
                product='OpenSSH',
                version='7.4',
                banner='SSH-2.0-OpenSSH_7.4'
            ),
            PortFinding(
                port=80,
                protocol='tcp',
                state='open',
                service='http',
                product='Apache httpd',
                version='2.4.49',
                banner='Apache/2.4.49 (Unix)'
            )
        ]
        
        # Step 3: Create findings
        findings = create_findings_from_scan(
            scan_id='test-integration-001',
            target='127.0.0.1',
            target_ips=['127.0.0.1'],
            port_results=port_findings,
            scan_duration=15.5
        )
        
        assert len(findings.open_ports) == 2
        assert findings.scan_id == 'test-integration-001'
        
        # Step 4: Save findings
        manager = FindingsManager(findings_dir=temp_config_dir / 'findings')
        findings_file = manager.save_findings(findings)
        
        assert findings_file.exists()
        
        # Step 5: Verify integrity
        assert manager.verify_integrity('test-integration-001')
        
        # Step 6: Match vulnerabilities
        matcher = VulnerabilityMatcher()
        updated_findings = matcher.match_findings(findings)
        
        # Should find vulnerabilities (OpenSSH 7.4 and Apache 2.4.49)
        assert len(updated_findings.vulnerabilities) > 0
        
        # Verify Apache vulnerability was found
        apache_vulns = [v for v in updated_findings.vulnerabilities if v.product == 'Apache httpd']
        assert len(apache_vulns) > 0
        assert apache_vulns[0].cve_id == 'CVE-2021-41773'
        
        # Save updated findings
        manager.save_findings(updated_findings)
        
        # Step 7: Generate reports
        generator = ReportGenerator()
        generator.manager = manager
        
        # Text report
        text_report = generator.generate_text_report(updated_findings)
        assert 'ECHO VAPT TOOLKIT' in text_report
        assert '127.0.0.1' in text_report
        assert 'OpenSSH' in text_report
        assert 'CVE-2021-41773' in text_report
        
        # Markdown report
        md_report = generator.generate_markdown_report(updated_findings)
        assert '# ECHO VAPT' in md_report
        assert '| Port |' in md_report  # Table format
        
        # HTML report
        html_report = generator.generate_html_report(updated_findings)
        assert '<!DOCTYPE html>' in html_report
        assert '<table>' in html_report
        
        # Save reports to files
        text_path = generator.save_report('test-integration-001', 'text', temp_config_dir / 'report.txt')
        assert text_path.exists()
        
        md_path = generator.save_report('test-integration-001', 'markdown', temp_config_dir / 'report.md')
        assert md_path.exists()
        
        html_path = generator.save_report('test-integration-001', 'html', temp_config_dir / 'report.html')
        assert html_path.exists()
        
        # Step 8: Verify saved reports are readable
        with open(text_path, 'r') as f:
            content = f.read()
            assert 'ECHO VAPT' in content
        
        with open(html_path, 'r') as f:
            content = f.read()
            assert 'CVE-2021-41773' in content
    
    def test_findings_persistence(self, temp_config_dir):
        """Test findings save and load cycle"""
        
        # Create findings
        findings = create_findings_from_scan(
            scan_id='test-persist-001',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            port_results=[
                PortFinding(port=443, protocol='tcp', state='open', service='https')
            ]
        )
        
        # Save
        manager = FindingsManager(findings_dir=temp_config_dir / 'findings')
        saved_path = manager.save_findings(findings)
        
        # Load
        loaded_findings = manager.load_findings('test-persist-001')
        
        # Verify
        assert loaded_findings.scan_id == findings.scan_id
        assert loaded_findings.target == findings.target
        assert len(loaded_findings.open_ports) == len(findings.open_ports)
        assert loaded_findings.hmac is not None
        
        # Verify integrity
        assert manager.verify_integrity('test-persist-001')
    
    def test_tampered_findings_detection(self, temp_config_dir):
        """Test that tampered findings are detected"""
        
        # Create and save findings
        findings = create_findings_from_scan(
            scan_id='test-tamper-001',
            target='192.168.1.100',
            target_ips=['192.168.1.100'],
            port_results=[]
        )
        
        manager = FindingsManager(findings_dir=temp_config_dir / 'findings')
        findings_file = manager.save_findings(findings)
        
        # Verify it's initially valid
        assert manager.verify_integrity('test-tamper-001')
        
        # Tamper with the file (change target)
        import json
        with open(findings_file, 'r') as f:
            data = json.load(f)
        
        data['target'] = '10.0.0.1'  # Change target
        
        with open(findings_file, 'w') as f:
            json.dump(data, f)
        
        # Verify tampering is detected
        assert not manager.verify_integrity('test-tamper-001')
    
    def test_vulnerability_severity_ordering(self):
        """Test vulnerability severity classification"""
        
        findings = create_findings_from_scan(
            scan_id='test-severity-001',
            target='127.0.0.1',
            target_ips=['127.0.0.1'],
            port_results=[
                PortFinding(port=21, protocol='tcp', state='open', 
                          service='ftp', product='vsftpd', version='2.3.4'),
                PortFinding(port=3306, protocol='tcp', state='open',
                          service='mysql', product='MySQL', version='5.5')
            ]
        )
        
        matcher = VulnerabilityMatcher()
        updated_findings = matcher.match_findings(findings)
        
        # Should find critical (vsftpd backdoor) and high (MySQL) vulns
        assert len(updated_findings.vulnerabilities) > 0
        
        # Check severity distribution
        severities = [v.severity for v in updated_findings.vulnerabilities]
        assert 'critical' in severities or 'high' in severities


class TestErrorHandling:
    """Test error handling in workflows"""
    
    def test_nonexistent_scan_id(self, tmp_path):
        """Test loading nonexistent scan ID"""
        manager = FindingsManager(findings_dir=tmp_path)
        
        with pytest.raises(FileNotFoundError):
            manager.load_findings('nonexistent-scan')
    
    def test_unauthorized_target_scan(self):
        """Test scanning unauthorized target fails"""
        config = Config()
        
        # Try to validate unauthorized target
        authorized, result = config.is_target_authorized('10.255.255.255')
        assert not authorized
        assert 'not in authorized list' in result.reason.lower()
