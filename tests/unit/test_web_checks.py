"""
Unit tests for core.web_checks module

Tests web security checking functionality including:
- Security header validation
- SSL/TLS certificate checking
- HTTP method enumeration
- Cookie security validation
"""

import pytest
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timezone, timedelta
import requests
from requests.structures import CaseInsensitiveDict

from core.web_checks import (
    WebSecurityChecker,
    WebCheckResult,
    SecurityHeader,
    SSLInfo,
    check_web_service,
    SECURITY_HEADERS
)


class TestSecurityHeaderValidation:
    """Test security header checking"""
    
    def test_missing_security_headers(self):
        """Should identify missing security headers"""
        checker = WebSecurityChecker()
        headers = {}  # No security headers
        
        results = checker._check_security_headers(headers)
        
        # All security headers should be marked as missing
        assert len(results) == len(SECURITY_HEADERS)
        for result in results:
            assert not result.present
            assert result.issues == ['Header not present']
            assert result.recommendation is not None
    
    def test_present_security_headers(self):
        """Should recognize present security headers"""
        checker = WebSecurityChecker()
        headers = {
            'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
            'Content-Security-Policy': "default-src 'self'",
            'X-Frame-Options': 'DENY',
            'X-Content-Type-Options': 'nosniff'
        }
        
        results = checker._check_security_headers(headers)
        
        # Check that present headers are recognized
        result_dict = {r.header_name: r for r in results}
        
        assert result_dict['strict-transport-security'].present
        assert result_dict['strict-transport-security'].value == 'max-age=31536000; includeSubDomains'
        assert result_dict['content-security-policy'].present
        assert result_dict['x-frame-options'].present
        assert result_dict['x-content-type-options'].present
    
    def test_case_insensitive_headers(self):
        """Should handle headers case-insensitively"""
        checker = WebSecurityChecker()
        headers = {
            'STRICT-TRANSPORT-SECURITY': 'max-age=31536000',
            'content-security-policy': "default-src 'self'",
            'X-Frame-Options': 'SAMEORIGIN'
        }
        
        results = checker._check_security_headers(headers)
        result_dict = {r.header_name: r for r in results}
        
        assert result_dict['strict-transport-security'].present
        assert result_dict['content-security-policy'].present
        assert result_dict['x-frame-options'].present


class TestHSTSValidation:
    """Test HSTS header validation"""
    
    def test_valid_hsts(self):
        """Should accept valid HSTS with long max-age and includeSubDomains"""
        checker = WebSecurityChecker()
        issues = checker._validate_hsts('max-age=31536000; includeSubDomains')
        assert issues == []
    
    def test_hsts_missing_max_age(self):
        """Should flag HSTS without max-age"""
        checker = WebSecurityChecker()
        issues = checker._validate_hsts('includeSubDomains')
        assert any('max-age' in issue.lower() for issue in issues)
    
    def test_hsts_short_max_age(self):
        """Should flag HSTS with max-age < 1 year"""
        checker = WebSecurityChecker()
        issues = checker._validate_hsts('max-age=86400')  # 1 day
        assert any('too short' in issue.lower() for issue in issues)
    
    def test_hsts_missing_include_subdomains(self):
        """Should warn about missing includeSubDomains"""
        checker = WebSecurityChecker()
        issues = checker._validate_hsts('max-age=31536000')
        assert any('includesubdomains' in issue.lower() for issue in issues)


class TestCSPValidation:
    """Test CSP header validation"""
    
    def test_valid_csp(self):
        """Should accept valid CSP"""
        checker = WebSecurityChecker()
        issues = checker._validate_csp("default-src 'self'; script-src 'self' 'nonce-xyz'")
        assert issues == []
    
    def test_csp_with_unsafe_inline(self):
        """Should flag unsafe-inline in CSP"""
        checker = WebSecurityChecker()
        issues = checker._validate_csp("default-src 'self'; script-src 'unsafe-inline'")
        assert any('unsafe' in issue.lower() for issue in issues)
    
    def test_csp_with_unsafe_eval(self):
        """Should flag unsafe-eval in CSP"""
        checker = WebSecurityChecker()
        issues = checker._validate_csp("default-src 'self'; script-src 'unsafe-eval'")
        assert any('unsafe' in issue.lower() for issue in issues)
    
    def test_csp_too_permissive(self):
        """Should flag overly permissive CSP"""
        checker = WebSecurityChecker()
        issues = checker._validate_csp("default-src *")
        assert any('permissive' in issue.lower() for issue in issues)


class TestXFrameOptionsValidation:
    """Test X-Frame-Options header validation"""
    
    def test_valid_deny(self):
        """Should accept DENY"""
        checker = WebSecurityChecker()
        issues = checker._validate_x_frame_options('DENY')
        assert issues == []
    
    def test_valid_sameorigin(self):
        """Should accept SAMEORIGIN"""
        checker = WebSecurityChecker()
        issues = checker._validate_x_frame_options('SAMEORIGIN')
        assert issues == []
    
    def test_valid_allow_from(self):
        """Should accept ALLOW-FROM with URI"""
        checker = WebSecurityChecker()
        issues = checker._validate_x_frame_options('ALLOW-FROM https://example.com')
        assert issues == []
    
    def test_invalid_value(self):
        """Should flag invalid values"""
        checker = WebSecurityChecker()
        issues = checker._validate_x_frame_options('INVALID')
        assert len(issues) > 0
        assert 'invalid' in issues[0].lower()


class TestWebCheckURL:
    """Test full URL checking with mocked requests"""
    
    @patch('core.web_checks.requests.Session')
    def test_successful_http_check(self, mock_session_class):
        """Should successfully check HTTP URL"""
        # Setup mock response
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.headers = CaseInsensitiveDict({
            'Server': 'Apache/2.4.41',
            'X-Powered-By': 'PHP/7.4',
            'Strict-Transport-Security': 'max-age=31536000'
        })
        mock_response.history = []
        mock_response.cookies = []
        
        mock_session = Mock()
        mock_session.head.return_value = mock_response
        mock_session.options.return_value = Mock(headers={'Allow': 'GET, POST, HEAD'})
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        result = checker.check_url('http://192.168.1.100')
        
        assert result.status_code == 200
        assert result.server == 'Apache/2.4.41'
        assert result.powered_by == 'PHP/7.4'
        assert len(result.security_headers) > 0
        assert result.error is None
    
    @patch('core.web_checks.requests.Session')
    def test_redirect_chain(self, mock_session_class):
        """Should capture redirect chain"""
        # Setup redirect chain
        redirect1 = Mock()
        redirect1.url = 'http://example.com'
        redirect2 = Mock()
        redirect2.url = 'http://www.example.com'
        
        mock_response = Mock()
        mock_response.status_code = 200
        mock_response.url = 'https://www.example.com'
        mock_response.headers = CaseInsensitiveDict({})
        mock_response.history = [redirect1, redirect2]
        mock_response.cookies = []
        
        mock_session = Mock()
        mock_session.head.return_value = mock_response
        mock_session.options.return_value = Mock(headers={})
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        result = checker.check_url('http://example.com')
        
        assert len(result.redirect_chain) == 3
        assert result.redirect_chain[0] == 'http://example.com'
        assert result.redirect_chain[-1] == 'https://www.example.com'
    
    @patch('core.web_checks.requests.Session')
    def test_connection_timeout(self, mock_session_class):
        """Should handle connection timeout"""
        mock_session = Mock()
        mock_session.head.side_effect = requests.exceptions.Timeout()
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker(timeout=5)
        result = checker.check_url('http://192.168.1.100')
        
        assert result.error is not None
        assert 'timeout' in result.error.lower()
    
    @patch('core.web_checks.requests.Session')
    def test_connection_error(self, mock_session_class):
        """Should handle connection errors"""
        mock_session = Mock()
        # Need to mock both head and get to handle the fallback
        mock_session.head.side_effect = requests.exceptions.ConnectionError('Connection refused')
        mock_session.get.side_effect = requests.exceptions.ConnectionError('Connection refused')
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        result = checker.check_url('http://192.168.1.100')
        
        assert result.error is not None
        assert 'connection' in result.error.lower()
    
    @patch('core.web_checks.requests.Session')
    def test_ssl_error(self, mock_session_class):
        """Should handle SSL errors"""
        mock_session = Mock()
        # Mock both head and get for the fallback
        mock_session.head.side_effect = requests.exceptions.SSLError('Certificate verify failed')
        mock_session.get.side_effect = requests.exceptions.SSLError('Certificate verify failed')
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        result = checker.check_url('https://192.168.1.100')
        
        assert result.error is not None
        assert 'ssl' in result.error.lower()


class TestHTTPMethods:
    """Test HTTP method enumeration"""
    
    @patch('core.web_checks.requests.Session')
    def test_allowed_methods_parsing(self, mock_session_class):
        """Should parse Allow header correctly"""
        mock_response = Mock()
        mock_response.headers = {'Allow': 'GET, POST, PUT, DELETE, HEAD, OPTIONS'}
        
        mock_session = Mock()
        mock_session.options.return_value = mock_response
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        methods = checker._check_allowed_methods('http://192.168.1.100', False)
        
        assert 'GET' in methods
        assert 'POST' in methods
        assert 'PUT' in methods
        assert 'DELETE' in methods
    
    @patch('core.web_checks.requests.Session')
    def test_no_allow_header(self, mock_session_class):
        """Should handle missing Allow header"""
        mock_response = Mock()
        mock_response.headers = {}
        
        mock_session = Mock()
        mock_session.options.return_value = mock_response
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        methods = checker._check_allowed_methods('http://192.168.1.100', False)
        
        assert methods == []
    
    @patch('core.web_checks.requests.Session')
    def test_options_not_supported(self, mock_session_class):
        """Should handle OPTIONS request failure"""
        mock_session = Mock()
        mock_session.options.side_effect = Exception('Not supported')
        mock_session_class.return_value = mock_session
        
        checker = WebSecurityChecker()
        methods = checker._check_allowed_methods('http://192.168.1.100', False)
        
        assert methods == []


class TestCookieSecurity:
    """Test cookie security validation"""
    
    def test_insecure_cookie_no_flags(self):
        """Should identify cookies without security flags"""
        checker = WebSecurityChecker()
        
        # Create mock cookie without security flags
        mock_cookie = Mock()
        mock_cookie.name = 'sessionid'
        mock_cookie.domain = 'example.com'
        mock_cookie.path = '/'
        mock_cookie.secure = False
        mock_cookie.has_nonstandard_attr = Mock(return_value=False)
        
        mock_cookies = [mock_cookie]
        insecure = checker._check_cookies(mock_cookies)
        
        assert len(insecure) == 1
        assert insecure[0]['name'] == 'sessionid'
        assert 'Secure' in insecure[0]['issues']
        assert 'HttpOnly' in insecure[0]['issues']
        assert 'SameSite' in insecure[0]['issues']
    
    def test_secure_cookie_with_flags(self):
        """Should accept cookies with all security flags"""
        checker = WebSecurityChecker()
        
        # Create mock cookie with all security flags
        mock_cookie = Mock()
        mock_cookie.name = 'sessionid'
        mock_cookie.domain = 'example.com'
        mock_cookie.path = '/'
        mock_cookie.secure = True
        mock_cookie.has_nonstandard_attr = Mock(return_value=True)
        
        mock_cookies = [mock_cookie]
        insecure = checker._check_cookies(mock_cookies)
        
        assert len(insecure) == 0


class TestSSLChecking:
    """Test SSL/TLS certificate checking"""
    
    def test_wildcard_matching(self):
        """Should match wildcard certificates correctly"""
        checker = WebSecurityChecker()
        
        # Exact match
        assert checker._match_wildcard('example.com', 'example.com')
        
        # Wildcard match
        assert checker._match_wildcard('www.example.com', '*.example.com')
        assert checker._match_wildcard('api.example.com', '*.example.com')
        
        # No match
        assert not checker._match_wildcard('example.com', '*.example.com')
        assert not checker._match_wildcard('www.example.com', '*.other.com')
    
    @patch('core.web_checks.socket.create_connection')
    @patch('core.web_checks.ssl.create_default_context')
    def test_ssl_check_self_signed(self, mock_ssl_context, mock_socket):
        """Should detect self-signed certificates"""
        # Mock certificate data
        mock_cert = {
            'subject': ((('commonName', 'example.com'),),),
            'issuer': ((('commonName', 'example.com'),),),  # Same as subject = self-signed
            'notAfter': 'Dec 31 23:59:59 2025 GMT',
            'subjectAltName': (('DNS', 'example.com'),)
        }
        
        mock_ssock = Mock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = 'TLSv1.3'
        mock_ssock.cipher.return_value = ('TLS_AES_256_GCM_SHA384', 'TLSv1.3', 256)
        mock_ssock.__enter__ = Mock(return_value=mock_ssock)
        mock_ssock.__exit__ = Mock(return_value=False)
        
        mock_sock = Mock()
        mock_sock.__enter__ = Mock(return_value=mock_sock)
        mock_sock.__exit__ = Mock(return_value=False)
        
        mock_context = Mock()
        mock_context.wrap_socket.return_value = mock_ssock
        mock_ssl_context.return_value = mock_context
        mock_socket.return_value = mock_sock
        
        checker = WebSecurityChecker()
        ssl_info = checker._check_ssl('https://example.com')
        
        assert ssl_info is not None
        assert ssl_info.self_signed
        assert not ssl_info.cert_valid
        assert any('self-signed' in issue.lower() for issue in ssl_info.issues)
    
    @patch('core.web_checks.socket.create_connection')
    @patch('core.web_checks.ssl.create_default_context')
    def test_ssl_check_expired_cert(self, mock_ssl_context, mock_socket):
        """Should detect expired certificates"""
        # Mock expired certificate
        mock_cert = {
            'subject': ((('commonName', 'example.com'),),),
            'issuer': ((('commonName', 'Let\'s Encrypt Authority'),),),
            'notAfter': 'Jan 1 00:00:00 2020 GMT',  # Expired
            'subjectAltName': (('DNS', 'example.com'),)
        }
        
        mock_ssock = Mock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = 'TLSv1.2'
        mock_ssock.cipher.return_value = ('ECDHE-RSA-AES256-GCM-SHA384', 'TLSv1.2', 256)
        mock_ssock.__enter__ = Mock(return_value=mock_ssock)
        mock_ssock.__exit__ = Mock(return_value=False)
        
        mock_sock = Mock()
        mock_sock.__enter__ = Mock(return_value=mock_sock)
        mock_sock.__exit__ = Mock(return_value=False)
        
        mock_context = Mock()
        mock_context.wrap_socket.return_value = mock_ssock
        mock_ssl_context.return_value = mock_context
        mock_socket.return_value = mock_sock
        
        checker = WebSecurityChecker()
        ssl_info = checker._check_ssl('https://example.com')
        
        assert ssl_info is not None
        assert ssl_info.expired
        assert not ssl_info.cert_valid
        assert any('expired' in issue.lower() for issue in ssl_info.issues)
    
    @patch('core.web_checks.socket.create_connection')
    @patch('core.web_checks.ssl.create_default_context')
    def test_ssl_check_weak_tls(self, mock_ssl_context, mock_socket):
        """Should detect weak TLS versions"""
        # Mock certificate with weak TLS
        mock_cert = {
            'subject': ((('commonName', 'example.com'),),),
            'issuer': ((('commonName', 'Let\'s Encrypt Authority'),),),
            'notAfter': 'Dec 31 23:59:59 2025 GMT',
            'subjectAltName': (('DNS', 'example.com'),)
        }
        
        mock_ssock = Mock()
        mock_ssock.getpeercert.return_value = mock_cert
        mock_ssock.version.return_value = 'TLSv1'  # Weak version
        mock_ssock.cipher.return_value = ('RC4-SHA', 'TLSv1', 128)
        mock_ssock.__enter__ = Mock(return_value=mock_ssock)
        mock_ssock.__exit__ = Mock(return_value=False)
        
        mock_sock = Mock()
        mock_sock.__enter__ = Mock(return_value=mock_sock)
        mock_sock.__exit__ = Mock(return_value=False)
        
        mock_context = Mock()
        mock_context.wrap_socket.return_value = mock_ssock
        mock_ssl_context.return_value = mock_context
        mock_socket.return_value = mock_sock
        
        checker = WebSecurityChecker()
        ssl_info = checker._check_ssl('https://example.com')
        
        assert ssl_info is not None
        assert ssl_info.tls_version == 'TLSv1'
        assert any('weak tls' in issue.lower() for issue in ssl_info.issues)


class TestConvenienceFunction:
    """Test check_web_service convenience function"""
    
    @patch('core.web_checks.WebSecurityChecker')
    def test_check_web_service_http(self, mock_checker_class):
        """Should construct HTTP URL correctly"""
        mock_checker = Mock()
        mock_result = Mock()
        mock_checker.check_url.return_value = mock_result
        mock_checker_class.return_value = mock_checker
        
        result = check_web_service('192.168.1.100', 80, use_https=False)
        
        mock_checker.check_url.assert_called_once_with('http://192.168.1.100:80')
        assert result == mock_result
    
    @patch('core.web_checks.WebSecurityChecker')
    def test_check_web_service_https(self, mock_checker_class):
        """Should construct HTTPS URL correctly"""
        mock_checker = Mock()
        mock_result = Mock()
        mock_checker.check_url.return_value = mock_result
        mock_checker_class.return_value = mock_checker
        
        result = check_web_service('192.168.1.100', 443, use_https=True)
        
        mock_checker.check_url.assert_called_once_with('https://192.168.1.100:443')
        assert result == mock_result


class TestSessionManagement:
    """Test session management"""
    
    def test_session_created(self):
        """Should create session with user agent"""
        checker = WebSecurityChecker(user_agent='TestAgent/1.0')
        
        assert checker.session is not None
        assert checker.session.headers['User-Agent'] == 'TestAgent/1.0'
    
    def test_session_close(self):
        """Should close session properly"""
        checker = WebSecurityChecker()
        
        with patch.object(checker.session, 'close') as mock_close:
            checker.close()
            mock_close.assert_called_once()
