#!/usr/bin/env python3
"""
Minimal CMS Security Scanner
Checks for SQL injection, XSS, weak passwords, misconfigurations, file upload vulnerabilities, 
open ports, outdated versions, and installed plugins.
"""

import socket
import re
import requests
from urllib.parse import urljoin, urlparse
from typing import Dict, List, Tuple
import json

class RiskLevel:
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class CMSScanner:
    def __init__(self, target_url: str):
        self.target_url = target_url.rstrip('/')
        self.results = []
        self.headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
    def scan_sql_injection(self) -> None:
        """Test common endpoints for SQL injection vulnerabilities"""
        sql_payloads = [
            "' OR '1'='1",
            "' OR 1=1--",
            "1' UNION SELECT NULL--",
            "admin' --",
        ]
        
        endpoints = [
            '/search',
            '/api/search',
            '/posts',
            '/products',
            '/?id=1',
        ]
        
        for endpoint in endpoints:
            url = urljoin(self.target_url, endpoint)
            for payload in sql_payloads:
                try:
                    response = requests.get(url, params={'q': payload, 'id': payload}, 
                                          headers=self.headers, timeout=5)
                    if self._check_sql_error(response.text):
                        self.results.append({
                            'type': 'SQL Injection',
                            'risk': RiskLevel.CRITICAL,
                            'endpoint': endpoint,
                            'payload': payload[:30],
                            'suggestion': 'Use parameterized queries and input validation. Implement WAF rules.'
                        })
                        break
                except requests.RequestException:
                    pass
    
    def scan_xss(self) -> None:
        """Test for Cross-Site Scripting vulnerabilities"""
        xss_payloads = [
            '<script>alert("xss")</script>',
            '"><script>alert("xss")</script>',
            '<img src=x onerror="alert(\'xss\')">',
            '<svg onload=alert("xss")>',
            '"><svg/onload=alert("xss")>',
        ]
        
        endpoints = ['/search', '/api/search', '/comment']
        
        for endpoint in endpoints:
            url = urljoin(self.target_url, endpoint)
            for payload in xss_payloads:
                try:
                    response = requests.get(url, params={'q': payload}, 
                                          headers=self.headers, timeout=5)
                    if payload in response.text and '<script>' in response.text:
                        self.results.append({
                            'type': 'Cross-Site Scripting (XSS)',
                            'risk': RiskLevel.HIGH,
                            'endpoint': endpoint,
                            'payload': payload[:30],
                            'suggestion': 'Implement input sanitization, output encoding, and CSP headers.'
                        })
                        break
                except requests.RequestException:
                    pass
    
    def check_weak_passwords(self) -> None:
        """Check for weak password policies"""
        try:
            response = requests.get(urljoin(self.target_url, '/wp-admin'), 
                                   headers=self.headers, timeout=5)
            if response.status_code == 200:
                self.results.append({
                    'type': 'Weak Password Policy',
                    'risk': RiskLevel.HIGH,
                    'endpoint': '/admin',
                    'issue': 'Admin panel accessible without authentication',
                    'suggestion': 'Enforce strong password requirements, implement rate limiting, use 2FA.'
                })
        except requests.RequestException:
            pass
    
    def check_misconfigurations(self) -> None:
        """Check for common misconfigurations"""
        sensitive_files = [
            '/.env',
            '/config.php',
            '/wp-config.php',
            '/database.yml',
            '/.git/config',
            '/web.config',
            '/roboto.txt',
            '/admin/config',
        ]
        
        for file_path in sensitive_files:
            url = urljoin(self.target_url, file_path)
            try:
                response = requests.get(url, headers=self.headers, timeout=5)
                if response.status_code == 200:
                    self.results.append({
                        'type': 'Misconfiguration - Sensitive File Exposure',
                        'risk': RiskLevel.CRITICAL,
                        'file': file_path,
                        'status': response.status_code,
                        'suggestion': 'Remove or restrict access to sensitive files. Use .htaccess or firewall rules.'
                    })
            except requests.RequestException:
                pass
    
    def check_file_upload_vulnerabilities(self) -> None:
        """Check for file upload vulnerabilities"""
        upload_endpoints = [
            '/upload',
            '/api/upload',
            '/media/upload',
            '/file/upload',
        ]
        
        for endpoint in upload_endpoints:
            url = urljoin(self.target_url, endpoint)
            try:
                response = requests.post(url, headers=self.headers, timeout=5)
                if response.status_code != 404:
                    self.results.append({
                        'type': 'File Upload Vulnerability',
                        'risk': RiskLevel.HIGH,
                        'endpoint': endpoint,
                        'issue': 'File upload endpoint accessible',
                        'suggestion': 'Validate file types, rename files, store outside root, scan for malware.'
                    })
            except requests.RequestException:
                pass
    
    def check_open_ports(self) -> None:
        """Check for common open ports"""
        parsed_url = urlparse(self.target_url)
        host = parsed_url.hostname
        
        if not host:
            return
            
        common_ports = {
            22: 'SSH',
            23: 'Telnet',
            3306: 'MySQL',
            5432: 'PostgreSQL',
            27017: 'MongoDB',
            6379: 'Redis',
            8080: 'HTTP Alternate',
            8443: 'HTTPS Alternate',
        }
        
        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, port))
                if result == 0:
                    risk = RiskLevel.CRITICAL if port in [22, 3306, 27017] else RiskLevel.MEDIUM
                    self.results.append({
                        'type': 'Open Port',
                        'risk': risk,
                        'port': port,
                        'service': service,
                        'suggestion': 'Close unnecessary ports, use firewall rules, restrict access to trusted IPs.'
                    })
                sock.close()
            except (socket.timeout, socket.error):
                pass
    
    def check_outdated_versions(self) -> None:
        """Check for outdated CMS versions"""
        version_patterns = {
            'WordPress': r'wp-content/themes',
            'Drupal': r'sites/default',
            'Joomla': r'templates/.*\.php',
        }
        
        try:
            response = requests.get(self.target_url, headers=self.headers, timeout=5)
            
            if 'wp-content' in response.text:
                self.results.append({
                    'type': 'Outdated CMS Detection',
                    'risk': RiskLevel.MEDIUM,
                    'cms': 'WordPress',
                    'issue': 'WordPress detected - check version',
                    'suggestion': 'Keep WordPress, plugins, and themes updated. Monitor security advisories.'
                })
            
            if 'Drupal' in response.text or 'sites/default' in response.text:
                self.results.append({
                    'type': 'Outdated CMS Detection',
                    'risk': RiskLevel.MEDIUM,
                    'cms': 'Drupal',
                    'issue': 'Drupal detected - check version',
                    'suggestion': 'Keep Drupal and modules updated. Use Drupal Security team advisories.'
                })
        except requests.RequestException:
            pass
    
    def check_plugins_themes(self) -> None:
        """Check for common plugin vulnerabilities"""
        plugin_endpoints = [
            '/wp-content/plugins',
            '/modules',
            '/extensions',
            '/components',
        ]
        
        for endpoint in plugin_endpoints:
            url = urljoin(self.target_url, endpoint)
            try:
                response = requests.get(url, headers=self.headers, timeout=5)
                if response.status_code == 200:
                    self.results.append({
                        'type': 'Plugin/Extension Directory Exposure',
                        'risk': RiskLevel.MEDIUM,
                        'endpoint': endpoint,
                        'issue': 'Directory listing enabled',
                        'suggestion': 'Disable directory listing. Add Options -Indexes to .htaccess or configure web server.'
                    })
            except requests.RequestException:
                pass
    
    def check_security_headers(self) -> None:
        """Check for missing security headers"""
        try:
            response = requests.head(self.target_url, headers=self.headers, timeout=5)
            headers = response.headers
            
            required_headers = [
                'Strict-Transport-Security',
                'X-Content-Type-Options',
                'X-Frame-Options',
                'Content-Security-Policy',
            ]
            
            missing = [h for h in required_headers if h not in headers]
            
            if missing:
                self.results.append({
                    'type': 'Missing Security Headers',
                    'risk': RiskLevel.HIGH,
                    'headers': missing,
                    'suggestion': f'Add missing headers: {", ".join(missing)}'
                })
        except requests.RequestException:
            pass
    
    def check_directory_traversal(self) -> None:
        """Check for directory traversal vulnerabilities"""
        payloads = [
            '../../../etc/passwd',
            '..\\..\\..\\windows\\win.ini',
            '....//....//....//etc/passwd',
        ]
        
        endpoints = ['/file', '/download', '/api/file']
        
        for endpoint in endpoints:
            url = urljoin(self.target_url, endpoint)
            for payload in payloads:
                try:
                    response = requests.get(url, params={'path': payload, 'file': payload}, 
                                          headers=self.headers, timeout=5)
                    if 'root:' in response.text or '[drivers]' in response.text:
                        self.results.append({
                            'type': 'Directory Traversal',
                            'risk': RiskLevel.CRITICAL,
                            'endpoint': endpoint,
                            'suggestion': 'Use Path.GetFullPath() validation, implement input sanitization, use allowlist.'
                        })
                        break
                except requests.RequestException:
                    pass
    
    def _check_sql_error(self, response_text: str) -> bool:
        """Check for SQL error messages in response"""
        error_patterns = [
            r'SQL syntax',
            r'MySQL', r'PostgreSQL', r'SQLServer',
            r'ORA-', r'Oracle',
            r'Unexpected end of statement',
        ]
        return any(re.search(pattern, response_text, re.IGNORECASE) for pattern in error_patterns)
    
    def run_scan(self) -> List[Dict]:
        """Run all security checks"""
        print(f"\n{'='*60}")
        print(f"CMS Security Scanner - {self.target_url}")
        print(f"{'='*60}\n")
        print("Scanning for vulnerabilities...")
        
        self.scan_sql_injection()
        self.scan_xss()
        self.check_weak_passwords()
        self.check_misconfigurations()
        self.check_file_upload_vulnerabilities()
        self.check_open_ports()
        self.check_outdated_versions()
        self.check_plugins_themes()
        self.check_security_headers()
        self.check_directory_traversal()
        
        return self.results
    
    def generate_report(self) -> None:
        """Generate and display scan report"""
        if not self.results:
            print("\n✓ No vulnerabilities found!")
            return
        
        # Sort by risk level
        risk_order = {RiskLevel.CRITICAL: 0, RiskLevel.HIGH: 1, RiskLevel.MEDIUM: 2, RiskLevel.LOW: 3, RiskLevel.INFO: 4}
        sorted_results = sorted(self.results, key=lambda x: risk_order.get(x.get('risk'), 5))
        
        print(f"\n{'='*60}")
        print(f"SCAN RESULTS - {len(sorted_results)} Issue(s) Found")
        print(f"{'='*60}\n")
        
        # Risk summary
        risk_count = {}
        for result in sorted_results:
            risk = result.get('risk', 'UNKNOWN')
            risk_count[risk] = risk_count.get(risk, 0) + 1
        
        print("Risk Summary:")
        for risk in [RiskLevel.CRITICAL, RiskLevel.HIGH, RiskLevel.MEDIUM, RiskLevel.LOW, RiskLevel.INFO]:
            if risk in risk_count:
                print(f"  {risk}: {risk_count[risk]}")
        
        # Detailed findings
        print(f"\n{'='*60}")
        print("DETAILED FINDINGS")
        print(f"{'='*60}\n")
        
        for i, result in enumerate(sorted_results, 1):
            risk_color = self._get_risk_color(result.get('risk'))
            print(f"{i}. [{result.get('risk')}] {result.get('type')}")
            
            for key, value in result.items():
                if key not in ['type', 'risk']:
                    if isinstance(value, list):
                        print(f"   {key}: {', '.join(value)}")
                    else:
                        print(f"   {key}: {value}")
            print()
    
    def _get_risk_color(self, risk: str) -> str:
        """Return color code for risk level"""
        colors = {
            RiskLevel.CRITICAL: '\033[91m',
            RiskLevel.HIGH: '\033[93m',
            RiskLevel.MEDIUM: '\033[94m',
            RiskLevel.LOW: '\033[92m',
        }
        return colors.get(risk, '')

def main():
    import sys
    
    if len(sys.argv) < 2:
        print("\nUsage: python cms_scanner.py <target_url>")
        print("Example: python cms_scanner.py http://example.com\n")
        sys.exit(1)
    
    target = sys.argv[1]
    
    scanner = CMSScanner(target)
    results = scanner.run_scan()
    scanner.generate_report()
    
    # Save JSON report
    with open('scan_report.json', 'w') as f:
        json.dump(results, f, indent=2)
    print(f"\nReport saved to: scan_report.json")

if __name__ == '__main__':
    main()
