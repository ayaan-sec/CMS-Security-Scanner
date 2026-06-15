#!/usr/bin/env python3
"""
Simple CLI interface for CMS Security Scanner
"""

import sys
import os
from cms_scanner import CMSScanner

def print_banner():
    """Print scanner banner"""
    print("""
    ╔═══════════════════════════════════════════════════════════════╗
    ║          CMS SECURITY SCANNER v1.0                           ║
    ║     SQL Injection | XSS | Weak Passwords | Misconfigs       ║
    ║    File Upload | Open Ports | Outdated Versions | Plugins   ║
    ╚═══════════════════════════════════════════════════════════════╝
    """)

def main():
    print_banner()
    
    if len(sys.argv) < 2:
        target = input("\nEnter target URL (e.g., http://example.com): ").strip()
        if not target:
            print("\nError: Target URL is required!")
            sys.exit(1)
    else:
        target = sys.argv[1]
    
    if not target.startswith(('http://', 'https://')):
        target = 'http://' + target
    
    scanner = CMSScanner(target)
    results = scanner.run_scan()
    scanner.generate_report()
    
    print("\n" + "="*60)
    print("Scan Complete!")
    print("="*60)

if __name__ == '__main__':
    main()
