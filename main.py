#!/usr/bin/env python3
"""
ECHO - Modular Python VAPT Toolkit
Main CLI entry point

Usage:
    echo scan <target> [options]
    echo exploit <target> --from <findings.json> [options]
    echo config [list|add|remove|verify] [target]
    echo validate <findings.json>
    echo version
"""

import sys
import argparse
from pathlib import Path

# Add core module to path
sys.path.insert(0, str(Path(__file__).parent))

from core.config import (
    Config,
    UnauthorizedTargetError,
    DNSResolutionError,
    InvalidScanIDError
)


def cmd_config(args):
    """Handle 'echo config' subcommand"""
    config = Config()
    
    if args.config_action == 'list':
        targets = config.list_authorized_targets()
        print("=== ECHO Authorized Targets ===\n")
        
        print("Authorized IPs/CIDRs:")
        if targets['ips']:
            for ip in targets['ips']:
                print(f"  - {ip}")
        else:
            print("  (none)")
        
        print("\nAuthorized Hostnames:")
        if targets['hostnames']:
            for hostname in targets['hostnames']:
                print(f"  - {hostname}")
        else:
            print("  (none)")
        
        print(f"\nConfig file: {config.CONFIG_FILE}")
        print(f"Keys directory: {config.KEYS_DIR}")
        
    elif args.config_action == 'add':
        if not args.target:
            print("Error: 'add' requires a target argument")
            print("Usage: echo config add <target>")
            return 1
        
        try:
            added = config.add_authorized_target(args.target)
            if added:
                print(f"✓ Added '{args.target}' to authorized targets")
            else:
                print(f"Target '{args.target}' is already authorized")
            return 0
        except Exception as e:
            print(f"Error adding target: {e}")
            return 1
    
    elif args.config_action == 'remove':
        if not args.target:
            print("Error: 'remove' requires a target argument")
            print("Usage: echo config remove <target>")
            return 1
        
        try:
            removed = config.remove_authorized_target(args.target)
            if removed:
                print(f"✓ Removed '{args.target}' from authorized targets")
            else:
                print(f"Target '{args.target}' was not in authorized list")
            return 0
        except Exception as e:
            print(f"Error removing target: {e}")
            return 1
    
    elif args.config_action == 'verify':
        if not args.target:
            print("Error: 'verify' requires a target argument")
            print("Usage: echo config verify <target>")
            return 1
        
        try:
            authorized, result = config.is_target_authorized(args.target)
            
            print(f"Target: {args.target}")
            print(f"Type: {result.target_type}")
            
            if result.target_type == 'hostname' and result.resolved_ips:
                print(f"Resolved IPs: {', '.join(result.resolved_ips)}")
            
            print(f"Authorized: {'YES' if authorized else 'NO'}")
            print(f"Reason: {result.reason}")
            
            return 0 if authorized else 1
            
        except Exception as e:
            print(f"Error verifying target: {e}")
            return 1
    
    return 0


def cmd_scan(args):
    """Handle 'echo scan' subcommand - unified scanning command"""
    from core.recon import scan_target
    from core.web_checks import check_web_service
    from core.findings import create_findings_from_scan, FindingsManager
    from core.vuln_match import match_vulnerabilities
    from core.report import ReportGenerator
    from datetime import datetime, timezone
    from pathlib import Path
    import uuid
    import time
    
    config = Config()
    
    # Check if --full flag is used
    if args.full:
        args.web_check = True
        args.vuln_match = True
        args.report = 'html'
    
    print(f"=== ECHO Comprehensive Scan ===")
    print(f"Target: {args.target}")
    print(f"Port range: {args.ports}")
    print(f"Timeout: {args.timeout}s")
    print(f"Max threads: {args.max_threads}")
    if args.web_check:
        print(f"Web checks: ENABLED")
    if args.vuln_match:
        print(f"Vulnerability matching: ENABLED")
    if args.report:
        print(f"Report format: {args.report}")
    
    if args.resume:
        print(f"Resume scan: {args.resume}")
        print("[Resume functionality not yet implemented]")
        return 1
    
    print("\nValidating target authorization...")
    
    try:
        resolved = config.resolve_and_validate_target(args.target)
        print(f"✓ Target authorized")
        print(f"  Type: {'hostname' if resolved.hostname else 'IP'}")
        print(f"  IPs: {', '.join(resolved.ips)}")
        print(f"  Validated at: {resolved.timestamp}")
        
        # Generate scan ID
        scan_id = f"echo_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        print(f"\nScan ID: {scan_id}")
        
        # Track scan duration
        scan_start_time = time.time()
        
        # ===== PHASE 1: PORT SCANNING =====
        print(f"\n{'='*70}")
        print(f"[PHASE 1/{'4' if args.report else '3' if args.vuln_match else '2' if args.web_check else '1'}] PORT SCANNING")
        print(f"{'='*70}")
        
        all_port_results = []
        
        for target_ip in resolved.ips:
            print(f"\n[*] Scanning {target_ip}...")
            try:
                results = scan_target(
                    target_ip=target_ip,
                    port_range=args.ports,
                    timeout=args.timeout,
                    max_threads=args.max_threads
                )
                
                if results:
                    print(f"[+] Found {len(results)} open port(s)")
                    for result in results[:5]:  # Show first 5
                        service_info = f"{result.service}"
                        if result.product:
                            service_info += f" ({result.product}"
                            if result.version:
                                service_info += f" {result.version}"
                            service_info += ")"
                        print(f"    Port {result.port}/{result.protocol} - {service_info}")
                    
                    if len(results) > 5:
                        print(f"    ... and {len(results) - 5} more")
                    
                    all_port_results.extend(results)
                else:
                    print(f"[*] No open ports found")
                    
            except KeyboardInterrupt:
                print("\n\n[!] Scan interrupted by user")
                return 130
            except Exception as e:
                print(f"[!] Error scanning {target_ip}: {e}")
                continue
        
        print(f"\nPort scan complete: {len(all_port_results)} open ports")
        
        # ===== PHASE 2: WEB SECURITY CHECKS (if enabled) =====
        web_results = {}
        
        if args.web_check and all_port_results:
            print(f"\n{'='*70}")
            print(f"[PHASE 2/{'4' if args.report else '3' if args.vuln_match else '2'}] WEB SECURITY CHECKS")
            print(f"{'='*70}")
            
            # Find web ports
            web_ports = []
            for port_result in all_port_results:
                if port_result.service in ['http', 'https', 'http-proxy', 'https-alt'] or \
                   port_result.port in [80, 443, 8000, 8080, 8443, 8888]:
                    web_ports.append((resolved.ips[0], port_result.port))
            
            if web_ports:
                print(f"\nFound {len(web_ports)} web port(s), checking security...")
                
                for target_ip, port in web_ports:
                    use_https = port in [443, 8443]
                    print(f"\n[*] Checking {'https' if use_https else 'http'}://{target_ip}:{port}...")
                    
                    result = check_web_service(target_ip, port, use_https=use_https, timeout=args.timeout)
                    web_results[result.url] = result
                    
                    if result.error:
                        print(f"    Error: {result.error}")
                    else:
                        print(f"    Status: {result.status_code}")
                        if result.server:
                            print(f"    Server: {result.server}")
                        
                        missing_headers = [h for h in result.security_headers if not h.present]
                        if missing_headers:
                            print(f"    Missing headers: {len(missing_headers)}")
                        
                        if result.ssl_info and result.ssl_info.issues:
                            print(f"    SSL issues: {len(result.ssl_info.issues)}")
                
                print(f"\nWeb checks complete: {len(web_results)} services analyzed")
            else:
                print(f"\n[*] No web services detected")
        
        scan_duration = time.time() - scan_start_time
        
        # ===== SAVE FINDINGS =====
        print(f"\n{'='*70}")
        print(f"SAVING FINDINGS")
        print(f"{'='*70}")
        
        findings = create_findings_from_scan(
            scan_id=scan_id,
            target=args.target,
            target_ips=resolved.ips,
            port_results=all_port_results,
            web_results=web_results if web_results else None,
            scan_duration=scan_duration
        )
        
        manager = FindingsManager()
        findings_file = manager.save_findings(findings)
        
        print(f"✓ Findings saved: {findings_file}")
        
        # ===== PHASE 3: VULNERABILITY MATCHING (if enabled) =====
        if args.vuln_match and all_port_results:
            print(f"\n{'='*70}")
            print(f"[PHASE 3/{'4' if args.report else '3'}] VULNERABILITY MATCHING")
            print(f"{'='*70}")
            
            print(f"\nMatching services to CVE database...")
            success, updated_findings = match_vulnerabilities(scan_id)
            
            if success and updated_findings.vulnerabilities:
                print(f"✓ Found {len(updated_findings.vulnerabilities)} vulnerabilities")
                
                # Show summary by severity
                by_severity = {}
                for vuln in updated_findings.vulnerabilities:
                    sev = vuln.severity
                    by_severity[sev] = by_severity.get(sev, 0) + 1
                
                for sev in ['critical', 'high', 'medium', 'low']:
                    if sev in by_severity:
                        print(f"    {sev.capitalize()}: {by_severity[sev]}")
            else:
                print(f"[*] No known vulnerabilities found")
        
        # ===== PHASE 4: REPORT GENERATION (if enabled) =====
        report_path = None
        if args.report:
            phase_num = 4 if args.vuln_match else 3 if args.web_check else 2
            print(f"\n{'='*70}")
            print(f"[PHASE {phase_num}/{phase_num}] REPORT GENERATION")
            print(f"{'='*70}")
            
            print(f"\nGenerating {args.report.upper()} report...")
            
            generator = ReportGenerator()
            output_path = Path(args.report_output) if args.report_output else None
            report_path = generator.save_report(scan_id, args.report, output_path)
            
            print(f"✓ Report saved: {report_path}")
        
        # ===== FINAL SUMMARY =====
        print(f"\n{'='*70}")
        print(f"SCAN COMPLETE")
        print(f"{'='*70}")
        print(f"Scan ID: {scan_id}")
        print(f"Target: {args.target}")
        print(f"Duration: {scan_duration:.2f}s")
        print(f"Open ports: {len(all_port_results)}")
        if web_results:
            print(f"Web services: {len(web_results)}")
        if args.vuln_match:
            # Reload findings to get vulnerability count
            final_findings = manager.load_findings(scan_id)
            print(f"Vulnerabilities: {len(final_findings.vulnerabilities)}")
        
        print(f"\nFindings: {findings_file}")
        if report_path:
            print(f"Report: {report_path}")
        
        print(f"\nNext steps:")
        if not args.vuln_match:
            print(f"  - Match vulnerabilities: python main.py vuln {scan_id}")
        if not args.report:
            print(f"  - Generate report: python main.py report {scan_id} --format html")
        print(f"  - Validate integrity: python main.py validate {findings_file}")
        
        return 0
        
    except UnauthorizedTargetError as e:
        print(f"✗ Target not authorized: {e}")
        print(f"\nTo authorize this target, run:")
        print(f"  echo config add {args.target}")
        return 1
    except DNSResolutionError as e:
        print(f"✗ DNS resolution error: {e}")
        return 1
    except Exception as e:
        print(f"✗ Unexpected error: {e}")
        return 1


def cmd_web(args):
    """Handle 'echo web' subcommand"""
    from core.web_checks import WebSecurityChecker, check_web_service
    from core.recon import scan_target
    from core.findings import create_findings_from_scan, FindingsManager
    from datetime import datetime, timezone
    import uuid
    import time
    
    config = Config()
    
    print(f"=== ECHO Web Security Checks ===")
    print(f"Target: {args.target}")
    print(f"Timeout: {args.timeout}s")
    
    print("\nValidating target authorization...")
    
    # Generate scan ID for findings
    scan_id = f"echo_web_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    scan_start_time = time.time()
    
    try:
        resolved = config.resolve_and_validate_target(args.target)
        print(f"✓ Target authorized")
        print(f"  Type: {'hostname' if resolved.hostname else 'IP'}")
        print(f"  IPs: {', '.join(resolved.ips)}")
        
        # Determine which ports to check
        ports_to_check = []
        
        if args.auto_detect:
            print(f"\nAuto-detecting web ports...")
            # Scan for common web ports
            common_web_ports = "80,443,8000,8080,8443,8888"
            for target_ip in resolved.ips:
                results = scan_target(
                    target_ip=target_ip,
                    port_range=common_web_ports,
                    timeout=3,
                    max_threads=6
                )
                for result in results:
                    ports_to_check.append((target_ip, result.port))
                    print(f"  Found web port: {target_ip}:{result.port}")
        else:
            # Use specified ports
            if args.ports:
                port_list = [int(p.strip()) for p in args.ports.split(',')]
            else:
                port_list = [80, 443]  # Default
            
            for target_ip in resolved.ips:
                for port in port_list:
                    ports_to_check.append((target_ip, port))
        
        if not ports_to_check:
            print("\n[*] No web ports to check")
            return 0
        
        print(f"\nChecking {len(ports_to_check)} web service(s)...\n")
        
        # Store web results for findings
        web_results = {}
        
        # Check each port
        checker = WebSecurityChecker(timeout=args.timeout)
        
        try:
            for target_ip, port in ports_to_check:
                # Determine if HTTPS
                use_https = port in [443, 8443]
                
                print(f"{'='*70}")
                print(f"Checking {'https' if use_https else 'http'}://{target_ip}:{port}")
                print(f"{'='*70}\n")
                
                result = check_web_service(target_ip, port, use_https=use_https, timeout=args.timeout)
                
                # Store result for findings
                web_results[result.url] = result
                
                # Display results
                if result.error:
                    print(f"[!] Error: {result.error}\n")
                    continue
                
                # Basic info
                print(f"Status: {result.status_code}")
                if result.server:
                    print(f"Server: {result.server}")
                if result.powered_by:
                    print(f"Powered By: {result.powered_by}")
                if result.response_time_ms:
                    print(f"Response Time: {result.response_time_ms:.2f}ms")
                
                # Redirect chain
                if result.redirect_chain:
                    print(f"\nRedirect Chain:")
                    for idx, url in enumerate(result.redirect_chain):
                        print(f"  {idx + 1}. {url}")
                
                # Security headers
                print(f"\n--- Security Headers ---")
                missing_headers = []
                present_headers = []
                headers_with_issues = []
                
                for header in result.security_headers:
                    if not header.present:
                        missing_headers.append(header)
                    elif header.issues:
                        headers_with_issues.append(header)
                    else:
                        present_headers.append(header)
                
                if present_headers:
                    print(f"\n[+] Present ({len(present_headers)}):")
                    for header in present_headers:
                        print(f"  - {header.header_name}: {header.value[:60]}...")
                
                if headers_with_issues:
                    print(f"\n[!] Present with Issues ({len(headers_with_issues)}):")
                    for header in headers_with_issues:
                        print(f"  - {header.header_name}: {header.value[:60]}...")
                        for issue in header.issues:
                            print(f"    └─ {issue}")
                
                if missing_headers:
                    print(f"\n✗ Missing ({len(missing_headers)}):")
                    for header in missing_headers:
                        severity_symbol = {
                            'critical': '[CRIT]',
                            'high': '[HIGH]',
                            'medium': '[MED]',
                            'low': '[LOW]'
                        }.get(header.severity, '[INFO]')
                        print(f"  {severity_symbol} {header.header_name} ({header.severity})")
                        print(f"    └─ {header.recommendation}")
                
                # SSL/TLS info
                if result.ssl_info:
                    print(f"\n--- SSL/TLS Certificate ---")
                    ssl = result.ssl_info
                    
                    if ssl.cert_valid:
                        print(f"[+] Certificate valid")
                    else:
                        print(f"[-] Certificate validation failed")
                    
                    if ssl.cert_subject:
                        print(f"Subject: {ssl.cert_subject}")
                    if ssl.cert_issuer:
                        print(f"Issuer: {ssl.cert_issuer}")
                    if ssl.cert_expires:
                        print(f"Expires: {ssl.cert_expires.strftime('%Y-%m-%d %H:%M:%S UTC')}")
                        if ssl.days_until_expiry is not None:
                            print(f"Days until expiry: {ssl.days_until_expiry}")
                    if ssl.tls_version:
                        print(f"TLS Version: {ssl.tls_version}")
                    if ssl.cipher_suite:
                        print(f"Cipher: {ssl.cipher_suite}")
                    
                    if ssl.issues:
                        print(f"\n[!] SSL/TLS Issues:")
                        for issue in ssl.issues:
                            print(f"  - {issue}")
                
                # HTTP methods
                if result.allowed_methods:
                    print(f"\n--- Allowed HTTP Methods ---")
                    dangerous_methods = [m for m in result.allowed_methods if m in ['PUT', 'DELETE', 'TRACE', 'CONNECT']]
                    safe_methods = [m for m in result.allowed_methods if m not in dangerous_methods]
                    
                    if safe_methods:
                        print(f"Safe: {', '.join(safe_methods)}")
                    if dangerous_methods:
                        print(f"[!] Potentially Dangerous: {', '.join(dangerous_methods)}")
                
                # Insecure cookies
                if result.insecure_cookies:
                    print(f"\n--- Insecure Cookies ---")
                    for cookie in result.insecure_cookies:
                        print(f"  Cookie: {cookie['name']}")
                        print(f"    Domain: {cookie['domain']}")
                        print(f"    Issues: {cookie['issues']}")
                
                print()  # Blank line between services
        
        finally:
            checker.close()
        
        scan_duration = time.time() - scan_start_time
        
        print(f"\n=== Web Checks Complete ===")
        print(f"Services checked: {len(web_results)}")
        print(f"Scan duration: {scan_duration:.2f}s")
        
        # Save findings
        if web_results:
            print(f"\nSaving findings...")
            try:
                findings = create_findings_from_scan(
                    scan_id=scan_id,
                    target=args.target,
                    target_ips=resolved.ips,
                    web_results=web_results,
                    scan_duration=scan_duration
                )
                
                manager = FindingsManager()
                findings_file = manager.save_findings(findings)
                
                print(f"✓ Findings saved: {findings_file}")
                print(f"\nTo verify integrity:")
                print(f"  python main.py validate {findings_file}")
            except Exception as e:
                print(f"✗ Error saving findings: {e}")
                import traceback
                traceback.print_exc()
        
        return 0
        
    except UnauthorizedTargetError as e:
        print(f"✗ Target not authorized: {e}")
        print(f"\nTo authorize this target, run:")
        print(f"  echo config add {args.target}")
        return 1
    except Exception as e:
        print(f"✗ Unexpected error: {e}")
        import traceback
        traceback.print_exc()
        return 1


def cmd_exploit(args):
    """Handle 'echo exploit' subcommand (placeholder)"""
    print(f"=== ECHO Exploit ===")
    print(f"Target: {args.target}")
    print(f"Findings file: {args.from_file}")
    print(f"Output dir: {args.output_dir}")
    
    print("\n[Exploitation functionality not yet implemented]")
    print("This will perform Phase 2 revalidation and exploitation")
    return 0


def cmd_validate(args):
    """Handle 'echo validate' subcommand"""
    from core.findings import FindingsManager
    from pathlib import Path
    
    print(f"=== ECHO Findings Validation ===")
    print(f"Findings file: {args.findings_file}")
    
    findings_path = Path(args.findings_file)
    
    # Check if file exists
    if not findings_path.exists():
        print(f"\n✗ Error: Findings file not found: {findings_path}")
        return 1
    
    # Extract scan_id from filename
    scan_id = findings_path.stem
    
    print(f"Scan ID: {scan_id}")
    print(f"\nVerifying findings integrity...")
    
    try:
        manager = FindingsManager()
        
        # Load findings
        print("  [1/3] Loading findings...")
        findings = manager.load_findings(scan_id)
        print(f"       ✓ Loaded (target: {findings.target}, phase: {findings.phase})")
        
        # Verify HMAC integrity
        print("  [2/3] Verifying HMAC signature...")
        valid = manager.verify_integrity(scan_id)
        
        if valid:
            print("       ✓ HMAC signature valid - findings not tampered")
        else:
            print("       ✗ HMAC signature invalid - possible tampering detected!")
            return 1
        
        # Verify target authorization
        print("  [3/3] Verifying target authorization...")
        config = Config()
        authorized, result = config.is_target_authorized(findings.target)
        
        if authorized:
            print(f"       ✓ Target '{findings.target}' still authorized")
        else:
            print(f"       ! Warning: Target '{findings.target}' no longer authorized")
            print(f"       Reason: {result.reason}")
        
        # Summary
        print(f"\n=== Validation Summary ===")
        print(f"Scan ID: {findings.scan_id}")
        print(f"Target: {findings.target}")
        print(f"Timestamp: {findings.timestamp}")
        print(f"Phase: {findings.phase}")
        print(f"Open ports: {len(findings.open_ports)}")
        print(f"Web checks: {len(findings.web_checks)}")
        print(f"Vulnerabilities: {len(findings.vulnerabilities)}")
        print(f"Integrity: {'VALID ✓' if valid else 'INVALID ✗'}")
        print(f"Authorization: {'VALID ✓' if authorized else 'EXPIRED !'}")
        
        return 0 if valid else 1
        
    except FileNotFoundError:
        print(f"\n✗ Error: Findings file not found in findings directory")
        print(f"  Expected: {manager.findings_dir / f'{scan_id}.json'}")
        return 1
    except Exception as e:
        print(f"\n✗ Validation error: {e}")
        import traceback
        traceback.print_exc()
        return 1


def cmd_vuln(args):
    """Handle 'echo vuln' subcommand - match vulnerabilities"""
    from core.vuln_match import match_vulnerabilities
    from core.findings import FindingsManager
    
    print(f"=== ECHO Vulnerability Matching ===")
    print(f"Scan ID: {args.scan_id}")
    
    try:
        manager = FindingsManager()
        
        # Verify scan exists
        print(f"\n[1/4] Loading scan findings...")
        findings = manager.load_findings(args.scan_id)
        print(f"      ✓ Loaded (target: {findings.target})")
        print(f"      Found {len(findings.open_ports)} open ports")
        
        # Verify integrity
        print(f"\n[2/4] Verifying integrity...")
        if not manager.verify_integrity(args.scan_id):
            print(f"      ✗ Integrity check failed - cannot proceed")
            return 1
        print(f"      ✓ Integrity verified")
        
        # Match vulnerabilities
        print(f"\n[3/4] Matching services to CVE database...")
        success, updated_findings = match_vulnerabilities(args.scan_id)
        
        if not success:
            print(f"      ✗ Vulnerability matching failed")
            return 1
        
        print(f"      ✓ Matched {len(updated_findings.vulnerabilities)} vulnerabilities")
        
        # Display results
        print(f"\n[4/4] Vulnerability Summary:")
        
        if not updated_findings.vulnerabilities:
            print(f"      [*] No known vulnerabilities found")
            print(f"\n=== Vulnerability Matching Complete ===")
            return 0
        
        # Group by severity
        by_severity = {}
        for vuln in updated_findings.vulnerabilities:
            severity = vuln.severity
            if severity not in by_severity:
                by_severity[severity] = []
            by_severity[severity].append(vuln)
        
        severity_order = ['critical', 'high', 'medium', 'low', 'info', 'unknown']
        
        for severity in severity_order:
            if severity not in by_severity:
                continue
            
            vulns = by_severity[severity]
            severity_symbol = {
                'critical': '[CRITICAL]',
                'high': '[HIGH]',
                'medium': '[MEDIUM]',
                'low': '[LOW]',
                'info': '[INFO]'
            }.get(severity, '[UNKNOWN]')
            
            print(f"\n{severity_symbol} {severity.upper()} ({len(vulns)}):")
            
            for vuln in vulns:
                print(f"\n  {vuln.vuln_id}: {vuln.name}")
                print(f"    CVE: {vuln.cve_id}")
                print(f"    Port: {vuln.port} ({vuln.service})")
                print(f"    Product: {vuln.product} {vuln.version}")
                if vuln.cvss_score:
                    print(f"    CVSS Score: {vuln.cvss_score}/10.0")
                print(f"    Exploitable: {'YES' if vuln.exploitable else 'NO'}")
                if vuln.exploit_available:
                    print(f"    Exploit Available: YES")
                if vuln.description:
                    print(f"    Description: {vuln.description}")
                if vuln.references:
                    print(f"    References:")
                    for ref in vuln.references[:2]:  # Show first 2
                        print(f"      - {ref}")
        
        print(f"\n=== Vulnerability Matching Complete ===")
        print(f"Updated findings saved with HMAC signature")
        print(f"\nTo verify:")
        print(f"  python main.py validate {manager.findings_dir / f'{args.scan_id}.json'}")
        
        return 0
        
    except FileNotFoundError:
        print(f"\n✗ Error: Scan ID '{args.scan_id}' not found")
        print(f"\nAvailable scans:")
        manager = FindingsManager()
        scans = manager.list_findings()
        if scans:
            for scan in scans:
                print(f"  - {scan}")
        else:
            print(f"  (none)")
        return 1
    except Exception as e:
        print(f"\n✗ Error: {e}")
        import traceback
        traceback.print_exc()
        return 1


def cmd_report(args):
    """Handle 'echo report' subcommand - generate reports"""
    from core.report import ReportGenerator
    from pathlib import Path
    
    print(f"=== ECHO Report Generation ===")
    print(f"Scan ID: {args.scan_id}")
    print(f"Format: {args.format}")
    
    try:
        generator = ReportGenerator()
        
        # Verify scan exists
        print(f"\n[1/2] Loading scan findings...")
        findings = generator.manager.load_findings(args.scan_id)
        print(f"      ✓ Loaded (target: {findings.target})")
        
        # Verify integrity
        print(f"\n[2/2] Verifying integrity...")
        if not generator.manager.verify_integrity(args.scan_id):
            print(f"      ! Warning: Findings failed integrity check")
            response = input("      Continue anyway? (y/N): ")
            if response.lower() != 'y':
                print(f"      Aborting report generation")
                return 1
        else:
            print(f"      ✓ Integrity verified")
        
        # Generate report
        print(f"\nGenerating {args.format.upper()} report...")
        
        output_path = Path(args.output) if args.output else None
        report_path = generator.save_report(
            scan_id=args.scan_id,
            output_format=args.format,
            output_path=output_path
        )
        
        print(f"✓ Report saved: {report_path}")
        
        # Show summary
        print(f"\n=== Report Summary ===")
        print(f"Scan ID: {findings.scan_id}")
        print(f"Target: {findings.target}")
        print(f"Open ports: {len(findings.open_ports)}")
        print(f"Web checks: {len(findings.web_checks)}")
        print(f"Vulnerabilities: {len(findings.vulnerabilities)}")
        
        return 0
        
    except FileNotFoundError:
        print(f"\n✗ Error: Scan ID '{args.scan_id}' not found")
        print(f"\nAvailable scans:")
        generator = ReportGenerator()
        scans = generator.manager.list_findings()
        if scans:
            for scan in scans:
                print(f"  - {scan}")
        else:
            print(f"  (none)")
        return 1
    except Exception as e:
        print(f"\n✗ Error: {e}")
        import traceback
        traceback.print_exc()
        return 1


def cmd_version(args):
    """Handle 'echo version' subcommand"""
    from core import __version__
    
    print(f"ECHO v{__version__}")
    print("Modular Python VAPT Toolkit")
    print(f"\nConfiguration:")
    
    config = Config()
    print(f"  Config dir: {config.CONFIG_DIR}")
    print(f"  Config file: {config.CONFIG_FILE}")
    print(f"  Keys dir: {config.KEYS_DIR}")
    
    # Check if config exists
    if config.CONFIG_FILE.exists():
        print(f"  Status: Initialized")
    else:
        print(f"  Status: Not initialized (will be created on first use)")
    
    return 0


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        prog='echo',
        description='ECHO - Modular Python VAPT Toolkit',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='command', help='Available commands')
    
    # echo scan
    scan_parser = subparsers.add_parser('scan', help='Comprehensive security scan (ports + web + vulns)')
    scan_parser.add_argument('target', help='Target IP or hostname')
    scan_parser.add_argument('--ports', default='1-1000', help='Port range to scan (default: 1-1000)')
    scan_parser.add_argument('--timeout', type=int, default=5, help='Connection timeout in seconds (default: 5)')
    scan_parser.add_argument('--max-threads', type=int, default=10, help='Max concurrent operations (default: 10)')
    scan_parser.add_argument('--web-check', action='store_true', help='Perform web security checks on discovered services')
    scan_parser.add_argument('--vuln-match', action='store_true', help='Match vulnerabilities after scanning')
    scan_parser.add_argument('--report', choices=['text', 'markdown', 'html', 'json'], help='Generate report in specified format')
    scan_parser.add_argument('--report-output', help='Report output file (default: auto-generated)')
    scan_parser.add_argument('--full', action='store_true', help='Full scan: ports + web + vulns + HTML report')
    scan_parser.add_argument('--output-dir', default='./output', help='Output directory (default: ./output)')
    scan_parser.add_argument('--resume', help='Resume interrupted scan by scan ID')
    
    # echo web
    web_parser = subparsers.add_parser('web', help='Phase 1: Check web security (headers, SSL/TLS, etc.)')
    web_parser.add_argument('target', help='Target IP or hostname')
    web_parser.add_argument('--ports', help='Comma-separated ports to check (default: 80,443)')
    web_parser.add_argument('--auto-detect', action='store_true', help='Auto-detect web ports via scanning')
    web_parser.add_argument('--timeout', type=int, default=10, help='Request timeout in seconds (default: 10)')
    
    # echo exploit
    exploit_parser = subparsers.add_parser('exploit', help='Phase 2: Exploit approved findings')
    exploit_parser.add_argument('target', help='Target IP or hostname')
    exploit_parser.add_argument('--from', dest='from_file', required=True, help='Path to findings.json from Phase 1')
    exploit_parser.add_argument('--output-dir', help='Output directory (default: same as findings.json)')
    
    # echo config
    config_parser = subparsers.add_parser('config', help='Manage target authorization')
    config_parser.add_argument('config_action', choices=['list', 'add', 'remove', 'verify'], 
                               help='Config action')
    config_parser.add_argument('target', nargs='?', help='Target IP or hostname')
    
    # echo validate
    validate_parser = subparsers.add_parser('validate', help='Verify findings file integrity')
    validate_parser.add_argument('findings_file', help='Path to findings.json')
    
    # echo vuln
    vuln_parser = subparsers.add_parser('vuln', help='Match vulnerabilities for a scan')
    vuln_parser.add_argument('scan_id', help='Scan ID to match vulnerabilities for')
    
    # echo report
    report_parser = subparsers.add_parser('report', help='Generate assessment report')
    report_parser.add_argument('scan_id', help='Scan ID to generate report for')
    report_parser.add_argument('--format', choices=['text', 'markdown', 'html', 'json'], 
                              default='text', help='Report format (default: text)')
    report_parser.add_argument('--output', help='Output file path (default: auto-generated)')
    
    # echo version
    version_parser = subparsers.add_parser('version', help='Show version information')
    
    # Parse arguments
    args = parser.parse_args()
    
    # Handle no command
    if not args.command:
        parser.print_help()
        return 0
    
    # Dispatch to appropriate handler
    try:
        if args.command == 'config':
            return cmd_config(args)
        elif args.command == 'scan':
            return cmd_scan(args)
        elif args.command == 'web':
            return cmd_web(args)
        elif args.command == 'vuln':
            return cmd_vuln(args)
        elif args.command == 'report':
            return cmd_report(args)
        elif args.command == 'exploit':
            return cmd_exploit(args)
        elif args.command == 'validate':
            return cmd_validate(args)
        elif args.command == 'version':
            return cmd_version(args)
        else:
            parser.print_help()
            return 1
    except KeyboardInterrupt:
        print("\n\nInterrupted by user (Ctrl+C)")
        return 130  # Standard exit code for SIGINT
    except Exception as e:
        print(f"\nFatal error: {e}")
        return 1


if __name__ == '__main__':
    sys.exit(main())
