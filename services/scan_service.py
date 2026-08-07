from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor

from scanners.sqli_scanner import SQLiScanner
from scanners.xss_scanner import XSSScanner
from scanners.header_scanner import HeaderScanner
from scanners.ssl_scanner import SSLScanner

executor = ThreadPoolExecutor(max_workers=2)

SEVERITY_ORDER = {'Critical': 5, 'High': 4, 'Medium': 3, 'Low': 2, 'Info': 1}


def start_scan_async(app, scan_id, target_url, modules):
    """Submit a scan to run in the background."""
    executor.submit(_run_scan, app, scan_id, target_url, modules)


def _run_scan(app, scan_id, target_url, modules):
    """Execute all selected scanner modules and save results."""
    with app.app_context():
        from models import db
        from models.scan import Scan, ScanResult

        scan = db.session.get(Scan, scan_id)
        if not scan:
            return

        scan.status = 'running'
        db.session.commit()

        all_findings = []

        scanners = []
        if modules.get('sqli'):
            scanners.append(SQLiScanner(target_url))
        if modules.get('xss'):
            scanners.append(XSSScanner(target_url))
        if modules.get('headers'):
            scanners.append(HeaderScanner(target_url))
        if modules.get('ssl'):
            scanners.append(SSLScanner(target_url))

        for scanner in scanners:
            try:
                findings = scanner.scan()
                all_findings.extend(findings)
            except Exception as e:
                all_findings.append(type('Finding', (), {
                    'vulnerability_type': 'Scanner Error',
                    'severity': 'Info',
                    'title': f'{scanner.__class__.__name__} encountered an error',
                    'description': f'The scanner module failed: {str(e)}',
                    'evidence': str(e),
                    'remediation': 'This is an internal scanner error, not a vulnerability.',
                    'url_tested': target_url
                })())

        # Save findings to database
        for finding in all_findings:
            result = ScanResult(
                scan_id=scan_id,
                vulnerability_type=finding.vulnerability_type,
                severity=finding.severity,
                title=finding.title,
                description=finding.description,
                evidence=finding.evidence,
                remediation=finding.remediation,
                url_tested=finding.url_tested
            )
            db.session.add(result)

        # Calculate overall risk
        if all_findings:
            highest = max(all_findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 0))
            scan.overall_risk = highest.severity
        else:
            scan.overall_risk = 'Info'

        scan.status = 'completed'
        scan.completed_at = datetime.now(timezone.utc)
        db.session.commit()
