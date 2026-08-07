from scanners.base import BaseScanner, Finding
from scanners.utils import fetch_page


class HeaderScanner(BaseScanner):
    """Analyzes HTTP security headers."""

    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'severity': 'High',
            'description': 'HTTP Strict Transport Security (HSTS) header is missing. This header forces browsers to use HTTPS, preventing downgrade attacks and cookie hijacking.',
            'remediation': 'Add the following header to your server configuration:\nStrict-Transport-Security: max-age=31536000; includeSubDomains; preload'
        },
        'Content-Security-Policy': {
            'severity': 'High',
            'description': 'Content Security Policy (CSP) header is missing. CSP helps prevent XSS attacks by controlling which resources the browser is allowed to load.',
            'remediation': "Add a Content-Security-Policy header. Start with a restrictive policy:\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'"
        },
        'X-Content-Type-Options': {
            'severity': 'Medium',
            'description': 'X-Content-Type-Options header is missing. Without this header, browsers may MIME-sniff responses, potentially executing malicious content.',
            'remediation': 'Add the following header:\nX-Content-Type-Options: nosniff'
        },
        'X-Frame-Options': {
            'severity': 'Medium',
            'description': 'X-Frame-Options header is missing. This makes the website vulnerable to clickjacking attacks where it can be embedded in malicious iframes.',
            'remediation': 'Add the following header:\nX-Frame-Options: DENY\nor\nX-Frame-Options: SAMEORIGIN'
        },
        'X-XSS-Protection': {
            'severity': 'Low',
            'description': 'X-XSS-Protection header is missing. While modern browsers have built-in XSS filters, this header provides an additional layer of protection for older browsers.',
            'remediation': 'Add the following header:\nX-XSS-Protection: 1; mode=block'
        },
        'Referrer-Policy': {
            'severity': 'Low',
            'description': 'Referrer-Policy header is missing. Without this header, the browser may leak sensitive URL information to third-party sites.',
            'remediation': 'Add the following header:\nReferrer-Policy: strict-origin-when-cross-origin'
        },
        'Permissions-Policy': {
            'severity': 'Low',
            'description': 'Permissions-Policy header is missing. This header controls which browser features (camera, microphone, geolocation) the page can use.',
            'remediation': 'Add a Permissions-Policy header to restrict unnecessary browser features:\nPermissions-Policy: camera=(), microphone=(), geolocation=()'
        }
    }

    INFO_LEAK_HEADERS = ['Server', 'X-Powered-By', 'X-AspNet-Version', 'X-AspNetMvc-Version']

    def scan(self) -> list[Finding]:
        response = fetch_page(self.target_url)
        if not response:
            self.findings.append(Finding(
                vulnerability_type='HTTP Headers',
                severity='Info',
                title='Unable to fetch page',
                description='Could not connect to the target URL to analyze HTTP headers.',
                evidence='Connection failed or timed out.',
                remediation='Ensure the website is accessible.',
                url_tested=self.target_url
            ))
            return self.findings

        headers = response.headers

        # Check for missing security headers
        for header_name, info in self.SECURITY_HEADERS.items():
            if header_name not in headers:
                self.findings.append(Finding(
                    vulnerability_type='Missing Header',
                    severity=info['severity'],
                    title=f'Missing {header_name} Header',
                    description=info['description'],
                    evidence=f'The {header_name} header was not found in the HTTP response.',
                    remediation=info['remediation'],
                    url_tested=self.target_url
                ))
            else:
                # Check for weak configurations
                value = headers[header_name]
                self._check_header_value(header_name, value)

        # Check for information leakage headers
        for header_name in self.INFO_LEAK_HEADERS:
            if header_name in headers:
                value = headers[header_name]
                self.findings.append(Finding(
                    vulnerability_type='Information Disclosure',
                    severity='Info',
                    title=f'{header_name} Header Exposes Server Information',
                    description=f'The {header_name} header reveals technology details that could help attackers target known vulnerabilities.',
                    evidence=f'{header_name}: {value}',
                    remediation=f'Remove or suppress the {header_name} header in your server configuration to prevent information leakage.',
                    url_tested=self.target_url
                ))

        return self.findings

    def _check_header_value(self, header_name, value):
        """Check for weak header configurations."""
        if header_name == 'Strict-Transport-Security':
            if 'max-age' in value.lower():
                try:
                    max_age = int(value.lower().split('max-age=')[1].split(';')[0].strip())
                    if max_age < 31536000:
                        self.findings.append(Finding(
                            vulnerability_type='Weak Header',
                            severity='Medium',
                            title='Weak HSTS max-age Value',
                            description=f'The HSTS max-age is set to {max_age} seconds, which is less than the recommended 1 year (31536000 seconds).',
                            evidence=f'Strict-Transport-Security: {value}',
                            remediation='Increase the max-age to at least 31536000 (1 year):\nStrict-Transport-Security: max-age=31536000; includeSubDomains',
                            url_tested=self.target_url
                        ))
                except (ValueError, IndexError):
                    pass

        elif header_name == 'Content-Security-Policy':
            if 'unsafe-inline' in value or 'unsafe-eval' in value:
                self.findings.append(Finding(
                    vulnerability_type='Weak Header',
                    severity='Medium',
                    title='Content Security Policy Allows Unsafe Directives',
                    description='The CSP contains unsafe-inline or unsafe-eval directives, which weaken XSS protection.',
                    evidence=f'Content-Security-Policy: {value}',
                    remediation='Remove unsafe-inline and unsafe-eval directives. Use nonces or hashes for inline scripts instead.',
                    url_tested=self.target_url
                ))
