import time
import requests as req
from urllib.parse import urlparse, urlencode, urlunparse

from scanners.base import BaseScanner, Finding
from scanners.utils import fetch_page, extract_forms, extract_links_with_params


class XSSScanner(BaseScanner):
    """Detects potential Cross-Site Scripting (XSS) vulnerabilities."""

    PAYLOADS = [
        ("<script>alert('XSS')</script>", "Basic script injection"),
        ('"><img src=x onerror=alert(1)>', "Attribute breakout with event handler"),
        ("<svg onload=alert(1)>", "SVG-based XSS"),
        ("'><script>alert(1)</script>", "Quote breakout with script"),
        ("<body onload=alert(1)>", "Body onload event"),
        ('<img src="x" onerror="alert(1)">', "Image error handler"),
    ]

    # Patterns that indicate reflected XSS (payload appeared unescaped)
    REFLECTED_INDICATORS = [
        "<script>alert('xss')</script>",
        "<script>alert(1)</script>",
        'onerror=alert(1)',
        'onload=alert(1)',
        '<svg onload=',
        '<body onload=',
    ]

    # DOM-based XSS patterns in JavaScript
    DOM_XSS_PATTERNS = [
        'document.write(location',
        'document.write(document.url',
        'document.write(document.referrer',
        'innerhtml = location',
        'innerhtml = document.url',
        'eval(location',
        'document.write(window.location',
        '.innerhtml = ',
    ]

    def scan(self) -> list[Finding]:
        response = fetch_page(self.target_url)
        if not response:
            self.findings.append(Finding(
                vulnerability_type='XSS',
                severity='Info',
                title='Unable to fetch target page',
                description='Could not connect to the target URL to test for XSS.',
                evidence='Connection failed or timed out.',
                remediation='Ensure the website is accessible.',
                url_tested=self.target_url
            ))
            return self.findings

        # Check for DOM-based XSS patterns in the page source
        self._check_dom_xss(response.text)

        # Extract forms and links
        forms = extract_forms(self.target_url, response.text)
        links = extract_links_with_params(self.target_url, response.text)

        # Test forms
        for form in forms:
            self._test_form(form)

        # Test URL parameters
        for link in links:
            self._test_url_params(link)

        return self.findings

    def _test_form(self, form):
        """Test a form for reflected XSS."""
        for payload, payload_desc in self.PAYLOADS:
            for input_field in form['inputs']:
                if input_field['type'] in ('submit', 'hidden', 'checkbox', 'radio', 'file'):
                    continue

                data = {}
                for inp in form['inputs']:
                    if inp['name'] == input_field['name']:
                        data[inp['name']] = payload
                    else:
                        data[inp['name']] = inp['value'] or 'test'

                try:
                    headers = {'User-Agent': 'VulnScan/1.0 (Authorized Testing)'}
                    if form['method'] == 'POST':
                        resp = req.post(form['action'], data=data, headers=headers,
                                        timeout=10, verify=False, allow_redirects=True)
                    else:
                        resp = req.get(form['action'], params=data, headers=headers,
                                       timeout=10, verify=False, allow_redirects=True)

                    if self._check_reflected(resp.text, payload):
                        self.findings.append(Finding(
                            vulnerability_type='XSS',
                            severity='High',
                            title=f'Reflected XSS in Form Field: {input_field["name"]}',
                            description=f'An XSS payload injected into the "{input_field["name"]}" field was reflected unescaped in the response. This allows attackers to execute arbitrary JavaScript in the context of the victim\'s browser session.',
                            evidence=f'Payload: {payload} ({payload_desc})\nField: {input_field["name"]}\nForm action: {form["action"]}\nMethod: {form["method"]}',
                            remediation='Sanitize and encode all user input before rendering it in HTML. Use context-aware output encoding (HTML entity encoding for HTML context, JavaScript encoding for JS context). Consider using a templating engine with auto-escaping enabled.',
                            url_tested=form['action']
                        ))
                        return  # One finding per form is enough

                    time.sleep(0.3)

                except req.RequestException:
                    continue

    def _test_url_params(self, link):
        """Test URL parameters for reflected XSS."""
        parsed = urlparse(link['url'])

        for param_name in link['params']:
            for payload, payload_desc in self.PAYLOADS:
                modified_params = link['params'].copy()
                modified_params[param_name] = payload

                test_url = urlunparse((
                    parsed.scheme, parsed.netloc, parsed.path,
                    parsed.params, urlencode(modified_params), parsed.fragment
                ))

                try:
                    headers = {'User-Agent': 'VulnScan/1.0 (Authorized Testing)'}
                    resp = req.get(test_url, headers=headers, timeout=10,
                                   verify=False, allow_redirects=True)

                    if self._check_reflected(resp.text, payload):
                        self.findings.append(Finding(
                            vulnerability_type='XSS',
                            severity='High',
                            title=f'Reflected XSS in URL Parameter: {param_name}',
                            description=f'An XSS payload injected into the "{param_name}" URL parameter was reflected unescaped in the response.',
                            evidence=f'Payload: {payload} ({payload_desc})\nParameter: {param_name}\nTest URL: {test_url}',
                            remediation='Sanitize and encode all user input before rendering it in HTML. Use parameterized output encoding appropriate for the context.',
                            url_tested=test_url
                        ))
                        return

                    time.sleep(0.3)

                except req.RequestException:
                    continue

    def _check_reflected(self, response_text, payload):
        """Check if the payload is reflected unescaped in the response."""
        # Direct check: is the exact payload in the response?
        if payload in response_text:
            return True

        # Check lowercase version
        lower_response = response_text.lower()
        lower_payload = payload.lower()
        if lower_payload in lower_response:
            return True

        return False

    def _check_dom_xss(self, html_content):
        """Check for potential DOM-based XSS patterns."""
        lower_content = html_content.lower()

        for pattern in self.DOM_XSS_PATTERNS:
            if pattern in lower_content:
                self.findings.append(Finding(
                    vulnerability_type='XSS',
                    severity='Medium',
                    title='Potential DOM-Based XSS Pattern Detected',
                    description=f'The page contains JavaScript code that directly writes user-controllable data (like location or URL) to the DOM without sanitization.',
                    evidence=f'Pattern found: {pattern}',
                    remediation='Avoid using document.write() or innerHTML with user-controllable data. Use textContent or createElement instead. Sanitize all data before DOM insertion.',
                    url_tested=self.target_url
                ))
                break  # One DOM XSS finding is enough
