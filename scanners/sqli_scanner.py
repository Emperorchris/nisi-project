import time
import requests as req
from urllib.parse import urlparse, urlencode, parse_qs, urlunparse

from scanners.base import BaseScanner, Finding
from scanners.utils import fetch_page, extract_forms, extract_links_with_params


class SQLiScanner(BaseScanner):
    """Detects potential SQL Injection vulnerabilities."""

    PAYLOADS = [
        ("'", "Single quote injection"),
        ("' OR '1'='1", "Boolean-based tautology"),
        ("' OR '1'='1' --", "Boolean-based with comment"),
        ("1' UNION SELECT NULL--", "UNION-based injection"),
        ("1; DROP TABLE test--", "Stacked query attempt"),
        ("' AND 1=CONVERT(int, @@version)--", "Error-based (MSSQL)"),
    ]

    TIME_PAYLOAD = ("' OR SLEEP(3)--", "Time-based blind injection")

    SQL_ERROR_PATTERNS = [
        # MySQL
        'you have an error in your sql syntax',
        'warning: mysql',
        'unclosed quotation mark',
        'mysql_fetch',
        'mysql_num_rows',
        'mysql_query',
        # PostgreSQL
        'pg::syntaxerror',
        'unterminated quoted string',
        'pg_query',
        'pg_exec',
        # SQLite
        'sqlite_error',
        'sqlite3::',
        'unrecognized token',
        # SQL Server
        'odbc sql server driver',
        'sql server',
        'unclosed quotation mark after the character string',
        'mssql_query',
        # Oracle
        'ora-01756',
        'ora-00933',
        'oracle error',
        # Generic
        'sql syntax',
        'sql error',
        'syntax error',
        'database error',
        'query failed',
    ]

    def scan(self) -> list[Finding]:
        response = fetch_page(self.target_url)
        if not response:
            self.findings.append(Finding(
                vulnerability_type='SQL Injection',
                severity='Info',
                title='Unable to fetch target page',
                description='Could not connect to the target URL to test for SQL injection.',
                evidence='Connection failed or timed out.',
                remediation='Ensure the website is accessible.',
                url_tested=self.target_url
            ))
            return self.findings

        # Extract forms and links with parameters
        forms = extract_forms(self.target_url, response.text)
        links = extract_links_with_params(self.target_url, response.text)

        # Test forms
        for form in forms:
            self._test_form(form)

        # Test URL parameters
        for link in links:
            self._test_url_params(link)

        # If no forms or links found, try testing the URL itself if it has params
        parsed = urlparse(self.target_url)
        if parse_qs(parsed.query) and not links:
            params = {k: v[0] for k, v in parse_qs(parsed.query).items()}
            self._test_url_params({'url': self.target_url, 'params': params})

        return self.findings

    def _test_form(self, form):
        """Test a form for SQL injection vulnerabilities."""
        for payload, payload_desc in self.PAYLOADS:
            for input_field in form['inputs']:
                if input_field['type'] in ('submit', 'hidden', 'checkbox', 'radio', 'file'):
                    continue

                # Build form data with payload injected into one field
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

                    if self._check_sql_errors(resp.text):
                        self.findings.append(Finding(
                            vulnerability_type='SQL Injection',
                            severity='Critical',
                            title=f'Potential SQL Injection in Form Field: {input_field["name"]}',
                            description=f'SQL error messages were detected when injecting a test payload into the "{input_field["name"]}" field. This suggests the input is not properly sanitized and may be vulnerable to SQL injection attacks.',
                            evidence=f'Payload: {payload} ({payload_desc})\nField: {input_field["name"]}\nForm action: {form["action"]}\nMethod: {form["method"]}',
                            remediation='Use parameterized queries (prepared statements) instead of string concatenation for SQL queries. Implement input validation and use an ORM where possible.',
                            url_tested=form['action']
                        ))
                        return  # One finding per form is enough

                    time.sleep(0.3)  # Rate limiting

                except req.RequestException:
                    continue

        # Time-based blind test
        self._test_form_time_based(form)

    def _test_form_time_based(self, form):
        """Test a form for time-based blind SQL injection."""
        for input_field in form['inputs']:
            if input_field['type'] in ('submit', 'hidden', 'checkbox', 'radio', 'file'):
                continue

            data = {}
            for inp in form['inputs']:
                if inp['name'] == input_field['name']:
                    data[inp['name']] = self.TIME_PAYLOAD[0]
                else:
                    data[inp['name']] = inp['value'] or 'test'

            try:
                headers = {'User-Agent': 'VulnScan/1.0 (Authorized Testing)'}

                # Get baseline response time
                baseline_data = {inp['name']: inp['value'] or 'test' for inp in form['inputs']}
                start = time.time()
                if form['method'] == 'POST':
                    req.post(form['action'], data=baseline_data, headers=headers,
                             timeout=15, verify=False)
                else:
                    req.get(form['action'], params=baseline_data, headers=headers,
                            timeout=15, verify=False)
                baseline_time = time.time() - start

                # Test with SLEEP payload
                start = time.time()
                if form['method'] == 'POST':
                    req.post(form['action'], data=data, headers=headers,
                             timeout=15, verify=False)
                else:
                    req.get(form['action'], params=data, headers=headers,
                            timeout=15, verify=False)
                payload_time = time.time() - start

                if payload_time > baseline_time + 2.5:
                    self.findings.append(Finding(
                        vulnerability_type='SQL Injection',
                        severity='Critical',
                        title=f'Potential Time-Based Blind SQL Injection: {input_field["name"]}',
                        description=f'A SLEEP-based payload caused a significant delay ({payload_time:.1f}s vs baseline {baseline_time:.1f}s), suggesting time-based blind SQL injection.',
                        evidence=f'Payload: {self.TIME_PAYLOAD[0]}\nField: {input_field["name"]}\nBaseline: {baseline_time:.1f}s, Payload: {payload_time:.1f}s',
                        remediation='Use parameterized queries (prepared statements) for all database interactions. Never concatenate user input into SQL queries.',
                        url_tested=form['action']
                    ))
                    return

            except req.RequestException:
                continue

    def _test_url_params(self, link):
        """Test URL parameters for SQL injection."""
        parsed = urlparse(link['url'])

        for param_name, param_value in link['params'].items():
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

                    if self._check_sql_errors(resp.text):
                        self.findings.append(Finding(
                            vulnerability_type='SQL Injection',
                            severity='Critical',
                            title=f'Potential SQL Injection in URL Parameter: {param_name}',
                            description=f'SQL error messages were detected when injecting a test payload into the "{param_name}" URL parameter.',
                            evidence=f'Payload: {payload} ({payload_desc})\nParameter: {param_name}\nTest URL: {test_url}',
                            remediation='Use parameterized queries (prepared statements) instead of string concatenation. Validate and sanitize all URL parameters before use in database queries.',
                            url_tested=test_url
                        ))
                        return  # One finding per parameter is enough

                    time.sleep(0.3)

                except req.RequestException:
                    continue

    def _check_sql_errors(self, response_text):
        """Check if the response contains SQL error messages."""
        lower_text = response_text.lower()
        return any(pattern in lower_text for pattern in self.SQL_ERROR_PATTERNS)
