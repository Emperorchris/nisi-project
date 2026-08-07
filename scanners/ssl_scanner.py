import ssl
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse

from scanners.base import BaseScanner, Finding


class SSLScanner(BaseScanner):
    """Validates SSL/TLS certificates and configuration."""

    def scan(self) -> list[Finding]:
        parsed = urlparse(self.target_url)
        hostname = parsed.netloc.split(':')[0]
        port = 443

        # Check if HTTPS is available
        if parsed.scheme == 'http':
            self._check_https_redirect(hostname)

        # Perform SSL/TLS checks
        try:
            self._check_certificate(hostname, port)
        except Exception as e:
            self.findings.append(Finding(
                vulnerability_type='SSL/TLS',
                severity='Critical',
                title='SSL/TLS Connection Failed',
                description=f'Could not establish an SSL/TLS connection to {hostname}:{port}.',
                evidence=str(e),
                remediation='Ensure the server has a valid SSL/TLS certificate installed and is configured to accept HTTPS connections on port 443.',
                url_tested=self.target_url
            ))

        return self.findings

    def _check_certificate(self, hostname, port):
        """Check SSL certificate validity and configuration."""
        # First try with verification enabled to check certificate validity
        try:
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    protocol_version = ssock.version()
                    cipher = ssock.cipher()

                    self._check_cert_expiry(cert, hostname)
                    self._check_protocol_version(protocol_version, hostname)
                    self._check_cipher(cipher, hostname)

        except ssl.SSLCertVerificationError as e:
            error_msg = str(e)

            if 'self-signed' in error_msg.lower() or 'self signed' in error_msg.lower():
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='High',
                    title='Self-Signed Certificate Detected',
                    description='The server is using a self-signed certificate, which browsers will not trust and can be exploited in man-in-the-middle attacks.',
                    evidence=error_msg,
                    remediation='Obtain a certificate from a trusted Certificate Authority (CA). Free certificates are available from Let\'s Encrypt.',
                    url_tested=self.target_url
                ))
            elif 'hostname mismatch' in error_msg.lower() or "doesn't match" in error_msg.lower():
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='Critical',
                    title='Certificate Hostname Mismatch',
                    description=f'The SSL certificate does not match the hostname "{hostname}". This could indicate a misconfiguration or a potential man-in-the-middle attack.',
                    evidence=error_msg,
                    remediation=f'Ensure the SSL certificate includes "{hostname}" in the Subject Alternative Name (SAN) field.',
                    url_tested=self.target_url
                ))
            elif 'expired' in error_msg.lower():
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='Critical',
                    title='SSL Certificate Has Expired',
                    description='The SSL certificate has expired. Browsers will show security warnings, and encrypted connections may not be trusted.',
                    evidence=error_msg,
                    remediation='Renew the SSL certificate immediately. Consider setting up auto-renewal with your CA.',
                    url_tested=self.target_url
                ))
            else:
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='High',
                    title='SSL Certificate Verification Failed',
                    description='The SSL certificate could not be verified. This may indicate a misconfigured or untrusted certificate.',
                    evidence=error_msg,
                    remediation='Ensure the certificate is issued by a trusted CA and the full certificate chain is properly configured.',
                    url_tested=self.target_url
                ))

            # Still try to get protocol and cipher info without verification
            self._check_without_verify(hostname, port)

        except socket.timeout:
            self.findings.append(Finding(
                vulnerability_type='SSL/TLS',
                severity='High',
                title='SSL/TLS Connection Timeout',
                description=f'The SSL/TLS connection to {hostname}:{port} timed out.',
                evidence='Connection timed out after 10 seconds.',
                remediation='Check that port 443 is open and the SSL/TLS service is running.',
                url_tested=self.target_url
            ))

        except ConnectionRefusedError:
            self.findings.append(Finding(
                vulnerability_type='SSL/TLS',
                severity='Critical',
                title='HTTPS Not Available',
                description=f'Port 443 is not accepting connections on {hostname}. The website does not support HTTPS.',
                evidence='Connection refused on port 443.',
                remediation='Configure your web server to support HTTPS. Obtain and install an SSL certificate (free from Let\'s Encrypt).',
                url_tested=self.target_url
            ))

    def _check_without_verify(self, hostname, port):
        """Get protocol and cipher info without certificate verification."""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    protocol_version = ssock.version()
                    cipher = ssock.cipher()
                    self._check_protocol_version(protocol_version, hostname)
                    self._check_cipher(cipher, hostname)
        except Exception:
            pass

    def _check_cert_expiry(self, cert, hostname):
        """Check if the certificate is expiring soon."""
        not_after = cert.get('notAfter')
        if not_after:
            expiry_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
            now = datetime.now(timezone.utc)
            days_until_expiry = (expiry_date - now).days

            if days_until_expiry < 0:
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='Critical',
                    title='SSL Certificate Has Expired',
                    description=f'The SSL certificate expired {abs(days_until_expiry)} days ago on {expiry_date.strftime("%Y-%m-%d")}.',
                    evidence=f'Certificate notAfter: {not_after}',
                    remediation='Renew the SSL certificate immediately.',
                    url_tested=self.target_url
                ))
            elif days_until_expiry < 30:
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='High',
                    title='SSL Certificate Expiring Soon',
                    description=f'The SSL certificate will expire in {days_until_expiry} days on {expiry_date.strftime("%Y-%m-%d")}.',
                    evidence=f'Certificate notAfter: {not_after}',
                    remediation='Renew the SSL certificate before it expires. Consider setting up auto-renewal.',
                    url_tested=self.target_url
                ))

    def _check_protocol_version(self, protocol_version, hostname):
        """Check for insecure protocol versions."""
        insecure_protocols = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
        if protocol_version in insecure_protocols:
            self.findings.append(Finding(
                vulnerability_type='SSL/TLS',
                severity='High',
                title=f'Insecure Protocol Version: {protocol_version}',
                description=f'The server is using {protocol_version}, which has known vulnerabilities and is considered insecure.',
                evidence=f'Negotiated protocol: {protocol_version}',
                remediation='Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1. Only allow TLS 1.2 and TLS 1.3.',
                url_tested=self.target_url
            ))

    def _check_cipher(self, cipher, hostname):
        """Check for weak cipher suites."""
        if cipher:
            cipher_name = cipher[0]
            weak_ciphers = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'anon']
            for weak in weak_ciphers:
                if weak.lower() in cipher_name.lower():
                    self.findings.append(Finding(
                        vulnerability_type='SSL/TLS',
                        severity='High',
                        title=f'Weak Cipher Suite Detected: {cipher_name}',
                        description=f'The server negotiated a weak cipher suite ({cipher_name}), which could be broken by attackers.',
                        evidence=f'Cipher: {cipher_name}, Protocol: {cipher[1]}, Bits: {cipher[2]}',
                        remediation='Configure the server to use strong cipher suites only (e.g., AES-256-GCM, CHACHA20-POLY1305).',
                        url_tested=self.target_url
                    ))
                    break

    def _check_https_redirect(self, hostname):
        """Check if HTTP redirects to HTTPS."""
        try:
            import requests
            response = requests.get(
                f'http://{hostname}',
                allow_redirects=False,
                timeout=10,
                headers={'User-Agent': 'VulnScan/1.0'}
            )
            if response.status_code not in (301, 302, 307, 308):
                self.findings.append(Finding(
                    vulnerability_type='SSL/TLS',
                    severity='Medium',
                    title='No HTTP to HTTPS Redirect',
                    description='The website does not redirect HTTP traffic to HTTPS. Users accessing the site via HTTP will have an unencrypted connection.',
                    evidence=f'HTTP response status: {response.status_code} (expected 301/302 redirect to HTTPS)',
                    remediation='Configure your web server to redirect all HTTP requests to HTTPS using a 301 permanent redirect.',
                    url_tested=f'http://{hostname}'
                ))
            elif response.headers.get('Location', ''):
                location = response.headers['Location']
                if not location.startswith('https://'):
                    self.findings.append(Finding(
                        vulnerability_type='SSL/TLS',
                        severity='Medium',
                        title='HTTP Redirect Does Not Point to HTTPS',
                        description='The HTTP redirect does not point to an HTTPS URL.',
                        evidence=f'Redirect Location: {location}',
                        remediation='Ensure the redirect target uses HTTPS.',
                        url_tested=f'http://{hostname}'
                    ))
        except Exception:
            pass
