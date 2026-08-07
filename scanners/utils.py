import requests
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs


def fetch_page(url, timeout=10):
    """Fetch a page and return the response."""
    headers = {
        'User-Agent': 'VulnScan/1.0 (Security Scanner; Authorized Testing)'
    }
    try:
        response = requests.get(url, headers=headers, timeout=timeout, verify=False, allow_redirects=True)
        return response
    except requests.RequestException:
        return None


def extract_forms(url, html_content):
    """Extract all forms from an HTML page with their fields."""
    soup = BeautifulSoup(html_content, 'html.parser')
    forms = []

    for form in soup.find_all('form'):
        form_data = {
            'action': urljoin(url, form.get('action', '')),
            'method': form.get('method', 'get').upper(),
            'inputs': []
        }

        for input_tag in form.find_all(['input', 'textarea', 'select']):
            input_name = input_tag.get('name')
            if not input_name:
                continue
            input_type = input_tag.get('type', 'text')
            input_value = input_tag.get('value', '')
            form_data['inputs'].append({
                'name': input_name,
                'type': input_type,
                'value': input_value
            })

        if form_data['inputs']:
            forms.append(form_data)

    return forms


def extract_links_with_params(url, html_content):
    """Extract links that have query parameters."""
    soup = BeautifulSoup(html_content, 'html.parser')
    links = []
    base_domain = urlparse(url).netloc

    for a_tag in soup.find_all('a', href=True):
        href = urljoin(url, a_tag['href'])
        parsed = urlparse(href)

        # Only follow links on the same domain
        if parsed.netloc != base_domain:
            continue

        params = parse_qs(parsed.query)
        if params:
            links.append({
                'url': href,
                'params': {k: v[0] for k, v in params.items()}
            })

    return links
