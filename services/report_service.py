from io import BytesIO
from flask import render_template
from xhtml2pdf import pisa


def generate_pdf(scan, results, severity_counts):
    """Generate a PDF report from scan results."""
    html = render_template('report.html', scan=scan, results=results,
                           severity_counts=severity_counts,
                           severity_order=['Critical', 'High', 'Medium', 'Low', 'Info'])

    pdf_buffer = BytesIO()
    pisa_status = pisa.CreatePDF(html, dest=pdf_buffer)

    if pisa_status.err:
        return None

    pdf_buffer.seek(0)
    return pdf_buffer.getvalue()
