from flask import Blueprint, flash, redirect, url_for, make_response, render_template
from models import db
from models.scan import Scan
from services.report_service import generate_pdf

report_bp = Blueprint('report', __name__)


@report_bp.route('/scan/<int:scan_id>/report/pdf')
def download_pdf(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('main.dashboard'))

    if scan.status != 'completed':
        flash('Scan is not yet completed.', 'warning')
        return redirect(url_for('scan.scan_progress', scan_id=scan.id))

    severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
    results = sorted(scan.results, key=lambda r: severity_order.index(r.severity) if r.severity in severity_order else 99)

    severity_counts = {}
    for sev in severity_order:
        severity_counts[sev] = sum(1 for r in scan.results if r.severity == sev)

    pdf_data = generate_pdf(scan, results, severity_counts)
    if not pdf_data:
        flash('Failed to generate PDF report.', 'danger')
        return redirect(url_for('scan.scan_results', scan_id=scan.id))

    response = make_response(pdf_data)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = f'inline; filename=vulnscan_report_{scan.id}.pdf'
    return response


@report_bp.route('/scan/<int:scan_id>/report/html')
def view_html_report(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('main.dashboard'))

    severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
    results = sorted(scan.results, key=lambda r: severity_order.index(r.severity) if r.severity in severity_order else 99)

    severity_counts = {}
    for sev in severity_order:
        severity_counts[sev] = sum(1 for r in scan.results if r.severity == sev)

    return render_template('report.html', scan=scan, results=results,
                           severity_counts=severity_counts, severity_order=severity_order)
