from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify
from models import db
from models.scan import Scan
from services.scan_service import start_scan_async
from flask import current_app

scan_bp = Blueprint('scan', __name__)


@scan_bp.route('/scan/start', methods=['POST'])
def start_scan():
    target_url = request.form.get('target_url', '').strip()
    authorization = request.form.get('authorization')

    if not target_url:
        flash('Please enter a target URL.', 'danger')
        return redirect(url_for('main.index'))

    if not target_url.startswith(('http://', 'https://')):
        flash('URL must start with http:// or https://', 'danger')
        return redirect(url_for('main.index'))

    if not authorization:
        flash('You must confirm authorization before scanning.', 'danger')
        return redirect(url_for('main.index'))

    # Determine which modules to run
    modules = {
        'sqli': 'scan_sqli' in request.form,
        'xss': 'scan_xss' in request.form,
        'headers': 'scan_headers' in request.form,
        'ssl': 'scan_ssl' in request.form,
    }

    if not any(modules.values()):
        flash('Please select at least one scan module.', 'danger')
        return redirect(url_for('main.index'))

    # Create scan record
    scan = Scan(
        target_url=target_url,
        status='pending',
        authorization_confirmed=True
    )
    db.session.add(scan)
    db.session.commit()

    # Start scan in background
    start_scan_async(current_app._get_current_object(), scan.id, target_url, modules)

    return redirect(url_for('scan.scan_progress', scan_id=scan.id))


@scan_bp.route('/scan/<int:scan_id>/progress')
def scan_progress(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('main.dashboard'))

    if scan.status == 'completed':
        return redirect(url_for('scan.scan_results', scan_id=scan.id))

    return render_template('scan_progress.html', scan=scan)


@scan_bp.route('/api/scan/<int:scan_id>/status')
def scan_status(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        return jsonify({'error': 'Scan not found'}), 404

    return jsonify({
        'id': scan.id,
        'status': scan.status,
        'overall_risk': scan.overall_risk,
        'result_count': len(scan.results)
    })


@scan_bp.route('/scan/<int:scan_id>/results')
def scan_results(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('main.dashboard'))

    # Group results by severity
    severity_order = ['Critical', 'High', 'Medium', 'Low', 'Info']
    results = sorted(scan.results, key=lambda r: severity_order.index(r.severity) if r.severity in severity_order else 99)

    # Count by severity
    severity_counts = {}
    for sev in severity_order:
        severity_counts[sev] = sum(1 for r in scan.results if r.severity == sev)

    return render_template('scan_results.html', scan=scan, results=results,
                           severity_counts=severity_counts, severity_order=severity_order)
