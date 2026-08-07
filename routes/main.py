from flask import Blueprint, render_template, redirect, url_for, flash
from models import db
from models.scan import Scan

main_bp = Blueprint('main', __name__)


@main_bp.route('/')
def index():
    return render_template('index.html')


@main_bp.route('/dashboard')
def dashboard():
    scans = Scan.query.order_by(Scan.started_at.desc()).all()
    return render_template('dashboard.html', scans=scans)


@main_bp.route('/scan/<int:scan_id>/delete', methods=['POST'])
def delete_scan(scan_id):
    scan = db.session.get(Scan, scan_id)
    if not scan:
        flash('Scan not found.', 'danger')
        return redirect(url_for('main.dashboard'))

    db.session.delete(scan)
    db.session.commit()
    flash(f'Scan #{scan_id} deleted successfully.', 'success')
    return redirect(url_for('main.dashboard'))
