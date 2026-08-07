from datetime import datetime, timezone
from models import db


class Scan(db.Model):
    __tablename__ = 'scans'

    id = db.Column(db.Integer, primary_key=True)
    target_url = db.Column(db.String(500), nullable=False)
    status = db.Column(db.String(20), default='pending')  # pending, running, completed, failed
    started_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    completed_at = db.Column(db.DateTime, nullable=True)
    overall_risk = db.Column(db.String(20), default='Info')
    authorization_confirmed = db.Column(db.Boolean, default=False)

    results = db.relationship('ScanResult', backref='scan', lazy=True, cascade='all, delete-orphan')

    def __repr__(self):
        return f'<Scan {self.id} - {self.target_url}>'


class ScanResult(db.Model):
    __tablename__ = 'scan_results'

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey('scans.id'), nullable=False)
    vulnerability_type = db.Column(db.String(50), nullable=False)
    severity = db.Column(db.String(20), nullable=False)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(db.Text, nullable=True)
    remediation = db.Column(db.Text, nullable=False)
    url_tested = db.Column(db.String(500), nullable=True)

    def __repr__(self):
        return f'<ScanResult {self.id} - {self.severity} - {self.title}>'
