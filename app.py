from flask import Flask
from models import db
from config import Config
from routes.main import main_bp
from routes.scan import scan_bp
from routes.report import report_bp


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    db.init_app(app)


    app.register_blueprint(main_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(report_bp)

    with app.app_context():
        db.create_all()

    return app


if __name__ == '__main__':
    app = create_app()
    app.run(debug=True, port=5050)
