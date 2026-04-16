
from flask import Flask
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager

db = SQLAlchemy()
login_manager = LoginManager()

def create_app():
    app = Flask(__name__)
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///ips.db'
    app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    app.config['SECRET_KEY'] = 'yoursecretkey'

    # Initialize extensions
    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = 'main.login'  # Blueprint.login endpoint
    login_manager.login_message = "Please log in to access this page."
    login_manager.login_message_category = "warning"

    # Import models and create tables
    with app.app_context():
        from . import models
        db.create_all()

    # Register blueprint
    from .routes import main
    app.register_blueprint(main)

    return app

# User loader for Flask-Login
@login_manager.user_loader
def load_user(user_id):
    from .models import User
    return User.query.get(int(user_id))


