from flask import Blueprint, render_template
from flask_security import login_required, current_user

try:
    from . import db
except ImportError:
    import os
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
    import project
    db = project.db

main = Blueprint('main', __name__)

# Define main route
@main.route('/')
def index():
    return render_template('index.html')

# Define profile route
@main.route('/profile')
@login_required
def profile():
    return render_template(
        'profile.html',
        name=current_user.name,
        email=current_user.email,
        is_admin=current_user.has_role('admin')
    )
