from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from flask_security.utils import hash_password, verify_password

from flask_security import login_required, current_user
from flask_security.utils import login_user, logout_user

try:
    from .models import User
    from . import db, user_datastore
except ImportError:
    import os
    import sys
    sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
    import project
    from project.models import User
    db = project.db
    user_datastore = project.user_datastore

auth = Blueprint('auth', __name__, url_prefix='/security')


def _log_event(event_name, user=None, email=None, detail=''):
    user_id = getattr(user, 'id', None) if user else None
    resolved_email = email or (getattr(user, 'email', None) if user else None)
    current_app.logger.info(
        'EVENT=%s user_id=%s email=%s detail=%s',
        event_name,
        user_id,
        resolved_email,
        detail,
    )

@auth.route('/login')
def login():
    return render_template('security/login.html')

@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False

    # Consultamos si existe un usuario con ese email
    user = User.query.filter_by(email=email).first()

    # Verificamos si existe el usuario
    if not user or not verify_password(password, user.password):
        _log_event('LOGIN_FAILED', email=email, detail='Invalid credentials')
        flash('Invalid username or password')
        return redirect(url_for('auth.login'))

    login_user(user, remember=remember)
    _log_event('LOGIN_SUCCESS', user=user, detail='User authenticated successfully')
    return redirect(url_for('main.profile'))

@auth.route('/register')
def register():
    return render_template('security/register.html')

@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')

    # Consultamos si existe un usuario con ese email
    user  = User.query.filter_by(email=email).first()

    if user:
        _log_event('REGISTER_FAILED', user=user, detail='Email already registered')
        flash('Email address already registered')
        return redirect(url_for('auth.register'))

    created_user = user_datastore.create_user(email=email, name=name, password=hash_password(password))

    db.session.commit()

    _log_event('REGISTER_SUCCESS', user=created_user, detail='New user registered')
    flash('Registration successful. Please log in.')

    return redirect(url_for('auth.login'))

@auth.route('/logout')
@login_required
def logout():
    _log_event('LOGOUT', user=current_user, detail='User logged out')
    logout_user()
    return redirect(url_for('main.index'))
