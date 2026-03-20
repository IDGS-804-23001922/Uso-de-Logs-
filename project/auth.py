from flask import Blueprint, render_template, redirect, url_for, request, flash, current_app
from werkzeug.security import generate_password_hash, check_password_hash
from flask_security import login_required
from flask_security.utils import login_user, logout_user
 
from .models import User
from . import db, user_datastore
 
auth = Blueprint('auth', __name__, url_prefix='/security')
 
 
@auth.route('/login')
def login():
    return render_template('/security/login.html')
 
 
@auth.route('/login', methods=['POST'])
def login_post():
    email = request.form.get('email')
    password = request.form.get('password')
    remember = True if request.form.get('remember') else False
 
    user = User.query.filter_by(email=email).first()
 
    if not user or not check_password_hash(user.password, password):
        # ── Log: intento de acceso fallido ───────────────────────────────────
        current_app.logger.warning(
            f'ACCESO FALLIDO — email: {email} | IP: {request.remote_addr}'
        )
        flash('El email y/o contraseña son incorrectos')
        return redirect(url_for('auth.login'))
 
    login_user(user, remember=remember)
 
    # ── Log: login exitoso ────────────────────────────────────────────────────
    current_app.logger.info(
        f'LOGIN EXITOSO — usuario_id: {user.id} | email: {user.email} | IP: {request.remote_addr}'
    )
 
    return redirect(url_for('main.profile'))
 
 
@auth.route('/register')
def register():
    return render_template('/security/register.html')
 
 
@auth.route('/register', methods=['POST'])
def register_post():
    email = request.form.get('email')
    name = request.form.get('name')
    password = request.form.get('password')
 
    user = User.query.filter_by(email=email).first()
 
    if user:
        current_app.logger.warning(
            f'REGISTRO FALLIDO — email ya existe: {email} | IP: {request.remote_addr}'
        )
        flash('Ese correo electrónico ya existe')
        return redirect(url_for('auth.register'))
 
    try:
        new_user = user_datastore.create_user(
            name=name,
            email=email,
            password=generate_password_hash(password, method='pbkdf2:sha256')
        )
        db.session.commit()
 
        # ── Log: registro exitoso ─────────────────────────────────────────────
        current_app.logger.info(
            f'NUEVO USUARIO REGISTRADO — usuario_id: {new_user.id} | email: {email} | IP: {request.remote_addr}'
        )
    except Exception as e:
        db.session.rollback()
        # ── Log: error al registrar ───────────────────────────────────────────
        current_app.logger.error(
            f'ERROR al registrar usuario email: {email} — {e}', exc_info=True
        )
        flash('Ocurrió un error al registrar el usuario')
        return redirect(url_for('auth.register'))
 
    return redirect(url_for('auth.login'))
 
 
@auth.route('/logout')
@login_required
def logout():
    from flask_security import current_user
    user_id = current_user.id
    email = current_user.email
 
    logout_user()
 
    # ── Log: logout ───────────────────────────────────────────────────────────
    current_app.logger.info(
        f'LOGOUT — usuario_id: {user_id} | email: {email} | IP: {request.remote_addr}'
    )
 
    return redirect(url_for('main.index'))