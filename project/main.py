import logging
from flask import Blueprint, render_template, request
from flask_security import current_user, login_required
from flask_security.decorators import roles_required
 
main = Blueprint('main',__name__)
 
@main.route('/')
def index():
    return render_template('index.html')
 
@main.route('/profile')
@login_required
def profile():
    return render_template('profile.html', name=current_user.name)
 
@main.app_errorhandler(404)
def page_not_found(e):
    logging.error(f"ERROR 404: Página no encontrada - Ruta: {request.path}")
    return "Página no encontrada", 404
 
@main.app_errorhandler(500)
def internal_server_error(e):
    logging.error(f"ERROR 500: Error interno - {str(e)}")
    return "Error interno del servidor", 500