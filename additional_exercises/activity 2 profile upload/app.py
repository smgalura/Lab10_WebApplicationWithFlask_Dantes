import os
import uuid

from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
ALLOWED_EXTENSIONS = {"jpg", "jpeg", "png"}
ALLOWED_MIME_TYPES = {"image/jpeg", "image/png"}

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///profiles.db"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB limit

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message_category = "warning"


# ---------------------------------------------------------------- Model
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    display_name = db.Column(db.String(80), nullable=True)
    image_filename = db.Column(db.String(255), nullable=True)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ---------------------------------------------------------------- Helpers
def allowed_file(file):
    """Validate both the extension and the MIME type."""
    if not file or not file.filename or "." not in file.filename:
        return False
    ext = file.filename.rsplit(".", 1)[1].lower()
    return ext in ALLOWED_EXTENSIONS and file.mimetype in ALLOWED_MIME_TYPES


def save_image(file):
    """Save the upload with a secure, unique filename and return that name."""
    safe_name = secure_filename(file.filename)
    unique_name = f"user{current_user.id}_{uuid.uuid4().hex[:8]}_{safe_name}"
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    file.save(os.path.join(app.config["UPLOAD_FOLDER"], unique_name))
    return unique_name


def delete_old_image(filename):
    if filename:
        path = os.path.join(app.config["UPLOAD_FOLDER"], filename)
        if os.path.exists(path):
            os.remove(path)


# ----------------------------------------------------------------- Routes
@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        display_name = request.form["display_name"].strip()

        if not email or not password:
            flash("Email and password are required.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
        else:
            user = User(email=email, display_name=display_name or email.split("@")[0])
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    # Always operate on the logged-in user only (current_user.id)
    user = db.session.get(User, current_user.id)

    if request.method == "POST":
        display_name = request.form["display_name"].strip()
        file = request.files.get("profile_image")

        if not display_name:
            flash("Display name cannot be empty.", "danger")
            return render_template("profile.html", user=user)

        has_upload = file and file.filename != ""
        if has_upload:
            if not allowed_file(file):
                flash("Invalid file. Only .jpg, .jpeg and .png images are allowed.", "danger")
                return render_template("profile.html", user=user)
            old_image = user.image_filename
            user.image_filename = save_image(file)
            delete_old_image(old_image)

        user.display_name = display_name
        db.session.commit()
        flash("Profile updated successfully.", "success")
        return redirect(url_for("dashboard"))

    return render_template("profile.html", user=user)


@app.errorhandler(413)
def file_too_large(_):
    flash("File is too large (max 2 MB).", "danger")
    return redirect(url_for("profile"))


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)