from functools import wraps

from flask import Flask, render_template, redirect, url_for, flash, request
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user,
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.config["SECRET_KEY"] = "change-this-secret-key"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///students.db"

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please log in to access this page."
login_manager.login_message_category = "warning"


# ---------------------------------------------------------------- Models
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")  # admin / viewer

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))


# ------------------------------------------------------------- Decorators
def admin_required(view):
    """Only allow users whose role is 'admin'."""
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin":
            flash("Permission denied: admin access required.", "danger")
            return redirect(url_for("students"))
        return view(*args, **kwargs)
    return wrapped


# ----------------------------------------------------------------- Routes
@app.route("/")
def home():
    if current_user.is_authenticated:
        return redirect(url_for("students"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if current_user.is_authenticated:
        return redirect(url_for("students"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]

        if not email or not password:
            flash("Email and password are required.", "danger")
        elif User.query.filter_by(email=email).first():
            flash("That email is already registered.", "danger")
        else:
            # New accounts are viewers. Admins are assigned via the database.
            user = User(email=email, role="viewer")
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            flash("Registration successful. Please log in.", "success")
            return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("students"))

    if request.method == "POST":
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        user = User.query.filter_by(email=email).first()

        if user and user.check_password(password):
            login_user(user)
            flash(f"Welcome back! Logged in as {user.role}.", "success")
            return redirect(url_for("students"))
        flash("Invalid email or password.", "danger")

    return render_template("login.html")


@app.route("/logout")
@login_required
def logout():
    logout_user()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/students")
@login_required
def students():
    all_students = Student.query.order_by(Student.full_name).all()
    return render_template("students.html", students=all_students)


@app.route("/students/add", methods=["POST"])
@admin_required
def add_student():
    full_name = request.form["full_name"].strip()
    email = request.form["email"].strip().lower()

    if not full_name or not email:
        flash("Full name and email are required.", "danger")
    elif Student.query.filter_by(email=email).first():
        flash("A student with that email already exists.", "danger")
    else:
        db.session.add(Student(full_name=full_name, email=email))
        db.session.commit()
        flash(f"Student '{full_name}' added.", "success")
    return redirect(url_for("students"))


@app.route("/students/<int:student_id>/delete", methods=["POST"])
@admin_required
def delete_student(student_id):
    student = db.get_or_404(Student, student_id)
    db.session.delete(student)
    db.session.commit()
    flash(f"Student '{student.full_name}' deleted.", "info")
    return redirect(url_for("students"))


# ------------------------------------------------------------ DB bootstrap
def init_db():
    with app.app_context():
        db.create_all()
        if not User.query.filter_by(email="admin@example.com").first():
            admin = User(email="admin@example.com", role="admin")
            admin.set_password("admin123")
            db.session.add(admin)
            db.session.commit()


if __name__ == "__main__":
    init_db()
    app.run(debug=True)