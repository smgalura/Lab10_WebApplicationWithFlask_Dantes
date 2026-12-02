# Step 1: Import necessary libraries and modules
from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

# Step 2: Import forms and models
from forms import RegisterForm, LoginForm, ProfileForm
from models import db, User, Student

import os

# Step 3: Initialize Flask app with instance-relative config
app = Flask(__name__, instance_relative_config=True)

# Step 4: Debug logs for development (Optional)
static_folder_path = app.static_folder
print(f"DEBUG: Static folder: {static_folder_path}")
print(f"DEBUG: style.css exists? {os.path.exists(os.path.join(static_folder_path, 'css', 'style.css'))}")
print(f"DEBUG: TUP.png exists? {os.path.exists(os.path.join(static_folder_path, 'images', 'TUP.png'))}")

# Step 5: Configuration settings
app.config['SECRET_KEY'] = 'my-secret-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(app.instance_path, 'app.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['UPLOAD_FOLDER'] = os.path.join(app.static_folder, 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024   # 2 MB upload limit
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png'}
ALLOWED_MIMETYPES = {'image/jpeg', 'image/png'}

# Step 6: Initialize database and login manager
db.init_app(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Step 7: User loader function required by Flask-Login
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# Step 8: Define app routes

@app.route('/')
def home():
    return render_template('home.html', name="Shan Dantes", section="BSECE-1D")

@app.route('/about')
def about():
    return render_template('about.html')

@app.route('/contact')
def contact():
    return render_template('contact.html')

# Register new user (role is saved with the account)
@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if User.query.filter_by(email=form.email.data).first():
            flash("That email is already registered.")
            return render_template('register.html', form=form)
        hashed_pw = generate_password_hash(form.password.data)
        user = User(email=form.email.data, password=hashed_pw, role=form.role.data)
        db.session.add(user)
        db.session.commit()
        flash("Registration successful!")
        return redirect(url_for('login'))
    return render_template('register.html', form=form)

# Login existing user
@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        user = User.query.filter_by(email=form.email.data).first()
        if user and check_password_hash(user.password, form.password.data):
            login_user(user)
            flash(f"Logged in successfully as {user.role}.")
            return redirect(url_for('students'))
        else:
            flash("Invalid email or password.")
    return render_template('login.html', form=form)

# Logout user
@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash("You have been logged out.")
    return redirect(url_for('home'))

# Display all students (admins and viewers can both see the list)
@app.route('/students')
@login_required
def students():
    student_list = Student.query.all()
    return render_template('students.html', students=student_list)

# Add new student (admin only)
@app.route('/add-student', methods=['POST'])
@login_required
def add_student():
    if current_user.role != 'admin':
        flash("Permission denied: only admins can add students.")
        return redirect(url_for('students'))
    name = request.form['name']
    email = request.form['email']
    if Student.query.filter_by(email=email).first():
        flash("A student with that email already exists.")
        return redirect(url_for('students'))
    db.session.add(Student(full_name=name, email=email))
    db.session.commit()
    flash("Student added.")
    return redirect(url_for('students'))

# Delete a student (admin only)
@app.route('/delete-student/<int:id>')
@login_required
def delete_student(id):
    if current_user.role != 'admin':
        flash("Permission denied: only admins can delete students.")
        return redirect(url_for('students'))
    student = Student.query.get_or_404(id)
    db.session.delete(student)
    db.session.commit()
    flash("Student deleted.")
    return redirect(url_for('students'))

# Profile management with image upload (only edits the logged-in user)
@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    form = ProfileForm()
    if form.validate_on_submit():
        current_user.display_name = form.display_name.data

        file = form.picture.data
        if file and file.filename:
            ext = file.filename.rsplit('.', 1)[-1].lower()
            # Validate file extension and MIME type
            if ext in ALLOWED_EXTENSIONS and file.mimetype in ALLOWED_MIMETYPES:
                filename = f"user{current_user.id}_{secure_filename(file.filename)}"
                file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
                current_user.image_filename = filename
            else:
                flash("Invalid image. Only .jpg, .jpeg, and .png files are allowed.")
                return redirect(url_for('profile'))

        db.session.commit()
        flash("Profile updated successfully.")
        return redirect(url_for('profile'))

    if request.method == 'GET':
        form.display_name.data = current_user.display_name
    return render_template('profile.html', form=form)

# Step 9: Run the application and create the database if not yet created
if __name__ == '__main__':
    if not os.path.exists(os.path.join(app.instance_path, 'app.db')):
        os.makedirs(app.instance_path, exist_ok=True)
        with app.app_context():
            db.create_all()
    app.run(debug=True)