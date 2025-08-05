from flask import Flask, render_template, redirect, url_for, session, flash, request
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField, SelectField
from wtforms.validators import DataRequired, Email, ValidationError
from flask_mysqldb import MySQL
import bcrypt

app = Flask(__name__)

# MySQL Configuration
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = ''
app.config['MYSQL_DB'] = 'mydatabase'

app.secret_key = 'your_secret_key_here'

mysql = MySQL(app)

# Register Form
class RegisterForm(FlaskForm):
    name = StringField("Name", validators=[DataRequired()])
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired()])
    confirm_password = PasswordField("Confirm Password", validators=[DataRequired()])
    security_question = SelectField("Security Question", choices=[
        ('Select a security question'),
        ('What is your mother’s name?'),
        ('What is your father’s name?'),
        ('What is your nick name?'),
        ('What is your favorite colour?')
    ], validators=[DataRequired()])
    security_answer = StringField("Answer", validators=[DataRequired()])
    submit = SubmitField("Register")

    def validate_email(self, field):
        cursor = mysql.connection.cursor()
        cursor.execute("SELECT * FROM users WHERE email=%s", (field.data,))
        user = cursor.fetchone()
        cursor.close()
        if user:
            raise ValidationError('Email Already Taken')

# Login Form
class LoginForm(FlaskForm):
    email = StringField("Email", validators=[DataRequired(), Email()])
    password = PasswordField("Password", validators=[DataRequired()])
    submit = SubmitField("Login")

# Routes
@app.route('/')
def index():
    return render_template('index.html')

@app.route('/interactive')
def home():
    return render_template('interactive.html')

@app.route('/home')
def back_to_index():
    return redirect(url_for('dashboard'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    form = RegisterForm()
    if form.validate_on_submit():
        if form.password.data != form.confirm_password.data:
            flash("Passwords do not match!")
            return redirect(url_for('register'))

        name = form.name.data
        email = form.email.data
        password = form.password.data
        security_question = form.security_question.data
        security_answer = form.security_answer.data

        # Hash the password
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        # Store data into the database
        cursor = mysql.connection.cursor()
        cursor.execute(
            "INSERT INTO users (name, email, password, security_question, security_answer) VALUES (%s, %s, %s, %s, %s)",
            (name, email, hashed_password, security_question, security_answer)
        )
        mysql.connection.commit()

        # Fetch the user ID for session
        cursor.execute("SELECT id FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            session['user_id'] = user[0]  # Store user ID in session
            flash("Registration successful! You are now logged in.", 'success')
            return redirect(url_for('dashboard', _external=True))

    return render_template('register.html', form=form)

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = form.email.data
        password = form.password.data

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT * FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            # Check if password matches
            if bcrypt.checkpw(password.encode('utf-8'), user[3]):
                session['user_id'] = user[0]
                flash('You have logged in successfully!', 'success')
                return redirect(url_for('dashboard'))
            else:
                flash('Invalid password. Please try again.', 'danger')
                return redirect(url_for('login'))
        else:
            # If user doesn't exist
            flash('User not registered. Please sign up.', 'danger')
            return redirect(url_for('register'))  # Redirect to registration page

    return render_template('login.html', form=form)


@app.route('/dashboard')
def dashboard():
    if 'user_id' in session:
        user_id = session['user_id']

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            return render_template('dashboard.html', user=user)

    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash("You have been logged out successfully.", 'info')
    return redirect(url_for('login'))

@app.route('/forgot_password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']

        cursor = mysql.connection.cursor()
        cursor.execute("SELECT id FROM users WHERE email=%s", (email,))
        user = cursor.fetchone()
        cursor.close()

        if user:
            return redirect(url_for('security_question', user_id=user[0]))
        else:
            flash("Invalid email. Please try again.", 'danger')

    return render_template('forgot_password.html')

@app.route('/security-question/<int:user_id>', methods=['GET', 'POST'])
def security_question(user_id):
    cursor = mysql.connection.cursor()
    cursor.execute("SELECT security_question FROM users WHERE id=%s", (user_id,))
    user = cursor.fetchone()
    cursor.close()

    if user:
        security_question = user[0]

        if request.method == 'POST':
            security_answer = request.form['security_answer']

            cursor = mysql.connection.cursor()
            cursor.execute("SELECT security_answer FROM users WHERE id=%s", (user_id,))
            correct_answer = cursor.fetchone()
            cursor.close()

            if correct_answer and correct_answer[0] == security_answer:
                return redirect(url_for('reset_password', user_id=user_id))

            else:
                flash('Incorrect security answer!', 'danger')

        return render_template('security_question.html', user_id=user_id, security_question=security_question)

    flash('User not found!', 'danger')
    return redirect(url_for('forgot_password'))

@app.route('/reset-password/<int:user_id>', methods=['GET', 'POST'])
def reset_password(user_id):
    if request.method == 'POST':
        new_password = request.form['password']
        confirm_password = request.form['confirm_password']

        if new_password != confirm_password:
            flash('Passwords do not match!', 'danger')
            return redirect(url_for('reset_password', user_id=user_id))

        # Hash the new password and store it in the database
        hashed_password = bcrypt.hashpw(new_password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

        cursor = mysql.connection.cursor()
        cursor.execute("UPDATE users SET password=%s WHERE id=%s", (hashed_password, user_id))
        mysql.connection.commit()
        cursor.close()

        flash('Your password has been updated successfully.', 'success')
        return redirect(url_for('login'))

    return render_template('reset_password.html', user_id=user_id)

@app.route('/update_profile', methods=['GET', 'POST'])
def update_profile():
    if 'user_id' in session:
        user_id = session['user_id']
        cursor = mysql.connection.cursor()
        cursor.execute("SELECT * FROM users WHERE id=%s", (user_id,))
        user = cursor.fetchone()
        cursor.close()

        if request.method == 'POST':
            new_name = request.form['name']
            if new_name:  # Ensure there's input
                cursor = mysql.connection.cursor()
                cursor.execute("UPDATE users SET name=%s WHERE id=%s", (new_name, user_id))
                mysql.connection.commit()
                cursor.close()
                flash('Your name has been updated successfully!', 'success')
            else:
                flash('Name cannot be empty!', 'danger')

            return redirect(url_for('dashboard'))

        return render_template('update_profile.html', user=user)

    return redirect(url_for('login'))

if __name__ == '__main__':
    app.run(debug=True)