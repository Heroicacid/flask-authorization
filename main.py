from flask import Flask, render_template, request, url_for, redirect, flash, send_from_directory
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy import Integer, String
from flask_login import UserMixin, login_user, LoginManager, login_required, current_user, logout_user

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret-key-goes-here'

# CREATE DATABASE
class Base(DeclarativeBase):
    pass
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'
db = SQLAlchemy(model_class=Base)
db.init_app(app)


# CREATE TABLE IN DB
class User(UserMixin, db.Model):
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(100), unique=True)
    password: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(1000))


with app.app_context():
    db.create_all()

#CONFIGURING FLASK-LOGIN
login_manager = LoginManager()
login_manager.init_app(app)

# Create a user_loader callback
@login_manager.user_loader
def load_user(user_id):
    return db.get_or_404(User, user_id)


@app.route('/')
def home():
    return render_template("index.html", logged_in= current_user.is_authenticated)


@app.route('/register', methods=["GET", "POST"])
@login_required
def register():
    emails = []
    users = db.session.execute(db.select(User).order_by(User.email)).scalars().all()
    for user in users:
        emails.append(user.email)
    if request.method == "POST":
        if request.form["email"] in emails:
            flash("This email already exists. please try another one!")
            return redirect(url_for("register"))
        with app.app_context():
            new_user = User(
                email= request.form["email"],
                password = generate_password_hash(request.form["password"], "pbkdf2:sha256", 8),
                name = request.form["name"]
            )
            db.session.add(new_user)
            db.session.commit()

            login_user(new_user)
            return redirect(url_for("secrets"))
    return render_template("register.html")



@app.route('/login', methods= ["GET", "POST"])
def login():
    if request.method == "POST":
        user = db.session.execute(db.select(User).where(User.email == request.form["email"])).scalar()
        if not user:
            flash("Invalid E-mail")
            return redirect(url_for("login"))
        if check_password_hash(user.password, request.form["password"]):
            login_user(user)
            return redirect(url_for("secrets"))
        else:
            flash("Invalid password")
            return redirect(url_for("login"))

    return render_template("login.html")


@app.route('/secrets')
@login_required
def secrets():
    #current_user is a proxy (according to the docs) that refers to the user which is present at that page.
    # print(current_user.name)
    return render_template("secrets.html", user = current_user, logged_in= current_user.is_authenticated)


@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for("home"))


@app.route('/download')
@login_required
def download():
    return send_from_directory("static", "files/cheat_sheet.pdf")


if __name__ == "__main__":
    app.run(debug=True)
