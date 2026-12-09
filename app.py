from flask import (
    Flask, render_template, render_template_string, request,
    redirect, url_for, session, flash
)

import os

from aes_gcm import InvalidTag

from database import (
    get_connection,
    init_db,
    create_user,
    verify_user,
    get_user_salt,
    create_note,
    get_user_notes,
    get_note,
    delete_note
)

from encryption import (
    derive_key,
    encrypt_note
)

from decryption import decrypt_note


app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "dev-secret-key-change-before-deployment"
)

init_db()


PASSWORD_TOGGLE_SCRIPT = """
<style>
.password-toggle{
  margin-top:-38px;margin-right:10px;float:right;position:relative;
  background:none;border:none;cursor:pointer;font-size:18px;padding:4px 8px;
}
</style>
<script>
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll('input[type="password"]').forEach(function (input) {
    var button = document.createElement("button");
    button.type = "button";
    button.className = "password-toggle";
    button.textContent = "👁";
    button.title = "Show password";
    button.addEventListener("click", function () {
      if (input.type === "password") {
        input.type = "text";
        button.textContent = "🙈";
      } else {
        input.type = "password";
        button.textContent = "👁";
      }
    });
    input.insertAdjacentElement("afterend", button);
  });
});
</script>
"""


@app.after_request
def add_password_toggle(response):

    if response.mimetype == "text/html" and b"</body>" in response.data:
        response.set_data(
            response.data.replace(
                b"</body>",
                PASSWORD_TOGGLE_SCRIPT.encode("utf-8") + b"</body>"
            )
        )

    return response


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash("Please fill in all fields.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must be at least 8 characters.")
            return redirect(url_for("register"))

        if create_user(username, password):
            flash("Account created successfully. Please log in.")
            return redirect(url_for("home"))

        flash("This username is already taken.")
        return redirect(url_for("register"))

    return render_template("register.html")


@app.route("/login", methods=["POST"])
def login():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    user_id = verify_user(username, password)

    if user_id is not None:

        session.clear()
        session["user_id"] = user_id
        session["username"] = username

        return redirect(url_for("dashboard"))

    flash("Invalid username or password.")
    return redirect(url_for("home"))

@app.route("/dashboard")
def dashboard():

    if "user_id" not in session:
        return redirect(url_for("home"))

    notes = sorted(
        get_user_notes(session["user_id"]),
        key=lambda note: note["id"]
    )

    return render_template(
        "dashboard.html",
        username=session["username"],
        notes=notes
    )
    
@app.route("/notes/create", methods=["POST"])
def create_new_note():

    if "user_id" not in session:
        return redirect(url_for("home"))

    title = request.form.get("title", "").strip()
    content = request.form.get("content", "")
    password = request.form.get("password", "")

    if not title or not content or not password:
        flash("Please fill in all fields.")
        return redirect(url_for("dashboard"))

    user_id = session["user_id"]
    salt = get_user_salt(user_id)

    try:
        key = derive_key(password, salt)

        nonce, ciphertext = encrypt_note(content, key)

        create_note(
            user_id,
            title,
            nonce,
            ciphertext
        )

        flash("Your note was encrypted and saved successfully.")

    except Exception:
        flash("Could not encrypt your note. Please try again.")

    return redirect(url_for("dashboard"))


@app.route("/notes/<int:note_id>", methods=["GET", "POST"])
def view_note(note_id):

    if "user_id" not in session:
        return redirect(url_for("home"))

    user_id = session["user_id"]

    note = get_note(note_id, user_id)

    if note is None:
        flash("Note not found.")
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        password = request.form.get("password", "")

        if not password:
            flash("Please enter your password.")
            return redirect(url_for("view_note", note_id=note_id))

        salt = get_user_salt(user_id)

        try:
            key = derive_key(password, salt)

            content = decrypt_note(
                note["nonce"],
                note["ciphertext"],
                key
            )

            return render_template(
                "view_note.html",
                note=note,
                content=content
            )

        except (InvalidTag, ValueError):
            flash("Incorrect password or unable to decrypt note.")
            return redirect(url_for("view_note", note_id=note_id))

    return render_template(
        "view_note.html",
        note=note,
        content=None
    )
@app.route("/notes/<int:note_id>/delete", methods=["POST"])
def remove_note(note_id):

    if "user_id" not in session:
        return redirect(url_for("home"))

    deleted = delete_note(
        note_id,
        session["user_id"]
    )

    if deleted:
        flash("Note deleted successfully.")
    else:
        flash("Note not found.")

    return redirect(url_for("dashboard"))

@app.route("/logout")
def logout():

    session.clear()
    return redirect(url_for("home"))


DATABASE_TEMPLATE = """
<!doctype html>
<html><head><meta charset="utf-8"><title>What is stored</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e6e6e6;padding:28px}
table{border-collapse:collapse;width:100%;font-size:13px;margin-bottom:28px}
th,td{border:1px solid #2a2f3a;padding:8px;text-align:left;vertical-align:top}
th{background:#1a1f27}
td.mono{font-family:monospace;word-break:break-all;color:#9fd3a3}
</style></head><body>
<h2>users</h2>
<table><tr><th>id</th><th>username</th><th>password_hash</th><th>encryption_salt</th></tr>
{% for u in users %}<tr><td>{{ u["id"] }}</td><td>{{ u["username"] }}</td>
<td class="mono">{{ u["password_hash"] }}</td><td class="mono">{{ u["salt"] }}</td></tr>{% endfor %}
</table>
<h2>notes</h2>
<table><tr><th>id</th><th>title</th><th>nonce</th><th>ciphertext</th><th>created_at</th></tr>
{% for n in notes %}<tr><td>{{ n["id"] }}</td><td>{{ n["title"] }}</td>
<td class="mono">{{ n["nonce"] }}</td><td class="mono">{{ n["ciphertext"] }}</td>
<td>{{ n["created_at"] }}</td></tr>{% endfor %}
</table>
<p>Password = Argon2id hash only. Note = AES-256-GCM ciphertext only.</p>
</body></html>
"""


@app.route("/database")
def database_view():

    with get_connection() as conn:
        users = conn.execute("""
            SELECT id, username, password_hash, hex(encryption_salt) AS salt
            FROM users
        """).fetchall()
        notes = conn.execute("""
            SELECT id, title, nonce, ciphertext, created_at
            FROM notes
            ORDER BY id ASC
        """).fetchall()

    return render_template_string(DATABASE_TEMPLATE, users=users, notes=notes)


CRYPTO_LAB_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>Crypto Lab</title>
</head>
<body>
<h1>Note lifecycle, step by step</h1>

{% if not steps %}
<form method="POST">
  <p>Test password: <input type="password" name="password" required></p>
  <p>Note text: <input type="text" name="text" value="a secret between us" required></p>
  <button type="submit">Run</button>
</form>
{% else %}
<table border="1" cellpadding="6">
<tr><th>Step</th><th>Value</th></tr>
{% for name, value in steps %}
<tr><td>{{ name }}</td><td style="font-family: monospace">{{ value }}</td></tr>
{% endfor %}
</table>
<p><a href="{{ url_for('crypto_lab') }}">Try again</a></p>
{% endif %}

</body>
</html>
"""


@app.route("/crypto-lab", methods=["GET", "POST"])
def crypto_lab():

    if "user_id" not in session:
        return redirect(url_for("home"))

    steps = None

    if request.method == "POST":

        password = request.form.get("password", "")
        text = request.form.get("text", "")

        salt = get_user_salt(session["user_id"])

        if not salt:
            flash("No salt stored for this account.")
            return redirect(url_for("crypto_lab"))

        key = derive_key(password, salt)

        nonce, ciphertext = encrypt_note(text, key)
        decrypted = decrypt_note(nonce, ciphertext, key)

        tampered = ("B" if ciphertext[0] != "B" else "C") + ciphertext[1:]
        try:
            decrypt_note(nonce, tampered, key)
            tamper_result = "Decrypted anyway - this should not happen"
        except InvalidTag:
            tamper_result = "InvalidTag raised"

        steps = [
            ("Password", "*" * len(password)),
            ("Salt from database", salt.hex()),
            ("Key after scrypt", key.hex()),
            ("Nonce", nonce),
            ("Ciphertext + tag", ciphertext),
            ("Decrypted", decrypted),
            ("One character changed", tamper_result),
        ]

    return render_template_string(CRYPTO_LAB_TEMPLATE, steps=steps)


if _name_ == "_main_":

    import threading
    import webbrowser

    threading.Timer(1.0, lambda: webbrowser.open("http://127.0.0.1:5000")).start()

    app.run(debug=True, use_reloader=False)