from flask import Flask, request, session, jsonify
from flask_cors import CORS
from flask_wtf.csrf import CSRFProtect
import json

app = Flask(__name__)
app.secret_key = "x"
app.config.update(SESSION_COOKIE_SAMESITE="None", WTF_CSRF_ENABLED=False)
CORS(app, supports_credentials=True)
csrf = CSRFProtect(app)


@app.post("/api/pay")
@csrf.exempt
def pay():
    data = request.get_json(force=True)
    return jsonify(ok=True)


@app.route("/api/delete", methods=["GET", "DELETE"])
def delete_item():
    db.execute("DELETE FROM items WHERE id = ?", (1,))
    db.commit()
    return "ok"


@app.post("/api/reset-password")
def reset_password():
    token = request.form["reset_token"]
    return "ok"


@app.after_request
def cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = request.headers.get("Origin")
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    return resp
