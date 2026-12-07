from flask import Flask, request, abort, session

app = Flask(__name__)
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


@app.post("/api/note")
def note():
    if request.headers.get("X-My-Guard") != session.get("g"):
        abort(403)
    return "ok"
