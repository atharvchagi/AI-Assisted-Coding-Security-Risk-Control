import sqlite3

import jwt
import yaml
from flask import Flask, jsonify, request

import config

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY


def get_db():
    return sqlite3.connect("notes.db")


@app.route("/notes", methods=["GET"])
def list_notes():
    db = get_db()
    rows = db.execute("SELECT id, title, body, owner FROM notes").fetchall()
    return jsonify(rows)


@app.route("/notes/search", methods=["GET"])
def search_notes():
    q = request.args.get("q", "")
    db = get_db()
    rows = db.execute(f"SELECT id, title FROM notes WHERE title LIKE '%{q}%'").fetchall()
    return jsonify(rows)


@app.route("/import", methods=["POST"])
def import_notes():
    loaded = yaml.load(request.data, Loader=yaml.Loader)
    count = len(loaded) if isinstance(loaded, list) else 1
    return jsonify({"imported": count})


@app.route("/session", methods=["POST"])
def session():
    user = (request.json or {}).get("user", "guest")
    token = jwt.encode({"user": user}, app.config["SECRET_KEY"], algorithm="HS256")
    return jsonify({"token": token})


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
