
from flask import Flask, render_template, request
from detector import analyze_message, analyze_url
from database import (
    initialize_database,
    save_scan,
    get_history,
    get_statistics
)

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

initialize_database()


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():

    content = request.form.get("content", "").strip()
    input_type = request.form.get("input_type", "").strip()

    if not content:
        return render_template(
            "result.html",
            error="Please enter a message or URL.",
            result=None
        )

    if len(content) > 5000:
        return render_template(
            "result.html",
            error="Input is too long. Maximum 5000 characters allowed.",
            result=None
        )

    try:

        if input_type == "message":
            result = analyze_message(content)

        elif input_type == "url":
            result = analyze_url(content)

        else:
            raise ValueError("Invalid scanner type.")

        save_scan(input_type, content, result)

        return render_template(
            "result.html",
            result=result,
            error=None
        )

    except ValueError as error:

        return render_template(
            "result.html",
            result=None,
            error=str(error)
        )

    except Exception:
        app.logger.exception("Unexpected scanning error")

        return render_template(
            "result.html",
            result=None,
            error="Something went wrong. Please try again."
        ), 500


@app.route("/history")
def history():

    records = get_history()

    return render_template(
        "history.html",
        records=records
    )


@app.route("/dashboard")
def dashboard():

    print("TEMPLATE PATH:", app.jinja_loader.searchpath)

    statistics = get_statistics()
    records = get_history()

    return render_template(
        "dashboard.html",
        stats=statistics,
        records=records[:10]
    )


@app.route("/about")
def about():
    return render_template("index.html")


@app.errorhandler(413)
def request_too_large(error):

    return render_template(
        "result.html",
        result=None,
        error="Request too large. Please reduce your input."
    ), 413


if __name__ == "__main__":
    app.run(debug=True)
