
from flask import Flask, render_template, request
from detector import analyze_message, analyze_url

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 16 * 1024


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():

    content = request.form.get("content", "").strip()
    input_type = request.form.get("input_type", "").strip()

    # Empty input validation
    if not content:
        return render_template(
            "result.html",
            result=None,
            error="Please enter a message or URL."
        )

    # Maximum input length validation
    if len(content) > 5000:
        return render_template(
            "result.html",
            result=None,
            error="Input is too long. Maximum 5000 characters allowed."
        )

    try:

        if input_type == "message":
            result = analyze_message(content)

        elif input_type == "url":
            result = analyze_url(content)

        else:
            raise ValueError("Invalid scanner type.")

        if not isinstance(result, dict):
            raise TypeError("Detector did not return a valid result.")

        app.logger.info(
            "Scan completed successfully. Type: %s",
            input_type
        )

        return render_template(
            "result.html",
            result=result,
            error=None
        )

    except ValueError as error:

        app.logger.warning("Scan validation error: %s", error)

        return render_template(
            "result.html",
            result=None,
            error=str(error)
        ), 400

    except Exception as error:

        app.logger.exception("Unexpected scanning error")

        return render_template(
            "result.html",
            result=None,
            error="Scan failed: " + str(error)
        ), 500


@app.errorhandler(413)
def request_too_large(error):

    return render_template(
        "result.html",
        result=None,
        error="Request too large. Please reduce your input."
    ), 413


if __name__ == "__main__":
    app.run(debug=True)
