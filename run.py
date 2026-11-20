# application entry point for running the Flask app in development
# create the Flask application using the application factory

from app import create_app
app = create_app()

if __name__ == "__main__":
    # keep Werkzeug debug mode disabled to prevent remote code execution (SR-15)
    app.run(host="127.0.0.1", port=5000, debug=False)
