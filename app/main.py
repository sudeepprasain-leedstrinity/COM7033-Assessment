
# handle the home page, privacy page, dashboard redirects, error pages and role-based menus

from flask import Blueprint, current_app, g, redirect, render_template, request, url_for
from flask_wtf.csrf import CSRFError

from .security import login_required

bp = Blueprint("main", __name__)

# define each role's menu items, labels and related pages to highlight
NAV = {
    "student": [
        ("student.dashboard", "My requests", ("student.case_detail", "student.edit_case")),
        ("student.new_case", "New request", ()),
    ],
    "staff": [("staff.queue", "Case queue", ("staff.case_detail",))],
    "admin": [
        ("admin.overview", "Overview", ()),
        ("admin.cases", "Cases", ()),
        ("admin.users", "Users", ("admin.user_new",)),
        ("admin.audit", "Audit log", ()),
    ],
}


@bp.app_context_processor
def inject_nav():
    # provide each template with the signed-in user's menu items as nav_items
    items = []
    if g.get("user") is not None:
        for endpoint, label, also in NAV[g.user["role"]]:
            if endpoint in current_app.view_functions:  
                items.append({"url": url_for(endpoint), "label": label,
                              "current": request.endpoint in (endpoint, *also)})
    return {"nav_items": items}


@bp.app_template_filter("initials")
def initials(name: str) -> str:
    # 'Sudeep Prasain' becomes 'SP' and is shown in the account menu
    parts = (name or "?").split()
    return (parts[0][0] + (parts[-1][0] if len(parts) > 1 else "")).upper()


@bp.route("/")
def index():
    if g.user:
        return redirect(url_for("main.dashboard"))
    return render_template("index.html")


@bp.route("/dashboard")
@login_required
def dashboard():
    # redirect each user role to its own dashboard
    from .auth import home_for
    return redirect(home_for(g.user))


@bp.route("/privacy")
def privacy():
    # explain to students what information we collect and how we protect it
    return render_template("privacy.html")


# register error pages across the app so they work as soon as the blueprint loads
def render(code, title, message):
    return render_template("error.html", code=code, title=title, message=message), code

@bp.app_errorhandler(400)
def bad_request(_e):
    return render(400, "Bad request", "We could not process that request.")

@bp.app_errorhandler(CSRFError)
def csrf_error(_e):
    return render(400, "Session check failed",
                  "Your form expired or could not be verified. Please go back, refresh the "
                  "page and try again.")

@bp.app_errorhandler(403)
def forbidden(_e):
    return render(403, "Access denied", "You do not have permission to view this page.")

@bp.app_errorhandler(404)
def not_found(_e):
    return render(404, "Page not found", "That page does not exist, or you cannot access it.")

@bp.app_errorhandler(413)
def too_large(_e):
    return render(413, "Request too large", "The data you sent was too large.")

@bp.app_errorhandler(429)
def too_many(_e):
    return render(429, "Too many requests", "Please wait a minute and try again.")

@bp.app_errorhandler(500)
def server_error(_e):
    # hide stack traces and internal error details from users
    return render(500, "Something went wrong", "An unexpected error occurred. "
                  "Please try again later.")
