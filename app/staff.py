# staff pages: view the queue, open and claim cases, change status, reply and add internal notes
# staff can only see unassigned cases or cases assigned to them
# staff must claim a case before making changes
# record every time a staff member opens a case in the audit log

from flask import Blueprint, abort, current_app, flash, g, redirect, render_template, request, url_for

from . import cases
from .audit import log_event
from .extensions import limiter
from .forms import EmptyForm, StaffMessageForm, StatusForm
from .security import role_required

bp = Blueprint("staff", __name__, url_prefix="/staff")

staff_only = role_required("staff")


def _page() -> int:
    try:
        return max(1, int(request.args.get("page", 1)))
    except ValueError:
        return 1


@bp.route("/")
@staff_only
def queue():
    f = cases.staff_filters_from_request()
    per_page = current_app.config["PAGE_SIZE"]
    page = _page()
    rows, total = cases.list_for_staff(g.user, f, page, per_page)
    pages = max(1, -(-total // per_page))
    args = {k: v for k, v in f.items() if v and not (k == "scope" and v == "all")}
    return render_template("staff/queue.html", cases=rows, total=total, page=page, pages=pages,
                           f=f, args=args, summary=cases.staff_summary(g.user))


@bp.route("/cases/<reference>")
@staff_only
def case_detail(reference):
    case = cases.load_for_staff(g.user, reference)
    log_event("case.view", target_type="case", target_id=reference)  # every time staff open a case it is recorded
    owned = case["assigned_staff_id"] == g.user["id"]
    status_form = StatusForm()
    allowed = sorted(cases.TRANSITIONS.get(case["status"], set()))
    status_form.status.choices = [(s, s) for s in allowed]
    return render_template(
        "staff/case_detail.html", case=cases.present(case),
        messages=cases.get_messages(case, include_internal=True),
        owned=owned, status_form=status_form, has_transitions=bool(allowed),
        message_form=StaffMessageForm(), action_form=EmptyForm(),
    )


@bp.route("/cases/<reference>/claim", methods=["POST"])
@staff_only
def claim(reference):
    case = cases.load_for_staff(g.user, reference)
    if not EmptyForm().validate_on_submit():
        abort(400)
    if cases.claim(case, g.user):
        flash("You now own this case.", "success")
        return redirect(url_for("staff.case_detail", reference=reference))
    # another staff member claimed the case first, so this staff member can no longer open it
    flash("Someone else has already taken this case.", "warning")
    return redirect(url_for("staff.queue"))


@bp.route("/cases/<reference>/release", methods=["POST"])
@staff_only
def release(reference):
    case = cases.load_for_staff(g.user, reference)
    cases.require_owner(g.user, case)
    if not EmptyForm().validate_on_submit():
        abort(400)
    cases.release(case, g.user)
    flash("Case returned to the queue.", "info")
    return redirect(url_for("staff.queue"))


@bp.route("/cases/<reference>/status", methods=["POST"])
@staff_only
def change_status(reference):
    case = cases.load_for_staff(g.user, reference)
    cases.require_owner(g.user, case)
    form = StatusForm()
    form.status.choices = [(s, s) for s in cases.TRANSITIONS.get(case["status"], set())]
    if form.validate_on_submit() and cases.change_status(case, g.user, form.status.data):
        flash(f"Status updated to {form.status.data}.", "success")
    else:
        flash("That status change is not allowed.", "error")
    return redirect(url_for("staff.case_detail", reference=reference))


@bp.route("/cases/<reference>/message", methods=["POST"])
@staff_only
@limiter.limit("60 per hour", methods=["POST"])
def add_message(reference):
    case = cases.load_for_staff(g.user, reference)
    cases.require_owner(g.user, case)
    form = StaffMessageForm()
    if form.validate_on_submit():
        cases.add_message(case, g.user, form.body.data, form.visibility.data)
        flash("Internal note saved." if form.visibility.data == "internal"
              else "Message sent to the student.", "success")
    else:
        flash("Could not save: " + " ".join(form.body.errors or ["invalid input"]), "error")
    return redirect(url_for("staff.case_detail", reference=reference))
