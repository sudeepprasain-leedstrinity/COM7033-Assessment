# student pages: view your requests, create a new request, edit new requests, reply and withdraw
# load every case through cases.load_for_student() to prevent students from accessing someone else's case

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from . import cases
from .extensions import limiter
from .forms import CaseForm, EmptyForm, MessageForm
from .security import clean_text, role_required

bp = Blueprint("student", __name__, url_prefix="/student")

student_only = role_required("student")


# define the quick filters shown above the table
# each URL value decides which cases to display
VIEWS = {
    "": ("All", lambda c: True),
    "open": ("Open", lambda c: c["status"] != "Closed"),
    "awaiting": ("Waiting for you", lambda c: c["status"] == "Awaiting Student"),
    "closed": ("Closed", lambda c: c["status"] == "Closed"),
}


@bp.route("/")
@student_only
def dashboard():
    items = cases.list_for_student(g.user["id"])
    counts = {key: sum(1 for c in items if keep(c)) for key, (_, keep) in VIEWS.items()}

    # accept only approved filter values and use search text only for matching
    view = request.args.get("view") if request.args.get("view") in VIEWS else ""
    category = request.args.get("category") if request.args.get("category") in cases.CATEGORY_CHOICES else ""
    q = clean_text(request.args.get("q", ""))[:60].lower()
    shown = [c for c in items
             if VIEWS[view][1](c)
             and (not category or c["category"] == category)
             and (not q or q in c["subject"].lower() or q in c["reference"].lower())]
    return render_template("student/dashboard.html", cases=shown, counts=counts, views=VIEWS,
                           view=view, category=category, q=q, total=len(items),
                           categories=cases.CATEGORY_CHOICES)


@bp.route("/cases/new", methods=["GET", "POST"])
@student_only
@limiter.limit("10 per hour", methods=["POST"])  # prevent someone from sending too many requests
def new_case():
    form = CaseForm()
    if form.validate_on_submit():
        ref = cases.create_case(g.user, form.category.data, form.priority.data,
                                form.subject.data, form.description.data)
        flash(f"Your request has been submitted. Reference {ref}.", "success")
        return redirect(url_for("student.case_detail", reference=ref))
    return render_template("student/case_form.html", form=form, editing=False,
                           ), (400 if form.errors else 200)


@bp.route("/cases/<reference>")
@student_only
def case_detail(reference):
    case = cases.load_for_student(g.user, reference)
    return render_template(
        "student/case_detail.html",
        case=cases.present(case),
        messages=cases.get_messages(case, include_internal=False),  # students must never see staff-only notes
        reply_form=MessageForm(), action_form=EmptyForm(),
        can_edit=cases.student_can_edit(case),
    )


@bp.route("/cases/<reference>/reply", methods=["POST"])
@student_only
@limiter.limit("30 per hour", methods=["POST"])
def reply(reference):
    case = cases.load_for_student(g.user, reference)
    form = MessageForm()
    if form.validate_on_submit():
        cases.student_reply(case, g.user, form.body.data)
        flash("Your message has been sent.", "success")
    else:
        flash("Your message could not be sent: " + " ".join(form.body.errors), "error")
    return redirect(url_for("student.case_detail", reference=reference))


@bp.route("/cases/<reference>/edit", methods=["GET", "POST"])
@student_only
def edit_case(reference):
    case = cases.load_for_student(g.user, reference)
    if not cases.student_can_edit(case):
        flash("This request can no longer be edited because staff have started work on it. "
              "Send a message instead.", "warning")
        return redirect(url_for("student.case_detail", reference=reference))
    form = CaseForm(data={**cases.present(case), "consent": True}) if request.method != "POST" else CaseForm()
    if form.validate_on_submit():
        cases.update_case(case, form.category.data, form.priority.data, form.subject.data,
                          form.description.data)
        flash("Your request has been updated.", "success")
        return redirect(url_for("student.case_detail", reference=reference))
    return render_template("student/case_form.html", form=form, editing=True, reference=reference
                           ), (400 if form.errors else 200)


@bp.route("/cases/<reference>/withdraw", methods=["POST"])
@student_only
def withdraw(reference):
    case = cases.load_for_student(g.user, reference)
    form = EmptyForm()
    if not form.validate_on_submit():
        abort(400)
    cases.withdraw(case, g.user)
    flash("Your request has been withdrawn and closed.", "info")
    return redirect(url_for("student.case_detail", reference=reference))
