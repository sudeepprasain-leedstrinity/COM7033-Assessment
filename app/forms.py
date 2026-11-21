# define all forms and their accepted values and formats
# validate everything on the server because browser checks can be bypassed

from flask_wtf import FlaskForm
from wtforms import (BooleanField, PasswordField, SelectField, StringField,
                     TextAreaField)
from wtforms.validators import (DataRequired, Email, EqualTo, Length, Regexp,
                                ValidationError)

CATEGORIES = ["Academic", "Financial", "Wellbeing", "Disability", "Accommodation", "Other"]
PRIORITIES = ["Normal", "Urgent"]
STATUSES = ["New", "In Progress", "Awaiting Student", "Closed"]
ROLES = ["student", "staff", "admin"]


def _no_control_chars(_form, field):
    from .security import clean_text
    if field.data is not None and clean_text(field.data) != field.data.strip():
        raise ValidationError("Contains characters that are not allowed.")


# auth forms
class LoginForm(FlaskForm):
    email = StringField("University email", validators=[DataRequired(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


class RegisterForm(FlaskForm):
    full_name = StringField("Full name", validators=[DataRequired(), Length(2, 100),
                                                     _no_control_chars])
    student_id = StringField(
        "Student ID",
        validators=[DataRequired(), Regexp(r"^[A-Za-z0-9]{6,12}$",
                                           message="Use 6-12 letters or digits.")],
    )
    course = StringField("Course", validators=[DataRequired(), Length(2, 100),
                                               _no_control_chars])
    email = StringField("University email", validators=[DataRequired(), Email(), Length(max=254)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])
    confirm = PasswordField("Confirm password",
                            validators=[DataRequired(), EqualTo("password", "Passwords must match.")])


class ForgotPasswordForm(FlaskForm):
    # step 1 of password reset: collect the user's email address to find their account
    # show a neutral response whether the email is registered or not
    email = StringField("University email", validators=[DataRequired(), Length(max=254)])


class SetNewPasswordForm(FlaskForm):
    """Step 2 of a password reset: set a new password using the emailed link."""
    new_password = PasswordField("New password", validators=[DataRequired(), Length(max=128)])
    confirm = PasswordField("Confirm new password",
                            validators=[DataRequired(), EqualTo("new_password", "Passwords must match.")])


class ChangePasswordForm(FlaskForm):
    current_password = PasswordField("Current password", validators=[DataRequired(), Length(max=128)])
    new_password = PasswordField("New password", validators=[DataRequired(), Length(max=128)])
    confirm = PasswordField("Confirm new password",
                            validators=[DataRequired(), EqualTo("new_password", "Passwords must match.")])


# --------------------------------------------------------------- case forms
class CaseForm(FlaskForm):
    category = SelectField("Category", choices=[(c, c) for c in CATEGORIES])
    priority = SelectField("Priority", choices=[(p, p) for p in PRIORITIES])
    subject = StringField("Subject", validators=[DataRequired(), Length(5, 120)])
    description = TextAreaField("Describe what you need help with",
                                validators=[DataRequired(), Length(20, 4000)])
    consent = BooleanField(
        "I understand that Student Support staff will see this information and that "
        "access is logged.",
        validators=[DataRequired(message="You must acknowledge this to submit a request.")],
    )


class MessageForm(FlaskForm):
    body = TextAreaField("Message", validators=[DataRequired(), Length(2, 2000)])


class StaffMessageForm(FlaskForm):
    body = TextAreaField("Message", validators=[DataRequired(), Length(2, 2000)])
    visibility = SelectField(
        "Visible to",
        choices=[("student", "Student and staff"), ("internal", "Staff only (internal note)")],
    )


class StatusForm(FlaskForm):
    status = SelectField("New status", choices=[(s, s) for s in STATUSES])


class EmptyForm(FlaskForm):
    """Form used to protect simple POST buttons with CSRF"""


# admin forms
class UserCreateForm(FlaskForm):
    full_name = StringField("Full name", validators=[DataRequired(), Length(2, 100),
                                                     _no_control_chars])
    email = StringField("Email", validators=[DataRequired(), Email(), Length(max=254)])
    role = SelectField("Role", choices=[("staff", "Staff"), ("admin", "Administrator")])
    temp_password = PasswordField("Temporary password", validators=[DataRequired(), Length(max=128)])


class RoleForm(FlaskForm):
    role = SelectField("Role", choices=[(r, r.capitalize()) for r in ROLES])


class ResetPasswordForm(FlaskForm):
    temp_password = PasswordField("Temporary password", validators=[DataRequired(), Length(max=128)])


class AssignForm(FlaskForm):
    staff_id = SelectField("Assign to", coerce=int, choices=[])
