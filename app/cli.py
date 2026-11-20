# provide commands to set up the application
# flask --app run init-db         create the databases
# flask --app run create-admin    make the first administrator

import click

from .db import get_db, init_dbs
from .security import hash_password, now_iso, password_problems


def register_cli(app):
    @app.cli.command("init-db")
    def init_db_command():
        # create both databases and allow the setup to run multiple times safely
        init_dbs()
        click.echo("Databases ready.")

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", prompt="Full name")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    def create_admin(email, name, password):
        # create the first admin account because admins cannot register themselves
        email = email.strip().lower()
        problems = password_problems(password, email, name)
        if problems:
            raise click.ClickException(" ".join(problems))
        db = get_db("users")
        db.execute(
            "INSERT INTO users (full_name, email, role, password_hash, created_at) "
            "VALUES (?,?,?,?,?)",
            (name.strip(), email, "admin", hash_password(password), now_iso()),
        )
        db.commit()
        click.echo(f"Administrator {email} created.")
