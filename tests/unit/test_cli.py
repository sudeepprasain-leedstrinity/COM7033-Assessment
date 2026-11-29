# provide command-line commands to set up the database and create an admin

from app.db import get_db


def test_init_db_command(app):
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code == 0 and "ready" in result.output


def test_create_admin_command(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["create-admin", "--email", "Boss@Uni.Test", "--name", "Big Boss",
                                 "--password", "a long unusual passphrase"])
    assert result.exit_code == 0
    with app.app_context():
        row = get_db("users").execute("SELECT role, email FROM users").fetchone()
    assert row["role"] == "admin" and row["email"] == "boss@uni.test"   # email is lower-cased


def test_create_admin_rejects_weak_password(app):
    result = app.test_cli_runner().invoke(args=["create-admin", "--email", "a@uni.test", "--name", "A B",
                                                "--password", "short"])
    assert result.exit_code != 0 and "at least 12" in result.output
