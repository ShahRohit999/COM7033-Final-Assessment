"""Entry point. Development: `python run.py`. Production: `gunicorn run:app` behind a TLS-terminating proxy."""
from app import create_app
from app import users_repo
from app.cli import print_demo_accounts, seed_demo_data

app = create_app()

if __name__ == "__main__":
    if app.config["DEMO_MODE"]:
        # First run in development: make sure every role can sign in (student, staff, admin).
        with app.app_context():
            if not users_repo.any_admin():
                seed_demo_data()
                print("First run: demo data created.")
            print_demo_accounts()
    print("Case storage:", app.extensions["case_store"].label)
    app.run(host="127.0.0.1", port=5000, debug=False)  # never enable debug on a system holding real data
