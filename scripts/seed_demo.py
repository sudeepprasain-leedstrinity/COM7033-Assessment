# create demo accounts and sample cases for testing and marking
# run with: python scripts/seed_demo.py
# these passwords are only for local demos and must never be used on a live system
# the credentials are public in the repository

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import cases as case_service  
from app import create_app  
from app.db import get_db  
from app.db import get_cases  
from app.security import hash_password, now_iso  

DEMO_PASSWORD = "Demo-passphrase-2026!"
USERS = [
    ("admin@demo.local", "Sudeep Admin", "admin", None, None),
    ("emily@demo.local", "Emily Staff", "staff", None, None),
    ("sudeep@demo.local", "Sudeep Student", "student", "S1000001", "BSc Computer Science"),
]
CASES = [
    ("sudeep@demo.local", "Wellbeing", "Urgent", "Struggling with stress before exams",
     "I have been feeling very anxious and cannot sleep before my exams next week."),
    ("sudeep@demo.local", "Financial", "Normal", "Question about hardship fund",
     "My part-time job ended and I need to understand whether I can apply for the hardship fund."),
    
]


def seed(app):
   # create demo accounts and cases in an existing app
   # also used by run.py when demo mode is enabled
    with app.app_context():
        db = get_db("users")
        for email, name, role, sid, course in USERS:
            if db.execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
                continue
            db.execute(
                "INSERT INTO users (student_id, full_name, email, course, role, password_hash, "
                "created_at) VALUES (?,?,?,?,?,?,?)",
                (sid, name, email, course, role, hash_password(DEMO_PASSWORD), now_iso()))
        db.commit()
        if get_cases().count_documents({}) == 0:
            for email, cat, pri, subj, desc in CASES:
                user = db.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
                case_service.create_case(user, cat, pri, subj, desc)
    print(f"Demo data ready. All demo accounts use the password: {DEMO_PASSWORD}")


def main():
    seed(create_app())


if __name__ == "__main__":
    main()
