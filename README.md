# Student Support System

**Submitted by:** Sudeep Prasain (2610498)

**Submitted to:** Emily Ludlam-Brown

**Module:** COM7033 Secure Software Development

---

## 1. Overview

The Student Support System is a web application made for a university student support service. Its purpose is to give students a safe and organised way to ask for help when they need it, whether it is about their studies, money, health, disability or accommodation.

Before this kind of system, requests can easily be lost in emails or forgotten. This project aims to solve that problem by keeping every request in one place, so the support team can answer students properly and nothing is missed.

Students can send a request at any time, follow how it is going and reply to the support team in the same place. The support team can see which requests are new, take a case, reply to the student and keep private notes. Administrators can look after the accounts and keep an eye on the whole service.

Every important action is recorded, so it is always clear what happened and who did it. Each person can only see what they need, and the private details of a case are kept safe.

## 2. Installation

Before starting, make sure Python 3.12 or newer is installed properly.

1. Download the zip file, unzip it and open a terminal in the project folder.

2. Create and activate a virtual environment.

   ```
   python -m venv .venv
   .venv\Scripts\activate
   ```
   On Mac or Linux, use `source .venv/bin/activate` for the second line.

3. Install the requirements.

   ```
   pip install -r requirements.txt
   ```

4. Copy `.env.example` to `.env`. It works as it is with a local MongoDB.

   ```
   copy .env.example .env
   ```
   On Mac or Linux, use `cp .env.example .env`.

5. Create the databases and the first administrator account.

   ```
   flask --app run init-db
   flask --app run create-admin
   ```

6. Optionally, add ready-made demo accounts and cases. All of them use the password `Demo-passphrase-2026!`

   ```
   python scripts/seed_demo.py
   ```
   The demo accounts are:

   - Admin: `admin@demo.local`
   - Staff: `emily@demo.local`
   - Student: `sudeep@demo.local`

7. Start the application and open http://127.0.0.1:5000

   ```
   python run.py
   ```

## 3. Testing

To run all the tests:

```
pytest
```

To run one group of tests:

```
pytest tests/unit
pytest tests/integration
pytest tests/e2e
```

## 4. Security Features

The application holds personal and sometimes very private information, so security was part of every step.

### Passwords and sign-in
- Passwords are never stored as they are. They are hashed with Argon2id.
- Passwords must be at least 12 characters, and common or easily guessed passwords are refused.
- After five wrong attempts, an account is locked for 15 minutes.
- Sign-in, registration and password reset are rate limited.
- The error message is the same whether or not an email address exists, so it cannot be used to find out who has an account.
- Forgot-password links are random, work only once and expire after 30 minutes. Only a hash of each link is stored.

### Sessions
- Sessions use secure cookies, and a fresh session is created at every sign-in.
- Users are signed out automatically after 30 minutes of inactivity.
- Changing a password, deactivating an account or changing a role signs that person out everywhere.

### Forms and input
- Every form has a CSRF token, and every action that changes something is a POST request.
- All input is checked again on the server.
- Database queries use placeholders or checked values, so nothing a user types can become part of a query.
- Pages escape everything they show.
- A strict content security policy and the usual safety headers are switched on.
- Signed-in pages are not cached by the browser.

### Access control
- Access is decided by both role and case.
- A student only ever sees their own requests.
- Staff only see new requests and the ones they have taken, and they can only change a case they own.
- Opening a case that is not yours returns a "not found" page, so you cannot tell that it exists.
- Administrators can see the category and status of a case, but never what was written in it.

### Protection of case data
- The subject, description and every message of a case are encrypted before they are saved.
- Internal staff notes are removed before a case is sent to a student.
- Cases are archived instead of deleted.

### Audit log
- Sign-ins, case views, status changes, assignments and account changes are all recorded.
- The log can only be added to, and each entry is linked to the one before it.
- An administrator can check at any time that nothing has been changed.
- The log never stores what a student wrote.

### Secret keys
- Secret keys are not in the code. They come from the `.env` file, or are created on first run and kept in the `instance` folder.
- The `instance` folder is never uploaded to GitHub.

## 5. Databases

The application uses two databases.

SQLite keeps the user accounts, the password reset links and the audit log. It is a single file, `instance/users.db`, and it is created when `init-db` is run.

MongoDB keeps the support cases. Every case is one document with the whole conversation inside it. The database is called `student_support` and the collection is `cases`.

## 6. Diagrams

### 6.1 Database diagram

The first three tables live in SQLite. The support case is a MongoDB document, and its messages are stored inside it.

```mermaid
erDiagram
    USERS ||--o{ PASSWORD_RESETS : "asks for"
    USERS ||--o{ AUDIT_LOG : "performs"
    USERS ||--o{ SUPPORT_CASE : "submits"
    USERS ||--o{ SUPPORT_CASE : "owns"
    SUPPORT_CASE ||--o{ MESSAGE : "contains"

    USERS {
        int id PK
        string student_id UK
        string full_name
        string email UK
        string course
        string role "student, staff or admin"
        string password_hash
        int is_active
        int failed_logins
        string locked_until
        int must_change_password
        string created_at
        string last_login_at
    }

    PASSWORD_RESETS {
        int id PK
        int user_id FK
        string token_hash UK
        string created_at
        string expires_at
        string used_at
    }

    AUDIT_LOG {
        int id PK
        string ts
        int actor_id
        string actor_role
        string action
        string target_type
        string target_id
        string outcome
        string ip
        string prev_hash
        string entry_hash
    }

    SUPPORT_CASE {
        string reference UK "SSR-XXXXXXXX"
        int student_user_id FK
        string student_name
        string course
        string category
        string priority "Normal or Urgent"
        string status "New, In Progress, Awaiting Student, Closed"
        bytes subject_enc
        bytes description_enc
        int assigned_staff_id FK
        bool is_archived
        string submitted_at
        string updated_at
    }

    MESSAGE {
        int author_user_id
        string author_name
        string author_role
        string visibility "student or internal"
        bytes body_enc
        string created_at
    }
```

### 6.2 How the whole system works

```mermaid
flowchart TD
    A([Visitor]) --> B[Register or sign in]
    B --> C{Which role?}
    C -->|Student| D["Student area<br/>send a request, follow it,<br/>reply, edit or withdraw"]
    C -->|Support staff| E["Staff area<br/>queue, take a case,<br/>reply, change status"]
    C -->|Administrator| F["Admin area<br/>cases, users, audit log"]
    D -->|sends a request| G[("Case stored in MongoDB")]
    G -->|shows up in the queue| E
    E -->|replies and status updates| D
    F -->|assign or archive| G
    B -.-> H[("Accounts and audit log in SQLite")]
```

### 6.3 What a staff member does with a case

```mermaid
flowchart TD
    A([Staff member signs in]) --> B["Case queue<br/>new cases and my own cases"]
    B --> C[Open a case]
    C --> D{Does anyone own it yet?}
    D -->|No| E[Take the case]
    D -->|Yes, I do| G
    E --> F["The case moves to In Progress<br/>and the student is told"]
    F --> G[Work on the case]
    G --> H["Reply to the student<br/>or add an internal note"]
    H --> G
    G --> I[Change the status]
    G --> K[Hand the case back to the queue]
    K --> B
    I --> L{Which status?}
    L -->|Awaiting Student| M["Wait for the student to reply"]
    M --> G
    L -->|Closed| N([Case is closed])
```

## 7. Folder Layout

```
app/            the application: pages, case rules and database code
  templates/    the HTML pages
  static/       the stylesheet, a small script and the icon
tests/          unit, integration and end-to-end tests
scripts/        the demo data script
run.py          starts the application
requirements.txt
```

## 8. Version Control

The work was done on separate branches, one for each part of the system:

- `main` has the project setup and the shared base: settings, the database connections, the security helpers and the application itself.
- `auth` has registration, sign-in, change password, forgot and reset password, and the page layout.
- `case-management` has everything about cases: the case rules, the student pages (my requests, new request, the conversation) and the staff pages (queue, taking a case, status changes, notes).
- `admin` has the admin overview, assigning and archiving cases, managing users and the audit log page.

## 9. Use of AI

I used Claude and ChatGPT as support tools while working on this project. I used them for:

- brainstorming ideas for the system;
- design ideas for the pages and layout;
- bug fixing, to understand errors and find their causes;
- writing code comments;
- creating the diagrams in this document;
- ideas for testing;
- ideas for security;
- learning how to write and understand code.

All of the work in this project is my own. The AI tools only supported me, and I take full responsibility for what I have submitted.