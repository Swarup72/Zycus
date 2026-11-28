"""Optional setup script to initialize the SQLite database and verify config loading."""
from __future__ import annotations

import argparse

from app import load_categories_config, load_directory_data, load_kb_articles
from app.db import get_db_path, init_db
from app.pipeline import process_chat


def main() -> None:
    parser = argparse.ArgumentParser(description="Initialize IT Helpdesk AI database.")
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Insert 2 sample conversations into the database for dashboard preview.",
    )
    args = parser.parse_args()

    init_db()
    categories = load_categories_config().get("categories", [])
    kb = load_kb_articles()
    users = load_directory_data().get("users", {})
    print(f"Database initialized at: {get_db_path()}")
    print(f"Loaded {len(users)} users, {len(kb)} KB articles, {len(categories)} categories.")

    if args.demo:
        process_chat(user_id="amit.s", message="VPN disconnects every 10 min on my MacBook")
        process_chat(user_id="divya.n", message="Coffee spilled on my laptop and screen is flickering")
        print("Inserted 2 demo conversations.")


if __name__ == "__main__":
    main()
