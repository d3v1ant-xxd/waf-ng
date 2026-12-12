"""Reset the owner login. Usage: python reset_admin.py <username> <new-password>"""
import asyncio
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from motor.motor_asyncio import AsyncIOMotorClient

from auth import hash_pw

load_dotenv(Path(__file__).parent / ".env")


async def main(username: str, password: str) -> None:
    db = AsyncIOMotorClient(os.environ["MONGO_URL"])[os.environ["DB_NAME"]]
    old = await db.users.find_one({}, sort=[("token_version", -1)]) or {}
    await db.users.delete_many({})
    # bump past any previous version so stolen old session cookies stay invalid
    await db.users.insert_one({"username": username.lower(), "password_hash": hash_pw(password), "token_version": old.get("token_version", 0) + 1})
    await db.login_attempts.delete_many({})
    print(f"Owner reset: {username.lower()} (all sessions signed out)")


if __name__ == "__main__":
    if len(sys.argv) != 3 or len(sys.argv[2]) < 10:
        sys.exit("usage: python reset_admin.py <username> <new-password (10+ chars)>")
    asyncio.run(main(sys.argv[1], sys.argv[2]))
