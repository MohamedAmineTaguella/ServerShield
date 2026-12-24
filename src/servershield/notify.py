"""Optional off-host alerts. The monitor never receives the delivery secrets."""
import hashlib
import http.client
import json
import os
import re
import smtplib
import sqlite3
import ssl
import sys
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

from .client import local
from .detection import LEVELS


def deliver(channel: str, config: dict[str, Any], text: str) -> None:
    context = ssl.create_default_context()
    if channel == "telegram":
        token = config["token"]
        if not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
            raise ValueError("Invalid bot token")
        conn = http.client.HTTPSConnection("api.telegram.org", timeout=8, context=context)
        try:
            body = json.dumps({"chat_id": config["chat_id"], "text": text})
            conn.request("POST", f"/bot{token}/sendMessage", body, {"Content-Type": "application/json"})
            response = conn.getresponse()
            if response.status != 200 or json.loads(response.read(16384)).get("ok") is not True:
                raise OSError("Notification refused")
        finally:
            conn.close()
    elif channel == "email":
        msg = EmailMessage()
        msg["Subject"] = "ServerShield security alert"
        msg["From"], msg["To"] = config["sender"], config["recipient"]
        msg.set_content(text)
        with smtplib.SMTP_SSL(config["host"], 465, timeout=8, context=context) as smtp:
            smtp.login(config["username"], config["password"])
            smtp.send_message(msg)
    else:
        raise ValueError("Unknown channel")


def process(db: sqlite3.Connection, config: dict[str, Any], rows: list[dict[str, Any]],
            now: int) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS deliveries(
        event TEXT, channel TEXT, recorded INT, retry INT, sent INT, text TEXT,
        PRIMARY KEY(event,channel))""")
    db.execute("DELETE FROM deliveries WHERE recorded < ?", (now-86400*7,))
    start, end = config.get("quiet_hours", [0, 0])
    hour = time.localtime(now).tm_hour
    quiet = start <= hour < end if start <= end else hour >= start or hour < end
    minimum = LEVELS.index(config.get("minimum", "Critical"))
    for row in rows:
        level = row["level"]
        if LEVELS.index(level) < minimum or not 0 <= now - row["last"] < 600:
            continue
        key = json.dumps([row["ip"], row["service"], row["first"], level])
        event = hashlib.sha256(key.encode()).hexdigest()
        message = f"{level} security event on {config['label']}. Review ServerShield."
        for channel in ("email", "telegram"):
            if channel in config:
                db.execute("INSERT OR IGNORE INTO deliveries VALUES(?,?,?,?,0,?)",
                           (event, channel, now, now, message))
    pending = db.execute("SELECT event,channel,text FROM deliveries "
                         "WHERE sent=0 AND retry<=? ORDER BY recorded LIMIT 20", (now,)).fetchall()
    for event, channel, message in pending:
        if channel not in config or (quiet and not message.startswith("Critical ")):
            continue
        db.execute("UPDATE deliveries SET retry=? WHERE event=? AND channel=?",
                   (now+300, event, channel))
        try:
            deliver(channel, config[channel], message)
        except Exception:
            print(f"{channel} delivery failed. Check credentials and connectivity.", file=sys.stderr)
        else:
            db.execute("UPDATE deliveries SET sent=1 WHERE event=? AND channel=?", (event, channel))


def main() -> None:
    if sys.platform != "linux" or os.geteuid() == 0:
        raise SystemExit("Use the unprivileged notification service")
    credentials = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "delivery"
    config = json.loads(credentials.read_text("utf8"))
    if not set(config).intersection({"email", "telegram"}):
        raise SystemExit("No delivery channel configured")
    db = sqlite3.connect("/var/lib/servershield-notify/state.db", autocommit=True)
    try:
        while True:
            try:
                rows = local()["incidents"]
            except (OSError, ValueError):
                rows = []
                print("Cannot read the local monitor.", file=sys.stderr)
            process(db, config, rows, int(time.time()))
            time.sleep(5)
    finally:
        db.close()


if __name__ == "__main__":
    main()
