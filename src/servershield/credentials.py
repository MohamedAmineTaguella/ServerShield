"""Create the optional delivery credential on a controlling terminal."""
import getpass
import json
import subprocess
import sys
import warnings
from typing import Any


def main() -> None:
    if sys.platform != "linux" or not sys.stdin.isatty():
        raise SystemExit("Run in a Linux terminal")
    warnings.simplefilter("error", getpass.GetPassWarning)
    config: dict[str, Any] = {"label": input("Server label shared with recipients: ").strip()}
    if input("Enable email via SMTP over TLS on port 465? [y/N] ").lower() == "y":
        config["email"] = {"host": input("SMTP hostname: ").strip(),
                           "sender": input("Sender email: ").strip(),
                           "recipient": input("Recipient email: ").strip(),
                           "username": input("Username: ").strip(),
                           "password": getpass.getpass("SMTP password: ")}
    if input("Enable Telegram? [y/N] ").lower() == "y":
        config["telegram"] = {"token": getpass.getpass("Bot token: "),
                              "chat_id": input("Chat ID: ").strip()}
    if len(config) == 1 or not config["label"]:
        raise SystemExit("A label and at least one channel are required")
    minimum = input("Minimum level (Low/Medium/High/Critical) [Critical]: ") or "Critical"
    if minimum not in ("Low", "Medium", "High", "Critical"):
        raise SystemExit("Unknown severity")
    config["minimum"] = minimum
    hours = [int(input(f"Quiet hours {edge} (server hour 0–23) [0]: ") or 0)
             for edge in ("start", "end")]
    if not all(0 <= h < 24 for h in hours):
        raise SystemExit("Hours must be between 0 and 23")
    config["quiet_hours"] = hours
    if input("Save encrypted delivery settings on this host? [y/N] ").lower() != "y":
        return
    subprocess.run(["/usr/bin/systemd-creds", "encrypt", "--name=delivery", "-",
                    "/etc/credstore.encrypted/servershield-delivery"],
                   input=json.dumps(config).encode(), check=True)


if __name__ == "__main__":
    main()
