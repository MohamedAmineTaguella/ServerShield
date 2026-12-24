import re


def supports(version: str) -> bool:
    return bool(re.fullmatch(r"[1-9][0-9]{0,2}(?:\.[0-9]{1,3})?", version)) and (
        int(version.split(".")[0]) >= 12
    )
