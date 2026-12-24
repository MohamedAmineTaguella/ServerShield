import re


def supports(version: str) -> bool:
    if not re.fullmatch(r"[0-9]{2}\.(04|10)", version):
        return False
    return version >= "22.04"
