files = {
    "report.txt": {
        "owner": "admin",
        "permissions": {
            "admin": "rw",
            "staff": "r",
        },
        "level": "high",
    },
    "notes.txt": {
        "owner": "staff",
        "permissions": {
            "admin": "rw",
            "staff": "rw",
        },
        "level": "medium",
    },
    "public.txt": {
        "owner": "admin",
        "permissions": {
            "admin": "rw",
            "staff": "r",
        },
        "level": "low",
    },
}

levels = ["low", "medium", "high"]


def check_dac(role, filename, action):
    file = files.get(filename)
    if not file:
        return False
    perms = file["permissions"].get(role, "")
    return action in perms


def check_mac(user_level, file_level):
    return levels.index(user_level) >= levels.index(file_level)


def can_access_file(role, user_level, filename, action):
    if filename not in files:
        return False, "File not found"
    if not check_mac(user_level, files[filename]["level"]):
        return False, "MAC denied: clearance too low"
    if not check_dac(role, filename, action):
        return False, "DAC denied: role lacks permission"
    return True, "OK"
