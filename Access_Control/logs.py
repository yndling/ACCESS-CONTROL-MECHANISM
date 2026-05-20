import logging

logging.basicConfig(filename="access.log", level=logging.INFO)

def log_access(user, action, status):
    logging.info(f"{user} - {action} - {status}")