import datetime

LOG_FILE = "waf.log"

def log_blocked(attacker_ip, rule, payload):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = (
        f"[{timestamp}] "
        f"IP: {attacker_ip} | "
        f"Rule: {rule} | "
        f"Payload: {payload}\n"
    )
    print(f"[LOG] {log_entry.strip()}")
    with open(LOG_FILE, "a") as f:
        f.write(log_entry)