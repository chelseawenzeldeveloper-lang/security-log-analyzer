import argparse
import re
from collections import defaultdict

FAILED_RE = re.compile(r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SUCCESS_RE = re.compile(r"Accepted password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)")

def analyze(path, threshold=3):
    failed_counts = defaultdict(int)
    alerts = []
    with open(path, "r", encoding="utf-8") as file:
        for line_no, line in enumerate(file, start=1):
            failed = FAILED_RE.search(line)
            success = SUCCESS_RE.search(line)
            if failed:
                ip = failed.group("ip")
                failed_counts[ip] += 1
                if failed_counts[ip] == threshold:
                    alerts.append((line_no, "Brute force pattern", ip, f"{threshold}+ failed login attempts"))
            if success:
                ip = success.group("ip")
                if failed_counts[ip] >= threshold:
                    alerts.append((line_no, "Possible compromise", ip, "Successful login after repeated failures"))
    return alerts

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Analyze auth logs for suspicious login patterns.")
    parser.add_argument("logfile")
    args = parser.parse_args()
    alerts = analyze(args.logfile)
    if not alerts:
        print("No suspicious login activity detected.")
    for line_no, title, ip, detail in alerts:
        print(f"[ALERT] {title}\n  IP: {ip}\n  Line: {line_no}\n  Detail: {detail}\n")
