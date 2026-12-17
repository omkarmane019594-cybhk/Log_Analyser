import re
import tkinter as tk
from tkinter import filedialog
from collections import Counter
from pathlib import Path
from decimal import Decimal

# Detection thresholds
FAILED_LOGIN_THRESHOLD = 3
TRANSACTION_THRESHOLD = Decimal("10000")

# Regular expressions
FAILED_LOGIN_PATTERN = r"\bFAILED\s+LOGIN\b"
USER_PATTERN = r"\buser(?:name)?\s*[:=]?\s*([\w.-]+)"
IP_PATTERN = r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
AMOUNT_PATTERN = r"\bAMOUNT\s*:\s*([\d,]+(?:\.\d+)?)"

KEYWORDS = ["ERROR", "WARNING", "UNAUTHORIZED"]


# Browse and select log files
def browse_log_files():
    root = tk.Tk()
    root.withdraw()

    try:
        files = filedialog.askopenfilenames(
            title="Select Log Files for Analysis",
            filetypes=[
                ("Log Files", "*.log"),
                ("Text Files", "*.txt"),
                ("All Files", "*.*")
            ]
        )
        return list(files)
    finally:
        root.destroy()


def analyze_logs():
    log_files = browse_log_files()

    if not log_files:
        print("No files selected. Analysis cancelled.")
        return

    # Choose where to save the report
    root = tk.Tk()
    root.withdraw()

    try:
        report_path = filedialog.asksaveasfilename(
            title="Save Fraud Report",
            defaultextension=".log",
            initialfile="fraud_report.log",
            filetypes=[
                ("Log Files", "*.log"),
                ("Text Files", "*.txt")
            ]
        )
    finally:
        root.destroy()

    if not report_path:
        print("No report location selected. Analysis cancelled.")
        return

    # Prevent overwriting a selected input file
    if Path(report_path).resolve() in {
        Path(f).resolve() for f in log_files
    }:
        print("Error: Report cannot overwrite an input log file.")
        return

    failed_logins = Counter()
    ip_activity = Counter()

    failed_login_count = 0
    warning_count = 0
    transaction_count = 0
    suspicious_transaction_count = 0
    suspicious_count = 0

    print("\nCybersecurity Log Analyzer")
    print("Analyzing selected files...\n")

    try:
        with open(report_path, "w", encoding="utf-8") as report:

            for filename in log_files:
                print(f"Processing: {filename}")

                try:
                    with open(
                        filename,
                        "r",
                        encoding="utf-8",
                        errors="replace"
                    ) as file:

                        for line in file:
                            line = line.strip()

                            if not line:
                                continue

                            upper_line = line.upper()
                            reasons = []

                            # Extract IP address
                            ip_match = re.search(IP_PATTERN, line)
                            ip = (
                                ip_match.group()
                                if ip_match else "Unknown"
                            )
                            ip_activity[ip] += 1

                            # Detect failed logins
                            if re.search(FAILED_LOGIN_PATTERN, line,
                                         re.IGNORECASE):
                                failed_login_count += 1

                                user_match = re.search(
                                    USER_PATTERN,
                                    line,
                                    re.IGNORECASE
                                )
                                user = (
                                    user_match.group(1)
                                    if user_match else "Unknown"
                                )

                                failed_logins[user] += 1
                                reasons.append("FAILED_LOGIN")

                            # Count warnings
                            if "WARNING" in upper_line:
                                warning_count += 1

                            # Detect transactions
                            amount_match = re.search(
                                AMOUNT_PATTERN,
                                line,
                                re.IGNORECASE
                            )

                            if amount_match:
                                transaction_count += 1

                                amount = Decimal(
                                    amount_match.group(1).replace(",", "")
                                )

                                if amount > TRANSACTION_THRESHOLD:
                                    suspicious_transaction_count += 1
                                    reasons.append(
                                        f"LARGE_TRANSACTION: {amount}"
                                    )

                            # Detect suspicious keywords
                            for keyword in KEYWORDS:
                                if keyword in upper_line:
                                    reasons.append(keyword)

                            # Write suspicious entry
                            if reasons:
                                suspicious_count += 1

                                entry = (
                                    f"[{Path(filename).name}] "
                                    f"[{', '.join(reasons)}] {line}"
                                )

                                print(entry)
                                report.write(entry + "\n")

                except OSError as error:
                    print(f"Could not read {filename}: {error}")

            # Generate summary
            summary = [
                "\n========== SECURITY SUMMARY ==========",
                f"Failed Login Attempts: {failed_login_count}",
                f"Warnings: {warning_count}",
                f"Transactions Found: {transaction_count}",
                f"Suspicious Transactions: "
                f"{suspicious_transaction_count}",
                f"Suspicious Log Entries: {suspicious_count}",
                "\nFailed Logins by User:"
            ]

            for user, count in failed_logins.items():
                summary.append(f"{user}: {count}")

            summary.append("\nIP Activity:")

            for ip, count in ip_activity.items():
                summary.append(f"{ip}: {count} log entries")

            summary.append("\nPossible Brute-Force Attacks:")

            brute_found = False

            for user, count in failed_logins.items():
                if count >= FAILED_LOGIN_THRESHOLD:
                    summary.append(
                        f"User '{user}' has {count} failed attempts!"
                    )
                    brute_found = True

            if not brute_found:
                summary.append("No brute-force attack detected.")

            summary_text = "\n".join(summary)

            print(summary_text)
            report.write(summary_text + "\n")

        print(f"\nReport saved to: {report_path}")

    except OSError as error:
        print(f"Error creating report: {error}")


if __name__ == "__main__":

    analyze_logs() 