"""What each kind of attack means, in words a site owner can use, and how serious it is by default."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Category:
    label: str
    group: str  # injection | probing | password | flood: sets the colour on the map
    mitre_id: str
    mitre_name: str
    meaning: str
    advice: str
    auto_block: bool = True  # may the automatic policy block for this category at all?


CATEGORIES: dict[str, Category] = {
    "sqli": Category(
        "SQL injection", "injection", "T1190", "Exploit Public-Facing Application",
        "They put database commands into a web address, hoping your site would pass them to its database. "
        "If that works, they can read or change everything stored there.",
        "Make sure every database query uses parameters instead of joining text, and update your CMS and plugins."),
    "xss": Category(
        "Cross-site scripting", "injection", "T1190", "Exploit Public-Facing Application",
        "They tried to get your site to show their JavaScript to other visitors, which can steal logins.",
        "Escape user input when you print it, and add a Content-Security-Policy header."),
    "path_traversal": Category(
        "Reading private files", "injection", "T1190", "Exploit Public-Facing Application",
        "They used paths like ../../ to reach files outside your website, such as the system's user list.",
        "Never build file paths from user input. Check that the web server user can read only what it needs."),
    "command_injection": Category(
        "Running commands", "injection", "T1190", "Exploit Public-Facing Application",
        "They tried to make your server run a command of theirs. If that works, they control the server.",
        "Update the software named in the request. If a request succeeded, look for new files, users and cron jobs."),
    "known_exploit": Category(
        "Known exploit", "injection", "T1190", "Exploit Public-Facing Application",
        "They requested an address that belongs to a publicly known vulnerability. Bots send these to every "
        "server on the internet, whether or not it runs that software.",
        "If you run that software, update it today. If you don't, this one did no harm."),
    "suspicious_request": Category(
        "Unusual request", "injection", "T1190", "Exploit Public-Facing Application",
        "No rule matched, but the text in this request looks like an attack to the statistical model. "
        "This is a hint to look at and is wrong more often than a rule.",
        "Read the request below. If it is normal for your site, mark it as a false alarm.", auto_block=False),
    "sensitive_file": Category(
        "Looking for secrets", "probing", "T1595.003", "Active Scanning: Wordlist Scanning",
        "They asked for files that often hold passwords and keys, such as .env, .git or database backups.",
        "Keep these files outside the web folder. If one was served, change every password and key in it."),
    "recon": Category(
        "Looking for admin pages", "probing", "T1595.003", "Active Scanning: Wordlist Scanning",
        "They looked for login and admin pages. This usually comes before password guessing.",
        "Limit admin pages to your own address or put them behind a second login.", auto_block=False),
    "scanner": Category(
        "Vulnerability scanner", "probing", "T1595.002", "Active Scanning: Vulnerability Scanning",
        "A tool that searches websites for weaknesses introduced itself by name.",
        "If you or your hosting company did not start this scan, block the address."),
    "content_scan": Category(
        "Guessing addresses", "probing", "T1595.003", "Active Scanning: Wordlist Scanning",
        "They requested many pages that don't exist. Tools do this to find forgotten files and folders.",
        "Remove old files and test pages from the web folder."),
    "web_bruteforce": Category(
        "Website password guessing", "password", "T1110.001", "Brute Force: Password Guessing",
        "They sent many login attempts to your site in a short time.",
        "Limit login attempts and turn on two-step login for admin accounts."),
    "ssh_bruteforce": Category(
        "SSH password guessing", "password", "T1110.001", "Brute Force: Password Guessing",
        "They tried many passwords against your server's SSH login.",
        "Turn off password login (PasswordAuthentication no) and use SSH keys."),
    "ssh_login_after_guessing": Category(
        "SSH login after password guessing", "password", "T1078", "Valid Accounts",
        "Someone logged in to your server after failing many times from the same address. "
        "Either a person you know mistyped a password, or an attacker guessed it.",
        "Ask whoever owns the account. If it wasn't them, change the password, end their session and check "
        "~/.ssh/authorized_keys, cron jobs and new users.", auto_block=False),
    "http_flood": Category(
        "Request flood", "flood", "T1499.002", "Endpoint Denial of Service: Service Exhaustion Flood",
        "One address sent far more requests than a person could, which can make the site slow or unreachable.",
        "Block the address. If many addresses do this at once, put the site behind a service such as Cloudflare."),
}


def level(severity: int) -> str:
    return "critical" if severity >= 85 else "high" if severity >= 60 else "medium" if severity >= 35 else "low"
