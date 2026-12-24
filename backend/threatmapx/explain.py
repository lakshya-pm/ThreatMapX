"""Write the plain-language summary of an incident.

The text is built from templates and facts, not by a language model. Log lines are written by the
attacker, so feeding them to a language model would let an attacker write their own explanation.
"""
from __future__ import annotations

from threatmapx.catalog import CATEGORIES
from threatmapx.detector import Incident


def _duration(seconds: float) -> str:
    if seconds < 90:
        return f"{max(1, round(seconds))} second{'s' if round(seconds) > 1 else ''}"
    if seconds < 5400:
        return f"{round(seconds / 60)} minutes"
    if seconds < 48 * 3600:
        return f"{round(seconds / 3600)} hours"
    return f"{round(seconds / 86400)} days"


def outcome(incident: Incident) -> tuple[str, str]:
    """(short code, sentence) for what the attacker got, as far as a log can tell."""
    if incident.category == "ssh_login_after_guessing":
        return "succeeded", "The login worked."
    if incident.category == "ssh_bruteforce":
        if incident.statuses.get("accepted"):
            return "succeeded", "A later login from this address worked. Check that one first."
        return "failed", "None of these attempts got in."
    if incident.exposed:
        return "succeeded", f"Your server answered with a file for {incident.exposed[0]}, so treat its contents as leaked."
    codes = {int(code): n for code, n in incident.statuses.items()}
    total = sum(codes.values())
    if not total:
        return "unknown", ""
    refused = sum(n for code, n in codes.items() if 400 <= code < 500)
    errors = sum(n for code, n in codes.items() if code >= 500)
    if refused == total:
        return "failed", "Your server refused all of these requests."
    if errors:
        return "unknown", (f"Your server returned an error {errors} time{'s' if errors > 1 else ''}. "
                           "That can mean the attack reached your code, so check the site's error log.")
    return "unknown", ("Your server answered some of these requests normally. A log can't show whether "
                       "the attack worked, only that the page loaded.")


def explain(incident: Incident, country: str | None) -> dict:
    category = CATEGORIES[incident.category]
    span = incident.last_seen - incident.first_seen
    count, place = incident.count, f" ({country})" if country else ""
    unit = "failed login" if incident.category == "ssh_bruteforce" else "request"
    what = f"{count:,} {unit}{'s' if count != 1 else ''}"
    if incident.category == "ssh_login_after_guessing":
        what = "a successful login"
    when = f" over {_duration(span)}" if count > 1 and span >= 1 else ""
    code, sentence = outcome(incident)
    names = ""
    if incident.category == "ssh_bruteforce" and incident.users:
        shown = ", ".join(u or "(empty)" for u in incident.users[:4])
        more = len(incident.users) - 4
        names = f" They tried the user name{'s' if len(incident.users) > 1 else ''} {shown}{f' and {more} more' if more > 0 else ''}."
    return {
        "summary": f"{incident.ip}{place} sent {what}{when}.{names}" if incident.category != "ssh_login_after_guessing"
        else f"{incident.ip}{place} made {what} as {incident.users[-1] if incident.users else 'an unknown user'}.",
        "meaning": category.meaning, "advice": category.advice,
        "outcome": code, "outcome_text": sentence,
    }
