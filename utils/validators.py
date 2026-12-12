"""Input validation helpers shared by the API routes."""
import re
from datetime import date, datetime

SCAM_TYPES = {
    "phishing": "Phishing message / fake link",
    "digital_arrest": "Digital arrest / fake police or agency call",
    "prize_job_scam": "Lottery, prize, fake job or investment",
    "upi_fraud": "UPI / payment request fraud",
    "other": "Other",
}
CHANNELS = {"sms": "SMS", "call": "Phone call", "whatsapp": "WhatsApp / Telegram",
            "email": "Email", "video_call": "Video call", "website": "Website / social media",
            "other": "Other"}

# Things that must never be stored in a report.
_SENSITIVE = [
    (re.compile(r"\b(?:otp|one[- ]time[- ]password)\b\W{0,12}(?:is|was|:|=)?\W{0,5}\d{4,8}\b", re.I), "an OTP"),
    (re.compile(r"\b(?:password|passcode|pin|cvv)\s*(?:is|was|:|=)\s*\S+", re.I), "a password / PIN / CVV"),
    (re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b(?!\d)"), "a 12-digit number (e.g. Aadhaar)"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "a card number"),
    (re.compile(r"(?<!\d)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\d)"), "a phone number"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "an email address"),
]


def validate_message(text, min_len=10, max_len=5000):
    if not isinstance(text, str):
        raise ValueError("Message must be text.")
    text = text.strip()
    if len(text) < min_len:
        raise ValueError(f"Please enter at least {min_len} characters so the model has something to analyse.")
    if len(text) > max_len:
        raise ValueError(f"Message is too long (maximum {max_len} characters).")
    return text


def find_sensitive(text):
    for rx, label in _SENSITIVE:
        if rx.search(text):
            return label
    return None


def validate_report(data):
    if not isinstance(data, dict):
        raise ValueError("Invalid request.")
    scam_type = str(data.get("scam_type", "")).strip()
    channel = str(data.get("channel", "")).strip()
    desc = str(data.get("description", "")).strip()
    incident = str(data.get("incident_date", "") or "").strip()

    if scam_type not in SCAM_TYPES:
        raise ValueError("Please choose a scam type.")
    if channel not in CHANNELS:
        raise ValueError("Please choose how the scammer contacted you.")
    if len(desc) < 30:
        raise ValueError("Please describe what happened in at least 30 characters.")
    if len(desc) > 1500:
        raise ValueError("Description is too long (maximum 1500 characters).")
    found = find_sensitive(desc)
    if found:
        raise ValueError(f"Your description seems to contain {found}. Please remove it - "
                         "never share passwords, OTPs or personal identifiers here.")
    if incident:
        try:
            d = datetime.strptime(incident, "%Y-%m-%d").date()
        except ValueError:
            raise ValueError("Incident date must be a valid date.")
        if d > date.today():
            raise ValueError("Incident date cannot be in the future.")
    return scam_type, channel, desc, incident or None
