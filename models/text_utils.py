"""Text pre-processing shared by training and prediction.

It lives in its own module so the saved (pickled) model can find
`clean_text` again when it is loaded by the Flask app.
"""
import re

_URL = re.compile(
    r"(https?://\S+|www\.\S+|\b[\w.-]+\.(?:com|in|net|org|xyz|top|info|co|ly|link|click)\b(?:/\S*)?)",
    re.I,
)
_AMOUNT = re.compile(r"(?:rs\.?|inr|₹)\s?[\d,]+(?:\.\d+)?", re.I)
_NUMBER = re.compile(r"\d+")
_NON_WORD = re.compile(r"[^a-z\s]")
_SPACES = re.compile(r"\s+")


def clean_text(text: str) -> str:
    """Lower-case, replace links/amounts/numbers with tokens, strip symbols."""
    text = str(text).lower()
    text = _URL.sub(" urltoken ", text)
    text = _AMOUNT.sub(" amounttoken ", text)
    text = _NUMBER.sub(" numtoken ", text)
    text = _NON_WORD.sub(" ", text)
    return _SPACES.sub(" ", text).strip()
