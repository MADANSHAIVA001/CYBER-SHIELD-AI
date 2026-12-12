"""Quick end-to-end check:  python tests_smoke.py"""
from app import app

c = app.test_client()
for path in ["/", "/phishing-detector", "/url-checker", "/digital-arrest", "/ai-scam-detection", "/quiz", "/report", "/nope"]:
    print(path, c.get(path).status_code)
j = lambda url, body: c.post(url, json=body)
r = j("/api/analyze-message", {"message": "Your account is blocked, click http://x.xyz and share OTP now"}); print(r.status_code, r.json["verdict"])
print(j("/api/analyze-message", {"message": "hi"}).json)
r = j("/api/analyze-url", {"url": "http://sbi-login.verify-now.top/kyc"}); print(r.status_code, r.json["label"], r.json["risk_score"])
print(j("/api/analyze-url", {"url": "ftp://x.com"}).json)
r = j("/api/quiz/submit", {"answers": {str(i): 1 for i in range(1, 11)}}); print(r.json["score"], "/", r.json["total"])
print(j("/api/report", {"scam_type": "phishing", "channel": "sms", "description": "They said my otp is 123456 please"}).json)
r = j("/api/report", {"scam_type": "digital_arrest", "channel": "video_call", "description": "A man in uniform on video call said I was under digital arrest and asked me to transfer money."}); print(r.status_code, r.json)
print(c.get("/api/report/stats").json)
print(c.post("/api/analyze-message", data="x").status_code)
