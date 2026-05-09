# app.py
# Website Security Checker with:
# 1. Blacklist / Phishing Detection
# 2. IP Geolocation
# Run: python app.py

import requests
import socket
from urllib.parse import urlparse

# ==============================
# ADD YOUR API KEYS HERE
# ==============================
GOOGLE_API_KEY = "YOUR_GOOGLE_SAFE_BROWSING_API_KEY"
VIRUSTOTAL_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

# ==============================
# GET DOMAIN FROM URL
# ==============================
def get_domain(url):
    parsed = urlparse(url)
    if not parsed.scheme:
        url = "http://" + url
        parsed = urlparse(url)
    return parsed.netloc

# ==============================
# GOOGLE SAFE BROWSING CHECK
# ==============================
def check_google_safe_browsing(url):
    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={GOOGLE_API_KEY}"

    payload = {
        "client": {
            "clientId": "security-checker",
            "clientVersion": "1.0"
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE"
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }

    try:
        response = requests.post(endpoint, json=payload)
        data = response.json()

        if "matches" in data:
            return "⚠ Dangerous / Phishing Detected"
        else:
            return "✅ Clean"
    except:
        return "Error checking Google Safe Browsing"

# ==============================
# VIRUSTOTAL CHECK
# ==============================
def check_virustotal(url):
    headers = {
        "x-apikey": VIRUSTOTAL_API_KEY
    }

    try:
        import base64
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")

        response = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers
        )

        data = response.json()

        stats = data["data"]["attributes"]["last_analysis_stats"]

        malicious = stats["malicious"]
        suspicious = stats["suspicious"]

        if malicious > 0:
            return f"⚠ Malicious ({malicious} engines detected)"
        elif suspicious > 0:
            return f"⚠ Suspicious ({suspicious} engines detected)"
        else:
            return "✅ Clean"

    except:
        return "Error checking VirusTotal"

# ==============================
# IP GEOLOCATION
# ==============================
def get_ip_info(domain):
    try:
        ip = socket.gethostbyname(domain)

        response = requests.get(f"http://ip-api.com/json/{ip}")
        data = response.json()

        return {
            "IP": ip,
            "Country": data.get("country"),
            "City": data.get("city"),
            "ISP": data.get("isp"),
            "Hosting": data.get("org")
        }

    except:
        return None

# ==============================
# MAIN PROGRAM
# ==============================
def main():
    print("=================================")
    print(" WEBSITE SECURITY CHECKER TOOL")
    print("=================================")

    url = input("Enter Website URL: ")

    domain = get_domain(url)

    print("\n🔍 Checking Google Safe Browsing...")
    print(check_google_safe_browsing(url))

    print("\n🔍 Checking VirusTotal...")
    print(check_virustotal(url))

    print("\n📍 Getting Server Location...")
    info = get_ip_info(domain)

    if info:
        for key, value in info.items():
            print(f"{key}: {value}")
    else:
        print("Unable to fetch IP info.")

# ==============================
if __name__ == "__main__":
    main()