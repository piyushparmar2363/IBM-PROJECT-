from flask import Flask, request, render_template_string
from urllib.parse import urlparse
import re

app = Flask(__name__)

HTML = """
<!DOCTYPE html>
<html>
<head>
    <title>Phishing Website Detector</title>
    <style>
        body{
            font-family:Arial;
            background:#f4f4f4;
            padding:20px;
        }
        .container{
            width:60%;
            margin:auto;
            background:white;
            padding:20px;
            border-radius:10px;
            box-shadow:0 0 10px gray;
        }
        input{
            width:80%;
            padding:10px;
        }
        button{
            padding:10px 20px;
            background:green;
            color:white;
            border:none;
        }
        .safe{
            color:green;
        }
        .warning{
            color:orange;
        }
        .danger{
            color:red;
        }
    </style>
</head>
<body>
<div class="container">
<h1>Phishing Website Detector</h1>

<form method="POST">
<input type="text" name="url"
placeholder="Enter Website URL"
required>
<button type="submit">Check</button>
</form>

{% if result %}
<hr>
<h2>Result</h2>
<p><b>URL:</b> {{ url }}</p>

{% if result == "Likely Safe Website" %}
<h3 class="safe">{{ result }}</h3>
{% elif result == "Suspicious Website" %}
<h3 class="warning">{{ result }}</h3>
{% else %}
<h3 class="danger">{{ result }}</h3>
{% endif %}

<p><b>Risk Score:</b> {{ score }}</p>

<h3>Reasons:</h3>
<ul>
{% for reason in reasons %}
<li>{{ reason }}</li>
{% endfor %}
</ul>
{% endif %}

</div>
</body>
</html>
"""

def analyze_url(url):

    score = 0
    reasons = []

    parsed = urlparse(url)
    domain = parsed.netloc

    if len(url) > 75:
        score += 1
        reasons.append("URL length is very long")

    if "@" in url:
        score += 2
        reasons.append("@ symbol detected")

    if "-" in domain:
        score += 1
        reasons.append("Hyphen found in domain")

    if re.search(r'\\d+\\.\\d+\\.\\d+\\.\\d+', url):
        score += 2
        reasons.append("IP address used instead of domain")

    if url.startswith("http://"):
        score += 1
        reasons.append("Website is not using HTTPS")

    if domain.count(".") > 3:
        score += 1
        reasons.append("Too many subdomains")

    suspicious_words = [
        "login",
        "verify",
        "secure",
        "account",
        "update",
        "banking",
        "confirm",
        "signin"
    ]

    for word in suspicious_words:
        if word in url.lower():
            score += 1
            reasons.append(f"Suspicious keyword detected: {word}")

    if score >= 5:
        result = "Potential Phishing Website"
    elif score >= 2:
        result = "Suspicious Website"
    else:
        result = "Likely Safe Website"

    return result, score, reasons

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    score = 0
    reasons = []
    url = ""

    if request.method == "POST":

        url = request.form["url"]

        result, score, reasons = analyze_url(url)

    return render_template_string(
        HTML,
        result=result,
        score=score,
        reasons=reasons,
        url=url
    )

if __name__ == "__main__":
    app.run(debug=True)
