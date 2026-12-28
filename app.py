import ipaddress
import socket
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse, unquote
import requests
from flask import Flask, render_template, request, jsonify

app = Flask(__name__)

# Safe canary strings (Without malicious code, only for character reflection and encoding verification, XSS and UI/DOM Takeover) (harmless canary probes)
SAFE_PROFILES = {
    "inline_script": {
        "label": "Basic Inline Scripts (Safe Probe)",
        "canary": 'secInline99<>"\'/',
        "context": "script block / tag reflection",
    },
    "event_handlers": {
        "label": "Event Handlers (Safe Probe)",
        "canary": 'secEvt99="\'',
        "context": "attribute breakout / on* context",
    },
    "attr_bypass": {
        "label": "Attribute & Scheme Bypasses (Safe Probe)",
        "canary": "secScheme99:&#x28;%61",
        "context": "URI scheme / entity decoding check",
    },
    "obfuscation": {
        "label": "Encoding & Obfuscation (Safe Probe)",
        "canary": "secObf99/\\0",
        "context": "tag splitting / control-char normalization",
    },
    "style_takeover": {
        "label": "Style / Layout Takeover (Safe Probe)",
        "canary": "secStyle99{!important}",
        "context": "DOM replacement, overlay & redirect risk check",
    },
    "dom_hijack": {
        "label": "DOM / Content Hijack (Safe Probe)",
        "canary": "secDom99{z-index:9999}",
        "context": "DOM replacement, overlay & redirect risk check",
    },
    "quote_breakout": {
        "label": "Quote & Attribute Escape (Safe Probe)",
        "canary": 'secQuote99\'"=1',
        "context": "attribute quote breakout check",
    },
    "tag_closure": {
        "label": "Tag Closure Context (Safe Probe)",
        "canary": "secClose99</textarea></title>",
        "context": "textarea / title / tag closure check",
    },
    "template_expr": {
        "label": "Template Expression Check (Safe Probe)",
        "canary": "secTpl99{{7*7}}${tgp}",
        "context": "template / interpolation reflection check",
    },
    "comment_escape": {
        "label": "HTML Comment Escape (Safe Probe)",
        "canary": "secComment99<!--tgp-->",
        "context": "HTML comment block boundary check",
    },
}

SECURITY_HEADERS = [
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
    "X-Permitted-Cross-Domain-Policies",
]

def is_safe_public_url(target_url:str) -> tuple[bool, str]:
    """Blocks local, loopback and private IP addresses to prevent SSRF."""
    try:
       parsed = urlparse(target_url)
       if parsed.scheme not in ("http", "https"):
           return False, "Please use only 'http' or 'https' URL."
       if not parsed.hostname:
           return False, "Please give right domain or URL."

       addr_info = socket.getaddrinfo(parsed.hostname, None)
       resolved_ips = {info[4][0].split("%")[0] for info in addr_info if info and info[4]}
       if not resolved_ips:
           return False, "The Domain can not be resolved. Please input accurate URL."

       for ip_str in resolved_ips:
           ip_obj = ipaddress.ip_address(ip_str)
           if (
              ip_obj.is_private
              or ip_obj.is_loopback
              or ip_obj.is_link_local
              or ip_obj.is_reserved
              or ip_obj.is_multicast
              or ip_obj.is_unspecified
           ):
              return False, "Sorry.IP scanning on local or private networks is not permitted for security reasons."

       return True, ""
    except Exception:
        return False, "The Domain can not be resolved. Please input accurate URL."

def parse_post_body(raw_body: str) -> dict[str, list[str]]:
    """The format 'key1=val1&key2=val2' parses data."""
    raw_body = (raw_body or "").strip()
    if not raw_body:
        return {}
    return parse_qs(raw_body, keep_blank_values=True)

def classify_reflection(body: str, profile_key: str, profile_cfg: dict) -> tuple[str, str]:
    """Verifies the reflection and encoding of a safe canary probe within an HTML response."""
    canary = profile_cfg["canary"]
    context_note = profile_cfg["context"]

    if canary in body:
        return (
            "VULNERABLE",
            f"[{context_note}] Reflecting without encoding.",
        )
    if profile_key in body:
       return (
           "ENCODED"
           f"[{context_note}] Reflected but characters are encoded or sanitized.",
       )
    return (
        "NOT_REFLECTED",
        f"[{context_note}] HTML hasn't reflected."
    )

def resolve_profiles(requested_profiles) -> list[tuple[str, dict]]:
    """Verifies the requested profiles; if no results are found, it returns all SAFE_PROFILES."""
    if not isinstance(requested_profiles, list) or not requested_profiles:
        return list(SAFE_PROFILES.items())

    selected = []
    seen = set()
    for key in requested_profiles:
        if isinstance(key, str) and key in SAFE_PROFILES and key not in seen:
            seen.add(key)
            selected.append((key, SAFE_PROFILES[key]))

            return selected or list(SAFE_PROFILES.items())


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan", methods= ["POST"])
def scan_url():
    data = request.get_json(silent=True) or {}
    target_url = (data.get("url") or "").strip()
    method = (data.get("method") or "GET").upper()
    raw_post_data = data.get("post_data") or ""
    authorized = bool(data.get("authorized"))
    active_profiles = resolve_profiles(data.get("profiles"))

    if not authorized:
        return jsonify({"error": "Tick on permission checkbox before starting scanning."}), 400

    if method not in ("GET", "POST"):
        return jsonify({"error": "Only GET or POST method is supported."}), 400

    if not target_url:
        return jsonify({"error": "Please give a target URL."}), 400

    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    is_valid, err_msg = is_safe_public_url(target_url)
    if not is_valid:
        return jsonify({"error": err_msg}), 400

    parsed = urlparse(target_url)
    get_params = parse_qs(parsed.query, keep_blank_values=True)
    post_params = parse_post_body(raw_post_data) if method == "POST" else {}

    if method == "POST" and not post_params and not get_params:
        return jsonify({"error": "Please at least give a form parameter for POST scan. (Example: username=test & comment=hello)."}), 400

    headers_report = {h: "Missing" for h in SECURITY_HEADERS}

    param_results = []
    req_headers = {
        "User-Agent": "The Protector"
    }

    try:
        # 1. Verifying security headers via a baseline request
        base_res = requests.get(target_url, headers=req_headers, timeout=8, allow_redirects=True)
        status_code = base_res.status_code
        resp_headers_lower = {k.lower(): v for k, v in base_res.headers.items()}

        for h_name in headers_report:
            val = resp_headers_lower.get(h_name.lower())
            if val:
                headers_report[h_name] = val

        # 2. GET Query Parameters + Safe Detection Profiles
        for key in get_params:
            for profile_key, profile_cfg in active_profiles:
                test_params = {k: list(v) for k, v in get_params.items()}
                test_params[key] = [profile_cfg["canary"]]
                new_query = urlencode(test_params, doseq=True)
                test_url = urlunparse(parsed.replace(query=new_query))

                res = requests.get(test_url, headers=req_headers, timeout=8, allow_redirects=True)
                status, detail = classify_reflection(res.text, profile_key, profile_cfg)
                param_results.append({
                    "location": "GET (Query)",
                    "parameter": key,
                    "probe": profile_key,
                    "profile_label": profile_cfg["label"],
                    "status": status,
                    "detail": detail,
                })

        # 3. POST Form Parameters + Safe Detection Profiles
        if method == "POST" and post_params:
            for key in post_params:
                for profile_key, profile_cfg in active_profiles:
                    test_form = {k: v[0] if v else "" for k, v in post_params.items()}
                    test_form[key] = profile_cfg["canary"]

                    res = requests.post(
                        target_url, data=test_form, headers=req_headers,
                        timeout=8, allow_redirects=True,
                    )
                    status, detail = classify_reflection(res.text, profile_key, profile_cfg)
                    param_results.append({
                        "location": "POST (Form)",
                        "parameter": key,
                        "probe": profile_key,
                        "profile_label": profile_cfg["label"],
                        "status": status,
                        "detail": detail,
                    })

        # 4. Unique parameters-based Security Score (0 - 100)
        vulnerable_keys = {
            (p["location"], p["parameter"])
            for p in param_results
            if p["status"] == "VULNERABLE"
        }
        missing_headers = sum(1 for v in headers_report.values() if v == "MISSING")

        score = 100
        score -= len(vulnerable_keys) * 30
        score -= missing_headers * 4
        score = max(0, min(100, score))

        return jsonify({
            "target": target_url,
            "method": method,
            "scanned_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "status_code": status_code,
            "security_score": score,
            "profiles_used": [k for k, _ in active_profiles],
            "has_params": bool(param_results),
            "parameters": param_results,
            "headers": headers_report,
        })

    except requests.exceptions.Timeout:
        return jsonify({"error": "It is taking a long time for the response to arrive from the target server (Timeout)."}), 504

    except requests.exceptions.RequestException as exc:
        return jsonify({"error": f"There was an issue sending the request: {str(exc)}"}), 502

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
