import re
import math
from urllib.parse import urlparse, urlunparse
from collections import Counter
import tldextract
import idna



SUSPICIOUS = {
    "login", "secure", "account", "update", "verify",
    "confirm", "bank", "password", "signin", "security"
}

# Known legitimate brands (include sld names only)
LEGIT_BRANDS = {
    "google", "youtube", "amazon", "paypal", "microsoft",
    "facebook", "apple", "wikipedia", "instagram", "linkedin",
    "github", "stackoverflow", "reddit", "netflix", "bbc",
    "cnn", "quora", "nytimes", "whatsapp", "zoom",
    "flipkart", "spotify", "adobe", "office", "salesforce"
}

def normalize_url(url):
    """Ensure URL has a scheme and IDNA-normalized host."""
    url = str(url).strip()
    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', url):
        url = "http://" + url
    try:
        parsed = urlparse(url)
        netloc = parsed.netloc
        if "@" in netloc:
            netloc = netloc.split("@")[-1]
        if ":" in netloc:
            host, port = netloc.split(":", 1)
            host_ascii = idna.encode(host).decode("ascii")
            netloc_ascii = f"{host_ascii}:{port}"
        else:
            netloc_ascii = idna.encode(netloc).decode("ascii")
        normalized = f"{parsed.scheme}://{netloc_ascii}{parsed.path or ''}"
        if parsed.query:
            normalized += "?" + parsed.query
        return normalized.lower()
    except Exception:
        return url.lower()


def shannon_entropy(s):
    """Compute Shannon entropy for a string."""
    if not s:
        return 0.0
    counts = Counter(s)
    probs = [c / len(s) for c in counts.values()]
    return -sum(p * math.log2(p) for p in probs)


def url_to_ascii(url):
    """Convert URL to ASCII (Punycode-safe)."""
    parsed = urlparse(url)
    if parsed.hostname:
        try:
            host_ascii = idna.encode(parsed.hostname).decode("ascii")
        except Exception:
            host_ascii = parsed.hostname
    else:
        host_ascii = ""
    netloc = host_ascii
    if parsed.port:
        netloc += f":{parsed.port}"
    ascii_url = urlunparse((
        parsed.scheme,
        netloc,
        parsed.path,
        parsed.params,
        parsed.query,
        parsed.fragment
    ))
    return ascii_url


def extract_features_row(url):
    u = normalize_url(url)
    parsed = urlparse(u)
    domain = parsed.netloc.split(":")[0]
    te = tldextract.extract(domain)
    subdomain = te.subdomain
    sld = te.domain
    tld = te.suffix

    features = {}
    features['url_len'] = len(u)
    features['domain_len'] = len(domain)
    features['sld_len'] = len(sld) if sld else 0
    features['tld_len'] = len(tld) if tld else 0
    features['path_len'] = len(parsed.path or "")
    features['num_dots'] = domain.count('.')
    features['num_hyphens'] = domain.count('-') + parsed.path.count('-')
    features['num_digits'] = sum(c.isdigit() for c in u)
    features['num_subdomains'] = len([p for p in subdomain.split('.') if p]) if subdomain else 0
    features['has_https'] = 1 if u.startswith("https://") else 0
    features['has_at'] = 1 if "@" in u else 0
    features['is_ip'] = 1 if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain) else 0

    # Check suspicious words in path/query only
    url_body = (parsed.path or "") + "?" + (parsed.query or "")
    features['contains_suspicious'] = int(any(k in url_body for k in SUSPICIOUS))
    features['num_suspicious'] = sum(1 for k in SUSPICIOUS if k in url_body)

    features['homograph'] = int("xn--" in domain)
    features['domain_entropy'] = shannon_entropy(domain)
    features['path_entropy'] = shannon_entropy(parsed.path or "")
    letters = sum(1 for c in domain if c.isalpha())
    features['non_alpha_ratio'] = 0 if len(domain) == 0 else (len(domain) - letters) / len(domain)

    # --- Improved Legit Brand Detection ---
    main_domain = f"{sld}.{tld}" if sld and tld else domain
    features['is_legit_brand'] = int(
        (sld and sld.lower() in LEGIT_BRANDS) or
        (main_domain.lower() in {f"{b}.com" for b in LEGIT_BRANDS}) or
        (main_domain.lower() in {f"{b}.in" for b in LEGIT_BRANDS})
    )

    return features


FEATURE_COLUMNS = [
    "url_len", "domain_len", "sld_len", "tld_len", "path_len",
    "num_dots", "num_hyphens", "num_digits", "num_subdomains",
    "has_https", "has_at", "is_ip", "contains_suspicious", "num_suspicious",
    "homograph", "domain_entropy", "path_entropy", "non_alpha_ratio",
    "is_legit_brand"
]


def featureExtraction(url):
    """Return features as list in fixed column order."""
    features = extract_features_row(url)
    return [features[col] for col in FEATURE_COLUMNS]
