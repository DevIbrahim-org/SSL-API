import datetime
from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# Import app and utility functions
from main import app, clean_hostname

client = TestClient(app)

def test_clean_hostname():
    assert clean_hostname("https://example.com/some/path") == "example.com"
    assert clean_hostname("http://sub.domain.co.uk:8080/abc?query=1") == "sub.domain.co.uk"
    assert clean_hostname("example.com") == "example.com"
    assert clean_hostname("localhost") == "localhost"

def test_decode_pem_endpoint():
    # 1. Generate a self-signed certificate for testing
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "test.local"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
    ])
    
    # Calculate timezone-aware timestamps (matching what our parser expects)
    now = datetime.datetime.now(datetime.timezone.utc)
    valid_from = now - datetime.timedelta(days=1)
    valid_to = now + datetime.timedelta(days=10)
    
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        private_key.public_key()
    ).serial_number(
        123456789012345
    ).not_valid_before(
        valid_from
    ).not_valid_after(
        valid_to
    ).add_extension(
        x509.SubjectAlternativeName([x509.DNSName("test.local"), x509.DNSName("www.test.local")]),
        critical=False,
    ).sign(private_key, hashes.SHA256())

    pem_text = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    # 2. Call the decode-pem endpoint
    response = client.post("/api/v1/decode-pem", json={"pem_text": pem_text})
    assert response.status_code == 200
    
    data = response.json()
    assert data["hostname"] is None
    assert data["common_name"] == "test.local"
    assert data["organization"] == "Test Org"
    assert data["issuer_common_name"] == "test.local"
    assert data["issuer_organization"] == "Test Org"
    assert data["serial_number"] == "123456789012345"
    assert data["signature_algorithm"] == "SHA256"
    assert "test.local" in data["subject_alternative_names"]
    assert "www.test.local" in data["subject_alternative_names"]
    assert data["is_expired"] is False
    assert data["days_remaining"] >= 9

def test_extract_from_url_endpoint():
    # Call the extract-from-url endpoint with a real, stable domain (e.g. google.com)
    response = client.post("/api/v1/extract-from-url", data={"target_url": "https://google.com"})
    assert response.status_code == 200
    
    data = response.json()
    assert data["hostname"] == "google.com"
    assert data["common_name"] is not None
    assert len(data["subject_alternative_names"]) > 0
    assert data["is_expired"] is False
    assert data["days_remaining"] > 0

def test_extract_from_url_invalid_domain():
    # Call with a non-existent domain to verify error handling (host resolution failure)
    response = client.post("/api/v1/extract-from-url", data={"target_url": "https://invalid-domain-name-xyz123.example"})
    assert response.status_code == 404
    assert "Host resolution failed" in response.json()["detail"]

def test_root_route():
    # Call the root route to ensure it serves the index HTML page
    response = client.get("/")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "SSL/TLS Certificate Information Extractor" in response.text

