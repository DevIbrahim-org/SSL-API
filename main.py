import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Form
from pydantic import BaseModel, Field
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID

app = FastAPI(
    title="SSL Certificate Info Extractor API",
    version="1.0.0",
    description="Production-ready API to extract and decode X.509 certificate metadata locally."
    
)

# -----------------------------------------------------------------------------
# 1. Pydantic Models for Strict Data Serialization
# -----------------------------------------------------------------------------
class CertificateInfoResponse(BaseModel):
    hostname: Optional[str] = Field(None, description="The evaluated domain name")
    common_name: Optional[str] = Field(None, description="Primary domain covered by the certificate")
    organization: Optional[str] = Field(None, description="Organization owning the certificate")
    issuer_common_name: Optional[str] = Field(None, description="Common Name of the signing Certificate Authority")
    issuer_organization: Optional[str] = Field(None, description="Organization of the Certificate Authority")
    valid_from: str = Field(..., description="Activation timestamp in ISO 8601 UTC format")
    valid_to: str = Field(..., description="Expiration timestamp in ISO 8601 UTC format")
    days_remaining: int = Field(..., description="Days remaining until expiration")
    is_expired: bool = Field(..., description="Evaluation of whether the certificate is currently expired")
    serial_number: str = Field(..., description="Unique certificate serial number string")
    signature_algorithm: str = Field(..., description="Hashing and encryption algorithm combination")
    subject_alternative_names: List[str] = Field(default_factory=list, description="List of all SAN domains covered")


class PemRequest(BaseModel):
    pem_text: str = Field(..., description="The complete raw PEM string including BEGIN/END headers")


# -----------------------------------------------------------------------------
# 2. Core Cryptographic Parser Utility
# -----------------------------------------------------------------------------
def parse_x509_certificate(cert: x509.Certificate, hostname: Optional[str] = None) -> CertificateInfoResponse:
    """
    Parses a cryptography.x509 object into the unified API response model.
    """
    # Helper to clean up OID parsing
    def extract_oid(name_object, oid) -> Optional[str]:
        attrs = name_object.get_attributes_for_oid(oid)
        return attrs[0].value if attrs else None

    subject = cert.subject
    issuer = cert.issuer
    
    # Calculate lifespans natively with timezone awareness (UTC)
    now_utc = datetime.now(timezone.utc)
    valid_from_utc = cert.not_valid_before_utc
    valid_to_utc = cert.not_valid_after_utc
    
    days_remaining = (valid_to_utc - now_utc).days
    is_expired = now_utc > valid_to_utc

    # Extract Subject Alternative Names safely if extension exists
    san_list = []
    try:
        san_ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        san_list = san_ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass  # Extension not present in old or specific non-web certificates

    # Make the signature algorithm upper case if it's a known string name (e.g. sha256 -> SHA256)
    sig_algo = "Unknown"
    if cert.signature_hash_algorithm:
        sig_algo = cert.signature_hash_algorithm.name.upper()

    return CertificateInfoResponse(
        hostname=hostname,
        common_name=extract_oid(subject, NameOID.COMMON_NAME),
        organization=extract_oid(subject, NameOID.ORGANIZATION_NAME),
        issuer_common_name=extract_oid(issuer, NameOID.COMMON_NAME),
        issuer_organization=extract_oid(issuer, NameOID.ORGANIZATION_NAME),
        valid_from=valid_from_utc.isoformat(),
        valid_to=valid_to_utc.isoformat(),
        days_remaining=max(0, days_remaining) if not is_expired else days_remaining,
        is_expired=is_expired,
        serial_number=str(cert.serial_number),
        signature_algorithm=sig_algo,
        subject_alternative_names=san_list
    )


def clean_hostname(url_or_host: str) -> str:
    """Normalizes inputs like https://example.com/path into example.com"""
    if "://" not in url_or_host:
        url_or_host = f"https://{url_or_host}"
    parsed = urlparse(url_or_host)
    host = parsed.hostname or url_or_host
    return host


# -----------------------------------------------------------------------------
# 3. API Endpoints / Routing Engine
# -----------------------------------------------------------------------------
@app.post("/api/v1/extract-from-url", response_model=CertificateInfoResponse)
def extract_from_url(target_url: str = Form(..., description="Domain name or full URL to query")):
    domain = clean_hostname(target_url)
    port = 443
    
    try:
        # Crucial configuration: bypass OS verification block to fetch details of broken/expired certs
        unverified_context = ssl._create_unverified_context()
        
        with socket.create_connection((domain, port), timeout=5.0) as sock:
            with unverified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                # Get raw binary representation (DER format) from socket layer
                der_cert = ssock.getpeercert(binary_form=True)
                
        # Load binary directly into standard memory structures
        local_cert = x509.load_der_x509_certificate(der_cert)
        return parse_x509_certificate(local_cert, hostname=domain)

    except socket.timeout:
        raise HTTPException(status_code=504, detail=f"Network timeout connecting to host {domain}")
    except socket.gaierror:
        raise HTTPException(status_code=404, detail=f"Host resolution failed for {domain}")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to fetch certificate handshake details: {str(e)}")


@app.post("/api/v1/decode-pem", response_model=CertificateInfoResponse)
def decode_pem(payload: PemRequest):
    try:
        # Native parsing from explicit string blocks
        pem_bytes = payload.pem_text.strip().encode("utf-8")
        local_cert = x509.load_pem_x509_certificate(pem_bytes)
        return parse_x509_certificate(local_cert)
    except ValueError as val_err:
        raise HTTPException(
            status_code=422, 
            detail=f"Invalid cryptographic structure or PEM syntax boundary errors: {str(val_err)}"
        )
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to decode PEM block payload: {str(e)}")


# -----------------------------------------------------------------------------
# 4. Interactive Console CLI Engine
# -----------------------------------------------------------------------------
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    WARNING = '\033[93m'
    FAIL = '\033[91m'
    END = '\033[0m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'


def print_cert_info(info: CertificateInfoResponse):
    print(f"\n{Colors.GREEN}{Colors.BOLD}===========================================================")
    print(" 🎉 CERTIFICATE INFORMATION REPORT")
    print(f"==========================================================={Colors.END}\n")
    if info.hostname:
        print(f"  {Colors.BOLD}Domain/Hostname:{Colors.END} {Colors.CYAN}{info.hostname}{Colors.END}")
    print(f"  {Colors.BOLD}Common Name (CN):{Colors.END} {Colors.CYAN}{info.common_name or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Organization (O):{Colors.END} {Colors.CYAN}{info.organization or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Issuer CN:{Colors.END}        {Colors.CYAN}{info.issuer_common_name or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Issuer O:{Colors.END}         {Colors.CYAN}{info.issuer_organization or 'N/A'}{Colors.END}")
    print(f"  {Colors.BOLD}Valid From:{Colors.END}       {Colors.BLUE}{info.valid_from}{Colors.END}")
    print(f"  {Colors.BOLD}Valid To:{Colors.END}         {Colors.BLUE}{info.valid_to}{Colors.END}")
    
    expiry_color = Colors.FAIL if info.is_expired else Colors.GREEN
    print(f"  {Colors.BOLD}Is Expired?:{Colors.END}      {expiry_color}{info.is_expired}{Colors.END}")
    print(f"  {Colors.BOLD}Days Remaining:{Colors.END}   {expiry_color}{info.days_remaining} days{Colors.END}")
    
    print(f"  {Colors.BOLD}Serial Number:{Colors.END}    {Colors.CYAN}{info.serial_number}{Colors.END}")
    print(f"  {Colors.BOLD}Signature Algo:{Colors.END}   {Colors.CYAN}{info.signature_algorithm}{Colors.END}")
    
    if info.subject_alternative_names:
        print(f"  {Colors.BOLD}Subject Alt Names (SANs):{Colors.END}")
        for san in info.subject_alternative_names:
            print(f"    - {Colors.CYAN}{san}{Colors.END}")
            
    print(f"\n{Colors.GREEN}{Colors.BOLD}==========================================================={Colors.END}\n")


def run_cli():
    import os
    if os.name == 'nt':
        os.system('color')  # Enable ANSI escape color codes in Windows Command Prompt

    while True:
        print(f"\n{Colors.HEADER}{Colors.BOLD}===========================================================")
        print("  🔒  SSL/TLS CERTIFICATE INFORMATION EXTRACTOR CLI  🔒  ")
        print(f"==========================================================={Colors.END}")
        print(f"Please choose an action:")
        print(f"  {Colors.GREEN}[1]{Colors.END} Extract certificate details from URL/Domain")
        print(f"  {Colors.GREEN}[2]{Colors.END} Decode pasted PEM certificate block")
        print(f"  {Colors.GREEN}[3]{Colors.END} Start FastAPI API Server")
        print(f"  {Colors.GREEN}[4]{Colors.END} Exit")
        
        try:
            choice = input(f"\n{Colors.CYAN}{Colors.BOLD}Select an option [1-4]:{Colors.END} ").strip()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{Colors.WARNING}Exiting CLI...{Colors.END}\n")
            break
            
        if choice == "1":
            try:
                target = input(f"\nEnter domain or full URL (e.g. google.com):\n> ").strip()
            except (KeyboardInterrupt, EOFError):
                continue
            if not target:
                print(f"{Colors.FAIL}Error: Input cannot be empty.{Colors.END}")
                continue
            
            domain = clean_hostname(target)
            print(f"\nFetching certificate handshake from {Colors.CYAN}{domain}{Colors.END}...")
            try:
                unverified_context = ssl._create_unverified_context()
                with socket.create_connection((domain, 443), timeout=5.0) as sock:
                    with unverified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                        der_cert = ssock.getpeercert(binary_form=True)
                
                cert = x509.load_der_x509_certificate(der_cert)
                info = parse_x509_certificate(cert, hostname=domain)
                print_cert_info(info)
            except socket.timeout:
                print(f"{Colors.FAIL}Error: Network timeout connecting to host {domain}{Colors.END}")
            except socket.gaierror:
                print(f"{Colors.FAIL}Error: Host resolution failed for {domain}{Colors.END}")
            except Exception as e:
                print(f"{Colors.FAIL}Error fetching certificate: {e}{Colors.END}")
                
        elif choice == "2":
            print(f"\nPaste your PEM certificate block below.")
            print(f"When finished, press {Colors.BOLD}Ctrl+Z then Enter{Colors.END} (Windows) or {Colors.BOLD}Ctrl+D{Colors.END} (Linux/macOS) to submit:\n")
            
            lines = []
            while True:
                try:
                    line = input()
                    lines.append(line)
                except EOFError:
                    break
                except KeyboardInterrupt:
                    lines = []
                    print(f"\n{Colors.WARNING}Paste cancelled.{Colors.END}")
                    break
            
            pem_text = "\n".join(lines).strip()
            if not pem_text:
                print(f"{Colors.FAIL}Error: PEM block is empty.{Colors.END}")
                continue
            
            print(f"\nDecoding certificate...")
            try:
                cert = x509.load_pem_x509_certificate(pem_text.encode("utf-8"))
                info = parse_x509_certificate(cert)
                print_cert_info(info)
            except Exception as e:
                print(f"{Colors.FAIL}Error decoding PEM: {e}{Colors.END}")
                
        elif choice == "3":
            print(f"\nStarting FastAPI server on http://localhost:8000 ...")
            import uvicorn
            uvicorn.run(app, host="0.0.0.0", port=8000)
            break
            
        elif choice == "4":
            print(f"\nGoodbye!")
            break
        else:
            print(f"{Colors.FAIL}Invalid option. Please choose 1, 2, 3, or 4.{Colors.END}")


if __name__ == "__main__":
    import sys
    # If a command-line arg is passed (like --server) or stdin is not a tty, run the server.
    # Otherwise, open the interactive console menu.
    if "--server" in sys.argv or not sys.stdin.isatty():
        import uvicorn
        uvicorn.run(app, host="0.0.0.0", port=8000)
    else:
        run_cli()
