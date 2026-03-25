#pragma once
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <windows.h>
#include <wincrypt.h>
#include <string>
#include <stdexcept>
#include <iostream>

// Generates a self-signed TLS cert for 127.0.0.1, saves it to disk,
// and installs/removes it from the Windows Trusted Root store.
class CertManager {
public:
    static const std::string CERT_FILE; // proxy_cert.pem
    static const std::string KEY_FILE;  // proxy_key.pem

    // Generate cert + key, write to disk, install to Windows Trusted Root.
    // Safe to call multiple times — replaces any existing proxy cert.
    static void generateAndInstall() {
        std::cout << "[*] Generating self-signed TLS certificate...\n";

        // 1. Generate RSA-2048 key pair
        EVP_PKEY* pkey = EVP_RSA_gen(2048);
        if (!pkey) throw std::runtime_error("Failed to generate RSA key");

        // 2. Create X509 certificate
        X509* cert = X509_new();
        if (!cert) { EVP_PKEY_free(pkey); throw std::runtime_error("X509_new failed"); }

        X509_set_version(cert, 2); // X509v3
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_get_notBefore(cert), 0);
        X509_gmtime_adj(X509_get_notAfter(cert), 365LL * 24 * 60 * 60); // 1 year
        X509_set_pubkey(cert, pkey);

        // Subject/Issuer: CN=DoH Proxy Local
        X509_NAME* name = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
            (unsigned char*)"DoH Proxy Local", -1, -1, 0);
        X509_set_issuer_name(cert, name);

        // Subject Alternative Names: IP:127.0.0.1, IP:::1, DNS:localhost
        // Required so the Windows DNS client accepts the cert for 127.0.0.1
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION* sanExt = X509V3_EXT_conf_nid(nullptr, &ctx,
            NID_subject_alt_name, "IP:127.0.0.1, IP:::1, DNS:localhost");
        if (sanExt) { X509_add_ext(cert, sanExt, -1); X509_EXTENSION_free(sanExt); }

        // Self-sign with SHA-256
        if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
            X509_free(cert); EVP_PKEY_free(pkey);
            throw std::runtime_error("Failed to sign certificate");
        }

        // 3. Write cert and key to PEM files
        writePEM(cert, pkey);

        // 4. Install cert to Windows Trusted Root (LocalMachine\ROOT)
        installToWindowsStore(cert);

        X509_free(cert);
        EVP_PKEY_free(pkey);
        std::cout << "[*] Certificate ready: " << CERT_FILE << "\n";
    }

    // Remove all certs with CN=DoH Proxy Local from the Trusted Root store.
    // Called on shutdown so we don't leave our cert permanently trusted.
    static void removeFromWindowsStore() {
        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE, L"ROOT");
        if (!hStore) {
            std::cerr << "[!] Could not open cert store for cleanup\n";
            return;
        }

        int removed = 0;
        PCCERT_CONTEXT pCtx = nullptr;
        while ((pCtx = CertFindCertificateInStore(hStore, X509_ASN_ENCODING, 0,
                CERT_FIND_SUBJECT_STR_A, "DoH Proxy Local", pCtx)) != nullptr) {
            PCCERT_CONTEXT pDup = CertDuplicateCertificateContext(pCtx);
            if (CertDeleteCertificateFromStore(pDup)) {
                removed++;
                pCtx = nullptr; // restart search after deletion
            }
        }
        CertCloseStore(hStore, 0);

        if (removed > 0)
            std::cout << "[*] Removed proxy certificate from Trusted Root store\n";
    }

private:
    static void writePEM(X509* cert, EVP_PKEY* pkey) {
        FILE* f = fopen(CERT_FILE.c_str(), "wb");
        if (!f) throw std::runtime_error("Cannot write " + CERT_FILE);
        PEM_write_X509(f, cert);
        fclose(f);

        f = fopen(KEY_FILE.c_str(), "wb");
        if (!f) throw std::runtime_error("Cannot write " + KEY_FILE);
        PEM_write_PrivateKey(f, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        fclose(f);
    }

    static void installToWindowsStore(X509* cert) {
        // Convert OpenSSL X509 to DER bytes for Windows
        unsigned char* der = nullptr;
        int derLen = i2d_X509(cert, &der);
        if (derLen <= 0) throw std::runtime_error("Failed to encode cert as DER");

        HCERTSTORE hStore = CertOpenStore(CERT_STORE_PROV_SYSTEM, 0, 0,
            CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_OPEN_EXISTING_FLAG, L"ROOT");
        if (!hStore) {
            OPENSSL_free(der);
            throw std::runtime_error("Failed to open Windows cert store — run as Administrator");
        }

        BOOL ok = CertAddEncodedCertificateToStore(hStore, X509_ASN_ENCODING,
            der, (DWORD)derLen, CERT_STORE_ADD_REPLACE_EXISTING, nullptr);

        OPENSSL_free(der);
        CertCloseStore(hStore, 0);

        if (!ok) throw std::runtime_error("Failed to install cert to Windows Trusted Root store");
        std::cout << "[*] Certificate installed to Windows Trusted Root store\n";
    }
};

const std::string CertManager::CERT_FILE = "proxy_cert.pem";
const std::string CertManager::KEY_FILE  = "proxy_key.pem";
