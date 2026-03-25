#pragma once
#include "blocklist.hpp"
#include "doh_forwarder.hpp"
#include "thread_pool.hpp"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <ldns/ldns.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iostream>
#include <vector>
#include <string>
#include <stdexcept>
#include <algorithm>

class DoHServer {
public:
    DoHServer(int port, Blocklist& bl, DoHForwarder& fwd, ThreadPool& pool,
              const std::string& certFile, const std::string& keyFile)
        : port(port), blocklist(bl), forwarder(fwd), pool(pool),
          ctx(nullptr), serverSock(INVALID_SOCKET)
    {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
            throw std::runtime_error("WSAStartup failed");

        // Initialise OpenSSL
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();

        ctx = SSL_CTX_new(TLS_server_method());
        if (!ctx) throw std::runtime_error("Failed to create SSL_CTX");

        // Load the self-signed cert and private key
        if (SSL_CTX_use_certificate_file(ctx, certFile.c_str(), SSL_FILETYPE_PEM) != 1)
            throw std::runtime_error("Failed to load cert: " + certFile);
        if (SSL_CTX_use_PrivateKey_file(ctx, keyFile.c_str(), SSL_FILETYPE_PEM) != 1)
            throw std::runtime_error("Failed to load key: " + keyFile);

        // Advertise only HTTP/1.1 via ALPN.
        // This tells the Windows DNS client to use HTTP/1.1, which we can parse
        // without a full HTTP/2 implementation.
        SSL_CTX_set_alpn_select_cb(ctx, alpnSelectHTTP11, nullptr);
    }

    ~DoHServer() {
        if (serverSock != INVALID_SOCKET) closesocket(serverSock);
        if (ctx) SSL_CTX_free(ctx);
        WSACleanup();
    }

    void run(volatile bool& running) {
        serverSock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (serverSock == INVALID_SOCKET)
            throw std::runtime_error("Failed to create TCP socket");

        // Allow port reuse so we can restart without waiting for TIME_WAIT
        int opt = 1;
        setsockopt(serverSock, SOL_SOCKET, SO_REUSEADDR, (char*)&opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_port        = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK); // 127.0.0.1 only

        if (bind(serverSock, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR)
            throw std::runtime_error("Bind failed on port " + std::to_string(port)
                + ". WSA error: " + std::to_string(WSAGetLastError())
                + " — are you running as Administrator?");

        if (listen(serverSock, SOMAXCONN) == SOCKET_ERROR)
            throw std::runtime_error("Listen failed");

        std::cout << "[*] DoH server listening on https://127.0.0.1:" << port << "/dns-query\n";

        while (running) {
            // Use select() with 500ms timeout so we can check running flag
            fd_set readSet;
            FD_ZERO(&readSet);
            FD_SET(serverSock, &readSet);
            timeval timeout{0, 500000};

            int ready = select(0, &readSet, nullptr, nullptr, &timeout);
            if (ready == 0) continue;   // timeout — loop and check running
            if (ready < 0) {
                if (running) std::cerr << "[!] select() error: " << WSAGetLastError() << "\n";
                break;
            }

            sockaddr_in clientAddr{};
            int clientLen = sizeof(clientAddr);
            SOCKET clientSock = accept(serverSock, (sockaddr*)&clientAddr, &clientLen);
            if (clientSock == INVALID_SOCKET) continue;

            pool.enqueue([this, clientSock]() {
                handleConnection(clientSock);
            });
        }
    }

private:
    // ALPN callback: select http/1.1 from whatever the client offers
    static int alpnSelectHTTP11(SSL*, const unsigned char** out, unsigned char* outlen,
                                const unsigned char* in, unsigned int inlen, void*) {
        // Protocol string: length-prefixed, e.g. "\x08http/1.1"
        static const unsigned char http11[] = {8,'h','t','t','p','/','1','.','1'};
        if (SSL_select_next_proto((unsigned char**)out, outlen,
                                  http11, sizeof(http11), in, inlen)
                == OPENSSL_NPN_NEGOTIATED)
            return SSL_TLSEXT_ERR_OK;
        return SSL_TLSEXT_ERR_NOACK;
    }

    void handleConnection(SOCKET clientSock) {
        // Set a 5s timeout on the client socket
        DWORD timeout = 5000;
        setsockopt(clientSock, SOL_SOCKET, SO_RCVTIMEO, (char*)&timeout, sizeof(timeout));
        setsockopt(clientSock, SOL_SOCKET, SO_SNDTIMEO, (char*)&timeout, sizeof(timeout));

        SSL* ssl = SSL_new(ctx);
        SSL_set_fd(ssl, (int)clientSock);

        if (SSL_accept(ssl) <= 0) {
            ERR_clear_error();
            SSL_free(ssl);
            closesocket(clientSock);
            return;
        }

        // Read raw bytes until we have the full HTTP headers (\r\n\r\n)
        std::vector<uint8_t> raw;
        raw.reserve(1024);
        char buf[4096];
        size_t headerEnd = std::string::npos;

        while (headerEnd == std::string::npos) {
            int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) goto cleanup;
            raw.insert(raw.end(), buf, buf + n);

            // Search for end-of-headers marker
            for (size_t i = 0; i + 3 < raw.size(); i++) {
                if (raw[i]=='\r' && raw[i+1]=='\n' && raw[i+2]=='\r' && raw[i+3]=='\n') {
                    headerEnd = i + 4;
                    break;
                }
            }

            if (raw.size() > 8192) goto cleanup; // safety limit
        }

        {
            // Parse headers as a string
            std::string headers(raw.begin(), raw.begin() + headerEnd);

            // Must be POST /dns-query
            if (headers.find("POST /dns-query") == std::string::npos) {
                sendHTTPError(ssl, 400);
                goto cleanup;
            }

            // Extract Content-Length (case-insensitive)
            size_t contentLength = 0;
            {
                std::string lowerHeaders = headers;
                std::transform(lowerHeaders.begin(), lowerHeaders.end(),
                               lowerHeaders.begin(), ::tolower);
                auto pos = lowerHeaders.find("content-length:");
                if (pos == std::string::npos) { sendHTTPError(ssl, 411); goto cleanup; }
                auto lineEnd = lowerHeaders.find("\r\n", pos);
                std::string val = headers.substr(pos + 15, lineEnd - pos - 15);
                auto s = val.find_first_not_of(" \t");
                if (s != std::string::npos) val = val.substr(s);
                try { contentLength = std::stoul(val); } catch (...) { sendHTTPError(ssl, 400); goto cleanup; }
            }

            if (contentLength == 0 || contentLength > 65535) {
                sendHTTPError(ssl, 400);
                goto cleanup;
            }

            // Read remaining body bytes (may already be partially buffered)
            while (raw.size() - headerEnd < contentLength) {
                int n = SSL_read(ssl, buf, sizeof(buf));
                if (n <= 0) goto cleanup;
                raw.insert(raw.end(), buf, buf + n);
            }

            // Extract DNS wire bytes from the POST body
            std::vector<uint8_t> dnsQuery(raw.begin() + headerEnd,
                                          raw.begin() + headerEnd + contentLength);

            // Process the query and send the response
            std::vector<uint8_t> dnsResponse = processDNSQuery(dnsQuery);
            if (dnsResponse.empty())
                sendHTTPError(ssl, 502);
            else
                sendHTTPResponse(ssl, dnsResponse);
        }

    cleanup:
        SSL_shutdown(ssl);
        SSL_free(ssl);
        closesocket(clientSock);
    }

    std::vector<uint8_t> processDNSQuery(const std::vector<uint8_t>& packet) {
        ldns_pkt* query = nullptr;
        if (ldns_wire2pkt(&query, packet.data(), packet.size()) != LDNS_STATUS_OK)
            return {};

        // Extract hostname from the question section
        std::string hostname;
        ldns_rr_list* questions = ldns_pkt_question(query);
        if (ldns_rr_list_rr_count(questions) > 0) {
            char* name = ldns_rdf2str(ldns_rr_owner(ldns_rr_list_rr(questions, 0)));
            if (name) {
                hostname = name;
                if (!hostname.empty() && hostname.back() == '.') hostname.pop_back();
                LDNS_FREE(name);
            }
        }

        uint16_t txID = ldns_pkt_id(query);
        std::vector<uint8_t> response;

        if (!hostname.empty() && blocklist.isBlocked(hostname)) {
            std::cout << "[BLOCKED] " << hostname << "\n";
            response = buildNXDOMAIN(txID, query);
        } else {
            std::cout << "[ALLOWED] " << hostname << "\n";
            response = forwarder.forward(packet); // forward over DoH to upstream
        }

        ldns_pkt_free(query);
        return response;
    }

    std::vector<uint8_t> buildNXDOMAIN(uint16_t txID, ldns_pkt* query) {
        ldns_pkt* resp = ldns_pkt_new();
        ldns_pkt_set_id(resp, txID);
        ldns_pkt_set_qr(resp, true);
        ldns_pkt_set_aa(resp, true);
        ldns_pkt_set_rd(resp, true);
        ldns_pkt_set_ra(resp, false);
        ldns_pkt_set_rcode(resp, LDNS_RCODE_NXDOMAIN);

        ldns_rr_list* questions = ldns_pkt_question(query);
        ldns_pkt_set_question(resp, ldns_rr_list_clone(questions));
        ldns_pkt_set_qdcount(resp, ldns_rr_list_rr_count(questions));

        uint8_t* wire = nullptr; size_t wireLen = 0;
        std::vector<uint8_t> result;
        if (ldns_pkt2wire(&wire, resp, &wireLen) == LDNS_STATUS_OK && wire) {
            result.assign(wire, wire + wireLen);
            LDNS_FREE(wire);
        }
        ldns_pkt_free(resp);
        return result;
    }

    void sendHTTPResponse(SSL* ssl, const std::vector<uint8_t>& body) {
        std::string header =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/dns-message\r\n"
            "Content-Length: " + std::to_string(body.size()) + "\r\n"
            "Connection: close\r\n\r\n";
        SSL_write(ssl, header.c_str(), (int)header.size());
        SSL_write(ssl, body.data(), (int)body.size());
    }

    void sendHTTPError(SSL* ssl, int code) {
        std::string resp = "HTTP/1.1 " + std::to_string(code) + " Error\r\n"
                           "Content-Length: 0\r\nConnection: close\r\n\r\n";
        SSL_write(ssl, resp.c_str(), (int)resp.size());
    }

    int            port;
    Blocklist&     blocklist;
    DoHForwarder&  forwarder;
    ThreadPool&    pool;
    SSL_CTX*       ctx;
    SOCKET         serverSock;
};
